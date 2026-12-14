//! RFC 5424 syslog forwarding for new alerts and rule-update failures
//! (PLAN.md §6.8).
//!
//! One [`SyslogService`] owns a bounded channel (`syslog.queue_capacity`) and
//! one background task that serialises messages onto the collector. The
//! alert path never blocks on the network: [`SyslogSender::forward`] is a
//! `try_send` and a full queue only increments `syslog_dropped` in telemetry.
//! The alert itself was already committed to ClickHouse before it reaches this
//! module.
//!
//! # Wire format
//!
//! Every message is RFC 5424:
//!
//! ```text
//! <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - MSG
//! ```
//!
//! `MSG` is a single-line JSON object. TCP and TLS use RFC 6587 octet-counting
//! framing (`MSG-LEN SP`) because a stream transport needs a boundary; UDP
//! sends one datagram per message (RFC 5426).
//!
//! # Which alerts are forwarded, and exactly once
//!
//! Only alerts that the writer inserted through the live path are forwarded
//! (see [`crate::store::clickhouse_writer::Batch::AlertsLive`]). The replay
//! path is deliberately silent:
//!
//! - a spool file is replayed after ClickHouse was unreachable; those alerts
//!   may be hours old and forwarding them would push history to the collector
//!   again on every reconnect, and
//! - a live batch that was already attempted is retried as a replay too,
//!   because the server may have committed it before the response was lost.
//!
//! The consequence is at-most-once, not at-least-once: an alert whose first
//! insert failed and that only reached ClickHouse through the replay path is
//! not forwarded. That is the documented trade-off; duplicates on a collector
//! are harder to undo than one missing notification.
//!
//! Suppressed or acknowledged alerts are not filtered here yet: the triage
//! state lives in SQLite and the suppression feature is not implemented, so
//! "inserted" currently means "forwarded".

use std::io::Cursor;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tracing::{debug, info, warn};

use crate::config::{SyslogConfig, SyslogFacility, SyslogProtocol};
use crate::ingest::AlertRow;
use crate::rules::{AlertFuture, RuleAlertSink};
use crate::telemetry::{RuleAlert, Telemetry};

/// `APP-NAME` in the RFC 5424 header.
const APP_NAME: &str = "sentinel";
/// `PROCID`; Sentinel has no per-process id worth exporting.
const PROC_ID: &str = "-";
/// Upper bound for the exponential retry backoff.
const RETRY_BACKOFF_MAX: Duration = Duration::from_secs(10);
/// How long the sender keeps draining the queue after shutdown was requested.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(3);

/// Non-blocking delivery of one inserted alert.
///
/// The writer holds an `Arc<dyn AlertForwarder>`; the production
/// implementation is [`SyslogSender`] and tests inject a recorder so the
/// live/replay decision can be asserted without a socket.
pub trait AlertForwarder: Send + Sync {
    /// Hand one alert to the forwarder. Never blocks and never fails: a full
    /// queue is counted and the alert stays in ClickHouse.
    fn forward(&self, alert: &AlertRow);
}

/// Handle used by the alert writer and the rule scheduler.
#[derive(Clone)]
pub struct SyslogSender {
    queue: mpsc::Sender<Outbound>,
    telemetry: Arc<Telemetry>,
    config: Arc<SyslogConfig>,
    sensor_id: Arc<str>,
    hostname: Arc<str>,
}

impl SyslogSender {
    /// Queue one alert. Returns `false` when the queue was full (counted in
    /// `syslog_dropped`) or the sender task is gone.
    pub fn try_forward(&self, alert: &AlertRow) -> bool {
        self.enqueue(alert_outbound(&self.config, &self.sensor_id, alert))
    }

    /// Queue a synthetic message and return whether it was accepted.
    fn enqueue(&self, out: Outbound) -> bool {
        match self.queue.try_send(out) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.telemetry.record_syslog_drop();
                let dropped = self.telemetry.syslog_dropped_total();
                if dropped == 1 || dropped.is_multiple_of(1000) {
                    warn!(
                        target: "sentinel::syslog",
                        "syslog queue is full ({} messages); dropped {dropped} message(s) so far",
                        self.config.queue_capacity
                    );
                } else {
                    debug!(target: "sentinel::syslog", "syslog queue full; message dropped");
                }
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.telemetry.record_syslog_drop();
                debug!(
                    target: "sentinel::syslog",
                    "syslog sender is stopped; message dropped"
                );
                false
            }
        }
    }

    /// Send one test message to the collector right now.
    ///
    /// This bypasses the queue so the caller (the future `/settings` API, and
    /// `syslog.send_test_on_start`) gets the error when the collector is
    /// unreachable instead of a silent drop.
    ///
    /// # Errors
    ///
    /// Returns the connect, TLS-handshake or write error, including a
    /// `syslog.timeout_ms` timeout.
    pub async fn send_test(&self) -> Result<()> {
        let out = test_outbound(&self.sensor_id);
        let limit = Duration::from_millis(self.config.timeout_ms.max(1));
        let mut connection = timeout(limit, connect(&self.config)).await.map_err(|_| {
            anyhow!(
                "connecting to the syslog collector timed out after {:?}",
                limit
            )
        })??;
        timeout(
            limit,
            send_framed(&self.config, &self.hostname, &mut connection, &out),
        )
        .await
        .map_err(|_| anyhow!("test message timed out after {:?}", limit))??;
        self.telemetry.record_syslog_sent();
        info!(
            target: "sentinel::syslog",
            "sent a test message to {}:{} over {}",
            self.config.host,
            self.config.port,
            self.config.protocol.as_str()
        );
        Ok(())
    }
}

impl AlertForwarder for SyslogSender {
    fn forward(&self, alert: &AlertRow) {
        let _ = self.try_forward(alert);
    }
}

/// Syslog version of [`crate::rules::RuleAlertSink`]: the third consecutive
/// rule-update failure lands on the collector as well as in `rule_updates`.
pub struct SyslogRuleAlertSink {
    sender: SyslogSender,
}

impl SyslogRuleAlertSink {
    /// Wrap a sender.
    #[must_use]
    pub fn new(sender: SyslogSender) -> Self {
        Self { sender }
    }
}

impl RuleAlertSink for SyslogRuleAlertSink {
    fn deliver<'a>(&'a self, alert: &'a RuleAlert) -> AlertFuture<'a> {
        Box::pin(async move {
            let out = rule_outbound(&self.sender.sensor_id, alert);
            if !self.sender.enqueue(out) {
                warn!(
                    target: "sentinel::syslog",
                    "rule failure alert for {} was dropped (syslog queue full)",
                    alert.source
                );
            }
        })
    }
}

/// Running sender plus its handle.
pub struct SyslogService {
    sender: SyslogSender,
    task: tokio::task::JoinHandle<()>,
}

impl SyslogService {
    /// Start the background sender when `syslog.enabled` is true.
    ///
    /// A disabled section returns `None` and costs nothing: no channel, no
    /// task, no socket. A bad TLS configuration is not fatal at startup; the
    /// first connect reports it and retries, so a missed CA file cannot stop
    /// the sensor.
    #[must_use]
    pub fn start(
        config: &crate::config::Config,
        telemetry: Arc<Telemetry>,
        shutdown: watch::Receiver<bool>,
    ) -> Option<Self> {
        let syslog = &config.syslog;
        if !syslog.enabled {
            return None;
        }

        let capacity = usize::try_from(syslog.queue_capacity)
            .unwrap_or(usize::MAX)
            .max(1);
        let (queue, receiver) = mpsc::channel(capacity);
        let sender = SyslogSender {
            queue,
            telemetry: Arc::clone(&telemetry),
            config: Arc::new(syslog.clone()),
            sensor_id: Arc::from(config.sensor.id.as_str()),
            hostname: Arc::from(header_token(&config.sensor.id)),
        };
        info!(
            target: "sentinel::syslog",
            "forwarding alerts to {}:{} over {} (facility {}, queue {})",
            syslog.host,
            syslog.port,
            syslog.protocol.as_str(),
            facility_name(syslog.facility),
            capacity
        );

        let runner = Runner {
            config: Arc::clone(&sender.config),
            sensor_id: Arc::clone(&sender.sensor_id),
            hostname: Arc::clone(&sender.hostname),
            telemetry: Arc::clone(&telemetry),
            connection: None,
            startup_test: syslog.send_test_on_start,
        };
        let task = tokio::spawn(runner.run(receiver, shutdown));
        Some(Self { sender, task })
    }

    /// The handle handed to the alert writer and the rule scheduler.
    #[must_use]
    pub fn sender(&self) -> &SyslogSender {
        &self.sender
    }

    /// Wait for the sender task to stop. The caller flips the shared shutdown
    /// watch first; the task drains its queue for up to [`SHUTDOWN_DRAIN`]
    /// afterwards so alerts the writer flushed last are not lost.
    pub async fn shutdown(self, grace: Duration) {
        match timeout(grace, self.task).await {
            Ok(Ok(())) => info!(target: "sentinel::syslog", "syslog sender stopped"),
            Ok(Err(err)) => {
                warn!(target: "sentinel::syslog", "syslog sender task ended abnormally: {err}")
            }
            Err(_) => {
                warn!(
                    target: "sentinel::syslog",
                    "syslog sender did not stop within {grace:?}; messages still queued are lost"
                );
            }
        }
        info!(
            target: "sentinel::syslog",
            "syslog totals: {} sent, {} dropped (queue full), {} failed after retries",
            self.sender.telemetry.syslog_sent_total(),
            self.sender.telemetry.syslog_dropped_total(),
            self.sender.telemetry.syslog_send_failures_total()
        );
    }
}

/// One formatted message waiting in the queue.
struct Outbound {
    /// RFC 5424 `MSGID` (`alert`, `rule` or `test`).
    msgid: &'static str,
    /// RFC 5424 severity (the low three bits of `PRI`).
    severity: u8,
    /// `TIMESTAMP` field and the JSON `ts`.
    timestamp: DateTime<Utc>,
    /// The JSON object that becomes `MSG`.
    json: String,
}

/// The background task.
struct Runner {
    config: Arc<SyslogConfig>,
    sensor_id: Arc<str>,
    hostname: Arc<str>,
    telemetry: Arc<Telemetry>,
    connection: Option<Connection>,
    startup_test: bool,
}

impl Runner {
    async fn run(
        mut self,
        mut receiver: mpsc::Receiver<Outbound>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        if self.startup_test {
            match self.send_now(&test_outbound(&self.sensor_id)).await {
                Ok(()) => self.telemetry.record_syslog_sent(),
                Err(err) => warn!(
                    target: "sentinel::syslog",
                    "syslog.send_test_on_start: the test message failed: {err:#}"
                ),
            }
        }

        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                maybe = receiver.recv() => match maybe {
                    Some(out) => self.deliver(out).await,
                    None => break,
                },
            }
        }

        // Drain what the writer queued while it shut down. Bounded, because a
        // collector that stopped answering must not hold the process open.
        let deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN;
        while let Ok(Some(out)) = timeout(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            receiver.recv(),
        )
        .await
        {
            self.deliver(out).await;
        }
        debug!(target: "sentinel::syslog", "syslog sender drained and stopped");
    }

    /// One attempt sequence: connect if needed, retry with exponential
    /// backoff, then count the message as a send failure.
    async fn deliver(&mut self, out: Outbound) {
        if let Err(err) = self.send_now(&out).await {
            self.telemetry.record_syslog_send_failure();
            warn!(
                target: "sentinel::syslog",
                "dropping one syslog message after {} attempt(s): {err:#}",
                self.config.retry_attempts.max(1)
            );
        } else {
            self.telemetry.record_syslog_sent();
        }
    }

    /// Send with retries; `Err` means every attempt failed.
    async fn send_now(&mut self, out: &Outbound) -> Result<()> {
        let attempts = self.config.retry_attempts.max(1);
        let mut backoff = Duration::from_millis(self.config.retry_backoff_ms.max(1));
        let limit = Duration::from_millis(self.config.timeout_ms.max(1));
        let mut last: Option<anyhow::Error> = None;

        for attempt in 1..=attempts {
            if self.connection.is_none() {
                match timeout(limit, connect(&self.config)).await {
                    Ok(Ok(connection)) => {
                        debug!(
                            target: "sentinel::syslog",
                            "connected to {}:{} over {}",
                            self.config.host,
                            self.config.port,
                            self.config.protocol.as_str()
                        );
                        self.connection = Some(connection);
                    }
                    Ok(Err(err)) => last = Some(err.context("cannot reach the syslog collector")),
                    Err(_) => {
                        last = Some(anyhow!(
                            "connecting to the syslog collector timed out after {limit:?}"
                        ));
                    }
                }
            }

            if let Some(connection) = self.connection.as_mut() {
                match timeout(
                    limit,
                    send_framed(&self.config, &self.hostname, connection, out),
                )
                .await
                {
                    Ok(Ok(())) => return Ok(()),
                    Ok(Err(err)) => {
                        // The peer may have closed the stream; force a fresh
                        // connection on the next attempt.
                        self.connection = None;
                        last = Some(err);
                    }
                    Err(_) => {
                        self.connection = None;
                        last = Some(anyhow!("sending timed out after {limit:?}"));
                    }
                }
            }

            if attempt < attempts {
                debug!(
                    target: "sentinel::syslog",
                    "attempt {attempt}/{attempts} failed; retrying in {:?}",
                    backoff
                );
                sleep(backoff).await;
                backoff = (backoff * 2).min(RETRY_BACKOFF_MAX);
            }
        }

        Err(last.unwrap_or_else(|| anyhow!("no send attempt was made")))
    }
}

/// Open transport handle. UDP keeps one datagram socket; TCP and TLS keep one
/// stream and are reconnected on any write error.
enum Connection {
    /// Connected UDP socket.
    Udp { socket: UdpSocket },
    /// TCP or TLS stream.
    Stream(Box<dyn AsyncWrite + Unpin + Send>),
}

impl Connection {
    async fn write(&mut self, frame: &[u8]) -> Result<()> {
        match self {
            Connection::Udp { socket } => {
                let sent = socket
                    .send(frame)
                    .await
                    .context("cannot send the syslog datagram")?;
                if sent != frame.len() {
                    bail!("short UDP send: {sent} of {} bytes", frame.len());
                }
                Ok(())
            }
            Connection::Stream(stream) => {
                stream
                    .write_all(frame)
                    .await
                    .context("cannot write to the syslog stream")?;
                stream
                    .flush()
                    .await
                    .context("cannot flush the syslog stream")?;
                Ok(())
            }
        }
    }
}

/// Resolve the collector and open the transport named by `syslog.protocol`.
async fn connect(config: &SyslogConfig) -> Result<Connection> {
    let peer = resolve(config).await?;
    debug!(
        target: "sentinel::syslog",
        "resolved {} to {peer}",
        config.host
    );

    match config.protocol {
        SyslogProtocol::Udp => {
            let bind = if peer.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind)
                .await
                .with_context(|| format!("cannot bind a UDP socket at {bind}"))?;
            socket
                .connect(peer)
                .await
                .with_context(|| format!("cannot connect the UDP socket to {peer}"))?;
            Ok(Connection::Udp { socket })
        }
        SyslogProtocol::Tcp => {
            let stream = TcpStream::connect(peer)
                .await
                .with_context(|| format!("cannot connect to the syslog collector at {peer}"))?;
            let _ = stream.set_nodelay(true);
            Ok(Connection::Stream(Box::new(stream)))
        }
        SyslogProtocol::Tls => {
            let tcp = TcpStream::connect(peer)
                .await
                .with_context(|| format!("cannot connect to the syslog collector at {peer}"))?;
            let _ = tcp.set_nodelay(true);
            let connector = TlsConnector::from(Arc::new(tls_client_config(config).await?));
            let name = ServerName::try_from(config.host.clone()).map_err(|err| {
                anyhow!(
                    "syslog.host {:?} is not a valid TLS name: {err}",
                    config.host
                )
            })?;
            let stream = connector
                .connect(name, tcp)
                .await
                .context("the TLS handshake with the syslog collector failed")?;
            Ok(Connection::Stream(Box::new(stream)))
        }
    }
}

async fn resolve(config: &SyslogConfig) -> Result<SocketAddr> {
    let mut addresses = lookup_host((config.host.as_str(), config.port))
        .await
        .with_context(|| {
            format!(
                "cannot resolve syslog collector {:?}:{}",
                config.host, config.port
            )
        })?;
    addresses.next().ok_or_else(|| {
        anyhow!(
            "syslog collector {:?}:{} resolved to no address",
            config.host,
            config.port
        )
    })
}

/// Client TLS configuration: `tls_ca` when set, the Mozilla root store
/// otherwise, plus the optional client certificate for mutual TLS.
async fn tls_client_config(config: &SyslogConfig) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    match &config.tls_ca {
        Some(path) => {
            let certs = load_certs(path).await?;
            if certs.is_empty() {
                bail!("syslog.tls_ca {} holds no certificate", path.display());
            }
            for cert in certs {
                roots
                    .add(cert)
                    .with_context(|| format!("cannot use {} as a CA", path.display()))?;
            }
        }
        None => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }

    // rustls deprecated ring's `default_provider` in favour of an aws-lc-rs
    // provider with post-quantum key exchange. Sentinel stays on ring: it is
    // already compiled for the ClickHouse and reqwest TLS stacks and builds
    // with a plain C compiler, while aws-lc-sys needs CMake. Selecting the
    // provider explicitly also keeps this working when another dependency
    // enables a second rustls provider feature.
    #[allow(deprecated)]
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .context("cannot build the TLS client configuration")?
        .with_root_certificates(roots);

    match (&config.tls_cert, &config.tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let certs = load_certs(cert_path).await?;
            let key = load_key(key_path).await?;
            Ok(builder
                .with_client_auth_cert(certs, key)
                .context("cannot use syslog.tls_cert/tls_key as a client certificate")?)
        }
        // `validate()` rejects one half of the pair; both absent means no
        // client certificate.
        _ => Ok(builder.with_no_client_auth()),
    }
}

async fn load_certs(path: &std::path::Path) -> Result<Vec<CertificateDer<'static>>> {
    let pem = tokio::fs::read(path)
        .await
        .with_context(|| format!("cannot read {}", path.display()))?;
    let mut reader = Cursor::new(pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("cannot parse the certificates in {}", path.display()))?;
    Ok(certs)
}

async fn load_key(path: &std::path::Path) -> Result<PrivateKeyDer<'static>> {
    let pem = tokio::fs::read(path)
        .await
        .with_context(|| format!("cannot read {}", path.display()))?;
    let mut reader = Cursor::new(pem);
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("cannot parse the private key in {}", path.display()))?
        .ok_or_else(|| anyhow!("{} holds no private key", path.display()))
}

/// Frame one message for the configured transport and write it.
async fn send_framed(
    config: &SyslogConfig,
    hostname: &str,
    connection: &mut Connection,
    out: &Outbound,
) -> Result<()> {
    let frame = frame(config, hostname, out);
    connection.write(&frame).await
}

/// `MSG-LEN SP MSG` for TCP/TLS (RFC 6587), the bare message for UDP.
fn frame(config: &SyslogConfig, hostname: &str, out: &Outbound) -> Vec<u8> {
    let pri = u16::from(config.facility.as_u8()) * 8 + u16::from(out.severity);
    let timestamp = out.timestamp.to_rfc3339_opts(SecondsFormat::Micros, true);
    let message = format!(
        "<{pri}>1 {timestamp} {hostname} {APP_NAME} {PROC_ID} {} - {}",
        out.msgid, out.json
    );

    match config.protocol {
        SyslogProtocol::Udp => message.into_bytes(),
        SyslogProtocol::Tcp | SyslogProtocol::Tls => {
            let mut framed = format!("{} ", message.len()).into_bytes();
            framed.extend_from_slice(message.as_bytes());
            framed
        }
    }
}

/// RFC 5424 severity for a Suricata rule severity (PLAN.md §6.8):
/// `critical → 2`, `high → 3`, `medium → 4`, `low → 6`.
#[must_use]
pub fn severity_number(severity: u8) -> u8 {
    match severity {
        1 => 2,
        2 => 3,
        3 => 4,
        _ => 6,
    }
}

/// Human label for the severity, written into the JSON.
fn severity_label(severity: u8) -> &'static str {
    match severity {
        1 => "critical",
        2 => "high",
        3 => "medium",
        _ => "low",
    }
}

fn facility_name(facility: SyslogFacility) -> &'static str {
    match facility {
        SyslogFacility::Kern => "kern",
        SyslogFacility::User => "user",
        SyslogFacility::Mail => "mail",
        SyslogFacility::Daemon => "daemon",
        SyslogFacility::Auth => "auth",
        SyslogFacility::Syslog => "syslog",
        SyslogFacility::Lpr => "lpr",
        SyslogFacility::News => "news",
        SyslogFacility::Uucp => "uucp",
        SyslogFacility::Cron => "cron",
        SyslogFacility::AuthPriv => "authpriv",
        SyslogFacility::Ftp => "ftp",
        SyslogFacility::Local0 => "local0",
        SyslogFacility::Local1 => "local1",
        SyslogFacility::Local2 => "local2",
        SyslogFacility::Local3 => "local3",
        SyslogFacility::Local4 => "local4",
        SyslogFacility::Local5 => "local5",
        SyslogFacility::Local6 => "local6",
        SyslogFacility::Local7 => "local7",
    }
}

/// JSON `MSG` of an alert.
#[derive(Serialize)]
struct AlertMessage<'a> {
    /// Discriminator for collectors that mix Sentinel with other senders.
    kind: &'static str,
    /// `alert_id`, as a decimal string to survive JSON consumers that use
    /// doubles.
    alert_id: String,
    /// Event time, RFC 3339 with microseconds.
    ts: String,
    /// RFC 5424 severity number (same value as the PRI's low bits).
    severity: u8,
    /// `critical`, `high`, `medium` or `low`.
    severity_label: &'static str,
    /// Raw Suricata rule severity (1..4).
    suricata_severity: u8,
    /// Sensor that recorded the alert.
    sensor_id: &'a str,
    /// Signature text.
    signature: &'a str,
    /// Suricata signature id.
    signature_id: u32,
    /// Source address, IPv4 rendered without the `::ffff:` prefix.
    src_ip: String,
    /// Source port.
    src_port: u16,
    /// Destination address.
    dest_ip: String,
    /// Destination port.
    dest_port: u16,
    /// Transport protocol.
    proto: &'a str,
    /// Application protocol.
    app_proto: &'a str,
    /// Sentinel event type.
    event_type: &'a str,
    /// Suricata action.
    action: &'a str,
    /// Source asset name; empty unless an asset matched.
    src_asset: &'a str,
    /// Destination asset name.
    dst_asset: &'a str,
    /// Asset group of the matched asset.
    asset_group: &'a str,
    /// Criticality of the matched asset.
    criticality: &'a str,
    /// Rule source that produced the signature.
    rule_source: &'a str,
    /// Detail page in the WebUI, from `syslog.alert_url_template`.
    detail_url: String,
}

/// JSON `MSG` of a rule-update failure.
#[derive(Serialize)]
struct RuleFailureMessage<'a> {
    /// `rule_failure`.
    kind: &'static str,
    /// When the failure was recorded.
    ts: String,
    /// RFC 5424 severity number; failures use `err` (3).
    severity: u8,
    /// `error`.
    severity_label: &'static str,
    /// Sensor the rule scheduler runs on.
    sensor_id: &'a str,
    /// Human summary.
    message: &'static str,
    /// Source that failed, or `pipeline`.
    rule_source: &'a str,
    /// Consecutive failed updates.
    consecutive_failures: u32,
    /// Last error text.
    last_error: &'a str,
    /// Next retry, RFC 3339, `null` when none is scheduled.
    next_retry: Option<String>,
}

/// JSON `MSG` of the test message.
#[derive(Serialize)]
struct TestMessage<'a> {
    /// `test`.
    kind: &'static str,
    /// When the message was generated.
    ts: String,
    /// RFC 5424 severity number; `info` (6).
    severity: u8,
    /// `info`.
    severity_label: &'static str,
    /// Sensor the test was triggered on.
    sensor_id: &'a str,
    /// Free-form text.
    message: &'static str,
}

fn alert_outbound(config: &SyslogConfig, sensor_id: &str, alert: &AlertRow) -> Outbound {
    let severity = severity_number(alert.severity);
    let payload = AlertMessage {
        kind: "alert",
        alert_id: alert.alert_id.to_string(),
        ts: alert.ts.to_rfc3339_opts(SecondsFormat::Micros, true),
        severity,
        severity_label: severity_label(alert.severity),
        suricata_severity: alert.severity,
        sensor_id,
        signature: &alert.signature,
        signature_id: alert.signature_id,
        src_ip: ip_string(alert.src_ip),
        src_port: alert.src_port,
        dest_ip: ip_string(alert.dest_ip),
        dest_port: alert.dest_port,
        proto: &alert.proto,
        app_proto: &alert.app_proto,
        event_type: &alert.event_type,
        action: &alert.action,
        src_asset: &alert.src_asset,
        dst_asset: &alert.dst_asset,
        asset_group: &alert.asset_group,
        criticality: &alert.criticality,
        rule_source: &alert.rule_source,
        detail_url: config
            .alert_url_template
            .replace("{alert_id}", &alert.alert_id.to_string()),
    };
    Outbound {
        msgid: "alert",
        severity,
        timestamp: alert.ts,
        json: serde_json::to_string(&payload).unwrap_or_else(|_| "{\"kind\":\"alert\"}".to_owned()),
    }
}

fn rule_outbound(sensor_id: &str, alert: &RuleAlert) -> Outbound {
    let timestamp = Utc::now();
    let payload = RuleFailureMessage {
        kind: "rule_failure",
        ts: timestamp.to_rfc3339_opts(SecondsFormat::Micros, true),
        severity: 3,
        severity_label: "error",
        sensor_id,
        message: "rule update failed",
        rule_source: &alert.source,
        consecutive_failures: alert.consecutive_failures,
        last_error: &alert.last_error,
        next_retry: alert
            .next_retry
            .map(|next| next.to_rfc3339_opts(SecondsFormat::Micros, true)),
    };
    Outbound {
        msgid: "rule",
        severity: 3,
        timestamp,
        json: serde_json::to_string(&payload)
            .unwrap_or_else(|_| "{\"kind\":\"rule_failure\"}".to_owned()),
    }
}

fn test_outbound(sensor_id: &str) -> Outbound {
    let timestamp = Utc::now();
    let payload = TestMessage {
        kind: "test",
        ts: timestamp.to_rfc3339_opts(SecondsFormat::Micros, true),
        severity: 6,
        severity_label: "info",
        sensor_id,
        message: "sentinel syslog test",
    };
    Outbound {
        msgid: "test",
        severity: 6,
        timestamp,
        json: serde_json::to_string(&payload).unwrap_or_else(|_| "{\"kind\":\"test\"}".to_owned()),
    }
}

/// IPv4 is stored IPv4-mapped; print it the way an operator typed it.
fn ip_string(bytes: [u8; 16]) -> String {
    let address = Ipv6Addr::from(bytes);
    address
        .to_ipv4_mapped()
        .map_or_else(|| address.to_string(), |ipv4| ipv4.to_string())
}

/// RFC 5424 header fields must be printable US-ASCII without spaces; replace
/// everything else and cap the length at 255 bytes.
fn header_token(value: &str) -> String {
    let mut token: String = value
        .chars()
        .map(|ch| {
            if ch.is_ascii_graphic() && ch != ' ' {
                ch
            } else {
                '_'
            }
        })
        .take(255)
        .collect();
    if token.is_empty() {
        token.push('-');
    }
    token
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn alert_row(severity: u8) -> AlertRow {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let line = text.lines().find(|line| line.starts_with('{')).unwrap();
        let event = sentinel_eve::Event::parse_line(line).unwrap();
        let crate::ingest::TableRow::Alert(row) = crate::ingest::map_event(
            &event,
            "sensor-test",
            sentinel_eve::EventType::Other,
            chrono::Duration::zero(),
        )
        .unwrap() else {
            panic!("fixture must be an alert");
        };
        let mut row = *row;
        row.severity = severity;
        row
    }

    fn config(protocol: SyslogProtocol) -> SyslogConfig {
        SyslogConfig {
            protocol,
            ..SyslogConfig::default()
        }
    }

    #[test]
    fn severity_follows_the_plan_table() {
        assert_eq!(severity_number(1), 2);
        assert_eq!(severity_number(2), 3);
        assert_eq!(severity_number(3), 4);
        assert_eq!(severity_number(4), 6);
        assert_eq!(severity_number(0), 6);
    }

    #[test]
    fn pri_is_facility_times_eight_plus_severity() {
        let cfg = config(SyslogProtocol::Tcp);
        for (severity, pri) in [(1u8, 130u16), (2, 131), (3, 132), (4, 134)] {
            let out = alert_outbound(&cfg, "sensor-test", &alert_row(severity));
            let framed = frame(&cfg, "sensor-test", &out);
            let text = std::str::from_utf8(&framed).unwrap();
            let (len, message) = text.split_once(' ').unwrap();
            assert_eq!(len.parse::<usize>().unwrap(), message.len());
            assert!(
                message.starts_with(&format!("<{pri}>1 ")),
                "severity {severity} must use PRI {pri}: {message}"
            );
        }
    }

    #[test]
    fn udp_is_not_octet_counted() {
        let cfg = config(SyslogProtocol::Udp);
        let out = alert_outbound(&cfg, "sensor-test", &alert_row(1));
        let framed = frame(&cfg, "sensor-test", &out);
        assert!(framed.starts_with(b"<130>1 "));
    }

    #[test]
    fn alert_json_has_every_plan_field() {
        let cfg = config(SyslogProtocol::Tcp);
        let out = alert_outbound(&cfg, "sensor-test", &alert_row(1));
        let value: serde_json::Value = serde_json::from_str(&out.json).unwrap();
        assert_eq!(value["kind"], "alert");
        assert_eq!(value["severity"].as_u64(), Some(2));
        assert_eq!(value["severity_label"], "critical");
        assert!(value["alert_id"].is_string());
        assert_eq!(
            value["signature"],
            "ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt"
        );
        assert_eq!(value["src_ip"], "192.0.2.10");
        assert_eq!(value["src_port"].as_u64(), Some(54321));
        assert_eq!(value["dest_ip"], "198.51.100.20");
        assert_eq!(value["dest_port"].as_u64(), Some(80));
        assert_eq!(value["proto"], "TCP");
        assert!(value["event_type"].is_string());
        assert!(value.get("src_asset").is_some());
        assert!(value.get("asset_group").is_some());
        assert!(value.get("rule_source").is_some());
        assert_eq!(
            value["detail_url"],
            format!(
                "http://localhost:8080/alerts/{}",
                value["alert_id"].as_str().unwrap()
            )
        );
    }

    #[test]
    fn the_alert_url_template_is_substituted() {
        let cfg = SyslogConfig {
            alert_url_template: "https://sentinel.example/alerts/{alert_id}".to_owned(),
            ..SyslogConfig::default()
        };
        let out = alert_outbound(&cfg, "sensor-test", &alert_row(1));
        let value: serde_json::Value = serde_json::from_str(&out.json).unwrap();
        assert!(
            value["detail_url"]
                .as_str()
                .unwrap()
                .starts_with("https://sentinel.example/alerts/")
        );
    }

    #[test]
    fn rule_failure_and_test_messages_carry_a_kind() {
        let out = rule_outbound(
            "sensor-test",
            &RuleAlert {
                source: "et/open".to_owned(),
                consecutive_failures: 3,
                last_error: "upstream unavailable".to_owned(),
                next_retry: None,
            },
        );
        assert_eq!(out.msgid, "rule");
        assert_eq!(out.severity, 3);
        let value: serde_json::Value = serde_json::from_str(&out.json).unwrap();
        assert_eq!(value["kind"], "rule_failure");
        assert_eq!(value["rule_source"], "et/open");
        assert_eq!(value["consecutive_failures"].as_u64(), Some(3));

        let value: serde_json::Value = serde_json::from_str(&test_outbound("s").json).unwrap();
        assert_eq!(value["kind"], "test");
    }

    #[test]
    fn header_tokens_are_printable_and_bounded() {
        assert_eq!(header_token("sensor-local"), "sensor-local");
        assert_eq!(header_token("a b"), "a_b");
        assert_eq!(header_token(""), "-");
        assert_eq!(header_token(&"x".repeat(300)).len(), 255);
    }

    #[tokio::test]
    async fn a_full_queue_counts_a_drop_without_blocking() {
        let config = crate::config::Config::default();
        let telemetry = Arc::new(Telemetry::new(16));
        let (queue, _receiver) = mpsc::channel(1);
        let sender = SyslogSender {
            queue,
            telemetry: Arc::clone(&telemetry),
            config: Arc::new(config.syslog.clone()),
            sensor_id: Arc::from("sensor-test"),
            hostname: Arc::from("sensor-test"),
        };

        assert!(sender.try_forward(&alert_row(1)), "the queue has room");
        assert!(
            !sender.try_forward(&alert_row(2)),
            "the second alert must be dropped"
        );
        assert_eq!(telemetry.syslog_dropped_total(), 1);
        assert_eq!(telemetry.syslog_sent_total(), 0);
    }

    #[tokio::test]
    async fn a_dead_collector_yields_a_send_failure_not_a_panic() {
        let telemetry = Arc::new(Telemetry::new(16));
        let mut config = Config::default();
        config.syslog.protocol = SyslogProtocol::Tcp;
        // Port 1 has no listener: connect fails fast.
        config.syslog.host = "127.0.0.1".to_owned();
        config.syslog.port = 1;
        config.syslog.retry_attempts = 1;
        config.syslog.timeout_ms = 200;
        let (queue, mut receiver) = mpsc::channel(4);
        let sender = SyslogSender {
            queue,
            telemetry: Arc::clone(&telemetry),
            config: Arc::new(config.syslog.clone()),
            sensor_id: Arc::from("sensor-test"),
            hostname: Arc::from("sensor-test"),
        };
        sender.try_forward(&alert_row(1));
        drop(sender);

        let mut runner = Runner {
            config: Arc::new(config.syslog.clone()),
            sensor_id: Arc::from("sensor-test"),
            hostname: Arc::from("sensor-test"),
            telemetry: Arc::clone(&telemetry),
            connection: None,
            startup_test: false,
        };
        let message = receiver.recv().await.expect("queued message");
        runner.deliver(message).await;
        drop(receiver);
        assert_eq!(telemetry.syslog_send_failures_total(), 1);
        assert_eq!(telemetry.syslog_sent_total(), 0);
    }
}
