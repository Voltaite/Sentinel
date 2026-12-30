//! Resident EVE consumer.
//!
//! Suricata's `unix_stream` EVE output is a **client**: Suricata connects to a
//! UNIX stream socket that already has a listener and retries until one
//! appears (verified against Suricata 8.0.8: it logs `logopenfile: Error
//! connecting to socket ... (will keep trying)` when the listener is missing).
//! Sentinel therefore binds `suricata.eve_socket` and accepts Suricata's
//! connection, then reads one JSON line per event.
//!
//! The listener is recreated when Suricata disconnects (restart, socket
//! error), so a Suricata restart is transparent. A stale socket file left by a
//! killed Sentinel is detected by trying to connect: a refused connection
//! means nobody listens and the file is removed before binding; a successful
//! connection means another consumer is alive and startup retries instead of
//! stealing the path.
//!
//! Every line is bounded by `ingest.eve_max_line_bytes`: the reader drains an
//! oversized line without buffering it, so a malformed record can neither
//! exhaust memory nor shift the stream into an unrecoverable state. Oversized
//! lines are counted and skipped.
//!
//! Mapped rows go to the bounded channel owned by
//! [`crate::store::clickhouse_writer`]. Alerts apply backpressure (they must
//! not be dropped by this stage); other event kinds are dropped when the queue
//! is full, which is the documented behaviour for flow-heavy traffic.
//!
//! Alert events pass through [`crate::enrich::Enricher`]: `event_type` comes
//! from the current `event_type_map`, and the alert gets its asset, GeoIP and
//! rule metadata values. `stats` records are handled before that point (their
//! counters feed `/sensor`), and every other kind returns an empty enrichment,
//! so only alerts pay for the lookups. Enrichment never drops an event; a
//! missing source only leaves its columns empty. GeoIP lookups without a
//! database, or with an undecodable record, are counted and the totals are
//! logged when the consumer stops; a failed asset or rule load is logged and
//! retried. A background refresh loop re-reads the SQLite tables and the GeoIP
//! directory, so an operator's edit reaches a running sensor without a restart.
//!
//! Alerts whose source is a local interface address are filtered by the
//! built-in, non-configurable [`crate::self_alerts`] predicate before enrichment,
//! mapping, alert-metric accounting, or queueing. An explicit
//! `direction = to_server` from a local source is kept (host-initiated outbound
//! traffic), while local-source `to_client` and direction-less events
//! (including anomalies) are dropped. External sources, including inbound
//! attacks against the local host, pass through unchanged. Parsed-event
//! counters (`events_total`/`eve_events`) still include filtered events; only
//! alert metrics (`alerts_total`/`anomaly_alerts_total`) exclude them.
//!
//! `anomaly` events are mapped to `protocol_anomaly` alerts through
//! [`crate::anomaly::alert_row`] after passing [`crate::anomaly::AnomalyGate`]
//! (`[anomaly]` switches, ignore list, dedupe window and per-minute cap). The
//! gate lives outside the accept loop, so its state survives Suricata
//! reconnects. Admitted anomaly alerts are enriched with
//! [`Enricher::enrich_pair`] and queued with `try_send`: a full queue drops
//! them and counts `anomaly_pressure_dropped_total` instead of blocking rule
//! alerts.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use sentinel_eve::Event;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, sleep};
use tracing::{debug, info, warn};

use crate::anomaly::{AnomalyDecision, AnomalyGate};
use crate::config::Config;
use crate::enrich::{self, Enricher, GeoIpStore};
use crate::ingest::{self, TableRow};
use crate::self_alerts::{SelfAlertFilter, raw_direction};
use crate::telemetry::{CaptureCounters, Telemetry};

/// Delay between attempts to bind or rebind the EVE socket.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// How many parse errors are logged at `warn`; the rest go to `debug`.
const REPORTED_PARSE_ERRORS: u64 = 20;

/// Consume EVE JSON until `shutdown` flips or the sender is dropped.
///
/// Returns when the shutdown flag is set; the caller then drops the channel
/// sender so the writer can drain and flush.
pub async fn run(
    config: Arc<Config>,
    sender: mpsc::Sender<TableRow>,
    telemetry: Arc<Telemetry>,
    geoip: Arc<GeoIpStore>,
    mut shutdown: watch::Receiver<bool>,
) {
    let enricher = Enricher::load_with_geoip(&config, geoip).await;
    let refresher = tokio::spawn(enrich::refresh_loop(
        Arc::clone(&enricher),
        shutdown.clone(),
    ));
    let max_line = usize::try_from(config.ingest.eve_max_line_bytes).unwrap_or(usize::MAX);
    let socket = &config.suricata.eve_socket;
    let mut reported_errors = 0u64;
    let mut events_since_stats = 0u64;
    // Kept outside the accept loop so dedupe/rate state survives Suricata
    // reconnects.
    let mut anomaly_gate = AnomalyGate::from_config(&config.anomaly);
    // Built-in, non-configurable filter for alerts caused by local interfaces.
    let self_alerts = SelfAlertFilter::from_config(&config);
    // Only a process that actually bound the socket may unlink it on exit.
    // Without this, a second Sentinel that failed to bind could delete the
    // live instance's socket when it stops.
    let mut bound_here = false;

    loop {
        if *shutdown.borrow() {
            break;
        }

        let listener = match bind_eve_socket(&config).await {
            Ok(listener) => listener,
            Err(err) => {
                warn!(
                    target: "sentinel::consumer",
                    "cannot listen on {}: {err}; retrying in {}s",
                    socket.display(),
                    RECONNECT_DELAY.as_secs()
                );
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    () = sleep(RECONNECT_DELAY) => {}
                }
                continue;
            }
        };

        info!(
            target: "sentinel::consumer",
            "listening for Suricata EVE on {}",
            socket.display()
        );
        bound_here = true;

        // Accept one Suricata connection at a time; unix_stream is a
        // single-client transport.
        let stream = tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            result = listener.accept() => result,
        };
        let stream = match stream {
            Ok((stream, _)) => stream,
            Err(err) => {
                warn!(
                    target: "sentinel::consumer",
                    "accept on {} failed: {err}; retrying",
                    socket.display()
                );
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    () = sleep(RECONNECT_DELAY) => {}
                }
                continue;
            }
        };

        // SO_PEERCRED gives the connecting process's uid; when
        // `ingest.accept_uids` is non-empty, anything else is disconnected
        // before a single byte is read. The kernel reports the uid, so the
        // peer cannot spoof it.
        match peer_uid(&stream) {
            Ok(Some(uid)) if !uid_allowed(&config.ingest.accept_uids, uid) => {
                telemetry.record_rejected_peer();
                warn!(
                    target: "sentinel::consumer",
                    "rejected EVE peer on {}: uid {uid} is not in ingest.accept_uids; rejected_peers={}",
                    socket.display(),
                    telemetry.rejected_peers_total()
                );
                continue;
            }
            Ok(_) => {}
            Err(err) => warn!(
                target: "sentinel::consumer",
                "cannot read the peer uid on {}: {err}; accepting the connection",
                socket.display()
            ),
        }

        telemetry.set_eve_connected(true);
        info!(
            target: "sentinel::consumer",
            "Suricata connected to the EVE socket {}",
            socket.display()
        );

        let mut reader = BufReader::new(stream);
        loop {
            let line = tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                line = read_limited_line(&mut reader, max_line) => line,
            };

            match line {
                Ok(Line::Eof) => {
                    info!(
                        target: "sentinel::consumer",
                        "EVE connection on {} closed; waiting for Suricata to reconnect",
                        socket.display()
                    );
                    break;
                }
                Ok(Line::TooLong) => {
                    telemetry.record_truncated_line();
                    if telemetry.truncated_total() <= REPORTED_PARSE_ERRORS {
                        warn!(
                            target: "sentinel::consumer",
                            "dropped an EVE line longer than {} bytes",
                            config.ingest.eve_max_line_bytes
                        );
                    }
                }
                Err(err) => {
                    warn!(
                        target: "sentinel::consumer",
                        "read from {} failed: {err}; waiting for Suricata to reconnect",
                        socket.display()
                    );
                    break;
                }
                Ok(Line::Data(bytes)) => {
                    let line = String::from_utf8_lossy(&bytes);
                    let line = line.trim_end_matches(['\n', '\r']);
                    let event = match Event::parse_line(line) {
                        Ok(event) => event,
                        Err(err) => {
                            telemetry.record_parse_error();
                            reported_errors += 1;
                            if reported_errors <= REPORTED_PARSE_ERRORS {
                                warn!(target: "sentinel::consumer", "{err}");
                            } else {
                                debug!(target: "sentinel::consumer", "{err}");
                            }
                            continue;
                        }
                    };

                    // Parsed events count before the self-alert filter:
                    // events_total/eve_events still include filtered events,
                    // while alerts_total/anomaly_alerts_total exclude them.
                    telemetry.record_event();
                    events_since_stats += 1;

                    if let Event::Stats(stats) = &event {
                        let mut row =
                            ingest::map_stats(stats, &config.sensor.id, chrono::Duration::zero());
                        row.eve_events = events_since_stats;
                        events_since_stats = 0;
                        let eve_lag_ms = lag_millis(&event);
                        row.eve_lag_ms = eve_lag_ms;
                        row.insert_queue_depth = queue_depth(&sender);
                        telemetry.record_stats_event();
                        telemetry
                            .record_capture(CaptureCounters {
                                observed_at: chrono::Utc::now(),
                                uptime_seconds: stats.uptime.unwrap_or(0),
                                kernel_packets: row.capture_kernel_packets,
                                kernel_drops: row.capture_kernel_drops,
                                kernel_ifdrops: row.capture_kernel_ifdrops,
                                decode_errors: row.decode_errors,
                                capture_errors: row.stream_errors,
                                eve_events: row.eve_events,
                                eve_lag_ms,
                                insert_queue_depth: row.insert_queue_depth,
                                clickhouse_parts: row.clickhouse_parts,
                            })
                            .await;
                        submit(&sender, TableRow::Stats(Box::new(row)), &telemetry).await;
                        continue;
                    }

                    if let Event::Anomaly(anomaly) = &event {
                        // Parse an explicit direction from the raw anomaly line
                        // (missing -> None), matching the AlertRow predicate. A
                        // local source without `to_server` is dropped before
                        // the gate, without consuming gate quota or incrementing
                        // alert metrics (`events_total` still counts the parsed
                        // event).
                        if self_alerts.is_local_source(anomaly.common.src_ip)
                            && self_alerts.is_self_generated(
                                anomaly.common.src_ip,
                                raw_direction(event.raw()).as_deref(),
                            )
                        {
                            continue;
                        }
                        match anomaly_gate.check(&config.sensor.id, anomaly, Instant::now()) {
                            AnomalyDecision::Admit => {
                                let enrichment = enricher
                                    .enrich_pair(anomaly.common.src_ip, anomaly.common.dest_ip);
                                if let Some(row) = ingest::map_event_with(
                                    &event,
                                    &config.sensor.id,
                                    sentinel_eve::EventType::Other,
                                    chrono::Duration::zero(),
                                    Some(&enrichment),
                                ) {
                                    submit_anomaly(&sender, row, &telemetry);
                                }
                            }
                            AnomalyDecision::Disabled | AnomalyDecision::Filtered => {
                                telemetry.record_anomaly_filtered();
                            }
                            AnomalyDecision::Deduped => telemetry.record_anomaly_deduped(),
                            AnomalyDecision::RateLimited => {
                                telemetry.record_anomaly_rate_limited();
                            }
                        }
                        continue;
                    }

                    // Built-in self-alert filtering happens before enrichment,
                    // mapping, alert-metric accounting, queueing, and forwarding.
                    // Only an explicit `to_server` direction from a local source
                    // is kept; external sources and inbound attacks are untouched.
                    // Parsed-event counters (events_total/eve_events) still
                    // include filtered events.
                    if let Event::Alert(alert) = &event
                        && self_alerts
                            .is_self_generated(alert.common.src_ip, alert.direction.as_deref())
                    {
                        continue;
                    }

                    let event_type = enricher.event_type(&event);
                    let enrichment = enricher.enrich(&event);
                    let Some(row) = ingest::map_event_with(
                        &event,
                        &config.sensor.id,
                        event_type,
                        chrono::Duration::zero(),
                        Some(&enrichment),
                    ) else {
                        continue;
                    };
                    match &row {
                        TableRow::Alert(_) => telemetry.record_alert(),
                        TableRow::Flow(_) => telemetry.record_flow(),
                        _ => {}
                    }
                    submit(&sender, row, &telemetry).await;
                }
            }
        }

        telemetry.set_eve_connected(false);
    }

    telemetry.set_eve_connected(false);
    if bound_here {
        remove_socket(socket);
    } else {
        debug!(
            target: "sentinel::consumer",
            "never bound {}; leaving the socket in place",
            socket.display()
        );
    }

    refresher.abort();
    let stats = enricher.stats();
    info!(
        target: "sentinel::consumer",
        "enrichment: {} alerts, {} GeoIP lookups degraded (no database), {} GeoIP lookups failed",
        stats.alerts,
        stats.geoip_degraded,
        stats.geoip_errors
    );
    debug!(target: "sentinel::consumer", "consumer stopped");
}

/// Bind the EVE listening socket, removing a stale socket file first.
///
/// After a successful bind the socket gets mode `0660` and the configured
/// group (`suricata.socket_group`), so Suricata can connect as a group member.
/// Both steps are best effort: a missing group or a chown the process is not
/// allowed to perform logs a warning and leaves the socket usable for the
/// owner.
async fn bind_eve_socket(config: &Config) -> std::io::Result<UnixListener> {
    let socket = &config.suricata.eve_socket;
    if let Some(parent) = socket.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    if socket.exists() {
        match UnixStream::connect(socket).await {
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    "another process is already listening on the EVE socket",
                ));
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                // Stale socket left by a killed consumer.
                std::fs::remove_file(socket)?;
            }
            Err(err) => return Err(err),
        }
    }

    let listener = UnixListener::bind(socket)?;
    secure_socket(socket, &config.suricata.socket_group);
    Ok(listener)
}

/// Set the EVE socket's mode and group, logging (not hiding) failures.
fn secure_socket(socket: &Path, group: &str) {
    if let Err(err) = std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660)) {
        warn!(
            target: "sentinel::consumer",
            "cannot set mode 0660 on {}: {err}",
            socket.display()
        );
    }
    set_socket_group(socket, group);
}

/// Chown the socket to `group`. A group that does not exist is a warning, not
/// an error: dev hosts without `sentinel-capture` keep the default ownership.
fn set_socket_group(socket: &Path, group: &str) {
    match nix::unistd::Group::from_name(group) {
        Ok(Some(entry)) => {
            if let Err(err) = nix::unistd::chown(socket, None, Some(entry.gid)) {
                warn!(
                    target: "sentinel::consumer",
                    "cannot chown {} to group {group}: {err}",
                    socket.display()
                );
            }
        }
        Ok(None) => warn!(
            target: "sentinel::consumer",
            "group {group} does not exist; leaving the owner of {} unchanged \
             (create it with `groupadd --system {group}`)",
            socket.display()
        ),
        Err(err) => warn!(
            target: "sentinel::consumer",
            "cannot look up group {group}: {err}; leaving the owner of {} unchanged",
            socket.display()
        ),
    }
}

/// Whether `uid` may connect: an empty allow-list means any local user.
fn uid_allowed(allowed: &[u32], uid: u32) -> bool {
    allowed.is_empty() || allowed.contains(&uid)
}

/// Uid of the process on the other end of `stream`, from `SO_PEERCRED`.
///
/// Returns `None` on platforms without `SO_PEERCRED`; the caller then accepts
/// the connection, matching the pre-check behaviour.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(stream: &UnixStream) -> std::io::Result<Option<u32>> {
    let credentials =
        nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)
            .map_err(std::io::Error::from)?;
    Ok(Some(credentials.uid()))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn peer_uid(_stream: &UnixStream) -> std::io::Result<Option<u32>> {
    Ok(None)
}

fn remove_socket(socket: &Path) {
    if let Err(err) = std::fs::remove_file(socket)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        debug!(
            target: "sentinel::consumer",
            "cannot remove {} on shutdown: {err}",
            socket.display()
        );
    }
}

/// One line from the socket.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// A complete line, newline stripped.
    Data(Vec<u8>),
    /// A line longer than the cap; it was drained and is not returned.
    TooLong,
    /// The peer closed the socket.
    Eof,
}

/// Read one newline-terminated line, holding at most `max` bytes.
///
/// The loop consumes the buffer as it goes, so an oversized line costs one
/// buffer pass and no growth. A final line without a trailing newline is
/// returned as-is; the next call then reports [`Line::Eof`].
async fn read_limited_line<R>(reader: &mut R, max: usize) -> std::io::Result<Line>
where
    R: AsyncBufRead + Unpin,
{
    let mut out: Vec<u8> = Vec::new();
    let mut overflow = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(if overflow {
                Line::TooLong
            } else if out.is_empty() {
                Line::Eof
            } else {
                Line::Data(out)
            });
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let (chunk, consumed) = match newline {
            Some(position) => (&available[..position], position + 1),
            None => (available, available.len()),
        };

        if !overflow {
            if out.len().saturating_add(chunk.len()) > max {
                overflow = true;
                out = Vec::new();
            } else {
                out.extend_from_slice(chunk);
            }
        }

        reader.consume(consumed);
        if newline.is_some() {
            return Ok(if overflow {
                Line::TooLong
            } else {
                Line::Data(out)
            });
        }
    }
}

/// Queue the row: alerts wait for space, everything else is dropped when the
/// queue is full (documented as acceptable for flow-heavy traffic).
async fn submit(sender: &mpsc::Sender<TableRow>, row: TableRow, telemetry: &Telemetry) {
    if matches!(row, TableRow::Alert(_)) {
        if sender.send(row).await.is_err() {
            debug!(target: "sentinel::consumer", "writer stopped; dropping a late alert");
        }
        return;
    }

    match sender.try_send(row) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            telemetry.record_pressure_drop();
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            debug!(target: "sentinel::consumer", "writer stopped; dropping a late event");
        }
    }
}

/// Queue an admitted anomaly alert without blocking rule alerts.
///
/// Anomaly alerts are still `alerts` rows, so `alerts_total` and
/// `anomaly_alerts_total` count them before queueing (including pressure
/// drops); a full queue drops the row and records
/// `anomaly_pressure_dropped_total` instead of waiting for space.
fn submit_anomaly(sender: &mpsc::Sender<TableRow>, row: TableRow, telemetry: &Telemetry) {
    telemetry.record_alert();
    telemetry.record_anomaly_alert();
    match sender.try_send(row) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            telemetry.record_anomaly_pressure_drop();
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            debug!(
                target: "sentinel::consumer",
                "writer stopped; dropping a late anomaly alert"
            );
        }
    }
}

fn queue_depth(sender: &mpsc::Sender<TableRow>) -> u32 {
    let depth = sender.max_capacity().saturating_sub(sender.capacity());
    u32::try_from(depth.min(1 << 31)).unwrap_or(u32::MAX)
}

/// Milliseconds between the event's timestamp and now, saturated to `u32`.
fn lag_millis(event: &Event) -> u32 {
    let now = chrono::Utc::now();
    let lag = now.signed_duration_since(event.common().timestamp);
    u32::try_from(lag.num_milliseconds().max(0)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    async fn read_all(input: &[u8], max: usize) -> Vec<Line> {
        let mut reader = BufReader::new(input);
        let mut lines = Vec::new();
        loop {
            let line = read_limited_line(&mut reader, max).await.unwrap();
            let done = matches!(line, Line::Eof);
            lines.push(line);
            if done {
                return lines;
            }
        }
    }

    #[tokio::test]
    async fn lines_are_split_on_newlines() {
        let lines = read_all(b"one\ntwo\r\nthree", 1024).await;
        assert_eq!(
            lines,
            vec![
                Line::Data(b"one".to_vec()),
                Line::Data(b"two\r".to_vec()),
                Line::Data(b"three".to_vec()),
                Line::Eof,
            ]
        );
    }

    #[tokio::test]
    async fn lines_over_the_cap_are_drained_and_flagged() {
        let input = b"short\n0123456789\nnext\n";
        let lines = read_all(input, 5).await;
        assert_eq!(
            lines,
            vec![
                Line::Data(b"short".to_vec()),
                Line::TooLong,
                Line::Data(b"next".to_vec()),
                Line::Eof,
            ]
        );
    }

    #[tokio::test]
    async fn a_line_exactly_at_the_cap_is_kept() {
        let lines = read_all(b"12345\n", 5).await;
        assert_eq!(lines, vec![Line::Data(b"12345".to_vec()), Line::Eof]);
    }

    #[tokio::test]
    async fn empty_input_is_eof() {
        assert_eq!(read_all(b"", 10).await, vec![Line::Eof]);
    }

    fn flow_row() -> TableRow {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/flow.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let line = text.lines().find(|line| line.starts_with('{')).unwrap();
        let event = Event::parse_line(line).unwrap();
        crate::ingest::map_event(
            &event,
            "s",
            sentinel_eve::EventType::Other,
            chrono::Duration::zero(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn non_alert_events_are_dropped_when_the_queue_is_full() {
        let telemetry = Telemetry::new(1);
        let (sender, mut receiver) = mpsc::channel(1);

        submit(&sender, flow_row(), &telemetry).await;
        submit(&sender, flow_row(), &telemetry).await;
        assert_eq!(telemetry.snapshot().await.dropped_under_pressure, 1);

        // The first event still made it through.
        assert!(receiver.try_recv().is_ok());
    }

    fn anomaly_row() -> TableRow {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/eve/anomaly.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let line = text.lines().find(|line| line.starts_with('{')).unwrap();
        let event = Event::parse_line(line).unwrap();
        crate::ingest::map_event(
            &event,
            "s",
            sentinel_eve::EventType::Other,
            chrono::Duration::zero(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn anomaly_alerts_are_try_sent_and_pressure_dropped_without_blocking() {
        let telemetry = Telemetry::new(1);
        let (sender, mut receiver) = mpsc::channel(1);

        submit_anomaly(&sender, anomaly_row(), &telemetry);
        submit_anomaly(&sender, anomaly_row(), &telemetry);
        let snapshot = telemetry.snapshot().await;
        assert_eq!(snapshot.alerts_total, 2);
        assert_eq!(snapshot.anomaly_alerts_total, 2);
        assert_eq!(snapshot.anomaly_pressure_dropped_total, 1);
        assert_eq!(snapshot.dropped_under_pressure, 0);

        // The first anomaly row still made it through.
        let first = receiver.try_recv().expect("first anomaly alert queued");
        assert!(matches!(first, TableRow::Alert(row) if row.event_type == "protocol_anomaly"));
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn the_uid_allow_list_is_empty_by_default() {
        assert!(uid_allowed(&[], 0));
        assert!(uid_allowed(&[], 4242));
        assert!(uid_allowed(&[0, 1000], 1000));
        assert!(!uid_allowed(&[0, 1000], 4242));
    }

    #[tokio::test]
    async fn peer_credentials_report_the_connecting_uid() {
        let dir = std::env::temp_dir().join(format!("sentinel-peer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("eve.sock");

        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        // The test connects to its own listener, so SO_PEERCRED must name this
        // process. `None` means the platform has no SO_PEERCRED.
        let uid = peer_uid(&server).unwrap();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(uid, Some(nix::unistd::Uid::current().as_raw()));
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        assert_eq!(uid, None);

        drop(client);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_bound_socket_gets_mode_0660() {
        let dir = std::env::temp_dir().join(format!("sentinel-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut config = Config::default();
        config.suricata.eve_socket = dir.join("eve.sock");

        let _listener = bind_eve_socket(&config).await.unwrap();
        let mode = std::fs::metadata(&config.suricata.eve_socket)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o660);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
