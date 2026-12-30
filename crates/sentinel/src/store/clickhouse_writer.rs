//! Resident ClickHouse writer.
//!
//! [`Writer::run`] owns the receiving end of the bounded channel filled by
//! [`crate::consumer`]. It batches rows per table and flushes when either
//! `storage.clickhouse.flush_interval_ms` elapsed or `flush_max_rows` rows are
//! buffered, whichever comes first (PLAN.md §7.1).
//!
//! Failure handling:
//!
//! - A failed flush writes the batch to the spool directory
//!   ([`crate::spool`]) instead of dropping it, marks ClickHouse unhealthy and
//!   keeps consuming.
//! - Failed flushes are retried with exponential backoff (1s → 30s). Once
//!   ClickHouse answers again the spool files are replayed, coalescing several
//!   files into one insert batch so a one-hour outage does not turn into
//!   thousands of round trips. Live rows win over replay: replay pauses as
//!   soon as the live queue is non-empty.
//! - The spool is bounded by `storage.clickhouse.spool_max_bytes` /
//!   `spool_max_files` (2 GiB / 20 000 files by default). When it is full,
//!   non-alert rows (`flows`, `dns`, `http`, `tls`, `sensor_stats`) are
//!   dropped first and counted in telemetry; alerts are never dropped. If even
//!   the alerts cannot be spooled the writer stops reading from the channel,
//!   which backpressures the consumer (and through it Suricata) instead of
//!   losing alerts.
//! - A failed spool write puts the rows back into the in-memory buffer and
//!   schedules a retry; the buffer is bounded and drops non-alerts first when
//!   it overflows.
//!
//! Built-in self-alert filtering:
//!
//! - Every alert batch is passed through [`crate::self_alerts`] after in-memory
//!   de-duplication: alerts whose source is a local host address and whose raw
//!   EVE `direction` is not `to_server` are dropped before ClickHouse insert,
//!   PCAP extraction, syslog forwarding, and spooling. This covers alerts
//!   entering through the consumer, behavior findings, and spool replay (both
//!   mapped v2 entries and re-parsed v1 entries).
//!
//! Alert de-duplication:
//!
//! - A batch that has never been attempted is inserted as `AlertsLive`; it is
//!   de-duplicated by `alert_id` in memory (the same EVE event cannot be
//!   committed twice by one process without a retry).
//! - Any batch that has been attempted is retried through `AlertsReplay`: the
//!   first request may have committed on the server even though the client saw
//!   a timeout or a broken connection. Replay queries existing `alert_id`s
//!   inside a `ts` window around the batch, which uses the `(sensor_id, ts)`
//!   primary key instead of scanning the table. This covers both spool files
//!   and an in-memory batch whose spool write also failed.
//! - Other tables are at-least-once on replay; their queries tolerate a
//!   duplicate row.
//!
//! Syslog forwarding:
//!
//! - Alerts inserted on the live path are handed to an optional
//!   [`crate::syslog::AlertForwarder`] after the insert succeeded. A replay
//!   (`AlertsReplay`) never forwards: those alerts are either spooled history
//!   replayed after a ClickHouse outage or a retry of a batch that may already
//!   be committed. See the [`crate::syslog`] module for the trade-off.

use std::collections::HashSet;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, MissedTickBehavior, interval};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::ingest::{AlertRow, DnsRow, FlowRow, HttpRow, StatsRow, TableRow, TlsRow};
use crate::self_alerts::SelfAlertFilter;
use crate::spool::{self, Spool, SpoolError, SpoolLimits, SpoolStats};
use crate::store::ClickHouseStore;
use crate::syslog::AlertForwarder;
use crate::telemetry::Telemetry;

/// Per-batch memory cap: twice the flush batch size, but at least 1024 rows.
const MIN_MEMORY_CAP: usize = 1024;
/// How much a failed ClickHouse operation waits before the next attempt.
const BACKOFF_INITIAL: StdDuration = StdDuration::from_secs(1);
/// Upper bound for the ClickHouse retry backoff.
const BACKOFF_MAX: StdDuration = StdDuration::from_secs(30);
/// How much a failed spool write waits before the next attempt.
const SPOOL_RETRY_INITIAL: StdDuration = StdDuration::from_millis(500);
/// Upper bound for the spool write retry backoff.
const SPOOL_RETRY_MAX: StdDuration = StdDuration::from_secs(5);
/// Extra slack around the batch when looking for already-stored alerts.
const REPLAY_ALERT_WINDOW: ChronoDuration = ChronoDuration::seconds(60);
/// How long the shutdown path keeps retrying a failing spool write.
const SHUTDOWN_SPOOL_TIMEOUT: StdDuration = StdDuration::from_secs(15);

/// Spool bounds taken from `[storage.clickhouse]`.
fn spool_limits_from_config(config: &Config) -> SpoolLimits {
    SpoolLimits {
        max_bytes: config.storage.clickhouse.spool_max_bytes,
        max_files: usize::try_from(config.storage.clickhouse.spool_max_files)
            .unwrap_or(usize::MAX)
            .max(1),
    }
}

/// Timeout for one ClickHouse operation, from
/// `storage.clickhouse.operation_timeout_ms`.
fn operation_timeout_from_config(config: &Config) -> Duration {
    Duration::from_millis(config.storage.clickhouse.operation_timeout_ms.max(1))
}

/// One borrowed batch handed to a [`BatchSink`].
pub enum Batch<'a> {
    /// Alerts from the live pipeline; no duplicate query.
    AlertsLive(&'a [AlertRow]),
    /// Alerts rebuilt from the spool; duplicate-checked by `alert_id`.
    AlertsReplay {
        /// Sensor identifier used in the `(sensor_id, ts)` lookup.
        sensor_id: &'a str,
        /// Rows to insert.
        rows: &'a [AlertRow],
    },
    /// Flow rows.
    Flows(&'a [FlowRow]),
    /// DNS rows.
    Dns(&'a [DnsRow]),
    /// HTTP rows.
    Http(&'a [HttpRow]),
    /// TLS rows.
    Tls(&'a [TlsRow]),
    /// `sensor_stats` rows.
    Stats(&'a [StatsRow]),
}

impl Batch<'_> {
    fn is_empty(&self) -> bool {
        match self {
            Batch::AlertsLive(rows) | Batch::AlertsReplay { rows, .. } => rows.is_empty(),
            Batch::Flows(rows) => rows.is_empty(),
            Batch::Dns(rows) => rows.is_empty(),
            Batch::Http(rows) => rows.is_empty(),
            Batch::Tls(rows) => rows.is_empty(),
            Batch::Stats(rows) => rows.is_empty(),
        }
    }
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Destination for batches. The production implementation talks to
/// ClickHouse; tests inject a fake to drive the writer without a server.
pub trait BatchSink: Send + Sync {
    /// Round-trip a cheap query.
    fn ping(&self) -> BoxFuture<'_, Result<()>>;
    /// Insert one batch.
    fn insert<'a>(&'a self, batch: Batch<'a>) -> BoxFuture<'a, Result<()>>;
}

/// ClickHouse-backed sink.
pub struct ClickHouseSink {
    store: Arc<ClickHouseStore>,
    ready: AtomicBool,
}

impl ClickHouseSink {
    /// Build a sink. It starts not ready: inserts fail until
    /// [`ClickHouseSink::set_ready`] is called after a successful migration,
    /// which makes the writer spool instead of writing into a missing schema.
    #[must_use]
    pub fn new(store: Arc<ClickHouseStore>) -> Self {
        Self {
            store,
            ready: AtomicBool::new(false),
        }
    }

    /// Mark the schema as migrated (or not, when a later migration check
    /// fails).
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Relaxed);
    }

    /// Whether the schema is known to exist.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    fn client(&self) -> Result<clickhouse::Client> {
        if !self.is_ready() {
            bail!("ClickHouse schema is not ready yet");
        }
        Ok(self.store.client().clone())
    }
}

impl BatchSink for ClickHouseSink {
    fn ping(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.store.ping().await })
    }

    fn insert<'a>(&'a self, batch: Batch<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if batch.is_empty() {
                return Ok(());
            }
            let client = self.client()?;
            match batch {
                Batch::AlertsLive(rows) => insert(&client, "alerts", rows.iter()).await,
                Batch::AlertsReplay { sensor_id, rows } => {
                    insert_alerts_replay(&client, sensor_id, rows).await
                }
                Batch::Flows(rows) => insert(&client, "flows", rows.iter()).await,
                Batch::Dns(rows) => insert(&client, "dns", rows.iter()).await,
                Batch::Http(rows) => insert(&client, "http", rows.iter()).await,
                Batch::Tls(rows) => insert(&client, "tls", rows.iter()).await,
                Batch::Stats(rows) => insert(&client, "sensor_stats", rows.iter()).await,
            }
        })
    }
}

/// Buffered rows, one vector per table.
#[derive(Default)]
struct Buffers {
    /// Set before the first insert attempt; a retry of the same rows must go
    /// through the replay (duplicate-checking) path.
    attempted: bool,
    alerts: Vec<AlertRow>,
    flows: Vec<FlowRow>,
    dns: Vec<DnsRow>,
    http: Vec<HttpRow>,
    tls: Vec<TlsRow>,
    stats: Vec<StatsRow>,
}

impl Buffers {
    fn len(&self) -> usize {
        self.alerts.len()
            + self.flows.len()
            + self.dns.len()
            + self.http.len()
            + self.tls.len()
            + self.stats.len()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn push(&mut self, row: TableRow) {
        match row {
            TableRow::Alert(row) => self.alerts.push(*row),
            TableRow::Flow(row) => self.flows.push(*row),
            TableRow::Dns(row) => self.dns.push(*row),
            TableRow::Http(row) => self.http.push(*row),
            TableRow::Tls(row) => self.tls.push(*row),
            TableRow::Stats(row) => self.stats.push(*row),
        }
    }

    fn from_rows(rows: Vec<TableRow>) -> Self {
        let mut buffers = Self::default();
        for row in rows {
            buffers.push(row);
        }
        buffers
    }

    /// Reset the retry marker after a successful insert.
    fn mark_flushed(&mut self) {
        self.attempted = false;
    }

    fn restore(&mut self, rows: Vec<TableRow>) {
        for row in rows {
            self.push(row);
        }
    }

    /// Take every buffered row back out, for the spool.
    fn drain(&mut self) -> Vec<TableRow> {
        let mut rows = Vec::with_capacity(self.len());
        rows.extend(
            self.alerts
                .drain(..)
                .map(|row| TableRow::Alert(Box::new(row))),
        );
        rows.extend(
            self.flows
                .drain(..)
                .map(|row| TableRow::Flow(Box::new(row))),
        );
        rows.extend(self.dns.drain(..).map(|row| TableRow::Dns(Box::new(row))));
        rows.extend(self.http.drain(..).map(|row| TableRow::Http(Box::new(row))));
        rows.extend(self.tls.drain(..).map(|row| TableRow::Tls(Box::new(row))));
        rows.extend(
            self.stats
                .drain(..)
                .map(|row| TableRow::Stats(Box::new(row))),
        );
        rows
    }

    /// Drop non-alert rows, returning how many were discarded.
    fn drop_non_alerts(&mut self) -> u64 {
        let before =
            self.flows.len() + self.dns.len() + self.http.len() + self.tls.len() + self.stats.len();
        self.flows.clear();
        self.dns.clear();
        self.http.clear();
        self.tls.clear();
        self.stats.clear();
        before as u64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlushMode {
    Live,
    Replay,
}

/// What one spool attempt achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpoolOutcome {
    /// The batch is on disk.
    Written,
    /// Nothing left to spool.
    Empty,
    /// Alerts remain in memory because the spool is full.
    Full,
    /// The filesystem refused the write; rows are back in memory.
    Failed,
}

/// The resident writer over one [`BatchSink`].
pub struct Writer<S: BatchSink> {
    sink: Arc<S>,
    spool: Spool,
    sensor_id: String,
    flush_max_rows: usize,
    flush_interval: Duration,
    operation_timeout: Duration,
    memory_cap: usize,
    telemetry: Arc<Telemetry>,
    /// Optional alert-triggered capture queue, wired by `serve`.
    extract: Option<crate::pcap::ExtractQueue>,
    /// Optional syslog forwarding for newly inserted alerts, wired by `serve`.
    forward: Option<Arc<dyn AlertForwarder>>,
    /// Built-in non-configurable filter for local-source self alerts.
    self_alerts: SelfAlertFilter,
    // Runtime state, owned by the single writer task.
    healthy: bool,
    held: bool,
    backoff: StdDuration,
    backoff_max: StdDuration,
    retry_at: Option<Instant>,
    spool_backoff: StdDuration,
    spool_retry_at: Option<Instant>,
    /// Corrupt spool files quarantined by this writer (also logged).
    corrupt_files: Arc<AtomicU64>,
}

impl<S: BatchSink> Writer<S> {
    /// Build a writer from the configuration.
    #[must_use]
    pub fn new(config: &Config, sink: Arc<S>, telemetry: Arc<Telemetry>) -> Self {
        let flush_max_rows = usize::try_from(config.storage.clickhouse.flush_max_rows)
            .unwrap_or(usize::MAX)
            .max(1);
        Self {
            sink,
            spool: Spool::new(
                config.storage.clickhouse.spool_dir.clone(),
                spool_limits_from_config(config),
            ),
            sensor_id: config.sensor.id.clone(),
            flush_max_rows,
            flush_interval: Duration::from_millis(
                config.storage.clickhouse.flush_interval_ms.max(1),
            ),
            operation_timeout: operation_timeout_from_config(config),
            memory_cap: flush_max_rows.saturating_mul(2).max(MIN_MEMORY_CAP),
            telemetry,
            extract: None,
            forward: None,
            self_alerts: SelfAlertFilter::from_config(config),
            healthy: true,
            held: false,
            backoff: BACKOFF_INITIAL,
            backoff_max: BACKOFF_MAX,
            retry_at: None,
            spool_backoff: SPOOL_RETRY_INITIAL,
            spool_retry_at: None,
            corrupt_files: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Handle to the corrupt-file counter. Telemetry/API wiring lands in a
    /// later slice; tests use this to assert the count.
    #[doc(hidden)]
    #[must_use]
    pub fn corrupt_files_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.corrupt_files)
    }

    /// Give the writer the alert-triggered PCAP queue. The hook is optional:
    /// without it (tests, `pcap.enabled = false`) alert inserts behave exactly
    /// as before.
    #[must_use]
    pub fn with_extract_queue(mut self, queue: Option<crate::pcap::ExtractQueue>) -> Self {
        self.extract = queue;
        self
    }

    /// Hand successfully inserted alerts to the extractor without blocking.
    ///
    /// Behavior alerts have no Suricata flow capture (`flow_id = 0`); skip
    /// them so they do not occupy extraction queue slots. The same applies to
    /// alerts without a flow id, which cannot match a captured flow anyway.
    fn submit_extractions(&self, alerts: &[AlertRow]) {
        let Some(queue) = &self.extract else {
            return;
        };
        for alert in alerts {
            if alert.rule_source == crate::behavior::RULE_SOURCE || alert.flow_id == 0 {
                continue;
            }
            queue.submit(alert);
        }
    }

    /// Give the writer the syslog forwarder. The hook is optional: without it
    /// (tests, `syslog.enabled = false`) an alert insert behaves as before.
    ///
    /// Only alerts inserted on the live path are forwarded. A replay is
    /// silent on purpose: spool files are old history and an attempted batch
    /// may already be committed, so forwarding either would duplicate
    /// messages at the collector (see [`crate::syslog`]).
    #[must_use]
    pub fn with_alert_forwarder(mut self, forward: Option<Arc<dyn AlertForwarder>>) -> Self {
        self.forward = forward;
        self
    }

    /// Deterministic local-address set for writer unit tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_self_alert_filter(mut self, filter: SelfAlertFilter) -> Self {
        self.self_alerts = filter;
        self
    }

    /// Queue newly inserted alerts for syslog without blocking.
    fn forward_alerts(&self, alerts: &[AlertRow]) {
        let Some(forward) = &self.forward else {
            return;
        };
        for alert in alerts {
            forward.forward(alert);
        }
    }

    /// Consume rows until the channel closes or `shutdown` flips, then spool
    /// whatever is left.
    pub async fn run(
        mut self,
        mut receiver: mpsc::Receiver<TableRow>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut buffers = Buffers::default();
        let mut ticker = interval(self.flush_interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            let can_recv = !self.held && buffers.len() < self.memory_cap;
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                maybe = receiver.recv(), if can_recv => {
                    match maybe {
                        Some(row) => {
                            self.telemetry.set_queue_depth(receiver.len() as u64);
                            buffers.push(row);
                            if buffers.len() >= self.flush_max_rows {
                                self.persist(&mut buffers).await;
                            }
                        }
                        None => break,
                    }
                }
                _ = ticker.tick() => {
                    self.telemetry.set_queue_depth(receiver.len() as u64);
                    self.housekeeping(&mut receiver, &mut buffers).await;
                }
            }
        }

        // Stop accepting new rows and spool the tail. The consumer has been
        // told to stop; anything still in the channel belongs in the spool.
        while let Ok(row) = receiver.try_recv() {
            buffers.push(row);
        }
        self.finalize(&mut buffers).await;
    }

    /// Ping, replay the spool and flush the buffers when ClickHouse is up.
    async fn housekeeping(
        &mut self,
        receiver: &mut mpsc::Receiver<TableRow>,
        buffers: &mut Buffers,
    ) {
        self.refresh_spool_metrics();

        if self.retry_due() {
            if !self.healthy {
                match self.ping().await {
                    Ok(()) => {
                        info!(
                            target: "sentinel::writer",
                            "ClickHouse answers again; replaying the spool"
                        );
                        self.reset_backoff();
                    }
                    Err(err) => {
                        debug!(target: "sentinel::writer", "ClickHouse still down: {err:#}");
                        self.schedule_ch_retry();
                    }
                }
            }

            if self.healthy {
                // Only a replay that actually moved files is a success;
                // an empty spool must not wipe the retry backoff before the
                // pending in-memory batch is attempted.
                let had_files = self.spool.has_files();
                if self.replay_spool(receiver).await {
                    if had_files {
                        self.reset_backoff();
                    }
                } else {
                    self.mark_unhealthy("spool replay failed");
                }
            }
        }

        if !buffers.is_empty() {
            self.persist(buffers).await;
        }
        self.enforce_memory_cap(buffers);
        if self.held && buffers.is_empty() {
            self.release_backpressure();
        }
        self.refresh_spool_metrics();
    }

    /// Flush to ClickHouse when it is healthy, otherwise spool.
    async fn persist(&mut self, buffers: &mut Buffers) {
        if buffers.is_empty() {
            return;
        }
        if self.healthy && self.retry_due() {
            // A batch that was attempted before may have committed on the
            // server; retry it through the duplicate-checking path.
            let mode = if buffers.attempted {
                FlushMode::Replay
            } else {
                FlushMode::Live
            };
            buffers.attempted = true;
            match self.flush(buffers, mode).await {
                Ok(()) => {
                    buffers.mark_flushed();
                    self.reset_backoff();
                    return;
                }
                Err(err) => {
                    self.mark_unhealthy(&format!("{err:#}"));
                }
            }
        }
        self.try_spool(buffers);
    }

    /// Flush one buffer set with the currently healthy sink.
    async fn flush(&self, buffers: &mut Buffers, mode: FlushMode) -> Result<()> {
        let mut alerts = std::mem::take(&mut buffers.alerts);
        alerts = dedupe_alerts(alerts);
        // Built-in, non-configurable self-alert filter: local-source alerts
        // without explicit `to_server` direction are dropped before insert,
        // extraction, forwarding, or spooling.
        self.self_alerts.retain_external_and_outbound(&mut alerts);
        if !alerts.is_empty() {
            let batch = match mode {
                FlushMode::Live => Batch::AlertsLive(&alerts),
                FlushMode::Replay => Batch::AlertsReplay {
                    sensor_id: &self.sensor_id,
                    rows: &alerts,
                },
            };
            if let Err(err) = self.call(batch).await {
                buffers.alerts = alerts;
                return Err(err);
            }
            // The alert rows are in ClickHouse; extraction is best-effort and
            // never blocks this insert path.
            self.submit_extractions(&alerts);
            // Only the live path forwards to syslog. A replay may contain spooled
            // history or a batch that was already committed before the response
            // was lost; forwarding either would duplicate messages.
            if mode == FlushMode::Live {
                self.forward_alerts(&alerts);
            }
        }

        let flows = std::mem::take(&mut buffers.flows);
        if let Err(err) = self.call(Batch::Flows(&flows)).await {
            buffers.flows = flows;
            return Err(err);
        }

        let dns = std::mem::take(&mut buffers.dns);
        if let Err(err) = self.call(Batch::Dns(&dns)).await {
            buffers.dns = dns;
            return Err(err);
        }

        let http = std::mem::take(&mut buffers.http);
        if let Err(err) = self.call(Batch::Http(&http)).await {
            buffers.http = http;
            return Err(err);
        }

        let tls = std::mem::take(&mut buffers.tls);
        if let Err(err) = self.call(Batch::Tls(&tls)).await {
            buffers.tls = tls;
            return Err(err);
        }

        let stats = std::mem::take(&mut buffers.stats);
        if let Err(err) = self.call(Batch::Stats(&stats)).await {
            buffers.stats = stats;
            return Err(err);
        }

        Ok(())
    }

    async fn call(&self, batch: Batch<'_>) -> Result<()> {
        match tokio::time::timeout(self.operation_timeout, self.sink.insert(batch)).await {
            Ok(result) => result,
            Err(_) => bail!(
                "ClickHouse operation timed out after {:?}",
                self.operation_timeout
            ),
        }
    }

    async fn ping(&self) -> Result<()> {
        match tokio::time::timeout(self.operation_timeout, self.sink.ping()).await {
            Ok(result) => result,
            Err(_) => bail!(
                "ClickHouse ping timed out after {:?}",
                self.operation_timeout
            ),
        }
    }

    /// Replay spool files, coalescing them into batches of `flush_max_rows`.
    ///
    /// Returns `false` when ClickHouse stopped accepting rows. Live rows win:
    /// replay yields as soon as the live queue is non-empty.
    async fn replay_spool(&mut self, receiver: &mut mpsc::Receiver<TableRow>) -> bool {
        let files = match self.spool.list() {
            Ok(files) => files,
            Err(err) => {
                warn!(
                    target: "sentinel::writer",
                    "cannot list the spool directory {}: {err}",
                    self.spool.dir().display()
                );
                return true;
            }
        };

        let mut index = 0;
        loop {
            if !receiver.is_empty() {
                return true;
            }

            let mut rows = Vec::new();
            let mut batch_files = Vec::new();
            while rows.len() < self.flush_max_rows && index < files.len() {
                let path = files[index].clone();
                index += 1;
                match self.spool.read(&path) {
                    Ok((_, entries)) => {
                        let (mut parsed, errors) =
                            spool::rows_from_entries(&entries, &self.sensor_id);
                        if errors > 0 {
                            // Some entries could not be rebuilt. Keep the
                            // file as .bad as evidence and do not schedule it
                            // for deletion; the rows that did parse are still
                            // inserted once.
                            self.note_corrupt_reason(
                                &path,
                                &format!("{errors} entries could not be rebuilt"),
                            );
                            if let Err(quarantine) = self.spool.quarantine(&path) {
                                warn!(
                                    target: "sentinel::writer",
                                    "cannot quarantine {}: {quarantine:#}",
                                    path.display()
                                );
                            }
                        } else {
                            batch_files.push(path);
                        }
                        rows.append(&mut parsed);
                    }
                    Err(err) => {
                        self.note_corrupt(&path, &err);
                    }
                }
            }

            if rows.is_empty() {
                if index >= files.len() {
                    return true;
                }
                continue;
            }

            let mut buffers = Buffers::from_rows(rows);
            if let Err(err) = self.flush(&mut buffers, FlushMode::Replay).await {
                warn!(
                    target: "sentinel::writer",
                    "spool replay failed ({err:#}); the files stay on disk"
                );
                return false;
            }
            let removed = batch_files.len();
            for path in batch_files {
                if let Err(err) = self.spool.remove(&path) {
                    warn!(
                        target: "sentinel::writer",
                        "rows from {} were accepted but the file cannot be removed: {err:#}",
                        path.display()
                    );
                } else {
                    self.telemetry.record_replayed_batch();
                }
            }
            let stats = self.spool.stats().unwrap_or_default();
            info!(
                target: "sentinel::writer",
                "replayed {removed} spool file(s) in one batch (spool left: {} bytes, {} files)",
                stats.bytes,
                stats.files
            );
            self.refresh_spool_metrics();
        }
    }

    /// Write the buffered rows to the spool.
    fn try_spool(&mut self, buffers: &mut Buffers) -> SpoolOutcome {
        // The built-in self-alert filter also runs on the spool path so a
        // ClickHouse outage or shutdown never stores self-generated alerts on
        // disk. Filtering here covers both `persist` and `finalize`.
        self.self_alerts
            .retain_external_and_outbound(&mut buffers.alerts);
        if buffers.is_empty() {
            return SpoolOutcome::Empty;
        }
        if self
            .spool_retry_at
            .is_some_and(|retry| Instant::now() < retry)
        {
            return SpoolOutcome::Failed;
        }

        let rows = buffers.drain();
        match self.spool.write_batch(&rows) {
            Ok(path) => {
                self.telemetry.record_spooled_batch();
                let stats = self.spool.stats().unwrap_or_default();
                info!(
                    target: "sentinel::writer",
                    "spooled {} rows to {} (spool: {} bytes, {} files)",
                    rows.len(),
                    path.display(),
                    stats.bytes,
                    stats.files
                );
                self.clear_spool_retry();
                self.release_backpressure();
                buffers.mark_flushed();
                SpoolOutcome::Written
            }
            Err(SpoolError::Io(err)) => {
                buffers.restore(rows);
                self.telemetry.record_spool_write_failure();
                warn!(
                    target: "sentinel::writer",
                    "cannot spool {} rows: {err:#}; keeping them in memory and retrying",
                    buffers.len()
                );
                self.schedule_spool_retry();
                SpoolOutcome::Failed
            }
            Err(SpoolError::Full { bytes, files }) => {
                let mut alerts = Vec::new();
                let mut dropped = 0u64;
                for row in rows {
                    if let TableRow::Alert(_) = &row {
                        alerts.push(row);
                    } else {
                        dropped += 1;
                    }
                }
                if dropped > 0 {
                    self.telemetry.record_spool_dropped_non_alert(dropped);
                    warn!(
                        target: "sentinel::writer",
                        "spool is full ({bytes} bytes, {files} files); dropped {dropped} non-alert rows, keeping {} alerts",
                        alerts.len()
                    );
                }
                if alerts.is_empty() {
                    self.clear_spool_retry();
                    buffers.mark_flushed();
                    return SpoolOutcome::Empty;
                }

                // The spool is full. Old files holding no alerts can be
                // evicted to make room for the alerts in this batch; alert
                // files are never touched. Read every entry (not just the
                // first) because a flush batch can mix tables.
                let alert_count = alerts.len();
                let mut evicted = 0u64;
                let outcome = loop {
                    match self.spool.write_batch(&alerts) {
                        Ok(path) => {
                            self.telemetry.record_spooled_batch();
                            let stats = self.spool.stats().unwrap_or_default();
                            info!(
                                target: "sentinel::writer",
                                "spooled {} alerts to {} (spool: {} bytes, {} files)",
                                alert_count,
                                path.display(),
                                stats.bytes,
                                stats.files
                            );
                            self.clear_spool_retry();
                            self.release_backpressure();
                            buffers.mark_flushed();
                            break SpoolOutcome::Written;
                        }
                        Err(SpoolError::Full { .. }) => {
                            if self.evict_one_non_alert_file() {
                                evicted += 1;
                                continue;
                            }
                            buffers.restore(alerts);
                            self.engage_backpressure();
                            break SpoolOutcome::Full;
                        }
                        Err(SpoolError::Io(err)) => {
                            buffers.restore(alerts);
                            self.telemetry.record_spool_write_failure();
                            warn!(
                                target: "sentinel::writer",
                                "cannot spool {} alerts: {err:#}; keeping them in memory",
                                buffers.alerts.len()
                            );
                            self.schedule_spool_retry();
                            break SpoolOutcome::Failed;
                        }
                    }
                };
                if evicted > 0 {
                    warn!(
                        target: "sentinel::writer",
                        "evicted {evicted} old non-alert spool file(s) to make room for {alert_count} alerts"
                    );
                }
                outcome
            }
        }
    }

    /// Count one corrupt spool file (already moved to `.bad` by
    /// [`Spool::read`]) and log it with a running total.
    fn note_corrupt(&self, path: &Path, err: &anyhow::Error) {
        self.note_corrupt_reason(path, &format!("{err:#}"));
    }

    /// Count and log one corrupt spool file with a free-form reason. The count
    /// is published both through the writer's handle (used by tests) and into
    /// the shared telemetry snapshot.
    fn note_corrupt_reason(&self, path: &Path, reason: &str) {
        let count = self.corrupt_files.fetch_add(1, Ordering::Relaxed) + 1;
        self.telemetry.record_spool_corrupt_file();
        warn!(
            target: "sentinel::writer",
            "quarantined corrupt spool file {} (#{count}): {reason}",
            path.display()
        );
    }

    /// Delete the oldest spool file that contains no alert rows.
    ///
    /// Returns `true` when a file was removed, `false` when only alert files
    /// (or unreadable files) remain. Corrupt files encountered here are
    /// quarantined and counted, then skipped.
    fn evict_one_non_alert_file(&mut self) -> bool {
        let files = match self.spool.list() {
            Ok(files) => files,
            Err(err) => {
                warn!(
                    target: "sentinel::writer",
                    "cannot list the spool for eviction: {err}"
                );
                return false;
            }
        };

        for path in files {
            match self.spool.read(&path) {
                Ok((_, entries)) => {
                    if entries.iter().any(|entry| entry.table() == "alerts") {
                        continue;
                    }
                    match self.spool.remove(&path) {
                        Ok(()) => {
                            debug!(
                                target: "sentinel::writer",
                                "evicted non-alert spool file {}",
                                path.display()
                            );
                            return true;
                        }
                        Err(err) => {
                            warn!(
                                target: "sentinel::writer",
                                "cannot evict spool file {}: {err:#}",
                                path.display()
                            );
                            return false;
                        }
                    }
                }
                Err(err) => self.note_corrupt(&path, &err),
            }
        }
        false
    }

    /// Bound the in-memory buffer: drop non-alerts first, never alerts.
    fn enforce_memory_cap(&mut self, buffers: &mut Buffers) {
        if buffers.len() <= self.memory_cap {
            return;
        }
        let dropped = buffers.drop_non_alerts();
        if dropped > 0 {
            self.telemetry.record_spool_dropped_non_alert(dropped);
            warn!(
                target: "sentinel::writer",
                "in-memory buffer over {} rows; dropped {dropped} non-alert rows",
                self.memory_cap
            );
        }
    }

    /// Spool the tail at shutdown. ClickHouse is not contacted: the spool is
    /// fast and survives the process, and the next start replays it.
    async fn finalize(&mut self, buffers: &mut Buffers) {
        if buffers.is_empty() {
            self.refresh_spool_metrics();
            return;
        }

        let deadline = Instant::now() + SHUTDOWN_SPOOL_TIMEOUT;
        // Shutdown retries immediately instead of honouring the normal retry
        // gate; the deadline below is the only bound.
        self.spool_retry_at = None;
        loop {
            if buffers.is_empty() {
                break;
            }
            match self.try_spool(buffers) {
                SpoolOutcome::Written | SpoolOutcome::Empty => break,
                SpoolOutcome::Full => {
                    warn!(
                        target: "sentinel::writer",
                        "spool is full at shutdown; {} alerts could not be persisted",
                        buffers.alerts.len()
                    );
                    break;
                }
                SpoolOutcome::Failed => {
                    self.spool_retry_at = None;
                    if Instant::now() >= deadline {
                        warn!(
                            target: "sentinel::writer",
                            "cannot spool {} rows at shutdown; they are lost",
                            buffers.len()
                        );
                        break;
                    }
                    tokio::time::sleep(StdDuration::from_millis(200)).await;
                }
            }
        }

        self.refresh_spool_metrics();
        if self.spool.has_files() {
            info!(
                target: "sentinel::writer",
                "writer stopped with spool files in {}",
                self.spool.dir().display()
            );
        } else {
            debug!(target: "sentinel::writer", "writer stopped with an empty spool");
        }
    }

    fn refresh_spool_metrics(&self) {
        if let Ok(SpoolStats { bytes, files }) = self.spool.stats() {
            self.telemetry.set_spool_stats(bytes, files as u64);
        }
    }

    fn retry_due(&self) -> bool {
        self.retry_at.is_none_or(|retry| Instant::now() >= retry)
    }

    fn reset_backoff(&mut self) {
        self.healthy = true;
        self.backoff = BACKOFF_INITIAL;
        self.retry_at = None;
        self.telemetry.set_clickhouse_healthy(true);
    }

    fn mark_unhealthy(&mut self, reason: &str) {
        let was_healthy = self.healthy;
        self.healthy = false;
        self.telemetry.set_clickhouse_healthy(false);
        self.schedule_ch_retry();
        if was_healthy {
            warn!(
                target: "sentinel::writer",
                "ClickHouse write failed ({reason}); spooling until it recovers"
            );
        } else {
            debug!(target: "sentinel::writer", "ClickHouse still failing: {reason}");
        }
    }

    fn schedule_ch_retry(&mut self) {
        self.retry_at = Some(Instant::now() + self.backoff);
        self.backoff = (self.backoff * 2).min(self.backoff_max);
    }

    fn schedule_spool_retry(&mut self) {
        self.spool_retry_at = Some(Instant::now() + self.spool_backoff);
        self.spool_backoff = (self.spool_backoff * 2).min(SPOOL_RETRY_MAX);
    }

    fn clear_spool_retry(&mut self) {
        self.spool_retry_at = None;
        self.spool_backoff = SPOOL_RETRY_INITIAL;
    }

    fn engage_backpressure(&mut self) {
        if self.held {
            return;
        }
        self.held = true;
        self.telemetry.record_spool_backpressure();
        warn!(
            target: "sentinel::writer",
            "spool is full and alerts cannot be persisted; applying backpressure to the EVE consumer"
        );
    }

    fn release_backpressure(&mut self) {
        self.held = false;
    }
}

/// Insert alerts from a spool batch, skipping ids that already exist.
///
/// The lookup is restricted to the batch's time window (plus one minute on
/// each side), which uses the `(sensor_id, ts)` sorting key instead of a full
/// table scan. The batch itself is expected to be de-duplicated already; this
/// filters rows a previous, partially successful replay may have stored.
async fn insert_alerts_replay(
    client: &clickhouse::Client,
    sensor_id: &str,
    rows: &[AlertRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }

    let (min_ts, max_ts) = rows.iter().fold(
        (DateTime::<Utc>::MAX_UTC, DateTime::<Utc>::MIN_UTC),
        |(min, max), row| (min.min(row.ts), max.max(row.ts)),
    );
    let from = (min_ts - REPLAY_ALERT_WINDOW).timestamp_micros();
    let to = (max_ts + REPLAY_ALERT_WINDOW).timestamp_micros();

    let ids: Vec<u64> = rows.iter().map(|row| row.alert_id).collect();
    let query = format!(
        "SELECT DISTINCT alert_id FROM alerts WHERE sensor_id = ? \
         AND ts BETWEEN fromUnixTimestamp64Micro(?, 'UTC') AND fromUnixTimestamp64Micro(?, 'UTC') \
         AND alert_id IN ({})",
        ids.iter()
            .map(u64::to_string)
            .collect::<Vec<String>>()
            .join(",")
    );
    let existing: HashSet<u64> = client
        .query(&query)
        .bind(sensor_id)
        .bind(from)
        .bind(to)
        .fetch_all::<AlertId>()
        .await
        .context("cannot check alerts.alert_id for duplicates")?
        .into_iter()
        .map(|row| row.alert_id)
        .collect();

    if !existing.is_empty() {
        debug!(
            target: "sentinel::writer",
            "skipped {} replay alerts that were already stored",
            rows.iter()
                .filter(|row| existing.contains(&row.alert_id))
                .count()
        );
    }
    let filtered: Vec<&AlertRow> = rows
        .iter()
        .filter(|row| !existing.contains(&row.alert_id))
        .collect();
    if filtered.is_empty() {
        return Ok(());
    }
    insert(client, "alerts", filtered.into_iter()).await
}

#[derive(clickhouse::Row, serde::Deserialize)]
struct AlertId {
    alert_id: u64,
}

/// Keep the first row per `alert_id` inside one batch.
fn dedupe_alerts(rows: Vec<AlertRow>) -> Vec<AlertRow> {
    let mut seen = HashSet::with_capacity(rows.len());
    rows.into_iter()
        .filter(|row| seen.insert(row.alert_id))
        .collect()
}

async fn insert<'a, T>(
    client: &clickhouse::Client,
    table: &str,
    rows: impl Iterator<Item = &'a T>,
) -> Result<()>
where
    T: clickhouse::RowOwned + clickhouse::RowWrite + 'a,
{
    let mut insert = client
        .insert::<T>(table)
        .await
        .with_context(|| format!("cannot start an INSERT into {table}"))?;
    let mut written = 0usize;
    for row in rows {
        insert
            .write(row)
            .await
            .with_context(|| format!("cannot write a row into {table}"))?;
        written += 1;
    }
    insert
        .end()
        .await
        .with_context(|| format!("cannot finish the INSERT into {table}"))?;
    debug!(target: "sentinel::writer", "wrote {written} rows into {table}");
    Ok(())
}

#[cfg(test)]
mod tests;

/// Tests for the configuration keys this module reads; the main test suite
/// lives in `tests.rs`.
#[cfg(test)]
mod config_limits_tests {
    use super::*;
    use crate::config::Config;

    fn flow_row() -> TableRow {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/flow.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let line = text.lines().find(|line| line.starts_with('{')).unwrap();
        let event = sentinel_eve::Event::parse_line(line).unwrap();
        crate::ingest::map_event(
            &event,
            "s",
            sentinel_eve::EventType::Other,
            chrono::Duration::zero(),
        )
        .unwrap()
    }

    #[test]
    fn spool_limits_and_operation_timeout_come_from_the_file() {
        let mut config = Config::default();
        config.storage.clickhouse.spool_max_files = 2;
        config.storage.clickhouse.spool_max_bytes = 1 << 20;
        config.storage.clickhouse.operation_timeout_ms = 250;

        let limits = spool_limits_from_config(&config);
        assert_eq!(limits.max_files, 2);
        assert_eq!(limits.max_bytes, 1 << 20);
        assert_eq!(
            operation_timeout_from_config(&config),
            Duration::from_millis(250)
        );

        // The writer's spool really stops at two files.
        let dir =
            std::env::temp_dir().join(format!("sentinel-spool-max-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let spool = Spool::new(dir.clone(), limits);
        spool.write_batch(&[flow_row()]).unwrap();
        spool.write_batch(&[flow_row()]).unwrap();
        let err = spool.write_batch(&[flow_row()]).unwrap_err();
        assert!(
            matches!(err, SpoolError::Full { files: 2, .. }),
            "expected the configured two-file cap: {err:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
