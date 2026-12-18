//! Alert-triggered PCAP extraction (PLAN.md §6.4, §7.3).
//!
//! The resident pipeline works like this:
//!
//! 1. [`crate::store::clickhouse_writer::Writer`] inserts an alert batch.
//! 2. On success it hands each alert to [`ExtractQueue`] with `try_send`, so a
//!    full queue drops extraction work (and counts it) instead of slowing the
//!    alert path down.
//! 3. One worker task scans the Suricata ring read-only for the five-tuple
//!    (both directions) inside `[ts - extract_before_sec, ts + extract_after_sec]`
//!    and writes `<flows_dir>/YYYY/MM/DD/<flow_id>.pcap.zst` (zstd, file 0600,
//!    directories from `flows_dir` down plus `flows_dir/tmp` 0700, temp file +
//!    fsync + rename). An existing file is reused, never rewritten.
//! 4. A row is inserted into the `pcap` table (see [`store::PcapRow`]).
//! 5. [`retention::run_loop`] enforces `retention_days`, `max_bytes` and the
//!    filesystem watermark, deleting rows and files together.
//!
//! `pcap.mode` selects what the Suricata ring holds and what runs here:
//! `alerts` keeps the alert-triggered ring and extracts captures, `all` writes
//! a full-traffic ring and additionally lets retention clean `ring_dir`
//! (newest active ring files are protected), and `off` starts neither
//! extraction nor retention. Legacy `pcap.enabled` / `pcap.full_capture_ring`
//! map through `PcapConfig::effective_mode()`.

pub mod extract;
pub mod retention;
pub mod store;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::ingest::AlertRow;
use crate::store::ClickHouseStore;

pub use extract::{AlertJob, ExtractResult, ExtractSettings, Extracted};
pub use retention::{DirectoryUsage, RetentionSettings, RetentionSummary};
pub use store::{ClickHousePcapIndex, PcapIndex, PcapRow, RecordOutcome};

/// Return `path` as an absolute path, resolving relative paths against the
/// process working directory (`cwd` at startup/extraction time).
///
/// Relative `pcap.flows_dir` configurations are still accepted so existing
/// deployments keep starting; new `pcap.path` rows are stored absolute so the
/// download API can apply one canonical prefix guard regardless of the
/// process working directory later.
#[must_use]
pub fn absolute_pcap_dir(path: &std::path::Path) -> std::path::PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Absolute form of a configured flows/ring directory (see
/// [`absolute_pcap_dir`]).
#[must_use]
pub fn absolute_flows_dir(path: &std::path::Path) -> std::path::PathBuf {
    absolute_pcap_dir(path)
}

/// Bounded queue between the writer and the extractor. When it is full the
/// alert stays in ClickHouse and only its capture is skipped.
pub const EXTRACT_QUEUE_CAPACITY: usize = 1024;
/// How long shutdown waits for the extractor and retention tasks.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Counters owned by the PCAP slice. Kept here (not in `telemetry`) so the
/// `/sensor` API can pick them up later through [`PcapMetrics::snapshot`].
#[derive(Debug, Default)]
pub struct PcapMetrics {
    queued: AtomicU64,
    queue_full_drops: AtomicU64,
    written_files: AtomicU64,
    reused_files: AtomicU64,
    rows_written: AtomicU64,
    packets: AtomicU64,
    truncated: AtomicU64,
    no_packets: AtomicU64,
    extraction_failures: AtomicU64,
    retention_deleted_files: AtomicU64,
    retention_deleted_bytes: AtomicU64,
    retention_ring_deleted_files: AtomicU64,
    retention_ring_deleted_bytes: AtomicU64,
    retention_failures: AtomicU64,
}

/// Plain copy of [`PcapMetrics`] for one response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PcapSnapshot {
    /// Alerts handed to the queue.
    pub queued: u64,
    /// Alerts whose extraction was dropped because the queue was full.
    pub queue_full_drops: u64,
    /// New `.pcap.zst` files written.
    pub written_files: u64,
    /// Alerts that reused an existing file.
    pub reused_files: u64,
    /// New `pcap` rows.
    pub rows_written: u64,
    /// Packets written to captures.
    pub packets: u64,
    /// Captures stopped by `per_flow_max_bytes`.
    pub truncated: u64,
    /// Alerts with no matching packet in the window.
    pub no_packets: u64,
    /// Extractions that failed (I/O, parsing, row insert).
    pub extraction_failures: u64,
    /// Flow files deleted by retention.
    pub retention_deleted_files: u64,
    /// Flow bytes deleted by retention.
    pub retention_deleted_bytes: u64,
    /// Ring files deleted by retention (`pcap.mode = "all"`).
    pub retention_ring_deleted_files: u64,
    /// Ring bytes deleted by retention (`pcap.mode = "all"`).
    pub retention_ring_deleted_bytes: u64,
    /// Retention passes that failed.
    pub retention_failures: u64,
}

impl PcapMetrics {
    fn record_queued(&self) {
        self.queued.fetch_add(1, Ordering::Relaxed);
    }

    fn record_queue_drop(&self) {
        self.queue_full_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_written(&self, packets: u32, truncated: bool) {
        self.written_files.fetch_add(1, Ordering::Relaxed);
        self.packets
            .fetch_add(u64::from(packets), Ordering::Relaxed);
        if truncated {
            self.truncated.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_reused(&self) {
        self.reused_files.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_row_written(&self) {
        self.rows_written.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_no_packets(&self) {
        self.no_packets.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_failure(&self) {
        self.extraction_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_retention(&self, files: u64, bytes: u64) {
        self.retention_deleted_files
            .fetch_add(files, Ordering::Relaxed);
        self.retention_deleted_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_ring_retention(&self, files: u64, bytes: u64) {
        self.retention_ring_deleted_files
            .fetch_add(files, Ordering::Relaxed);
        self.retention_ring_deleted_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_ring_retention_failure(&self) {
        self.record_retention_failure();
    }

    pub(crate) fn record_retention_failure(&self) {
        self.retention_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Read every counter for the future `/sensor` API.
    #[must_use]
    pub fn snapshot(&self) -> PcapSnapshot {
        PcapSnapshot {
            queued: self.queued.load(Ordering::Relaxed),
            queue_full_drops: self.queue_full_drops.load(Ordering::Relaxed),
            written_files: self.written_files.load(Ordering::Relaxed),
            reused_files: self.reused_files.load(Ordering::Relaxed),
            rows_written: self.rows_written.load(Ordering::Relaxed),
            packets: self.packets.load(Ordering::Relaxed),
            truncated: self.truncated.load(Ordering::Relaxed),
            no_packets: self.no_packets.load(Ordering::Relaxed),
            extraction_failures: self.extraction_failures.load(Ordering::Relaxed),
            retention_deleted_files: self.retention_deleted_files.load(Ordering::Relaxed),
            retention_deleted_bytes: self.retention_deleted_bytes.load(Ordering::Relaxed),
            retention_ring_deleted_files: self.retention_ring_deleted_files.load(Ordering::Relaxed),
            retention_ring_deleted_bytes: self.retention_ring_deleted_bytes.load(Ordering::Relaxed),
            retention_failures: self.retention_failures.load(Ordering::Relaxed),
        }
    }
}

impl AlertJob {
    /// Copy the extraction fields out of an inserted alert row.
    #[must_use]
    pub fn from_alert(row: &AlertRow) -> Self {
        Self {
            ts: row.ts,
            sensor_id: row.sensor_id.clone(),
            flow_id: row.flow_id,
            signature_id: row.signature_id,
            src_ip: row.src_ip,
            src_port: row.src_port,
            dest_ip: row.dest_ip,
            dest_port: row.dest_port,
            proto: row.proto.clone(),
        }
    }
}

/// Handle the writer uses to submit alert extraction work.
#[derive(Clone)]
pub struct ExtractQueue {
    sender: mpsc::Sender<AlertJob>,
    metrics: Arc<PcapMetrics>,
}

impl ExtractQueue {
    /// Queue `alert`. Never blocks: a full queue drops the job and counts it.
    pub fn submit(&self, alert: &AlertRow) {
        let job = AlertJob::from_alert(alert);
        self.metrics.record_queued();
        if let Err(err) = self.sender.try_send(job) {
            self.metrics.record_queue_drop();
            match err {
                mpsc::error::TrySendError::Full(_) => debug!(
                    target: "sentinel::pcap",
                    "extraction queue is full; dropping the capture for flow {}",
                    alert.flow_id
                ),
                mpsc::error::TrySendError::Closed(_) => warn!(
                    target: "sentinel::pcap",
                    "extractor has stopped; dropping the capture for flow {}",
                    alert.flow_id
                ),
            }
        }
    }
}

/// Non-hot PCAP settings captured when the service starts (mode, ring/flows
/// directories and rendered ring file limits). Hot retention/extraction fields
/// live in `extract`/`retention`; changing these startup values needs a
/// restart.
#[derive(Debug, Clone)]
struct PcapStartupSettings {
    mode: crate::config::PcapMode,
    ring_dir: PathBuf,
    flows_dir: PathBuf,
    ring_file_bytes: u64,
    ring_max_files: u32,
}

/// Snapshot of the PCAP service's actually running policy (`/sensor`).
#[derive(Debug, Clone)]
pub struct PcapRunningPolicy {
    /// Effective mode the running tasks were started with.
    pub mode: crate::config::PcapMode,
    /// Absolutised ring directory used by the running tasks/templates.
    pub ring_dir: PathBuf,
    /// Absolutised flows directory used by the running extractor/retention.
    pub flows_dir: PathBuf,
    /// Rendered pcap-log file limit captured at startup.
    pub ring_file_bytes: u64,
    /// Rendered pcap-log files per worker captured at startup.
    pub ring_max_files: u32,
    /// Current hot retention days.
    pub retention_days: u32,
    /// Current hot flows budget.
    pub max_bytes: u64,
    /// Current hot ring retention budget.
    pub ring_budget_bytes: u64,
    /// Current hot disk high watermark.
    pub disk_high_watermark: f64,
    /// Current hot per-flow cap.
    pub per_flow_max_bytes: u64,
    /// Current hot pre-trigger extraction window.
    pub extract_before_sec: u32,
    /// Current hot post-trigger extraction window.
    pub extract_after_sec: u32,
}

impl PcapRunningPolicy {
    /// Whether configured non-hot PCAP settings differ from the running
    /// service (mode, directories or rendered ring limits); a restart of
    /// `sentinel serve` is needed.
    #[must_use]
    pub fn restart_required(&self, configured: &Config) -> bool {
        self.mode != configured.pcap.effective_mode()
            || self.ring_dir != absolute_pcap_dir(configured.pcap_ring_dir())
            || self.flows_dir != absolute_flows_dir(&configured.pcap.flows_dir)
            || self.ring_file_bytes != configured.pcap.ring_file_bytes
            || self.ring_max_files != configured.pcap.ring_max_files
    }
}

/// Shared extraction/retention settings that can be hot-updated on apply.
#[derive(Clone)]
pub struct PcapRuntimeSettings {
    /// Extractor settings snapshot, read per alert job.
    pub extract: Arc<RwLock<ExtractSettings>>,
    /// Retention settings snapshot, read per retention pass.
    pub retention: Arc<RwLock<RetentionSettings>>,
    startup: PcapStartupSettings,
}

impl PcapRuntimeSettings {
    /// Copy startup policy and both hot snapshots out of `config`.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let startup = PcapStartupSettings {
            mode: config.pcap.effective_mode(),
            ring_dir: absolute_pcap_dir(config.pcap_ring_dir()),
            flows_dir: absolute_flows_dir(&config.pcap.flows_dir),
            ring_file_bytes: config.pcap.ring_file_bytes,
            ring_max_files: config.pcap.ring_max_files,
        };
        Self {
            extract: Arc::new(RwLock::new(ExtractSettings::from_config(config))),
            retention: Arc::new(RwLock::new(RetentionSettings::from_config(config))),
            startup,
        }
    }

    /// Snapshot the policy of the running PCAP tasks, mixing startup non-hot
    /// values with the current hot lock values.
    #[must_use]
    pub fn running_policy(&self) -> PcapRunningPolicy {
        let extract = self
            .extract
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let retention = self
            .retention
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        PcapRunningPolicy {
            mode: self.startup.mode,
            ring_dir: self.startup.ring_dir.clone(),
            flows_dir: self.startup.flows_dir.clone(),
            ring_file_bytes: self.startup.ring_file_bytes,
            ring_max_files: self.startup.ring_max_files,
            retention_days: retention.retention_days,
            max_bytes: retention.max_bytes,
            ring_budget_bytes: retention.ring_budget_bytes,
            disk_high_watermark: retention.disk_high_watermark,
            per_flow_max_bytes: extract.per_flow_max_bytes,
            extract_before_sec: extract.before_sec,
            extract_after_sec: extract.after_sec,
        }
    }

    /// Directory the running extractor/retention loop is currently using.
    #[must_use]
    pub fn flows_dir(&self) -> PathBuf {
        self.retention
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .flows_dir
            .clone()
    }

    /// Update the hot-reloadable fields from `config`.
    ///
    /// `flows_dir` and the ring directory stay at the values the running
    /// extractor/retention started with: changing them needs a restart so
    /// historical `pcap` rows keep resolving and the ring path matches the
    /// Suricata configuration. Those keys are reported as `needs_restart`.
    pub fn update(&self, config: &Config) {
        let fresh_extract = ExtractSettings::from_config(config);
        let mut extract = self
            .extract
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        extract.before_sec = fresh_extract.before_sec;
        extract.after_sec = fresh_extract.after_sec;
        extract.per_flow_max_bytes = fresh_extract.per_flow_max_bytes;

        let fresh_retention = RetentionSettings::from_config(config);
        let mut retention = self
            .retention
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        retention.retention_days = fresh_retention.retention_days;
        retention.max_bytes = fresh_retention.max_bytes;
        retention.ring_budget_bytes = fresh_retention.ring_budget_bytes;
        retention.disk_high_watermark = fresh_retention.disk_high_watermark;
    }
}

/// Running extractor plus retention job.
pub struct PcapService {
    queue: ExtractQueue,
    tasks: Vec<JoinHandle<()>>,
    metrics: Arc<PcapMetrics>,
    settings: PcapRuntimeSettings,
}

impl PcapService {
    /// Start the extractor and retention jobs when `pcap.enabled` is set.
    #[must_use]
    pub fn start(
        config: &Config,
        store: Arc<ClickHouseStore>,
        stop: watch::Receiver<bool>,
    ) -> Option<Self> {
        let mode = config.pcap.effective_mode();
        if mode == crate::config::PcapMode::Off {
            info!(
                target: "sentinel::pcap",
                "PCAP capture and extraction are disabled (pcap.mode=off)"
            );
            return None;
        }
        if mode == crate::config::PcapMode::All {
            info!(
                target: "sentinel::pcap",
                "PCAP full-traffic ring mode: Suricata writes all packets to the ring and retention cleans ring_dir"
            );
        }

        let metrics = Arc::new(PcapMetrics::default());
        let index: Arc<dyn PcapIndex> = Arc::new(ClickHousePcapIndex::new(store));
        let (sender, receiver) = mpsc::channel(EXTRACT_QUEUE_CAPACITY);
        let queue = ExtractQueue {
            sender,
            metrics: Arc::clone(&metrics),
        };

        let settings = PcapRuntimeSettings::from_config(config);
        {
            let extract_settings = settings
                .extract
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            info!(
                target: "sentinel::pcap",
                "extracting from ring {} into {} (mode={}, {}s before, {}s after, {} byte cap)",
                extract_settings.ring_dir.display(),
                extract_settings.flows_dir.display(),
                mode.as_str(),
                extract_settings.before_sec,
                extract_settings.after_sec,
                extract_settings.per_flow_max_bytes
            );
        }

        let worker = tokio::spawn(run_extractor(
            receiver,
            Arc::clone(&settings.extract),
            Arc::clone(&index),
            Arc::clone(&metrics),
            stop.clone(),
        ));
        let retention = tokio::spawn(retention::run_loop(
            Arc::clone(&settings.retention),
            index,
            Arc::clone(&metrics),
            stop,
        ));

        Some(Self {
            queue,
            tasks: vec![worker, retention],
            metrics,
            settings,
        })
    }

    /// Queue handle to give the ClickHouse writer.
    #[must_use]
    pub fn queue(&self) -> ExtractQueue {
        self.queue.clone()
    }

    /// Counters for the `/sensor` API (wired in a later slice).
    #[must_use]
    pub fn metrics(&self) -> Arc<PcapMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Shared settings handle that `/settings/apply` can update in place.
    #[must_use]
    pub fn runtime_settings(&self) -> PcapRuntimeSettings {
        self.settings.clone()
    }

    /// Wait for both jobs to observe the shutdown flag.
    pub async fn shutdown(self, timeout: Duration) {
        for mut task in self.tasks {
            match tokio::time::timeout(timeout, &mut task).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    warn!(target: "sentinel::pcap", "PCAP task ended abnormally: {err}")
                }
                Err(_) => {
                    warn!(target: "sentinel::pcap", "PCAP task did not stop in time; aborting it");
                    task.abort();
                    let _ = task.await;
                }
            }
        }
        let snapshot = self.metrics.snapshot();
        info!(
            target: "sentinel::pcap",
            "PCAP extractor stopped ({} files written, {} reused, {} failed, {} queued drops)",
            snapshot.written_files,
            snapshot.reused_files,
            snapshot.extraction_failures,
            snapshot.queue_full_drops
        );
    }
}

async fn run_extractor(
    mut receiver: mpsc::Receiver<AlertJob>,
    settings: Arc<RwLock<ExtractSettings>>,
    index: Arc<dyn PcapIndex>,
    metrics: Arc<PcapMetrics>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            job = receiver.recv() => {
                let Some(job) = job else { break };
                let settings = settings
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                match extract::extract_and_record(&settings, &job, index.as_ref(), &metrics).await {
                    Ok(ExtractResult::NoPackets) => {
                        metrics.record_no_packets();
                        debug!(
                            target: "sentinel::pcap",
                            "flow {}: no packet matched inside the window",
                            job.flow_id
                        );
                    }
                    Ok(ExtractResult::Written(capture) | ExtractResult::Reused(capture)) => {
                        debug!(
                            target: "sentinel::pcap",
                            "flow {}: {} packet(s) in {}",
                            job.flow_id,
                            capture.packets,
                            capture.path.display()
                        );
                    }
                    Err(err) => {
                        metrics.record_failure();
                        warn!(
                            target: "sentinel::pcap",
                            "flow {}: capture extraction failed: {err:#}",
                            job.flow_id
                        );
                    }
                }
            }
        }
    }
    // Anything still queued is dropped on shutdown; the counter is visible in
    // the extractor's final log line.
    debug!(
        target: "sentinel::pcap",
        "extractor stopped with {} job(s) still queued",
        receiver.len()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::TableRow;

    #[test]
    fn alert_fields_are_copied_into_the_job() {
        let row = sample_alert();
        let job = AlertJob::from_alert(&row);
        assert_eq!(job.ts, row.ts);
        assert_eq!(job.flow_id, row.flow_id);
        assert_eq!(job.signature_id, row.signature_id);
        assert_eq!(job.src_ip, row.src_ip);
        assert_eq!(job.src_port, row.src_port);
        assert_eq!(job.dest_ip, row.dest_ip);
        assert_eq!(job.dest_port, row.dest_port);
        assert_eq!(job.proto, row.proto);
    }

    #[test]
    fn a_full_queue_drops_instead_of_blocking() {
        let metrics = Arc::new(PcapMetrics::default());
        let (sender, _receiver) = mpsc::channel(1);
        let queue = ExtractQueue {
            sender,
            metrics: Arc::clone(&metrics),
        };
        let row = sample_alert();
        queue.submit(&row);
        queue.submit(&row);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.queued, 2);
        assert_eq!(snapshot.queue_full_drops, 1);
    }

    #[tokio::test]
    async fn disabled_pcap_starts_no_tasks() {
        let mut config = Config::default();
        // Legacy configuration: no explicit mode, enabled = false maps to off.
        config.pcap.mode = None;
        config.pcap.enabled = false;
        let store = Arc::new(
            ClickHouseStore::connect(&config.storage.clickhouse)
                .await
                .unwrap(),
        );
        let (_stop, stop_rx) = watch::channel(false);
        assert!(
            PcapService::start(&config, store, stop_rx).is_none(),
            "pcap.enabled = false must not start extraction or retention"
        );
    }

    fn sample_alert() -> AlertRow {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let line = text.lines().find(|line| line.starts_with('{')).unwrap();
        let event = sentinel_eve::Event::parse_line(line).unwrap();
        let TableRow::Alert(row) = crate::ingest::map_event(
            &event,
            "sensor",
            sentinel_eve::EventType::Other,
            chrono::Duration::zero(),
        )
        .unwrap() else {
            panic!("fixture must be an alert");
        };
        *row
    }
}
