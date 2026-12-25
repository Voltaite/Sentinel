//! Runtime telemetry for the resident pipeline.
//!
//! The EVE consumer, the ClickHouse writer and the HTTP API run as separate
//! tasks, so counters live in atomics and the latest Suricata `stats` record
//! lives behind a `RwLock`. Everything here is lock-light and never panics:
//! a poisoned lock falls back to the last value rather than aborting a task.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::RwLock;

/// Sentinel stored in `capture_pps_bits` when no window pps is available.
const PPS_NONE: u64 = u64::MAX;

/// Counters shared by the ingest tasks.
#[derive(Debug)]
pub struct Telemetry {
    /// EVE events read from the socket.
    events_total: AtomicU64,
    /// Alert events queued for ClickHouse.
    alerts_total: AtomicU64,
    /// Protocol anomaly alerts admitted by the gate (recorded before
    /// queueing, includes pressure drops).
    anomaly_alerts_total: AtomicU64,
    /// Protocol anomaly events rejected as disabled or filtered.
    anomaly_filtered_total: AtomicU64,
    /// Protocol anomaly events dropped by the dedupe window.
    anomaly_deduped_total: AtomicU64,
    /// Protocol anomaly events rejected by the per-minute cap.
    anomaly_rate_limited_total: AtomicU64,
    /// Admitted protocol anomaly alerts dropped because the queue was full.
    anomaly_pressure_dropped_total: AtomicU64,
    /// Flow events queued for ClickHouse.
    flows_total: AtomicU64,
    /// `stats` records queued for ClickHouse.
    stats_total: AtomicU64,
    /// Lines that failed to parse.
    parse_errors: AtomicU64,
    /// Lines dropped because they exceeded `ingest.eve_max_line_bytes`.
    truncated_lines: AtomicU64,
    /// Non-alert events dropped because the queue was full.
    dropped_under_pressure: AtomicU64,
    /// Batches written to the spool directory.
    spooled_batches: AtomicU64,
    /// Spool batches replayed into ClickHouse.
    replayed_batches: AtomicU64,
    /// Current queue depth (updated by the writer).
    queue_depth: AtomicU64,
    /// Configured queue capacity.
    queue_capacity: u64,
    /// Bytes currently held by the spool directory.
    spool_bytes: AtomicU64,
    /// Files currently in the spool directory.
    spool_files: AtomicU64,
    /// Non-alert rows dropped because the spool was full.
    spool_dropped_non_alert: AtomicU64,
    /// How often the writer stopped reading to apply backpressure.
    spool_backpressure_count: AtomicU64,
    /// Spool writes that failed at the filesystem level.
    spool_write_failures: AtomicU64,
    /// Corrupt spool files quarantined as `.bad`.
    spool_corrupt_files: AtomicU64,
    /// EVE socket connections rejected by the peer-uid check.
    rejected_peers: AtomicU64,
    /// Messages handed to the syslog collector.
    syslog_sent: AtomicU64,
    /// Messages dropped because the syslog queue was full.
    syslog_dropped: AtomicU64,
    /// Messages dropped because the syslog sender was already closed/stopped
    /// (including leftover messages at the shutdown deadline).
    syslog_closed: AtomicU64,
    /// Messages discarded after every syslog send attempt failed.
    syslog_send_failures: AtomicU64,
    /// EVE socket connected.
    eve_connected: AtomicBool,
    /// Last ClickHouse write succeeded.
    clickhouse_healthy: AtomicBool,
    /// Latest Suricata stats record.
    capture: RwLock<Option<CaptureCounters>>,
    /// Unix microseconds of the last EVE event consumed; `0` before the first.
    last_event_micros: AtomicI64,
    /// Average packets/s over the interval between the two most recent
    /// `stats` records, stored as `f64` bits (`PPS_NONE` when unavailable).
    capture_pps_bits: AtomicU64,
    /// Rule-source state for the future `/rules` API.
    rules: RwLock<RuleState>,
}

/// Latest values from a Suricata `stats` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureCounters {
    /// When the record was observed by Sentinel.
    pub observed_at: DateTime<Utc>,
    /// Suricata process uptime in seconds.
    pub uptime_seconds: u64,
    /// Packets captured by the kernel.
    pub kernel_packets: u64,
    /// Packets dropped because the capture ring was full.
    pub kernel_drops: u64,
    /// Packets dropped by the interface.
    pub kernel_ifdrops: u64,
    /// Decode errors.
    pub decode_errors: u64,
    /// Capture error counter.
    pub capture_errors: u64,
    /// EVE events seen between the previous stats record and this one.
    pub eve_events: u64,
    /// How long the stats event sat between Suricata's timestamp and Sentinel
    /// handling it, in milliseconds (`stats.eve_lag_ms`).
    pub eve_lag_ms: u32,
    /// Ingest queue depth when the stats event was handled.
    pub insert_queue_depth: u32,
    /// `sensor_stats.clickhouse_parts` column value (currently always `0`
    /// because the pipeline does not observe ClickHouse active parts there).
    pub clickhouse_parts: u32,
}

/// One rule source as exposed by the future `/rules` API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RuleSourceState {
    /// Source name.
    pub name: String,
    /// Whether the source is configured on.
    pub enabled: bool,
    /// `success`, `not-modified`, `cached`, `failed`, `disabled` or `unknown`.
    pub status: String,
    /// Rules in the last good payload.
    pub rules: u64,
    /// Last successful use.
    pub last_success: Option<DateTime<Utc>>,
    /// Last error or fallback reason.
    pub message: Option<String>,
}

/// A third-consecutive-failure alert for one rule source set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RuleAlert {
    /// Source name, or `pipeline` for a runner-level failure.
    pub source: String,
    /// Consecutive failed updates.
    pub consecutive_failures: u32,
    /// Last error text.
    pub last_error: String,
    /// When the next retry is expected.
    pub next_retry: Option<DateTime<Utc>>,
}

/// Rule-management state shared with the API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RuleState {
    /// Whether the scheduler is active.
    pub enabled: bool,
    /// Active version.
    pub current_version: Option<String>,
    /// Consecutive failed updates.
    pub consecutive_failures: u32,
    /// Next scheduled run.
    pub next_run: Option<DateTime<Utc>>,
    /// Next retry after a failure.
    pub next_retry: Option<DateTime<Utc>>,
    /// Last error.
    pub last_error: Option<String>,
    /// Per-source state.
    pub sources: Vec<RuleSourceState>,
    /// Recent third-failure alerts.
    pub alerts: Vec<RuleAlert>,
}

/// A consistent read of the counters for one API response.
#[derive(Debug, Clone, Copy, Default)]
pub struct Snapshot {
    /// See [`Telemetry::events_total`].
    pub events_total: u64,
    /// Alert events queued.
    pub alerts_total: u64,
    /// Protocol anomaly alerts admitted by the gate (recorded before
    /// queueing, includes pressure drops).
    pub anomaly_alerts_total: u64,
    /// Protocol anomaly events rejected as disabled or filtered.
    pub anomaly_filtered_total: u64,
    /// Protocol anomaly events dropped by the dedupe window.
    pub anomaly_deduped_total: u64,
    /// Protocol anomaly events rejected by the per-minute cap.
    pub anomaly_rate_limited_total: u64,
    /// Admitted protocol anomaly alerts dropped because the queue was full.
    pub anomaly_pressure_dropped_total: u64,
    /// Flow events queued.
    pub flows_total: u64,
    /// Stats records queued.
    pub stats_total: u64,
    /// Parse errors.
    pub parse_errors: u64,
    /// Oversized lines.
    pub truncated_lines: u64,
    /// Events dropped under queue pressure.
    pub dropped_under_pressure: u64,
    /// Spool batches written.
    pub spooled_batches: u64,
    /// Spool batches replayed.
    pub replayed_batches: u64,
    /// Queue depth.
    pub queue_depth: u64,
    /// Queue capacity.
    pub queue_capacity: u64,
    /// Bytes currently held by the spool directory.
    pub spool_bytes: u64,
    /// Files currently in the spool directory.
    pub spool_files: u64,
    /// Non-alert rows dropped because the spool was full.
    pub spool_dropped_non_alert: u64,
    /// How often the writer stopped reading to apply backpressure.
    pub spool_backpressure_count: u64,
    /// Spool writes that failed at the filesystem level.
    pub spool_write_failures: u64,
    /// Corrupt spool files quarantined as `.bad`.
    pub spool_corrupt_files: u64,
    /// EVE socket connections rejected by the peer-uid check.
    pub rejected_peers: u64,
    /// Syslog messages delivered to the collector.
    pub syslog_sent: u64,
    /// Syslog messages dropped because the queue was full.
    pub syslog_dropped: u64,
    /// Syslog messages dropped because the sender was closed/stopped.
    pub syslog_closed: u64,
    /// Syslog messages discarded after every retry failed.
    pub syslog_send_failures: u64,
    /// EVE socket state.
    pub eve_connected: bool,
    /// ClickHouse write state.
    pub clickhouse_healthy: bool,
    /// Latest Suricata counters, `None` before the first `stats` record.
    pub capture: Option<CaptureCounters>,
    /// Time the EVE consumer last accepted any event; `None` before the first.
    pub last_event_at: Option<DateTime<Utc>>,
    /// Average packets/s over the interval between the two most recent
    /// `stats` records; a window average, not instantaneous pps. `None` until
    /// two records with a positive time delta and monotonic packet counter
    /// have been seen.
    pub capture_pps: Option<f64>,
}

impl Telemetry {
    /// Build the counters for a queue of `queue_capacity` rows.
    #[must_use]
    pub fn new(queue_capacity: u64) -> Self {
        Self {
            events_total: AtomicU64::new(0),
            alerts_total: AtomicU64::new(0),
            anomaly_alerts_total: AtomicU64::new(0),
            anomaly_filtered_total: AtomicU64::new(0),
            anomaly_deduped_total: AtomicU64::new(0),
            anomaly_rate_limited_total: AtomicU64::new(0),
            anomaly_pressure_dropped_total: AtomicU64::new(0),
            flows_total: AtomicU64::new(0),
            stats_total: AtomicU64::new(0),
            parse_errors: AtomicU64::new(0),
            truncated_lines: AtomicU64::new(0),
            dropped_under_pressure: AtomicU64::new(0),
            spooled_batches: AtomicU64::new(0),
            replayed_batches: AtomicU64::new(0),
            queue_depth: AtomicU64::new(0),
            queue_capacity,
            spool_bytes: AtomicU64::new(0),
            spool_files: AtomicU64::new(0),
            spool_dropped_non_alert: AtomicU64::new(0),
            spool_backpressure_count: AtomicU64::new(0),
            spool_write_failures: AtomicU64::new(0),
            spool_corrupt_files: AtomicU64::new(0),
            rejected_peers: AtomicU64::new(0),
            syslog_sent: AtomicU64::new(0),
            syslog_dropped: AtomicU64::new(0),
            syslog_closed: AtomicU64::new(0),
            syslog_send_failures: AtomicU64::new(0),
            eve_connected: AtomicBool::new(false),
            clickhouse_healthy: AtomicBool::new(true),
            capture: RwLock::new(None),
            last_event_micros: AtomicI64::new(0),
            capture_pps_bits: AtomicU64::new(PPS_NONE),
            rules: RwLock::new(RuleState::default()),
        }
    }

    /// Count one event of any kind and remember its arrival time.
    pub fn record_event(&self) {
        self.events_total.fetch_add(1, Ordering::Relaxed);
        self.last_event_micros
            .store(Utc::now().timestamp_micros(), Ordering::Relaxed);
    }

    /// Count one queued alert.
    pub fn record_alert(&self) {
        self.alerts_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one protocol anomaly alert admitted by the gate (recorded before
    /// queueing, includes pressure drops).
    pub fn record_anomaly_alert(&self) {
        self.anomaly_alerts_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one protocol anomaly event rejected as disabled or filtered.
    pub fn record_anomaly_filtered(&self) {
        self.anomaly_filtered_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one protocol anomaly event dropped by the dedupe window.
    pub fn record_anomaly_deduped(&self) {
        self.anomaly_deduped_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one protocol anomaly event rejected by the per-minute cap.
    pub fn record_anomaly_rate_limited(&self) {
        self.anomaly_rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one admitted protocol anomaly alert dropped because the queue
    /// was full.
    pub fn record_anomaly_pressure_drop(&self) {
        self.anomaly_pressure_dropped_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one queued flow.
    pub fn record_flow(&self) {
        self.flows_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one queued stats record.
    pub fn record_stats_event(&self) {
        self.stats_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one unparsable line.
    pub fn record_parse_error(&self) {
        self.parse_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one line dropped by the length cap.
    pub fn record_truncated_line(&self) {
        self.truncated_lines.fetch_add(1, Ordering::Relaxed);
    }

    /// How many lines have been dropped by the length cap so far.
    #[must_use]
    pub fn truncated_total(&self) -> u64 {
        self.truncated_lines.load(Ordering::Relaxed)
    }

    /// Count one event dropped because the queue was full.
    pub fn record_pressure_drop(&self) {
        self.dropped_under_pressure.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one batch handed to the spool directory.
    pub fn record_spooled_batch(&self) {
        self.spooled_batches.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one spool batch replayed into ClickHouse.
    pub fn record_replayed_batch(&self) {
        self.replayed_batches.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of batches spooled so far.
    #[must_use]
    pub fn spooled_batches_total(&self) -> u64 {
        self.spooled_batches.load(Ordering::Relaxed)
    }

    /// Number of failed spool writes so far.
    #[must_use]
    pub fn spool_write_failures_total(&self) -> u64 {
        self.spool_write_failures.load(Ordering::Relaxed)
    }

    /// Publish the current queue depth.
    pub fn set_queue_depth(&self, depth: u64) {
        self.queue_depth.store(depth, Ordering::Relaxed);
    }

    /// Publish the current spool size and file count.
    pub fn set_spool_stats(&self, bytes: u64, files: u64) {
        self.spool_bytes.store(bytes, Ordering::Relaxed);
        self.spool_files.store(files, Ordering::Relaxed);
    }

    /// Count non-alert rows dropped because the spool was full.
    pub fn record_spool_dropped_non_alert(&self, rows: u64) {
        self.spool_dropped_non_alert
            .fetch_add(rows, Ordering::Relaxed);
    }

    /// Count one transition into spool backpressure.
    pub fn record_spool_backpressure(&self) {
        self.spool_backpressure_count
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one failed spool write.
    pub fn record_spool_write_failure(&self) {
        self.spool_write_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one corrupt spool file quarantined as `.bad`.
    pub fn record_spool_corrupt_file(&self) {
        self.spool_corrupt_files.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one EVE socket connection rejected by the peer-uid check.
    pub fn record_rejected_peer(&self) {
        self.rejected_peers.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of EVE peers rejected so far.
    #[must_use]
    pub fn rejected_peers_total(&self) -> u64 {
        self.rejected_peers.load(Ordering::Relaxed)
    }

    /// Count one syslog message handed to the collector.
    pub fn record_syslog_sent(&self) {
        self.syslog_sent.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of syslog messages delivered so far.
    #[must_use]
    pub fn syslog_sent_total(&self) -> u64 {
        self.syslog_sent.load(Ordering::Relaxed)
    }

    /// Count one syslog message dropped because the queue was full.
    pub fn record_syslog_drop(&self) {
        self.syslog_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of syslog messages dropped because the queue was full.
    #[must_use]
    pub fn syslog_dropped_total(&self) -> u64 {
        self.syslog_dropped.load(Ordering::Relaxed)
    }

    /// Count syslog messages dropped because the sender was closed/stopped.
    pub fn record_syslog_closed(&self, count: u64) {
        self.syslog_closed.fetch_add(count, Ordering::Relaxed);
    }

    /// Number of syslog messages dropped because the sender was closed.
    #[must_use]
    pub fn syslog_closed_total(&self) -> u64 {
        self.syslog_closed.load(Ordering::Relaxed)
    }

    /// Count one syslog message discarded after every retry failed.
    pub fn record_syslog_send_failure(&self) {
        self.syslog_send_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Number of syslog messages discarded after every retry failed.
    #[must_use]
    pub fn syslog_send_failures_total(&self) -> u64 {
        self.syslog_send_failures.load(Ordering::Relaxed)
    }

    /// Publish the EVE socket state.
    pub fn set_eve_connected(&self, connected: bool) {
        self.eve_connected.store(connected, Ordering::Relaxed);
    }

    /// Publish the ClickHouse write state.
    pub fn set_clickhouse_healthy(&self, healthy: bool) {
        self.clickhouse_healthy.store(healthy, Ordering::Relaxed);
    }

    /// Store the latest Suricata counters and recompute the window pps from
    /// the previous record.
    pub async fn record_capture(&self, counters: CaptureCounters) {
        let mut guard = self.capture.write().await;
        let pps = guard
            .as_ref()
            .and_then(|previous| window_pps(previous, &counters));
        self.capture_pps_bits
            .store(pps.map_or(PPS_NONE, f64::to_bits), Ordering::Relaxed);
        *guard = Some(counters);
    }

    /// Publish the next scheduled rule update.
    pub async fn set_rules_next_run(&self, next_run: Option<DateTime<Utc>>) {
        self.rules.write().await.next_run = next_run;
    }

    /// Replace the rule-management state, keeping the alert history.
    pub async fn set_rules_state(&self, mut state: RuleState) {
        let mut current = self.rules.write().await;
        state.alerts = current.alerts.clone();
        *current = state;
    }

    /// Remember a third-failure alert, keeping the last 10.
    pub async fn record_rule_alert(&self, alert: RuleAlert) {
        let mut state = self.rules.write().await;
        state.alerts.push(alert);
        let excess = state.alerts.len().saturating_sub(10);
        if excess > 0 {
            state.alerts.drain(..excess);
        }
    }

    /// Read the rule-management state.
    pub async fn rules_state(&self) -> RuleState {
        self.rules.read().await.clone()
    }

    /// Read every counter for one API response.
    pub async fn snapshot(&self) -> Snapshot {
        // `record_capture` updates the counters and the derived pps under the
        // same write lock; reading both under the read lock yields a
        // consistent pair.
        let capture_guard = self.capture.read().await;
        let capture = *capture_guard;
        let pps_bits = self.capture_pps_bits.load(Ordering::Relaxed);
        drop(capture_guard);
        Snapshot {
            events_total: self.events_total.load(Ordering::Relaxed),
            alerts_total: self.alerts_total.load(Ordering::Relaxed),
            anomaly_alerts_total: self.anomaly_alerts_total.load(Ordering::Relaxed),
            anomaly_filtered_total: self.anomaly_filtered_total.load(Ordering::Relaxed),
            anomaly_deduped_total: self.anomaly_deduped_total.load(Ordering::Relaxed),
            anomaly_rate_limited_total: self.anomaly_rate_limited_total.load(Ordering::Relaxed),
            anomaly_pressure_dropped_total: self
                .anomaly_pressure_dropped_total
                .load(Ordering::Relaxed),
            flows_total: self.flows_total.load(Ordering::Relaxed),
            stats_total: self.stats_total.load(Ordering::Relaxed),
            parse_errors: self.parse_errors.load(Ordering::Relaxed),
            truncated_lines: self.truncated_lines.load(Ordering::Relaxed),
            dropped_under_pressure: self.dropped_under_pressure.load(Ordering::Relaxed),
            spooled_batches: self.spooled_batches.load(Ordering::Relaxed),
            replayed_batches: self.replayed_batches.load(Ordering::Relaxed),
            queue_depth: self.queue_depth.load(Ordering::Relaxed),
            queue_capacity: self.queue_capacity,
            spool_bytes: self.spool_bytes.load(Ordering::Relaxed),
            spool_files: self.spool_files.load(Ordering::Relaxed),
            spool_dropped_non_alert: self.spool_dropped_non_alert.load(Ordering::Relaxed),
            spool_backpressure_count: self.spool_backpressure_count.load(Ordering::Relaxed),
            spool_write_failures: self.spool_write_failures.load(Ordering::Relaxed),
            spool_corrupt_files: self.spool_corrupt_files.load(Ordering::Relaxed),
            rejected_peers: self.rejected_peers.load(Ordering::Relaxed),
            syslog_sent: self.syslog_sent.load(Ordering::Relaxed),
            syslog_dropped: self.syslog_dropped.load(Ordering::Relaxed),
            syslog_closed: self.syslog_closed.load(Ordering::Relaxed),
            syslog_send_failures: self.syslog_send_failures.load(Ordering::Relaxed),
            eve_connected: self.eve_connected.load(Ordering::Relaxed),
            clickhouse_healthy: self.clickhouse_healthy.load(Ordering::Relaxed),
            capture,
            last_event_at: {
                let micros = self.last_event_micros.load(Ordering::Relaxed);
                if micros > 0 {
                    DateTime::<Utc>::from_timestamp_micros(micros)
                } else {
                    None
                }
            },
            capture_pps: if pps_bits == PPS_NONE {
                None
            } else {
                Some(f64::from_bits(pps_bits))
            },
        }
    }
}

/// Packets per second over the interval between two `stats` records.
///
/// Returns `None` when time did not advance or the cumulative packet counter
/// decreased (Suricata restarted), so a stale value is never reported.
fn window_pps(previous: &CaptureCounters, current: &CaptureCounters) -> Option<f64> {
    let elapsed = current
        .observed_at
        .signed_duration_since(previous.observed_at);
    let seconds = elapsed.num_microseconds()? as f64 / 1_000_000.0;
    if !seconds.is_finite() || seconds <= 0.0 {
        return None;
    }
    let delta = current
        .kernel_packets
        .checked_sub(previous.kernel_packets)?;
    Some(delta as f64 / seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn counters_and_capture_snapshot_round_trip() {
        let telemetry = Telemetry::new(16);
        telemetry.record_event();
        telemetry.record_alert();
        telemetry.record_anomaly_alert();
        telemetry.record_anomaly_filtered();
        telemetry.record_anomaly_deduped();
        telemetry.record_anomaly_rate_limited();
        telemetry.record_anomaly_pressure_drop();
        telemetry.record_truncated_line();
        telemetry.record_pressure_drop();
        telemetry.record_spool_corrupt_file();
        telemetry.record_rejected_peer();
        telemetry.record_syslog_sent();
        telemetry.record_syslog_drop();
        telemetry.record_syslog_closed(1);
        telemetry.record_syslog_send_failure();
        telemetry.set_eve_connected(true);
        telemetry
            .record_capture(CaptureCounters {
                observed_at: Utc::now(),
                uptime_seconds: 42,
                kernel_packets: 100,
                kernel_drops: 1,
                kernel_ifdrops: 0,
                decode_errors: 2,
                capture_errors: 0,
                eve_events: 9,
                eve_lag_ms: 12,
                insert_queue_depth: 3,
                clickhouse_parts: 0,
            })
            .await;

        let snapshot = telemetry.snapshot().await;
        assert!(snapshot.last_event_at.is_some());
        assert_eq!(
            snapshot.capture_pps, None,
            "one stats record is not a window"
        );
        assert_eq!(snapshot.events_total, 1);
        assert_eq!(snapshot.alerts_total, 1);
        assert_eq!(snapshot.anomaly_alerts_total, 1);
        assert_eq!(snapshot.anomaly_filtered_total, 1);
        assert_eq!(snapshot.anomaly_deduped_total, 1);
        assert_eq!(snapshot.anomaly_rate_limited_total, 1);
        assert_eq!(snapshot.anomaly_pressure_dropped_total, 1);
        assert_eq!(snapshot.truncated_lines, 1);
        assert_eq!(snapshot.dropped_under_pressure, 1);
        assert_eq!(snapshot.spool_corrupt_files, 1);
        assert_eq!(snapshot.rejected_peers, 1);
        assert_eq!(snapshot.syslog_sent, 1);
        assert_eq!(snapshot.syslog_dropped, 1);
        assert_eq!(snapshot.syslog_closed, 1);
        assert_eq!(snapshot.syslog_send_failures, 1);
        assert_eq!(snapshot.queue_capacity, 16);
        assert!(snapshot.eve_connected);
        let capture = snapshot.capture.expect("capture counters");
        assert_eq!(capture.uptime_seconds, 42);
        assert_eq!(capture.kernel_drops, 1);
        assert_eq!(capture.eve_lag_ms, 12);

        telemetry
            .set_rules_state(RuleState {
                enabled: true,
                current_version: Some("v1".to_owned()),
                sources: vec![RuleSourceState {
                    name: "et/open".to_owned(),
                    status: "success".to_owned(),
                    ..RuleSourceState::default()
                }],
                ..RuleState::default()
            })
            .await;
        telemetry
            .record_rule_alert(RuleAlert {
                source: "et/open".to_owned(),
                consecutive_failures: 3,
                last_error: "boom".to_owned(),
                next_retry: None,
            })
            .await;
        let state = telemetry.rules_state().await;
        assert_eq!(state.current_version.as_deref(), Some("v1"));
        assert_eq!(state.sources[0].name, "et/open");
        assert_eq!(state.alerts.len(), 1);
        assert_eq!(state.alerts[0].consecutive_failures, 3);
    }

    fn counters(at: DateTime<Utc>, packets: u64, lag_ms: u32) -> CaptureCounters {
        CaptureCounters {
            observed_at: at,
            uptime_seconds: 10,
            kernel_packets: packets,
            kernel_drops: 0,
            kernel_ifdrops: 0,
            decode_errors: 0,
            capture_errors: 0,
            eve_events: 0,
            eve_lag_ms: lag_ms,
            insert_queue_depth: 0,
            clickhouse_parts: 0,
        }
    }

    #[tokio::test]
    async fn capture_pps_uses_the_window_between_the_last_two_stats() {
        let telemetry = Telemetry::new(16);
        let start = chrono::Utc::now();
        telemetry.record_capture(counters(start, 1000, 0)).await;
        assert_eq!(telemetry.snapshot().await.capture_pps, None);

        let second = start + chrono::Duration::seconds(2);
        telemetry.record_capture(counters(second, 3000, 5)).await;
        let snapshot = telemetry.snapshot().await;
        let pps = snapshot.capture_pps.expect("window pps after two stats");
        assert!((pps - 1000.0).abs() < 1e-6, "pps={pps}");
        assert_eq!(snapshot.capture.expect("capture").eve_lag_ms, 5);

        // A restarted Suricata (counter reset) yields no misleading rate.
        let third = second + chrono::Duration::seconds(1);
        telemetry.record_capture(counters(third, 50, 1)).await;
        assert_eq!(telemetry.snapshot().await.capture_pps, None);
    }
}
