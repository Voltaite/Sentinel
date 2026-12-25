//! Process health, sensor metadata and the PCAP counter hand-off.

use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use utoipa::ToSchema;

use crate::observe::{
    self, ActiveAlert, ClickHouseStorageReport, DiskTargetStatus, MemcapReport, REQUIRED_TABLES,
    RulesSummary, SENSOR_STATS_TABLE,
};
use crate::pcap::{PcapMetrics, PcapSnapshot};
use crate::server::AppState;
use crate::telemetry::Snapshot;

use super::rfc3339;

/// How long `/api/v1/health` waits for ClickHouse before reporting `degraded`.
const CLICKHOUSE_HEALTH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// PCAP counters handed over by `serve`.
///
/// `PcapService` owns its metrics and `AppState` has no field for them; the
/// server calls [`install_pcap_metrics`] once right after
/// `PcapService::start`. Until that call the `/sensor` response reports
/// `pcap: null`, which is why the counters are optional instead of zeroed:
/// zero would look like a healthy extractor that never ran.
static PCAP_METRICS: OnceLock<Arc<PcapMetrics>> = OnceLock::new();

/// Register the PCAP counters once, at startup.
///
/// Called from `server::serve` with `PcapService::metrics()`. A second call is
/// ignored, so a test that builds its own `AppState` cannot replace the
/// process-wide handle.
pub fn install_pcap_metrics(metrics: Arc<PcapMetrics>) {
    let _ = PCAP_METRICS.set(metrics);
}

/// `/sensor` directory scans are cached briefly so repeated polling does not
/// walk large flows/ring trees on every request.
const PCAP_USAGE_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
struct CachedPcapUsage {
    flows_key: String,
    ring_key: String,
    captured_at: Instant,
    flows: crate::pcap::DirectoryUsage,
    ring: crate::pcap::DirectoryUsage,
}

#[derive(Default)]
struct PcapUsageCache {
    slot: Mutex<Option<CachedPcapUsage>>,
}

impl PcapUsageCache {
    fn lookup(
        &self,
        flows_key: &str,
        ring_key: &str,
        now: Instant,
    ) -> Option<(crate::pcap::DirectoryUsage, crate::pcap::DirectoryUsage)> {
        let guard = self
            .slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slot = guard.as_ref()?;
        if slot.flows_key == flows_key
            && slot.ring_key == ring_key
            && now.saturating_duration_since(slot.captured_at) < PCAP_USAGE_CACHE_TTL
        {
            Some((slot.flows, slot.ring))
        } else {
            None
        }
    }

    fn store(
        &self,
        flows_key: String,
        ring_key: String,
        captured_at: Instant,
        flows: crate::pcap::DirectoryUsage,
        ring: crate::pcap::DirectoryUsage,
    ) {
        let mut guard = self
            .slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(CachedPcapUsage {
            flows_key,
            ring_key,
            captured_at,
            flows,
            ring,
        });
    }
}

static PCAP_USAGE_CACHE: LazyLock<PcapUsageCache> = LazyLock::new(PcapUsageCache::default);

/// `GET /api/v1/health` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct HealthResponse {
    /// `ok` when ClickHouse is reachable and migrated, `degraded` otherwise.
    #[schema(example = "ok")]
    pub status: String,
    /// Binary version.
    #[schema(example = "1.0.0")]
    pub version: String,
    /// `ok` when ClickHouse answers, `degraded` when it does not.
    #[schema(example = "ok")]
    pub clickhouse: String,
    /// Whether the tables this API needs exist. `false` means the migration
    /// has not run (yet); `/api/v1/alerts` would fail with 500.
    pub schema_ready: bool,
    /// Seconds since the process started.
    pub uptime_seconds: u64,
}

/// `GET /api/v1/sensor` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SensorResponse {
    /// Configured `sensor.id`.
    pub id: String,
    /// Configured `sensor.interface` (or `capture.interface` when set).
    pub interface: String,
    /// Binary version.
    pub version: String,
    /// ClickHouse database the sensor writes to.
    pub clickhouse_database: String,
    /// Capture engine and the latest Suricata counters.
    pub capture: CaptureStatus,
    /// Resident pipeline counters.
    pub ingest: IngestStatus,
    /// Spool directory pressure and drop counters.
    pub spool: SpoolStatus,
    /// ClickHouse reachability and schema state.
    pub storage: StorageStatus,
    /// PCAP extraction counters; `null` when `pcap.mode = off` or the PCAP
    /// service is not running.
    pub pcap: Option<PcapStatus>,
    /// Effective PCAP mode, retention/ring policy and current directory
    /// occupancy (always present, including when `pcap` is `null`).
    pub pcap_policy: PcapPolicyStatus,
    /// Time the EVE consumer last accepted any event, RFC 3339; `null` before
    /// the first event.
    pub last_event_at: Option<String>,
    /// EVE lag from the latest `stats` event in milliseconds; `null` before
    /// the first stats record.
    pub eve_lag_ms: Option<u32>,
    /// Average packets/s over the interval between the two most recent
    /// Suricata `stats` records (a window average, not instantaneous pps);
    /// `null` until two records have been seen.
    pub capture_pps: Option<f64>,
    /// Whether the capture interface is up according to sysfs; `null` when
    /// the state could not be read in time.
    pub interface_up: Option<bool>,
    /// Filesystem usage of `paths.data_dir`; `null` when `df -Pk` failed.
    pub disk: Option<DiskStatus>,
    /// Distinct filesystem targets for `paths.data_dir`, `pcap.flows_dir` and
    /// the resolved ring directory.
    pub disks: Vec<DiskTargetStatus>,
    /// Flow/stream memcap status; `not_collected` while the schema has no
    /// memcap columns.
    pub memcap: MemcapReport,
    /// ClickHouse `system.parts` / `system.disks` metrics.
    pub clickhouse_storage: ClickHouseStorageReport,
    /// Rule version, loaded rule count and last update summary; `null` when
    /// the status read timed out.
    pub rules: Option<RulesSummary>,
    /// Active operational alerts (PLAN.md §6.12).
    pub alerts: Vec<ActiveAlert>,
}

/// Filesystem usage of the sensor data directory.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct DiskStatus {
    /// Path whose filesystem was measured.
    pub path: String,
    /// Filesystem size in bytes.
    pub total_bytes: u64,
    /// Bytes in use.
    pub used_bytes: u64,
    /// Bytes available.
    pub free_bytes: u64,
    /// Used percentage in `0..=100`.
    pub used_percent: f64,
    /// Alert threshold percentage from `pcap.disk_high_watermark`.
    pub alert_threshold_percent: f64,
}

impl DiskStatus {
    fn from_target(target: &DiskTargetStatus, path: &str) -> Option<Self> {
        Some(Self {
            path: path.to_owned(),
            total_bytes: target.total_bytes?,
            used_bytes: target.used_bytes?,
            free_bytes: target.free_bytes?,
            used_percent: target.used_percent?,
            alert_threshold_percent: target.threshold_ratio * 100.0,
        })
    }
}

/// Capture engine state and the last Suricata `stats` record.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct CaptureStatus {
    /// Interface Suricata captures on.
    pub interface: String,
    /// Configured engine: `auto`, `af-xdp` or `af-packet`.
    pub mode: String,
    /// Whether the EVE socket is connected.
    pub eve_connected: bool,
    /// Suricata uptime in seconds from the last `stats` record; `0` before the
    /// first one.
    pub uptime_seconds: u64,
    /// Time of the last `stats` record, RFC 3339; `null` before the first one.
    pub stats_at: Option<String>,
    /// Packets captured by the kernel.
    pub kernel_packets: u64,
    /// Packets dropped because the capture ring was full.
    pub kernel_drops: u64,
    /// Packets dropped by the interface.
    pub kernel_ifdrops: u64,
    /// Decode errors.
    pub decode_errors: u64,
    /// Bandwidth in bits per second; always `null` because Suricata decoder
    /// byte counters are not mapped into `sensor_stats` or telemetry.
    pub bandwidth_bps: Option<u64>,
    /// `sensor_stats.eve_events` from the latest stats record; `null` before
    /// the first record.
    pub eve_events: Option<u64>,
    /// `sensor_stats.insert_queue_depth` from the latest stats record.
    pub insert_queue_depth: Option<u32>,
    /// `sensor_stats.clickhouse_parts` column value from the latest stats
    /// record (currently always `0`; the pipeline does not observe it there).
    pub clickhouse_parts: Option<u32>,
}

/// Counters of the resident EVE → ClickHouse pipeline.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct IngestStatus {
    /// Last ClickHouse write succeeded.
    pub clickhouse_healthy: bool,
    /// EVE events read since startup.
    pub events_total: u64,
    /// Alert events queued since startup.
    pub alerts_total: u64,
    /// Protocol anomaly alerts admitted by the gate since startup (recorded
    /// before queueing, includes pressure drops).
    pub anomaly_alerts_total: u64,
    /// Protocol anomaly events rejected as disabled or filtered since startup.
    pub anomaly_filtered_total: u64,
    /// Protocol anomaly events dropped by the dedupe window since startup.
    pub anomaly_deduped_total: u64,
    /// Protocol anomaly events rejected by the per-minute cap since startup.
    pub anomaly_rate_limited_total: u64,
    /// Admitted protocol anomaly alerts dropped because the queue was full
    /// since startup.
    pub anomaly_pressure_dropped_total: u64,
    /// Flow events queued since startup.
    pub flows_total: u64,
    /// `stats` records queued since startup.
    pub stats_total: u64,
    /// Lines that failed to parse.
    pub parse_errors: u64,
    /// Lines dropped by `ingest.eve_max_line_bytes`.
    pub truncated_lines: u64,
    /// Non-alert events dropped because the queue was full.
    pub dropped_under_pressure: u64,
    /// Batches written to `storage.clickhouse.spool_dir`.
    pub spooled_batches: u64,
    /// Spool batches replayed after ClickHouse recovered.
    pub replayed_batches: u64,
    /// Current queue depth.
    pub queue_depth: u64,
    /// Configured queue capacity.
    pub queue_capacity: u64,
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
}

/// Spool directory state (PLAN.md §6.1 backpressure).
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SpoolStatus {
    /// Bytes currently held by spool files.
    pub bytes: u64,
    /// Files currently in the spool directory.
    pub files: u64,
    /// Corrupt spool files quarantined as `.bad`.
    pub corrupt_files: u64,
    /// Non-alert rows dropped because the spool was full.
    pub dropped_non_alert: u64,
    /// How often the writer stopped reading to apply backpressure.
    pub backpressure_count: u64,
    /// Spool writes that failed at the filesystem level.
    pub write_failures: u64,
    /// Configured byte budget (`storage.clickhouse.spool_max_bytes`).
    pub max_bytes: u64,
    /// Configured file budget (`storage.clickhouse.spool_max_files`).
    pub max_files: u64,
}

/// ClickHouse reachability and schema state.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct StorageStatus {
    /// `ok` or `degraded`, the same value `/health` reports.
    pub clickhouse: String,
    /// Whether the tables this API needs exist.
    pub schema_ready: bool,
    /// Timeout every API query uses, in milliseconds.
    pub operation_timeout_ms: u64,
}

/// PCAP extraction counters.
#[derive(Debug, Clone, Copy, serde::Serialize, ToSchema)]
pub struct PcapStatus {
    /// Alerts handed to the extraction queue.
    pub queued: u64,
    /// Alerts whose extraction was skipped because the queue was full.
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
    /// Extractions that failed.
    pub extraction_failures: u64,
    /// Flow files deleted by retention.
    pub retention_deleted_files: u64,
    /// Flow bytes deleted by retention.
    pub retention_deleted_bytes: u64,
    /// Ring files deleted by retention (`pcap.mode = all`).
    pub retention_ring_deleted_files: u64,
    /// Ring bytes deleted by retention (`pcap.mode = all`).
    pub retention_ring_deleted_bytes: u64,
    /// Retention passes that failed.
    pub retention_failures: u64,
}

impl From<PcapSnapshot> for PcapStatus {
    fn from(snapshot: PcapSnapshot) -> Self {
        Self {
            queued: snapshot.queued,
            queue_full_drops: snapshot.queue_full_drops,
            written_files: snapshot.written_files,
            reused_files: snapshot.reused_files,
            rows_written: snapshot.rows_written,
            packets: snapshot.packets,
            truncated: snapshot.truncated,
            no_packets: snapshot.no_packets,
            extraction_failures: snapshot.extraction_failures,
            retention_deleted_files: snapshot.retention_deleted_files,
            retention_deleted_bytes: snapshot.retention_deleted_bytes,
            retention_ring_deleted_files: snapshot.retention_ring_deleted_files,
            retention_ring_deleted_bytes: snapshot.retention_ring_deleted_bytes,
            retention_failures: snapshot.retention_failures,
        }
    }
}

/// Effective PCAP mode, retention policy, ring limits and directory occupancy.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct PcapPolicyStatus {
    /// Effective mode of the running PCAP tasks: `alerts`, `all` or `off`.
    pub mode: String,
    /// Effective mode of the applied configuration; differs from `mode` until
    /// the service is restarted after a mode change.
    pub configured_mode: String,
    /// Whether non-hot PCAP settings (mode, directories, rendered ring limits)
    /// differ between the running service and the applied configuration, so a
    /// `sentinel serve` restart is needed.
    pub restart_required: bool,
    /// Days after which retained ring/flow files are deleted.
    pub retention_days: u32,
    /// Filesystem usage ratio above which retention deletes oldest files and
    /// extraction stops.
    pub disk_high_watermark: f64,
    /// Cap for one extracted flow capture.
    pub per_flow_max_bytes: u64,
    /// Seconds of context kept before the trigger packet.
    pub extract_before_sec: u32,
    /// Seconds of context kept after the trigger packet.
    pub extract_after_sec: u32,
    /// Directory holding extracted per-flow captures (absolutised).
    pub flows_dir: String,
    /// Bytes currently stored under `flows_dir`.
    pub flows_bytes: u64,
    /// `*.pcap.zst` files currently under `flows_dir`.
    pub flows_files: u64,
    /// Configured flow budget (`pcap.max_bytes`).
    pub flows_max_bytes: u64,
    /// Effective ring directory (absolutised).
    pub ring_dir: String,
    /// Bytes of top-level `*.pcap` files in `ring_dir`.
    pub ring_bytes: u64,
    /// Top-level `*.pcap` files in `ring_dir`.
    pub ring_files: u64,
    /// Configured ring retention budget (`pcap.ring_budget_bytes`).
    pub ring_budget_bytes: u64,
    /// Rendered pcap-log per-file size limit (`pcap.ring_file_bytes`).
    pub ring_file_bytes: u64,
    /// Rendered pcap-log files per worker (`pcap.ring_max_files`).
    pub ring_max_files: u32,
    /// Whether ring cleanup runs (only in effective mode `all`).
    pub ring_cleanup_enabled: bool,
}

/// ClickHouse answers and the schema is migrated.
///
/// `/health` keeps its six-table contract; `/sensor` additionally requires
/// `sensor_stats`, matching the CLI `sensor status` schema check. Ping and the
/// table check share one [`CLICKHOUSE_HEALTH_TIMEOUT`] deadline so a slow
/// dependency cannot add two sequential 2s waits.
async fn storage_status_with_required(
    state: &AppState,
    require_sensor_stats: bool,
) -> (bool, bool) {
    let deadline = tokio::time::Instant::now() + CLICKHOUSE_HEALTH_TIMEOUT;
    let reachable = matches!(
        tokio::time::timeout_at(deadline, state.store.ping()).await,
        Ok(Ok(()))
    );
    if !reachable {
        return (false, false);
    }
    if tokio::time::Instant::now() >= deadline {
        return (true, false);
    }

    #[derive(Debug, clickhouse::Row, Deserialize)]
    struct CountRow {
        n: u64,
    }

    let mut expected: Vec<&str> = REQUIRED_TABLES.to_vec();
    if require_sensor_stats {
        expected.push(SENSOR_STATS_TABLE);
    }
    let tables = format!(
        "SELECT count() AS n FROM system.tables \
         WHERE database = currentDatabase() AND name IN ({})",
        expected
            .iter()
            .map(|name| format!("'{name}'"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let schema_ready = matches!(
        tokio::time::timeout_at(
            deadline,
            state
                .store
                .client()
                .query(&tables)
                .fetch_one::<CountRow>()
        )
        .await,
        Ok(Ok(CountRow { n })) if n >= expected.len() as u64
    );
    (true, schema_ready)
}

async fn storage_status(state: &AppState) -> (bool, bool) {
    storage_status_with_required(state, false).await
}

/// Liveness and dependency status.
///
/// Answers 503 with `status: "degraded"` when ClickHouse does not answer or
/// the schema is missing: a probe must not report a sensor as healthy while
/// every data endpoint is failing. The old implementation only pinged, which
/// stayed `ok` on a fresh install before the migration ran.
#[utoipa::path(
    get,
    path = "/api/v1/health",
    tag = "system",
    responses(
        (status = 200, description = "Process is serving requests and ClickHouse is ready", body = HealthResponse),
        (status = 503, description = "ClickHouse is unreachable or not migrated", body = HealthResponse)
    )
)]
pub async fn health(State(state): State<AppState>) -> Response {
    let (reachable, schema_ready) = storage_status(&state).await;
    let status = if reachable && schema_ready {
        "ok"
    } else {
        "degraded"
    };
    let body = HealthResponse {
        status: status.to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        clickhouse: if reachable { "ok" } else { "degraded" }.to_owned(),
        schema_ready,
        uptime_seconds: state.started.elapsed().as_secs(),
    };
    let code = if reachable && schema_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(body)).into_response()
}

/// Sensor identity, pipeline counters and dependency state.
#[utoipa::path(
    get,
    path = "/api/v1/sensor",
    tag = "system",
    responses(
        (status = 200, description = "Configured sensor", body = SensorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn sensor(State(state): State<AppState>) -> Json<SensorResponse> {
    let snapshot: Snapshot = state.telemetry.snapshot().await;
    // Hot-applied configuration (settings apply) must win over the config the
    // process started with; `applied_config` is a lock-free ArcSwap load.
    let config = state.settings.applied_config();
    let now = Utc::now();
    // Run dependency probes concurrently: the ClickHouse ping/table probe
    // (sharing one 2s deadline), host/rules/geoip reads. Storage metrics
    // (`system.parts`/`system.disks`) are queried only when ClickHouse and the
    // required schema are ready, using the remaining slice of the same 2s
    // budget so the whole ClickHouse path stays bounded by one timeout.
    let (storage_probe, host, rules, geoip) = tokio::join!(
        async {
            let started = std::time::Instant::now();
            let ready = storage_status_with_required(&state, true).await;
            (ready, started.elapsed())
        },
        observe::host_snapshot(config.as_ref()),
        observe::rules_summary_async((*config).clone()),
        observe::geoip_summary_for_api(state.auth.pool(), &config.geoip, now),
    );
    let ((clickhouse_ok, schema_ready), probe_elapsed) = storage_probe;
    let clickhouse_storage = if clickhouse_ok && schema_ready {
        let remaining = CLICKHOUSE_HEALTH_TIMEOUT.saturating_sub(probe_elapsed);
        if remaining.is_zero() {
            ClickHouseStorageReport::not_collected(Some(observe::summarize_clickhouse_error(
                "ClickHouse timeout",
            )))
        } else {
            let mut report =
                observe::collect_clickhouse_storage(&state.store, remaining, config.as_ref()).await;
            // API responses to viewers carry only a coarse category summary;
            // the detailed (already redacted) diagnostic stays in the CLI
            // report.
            report.error = report
                .error
                .as_deref()
                .map(observe::summarize_clickhouse_error);
            report
        }
    } else if !clickhouse_ok {
        ClickHouseStorageReport::not_collected(Some("unavailable".to_owned()))
    } else {
        ClickHouseStorageReport::not_collected(Some(observe::summarize_clickhouse_error(
            "schema not ready: missing required table(s)",
        )))
    };
    let interface_up = host.interface.as_ref().and_then(|state| state.up);
    let data_path = config.paths.data_dir.display().to_string();
    let disk = host
        .disks
        .iter()
        .find(|target| target.paths.iter().any(|path| path == &data_path))
        .and_then(|target| DiskStatus::from_target(target, &data_path));
    let disks = host.disks;
    let observation_since = chrono::Duration::from_std(state.started.elapsed())
        .ok()
        .map(|elapsed| now - elapsed);
    let clickhouse_available = clickhouse_ok && schema_ready;
    let clickhouse_detail = if !clickhouse_ok {
        Some("ping failed".to_owned())
    } else if !schema_ready {
        Some(
            "schema not ready: required tables (alerts/flows/dns/tls/http/pcap/sensor_stats) are missing"
                .to_owned(),
        )
    } else {
        None
    };
    let alerts = observe::evaluate_alerts(&observe::AlertInputs {
        now,
        kernel_drops: snapshot.capture.map(|counters| counters.kernel_drops),
        interface_name: config.capture_interface().to_owned(),
        interface_up,
        last_event_at: snapshot.last_event_at,
        observation_since,
        no_events_recorded: false,
        disks: observe::disk_alert_inputs(&disks),
        disk_threshold: config.pcap.disk_high_watermark,
        clickhouse_available,
        clickhouse_detail,
        rules_last_update_status: rules
            .as_ref()
            .and_then(|summary| summary.last_update_status.clone()),
        rules_last_update_message: rules
            .as_ref()
            .and_then(|summary| summary.last_update_message.clone()),
        geoip_enabled: geoip.enabled,
        geoip_expired: geoip.expired,
    });
    let running = state.settings.running_pcap_policy();
    let configured_mode = config.pcap.effective_mode();
    let restart_required = running.restart_required(config.as_ref());
    let pcap_mode = running.mode;
    let flows_dir = running.flows_dir.clone();
    let ring_dir = running.ring_dir.clone();
    let flows_key = flows_dir.display().to_string();
    let ring_key = ring_dir.display().to_string();
    let usage_now = Instant::now();
    let (flows_usage, ring_usage) =
        if let Some(cached) = PCAP_USAGE_CACHE.lookup(&flows_key, &ring_key, usage_now) {
            cached
        } else {
            let flows_for_usage = flows_dir.clone();
            let ring_for_usage = ring_dir.clone();
            let (flows_usage, ring_usage) = tokio::join!(
                tokio::task::spawn_blocking(move || {
                    crate::pcap::retention::flows_usage(&flows_for_usage)
                }),
                tokio::task::spawn_blocking(move || {
                    crate::pcap::retention::ring_usage(&ring_for_usage)
                }),
            );
            let flows_usage = flows_usage.ok().unwrap_or_default();
            let ring_usage = ring_usage.ok().unwrap_or_default();
            PCAP_USAGE_CACHE.store(
                flows_key.clone(),
                ring_key.clone(),
                usage_now,
                flows_usage,
                ring_usage,
            );
            (flows_usage, ring_usage)
        };
    let pcap_policy = PcapPolicyStatus {
        mode: pcap_mode.as_str().to_owned(),
        configured_mode: configured_mode.as_str().to_owned(),
        restart_required,
        retention_days: running.retention_days,
        disk_high_watermark: running.disk_high_watermark,
        per_flow_max_bytes: running.per_flow_max_bytes,
        extract_before_sec: running.extract_before_sec,
        extract_after_sec: running.extract_after_sec,
        flows_dir: flows_key,
        flows_bytes: flows_usage.bytes,
        flows_files: flows_usage.files,
        flows_max_bytes: running.max_bytes,
        ring_dir: ring_key,
        ring_bytes: ring_usage.bytes,
        ring_files: ring_usage.files,
        ring_budget_bytes: running.ring_budget_bytes,
        ring_file_bytes: running.ring_file_bytes,
        ring_max_files: running.ring_max_files,
        ring_cleanup_enabled: pcap_mode == crate::config::PcapMode::All,
    };
    let capture = snapshot.capture;
    Json(SensorResponse {
        id: config.sensor.id.clone(),
        interface: config.capture_interface().to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        clickhouse_database: state.store.database().to_owned(),
        capture: CaptureStatus {
            interface: config.capture_interface().to_owned(),
            mode: config.capture.mode.as_str().to_owned(),
            eve_connected: snapshot.eve_connected,
            uptime_seconds: capture.map_or(0, |counters| counters.uptime_seconds),
            stats_at: capture.map(|counters| rfc3339(counters.observed_at)),
            kernel_packets: capture.map_or(0, |counters| counters.kernel_packets),
            kernel_drops: capture.map_or(0, |counters| counters.kernel_drops),
            kernel_ifdrops: capture.map_or(0, |counters| counters.kernel_ifdrops),
            decode_errors: capture.map_or(0, |counters| counters.decode_errors),
            bandwidth_bps: None,
            eve_events: capture.map(|counters| counters.eve_events),
            insert_queue_depth: capture.map(|counters| counters.insert_queue_depth),
            clickhouse_parts: capture.map(|counters| counters.clickhouse_parts),
        },
        ingest: IngestStatus {
            clickhouse_healthy: snapshot.clickhouse_healthy,
            events_total: snapshot.events_total,
            alerts_total: snapshot.alerts_total,
            anomaly_alerts_total: snapshot.anomaly_alerts_total,
            anomaly_filtered_total: snapshot.anomaly_filtered_total,
            anomaly_deduped_total: snapshot.anomaly_deduped_total,
            anomaly_rate_limited_total: snapshot.anomaly_rate_limited_total,
            anomaly_pressure_dropped_total: snapshot.anomaly_pressure_dropped_total,
            flows_total: snapshot.flows_total,
            stats_total: snapshot.stats_total,
            parse_errors: snapshot.parse_errors,
            truncated_lines: snapshot.truncated_lines,
            dropped_under_pressure: snapshot.dropped_under_pressure,
            spooled_batches: snapshot.spooled_batches,
            replayed_batches: snapshot.replayed_batches,
            queue_depth: snapshot.queue_depth,
            queue_capacity: snapshot.queue_capacity,
            rejected_peers: snapshot.rejected_peers,
            syslog_sent: snapshot.syslog_sent,
            syslog_dropped: snapshot.syslog_dropped,
            syslog_closed: snapshot.syslog_closed,
            syslog_send_failures: snapshot.syslog_send_failures,
        },
        spool: SpoolStatus {
            bytes: snapshot.spool_bytes,
            files: snapshot.spool_files,
            corrupt_files: snapshot.spool_corrupt_files,
            dropped_non_alert: snapshot.spool_dropped_non_alert,
            backpressure_count: snapshot.spool_backpressure_count,
            write_failures: snapshot.spool_write_failures,
            max_bytes: config.storage.clickhouse.spool_max_bytes,
            max_files: config.storage.clickhouse.spool_max_files,
        },
        storage: StorageStatus {
            clickhouse: if clickhouse_ok { "ok" } else { "degraded" }.to_owned(),
            schema_ready,
            operation_timeout_ms: config.storage.clickhouse.operation_timeout_ms,
        },
        pcap: PCAP_METRICS
            .get()
            .map(|metrics| PcapStatus::from(metrics.snapshot())),
        pcap_policy,
        last_event_at: snapshot.last_event_at.map(rfc3339),
        eve_lag_ms: capture.map(|counters| counters.eve_lag_ms),
        capture_pps: snapshot.capture_pps,
        interface_up,
        disk,
        disks,
        memcap: MemcapReport::not_collected(),
        clickhouse_storage,
        rules,
        alerts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_tables_are_quoted_once() {
        assert_eq!(REQUIRED_TABLES.len(), 6);
        assert!(REQUIRED_TABLES.contains(&"alerts"));
    }

    #[test]
    fn pcap_counters_map_one_to_one() {
        let status = PcapStatus::from(PcapSnapshot {
            queued: 1,
            queue_full_drops: 2,
            written_files: 3,
            reused_files: 4,
            rows_written: 5,
            packets: 6,
            truncated: 7,
            no_packets: 8,
            extraction_failures: 9,
            retention_deleted_files: 10,
            retention_deleted_bytes: 11,
            retention_ring_deleted_files: 13,
            retention_ring_deleted_bytes: 14,
            retention_failures: 12,
        });
        assert_eq!(status.written_files, 3);
        assert_eq!(status.retention_ring_deleted_files, 13);
        assert_eq!(status.retention_ring_deleted_bytes, 14);
        assert_eq!(status.retention_failures, 12);
    }

    #[test]
    fn pcap_usage_cache_hits_within_ttl_and_expires() {
        let cache = PcapUsageCache::default();
        let start = Instant::now();
        let flows = crate::pcap::DirectoryUsage {
            bytes: 13,
            files: 1,
        };
        let ring = crate::pcap::DirectoryUsage {
            bytes: 29,
            files: 1,
        };
        cache.store("f".to_owned(), "r".to_owned(), start, flows, ring);
        assert_eq!(
            cache.lookup("f", "r", start + Duration::from_secs(1)),
            Some((flows, ring))
        );
        assert_eq!(cache.lookup("f", "r", start + PCAP_USAGE_CACHE_TTL), None);
        assert_eq!(cache.lookup("other", "r", start), None);
    }
}
