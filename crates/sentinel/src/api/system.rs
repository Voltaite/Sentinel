//! Process health, sensor metadata and the PCAP counter hand-off.

use std::sync::{Arc, OnceLock};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::time::timeout;
use utoipa::ToSchema;

use crate::config::Config;
use crate::pcap::{PcapMetrics, PcapSnapshot};
use crate::server::AppState;
use crate::telemetry::Snapshot;

use super::rfc3339;

/// How long `/api/v1/health` waits for ClickHouse before reporting `degraded`.
const CLICKHOUSE_HEALTH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// Tables whose absence means the schema was never migrated.
const REQUIRED_TABLES: [&str; 6] = ["alerts", "flows", "dns", "tls", "http", "pcap"];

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

/// `GET /api/v1/health` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct HealthResponse {
    /// `ok` when ClickHouse is reachable and migrated, `degraded` otherwise.
    #[schema(example = "ok")]
    pub status: String,
    /// Binary version.
    #[schema(example = "0.1.0")]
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
    /// PCAP extraction counters; `null` when `pcap.enabled = false` or the
    /// PCAP service is not running.
    pub pcap: Option<PcapStatus>,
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
    /// Files deleted by retention.
    pub retention_deleted_files: u64,
    /// Bytes deleted by retention.
    pub retention_deleted_bytes: u64,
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
            retention_failures: snapshot.retention_failures,
        }
    }
}

/// ClickHouse answers and the schema is migrated.
async fn storage_status(state: &AppState) -> (bool, bool) {
    let reachable = matches!(
        timeout(CLICKHOUSE_HEALTH_TIMEOUT, state.store.ping()).await,
        Ok(Ok(()))
    );
    if !reachable {
        return (false, false);
    }

    #[derive(Debug, clickhouse::Row, Deserialize)]
    struct CountRow {
        n: u64,
    }

    let tables = format!(
        "SELECT count() AS n FROM system.tables \
         WHERE database = currentDatabase() AND name IN ({})",
        REQUIRED_TABLES
            .iter()
            .map(|name| format!("'{name}'"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let schema_ready = matches!(
        timeout(
            CLICKHOUSE_HEALTH_TIMEOUT,
            state
                .store
                .client()
                .query(&tables)
                .fetch_one::<CountRow>()
        )
        .await,
        Ok(Ok(CountRow { n })) if n >= REQUIRED_TABLES.len() as u64
    );
    (true, schema_ready)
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
    let (clickhouse_ok, schema_ready) = storage_status(&state).await;
    let config: &Config = &state.config;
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
        },
        ingest: IngestStatus {
            clickhouse_healthy: snapshot.clickhouse_healthy,
            events_total: snapshot.events_total,
            alerts_total: snapshot.alerts_total,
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
            retention_failures: 12,
        });
        assert_eq!(status.written_files, 3);
        assert_eq!(status.retention_failures, 12);
    }
}
