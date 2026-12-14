//! `/api/v1` routes, response schemas and the OpenAPI document.
//!
//! The document is built with `utoipa` derive macros so the contract in
//! `docs/openapi.json` is generated from the same types the handlers use.
//! `scripts/openapi-check.sh` regenerates it in CI and fails on drift.
//!
//! Conventions (PLAN.md appendix C):
//!
//! - JSON everywhere, timestamps are UTC ISO 8601.
//! - Keyset pagination: `cursor` + `limit`, default 50, maximum 500.
//! - Errors are `{"error":{"code","message","field"}}` with status 400, 404 or
//!   500.

use std::collections::HashMap;

use axum::Json;
use axum::Router;
use axum::extract::{OriginalUri, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use tokio::time::{Duration, timeout};
use tracing::error;
use utoipa::{OpenApi, ToSchema};

use crate::server::AppState;

/// Default page size for `/api/v1/alerts` (PLAN.md appendix C).
pub const DEFAULT_ALERT_LIMIT: u32 = 50;
/// Maximum page size for `/api/v1/alerts` (PLAN.md appendix C).
pub const MAX_ALERT_LIMIT: u32 = 500;
/// How long `/api/v1/health` waits for ClickHouse before reporting `degraded`.
const CLICKHOUSE_HEALTH_TIMEOUT: Duration = Duration::from_secs(2);

/// Router mounted under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/sensor", get(sensor))
        .route("/alerts", get(list_alerts))
        .route("/openapi.json", get(openapi_json))
        .fallback(api_fallback)
}

/// JSON 404 for unknown paths under `/api`.
pub fn not_found_response(path: &str) -> Response {
    ApiError::not_found(format!("no route for {path}")).into_response()
}

async fn api_fallback(OriginalUri(uri): OriginalUri) -> Response {
    not_found_response(uri.path())
}

// --- response schemas -----------------------------------------------------

/// `GET /api/v1/health` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HealthResponse {
    /// Always `ok` while the process serves requests.
    #[schema(example = "ok")]
    pub status: String,
    /// Binary version.
    #[schema(example = "0.1.0")]
    pub version: String,
    /// `ok` when ClickHouse answers, `degraded` when it does not.
    #[schema(example = "ok")]
    pub clickhouse: String,
    /// Seconds since the process started.
    pub uptime_seconds: u64,
}

/// `GET /api/v1/sensor` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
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
}

/// Capture engine state and the last Suricata `stats` record.
#[derive(Debug, Clone, Serialize, ToSchema)]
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
#[derive(Debug, Clone, Serialize, ToSchema)]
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
}

/// One alert row.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertItem {
    /// Suricata alert id, stable across replays of the same capture. Rendered
    /// as a decimal string because the value is a full `u64` and JavaScript
    /// numbers lose precision above 2^53.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
    pub alert_id: u64,
    /// Event time, UTC, microsecond precision.
    #[schema(example = "2026-12-14T03:04:05.123456Z")]
    pub ts: String,
    /// Sensor that recorded the alert.
    pub sensor_id: String,
    /// Suricata flow id.
    pub flow_id: u64,
    /// Community ID flow hash.
    pub community_id: String,
    /// Source address (IPv4 rendered without the `::ffff:` prefix).
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination address.
    pub dest_ip: String,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Suricata signature id.
    pub signature_id: u32,
    /// Suricata signature text.
    pub signature: String,
    /// Suricata category (classtype).
    pub category: String,
    /// Rule severity, 1 = high.
    pub severity: u8,
    /// Suricata action (`allowed`, `blocked`, ...).
    pub action: String,
    /// Sentinel event type (`scan_probe`, ...).
    pub event_type: String,
    /// Source country; empty until GeoIP lands in P2.
    pub src_country: String,
    /// Source ASN; 0 until GeoIP lands in P2.
    pub src_asn: u32,
    /// Destination country.
    pub dst_country: String,
    /// Destination ASN.
    pub dst_asn: u32,
    /// First MITRE tactic id.
    pub mitre_tactic_id: String,
    /// First MITRE tactic name.
    pub mitre_tactic_name: String,
    /// First MITRE technique id.
    pub mitre_technique_id: String,
    /// First MITRE technique name.
    pub mitre_technique_name: String,
    /// Rule `tag` metadata values.
    pub tags: Vec<String>,
    /// Rule `cve` metadata values.
    pub cve: Vec<String>,
    /// PCAP reference; empty until P2 extracts PCAP.
    pub pcap_ref: String,
}

/// `GET /api/v1/alerts` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertListResponse {
    /// Alerts, newest first.
    pub items: Vec<AlertItem>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Machine readable error code plus a human readable message.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ErrorDetail {
    /// Stable code such as `invalid_argument` or `not_found`.
    #[schema(example = "invalid_argument")]
    pub code: String,
    /// Human readable explanation.
    #[schema(example = "limit must be an integer between 1 and 500")]
    pub message: String,
    /// Request field the error refers to, `null` when none applies.
    pub field: Option<String>,
}

/// Error envelope (PLAN.md appendix C).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ErrorResponse {
    /// The error itself.
    pub error: ErrorDetail,
}

// --- handlers -------------------------------------------------------------

/// Liveness and dependency status.
#[utoipa::path(
    get,
    path = "/api/v1/health",
    tag = "system",
    responses(
        (status = 200, description = "Process is serving requests", body = HealthResponse),
        (status = 500, description = "Unexpected failure", body = ErrorResponse)
    )
)]
pub async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    let clickhouse_ok = matches!(
        timeout(CLICKHOUSE_HEALTH_TIMEOUT, state.store.ping()).await,
        Ok(Ok(()))
    );

    Json(HealthResponse {
        status: "ok".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        clickhouse: if clickhouse_ok { "ok" } else { "degraded" }.to_owned(),
        uptime_seconds: state.started.elapsed().as_secs(),
    })
}

/// Sensor identity and storage target.
#[utoipa::path(
    get,
    path = "/api/v1/sensor",
    tag = "system",
    responses(
        (status = 200, description = "Configured sensor", body = SensorResponse),
        (status = 500, description = "Unexpected failure", body = ErrorResponse)
    )
)]
pub async fn sensor(State(state): State<AppState>) -> Json<SensorResponse> {
    let snapshot = state.telemetry.snapshot().await;
    let capture = snapshot.capture;
    Json(SensorResponse {
        id: state.config.sensor.id.clone(),
        interface: state.config.capture_interface().to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        clickhouse_database: state.store.database().to_owned(),
        capture: CaptureStatus {
            interface: state.config.capture_interface().to_owned(),
            mode: state.config.capture.mode.as_str().to_owned(),
            eve_connected: snapshot.eve_connected,
            uptime_seconds: capture.map_or(0, |counters| counters.uptime_seconds),
            stats_at: capture.map(|counters| {
                counters
                    .observed_at
                    .to_rfc3339_opts(SecondsFormat::Secs, true)
            }),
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
        },
    })
}

/// Most recent alerts, keyset paginated.
///
/// `TODO(P2)`: filtering by time range, signature, severity and asset, plus
/// the `/alerts/{id}` detail routes from PLAN.md §7.4's endpoint table.
#[utoipa::path(
    get,
    path = "/api/v1/alerts",
    tag = "alerts",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page")
    ),
    responses(
        (status = 200, description = "Alerts, newest first", body = AlertListResponse),
        (status = 400, description = "Invalid limit or cursor", body = ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = ErrorResponse)
    )
)]
pub async fn list_alerts(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertListResponse>, ApiError> {
    let limit = parse_limit(params.get("limit"))?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_cursor(raw))
        .transpose()?;

    let rows = fetch_alerts(&state, cursor, limit).await?;
    let next_cursor = if rows.len() as u32 == limit {
        rows.last().map(encode_cursor)
    } else {
        None
    };

    Ok(Json(AlertListResponse {
        items: rows.into_iter().map(AlertRow::into_item).collect(),
        next_cursor,
    }))
}

/// The OpenAPI document this API is described by.
#[utoipa::path(
    get,
    path = "/api/v1/openapi.json",
    tag = "system",
    responses(
        (status = 200, description = "OpenAPI 3.1 document", body = serde_json::Value)
    )
)]
pub async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(openapi_document())
}

// --- OpenAPI document -----------------------------------------------------

/// The generated OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(title = "Sentinel API", version = env!("CARGO_PKG_VERSION")),
    paths(health, sensor, list_alerts, openapi_json),
    components(schemas(
        HealthResponse,
        SensorResponse,
        CaptureStatus,
        IngestStatus,
        AlertItem,
        AlertListResponse,
        ErrorDetail,
        ErrorResponse
    )),
    tags(
        (name = "system", description = "Process health and sensor metadata"),
        (name = "alerts", description = "Suricata alerts stored in ClickHouse")
    )
)]
pub struct ApiDoc;

/// The OpenAPI document, serialised by the `utoipa` types themselves so field
/// order follows the structs and the output is byte-for-byte reproducible.
pub fn openapi_document() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

// --- errors ---------------------------------------------------------------

/// An API error rendered in the PLAN.md appendix C envelope.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    field: Option<String>,
}

impl ApiError {
    /// 400 for a malformed query parameter.
    pub fn invalid_argument(field: &str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_argument",
            message: message.into(),
            field: Some(field.to_owned()),
        }
    }

    /// 404 for an unknown path.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: message.into(),
            field: None,
        }
    }

    /// 500 for a dependency failure. The detail is logged, not returned.
    pub fn internal(context: &str, err: &dyn std::fmt::Display) -> Self {
        error!(target: "sentinel::api", "{context}: {err}");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal",
            message: "internal server error".to_owned(),
            field: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorResponse {
            error: ErrorDetail {
                code: self.code.to_owned(),
                message: self.message,
                field: self.field,
            },
        };
        (self.status, Json(body)).into_response()
    }
}

// --- alert query ----------------------------------------------------------

/// One row of `alerts`, limited to the columns the API returns.
#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    alert_id: u64,
    flow_id: u64,
    community_id: String,
    src_ip: String,
    src_port: u16,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    signature_id: u32,
    signature: String,
    category: String,
    severity: u8,
    action: String,
    event_type: String,
    src_country: String,
    src_asn: u32,
    dst_country: String,
    dst_asn: u32,
    mitre_tactic_id: String,
    mitre_tactic_name: String,
    mitre_technique_id: String,
    mitre_technique_name: String,
    tags: Vec<String>,
    cve: Vec<String>,
    pcap_ref: String,
}

impl AlertRow {
    fn into_item(self) -> AlertItem {
        AlertItem {
            alert_id: self.alert_id,
            ts: self.ts.to_rfc3339_opts(SecondsFormat::Micros, true),
            sensor_id: self.sensor_id,
            flow_id: self.flow_id,
            community_id: self.community_id,
            src_ip: display_ip(&self.src_ip),
            src_port: self.src_port,
            dest_ip: display_ip(&self.dest_ip),
            dest_port: self.dest_port,
            proto: self.proto,
            app_proto: self.app_proto,
            signature_id: self.signature_id,
            signature: self.signature,
            category: self.category,
            severity: self.severity,
            action: self.action,
            event_type: self.event_type,
            src_country: self.src_country,
            src_asn: self.src_asn,
            dst_country: self.dst_country,
            dst_asn: self.dst_asn,
            mitre_tactic_id: self.mitre_tactic_id,
            mitre_tactic_name: self.mitre_tactic_name,
            mitre_technique_id: self.mitre_technique_id,
            mitre_technique_name: self.mitre_technique_name,
            tags: self.tags,
            cve: self.cve,
            pcap_ref: self.pcap_ref,
        }
    }
}

/// Columns selected for the API. `toString` keeps the IPv6 handling in
/// ClickHouse and out of the Rust row decoder.
const ALERT_COLUMNS: &str = "ts, sensor_id, alert_id, flow_id, community_id, \
     toString(src_ip) AS src_ip, src_port, toString(dest_ip) AS dest_ip, dest_port, \
     proto, app_proto, signature_id, signature, category, severity, action, event_type, \
     src_country, src_asn, dst_country, dst_asn, mitre_tactic_id, mitre_tactic_name, \
     mitre_technique_id, mitre_technique_name, tags, cve, pcap_ref";

/// Keyset cursor: the position after the last row of the previous page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cursor {
    micros: i64,
    alert_id: u64,
}

async fn fetch_alerts(
    state: &AppState,
    cursor: Option<Cursor>,
    limit: u32,
) -> Result<Vec<AlertRow>, ApiError> {
    // Sorting on (ts, alert_id) is a total order because the migration orders
    // the table the same way and alert_id is a hash of the event.
    let mut sql = format!("SELECT {ALERT_COLUMNS} FROM alerts");
    if cursor.is_some() {
        sql.push_str(" WHERE (toUnixTimestamp64Micro(ts), alert_id) < (?, ?)");
    }
    sql.push_str(" ORDER BY ts DESC, alert_id DESC LIMIT ?");

    let mut query = state.store.client().query(&sql);
    if let Some(cursor) = cursor {
        query = query.bind(cursor.micros).bind(cursor.alert_id);
    }

    query
        .bind(u64::from(limit))
        .fetch_all::<AlertRow>()
        .await
        .map_err(|err| ApiError::internal("failed to query alerts", &err))
}

fn parse_limit(raw: Option<&String>) -> Result<u32, ApiError> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_ALERT_LIMIT);
    };
    raw.parse::<u32>()
        .ok()
        .filter(|limit| (1..=MAX_ALERT_LIMIT).contains(limit))
        .ok_or_else(|| {
            ApiError::invalid_argument(
                "limit",
                format!("limit must be an integer between 1 and {MAX_ALERT_LIMIT}"),
            )
        })
}

fn parse_cursor(raw: &str) -> Result<Cursor, ApiError> {
    let invalid =
        || ApiError::invalid_argument("cursor", "cursor is not a valid next_cursor value");
    let (micros, alert_id) = raw.split_once(':').ok_or_else(invalid)?;
    Ok(Cursor {
        micros: micros.parse::<i64>().map_err(|_| invalid())?,
        alert_id: alert_id.parse::<u64>().map_err(|_| invalid())?,
    })
}

fn encode_cursor(row: &AlertRow) -> String {
    format!("{}:{}", row.ts.timestamp_micros(), row.alert_id)
}

/// Serialize a `u64` as a decimal string so JSON clients in JavaScript keep
/// every bit of a hash-sized value.
fn serialize_u64_as_string<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&value.to_string())
}

/// ClickHouse renders IPv4 addresses in their IPv4-mapped IPv6 form; strip the
/// prefix so the JSON carries what an operator typed into the rule.
fn display_ip(raw: &str) -> String {
    raw.strip_prefix("::ffff:")
        .map_or_else(|| raw.to_owned(), str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_defaults_and_bounds_are_enforced() {
        assert_eq!(parse_limit(None).unwrap(), 50);
        assert_eq!(parse_limit(Some(&"1".to_owned())).unwrap(), 1);
        assert_eq!(parse_limit(Some(&"500".to_owned())).unwrap(), 500);
        assert!(parse_limit(Some(&"0".to_owned())).is_err());
        assert!(parse_limit(Some(&"501".to_owned())).is_err());
        assert!(parse_limit(Some(&"ten".to_owned())).is_err());
    }

    #[test]
    fn cursor_round_trips() {
        let cursor = Cursor {
            micros: 1_766_000_000_123_456,
            alert_id: 42,
        };
        let encoded = format!("{}:{}", cursor.micros, cursor.alert_id);
        assert_eq!(parse_cursor(&encoded).unwrap(), cursor);
        assert!(parse_cursor("nope").is_err());
        assert!(parse_cursor("1:x").is_err());
    }

    #[test]
    fn ipv4_mapped_addresses_are_rendered_as_dotted_quads() {
        assert_eq!(display_ip("::ffff:10.0.4.21"), "10.0.4.21");
        assert_eq!(display_ip("2001:db8::1"), "2001:db8::1");
    }

    #[test]
    fn openapi_document_has_the_expected_shape() {
        let doc = serde_json::to_value(openapi_document()).expect("document serialises");
        assert_eq!(doc["info"]["title"], "Sentinel API");
        assert_eq!(doc["info"]["version"], env!("CARGO_PKG_VERSION"));
        let paths = doc["paths"].as_object().expect("paths object");
        for path in [
            "/api/v1/health",
            "/api/v1/sensor",
            "/api/v1/alerts",
            "/api/v1/openapi.json",
        ] {
            assert!(paths.contains_key(path), "missing {path}");
        }
        assert_eq!(paths.len(), 4);

        let alert_id = &doc["components"]["schemas"]["AlertItem"]["properties"]["alert_id"];
        assert_eq!(alert_id["type"], "string", "alert_id must be a string");
        let limit = &doc["paths"]["/api/v1/alerts"]["get"]["parameters"];
        let limit = limit
            .as_array()
            .unwrap()
            .iter()
            .find(|parameter| parameter["name"] == "limit")
            .expect("limit parameter");
        assert_eq!(limit["schema"]["minimum"], 1);
        assert_eq!(limit["schema"]["maximum"], 500);
    }

    #[test]
    fn alert_id_serializes_as_a_decimal_string() {
        #[derive(Serialize)]
        struct Holder {
            #[serde(serialize_with = "serialize_u64_as_string")]
            alert_id: u64,
        }

        let value = serde_json::to_value(Holder {
            alert_id: 18_446_744_073_709_551_615,
        })
        .unwrap();
        assert_eq!(value["alert_id"], "18446744073709551615");
    }
}
