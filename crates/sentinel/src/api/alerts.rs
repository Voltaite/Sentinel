//! Alert list, detail, correlation groups, timeline and triage state.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use axum::Extension;
use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::enrich::asset::{Asset, AssetService, ipv6_range};
use crate::labels::SignatureLabels;
use crate::server::AppState;

use super::pcap::PcapItem;
use super::{
    ApiError, Bind, CidrRange, bind_all, db_error, display_ip, parse_cidr_param, parse_ip_filter,
    parse_limit, parse_list, parse_port_filter, parse_text, parse_text_bounded, parse_time,
    parse_u8_list, parse_u32_list, rfc3339, serialize_u64_as_string, timed,
};

/// How far back the alert detail lookup looks when the caller supplies
/// neither `sensor_id` nor `from`.
///
/// `alerts` is ordered by `(sensor_id, ts)` and `alert_id` has no index, so a
/// lookup by id alone has to scan. Bounding the window to the last week keeps
/// the scan to a handful of partitions; an older alert is reached by passing
/// an explicit `from`/`to`, and a lookup with `sensor_id` uses the sorting-key
/// prefix instead, so no default window is applied when `sensor_id` is given.
const DETAIL_WINDOW_DAYS: i64 = 7;
/// Default correlation window for `/related` and `/timeline` (PLAN.md §6.7).
const DEFAULT_WINDOW_SECONDS: u32 = 3600;
/// Maximum rows returned per correlation group.
const RELATED_GROUP_LIMIT: u32 = 200;
/// Maximum rows returned per event table in the merged timeline.
const TIMELINE_TABLE_LIMIT: u32 = 200;
/// Maximum number of comma separated values accepted by one filter.
pub(crate) const MAX_FILTER_VALUES: usize = 100;
/// Maximum length (UTF-8 bytes) of the single `asset_group` filter value.
pub(crate) const MAX_ASSET_GROUP_BYTES: usize = 256;
/// Maximum length (UTF-8 bytes) of the single exact `asset_name` filter value.
pub(crate) const MAX_ASSET_NAME_FILTER_BYTES: usize = 1024;
/// Maximum UTF-8 byte length of the `proto` filter (matches `/flows`).
pub(crate) const MAX_PROTO_BYTES: usize = 64;

/// Parse one `proto` filter value.
///
/// An exact empty string (`proto=`) is accepted and maps to `Some("")` so
/// queries can match rows whose `proto` column is empty (zero-tuple protocol
/// anomalies). Any other value is trimmed and must be non-empty and at most
/// [`MAX_PROTO_BYTES`] UTF-8 bytes.
pub(crate) fn parse_proto_filter_value(field: &str, raw: &str) -> Result<String, ApiError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    if trimmed.len() > MAX_PROTO_BYTES {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must be at most {MAX_PROTO_BYTES} UTF-8 bytes"),
        ));
    }
    Ok(trimmed.to_owned())
}
/// Maximum UTF-8 byte length of a `sensor_id` filter or group key.
pub(crate) const MAX_SENSOR_ID_BYTES: usize = 256;
/// Maximum UTF-8 byte length of one `event_type` filter value.
pub(crate) const MAX_EVENT_TYPE_BYTES: usize = 128;
/// Maximum UTF-8 byte length of one `asset` filter value.
pub(crate) const MAX_ASSET_FILTER_BYTES: usize = 1024;
/// Maximum unique alert ids accepted by one batch state request.
const MAX_BATCH_ALERT_IDS: usize = 200;
/// Maximum triage state ids sent to ClickHouse in one `IN` list.
pub(crate) const MAX_STATUS_IN_IDS: usize = 1000;
/// ClickHouse rows read per scan batch when a triage filter has too many ids
/// for a bounded `IN`/`NOT IN` list.
const SCAN_CHUNK_ROWS: usize = 500;
/// Maximum ClickHouse rows scanned by one `/alerts` request in fallback mode.
const MAX_SCAN_ROWS: usize = 50_000;
/// ClickHouse rows read per batch by the `/timeseries` status scan.
const TIMESERIES_SCAN_CHUNK_ROWS: usize = 1000;
/// Maximum alert rows scanned by `/timeseries` when a status filter is set.
const MAX_TIMESERIES_SCAN_ROWS: usize = 100_000;
/// Fixed alert time series bucket granularity (5 minutes).
const TIMESERIES_BUCKET_SECONDS: u32 = 300;
/// Maximum span accepted by `/alerts/timeseries`.
const MAX_TIMESERIES_DAYS: i64 = 90;
/// Maximum alert rows returned in an export's PCAP metadata block.
const EXPORT_PCAP_LIMIT: u32 = 100;
/// SQLite `IN` parameter batch size.
const SQLITE_IN_CHUNK: usize = 500;
/// Valid stored triage statuses.
const ALERT_STATUSES: [&str; 4] = ["open", "acknowledged", "closed", "false_positive"];

/// Wrap a JSON extractor rejection in the API error envelope.
pub(crate) fn body_error(rejection: JsonRejection) -> ApiError {
    ApiError::invalid_argument("body", rejection.body_text())
}

/// Wrap a path extractor rejection in the API error envelope.
pub(crate) fn path_error(field: &str, rejection: PathRejection) -> ApiError {
    ApiError::invalid_argument(field, rejection.body_text())
}

// --- schemas --------------------------------------------------------------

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
    /// Suricata flow id, rendered as a decimal string because a flow id is a
    /// full `u64` and JavaScript numbers lose precision above 2^53.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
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
    /// 规则签名的中文标签；精确映射未命中且内置签名模板未匹配，或签名为空时为 `null`，前端回退英文原值。
    #[schema(example = "ET Web 应用 Apache Log4j 远程代码执行尝试")]
    pub signature_zh: Option<String>,
    /// Suricata category (classtype).
    pub category: String,
    /// 告警分类的中文标签；未命中映射表或分类为空时为 `null`，前端回退英文原值。
    #[schema(example = "Web 应用攻击")]
    pub category_zh: Option<String>,
    /// Rule severity, 1 = high.
    pub severity: u8,
    /// Suricata action (`allowed`, `blocked`, ...).
    pub action: String,
    /// Sentinel event type (`scan_probe`, ...).
    pub event_type: String,
    /// Rule source the matched signature came from (`et/open`, `local`, ...);
    /// empty when the rule is not in `rule_sids`.
    pub rule_source: String,
    /// Rule direction (`to_server` / `to_client`); empty when unknown.
    pub rule_direction: String,
    /// Source country; empty when GeoIP does not know the address.
    pub src_country: String,
    /// Source ASN; 0 when unknown.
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
    /// Asset matched for the source address (`enrich::asset`); empty when the
    /// address belongs to no asset.
    pub src_asset: String,
    /// Asset matched for the destination address.
    pub dst_asset: String,
    /// Group of the destination asset.
    pub asset_group: String,
    /// Criticality of the asset the alert is about.
    pub criticality: String,
    /// PCAP reference; empty when no capture was extracted.
    pub pcap_ref: String,
    /// Flow byte/packet summary. Only present on alert detail responses, and
    /// omitted when neither `alerts.raw`'s `flow` object nor the `flows`
    /// table has a record for this alert.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_summary: Option<FlowSummary>,
    /// True when the actual content of this alert's linked flow (`same
    /// sensor_id` and `flow_id`) matched a high-risk rule (response payload,
    /// or request payload when the flow initiator is an asset), and the
    /// alert's current triage state is not `false_positive`. Persisted in
    /// `compromised_alerts`; `false` on SSE items until refreshed.
    pub host_compromised: bool,
    /// Persistent triage state: `open`, `acknowledged`, `closed` or
    /// `false_positive`; `None` when not enriched (e.g. SSE rows) or not
    /// applicable (detail/list handlers fill the effective state, default
    /// `open` when the alert has no stored state).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub triage_status: Option<String>,
    /// User id that last changed the triage state; `null` for `open` or when
    /// the alert has never been triaged.
    pub assignee_id: Option<String>,
    /// Last triage change, RFC 3339; `null` when never triaged.
    pub triage_updated_at: Option<String>,
    /// Number of alerts with the same sensor, signature, source address and
    /// destination address within the list request's `from`/`to` window
    /// (all retained data when the window is omitted), including the alert
    /// itself. Only present on alert list items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_count: Option<u64>,
}

/// Bidirectional traffic counters and endpoints for one alert's flow.
///
/// `toserver`/`toclient` are relative to the flow's first packet: `toserver`
/// is the flow initiator (the `flow` object's source) and `toclient` is the
/// responder. The alert's own top-level `src_ip`/`dest_ip` can be reversed
/// for alerts triggered by a response packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct FlowSummary {
    /// Bytes sent by the flow initiator.
    pub bytes_toserver: u64,
    /// Bytes sent by the flow responder.
    pub bytes_toclient: u64,
    /// Packets sent by the flow initiator.
    pub packets_toserver: u64,
    /// Packets sent by the flow responder.
    pub packets_toclient: u64,
    /// Flow state when the source carries one (`new`, `established`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_state: Option<String>,
    /// Flow start time, UTC RFC 3339, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_start: Option<String>,
    /// Flow end time, UTC RFC 3339, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_end: Option<String>,
    /// Flow initiator address (flow's first packet source).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    /// Flow responder address (flow's first packet destination).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dest_ip: Option<String>,
    /// `alert_flow` when read from `alerts.raw`'s top-level `flow` object,
    /// `flow_record` when read from the `flows` table fallback.
    pub source: String,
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

/// `GET /api/v1/alerts/{alert_id}/related` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertRelatedResponse {
    /// The alert the groups were built from.
    pub base: AlertItem,
    /// Correlation window actually used, in seconds.
    pub window_seconds: u32,
    /// Same sensor and flow id.
    pub same_flow: Vec<AlertItem>,
    /// Same sensor and the same five-tuple inside the window.
    pub same_five_tuple: Vec<AlertItem>,
    /// Same sensor and the same source address inside the window.
    pub same_src: Vec<AlertItem>,
    /// Same sensor and the same destination address inside the window.
    pub same_dst: Vec<AlertItem>,
    /// Whether any correlation group reached the row limit and was cut short.
    pub truncated: bool,
}

/// One row of the merged timeline.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TimelineEntry {
    /// Event time, UTC, microsecond precision.
    pub ts: String,
    /// `alert`, `flow`, `dns`, `tls` or `http`.
    pub kind: String,
    /// Suricata flow id the event belongs to, as a decimal string.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
    pub flow_id: u64,
    /// One-line human readable description.
    pub summary: String,
    /// Alert id, only for `kind = alert`.
    #[serde(serialize_with = "serialize_opt_u64_as_string")]
    #[schema(value_type = Option<String>)]
    pub alert_id: Option<u64>,
    /// Rule severity, only for `kind = alert`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<u8>,
    /// Capture reference when the row carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pcap_ref: Option<String>,
    /// Suricata signature text, only for `kind = alert`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Chinese signature label, only for `kind = alert` when mapped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_zh: Option<String>,
    /// Suricata category, only for `kind = alert`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Suricata action, only for `kind = alert`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Transport protocol, only for `kind = alert`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    /// Application protocol, only for `kind = alert`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_proto: Option<String>,
    /// Flow state, only for `kind = flow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_state: Option<String>,
    /// Bytes sent by the flow initiator, only for `kind = flow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_toserver: Option<u64>,
    /// Bytes sent by the flow responder, only for `kind = flow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_toclient: Option<u64>,
    /// Packets sent by the flow initiator, only for `kind = flow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_toserver: Option<u64>,
    /// Packets sent by the flow responder, only for `kind = flow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_toclient: Option<u64>,
    /// Flow start time, only for `kind = flow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_start: Option<String>,
    /// Flow end time, only for `kind = flow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_end: Option<String>,
    /// DNS query name, only for `kind = dns`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// DNS record type, only for `kind = dns`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_type: Option<String>,
    /// DNS response code, only for `kind = dns`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<String>,
    /// DNS answers, only for `kind = dns`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answers: Option<Vec<String>>,
    /// HTTP method, only for `kind = http`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// HTTP hostname, only for `kind = http`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// HTTP URI with credentials redacted, only for `kind = http`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// HTTP status code, only for `kind = http`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// HTTP request body length, only for `kind = http`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_body_len: Option<u64>,
    /// HTTP response body length, only for `kind = http`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body_len: Option<u64>,
    /// TLS SNI, only for `kind = tls`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// TLS version, only for `kind = tls`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    /// JA3 client fingerprint, only for `kind = tls`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja3: Option<String>,
    /// JA4 fingerprint, only for `kind = tls`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
}

/// `GET /api/v1/alerts/{alert_id}/timeline` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertTimelineResponse {
    /// Alert the timeline was built from, as a decimal string.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String)]
    pub alert_id: u64,
    /// Sensor of the alert.
    pub sensor_id: String,
    /// Flow id whose events were merged, as a decimal string.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
    pub flow_id: u64,
    /// Window around the alert time, in seconds.
    pub window_seconds: u32,
    /// Events, oldest first.
    pub items: Vec<TimelineEntry>,
    /// Whether any event table reached the row limit and dropped older
    /// records (the newest 200 rows per table are kept).
    pub truncated: bool,
}

/// Triage status of one alert.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertStateResponse {
    /// Alert id as a decimal string.
    pub alert_id: String,
    /// `open`, `acknowledged`, `closed` or `false_positive`.
    pub status: String,
    /// User that last changed the state, `null` for `open`.
    pub assignee_id: Option<String>,
    /// Free-form operator note.
    pub note: Option<String>,
    /// Last change, RFC 3339; `null` when the alert was never triaged.
    pub updated_at: Option<String>,
    /// Whether a row exists; `false` returns the implicit `open` state.
    pub found: bool,
}

/// `PATCH /api/v1/alerts/{alert_id}/state` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AlertStateRequest {
    /// `acknowledged`, `closed`, `false_positive` or `open` to reset.
    #[schema(example = "acknowledged")]
    pub status: String,
    /// Optional operator note stored with the state.
    pub note: Option<String>,
}

/// `POST /api/v1/alerts/batch-state` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AlertBatchStateRequest {
    /// Alert ids as decimal u64 strings. Duplicates are removed; after
    /// deduplication at most 200 ids are accepted per request.
    pub alert_ids: Vec<String>,
    /// `open`, `acknowledged`, `closed` or `false_positive`.
    #[schema(example = "acknowledged")]
    pub status: String,
    /// Optional assignee (`users.id`). Omitted means the caller for any
    /// non-`open` status; must be omitted for `open`.
    pub assignee_id: Option<String>,
    /// Optional operator note stored with every state (at most 4096 bytes).
    pub note: Option<String>,
}

/// `POST /api/v1/alerts/batch-state` response.
///
/// The write is all-or-nothing: every valid id is updated in one SQLite
/// transaction, or nothing is written and a generic 500 is returned.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertBatchStateResponse {
    /// Number of alerts updated (deduplicated ids).
    pub updated: u32,
    /// Stored states, in deduplicated request order.
    pub items: Vec<AlertStateResponse>,
}

/// Sanitized original EVE row for one alert.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertRawResponse {
    /// Alert id as a decimal string.
    pub alert_id: String,
    /// Sanitized `alerts.raw` JSON; empty when the row has no raw data or the
    /// stored value is not valid JSON.
    pub raw: String,
}

/// Payload of the packet that triggered one alert, plus the persisted flow
/// response excerpt when the compromise task parsed one.
///
/// Serialization notes: `payload_printable`, `payload` and `payload_length`
/// are omitted when absent (`skip_serializing_if`), while the `response_*`
/// `Option` fields are always present and serialize as `null` when absent.
/// The OpenAPI schema marks every `Option` field optional (not `required`) and
/// nullable, matching the existing payload fields.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertPayloadResponse {
    /// Alert id as a decimal string.
    pub alert_id: String,
    /// Whether the raw EVE row carried any payload field.
    pub has_payload: bool,
    /// Sanitized lossy printable payload view; omitted when there is no payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_printable: Option<String>,
    /// Base64 payload as Suricata emitted it; never decoded or redacted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// Emitted payload length in bytes (capped by Suricata's payload buffer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_length: Option<u64>,
    /// Whether `alert_responses` has a persisted response excerpt for this
    /// alert.
    pub has_response: bool,
    /// HTTP response status code when the response was HTTP; `null` when there
    /// is no response, the protocol is not HTTP, or the status line was
    /// unparseable.
    pub response_status: Option<u16>,
    /// HTTP `Content-Type` header value (at most 128 bytes); `null` when absent.
    pub response_content_type: Option<String>,
    /// Sanitized printable excerpt of the reassembled response payload (at
    /// most 8 KiB, UTF-8 boundary); `null` when there is no response row.
    pub response_printable: Option<String>,
    /// Total reassembled response payload length in bytes (capped at 1 MiB);
    /// `null` when there is no response row.
    pub response_length: Option<u64>,
    /// Whether the response excerpt was truncated (8 KiB excerpt cap or the
    /// 1 MiB per-direction pcap reassembly cap).
    pub response_truncated: bool,
}

/// One 5-minute bucket of alert counts.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertTimeseriesPoint {
    /// Bucket start (epoch aligned to 300 seconds), UTC RFC 3339.
    #[schema(example = "2026-12-14T03:00:00.000000Z")]
    pub bucket_start: String,
    /// Alerts in the bucket matching every filter.
    pub count: u64,
    /// Counts split by Suricata severity; empty when the bucket has no alerts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub severity_counts: Vec<AlertSeverityCount>,
}

/// Alert count for one severity in one bucket.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertSeverityCount {
    /// Suricata severity, 1 = high.
    pub severity: u8,
    /// Alerts with this severity.
    pub count: u64,
}

/// `GET /api/v1/alerts/timeseries` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertTimeseriesResponse {
    /// Bucket width in seconds; always 300 (5 minutes).
    pub bucket_seconds: u32,
    /// Effective inclusive lower bound, UTC RFC 3339.
    pub from: String,
    /// Effective exclusive upper bound, UTC RFC 3339.
    pub to: String,
    /// Buckets, oldest first. Empty when the window has no matching alerts.
    pub items: Vec<AlertTimeseriesPoint>,
}

/// Complete JSON investigation report for one alert.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertExportReport {
    /// Time the export was generated, UTC RFC 3339.
    pub exported_at: String,
    /// The alert itself, with the same fields as `GET /alerts/{alert_id}`.
    pub alert: AlertItem,
    /// Original EVE JSON line from `alerts.raw`, with credential-like keys and
    /// URL userinfo/secret query values redacted.
    pub raw: String,
    /// Triage state from SQLite `alert_state` (implicit `open` when untriaged).
    pub state: AlertStateResponse,
    /// Correlated alerts (same four groups as `/related`).
    pub related: AlertExportRelated,
    /// Merged flow timeline (same shape as `/timeline`).
    pub timeline: AlertTimelineResponse,
    /// PCAP metadata for the alert's flow.
    pub pcap: AlertExportPcap,
}

/// Correlation groups included in an export report.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertExportRelated {
    /// Correlation window actually used, in seconds.
    pub window_seconds: u32,
    /// Same sensor and flow id.
    pub same_flow: Vec<AlertItem>,
    /// Same sensor and the same five-tuple inside the window.
    pub same_five_tuple: Vec<AlertItem>,
    /// Same sensor and the same source address inside the window.
    pub same_src: Vec<AlertItem>,
    /// Same sensor and the same destination address inside the window.
    pub same_dst: Vec<AlertItem>,
    /// Whether any correlation group reached the row limit.
    pub truncated: bool,
}

/// PCAP metadata block included in an export report.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertExportPcap {
    /// Capture rows linked to the alert's `(sensor, flow, ts)` window.
    pub items: Vec<PcapItem>,
    /// True when more captures exist than the export included.
    pub truncated: bool,
}

// --- rows -----------------------------------------------------------------

/// One row of `alerts`, limited to the columns the API returns.
#[derive(Debug, Clone, clickhouse::Row, Deserialize)]
pub(crate) struct AlertRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub(crate) ts: DateTime<Utc>,
    pub(crate) sensor_id: String,
    pub(crate) alert_id: u64,
    pub(crate) flow_id: u64,
    community_id: String,
    pub(crate) src_ip: String,
    src_port: u16,
    pub(crate) dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    pub(crate) signature_id: u32,
    signature: String,
    category: String,
    severity: u8,
    action: String,
    event_type: String,
    rule_source: String,
    rule_direction: String,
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
    src_asset: String,
    dst_asset: String,
    asset_group: String,
    criticality: String,
    pcap_ref: String,
}

impl AlertRow {
    pub(crate) fn into_item(self, labels: &SignatureLabels) -> AlertItem {
        let signature_zh = labels.signature_zh(self.signature_id, &self.signature);
        let category_zh = sentinel_eve::category_label_zh(&self.category).map(str::to_owned);
        AlertItem {
            alert_id: self.alert_id,
            ts: rfc3339(self.ts),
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
            signature_zh,
            category: self.category,
            category_zh,
            severity: self.severity,
            action: self.action,
            event_type: self.event_type,
            rule_source: self.rule_source,
            rule_direction: self.rule_direction,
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
            src_asset: self.src_asset,
            dst_asset: self.dst_asset,
            asset_group: self.asset_group,
            criticality: self.criticality,
            pcap_ref: self.pcap_ref,
            flow_summary: None,
            host_compromised: false,
            triage_status: None,
            assignee_id: None,
            triage_updated_at: None,
            alert_count: None,
        }
    }

    /// Key used for the per-page occurrence count.
    fn occurrence_key(&self) -> OccurrenceKey {
        OccurrenceKey {
            sensor_id: self.sensor_id.clone(),
            signature_id: self.signature_id,
            src_ip: self.raw_src(),
            dest_ip: self.raw_dest(),
        }
    }

    /// Source address as ClickHouse stores it (IPv4-mapped form).
    fn raw_src(&self) -> String {
        self.src_ip.clone()
    }

    /// Destination address as ClickHouse stores it.
    fn raw_dest(&self) -> String {
        self.dest_ip.clone()
    }
}

/// Columns selected for the API. `toString` keeps the IPv6 handling in
/// ClickHouse and out of the Rust row decoder.
pub(crate) const ALERT_COLUMNS: &str = "ts, sensor_id, alert_id, flow_id, community_id, \
     toString(src_ip) AS src_ip, src_port, toString(dest_ip) AS dest_ip, dest_port, \
     proto, app_proto, signature_id, signature, category, severity, action, event_type, \
     rule_source, rule_direction, \
     src_country, src_asn, dst_country, dst_asn, mitre_tactic_id, mitre_tactic_name, \
     mitre_technique_id, mitre_technique_name, tags, cve, src_asset, dst_asset, \
     asset_group, criticality, pcap_ref";

// --- keyset cursor --------------------------------------------------------

/// Keyset position of the alert list: `(ts, alert_id, sensor_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AlertCursor {
    micros: i64,
    alert_id: u64,
    sensor_id: String,
}

fn encode_alert_cursor(micros: i64, alert_id: u64, sensor_id: &str) -> String {
    format!("{micros}:{alert_id}:{sensor_id}")
}

fn parse_alert_cursor(raw: &str) -> Result<AlertCursor, ApiError> {
    let invalid =
        || ApiError::invalid_argument("cursor", "cursor is not a valid next_cursor value");
    let mut parts = raw.splitn(3, ':');
    let micros = parts
        .next()
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(invalid)?;
    let alert_id = parts
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    let sensor_id = parts.next().ok_or_else(invalid)?.to_owned();
    Ok(AlertCursor {
        micros,
        alert_id,
        sensor_id,
    })
}

// --- filters --------------------------------------------------------------

/// Filters accepted by `GET /api/v1/alerts` and `GET /api/v1/dashboard`.
#[derive(Debug, Default, Clone)]
pub(crate) struct AlertFilters {
    pub(crate) from: Option<DateTime<Utc>>,
    pub(crate) to: Option<DateTime<Utc>>,
    pub(crate) sensor_id: Option<String>,
    pub(crate) signature_id: Vec<u32>,
    pub(crate) severity: Vec<u8>,
    pub(crate) event_type: Vec<String>,
    pub(crate) asset: Vec<String>,
    /// Exact single asset name matching `src_asset` or `dst_asset`; unlike
    /// `asset`, commas are part of the name and never split into a list.
    pub(crate) asset_name: Option<String>,
    /// Normalized (canonical) source address.
    pub(crate) src_ip: Option<String>,
    /// Normalized (canonical) destination address.
    pub(crate) dst_ip: Option<String>,
    /// Single CIDR range; matches alerts whose source or destination falls
    /// inside it (ANDed with the other filters).
    pub(crate) cidr: Option<CidrRange>,
    /// Destination port, 1-65535.
    pub(crate) dst_port: Option<u16>,
    /// Exact, case-sensitive transport protocol (e.g. `TCP` or `UDP`).
    pub(crate) proto: Option<String>,
    /// Target asset group; resolved against the current asset table before
    /// [`AlertFilters::push`] is called by the handlers.
    pub(crate) asset_group: Option<String>,
    /// SQL fragment and binds for `asset_group`, resolved from SQLite assets.
    pub(crate) asset_group_condition: Option<(String, Vec<Bind>)>,
    /// `host_compromised=true`: keep only alerts with a persisted host
    /// compromise judgement whose triage state is not `false_positive`.
    pub(crate) host_compromised: bool,
    /// Alert ids whose current triage state is `false_positive`, loaded only
    /// when [`AlertFilters::host_compromised`] is enabled.
    pub(crate) false_positive_ids: Vec<String>,
}

impl AlertFilters {
    /// Read the filters from a query string. `q` is accepted and ignored: the
    /// full-text search of PLAN.md §7.4 is not implemented (ClickHouse has no
    /// inverted index, and a `positionCaseInsensitive` scan over `signature`
    /// would read the whole retention window on every keystroke).
    pub(crate) fn from_params(params: &HashMap<String, String>) -> Result<Self, ApiError> {
        let from = parse_time(params, "from")?;
        let to = parse_time(params, "to")?;
        if let (Some(from), Some(to)) = (from, to)
            && from >= to
        {
            return Err(ApiError::invalid_argument("from", "from must be before to"));
        }
        let signature_id = parse_u32_list(params, "signature_id")?;
        check_filter_len("signature_id", signature_id.len())?;
        let severity = parse_u8_list(params, "severity")?;
        check_filter_len("severity", severity.len())?;
        let event_type = parse_list(params, "event_type")?;
        check_filter_len("event_type", event_type.len())?;
        check_filter_value_bytes("event_type", &event_type, MAX_EVENT_TYPE_BYTES)?;
        let asset = parse_list(params, "asset")?;
        check_filter_len("asset", asset.len())?;
        check_filter_value_bytes("asset", &asset, MAX_ASSET_FILTER_BYTES)?;
        let asset_name = parse_text_bounded(params, "asset_name", MAX_ASSET_NAME_FILTER_BYTES)?;
        let src_ip = parse_ip_filter(params, "src_ip")?;
        let dst_ip = parse_ip_filter(params, "dst_ip")?;
        let dst_port = parse_port_filter(params, "dst_port")?;
        let proto = match params.get("proto") {
            Some(raw) => Some(parse_proto_filter_value("proto", raw)?),
            None => None,
        };
        let asset_group = parse_text(params, "asset_group")?;
        if let Some(group) = &asset_group
            && group.len() > MAX_ASSET_GROUP_BYTES
        {
            return Err(ApiError::invalid_argument(
                "asset_group",
                format!("asset_group must be at most {MAX_ASSET_GROUP_BYTES} bytes"),
            ));
        }
        let host_compromised = parse_optional_bool(params, "host_compromised")?.unwrap_or(false);
        Ok(Self {
            from,
            to,
            sensor_id: parse_text_bounded(params, "sensor_id", MAX_SENSOR_ID_BYTES)?,
            signature_id,
            severity,
            event_type,
            asset,
            asset_name,
            src_ip,
            dst_ip,
            cidr: None,
            dst_port,
            proto,
            asset_group,
            asset_group_condition: None,
            host_compromised,
            false_positive_ids: Vec::new(),
        })
    }

    /// Load the capped false-positive id set when `host_compromised` is on.
    pub(crate) async fn resolve_host_compromised(
        &mut self,
        state: &AppState,
    ) -> Result<(), ApiError> {
        if !self.host_compromised {
            return Ok(());
        }
        let (states, _) = super::dashboard::load_non_open_states(
            state.auth.pool(),
            super::dashboard::MAX_STATE_IDS,
        )
        .await?;
        self.false_positive_ids = super::compromise::false_positive_ids(&states);
        Ok(())
    }

    /// Resolve `asset_group` against the current SQLite asset table.
    ///
    /// An alert matches when its destination belongs to an asset in the named
    /// group: either the destination address falls inside one of the group's
    /// asset networks or the enriched `dst_asset` name is one of the group's
    /// asset names. The stored destination group (`asset_group` column when
    /// `dst_asset` is present) is kept as a fallback for rows whose asset name
    /// is no longer in the inventory.
    pub(crate) fn resolve_asset_group(&mut self, assets: &[Asset]) {
        let Some(group) = self.asset_group.as_deref() else {
            return;
        };
        self.asset_group_condition = Some(asset_group_condition(group, assets));
    }

    /// Append the conditions and their binds, in the same order.
    pub(crate) fn push(&self, conditions: &mut Vec<String>, binds: &mut Vec<Bind>) {
        if let Some(from) = self.from {
            conditions.push("ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
            binds.push(Bind::Micros(from.timestamp_micros()));
        }
        if let Some(to) = self.to {
            conditions.push("ts < fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
            binds.push(Bind::Micros(to.timestamp_micros()));
        }
        if let Some(sensor_id) = &self.sensor_id {
            conditions.push("sensor_id = ?".to_owned());
            binds.push(Bind::Text(sensor_id.clone()));
        }
        push_in_list(
            "signature_id",
            self.signature_id
                .iter()
                .map(|value| Bind::U32(*value))
                .collect(),
            conditions,
            binds,
        );
        push_in_list(
            "severity",
            self.severity.iter().map(|value| Bind::U8(*value)).collect(),
            conditions,
            binds,
        );
        push_in_list(
            "event_type",
            self.event_type
                .iter()
                .map(|value| Bind::Text(value.clone()))
                .collect(),
            conditions,
            binds,
        );
        if !self.asset.is_empty() {
            let placeholders = vec!["?"; self.asset.len()].join(", ");
            conditions.push(format!(
                "(src_asset IN ({placeholders}) OR dst_asset IN ({placeholders}))"
            ));
            let values = self
                .asset
                .iter()
                .map(|value| Bind::Text(value.clone()))
                .collect::<Vec<_>>();
            binds.extend(values.clone());
            binds.extend(values);
        }
        if let Some(asset_name) = &self.asset_name {
            conditions.push("(src_asset = ? OR dst_asset = ?)".to_owned());
            binds.push(Bind::Text(asset_name.clone()));
            binds.push(Bind::Text(asset_name.clone()));
        }
        if let Some(src_ip) = &self.src_ip {
            conditions.push("alerts.src_ip = toIPv6(?)".to_owned());
            binds.push(Bind::Text(src_ip.clone()));
        }
        if let Some(dst_ip) = &self.dst_ip {
            conditions.push("alerts.dest_ip = toIPv6(?)".to_owned());
            binds.push(Bind::Text(dst_ip.clone()));
        }
        if let Some(cidr) = &self.cidr {
            conditions.push(
                "((alerts.src_ip >= toIPv6(?) AND alerts.src_ip <= toIPv6(?)) \
                 OR (alerts.dest_ip >= toIPv6(?) AND alerts.dest_ip <= toIPv6(?)))"
                    .to_owned(),
            );
            binds.push(Bind::Text(cidr.start.clone()));
            binds.push(Bind::Text(cidr.end.clone()));
            binds.push(Bind::Text(cidr.start.clone()));
            binds.push(Bind::Text(cidr.end.clone()));
        }
        if let Some(dst_port) = self.dst_port {
            conditions.push("alerts.dest_port = ?".to_owned());
            binds.push(Bind::U16(dst_port));
        }
        if let Some(proto) = &self.proto {
            conditions.push("proto = ?".to_owned());
            binds.push(Bind::Text(proto.clone()));
        }
        if let Some(group) = &self.asset_group {
            if let Some((condition, group_binds)) = &self.asset_group_condition {
                conditions.push(condition.clone());
                binds.extend(group_binds.clone());
            } else {
                // Direct `push` without resolving against SQLite assets: stay
                // conservative and match the destination asset's stored group.
                conditions.push("(alerts.dst_asset <> '' AND alerts.asset_group = ?)".to_owned());
                binds.push(Bind::Text(group.clone()));
            }
        }
        if self.host_compromised {
            let mut sub = String::from(
                "SELECT DISTINCT c.sensor_id, c.alert_id FROM compromised_alerts AS c",
            );
            let mut sub_conditions: Vec<String> = Vec::new();
            let mut sub_binds: Vec<Bind> = Vec::new();
            if let Some(from) = self.from {
                sub_conditions.push("c.ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
                sub_binds.push(Bind::Micros(from.timestamp_micros()));
            }
            if let Some(to) = self.to {
                sub_conditions.push("c.ts < fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
                sub_binds.push(Bind::Micros(to.timestamp_micros()));
            }
            if !self.false_positive_ids.is_empty() {
                let placeholders = vec!["?"; self.false_positive_ids.len()].join(", ");
                sub_conditions.push(format!("toString(c.alert_id) NOT IN ({placeholders})"));
                sub_binds.extend(self.false_positive_ids.iter().cloned().map(Bind::Text));
            }
            if !sub_conditions.is_empty() {
                sub.push_str(" WHERE ");
                sub.push_str(&sub_conditions.join(" AND "));
            }
            conditions.push(format!("(sensor_id, alert_id) IN ({sub})"));
            binds.extend(sub_binds);
        }
    }
}

/// Parse a strict boolean query parameter: `true`/`false` (trimmed,
/// case-insensitive); omitted means `None`. Anything else is a 400.
pub(crate) fn parse_optional_bool(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Option<bool>, ApiError> {
    let Some(raw) = params.get(field) else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(Some(true)),
        "false" => Ok(Some(false)),
        _ => Err(ApiError::invalid_argument(
            field,
            format!("{field} must be true or false"),
        )),
    }
}

/// Build the `asset_group` predicate from the current asset table.
fn asset_group_condition(group: &str, assets: &[Asset]) -> (String, Vec<Bind>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for asset in assets {
        if asset.group.as_deref() == Some(group) {
            names.push(asset.name.clone());
        }
    }
    if !names.is_empty() {
        let placeholders = vec!["?"; names.len()].join(", ");
        clauses.push(format!("alerts.dst_asset IN ({placeholders})"));
        binds.extend(names.into_iter().map(Bind::Text));
    }
    for asset in assets {
        if asset.group.as_deref() != Some(group) {
            continue;
        }
        for network in &asset.networks {
            if let Ok((start, end)) = ipv6_range(&network.cidr) {
                clauses.push(
                    "(alerts.dest_ip >= toIPv6(?) AND alerts.dest_ip <= toIPv6(?))".to_owned(),
                );
                binds.push(Bind::Text(start));
                binds.push(Bind::Text(end));
            }
        }
    }
    // Rows persisted before the asset table changed still carry the target
    // group; only trust it when a destination asset name was enriched.
    clauses.push("(alerts.dst_asset <> '' AND alerts.asset_group = ?)".to_owned());
    binds.push(Bind::Text(group.to_owned()));
    (format!("({})", clauses.join(" OR ")), binds)
}

pub(crate) fn check_filter_len(field: &str, len: usize) -> Result<(), ApiError> {
    if len > MAX_FILTER_VALUES {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} accepts at most {MAX_FILTER_VALUES} comma separated values"),
        ));
    }
    Ok(())
}

/// Bound each value of a string list filter (query string or JSON scope).
pub(crate) fn check_filter_value_bytes(
    field: &str,
    values: &[String],
    max_bytes: usize,
) -> Result<(), ApiError> {
    if values.iter().any(|value| value.len() > max_bytes) {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} values must be at most {max_bytes} UTF-8 bytes"),
        ));
    }
    Ok(())
}

pub(crate) fn validate_range(
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<(), ApiError> {
    if let (Some(from), Some(to)) = (from, to)
        && from >= to
    {
        return Err(ApiError::invalid_argument("from", "from must be before to"));
    }
    Ok(())
}

/// `column IN (?, ?, ...)` for a non-empty list.
fn push_in_list(
    column: &str,
    values: Vec<Bind>,
    conditions: &mut Vec<String>,
    binds: &mut Vec<Bind>,
) {
    if values.is_empty() {
        return;
    }
    let placeholders = vec!["?"; values.len()].join(", ");
    conditions.push(format!("{column} IN ({placeholders})"));
    binds.extend(values);
}

// --- triage filter and SQLite state helpers -------------------------------

/// Triage status filter accepted by `/alerts` and `/alerts/timeseries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TriageFilter {
    Open,
    Acknowledged,
    Closed,
    FalsePositive,
    Untriaged,
}

impl TriageFilter {
    /// Whether one alert matches, given its stored `alert_state.status`
    /// (`None` means no row, whose effective state is `open`).
    fn matches(&self, stored_status: Option<&str>) -> bool {
        let effective = stored_status.unwrap_or("open");
        match self {
            Self::Open => effective == "open",
            Self::Acknowledged => effective == "acknowledged",
            Self::Closed => effective == "closed",
            Self::FalsePositive => effective == "false_positive",
            Self::Untriaged => stored_status.is_none(),
        }
    }
}

pub(crate) fn parse_status_value(field: &str, raw: &str) -> Result<TriageFilter, ApiError> {
    match raw.trim() {
        "open" => Ok(TriageFilter::Open),
        "acknowledged" => Ok(TriageFilter::Acknowledged),
        "closed" => Ok(TriageFilter::Closed),
        "false_positive" => Ok(TriageFilter::FalsePositive),
        "untriaged" => Ok(TriageFilter::Untriaged),
        _ => Err(ApiError::invalid_argument(
            field,
            "status must be one of open, acknowledged, closed, false_positive or untriaged",
        )),
    }
}

fn parse_status_filter(params: &HashMap<String, String>) -> Result<Option<TriageFilter>, ApiError> {
    let Some(raw) = params.get("status") else {
        return Ok(None);
    };
    parse_status_value("status", raw).map(Some)
}

/// Resolve the shared alert-list filters and optional triage filter from a
/// query string, including `asset_group` resolution against the asset table.
pub(crate) async fn parse_alert_query_filters(
    state: &AppState,
    params: &HashMap<String, String>,
) -> Result<(AlertFilters, Option<TriageFilter>), ApiError> {
    let status_filter = parse_status_filter(params)?;
    let mut filters = AlertFilters::from_params(params)?;
    if filters.asset_group.is_some() {
        let assets = load_assets(state).await?;
        filters.resolve_asset_group(&assets);
    }
    filters.resolve_host_compromised(state).await?;
    Ok((filters, status_filter))
}

/// Whether the SQLite ids describe rows to include or exclude.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TriageIdsMode {
    Include,
    Exclude,
}

fn triage_filter_id_query(
    filter: &TriageFilter,
) -> (TriageIdsMode, &'static str, Option<&'static str>) {
    match filter {
        TriageFilter::Untriaged => (
            TriageIdsMode::Exclude,
            "SELECT alert_id FROM alert_state ORDER BY alert_id",
            None,
        ),
        TriageFilter::Open => (
            TriageIdsMode::Exclude,
            "SELECT alert_id FROM alert_state WHERE status != 'open' ORDER BY alert_id",
            None,
        ),
        TriageFilter::Acknowledged => (
            TriageIdsMode::Include,
            "SELECT alert_id FROM alert_state WHERE status = ? ORDER BY alert_id",
            Some("acknowledged"),
        ),
        TriageFilter::Closed => (
            TriageIdsMode::Include,
            "SELECT alert_id FROM alert_state WHERE status = ? ORDER BY alert_id",
            Some("closed"),
        ),
        TriageFilter::FalsePositive => (
            TriageIdsMode::Include,
            "SELECT alert_id FROM alert_state WHERE status = ? ORDER BY alert_id",
            Some("false_positive"),
        ),
    }
}

/// Load the alert ids whose stored state defines the filter, capped at
/// `limit + 1` rows so callers can detect a larger set without loading it.
/// Callers compare `ids.len() > limit` and either fall back to a bounded scan
/// (flat alert list) or reject the request (group endpoints).
pub(crate) async fn load_triage_filter_ids(
    pool: &sqlx::SqlitePool,
    filter: &TriageFilter,
    limit: usize,
) -> Result<(TriageIdsMode, Vec<String>), ApiError> {
    let cap = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
    let (mode, sql, bind_status) = triage_filter_id_query(filter);
    let sql = format!("{sql} LIMIT ?");
    // The only dynamic part is the literal ` LIMIT ?` suffix above.
    let mut query = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(sql));
    if let Some(status) = bind_status {
        query = query.bind(status);
    }
    let rows = query
        .bind(cap)
        .fetch_all(pool)
        .await
        .map_err(|err| ApiError::internal("failed to read alert_state", &err))?;
    Ok((mode, rows))
}

/// Add one ClickHouse predicate from a mode and an id list.
pub(crate) fn push_triage_condition(
    mode: TriageIdsMode,
    ids: &[String],
    conditions: &mut Vec<String>,
    binds: &mut Vec<Bind>,
) {
    match mode {
        TriageIdsMode::Include if ids.is_empty() => conditions.push("1 = 0".to_owned()),
        TriageIdsMode::Include => {
            let placeholders = vec!["?"; ids.len()].join(", ");
            conditions.push(format!("toString(alert_id) IN ({placeholders})"));
            binds.extend(ids.iter().cloned().map(Bind::Text));
        }
        TriageIdsMode::Exclude if ids.is_empty() => {}
        TriageIdsMode::Exclude => {
            let placeholders = vec!["?"; ids.len()].join(", ");
            conditions.push(format!("toString(alert_id) NOT IN ({placeholders})"));
            binds.extend(ids.iter().cloned().map(Bind::Text));
        }
    }
}

/// One alert's triage summary for list/detail decoration.
#[derive(Debug, Clone)]
struct TriageSummary {
    status: String,
    assignee_id: Option<String>,
    updated_at: Option<String>,
}

/// Load triage summaries for `ids` in bounded SQLite `IN` chunks.
async fn load_triage_summaries(
    pool: &sqlx::SqlitePool,
    ids: &[String],
) -> Result<HashMap<String, TriageSummary>, ApiError> {
    let mut unique: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for id in ids {
        if seen.insert(id.as_str()) {
            unique.push(id.clone());
        }
    }
    let mut summaries = HashMap::with_capacity(unique.len());
    for chunk in unique.chunks(SQLITE_IN_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT alert_id, status, assignee_id, updated_at FROM alert_state \
             WHERE alert_id IN ({placeholders})"
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
        for id in chunk {
            query = query.bind(id);
        }
        let rows = query
            .fetch_all(pool)
            .await
            .map_err(|err| ApiError::internal("failed to read alert_state", &err))?;
        for row in rows {
            let alert_id: String = row
                .try_get("alert_id")
                .map_err(|err| ApiError::internal("failed to read alert_state", &err))?;
            let status: String = row
                .try_get("status")
                .map_err(|err| ApiError::internal("failed to read alert_state", &err))?;
            summaries.insert(
                alert_id,
                TriageSummary {
                    status,
                    assignee_id: row.try_get("assignee_id").ok().flatten(),
                    updated_at: row.try_get("updated_at").ok().flatten(),
                },
            );
        }
    }
    Ok(summaries)
}

fn apply_triage_summary(item: &mut AlertItem, summary: Option<&TriageSummary>) {
    match summary {
        Some(summary) => {
            item.triage_status = Some(summary.status.clone());
            item.assignee_id = summary.assignee_id.clone();
            item.triage_updated_at = summary.updated_at.clone();
        }
        None => {
            item.triage_status = Some("open".to_owned());
            item.assignee_id = None;
            item.triage_updated_at = None;
        }
    }
}

pub(crate) async fn attach_triage_to_items(
    state: &AppState,
    items: &mut [AlertItem],
) -> Result<(), ApiError> {
    if items.is_empty() {
        return Ok(());
    }
    let ids: Vec<String> = items.iter().map(|item| item.alert_id.to_string()).collect();
    let summaries = load_triage_summaries(state.auth.pool(), &ids).await?;
    for item in items {
        let summary = summaries.get(&item.alert_id.to_string());
        apply_triage_summary(item, summary);
    }
    Ok(())
}

async fn attach_triage_to_related(
    state: &AppState,
    response: &mut AlertRelatedResponse,
) -> Result<(), ApiError> {
    let mut ids: Vec<String> = Vec::with_capacity(
        1 + response.same_flow.len()
            + response.same_five_tuple.len()
            + response.same_src.len()
            + response.same_dst.len(),
    );
    ids.push(response.base.alert_id.to_string());
    for group in [
        &response.same_flow,
        &response.same_five_tuple,
        &response.same_src,
        &response.same_dst,
    ] {
        ids.extend(group.iter().map(|item| item.alert_id.to_string()));
    }
    let summaries = load_triage_summaries(state.auth.pool(), &ids).await?;
    let base_id = response.base.alert_id.to_string();
    apply_triage_summary(&mut response.base, summaries.get(&base_id));
    for group in [
        &mut response.same_flow,
        &mut response.same_five_tuple,
        &mut response.same_src,
        &mut response.same_dst,
    ] {
        for item in group {
            let summary = summaries.get(&item.alert_id.to_string());
            apply_triage_summary(item, summary);
        }
    }
    Ok(())
}

/// Stored status only (for scan-time triage filtering).
async fn load_state_statuses(
    pool: &sqlx::SqlitePool,
    ids: &[String],
) -> Result<HashMap<String, String>, ApiError> {
    let summaries = load_triage_summaries(pool, ids).await?;
    Ok(summaries
        .into_iter()
        .map(|(id, summary)| (id, summary.status))
        .collect())
}

// --- handlers -------------------------------------------------------------

/// Alerts, newest first, with optional filters and keyset pagination.
#[utoipa::path(
    get,
    path = "/api/v1/alerts",
    tag = "alerts",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page"),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339"),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339"),
        ("sensor_id" = Option<String>, Query, description = "Sensor that recorded the alert; at most 256 UTF-8 bytes"),
        ("signature_id" = Option<String>, Query, description = "One integer or a comma separated list"),
        ("severity" = Option<String>, Query, description = "One severity or a comma separated list (1 = high)"),
        ("event_type" = Option<String>, Query, description = "One event type or a comma separated list; each value at most 128 UTF-8 bytes"),
        ("asset" = Option<String>, Query, description = "One asset name or a comma separated list (max 100; each value at most 1024 UTF-8 bytes); matches src_asset or dst_asset"),
        ("asset_name" = Option<String>, Query, description = "Single exact asset name (commas are part of the name, never split; at most 1024 bytes); matches src_asset or dst_asset equal to this value"),
        ("src_ip" = Option<String>, Query, description = "Exact source IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_ip" = Option<String>, Query, description = "Exact destination IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("cidr" = Option<String>, Query, description = "Single IPv4 or IPv6 address or CIDR; matches alerts whose src_ip or dest_ip falls inside the range (bare address means /32 or /128; zero-length prefixes are rejected); ANDed with other filters"),
        ("dst_port" = Option<u16>, Query, description = "Exact destination port, 0-65535 (0 is the unset/missing port value)", minimum = 0, maximum = 65535),
        ("proto" = Option<String>, Query, description = "Exact, case-sensitive transport protocol, e.g. TCP or UDP; empty string matches rows with an empty proto (zero-tuple anomalies); at most 64 UTF-8 bytes"),
        ("asset_group" = Option<String>, Query, description = "Target asset group (non-empty, at most 256 bytes); matches alerts whose destination asset belongs to the group (current assets networks/names, with stored dst_asset group fallback)"),
        ("host_compromised" = Option<bool>, Query, description = "仅看失陷主机：true 时只返回存在主机失陷判定且当前处置状态不为 false_positive 的告警；false 或缺省不加过滤；取值忽略首尾空白与大小写，非法值返回 400（field=host_compromised）"),
        ("status" = Option<String>, Query, description = "Triage filter: open/acknowledged/closed/false_positive, or untriaged. `open` includes alerts with no alert_state row (the implicit default); `untriaged` matches only alerts with no row. Large state sets use a bounded scan: a page may contain fewer than `limit` rows (including empty `items`) with a non-null `next_cursor`; clients must follow `next_cursor` until it is null"),
        ("q" = Option<String>, Query, description = "Not implemented: accepted and ignored for client compatibility; full-text search is not available")
    ),
    responses(
        (status = 200, description = "Alerts, newest first, each with merged triage_status/assignee_id/triage_updated_at. A status filter with more than 1000 triage ids scans ClickHouse in bounded batches (max 50000 rows/request) and may return a partial or empty page with a non-null next_cursor", body = AlertListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_alerts(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertListResponse>, ApiError> {
    let limit = parse_limit(&params, super::DEFAULT_LIMIT)?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_alert_cursor(raw))
        .transpose()?;
    let (mut filters, status_filter) = parse_alert_query_filters(&state, &params).await?;
    // `cidr` is a list-only filter: other endpoints sharing AlertFilters must
    // not silently accept it.
    filters.cidr = parse_cidr_param(&params, "cidr")?;

    // Small triage id sets are pushed into ClickHouse as a bounded IN/NOT IN
    // so keyset pagination stays exact; larger sets fall back to a batched
    // scan that looks up state per chunk instead of sending a huge list.
    let mut status_ids: Option<(TriageIdsMode, Vec<String>)> = None;
    let mut scan_filter = false;
    if let Some(filter) = &status_filter {
        let (mode, ids) =
            load_triage_filter_ids(state.auth.pool(), filter, MAX_STATUS_IN_IDS).await?;
        if ids.len() > MAX_STATUS_IN_IDS {
            scan_filter = true;
        } else {
            status_ids = Some((mode, ids));
        }
    }

    let (rows, next_cursor) = if scan_filter {
        let filter = status_filter
            .as_ref()
            .expect("scan_filter is only set with a status filter");
        scan_alerts_with_status(&state, &filters, cursor.as_ref(), limit, filter).await?
    } else {
        let mut conditions: Vec<String> = Vec::new();
        let mut binds: Vec<Bind> = Vec::new();
        filters.push(&mut conditions, &mut binds);
        if let Some((mode, ids)) = &status_ids {
            push_triage_condition(*mode, ids, &mut conditions, &mut binds);
        }
        if let Some(cursor) = cursor {
            conditions
                .push("(toUnixTimestamp64Micro(ts), alert_id, sensor_id) < (?, ?, ?)".to_owned());
            binds.push(Bind::Micros(cursor.micros));
            binds.push(Bind::U64(cursor.alert_id));
            binds.push(Bind::Text(cursor.sensor_id));
        }

        let where_sql = if conditions.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conditions.join(" AND "))
        };
        let sql = format!(
            "SELECT {ALERT_COLUMNS} FROM alerts{where_sql} \
             ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT ?"
        );
        binds.push(Bind::U64(u64::from(limit)));
        let query = bind_all(state.store.client().query(&sql), binds);

        let rows = timed(&state, "failed to query alerts", async move {
            query.fetch_all::<AlertRow>().await
        })
        .await?;
        let next_cursor = if rows.len() as u32 == limit {
            rows.last().map(|row| {
                encode_alert_cursor(row.ts.timestamp_micros(), row.alert_id, &row.sensor_id)
            })
        } else {
            None
        };
        (rows, next_cursor)
    };

    // An empty page needs neither enrichment query.
    let keys: Vec<OccurrenceKey> = rows.iter().map(AlertRow::occurrence_key).collect();
    let counts = if rows.is_empty() {
        Ok(HashMap::new())
    } else {
        match load_alert_counts(&state, &keys, filters.from, filters.to).await {
            Ok(counts) => Ok(counts),
            Err(reason) => {
                // Occurrence counts are an optional enrichment: degrade to
                // `alert_count: null` for the whole page (the UI shows "—")
                // instead of failing the alert list. Only the fixed error
                // class is logged; bound values and SQL are never logged.
                tracing::warn!(
                    target: "sentinel::api",
                    reason,
                    "failed to count alert occurrences; returning alert list without alert_count"
                );
                Err(reason)
            }
        }
    };
    let states = if rows.is_empty() {
        HashMap::new()
    } else {
        let alert_ids: Vec<u64> = rows.iter().map(|row| row.alert_id).collect();
        load_alert_states(state.auth.pool(), &alert_ids).await?
    };
    let triage_ids: Vec<String> = rows.iter().map(|row| row.alert_id.to_string()).collect();
    let summaries = if rows.is_empty() {
        HashMap::new()
    } else {
        load_triage_summaries(state.auth.pool(), &triage_ids).await?
    };

    let mut items: Vec<AlertItem> = rows
        .into_iter()
        .map(|row| {
            let alert_id = row.alert_id;
            let id_text = alert_id.to_string();
            let mut item = row.into_item(&state.labels);
            item.triage_status = Some(
                states
                    .get(&alert_id)
                    .cloned()
                    .unwrap_or_else(|| "open".to_owned()),
            );
            if let Some(summary) = summaries.get(&id_text) {
                item.assignee_id = summary.assignee_id.clone();
                item.triage_updated_at = summary.updated_at.clone();
            }
            item
        })
        .collect();
    let missing_counts = apply_alert_counts(&mut items, &keys, counts);
    if missing_counts > 0 {
        tracing::debug!(
            target: "sentinel::api",
            missing = missing_counts,
            "alert occurrence aggregate omitted some page keys; using conservative count 1"
        );
    }
    super::compromise::attach_compromise_to_items(&state, &mut items).await?;

    Ok(Json(AlertListResponse { items, next_cursor }))
}

/// Bounded scan settings for the triage-status fallback.
#[derive(Debug, Clone, Copy)]
struct ScanLimits {
    budget: Duration,
    chunk_rows: usize,
    max_rows: usize,
}

#[derive(Debug)]
enum ScanChunkError {
    Timeout,
    Api(ApiError),
}

/// Core of the triage-status fallback scan, independent of ClickHouse/SQLite
/// so timeout and boundary behaviour can be unit tested with fake chunks.
///
/// A page may contain fewer than `limit` rows (including an empty list) with
/// a non-null cursor when the scan stops at the row cap or the total deadline
/// after collecting rows / scanning a full chunk. With no collected rows a
/// timeout is an explicit 503 error. The returned cursor always points just
/// after the last row the caller may need next (the last returned row for a
/// full page, otherwise the last scanned row), so keyset pagination never
/// skips rows.
async fn scan_alert_page<F, Fut>(
    cursor: Option<AlertCursor>,
    limit: u32,
    status_filter: &TriageFilter,
    limits: ScanLimits,
    mut fetch_chunk: F,
) -> Result<(Vec<AlertRow>, Option<String>), ApiError>
where
    F: FnMut(Option<AlertCursor>, usize, Instant) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<(AlertRow, Option<String>)>, ScanChunkError>>,
{
    let deadline = Instant::now() + limits.budget;
    let timeout_result = |matched: Vec<AlertRow>,
                          scan_cursor: Option<AlertCursor>|
     -> Result<(Vec<AlertRow>, Option<String>), ApiError> {
        if matched.is_empty() {
            Err(ApiError::unavailable(format!(
                "alert status scan timed out after {} ms",
                limits.budget.as_millis()
            )))
        } else {
            let next_cursor = scan_cursor.as_ref().map(|cursor| {
                encode_alert_cursor(cursor.micros, cursor.alert_id, &cursor.sensor_id)
            });
            Ok((matched, next_cursor))
        }
    };
    let mut scan_cursor = cursor;
    let mut scanned = 0usize;
    let mut matched: Vec<AlertRow> = Vec::new();

    loop {
        if Instant::now() >= deadline {
            return timeout_result(matched, scan_cursor);
        }
        let chunk = match fetch_chunk(scan_cursor.clone(), limits.chunk_rows, deadline).await {
            Ok(rows) => rows,
            Err(ScanChunkError::Timeout) => return timeout_result(matched, scan_cursor),
            Err(ScanChunkError::Api(err)) => return Err(err),
        };
        let chunk_len = chunk.len();
        if chunk_len == 0 {
            return Ok((matched, None));
        }
        let last_key = chunk.last().map(|(row, _)| AlertCursor {
            micros: row.ts.timestamp_micros(),
            alert_id: row.alert_id,
            sensor_id: row.sensor_id.clone(),
        });
        for (row, stored_status) in chunk {
            if !status_filter.matches(stored_status.as_deref()) {
                continue;
            }
            let row_cursor = AlertCursor {
                micros: row.ts.timestamp_micros(),
                alert_id: row.alert_id,
                sensor_id: row.sensor_id.clone(),
            };
            matched.push(row);
            if matched.len() as u32 == limit {
                let next_cursor = encode_alert_cursor(
                    row_cursor.micros,
                    row_cursor.alert_id,
                    &row_cursor.sensor_id,
                );
                return Ok((matched, Some(next_cursor)));
            }
        }
        scanned += chunk_len;
        scan_cursor = last_key;
        if chunk_len < limits.chunk_rows {
            return Ok((matched, None));
        }
        if scanned >= limits.max_rows {
            let next_cursor = scan_cursor.as_ref().map(|cursor| {
                encode_alert_cursor(cursor.micros, cursor.alert_id, &cursor.sensor_id)
            });
            return Ok((matched, next_cursor));
        }
        if Instant::now() >= deadline {
            return timeout_result(matched, scan_cursor);
        }
    }
}

/// Fallback list scan for triage filters whose id set exceeds
/// [`MAX_STATUS_IN_IDS`]. The whole scan shares one deadline from
/// `storage.clickhouse.operation_timeout_ms`; each chunk uses the remaining
/// time for both the ClickHouse query and the SQLite state lookup.
async fn scan_alerts_with_status(
    state: &AppState,
    filters: &AlertFilters,
    cursor: Option<&AlertCursor>,
    limit: u32,
    status_filter: &TriageFilter,
) -> Result<(Vec<AlertRow>, Option<String>), ApiError> {
    let limits = ScanLimits {
        budget: super::query_timeout(state),
        chunk_rows: SCAN_CHUNK_ROWS,
        max_rows: MAX_SCAN_ROWS,
    };
    scan_alert_page(
        cursor.cloned(),
        limit,
        status_filter,
        limits,
        move |scan_cursor, chunk_rows, deadline| async move {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ScanChunkError::Timeout);
            }
            let mut conditions: Vec<String> = Vec::new();
            let mut binds: Vec<Bind> = Vec::new();
            filters.push(&mut conditions, &mut binds);
            if let Some(cursor) = &scan_cursor {
                conditions.push(
                    "(toUnixTimestamp64Micro(ts), alert_id, sensor_id) < (?, ?, ?)".to_owned(),
                );
                binds.push(Bind::Micros(cursor.micros));
                binds.push(Bind::U64(cursor.alert_id));
                binds.push(Bind::Text(cursor.sensor_id.clone()));
            }
            let where_sql = if conditions.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", conditions.join(" AND "))
            };
            let sql = format!(
                "SELECT {ALERT_COLUMNS} FROM alerts{where_sql} \
             ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT ?"
            );
            binds.push(Bind::U64(chunk_rows as u64));
            let query = bind_all(state.store.client().query(&sql), binds);
            let rows =
                match tokio::time::timeout(
                    remaining,
                    async move { query.fetch_all::<AlertRow>().await },
                )
                .await
                {
                    Err(_) => return Err(ScanChunkError::Timeout),
                    Ok(Err(err)) => {
                        return Err(ScanChunkError::Api(super::clickhouse_error(
                            "failed to query alerts",
                            err,
                        )));
                    }
                    Ok(Ok(rows)) => rows,
                };
            if rows.is_empty() {
                return Ok(Vec::new());
            }
            let ids: Vec<String> = rows.iter().map(|row| row.alert_id.to_string()).collect();
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ScanChunkError::Timeout);
            }
            let stored =
                match tokio::time::timeout(remaining, load_state_statuses(state.auth.pool(), &ids))
                    .await
                {
                    Err(_) => return Err(ScanChunkError::Timeout),
                    Ok(Err(err)) => return Err(ScanChunkError::Api(err)),
                    Ok(Ok(stored)) => stored,
                };
            Ok(rows
                .into_iter()
                .map(|row| {
                    let status = stored.get(&row.alert_id.to_string()).cloned();
                    (row, status)
                })
                .collect())
        },
    )
    .await
}

/// Alert counts in fixed 5-minute buckets.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/timeseries",
    tag = "alerts",
    params(
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339; defaults to to - 24h. The window must not exceed 90 days"),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339; defaults to now"),
        ("bucket_seconds" = Option<u32>, Query, description = "Bucket width; omitted or 300 (5 minutes) only", minimum = 300, maximum = 300),
        ("sensor_id" = Option<String>, Query, description = "Sensor that recorded the alert; at most 256 UTF-8 bytes"),
        ("signature_id" = Option<String>, Query, description = "One integer or a comma separated list"),
        ("severity" = Option<String>, Query, description = "One severity or a comma separated list (1 = high)"),
        ("event_type" = Option<String>, Query, description = "One event type or a comma separated list; each value at most 128 UTF-8 bytes"),
        ("asset" = Option<String>, Query, description = "One asset name or a comma separated list (max 100; each value at most 1024 UTF-8 bytes); matches src_asset or dst_asset"),
        ("asset_name" = Option<String>, Query, description = "Single exact asset name (commas are part of the name, never split; at most 1024 bytes); matches src_asset or dst_asset equal to this value"),
        ("src_ip" = Option<String>, Query, description = "Exact source IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_ip" = Option<String>, Query, description = "Exact destination IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_port" = Option<u16>, Query, description = "Exact destination port, 0-65535 (0 is the unset/missing port value)", minimum = 0, maximum = 65535),
        ("proto" = Option<String>, Query, description = "Exact, case-sensitive transport protocol, e.g. TCP or UDP; empty string matches rows with an empty proto (zero-tuple anomalies); at most 64 UTF-8 bytes"),
        ("asset_group" = Option<String>, Query, description = "Target asset group (non-empty, at most 256 bytes)"),
        ("host_compromised" = Option<bool>, Query, description = "仅看失陷主机：true 时只统计存在主机失陷判定且当前处置状态不为 false_positive 的告警；false 或缺省不加过滤；取值忽略首尾空白与大小写，非法值返回 400（field=host_compromised）"),
        ("status" = Option<String>, Query, description = "Triage filter: open/acknowledged/closed/false_positive, or untriaged. Small state sets (<=1000 matching/excluded ids) use parameterized IN/NOT IN in the ClickHouse aggregate within the requested window; larger sets scan alerts in the requested window in keyset batches (max 100000 rows) and aggregate in Rust. Without a status filter ClickHouse aggregates directly"),
        ("q" = Option<String>, Query, description = "Not implemented: accepted and ignored for client compatibility")
    ),
    responses(
        (status = 200, description = "5-minute alert counts, oldest first", body = AlertTimeseriesResponse),
        (status = 400, description = "Invalid parameter, or status filter scan reached the row limit for the requested window", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow, or the status scan timed out", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn alert_timeseries(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertTimeseriesResponse>, ApiError> {
    let bucket_seconds = parse_timeseries_bucket(&params)?;
    let (mut filters, status_filter) = parse_alert_query_filters(&state, &params).await?;
    let window = resolve_timeseries_window(filters.from, filters.to, Utc::now())?;
    filters.from = Some(window.from);
    filters.to = Some(window.to);

    let mut base_conditions: Vec<String> = Vec::new();
    let mut base_binds: Vec<Bind> = Vec::new();
    filters.push(&mut base_conditions, &mut base_binds);

    let budget = super::query_timeout(&state);
    let counts = tokio::time::timeout(
        budget,
        collect_timeseries_counts(
            &state,
            &base_conditions,
            &base_binds,
            status_filter.as_ref(),
        ),
    )
    .await
    .map_err(|_| {
        ApiError::unavailable(format!(
            "alert timeseries query timed out after {} ms",
            budget.as_millis()
        ))
    })??;

    let items = build_timeseries_points(&counts, window.from, window.to, bucket_seconds);
    Ok(Json(AlertTimeseriesResponse {
        bucket_seconds,
        from: rfc3339(window.from),
        to: rfc3339(window.to),
        items,
    }))
}

fn parse_timeseries_bucket(params: &HashMap<String, String>) -> Result<u32, ApiError> {
    let Some(raw) = params.get("bucket_seconds") else {
        return Ok(TIMESERIES_BUCKET_SECONDS);
    };
    let value = raw.trim().parse::<u32>().ok();
    if value != Some(TIMESERIES_BUCKET_SECONDS) {
        return Err(ApiError::invalid_argument(
            "bucket_seconds",
            format!("bucket_seconds must be {TIMESERIES_BUCKET_SECONDS}"),
        ));
    }
    Ok(TIMESERIES_BUCKET_SECONDS)
}

struct TimeseriesWindow {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
}

fn resolve_timeseries_window(
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<TimeseriesWindow, ApiError> {
    let to = to.unwrap_or(now);
    let from = from.unwrap_or_else(|| to - ChronoDuration::hours(24));
    if from >= to {
        return Err(ApiError::invalid_argument("from", "from must be before to"));
    }
    if to - from > ChronoDuration::days(MAX_TIMESERIES_DAYS) {
        return Err(ApiError::invalid_argument(
            "from",
            format!("time range must not exceed {MAX_TIMESERIES_DAYS} days"),
        ));
    }
    Ok(TimeseriesWindow { from, to })
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TimeseriesRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    bucket: DateTime<Utc>,
    severity: u8,
    alert_count: u64,
}

async fn query_timeseries_rows(
    state: &AppState,
    conditions: &[String],
    binds: &[Bind],
) -> Result<Vec<TimeseriesRow>, ApiError> {
    let where_sql = if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    };
    let sql = format!(
        "SELECT toDateTime64(toStartOfInterval(ts, INTERVAL {TIMESERIES_BUCKET_SECONDS} SECOND), 6, 'UTC') AS bucket, \
         severity, count() AS alert_count FROM alerts{where_sql} \
         GROUP BY bucket, severity ORDER BY bucket ASC, severity ASC"
    );
    let query = bind_all(state.store.client().query(&sql), binds.to_vec());
    timed(state, "failed to query alert timeseries", async move {
        query.fetch_all::<TimeseriesRow>().await
    })
    .await
}

type BucketCounts = BTreeMap<i64, BTreeMap<u8, u64>>;

fn add_timeseries_rows(counts: &mut BucketCounts, rows: Vec<TimeseriesRow>) {
    for row in rows {
        *counts
            .entry(row.bucket.timestamp_micros())
            .or_default()
            .entry(row.severity)
            .or_insert(0) += row.alert_count;
    }
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TimeseriesScanRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    alert_id: u64,
    sensor_id: String,
    severity: u8,
}

/// Window-aware status scan for `/timeseries`: reads alerts matching the
/// ClickHouse filters in keyset batches, looks the batch's states up in
/// SQLite and aggregates 5-minute buckets in Rust. Only alerts inside the
/// requested window are inspected, so global `alert_state` growth no longer
/// causes a permanent error. A shared deadline bounds total time and at most
/// [`MAX_TIMESERIES_SCAN_ROWS`] rows are scanned.
async fn collect_timeseries_counts_scan(
    state: &AppState,
    base_conditions: &[String],
    base_binds: &[Bind],
    filter: &TriageFilter,
) -> Result<BucketCounts, ApiError> {
    let budget = super::query_timeout(state);
    let deadline = Instant::now() + budget;
    let timeout_error = || {
        ApiError::unavailable(format!(
            "alert timeseries status scan timed out after {} ms",
            budget.as_millis()
        ))
    };
    let bucket_micros = i64::from(TIMESERIES_BUCKET_SECONDS) * 1_000_000;
    let mut counts: BucketCounts = BTreeMap::new();
    let mut cursor: Option<AlertCursor> = None;
    let mut scanned = 0usize;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_error());
        }
        let mut conditions = base_conditions.to_vec();
        let mut binds = base_binds.to_vec();
        if let Some(cursor) = &cursor {
            conditions
                .push("(toUnixTimestamp64Micro(ts), alert_id, sensor_id) < (?, ?, ?)".to_owned());
            binds.push(Bind::Micros(cursor.micros));
            binds.push(Bind::U64(cursor.alert_id));
            binds.push(Bind::Text(cursor.sensor_id.clone()));
        }
        let where_sql = if conditions.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conditions.join(" AND "))
        };
        let sql = format!(
            "SELECT ts, alert_id, sensor_id, severity FROM alerts{where_sql} \
             ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT ?"
        );
        binds.push(Bind::U64(TIMESERIES_SCAN_CHUNK_ROWS as u64));
        let query = bind_all(state.store.client().query(&sql), binds);
        let rows = match tokio::time::timeout(remaining, async move {
            query.fetch_all::<TimeseriesScanRow>().await
        })
        .await
        {
            Err(_) => return Err(timeout_error()),
            Ok(Err(err)) => {
                return Err(super::clickhouse_error(
                    "failed to query alert timeseries",
                    err,
                ));
            }
            Ok(Ok(rows)) => rows,
        };
        let chunk_len = rows.len();
        if chunk_len == 0 {
            break;
        }
        let last_key = rows.last().map(|row| AlertCursor {
            micros: row.ts.timestamp_micros(),
            alert_id: row.alert_id,
            sensor_id: row.sensor_id.clone(),
        });
        let ids: Vec<String> = rows.iter().map(|row| row.alert_id.to_string()).collect();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_error());
        }
        let stored =
            match tokio::time::timeout(remaining, load_state_statuses(state.auth.pool(), &ids))
                .await
            {
                Err(_) => return Err(timeout_error()),
                Ok(Err(err)) => return Err(err),
                Ok(Ok(stored)) => stored,
            };
        for row in rows {
            let stored_status = stored.get(&row.alert_id.to_string()).map(String::as_str);
            if !filter.matches(stored_status) {
                continue;
            }
            let bucket = row.ts.timestamp_micros().div_euclid(bucket_micros) * bucket_micros;
            *counts
                .entry(bucket)
                .or_default()
                .entry(row.severity)
                .or_insert(0) += 1;
        }
        scanned += chunk_len;
        if chunk_len < TIMESERIES_SCAN_CHUNK_ROWS {
            break;
        }
        if scanned >= MAX_TIMESERIES_SCAN_ROWS {
            return Err(ApiError::invalid_argument(
                "status",
                format!(
                    "status filter scan reached the {MAX_TIMESERIES_SCAN_ROWS}-row limit in the requested window; reduce the time range or filters"
                ),
            ));
        }
        cursor = last_key;
    }
    Ok(counts)
}

async fn collect_timeseries_counts(
    state: &AppState,
    base_conditions: &[String],
    base_binds: &[Bind],
    status_filter: Option<&TriageFilter>,
) -> Result<BucketCounts, ApiError> {
    let mut counts: BucketCounts = BTreeMap::new();
    if let Some(filter) = status_filter {
        // Hybrid strategy: small state sets are pushed into the ClickHouse
        // aggregate as a bounded IN/NOT IN list (still bounded by the
        // time-window base conditions); only larger sets scan the window.
        let (mode, ids) =
            load_triage_filter_ids(state.auth.pool(), filter, MAX_STATUS_IN_IDS).await?;
        if ids.len() <= MAX_STATUS_IN_IDS {
            let mut conditions = base_conditions.to_vec();
            let mut binds = base_binds.to_vec();
            push_triage_condition(mode, &ids, &mut conditions, &mut binds);
            let rows = query_timeseries_rows(state, &conditions, &binds).await?;
            add_timeseries_rows(&mut counts, rows);
            return Ok(counts);
        }
        return collect_timeseries_counts_scan(state, base_conditions, base_binds, filter).await;
    }
    let rows = query_timeseries_rows(state, base_conditions, base_binds).await?;
    add_timeseries_rows(&mut counts, rows);
    Ok(counts)
}

fn build_timeseries_points(
    counts: &BucketCounts,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    bucket_seconds: u32,
) -> Vec<AlertTimeseriesPoint> {
    let total: u64 = counts
        .values()
        .flat_map(|severities| severities.values())
        .copied()
        .sum();
    if total == 0 {
        return Vec::new();
    }
    let bucket_micros = i64::from(bucket_seconds) * 1_000_000;
    if bucket_micros <= 0 {
        return Vec::new();
    }
    let start = from.timestamp_micros().div_euclid(bucket_micros) * bucket_micros;
    let end = to.timestamp_micros();
    let mut items = Vec::new();
    let mut current = start;
    while current < end {
        let severities = counts.get(&current);
        let count = severities
            .map(|map| map.values().copied().sum())
            .unwrap_or(0);
        let severity_counts = severities
            .map(|map| {
                map.iter()
                    .filter(|(_, value)| **value > 0)
                    .map(|(severity, value)| AlertSeverityCount {
                        severity: *severity,
                        count: *value,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let bucket_start =
            DateTime::<Utc>::from_timestamp_micros(current).map_or_else(String::new, rfc3339);
        items.push(AlertTimeseriesPoint {
            bucket_start,
            count,
            severity_counts,
        });
        let Some(next) = current.checked_add(bucket_micros) else {
            break;
        };
        current = next;
    }
    items
}

/// One alert by id.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow to one sensor; uses the sorting-key prefix and disables the default window"),
        ("from" = Option<String>, Query, description = "Lower bound on `ts`, RFC 3339. When `sensor_id` is omitted the lookup defaults to the last 7 days; older alerts need an explicit `from`/`to`"),
        ("to" = Option<String>, Query, description = "Upper bound on `ts`, RFC 3339")
    ),
    responses(
        (status = 200, description = "The alert", body = AlertItem),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No alert matches", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_alert(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertItem>, ApiError> {
    let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
    let sensor_id = parse_text(&params, "sensor_id")?;
    let from = parse_time(&params, "from")?;
    let to = parse_time(&params, "to")?;
    validate_range(from, to)?;
    let budget = super::query_timeout(&state);
    let item = tokio::time::timeout(budget, async {
        let row = fetch_alert(&state, alert_id, sensor_id.as_deref(), from, to)
            .await?
            .ok_or_else(|| {
                ApiError::not_found(format!(
                    "alert {alert_id} was not found in the requested window"
                ))
            })?;
        let flow_summary = resolve_flow_summary(&state, &row).await;
        let mut item = row.into_item(&state.labels);
        item.flow_summary = flow_summary;
        attach_triage_to_items(&state, std::slice::from_mut(&mut item)).await?;
        super::compromise::attach_compromise_to_items(&state, std::slice::from_mut(&mut item))
            .await?;
        Ok::<_, ApiError>(item)
    })
    .await
    .map_err(|_| {
        ApiError::unavailable(format!(
            "alert query timed out after {} ms",
            budget.as_millis()
        ))
    })??;
    Ok(Json(item))
}

/// Alerts correlated with one alert, grouped by flow, five-tuple, source and
/// destination (PLAN.md §6.7: grouping only, no attack-chain inference).
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/related",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow the base lookup to one sensor; without it the base lookup defaults to the last 7 days and older alerts need an explicit `from`/`to`"),
        ("from" = Option<String>, Query, description = "Lower bound on the base alert `ts`, RFC 3339"),
        ("to" = Option<String>, Query, description = "Upper bound on the base alert `ts`, RFC 3339"),
        ("window_seconds" = Option<u32>, Query, description = "Correlation window around the alert (default 3600, max 86400)")
    ),
    responses(
        (status = 200, description = "Correlation groups", body = AlertRelatedResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No alert matches", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn related_alerts(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertRelatedResponse>, ApiError> {
    let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
    let sensor_id = parse_text(&params, "sensor_id")?;
    let from_param = parse_time(&params, "from")?;
    let to_param = parse_time(&params, "to")?;
    validate_range(from_param, to_param)?;
    let window = parse_window(&params)?;
    let budget = super::query_timeout(&state);

    let response = tokio::time::timeout(budget, async {
        let base = fetch_alert(&state, alert_id, sensor_id.as_deref(), from_param, to_param)
            .await?
            .ok_or_else(|| ApiError::not_found(format!("alert {alert_id} was not found")))?;
        build_related(&state, &base, window).await
    })
    .await
    .map_err(|_| {
        ApiError::unavailable(format!(
            "related alerts query timed out after {} ms",
            budget.as_millis()
        ))
    })??;

    Ok(Json(response))
}

pub(crate) async fn build_related(
    state: &AppState,
    base: &AlertRow,
    window: u32,
) -> Result<AlertRelatedResponse, ApiError> {
    let span = ChronoDuration::seconds(i64::from(window));
    let from = base.ts - span;
    let to = base.ts + span;
    let base_micros = base.ts.timestamp_micros();

    // Every group is restricted to the base alert's sensor and time window,
    // so ClickHouse reads a range of the sorting key instead of the whole
    // table; the address equality checks are answered by the bloom-filter
    // indexes on src_ip/dest_ip. All four run concurrently under one
    // request budget. Alerts without a flow id (behavior alerts) skip the
    // same-flow group: flow_id = 0 is not a real flow and must not relate
    // unrelated behavior alerts to each other. Unspecified addresses and an
    // empty proto (zero-tuple protocol anomalies) skip the matching groups
    // so unrelated anomalies do not chain through ::/empty values.
    let flow = async {
        if !has_flow_id(base.flow_id) {
            Ok::<_, ApiError>((Vec::new(), false))
        } else {
            related_group(
                state,
                &base.sensor_id,
                from,
                to,
                base_micros,
                base.alert_id,
                "flow_id = ?",
                vec![Bind::U64(base.flow_id)],
            )
            .await
        }
    };
    let five_tuple_ready = has_related_five_tuple(base);
    let src_ready = has_related_src(base);
    let dst_ready = has_related_dst(base);
    let five_tuple = async {
        if !five_tuple_ready {
            Ok::<_, ApiError>((Vec::new(), false))
        } else {
            related_group(
                state,
                &base.sensor_id,
                from,
                to,
                base_micros,
                base.alert_id,
                "proto = ? AND alerts.src_ip = toIPv6(?) AND src_port = ? \
                 AND alerts.dest_ip = toIPv6(?) AND dest_port = ?",
                vec![
                    Bind::Text(base.proto.clone()),
                    Bind::Text(base.raw_src()),
                    Bind::U16(base.src_port),
                    Bind::Text(base.raw_dest()),
                    Bind::U16(base.dest_port),
                ],
            )
            .await
        }
    };
    let src = async {
        if !src_ready {
            Ok::<_, ApiError>((Vec::new(), false))
        } else {
            related_group(
                state,
                &base.sensor_id,
                from,
                to,
                base_micros,
                base.alert_id,
                "alerts.src_ip = toIPv6(?)",
                vec![Bind::Text(base.raw_src())],
            )
            .await
        }
    };
    let dst = async {
        if !dst_ready {
            Ok::<_, ApiError>((Vec::new(), false))
        } else {
            related_group(
                state,
                &base.sensor_id,
                from,
                to,
                base_micros,
                base.alert_id,
                "alerts.dest_ip = toIPv6(?)",
                vec![Bind::Text(base.raw_dest())],
            )
            .await
        }
    };
    let (flow, five_tuple, src, dst) = tokio::join!(flow, five_tuple, src, dst);
    let (same_flow, t1) = flow?;
    let (same_five_tuple, t2) = five_tuple?;
    let (same_src, t3) = src?;
    let (same_dst, t4) = dst?;

    let mut response = AlertRelatedResponse {
        base: base.clone().into_item(&state.labels),
        window_seconds: window,
        same_flow,
        same_five_tuple,
        same_src,
        same_dst,
        truncated: t1 || t2 || t3 || t4,
    };
    attach_triage_to_related(state, &mut response).await?;
    {
        let mut slices: [&mut [AlertItem]; 5] = [
            // One batch query covers the base alert and all four groups.
            std::slice::from_mut(&mut response.base),
            response.same_flow.as_mut_slice(),
            response.same_five_tuple.as_mut_slice(),
            response.same_src.as_mut_slice(),
            response.same_dst.as_mut_slice(),
        ];
        super::compromise::attach_compromise_to_slices(state, &mut slices).await?;
    }
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn related_group(
    state: &AppState,
    sensor_id: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    base_micros: i64,
    base_alert_id: u64,
    predicate: &str,
    predicate_binds: Vec<Bind>,
) -> Result<(Vec<AlertItem>, bool), ApiError> {
    let conditions = [
        "sensor_id = ?".to_owned(),
        "ts BETWEEN fromUnixTimestamp64Micro(?, 'UTC') AND \
         fromUnixTimestamp64Micro(?, 'UTC')"
            .to_owned(),
        // Exclude the base alert itself by `(sensor_id, ts, alert_id)`, not by
        // id alone, so a different sensor with the same id is not dropped.
        "NOT (toUnixTimestamp64Micro(ts) = ? AND alert_id = ?)".to_owned(),
        predicate.to_owned(),
    ];
    let mut binds = vec![
        Bind::Text(sensor_id.to_owned()),
        Bind::Micros(from.timestamp_micros()),
        Bind::Micros(to.timestamp_micros()),
        Bind::Micros(base_micros),
        Bind::U64(base_alert_id),
    ];
    binds.extend(predicate_binds);
    binds.push(Bind::U64(u64::from(RELATED_GROUP_LIMIT)));

    let sql = format!(
        "SELECT {ALERT_COLUMNS} FROM alerts WHERE {} \
         ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT ?",
        conditions.join(" AND ")
    );
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query related alerts", async move {
        query.fetch_all::<AlertRow>().await
    })
    .await?;
    let truncated = rows.len() as u32 == RELATED_GROUP_LIMIT;
    Ok((
        rows.into_iter()
            .map(|row| row.into_item(&state.labels))
            .collect(),
        truncated,
    ))
}

/// Merge alert, flow, DNS, TLS and HTTP events of one flow into one timeline.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/timeline",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow the base lookup to one sensor; without it the base lookup defaults to the last 7 days and older alerts need an explicit `from`/`to`"),
        ("from" = Option<String>, Query, description = "Lower bound on the base alert `ts`, RFC 3339"),
        ("to" = Option<String>, Query, description = "Upper bound on the base alert `ts`, RFC 3339"),
        ("window_seconds" = Option<u32>, Query, description = "Window around the alert (default 3600, max 86400)")
    ),
    responses(
        (status = 200, description = "Merged timeline, oldest first", body = AlertTimelineResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No alert matches", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn alert_timeline(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertTimelineResponse>, ApiError> {
    let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
    let sensor_id = parse_text(&params, "sensor_id")?;
    let from_param = parse_time(&params, "from")?;
    let to_param = parse_time(&params, "to")?;
    validate_range(from_param, to_param)?;
    let window = parse_window(&params)?;
    let budget = super::query_timeout(&state);

    let response = tokio::time::timeout(budget, async {
        let base = fetch_alert(&state, alert_id, sensor_id.as_deref(), from_param, to_param)
            .await?
            .ok_or_else(|| ApiError::not_found(format!("alert {alert_id} was not found")))?;
        build_timeline(&state, &base, window).await
    })
    .await
    .map_err(|_| {
        ApiError::unavailable(format!(
            "alert timeline query timed out after {} ms",
            budget.as_millis()
        ))
    })??;

    Ok(Json(response))
}

pub(crate) async fn build_timeline(
    state: &AppState,
    base: &AlertRow,
    window: u32,
) -> Result<AlertTimelineResponse, ApiError> {
    let span = ChronoDuration::seconds(i64::from(window));
    let from = base.ts - span;
    let to = base.ts + span;
    // Behavior alerts carry flow_id = 0; that is not a real flow. Querying
    // flow_id = 0 would mix every flowless alert across the time window into
    // one timeline, so return an empty timeline instead.
    let (mut entries, truncated) = if has_flow_id(base.flow_id) {
        query_timeline_rows(state, &base.sensor_id, base.flow_id, from, to).await?
    } else {
        (Vec::new(), false)
    };
    entries.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.kind.cmp(&b.kind)));
    Ok(AlertTimelineResponse {
        alert_id: base.alert_id,
        sensor_id: base.sensor_id.clone(),
        flow_id: base.flow_id,
        window_seconds: window,
        items: entries,
        truncated,
    })
}

/// Current triage state of one alert.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/state",
    tag = "alerts",
    params(("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)")),
    responses(
        (status = 200, description = "Triage state; `open` when never changed", body = AlertStateResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_alert_state(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
) -> Result<Json<AlertStateResponse>, ApiError> {
    let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
    Ok(Json(read_alert_state(&state, alert_id).await?))
}

fn state_response_from_row(
    alert_id_text: &str,
    row: &sqlx::sqlite::SqliteRow,
) -> Result<AlertStateResponse, ApiError> {
    let status = row
        .try_get::<String, _>("status")
        .map_err(|_| ApiError::internal("failed to read alert_state.status", &"column missing"))?;
    Ok(AlertStateResponse {
        alert_id: alert_id_text.to_owned(),
        status,
        assignee_id: row.try_get("assignee_id").ok().flatten(),
        note: row.try_get("note").ok().flatten(),
        updated_at: row.try_get("updated_at").ok().flatten(),
        found: true,
    })
}

pub(crate) async fn read_alert_state(
    state: &AppState,
    alert_id: u64,
) -> Result<AlertStateResponse, ApiError> {
    let alert_id_text = alert_id.to_string();
    let row = sqlx::query(
        "SELECT status, assignee_id, note, updated_at FROM alert_state WHERE alert_id = ?",
    )
    .bind(&alert_id_text)
    .fetch_optional(state.auth.pool())
    .await
    .map_err(|err| ApiError::internal("failed to read alert_state", &err))?;

    let Some(row) = row else {
        return Ok(AlertStateResponse {
            alert_id: alert_id_text,
            status: "open".to_owned(),
            assignee_id: None,
            note: None,
            updated_at: None,
            found: false,
        });
    };
    state_response_from_row(&alert_id_text, &row)
}

pub(crate) fn validate_alert_status(status: &str) -> Result<(), ApiError> {
    if !ALERT_STATUSES.contains(&status) {
        return Err(ApiError::invalid_argument(
            "status",
            "status must be one of open, acknowledged, closed or false_positive",
        ));
    }
    Ok(())
}

pub(crate) fn validate_alert_note(note: Option<&str>) -> Result<(), ApiError> {
    if let Some(note) = note
        && note.len() > 4096
    {
        return Err(ApiError::invalid_argument(
            "note",
            "note must be at most 4096 bytes",
        ));
    }
    Ok(())
}

/// One validated `alert_state` upsert shared by the single and batch handlers.
#[derive(Debug, Clone)]
pub(crate) struct AlertStateWrite {
    pub(crate) alert_id_text: String,
    pub(crate) status: String,
    pub(crate) assignee_id: Option<String>,
    pub(crate) note: Option<String>,
}

/// Resolve the assignee: explicit assignees are only valid for non-`open`
/// states and must exist in `users`; without one the caller is assigned for
/// non-`open` statuses, matching the single PATCH endpoint.
pub(crate) async fn resolve_assignee(
    state: &AppState,
    status: &str,
    explicit: Option<String>,
    principal: &Principal,
) -> Result<Option<String>, ApiError> {
    if status == "open" {
        if explicit.is_some() {
            return Err(ApiError::invalid_argument(
                "assignee_id",
                "assignee_id must be omitted when status is open",
            ));
        }
        return Ok(None);
    }
    if let Some(assignee) = explicit {
        let exists =
            sqlx::query_scalar::<_, i64>("SELECT 1 FROM users WHERE id = ? AND disabled = 0")
                .bind(&assignee)
                .fetch_optional(state.auth.pool())
                .await
                .map_err(|err| ApiError::internal("failed to validate assignee_id", &err))?;
        if exists.is_none() {
            return Err(ApiError::invalid_argument(
                "assignee_id",
                "assignee_id does not refer to an active user",
            ));
        }
        return Ok(Some(assignee));
    }
    Ok((!principal.user_id.is_empty()).then(|| principal.user_id.clone()))
}

/// Write all states and their per-alert `alert.state` audit rows in one
/// SQLite transaction, reading the stored states back before committing. Any
/// failure (state write, read-back or audit insert) rolls the whole operation
/// back (all-or-nothing).
pub(crate) async fn write_alert_states(
    state: &AppState,
    writes: &[AlertStateWrite],
    principal: &Principal,
    ip: &ClientIp,
) -> Result<Vec<AlertStateResponse>, ApiError> {
    let mut tx = state
        .auth
        .pool()
        .begin()
        .await
        .map_err(|err| ApiError::internal("failed to write alert_state", &err))?;
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    for write in writes {
        sqlx::query(
            "INSERT INTO alert_state (id, alert_id, status, assignee_id, note, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), \
                     strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) \
             ON CONFLICT (alert_id) DO UPDATE SET status = excluded.status, \
                 assignee_id = excluded.assignee_id, note = excluded.note, \
                 updated_at = excluded.updated_at",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&write.alert_id_text)
        .bind(&write.status)
        .bind(&write.assignee_id)
        .bind(write.note.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(|err| ApiError::internal("failed to write alert_state", &err))?;
        sqlx::query(
            "INSERT INTO audit_log \
             (id, actor_id, action, object_type, object_id, result, source_ip) \
             VALUES (?, ?, 'alert.state', 'alert', ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(actor)
        .bind(&write.alert_id_text)
        .bind(crate::auth::audit::SUCCESS)
        .bind(Some(ip.0.as_str()))
        .execute(&mut *tx)
        .await
        .map_err(|err| ApiError::internal("failed to write audit log", &err))?;
    }
    let mut items = Vec::with_capacity(writes.len());
    for write in writes {
        let row = sqlx::query(
            "SELECT status, assignee_id, note, updated_at FROM alert_state WHERE alert_id = ?",
        )
        .bind(&write.alert_id_text)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| ApiError::internal("failed to read alert_state", &err))?;
        let Some(row) = row else {
            return Err(ApiError::internal(
                "failed to read alert_state after write",
                &"row missing",
            ));
        };
        items.push(state_response_from_row(&write.alert_id_text, &row)?);
    }
    tx.commit()
        .await
        .map_err(|err| ApiError::internal("failed to write alert_state", &err))?;
    Ok(items)
}

/// Acknowledge, close, mark as false positive or reopen one alert.
///
/// Writes SQLite `alert_state`; the ClickHouse alert row is never modified.
/// `analyst` and `admin` may call this, `viewer` gets 403 from the RBAC
/// middleware. POST is accepted as an alias for PATCH (PLAN.md §7.4 lists
/// POST). Unlike the batch endpoint this single-alert PATCH does not verify
/// ClickHouse existence (documented compatibility boundary; see
/// KNOWN_ISSUES.md).
#[utoipa::path(
    patch,
    path = "/api/v1/alerts/{alert_id}/state",
    tag = "alerts",
    params(("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)")),
    request_body = AlertStateRequest,
    responses(
        (status = 200, description = "Stored state", body = AlertStateResponse),
        (status = 400, description = "Invalid status", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn set_alert_state(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AlertStateRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AlertStateResponse>), ApiError> {
    let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
    let Json(body) = payload.map_err(body_error)?;
    validate_alert_status(&body.status)?;
    validate_alert_note(body.note.as_deref())?;

    let alert_id_text = alert_id.to_string();
    let assignee = resolve_assignee(&state, &body.status, None, &principal).await?;
    let writes = [AlertStateWrite {
        alert_id_text: alert_id_text.clone(),
        status: body.status,
        assignee_id: assignee,
        note: body.note,
    }];
    let mut items = write_alert_states(&state, &writes, &principal, &ip).await?;
    let state_body = items.pop().expect("one write produces one state response");
    Ok((StatusCode::OK, Json(state_body)))
}

/// `POST` alias for [`set_alert_state`] (PLAN.md §7.4 lists POST). Separate
/// handler so the OpenAPI document declares both verbs with unique ids.
#[utoipa::path(
    post,
    path = "/api/v1/alerts/{alert_id}/state",
    tag = "alerts",
    params(("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)")),
    request_body = AlertStateRequest,
    responses(
        (status = 200, description = "Stored state", body = AlertStateResponse),
        (status = 400, description = "Invalid status or body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn set_alert_state_post(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AlertStateRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AlertStateResponse>), ApiError> {
    set_alert_state(
        State(state),
        path,
        Extension(principal),
        Extension(ip),
        payload,
    )
    .await
}

// --- alert list enrichment ------------------------------------------------

/// Identity used for the alert occurrence count: same sensor, signature,
/// source address and destination address (ports, protocol and event type
/// are ignored). Addresses are stored in ClickHouse form (IPv4-mapped IPv6).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct OccurrenceKey {
    pub(crate) sensor_id: String,
    pub(crate) signature_id: u32,
    pub(crate) src_ip: String,
    pub(crate) dest_ip: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct OccurrenceRow {
    sensor_id: String,
    signature_id: u32,
    src_ip: String,
    dest_ip: String,
    alert_count: u64,
}

/// Built occurrence aggregate query and its binds.
#[derive(Debug, Clone)]
pub(crate) struct OccurrenceQuery {
    pub(crate) sql: String,
    pub(crate) binds: Vec<Bind>,
}

/// Build one ClickHouse aggregate query counting every alert that shares a
/// page row's `(sensor_id, signature_id, src_ip, dest_ip)` inside the list
/// request's `from`/`to` window (an omitted bound adds no condition).
///
/// Only the time window is applied: other list filters (severity, signature,
/// ports, ...) must not change the occurrence count. Duplicate page keys are
/// collapsed into one predicate, while `sensor_id IN (...)` and
/// `signature_id IN (...)` keep the primary-key prefix and `idx_sig` usable.
///
/// Cost: with a time window, ClickHouse prunes partitions via
/// `PARTITION BY toDate(ts)` and granules via the `(sensor_id, ts)` sorting
/// key; the address equality checks can use the `idx_src`/`idx_dst`
/// bloom-filter indexes. Without `from`/`to` it scans the relevant sensors'
/// partitions within the 180-day TTL, reading only
/// `sensor_id`/`signature_id`/`src_ip`/`dest_ip`. This is a single aggregate
/// query per list page, with no extra per-row queries.
pub(crate) fn build_occurrence_query(
    keys: &[OccurrenceKey],
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Option<OccurrenceQuery> {
    let mut seen = HashSet::new();
    let unique_keys: Vec<&OccurrenceKey> = keys.iter().filter(|key| seen.insert(*key)).collect();
    if unique_keys.is_empty() {
        return None;
    }

    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    if let Some(from) = from {
        conditions.push("ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
        binds.push(Bind::Micros(from.timestamp_micros()));
    }
    if let Some(to) = to {
        conditions.push("ts < fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
        binds.push(Bind::Micros(to.timestamp_micros()));
    }

    let sensors: BTreeSet<&str> = unique_keys
        .iter()
        .map(|key| key.sensor_id.as_str())
        .collect();
    let placeholders = vec!["?"; sensors.len()].join(", ");
    conditions.push(format!("sensor_id IN ({placeholders})"));
    binds.extend(
        sensors
            .into_iter()
            .map(|sensor| Bind::Text(sensor.to_owned())),
    );

    let signatures: BTreeSet<u32> = unique_keys.iter().map(|key| key.signature_id).collect();
    let placeholders = vec!["?"; signatures.len()].join(", ");
    conditions.push(format!("signature_id IN ({placeholders})"));
    binds.extend(signatures.into_iter().map(Bind::U32));

    let mut key_clauses = Vec::with_capacity(unique_keys.len());
    for key in unique_keys {
        key_clauses.push(
            "(sensor_id = ? AND signature_id = ? AND alerts.src_ip = toIPv6(?) \
             AND alerts.dest_ip = toIPv6(?))"
                .to_owned(),
        );
        binds.push(Bind::Text(key.sensor_id.clone()));
        binds.push(Bind::U32(key.signature_id));
        binds.push(Bind::Text(key.src_ip.clone()));
        binds.push(Bind::Text(key.dest_ip.clone()));
    }
    conditions.push(format!("({})", key_clauses.join(" OR ")));

    let sql = format!(
        "SELECT sensor_id, signature_id, toString(src_ip) AS src_ip, \
         toString(dest_ip) AS dest_ip, count() AS alert_count FROM alerts \
         WHERE {} GROUP BY sensor_id, signature_id, src_ip, dest_ip",
        conditions.join(" AND ")
    );
    Some(OccurrenceQuery { sql, binds })
}

/// Apply per-page occurrence counts to the list items.
///
/// `Ok(counts)` fills `alert_count` in place, using a conservative value of `1`
/// for a key missing from the aggregate (a row is always part of its own
/// count) and returns how many rows used that fallback. `Err` leaves every
/// `alert_count` as `None` so the list still renders when the optional count
/// query fails.
pub(crate) fn apply_alert_counts<E>(
    items: &mut [AlertItem],
    keys: &[OccurrenceKey],
    counts: Result<HashMap<OccurrenceKey, u64>, E>,
) -> usize {
    match counts {
        Ok(counts) => {
            let mut missing = 0;
            for (item, key) in items.iter_mut().zip(keys) {
                match counts.get(key) {
                    Some(&count) => item.alert_count = Some(count),
                    None => {
                        item.alert_count = Some(1);
                        missing += 1;
                    }
                }
            }
            missing
        }
        Err(_) => {
            for item in items {
                item.alert_count = None;
            }
            0
        }
    }
}

/// Count occurrences for every key on an alert-list page in one query.
///
/// Errors are reduced to a fixed reason string so callers can log why the
/// optional enrichment failed without exposing SQL or bound addresses/ids.
async fn load_alert_counts(
    state: &AppState,
    keys: &[OccurrenceKey],
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<HashMap<OccurrenceKey, u64>, &'static str> {
    let Some(built) = build_occurrence_query(keys, from, to) else {
        return Ok(HashMap::new());
    };
    let query = bind_all(state.store.client().query(&built.sql), built.binds);
    let rows = match tokio::time::timeout(
        super::query_timeout(state),
        query.fetch_all::<OccurrenceRow>(),
    )
    .await
    {
        Ok(Ok(rows)) => rows,
        Ok(Err(clickhouse::error::Error::Network(_))) => {
            return Err("ClickHouse is unreachable");
        }
        Ok(Err(clickhouse::error::Error::TimedOut)) => return Err("ClickHouse timed out"),
        Ok(Err(_)) => return Err("ClickHouse rejected the occurrence count query"),
        Err(_) => return Err("occurrence count query timed out"),
    };
    let mut counts = HashMap::with_capacity(rows.len());
    for row in rows {
        counts.insert(
            OccurrenceKey {
                sensor_id: row.sensor_id,
                signature_id: row.signature_id,
                src_ip: row.src_ip,
                dest_ip: row.dest_ip,
            },
            row.alert_count,
        );
    }
    Ok(counts)
}

/// Batch-read persistent triage states for a set of alert ids.
///
/// Ids are deduplicated and read in bounded `SQLITE_IN_CHUNK`-sized SQLite
/// `IN (...)` batches, so callers can pass more than one page's worth (for
/// example a group-list fallback up to 20000 members). Alerts without an
/// `alert_state` row default to `open`.
pub(crate) async fn load_alert_states(
    pool: &sqlx::SqlitePool,
    alert_ids: &[u64],
) -> Result<HashMap<u64, String>, ApiError> {
    let unique_ids: BTreeSet<u64> = alert_ids.iter().copied().collect();
    if unique_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let ids: Vec<String> = unique_ids.iter().map(u64::to_string).collect();
    let mut states: HashMap<u64, String> = unique_ids
        .into_iter()
        .map(|id| (id, "open".to_owned()))
        .collect();
    for chunk in ids.chunks(SQLITE_IN_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql =
            format!("SELECT alert_id, status FROM alert_state WHERE alert_id IN ({placeholders})");
        // The only dynamic part is the `?` placeholder list; ids are bound values.
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
        for id in chunk {
            query = query.bind(id);
        }
        let rows = query
            .fetch_all(pool)
            .await
            .map_err(|err| db_error("failed to read alert_state", &err))?;
        for row in rows {
            let alert_id: String = row
                .try_get("alert_id")
                .map_err(|err| db_error("failed to read alert_state.alert_id", &err))?;
            let status: String = row
                .try_get("status")
                .map_err(|err| db_error("failed to read alert_state.status", &err))?;
            if let Ok(id) = alert_id.parse::<u64>() {
                states.insert(id, status);
            }
        }
    }
    Ok(states)
}

/// Batch triage update: apply one status/assignee/note to up to 200 alerts.
///
/// Validation runs before any write, and every `alert_ids` entry must exist in
/// the retained ClickHouse `alerts` table (last 180 days) so triaging unknown
/// ids cannot bloat SQLite. Verification checks the recent 7-day partitions
/// first and only scans the older part of the 180-day window when needed,
/// under a short shared timeout (min of `operation_timeout_ms` and 5 s); ids
/// older than the 180-day retention window are rejected. The single PATCH
/// endpoint intentionally does not perform this ClickHouse check (documented
/// compatibility boundary). All state updates and their per-alert
/// `alert.state` audit rows commit in one SQLite transaction
/// (all-or-nothing); on failure a generic 500 is returned and nothing is
/// stored.
#[utoipa::path(
    post,
    path = "/api/v1/alerts/batch-state",
    tag = "alerts",
    request_body = AlertBatchStateRequest,
    responses(
        (status = 200, description = "All alerts updated together with their audit rows in one SQLite transaction", body = AlertBatchStateResponse),
        (status = 400, description = "Invalid alert_ids, status, assignee_id or note; or one or more alert_ids do not exist in the retained alert window", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable, or alert id verification timed out (recent 7-day check first, then older part of the 180-day window; capped at 5 s)", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed; nothing was changed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn batch_set_alert_state(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AlertBatchStateRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AlertBatchStateResponse>), ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    validate_alert_status(&body.status)?;
    validate_alert_note(body.note.as_deref())?;
    let alert_ids = normalize_batch_alert_ids(&body.alert_ids)?;
    let explicit_assignee = match body.assignee_id {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::invalid_argument(
                    "assignee_id",
                    "assignee_id must not be empty",
                ));
            }
            Some(trimmed.to_owned())
        }
    };
    let assignee = resolve_assignee(&state, &body.status, explicit_assignee, &principal).await?;
    verify_alert_ids_exist(&state, &alert_ids).await?;

    let writes: Vec<AlertStateWrite> = alert_ids
        .iter()
        .map(|alert_id| AlertStateWrite {
            alert_id_text: alert_id.to_string(),
            status: body.status.clone(),
            assignee_id: assignee.clone(),
            note: body.note.clone(),
        })
        .collect();
    let items = write_alert_states(&state, &writes, &principal, &ip).await?;

    Ok((
        StatusCode::OK,
        Json(AlertBatchStateResponse {
            updated: items.len() as u32,
            items,
        }),
    ))
}

/// Alert ids are verified against the ClickHouse retention window (180 days,
/// matching the `alerts` TTL) before any SQLite state or audit write. The
/// common recent window (7 days) is checked first so typical batches only
/// scan the recent partitions; older ids fall back to the rest of the
/// 180-day window. The whole verification shares a short timeout (capped at
/// 5 s / `operation_timeout_ms`) because `alerts` has no `alert_id` index.
const BATCH_EXISTENCE_WINDOW_DAYS: i64 = 180;
const BATCH_EXISTENCE_RECENT_DAYS: i64 = 7;
const BATCH_EXISTENCE_TIMEOUT_MS: u64 = 5000;

async fn query_existing_alert_ids(
    state: &AppState,
    ids: &[u64],
    time_condition: &str,
    deadline: Instant,
    budget: Duration,
) -> Result<HashSet<String>, ApiError> {
    #[derive(Debug, clickhouse::Row, Deserialize)]
    struct AlertIdRow {
        alert_id: String,
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ApiError::unavailable(format!(
            "alert id verification timed out after {} ms",
            budget.as_millis()
        )));
    }
    let placeholders = vec!["?"; ids.len()].join(", ");
    let sql = format!(
        "SELECT DISTINCT toString(alert_id) AS alert_id FROM alerts \
         WHERE alert_id IN ({placeholders}) AND {time_condition}"
    );
    let binds: Vec<Bind> = ids.iter().map(|id| Bind::U64(*id)).collect();
    let query = bind_all(state.store.client().query(&sql), binds);
    match tokio::time::timeout(
        remaining,
        async move { query.fetch_all::<AlertIdRow>().await },
    )
    .await
    {
        Err(_) => Err(ApiError::unavailable(format!(
            "alert id verification timed out after {} ms",
            budget.as_millis()
        ))),
        Ok(Err(err)) => Err(super::clickhouse_error(
            "failed to verify alert_ids exist",
            err,
        )),
        Ok(Ok(rows)) => Ok(rows.into_iter().map(|row| row.alert_id).collect()),
    }
}

async fn verify_alert_ids_exist(state: &AppState, ids: &[u64]) -> Result<(), ApiError> {
    let budget = super::query_timeout(state).min(Duration::from_millis(BATCH_EXISTENCE_TIMEOUT_MS));
    let deadline = Instant::now() + budget;
    let mut missing: HashSet<String> = ids.iter().map(ToString::to_string).collect();

    let recent_condition = format!("ts >= now() - INTERVAL {BATCH_EXISTENCE_RECENT_DAYS} DAY");
    let recent = query_existing_alert_ids(state, ids, &recent_condition, deadline, budget).await?;
    missing.retain(|id| !recent.contains(id));
    if missing.is_empty() {
        return Ok(());
    }

    let older_ids: Vec<u64> = ids
        .iter()
        .copied()
        .filter(|id| missing.contains(&id.to_string()))
        .collect();
    let older_condition = format!(
        "ts >= now() - INTERVAL {BATCH_EXISTENCE_WINDOW_DAYS} DAY \
         AND ts < now() - INTERVAL {BATCH_EXISTENCE_RECENT_DAYS} DAY"
    );
    let older =
        query_existing_alert_ids(state, &older_ids, &older_condition, deadline, budget).await?;
    missing.retain(|id| !older.contains(id));
    if missing.is_empty() {
        Ok(())
    } else {
        Err(ApiError::invalid_argument(
            "alert_ids",
            "one or more alert_ids do not exist in the retained alert window",
        ))
    }
}

/// Deduplicate and validate batch alert ids (decimal u64 strings).
fn normalize_batch_alert_ids(raw: &[String]) -> Result<Vec<u64>, ApiError> {
    let invalid =
        || ApiError::invalid_argument("alert_ids", "alert_ids must be decimal u64 strings");
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    for value in raw {
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        let id = trimmed.parse::<u64>().map_err(|_| invalid())?;
        if seen.insert(id) {
            ids.push(id);
        }
    }
    if ids.is_empty() {
        return Err(ApiError::invalid_argument(
            "alert_ids",
            "alert_ids must contain at least one alert id",
        ));
    }
    if ids.len() > MAX_BATCH_ALERT_IDS {
        return Err(ApiError::invalid_argument(
            "alert_ids",
            format!("alert_ids accepts at most {MAX_BATCH_ALERT_IDS} unique alert ids"),
        ));
    }
    Ok(ids)
}

/// Download one alert's complete JSON investigation report.
///
/// Read-only endpoint: any authenticated role that may read alerts (viewer,
/// analyst, admin; read-scoped tokens included) may export. The lookup is
/// scoped to the single `alert_id` in the path (plus optional base-alert
/// window parameters); related/timeline/PCAP data hangs off that alert only.
/// Successful exports write an `alert.export` audit row.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/export",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow the base lookup to one sensor; without it the base lookup defaults to the last 7 days and older alerts need an explicit `from`/`to`"),
        ("from" = Option<String>, Query, description = "Lower bound on the base alert `ts`, RFC 3339"),
        ("to" = Option<String>, Query, description = "Upper bound on the base alert `ts`, RFC 3339"),
        ("window_seconds" = Option<u32>, Query, description = "Correlation/timeline window around the alert (default 3600, max 86400)")
    ),
    responses(
        (status = 200, description = "JSON report download", body = AlertExportReport, content_type = "application/json"),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No alert matches", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn export_alert(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<Response, ApiError> {
    let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
    let sensor_id = parse_text(&params, "sensor_id")?;
    let from_param = parse_time(&params, "from")?;
    let to_param = parse_time(&params, "to")?;
    validate_range(from_param, to_param)?;
    let window = parse_window(&params)?;
    let budget = super::query_timeout(&state);

    let report = tokio::time::timeout(budget, async {
        let base = fetch_alert(&state, alert_id, sensor_id.as_deref(), from_param, to_param)
            .await?
            .ok_or_else(|| ApiError::not_found(format!("alert {alert_id} was not found")))?;
        let raw = fetch_alert_raw(&state, &base).await?;
        let state_body = read_alert_state(&state, alert_id).await?;
        let related = build_related(&state, &base, window).await?;
        let timeline = build_timeline(&state, &base, window).await?;
        let (pcap_items, pcap_truncated) = if has_flow_id(base.flow_id) {
            super::pcap::alert_pcap_items(
                &state,
                &base.sensor_id,
                base.flow_id,
                base.ts.timestamp_micros(),
                EXPORT_PCAP_LIMIT,
            )
            .await?
        } else {
            (Vec::new(), false)
        };

        let mut alert_item = base.into_item(&state.labels);
        alert_item.triage_status = Some(state_body.status.clone());
        alert_item.assignee_id = state_body.assignee_id.clone();
        alert_item.triage_updated_at = state_body.updated_at.clone();
        super::compromise::attach_compromise_to_items(
            &state,
            std::slice::from_mut(&mut alert_item),
        )
        .await?;

        Ok::<_, ApiError>(AlertExportReport {
            exported_at: rfc3339(Utc::now()),
            alert: alert_item,
            raw: sanitize_raw_eve(&raw),
            state: state_body,
            related: AlertExportRelated {
                window_seconds: related.window_seconds,
                same_flow: related.same_flow,
                same_five_tuple: related.same_five_tuple,
                same_src: related.same_src,
                same_dst: related.same_dst,
                truncated: related.truncated,
            },
            timeline,
            pcap: AlertExportPcap {
                items: pcap_items,
                truncated: pcap_truncated,
            },
        })
    })
    .await
    .map_err(|_| {
        ApiError::unavailable(format!(
            "alert export query timed out after {} ms",
            budget.as_millis()
        ))
    })??;

    super::audit(
        &state,
        &principal,
        &ip,
        "alert.export",
        "alert",
        Some(&alert_id.to_string()),
    )
    .await;

    let filename = export_filename(alert_id);
    let mut response = Json(report).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    let disposition =
        header::HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .map_err(|err| ApiError::internal("cannot build export headers", &err))?;
    response
        .headers_mut()
        .insert(header::CONTENT_DISPOSITION, disposition);
    Ok(response)
}

/// Lightweight sanitized raw EVE row for one alert.
///
/// Read-only endpoint (same auth/read permission as the alert detail):
/// viewer/analyst/admin and read-scoped tokens may read it. Successful reads
/// write an `alert.raw` audit row.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/raw",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow the base lookup to one sensor; without it the base lookup defaults to the last 7 days and older alerts need an explicit `from`/`to`"),
        ("from" = Option<String>, Query, description = "Lower bound on the base alert `ts`, RFC 3339"),
        ("to" = Option<String>, Query, description = "Upper bound on the base alert `ts`, RFC 3339")
    ),
    responses(
        (status = 200, description = "Sanitized raw EVE JSON", body = AlertRawResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No alert matches", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_alert_raw(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<Json<AlertRawResponse>, ApiError> {
    let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
    let sensor_id = parse_text(&params, "sensor_id")?;
    let from_param = parse_time(&params, "from")?;
    let to_param = parse_time(&params, "to")?;
    validate_range(from_param, to_param)?;
    let budget = super::query_timeout(&state);
    let alert_id_text = alert_id.to_string();

    let raw = tokio::time::timeout(budget, async {
        let base = fetch_alert(&state, alert_id, sensor_id.as_deref(), from_param, to_param)
            .await?
            .ok_or_else(|| ApiError::not_found(format!("alert {alert_id} was not found")))?;
        let raw = fetch_alert_raw(&state, &base).await?;
        Ok::<_, ApiError>(sanitize_raw_eve(&raw))
    })
    .await
    .map_err(|_| {
        ApiError::unavailable(format!(
            "alert raw query timed out after {} ms",
            budget.as_millis()
        ))
    })??;

    super::audit(
        &state,
        &principal,
        &ip,
        "alert.raw",
        "alert",
        Some(&alert_id_text),
    )
    .await;

    Ok(Json(AlertRawResponse {
        alert_id: alert_id_text,
        raw,
    }))
}

/// Payload of the packet that triggered one alert.
///
/// Read-only endpoint (same auth/read permission as `/raw`): viewer, analyst,
/// admin and read-scoped tokens may read it. Successful reads write an
/// `alert.payload` audit row.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/payload",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow the base lookup to one sensor; without it the base lookup defaults to the last 7 days and older alerts need an explicit `from`/`to`"),
        ("from" = Option<String>, Query, description = "Lower bound on the base alert `ts`, RFC 3339"),
        ("to" = Option<String>, Query, description = "Upper bound on the base alert `ts`, RFC 3339")
    ),
    responses(
        (status = 200, description = "Triggering packet payload and persisted flow response excerpt; has_payload/has_response are false when absent", body = AlertPayloadResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No alert matches", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_alert_payload(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<Json<AlertPayloadResponse>, ApiError> {
    let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
    let sensor_id = parse_text(&params, "sensor_id")?;
    let from_param = parse_time(&params, "from")?;
    let to_param = parse_time(&params, "to")?;
    validate_range(from_param, to_param)?;
    let budget = super::query_timeout(&state);
    let alert_id_text = alert_id.to_string();

    let (payload, response) = tokio::time::timeout(budget, async {
        let base = fetch_alert(&state, alert_id, sensor_id.as_deref(), from_param, to_param)
            .await?
            .ok_or_else(|| ApiError::not_found(format!("alert {alert_id} was not found")))?;
        let raw = fetch_alert_raw(&state, &base).await?;
        let response = fetch_alert_response(&state, &base).await?;
        let mut payload = extract_alert_payload(&raw);
        payload.sanitize_printable();
        Ok::<_, ApiError>((payload, response))
    })
    .await
    .map_err(|_| {
        ApiError::unavailable(format!(
            "alert payload query timed out after {} ms",
            budget.as_millis()
        ))
    })??;

    super::audit(
        &state,
        &principal,
        &ip,
        "alert.payload",
        "alert",
        Some(&alert_id_text),
    )
    .await;

    let has_payload = payload.has_payload();
    let (
        has_response,
        response_status,
        response_content_type,
        response_printable,
        response_length,
        response_truncated,
    ) = match response {
        Some(row) => (
            true,
            (row.http_status != 0).then_some(row.http_status),
            (!row.content_type.is_empty()).then_some(row.content_type),
            Some(sanitize_string(&row.excerpt)),
            Some(u64::from(row.response_length)),
            row.truncated != 0,
        ),
        None => (false, None, None, None, None, false),
    };
    Ok(Json(AlertPayloadResponse {
        alert_id: alert_id_text,
        has_payload,
        payload_printable: has_payload.then_some(payload.payload_printable).flatten(),
        payload: has_payload.then_some(payload.payload).flatten(),
        payload_length: has_payload.then_some(payload.payload_length).flatten(),
        has_response,
        response_status,
        response_content_type,
        response_printable,
        response_length,
        response_truncated,
    }))
}

/// Safe ASCII download filename for an alert export (digits only).
fn export_filename(alert_id: u64) -> String {
    format!("alert-{alert_id}.json")
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AlertPayload {
    pub(crate) payload_printable: Option<String>,
    pub(crate) payload: Option<String>,
    pub(crate) payload_length: Option<u64>,
}

impl AlertPayload {
    pub(crate) fn has_payload(&self) -> bool {
        self.payload_printable.is_some() || self.payload.is_some() || self.payload_length.is_some()
    }

    /// Sanitize `payload_printable` with the shared raw-EVE string cleaner.
    ///
    /// Callers invoke this exactly once on the raw extracted value; the
    /// Base64 `payload` is left undecoded and unredacted.
    pub(crate) fn sanitize_printable(&mut self) {
        if let Some(text) = &mut self.payload_printable {
            *text = sanitize_string(text);
        }
    }
}

/// Extract the top-level payload fields Suricata 8 writes on alert records.
///
/// Unparseable raw data, old alerts and behavior/anomaly JSON objects without
/// payload fields yield an empty [`AlertPayload`] (`has_payload = false`).
/// The returned strings are raw; call [`AlertPayload::sanitize_printable`] once
/// before exposing `payload_printable` (AI context does the sanitization in
/// its payload context builder).
pub(crate) fn extract_alert_payload(raw: &str) -> AlertPayload {
    let Ok(serde_json::Value::Object(object)) = serde_json::from_str(raw) else {
        return AlertPayload::default();
    };
    AlertPayload {
        payload_printable: object
            .get("payload_printable")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        payload: object
            .get("payload")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        payload_length: object
            .get("payload_length")
            .and_then(serde_json::Value::as_u64),
    }
}

/// Flow summary for one alert: raw `flow` object first, then the `flows` table
/// within ±1 hour of the alert time.
async fn resolve_flow_summary(state: &AppState, base: &AlertRow) -> Option<FlowSummary> {
    if !has_flow_id(base.flow_id) {
        return None;
    }
    match fetch_alert_raw(state, base).await {
        Ok(raw) => {
            if let Some(summary) = parse_alert_flow_summary(&raw) {
                return Some(summary);
            }
        }
        Err(err) => {
            tracing::warn!(
                target: "sentinel::api",
                error = ?err,
                "failed to read raw alert row for flow summary; falling back to flows table"
            );
        }
    }
    match fetch_flow_record_summary(state, base).await {
        Ok(summary) => summary,
        Err(err) => {
            tracing::warn!(
                target: "sentinel::api",
                error = ?err,
                "failed to query flow summary from flows table"
            );
            None
        }
    }
}

fn normalize_eve_time(value: &str) -> String {
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(value) {
        return rfc3339(timestamp.with_timezone(&Utc));
    }
    for format in ["%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%d %H:%M:%S%.f%z"] {
        if let Ok(timestamp) = DateTime::parse_from_str(value, format) {
            return rfc3339(timestamp.with_timezone(&Utc));
        }
    }
    value.to_owned()
}

/// Read the `flow` object from an EVE alert raw line.
///
/// Suricata 8 alert `flow` objects carry `pkts_toserver`/`pkts_toclient`,
/// `bytes_toserver`/`bytes_toclient`, `start` and the flow endpoints
/// (`src_ip`/`dest_ip`), but no `state`/`end` in the observed output.
fn parse_alert_flow_summary(raw: &str) -> Option<FlowSummary> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    let flow = value.get("flow")?.as_object()?;
    let bytes_toserver = flow
        .get("bytes_toserver")
        .and_then(serde_json::Value::as_u64);
    let bytes_toclient = flow
        .get("bytes_toclient")
        .and_then(serde_json::Value::as_u64);
    let packets_toserver = flow
        .get("pkts_toserver")
        .and_then(serde_json::Value::as_u64);
    let packets_toclient = flow
        .get("pkts_toclient")
        .and_then(serde_json::Value::as_u64);
    if bytes_toserver.is_none()
        && bytes_toclient.is_none()
        && packets_toserver.is_none()
        && packets_toclient.is_none()
    {
        return None;
    }
    let endpoint = |key: &str| {
        flow.get(key)
            .and_then(serde_json::Value::as_str)
            .map(display_ip)
    };
    let state = flow
        .get("state")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let flow_start = flow
        .get("start")
        .and_then(serde_json::Value::as_str)
        .map(normalize_eve_time);
    let flow_end = flow
        .get("end")
        .and_then(serde_json::Value::as_str)
        .map(normalize_eve_time);
    Some(FlowSummary {
        bytes_toserver: bytes_toserver.unwrap_or(0),
        bytes_toclient: bytes_toclient.unwrap_or(0),
        packets_toserver: packets_toserver.unwrap_or(0),
        packets_toclient: packets_toclient.unwrap_or(0),
        flow_state: state,
        flow_start,
        flow_end,
        src_ip: endpoint("src_ip"),
        dest_ip: endpoint("dest_ip"),
        source: "alert_flow".to_owned(),
    })
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct FlowRecordSummaryRow {
    flow_state: String,
    bytes_toserver: u64,
    bytes_toclient: u64,
    packets_toserver: u64,
    packets_toclient: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    flow_start: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    flow_end: DateTime<Utc>,
    src_ip: String,
    dest_ip: String,
}

async fn fetch_flow_record_summary(
    state: &AppState,
    base: &AlertRow,
) -> Result<Option<FlowSummary>, ApiError> {
    let from = base.ts - ChronoDuration::hours(1);
    let to = base.ts + ChronoDuration::hours(1);
    let sql = "SELECT flow_state, bytes_toserver, bytes_toclient, packets_toserver, \
               packets_toclient, flow_start, flow_end, toString(src_ip) AS src_ip, \
               toString(dest_ip) AS dest_ip FROM flows \
               WHERE sensor_id = ? AND flow_id = ? \
               AND ts BETWEEN fromUnixTimestamp64Micro(?, 'UTC') \
               AND fromUnixTimestamp64Micro(?, 'UTC') \
               ORDER BY ts DESC LIMIT 1";
    let binds = vec![
        Bind::Text(base.sensor_id.clone()),
        Bind::U64(base.flow_id),
        Bind::Micros(from.timestamp_micros()),
        Bind::Micros(to.timestamp_micros()),
    ];
    let query = bind_all(state.store.client().query(sql), binds);
    let rows = timed(
        state,
        "failed to query flow summary from flows table",
        async move { query.fetch_all::<FlowRecordSummaryRow>().await },
    )
    .await?;
    Ok(rows.into_iter().next().map(|row| FlowSummary {
        bytes_toserver: row.bytes_toserver,
        bytes_toclient: row.bytes_toclient,
        packets_toserver: row.packets_toserver,
        packets_toclient: row.packets_toclient,
        flow_state: (!row.flow_state.is_empty()).then_some(row.flow_state),
        flow_start: Some(rfc3339(row.flow_start)),
        flow_end: Some(rfc3339(row.flow_end)),
        src_ip: Some(display_ip(&row.src_ip)),
        dest_ip: Some(display_ip(&row.dest_ip)),
        source: "flow_record".to_owned(),
    }))
}

#[derive(Debug, clickhouse::Row, Deserialize)]
pub(crate) struct AlertResponseRow {
    pub(crate) http_status: u16,
    pub(crate) content_type: String,
    pub(crate) response_length: u32,
    pub(crate) excerpt: String,
    pub(crate) truncated: u8,
}

/// Latest persisted response excerpt for `base` (ReplacingMergeTree keeps the
/// newest `detected_at` row; the explicit ORDER BY also works before merges).
pub(crate) async fn fetch_alert_response(
    state: &AppState,
    base: &AlertRow,
) -> Result<Option<AlertResponseRow>, ApiError> {
    fetch_alert_response_by_key(state, &base.sensor_id, base.ts, base.alert_id).await
}

/// Latest persisted response excerpt for one alert key. Used by the main
/// context and per-related-alert context evidence lookups.
pub(crate) async fn fetch_alert_response_by_key(
    state: &AppState,
    sensor_id: &str,
    ts: DateTime<Utc>,
    alert_id: u64,
) -> Result<Option<AlertResponseRow>, ApiError> {
    let from = ts - ChronoDuration::hours(1);
    let to = ts + ChronoDuration::hours(1);
    let sql = "SELECT http_status, content_type, response_length, excerpt, truncated \
               FROM alert_responses \
               WHERE sensor_id = ? \
                 AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
                 AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
                 AND alert_id = ? \
               ORDER BY detected_at DESC LIMIT 1";
    let binds = vec![
        Bind::Text(sensor_id.to_owned()),
        Bind::Micros(from.timestamp_micros()),
        Bind::Micros(to.timestamp_micros()),
        Bind::U64(alert_id),
    ];
    let query = bind_all(state.store.client().query(sql), binds);
    let rows = timed(state, "failed to query the alert response", async move {
        query.fetch_all::<AlertResponseRow>().await
    })
    .await?;
    Ok(rows.into_iter().next())
}

pub(crate) async fn fetch_alert_raw(state: &AppState, base: &AlertRow) -> Result<String, ApiError> {
    fetch_alert_raw_by_key(state, &base.sensor_id, base.ts, base.alert_id).await
}

/// Raw EVE row for one alert key; used by the main context and per-related
/// alert payload extraction.
pub(crate) async fn fetch_alert_raw_by_key(
    state: &AppState,
    sensor_id: &str,
    ts: DateTime<Utc>,
    alert_id: u64,
) -> Result<String, ApiError> {
    #[derive(Debug, clickhouse::Row, Deserialize)]
    struct RawRow {
        raw: String,
    }
    let sql = "SELECT raw FROM alerts WHERE alert_id = ? AND sensor_id = ? \
               AND ts = fromUnixTimestamp64Micro(?, 'UTC') LIMIT 1";
    let binds = vec![
        Bind::U64(alert_id),
        Bind::Text(sensor_id.to_owned()),
        Bind::Micros(ts.timestamp_micros()),
    ];
    let query = bind_all(state.store.client().query(sql), binds);
    let rows = timed(state, "failed to query the alert raw row", async move {
        query.fetch_all::<RawRow>().await
    })
    .await?;
    Ok(rows
        .into_iter()
        .next()
        .map(|row| row.raw)
        .unwrap_or_default())
}

const REDACTED: &str = "[REDACTED]";

/// Split a key into normalized lower-case tokens on non-alphanumeric
/// separators and lower-to-upper camelCase boundaries. `session_resumed`
/// becomes `[session, resumed]` and `x-api-key` becomes `[x, api, key]`.
fn key_tokens(key: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_lower_or_digit = false;
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower_or_digit && !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            current.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_lower_or_digit = false;
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn token_is_sensitive(token: &str) -> bool {
    matches!(
        token,
        "password"
            | "passwd"
            | "pwd"
            | "pass"
            | "passphrase"
            | "secret"
            | "token"
            | "authorization"
            | "authentication"
            | "cookie"
            | "cookies"
            | "credential"
            | "credentials"
            | "apikey"
            | "sessionid"
            | "jwt"
            | "bearer"
            | "auth"
            | "sig"
    )
}

fn key_is_sensitive(key: &str) -> bool {
    let tokens = key_tokens(key);
    if tokens.is_empty() {
        return false;
    }
    if tokens.iter().any(|token| token_is_sensitive(token)) {
        return true;
    }
    // Exact normalized key names `key` / `session` are sensitive, but a token
    // like `session_resumed` is not; any `*_key`/`-key`/`.key` suffix is
    // sensitive (last token == `key`).
    if tokens.len() == 1 && (tokens[0] == "key" || tokens[0] == "session") {
        return true;
    }
    if tokens.len() > 1 && tokens.last().is_some_and(|last| last == "key") {
        return true;
    }
    const PAIRS: [(&str, &str); 9] = [
        ("session", "id"),
        ("session", "token"),
        ("csrf", "token"),
        ("refresh", "token"),
        ("access", "token"),
        ("id", "token"),
        ("api", "secret"),
        ("client", "secret"),
        ("private", "secret"),
    ];
    PAIRS.iter().any(|(left, right)| {
        tokens
            .windows(2)
            .any(|window| window[0] == *left && window[1] == *right)
    })
}

fn is_key_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.')
}

/// Consume a key name including optional bracket suffixes such as
/// `token[]` or `session[id]`.
fn scan_key_end(chars: &[char], start: usize) -> usize {
    let mut end = start;
    while end < chars.len() && is_key_char(chars[end]) {
        end += 1;
    }
    while end < chars.len() && chars[end] == '[' {
        let mut close = end + 1;
        while close < chars.len()
            && chars[close] != ']'
            && !chars[close].is_whitespace()
            && chars[close] != '='
        {
            close += 1;
        }
        if close < chars.len() && chars[close] == ']' {
            end = close + 1;
        } else {
            break;
        }
    }
    end
}

/// Whether a header-like `Key:` starts at a line boundary (or, for quoted
/// keys, after a JSON/object delimiter) rather than inside a URL or path.
fn header_key_boundary(chars: &[char], start: usize, quoted: bool) -> bool {
    if start == 0 {
        return true;
    }
    let mut index = start;
    while index > 0 && matches!(chars[index - 1], ' ' | '\t') {
        index -= 1;
    }
    if index == 0 {
        return true;
    }
    let previous = chars[index - 1];
    matches!(previous, '\r' | '\n') || (quoted && matches!(previous, '{' | ',' | '[' | ';'))
}

/// Remove userinfo (`user:pass@`) from every `//authority` occurrence,
/// including absolute and protocol-relative URLs and multiple URLs in one
/// string. `///path` (empty authority) is left untouched.
fn strip_uri_userinfo(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if i + 1 < chars.len() && chars[i] == '/' && chars[i + 1] == '/' {
            out.push_str("//");
            i += 2;
            let start = i;
            let mut end = i;
            while end < chars.len()
                && !chars[end].is_whitespace()
                && !matches!(
                    chars[end],
                    '/' | '?' | '#' | '"' | '\'' | '<' | '>' | '`' | ')' | ']' | '}' | ','
                )
            {
                end += 1;
            }
            let authority: String = chars[start..end].iter().collect();
            if let Some(at) = authority.rfind('@') {
                out.push_str(&authority[at + 1..]);
            } else {
                out.push_str(&authority);
            }
            i = end;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// If `chars[start..]` begins with an already-redacted token followed by end,
/// whitespace or a value delimiter, return the char index just past it. This
/// keeps repeated sanitization stable without hiding a longer secret that
/// happens to start with `[REDACTED]`.
fn redacted_token_end(chars: &[char], start: usize) -> Option<usize> {
    let end = start + REDACTED.len();
    if chars.len() < end {
        return None;
    }
    if !chars[start..end].iter().copied().eq(REDACTED.chars()) {
        return None;
    }
    if end == chars.len() {
        return Some(end);
    }
    matches!(
        chars[end],
        '\r' | '\n'
            | ' '
            | '\t'
            | '&'
            | '#'
            | '?'
            | '"'
            | '\''
            | '<'
            | '>'
            | ')'
            | ']'
            | '}'
            | ','
            | ';'
    )
    .then_some(end)
}

/// Redact `key=value` style assignments anywhere in a string: query strings,
/// fragments, relative paths, multiple URLs and payload snippets. Keys are
/// matched by normalized tokens so `design=`/`assign=` stay intact.
fn sanitize_assignments(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if is_key_char(ch) && (i == 0 || !is_key_char(chars[i - 1])) {
            let start = i;
            let end = scan_key_end(&chars, i);
            let mut j = end;
            while j < chars.len() && matches!(chars[j], ' ' | '\t') {
                j += 1;
            }
            if j < chars.len() && chars[j] == '=' {
                let key: String = chars[start..end].iter().collect();
                for item in &chars[start..=j] {
                    out.push(*item);
                }
                let mut value_start = j + 1;
                while value_start < chars.len() && matches!(chars[value_start], ' ' | '\t') {
                    out.push(chars[value_start]);
                    value_start += 1;
                }
                if key_is_sensitive(&key) {
                    // Keep an already-redacted value stable: re-sanitizing
                    // `token=[REDACTED]` must not append a stray `]` or eat
                    // the rest of the line.
                    if let Some(end) = redacted_token_end(&chars, value_start) {
                        out.push_str(REDACTED);
                        i = end;
                        continue;
                    }
                    let mut value_end = value_start;
                    if value_start < chars.len() && matches!(chars[value_start], '"' | '\'') {
                        let quote = chars[value_start];
                        value_end = value_start + 1;
                        let mut escaped = false;
                        while value_end < chars.len() {
                            let current = chars[value_end];
                            if escaped {
                                escaped = false;
                                value_end += 1;
                                continue;
                            }
                            if current == '\\' {
                                escaped = true;
                                value_end += 1;
                                continue;
                            }
                            if current == quote {
                                value_end += 1;
                                break;
                            }
                            value_end += 1;
                        }
                    } else {
                        while value_end < chars.len() {
                            let current = chars[value_end];
                            if current.is_whitespace()
                                || matches!(
                                    current,
                                    '&' | '#' | '?' | '"' | '\'' | '<' | '>' | ')' | ']' | '}'
                                )
                            {
                                break;
                            }
                            value_end += 1;
                        }
                    }
                    out.push_str(REDACTED);
                    i = value_end;
                } else {
                    i = value_start;
                }
                continue;
            }
            for item in &chars[start..end] {
                out.push(*item);
            }
            i = end;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn consume_header_value(chars: &[char], start: usize, out: &mut String, sensitive: bool) -> usize {
    let mut value_start = start;
    while value_start < chars.len() && matches!(chars[value_start], ' ' | '\t') {
        if sensitive {
            out.push(chars[value_start]);
        }
        value_start += 1;
    }
    if sensitive && let Some(end) = redacted_token_end(chars, value_start) {
        out.push_str(REDACTED);
        return end;
    }
    let quoted = value_start < chars.len() && matches!(chars[value_start], '"' | '\'');
    let mut value_end = value_start;
    if quoted {
        let quote = chars[value_start];
        value_end = value_start + 1;
        let mut escaped = false;
        while value_end < chars.len() {
            let current = chars[value_end];
            if escaped {
                escaped = false;
                value_end += 1;
                continue;
            }
            if current == '\\' {
                escaped = true;
                value_end += 1;
                continue;
            }
            if current == quote {
                value_end += 1;
                break;
            }
            value_end += 1;
        }
    } else {
        while value_end < chars.len() && !matches!(chars[value_end], '\r' | '\n') {
            value_end += 1;
        }
    }
    if sensitive {
        out.push_str(REDACTED);
    } else {
        for item in &chars[value_start..value_end] {
            out.push(*item);
        }
    }
    value_end
}

/// Redact header-style `Authorization: ...` / `Cookie: ...` values in
/// non-URL payload/request-header strings while preserving line breaks.
fn sanitize_headers(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        let quoted_key = matches!(chars[i], '"' | '\'');
        let (key_start, key_end, quote_end) = if quoted_key {
            let quote = chars[i];
            let start = i + 1;
            let mut end = start;
            while end < chars.len() && is_key_char(chars[end]) {
                end += 1;
            }
            if end > start && end < chars.len() && chars[end] == quote {
                (start, end, Some(end))
            } else {
                (0, 0, None)
            }
        } else if is_key_char(chars[i]) && (i == 0 || !is_key_char(chars[i - 1])) {
            let start = i;
            let mut end = i;
            while end < chars.len() && is_key_char(chars[end]) {
                end += 1;
            }
            (start, end, None)
        } else {
            (0, 0, None)
        };
        if key_end > key_start && header_key_boundary(&chars, i, quoted_key) {
            let mut colon = match quote_end {
                Some(end) => end + 1,
                None => key_end,
            };
            while colon < chars.len() && matches!(chars[colon], ' ' | '\t') {
                colon += 1;
            }
            if colon < chars.len() && chars[colon] == ':' {
                let key: String = chars[key_start..key_end].iter().collect();
                if key_is_sensitive(&key) {
                    let prefix_end = colon + 1;
                    for item in &chars[i..prefix_end] {
                        out.push(*item);
                    }
                    i = consume_header_value(&chars, prefix_end, &mut out, true);
                    continue;
                }
                if quoted_key {
                    out.push(chars[i]);
                    i += 1;
                    continue;
                }
                for item in &chars[key_start..key_end] {
                    out.push(*item);
                }
                i = key_end;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Sanitize one arbitrary string value: strip authority userinfo, redact
/// sensitive `key=value` parameters (query/fragment/relative paths/multiple
/// URLs) and sensitive header-like lines. This is best-effort redaction for
/// structured text, not decryption or decoding of opaque payloads.
pub(crate) fn sanitize_string(input: &str) -> String {
    let stripped = strip_uri_userinfo(input);
    let assignments = sanitize_assignments(&stripped);
    sanitize_headers(&assignments)
}

fn redact_json_value(value: &mut serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            let mut changed = false;
            for (key, item) in map.iter_mut() {
                if key_is_sensitive(key) && !matches!(item, serde_json::Value::Null) {
                    *item = serde_json::Value::String(REDACTED.to_owned());
                    changed = true;
                    continue;
                }
                changed |= redact_json_value(item);
            }
            changed
        }
        serde_json::Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= redact_json_value(item);
            }
            changed
        }
        serde_json::Value::String(text) => {
            let cleaned = sanitize_string(text);
            if cleaned != *text {
                *text = cleaned;
                return true;
            }
            false
        }
        _ => false,
    }
}

/// Redact credential-like values in the original EVE JSON while keeping the
/// rest of the row intact: sensitive JSON keys, URI userinfo, query/fragment
/// parameters across relative/absolute/multiple URLs, assignment-style
/// payloads and header-style lines. Unparseable raw data is omitted rather
/// than risk exposing unredacted content; opaque encoded payloads cannot be
/// decoded and are not claimed to be redacted.
pub(crate) fn sanitize_raw_eve(raw: &str) -> String {
    if raw.trim().is_empty() {
        return String::new();
    }
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(mut value) => {
            if !redact_json_value(&mut value) {
                return raw.to_owned();
            }
            serde_json::to_string(&value).unwrap_or_default()
        }
        Err(_) => String::new(),
    }
}

// --- query helpers --------------------------------------------------------

/// Load the current asset inventory for `asset_group` resolution.
pub(crate) async fn load_assets(state: &AppState) -> Result<Vec<Asset>, ApiError> {
    let service = AssetService::load(state.auth.pool().clone())
        .await
        .map_err(|err| ApiError::internal("failed to load assets", &err))?;
    service
        .list_assets()
        .await
        .map_err(|err| ApiError::internal("failed to load assets", &err))
}

/// One alert by id, using the sorting key where the caller allows it.
pub(crate) async fn fetch_alert(
    state: &AppState,
    alert_id: u64,
    sensor_id: Option<&str>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<Option<AlertRow>, ApiError> {
    let mut conditions = vec!["alert_id = ?".to_owned()];
    let mut binds = vec![Bind::U64(alert_id)];
    if let Some(sensor_id) = sensor_id {
        conditions.push("sensor_id = ?".to_owned());
        binds.push(Bind::Text(sensor_id.to_owned()));
    }
    // Without a sensor the sort key cannot be used, so bound the scan to a
    // window. With `sensor_id` the `(sensor_id, ts)` prefix narrows the scan
    // and no default window is applied; an explicit `from`/`to` still wins.
    let from = match (sensor_id, from) {
        (None, None) => Some(Utc::now() - ChronoDuration::days(DETAIL_WINDOW_DAYS)),
        (_, from) => from,
    };
    if let Some(from) = from {
        conditions.push("ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
        binds.push(Bind::Micros(from.timestamp_micros()));
    }
    if let Some(to) = to {
        conditions.push("ts < fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
        binds.push(Bind::Micros(to.timestamp_micros()));
    }

    let sql = format!(
        "SELECT {ALERT_COLUMNS} FROM alerts WHERE {} ORDER BY ts DESC LIMIT 1",
        conditions.join(" AND ")
    );
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query the alert", async move {
        query.fetch_all::<AlertRow>().await
    })
    .await?;
    Ok(rows.into_iter().next())
}

/// Correlation window from `window_seconds`, capped at one day.
fn parse_window(params: &HashMap<String, String>) -> Result<u32, ApiError> {
    let Some(raw) = params.get("window_seconds") else {
        return Ok(DEFAULT_WINDOW_SECONDS);
    };
    raw.parse::<u32>()
        .ok()
        .filter(|value| (1..=86_400).contains(value))
        .ok_or_else(|| {
            ApiError::invalid_argument(
                "window_seconds",
                "window_seconds must be an integer between 1 and 86400",
            )
        })
}

// --- timeline queries -----------------------------------------------------

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TimelineAlertRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    alert_id: u64,
    flow_id: u64,
    signature_id: u32,
    signature: String,
    category: String,
    severity: u8,
    action: String,
    proto: String,
    app_proto: String,
    pcap_ref: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TimelineFlowRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    flow_state: String,
    bytes_toserver: u64,
    bytes_toclient: u64,
    packets_toserver: u64,
    packets_toclient: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    flow_start: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    flow_end: DateTime<Utc>,
    pcap_ref: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TimelineDnsRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    query: String,
    query_type: String,
    rcode: String,
    answers: Vec<String>,
    pcap_ref: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TimelineTlsRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    sni: String,
    tls_version: String,
    ja3: String,
    ja4: String,
    pcap_ref: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TimelineHttpRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    method: String,
    hostname: String,
    uri: String,
    status: u16,
    request_body_len: u64,
    response_body_len: u64,
    pcap_ref: String,
}

/// Whether an alert carries a real flow id. `0` is the placeholder used by
/// behavior alerts and is not a flow identifier for `/related` or `/timeline`.
fn has_flow_id(flow_id: u64) -> bool {
    flow_id != 0
}

/// Whether a stored address string is unset (`::`, `0.0.0.0` and their
/// IPv4-mapped form) or empty.
fn is_unspecified_address(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => address.is_unspecified(),
        Ok(IpAddr::V6(address)) => {
            address.is_unspecified()
                || address
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_unspecified())
        }
        Err(_) => false,
    }
}

fn has_related_src(base: &AlertRow) -> bool {
    !is_unspecified_address(&base.src_ip)
}

fn has_related_dst(base: &AlertRow) -> bool {
    !is_unspecified_address(&base.dest_ip)
}

/// Five-tuple correlation needs at least one real endpoint; zero-tuple alerts
/// (both addresses unspecified) must not chain through their placeholder
/// values. Real-address alerts keep five-tuple correlation even with an empty
/// `proto` (for example normal flows without a transport protocol).
fn has_related_five_tuple(base: &AlertRow) -> bool {
    has_related_src(base) || has_related_dst(base)
}

/// Read the five event tables for one `(sensor, flow, window)`.
///
/// Each table keeps the newest [`TIMELINE_TABLE_LIMIT`] rows
/// (`ORDER BY ts DESC LIMIT ?`), so `truncated` means older rows were
/// dropped; the merged list is sorted oldest first by the caller.
async fn query_timeline_rows(
    state: &AppState,
    sensor_id: &str,
    flow_id: u64,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<(Vec<TimelineEntry>, bool), ApiError> {
    /// `WHERE` shared by every table: sorting-key prefix plus the flow id.
    const WINDOW: &str = "sensor_id = ? AND ts BETWEEN fromUnixTimestamp64Micro(?, 'UTC') \
                          AND fromUnixTimestamp64Micro(?, 'UTC') AND flow_id = ?";

    let bind = |sql: String| {
        bind_all(
            state.store.client().query(&sql),
            vec![
                Bind::Text(sensor_id.to_owned()),
                Bind::Micros(from.timestamp_micros()),
                Bind::Micros(to.timestamp_micros()),
                Bind::U64(flow_id),
                Bind::U64(u64::from(TIMELINE_TABLE_LIMIT)),
            ],
        )
    };

    let alerts = bind(format!(
        "SELECT ts, alert_id, flow_id, signature_id, signature, category, severity, \
         action, proto, app_proto, pcap_ref FROM alerts \
         WHERE {WINDOW} ORDER BY ts DESC LIMIT ?"
    ));
    let flows = bind(format!(
        "SELECT ts, flow_id, flow_state, bytes_toserver, bytes_toclient, \
         packets_toserver, packets_toclient, flow_start, flow_end, pcap_ref FROM flows \
         WHERE {WINDOW} ORDER BY ts DESC LIMIT ?"
    ));
    let dns = bind(format!(
        "SELECT ts, flow_id, query, query_type, rcode, answers, pcap_ref FROM dns \
         WHERE {WINDOW} ORDER BY ts DESC LIMIT ?"
    ));
    let tls = bind(format!(
        "SELECT ts, flow_id, sni, tls_version, ja3, ja4, pcap_ref FROM tls \
         WHERE {WINDOW} ORDER BY ts DESC LIMIT ?"
    ));
    let http = bind(format!(
        "SELECT ts, flow_id, method, hostname, uri, status, \
         request_body_len, response_body_len, pcap_ref FROM http \
         WHERE {WINDOW} ORDER BY ts DESC LIMIT ?"
    ));

    let (alerts, flows, dns, tls, http) = tokio::join!(
        timed(state, "failed to query the alert timeline", async move {
            alerts.fetch_all::<TimelineAlertRow>().await
        }),
        timed(state, "failed to query the flow timeline", async move {
            flows.fetch_all::<TimelineFlowRow>().await
        }),
        timed(state, "failed to query the dns timeline", async move {
            dns.fetch_all::<TimelineDnsRow>().await
        }),
        timed(state, "failed to query the tls timeline", async move {
            tls.fetch_all::<TimelineTlsRow>().await
        }),
        timed(state, "failed to query the http timeline", async move {
            http.fetch_all::<TimelineHttpRow>().await
        }),
    );
    let alerts = alerts?;
    let flows = flows?;
    let dns = dns?;
    let tls = tls?;
    let http = http?;

    let mut truncated = false;
    let mut entries = Vec::new();
    truncated |= alerts.len() as u32 == TIMELINE_TABLE_LIMIT;
    for row in alerts {
        let signature_zh = state.labels.signature_zh(row.signature_id, &row.signature);
        let mut entry = empty_timeline_entry(
            rfc3339(row.ts),
            "alert",
            row.flow_id,
            timeline_alert_summary(&state.labels, row.signature_id, &row.signature),
        );
        entry.alert_id = Some(row.alert_id);
        entry.severity = Some(row.severity);
        entry.pcap_ref = (!row.pcap_ref.is_empty()).then_some(row.pcap_ref);
        entry.signature = Some(row.signature);
        entry.signature_zh = signature_zh;
        entry.category = non_empty(row.category);
        entry.action = non_empty(row.action);
        entry.proto = non_empty(row.proto);
        entry.app_proto = non_empty(row.app_proto);
        entries.push(entry);
    }

    truncated |= flows.len() as u32 == TIMELINE_TABLE_LIMIT;
    for row in flows {
        let mut entry = empty_timeline_entry(
            rfc3339(row.ts),
            "flow",
            row.flow_id,
            timeline_flow_summary(&row.flow_state, row.bytes_toserver, row.bytes_toclient),
        );
        entry.pcap_ref = (!row.pcap_ref.is_empty()).then_some(row.pcap_ref);
        entry.flow_state = non_empty(row.flow_state);
        entry.bytes_toserver = Some(row.bytes_toserver);
        entry.bytes_toclient = Some(row.bytes_toclient);
        entry.packets_toserver = Some(row.packets_toserver);
        entry.packets_toclient = Some(row.packets_toclient);
        entry.flow_start = Some(rfc3339(row.flow_start));
        entry.flow_end = Some(rfc3339(row.flow_end));
        entries.push(entry);
    }

    truncated |= dns.len() as u32 == TIMELINE_TABLE_LIMIT;
    for row in dns {
        let mut entry = empty_timeline_entry(
            rfc3339(row.ts),
            "dns",
            row.flow_id,
            timeline_dns_summary(&row.query, &row.query_type, &row.rcode),
        );
        entry.pcap_ref = (!row.pcap_ref.is_empty()).then_some(row.pcap_ref);
        entry.query = Some(row.query);
        entry.query_type = Some(row.query_type);
        entry.rcode = Some(row.rcode);
        entry.answers = Some(row.answers);
        entries.push(entry);
    }

    truncated |= tls.len() as u32 == TIMELINE_TABLE_LIMIT;
    for row in tls {
        let mut entry = empty_timeline_entry(
            rfc3339(row.ts),
            "tls",
            row.flow_id,
            timeline_tls_summary(&row.sni, &row.tls_version),
        );
        entry.pcap_ref = (!row.pcap_ref.is_empty()).then_some(row.pcap_ref);
        entry.sni = Some(row.sni);
        entry.tls_version = Some(row.tls_version);
        entry.ja3 = Some(row.ja3);
        entry.ja4 = Some(row.ja4);
        entries.push(entry);
    }

    truncated |= http.len() as u32 == TIMELINE_TABLE_LIMIT;
    for row in http {
        // Timeline summaries are also embedded in export reports;
        // `timeline_http_summary` applies the same URI redaction to the HTTP
        // target (hostname + uri).
        let mut entry = empty_timeline_entry(
            rfc3339(row.ts),
            "http",
            row.flow_id,
            timeline_http_summary(&row.method, &row.hostname, &row.uri, row.status),
        );
        entry.pcap_ref = (!row.pcap_ref.is_empty()).then_some(row.pcap_ref);
        entry.method = Some(row.method);
        entry.hostname = Some(row.hostname);
        entry.uri = Some(sanitize_string(&row.uri));
        entry.status = Some(row.status);
        entry.request_body_len = Some(row.request_body_len);
        entry.response_body_len = Some(row.response_body_len);
        entries.push(entry);
    }

    Ok((entries, truncated))
}

/// Treat an empty ClickHouse string column as absent in optional timeline
/// structured fields.
fn non_empty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

/// A timeline entry with only the common fields set; callers fill the
/// kind-specific fields.
fn empty_timeline_entry(ts: String, kind: &str, flow_id: u64, summary: String) -> TimelineEntry {
    TimelineEntry {
        ts,
        kind: kind.to_owned(),
        flow_id,
        summary,
        alert_id: None,
        severity: None,
        pcap_ref: None,
        signature: None,
        signature_zh: None,
        category: None,
        action: None,
        proto: None,
        app_proto: None,
        flow_state: None,
        bytes_toserver: None,
        bytes_toclient: None,
        packets_toserver: None,
        packets_toclient: None,
        flow_start: None,
        flow_end: None,
        query: None,
        query_type: None,
        rcode: None,
        answers: None,
        method: None,
        hostname: None,
        uri: None,
        status: None,
        request_body_len: None,
        response_body_len: None,
        sni: None,
        tls_version: None,
        ja3: None,
        ja4: None,
    }
}

/// Chinese timeline summary for an alert, using the mapped label when present
/// and falling back to the original signature.
fn timeline_alert_summary(labels: &SignatureLabels, signature_id: u32, signature: &str) -> String {
    let shown = labels
        .signature_zh(signature_id, signature)
        .unwrap_or_else(|| signature.to_owned());
    format!("告警：{shown}")
}

/// Chinese label for a flow state; unknown values pass through unchanged.
fn flow_state_label_zh(state: &str) -> String {
    match state {
        "new" => "新建".to_owned(),
        "established" => "已建立".to_owned(),
        "closed" => "已关闭".to_owned(),
        "open" => "打开".to_owned(),
        "rejected" => "已拒绝".to_owned(),
        "bypassed" => "已旁路".to_owned(),
        "local_bypass" => "本地旁路".to_owned(),
        other => other.to_owned(),
    }
}

fn timeline_flow_summary(state: &str, bytes_toserver: u64, bytes_toclient: u64) -> String {
    format!(
        "流 {}（发往服务器 {bytes_toserver} 字节，发往客户端 {bytes_toclient} 字节）",
        flow_state_label_zh(state)
    )
}

fn timeline_dns_summary(query: &str, query_type: &str, rcode: &str) -> String {
    format!("DNS 查询 {query}（类型 {query_type}，响应码 {rcode}）")
}

fn timeline_tls_summary(sni: &str, tls_version: &str) -> String {
    format!("TLS 连接 {sni}（版本 {tls_version}）")
}

fn timeline_http_summary(method: &str, hostname: &str, uri: &str, status: u16) -> String {
    let target = sanitize_string(&format!("{hostname}{uri}"));
    format!("HTTP 请求 {method} {target}（状态码 {status}）")
}

/// Serialize `Option<u64>` as `Option<String>`.
fn serialize_opt_u64_as_string<S>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match value {
        Some(value) => serializer.serialize_some(&value.to_string()),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn cidr_filter_is_validated_and_anded_with_other_filters() {
        // Only the alert list parses `cidr`; the shared filter constructor must
        // ignore it so timeseries/groups/dashboard do not accept it silently.
        assert!(
            AlertFilters::from_params(&params(&[("cidr", "not-a-cidr")]))
                .unwrap()
                .cidr
                .is_none()
        );
        let mut filters = AlertFilters::from_params(&params(&[("src_ip", "10.1.0.5")])).unwrap();
        filters.cidr = parse_cidr_param(&params(&[("cidr", "10.1.2.3/16")]), "cidr").unwrap();
        assert!(filters.cidr.is_some());
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        filters.push(&mut conditions, &mut binds);
        assert_eq!(
            conditions,
            vec![
                "alerts.src_ip = toIPv6(?)".to_owned(),
                "((alerts.src_ip >= toIPv6(?) AND alerts.src_ip <= toIPv6(?)) OR (alerts.dest_ip >= toIPv6(?) AND alerts.dest_ip <= toIPv6(?)))".to_owned(),
            ]
        );
        assert_eq!(binds.len(), 1 + 4);
        // Bare IPs are accepted as host prefixes by normalize_cidr.
        assert!(
            parse_cidr_param(&params(&[("cidr", "2001:db8::1")]), "cidr")
                .unwrap()
                .is_some()
        );
        for bad in ["", "not-a-cidr", "10.0.0.0/0", "::/0", "10.0.0.0/33"] {
            let error = parse_cidr_param(&params(&[("cidr", bad)]), "cidr").unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{bad:?}");
            assert_eq!(error.field(), Some("cidr"), "{bad:?}");
        }
    }

    #[test]
    fn filters_build_in_order() {
        let filters = AlertFilters::from_params(&params(&[
            ("from", "2026-12-14T00:00:00Z"),
            ("severity", "1,2"),
            ("asset", "db-1"),
        ]))
        .unwrap();
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        filters.push(&mut conditions, &mut binds);
        assert_eq!(
            conditions,
            vec![
                "ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned(),
                "severity IN (?, ?)".to_owned(),
                "(src_asset IN (?) OR dst_asset IN (?))".to_owned(),
            ]
        );
        // from, severity x2, asset x2
        assert_eq!(binds.len(), 5);
    }

    #[test]
    fn host_compromised_filter_parses_and_pushes_down() {
        let absent = AlertFilters::from_params(&params(&[])).unwrap();
        assert!(!absent.host_compromised);
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        absent.push(&mut conditions, &mut binds);
        assert!(conditions.is_empty());
        assert!(binds.is_empty());

        let off = AlertFilters::from_params(&params(&[("host_compromised", " FALSE ")])).unwrap();
        assert!(!off.host_compromised);
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        off.push(&mut conditions, &mut binds);
        assert!(conditions.is_empty());
        assert!(binds.is_empty());

        let on = AlertFilters::from_params(&params(&[
            ("from", "2026-12-14T00:00:00Z"),
            ("to", "2026-12-14T01:00:00Z"),
            ("host_compromised", " True "),
        ]))
        .unwrap();
        assert!(on.host_compromised);
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        on.push(&mut conditions, &mut binds);
        assert_eq!(
            conditions,
            vec![
                "ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned(),
                "ts < fromUnixTimestamp64Micro(?, 'UTC')".to_owned(),
                "(sensor_id, alert_id) IN (SELECT DISTINCT c.sensor_id, c.alert_id FROM compromised_alerts AS c WHERE c.ts >= fromUnixTimestamp64Micro(?, 'UTC') AND c.ts < fromUnixTimestamp64Micro(?, 'UTC'))".to_owned(),
            ]
        );
        // outer from/to, then subquery from/to
        assert_eq!(binds.len(), 4);

        let mut with_fp = on.clone();
        with_fp.false_positive_ids = vec!["7".to_owned(), "9".to_owned()];
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        with_fp.push(&mut conditions, &mut binds);
        assert_eq!(
            conditions.last().unwrap(),
            "(sensor_id, alert_id) IN (SELECT DISTINCT c.sensor_id, c.alert_id FROM compromised_alerts AS c WHERE c.ts >= fromUnixTimestamp64Micro(?, 'UTC') AND c.ts < fromUnixTimestamp64Micro(?, 'UTC') AND toString(c.alert_id) NOT IN (?, ?))"
        );
        // outer from/to + subquery from/to + two false-positive ids
        assert_eq!(binds.len(), 6);

        for bad in ["", "yes", "1", "0", "truee", "falsey"] {
            let error =
                AlertFilters::from_params(&params(&[("host_compromised", bad)])).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(error.field(), Some("host_compromised"), "{bad}");
        }
    }

    #[test]
    fn a_reversed_time_range_is_rejected() {
        let error = AlertFilters::from_params(&params(&[
            ("from", "2026-12-14T02:00:00Z"),
            ("to", "2026-12-14T01:00:00Z"),
        ]))
        .unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn text_filter_values_are_bounded() {
        assert!(AlertFilters::from_params(&params(&[("sensor_id", &"s".repeat(256))])).is_ok());
        for (field, value, max) in [
            ("sensor_id", "s".repeat(257), 256),
            ("event_type", "e".repeat(129), 128),
            ("asset", "a".repeat(1025), 1024),
        ] {
            let error = AlertFilters::from_params(&params(&[(field, value.as_str())])).unwrap_err();
            assert_eq!(error.field(), Some(field), "{field}");
            assert!(error.message.contains(&max.to_string()), "{field}");
            let _ = max;
        }
        let many_event_types = (0..=100)
            .map(|i| format!("e{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let error =
            AlertFilters::from_params(&params(&[("event_type", &many_event_types)])).unwrap_err();
        assert_eq!(error.field(), Some("event_type"));
    }

    #[test]
    fn related_group_predicates_skip_unspecified_zero_tuple_alerts() {
        let mut row = sample_alert_row();
        assert!(has_related_src(&row));
        assert!(has_related_dst(&row));
        assert!(has_related_five_tuple(&row));

        row.src_ip = "::".to_owned();
        row.dest_ip = "::".to_owned();
        row.proto = String::new();
        assert!(!has_related_src(&row));
        assert!(!has_related_dst(&row));
        assert!(!has_related_five_tuple(&row));

        row.src_ip = "::ffff:10.0.0.1".to_owned();
        row.dest_ip = "::".to_owned();
        row.proto = "TCP".to_owned();
        assert!(has_related_src(&row));
        assert!(!has_related_dst(&row));
        assert!(
            has_related_five_tuple(&row),
            "one real endpoint keeps five-tuple correlation"
        );

        row.proto.clear();
        assert!(
            has_related_five_tuple(&row),
            "real endpoint keeps five-tuple even with empty proto"
        );

        row.src_ip = "::".to_owned();
        row.dest_ip = "::ffff:10.0.0.2".to_owned();
        row.proto = "TCP".to_owned();
        assert!(!has_related_src(&row));
        assert!(has_related_dst(&row));
        assert!(has_related_five_tuple(&row));

        row.dest_ip = "::ffff:0.0.0.0".to_owned();
        assert!(!has_related_dst(&row));
        assert!(
            !has_related_five_tuple(&row),
            "both addresses unspecified skips five-tuple"
        );

        row.src_ip = "::".to_owned();
        row.dest_ip = "::ffff:10.0.0.2".to_owned();
        row.proto = "TCP".to_owned();
        assert!(has_related_five_tuple(&row));

        for unspecified in ["", "  ", "::", "0.0.0.0", "::ffff:0.0.0.0"] {
            assert!(is_unspecified_address(unspecified), "{unspecified:?}");
        }
        for real in ["10.0.0.1", "::ffff:10.0.0.1", "2001:db8::1"] {
            assert!(!is_unspecified_address(real), "{real:?}");
        }
    }

    #[test]
    fn proto_filter_allows_only_exact_empty_and_bounded_values() {
        let filters = AlertFilters::from_params(&params(&[("proto", " TCP ")])).unwrap();
        assert_eq!(filters.proto.as_deref(), Some("TCP"));
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        filters.push(&mut conditions, &mut binds);
        assert_eq!(conditions, vec!["proto = ?".to_owned()]);
        assert_eq!(binds.len(), 1);

        let empty = AlertFilters::from_params(&params(&[("proto", "")])).unwrap();
        assert_eq!(empty.proto.as_deref(), Some(""));
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        empty.push(&mut conditions, &mut binds);
        assert_eq!(conditions, vec!["proto = ?".to_owned()]);
        assert!(matches!(&binds[0], Bind::Text(value) if value.is_empty()));

        let long = "a".repeat(MAX_PROTO_BYTES + 1);
        for bad in ["   ", long.as_str()] {
            let error = AlertFilters::from_params(&params(&[("proto", bad)])).unwrap_err();
            assert_eq!(error.field(), Some("proto"), "{bad:?}");
        }
    }

    #[test]
    fn filter_lists_are_capped_at_one_hundred_values() {
        let ok = (1..=100)
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(AlertFilters::from_params(&params(&[("signature_id", &ok)])).is_ok());
        let too_many = (1..=101)
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let error = AlertFilters::from_params(&params(&[("signature_id", &too_many)])).unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        let nonsense = AlertFilters::from_params(&params(&[("severity", "1,high")])).unwrap_err();
        assert_eq!(nonsense.status(), StatusCode::BAD_REQUEST);
        let too_many_assets = (1..=101)
            .map(|value| format!("asset-{value}"))
            .collect::<Vec<_>>()
            .join(",");
        let error = AlertFilters::from_params(&params(&[("asset", &too_many_assets)])).unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    }

    fn sample_alert_row() -> AlertRow {
        AlertRow {
            ts: DateTime::from_timestamp(1_766_000_000, 0).unwrap(),
            sensor_id: "sensor-a".to_owned(),
            alert_id: 18_446_744_073_709_551_615,
            flow_id: 1_234_567_890_123_456_789,
            community_id: "1:test".to_owned(),
            src_ip: "::ffff:10.0.0.1".to_owned(),
            src_port: 12345,
            dest_ip: "::ffff:10.0.0.2".to_owned(),
            dest_port: 80,
            proto: "TCP".to_owned(),
            app_proto: "http".to_owned(),
            signature_id: 9001,
            signature: "sig".to_owned(),
            category: "cat".to_owned(),
            severity: 2,
            action: "allowed".to_owned(),
            event_type: "other".to_owned(),
            rule_source: "local".to_owned(),
            rule_direction: "to_server".to_owned(),
            src_country: String::new(),
            src_asn: 0,
            dst_country: String::new(),
            dst_asn: 0,
            mitre_tactic_id: String::new(),
            mitre_tactic_name: String::new(),
            mitre_technique_id: String::new(),
            mitre_technique_name: String::new(),
            tags: Vec::new(),
            cve: Vec::new(),
            src_asset: String::new(),
            dst_asset: String::new(),
            asset_group: String::new(),
            criticality: String::new(),
            pcap_ref: String::new(),
        }
    }

    #[test]
    fn alert_items_include_rule_source_and_direction() {
        let value =
            serde_json::to_value(sample_alert_row().into_item(&SignatureLabels::empty())).unwrap();
        assert_eq!(value["rule_source"], "local");
        assert_eq!(value["rule_direction"], "to_server");
        assert_eq!(value["alert_id"], "18446744073709551615");
        assert_eq!(value["flow_id"], "1234567890123456789");
        assert_eq!(value["signature_zh"], serde_json::Value::Null);
        assert_eq!(value["category_zh"], serde_json::Value::Null);
        // Non-list endpoints leave the list-only fields unset: they must not
        // appear on the wire at all.
        assert!(value.get("triage_status").is_none(), "{value}");
        assert!(value.get("alert_count").is_none(), "{value}");
    }

    #[test]
    fn list_only_fields_serialize_when_set() {
        let mut item = sample_alert_row().into_item(&SignatureLabels::empty());
        item.triage_status = Some("acknowledged".to_owned());
        item.alert_count = Some(7);
        let value = serde_json::to_value(&item).unwrap();
        assert_eq!(value["triage_status"], "acknowledged");
        assert_eq!(value["alert_count"], 7);
        assert!(value["alert_count"].is_u64(), "{value}");
        assert_eq!(value["alert_id"], "18446744073709551615");
        assert_eq!(value["flow_id"], "1234567890123456789");
    }

    #[test]
    fn apply_alert_counts_degrades_all_rows_to_none_on_error() {
        let mut items = vec![
            sample_alert_row().into_item(&SignatureLabels::empty()),
            sample_alert_row().into_item(&SignatureLabels::empty()),
        ];
        items[0].alert_count = Some(9);
        items[1].alert_count = Some(9);
        let keys = vec![
            occurrence_key("sensor-a", 9001, "::ffff:10.0.0.1", "::ffff:10.0.0.2"),
            occurrence_key("sensor-b", 9002, "::ffff:10.0.0.3", "::ffff:10.0.0.4"),
        ];

        let mut counts = HashMap::new();
        counts.insert(keys[0].clone(), 2);
        let missing = apply_alert_counts(&mut items, &keys, Ok::<_, ()>(counts));
        assert_eq!(missing, 1);
        assert_eq!(items[0].alert_count, Some(2));
        // Missing key: conservative lower bound 1.
        assert_eq!(items[1].alert_count, Some(1));

        let missing = apply_alert_counts(&mut items, &keys, Err(()));
        assert_eq!(missing, 0);
        assert_eq!(items[0].alert_count, None);
        assert_eq!(items[1].alert_count, None);
        let value = serde_json::to_value(&items[0]).unwrap();
        assert!(value.get("alert_count").is_none(), "{value}");
    }

    #[test]
    fn occurrence_query_handles_a_full_page_of_five_hundred_keys() {
        let from = DateTime::from_timestamp(1_766_000_000, 0).unwrap();
        let to = DateTime::from_timestamp(1_766_003_600, 0).unwrap();
        let keys: Vec<OccurrenceKey> = (0..500_u32)
            .map(|index| {
                occurrence_key(
                    "sensor-a",
                    9001,
                    &format!("2001:0db8:0000:{index:04x}:0000:0000:0000:0001"),
                    &format!("2001:0db8:0001:{index:04x}:0000:0000:0000:0002"),
                )
            })
            .collect();
        let built = build_occurrence_query(&keys, Some(from), Some(to)).unwrap();
        assert!(
            built.sql.len() < 128 * 1024,
            "500-key SQL grew unexpectedly: {} bytes",
            built.sql.len()
        );
        assert_eq!(built.sql.matches('?').count(), built.binds.len());
        // time x2, sensor x1, signature x1, 4 binds per key
        assert_eq!(built.binds.len(), 2 + 1 + 1 + 4 * 500);
        assert_eq!(built.sql.matches("alerts.dest_ip = toIPv6(?)").count(), 500);
    }

    fn bind_repr(bind: &Bind) -> String {
        match bind {
            Bind::Micros(value) => format!("micros:{value}"),
            Bind::U64(value) => format!("u64:{value}"),
            Bind::U32(value) => format!("u32:{value}"),
            Bind::U16(value) => format!("u16:{value}"),
            Bind::U8(value) => format!("u8:{value}"),
            Bind::Text(value) => format!("text:{value}"),
        }
    }

    fn occurrence_key(sensor: &str, signature_id: u32, src: &str, dst: &str) -> OccurrenceKey {
        OccurrenceKey {
            sensor_id: sensor.to_owned(),
            signature_id,
            src_ip: src.to_owned(),
            dest_ip: dst.to_owned(),
        }
    }

    #[test]
    fn occurrence_query_uses_the_time_window_and_dedupes_keys() {
        let from = DateTime::from_timestamp(1_766_000_000, 0).unwrap();
        let to = DateTime::from_timestamp(1_766_003_600, 0).unwrap();
        let keys = vec![
            occurrence_key("sensor-b", 9002, "::ffff:10.0.0.2", "::ffff:10.0.0.9"),
            occurrence_key("sensor-a", 9001, "::ffff:10.0.0.1", "::ffff:10.0.0.2"),
            // Duplicate key: collapsed into one predicate.
            occurrence_key("sensor-a", 9001, "::ffff:10.0.0.1", "::ffff:10.0.0.2"),
        ];
        let built = build_occurrence_query(&keys, Some(from), Some(to)).unwrap();
        assert!(built.sql.contains(
            "ts >= fromUnixTimestamp64Micro(?, 'UTC') AND ts < fromUnixTimestamp64Micro(?, 'UTC')"
        ));
        assert!(built.sql.contains("sensor_id IN (?, ?)"));
        assert!(built.sql.contains("signature_id IN (?, ?)"));
        assert_eq!(built.sql.matches("alerts.src_ip = toIPv6(?)").count(), 2);
        assert!(
            built
                .sql
                .contains("GROUP BY sensor_id, signature_id, src_ip, dest_ip")
        );
        assert!(built.sql.contains("count() AS alert_count"));
        let binds: Vec<String> = built.binds.iter().map(bind_repr).collect();
        assert_eq!(
            binds,
            vec![
                format!("micros:{}", from.timestamp_micros()),
                format!("micros:{}", to.timestamp_micros()),
                "text:sensor-a".to_owned(),
                "text:sensor-b".to_owned(),
                "u32:9001".to_owned(),
                "u32:9002".to_owned(),
                // Key predicates follow first-seen order (sensor-b then sensor-a).
                "text:sensor-b".to_owned(),
                "u32:9002".to_owned(),
                "text:::ffff:10.0.0.2".to_owned(),
                "text:::ffff:10.0.0.9".to_owned(),
                "text:sensor-a".to_owned(),
                "u32:9001".to_owned(),
                "text:::ffff:10.0.0.1".to_owned(),
                "text:::ffff:10.0.0.2".to_owned(),
            ]
        );
    }

    #[test]
    fn occurrence_query_without_time_bounds_adds_no_time_condition() {
        let keys = vec![occurrence_key(
            "sensor-a",
            9001,
            "::ffff:10.0.0.1",
            "::ffff:10.0.0.2",
        )];
        let built = build_occurrence_query(&keys, None, None).unwrap();
        assert!(
            built
                .sql
                .starts_with("SELECT sensor_id, signature_id, toString(src_ip) AS src_ip")
        );
        assert!(
            built
                .sql
                .contains(" FROM alerts WHERE sensor_id IN (?) AND signature_id IN (?) AND (")
        );
        assert!(!built.sql.contains("ts >="), "{}", built.sql);
        assert!(!built.sql.contains("ts <"), "{}", built.sql);
        let binds: Vec<String> = built.binds.iter().map(bind_repr).collect();
        assert_eq!(
            binds,
            vec![
                "text:sensor-a".to_owned(),
                "u32:9001".to_owned(),
                "text:sensor-a".to_owned(),
                "u32:9001".to_owned(),
                "text:::ffff:10.0.0.1".to_owned(),
                "text:::ffff:10.0.0.2".to_owned(),
            ]
        );

        // Only the lower bound present.
        let from = DateTime::from_timestamp(1_766_000_000, 0).unwrap();
        let built = build_occurrence_query(&keys, Some(from), None).unwrap();
        assert!(
            built
                .sql
                .contains("ts >= fromUnixTimestamp64Micro(?, 'UTC')")
        );
        assert!(!built.sql.contains("ts <"), "{}", built.sql);
        assert!(matches!(
            &built.binds[0],
            Bind::Micros(value) if *value == from.timestamp_micros()
        ));

        assert!(build_occurrence_query(&[], None, None).is_none());
    }

    #[tokio::test]
    async fn alert_state_batch_read_defaults_missing_to_open() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        for (alert_id, status) in [("2001", "acknowledged"), ("2002", "closed")] {
            sqlx::query("INSERT INTO alert_state (id, alert_id, status) VALUES (?, ?, ?)")
                .bind(format!("state-{alert_id}"))
                .bind(alert_id)
                .bind(status)
                .execute(store.pool())
                .await
                .unwrap();
        }
        let states = load_alert_states(store.pool(), &[2001, 2002, 9999, 2001])
            .await
            .unwrap();
        assert_eq!(states.get(&2001).map(String::as_str), Some("acknowledged"));
        assert_eq!(states.get(&2002).map(String::as_str), Some("closed"));
        assert_eq!(states.get(&9999).map(String::as_str), Some("open"));
        assert_eq!(states.len(), 3);

        let empty = load_alert_states(store.pool(), &[]).await.unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn timeline_summaries_use_the_chinese_templates() {
        assert_eq!(
            timeline_alert_summary(&SignatureLabels::empty(), 9001, "sig"),
            "告警：sig"
        );
        assert_eq!(
            timeline_flow_summary("closed", 120, 340),
            "流 已关闭（发往服务器 120 字节，发往客户端 340 字节）"
        );
        assert_eq!(
            timeline_flow_summary("open", 0, 0),
            "流 打开（发往服务器 0 字节，发往客户端 0 字节）"
        );
        assert_eq!(
            timeline_flow_summary("established", 1, 2),
            "流 已建立（发往服务器 1 字节，发往客户端 2 字节）"
        );
        assert_eq!(
            timeline_flow_summary("new", 1, 0),
            "流 新建（发往服务器 1 字节，发往客户端 0 字节）"
        );
        assert_eq!(
            timeline_flow_summary("rejected", 0, 0),
            "流 已拒绝（发往服务器 0 字节，发往客户端 0 字节）"
        );
        assert_eq!(
            timeline_flow_summary("bypassed", 5, 6),
            "流 已旁路（发往服务器 5 字节，发往客户端 6 字节）"
        );
        assert_eq!(
            timeline_flow_summary("local_bypass", 7, 8),
            "流 本地旁路（发往服务器 7 字节，发往客户端 8 字节）"
        );
        assert_eq!(
            timeline_flow_summary("", 9, 10),
            "流 （发往服务器 9 字节，发往客户端 10 字节）"
        );
        assert_eq!(
            timeline_flow_summary("custom-state", 3, 4),
            "流 custom-state（发往服务器 3 字节，发往客户端 4 字节）"
        );
        assert_eq!(
            timeline_dns_summary("example.test", "A", "NOERROR"),
            "DNS 查询 example.test（类型 A，响应码 NOERROR）"
        );
        assert_eq!(
            timeline_tls_summary("example.test", "TLSv1.3"),
            "TLS 连接 example.test（版本 TLSv1.3）"
        );
        assert_eq!(
            timeline_http_summary("GET", "example.test", "/a?b=1", 200),
            "HTTP 请求 GET example.test/a?b=1（状态码 200）"
        );
        // Empty values still render deterministically instead of panicking.
        assert_eq!(
            timeline_alert_summary(&SignatureLabels::empty(), 1, ""),
            "告警："
        );
        assert_eq!(
            timeline_dns_summary("", "", ""),
            "DNS 查询 （类型 ，响应码 ）"
        );
    }

    #[test]
    fn alert_payload_extraction_handles_payload_legacy_and_invalid_raw() {
        let raw = serde_json::json!({
            "event_type": "alert",
            "payload": "R0VUIC8=",
            "payload_length": 5,
            "payload_printable": "GET /x?token=secret HTTP/1.1\r\nAuthorization: Bearer hdr\r\n"
        })
        .to_string();
        let mut payload = extract_alert_payload(&raw);
        assert!(payload.has_payload());
        assert_eq!(payload.payload.as_deref(), Some("R0VUIC8="));
        assert_eq!(payload.payload_length, Some(5));
        assert_eq!(
            payload.payload_printable.as_deref(),
            Some("GET /x?token=secret HTTP/1.1\r\nAuthorization: Bearer hdr\r\n")
        );
        payload.sanitize_printable();
        let printable = payload.payload_printable.unwrap();
        assert_eq!(
            printable,
            "GET /x?token=[REDACTED] HTTP/1.1\r\nAuthorization: [REDACTED]\r\n"
        );
        assert!(!printable.contains("]]"), "{printable}");
        assert!(!printable.contains("secret"));
        assert!(!printable.contains("hdr"));
        assert_eq!(sanitize_string(&printable), printable);

        let legacy = extract_alert_payload(r#"{"event_type":"alert","alert":{}}"#);
        assert!(!legacy.has_payload());
        assert!(legacy.payload_printable.is_none());
        assert!(legacy.payload.is_none());
        assert!(legacy.payload_length.is_none());

        // Behavior/anomaly raw rows and invalid JSON are not EVE alerts with
        // top-level payload fields.
        let behavior =
            extract_alert_payload(r#"{"event_type":"behavior","behavior":{"model":"beacon"}}"#);
        assert!(!behavior.has_payload());
        let invalid = extract_alert_payload("not json");
        assert!(!invalid.has_payload());
        assert!(!extract_alert_payload("").has_payload());
    }

    #[test]
    fn alert_flow_summary_uses_raw_flow_object_and_leaves_missing_fields_none() {
        let raw = r#"{"event_type":"alert","flow":{"pkts_toserver":6,"pkts_toclient":4,"bytes_toserver":600,"bytes_toclient":400,"start":"2026-01-12T08:15:28.000000+0000","src_ip":"10.0.0.1","dest_ip":"10.0.0.2","src_port":12345,"dest_port":443}}"#;
        let summary = parse_alert_flow_summary(raw).expect("raw flow summary");
        assert_eq!(summary.bytes_toserver, 600);
        assert_eq!(summary.bytes_toclient, 400);
        assert_eq!(summary.packets_toserver, 6);
        assert_eq!(summary.packets_toclient, 4);
        assert_eq!(
            summary.flow_start.as_deref(),
            Some("2026-01-12T08:15:28.000000Z")
        );
        assert!(summary.flow_end.is_none());
        assert!(summary.flow_state.is_none());
        assert_eq!(summary.src_ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(summary.dest_ip.as_deref(), Some("10.0.0.2"));
        assert_eq!(summary.source, "alert_flow");

        let with_state = r#"{"flow":{"pkts_toserver":1,"bytes_toserver":60,"state":"established","end":"2026-01-12T08:16:00.000000+0000"}}"#;
        let summary = parse_alert_flow_summary(with_state).expect("state/end");
        assert_eq!(summary.flow_state.as_deref(), Some("established"));
        assert_eq!(
            summary.flow_end.as_deref(),
            Some("2026-01-12T08:16:00.000000Z")
        );
        assert_eq!(summary.bytes_toclient, 0);
        assert!(summary.src_ip.is_none());

        assert!(parse_alert_flow_summary(r#"{"event_type":"alert"}"#).is_none());
        assert!(parse_alert_flow_summary(r#"{"flow":{"src_ip":"10.0.0.1"}}"#).is_none());
        assert!(parse_alert_flow_summary("not json").is_none());
    }

    #[tokio::test]
    async fn seeded_signature_and_category_labels_fill_alert_items_and_timeline() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let labels = SignatureLabels::load(store.pool()).await.unwrap();
        assert_eq!(
            timeline_alert_summary(
                &labels,
                2010935,
                "ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt",
            ),
            "告警：ET Web 应用 Apache Log4j 远程代码执行尝试"
        );
        assert_eq!(
            timeline_alert_summary(&labels, 9001, "unmapped signature"),
            "告警：unmapped signature"
        );
        assert_eq!(
            timeline_alert_summary(
                &labels,
                92024574,
                "ThreatFox NetSupportManager RAT botnet C2 traffic \
                 (ip:port - confidence level: 99%)",
            ),
            "告警：恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 99%）"
        );

        let row = AlertRow {
            ts: DateTime::from_timestamp(1_766_000_000, 0).unwrap(),
            sensor_id: "sensor-a".to_owned(),
            alert_id: 1,
            flow_id: 2,
            community_id: "1:test".to_owned(),
            src_ip: "::ffff:10.0.0.1".to_owned(),
            src_port: 12345,
            dest_ip: "::ffff:10.0.0.2".to_owned(),
            dest_port: 80,
            proto: "TCP".to_owned(),
            app_proto: "http".to_owned(),
            signature_id: 2010935,
            signature: "ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt".to_owned(),
            category: "Web Application Attack".to_owned(),
            severity: 1,
            action: "allowed".to_owned(),
            event_type: "network_attack".to_owned(),
            rule_source: String::new(),
            rule_direction: String::new(),
            src_country: String::new(),
            src_asn: 0,
            dst_country: String::new(),
            dst_asn: 0,
            mitre_tactic_id: String::new(),
            mitre_tactic_name: String::new(),
            mitre_technique_id: String::new(),
            mitre_technique_name: String::new(),
            tags: Vec::new(),
            cve: Vec::new(),
            src_asset: String::new(),
            dst_asset: String::new(),
            asset_group: String::new(),
            criticality: String::new(),
            pcap_ref: String::new(),
        };
        let value = serde_json::to_value(row.into_item(&labels)).unwrap();
        assert_eq!(
            value["signature_zh"],
            "ET Web 应用 Apache Log4j 远程代码执行尝试"
        );
        assert_eq!(value["category_zh"], "Web 应用攻击");
    }

    #[test]
    fn timeline_flow_ids_serialize_as_decimal_strings() {
        let mut entry = empty_timeline_entry(
            "2026-12-16T03:04:05.123456Z".to_owned(),
            "alert",
            9_223_372_036_854_775_807,
            "alert: sig".to_owned(),
        );
        entry.alert_id = Some(18_446_744_073_709_551_615);
        entry.severity = Some(1);
        let response = AlertTimelineResponse {
            alert_id: 18_446_744_073_709_551_615,
            sensor_id: "sensor-a".to_owned(),
            flow_id: 9_223_372_036_854_775_807,
            window_seconds: 3600,
            items: vec![entry],
            truncated: false,
        };
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["alert_id"], "18446744073709551615");
        assert_eq!(value["flow_id"], "9223372036854775807");
        assert_eq!(value["items"][0]["flow_id"], "9223372036854775807");
        assert_eq!(value["items"][0]["alert_id"], "18446744073709551615");
    }

    #[test]
    fn new_filters_validate_and_canonicalize() {
        let filters = AlertFilters::from_params(&params(&[
            ("src_ip", " ::ffff:10.0.0.5 "),
            ("dst_ip", "2001:0DB8::1"),
            ("dst_port", "443"),
            ("asset_group", " dmz "),
        ]))
        .unwrap();
        assert_eq!(filters.src_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(filters.dst_ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(filters.dst_port, Some(443));
        assert_eq!(filters.asset_group.as_deref(), Some("dmz"));

        let zero_port = AlertFilters::from_params(&params(&[("dst_port", "0")])).unwrap();
        assert_eq!(zero_port.dst_port, Some(0));
        let max_port = AlertFilters::from_params(&params(&[("dst_port", "65535")])).unwrap();
        assert_eq!(max_port.dst_port, Some(65535));
        for (field, value) in [
            ("src_ip", "not-an-ip"),
            ("src_ip", "10.0.0.0/24"),
            ("src_ip", ""),
            ("dst_ip", "2001:::1"),
            ("dst_port", "65536"),
            ("dst_port", "-1"),
            ("dst_port", "1,2"),
            ("dst_port", ""),
            ("asset_group", ""),
            ("asset_group", "   "),
        ] {
            let error = AlertFilters::from_params(&params(&[(field, value)])).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{field}={value}");
        }
        let long_group = "g".repeat(MAX_ASSET_GROUP_BYTES + 1);
        let error =
            AlertFilters::from_params(&params(&[("asset_group", &long_group)])).unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn asset_name_filter_is_exact_single_value() {
        let filters = AlertFilters::from_params(&params(&[("asset_name", " web,db ")])).unwrap();
        assert_eq!(filters.asset_name.as_deref(), Some("web,db"));
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        filters.push(&mut conditions, &mut binds);
        assert_eq!(conditions, vec!["(src_asset = ? OR dst_asset = ?)"]);
        assert_eq!(binds.len(), 2);

        let error = AlertFilters::from_params(&params(&[("asset_name", "")])).unwrap_err();
        assert_eq!(error.field.as_deref(), Some("asset_name"));
        let error = AlertFilters::from_params(&params(&[("asset_name", "   ")])).unwrap_err();
        assert_eq!(error.field.as_deref(), Some("asset_name"));
        let long = "a".repeat(MAX_ASSET_NAME_FILTER_BYTES + 1);
        let error = AlertFilters::from_params(&params(&[("asset_name", &long)])).unwrap_err();
        assert_eq!(error.field.as_deref(), Some("asset_name"));
    }

    #[test]
    fn asset_group_filter_resolves_against_assets_and_pushes_down() {
        use crate::enrich::asset::{Asset, AssetType, Criticality, Network};

        let network = |cidr: &str| Network {
            id: format!("n-{cidr}"),
            asset_id: "a-web".to_owned(),
            cidr: cidr.to_owned(),
            prefix_len: 24,
            note: None,
        };
        let assets = vec![
            Asset {
                id: "a-web".to_owned(),
                name: "web".to_owned(),
                asset_type: AssetType::Host,
                group: Some("dmz".to_owned()),
                owner: None,
                criticality: Criticality::High,
                tags: Vec::new(),
                description: None,
                networks: vec![network("10.0.0.0/24")],
            },
            Asset {
                id: "a-db".to_owned(),
                name: "db".to_owned(),
                asset_type: AssetType::Host,
                group: Some("data".to_owned()),
                owner: None,
                criticality: Criticality::Medium,
                tags: Vec::new(),
                description: None,
                networks: Vec::new(),
            },
        ];
        let mut filters = AlertFilters::from_params(&params(&[
            ("src_ip", "10.0.0.5"),
            ("dst_ip", "10.0.0.10"),
            ("dst_port", "443"),
            ("asset_group", "dmz"),
        ]))
        .unwrap();
        filters.resolve_asset_group(&assets);
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        filters.push(&mut conditions, &mut binds);
        assert_eq!(
            conditions,
            vec![
                "alerts.src_ip = toIPv6(?)".to_owned(),
                "alerts.dest_ip = toIPv6(?)".to_owned(),
                "alerts.dest_port = ?".to_owned(),
                "(alerts.dst_asset IN (?) OR (alerts.dest_ip >= toIPv6(?) AND alerts.dest_ip <= toIPv6(?)) OR (alerts.dst_asset <> '' AND alerts.asset_group = ?))".to_owned(),
            ]
        );
        // src_ip, dst_ip, dst_port, asset name, range start/end, stored group
        assert_eq!(binds.len(), 7);
    }

    #[test]
    fn alert_cursors_include_the_sensor_id() {
        let encoded = encode_alert_cursor(1_766_000_000_123_456, 42, "sensor-a");
        let parsed = parse_alert_cursor(&encoded).unwrap();
        assert_eq!(parsed.micros, 1_766_000_000_123_456);
        assert_eq!(parsed.alert_id, 42);
        assert_eq!(parsed.sensor_id, "sensor-a");
        assert!(parse_alert_cursor("1:2").is_err());
        assert!(parse_alert_cursor("nope:2:s").is_err());
        assert!(parse_alert_cursor("1:2:s").is_ok());
        // Sensor ids containing a colon survive splitn(3, ':').
        assert_eq!(parse_alert_cursor("1:2:a:b").unwrap().sensor_id, "a:b");
    }

    #[test]
    fn the_window_defaults_to_one_hour_and_is_capped() {
        assert_eq!(parse_window(&params(&[])).unwrap(), 3600);
        assert_eq!(
            parse_window(&params(&[("window_seconds", "60")])).unwrap(),
            60
        );
        assert!(parse_window(&params(&[("window_seconds", "0")])).is_err());
        assert!(parse_window(&params(&[("window_seconds", "86401")])).is_err());
    }

    #[test]
    fn batch_alert_ids_are_deduplicated_and_bounded() {
        let ids = normalize_batch_alert_ids(&[
            " 42 ".to_owned(),
            "42".to_owned(),
            "0042".to_owned(),
            "18446744073709551615".to_owned(),
        ])
        .unwrap();
        assert_eq!(ids, vec![42, u64::MAX]);
        assert!(normalize_batch_alert_ids(&[]).is_err());
        for bad in ["", "abc", "-1", "+1", "1.0", "18446744073709551616"] {
            let error = normalize_batch_alert_ids(&[bad.to_owned()]).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        let too_many: Vec<String> = (1..=201).map(|value| value.to_string()).collect();
        let error = normalize_batch_alert_ids(&too_many).unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        // Duplicates do not count toward the 200 unique-id limit.
        let mut deduped: Vec<String> = (1..=200).map(|value| value.to_string()).collect();
        deduped.push("1".to_owned());
        assert_eq!(normalize_batch_alert_ids(&deduped).unwrap().len(), 200);
    }

    #[test]
    fn status_filter_parses_and_matches_the_state_endpoint_default() {
        assert_eq!(parse_status_filter(&params(&[])).unwrap(), None);
        assert_eq!(
            parse_status_filter(&params(&[("status", " open ")])).unwrap(),
            Some(TriageFilter::Open)
        );
        assert_eq!(
            parse_status_filter(&params(&[("status", "untriaged")])).unwrap(),
            Some(TriageFilter::Untriaged)
        );
        for (raw, expected) in [
            ("acknowledged", TriageFilter::Acknowledged),
            ("closed", TriageFilter::Closed),
            ("false_positive", TriageFilter::FalsePositive),
        ] {
            assert_eq!(
                parse_status_filter(&params(&[("status", raw)])).unwrap(),
                Some(expected)
            );
        }
        for bad in ["", "resolved", "OPEN"] {
            let error = parse_status_filter(&params(&[("status", bad)])).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        // No row is the implicit `open` state, so `open` includes it while
        // `untriaged` matches only the missing row.
        assert!(TriageFilter::Open.matches(None));
        assert!(TriageFilter::Open.matches(Some("open")));
        assert!(!TriageFilter::Open.matches(Some("closed")));
        assert!(TriageFilter::Untriaged.matches(None));
        assert!(!TriageFilter::Untriaged.matches(Some("open")));
        assert!(TriageFilter::Closed.matches(Some("closed")));
        assert!(!TriageFilter::FalsePositive.matches(Some("closed")));
    }

    #[test]
    fn triage_filter_conditions_are_bounded_and_parameterized() {
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        push_triage_condition(
            TriageIdsMode::Include,
            &["1".to_owned(), "2".to_owned()],
            &mut conditions,
            &mut binds,
        );
        assert_eq!(conditions, vec!["toString(alert_id) IN (?, ?)".to_owned()]);
        assert_eq!(binds.len(), 2);

        conditions.clear();
        binds.clear();
        push_triage_condition(TriageIdsMode::Include, &[], &mut conditions, &mut binds);
        assert_eq!(conditions, vec!["1 = 0".to_owned()]);
        assert!(binds.is_empty());

        conditions.clear();
        binds.clear();
        push_triage_condition(TriageIdsMode::Exclude, &[], &mut conditions, &mut binds);
        assert!(conditions.is_empty());
        assert!(binds.is_empty());

        push_triage_condition(
            TriageIdsMode::Exclude,
            &["9".to_owned()],
            &mut conditions,
            &mut binds,
        );
        assert_eq!(conditions, vec!["toString(alert_id) NOT IN (?)".to_owned()]);
        assert_eq!(binds.len(), 1);
    }

    #[test]
    fn timeseries_validates_bucket_and_window() {
        assert_eq!(parse_timeseries_bucket(&params(&[])).unwrap(), 300);
        assert_eq!(
            parse_timeseries_bucket(&params(&[("bucket_seconds", "300")])).unwrap(),
            300
        );
        for bad in ["0", "60", "600", "x", ""] {
            let error = parse_timeseries_bucket(&params(&[("bucket_seconds", bad)])).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        let now = DateTime::from_timestamp(1_766_000_000, 0).unwrap();
        let window = resolve_timeseries_window(None, None, now).unwrap();
        assert_eq!(window.to, now);
        assert_eq!(window.from, now - ChronoDuration::hours(24));
        assert!(
            resolve_timeseries_window(Some(now), Some(now - ChronoDuration::hours(1)), now)
                .is_err()
        );
        assert!(
            resolve_timeseries_window(Some(now - ChronoDuration::days(91)), Some(now), now)
                .is_err()
        );
        assert!(
            resolve_timeseries_window(Some(now - ChronoDuration::days(90)), Some(now), now).is_ok()
        );
    }

    #[test]
    fn timeseries_points_fill_empty_five_minute_buckets() {
        let from = DateTime::from_timestamp(1_766_000_100, 0).unwrap();
        let to = from + ChronoDuration::minutes(15);
        let mut counts = BucketCounts::new();
        let aligned = 1_766_000_100 / 300 * 300;
        counts.insert(aligned * 1_000_000, BTreeMap::from([(1, 2), (3, 1)]));
        let items = build_timeseries_points(&counts, from, to, 300);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].count, 3);
        assert_eq!(items[0].severity_counts.len(), 2);
        assert_eq!(items[0].severity_counts[0].severity, 1);
        assert_eq!(items[0].severity_counts[0].count, 2);
        assert_eq!(items[1].count, 0);
        assert!(items[1].severity_counts.is_empty());
        assert!(build_timeseries_points(&BucketCounts::new(), from, to, 300).is_empty());
    }

    #[test]
    fn exported_raw_eve_redacts_credentials_but_keeps_other_fields() {
        let raw = r#"{
            "event_type":"http",
            "http":{
                "hostname":"example.com",
                "url":"/login.php?id=1&token=abc-secret&design=dark&assign=bob",
                "redirect":"//alice:hunter2@cdn.example.com/a?api-key=k1-secret#access_token=t1-secret",
                "referer":"https://u:p@a.example/x?password=x-secret and https://u2:p2@b.example/y?secret=s2-secret#frag",
                "fragment":"/cb#id_token=id1-secret&state=ok",
                "request_headers":"Host: example.com\r\nAuthorization: Bearer bearer-secret\r\nCookie: sid=cookie-secret\r\nX-Api-Key: k3-secret",
                "payload":"user=alice&password=p@ss-secret&access_key=ak1-secret&private_key=pk1-secret",
                "password":"p@ss",
                "session_resumed":true,
                "http_user_agent":"Mozilla/5.0"
            },
            "alert":{"signature":"ET TEST","token":"tok-123-secret","session_id":"sess-secret","accessToken":"at-secret"},
            "username":"alice",
            "duration":12
        }"#;
        let sanitized = sanitize_raw_eve(raw);
        for secret in [
            "hunter2",
            "p@ss",
            "tok-123-secret",
            "abc-secret",
            "k1-secret",
            "t1-secret",
            "x-secret",
            "s2-secret",
            "id1-secret",
            "bearer-secret",
            "cookie-secret",
            "k3-secret",
            "p@ss-secret",
            "ak1-secret",
            "pk1-secret",
            "sess-secret",
            "at-secret",
        ] {
            assert!(!sanitized.contains(secret), "leaked {secret}: {sanitized}");
        }
        let parsed: serde_json::Value = serde_json::from_str(&sanitized).unwrap();
        assert_eq!(parsed["alert"]["signature"], "ET TEST");
        assert_eq!(parsed["username"], "alice");
        assert_eq!(parsed["duration"], 12);
        assert_eq!(parsed["http"]["session_resumed"], true);
        assert_eq!(parsed["http"]["http_user_agent"], "Mozilla/5.0");
        assert_eq!(
            parsed["http"]["url"],
            "/login.php?id=1&token=[REDACTED]&design=dark&assign=bob"
        );
        assert_eq!(
            parsed["http"]["redirect"],
            "//cdn.example.com/a?api-key=[REDACTED]#access_token=[REDACTED]"
        );
        assert_eq!(
            parsed["http"]["referer"],
            "https://a.example/x?password=[REDACTED] and https://b.example/y?secret=[REDACTED]#frag"
        );
        assert_eq!(
            parsed["http"]["fragment"],
            "/cb#id_token=[REDACTED]&state=ok"
        );
        let headers = parsed["http"]["request_headers"].as_str().unwrap();
        assert!(headers.contains("Host: example.com"));
        assert!(headers.contains("Authorization: [REDACTED]"));
        assert!(headers.contains("Cookie: [REDACTED]"));
        assert!(headers.contains("X-Api-Key: [REDACTED]"));
        assert_eq!(
            parsed["http"]["payload"],
            "user=alice&password=[REDACTED]&access_key=[REDACTED]&private_key=[REDACTED]"
        );
        assert_eq!(parsed["http"]["password"], "[REDACTED]");
        assert_eq!(parsed["alert"]["token"], "[REDACTED]");
        assert_eq!(parsed["alert"]["session_id"], "[REDACTED]");
        assert_eq!(parsed["alert"]["accessToken"], "[REDACTED]");

        let clean =
            r#"{"event_type":"alert","alert":{"signature":"ET OK"},"session_resumed":true}"#;
        assert_eq!(sanitize_raw_eve(clean), clean);
        let session_secret = r#"{"session":"SECRET","passphrase":"SECRET","authentication":"SECRET","client_key":"SECRET"}"#;
        let cleaned = sanitize_raw_eve(session_secret);
        assert!(!cleaned.contains("SECRET"), "{cleaned}");
        assert_eq!(sanitize_raw_eve("   "), "");
        assert_eq!(sanitize_raw_eve("not json"), "");
    }

    #[test]
    fn string_sanitizer_handles_query_fragment_authority_and_key_tokens() {
        assert_eq!(
            sanitize_string("?token=abc&design=1&assign=2"),
            "?token=[REDACTED]&design=1&assign=2"
        );
        assert_eq!(
            sanitize_string("#access_token=t&x=1"),
            "#access_token=[REDACTED]&x=1"
        );
        assert_eq!(
            sanitize_string("//u:p@host.example/a?api-key=k#frag"),
            "//host.example/a?api-key=[REDACTED]#frag"
        );
        assert_eq!(
            sanitize_string(
                "see https://u:p@a.example/x?token=1 and https://u2:p2@b.example/y?x-api-key=2"
            ),
            "see https://a.example/x?token=[REDACTED] and https://b.example/y?x-api-key=[REDACTED]"
        );
        assert_eq!(
            sanitize_string("session_resumed=true"),
            "session_resumed=true"
        );
        assert_eq!(
            sanitize_string("?design=1&assign=bob&sig=ok"),
            "?design=1&assign=bob&sig=[REDACTED]"
        );
        assert_eq!(sanitize_string("signature: ET TEST"), "signature: ET TEST");
        assert_eq!(
            sanitize_string("password: top-secret"),
            "password: [REDACTED]"
        );
        assert_eq!(
            sanitize_string("X-Api-Key: abc123"),
            "X-Api-Key: [REDACTED]"
        );
        assert_eq!(
            sanitize_string("{\"Authorization\": \"Bearer abc\"}"),
            "{\"Authorization\": [REDACTED]}"
        );
        assert_eq!(sanitize_string("apiKey=secret"), "apiKey=[REDACTED]");
        assert_eq!(
            sanitize_string("pass=pw&pwd=p2&auth=a1"),
            "pass=[REDACTED]&pwd=[REDACTED]&auth=[REDACTED]"
        );
        assert_eq!(sanitize_string("?key=SECRET"), "?key=[REDACTED]");
        assert_eq!(
            sanitize_string("{\"session\":\"SECRET\"}"),
            "{\"session\":[REDACTED]}"
        );
        assert_eq!(
            sanitize_string("/x?client_key=SECRET"),
            "/x?client_key=[REDACTED]"
        );
        assert_eq!(
            sanitize_string("?passphrase=SECRET&authentication=SECRET"),
            "?passphrase=[REDACTED]&authentication=[REDACTED]"
        );
        assert_eq!(
            sanitize_string("?token[]=SECRET&x=1"),
            "?token[]=[REDACTED]&x=1"
        );
        assert_eq!(
            sanitize_string("?session[id]=SECRET"),
            "?session[id]=[REDACTED]"
        );
        assert_eq!(sanitize_string("?token=abc,def"), "?token=[REDACTED]");
        assert_eq!(
            sanitize_string("?token=abc,def&next=ok"),
            "?token=[REDACTED]&next=ok"
        );
        assert_eq!(
            sanitize_string("password=abc;def user=bob"),
            "password=[REDACTED] user=bob"
        );
        assert_eq!(
            sanitize_string("https://auth.example.com:443/login"),
            "https://auth.example.com:443/login"
        );
        assert_eq!(
            sanitize_string("https://auth.example.com:443/login?token=abc"),
            "https://auth.example.com:443/login?token=[REDACTED]"
        );
        // Already-redacted values stay stable and do not eat the rest of the
        // line; `[REDACTED]` must not accumulate trailing `]` characters.
        let request = "GET /x?token=[REDACTED] HTTP/1.1\r\nAuthorization: [REDACTED]\r\n";
        assert_eq!(
            sanitize_string("GET /x?token=secret HTTP/1.1\r\nAuthorization: Bearer hdr\r\n"),
            request
        );
        assert_eq!(sanitize_string(request), request);
        assert_eq!(
            sanitize_string("?token=[REDACTED]&next=ok"),
            "?token=[REDACTED]&next=ok"
        );
        assert_eq!(
            sanitize_string("token=[REDACTED] HTTP/1.1"),
            "token=[REDACTED] HTTP/1.1"
        );
        let session_json = sanitize_string("{\"session\":\"SECRET\"}");
        assert_eq!(session_json, "{\"session\":[REDACTED]}");
        assert_eq!(sanitize_string(&session_json), session_json);
        assert!(!session_json.contains("]]"));
        assert_eq!(
            sanitize_string("{\"session\":[REDACTED]} trailing"),
            "{\"session\":[REDACTED]} trailing"
        );
        let header = sanitize_string("Authorization: [REDACTED]\r\nX-Next: keep");
        assert_eq!(header, "Authorization: [REDACTED]\r\nX-Next: keep");
        assert_eq!(sanitize_string(&header), header);
        assert!(!sanitize_string(request).contains("]]"));
        for clean in [
            "session_resumed=true",
            "?design=1&assign=bob",
            "signature: ET TEST",
            "signature_id=9001",
            "monkey=banana",
            "author=alice",
        ] {
            assert_eq!(sanitize_string(clean), clean, "{clean}");
        }
        // Every sanitized form is idempotent under a second pass.
        for original in [
            "GET /x?token=secret HTTP/1.1\r\nAuthorization: Bearer hdr\r\n",
            "?token=abc&design=1&assign=2",
            "?token[]=SECRET&x=1",
            "//u:p@host.example/a?api-key=k#frag",
            "password: top-secret",
            "{\"session\":\"SECRET\"}",
            "{\"Authorization\": \"Bearer abc\"}",
        ] {
            let once = sanitize_string(original);
            assert_eq!(sanitize_string(&once), once, "{original}");
            assert!(!once.contains("]]"), "{once}");
        }
    }

    fn scan_alert_row(alert_id: u64, micros: i64) -> AlertRow {
        AlertRow {
            ts: DateTime::from_timestamp_micros(micros).unwrap(),
            sensor_id: "sensor-a".to_owned(),
            alert_id,
            flow_id: 1,
            community_id: String::new(),
            src_ip: "::ffff:10.0.0.1".to_owned(),
            src_port: 1,
            dest_ip: "::ffff:10.0.0.2".to_owned(),
            dest_port: 2,
            proto: "TCP".to_owned(),
            app_proto: String::new(),
            signature_id: 1,
            signature: "sig".to_owned(),
            category: String::new(),
            severity: 1,
            action: "allowed".to_owned(),
            event_type: "other".to_owned(),
            rule_source: String::new(),
            rule_direction: String::new(),
            src_country: String::new(),
            src_asn: 0,
            dst_country: String::new(),
            dst_asn: 0,
            mitre_tactic_id: String::new(),
            mitre_tactic_name: String::new(),
            mitre_technique_id: String::new(),
            mitre_technique_name: String::new(),
            tags: Vec::new(),
            cve: Vec::new(),
            src_asset: String::new(),
            dst_asset: String::new(),
            asset_group: String::new(),
            criticality: String::new(),
            pcap_ref: String::new(),
        }
    }

    #[tokio::test]
    async fn scan_fallback_returns_partial_results_with_cursor_on_timeout() {
        let first_chunk = vec![
            (scan_alert_row(2, 200), Some("open".to_owned())),
            (scan_alert_row(1, 100), Some("open".to_owned())),
        ];
        let mut calls = 0usize;
        let result = scan_alert_page(
            None,
            5,
            &TriageFilter::Open,
            ScanLimits {
                budget: Duration::from_millis(30),
                chunk_rows: 2,
                max_rows: 100,
            },
            move |_cursor, _chunk, _deadline| {
                let call = calls;
                calls += 1;
                let rows = first_chunk.clone();
                async move {
                    if call == 0 {
                        Ok(rows)
                    } else {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        Err(ScanChunkError::Timeout)
                    }
                }
            },
        )
        .await
        .unwrap();
        let ids: Vec<u64> = result.0.iter().map(|row| row.alert_id).collect();
        assert_eq!(ids, vec![2, 1]);
        let cursor = parse_alert_cursor(result.1.as_deref().unwrap()).unwrap();
        assert_eq!(cursor.alert_id, 1);
        assert_eq!(cursor.micros, 100);
    }

    #[tokio::test]
    async fn scan_fallback_timeout_without_results_is_an_explicit_error() {
        let result = scan_alert_page(
            None,
            5,
            &TriageFilter::Open,
            ScanLimits {
                budget: Duration::from_millis(20),
                chunk_rows: 2,
                max_rows: 100,
            },
            |_cursor, _chunk, _deadline| async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                Err::<Vec<(AlertRow, Option<String>)>, _>(ScanChunkError::Timeout)
            },
        )
        .await;
        let error = result.unwrap_err();
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(error.into_response().into_body(), 4096)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body["error"]["message"],
            "alert status scan timed out after 20 ms"
        );
    }

    #[tokio::test]
    async fn scan_fallback_row_cap_can_return_empty_page_with_cursor() {
        let rows = vec![
            (scan_alert_row(2, 200), Some("closed".to_owned())),
            (scan_alert_row(1, 100), Some("closed".to_owned())),
        ];
        let result = scan_alert_page(
            None,
            5,
            &TriageFilter::Open,
            ScanLimits {
                budget: Duration::from_secs(5),
                chunk_rows: 2,
                max_rows: 2,
            },
            move |_cursor, _chunk, _deadline| {
                let rows = rows.clone();
                async move { Ok(rows) }
            },
        )
        .await
        .unwrap();
        assert!(result.0.is_empty());
        let cursor = parse_alert_cursor(result.1.as_deref().unwrap()).unwrap();
        assert_eq!(cursor.alert_id, 1);
    }

    #[test]
    fn export_filename_is_digits_only() {
        assert_eq!(
            export_filename(18_446_744_073_709_551_615),
            "alert-18446744073709551615.json"
        );
    }

    #[test]
    fn export_report_serializes_all_sections_without_secrets() {
        use super::super::pcap::PcapItem;
        let item = AlertItem {
            alert_id: 7,
            ts: "2026-12-16T03:04:05.000000Z".to_owned(),
            sensor_id: "s".to_owned(),
            flow_id: 9,
            community_id: "1:abc".to_owned(),
            src_ip: "10.0.0.1".to_owned(),
            src_port: 1,
            dest_ip: "10.0.0.2".to_owned(),
            dest_port: 2,
            proto: "TCP".to_owned(),
            app_proto: "http".to_owned(),
            signature_id: 1,
            signature: "sig".to_owned(),
            signature_zh: None,
            category: "cat".to_owned(),
            category_zh: None,
            severity: 1,
            action: "allowed".to_owned(),
            event_type: "other".to_owned(),
            rule_source: String::new(),
            rule_direction: String::new(),
            src_country: String::new(),
            src_asn: 0,
            dst_country: String::new(),
            dst_asn: 0,
            mitre_tactic_id: String::new(),
            mitre_tactic_name: String::new(),
            mitre_technique_id: String::new(),
            mitre_technique_name: String::new(),
            tags: Vec::new(),
            cve: Vec::new(),
            src_asset: String::new(),
            dst_asset: String::new(),
            asset_group: String::new(),
            criticality: String::new(),
            pcap_ref: String::new(),
            flow_summary: None,
            host_compromised: false,
            triage_status: Some("acknowledged".to_owned()),
            assignee_id: Some("u-1".to_owned()),
            triage_updated_at: Some("2026-12-16T03:05:00.000Z".to_owned()),
            alert_count: Some(1),
        };
        let report = AlertExportReport {
            exported_at: "2026-12-16T03:06:00.000000Z".to_owned(),
            alert: item.clone(),
            raw: sanitize_raw_eve(r#"{"alert":{"signature":"sig"},"token":"secret-token"}"#),
            state: AlertStateResponse {
                alert_id: "7".to_owned(),
                status: "acknowledged".to_owned(),
                assignee_id: Some("u-1".to_owned()),
                note: Some("note".to_owned()),
                updated_at: Some("2026-12-16T03:05:00.000Z".to_owned()),
                found: true,
            },
            related: AlertExportRelated {
                window_seconds: 3600,
                same_flow: vec![item.clone()],
                same_five_tuple: Vec::new(),
                same_src: Vec::new(),
                same_dst: Vec::new(),
                truncated: false,
            },
            timeline: AlertTimelineResponse {
                alert_id: 7,
                sensor_id: "s".to_owned(),
                flow_id: 9,
                window_seconds: 3600,
                items: vec![TimelineEntry {
                    ts: "2026-12-16T03:04:05.000000Z".to_owned(),
                    kind: "alert".to_owned(),
                    flow_id: 9,
                    summary: "alert: sig".to_owned(),
                    alert_id: Some(7),
                    severity: Some(1),
                    pcap_ref: None,
                    signature: Some("sig".to_owned()),
                    signature_zh: None,
                    category: Some("cat".to_owned()),
                    action: Some("allowed".to_owned()),
                    proto: Some("TCP".to_owned()),
                    app_proto: Some("http".to_owned()),
                    flow_state: None,
                    bytes_toserver: None,
                    bytes_toclient: None,
                    packets_toserver: None,
                    packets_toclient: None,
                    flow_start: None,
                    flow_end: None,
                    query: None,
                    query_type: None,
                    rcode: None,
                    answers: None,
                    method: None,
                    hostname: None,
                    uri: None,
                    status: None,
                    request_body_len: None,
                    response_body_len: None,
                    sni: None,
                    tls_version: None,
                    ja3: None,
                    ja4: None,
                }],
                truncated: false,
            },
            pcap: AlertExportPcap {
                items: vec![PcapItem {
                    ts: "2026-12-16T03:04:05.000000Z".to_owned(),
                    sensor_id: "s".to_owned(),
                    flow_id: 9,
                    signature_id: 1,
                    path: "2026/12/16/9.pcap.zst".to_owned(),
                    size: 10,
                    sha256: "00".repeat(32),
                    first_pkt_ts: "2026-12-16T03:04:05.000000Z".to_owned(),
                    last_pkt_ts: "2026-12-16T03:04:06.000000Z".to_owned(),
                    packets: 1,
                    truncated: false,
                }],
                truncated: false,
            },
        };
        let value = serde_json::to_value(&report).unwrap();
        for key in [
            "exported_at",
            "alert",
            "raw",
            "state",
            "related",
            "timeline",
            "pcap",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["alert"]["triage_status"], "acknowledged");
        assert_eq!(value["alert"]["alert_id"], "7");
        assert_eq!(value["related"]["same_flow"][0]["alert_id"], "7");
        assert!(value["timeline"]["items"].is_array());
        assert!(value["pcap"]["items"].is_array());
        let serialized = sanitized(&value);
        assert!(!serialized.contains("secret-token"));
    }

    #[test]
    fn flowless_alerts_skip_same_flow_and_timeline_queries() {
        assert!(!has_flow_id(0));
        assert!(has_flow_id(1));
        assert!(has_flow_id(9_100_001));
        assert!(has_flow_id(u64::MAX));
    }

    fn sanitized(value: &serde_json::Value) -> String {
        serde_json::to_string(value).unwrap()
    }
}
