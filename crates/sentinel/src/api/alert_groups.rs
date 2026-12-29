//! Alert grouping by event and folded group key.
//!
//! An **event** is one fixed 60-second UTC bucket of one group key:
//! `(sensor_id, src_ip, dst_ip, dst_port, proto)` plus
//! `intDiv(toUnixTimestamp(ts), 60)`. Same-bucket alerts of different rules
//! are one event. A **folded group row** drops the bucket and merges every
//! event of the same group key within the request's filters and `from`/`to`
//! window. Filters run before grouping, so a narrower window never merges
//! alerts outside it.
//!
//! The grouped views are read-only projections on top of the existing alert
//! rows: the flat `GET /api/v1/alerts` response, exports, trends and detail
//! endpoints keep operating on the raw rows. Group-level triage writes reuse
//! the existing `alert_state` upsert and `alert.state` audit path.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use axum::Extension;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::enrich::asset::canonical_ip;
use crate::labels::SignatureLabels;
use crate::server::AppState;

use super::alerts::{
    AlertFilters, AlertStateWrite, MAX_ASSET_FILTER_BYTES, MAX_ASSET_GROUP_BYTES,
    MAX_ASSET_NAME_FILTER_BYTES, MAX_EVENT_TYPE_BYTES, MAX_FILTER_VALUES, MAX_PROTO_BYTES,
    MAX_SENSOR_ID_BYTES, MAX_STATUS_IN_IDS, TriageFilter, body_error, check_filter_value_bytes,
    load_alert_states, load_assets, load_triage_filter_ids, parse_alert_query_filters,
    parse_proto_filter_value, parse_status_value, push_triage_condition, resolve_assignee,
    validate_alert_note, validate_alert_status, validate_range, write_alert_states,
};
use super::dashboard::{MAX_STATE_IDS, load_non_open_states};
use super::{
    ApiError, Bind, DEFAULT_LIMIT, bind_all, display_ip, parse_ip_value, parse_port_filter,
    parse_time_value, rfc3339, timed,
};

/// Maximum page size for the grouped alert list.
pub(crate) const MAX_GROUP_LIMIT: u32 = 200;
/// Maximum page size for the group event list.
pub(crate) const MAX_EVENT_LIMIT: u32 = 100;
/// Default page size for the group event list.
const DEFAULT_EVENT_LIMIT: u32 = 20;
/// Maximum unique groups accepted by one group state request.
const MAX_STATE_GROUPS: usize = 200;
/// Maximum raw (pre-deduplication) groups accepted by one group state request.
const MAX_STATE_GROUP_INPUT: usize = MAX_STATE_GROUPS * 5;
/// Maximum total alerts updated by one group state request.
const MAX_STATE_ALERTS: usize = 2000;
/// Maximum non-`open` triage states joined on a group list page (matches the
/// dashboard's `MAX_STATE_IDS`). When more exist, the list falls back to the
/// bounded member scan below.
const MAX_GROUP_STATE_IDS: usize = MAX_STATE_IDS;
/// Non-`open` alert ids sent per ClickHouse `IN` chunk when resolving page
/// triage counts.
const MAX_GROUP_STATE_CHUNK_IDS: usize = 1000;
/// Hard cap on member rows scanned by the truncated-state fallback.
const MAX_GROUP_PAGE_MEMBERS: usize = 20_000;
/// Maximum raw cursor string length accepted before decoding.
const MAX_CURSOR_BYTES: usize = 4096;
/// Version tag of the opaque group-list cursor payload.
const GROUP_CURSOR_VERSION: u8 = 2;
/// Version tag of the opaque event-list cursor payload.
const EVENT_CURSOR_VERSION: u8 = 1;
/// Fixed UTC epoch bucket width in seconds.
const EVENT_BUCKET_SECONDS: i64 = 60;

// --- rule source normalization -------------------------------------------

/// Normalize one alert row's `rule_source` for grouped rule aggregation.
///
/// A non-empty stored `rule_source` wins (trimmed). Legacy rows whose
/// `rule_source` is empty fall back to the signature prefix; still-unknown
/// signatures return an empty string (the frontend maps that to a neutral
/// "other rules" label).
#[must_use]
pub(crate) fn normalize_rule_source(raw_source: &str, signature: &str) -> String {
    let trimmed = raw_source.trim();
    if !trimmed.is_empty() {
        return trimmed.to_owned();
    }
    rule_source_from_signature(signature).to_owned()
}

/// Infer a normalized rule source key from a legacy signature prefix.
fn rule_source_from_signature(signature: &str) -> &'static str {
    let signature = signature.trim_start();
    if signature.starts_with("ET ") || signature.starts_with("GPL ") {
        "et/open"
    } else if signature.starts_with("ThreatFox ") {
        "abuse.ch/threatfox"
    } else if signature.starts_with("SSLBL:") {
        "abuse.ch/sslbl-cert"
    } else if signature.starts_with("URLhaus ") {
        "abuse.ch/urlhaus"
    } else if signature.starts_with("IPsum ") {
        "ipsum"
    } else {
        ""
    }
}

// --- schemas --------------------------------------------------------------

/// One rule's contribution to a folded group or event.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertGroupRule {
    /// Suricata signature id.
    pub signature_id: u32,
    /// Suricata signature text.
    pub signature: String,
    /// 规则签名的中文标签；精确映射未命中且内置签名模板未匹配，或签名为空时为 `null`，前端回退英文原值。
    #[schema(
        example = "恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 100%）"
    )]
    pub signature_zh: Option<String>,
    /// Normalized rule source key (`et/open`, `abuse.ch/sslbl-cert`,
    /// `abuse.ch/threatfox`, `abuse.ch/urlhaus`, `ipsum`, `local`, ...). The
    /// stored `rule_source` is used when non-empty; legacy rows with an empty
    /// `rule_source` infer the key from the signature prefix. Empty string
    /// when unknown.
    pub rule_source: String,
    /// Raw alert rows matching this rule inside the group (or event) scope.
    pub count: u64,
    /// Highest severity for this rule in scope: the minimum numeric severity
    /// (1 = high).
    pub severity: u8,
}

/// One folded alert group: alerts sharing the same group key within the
/// request's filters and time window.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertGroupItem {
    /// Sensor that recorded the alerts.
    pub sensor_id: String,
    /// Source address (IPv4 rendered without the `::ffff:` prefix).
    pub src_ip: String,
    /// Destination address (IPv4 rendered without the `::ffff:` prefix).
    pub dst_ip: String,
    /// Destination port.
    pub dst_port: u16,
    /// Transport protocol (L4 `proto`, e.g. `TCP` or `UDP`).
    pub proto: String,
    /// Number of distinct fixed 60-second UTC event buckets hit by the
    /// matching alerts.
    pub event_count: u64,
    /// Number of raw alert rows matching the request filters.
    pub alert_count: u64,
    /// Earliest matching alert time, UTC, microsecond precision.
    #[schema(example = "2026-12-14T03:04:05.123456Z")]
    pub first_ts: String,
    /// Latest matching alert time, UTC, microsecond precision.
    #[schema(example = "2026-12-14T03:19:05.123456Z")]
    pub last_ts: String,
    /// Highest severity in the group: the minimum numeric severity across
    /// matching alerts (1 = high).
    #[schema(example = 1)]
    pub severity: u8,
    /// `open`, `acknowledged`, `closed` or `false_positive` when every
    /// matching member shares that state (alerts without an `alert_state` row
    /// count as `open`); `mixed` when members disagree.
    pub triage_status: String,
    /// Non-zero triage state counts of the matching members; the values sum
    /// to `alert_count`. Alerts without an `alert_state` row and explicit
    /// `open` rows count as `open`. Counts are resolved from at most 5000
    /// non-`open` states; when more exist globally, the page falls back to a
    /// member scan capped at 20000 alerts (400 `field=filters` beyond that).
    pub triage_counts: BTreeMap<String, u64>,
    /// Rule breakdown ordered by `count` descending, then `signature_id`
    /// ascending (and `rule_source`, `signature` as deterministic tiebreaks).
    pub rules: Vec<AlertGroupRule>,
    /// True when at least one alert in this group has a persisted
    /// host-compromise judgement (`host_compromised`) under the current
    /// filters/window; `false_positive` alerts are excluded.
    pub host_compromised: bool,
}

/// `GET /api/v1/alerts/groups` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertGroupListResponse {
    /// Folded alert groups, newest `last_ts` first.
    pub items: Vec<AlertGroupItem>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Exact number of folded groups matching the request filters. This is an
    /// exact aggregation recomputed on every page request (each query is
    /// covered by the ClickHouse operation timeout, returning 503 on timeout);
    /// prefer a `from`/`to` time window to bound its cost.
    pub total_groups: u64,
}

/// One event of a folded group: the alerts of one group key inside one fixed
/// 60-second UTC bucket.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertGroupEventItem {
    /// Bucket start, UTC, RFC 3339 microsecond precision
    /// (`floor(unix_seconds / 60) * 60`).
    #[schema(example = "2026-12-14T03:04:00.000000Z")]
    pub event_start: String,
    /// Bucket end (exclusive), UTC, RFC 3339 microsecond precision.
    #[schema(example = "2026-12-14T03:05:00.000000Z")]
    pub event_end: String,
    /// Earliest matching alert in this bucket, UTC, microsecond precision.
    #[schema(example = "2026-12-14T03:04:05.123456Z")]
    pub first_ts: String,
    /// Latest matching alert in this bucket, UTC, microsecond precision.
    #[schema(example = "2026-12-14T03:04:05.123456Z")]
    pub last_ts: String,
    /// Number of matching alert rows in this bucket.
    pub alert_count: u64,
    /// Rule breakdown for this event, ordered by `count` descending, then
    /// `signature_id` ascending.
    pub rules: Vec<AlertGroupRule>,
}

/// `GET /api/v1/alerts/groups/events` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertGroupEventsResponse {
    /// Events of the requested group, newest bucket first.
    pub items: Vec<AlertGroupEventItem>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Exact number of distinct events (buckets) for the group under the
    /// request scope. This is an exact aggregation recomputed on every page
    /// request (each query is covered by the ClickHouse operation timeout,
    /// returning 503 on timeout); prefer a `from`/`to` time window to bound
    /// its cost.
    pub total_events: u64,
}

/// One group key selected for a group-level triage update.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AlertGroupKey {
    /// Sensor of the group (non-empty, at most 256 UTF-8 bytes).
    pub sensor_id: String,
    /// Source address of the group (IPv4 or IPv6; IPv4-mapped IPv6 is
    /// normalized to IPv4).
    pub src_ip: String,
    /// Destination address of the group (IPv4 or IPv6; IPv4-mapped IPv6 is
    /// normalized to IPv4).
    pub dst_ip: String,
    /// Destination port of the group, 0-65535 (0 is the unset/missing port
    /// value).
    #[schema(value_type = u16, minimum = 0, maximum = 65535)]
    pub dst_port: i64,
    /// Transport protocol of the group (exact, case-sensitive, e.g. `TCP`;
    /// empty for zero-tuple alerts such as protocol anomalies, at most 64
    /// UTF-8 bytes).
    pub proto: String,
}

/// Optional alert-list filters applied before resolving group members or
/// events. Every field matches the same-named `GET /api/v1/alerts` query
/// filter; list filters expressed as comma separated values are JSON arrays
/// here and must be non-empty when present.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct AlertGroupStateScope {
    /// Inclusive lower bound on `ts`, RFC 3339.
    pub from: Option<String>,
    /// Exclusive upper bound on `ts`, RFC 3339; must be after `from`.
    pub to: Option<String>,
    /// Sensor that recorded the alert (non-empty, at most 256 UTF-8 bytes).
    pub sensor_id: Option<String>,
    /// One or more Suricata signature ids (at most 100).
    pub signature_id: Option<Vec<u32>>,
    /// One or more severities (1 = high, at most 100).
    pub severity: Option<Vec<u8>>,
    /// One or more event types (at most 100, each at most 128 UTF-8 bytes).
    pub event_type: Option<Vec<String>>,
    /// One or more asset names matching `src_asset` or `dst_asset` (at most
    /// 100, each at most 1024 UTF-8 bytes).
    pub asset: Option<Vec<String>>,
    /// Single exact asset name matching `src_asset` or `dst_asset` (at most
    /// 1024 bytes).
    pub asset_name: Option<String>,
    /// Exact source IP address.
    pub src_ip: Option<String>,
    /// Exact destination IP address.
    pub dst_ip: Option<String>,
    /// Exact destination port, 0-65535 (0 is the unset/missing port value).
    #[schema(value_type = Option<u16>, minimum = 0, maximum = 65535)]
    pub dst_port: Option<i64>,
    /// Exact, case-sensitive transport protocol (e.g. `TCP` or `UDP`), at
    /// most 64 UTF-8 bytes.
    pub proto: Option<String>,
    /// Target asset group (at most 256 bytes).
    pub asset_group: Option<String>,
    /// `true` keeps only alerts with a persisted host compromise judgement
    /// whose triage state is not `false_positive`; `false` or omitted means
    /// no filter (same as `GET /api/v1/alerts`).
    pub host_compromised: Option<bool>,
    /// Triage filter: `open`, `acknowledged`, `closed`, `false_positive` or
    /// `untriaged` (same semantics as the alert list filter). The global
    /// `alert_state` id set for the filter (matched or excluded rows,
    /// independent of `from`/`to` and other filters) is capped at 1000; a
    /// larger set returns 400 `field=status` without writing.
    pub status: Option<String>,
    /// Not implemented: accepted and ignored for client compatibility.
    pub q: Option<String>,
}

/// `POST /api/v1/alerts/groups/state` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AlertGroupStateRequest {
    /// Selected groups; duplicates (after address normalization) are removed.
    /// The raw array accepts at most 1000 entries and 1-200 unique groups are
    /// processed per request.
    pub groups: Vec<AlertGroupKey>,
    /// Optional alert-list filters applied before each group's members are
    /// resolved. Omitted means no filter.
    pub scope: Option<AlertGroupStateScope>,
    /// `open`, `acknowledged`, `closed` or `false_positive`.
    #[schema(example = "acknowledged")]
    pub status: String,
    /// Optional assignee (`users.id`). Omitted means the caller for any
    /// non-`open` status; must be omitted for `open`.
    pub assignee_id: Option<String>,
    /// Optional operator note stored with every state (at most 4096 bytes).
    pub note: Option<String>,
}

/// Per-group result of a group-level triage update.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertGroupStateItem {
    /// Sensor of the group.
    pub sensor_id: String,
    /// Source address of the group.
    pub src_ip: String,
    /// Destination address of the group.
    pub dst_ip: String,
    /// Destination port of the group.
    pub dst_port: u16,
    /// Transport protocol of the group.
    pub proto: String,
    /// Number of alerts in this group updated by the request.
    pub updated: u32,
    /// Stored triage status applied to every updated alert.
    pub status: String,
}

/// `POST /api/v1/alerts/groups/state` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertGroupStateResponse {
    /// Total number of alerts updated across all groups.
    pub updated: u32,
    /// Per-group results, in deduplicated request order.
    pub groups: Vec<AlertGroupStateItem>,
}

// --- cursors --------------------------------------------------------------

/// Opaque group-list keyset position:
/// `(last_ts, sensor_id, src_ip, dst_ip, dst_port, proto)`. `src_ip` and
/// `dst_ip` are stored in the raw ClickHouse `toString(...)` form so the
/// keyset comparison matches the outer aggregate ordering.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AlertGroupCursor {
    v: u8,
    ts: i64,
    sensor_id: String,
    src_ip: String,
    dst_ip: String,
    dst_port: u16,
    proto: String,
}

fn encode_group_cursor(row: &AlertGroupAggRow) -> String {
    let payload = AlertGroupCursor {
        v: GROUP_CURSOR_VERSION,
        ts: row.last_ts.timestamp_micros(),
        sensor_id: row.sensor_id.clone(),
        src_ip: row.src_ip.clone(),
        dst_ip: row.dst_ip.clone(),
        dst_port: row.dest_port,
        proto: row.proto.clone(),
    };
    let bytes = serde_json::to_vec(&payload).expect("cursor payload is serializable");
    hex::encode(bytes)
}

fn parse_group_cursor(raw: &str) -> Result<AlertGroupCursor, ApiError> {
    let invalid =
        || ApiError::invalid_argument("cursor", "cursor is not a valid next_cursor value");
    if raw.len() > MAX_CURSOR_BYTES {
        return Err(ApiError::invalid_argument(
            "cursor",
            format!("cursor must be at most {MAX_CURSOR_BYTES} bytes"),
        ));
    }
    let bytes = hex::decode(raw.trim()).map_err(|_| invalid())?;
    let cursor: AlertGroupCursor = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if cursor.v != GROUP_CURSOR_VERSION
        || cursor.sensor_id.trim().is_empty()
        || cursor.src_ip.parse::<IpAddr>().is_err()
        || cursor.dst_ip.parse::<IpAddr>().is_err()
        || (!cursor.proto.is_empty() && cursor.proto.trim().is_empty())
        || cursor.proto.len() > MAX_PROTO_BYTES
    {
        return Err(invalid());
    }
    Ok(cursor)
}

/// Opaque event-list keyset position: the last event's bucket index. One
/// group key has at most one event per bucket, so the bucket alone is unique.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct AlertEventCursor {
    v: u8,
    bucket: u64,
}

fn encode_event_cursor(bucket: u64) -> String {
    let payload = AlertEventCursor {
        v: EVENT_CURSOR_VERSION,
        bucket,
    };
    let bytes = serde_json::to_vec(&payload).expect("cursor payload is serializable");
    hex::encode(bytes)
}

fn parse_event_cursor(raw: &str) -> Result<AlertEventCursor, ApiError> {
    let invalid =
        || ApiError::invalid_argument("cursor", "cursor is not a valid next_cursor value");
    if raw.len() > MAX_CURSOR_BYTES {
        return Err(ApiError::invalid_argument(
            "cursor",
            format!("cursor must be at most {MAX_CURSOR_BYTES} bytes"),
        ));
    }
    let bytes = hex::decode(raw.trim()).map_err(|_| invalid())?;
    let cursor: AlertEventCursor = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if cursor.v != EVENT_CURSOR_VERSION {
        return Err(invalid());
    }
    Ok(cursor)
}

/// Page size for `GET /api/v1/alerts/groups`: default 50, range 1-200.
fn parse_group_limit(params: &HashMap<String, String>) -> Result<u32, ApiError> {
    let Some(raw) = params.get("limit") else {
        return Ok(DEFAULT_LIMIT);
    };
    raw.parse::<u32>()
        .ok()
        .filter(|limit| (1..=MAX_GROUP_LIMIT).contains(limit))
        .ok_or_else(|| {
            ApiError::invalid_argument(
                "limit",
                format!("limit must be an integer between 1 and {MAX_GROUP_LIMIT}"),
            )
        })
}

/// Page size for `GET /api/v1/alerts/groups/events`: default 20, range 1-100.
fn parse_event_limit(params: &HashMap<String, String>) -> Result<u32, ApiError> {
    let Some(raw) = params.get("limit") else {
        return Ok(DEFAULT_EVENT_LIMIT);
    };
    raw.parse::<u32>()
        .ok()
        .filter(|limit| (1..=MAX_EVENT_LIMIT).contains(limit))
        .ok_or_else(|| {
            ApiError::invalid_argument(
                "limit",
                format!("limit must be an integer between 1 and {MAX_EVENT_LIMIT}"),
            )
        })
}

// --- rows and identities --------------------------------------------------

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertGroupAggRow {
    sensor_id: String,
    src_ip: String,
    dst_ip: String,
    dest_port: u16,
    proto: String,
    event_count: u64,
    alert_count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_ts: DateTime<Utc>,
    severity: u8,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertGroupTotalRow {
    total_groups: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertGroupRuleAggRow {
    sensor_id: String,
    src_ip: String,
    dst_ip: String,
    dest_port: u16,
    proto: String,
    signature_id: u32,
    signature: String,
    rule_source: String,
    rule_count: u64,
    severity_min: u8,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertGroupMemberRow {
    sensor_id: String,
    src_ip: String,
    dst_ip: String,
    dest_port: u16,
    proto: String,
    alert_id: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertEventAggRow {
    bucket: u64,
    alert_count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_ts: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertEventTotalRow {
    total_events: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertEventRuleAggRow {
    bucket: u64,
    signature_id: u32,
    signature: String,
    rule_source: String,
    rule_count: u64,
    severity_min: u8,
}

/// Canonical display-form group key used to match API input and ClickHouse
/// rows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct AlertGroupIdentity {
    pub(crate) sensor_id: String,
    pub(crate) src_ip: String,
    pub(crate) dst_ip: String,
    pub(crate) dst_port: u16,
    pub(crate) proto: String,
}

impl AlertGroupIdentity {
    pub(crate) fn from_parts(
        sensor_id: &str,
        raw_src_ip: &str,
        raw_dst_ip: &str,
        dst_port: u16,
        proto: &str,
    ) -> Self {
        Self {
            sensor_id: sensor_id.to_owned(),
            src_ip: display_ip(raw_src_ip),
            dst_ip: display_ip(raw_dst_ip),
            dst_port,
            proto: proto.to_owned(),
        }
    }

    fn from_agg(row: &AlertGroupAggRow) -> Self {
        Self::from_parts(
            &row.sensor_id,
            &row.src_ip,
            &row.dst_ip,
            row.dest_port,
            &row.proto,
        )
    }

    fn from_rule_row(row: &AlertGroupRuleAggRow) -> Self {
        Self::from_parts(
            &row.sensor_id,
            &row.src_ip,
            &row.dst_ip,
            row.dest_port,
            &row.proto,
        )
    }

    fn from_member_row(row: &AlertGroupMemberRow) -> Self {
        Self::from_parts(
            &row.sensor_id,
            &row.src_ip,
            &row.dst_ip,
            row.dest_port,
            &row.proto,
        )
    }

    fn from_key(key: &AlertGroupKeyNormalized) -> Self {
        Self {
            sensor_id: key.sensor_id.clone(),
            src_ip: key.src_ip.clone(),
            dst_ip: key.dst_ip.clone(),
            dst_port: key.dst_port,
            proto: key.proto.clone(),
        }
    }
}

// --- request validation ---------------------------------------------------

/// One validated, canonicalized group key from a group state request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AlertGroupKeyNormalized {
    sensor_id: String,
    src_ip: String,
    dst_ip: String,
    dst_port: u16,
    proto: String,
}

fn normalize_group_ip(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument(
            "groups",
            "each group needs src_ip and dst_ip IPv4 or IPv6 addresses",
        ));
    }
    let address = trimmed.parse::<IpAddr>().map_err(|_| {
        ApiError::invalid_argument(
            "groups",
            "each group needs src_ip and dst_ip IPv4 or IPv6 addresses",
        )
    })?;
    Ok(canonical_ip(address).to_string())
}

/// Validate, canonicalize and deduplicate the request's groups, preserving
/// first-seen order.
fn normalize_group_keys(raw: &[AlertGroupKey]) -> Result<Vec<AlertGroupKeyNormalized>, ApiError> {
    if raw.is_empty() {
        return Err(ApiError::invalid_argument(
            "groups",
            "groups must contain at least one group",
        ));
    }
    if raw.len() > MAX_STATE_GROUP_INPUT {
        return Err(ApiError::invalid_argument(
            "groups",
            format!("groups accepts at most {MAX_STATE_GROUP_INPUT} entries before deduplication"),
        ));
    }
    let mut seen: HashSet<AlertGroupKeyNormalized> = HashSet::new();
    let mut groups = Vec::new();
    for group in raw {
        let sensor_id = group.sensor_id.trim();
        if sensor_id.is_empty() {
            return Err(ApiError::invalid_argument(
                "groups",
                "each group needs a non-empty sensor_id",
            ));
        }
        if sensor_id.len() > MAX_SENSOR_ID_BYTES {
            return Err(ApiError::invalid_argument(
                "groups",
                format!("each group sensor_id must be at most {MAX_SENSOR_ID_BYTES} bytes"),
            ));
        }
        if !(0..=65_535).contains(&group.dst_port) {
            return Err(ApiError::invalid_argument(
                "groups",
                "each group needs a dst_port between 0 and 65535",
            ));
        }
        let proto = if group.proto.is_empty() {
            String::new()
        } else {
            let trimmed = group.proto.trim();
            if trimmed.is_empty() {
                return Err(ApiError::invalid_argument(
                    "groups",
                    "each group needs a non-empty proto",
                ));
            }
            if trimmed.len() > MAX_PROTO_BYTES {
                return Err(ApiError::invalid_argument(
                    "groups",
                    format!("each group proto must be at most {MAX_PROTO_BYTES} bytes"),
                ));
            }
            trimmed.to_owned()
        };
        let normalized = AlertGroupKeyNormalized {
            sensor_id: sensor_id.to_owned(),
            src_ip: normalize_group_ip(&group.src_ip)?,
            dst_ip: normalize_group_ip(&group.dst_ip)?,
            dst_port: group.dst_port as u16,
            proto,
        };
        if seen.insert(normalized.clone()) {
            groups.push(normalized);
        }
    }
    if groups.len() > MAX_STATE_GROUPS {
        return Err(ApiError::invalid_argument(
            "groups",
            format!("groups accepts at most {MAX_STATE_GROUPS} unique groups"),
        ));
    }
    Ok(groups)
}

fn check_scope_filter_len(field: &str, len: usize) -> Result<(), ApiError> {
    if len > MAX_FILTER_VALUES {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} accepts at most {MAX_FILTER_VALUES} values"),
        ));
    }
    Ok(())
}

fn normalize_u32_filter(field: &str, values: Option<&[u32]>) -> Result<Vec<u32>, ApiError> {
    let Some(values) = values else {
        return Ok(Vec::new());
    };
    if values.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    check_scope_filter_len(field, values.len())?;
    Ok(values.to_vec())
}

fn normalize_u8_filter(field: &str, values: Option<&[u8]>) -> Result<Vec<u8>, ApiError> {
    let Some(values) = values else {
        return Ok(Vec::new());
    };
    if values.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    check_scope_filter_len(field, values.len())?;
    Ok(values.to_vec())
}

fn normalize_string_filter(
    field: &str,
    values: Option<&[String]>,
    max_bytes: usize,
) -> Result<Vec<String>, ApiError> {
    let Some(values) = values else {
        return Ok(Vec::new());
    };
    if values.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    check_scope_filter_len(field, values.len())?;
    let mut cleaned: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            cleaned.push(trimmed.to_owned());
        }
    }
    if cleaned.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    check_filter_value_bytes(field, &cleaned, max_bytes)?;
    Ok(cleaned)
}

fn normalize_non_empty_text(
    field: &str,
    raw: Option<&str>,
    max_bytes: Option<usize>,
) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    if let Some(max_bytes) = max_bytes
        && trimmed.len() > max_bytes
    {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must be at most {max_bytes} bytes"),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Convert one group-state scope into the shared list filters and optional
/// triage filter, validating every field the same way the query-string list
/// endpoint does.
fn scope_to_filters(
    scope: &AlertGroupStateScope,
) -> Result<(AlertFilters, Option<TriageFilter>), ApiError> {
    let from = scope
        .from
        .as_deref()
        .map(|raw| parse_time_value("from", raw))
        .transpose()?;
    let to = scope
        .to
        .as_deref()
        .map(|raw| parse_time_value("to", raw))
        .transpose()?;
    validate_range(from, to)?;

    let sensor_id = normalize_non_empty_text(
        "sensor_id",
        scope.sensor_id.as_deref(),
        Some(MAX_SENSOR_ID_BYTES),
    )?;
    let signature_id = normalize_u32_filter("signature_id", scope.signature_id.as_deref())?;
    let severity = normalize_u8_filter("severity", scope.severity.as_deref())?;
    let event_type = normalize_string_filter(
        "event_type",
        scope.event_type.as_deref(),
        MAX_EVENT_TYPE_BYTES,
    )?;
    let asset = normalize_string_filter("asset", scope.asset.as_deref(), MAX_ASSET_FILTER_BYTES)?;
    let asset_name = normalize_non_empty_text(
        "asset_name",
        scope.asset_name.as_deref(),
        Some(MAX_ASSET_NAME_FILTER_BYTES),
    )?;
    let src_ip = scope
        .src_ip
        .as_deref()
        .map(|raw| parse_ip_value("src_ip", raw))
        .transpose()?;
    let dst_ip = scope
        .dst_ip
        .as_deref()
        .map(|raw| parse_ip_value("dst_ip", raw))
        .transpose()?;
    let dst_port = match scope.dst_port {
        Some(port) if (0..=65_535).contains(&port) => Some(port as u16),
        Some(_) => {
            return Err(ApiError::invalid_argument(
                "dst_port",
                "dst_port must be an integer between 0 and 65535",
            ));
        }
        None => None,
    };
    let proto = normalize_non_empty_text("proto", scope.proto.as_deref(), Some(MAX_PROTO_BYTES))?;
    let asset_group = normalize_non_empty_text(
        "asset_group",
        scope.asset_group.as_deref(),
        Some(MAX_ASSET_GROUP_BYTES),
    )?;
    let host_compromised = scope.host_compromised.unwrap_or(false);
    let status_filter = scope
        .status
        .as_deref()
        .map(|raw| parse_status_value("status", raw))
        .transpose()?;

    let filters = AlertFilters {
        from,
        to,
        sensor_id,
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
    };
    Ok((filters, status_filter))
}

/// Require a non-empty text query parameter for a group key.
fn require_text(
    params: &HashMap<String, String>,
    field: &str,
    max_bytes: usize,
) -> Result<String, ApiError> {
    let Some(raw) = params.get(field) else {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} is required"),
        ));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    if trimmed.len() > max_bytes {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must be at most {max_bytes} bytes"),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Resolve a triage `status` filter for the grouped endpoints, rejecting id
/// sets larger than [`MAX_STATUS_IN_IDS`] instead of pushing an unbounded
/// `IN`/`NOT IN` list into ClickHouse.
async fn push_group_status_filter(
    state: &AppState,
    filter: &TriageFilter,
    conditions: &mut Vec<String>,
    binds: &mut Vec<Bind>,
) -> Result<(), ApiError> {
    let (mode, ids) = load_triage_filter_ids(state.auth.pool(), filter, MAX_STATUS_IN_IDS).await?;
    if ids.len() > MAX_STATUS_IN_IDS {
        return Err(ApiError::invalid_argument(
            "status",
            format!(
                "status filter matches or excludes more than {MAX_STATUS_IN_IDS} alert_state rows globally; clear the status filter for the grouped view"
            ),
        ));
    }
    push_triage_condition(mode, &ids, conditions, binds);
    Ok(())
}

/// Parse the required group key of `GET /api/v1/alerts/groups/events`.
fn parse_event_key(params: &HashMap<String, String>) -> Result<AlertGroupIdentity, ApiError> {
    let sensor_id = require_text(params, "sensor_id", MAX_SENSOR_ID_BYTES)?;
    let src_ip = match params.get("src_ip") {
        Some(raw) => parse_ip_value("src_ip", raw)?,
        None => {
            return Err(ApiError::invalid_argument("src_ip", "src_ip is required"));
        }
    };
    let dst_ip = match params.get("dst_ip") {
        Some(raw) => parse_ip_value("dst_ip", raw)?,
        None => {
            return Err(ApiError::invalid_argument("dst_ip", "dst_ip is required"));
        }
    };
    let dst_port = match parse_port_filter(params, "dst_port")? {
        Some(port) => port,
        None => {
            return Err(ApiError::invalid_argument(
                "dst_port",
                "dst_port is required",
            ));
        }
    };
    let proto = match params.get("proto") {
        Some(raw) => parse_proto_filter_value("proto", raw)?,
        None => {
            return Err(ApiError::invalid_argument("proto", "proto is required"));
        }
    };
    Ok(AlertGroupIdentity {
        sensor_id,
        src_ip,
        dst_ip,
        dst_port,
        proto,
    })
}

// --- query builders -------------------------------------------------------

fn where_sql(conditions: &[String]) -> String {
    if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    }
}

/// Build the folded group page query and binds.
///
/// Ordering is `last_ts DESC, sensor_id DESC, src_ip DESC, dst_ip DESC,
/// dst_port DESC, proto DESC`; the cursor applies the matching strict keyset
/// comparison on the outer aggregate rows. Callers pass `limit + 1` to detect
/// another page without an extra query.
fn build_group_page_query(
    conditions: &[String],
    filter_binds: &[Bind],
    cursor: Option<&AlertGroupCursor>,
    limit: u64,
) -> (String, Vec<Bind>) {
    let mut sql = format!(
        "SELECT sensor_id, src_ip, dst_ip, dest_port, proto, event_count, alert_count, \
         first_ts, last_ts, severity_min AS severity FROM (\
         SELECT sensor_id, toString(src_ip) AS src_ip, toString(dest_ip) AS dst_ip, \
         dest_port, proto, \
         uniqExact(toUInt64(intDiv(toUnixTimestamp(ts), 60))) AS event_count, \
         count() AS alert_count, min(ts) AS first_ts, max(ts) AS last_ts, \
         min(severity) AS severity_min \
         FROM alerts{} GROUP BY sensor_id, src_ip, dst_ip, dest_port, proto\
         )",
        where_sql(conditions)
    );
    let mut binds: Vec<Bind> = filter_binds.to_vec();
    if let Some(cursor) = cursor {
        sql.push_str(
            " WHERE (toUnixTimestamp64Micro(last_ts), sensor_id, src_ip, dst_ip, \
             dest_port, proto) < (?, ?, ?, ?, ?, ?)",
        );
        binds.push(Bind::Micros(cursor.ts));
        binds.push(Bind::Text(cursor.sensor_id.clone()));
        binds.push(Bind::Text(cursor.src_ip.clone()));
        binds.push(Bind::Text(cursor.dst_ip.clone()));
        binds.push(Bind::U16(cursor.dst_port));
        binds.push(Bind::Text(cursor.proto.clone()));
    }
    sql.push_str(
        " ORDER BY last_ts DESC, sensor_id DESC, src_ip DESC, dst_ip DESC, \
         dest_port DESC, proto DESC LIMIT ?",
    );
    binds.push(Bind::U64(limit));
    (sql, binds)
}

/// Build the exact folded group count query for the current filters (cursor
/// is not applied).
fn build_group_total_query(conditions: &[String]) -> String {
    format!(
        "SELECT count() AS total_groups FROM (\
         SELECT 1 FROM alerts{} GROUP BY sensor_id, src_ip, dest_ip, dest_port, proto)",
        where_sql(conditions)
    )
}

/// Add one conjunction matching any of `keys` (complete group identities).
pub(crate) fn push_group_key_predicates(
    keys: &[AlertGroupIdentity],
    conditions: &mut Vec<String>,
    binds: &mut Vec<Bind>,
) {
    if keys.is_empty() {
        return;
    }
    let sensors: BTreeSet<&str> = keys.iter().map(|key| key.sensor_id.as_str()).collect();
    let protos: BTreeSet<&str> = keys.iter().map(|key| key.proto.as_str()).collect();
    conditions.push(format!(
        "sensor_id IN ({})",
        vec!["?"; sensors.len()].join(", ")
    ));
    binds.extend(
        sensors
            .into_iter()
            .map(|sensor| Bind::Text(sensor.to_owned())),
    );
    conditions.push(format!("proto IN ({})", vec!["?"; protos.len()].join(", ")));
    binds.extend(protos.into_iter().map(|proto| Bind::Text(proto.to_owned())));

    let clauses: Vec<String> = keys
        .iter()
        .map(|_| {
            "(sensor_id = ? AND alerts.src_ip = toIPv6(?) AND alerts.dest_ip = toIPv6(?) \
              AND dest_port = ? AND proto = ?)"
                .to_owned()
        })
        .collect();
    conditions.push(format!("({})", clauses.join(" OR ")));
    for key in keys {
        binds.push(Bind::Text(key.sensor_id.clone()));
        binds.push(Bind::Text(key.src_ip.clone()));
        binds.push(Bind::Text(key.dst_ip.clone()));
        binds.push(Bind::U16(key.dst_port));
        binds.push(Bind::Text(key.proto.clone()));
    }
}

fn build_group_rules_query(
    conditions: &[String],
    filter_binds: &[Bind],
    keys: &[AlertGroupIdentity],
) -> (String, Vec<Bind>) {
    let mut all_conditions = conditions.to_vec();
    let mut binds = filter_binds.to_vec();
    push_group_key_predicates(keys, &mut all_conditions, &mut binds);
    let sql = format!(
        "SELECT sensor_id, toString(src_ip) AS src_ip, toString(dest_ip) AS dst_ip, \
         dest_port, proto, signature_id, signature, rule_source, \
         count() AS rule_count, min(severity) AS severity_min \
         FROM alerts{} \
         GROUP BY sensor_id, src_ip, dst_ip, dest_port, proto, signature_id, \
         signature, rule_source",
        where_sql(&all_conditions)
    );
    (sql, binds)
}

fn build_group_members_query(
    conditions: &[String],
    filter_binds: &[Bind],
    keys: &[AlertGroupIdentity],
    limit: Option<u64>,
) -> (String, Vec<Bind>) {
    let mut all_conditions = conditions.to_vec();
    let mut binds = filter_binds.to_vec();
    push_group_key_predicates(keys, &mut all_conditions, &mut binds);
    let mut sql = format!(
        "SELECT sensor_id, toString(src_ip) AS src_ip, toString(dest_ip) AS dst_ip, \
         dest_port, proto, alert_id FROM alerts{}",
        where_sql(&all_conditions)
    );
    if let Some(limit) = limit {
        sql.push_str(" LIMIT ?");
        binds.push(Bind::U64(limit));
    }
    (sql, binds)
}

/// Look up page-group members for a bounded chunk of non-`open` alert ids.
fn build_group_triage_lookup_query(
    conditions: &[String],
    filter_binds: &[Bind],
    keys: &[AlertGroupIdentity],
    alert_ids: &[String],
) -> (String, Vec<Bind>) {
    let mut all_conditions = conditions.to_vec();
    let mut binds = filter_binds.to_vec();
    push_group_key_predicates(keys, &mut all_conditions, &mut binds);
    let placeholders = vec!["?"; alert_ids.len()].join(", ");
    all_conditions.push(format!("toString(alert_id) IN ({placeholders})"));
    binds.extend(alert_ids.iter().cloned().map(Bind::Text));
    let sql = format!(
        "SELECT sensor_id, toString(src_ip) AS src_ip, toString(dest_ip) AS dst_ip, \
         dest_port, proto, alert_id FROM alerts{}",
        where_sql(&all_conditions)
    );
    (sql, binds)
}

fn build_event_page_query(
    conditions: &[String],
    filter_binds: &[Bind],
    cursor: Option<&AlertEventCursor>,
    limit: u64,
) -> (String, Vec<Bind>) {
    let mut sql = format!(
        "SELECT bucket, alert_count, first_ts, last_ts FROM (\
         SELECT toUInt64(intDiv(toUnixTimestamp(ts), 60)) AS bucket, \
         count() AS alert_count, min(ts) AS first_ts, max(ts) AS last_ts \
         FROM alerts{} GROUP BY bucket\
         )",
        where_sql(conditions)
    );
    let mut binds = filter_binds.to_vec();
    if let Some(cursor) = cursor {
        sql.push_str(" WHERE bucket < ?");
        binds.push(Bind::U64(cursor.bucket));
    }
    sql.push_str(" ORDER BY bucket DESC LIMIT ?");
    binds.push(Bind::U64(limit));
    (sql, binds)
}

fn build_event_total_query(conditions: &[String]) -> String {
    format!(
        "SELECT uniqExact(toUInt64(intDiv(toUnixTimestamp(ts), 60))) AS total_events \
         FROM alerts{}",
        where_sql(conditions)
    )
}

fn build_event_rules_query(
    conditions: &[String],
    filter_binds: &[Bind],
    buckets: &[u64],
) -> (String, Vec<Bind>) {
    let mut binds = filter_binds.to_vec();
    let placeholders = vec!["?"; buckets.len()].join(", ");
    binds.extend(buckets.iter().copied().map(Bind::U64));
    let sql = format!(
        "SELECT bucket, signature_id, signature, rule_source, count() AS rule_count, \
         min(severity) AS severity_min FROM (\
         SELECT toUInt64(intDiv(toUnixTimestamp(ts), 60)) AS bucket, \
         signature_id, signature, rule_source, severity FROM alerts{}\
         ) WHERE bucket IN ({placeholders}) \
         GROUP BY bucket, signature_id, signature, rule_source",
        where_sql(conditions)
    );
    (sql, binds)
}

// --- rule and triage aggregation ------------------------------------------

#[derive(Debug, Clone)]
struct RuleAccumulator {
    signature: String,
    count: u64,
    severity: u8,
}

/// Merge one raw rule aggregation row into the accumulator map keyed by
/// `(signature_id, normalized_rule_source)`.
fn merge_rule_row(
    map: &mut HashMap<(u32, String), RuleAccumulator>,
    signature_id: u32,
    signature: &str,
    raw_source: &str,
    count: u64,
    severity: u8,
) {
    let source = normalize_rule_source(raw_source, signature);
    match map.entry((signature_id, source)) {
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            let accumulator = entry.get_mut();
            accumulator.count += count;
            if severity < accumulator.severity {
                accumulator.severity = severity;
            }
            if signature < accumulator.signature.as_str() {
                accumulator.signature = signature.to_owned();
            }
        }
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(RuleAccumulator {
                signature: signature.to_owned(),
                count,
                severity,
            });
        }
    }
}

/// Convert accumulators into sorted [`AlertGroupRule`] items: `count`
/// descending, then `signature_id` ascending (plus deterministic tiebreaks).
fn build_rule_items(
    map: HashMap<(u32, String), RuleAccumulator>,
    labels: &SignatureLabels,
) -> Vec<AlertGroupRule> {
    let mut rules: Vec<AlertGroupRule> = map
        .into_iter()
        .map(
            |((signature_id, rule_source), accumulator)| AlertGroupRule {
                signature_zh: labels.signature_zh(signature_id, &accumulator.signature),
                signature_id,
                signature: accumulator.signature,
                rule_source,
                count: accumulator.count,
                severity: accumulator.severity,
            },
        )
        .collect();
    rules.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.signature_id.cmp(&right.signature_id))
            .then_with(|| left.rule_source.cmp(&right.rule_source))
            .then_with(|| left.signature.cmp(&right.signature))
    });
    rules
}

/// Derive a group's triage status from its non-zero member status counts: a
/// single status matching the full member count is uniform, anything else is
/// `mixed`.
fn summarize_triage_counts(counts: &BTreeMap<String, u64>, alert_count: u64) -> String {
    if counts.len() == 1
        && let Some((status, count)) = counts.iter().next()
        && *count == alert_count
    {
        return status.clone();
    }
    "mixed".to_owned()
}

/// Which bounded path resolves triage counts for one page of groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupTriagePath {
    /// Use the capped non-`open` state map (no member-id scan).
    NonOpen,
    /// More than [`MAX_GROUP_STATE_IDS`] non-`open` states exist globally, so
    /// scan current page members instead, capped at [`MAX_GROUP_PAGE_MEMBERS`].
    MemberFallback,
}

fn group_triage_path(non_open_truncated: bool) -> GroupTriagePath {
    if non_open_truncated {
        GroupTriagePath::MemberFallback
    } else {
        GroupTriagePath::NonOpen
    }
}

/// Resolve exact triage counts for the current page of folded groups.
///
/// Normal path: at most [`MAX_GROUP_STATE_IDS`] non-`open` states exist
/// globally; map those alert ids onto the page groups in ClickHouse (in
/// chunks of at most [`MAX_GROUP_STATE_CHUNK_IDS`] ids) and derive `open`
/// from `alert_count - non_open`. No full member scan happens, so a large
/// all-open group costs no member read.
///
/// Truncated path (more than [`MAX_GROUP_STATE_IDS`] global non-open states):
/// read the page members up to [`MAX_GROUP_PAGE_MEMBERS`] + 1; exceeding the
/// cap returns 400 `field=filters` before any SQLite state lookup. Under the
/// cap the existing exact `load_alert_states` tally is used.
async fn collect_group_triage_counts(
    state: &AppState,
    conditions: &[String],
    binds: &[Bind],
    page_rows: &[AlertGroupAggRow],
    page_keys: &[AlertGroupIdentity],
    non_open_states: HashMap<String, String>,
    non_open_truncated: bool,
) -> Result<HashMap<AlertGroupIdentity, BTreeMap<String, u64>>, ApiError> {
    if group_triage_path(non_open_truncated) == GroupTriagePath::NonOpen {
        let mut counts_by_group: HashMap<AlertGroupIdentity, BTreeMap<String, u64>> =
            HashMap::new();
        if !non_open_states.is_empty() {
            let mut ids: Vec<String> = non_open_states.keys().cloned().collect();
            ids.sort();
            for chunk in ids.chunks(MAX_GROUP_STATE_CHUNK_IDS) {
                let (sql, chunk_binds) =
                    build_group_triage_lookup_query(conditions, binds, page_keys, chunk);
                let query = bind_all(state.store.client().query(&sql), chunk_binds);
                let rows = timed(
                    state,
                    "failed to query alert group triage states",
                    async move { query.fetch_all::<AlertGroupMemberRow>().await },
                )
                .await?;
                for row in rows {
                    let alert_id = row.alert_id.to_string();
                    let Some(status) = non_open_states.get(&alert_id) else {
                        continue;
                    };
                    let identity = AlertGroupIdentity::from_member_row(&row);
                    *counts_by_group
                        .entry(identity)
                        .or_default()
                        .entry(status.clone())
                        .or_insert(0) += 1;
                }
            }
        }
        let mut filled: HashMap<AlertGroupIdentity, BTreeMap<String, u64>> =
            HashMap::with_capacity(page_rows.len());
        for (row, key) in page_rows.iter().zip(page_keys.iter()) {
            let mut counts = counts_by_group.remove(key).unwrap_or_default();
            let non_open_total: u64 = counts.values().sum();
            if non_open_total > row.alert_count {
                let excess = non_open_total - row.alert_count;
                tracing::warn!(
                    target: "sentinel::api",
                    sensor_id = %key.sensor_id,
                    src_ip = %key.src_ip,
                    dst_ip = %key.dst_ip,
                    dst_port = key.dst_port,
                    proto = %key.proto,
                    alert_count = row.alert_count,
                    non_open_total,
                    excess,
                    "group non-open triage count exceeds alert_count; clamping open count to zero"
                );
            }
            let open = row.alert_count.saturating_sub(non_open_total);
            if open > 0 {
                *counts.entry("open".to_owned()).or_insert(0) += open;
            }
            filled.insert(key.clone(), counts);
        }
        return Ok(filled);
    }

    let (sql, member_binds) = build_group_members_query(
        conditions,
        binds,
        page_keys,
        Some((MAX_GROUP_PAGE_MEMBERS as u64) + 1),
    );
    let query = bind_all(state.store.client().query(&sql), member_binds);
    let rows = timed(state, "failed to query alert group members", async move {
        query.fetch_all::<AlertGroupMemberRow>().await
    })
    .await?;
    if rows.len() > MAX_GROUP_PAGE_MEMBERS {
        return Err(ApiError::invalid_argument(
            "filters",
            format!(
                "selected groups on this page contain more than {MAX_GROUP_PAGE_MEMBERS} alerts; \
                 narrow the time range or filters"
            ),
        ));
    }
    let member_ids: Vec<u64> = rows.iter().map(|row| row.alert_id).collect();
    let states = load_alert_states(state.auth.pool(), &member_ids).await?;
    let mut counts_by_group: HashMap<AlertGroupIdentity, BTreeMap<String, u64>> = HashMap::new();
    for row in &rows {
        let identity = AlertGroupIdentity::from_member_row(row);
        let status = states
            .get(&row.alert_id)
            .cloned()
            .unwrap_or_else(|| "open".to_owned());
        *counts_by_group
            .entry(identity)
            .or_default()
            .entry(status)
            .or_insert(0) += 1;
    }
    Ok(counts_by_group)
}

fn event_bucket_range(bucket: u64) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let start_seconds = bucket
        .checked_mul(EVENT_BUCKET_SECONDS as u64)
        .and_then(|seconds| i64::try_from(seconds).ok())
        .ok_or_else(|| {
            ApiError::internal(
                "failed to convert an event bucket to a timestamp",
                &"bucket out of range",
            )
        })?;
    let start = DateTime::<Utc>::from_timestamp(start_seconds, 0).ok_or_else(|| {
        ApiError::internal(
            "failed to convert an event bucket to a timestamp",
            &"timestamp out of range",
        )
    })?;
    Ok((start, start + ChronoDuration::seconds(EVENT_BUCKET_SECONDS)))
}

// --- handlers -------------------------------------------------------------

/// Folded alert groups by `(sensor_id, src_ip, dst_ip, dst_port, proto)`,
/// filtered and paginated before grouping.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/groups",
    tag = "alerts",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-200 (default 50)", minimum = 1, maximum = 200),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page"),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339"),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339"),
        ("sensor_id" = Option<String>, Query, description = "Sensor that recorded the alert; at most 256 UTF-8 bytes"),
        ("signature_id" = Option<String>, Query, description = "One integer or a comma separated list"),
        ("severity" = Option<String>, Query, description = "One severity or a comma separated list (1 = high)"),
        ("event_type" = Option<String>, Query, description = "One event type or a comma separated list (each at most 128 UTF-8 bytes)"),
        ("asset" = Option<String>, Query, description = "One asset name or a comma separated list (max 100, each at most 1024 UTF-8 bytes); matches src_asset or dst_asset"),
        ("asset_name" = Option<String>, Query, description = "Single exact asset name (commas are part of the name, never split; at most 1024 bytes); matches src_asset or dst_asset equal to this value"),
        ("src_ip" = Option<String>, Query, description = "Exact source IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_ip" = Option<String>, Query, description = "Exact destination IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_port" = Option<u16>, Query, description = "Exact destination port, 0-65535 (0 is the unset/missing port value)", minimum = 0, maximum = 65535),
        ("proto" = Option<String>, Query, description = "Exact, case-sensitive transport protocol, e.g. TCP or UDP; empty string matches rows with an empty proto (zero-tuple anomalies); at most 64 UTF-8 bytes"),
        ("asset_group" = Option<String>, Query, description = "Target asset group (non-empty, at most 256 bytes); matches alerts whose destination asset belongs to the group"),
        ("host_compromised" = Option<bool>, Query, description = "仅看失陷主机：true 时只保留存在主机失陷判定且当前处置状态不为 false_positive 的告警；false 或缺省不加过滤；取值忽略首尾空白与大小写，非法值返回 400（field=host_compromised）"),
        ("status" = Option<String>, Query, description = "Triage filter applied before grouping: open/acknowledged/closed/false_positive, or untriaged. `open` includes alerts with no alert_state row (the implicit default); `untriaged` matches only alerts with no row. The global alert_state id set for the filter (matched or excluded rows, independent of from/to and other filters) is capped at 1000; a larger set returns 400 field=status without writing"),
        ("q" = Option<String>, Query, description = "Not implemented: accepted and ignored for client compatibility; full-text search is not available")
    ),
    responses(
        (status = 200, description = "Folded alert groups ordered by latest alert time descending, with exact total_groups recomputed on every page, per-group triage counts and per-rule counts", body = AlertGroupListResponse),
        (status = 400, description = "Invalid parameter or cursor; the status filter's global alert_state id set (matched or excluded rows, independent of from/to and other filters) exceeds 1000 (field=status, no write); or the truncated-state fallback page exceeds 20000 member alerts (field=filters)", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_alert_groups(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertGroupListResponse>, ApiError> {
    let limit = parse_group_limit(&params)?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_group_cursor(raw))
        .transpose()?;
    let (filters, status_filter) = parse_alert_query_filters(&state, &params).await?;

    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    filters.push(&mut conditions, &mut binds);
    if let Some(filter) = &status_filter {
        push_group_status_filter(&state, filter, &mut conditions, &mut binds).await?;
    }

    let (page_sql, page_binds) =
        build_group_page_query(&conditions, &binds, cursor.as_ref(), u64::from(limit) + 1);
    let total_sql = build_group_total_query(&conditions);

    let page_query = bind_all(state.store.client().query(&page_sql), page_binds);
    let total_query = bind_all(state.store.client().query(&total_sql), binds.clone());
    let page_fut = timed(&state, "failed to query alert groups", async move {
        page_query.fetch_all::<AlertGroupAggRow>().await
    });
    let total_fut = timed(&state, "failed to count alert groups", async move {
        total_query.fetch_all::<AlertGroupTotalRow>().await
    });
    let (page_result, total_result) = tokio::join!(page_fut, total_fut);
    let mut page_rows = page_result?;
    let total_groups = total_result?
        .into_iter()
        .next()
        .map_or(0, |row| row.total_groups);

    let has_more = page_rows.len() > limit as usize;
    if has_more {
        page_rows.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        page_rows.last().map(encode_group_cursor)
    } else {
        None
    };

    if page_rows.is_empty() {
        return Ok(Json(AlertGroupListResponse {
            items: Vec::new(),
            next_cursor: None,
            total_groups,
        }));
    }

    let page_keys: Vec<AlertGroupIdentity> =
        page_rows.iter().map(AlertGroupIdentity::from_agg).collect();
    let (rules_sql, rules_binds) = build_group_rules_query(&conditions, &binds, &page_keys);
    let rules_query = bind_all(state.store.client().query(&rules_sql), rules_binds);
    let rule_rows = timed(&state, "failed to query alert group rules", async move {
        rules_query.fetch_all::<AlertGroupRuleAggRow>().await
    })
    .await?;

    let mut rules_by_group: HashMap<AlertGroupIdentity, HashMap<(u32, String), RuleAccumulator>> =
        HashMap::new();
    for row in &rule_rows {
        let identity = AlertGroupIdentity::from_rule_row(row);
        merge_rule_row(
            rules_by_group.entry(identity).or_default(),
            row.signature_id,
            &row.signature,
            &row.rule_source,
            row.rule_count,
            row.severity_min,
        );
    }

    let (non_open_states, non_open_truncated) =
        load_non_open_states(state.auth.pool(), MAX_GROUP_STATE_IDS).await?;
    let false_positive_ids = super::compromise::false_positive_ids(&non_open_states);
    let mut counts_by_group = collect_group_triage_counts(
        &state,
        &conditions,
        &binds,
        &page_rows,
        &page_keys,
        non_open_states,
        non_open_truncated,
    )
    .await?;
    let page_from = page_rows
        .iter()
        .map(|row| row.first_ts)
        .min()
        .expect("page_rows is not empty");
    let page_to = page_rows
        .iter()
        .map(|row| row.last_ts)
        .max()
        .expect("page_rows is not empty");
    let compromised_groups = super::compromise::compromised_group_keys(
        &state,
        &conditions,
        &binds,
        &page_keys,
        page_from,
        page_to,
        &false_positive_ids,
    )
    .await?;

    let mut items = Vec::with_capacity(page_rows.len());
    for (row, key) in page_rows.iter().zip(page_keys.iter()) {
        let counts = counts_by_group.remove(key).unwrap_or_default();
        let triage_status = summarize_triage_counts(&counts, row.alert_count);
        let rules = build_rule_items(
            rules_by_group.remove(key).unwrap_or_default(),
            &state.labels,
        );
        items.push(AlertGroupItem {
            sensor_id: row.sensor_id.clone(),
            src_ip: display_ip(&row.src_ip),
            dst_ip: display_ip(&row.dst_ip),
            dst_port: row.dest_port,
            proto: row.proto.clone(),
            event_count: row.event_count,
            alert_count: row.alert_count,
            first_ts: rfc3339(row.first_ts),
            last_ts: rfc3339(row.last_ts),
            severity: row.severity,
            triage_status,
            triage_counts: counts,
            rules,
            host_compromised: compromised_groups.contains(key),
        });
    }

    Ok(Json(AlertGroupListResponse {
        items,
        next_cursor,
        total_groups,
    }))
}

/// List the events (fixed 60-second UTC buckets) of one folded group key.
///
/// Required group key: `sensor_id`, `src_ip`, `dst_ip`, `dst_port`, `proto`.
/// The remaining scope filters match `GET /api/v1/alerts`; alerts matching
/// the key and scope are grouped into 60-second buckets and rules within one
/// bucket are merged into one event item.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/groups/events",
    tag = "alerts",
    params(
        ("sensor_id" = String, Query, description = "Required group key: sensor that recorded the alerts; at most 256 UTF-8 bytes"),
        ("src_ip" = String, Query, description = "Required group key: exact source IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_ip" = String, Query, description = "Required group key: exact destination IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_port" = u16, Query, description = "Required group key: exact destination port, 0-65535 (0 is the unset/missing port value)", minimum = 0, maximum = 65535),
        ("proto" = String, Query, description = "Required group key: exact, case-sensitive transport protocol, e.g. TCP or UDP; empty for zero-tuple alerts; at most 64 UTF-8 bytes"),
        ("limit" = Option<u32>, Query, description = "Page size, 1-100 (default 20)", minimum = 1, maximum = 100),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page"),
        ("from" = Option<String>, Query, description = "Inclusive lower bound on alert time, RFC 3339"),
        ("to" = Option<String>, Query, description = "Exclusive upper bound on alert time, RFC 3339"),
        ("signature_id" = Option<String>, Query, description = "One integer or a comma separated list"),
        ("severity" = Option<String>, Query, description = "One severity or a comma separated list (1 = high)"),
        ("event_type" = Option<String>, Query, description = "One event type or a comma separated list (each at most 128 UTF-8 bytes)"),
        ("asset" = Option<String>, Query, description = "One asset name or a comma separated list (max 100, each at most 1024 UTF-8 bytes); matches src_asset or dst_asset"),
        ("asset_name" = Option<String>, Query, description = "Single exact asset name (commas are part of the name, never split; at most 1024 bytes); matches src_asset or dst_asset equal to this value"),
        ("asset_group" = Option<String>, Query, description = "Target asset group (non-empty, at most 256 bytes); matches alerts whose destination asset belongs to the group"),
        ("host_compromised" = Option<bool>, Query, description = "仅看失陷主机：true 时只保留存在主机失陷判定且当前处置状态不为 false_positive 的告警；false 或缺省不加过滤；取值忽略首尾空白与大小写，非法值返回 400（field=host_compromised）"),
        ("status" = Option<String>, Query, description = "Triage filter: open/acknowledged/closed/false_positive, or untriaged. The global alert_state id set for the filter (matched or excluded rows, independent of from/to and other filters) is capped at 1000; a larger set returns 400 field=status without writing"),
        ("q" = Option<String>, Query, description = "Not implemented: accepted and ignored for client compatibility")
    ),
    responses(
        (status = 200, description = "Events of the selected group ordered by bucket descending, with exact total_events recomputed on every page and per-event merged rules", body = AlertGroupEventsResponse),
        (status = 400, description = "Missing or invalid group key parameter, invalid scope filter or cursor, or the status filter's global alert_state id set (matched or excluded rows, independent of from/to and other filters) exceeds 1000 (field=status, no write)", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_alert_group_events(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertGroupEventsResponse>, ApiError> {
    let limit = parse_event_limit(&params)?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_event_cursor(raw))
        .transpose()?;
    let key = parse_event_key(&params)?;
    let (filters, status_filter) = parse_alert_query_filters(&state, &params).await?;

    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    filters.push(&mut conditions, &mut binds);
    if let Some(filter) = &status_filter {
        push_group_status_filter(&state, filter, &mut conditions, &mut binds).await?;
    }
    push_group_key_predicates(std::slice::from_ref(&key), &mut conditions, &mut binds);

    let (page_sql, page_binds) =
        build_event_page_query(&conditions, &binds, cursor.as_ref(), u64::from(limit) + 1);
    let total_sql = build_event_total_query(&conditions);

    let page_query = bind_all(state.store.client().query(&page_sql), page_binds);
    let total_query = bind_all(state.store.client().query(&total_sql), binds.clone());
    let page_fut = timed(&state, "failed to query alert group events", async move {
        page_query.fetch_all::<AlertEventAggRow>().await
    });
    let total_fut = timed(&state, "failed to count alert group events", async move {
        total_query.fetch_all::<AlertEventTotalRow>().await
    });
    let (page_result, total_result) = tokio::join!(page_fut, total_fut);
    let mut page_rows = page_result?;
    let total_events = total_result?
        .into_iter()
        .next()
        .map_or(0, |row| row.total_events);

    let has_more = page_rows.len() > limit as usize;
    if has_more {
        page_rows.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        page_rows.last().map(|row| encode_event_cursor(row.bucket))
    } else {
        None
    };

    if page_rows.is_empty() {
        return Ok(Json(AlertGroupEventsResponse {
            items: Vec::new(),
            next_cursor: None,
            total_events,
        }));
    }

    let buckets: Vec<u64> = page_rows.iter().map(|row| row.bucket).collect();
    let (rules_sql, rules_binds) = build_event_rules_query(&conditions, &binds, &buckets);
    let rules_query = bind_all(state.store.client().query(&rules_sql), rules_binds);
    let rule_rows = timed(&state, "failed to query alert event rules", async move {
        rules_query.fetch_all::<AlertEventRuleAggRow>().await
    })
    .await?;

    let mut rules_by_bucket: HashMap<u64, HashMap<(u32, String), RuleAccumulator>> = HashMap::new();
    for row in &rule_rows {
        merge_rule_row(
            rules_by_bucket.entry(row.bucket).or_default(),
            row.signature_id,
            &row.signature,
            &row.rule_source,
            row.rule_count,
            row.severity_min,
        );
    }

    let mut items = Vec::with_capacity(page_rows.len());
    for row in &page_rows {
        let (event_start, event_end) = event_bucket_range(row.bucket)?;
        let rules = build_rule_items(
            rules_by_bucket.remove(&row.bucket).unwrap_or_default(),
            &state.labels,
        );
        items.push(AlertGroupEventItem {
            event_start: rfc3339(event_start),
            event_end: rfc3339(event_end),
            first_ts: rfc3339(row.first_ts),
            last_ts: rfc3339(row.last_ts),
            alert_count: row.alert_count,
            rules,
        });
    }

    Ok(Json(AlertGroupEventsResponse {
        items,
        next_cursor,
        total_events,
    }))
}

/// Apply one triage status to every alert in the selected groups, matching the
/// same alert-list filters as `GET /api/v1/alerts/groups`.
///
/// Each group key is resolved against ClickHouse under the request's optional
/// `scope`; every requested group must match at least one alert and the total
/// number of matched alerts is capped at 2000 per request. All checks run
/// before any write. The state upserts and their per-alert `alert.state` audit
/// rows then commit in one SQLite transaction (all-or-nothing).
#[utoipa::path(
    post,
    path = "/api/v1/alerts/groups/state",
    tag = "alerts",
    request_body = AlertGroupStateRequest,
    responses(
        (status = 200, description = "All selected group members updated together with per-alert audit rows in one SQLite transaction", body = AlertGroupStateResponse),
        (status = 400, description = "Invalid groups, scope, status, assignee_id or note; the scope status filter's global alert_state id set (matched or excluded rows, independent of scope from/to and other filters) exceeds 1000 (field=status, no write); a group has no matching alerts in scope; or more than 2000 alerts were selected", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed; nothing was changed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn set_alert_groups_state(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AlertGroupStateRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AlertGroupStateResponse>), ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    validate_alert_status(&body.status)?;
    validate_alert_note(body.note.as_deref())?;
    let groups = normalize_group_keys(&body.groups)?;
    let (mut filters, status_filter) = match body.scope.as_ref() {
        Some(scope) => scope_to_filters(scope)?,
        None => (AlertFilters::default(), None),
    };
    if filters.asset_group.is_some() {
        let assets = load_assets(&state).await?;
        filters.resolve_asset_group(&assets);
    }
    filters.resolve_host_compromised(&state).await?;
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

    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    filters.push(&mut conditions, &mut binds);
    if let Some(filter) = &status_filter {
        push_group_status_filter(&state, filter, &mut conditions, &mut binds).await?;
    }
    let keys: Vec<AlertGroupIdentity> = groups.iter().map(AlertGroupIdentity::from_key).collect();
    let (sql, binds) = build_group_members_query(
        &conditions,
        &binds,
        &keys,
        Some((MAX_STATE_ALERTS as u64) + 1),
    );
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(&state, "failed to query alert group members", async move {
        query.fetch_all::<AlertGroupMemberRow>().await
    })
    .await?;
    if rows.len() > MAX_STATE_ALERTS {
        return Err(ApiError::invalid_argument(
            "groups",
            format!(
                "selected groups contain more than {MAX_STATE_ALERTS} alerts; \
                 narrow the time window or filters"
            ),
        ));
    }

    let mut members_by_group: HashMap<AlertGroupIdentity, Vec<u64>> = HashMap::new();
    for row in &rows {
        let identity = AlertGroupIdentity::from_member_row(row);
        members_by_group
            .entry(identity)
            .or_default()
            .push(row.alert_id);
    }

    let mut writes: Vec<AlertStateWrite> = Vec::with_capacity(rows.len());
    let mut group_items: Vec<AlertGroupStateItem> = Vec::with_capacity(groups.len());
    for (group, key) in groups.iter().zip(keys.iter()) {
        let members = members_by_group.remove(key).unwrap_or_default();
        if members.is_empty() {
            return Err(ApiError::invalid_argument(
                "groups",
                "one or more selected groups have no matching alerts in scope",
            ));
        }
        let updated = u32::try_from(members.len()).map_err(|_| {
            ApiError::invalid_argument(
                "groups",
                format!(
                    "selected groups contain more than {MAX_STATE_ALERTS} alerts; \
                     narrow the time window or filters"
                ),
            )
        })?;
        for alert_id in members {
            writes.push(AlertStateWrite {
                alert_id_text: alert_id.to_string(),
                status: body.status.clone(),
                assignee_id: assignee.clone(),
                note: body.note.clone(),
            });
        }
        group_items.push(AlertGroupStateItem {
            sensor_id: group.sensor_id.clone(),
            src_ip: group.src_ip.clone(),
            dst_ip: group.dst_ip.clone(),
            dst_port: group.dst_port,
            proto: group.proto.clone(),
            updated,
            status: body.status.clone(),
        });
    }

    write_alert_states(&state, &writes, &principal, &ip).await?;
    let updated = group_items.iter().map(|item| item.updated).sum::<u32>();

    Ok((
        StatusCode::OK,
        Json(AlertGroupStateResponse {
            updated,
            groups: group_items,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agg_row() -> AlertGroupAggRow {
        AlertGroupAggRow {
            sensor_id: "sensor-a".to_owned(),
            src_ip: "::ffff:10.0.0.1".to_owned(),
            dst_ip: "::ffff:10.0.0.10".to_owned(),
            dest_port: 443,
            proto: "TCP".to_owned(),
            event_count: 125,
            alert_count: 251,
            first_ts: DateTime::from_timestamp_micros(1_700_000_000_000_000).unwrap(),
            last_ts: DateTime::from_timestamp_micros(1_700_000_600_123_456).unwrap(),
            severity: 1,
        }
    }

    /// Mirror of the fixed UTC epoch 60-second bucket expression used in the
    /// ClickHouse queries (`intDiv(toUnixTimestamp(ts), 60)`).
    fn utc_event_bucket(ts: DateTime<Utc>) -> i64 {
        ts.timestamp_micros()
            .div_euclid(EVENT_BUCKET_SECONDS * 1_000_000)
    }

    #[test]
    fn rule_source_prefers_stored_value_then_signature_prefix() {
        assert_eq!(normalize_rule_source(" et/open ", "anything"), "et/open");
        assert_eq!(
            normalize_rule_source("local", "ET WEB_SPECIFIC_APPS something"),
            "local"
        );
        for (signature, expected) in [
            ("ET SCAN Potential SSH Scan", "et/open"),
            ("GPL ATTACK_RESPONSE id check returned root", "et/open"),
            (
                "ThreatFox NetSupportManager RAT botnet C2 traffic \
                 (ip:port - confidence level: 100%)",
                "abuse.ch/threatfox",
            ),
            (
                "SSLBL: Malicious SSL certificate detected (Amadey C&C)",
                "abuse.ch/sslbl-cert",
            ),
            (
                "URLhaus Known malware download URL detected (1234567)",
                "abuse.ch/urlhaus",
            ),
            ("IPsum listed scanner or abusive host", "ipsum"),
            ("Custom local signature", ""),
        ] {
            assert_eq!(
                normalize_rule_source("", signature),
                expected,
                "{signature}"
            );
            assert_eq!(
                normalize_rule_source("   ", signature),
                expected,
                "{signature}"
            );
        }
    }

    #[test]
    fn event_buckets_split_at_minute_boundaries_and_merge_inside_a_bucket() {
        let minute = DateTime::<Utc>::from_timestamp(1_700_000_040, 0).unwrap();
        let before =
            minute + ChronoDuration::milliseconds(59) + ChronoDuration::microseconds(999_000);
        let boundary = minute + ChronoDuration::seconds(60);
        let inside_a = boundary + ChronoDuration::microseconds(100_000);
        let inside_b = boundary + ChronoDuration::microseconds(900_000);
        assert_eq!(utc_event_bucket(before), utc_event_bucket(minute));
        assert_ne!(utc_event_bucket(before), utc_event_bucket(boundary));
        assert_eq!(utc_event_bucket(boundary), utc_event_bucket(inside_a));
        assert_eq!(utc_event_bucket(inside_a), utc_event_bucket(inside_b));

        let (start, end) = event_bucket_range(utc_event_bucket(boundary) as u64).unwrap();
        assert_eq!(start, boundary);
        assert_eq!(end - start, ChronoDuration::seconds(60));
        let (before_start, before_end) =
            event_bucket_range(utc_event_bucket(before) as u64).unwrap();
        assert_eq!(before_end, before_start + ChronoDuration::seconds(60));
        assert_eq!(before_end, start);
    }

    #[test]
    fn group_cursor_roundtrips_and_rejects_invalid_input() {
        let encoded = encode_group_cursor(&agg_row());
        let decoded = parse_group_cursor(&encoded).unwrap();
        assert_eq!(decoded.v, GROUP_CURSOR_VERSION);
        assert_eq!(decoded.ts, 1_700_000_600_123_456);
        assert_eq!(decoded.sensor_id, "sensor-a");
        assert_eq!(decoded.src_ip, "::ffff:10.0.0.1");
        assert_eq!(decoded.dst_ip, "::ffff:10.0.0.10");
        assert_eq!(decoded.dst_port, 443);
        assert_eq!(decoded.proto, "TCP");

        let mut empty_proto_row = agg_row();
        empty_proto_row.src_ip = "::".to_owned();
        empty_proto_row.dst_ip = "::".to_owned();
        empty_proto_row.dest_port = 0;
        empty_proto_row.proto = String::new();
        let encoded = encode_group_cursor(&empty_proto_row);
        let decoded = parse_group_cursor(&encoded).unwrap();
        assert_eq!(decoded.src_ip, "::");
        assert_eq!(decoded.dst_ip, "::");
        assert_eq!(decoded.dst_port, 0);
        assert_eq!(decoded.proto, "");

        for bad in [
            String::new(),
            "not-hex".to_owned(),
            "zz".to_owned(),
            hex::encode("{}"),
            "a".repeat(MAX_CURSOR_BYTES + 1),
        ] {
            let error = parse_group_cursor(&bad).unwrap_err();
            assert_eq!(error.field(), Some("cursor"), "{bad}");
        }
        let wrong_version = hex::encode(
            serde_json::to_vec(&serde_json::json!({
                "v": 1,
                "ts": 1,
                "sensor_id": "s",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "dst_port": 443,
                "proto": "TCP"
            }))
            .unwrap(),
        );
        assert!(parse_group_cursor(&wrong_version).is_err());
        for payload in [
            serde_json::json!({
                "v": GROUP_CURSOR_VERSION, "ts": 1, "sensor_id": "s",
                "src_ip": "nope", "dst_ip": "10.0.0.2", "dst_port": 443, "proto": "TCP"
            }),
            serde_json::json!({
                "v": GROUP_CURSOR_VERSION, "ts": 1, "sensor_id": "",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "proto": "TCP"
            }),
            serde_json::json!({
                "v": GROUP_CURSOR_VERSION, "ts": 1, "sensor_id": "s",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "proto": " "
            }),
            serde_json::json!({
                "v": GROUP_CURSOR_VERSION, "ts": 1, "sensor_id": "s",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443,
                "proto": "p".repeat(MAX_PROTO_BYTES + 1)
            }),
        ] {
            let encoded = hex::encode(serde_json::to_vec(&payload).unwrap());
            let error = parse_group_cursor(&encoded).unwrap_err();
            assert_eq!(error.field(), Some("cursor"));
        }
    }

    #[test]
    fn event_cursor_roundtrips_and_rejects_invalid_input() {
        let encoded = encode_event_cursor(28_333_334);
        let decoded = parse_event_cursor(&encoded).unwrap();
        assert_eq!(decoded.v, EVENT_CURSOR_VERSION);
        assert_eq!(decoded.bucket, 28_333_334);

        for bad in [
            String::new(),
            "not-hex".to_owned(),
            "zz".to_owned(),
            hex::encode("{}"),
            "a".repeat(MAX_CURSOR_BYTES + 1),
        ] {
            let error = parse_event_cursor(&bad).unwrap_err();
            assert_eq!(error.field(), Some("cursor"), "{bad}");
        }
        let wrong_version =
            hex::encode(serde_json::to_vec(&serde_json::json!({"v": 99, "bucket": 1})).unwrap());
        assert!(parse_event_cursor(&wrong_version).is_err());
    }

    #[test]
    fn group_and_event_limits_default_and_bounds() {
        let empty = HashMap::new();
        assert_eq!(parse_group_limit(&empty).unwrap(), 50);
        for (raw, expected) in [("1", 1), ("200", 200)] {
            let params = HashMap::from([("limit".to_owned(), raw.to_owned())]);
            assert_eq!(parse_group_limit(&params).unwrap(), expected);
        }
        for bad in ["0", "201", "500", "ten", "-1"] {
            let params = HashMap::from([("limit".to_owned(), bad.to_owned())]);
            let error = parse_group_limit(&params).unwrap_err();
            assert_eq!(error.field(), Some("limit"), "{bad}");
        }

        assert_eq!(parse_event_limit(&empty).unwrap(), 20);
        for (raw, expected) in [("1", 1), ("100", 100)] {
            let params = HashMap::from([("limit".to_owned(), raw.to_owned())]);
            assert_eq!(parse_event_limit(&params).unwrap(), expected);
        }
        for bad in ["0", "101", "500", "ten", "-1"] {
            let params = HashMap::from([("limit".to_owned(), bad.to_owned())]);
            let error = parse_event_limit(&params).unwrap_err();
            assert_eq!(error.field(), Some("limit"), "{bad}");
        }
    }

    #[test]
    fn triage_status_is_uniform_only_when_one_status_covers_every_member() {
        let open = BTreeMap::from([("open".to_owned(), 100)]);
        assert_eq!(summarize_triage_counts(&open, 100), "open");
        let mixed = BTreeMap::from([("open".to_owned(), 100), ("acknowledged".to_owned(), 25)]);
        assert_eq!(summarize_triage_counts(&mixed, 125), "mixed");
        let one = BTreeMap::from([("closed".to_owned(), 1)]);
        assert_eq!(summarize_triage_counts(&one, 1), "closed");
        assert_eq!(summarize_triage_counts(&one, 2), "mixed");
        assert_eq!(summarize_triage_counts(&BTreeMap::new(), 0), "mixed");
        let all_four = BTreeMap::from([
            ("open".to_owned(), 1),
            ("acknowledged".to_owned(), 1),
            ("closed".to_owned(), 1),
            ("false_positive".to_owned(), 1),
        ]);
        assert_eq!(summarize_triage_counts(&all_four, 4), "mixed");
    }

    #[test]
    fn rule_aggregation_normalizes_sources_and_orders_deterministically() {
        let labels = SignatureLabels::empty_shared();
        let mut map = HashMap::new();
        merge_rule_row(&mut map, 2035892, "ET SCAN A", "", 125, 2);
        merge_rule_row(&mut map, 2013926, "ET SCAN B", "", 125, 3);
        merge_rule_row(
            &mut map,
            92024574,
            "ThreatFox NetSupportManager RAT botnet C2 traffic (ip:port - confidence level: 100%)",
            "",
            1,
            1,
        );
        // Raw `et/open` and an empty raw source with an ET prefix merge.
        merge_rule_row(&mut map, 2035892, "ET SCAN A", "et/open", 5, 4);
        let rules = build_rule_items(map, &labels);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].signature_id, 2035892);
        assert_eq!(rules[0].count, 130);
        assert_eq!(rules[0].severity, 2);
        assert_eq!(rules[0].rule_source, "et/open");
        assert_eq!(rules[0].signature_zh, None);
        assert_eq!(rules[1].signature_id, 2013926);
        assert_eq!(rules[1].count, 125);
        assert_eq!(rules[1].rule_source, "et/open");
        assert_eq!(rules[1].signature_zh, None);
        assert_eq!(rules[2].signature_id, 92024574);
        assert_eq!(rules[2].rule_source, "abuse.ch/threatfox");
        assert_eq!(rules[2].severity, 1);
        assert!(rules[2].signature_zh.is_some());
    }

    fn scope_from_json(value: serde_json::Value) -> Result<AlertFilters, ApiError> {
        let scope: AlertGroupStateScope = serde_json::from_value(value).unwrap();
        scope_to_filters(&scope).map(|(filters, _)| filters)
    }

    #[test]
    fn scope_validation_matches_list_filter_semantics() {
        let filters = scope_from_json(serde_json::json!({
            "from": "2026-12-14T00:00:00Z",
            "to": "2026-12-14T02:00:00Z",
            "sensor_id": " sensor-a ",
            "signature_id": [9001, 9002],
            "severity": [1, 2],
            "event_type": ["scan_probe", " "],
            "asset": ["web"],
            "asset_name": "web-01",
            "src_ip": "::ffff:10.0.0.1",
            "dst_ip": "10.0.0.10",
            "dst_port": 443,
            "proto": " TCP ",
            "asset_group": "dmz",
            "host_compromised": true,
            "status": "acknowledged",
            "q": "ignored"
        }))
        .unwrap();
        assert_eq!(filters.sensor_id.as_deref(), Some("sensor-a"));
        assert_eq!(filters.signature_id, vec![9001, 9002]);
        assert_eq!(filters.severity, vec![1, 2]);
        assert_eq!(filters.event_type, vec!["scan_probe".to_owned()]);
        assert_eq!(filters.src_ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(filters.dst_port, Some(443));
        assert_eq!(filters.proto.as_deref(), Some("TCP"));
        assert_eq!(filters.asset_group.as_deref(), Some("dmz"));
        assert!(filters.host_compromised);

        let cases = [
            (serde_json::json!({"from": "nope"}), "from"),
            (
                serde_json::json!({"from": "2026-12-14T00:00:00Z", "to": "2026-12-14T00:00:00Z"}),
                "from",
            ),
            (
                serde_json::json!({"to": "2026-12-14T00:00:00Z", "from": "2026-12-14T01:00:00Z"}),
                "from",
            ),
            (serde_json::json!({"sensor_id": "  "}), "sensor_id"),
            (
                serde_json::json!({"sensor_id": "s".repeat(MAX_SENSOR_ID_BYTES + 1)}),
                "sensor_id",
            ),
            (serde_json::json!({"signature_id": []}), "signature_id"),
            (serde_json::json!({"severity": []}), "severity"),
            (serde_json::json!({"event_type": [" "]}), "event_type"),
            (
                serde_json::json!({"event_type": ["e".repeat(MAX_EVENT_TYPE_BYTES + 1)]}),
                "event_type",
            ),
            (
                serde_json::json!({"event_type": (0..=100).map(|i| format!("e{i}")).collect::<Vec<_>>()}),
                "event_type",
            ),
            (serde_json::json!({"asset": []}), "asset"),
            (
                serde_json::json!({"asset": ["a".repeat(MAX_ASSET_FILTER_BYTES + 1)]}),
                "asset",
            ),
            (serde_json::json!({"asset_name": ""}), "asset_name"),
            (serde_json::json!({"src_ip": "10.0.0.0/24"}), "src_ip"),
            (serde_json::json!({"dst_ip": ""}), "dst_ip"),
            (serde_json::json!({"dst_port": -1}), "dst_port"),
            (serde_json::json!({"dst_port": 65536}), "dst_port"),
            (serde_json::json!({"proto": ""}), "proto"),
            (serde_json::json!({"proto": "a".repeat(65)}), "proto"),
            (serde_json::json!({"asset_group": ""}), "asset_group"),
            (serde_json::json!({"status": "resolved"}), "status"),
            (
                serde_json::json!({"signature_id": (1..=101).collect::<Vec<u32>>()}),
                "signature_id",
            ),
            (
                serde_json::json!({"asset_name": "a".repeat(1025)}),
                "asset_name",
            ),
            (
                serde_json::json!({"asset_group": "g".repeat(257)}),
                "asset_group",
            ),
        ];
        for (value, field) in cases {
            let error = scope_from_json(value).unwrap_err();
            assert_eq!(error.field(), Some(field), "{field}");
        }
    }

    fn key(sensor: &str, src: &str, dst: &str, port: i64, proto: &str) -> AlertGroupKey {
        AlertGroupKey {
            sensor_id: sensor.to_owned(),
            src_ip: src.to_owned(),
            dst_ip: dst.to_owned(),
            dst_port: port,
            proto: proto.to_owned(),
        }
    }

    #[test]
    fn group_keys_are_normalized_deduplicated_and_bounded() {
        let normalized = normalize_group_keys(&[
            key(" sensor-a ", "::ffff:10.0.0.1", "10.0.0.10", 443, " TCP "),
            key("sensor-a", "10.0.0.1", "::ffff:10.0.0.10", 443, "TCP"),
            key("sensor-a", "10.0.0.1", "10.0.0.10", 8443, "TCP"),
            key("sensor-a", "10.0.0.1", "10.0.0.10", 443, "UDP"),
            key("sensor-b", "10.0.0.1", "10.0.0.10", 443, "TCP"),
            key("sensor-a", "::", "::", 0, ""),
        ])
        .unwrap();
        assert_eq!(normalized.len(), 5);
        assert_eq!(normalized[0].sensor_id, "sensor-a");
        assert_eq!(normalized[0].src_ip, "10.0.0.1");
        assert_eq!(normalized[0].dst_ip, "10.0.0.10");
        assert_eq!(normalized[0].dst_port, 443);
        assert_eq!(normalized[0].proto, "TCP");
        assert_eq!(normalized[1].dst_port, 8443);
        assert_eq!(normalized[2].proto, "UDP");
        assert_eq!(normalized[3].sensor_id, "sensor-b");
        assert_eq!(normalized[4].src_ip, "::");
        assert_eq!(normalized[4].dst_ip, "::");
        assert_eq!(normalized[4].dst_port, 0);
        assert_eq!(normalized[4].proto, "");

        assert_eq!(
            normalize_group_keys(&[]).unwrap_err().field(),
            Some("groups")
        );
        assert_eq!(
            normalize_group_keys(&[key("  ", "10.0.0.1", "10.0.0.2", 443, "TCP")])
                .unwrap_err()
                .field(),
            Some("groups")
        );
        assert_eq!(
            normalize_group_keys(&[key("s", "bad", "10.0.0.2", 443, "TCP")])
                .unwrap_err()
                .field(),
            Some("groups")
        );
        for bad in [
            key("s", "10.0.0.1", "10.0.0.2", -1, "TCP"),
            key("s", "10.0.0.1", "10.0.0.2", 65536, "TCP"),
            key("s", "10.0.0.1", "10.0.0.2", 443, "  "),
            key("s", "10.0.0.1", "10.0.0.2", 443, &"p".repeat(65)),
            key(
                &"s".repeat(MAX_SENSOR_ID_BYTES + 1),
                "10.0.0.1",
                "10.0.0.2",
                443,
                "TCP",
            ),
        ] {
            assert_eq!(
                normalize_group_keys(&[bad]).unwrap_err().field(),
                Some("groups")
            );
        }
        let too_many: Vec<AlertGroupKey> = (1..=201)
            .map(|port| key("s", "10.0.0.1", "10.0.0.2", port, "TCP"))
            .collect();
        assert_eq!(
            normalize_group_keys(&too_many).unwrap_err().field(),
            Some("groups")
        );
        // 200 unique groups is the inclusive upper bound.
        let exactly_200: Vec<AlertGroupKey> = (0..200)
            .map(|port| key("s", "10.0.0.1", "10.0.0.2", port, "TCP"))
            .collect();
        assert_eq!(normalize_group_keys(&exactly_200).unwrap().len(), 200);
        // Raw input length is capped before deduplication.
        let too_many_raw =
            vec![key("s", "10.0.0.1", "10.0.0.2", 443, "TCP"); MAX_STATE_GROUP_INPUT + 1];
        assert_eq!(
            normalize_group_keys(&too_many_raw).unwrap_err().field(),
            Some("groups")
        );
        // Duplicates collapse before the 200-group limit is applied.
        let mut deduped = vec![key("s", "10.0.0.1", "10.0.0.2", 443, "TCP"); 250];
        deduped.push(key("s", "10.0.0.1", "10.0.0.2", 8443, "TCP"));
        assert_eq!(normalize_group_keys(&deduped).unwrap().len(), 2);
    }

    #[test]
    fn event_key_requires_all_fields_and_validates_them() {
        let valid = HashMap::from([
            ("sensor_id".to_owned(), " sensor-a ".to_owned()),
            ("src_ip".to_owned(), "::ffff:10.0.0.1".to_owned()),
            ("dst_ip".to_owned(), "10.0.0.10".to_owned()),
            ("dst_port".to_owned(), "443".to_owned()),
            ("proto".to_owned(), "TCP".to_owned()),
        ]);
        let key = parse_event_key(&valid).unwrap();
        assert_eq!(key.sensor_id, "sensor-a");
        assert_eq!(key.src_ip, "10.0.0.1");
        assert_eq!(key.dst_ip, "10.0.0.10");
        assert_eq!(key.dst_port, 443);
        assert_eq!(key.proto, "TCP");

        let mut empty_proto = valid.clone();
        empty_proto.insert("proto".to_owned(), String::new());
        assert_eq!(parse_event_key(&empty_proto).unwrap().proto, "");

        for missing in ["sensor_id", "src_ip", "dst_ip", "dst_port", "proto"] {
            let mut params = valid.clone();
            params.remove(missing);
            let error = parse_event_key(&params).unwrap_err();
            assert_eq!(error.field(), Some(missing), "missing {missing}");
        }
        let long_sensor = "s".repeat(MAX_SENSOR_ID_BYTES + 1);
        let long_proto = "p".repeat(MAX_PROTO_BYTES + 1);
        for (field, value) in [
            ("sensor_id", "  "),
            ("sensor_id", long_sensor.as_str()),
            ("src_ip", "not-an-ip"),
            ("dst_ip", ""),
            ("dst_port", "65536"),
            ("proto", "  "),
            ("proto", long_proto.as_str()),
        ] {
            let mut params = valid.clone();
            params.insert(field.to_owned(), value.to_owned());
            let error = parse_event_key(&params).unwrap_err();
            assert_eq!(error.field(), Some(field), "{field}");
        }
    }

    #[test]
    fn key_predicates_bind_every_placeholder_in_order() {
        let keys = vec![
            AlertGroupIdentity {
                sensor_id: "sensor-a".to_owned(),
                src_ip: "10.0.0.1".to_owned(),
                dst_ip: "10.0.0.2".to_owned(),
                dst_port: 443,
                proto: "TCP".to_owned(),
            },
            AlertGroupIdentity {
                sensor_id: "sensor-b".to_owned(),
                src_ip: "10.0.0.3".to_owned(),
                dst_ip: "10.0.0.4".to_owned(),
                dst_port: 53,
                proto: "UDP".to_owned(),
            },
        ];
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        push_group_key_predicates(&keys, &mut conditions, &mut binds);
        assert_eq!(conditions.len(), 3);
        let placeholders = conditions.join(" ").matches('?').count();
        assert_eq!(placeholders, binds.len());
        assert_eq!(binds.len(), 2 + 2 + keys.len() * 5);
    }

    #[test]
    fn page_and_event_query_builders_keep_placeholders_aligned() {
        let conditions = vec!["proto = ?".to_owned()];
        let binds = vec![Bind::Text("TCP".to_owned())];
        let cursor = AlertGroupCursor {
            v: GROUP_CURSOR_VERSION,
            ts: 1_700_000_600_123_456,
            sensor_id: "sensor-a".to_owned(),
            src_ip: "::ffff:10.0.0.1".to_owned(),
            dst_ip: "::ffff:10.0.0.10".to_owned(),
            dst_port: 443,
            proto: "TCP".to_owned(),
        };
        let (sql, query_binds) = build_group_page_query(&conditions, &binds, Some(&cursor), 51);
        assert!(sql.contains("GROUP BY sensor_id, src_ip, dst_ip, dest_port, proto"));
        assert!(sql.contains("intDiv(toUnixTimestamp(ts), 60)"));
        assert_eq!(sql.matches('?').count(), query_binds.len());
        assert_eq!(query_binds.len(), 1 + 6 + 1);

        let (sql, query_binds) = build_event_page_query(&conditions, &binds, None, 21);
        assert!(sql.contains("GROUP BY bucket"));
        assert_eq!(sql.matches('?').count(), query_binds.len());
        assert_eq!(query_binds.len(), 1 + 1);

        let (sql, query_binds) = build_event_rules_query(&conditions, &binds, &[100, 200, 300]);
        assert_eq!(sql.matches('?').count(), query_binds.len());
        assert_eq!(query_binds.len(), 1 + 3);

        let page_key = AlertGroupIdentity {
            sensor_id: "sensor-a".to_owned(),
            src_ip: "10.0.0.1".to_owned(),
            dst_ip: "10.0.0.2".to_owned(),
            dst_port: 443,
            proto: "TCP".to_owned(),
        };
        let state_ids = vec!["100".to_owned(), "200".to_owned()];
        let (sql, query_binds) =
            build_group_triage_lookup_query(&conditions, &binds, &[page_key], &state_ids);
        assert!(sql.contains("toString(alert_id) IN (?, ?)"));
        assert_eq!(sql.matches('?').count(), query_binds.len());
        assert_eq!(query_binds.len(), 1 + 1 + 1 + 5 + 2);
    }

    #[test]
    fn empty_proto_group_keys_match_empty_proto_rows() {
        let keys = vec![AlertGroupIdentity {
            sensor_id: "sensor-a".to_owned(),
            src_ip: "::".to_owned(),
            dst_ip: "::".to_owned(),
            dst_port: 0,
            proto: String::new(),
        }];
        let mut conditions = Vec::new();
        let mut binds = Vec::new();
        push_group_key_predicates(&keys, &mut conditions, &mut binds);
        let sql = conditions.join(" AND ");
        assert!(sql.contains("alerts.src_ip = toIPv6(?)"));
        assert!(sql.contains("dest_port = ? AND proto = ?"));
        assert!(
            binds
                .iter()
                .any(|bind| matches!(bind, Bind::Text(text) if text.is_empty())),
            "empty proto must bind as an empty string"
        );

        let cursor = AlertGroupCursor {
            v: GROUP_CURSOR_VERSION,
            ts: 1_700_000_600_123_456,
            sensor_id: "sensor-a".to_owned(),
            src_ip: "::".to_owned(),
            dst_ip: "::".to_owned(),
            dst_port: 0,
            proto: String::new(),
        };
        let (sql, query_binds) = build_group_page_query(&conditions, &binds, Some(&cursor), 2);
        assert!(sql.contains("proto DESC"));
        assert_eq!(sql.matches('?').count(), query_binds.len());
        let empty_proto_binds = query_binds
            .iter()
            .filter(|bind| matches!(bind, Bind::Text(text) if text.is_empty()))
            .count();
        assert!(
            empty_proto_binds >= 2,
            "cursor and key predicates must both bind empty proto"
        );
    }

    #[test]
    fn triage_path_switches_to_member_fallback_only_when_truncated() {
        assert_eq!(group_triage_path(false), GroupTriagePath::NonOpen);
        assert_eq!(group_triage_path(true), GroupTriagePath::MemberFallback);
    }
}
