//! Alert list, detail, correlation groups, timeline and triage state.

use std::collections::HashMap;

use axum::Extension;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::server::AppState;

use super::{
    ApiError, Bind, bind_all, display_ip, encode_cursor, parse_cursor, parse_limit, parse_list,
    parse_text, parse_time, parse_u8_list, parse_u32_list, rfc3339, serialize_u64_as_string, timed,
};

/// How far back `GET /alerts/{alert_id}` looks when the caller supplies
/// neither `sensor_id` nor `from`.
///
/// `alerts` is ordered by `(sensor_id, ts)` and `alert_id` has no index, so a
/// lookup by id alone has to scan. Bounding the window to the last week keeps
/// the scan to a handful of partitions; an older alert is reached by passing
/// an explicit `from`/`to`, and a lookup with `sensor_id` uses the sorting-key
/// prefix instead.
const DETAIL_WINDOW_DAYS: i64 = 7;
/// Default correlation window for `/related` and `/timeline` (PLAN.md §6.7).
const DEFAULT_WINDOW_SECONDS: u32 = 3600;
/// Rows per correlation group (PLAN.md §6.7).
const RELATED_GROUP_LIMIT: u32 = 50;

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
}

/// One row of the merged timeline.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TimelineEntry {
    /// Event time, UTC, microsecond precision.
    pub ts: String,
    /// `alert`, `flow`, `dns`, `tls` or `http`.
    pub kind: String,
    /// Suricata flow id the event belongs to.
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
    /// Flow id whose events were merged.
    pub flow_id: u64,
    /// Window around the alert time, in seconds.
    pub window_seconds: u32,
    /// Events, oldest first.
    pub items: Vec<TimelineEntry>,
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

// --- rows -----------------------------------------------------------------

/// One row of `alerts`, limited to the columns the API returns.
#[derive(Debug, clickhouse::Row, Deserialize)]
pub(crate) struct AlertRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub(crate) ts: DateTime<Utc>,
    pub(crate) sensor_id: String,
    pub(crate) alert_id: u64,
    pub(crate) flow_id: u64,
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
    src_asset: String,
    dst_asset: String,
    asset_group: String,
    criticality: String,
    pcap_ref: String,
}

impl AlertRow {
    pub(crate) fn into_item(self) -> AlertItem {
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
            src_asset: self.src_asset,
            dst_asset: self.dst_asset,
            asset_group: self.asset_group,
            criticality: self.criticality,
            pcap_ref: self.pcap_ref,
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
     src_country, src_asn, dst_country, dst_asn, mitre_tactic_id, mitre_tactic_name, \
     mitre_technique_id, mitre_technique_name, tags, cve, src_asset, dst_asset, \
     asset_group, criticality, pcap_ref";

// --- filters --------------------------------------------------------------

/// Filters accepted by `GET /api/v1/alerts`.
#[derive(Debug, Default, Clone)]
pub(crate) struct AlertFilters {
    pub(crate) from: Option<DateTime<Utc>>,
    pub(crate) to: Option<DateTime<Utc>>,
    pub(crate) sensor_id: Option<String>,
    pub(crate) signature_id: Vec<u32>,
    pub(crate) severity: Vec<u8>,
    pub(crate) event_type: Vec<String>,
    pub(crate) asset: Option<String>,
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
        Ok(Self {
            from,
            to,
            sensor_id: parse_text(params, "sensor_id")?,
            signature_id: parse_u32_list(params, "signature_id")?,
            severity: parse_u8_list(params, "severity")?,
            event_type: parse_list(params, "event_type")?,
            asset: parse_text(params, "asset")?,
        })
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
        if let Some(asset) = &self.asset {
            conditions.push("(src_asset = ? OR dst_asset = ?)".to_owned());
            binds.push(Bind::Text(asset.clone()));
            binds.push(Bind::Text(asset.clone()));
        }
    }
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
        ("sensor_id" = Option<String>, Query, description = "Sensor that recorded the alert"),
        ("signature_id" = Option<String>, Query, description = "One integer or a comma separated list"),
        ("severity" = Option<String>, Query, description = "One severity or a comma separated list (1 = high)"),
        ("event_type" = Option<String>, Query, description = "One event type or a comma separated list"),
        ("asset" = Option<String>, Query, description = "Matches src_asset or dst_asset"),
        ("q" = Option<String>, Query, description = "Accepted and ignored; full-text search is not implemented")
    ),
    responses(
        (status = 200, description = "Alerts, newest first", body = AlertListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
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
        .map(|raw| parse_cursor("cursor", raw))
        .transpose()?;
    let filters = AlertFilters::from_params(&params)?;

    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    filters.push(&mut conditions, &mut binds);
    if let Some(cursor) = cursor {
        conditions.push("(toUnixTimestamp64Micro(ts), alert_id) < (?, ?)".to_owned());
        binds.push(Bind::Micros(cursor.micros));
        binds.push(Bind::U64(cursor.key));
    }

    let where_sql = if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    };
    let sql = format!(
        "SELECT {ALERT_COLUMNS} FROM alerts{where_sql} ORDER BY ts DESC, alert_id DESC LIMIT ?"
    );
    binds.push(Bind::U64(u64::from(limit)));
    let query = bind_all(state.store.client().query(&sql), binds);

    let rows = timed(&state, "failed to query alerts", async move {
        query.fetch_all::<AlertRow>().await
    })
    .await?;

    let next_cursor = if rows.len() as u32 == limit {
        rows.last()
            .map(|row| encode_cursor(row.ts.timestamp_micros(), row.alert_id))
    } else {
        None
    };

    Ok(Json(AlertListResponse {
        items: rows.into_iter().map(AlertRow::into_item).collect(),
        next_cursor,
    }))
}

/// One alert by id.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}",
    tag = "alerts",
    params(
        ("alert_id" = u64, Path, description = "Suricata alert id (decimal)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow to one sensor; uses the sorting-key prefix"),
        ("from" = Option<String>, Query, description = "Lower bound on `ts`, RFC 3339 (default: 7 days ago)"),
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
    Path(alert_id): Path<u64>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertItem>, ApiError> {
    let sensor_id = parse_text(&params, "sensor_id")?;
    let from = parse_time(&params, "from")?;
    let to = parse_time(&params, "to")?;
    let row = fetch_alert(&state, alert_id, sensor_id.as_deref(), from, to)
        .await?
        .ok_or_else(|| {
            ApiError::not_found(format!(
                "alert {alert_id} was not found in the requested window"
            ))
        })?;
    Ok(Json(row.into_item()))
}

/// Alerts correlated with one alert, grouped by flow, five-tuple, source and
/// destination (PLAN.md §6.7: grouping only, no attack-chain inference).
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/related",
    tag = "alerts",
    params(
        ("alert_id" = u64, Path, description = "Suricata alert id (decimal)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow the base lookup to one sensor"),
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
    Path(alert_id): Path<u64>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertRelatedResponse>, ApiError> {
    let sensor_id = parse_text(&params, "sensor_id")?;
    let window = parse_window(&params)?;
    let base = fetch_alert(&state, alert_id, sensor_id.as_deref(), None, None)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("alert {alert_id} was not found")))?;

    let span = ChronoDuration::seconds(i64::from(window));
    let from = base.ts - span;
    let to = base.ts + span;

    // Every group is restricted to the base alert's sensor and time window,
    // so ClickHouse reads a range of the sorting key instead of the whole
    // table; the address equality checks are answered by the bloom-filter
    // indexes on src_ip/dest_ip.
    let groups = vec![
        ("flow_id = ?".to_owned(), vec![Bind::U64(base.flow_id)]),
        (
            "proto = ? AND alerts.src_ip = toIPv6(?) AND src_port = ? \
             AND alerts.dest_ip = toIPv6(?) AND dest_port = ?"
                .to_owned(),
            vec![
                Bind::Text(base.proto.clone()),
                Bind::Text(base.raw_src()),
                Bind::U16(base.src_port),
                Bind::Text(base.raw_dest()),
                Bind::U16(base.dest_port),
            ],
        ),
        (
            "alerts.src_ip = toIPv6(?)".to_owned(),
            vec![Bind::Text(base.raw_src())],
        ),
        (
            "alerts.dest_ip = toIPv6(?)".to_owned(),
            vec![Bind::Text(base.raw_dest())],
        ),
    ];

    let mut collected: Vec<Vec<AlertItem>> = Vec::with_capacity(groups.len());
    for (predicate, predicate_binds) in groups {
        let conditions = [
            "sensor_id = ?".to_owned(),
            "ts BETWEEN fromUnixTimestamp64Micro(?, 'UTC') AND \
             fromUnixTimestamp64Micro(?, 'UTC')"
                .to_owned(),
            predicate,
            "alert_id != ?".to_owned(),
        ];
        let mut binds = vec![
            Bind::Text(base.sensor_id.clone()),
            Bind::Micros(from.timestamp_micros()),
            Bind::Micros(to.timestamp_micros()),
        ];
        binds.extend(predicate_binds);
        binds.push(Bind::U64(base.alert_id));
        binds.push(Bind::U64(u64::from(RELATED_GROUP_LIMIT)));

        let sql = format!(
            "SELECT {ALERT_COLUMNS} FROM alerts WHERE {} ORDER BY ts DESC LIMIT ?",
            conditions.join(" AND ")
        );
        let query = bind_all(state.store.client().query(&sql), binds);
        let rows = timed(&state, "failed to query related alerts", async move {
            query.fetch_all::<AlertRow>().await
        })
        .await?;
        collected.push(
            rows.into_iter()
                .filter(|row| row.alert_id != base.alert_id)
                .take(RELATED_GROUP_LIMIT as usize)
                .map(AlertRow::into_item)
                .collect(),
        );
    }

    let mut groups = collected.into_iter();
    Ok(Json(AlertRelatedResponse {
        base: base.into_item(),
        window_seconds: window,
        same_flow: groups.next().unwrap_or_default(),
        same_five_tuple: groups.next().unwrap_or_default(),
        same_src: groups.next().unwrap_or_default(),
        same_dst: groups.next().unwrap_or_default(),
    }))
}

/// Merge alert, flow, DNS, TLS and HTTP events of one flow into one timeline.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/timeline",
    tag = "alerts",
    params(
        ("alert_id" = u64, Path, description = "Suricata alert id (decimal)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow the base lookup to one sensor"),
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
    Path(alert_id): Path<u64>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertTimelineResponse>, ApiError> {
    let sensor_id = parse_text(&params, "sensor_id")?;
    let window = parse_window(&params)?;
    let base = fetch_alert(&state, alert_id, sensor_id.as_deref(), None, None)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("alert {alert_id} was not found")))?;

    let span = ChronoDuration::seconds(i64::from(window));
    let from = base.ts - span;
    let to = base.ts + span;
    let sensor = base.sensor_id.clone();
    let flow_id = base.flow_id;

    let mut entries = query_timeline_rows(&state, &sensor, flow_id, from, to).await?;
    entries.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.kind.cmp(&b.kind)));

    Ok(Json(AlertTimelineResponse {
        alert_id: base.alert_id,
        sensor_id: base.sensor_id,
        flow_id,
        window_seconds: window,
        items: entries,
    }))
}

/// Current triage state of one alert.
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/state",
    tag = "alerts",
    params(("alert_id" = u64, Path, description = "Suricata alert id (decimal)")),
    responses(
        (status = 200, description = "Triage state; `open` when never changed", body = AlertStateResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_alert_state(
    State(state): State<AppState>,
    Path(alert_id): Path<u64>,
) -> Result<Json<AlertStateResponse>, ApiError> {
    let alert_id_text = alert_id.to_string();
    let row = sqlx::query(
        "SELECT status, assignee_id, note, updated_at FROM alert_state WHERE alert_id = ?",
    )
    .bind(&alert_id_text)
    .fetch_optional(state.auth.pool())
    .await
    .map_err(|err| ApiError::internal("failed to read alert_state", &err))?;

    let Some(row) = row else {
        return Ok(Json(AlertStateResponse {
            alert_id: alert_id_text,
            status: "open".to_owned(),
            assignee_id: None,
            note: None,
            updated_at: None,
            found: false,
        }));
    };
    let Ok(status) = row.try_get::<String, _>("status") else {
        return Err(ApiError::internal(
            "failed to read alert_state.status",
            &"column missing",
        ));
    };
    Ok(Json(AlertStateResponse {
        alert_id: alert_id_text,
        status,
        assignee_id: row.try_get("assignee_id").ok().flatten(),
        note: row.try_get("note").ok().flatten(),
        updated_at: row.try_get("updated_at").ok().flatten(),
        found: true,
    }))
}

/// Acknowledge, close, mark as false positive or reopen one alert.
///
/// Writes SQLite `alert_state`; the ClickHouse alert row is never modified.
/// `analyst` and `admin` may call this, `viewer` gets 403 from the RBAC
/// middleware. POST is accepted as an alias for PATCH (PLAN.md §7.4 lists
/// POST).
#[utoipa::path(
    patch,
    path = "/api/v1/alerts/{alert_id}/state",
    tag = "alerts",
    params(("alert_id" = u64, Path, description = "Suricata alert id (decimal)")),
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
    Path(alert_id): Path<u64>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    Json(body): Json<AlertStateRequest>,
) -> Result<(StatusCode, Json<AlertStateResponse>), ApiError> {
    const STATUSES: [&str; 4] = ["open", "acknowledged", "closed", "false_positive"];
    if !STATUSES.contains(&body.status.as_str()) {
        return Err(ApiError::invalid_argument(
            "status",
            "status must be one of open, acknowledged, closed or false_positive",
        ));
    }
    if let Some(note) = &body.note
        && note.len() > 4096
    {
        return Err(ApiError::invalid_argument(
            "note",
            "note must be at most 4096 bytes",
        ));
    }

    let alert_id_text = alert_id.to_string();
    let assignee =
        (body.status != "open" && !principal.user_id.is_empty()).then(|| principal.user_id.clone());

    sqlx::query(
        "INSERT INTO alert_state (id, alert_id, status, assignee_id, note, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), \
                 strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) \
         ON CONFLICT (alert_id) DO UPDATE SET status = excluded.status, \
             assignee_id = excluded.assignee_id, note = excluded.note, \
             updated_at = excluded.updated_at",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&alert_id_text)
    .bind(&body.status)
    .bind(assignee)
    .bind(body.note.as_deref())
    .execute(state.auth.pool())
    .await
    .map_err(|err| ApiError::internal("failed to write alert_state", &err))?;

    super::audit(
        &state,
        &principal,
        &ip,
        "alert.state",
        "alert",
        Some(&alert_id_text),
    )
    .await;

    let Json(state_body) = get_alert_state(State(state), Path(alert_id)).await?;
    Ok((StatusCode::OK, Json(state_body)))
}

// --- query helpers --------------------------------------------------------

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
    // window. Callers that mean "any age" pass an explicit `from`.
    let from = from.unwrap_or_else(|| Utc::now() - ChronoDuration::days(DETAIL_WINDOW_DAYS));
    conditions.push("ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned());
    binds.push(Bind::Micros(from.timestamp_micros()));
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
    signature: String,
    severity: u8,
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
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TimelineDnsRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    query: String,
    query_type: String,
    rcode: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TimelineTlsRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    sni: String,
    tls_version: String,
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
}

/// Read the five event tables for one `(sensor, flow, window)`.
async fn query_timeline_rows(
    state: &AppState,
    sensor_id: &str,
    flow_id: u64,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<TimelineEntry>, ApiError> {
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
            ],
        )
    };

    let mut entries = Vec::new();

    let alerts = bind(format!(
        "SELECT ts, alert_id, flow_id, signature, severity, pcap_ref FROM alerts \
         WHERE {WINDOW} ORDER BY ts ASC"
    ));
    for row in timed(state, "failed to query the alert timeline", async move {
        alerts.fetch_all::<TimelineAlertRow>().await
    })
    .await?
    {
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "alert".to_owned(),
            flow_id: row.flow_id,
            summary: format!("alert: {}", row.signature),
            alert_id: Some(row.alert_id),
            severity: Some(row.severity),
            pcap_ref: (!row.pcap_ref.is_empty()).then_some(row.pcap_ref),
        });
    }

    let flows = bind(format!(
        "SELECT ts, flow_id, flow_state, bytes_toserver, bytes_toclient FROM flows \
         WHERE {WINDOW} ORDER BY ts ASC"
    ));
    for row in timed(state, "failed to query the flow timeline", async move {
        flows.fetch_all::<TimelineFlowRow>().await
    })
    .await?
    {
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "flow".to_owned(),
            flow_id: row.flow_id,
            summary: format!(
                "flow {} ({} bytes to server, {} to client)",
                row.flow_state, row.bytes_toserver, row.bytes_toclient
            ),
            alert_id: None,
            severity: None,
            pcap_ref: None,
        });
    }

    let dns = bind(format!(
        "SELECT ts, flow_id, query, query_type, rcode FROM dns \
         WHERE {WINDOW} ORDER BY ts ASC"
    ));
    for row in timed(state, "failed to query the dns timeline", async move {
        dns.fetch_all::<TimelineDnsRow>().await
    })
    .await?
    {
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "dns".to_owned(),
            flow_id: row.flow_id,
            summary: format!("dns {} {} -> {}", row.query, row.query_type, row.rcode),
            alert_id: None,
            severity: None,
            pcap_ref: None,
        });
    }

    let tls = bind(format!(
        "SELECT ts, flow_id, sni, tls_version FROM tls \
         WHERE {WINDOW} ORDER BY ts ASC"
    ));
    for row in timed(state, "failed to query the tls timeline", async move {
        tls.fetch_all::<TimelineTlsRow>().await
    })
    .await?
    {
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "tls".to_owned(),
            flow_id: row.flow_id,
            summary: format!("tls {} {}", row.sni, row.tls_version),
            alert_id: None,
            severity: None,
            pcap_ref: None,
        });
    }

    let http = bind(format!(
        "SELECT ts, flow_id, method, hostname, uri, status FROM http \
         WHERE {WINDOW} ORDER BY ts ASC"
    ));
    for row in timed(state, "failed to query the http timeline", async move {
        http.fetch_all::<TimelineHttpRow>().await
    })
    .await?
    {
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "http".to_owned(),
            flow_id: row.flow_id,
            summary: format!(
                "http {} {}{} -> {}",
                row.method, row.hostname, row.uri, row.status
            ),
            alert_id: None,
            severity: None,
            pcap_ref: None,
        });
    }

    Ok(entries)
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
                "(src_asset = ? OR dst_asset = ?)".to_owned(),
            ]
        );
        // from, severity x2, asset x2
        assert_eq!(binds.len(), 5);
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
    fn the_window_defaults_to_one_hour_and_is_capped() {
        assert_eq!(parse_window(&params(&[])).unwrap(), 3600);
        assert_eq!(
            parse_window(&params(&[("window_seconds", "60")])).unwrap(),
            60
        );
        assert!(parse_window(&params(&[("window_seconds", "0")])).is_err());
        assert!(parse_window(&params(&[("window_seconds", "86401")])).is_err());
    }
}
