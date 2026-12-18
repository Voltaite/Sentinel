//! Alert list, detail, correlation groups, timeline and triage state.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use axum::Extension;
use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::enrich::asset::{Asset, AssetService, canonical_ip, ipv6_range};
use crate::labels::SignatureLabels;
use crate::server::AppState;

use super::{
    ApiError, Bind, bind_all, display_ip, parse_limit, parse_list, parse_text, parse_time,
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
const MAX_FILTER_VALUES: usize = 100;
/// Maximum length (UTF-8 bytes) of the single `asset_group` filter value.
pub(crate) const MAX_ASSET_GROUP_BYTES: usize = 256;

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
    /// 规则签名的中文标签；未命中映射表或签名为空时为 `null`，前端回退英文原值。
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
    /// Persistent triage state: `open`, `acknowledged`, `closed` or
    /// `false_positive`. Only present on alert list items; alerts without a
    /// stored state are `open`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub triage_status: Option<String>,
    /// Number of alerts with the same sensor, signature, source address and
    /// destination address within the list request's `from`/`to` window
    /// (all retained data when the window is omitted), including the alert
    /// itself. Only present on alert list items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_count: Option<u64>,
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
    /// Whether any event table reached the row limit and was cut short.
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
            triage_status: None,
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
    /// Normalized (canonical) source address.
    pub(crate) src_ip: Option<String>,
    /// Normalized (canonical) destination address.
    pub(crate) dst_ip: Option<String>,
    /// Destination port, 1-65535.
    pub(crate) dst_port: Option<u16>,
    /// Target asset group; resolved against the current asset table before
    /// [`AlertFilters::push`] is called by the handlers.
    pub(crate) asset_group: Option<String>,
    /// SQL fragment and binds for `asset_group`, resolved from SQLite assets.
    asset_group_condition: Option<(String, Vec<Bind>)>,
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
        let asset = parse_list(params, "asset")?;
        check_filter_len("asset", asset.len())?;
        let src_ip = parse_ip_filter(params, "src_ip")?;
        let dst_ip = parse_ip_filter(params, "dst_ip")?;
        let dst_port = parse_port_filter(params, "dst_port")?;
        let asset_group = parse_text(params, "asset_group")?;
        if let Some(group) = &asset_group
            && group.len() > MAX_ASSET_GROUP_BYTES
        {
            return Err(ApiError::invalid_argument(
                "asset_group",
                format!("asset_group must be at most {MAX_ASSET_GROUP_BYTES} bytes"),
            ));
        }
        Ok(Self {
            from,
            to,
            sensor_id: parse_text(params, "sensor_id")?,
            signature_id,
            severity,
            event_type,
            asset,
            src_ip,
            dst_ip,
            dst_port,
            asset_group,
            asset_group_condition: None,
        })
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
        if let Some(src_ip) = &self.src_ip {
            conditions.push("alerts.src_ip = toIPv6(?)".to_owned());
            binds.push(Bind::Text(src_ip.clone()));
        }
        if let Some(dst_ip) = &self.dst_ip {
            conditions.push("alerts.dest_ip = toIPv6(?)".to_owned());
            binds.push(Bind::Text(dst_ip.clone()));
        }
        if let Some(dst_port) = self.dst_port {
            conditions.push("alerts.dest_port = ?".to_owned());
            binds.push(Bind::U16(dst_port));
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

fn check_filter_len(field: &str, len: usize) -> Result<(), ApiError> {
    if len > MAX_FILTER_VALUES {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} accepts at most {MAX_FILTER_VALUES} comma separated values"),
        ));
    }
    Ok(())
}

/// Optional IP address filter. The value is parsed and canonicalized the
/// same way asset enrichment canonicalizes addresses: IPv4-mapped IPv6
/// becomes dotted IPv4 and IPv6 is rewritten to its canonical compressed form.
fn parse_ip_filter(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Option<String>, ApiError> {
    let Some(raw) = params.get(field) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    let address = trimmed.parse::<IpAddr>().map_err(|_| {
        ApiError::invalid_argument(field, format!("{field} must be an IPv4 or IPv6 address"))
    })?;
    Ok(Some(canonical_ip(address).to_string()))
}

/// Optional destination port filter, 1-65535.
fn parse_port_filter(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Option<u16>, ApiError> {
    let Some(raw) = params.get(field) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    trimmed.parse::<u16>().map(Some).map_err(|_| {
        ApiError::invalid_argument(
            field,
            format!("{field} must be an integer between 0 and 65535"),
        )
    })
}

fn validate_range(from: Option<DateTime<Utc>>, to: Option<DateTime<Utc>>) -> Result<(), ApiError> {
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
        ("asset" = Option<String>, Query, description = "One asset name or a comma separated list (max 100); matches src_asset or dst_asset"),
        ("src_ip" = Option<String>, Query, description = "Exact source IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_ip" = Option<String>, Query, description = "Exact destination IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_port" = Option<u16>, Query, description = "Exact destination port, 0-65535 (0 is the unset/missing port value)", minimum = 0, maximum = 65535),
        ("asset_group" = Option<String>, Query, description = "Target asset group (non-empty, at most 256 bytes); matches alerts whose destination asset belongs to the group (current assets networks/names, with stored dst_asset group fallback)"),
        ("q" = Option<String>, Query, description = "Not implemented: accepted and ignored for client compatibility; full-text search is not available")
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
        .map(|raw| parse_alert_cursor(raw))
        .transpose()?;
    let mut filters = AlertFilters::from_params(&params)?;
    if filters.asset_group.is_some() {
        let assets = load_assets(&state).await?;
        filters.resolve_asset_group(&assets);
    }

    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    filters.push(&mut conditions, &mut binds);
    if let Some(cursor) = cursor {
        conditions.push("(toUnixTimestamp64Micro(ts), alert_id, sensor_id) < (?, ?, ?)".to_owned());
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
        rows.last()
            .map(|row| encode_alert_cursor(row.ts.timestamp_micros(), row.alert_id, &row.sensor_id))
    } else {
        None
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

    let mut items: Vec<AlertItem> = rows
        .into_iter()
        .map(|row| {
            let alert_id = row.alert_id;
            let mut item = row.into_item(&state.labels);
            item.triage_status = Some(
                states
                    .get(&alert_id)
                    .cloned()
                    .unwrap_or_else(|| "open".to_owned()),
            );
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

    Ok(Json(AlertListResponse { items, next_cursor }))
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
    let row = fetch_alert(&state, alert_id, sensor_id.as_deref(), from, to)
        .await?
        .ok_or_else(|| {
            ApiError::not_found(format!(
                "alert {alert_id} was not found in the requested window"
            ))
        })?;
    Ok(Json(row.into_item(&state.labels)))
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

        let span = ChronoDuration::seconds(i64::from(window));
        let from = base.ts - span;
        let to = base.ts + span;
        let base_micros = base.ts.timestamp_micros();

        // Every group is restricted to the base alert's sensor and time window,
        // so ClickHouse reads a range of the sorting key instead of the whole
        // table; the address equality checks are answered by the bloom-filter
        // indexes on src_ip/dest_ip. All four run concurrently under one
        // request budget.
        let (flow, five_tuple, src, dst) = tokio::join!(
            related_group(
                &state,
                &base.sensor_id,
                from,
                to,
                base_micros,
                base.alert_id,
                "flow_id = ?",
                vec![Bind::U64(base.flow_id)],
            ),
            related_group(
                &state,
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
            ),
            related_group(
                &state,
                &base.sensor_id,
                from,
                to,
                base_micros,
                base.alert_id,
                "alerts.src_ip = toIPv6(?)",
                vec![Bind::Text(base.raw_src())],
            ),
            related_group(
                &state,
                &base.sensor_id,
                from,
                to,
                base_micros,
                base.alert_id,
                "alerts.dest_ip = toIPv6(?)",
                vec![Bind::Text(base.raw_dest())],
            ),
        );
        let (same_flow, t1) = flow?;
        let (same_five_tuple, t2) = five_tuple?;
        let (same_src, t3) = src?;
        let (same_dst, t4) = dst?;

        Ok::<_, ApiError>(AlertRelatedResponse {
            base: base.into_item(&state.labels),
            window_seconds: window,
            same_flow,
            same_five_tuple,
            same_src,
            same_dst,
            truncated: t1 || t2 || t3 || t4,
        })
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

        let span = ChronoDuration::seconds(i64::from(window));
        let from = base.ts - span;
        let to = base.ts + span;
        let sensor = base.sensor_id.clone();
        let flow_id = base.flow_id;

        let (mut entries, truncated) =
            query_timeline_rows(&state, &sensor, flow_id, from, to).await?;
        entries.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.kind.cmp(&b.kind)));

        Ok::<_, ApiError>(AlertTimelineResponse {
            alert_id: base.alert_id,
            sensor_id: base.sensor_id,
            flow_id,
            window_seconds: window,
            items: entries,
            truncated,
        })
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

async fn read_alert_state(state: &AppState, alert_id: u64) -> Result<AlertStateResponse, ApiError> {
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
    let Ok(status) = row.try_get::<String, _>("status") else {
        return Err(ApiError::internal(
            "failed to read alert_state.status",
            &"column missing",
        ));
    };
    Ok(AlertStateResponse {
        alert_id: alert_id_text,
        status,
        assignee_id: row.try_get("assignee_id").ok().flatten(),
        note: row.try_get("note").ok().flatten(),
        updated_at: row.try_get("updated_at").ok().flatten(),
        found: true,
    })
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

    let state_body = read_alert_state(&state, alert_id).await?;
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

/// Batch-read persistent triage states for one alert-list page.
///
/// A page holds at most 500 rows, well under SQLite's bound-variable limit,
/// so the whole page is read with one `IN (...)` query. Alerts without an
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
    let placeholders = vec!["?"; ids.len()].join(", ");
    let sql =
        format!("SELECT alert_id, status FROM alert_state WHERE alert_id IN ({placeholders})");
    // The only dynamic part is the `?` placeholder list; ids are bound values.
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for id in &ids {
        query = query.bind(id);
    }
    let rows = query
        .fetch_all(pool)
        .await
        .map_err(|err| ApiError::internal("failed to read alert_state", &err))?;
    let mut states: HashMap<u64, String> = unique_ids
        .into_iter()
        .map(|id| (id, "open".to_owned()))
        .collect();
    for row in rows {
        let alert_id: String = row
            .try_get("alert_id")
            .map_err(|err| ApiError::internal("failed to read alert_state.alert_id", &err))?;
        let status: String = row
            .try_get("status")
            .map_err(|err| ApiError::internal("failed to read alert_state.status", &err))?;
        if let Ok(id) = alert_id.parse::<u64>() {
            states.insert(id, status);
        }
    }
    Ok(states)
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
        "SELECT ts, alert_id, flow_id, signature_id, signature, severity, pcap_ref FROM alerts \
         WHERE {WINDOW} ORDER BY ts ASC LIMIT ?"
    ));
    let flows = bind(format!(
        "SELECT ts, flow_id, flow_state, bytes_toserver, bytes_toclient FROM flows \
         WHERE {WINDOW} ORDER BY ts ASC LIMIT ?"
    ));
    let dns = bind(format!(
        "SELECT ts, flow_id, query, query_type, rcode FROM dns \
         WHERE {WINDOW} ORDER BY ts ASC LIMIT ?"
    ));
    let tls = bind(format!(
        "SELECT ts, flow_id, sni, tls_version FROM tls \
         WHERE {WINDOW} ORDER BY ts ASC LIMIT ?"
    ));
    let http = bind(format!(
        "SELECT ts, flow_id, method, hostname, uri, status FROM http \
         WHERE {WINDOW} ORDER BY ts ASC LIMIT ?"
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
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "alert".to_owned(),
            flow_id: row.flow_id,
            summary: timeline_alert_summary(&state.labels, row.signature_id, &row.signature),
            alert_id: Some(row.alert_id),
            severity: Some(row.severity),
            pcap_ref: (!row.pcap_ref.is_empty()).then_some(row.pcap_ref),
        });
    }

    truncated |= flows.len() as u32 == TIMELINE_TABLE_LIMIT;
    for row in flows {
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "flow".to_owned(),
            flow_id: row.flow_id,
            summary: timeline_flow_summary(&row.flow_state, row.bytes_toserver, row.bytes_toclient),
            alert_id: None,
            severity: None,
            pcap_ref: None,
        });
    }

    truncated |= dns.len() as u32 == TIMELINE_TABLE_LIMIT;
    for row in dns {
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "dns".to_owned(),
            flow_id: row.flow_id,
            summary: timeline_dns_summary(&row.query, &row.query_type, &row.rcode),
            alert_id: None,
            severity: None,
            pcap_ref: None,
        });
    }

    truncated |= tls.len() as u32 == TIMELINE_TABLE_LIMIT;
    for row in tls {
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "tls".to_owned(),
            flow_id: row.flow_id,
            summary: timeline_tls_summary(&row.sni, &row.tls_version),
            alert_id: None,
            severity: None,
            pcap_ref: None,
        });
    }

    truncated |= http.len() as u32 == TIMELINE_TABLE_LIMIT;
    for row in http {
        entries.push(TimelineEntry {
            ts: rfc3339(row.ts),
            kind: "http".to_owned(),
            flow_id: row.flow_id,
            summary: timeline_http_summary(&row.method, &row.hostname, &row.uri, row.status),
            alert_id: None,
            severity: None,
            pcap_ref: None,
        });
    }

    Ok((entries, truncated))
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
    format!("HTTP 请求 {method} {hostname}{uri}（状态码 {status}）")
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
                "(src_asset IN (?) OR dst_asset IN (?))".to_owned(),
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
        let entry = TimelineEntry {
            ts: "2026-12-16T03:04:05.123456Z".to_owned(),
            kind: "alert".to_owned(),
            flow_id: 9_223_372_036_854_775_807,
            summary: "alert: sig".to_owned(),
            alert_id: Some(18_446_744_073_709_551_615),
            severity: Some(1),
            pcap_ref: None,
        };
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
}
