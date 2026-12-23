//! Asset inventory CRUD over `enrich::asset::AssetService` (PLAN.md §6.5).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::enrich::asset::{
    Asset, AssetError, AssetPageRequest, AssetService, AssetType, Criticality, Network, NewAsset,
    ipv6_range,
};
use crate::server::AppState;

use super::ApiError;
use super::alerts::{MAX_ASSET_GROUP_BYTES, body_error};
use super::{
    Bind, bind_all, display_ip, parse_limit, parse_time, query_timeout, rfc3339,
    serialize_u64_as_string, timed,
};

/// Maximum UTF-8 bytes accepted for the asset list `q` filter.
const MAX_ASSET_Q_BYTES: usize = 256;
/// Maximum bytes accepted for an asset list `cursor`.
const MAX_ASSET_CURSOR_BYTES: usize = 2048;
/// Default profile window when `days`/`from`/`to` are omitted.
const DEFAULT_PROFILE_DAYS: i64 = 30;
/// Maximum profile window span in days.
const MAX_PROFILE_DAYS: i64 = 180;
/// Maximum number of asset networks used to correlate event tables.
const MAX_PROFILE_NETWORKS: usize = 64;
/// Top-N cap for signatures, destination ports and destination addresses.
const PROFILE_TOP_LIMIT: u32 = 10;
/// Cap on event type rows returned in a profile.
const PROFILE_EVENT_TYPE_LIMIT: u32 = 50;
/// Cap on recent alerts returned in a profile.
const PROFILE_RECENT_LIMIT: u32 = 20;
/// ClickHouse retention days from `migrations/clickhouse/0001_schema.sql`.
const ALERTS_RETENTION_DAYS: u32 = 180;
const FLOWS_RETENTION_DAYS: u32 = 14;
const DNS_RETENTION_DAYS: u32 = 90;
const TLS_RETENTION_DAYS: u32 = 90;
const HTTP_RETENTION_DAYS: u32 = 90;
/// Absolute accepted bounds for explicit profile `from`/`to`.
const PROFILE_MIN_TIME: &str = "1970-01-01T00:00:00Z";
const PROFILE_MAX_TIME: &str = "2100-01-01T00:00:00Z";

/// One network assigned to an asset.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetNetworkView {
    /// Row id.
    pub id: String,
    /// Canonical CIDR, e.g. `10.1.0.0/16`.
    pub cidr: String,
    /// Operator note.
    pub note: Option<String>,
}

/// One asset with its networks.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetView {
    /// Row id.
    pub id: String,
    /// Unique name; this is what an alert's `src_asset`/`dst_asset` carries.
    pub name: String,
    /// `host`, `network`, `service`, `application` or `other`.
    pub asset_type: String,
    /// Group used for `asset_group`.
    pub group: Option<String>,
    /// Responsible person or team.
    pub owner: Option<String>,
    /// `low`, `medium`, `high` or `critical`.
    pub criticality: String,
    /// Free-form tags.
    pub tags: Vec<String>,
    /// Operator description.
    pub description: Option<String>,
    /// Assigned networks.
    pub networks: Vec<AssetNetworkView>,
}

/// `GET /api/v1/assets` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetListResponse {
    /// Assets ordered by `(name, id)` ascending.
    pub items: Vec<AssetView>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Effective time window of an asset profile (UTC RFC 3339).
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetProfileWindow {
    /// Inclusive lower bound.
    #[schema(example = "2026-11-18T00:00:00.000000Z")]
    pub from: String,
    /// Exclusive upper bound.
    #[schema(example = "2026-12-18T00:00:00.000000Z")]
    pub to: String,
}

/// One severity bucket of an asset profile.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct ProfileSeverityCount {
    /// Suricata severity (1 = high).
    pub severity: u8,
    /// Matching alerts with this severity.
    pub count: u64,
}

/// One event type bucket of an asset profile.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct ProfileEventTypeCount {
    /// Sentinel event type (`scan_probe`, ...).
    pub event_type: String,
    /// Matching alerts with this event type.
    pub count: u64,
}

/// One top signature of an asset profile.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct ProfileSignatureItem {
    /// Suricata signature id.
    pub signature_id: u32,
    /// Signature text.
    pub signature: String,
    /// 规则签名的中文标签；精确映射未命中且内置签名模板未匹配，或签名为空时为 `null`，前端回退英文原值。
    #[schema(example = "ET Web 应用 Apache Log4j 远程代码执行尝试")]
    pub signature_zh: Option<String>,
    /// Signature category.
    pub category: String,
    /// Lowest severity number (highest priority) seen for the signature.
    pub severity: u8,
    /// Matching alerts for the signature.
    pub count: u64,
}

/// One top destination port of an asset profile.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct ProfilePortItem {
    /// Destination port.
    pub dest_port: u16,
    /// Matching alerts to this port.
    pub count: u64,
}

/// One top destination address of an asset profile.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct ProfileTargetItem {
    /// Destination address (IPv4 without the `::ffff:` prefix).
    pub dest_ip: String,
    /// Matching alerts to this address.
    pub count: u64,
}

/// One recent alert in an asset profile.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct ProfileRecentAlert {
    /// Alert id as a decimal string.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
    pub alert_id: u64,
    /// Event time, UTC, microsecond precision.
    pub ts: String,
    /// Sensor that recorded the alert.
    pub sensor_id: String,
    /// Source address (IPv4 without the `::ffff:` prefix).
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
    /// Signature category.
    pub category: String,
    /// Rule severity, 1 = high.
    pub severity: u8,
    /// Suricata action.
    pub action: String,
    /// Sentinel event type.
    pub event_type: String,
    /// Source asset name as enriched on the alert.
    pub src_asset: String,
    /// Destination asset name as enriched on the alert.
    pub dst_asset: String,
    /// Destination asset group as enriched on the alert.
    pub asset_group: String,
    /// Criticality as enriched on the alert.
    pub criticality: String,
}

/// Alert aggregates for one asset in the profile window. Alerts are matched
/// by exact asset name in `alerts.src_asset` / `alerts.dst_asset`; the asset
/// group is returned on the asset and used for links but does not mix other
/// assets' alerts into this profile.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetProfileAlerts {
    /// Alerts where `src_asset` or `dst_asset` equals the asset name.
    pub total: u64,
    /// Matching alerts where `src_asset` equals the asset name.
    pub source_count: u64,
    /// Matching alerts where `dst_asset` equals the asset name. An alert
    /// where both ends match is counted in both source and destination counts.
    pub destination_count: u64,
    /// Counts grouped by severity, ascending severity.
    pub by_severity: Vec<ProfileSeverityCount>,
    /// Top event types (up to 50), ordered by count descending then name.
    pub by_event_type: Vec<ProfileEventTypeCount>,
    /// Top signatures (up to 10), ordered by count descending then signature id.
    pub top_signatures: Vec<ProfileSignatureItem>,
    /// Top destination ports (up to 10), ordered by count descending then port.
    pub top_ports: Vec<ProfilePortItem>,
    /// Top destination addresses (up to 10), ordered by count descending then address.
    pub top_targets: Vec<ProfileTargetItem>,
    /// Newest matching alerts (up to 20).
    pub recent: Vec<ProfileRecentAlert>,
}

/// Totals for one event table in the profile window.
#[derive(Debug, Clone, Default, serde::Serialize, ToSchema)]
pub struct ProfileEventKindStats {
    /// Events where `src_ip` or `dest_ip` falls inside an asset network.
    pub total: u64,
    /// Events where `src_ip` falls inside an asset network.
    pub as_source: u64,
    /// Events where `dest_ip` falls inside an asset network.
    pub as_destination: u64,
}

/// Flow/DNS/TLS/HTTP event totals correlated to an asset's networks. These
/// tables have no asset columns in ClickHouse, so events are matched by IP
/// against the asset's configured CIDR networks (`src_ip`/`dest_ip`).
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetProfileEvents {
    /// `asset_networks`, `asset_networks_truncated`, `no_asset_networks` or
    /// `no_valid_asset_networks`.
    pub scope: String,
    /// Number of valid asset networks used for the IP correlation.
    pub networks_used: u32,
    /// True when the asset has more than 64 valid networks and only the first
    /// 64 (ordered by CIDR) were used.
    pub truncated: bool,
    /// Flow totals.
    pub flows: ProfileEventKindStats,
    /// DNS totals.
    pub dns: ProfileEventKindStats,
    /// TLS totals.
    pub tls: ProfileEventKindStats,
    /// HTTP totals.
    pub http: ProfileEventKindStats,
}

/// ClickHouse TTL in days per source table used by the profile. A window
/// longer than a table's retention cannot return older rows from that table.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct ProfileRetention {
    /// `alerts` TTL in days.
    pub alerts_days: u32,
    /// `flows` TTL in days.
    pub flows_days: u32,
    /// `dns` TTL in days.
    pub dns_days: u32,
    /// `tls` TTL in days.
    pub tls_days: u32,
    /// `http` TTL in days.
    pub http_days: u32,
}

/// `GET /api/v1/assets/{id}/profile` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct AssetProfileResponse {
    /// Asset basic info and networks.
    pub asset: AssetView,
    /// Effective time window.
    pub window: AssetProfileWindow,
    /// ClickHouse retention per source; a window longer than a table's TTL
    /// cannot return older rows from that table.
    pub retention: ProfileRetention,
    /// Alert aggregates.
    pub alerts: AssetProfileAlerts,
    /// Event totals correlated by asset networks.
    pub events: AssetProfileEvents,
}

/// `POST /api/v1/assets` and the body of `PUT`/`PATCH /api/v1/assets/{id}`.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AssetRequest {
    /// Unique name.
    #[schema(example = "db-1")]
    pub name: String,
    /// `host`, `network`, `service`, `application` or `other`.
    #[schema(example = "host")]
    pub asset_type: String,
    /// Group used for `asset_group`.
    pub group: Option<String>,
    /// Responsible person or team.
    pub owner: Option<String>,
    /// `low`, `medium`, `high` or `critical`; defaults to `medium`.
    pub criticality: Option<String>,
    /// Free-form tags.
    pub tags: Option<Vec<String>>,
    /// Operator description.
    pub description: Option<String>,
}

/// `POST /api/v1/assets/{id}/networks` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AssetNetworkRequest {
    /// CIDR, stored in canonical form.
    #[schema(example = "10.1.0.0/16")]
    pub cidr: String,
    /// Optional note.
    pub note: Option<String>,
}

impl AssetRequest {
    fn into_new_asset(self) -> Result<NewAsset, ApiError> {
        let asset_type = self
            .asset_type
            .parse::<AssetType>()
            .map_err(|err| ApiError::invalid_argument("asset_type", err))?;
        let criticality = match &self.criticality {
            Some(raw) => raw
                .parse::<Criticality>()
                .map_err(|err| ApiError::invalid_argument("criticality", err))?,
            None => Criticality::Medium,
        };
        let name = self.name.trim();
        if name.is_empty() {
            return Err(ApiError::invalid_argument("name", "name must not be empty"));
        }
        let group = match self.group {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    if trimmed.len() > MAX_ASSET_GROUP_BYTES {
                        return Err(ApiError::invalid_argument(
                            "group",
                            format!("group must be at most {MAX_ASSET_GROUP_BYTES} bytes"),
                        ));
                    }
                    Some(trimmed.to_owned())
                }
            }
            None => None,
        };
        Ok(NewAsset {
            name: name.to_owned(),
            asset_type,
            group,
            owner: self.owner,
            criticality,
            tags: self.tags.unwrap_or_default(),
            description: self.description,
        })
    }
}

fn asset_view(asset: Asset) -> AssetView {
    AssetView {
        id: asset.id,
        name: asset.name,
        asset_type: asset.asset_type.as_str().to_owned(),
        group: asset.group,
        owner: asset.owner,
        criticality: asset.criticality.as_str().to_owned(),
        tags: asset.tags,
        description: asset.description,
        networks: asset.networks.into_iter().map(network_view).collect(),
    }
}

fn network_view(network: Network) -> AssetNetworkView {
    AssetNetworkView {
        id: network.id,
        cidr: network.cidr,
        note: network.note,
    }
}

fn map_error(err: AssetError) -> ApiError {
    match err {
        AssetError::Conflict(message) => ApiError::conflict(message),
        AssetError::NotFound(message) => ApiError::not_found(message),
        AssetError::Invalid(message) => ApiError::invalid_argument("body", message),
        AssetError::Database(err) => ApiError::internal("asset store failed", &err),
    }
}

async fn service(state: &AppState) -> Result<Arc<AssetService>, ApiError> {
    AssetService::load(state.auth.pool().clone())
        .await
        .map_err(map_error)
}

/// Encode an asset keyset position `(name, id)` as `hex(name):hex(id)`.
///
/// Hex keeps colons and arbitrary UTF-8 in both values unambiguous.
fn encode_asset_cursor(name: &str, id: &str) -> String {
    format!(
        "{}:{}",
        hex::encode(name.as_bytes()),
        hex::encode(id.as_bytes())
    )
}

/// Parse `hex(name):hex(id)` produced by [`encode_asset_cursor`].
fn parse_asset_cursor(raw: &str) -> Result<(String, String), ApiError> {
    if raw.len() > MAX_ASSET_CURSOR_BYTES {
        return Err(ApiError::invalid_argument(
            "cursor",
            format!("cursor must be at most {MAX_ASSET_CURSOR_BYTES} bytes"),
        ));
    }
    let invalid =
        || ApiError::invalid_argument("cursor", "cursor is not a valid next_cursor value");
    let (name_hex, id_hex) = raw.split_once(':').ok_or_else(invalid)?;
    if name_hex.is_empty() || id_hex.is_empty() || id_hex.contains(':') {
        return Err(invalid());
    }
    let decode = |part: &str| -> Result<String, ApiError> {
        let bytes = hex::decode(part).map_err(|_| invalid())?;
        let text = String::from_utf8(bytes).map_err(|_| invalid())?;
        if text.is_empty() {
            return Err(invalid());
        }
        Ok(text)
    };
    Ok((decode(name_hex)?, decode(id_hex)?))
}

/// Assets with their networks, keyset paginated and searchable.
///
/// Ordered by `(name, id)` ascending. `q` matches name, group, owner, each
/// tags array element, description and network CIDR/note case-insensitively
/// (SQLite `LOWER`/`LIKE` ASCII case folding); whitespace-only `q` means no
/// search. `total` is not returned, so the endpoint never runs a full
/// `COUNT(*)` over the search.
#[utoipa::path(
    get,
    path = "/api/v1/assets",
    tag = "assets",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page (at most 2048 bytes)"),
        ("q" = Option<String>, Query, description = "Case-insensitive substring search over name, group, owner, tags array elements, description and network CIDR/note (at most 256 UTF-8 bytes); trimmed, empty/whitespace means no search")
    ),
    responses(
        (status = 200, description = "Assets ordered by (name, id); items and optional next_cursor (omitted on the last page)", body = AssetListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_assets(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AssetListResponse>, ApiError> {
    let limit = parse_limit(&params, super::DEFAULT_LIMIT)?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_asset_cursor(raw))
        .transpose()?;
    let q = if let Some(raw) = params.get("q") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            if trimmed.len() > MAX_ASSET_Q_BYTES {
                return Err(ApiError::invalid_argument(
                    "q",
                    format!("q must be at most {MAX_ASSET_Q_BYTES} UTF-8 bytes"),
                ));
            }
            Some(trimmed.to_owned())
        }
    } else {
        None
    };
    let page = service(&state)
        .await?
        .list_assets_page(&AssetPageRequest {
            q,
            after: cursor,
            limit,
        })
        .await
        .map_err(map_error)?;
    let next_cursor = if page.has_more {
        page.assets
            .last()
            .map(|asset| encode_asset_cursor(&asset.name, &asset.id))
    } else {
        None
    };
    Ok(Json(AssetListResponse {
        items: page.assets.into_iter().map(asset_view).collect(),
        next_cursor,
    }))
}

/// One asset by id or name.
#[utoipa::path(
    get,
    path = "/api/v1/assets/{id}",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id or name")),
    responses(
        (status = 200, description = "The asset", body = AssetView),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<AssetView>, ApiError> {
    let asset = service(&state)
        .await?
        .get_asset(&id)
        .await
        .map_err(map_error)?
        .ok_or_else(|| ApiError::not_found(format!("asset {id} was not found")))?;
    Ok(Json(asset_view(asset)))
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ProfileDirectionRow {
    is_src: u8,
    is_dst: u8,
    count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ProfileSeverityRow {
    severity: u8,
    count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ProfileEventTypeRow {
    event_type: String,
    count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ProfileSignatureRow {
    signature_id: u32,
    signature: String,
    category: String,
    severity: u8,
    count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ProfilePortRow {
    dest_port: u16,
    count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ProfileTargetRow {
    dest_ip: String,
    count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ProfileRecentRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    alert_id: u64,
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
    src_asset: String,
    dst_asset: String,
    asset_group: String,
    criticality: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ProfileEventCountRow {
    total: u64,
    as_source: u64,
    as_destination: u64,
}

const PROFILE_ALERT_WHERE: &str = "ts >= fromUnixTimestamp64Micro(?, 'UTC') \
     AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
     AND (src_asset = ? OR dst_asset = ?)";

fn profile_min_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(PROFILE_MIN_TIME)
        .expect("valid profile minimum timestamp")
        .with_timezone(&Utc)
}

fn profile_max_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(PROFILE_MAX_TIME)
        .expect("valid profile maximum timestamp")
        .with_timezone(&Utc)
}

fn check_profile_time(field: &str, value: DateTime<Utc>) -> Result<(), ApiError> {
    if value < profile_min_time() || value > profile_max_time() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must be between {PROFILE_MIN_TIME} and {PROFILE_MAX_TIME}"),
        ));
    }
    Ok(())
}

/// Parse the profile window. `days` (1-180, default 30) or `from`/`to`
/// (RFC 3339, optional bounds, max 180 days, absolute 1970-2100) are
/// accepted; `days` cannot be combined with `from`/`to`.
fn parse_profile_window(
    params: &HashMap<String, String>,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let has_days = params.contains_key("days");
    let has_range = params.contains_key("from") || params.contains_key("to");
    if has_days && has_range {
        return Err(ApiError::invalid_argument(
            "days",
            "days cannot be combined with from/to",
        ));
    }
    if let Some(raw) = params.get("days") {
        let invalid = || {
            ApiError::invalid_argument(
                "days",
                format!("days must be an integer between 1 and {MAX_PROFILE_DAYS}"),
            )
        };
        let days = raw.trim().parse::<i64>().map_err(|_| invalid())?;
        if !(1..=MAX_PROFILE_DAYS).contains(&days) {
            return Err(invalid());
        }
        let to = now;
        let from = to - ChronoDuration::days(days);
        return Ok((from, to));
    }
    let from_raw = parse_time(params, "from")?;
    let to_raw = parse_time(params, "to")?;
    if let Some(value) = from_raw {
        check_profile_time("from", value)?;
    }
    if let Some(value) = to_raw {
        check_profile_time("to", value)?;
    }
    let to = to_raw.unwrap_or(now);
    let from = from_raw.unwrap_or(to - ChronoDuration::days(DEFAULT_PROFILE_DAYS));
    check_profile_time("from", from)?;
    check_profile_time("to", to)?;
    if from >= to {
        return Err(ApiError::invalid_argument("from", "from must be before to"));
    }
    if to.signed_duration_since(from) > ChronoDuration::days(MAX_PROFILE_DAYS) {
        return Err(ApiError::invalid_argument(
            "from",
            format!("profile window must not exceed {MAX_PROFILE_DAYS} days"),
        ));
    }
    Ok((from, to))
}

fn profile_alert_binds(from: DateTime<Utc>, to: DateTime<Utc>, name: &str) -> Vec<Bind> {
    vec![
        Bind::Micros(from.timestamp_micros()),
        Bind::Micros(to.timestamp_micros()),
        Bind::Text(name.to_owned()),
        Bind::Text(name.to_owned()),
    ]
}

fn range_condition(column: &str, ranges: &[(String, String)]) -> (String, Vec<Bind>) {
    let mut clauses = Vec::with_capacity(ranges.len());
    let mut binds = Vec::with_capacity(ranges.len() * 2);
    for (start, end) in ranges {
        clauses.push(format!("({column} >= toIPv6(?) AND {column} <= toIPv6(?))"));
        binds.push(Bind::Text(start.clone()));
        binds.push(Bind::Text(end.clone()));
    }
    (format!("({})", clauses.join(" OR ")), binds)
}

/// Valid, deduplicated IPv6 range conditions for an asset's networks. Invalid
/// CIDRs are skipped with a warning; at most [`MAX_PROFILE_NETWORKS`] ranges
/// (ordered by CIDR) are kept.
fn profile_event_ranges(networks: &[Network]) -> (Vec<(String, String)>, bool) {
    let mut cidrs: Vec<&str> = networks
        .iter()
        .map(|network| network.cidr.as_str())
        .collect();
    cidrs.sort_unstable();
    let mut ranges = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for cidr in cidrs {
        match ipv6_range(cidr) {
            Ok(range) => {
                if seen.insert(range.clone()) {
                    ranges.push(range);
                }
            }
            Err(err) => {
                tracing::warn!(
                    target: "sentinel::api",
                    "skipping invalid asset network {cidr} for profile: {err}"
                );
            }
        }
    }
    let truncated = ranges.len() > MAX_PROFILE_NETWORKS;
    ranges.truncate(MAX_PROFILE_NETWORKS);
    (ranges, truncated)
}

/// Count flow/DNS/TLS/HTTP rows whose source or destination address falls
/// inside the asset networks. The inner subquery derives the two flags once
/// per window row so the bound range conditions are only repeated once each;
/// `table` is always one of the fixed table names chosen by the caller, never
/// user input.
async fn query_event_stats(
    state: &AppState,
    table: &'static str,
    ranges: &[(String, String)],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    what: &'static str,
) -> Result<ProfileEventKindStats, ApiError> {
    let (src_sql, src_binds) = range_condition("src_ip", ranges);
    let (dst_sql, dst_binds) = range_condition("dest_ip", ranges);
    let sql = format!(
        "SELECT count() AS total, countIf(is_src) AS as_source, \
         countIf(is_dst) AS as_destination FROM (\
         SELECT toUInt8({src_sql}) AS is_src, toUInt8({dst_sql}) AS is_dst \
         FROM {table} WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC')) \
         WHERE is_src = 1 OR is_dst = 1"
    );
    let mut binds = src_binds;
    binds.extend(dst_binds);
    binds.push(Bind::Micros(from.timestamp_micros()));
    binds.push(Bind::Micros(to.timestamp_micros()));
    let query = bind_all(state.store.client().query(&sql), binds);
    let row = timed(state, what, async move {
        query.fetch_one::<ProfileEventCountRow>().await
    })
    .await?;
    Ok(ProfileEventKindStats {
        total: row.total,
        as_source: row.as_source,
        as_destination: row.as_destination,
    })
}

async fn fetch_profile_directions(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    name: &str,
) -> Result<(u64, u64, u64), ApiError> {
    // One grouped query yields total/source/destination. An alert where both
    // ends are the asset is counted in both directions.
    let sql = format!(
        "SELECT toUInt8(src_asset = ?) AS is_src, toUInt8(dst_asset = ?) AS is_dst, \
         count() AS count FROM alerts WHERE {PROFILE_ALERT_WHERE} \
         GROUP BY is_src, is_dst"
    );
    let mut binds = vec![Bind::Text(name.to_owned()), Bind::Text(name.to_owned())];
    binds.extend(profile_alert_binds(from, to, name));
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(
        state,
        "failed to query asset profile alert totals",
        async move { query.fetch_all::<ProfileDirectionRow>().await },
    )
    .await?;
    let mut total = 0_u64;
    let mut source_count = 0_u64;
    let mut destination_count = 0_u64;
    for row in rows {
        total = total.saturating_add(row.count);
        if row.is_src != 0 {
            source_count = source_count.saturating_add(row.count);
        }
        if row.is_dst != 0 {
            destination_count = destination_count.saturating_add(row.count);
        }
    }
    Ok((total, source_count, destination_count))
}

async fn fetch_profile_severities(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    name: &str,
) -> Result<Vec<ProfileSeverityRow>, ApiError> {
    let sql = format!(
        "SELECT severity, count() AS count FROM alerts WHERE {PROFILE_ALERT_WHERE} \
         GROUP BY severity ORDER BY severity ASC"
    );
    let query = bind_all(
        state.store.client().query(&sql),
        profile_alert_binds(from, to, name),
    );
    timed(
        state,
        "failed to query asset profile severity",
        async move { query.fetch_all::<ProfileSeverityRow>().await },
    )
    .await
}

async fn fetch_profile_event_types(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    name: &str,
) -> Result<Vec<ProfileEventTypeRow>, ApiError> {
    let sql = format!(
        "SELECT event_type, count() AS count FROM alerts WHERE {PROFILE_ALERT_WHERE} \
         GROUP BY event_type ORDER BY count DESC, event_type ASC LIMIT ?"
    );
    let mut binds = profile_alert_binds(from, to, name);
    binds.push(Bind::U64(u64::from(PROFILE_EVENT_TYPE_LIMIT)));
    let query = bind_all(state.store.client().query(&sql), binds);
    timed(
        state,
        "failed to query asset profile event types",
        async move { query.fetch_all::<ProfileEventTypeRow>().await },
    )
    .await
}

async fn fetch_profile_signatures(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    name: &str,
) -> Result<Vec<ProfileSignatureRow>, ApiError> {
    let sql = format!(
        "SELECT signature_id, argMax(signature, ts) AS signature, \
         argMax(category, ts) AS category, min(severity) AS severity, \
         count() AS count FROM alerts WHERE {PROFILE_ALERT_WHERE} \
         GROUP BY signature_id ORDER BY count DESC, signature_id ASC LIMIT ?"
    );
    let mut binds = profile_alert_binds(from, to, name);
    binds.push(Bind::U64(u64::from(PROFILE_TOP_LIMIT)));
    let query = bind_all(state.store.client().query(&sql), binds);
    timed(
        state,
        "failed to query asset profile signatures",
        async move { query.fetch_all::<ProfileSignatureRow>().await },
    )
    .await
}

async fn fetch_profile_ports(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    name: &str,
) -> Result<Vec<ProfilePortRow>, ApiError> {
    let sql = format!(
        "SELECT dest_port, count() AS count FROM alerts WHERE {PROFILE_ALERT_WHERE} \
         GROUP BY dest_port ORDER BY count DESC, dest_port ASC LIMIT ?"
    );
    let mut binds = profile_alert_binds(from, to, name);
    binds.push(Bind::U64(u64::from(PROFILE_TOP_LIMIT)));
    let query = bind_all(state.store.client().query(&sql), binds);
    timed(state, "failed to query asset profile ports", async move {
        query.fetch_all::<ProfilePortRow>().await
    })
    .await
}

async fn fetch_profile_targets(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    name: &str,
) -> Result<Vec<ProfileTargetRow>, ApiError> {
    let sql = format!(
        "SELECT toString(dest_ip) AS dest_ip, count() AS count FROM alerts \
         WHERE {PROFILE_ALERT_WHERE} GROUP BY dest_ip \
         ORDER BY count DESC, dest_ip ASC LIMIT ?"
    );
    let mut binds = profile_alert_binds(from, to, name);
    binds.push(Bind::U64(u64::from(PROFILE_TOP_LIMIT)));
    let query = bind_all(state.store.client().query(&sql), binds);
    timed(state, "failed to query asset profile targets", async move {
        query.fetch_all::<ProfileTargetRow>().await
    })
    .await
}

async fn fetch_profile_recent(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    name: &str,
) -> Result<Vec<ProfileRecentRow>, ApiError> {
    let sql = format!(
        "SELECT ts, sensor_id, alert_id, toString(src_ip) AS src_ip, src_port, \
         toString(dest_ip) AS dest_ip, dest_port, proto, app_proto, signature_id, \
         signature, category, severity, action, event_type, src_asset, dst_asset, \
         asset_group, criticality FROM alerts WHERE {PROFILE_ALERT_WHERE} \
         ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT ?"
    );
    let mut binds = profile_alert_binds(from, to, name);
    binds.push(Bind::U64(u64::from(PROFILE_RECENT_LIMIT)));
    let query = bind_all(state.store.client().query(&sql), binds);
    timed(
        state,
        "failed to query asset profile recent alerts",
        async move { query.fetch_all::<ProfileRecentRow>().await },
    )
    .await
}

async fn run_profile(
    state: &AppState,
    asset: &Asset,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<AssetProfileResponse, ApiError> {
    let name = asset.name.as_str();

    // The seven alert aggregates are independent and share the same window
    // filter; run them concurrently under the outer request timeout.
    let (
        direction_counts,
        severity_rows,
        event_type_rows,
        signature_rows,
        port_rows,
        target_rows,
        recent_rows,
    ) = tokio::try_join!(
        fetch_profile_directions(state, from, to, name),
        fetch_profile_severities(state, from, to, name),
        fetch_profile_event_types(state, from, to, name),
        fetch_profile_signatures(state, from, to, name),
        fetch_profile_ports(state, from, to, name),
        fetch_profile_targets(state, from, to, name),
        fetch_profile_recent(state, from, to, name),
    )?;
    let (total, source_count, destination_count) = direction_counts;
    let by_severity = severity_rows
        .into_iter()
        .map(|row| ProfileSeverityCount {
            severity: row.severity,
            count: row.count,
        })
        .collect();
    let by_event_type = event_type_rows
        .into_iter()
        .map(|row| ProfileEventTypeCount {
            event_type: row.event_type,
            count: row.count,
        })
        .collect();
    let top_signatures = signature_rows
        .into_iter()
        .map(|row| ProfileSignatureItem {
            signature_id: row.signature_id,
            signature_zh: state.labels.signature_zh(row.signature_id, &row.signature),
            signature: row.signature,
            category: row.category,
            severity: row.severity,
            count: row.count,
        })
        .collect();
    let top_ports = port_rows
        .into_iter()
        .map(|row| ProfilePortItem {
            dest_port: row.dest_port,
            count: row.count,
        })
        .collect();
    let top_targets = target_rows
        .into_iter()
        .map(|row| ProfileTargetItem {
            dest_ip: display_ip(&row.dest_ip),
            count: row.count,
        })
        .collect();
    let recent = recent_rows
        .into_iter()
        .map(|row| ProfileRecentAlert {
            alert_id: row.alert_id,
            ts: rfc3339(row.ts),
            sensor_id: row.sensor_id,
            src_ip: display_ip(&row.src_ip),
            src_port: row.src_port,
            dest_ip: display_ip(&row.dest_ip),
            dest_port: row.dest_port,
            proto: row.proto,
            app_proto: row.app_proto,
            signature_id: row.signature_id,
            signature_zh: state.labels.signature_zh(row.signature_id, &row.signature),
            signature: row.signature,
            category: row.category,
            severity: row.severity,
            action: row.action,
            event_type: row.event_type,
            src_asset: row.src_asset,
            dst_asset: row.dst_asset,
            asset_group: row.asset_group,
            criticality: row.criticality,
        })
        .collect();

    // Event tables have no asset columns; correlate by IP against the asset's
    // configured networks. The four event tables are queried concurrently.
    let (ranges, truncated) = profile_event_ranges(&asset.networks);
    let networks_used = u32::try_from(ranges.len()).unwrap_or(u32::MAX);
    let scope = if ranges.is_empty() {
        if asset.networks.is_empty() {
            "no_asset_networks"
        } else {
            "no_valid_asset_networks"
        }
    } else if truncated {
        "asset_networks_truncated"
    } else {
        "asset_networks"
    };
    let (flows, dns, tls, http) = if ranges.is_empty() {
        let empty = ProfileEventKindStats::default();
        (empty.clone(), empty.clone(), empty.clone(), empty)
    } else {
        tokio::try_join!(
            query_event_stats(
                state,
                "flows",
                &ranges,
                from,
                to,
                "failed to query asset profile flows"
            ),
            query_event_stats(
                state,
                "dns",
                &ranges,
                from,
                to,
                "failed to query asset profile dns"
            ),
            query_event_stats(
                state,
                "tls",
                &ranges,
                from,
                to,
                "failed to query asset profile tls"
            ),
            query_event_stats(
                state,
                "http",
                &ranges,
                from,
                to,
                "failed to query asset profile http"
            ),
        )?
    };

    Ok(AssetProfileResponse {
        asset: asset_view(asset.clone()),
        window: AssetProfileWindow {
            from: rfc3339(from),
            to: rfc3339(to),
        },
        retention: ProfileRetention {
            alerts_days: ALERTS_RETENTION_DAYS,
            flows_days: FLOWS_RETENTION_DAYS,
            dns_days: DNS_RETENTION_DAYS,
            tls_days: TLS_RETENTION_DAYS,
            http_days: HTTP_RETENTION_DAYS,
        },
        alerts: AssetProfileAlerts {
            total,
            source_count,
            destination_count,
            by_severity,
            by_event_type,
            top_signatures,
            top_ports,
            top_targets,
            recent,
        },
        events: AssetProfileEvents {
            scope: scope.to_owned(),
            networks_used,
            truncated,
            flows,
            dns,
            tls,
            http,
        },
    })
}

/// Asset profile: basic info plus alert and event aggregates in a bounded
/// window, matched to the asset by exact `src_asset`/`dst_asset` name for
/// alerts and by configured networks for flow/DNS/TLS/HTTP events.
#[utoipa::path(
    get,
    path = "/api/v1/assets/{id}/profile",
    tag = "assets",
    params(
        ("id" = String, Path, description = "Asset id or name; an exact asset id match wins over a name match"),
        ("days" = Option<u32>, Query, description = "Window length in days, 1-180 (default 30); cannot be combined with from/to", minimum = 1, maximum = 180),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339 between 1970-01-01T00:00:00Z and 2100-01-01T00:00:00Z; defaults to to - 30 days"),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339 between 1970-01-01T00:00:00Z and 2100-01-01T00:00:00Z; defaults to now")
    ),
    responses(
        (status = 200, description = "Asset profile. Alerts match exact src_asset/dst_asset name; flow/DNS/TLS/HTTP events correlate by IP against asset networks. Table retention is returned in `retention` (alerts 180d, flows 14d, dns/tls/http 90d), so a wider window cannot return rows older than each table's TTL", body = AssetProfileResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_asset_profile(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AssetProfileResponse>, ApiError> {
    let (from, to) = parse_profile_window(&params, Utc::now())?;
    let asset = service(&state)
        .await?
        .get_asset(&id)
        .await
        .map_err(map_error)?
        .ok_or_else(|| ApiError::not_found(format!("asset {id} was not found")))?;
    let budget = query_timeout(&state);
    match tokio::time::timeout(budget, run_profile(&state, &asset, from, to)).await {
        Ok(result) => result.map(Json),
        Err(_) => {
            tracing::warn!(
                target: "sentinel::api",
                "asset profile timed out after {} ms",
                budget.as_millis()
            );
            Err(ApiError::unavailable("clickhouse is unavailable"))
        }
    }
}

/// Create one asset (admin).
#[utoipa::path(
    post,
    path = "/api/v1/assets",
    tag = "assets",
    request_body = AssetRequest,
    responses(
        (status = 201, description = "Created", body = AssetView),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 409, description = "Name or network collides", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn create_asset(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AssetRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AssetView>), ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    let new = body.into_new_asset()?;
    let asset = service(&state)
        .await?
        .create_asset(&new)
        .await
        .map_err(map_error)?;
    super::audit(
        &state,
        &principal,
        &ip,
        "asset.create",
        "asset",
        Some(&asset.id),
    )
    .await;
    Ok((StatusCode::CREATED, Json(asset_view(asset))))
}

/// Replace one asset (admin). `PUT` and `PATCH` behave the same: the body is
/// the full asset, omitted optional fields are cleared.
#[utoipa::path(
    put,
    path = "/api/v1/assets/{id}",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id")),
    request_body = AssetRequest,
    responses(
        (status = 200, description = "Updated", body = AssetView),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 409, description = "Name collides", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn update_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AssetRequest>, JsonRejection>,
) -> Result<Json<AssetView>, ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    let new = body.into_new_asset()?;
    let asset = service(&state)
        .await?
        .update_asset(&id, &new)
        .await
        .map_err(map_error)?;
    super::audit(
        &state,
        &principal,
        &ip,
        "asset.update",
        "asset",
        Some(&asset.id),
    )
    .await;
    Ok(Json(asset_view(asset)))
}

/// `PATCH` alias for [`update_asset`]. Separate handler so the OpenAPI
/// document declares both PUT and PATCH with unique operation ids.
#[utoipa::path(
    patch,
    path = "/api/v1/assets/{id}",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id")),
    request_body = AssetRequest,
    responses(
        (status = 200, description = "Updated", body = AssetView),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 409, description = "Name collides", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn update_asset_patch(
    State(state): State<AppState>,
    id: Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AssetRequest>, JsonRejection>,
) -> Result<Json<AssetView>, ApiError> {
    update_asset(
        State(state),
        id,
        Extension(principal),
        Extension(ip),
        payload,
    )
    .await
}

/// Delete one asset and its networks (admin).
#[utoipa::path(
    delete,
    path = "/api/v1/assets/{id}",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn delete_asset(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<StatusCode, ApiError> {
    service(&state)
        .await?
        .delete_asset(&id)
        .await
        .map_err(map_error)?;
    super::audit(&state, &principal, &ip, "asset.delete", "asset", Some(&id)).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Assign a network to an asset (admin).
#[utoipa::path(
    post,
    path = "/api/v1/assets/{id}/networks",
    tag = "assets",
    params(("id" = String, Path, description = "Asset id")),
    request_body = AssetNetworkRequest,
    responses(
        (status = 201, description = "Network added", body = AssetNetworkView),
        (status = 400, description = "Invalid CIDR", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset", body = super::ErrorResponse),
        (status = 409, description = "Network already assigned", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn add_network(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<AssetNetworkRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AssetNetworkView>), ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    if body.cidr.trim().is_empty() {
        return Err(ApiError::invalid_argument("cidr", "cidr must not be empty"));
    }
    let network = service(&state)
        .await?
        .add_network(&id, body.cidr.trim(), body.note.as_deref())
        .await
        .map_err(map_error)?;
    super::audit(
        &state,
        &principal,
        &ip,
        "asset.network.add",
        "asset",
        Some(&id),
    )
    .await;
    Ok((StatusCode::CREATED, Json(network_view(network))))
}

/// Remove a network from an asset (admin).
#[utoipa::path(
    delete,
    path = "/api/v1/assets/{id}/networks/{network_id}",
    tag = "assets",
    params(
        ("id" = String, Path, description = "Asset id"),
        ("network_id" = String, Path, description = "Network row id")
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change assets", body = super::ErrorResponse),
        (status = 404, description = "No such asset or network on it", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn remove_network(
    State(state): State<AppState>,
    Path((id, network_id)): Path<(String, String)>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<StatusCode, ApiError> {
    let service = service(&state).await?;
    let asset = service
        .get_asset(&id)
        .await
        .map_err(map_error)?
        .ok_or_else(|| ApiError::not_found(format!("asset {id} was not found")))?;
    if !asset
        .networks
        .iter()
        .any(|network| network.id == network_id)
    {
        return Err(ApiError::not_found(format!(
            "asset {id} has no network {network_id}"
        )));
    }
    service
        .remove_network(&network_id)
        .await
        .map_err(map_error)?;
    super::audit(
        &state,
        &principal,
        &ip,
        "asset.network.remove",
        "asset",
        Some(&id),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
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
    fn asset_cursor_round_trips_colons_and_unicode() {
        for (name, id) in [
            ("db-1", "id-1"),
            ("a:b:c", "id-2"),
            ("核心 网 %_\\", "id-3"),
            ("db-4", "id:with:colons"),
        ] {
            let encoded = encode_asset_cursor(name, id);
            let (decoded_name, decoded_id) = parse_asset_cursor(&encoded).unwrap();
            assert_eq!(decoded_name, name);
            assert_eq!(decoded_id, id);
        }
    }

    #[test]
    fn invalid_asset_cursors_are_rejected_with_field() {
        let too_long = format!("{}:{}", "61".repeat(1025), "61");
        for raw in [
            "",
            "abc",
            ":6964",
            "616c706861:",
            "616c706861:6964:6578",
            "zz:6964",
            "616c706861:zz",
            "616c706861:696",
            "ff:6964",
            too_long.as_str(),
        ] {
            let error = parse_asset_cursor(raw).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{raw}");
        }
    }

    fn network(cidr: &str) -> Network {
        Network {
            id: format!("n-{cidr}"),
            asset_id: "a-1".to_owned(),
            cidr: cidr.to_owned(),
            prefix_len: 0,
            note: None,
        }
    }

    #[test]
    fn profile_event_ranges_cap_dedupe_skip_invalid_and_keep_ipv6() {
        // 66 unique valid IPv4 networks plus an invalid row and a duplicate
        // form normalizing to the same range: capped at 64, invalid skipped,
        // duplicate removed.
        let mut networks: Vec<Network> = (0..66)
            .map(|index| network(&format!("10.0.{index}.0/24")))
            .collect();
        networks.push(network("10.0.0.1/24"));
        networks.push(network("not-a-cidr"));
        let (ranges, truncated) = profile_event_ranges(&networks);
        assert!(truncated);
        assert_eq!(ranges.len(), MAX_PROFILE_NETWORKS);
        let unique: HashSet<_> = ranges.iter().cloned().collect();
        assert_eq!(unique.len(), ranges.len());

        // Invalid CIDRs alone yield no ranges and are not "truncated".
        let invalid_only = vec![network("bad"), network("10.0.0.0/33")];
        let (ranges, truncated) = profile_event_ranges(&invalid_only);
        assert!(ranges.is_empty());
        assert!(!truncated);

        // Invalid rows do not consume a slot; IPv6 and deduplicated IPv4 forms
        // both survive.
        let mixed = vec![
            network("bad"),
            network("2001:db8::/32"),
            network("192.0.2.0/24"),
            network("192.0.2.1/24"),
        ];
        let (ranges, truncated) = profile_event_ranges(&mixed);
        assert!(!truncated);
        assert_eq!(ranges.len(), 2);
        assert!(ranges.iter().any(|(start, _)| start == "2001:db8::"));
        assert!(ranges.iter().any(|(start, _)| {
            start
                .parse::<std::net::Ipv6Addr>()
                .ok()
                .and_then(|addr| addr.to_ipv4_mapped())
                .is_some_and(|ipv4| ipv4.to_string() == "192.0.2.0")
        }));
    }

    #[test]
    fn profile_window_defaults_and_bounds() {
        let now = DateTime::from_timestamp(1_766_000_000, 0).unwrap();
        let (from, to) = parse_profile_window(&params(&[]), now).unwrap();
        assert_eq!(to, now);
        assert_eq!(to - from, ChronoDuration::days(DEFAULT_PROFILE_DAYS));

        let (from, to) = parse_profile_window(&params(&[("days", "180")]), now).unwrap();
        assert_eq!(to - from, ChronoDuration::days(MAX_PROFILE_DAYS));

        let (from, to) = parse_profile_window(
            &params(&[
                ("from", "2026-12-14T00:00:00Z"),
                ("to", "2026-12-15T00:00:00Z"),
            ]),
            now,
        )
        .unwrap();
        assert_eq!(to - from, ChronoDuration::days(1));

        // Only `to` uses the default 30-day window ending at `to`.
        let (from, to) =
            parse_profile_window(&params(&[("to", "2026-12-15T00:00:00Z")]), now).unwrap();
        assert_eq!(to - from, ChronoDuration::days(DEFAULT_PROFILE_DAYS));

        for bad in [
            params(&[("days", "0")]),
            params(&[("days", "181")]),
            params(&[("days", "abc")]),
            params(&[("days", "7"), ("from", "2026-12-14T00:00:00Z")]),
            params(&[
                ("from", "2026-12-15T00:00:00Z"),
                ("to", "2026-12-14T00:00:00Z"),
            ]),
            params(&[
                ("from", "2025-01-01T00:00:00Z"),
                ("to", "2026-12-14T00:00:00Z"),
            ]),
            params(&[("from", "bad")]),
            params(&[("from", "1969-12-31T23:59:59Z")]),
            params(&[("to", "2100-01-01T00:00:01Z")]),
            params(&[("to", "1970-01-02T00:00:00Z")]),
        ] {
            assert!(
                parse_profile_window(&bad, now).is_err(),
                "expected error for {bad:?}"
            );
        }
        // Explicit absolute bounds at the edges are accepted.
        assert!(
            parse_profile_window(
                &params(&[
                    ("from", "1970-01-01T00:00:00Z"),
                    ("to", "1970-01-02T00:00:00Z"),
                ]),
                now,
            )
            .is_ok()
        );
        assert!(
            parse_profile_window(
                &params(&[
                    ("from", "2099-12-01T00:00:00Z"),
                    ("to", "2100-01-01T00:00:00Z"),
                ]),
                now,
            )
            .is_ok()
        );
    }
}
