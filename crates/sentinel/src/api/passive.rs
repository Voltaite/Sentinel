//! Read-only passive asset discovery over ClickHouse event tables.
//!
//! Everything here aggregates at query time from the existing `flows`, `dns`,
//! `http`, `tls` and `alerts` tables plus the SQLite `assets` and `alert_state`
//! tables; no new table or migration is introduced. Manual assets are only
//! referenced through `manual_asset`, never modified.
//!
//! All list endpoints are GETs under the existing RBAC middleware and use the
//! same error envelope as the rest of `/api/v1`. Each ClickHouse query runs
//! under `timed()` and carries server-side `max_execution_time`, `max_threads`
//! and `max_result_rows` caps so a timeout maps to 503 `unavailable`. Host
//! profile queries combine the domain sources server-side with `LIMIT 51` and
//! run at most [`PROFILE_CH_CONCURRENCY`] ClickHouse queries in flight per
//! request.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::Semaphore;
use utoipa::ToSchema;

use crate::behavior::models::is_internal_ip;
use crate::behavior::queries::internal_ip_predicate;
use crate::enrich::asset::{AssetCore, AssetError, AssetService, canonical_ip};
use crate::server::AppState;

use super::alerts::load_alert_states;
use super::assets::{AssetProfileWindow, ProfileRetention};
use super::{
    ApiError, Bind, bind_all, display_ip, parse_ip_value, parse_port_filter, parse_time,
    query_timeout, rfc3339, timed,
};

/// Default page size for passive list endpoints.
const PASSIVE_DEFAULT_LIMIT: u32 = 50;
/// Maximum page size for passive list endpoints.
const PASSIVE_MAX_LIMIT: u32 = 200;
/// Default `days` window for every passive endpoint.
const PASSIVE_DEFAULT_DAYS: i64 = 7;
/// Maximum `days` window for list endpoints.
const PASSIVE_MAX_LIST_DAYS: i64 = 30;
/// Maximum `days` window for the host profile.
const PASSIVE_MAX_PROFILE_DAYS: i64 = 90;
/// Maximum characters accepted for `q`.
const PASSIVE_MAX_Q_CHARS: usize = 128;
/// Maximum characters accepted for `sensor_id`.
const PASSIVE_MAX_SENSOR_ID_CHARS: usize = 128;
/// Maximum bytes accepted for a cursor.
const PASSIVE_MAX_CURSOR_BYTES: usize = 4096;
/// Absolute accepted bounds for explicit `from`/`to`.
const PASSIVE_MIN_TIME: &str = "1970-01-01T00:00:00Z";
const PASSIVE_MAX_TIME: &str = "2100-01-01T00:00:00Z";
/// Maximum server-side execution seconds for one passive query.
const PASSIVE_MAX_EXECUTION_SECS: u64 = 8;
/// ClickHouse thread cap for one passive query.
const PASSIVE_MAX_THREADS: u32 = 2;
/// Server-side result-row cap for one passive query.
const PASSIVE_MAX_RESULT_ROWS: u64 = 10_000;
/// Maximum in-flight ClickHouse queries for one host profile request.
const PROFILE_CH_CONCURRENCY: usize = 4;
/// ClickHouse retention days from `migrations/clickhouse/0001_schema.sql`.
const ALERTS_RETENTION_DAYS: u32 = 180;
const FLOWS_RETENTION_DAYS: u32 = 14;
const DNS_RETENTION_DAYS: u32 = 90;
const TLS_RETENTION_DAYS: u32 = 90;
const HTTP_RETENTION_DAYS: u32 = 90;
/// Fixed per-host profile caps.
const PROFILE_SERVICES_LIMIT: usize = 50;
const PROFILE_DOMAINS_LIMIT: usize = 50;
const PROFILE_HTTP_LIMIT: usize = 20;
const PROFILE_TLS_LIMIT: usize = 20;
const ALERT_RECENT_LIMIT: usize = 20;
const ALERT_RULE_SOURCE_LIMIT: u64 = 20;
const ALERT_SIGNATURE_LIMIT: u64 = 10;
const ALERT_TRIAGE_SAMPLE_LIMIT: usize = 5000;

// --- response types -------------------------------------------------------

/// Reference to a manually registered asset whose networks contain the host.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ManualAsset {
    /// Asset row id.
    pub id: String,
    /// Asset name.
    pub name: String,
    /// `host`, `network`, `service`, `application` or `other`.
    pub asset_type: String,
}

/// One internal host observed in `flows`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHost {
    /// Host address (IPv4 without the `::ffff:` prefix).
    pub ip: String,
    /// Always `true`; only internal hosts are listed.
    pub is_internal: bool,
    /// Earliest flow time, UTC RFC 3339.
    pub first_seen: String,
    /// Latest flow time, UTC RFC 3339.
    pub last_seen: String,
    /// Flows where the host appeared as source or destination; a self-loop
    /// counts once.
    pub flows: u64,
    /// Total bytes across those flows (both directions).
    pub bytes: u64,
    /// Total packets across those flows (both directions).
    pub packets: u64,
    /// Flows where the host was the source.
    pub as_source_flows: u64,
    /// Flows where the host was the destination (self-loops excluded).
    pub as_destination_flows: u64,
    /// Manually registered asset containing this IP, when one matches.
    pub manual_asset: Option<ManualAsset>,
}

/// `GET /api/v1/passive/hosts` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostListResponse {
    /// Hosts ordered by `(last_seen DESC, ip DESC)`.
    pub items: Vec<PassiveHost>,
    /// Cursor for the next page, `null` on the last page.
    pub next_cursor: Option<String>,
    /// Effective time window.
    pub window: AssetProfileWindow,
    /// ClickHouse retention per source table.
    pub retention: ProfileRetention,
}

/// Host identity block of the passive host profile.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostIdentity {
    /// Host address (IPv4 without the `::ffff:` prefix).
    pub ip: String,
    /// Whether the address is internal per Sentinel's address classification.
    pub is_internal: bool,
    /// Earliest event across flows, alerts, DNS, HTTP and TLS; `null` when the
    /// host has no event in the window.
    pub first_seen: Option<String>,
    /// Latest event across flows, alerts, DNS, HTTP and TLS; `null` when the
    /// host has no event in the window.
    pub last_seen: Option<String>,
    /// Manually registered asset containing this IP, when one matches.
    pub manual_asset: Option<ManualAsset>,
}

/// Flow totals for one host.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostTraffic {
    /// Flows where the host is source or destination.
    pub flows: u64,
    /// Total bytes (server + client).
    pub bytes: u64,
    /// Total packets (server + client).
    pub packets: u64,
    /// Bytes sent by each flow's source.
    pub bytes_toserver: u64,
    /// Bytes sent by each flow's destination.
    pub bytes_toclient: u64,
    /// Packets sent by each flow's source.
    pub packets_toserver: u64,
    /// Packets sent by each flow's destination.
    pub packets_toclient: u64,
    /// Flows where the host was the source.
    pub as_source_flows: u64,
    /// Flows where the host was the destination, excluding self-loops;
    /// `as_source_flows + as_destination_flows == flows`.
    pub as_destination_flows: u64,
}

/// GeoIP summary for one host.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostGeo {
    /// ISO 3166-1 alpha-2 country code, or empty.
    pub country: String,
    /// English city name from a city database, or empty.
    pub city: String,
    /// Autonomous system number, `0` when unknown.
    pub asn: u32,
    /// Organisation, English country name or empty.
    pub org: String,
    /// `geoip`, `alerts` or `none`.
    pub source: String,
    /// Whether any geo information is available.
    pub available: bool,
}

/// One service (destination port/protocol group) of a host.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostService {
    /// Destination port.
    pub port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// `source` when the host initiated the flow, otherwise `destination`.
    pub role: String,
    /// Matching flows.
    pub flows: u64,
    /// Bytes across matching flows.
    pub bytes: u64,
    /// Earliest matching flow, UTC RFC 3339.
    pub first_seen: String,
    /// Latest matching flow, UTC RFC 3339.
    pub last_seen: String,
}

/// One domain correlated to a host.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostDomain {
    /// Domain name.
    pub domain: String,
    /// DNS queries from this host.
    pub dns_queries: u64,
    /// DNS queries whose answers contain this host.
    pub dns_answers: u64,
    /// HTTP requests with this hostname.
    pub http_requests: u64,
    /// TLS connections with this SNI.
    pub tls_connections: u64,
    /// Earliest observation, UTC RFC 3339.
    pub first_seen: String,
    /// Latest observation, UTC RFC 3339.
    pub last_seen: String,
}

/// One recent HTTP request involving a host.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostHttpSample {
    /// Event time, UTC RFC 3339.
    pub ts: String,
    /// HTTP method.
    pub method: String,
    /// Host header.
    pub hostname: String,
    /// Request URI/path.
    pub uri: String,
    /// Response status code.
    pub status: u16,
    /// Source address.
    pub src_ip: String,
    /// Destination address.
    pub dest_ip: String,
    /// Destination port.
    pub dest_port: u16,
}

/// One TLS fingerprint group of a host.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostTls {
    /// Server Name Indication.
    pub sni: String,
    /// Certificate fingerprint.
    pub fingerprint: String,
    /// Certificate subject.
    pub subject: String,
    /// Certificate issuer.
    pub issuer: String,
    /// Certificate not-before, UTC RFC 3339.
    pub not_before: String,
    /// Certificate not-after, UTC RFC 3339.
    pub not_after: String,
    /// Client JA3.
    pub ja3: String,
    /// JA4 fingerprint.
    pub ja4: String,
    /// TLS version.
    pub tls_version: String,
    /// Matching TLS connections.
    pub connections: u64,
    /// Earliest connection, UTC RFC 3339.
    pub first_seen: String,
    /// Latest connection, UTC RFC 3339.
    pub last_seen: String,
}

/// One severity bucket of host alerts.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveSeverityCount {
    /// Suricata severity (1 = high).
    pub severity: u8,
    /// Matching alerts.
    pub count: u64,
}

/// One triage status bucket of host alerts.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveStatusCount {
    /// `open`, `acknowledged`, `closed` or `false_positive`.
    pub status: String,
    /// Matching alerts with this status.
    pub count: u64,
}

/// One rule source bucket of host alerts.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveRuleSourceCount {
    /// Raw `rule_source` value (e.g. `behavior`, `abuse.ch/threatfox`).
    pub rule_source: String,
    /// Matching alerts.
    pub count: u64,
    /// Latest matching alert, UTC RFC 3339.
    pub last_seen: String,
}

/// One top signature of host alerts.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveSignatureItem {
    /// Suricata signature id.
    pub signature_id: u32,
    /// Signature text.
    pub signature: String,
    /// 规则签名的中文标签；精确映射未命中且内置签名模板未匹配，或签名为空时为 `null`，前端回退英文原值。
    #[schema(example = "ET Web 应用 Apache Log4j 远程代码执行尝试")]
    pub signature_zh: Option<String>,
    /// Raw `rule_source` value.
    pub rule_source: String,
    /// Matching alerts.
    pub count: u64,
    /// Latest matching alert, UTC RFC 3339.
    pub last_seen: String,
}

/// Recent alert summary in a passive host profile.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveAlertSummary {
    /// Alert id as a decimal string.
    #[schema(example = "1234567890123456789")]
    pub alert_id: String,
    /// Event time, UTC RFC 3339.
    pub ts: String,
    /// Sensor that recorded the alert.
    pub sensor_id: String,
    /// Suricata signature id.
    pub signature_id: u32,
    /// Suricata signature text.
    pub signature: String,
    /// 规则签名的中文标签；精确映射未命中且内置签名模板未匹配，或签名为空时为 `null`，前端回退英文原值。
    #[schema(example = "ET Web 应用 Apache Log4j 远程代码执行尝试")]
    pub signature_zh: Option<String>,
    /// Raw `rule_source` value.
    pub rule_source: String,
    /// Rule severity, 1 = high.
    pub severity: u8,
    /// Sentinel event type.
    pub event_type: String,
    /// Source address.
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
    /// Suricata action.
    pub action: String,
    /// Persistent triage status or `open`.
    pub triage_status: String,
}

/// Alert aggregates for one host.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostAlerts {
    /// All matching alerts.
    pub total: u64,
    /// Earliest matching alert, UTC RFC 3339, `null` when none.
    pub first_seen: Option<String>,
    /// Latest matching alert, UTC RFC 3339, `null` when none.
    pub last_seen: Option<String>,
    /// Matching alerts with `rule_source = "behavior"`.
    pub behavior_total: u64,
    /// Latest behavior alert, UTC RFC 3339, `null` when none.
    pub behavior_last_seen: Option<String>,
    /// Counts grouped by severity, ascending severity (observed only).
    pub by_severity: Vec<PassiveSeverityCount>,
    /// Counts for all four triage statuses in fixed order
    /// `open`, `acknowledged`, `closed`, `false_positive`.
    pub by_status: Vec<PassiveStatusCount>,
    /// True when `by_status` is based on the newest 5000 alerts and older
    /// matching alerts were omitted from that breakdown.
    pub triage_truncated: bool,
    /// Top rule sources (up to 20), excluding empty strings.
    pub by_rule_source: Vec<PassiveRuleSourceCount>,
    /// Top signatures (up to 10) grouped by
    /// `(signature_id, signature, rule_source)`.
    pub top_signatures: Vec<PassiveSignatureItem>,
    /// Newest matching alerts (up to 20).
    pub recent: Vec<PassiveAlertSummary>,
    /// True when more than 20 matching alerts exist.
    pub recent_truncated: bool,
}

/// `GET /api/v1/passive/hosts/{ip}/profile` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveHostProfile {
    /// Host identity and manual asset reference.
    pub host: PassiveHostIdentity,
    /// Effective time window.
    pub window: AssetProfileWindow,
    /// ClickHouse retention per source table.
    pub retention: ProfileRetention,
    /// Flow totals.
    pub traffic: PassiveHostTraffic,
    /// GeoIP summary.
    pub geo: PassiveHostGeo,
    /// Services ordered by
    /// `(flows DESC, port ASC, proto ASC, app_proto ASC, role ASC)`, up to 50.
    pub services: Vec<PassiveHostService>,
    /// True when more than 50 services exist.
    pub services_truncated: bool,
    /// Domains ordered by `(last_seen DESC, domain ASC)`, up to 50.
    pub domains: Vec<PassiveHostDomain>,
    /// True when more than 50 domains exist.
    pub domains_truncated: bool,
    /// Newest HTTP samples (up to 20).
    pub http_samples: Vec<PassiveHostHttpSample>,
    /// True when more than 20 HTTP samples exist.
    pub http_samples_truncated: bool,
    /// TLS groups ordered by
    /// `(connections DESC, sni ASC, fingerprint ASC, ja3 ASC, ja4 ASC)`, up to 20.
    pub tls: Vec<PassiveHostTls>,
    /// True when more than 20 TLS groups exist.
    pub tls_truncated: bool,
    /// Alert aggregates.
    pub alerts: PassiveHostAlerts,
}

/// One discovered domain.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveDomainItem {
    /// Domain name.
    pub name: String,
    /// Earliest observation, UTC RFC 3339.
    pub first_seen: String,
    /// Latest observation, UTC RFC 3339.
    pub last_seen: String,
    /// DNS queries with this name.
    pub dns_queries: u64,
    /// HTTP requests with this hostname.
    pub http_requests: u64,
    /// TLS connections with this SNI.
    pub tls_connections: u64,
}

/// `GET /api/v1/passive/domains` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveDomainListResponse {
    /// Domains ordered by `(last_seen DESC, name DESC)`.
    pub items: Vec<PassiveDomainItem>,
    /// Cursor for the next page, `null` on the last page.
    pub next_cursor: Option<String>,
    /// Effective time window.
    pub window: AssetProfileWindow,
    /// ClickHouse retention per source table.
    pub retention: ProfileRetention,
}

/// One aggregated HTTP URL.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveUrlItem {
    /// Hostname.
    pub host: String,
    /// Request URI/path.
    pub uri: String,
    /// Latest method observed for this host/URI.
    pub method: String,
    /// Latest response status observed for this host/URI.
    pub status: u16,
    /// Matching requests.
    pub requests: u64,
    /// Earliest request, UTC RFC 3339.
    pub first_seen: String,
    /// Latest request, UTC RFC 3339.
    pub last_seen: String,
}

/// `GET /api/v1/passive/urls` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveUrlListResponse {
    /// URLs ordered by `(last_seen DESC, host DESC, uri DESC)`.
    pub items: Vec<PassiveUrlItem>,
    /// Cursor for the next page, `null` on the last page.
    pub next_cursor: Option<String>,
    /// Effective time window.
    pub window: AssetProfileWindow,
    /// ClickHouse retention per source table.
    pub retention: ProfileRetention,
}

/// One aggregated TLS certificate.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveCertificateItem {
    /// Certificate fingerprint.
    pub fingerprint: String,
    /// Certificate subject.
    pub subject: String,
    /// Certificate issuer.
    pub issuer: String,
    /// Certificate not-before, UTC RFC 3339.
    pub not_before: String,
    /// Certificate not-after, UTC RFC 3339.
    pub not_after: String,
    /// Latest SNI observed with this certificate.
    pub sni: String,
    /// Matching TLS connections.
    pub connections: u64,
    /// Earliest connection, UTC RFC 3339.
    pub first_seen: String,
    /// Latest connection, UTC RFC 3339.
    pub last_seen: String,
}

/// `GET /api/v1/passive/certificates` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveCertificateListResponse {
    /// Certificates ordered by `(last_seen DESC, fingerprint DESC)`.
    pub items: Vec<PassiveCertificateItem>,
    /// Cursor for the next page, `null` on the last page.
    pub next_cursor: Option<String>,
    /// Effective time window.
    pub window: AssetProfileWindow,
    /// ClickHouse retention per source table.
    pub retention: ProfileRetention,
}

/// One aggregated observed service (destination port/protocol group).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveServiceItem {
    /// Destination port.
    pub port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Matching flows.
    pub flows: u64,
    /// Bytes across matching flows.
    pub bytes: u64,
    /// Distinct destination addresses (`uniqExact(dest_ip)`).
    pub destinations: u64,
    /// Earliest flow, UTC RFC 3339.
    pub first_seen: String,
    /// Latest flow, UTC RFC 3339.
    pub last_seen: String,
}

/// `GET /api/v1/passive/services` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PassiveServiceListResponse {
    /// Services ordered by `(flows DESC, port ASC, proto ASC, app_proto ASC)`.
    pub items: Vec<PassiveServiceItem>,
    /// True when more services exist beyond the requested limit.
    pub truncated: bool,
    /// Effective time window.
    pub window: AssetProfileWindow,
    /// ClickHouse retention per source table.
    pub retention: ProfileRetention,
}

// --- parameter helpers ----------------------------------------------------

fn passive_min_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(PASSIVE_MIN_TIME)
        .expect("valid passive minimum timestamp")
        .with_timezone(&Utc)
}

fn passive_max_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(PASSIVE_MAX_TIME)
        .expect("valid passive maximum timestamp")
        .with_timezone(&Utc)
}

fn check_passive_time(field: &str, value: DateTime<Utc>) -> Result<(), ApiError> {
    if value < passive_min_time() || value > passive_max_time() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must be between {PASSIVE_MIN_TIME} and {PASSIVE_MAX_TIME}"),
        ));
    }
    Ok(())
}

/// Parse the window: `days` (1..=max_days, default 7) or a paired `from`/`to`
/// (RFC 3339, both required, max span `max_days`), mutually exclusive.
fn parse_passive_window(
    params: &HashMap<String, String>,
    now: DateTime<Utc>,
    max_days: i64,
) -> Result<(DateTime<Utc>, DateTime<Utc>), ApiError> {
    let has_days = params.contains_key("days");
    let has_from = params.contains_key("from");
    let has_to = params.contains_key("to");
    if has_days && (has_from || has_to) {
        return Err(ApiError::invalid_argument(
            "days",
            "days cannot be combined with from/to",
        ));
    }
    if let Some(raw) = params.get("days") {
        let invalid = || {
            ApiError::invalid_argument(
                "days",
                format!("days must be an integer between 1 and {max_days}"),
            )
        };
        let days = raw.trim().parse::<i64>().map_err(|_| invalid())?;
        if !(1..=max_days).contains(&days) {
            return Err(invalid());
        }
        let to = now;
        let from = to - ChronoDuration::days(days);
        return Ok((from, to));
    }
    if has_from != has_to {
        let missing = if has_from { "to" } else { "from" };
        return Err(ApiError::invalid_argument(
            missing,
            format!("{missing} is required when the other bound is provided"),
        ));
    }
    let from_raw = parse_time(params, "from")?;
    let to_raw = parse_time(params, "to")?;
    if let Some(value) = from_raw {
        check_passive_time("from", value)?;
    }
    if let Some(value) = to_raw {
        check_passive_time("to", value)?;
    }
    let to = to_raw.unwrap_or(now);
    let from = from_raw.unwrap_or(to - ChronoDuration::days(PASSIVE_DEFAULT_DAYS));
    check_passive_time("from", from)?;
    check_passive_time("to", to)?;
    if from >= to {
        return Err(ApiError::invalid_argument("from", "from must be before to"));
    }
    if to.signed_duration_since(from) > ChronoDuration::days(max_days) {
        return Err(ApiError::invalid_argument(
            "from",
            format!("window must not exceed {max_days} days"),
        ));
    }
    Ok((from, to))
}

fn parse_passive_limit(params: &HashMap<String, String>) -> Result<u32, ApiError> {
    let Some(raw) = params.get("limit") else {
        return Ok(PASSIVE_DEFAULT_LIMIT);
    };
    raw.parse::<u32>()
        .ok()
        .filter(|limit| (1..=PASSIVE_MAX_LIMIT).contains(limit))
        .ok_or_else(|| {
            ApiError::invalid_argument(
                "limit",
                format!("limit must be an integer between 1 and {PASSIVE_MAX_LIMIT}"),
            )
        })
}

fn parse_passive_q(params: &HashMap<String, String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = params.get("q") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > PASSIVE_MAX_Q_CHARS {
        return Err(ApiError::invalid_argument(
            "q",
            format!("q must be at most {PASSIVE_MAX_Q_CHARS} characters"),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

fn parse_passive_sensor_id(params: &HashMap<String, String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = params.get("sensor_id") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument(
            "sensor_id",
            "sensor_id must not be empty",
        ));
    }
    if trimmed.chars().count() > PASSIVE_MAX_SENSOR_ID_CHARS {
        return Err(ApiError::invalid_argument(
            "sensor_id",
            format!("sensor_id must be at most {PASSIVE_MAX_SENSOR_ID_CHARS} characters"),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

fn invalid_cursor() -> ApiError {
    ApiError::invalid_argument("cursor", "cursor is not a valid cursor value")
}

fn check_cursor_len(raw: &str) -> Result<(), ApiError> {
    if raw.len() > PASSIVE_MAX_CURSOR_BYTES {
        return Err(ApiError::invalid_argument(
            "cursor",
            format!("cursor must be at most {PASSIVE_MAX_CURSOR_BYTES} bytes"),
        ));
    }
    Ok(())
}

fn validate_cursor_micros(micros: i64) -> Result<i64, ApiError> {
    let min = passive_min_time().timestamp_micros();
    let max = passive_max_time().timestamp_micros();
    if micros < min || micros > max {
        return Err(ApiError::invalid_argument(
            "cursor",
            format!("cursor timestamp must be between {PASSIVE_MIN_TIME} and {PASSIVE_MAX_TIME}"),
        ));
    }
    Ok(micros)
}

fn encode_host_cursor(micros: i64, ip: &str) -> String {
    format!("{micros}:{ip}")
}

fn parse_host_cursor(raw: &str) -> Result<(i64, String), ApiError> {
    check_cursor_len(raw)?;
    let invalid = invalid_cursor;
    let (micros, ip_raw) = raw.split_once(':').ok_or_else(invalid)?;
    let micros = validate_cursor_micros(micros.parse::<i64>().map_err(|_| invalid())?)?;
    let ip = ip_raw.trim().parse::<IpAddr>().map_err(|_| invalid())?;
    Ok((micros, canonical_ip(ip).to_string()))
}

fn encode_name_cursor(micros: i64, name: &str) -> String {
    format!("{micros}:{name}")
}

fn parse_name_cursor(raw: &str) -> Result<(i64, String), ApiError> {
    check_cursor_len(raw)?;
    let invalid = invalid_cursor;
    let (micros, name) = raw.split_once(':').ok_or_else(invalid)?;
    let micros = validate_cursor_micros(micros.parse::<i64>().map_err(|_| invalid())?)?;
    if name.is_empty() {
        return Err(invalid());
    }
    Ok((micros, name.to_owned()))
}

fn encode_url_cursor(micros: i64, host: &str, uri: &str) -> String {
    format!(
        "{micros}:{}:{}",
        hex::encode(host.as_bytes()),
        hex::encode(uri.as_bytes())
    )
}

fn parse_url_cursor(raw: &str) -> Result<(i64, String, String), ApiError> {
    check_cursor_len(raw)?;
    let invalid = invalid_cursor;
    let (micros, rest) = raw.split_once(':').ok_or_else(invalid)?;
    let micros = validate_cursor_micros(micros.parse::<i64>().map_err(|_| invalid())?)?;
    let (host_hex, uri_hex) = rest.split_once(':').ok_or_else(invalid)?;
    if uri_hex.contains(':') {
        return Err(invalid());
    }
    let decode = |part: &str| -> Result<String, ApiError> {
        let bytes = hex::decode(part).map_err(|_| invalid())?;
        String::from_utf8(bytes).map_err(|_| invalid())
    };
    let host = decode(host_hex)?;
    let uri = decode(uri_hex)?;
    if host.is_empty() && uri.is_empty() {
        return Err(invalid());
    }
    Ok((micros, host, uri))
}

fn encode_fingerprint_cursor(micros: i64, fingerprint: &str) -> String {
    format!("{micros}:{}", hex::encode(fingerprint.as_bytes()))
}

fn parse_fingerprint_cursor(raw: &str) -> Result<(i64, String), ApiError> {
    check_cursor_len(raw)?;
    let invalid = invalid_cursor;
    let (micros, fingerprint_hex) = raw.split_once(':').ok_or_else(invalid)?;
    let micros = validate_cursor_micros(micros.parse::<i64>().map_err(|_| invalid())?)?;
    if fingerprint_hex.contains(':') {
        return Err(invalid());
    }
    let bytes = hex::decode(fingerprint_hex).map_err(|_| invalid())?;
    let fingerprint = String::from_utf8(bytes).map_err(|_| invalid())?;
    if fingerprint.is_empty() {
        return Err(invalid());
    }
    Ok((micros, fingerprint))
}

fn passive_settings(operation_timeout_ms: u64) -> String {
    let secs = operation_timeout_ms
        .max(1)
        .div_ceil(1_000)
        .clamp(1, PASSIVE_MAX_EXECUTION_SECS);
    format!(
        " SETTINGS max_execution_time = {secs}, max_threads = {PASSIVE_MAX_THREADS}, \
         max_result_rows = {PASSIVE_MAX_RESULT_ROWS}"
    )
}

fn passive_retention() -> ProfileRetention {
    ProfileRetention {
        alerts_days: ALERTS_RETENTION_DAYS,
        flows_days: FLOWS_RETENTION_DAYS,
        dns_days: DNS_RETENTION_DAYS,
        tls_days: TLS_RETENTION_DAYS,
        http_days: HTTP_RETENTION_DAYS,
    }
}

fn window_view(from: DateTime<Utc>, to: DateTime<Utc>) -> AssetProfileWindow {
    AssetProfileWindow {
        from: rfc3339(from),
        to: rfc3339(to),
    }
}

struct Scope<'a> {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    sensor_id: Option<&'a str>,
}

impl Scope<'_> {
    fn push(&self, sql: &mut String, binds: &mut Vec<Bind>) {
        sql.push_str(
            " ts >= fromUnixTimestamp64Micro(?, 'UTC') \
             AND ts < fromUnixTimestamp64Micro(?, 'UTC')",
        );
        binds.push(Bind::Micros(self.from.timestamp_micros()));
        binds.push(Bind::Micros(self.to.timestamp_micros()));
        if let Some(sensor_id) = self.sensor_id {
            sql.push_str(" AND sensor_id = ?");
            binds.push(Bind::Text(sensor_id.to_owned()));
        }
    }
}

fn push_ip_pair(sql: &mut String, binds: &mut Vec<Bind>, ip: &str) {
    sql.push_str(" AND (src_ip = toIPv6(?) OR dest_ip = toIPv6(?))");
    binds.push(Bind::Text(ip.to_owned()));
    binds.push(Bind::Text(ip.to_owned()));
}

// --- manual asset resolver ------------------------------------------------

struct ManualAssetResolver {
    service: Arc<AssetService>,
}

impl ManualAssetResolver {
    async fn load(state: &AppState) -> Result<Self, ApiError> {
        let service = AssetService::load(state.auth.pool().clone())
            .await
            .map_err(asset_error)?;
        Ok(Self { service })
    }

    fn hit(&self, ip: IpAddr) -> Option<Arc<AssetCore>> {
        self.service.lookup(canonical_ip(ip)).map(|hit| hit.asset)
    }
}

/// Fetch `asset_type` only for the asset ids that actually matched, instead
/// of loading every asset on every passive request.
async fn load_asset_types(
    pool: &sqlx::SqlitePool,
    ids: &[String],
) -> Result<HashMap<String, String>, ApiError> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let placeholders = vec!["?"; ids.len()].join(", ");
    let sql = format!("SELECT id, asset_type FROM assets WHERE id IN ({placeholders})");
    // Only static placeholder characters are formatted; every id is bound.
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for id in ids {
        query = query.bind(id);
    }
    let rows = query
        .fetch_all(pool)
        .await
        .map_err(|err| ApiError::internal("asset store failed", &err))?;
    let mut types = HashMap::with_capacity(rows.len());
    for row in rows {
        let id: String = row
            .try_get("id")
            .map_err(|err| ApiError::internal("asset store failed", &err))?;
        let asset_type: String = row
            .try_get("asset_type")
            .map_err(|err| ApiError::internal("asset store failed", &err))?;
        types.insert(id, asset_type);
    }
    Ok(types)
}

fn manual_asset_of(asset: Arc<AssetCore>, asset_types: &HashMap<String, String>) -> ManualAsset {
    let asset_type = asset_types
        .get(&asset.id)
        .cloned()
        .unwrap_or_else(|| "other".to_owned());
    ManualAsset {
        id: asset.id.clone(),
        name: asset.name.clone(),
        asset_type,
    }
}

fn asset_error(err: AssetError) -> ApiError {
    ApiError::internal("asset store failed", &err)
}

// --- ClickHouse rows ------------------------------------------------------

#[derive(Debug, clickhouse::Row, Deserialize)]
struct HostListRow {
    ip: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
    flows: u64,
    bytes: u64,
    packets: u64,
    as_source_flows: u64,
    as_destination_flows: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TrafficRow {
    flows: u64,
    bytes_toserver: u64,
    bytes_toclient: u64,
    packets_toserver: u64,
    packets_toclient: u64,
    as_source_flows: u64,
    as_destination_flows: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct RangeRow {
    total: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct GeoAlertRow {
    matches_src: u8,
    matches_dst: u8,
    src_country: String,
    src_asn: u32,
    src_org: String,
    dst_country: String,
    dst_asn: u32,
    dst_org: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ServiceRow {
    port: u16,
    proto: String,
    app_proto: String,
    role: String,
    flows: u64,
    bytes: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct HostDomainRow {
    domain: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
    dns_queries: u64,
    dns_answers: u64,
    http_requests: u64,
    tls_connections: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct HttpSampleRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    method: String,
    hostname: String,
    uri: String,
    status: u16,
    src_ip: String,
    dest_ip: String,
    dest_port: u16,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TlsAggRow {
    sni: String,
    fingerprint: String,
    subject: String,
    issuer: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    not_before: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    not_after: DateTime<Utc>,
    ja3: String,
    ja4: String,
    tls_version: String,
    connections: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertSummaryRow {
    total: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
    behavior_total: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    behavior_last_seen: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertSeverityRow {
    severity: u8,
    count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertRuleSourceRow {
    rule_source: String,
    count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertSignatureRow {
    signature_id: u32,
    signature: String,
    rule_source: String,
    count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertIdRow {
    alert_id: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertRecentRow {
    alert_id: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    signature_id: u32,
    signature: String,
    rule_source: String,
    severity: u8,
    event_type: String,
    src_ip: String,
    src_port: u16,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    action: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct DomainListRow {
    name: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
    dns_queries: u64,
    http_requests: u64,
    tls_connections: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct UrlListRow {
    host: String,
    uri: String,
    method: String,
    status: u16,
    requests: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct CertificateListRow {
    fingerprint: String,
    subject: String,
    issuer: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    not_before: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    not_after: DateTime<Utc>,
    sni: String,
    connections: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ServiceListRow {
    port: u16,
    proto: String,
    app_proto: String,
    flows: u64,
    bytes: u64,
    destinations: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_seen: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
}

// --- 1) hosts -------------------------------------------------------------

/// Internal hosts observed in `flows` within a bounded window.
#[utoipa::path(
    get,
    path = "/api/v1/passive/hosts",
    tag = "passive",
    params(
        ("days" = Option<u32>, Query, description = "Window length in days, 1-30 (default 7); cannot be combined with from/to", minimum = 1, maximum = 30),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339; requires to", format = DateTime),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339; requires from", format = DateTime),
        ("sensor_id" = Option<String>, Query, description = "Exact sensor id filter (at most 128 characters)", max_length = 128),
        ("limit" = Option<u32>, Query, description = "Page size, 1-200 (default 50)", minimum = 1, maximum = 200),
        ("cursor" = Option<String>, Query, description = "Opaque next_cursor from the previous page", max_length = 4096),
        ("q" = Option<String>, Query, description = "Case-insensitive substring match on the rendered IP (IPv4 dotted without the ::ffff: prefix, at most 128 characters)", max_length = 128)
    ),
    responses(
        (status = 200, description = "Internal hosts ordered by (last_seen DESC, ip DESC)", body = PassiveHostListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_hosts(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<PassiveHostListResponse>, ApiError> {
    let now = Utc::now();
    let (from, to) = parse_passive_window(&params, now, PASSIVE_MAX_LIST_DAYS)?;
    let limit = parse_passive_limit(&params)?;
    let q = parse_passive_q(&params)?;
    let sensor_id = parse_passive_sensor_id(&params)?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_host_cursor(raw))
        .transpose()?;
    let scope = Scope {
        from,
        to,
        sensor_id: sensor_id.as_deref(),
    };
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);

    let internal_src = internal_ip_predicate("src_ip");
    let internal_dst = internal_ip_predicate("dest_ip");
    let mut sql = String::from(
        "SELECT toString(ip_addr) AS ip, first_seen, last_seen, flows, bytes, packets, \
         as_source_flows, as_destination_flows FROM (\
         SELECT ip AS ip_addr, min(ts) AS first_seen, max(ts) AS last_seen, \
         count() AS flows, sum(bytes) AS bytes, sum(packets) AS packets, \
         countIf(is_source) AS as_source_flows, \
         countIf(is_destination) AS as_destination_flows FROM (\
         SELECT src_ip AS ip, ts, \
         bytes_toserver + bytes_toclient AS bytes, \
         packets_toserver + packets_toclient AS packets, \
         toUInt8(1) AS is_source, toUInt8(0) AS is_destination \
         FROM flows WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND ");
    sql.push_str(&internal_src);
    sql.push_str(
        " UNION ALL SELECT dest_ip AS ip, ts, \
         bytes_toserver + bytes_toclient AS bytes, \
         packets_toserver + packets_toclient AS packets, \
         toUInt8(0) AS is_source, toUInt8(1) AS is_destination \
         FROM flows WHERE ",
    );
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND src_ip != dest_ip AND ");
    sql.push_str(&internal_dst);
    sql.push_str(") GROUP BY ip)");

    let mut has_where = false;
    if let Some((micros, ip)) = &cursor {
        sql.push_str(
            " WHERE (last_seen < fromUnixTimestamp64Micro(?, 'UTC') \
             OR (last_seen = fromUnixTimestamp64Micro(?, 'UTC') AND ip_addr < toIPv6(?)))",
        );
        binds.push(Bind::Micros(*micros));
        binds.push(Bind::Micros(*micros));
        binds.push(Bind::Text(ip.clone()));
        has_where = true;
    }
    if let Some(q) = &q {
        sql.push_str(if has_where { " AND " } else { " WHERE " });
        sql.push_str(
            "positionCaseInsensitiveUTF8(replaceOne(IPv6NumToString(ip_addr), '::ffff:', ''), ?) > 0",
        );
        binds.push(Bind::Text(q.clone()));
    }
    sql.push_str(" ORDER BY last_seen DESC, ip_addr DESC LIMIT ?");
    binds.push(Bind::U64(u64::from(limit.saturating_add(1))));
    sql.push_str(&settings);

    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(&state, "failed to query passive hosts", async move {
        query.fetch_all::<HostListRow>().await
    })
    .await?;

    let has_more = rows.len() > limit as usize;
    let rows: Vec<HostListRow> = rows.into_iter().take(limit as usize).collect();
    let next_cursor = if has_more {
        rows.last()
            .map(|row| encode_host_cursor(row.last_seen.timestamp_micros(), &display_ip(&row.ip)))
    } else {
        None
    };
    let resolver = ManualAssetResolver::load(&state).await?;
    let hits: Vec<Option<Arc<AssetCore>>> = rows
        .iter()
        .map(|row| {
            display_ip(&row.ip)
                .parse::<IpAddr>()
                .ok()
                .and_then(|ip| resolver.hit(ip))
        })
        .collect();
    let ids: Vec<String> = hits
        .iter()
        .filter_map(|hit| hit.as_ref().map(|asset| asset.id.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let asset_types = load_asset_types(state.auth.pool(), &ids).await?;
    let items = rows
        .into_iter()
        .zip(hits)
        .map(|(row, hit)| {
            let ip_text = display_ip(&row.ip);
            let manual_asset = hit.map(|asset| manual_asset_of(asset, &asset_types));
            PassiveHost {
                ip: ip_text,
                is_internal: true,
                first_seen: rfc3339(row.first_seen),
                last_seen: rfc3339(row.last_seen),
                flows: row.flows,
                bytes: row.bytes,
                packets: row.packets,
                as_source_flows: row.as_source_flows,
                as_destination_flows: row.as_destination_flows,
                manual_asset,
            }
        })
        .collect();

    Ok(Json(PassiveHostListResponse {
        items,
        next_cursor,
        window: window_view(from, to),
        retention: passive_retention(),
    }))
}

// --- 2) host profile ------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn push_branch(
    sql: &mut String,
    binds: &mut Vec<Bind>,
    table: &str,
    scope: &Scope<'_>,
    ip: &str,
    dns_answers: bool,
) {
    sql.push_str("SELECT ts FROM ");
    sql.push_str(table);
    sql.push_str(" WHERE ");
    scope.push(sql, binds);
    sql.push_str(" AND (src_ip = toIPv6(?) OR dest_ip = toIPv6(?)");
    binds.push(Bind::Text(ip.to_owned()));
    binds.push(Bind::Text(ip.to_owned()));
    if dns_answers {
        sql.push_str(" OR has(answers, ?)");
        binds.push(Bind::Text(ip.to_owned()));
    }
    sql.push(')');
}

async fn fetch_host_traffic(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<PassiveHostTraffic, ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT count() AS flows, sum(bytes_toserver) AS bytes_toserver, \
         sum(bytes_toclient) AS bytes_toclient, \
         sum(packets_toserver) AS packets_toserver, \
         sum(packets_toclient) AS packets_toclient, \
         countIf(src_ip = toIPv6(?)) AS as_source_flows, \
         countIf(dest_ip = toIPv6(?) AND src_ip != dest_ip) AS as_destination_flows \
         FROM flows WHERE ",
    );
    let mut binds = vec![Bind::Text(ip.to_owned()), Bind::Text(ip.to_owned())];
    scope.push(&mut sql, &mut binds);
    push_ip_pair(&mut sql, &mut binds, ip);
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    let row = timed(state, "failed to query host traffic", async move {
        query.fetch_one::<TrafficRow>().await
    })
    .await?;
    let bytes = row.bytes_toserver.saturating_add(row.bytes_toclient);
    let packets = row.packets_toserver.saturating_add(row.packets_toclient);
    Ok(PassiveHostTraffic {
        flows: row.flows,
        bytes,
        packets,
        bytes_toserver: row.bytes_toserver,
        bytes_toclient: row.bytes_toclient,
        packets_toserver: row.packets_toserver,
        packets_toclient: row.packets_toclient,
        as_source_flows: row.as_source_flows,
        as_destination_flows: row.as_destination_flows,
    })
}

async fn fetch_host_range(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<(Option<DateTime<Utc>>, Option<DateTime<Utc>>), ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql =
        String::from("SELECT count() AS total, min(ts) AS first_seen, max(ts) AS last_seen FROM (");
    let mut binds = Vec::new();
    let branches: [(&str, bool); 5] = [
        ("flows", false),
        ("alerts", false),
        ("dns", true),
        ("http", false),
        ("tls", false),
    ];
    for (index, (table, dns_answers)) in branches.iter().enumerate() {
        if index > 0 {
            sql.push_str(" UNION ALL ");
        }
        push_branch(&mut sql, &mut binds, table, scope, ip, *dns_answers);
    }
    sql.push(')');
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    let row = timed(state, "failed to query host event range", async move {
        query.fetch_one::<RangeRow>().await
    })
    .await?;
    if row.total == 0 {
        Ok((None, None))
    } else {
        Ok((Some(row.first_seen), Some(row.last_seen)))
    }
}

async fn fetch_host_services(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<(Vec<PassiveHostService>, bool), ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT dest_port AS port, proto, app_proto, \
         if(src_ip = toIPv6(?), 'source', 'destination') AS role, \
         count() AS flows, sum(bytes_toserver + bytes_toclient) AS bytes, \
         min(ts) AS first_seen, max(ts) AS last_seen FROM flows WHERE ",
    );
    let mut binds = vec![Bind::Text(ip.to_owned())];
    scope.push(&mut sql, &mut binds);
    push_ip_pair(&mut sql, &mut binds, ip);
    sql.push_str(
        " GROUP BY dest_port, proto, app_proto, role \
         ORDER BY flows DESC, dest_port ASC, proto ASC, app_proto ASC, role ASC LIMIT ?",
    );
    binds.push(Bind::U64(
        u64::try_from(PROFILE_SERVICES_LIMIT + 1).unwrap_or(u64::MAX),
    ));
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query host services", async move {
        query.fetch_all::<ServiceRow>().await
    })
    .await?;
    let truncated = rows.len() > PROFILE_SERVICES_LIMIT;
    let rows: Vec<ServiceRow> = rows.into_iter().take(PROFILE_SERVICES_LIMIT).collect();
    Ok((
        rows.into_iter()
            .map(|row| PassiveHostService {
                port: row.port,
                proto: row.proto,
                app_proto: row.app_proto,
                role: row.role,
                flows: row.flows,
                bytes: row.bytes,
                first_seen: rfc3339(row.first_seen),
                last_seen: rfc3339(row.last_seen),
            })
            .collect(),
        truncated,
    ))
}

async fn fetch_host_domains(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<(Vec<PassiveHostDomain>, bool), ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT domain, min(ts) AS first_seen, max(ts) AS last_seen, \
         countIf(source_kind = 1) AS dns_queries, \
         countIf(source_kind = 2) AS dns_answers, \
         countIf(source_kind = 3) AS http_requests, \
         countIf(source_kind = 4) AS tls_connections FROM (\
         SELECT query AS domain, ts, toUInt8(1) AS source_kind FROM dns WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND src_ip = toIPv6(?) AND query != ''");
    binds.push(Bind::Text(ip.to_owned()));
    sql.push_str(
        " UNION ALL SELECT query AS domain, ts, toUInt8(2) AS source_kind \
         FROM dns WHERE ",
    );
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND has(answers, ?) AND query != ''");
    binds.push(Bind::Text(ip.to_owned()));
    sql.push_str(
        " UNION ALL SELECT hostname AS domain, ts, toUInt8(3) AS source_kind \
         FROM http WHERE ",
    );
    scope.push(&mut sql, &mut binds);
    push_ip_pair(&mut sql, &mut binds, ip);
    sql.push_str(" AND hostname != ''");
    sql.push_str(
        " UNION ALL SELECT sni AS domain, ts, toUInt8(4) AS source_kind \
         FROM tls WHERE ",
    );
    scope.push(&mut sql, &mut binds);
    push_ip_pair(&mut sql, &mut binds, ip);
    sql.push_str(" AND sni != '') GROUP BY domain");
    sql.push_str(" ORDER BY last_seen DESC, domain ASC LIMIT ?");
    binds.push(Bind::U64(
        u64::try_from(PROFILE_DOMAINS_LIMIT + 1).unwrap_or(u64::MAX),
    ));
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query host domains", async move {
        query.fetch_all::<HostDomainRow>().await
    })
    .await?;
    let truncated = rows.len() > PROFILE_DOMAINS_LIMIT;
    let items = rows
        .into_iter()
        .take(PROFILE_DOMAINS_LIMIT)
        .map(|row| PassiveHostDomain {
            domain: row.domain,
            dns_queries: row.dns_queries,
            dns_answers: row.dns_answers,
            http_requests: row.http_requests,
            tls_connections: row.tls_connections,
            first_seen: rfc3339(row.first_seen),
            last_seen: rfc3339(row.last_seen),
        })
        .collect();
    Ok((items, truncated))
}

async fn fetch_host_http_samples(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<(Vec<PassiveHostHttpSample>, bool), ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT ts, method, hostname, uri, status, toString(src_ip) AS src_ip, \
         toString(dest_ip) AS dest_ip, dest_port FROM http WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND (http.src_ip = toIPv6(?) OR http.dest_ip = toIPv6(?))");
    binds.push(Bind::Text(ip.to_owned()));
    binds.push(Bind::Text(ip.to_owned()));
    sql.push_str(" ORDER BY ts DESC, flow_id DESC LIMIT ?");
    binds.push(Bind::U64(
        u64::try_from(PROFILE_HTTP_LIMIT + 1).unwrap_or(u64::MAX),
    ));
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query host http samples", async move {
        query.fetch_all::<HttpSampleRow>().await
    })
    .await?;
    let truncated = rows.len() > PROFILE_HTTP_LIMIT;
    let items = rows
        .into_iter()
        .take(PROFILE_HTTP_LIMIT)
        .map(|row| PassiveHostHttpSample {
            ts: rfc3339(row.ts),
            method: row.method,
            hostname: row.hostname,
            uri: row.uri,
            status: row.status,
            src_ip: display_ip(&row.src_ip),
            dest_ip: display_ip(&row.dest_ip),
            dest_port: row.dest_port,
        })
        .collect();
    Ok((items, truncated))
}

async fn fetch_host_tls(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<(Vec<PassiveHostTls>, bool), ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT sni, fingerprint, argMax(subject, ts) AS subject, \
         argMax(issuer, ts) AS issuer, argMax(not_before, ts) AS not_before, \
         argMax(not_after, ts) AS not_after, ja3, ja4, \
         argMax(tls_version, ts) AS tls_version, count() AS connections, \
         min(ts) AS first_seen, max(ts) AS last_seen FROM tls WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    push_ip_pair(&mut sql, &mut binds, ip);
    sql.push_str(
        " GROUP BY sni, fingerprint, ja3, ja4 \
         ORDER BY connections DESC, sni ASC, fingerprint ASC, ja3 ASC, ja4 ASC LIMIT ?",
    );
    binds.push(Bind::U64(
        u64::try_from(PROFILE_TLS_LIMIT + 1).unwrap_or(u64::MAX),
    ));
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query host tls", async move {
        query.fetch_all::<TlsAggRow>().await
    })
    .await?;
    let truncated = rows.len() > PROFILE_TLS_LIMIT;
    let items = rows
        .into_iter()
        .take(PROFILE_TLS_LIMIT)
        .map(|row| PassiveHostTls {
            sni: row.sni,
            fingerprint: row.fingerprint,
            subject: row.subject,
            issuer: row.issuer,
            not_before: rfc3339(row.not_before),
            not_after: rfc3339(row.not_after),
            ja3: row.ja3,
            ja4: row.ja4,
            tls_version: row.tls_version,
            connections: row.connections,
            first_seen: rfc3339(row.first_seen),
            last_seen: rfc3339(row.last_seen),
        })
        .collect();
    Ok((items, truncated))
}

async fn fetch_alert_summary(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<AlertSummaryRow, ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT count() AS total, min(ts) AS first_seen, max(ts) AS last_seen, \
         countIf(rule_source = 'behavior') AS behavior_total, \
         maxIf(ts, rule_source = 'behavior') AS behavior_last_seen \
         FROM alerts WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    push_ip_pair(&mut sql, &mut binds, ip);
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    timed(state, "failed to query host alert summary", async move {
        query.fetch_one::<AlertSummaryRow>().await
    })
    .await
}

async fn fetch_alert_severities(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<Vec<PassiveSeverityCount>, ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from("SELECT severity, count() AS count FROM alerts WHERE ");
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    push_ip_pair(&mut sql, &mut binds, ip);
    sql.push_str(" GROUP BY severity ORDER BY severity ASC");
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query host alert severities", async move {
        query.fetch_all::<AlertSeverityRow>().await
    })
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| PassiveSeverityCount {
            severity: row.severity,
            count: row.count,
        })
        .collect())
}

async fn fetch_alert_rule_sources(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<Vec<PassiveRuleSourceCount>, ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT rule_source, count() AS count, max(ts) AS last_seen FROM alerts WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    push_ip_pair(&mut sql, &mut binds, ip);
    sql.push_str(
        " AND rule_source != '' GROUP BY rule_source \
         ORDER BY count DESC, rule_source ASC LIMIT ?",
    );
    binds.push(Bind::U64(ALERT_RULE_SOURCE_LIMIT));
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(
        state,
        "failed to query host alert rule sources",
        async move { query.fetch_all::<AlertRuleSourceRow>().await },
    )
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| PassiveRuleSourceCount {
            rule_source: row.rule_source,
            count: row.count,
            last_seen: rfc3339(row.last_seen),
        })
        .collect())
}

async fn fetch_alert_signatures(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<Vec<AlertSignatureRow>, ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT signature_id, signature, rule_source, count() AS count, \
         max(ts) AS last_seen FROM alerts WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    push_ip_pair(&mut sql, &mut binds, ip);
    sql.push_str(
        " GROUP BY signature_id, signature, rule_source \
         ORDER BY count DESC, signature_id ASC, signature ASC, rule_source ASC LIMIT ?",
    );
    binds.push(Bind::U64(ALERT_SIGNATURE_LIMIT));
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    timed(state, "failed to query host alert signatures", async move {
        query.fetch_all::<AlertSignatureRow>().await
    })
    .await
}

async fn fetch_alert_recent(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<Vec<AlertRecentRow>, ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT alert_id, ts, sensor_id, signature_id, signature, rule_source, \
         severity, event_type, toString(src_ip) AS src_ip, src_port, \
         toString(dest_ip) AS dest_ip, dest_port, proto, app_proto, action \
         FROM alerts WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND (alerts.src_ip = toIPv6(?) OR alerts.dest_ip = toIPv6(?))");
    binds.push(Bind::Text(ip.to_owned()));
    binds.push(Bind::Text(ip.to_owned()));
    sql.push_str(" ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT ?");
    binds.push(Bind::U64(
        u64::try_from(ALERT_RECENT_LIMIT + 1).unwrap_or(u64::MAX),
    ));
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    timed(state, "failed to query host recent alerts", async move {
        query.fetch_all::<AlertRecentRow>().await
    })
    .await
}

async fn fetch_alert_status_ids(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<Vec<u64>, ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from("SELECT alert_id FROM alerts WHERE ");
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND (alerts.src_ip = toIPv6(?) OR alerts.dest_ip = toIPv6(?))");
    binds.push(Bind::Text(ip.to_owned()));
    binds.push(Bind::Text(ip.to_owned()));
    sql.push_str(" ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT ?");
    binds.push(Bind::U64(
        u64::try_from(ALERT_TRIAGE_SAMPLE_LIMIT + 1).unwrap_or(u64::MAX),
    ));
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(state, "failed to query host alert triage ids", async move {
        query.fetch_all::<AlertIdRow>().await
    })
    .await?;
    Ok(rows.into_iter().map(|row| row.alert_id).collect())
}

async fn fetch_alert_geo(
    state: &AppState,
    ip: &str,
    scope: &Scope<'_>,
) -> Result<Option<GeoAlertRow>, ApiError> {
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);
    let mut sql = String::from(
        "SELECT toUInt8(src_ip = toIPv6(?)) AS matches_src, \
         toUInt8(dest_ip = toIPv6(?)) AS matches_dst, \
         src_country, src_asn, src_org, dst_country, dst_asn, dst_org \
         FROM alerts WHERE ",
    );
    let mut binds = vec![Bind::Text(ip.to_owned()), Bind::Text(ip.to_owned())];
    scope.push(&mut sql, &mut binds);
    sql.push_str(
        " AND (src_ip = toIPv6(?) OR dest_ip = toIPv6(?)) \
         AND ((src_ip = toIPv6(?) AND (src_country != '' OR src_asn != 0 OR src_org != '')) \
          OR (dest_ip = toIPv6(?) AND (dst_country != '' OR dst_asn != 0 OR dst_org != ''))) \
         ORDER BY ts DESC LIMIT 1",
    );
    for _ in 0..4 {
        binds.push(Bind::Text(ip.to_owned()));
    }
    sql.push_str(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    timed(state, "failed to query host alert geoip", async move {
        query.fetch_optional::<GeoAlertRow>().await
    })
    .await
}

fn geo_values_nonempty(country: &str, asn: u32, org: &str) -> bool {
    !country.is_empty() || asn != 0 || !org.is_empty()
}

fn empty_geo() -> PassiveHostGeo {
    PassiveHostGeo {
        country: String::new(),
        city: String::new(),
        asn: 0,
        org: String::new(),
        source: "none".to_owned(),
        available: false,
    }
}

async fn resolve_host_geo(
    state: &AppState,
    ip: IpAddr,
    scope: &Scope<'_>,
) -> Result<PassiveHostGeo, ApiError> {
    if let Some(store) = &state.geoip {
        let info = store.peek(ip);
        if geo_values_nonempty(&info.country, info.asn, &info.org) || !info.city.is_empty() {
            return Ok(PassiveHostGeo {
                country: info.country,
                city: info.city,
                asn: info.asn,
                org: info.org,
                source: "geoip".to_owned(),
                available: true,
            });
        }
    }
    let Some(row) = fetch_alert_geo(state, &ip.to_string(), scope).await? else {
        return Ok(empty_geo());
    };
    let (country, asn, org) = if row.matches_src != 0
        && geo_values_nonempty(&row.src_country, row.src_asn, &row.src_org)
    {
        (row.src_country, row.src_asn, row.src_org)
    } else if row.matches_dst != 0
        && geo_values_nonempty(&row.dst_country, row.dst_asn, &row.dst_org)
    {
        (row.dst_country, row.dst_asn, row.dst_org)
    } else {
        return Ok(empty_geo());
    };
    Ok(PassiveHostGeo {
        country,
        city: String::new(),
        asn,
        org,
        source: "alerts".to_owned(),
        available: true,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_host_alerts(
    summary: AlertSummaryRow,
    by_severity: Vec<PassiveSeverityCount>,
    rule_sources: Vec<PassiveRuleSourceCount>,
    signatures: Vec<AlertSignatureRow>,
    recent_rows: Vec<AlertRecentRow>,
    status_ids: Vec<u64>,
    states: &HashMap<u64, String>,
    labels: &crate::labels::SignatureLabels,
) -> PassiveHostAlerts {
    let triage_truncated = status_ids.len() > ALERT_TRIAGE_SAMPLE_LIMIT;
    let sampled: BTreeSet<u64> = status_ids
        .into_iter()
        .take(ALERT_TRIAGE_SAMPLE_LIMIT)
        .collect();
    let mut open = 0_u64;
    let mut acknowledged = 0_u64;
    let mut closed = 0_u64;
    let mut false_positive = 0_u64;
    for id in &sampled {
        match states.get(id).map(String::as_str).unwrap_or("open") {
            "acknowledged" => acknowledged += 1,
            "closed" => closed += 1,
            "false_positive" => false_positive += 1,
            _ => open += 1,
        }
    }
    let recent_truncated = recent_rows.len() > ALERT_RECENT_LIMIT;
    let recent = recent_rows
        .into_iter()
        .take(ALERT_RECENT_LIMIT)
        .map(|row| {
            let triage_status = states
                .get(&row.alert_id)
                .cloned()
                .unwrap_or_else(|| "open".to_owned());
            PassiveAlertSummary {
                alert_id: row.alert_id.to_string(),
                ts: rfc3339(row.ts),
                sensor_id: row.sensor_id,
                signature_id: row.signature_id,
                signature_zh: labels.signature_zh(row.signature_id, &row.signature),
                signature: row.signature,
                rule_source: row.rule_source,
                severity: row.severity,
                event_type: row.event_type,
                src_ip: display_ip(&row.src_ip),
                src_port: row.src_port,
                dest_ip: display_ip(&row.dest_ip),
                dest_port: row.dest_port,
                proto: row.proto,
                app_proto: row.app_proto,
                action: row.action,
                triage_status,
            }
        })
        .collect();
    let top_signatures = signatures
        .into_iter()
        .map(|row| PassiveSignatureItem {
            signature_id: row.signature_id,
            signature_zh: labels.signature_zh(row.signature_id, &row.signature),
            signature: row.signature,
            rule_source: row.rule_source,
            count: row.count,
            last_seen: rfc3339(row.last_seen),
        })
        .collect();
    PassiveHostAlerts {
        total: summary.total,
        first_seen: (summary.total > 0).then(|| rfc3339(summary.first_seen)),
        last_seen: (summary.total > 0).then(|| rfc3339(summary.last_seen)),
        behavior_total: summary.behavior_total,
        behavior_last_seen: (summary.behavior_total > 0)
            .then(|| rfc3339(summary.behavior_last_seen)),
        by_severity,
        by_status: vec![
            PassiveStatusCount {
                status: "open".to_owned(),
                count: open,
            },
            PassiveStatusCount {
                status: "acknowledged".to_owned(),
                count: acknowledged,
            },
            PassiveStatusCount {
                status: "closed".to_owned(),
                count: closed,
            },
            PassiveStatusCount {
                status: "false_positive".to_owned(),
                count: false_positive,
            },
        ],
        triage_truncated,
        by_rule_source: rule_sources,
        top_signatures,
        recent,
        recent_truncated,
    }
}

async fn limited<T>(
    semaphore: &Arc<Semaphore>,
    work: impl Future<Output = Result<T, ApiError>>,
) -> Result<T, ApiError> {
    let _permit = semaphore
        .acquire()
        .await
        .expect("profile query semaphore is never closed");
    work.await
}

async fn run_host_profile(
    state: &AppState,
    ip: IpAddr,
    scope: &Scope<'_>,
) -> Result<PassiveHostProfile, ApiError> {
    let ip_text = ip.to_string();
    let semaphore = Arc::new(Semaphore::new(PROFILE_CH_CONCURRENCY));
    let (
        traffic,
        range,
        geo,
        services,
        domains,
        http_samples,
        tls,
        summary,
        severities,
        rule_sources,
        signatures,
        recent_rows,
        status_ids,
    ) = tokio::try_join!(
        limited(&semaphore, fetch_host_traffic(state, &ip_text, scope)),
        limited(&semaphore, fetch_host_range(state, &ip_text, scope)),
        limited(&semaphore, resolve_host_geo(state, ip, scope)),
        limited(&semaphore, fetch_host_services(state, &ip_text, scope)),
        limited(&semaphore, fetch_host_domains(state, &ip_text, scope)),
        limited(&semaphore, fetch_host_http_samples(state, &ip_text, scope)),
        limited(&semaphore, fetch_host_tls(state, &ip_text, scope)),
        limited(&semaphore, fetch_alert_summary(state, &ip_text, scope)),
        limited(&semaphore, fetch_alert_severities(state, &ip_text, scope)),
        limited(&semaphore, fetch_alert_rule_sources(state, &ip_text, scope)),
        limited(&semaphore, fetch_alert_signatures(state, &ip_text, scope)),
        limited(&semaphore, fetch_alert_recent(state, &ip_text, scope)),
        limited(&semaphore, fetch_alert_status_ids(state, &ip_text, scope)),
    )?;

    let mut state_ids: Vec<u64> = status_ids
        .iter()
        .take(ALERT_TRIAGE_SAMPLE_LIMIT)
        .copied()
        .collect();
    state_ids.extend(recent_rows.iter().map(|row| row.alert_id));
    let states = load_alert_states(state.auth.pool(), &state_ids).await?;

    let (services, services_truncated) = services;
    let (domains, domains_truncated) = domains;
    let (http_samples, http_samples_truncated) = http_samples;
    let (tls, tls_truncated) = tls;
    let alerts = build_host_alerts(
        summary,
        severities,
        rule_sources,
        signatures,
        recent_rows,
        status_ids,
        &states,
        &state.labels,
    );
    let resolver = ManualAssetResolver::load(state).await?;
    let hit = resolver.hit(ip);
    let ids: Vec<String> = hit.iter().map(|asset| asset.id.clone()).collect();
    let asset_types = load_asset_types(state.auth.pool(), &ids).await?;
    let manual_asset = hit.map(|asset| manual_asset_of(asset, &asset_types));
    let (first_seen, last_seen) = range;
    Ok(PassiveHostProfile {
        host: PassiveHostIdentity {
            ip: ip_text,
            is_internal: is_internal_ip(ip),
            first_seen: first_seen.map(rfc3339),
            last_seen: last_seen.map(rfc3339),
            manual_asset,
        },
        window: window_view(scope.from, scope.to),
        retention: passive_retention(),
        traffic,
        geo,
        services,
        services_truncated,
        domains,
        domains_truncated,
        http_samples,
        http_samples_truncated,
        tls,
        tls_truncated,
        alerts,
    })
}

/// Host profile aggregated from flows, DNS, HTTP, TLS and alerts.
#[utoipa::path(
    get,
    path = "/api/v1/passive/hosts/{ip}/profile",
    tag = "passive",
    params(
        ("ip" = String, Path, description = "Host IPv4 or IPv6 address"),
        ("days" = Option<u32>, Query, description = "Window length in days, 1-90 (default 7); cannot be combined with from/to", minimum = 1, maximum = 90),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339; requires to", format = DateTime),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339; requires from", format = DateTime),
        ("sensor_id" = Option<String>, Query, description = "Exact sensor id filter (at most 128 characters)", max_length = 128)
    ),
    responses(
        (status = 200, description = "Passive host profile; table retention is returned in `retention` (alerts 180d, flows 14d, dns/tls/http 90d)", body = PassiveHostProfile),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_host_profile(
    State(state): State<AppState>,
    Path(raw_ip): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<PassiveHostProfile>, ApiError> {
    let canonical = parse_ip_value("ip", &raw_ip)?;
    let ip: IpAddr = canonical
        .parse()
        .map_err(|_| ApiError::invalid_argument("ip", "ip must be an IPv4 or IPv6 address"))?;
    let ip = canonical_ip(ip);
    let now = Utc::now();
    let (from, to) = parse_passive_window(&params, now, PASSIVE_MAX_PROFILE_DAYS)?;
    let sensor_id = parse_passive_sensor_id(&params)?;
    let scope = Scope {
        from,
        to,
        sensor_id: sensor_id.as_deref(),
    };
    let budget = query_timeout(&state);
    match tokio::time::timeout(budget, run_host_profile(&state, ip, &scope)).await {
        Ok(result) => result.map(Json),
        Err(_) => {
            tracing::warn!(
                target: "sentinel::api",
                "passive host profile timed out after {} ms",
                budget.as_millis()
            );
            Err(ApiError::unavailable("clickhouse is unavailable"))
        }
    }
}

// --- 3) domains -----------------------------------------------------------

/// Domains observed in DNS queries, HTTP host headers and TLS SNI.
#[utoipa::path(
    get,
    path = "/api/v1/passive/domains",
    tag = "passive",
    params(
        ("days" = Option<u32>, Query, description = "Window length in days, 1-30 (default 7); cannot be combined with from/to", minimum = 1, maximum = 30),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339; requires to", format = DateTime),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339; requires from", format = DateTime),
        ("sensor_id" = Option<String>, Query, description = "Exact sensor id filter (at most 128 characters)", max_length = 128),
        ("limit" = Option<u32>, Query, description = "Page size, 1-200 (default 50)", minimum = 1, maximum = 200),
        ("cursor" = Option<String>, Query, description = "Opaque next_cursor from the previous page", max_length = 4096),
        ("q" = Option<String>, Query, description = "Case-insensitive substring match on the domain (at most 128 characters)", max_length = 128)
    ),
    responses(
        (status = 200, description = "Domains ordered by (last_seen DESC, name DESC)", body = PassiveDomainListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_domains(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<PassiveDomainListResponse>, ApiError> {
    let now = Utc::now();
    let (from, to) = parse_passive_window(&params, now, PASSIVE_MAX_LIST_DAYS)?;
    let limit = parse_passive_limit(&params)?;
    let q = parse_passive_q(&params)?;
    let sensor_id = parse_passive_sensor_id(&params)?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_name_cursor(raw))
        .transpose()?;
    let scope = Scope {
        from,
        to,
        sensor_id: sensor_id.as_deref(),
    };
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);

    let mut sql = String::from(
        "SELECT name, first_seen, last_seen, dns_queries, http_requests, tls_connections \
         FROM (SELECT name, min(ts) AS first_seen, max(ts) AS last_seen, \
         countIf(is_dns) AS dns_queries, countIf(is_http) AS http_requests, \
         countIf(is_tls) AS tls_connections FROM (\
         SELECT query AS name, ts, toUInt8(1) AS is_dns, \
         toUInt8(0) AS is_http, toUInt8(0) AS is_tls FROM dns WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    sql.push_str(
        " AND query != '' UNION ALL SELECT hostname AS name, ts, \
         toUInt8(0) AS is_dns, toUInt8(1) AS is_http, toUInt8(0) AS is_tls FROM http WHERE ",
    );
    scope.push(&mut sql, &mut binds);
    sql.push_str(
        " AND hostname != '' UNION ALL SELECT sni AS name, ts, \
         toUInt8(0) AS is_dns, toUInt8(0) AS is_http, toUInt8(1) AS is_tls FROM tls WHERE ",
    );
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND sni != '') GROUP BY name)");

    let mut has_where = false;
    if let Some((micros, name)) = &cursor {
        sql.push_str(
            " WHERE (last_seen < fromUnixTimestamp64Micro(?, 'UTC') \
             OR (last_seen = fromUnixTimestamp64Micro(?, 'UTC') AND name < ?))",
        );
        binds.push(Bind::Micros(*micros));
        binds.push(Bind::Micros(*micros));
        binds.push(Bind::Text(name.clone()));
        has_where = true;
    }
    if let Some(q) = &q {
        sql.push_str(if has_where { " AND " } else { " WHERE " });
        sql.push_str("positionCaseInsensitiveUTF8(name, ?) > 0");
        binds.push(Bind::Text(q.clone()));
    }
    sql.push_str(" ORDER BY last_seen DESC, name DESC LIMIT ?");
    binds.push(Bind::U64(u64::from(limit.saturating_add(1))));
    sql.push_str(&settings);

    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(&state, "failed to query passive domains", async move {
        query.fetch_all::<DomainListRow>().await
    })
    .await?;
    let has_more = rows.len() > limit as usize;
    let rows: Vec<DomainListRow> = rows.into_iter().take(limit as usize).collect();
    let next_cursor = if has_more {
        rows.last()
            .map(|row| encode_name_cursor(row.last_seen.timestamp_micros(), &row.name))
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(|row| PassiveDomainItem {
            name: row.name,
            first_seen: rfc3339(row.first_seen),
            last_seen: rfc3339(row.last_seen),
            dns_queries: row.dns_queries,
            http_requests: row.http_requests,
            tls_connections: row.tls_connections,
        })
        .collect();
    Ok(Json(PassiveDomainListResponse {
        items,
        next_cursor,
        window: window_view(from, to),
        retention: passive_retention(),
    }))
}

// --- 4) urls --------------------------------------------------------------

/// HTTP host/URI pairs aggregated in the window.
#[utoipa::path(
    get,
    path = "/api/v1/passive/urls",
    tag = "passive",
    params(
        ("days" = Option<u32>, Query, description = "Window length in days, 1-30 (default 7); cannot be combined with from/to", minimum = 1, maximum = 30),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339; requires to", format = DateTime),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339; requires from", format = DateTime),
        ("sensor_id" = Option<String>, Query, description = "Exact sensor id filter (at most 128 characters)", max_length = 128),
        ("limit" = Option<u32>, Query, description = "Page size, 1-200 (default 50)", minimum = 1, maximum = 200),
        ("cursor" = Option<String>, Query, description = "Opaque next_cursor from the previous page", max_length = 4096),
        ("q" = Option<String>, Query, description = "Case-insensitive substring match on host or uri (at most 128 characters)", max_length = 128)
    ),
    responses(
        (status = 200, description = "URLs ordered by (last_seen DESC, host DESC, uri DESC)", body = PassiveUrlListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_urls(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<PassiveUrlListResponse>, ApiError> {
    let now = Utc::now();
    let (from, to) = parse_passive_window(&params, now, PASSIVE_MAX_LIST_DAYS)?;
    let limit = parse_passive_limit(&params)?;
    let q = parse_passive_q(&params)?;
    let sensor_id = parse_passive_sensor_id(&params)?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_url_cursor(raw))
        .transpose()?;
    let scope = Scope {
        from,
        to,
        sensor_id: sensor_id.as_deref(),
    };
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);

    let mut sql = String::from(
        "SELECT host, uri, method, status, requests, first_seen, last_seen FROM (\
         SELECT hostname AS host, uri, argMax(method, ts) AS method, \
         argMax(status, ts) AS status, count() AS requests, \
         min(ts) AS first_seen, max(ts) AS last_seen \
         FROM http WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND (hostname != '' OR uri != '') GROUP BY hostname, uri)");
    let mut has_where = false;
    if let Some((micros, host, uri)) = &cursor {
        sql.push_str(
            " WHERE (last_seen < fromUnixTimestamp64Micro(?, 'UTC') \
             OR (last_seen = fromUnixTimestamp64Micro(?, 'UTC') \
                 AND (host < ? OR (host = ? AND uri < ?))))",
        );
        binds.push(Bind::Micros(*micros));
        binds.push(Bind::Micros(*micros));
        binds.push(Bind::Text(host.clone()));
        binds.push(Bind::Text(host.clone()));
        binds.push(Bind::Text(uri.clone()));
        has_where = true;
    }
    if let Some(q) = &q {
        sql.push_str(if has_where { " AND " } else { " WHERE " });
        sql.push_str(
            "(positionCaseInsensitiveUTF8(host, ?) > 0 OR positionCaseInsensitiveUTF8(uri, ?) > 0)",
        );
        binds.push(Bind::Text(q.clone()));
        binds.push(Bind::Text(q.clone()));
    }
    sql.push_str(" ORDER BY last_seen DESC, host DESC, uri DESC LIMIT ?");
    binds.push(Bind::U64(u64::from(limit.saturating_add(1))));
    sql.push_str(&settings);

    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(&state, "failed to query passive urls", async move {
        query.fetch_all::<UrlListRow>().await
    })
    .await?;
    let has_more = rows.len() > limit as usize;
    let rows: Vec<UrlListRow> = rows.into_iter().take(limit as usize).collect();
    let next_cursor = if has_more {
        rows.last()
            .map(|row| encode_url_cursor(row.last_seen.timestamp_micros(), &row.host, &row.uri))
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(|row| PassiveUrlItem {
            host: row.host,
            uri: row.uri,
            method: row.method,
            status: row.status,
            requests: row.requests,
            first_seen: rfc3339(row.first_seen),
            last_seen: rfc3339(row.last_seen),
        })
        .collect();
    Ok(Json(PassiveUrlListResponse {
        items,
        next_cursor,
        window: window_view(from, to),
        retention: passive_retention(),
    }))
}

// --- 5) certificates ------------------------------------------------------

/// TLS certificates (`fingerprint != ''`) aggregated in the window.
#[utoipa::path(
    get,
    path = "/api/v1/passive/certificates",
    tag = "passive",
    params(
        ("days" = Option<u32>, Query, description = "Window length in days, 1-30 (default 7); cannot be combined with from/to", minimum = 1, maximum = 30),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339; requires to", format = DateTime),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339; requires from", format = DateTime),
        ("sensor_id" = Option<String>, Query, description = "Exact sensor id filter (at most 128 characters)", max_length = 128),
        ("limit" = Option<u32>, Query, description = "Page size, 1-200 (default 50)", minimum = 1, maximum = 200),
        ("cursor" = Option<String>, Query, description = "Opaque next_cursor from the previous page", max_length = 4096),
        ("q" = Option<String>, Query, description = "Case-insensitive substring match on fingerprint, subject, issuer or sni (at most 128 characters)", max_length = 128)
    ),
    responses(
        (status = 200, description = "Certificates ordered by (last_seen DESC, fingerprint DESC)", body = PassiveCertificateListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_certificates(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<PassiveCertificateListResponse>, ApiError> {
    let now = Utc::now();
    let (from, to) = parse_passive_window(&params, now, PASSIVE_MAX_LIST_DAYS)?;
    let limit = parse_passive_limit(&params)?;
    let q = parse_passive_q(&params)?;
    let sensor_id = parse_passive_sensor_id(&params)?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_fingerprint_cursor(raw))
        .transpose()?;
    let scope = Scope {
        from,
        to,
        sensor_id: sensor_id.as_deref(),
    };
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);

    let mut sql = String::from(
        "SELECT fingerprint, subject, issuer, not_before, not_after, sni, \
         connections, first_seen, last_seen FROM (\
         SELECT fingerprint, argMax(subject, ts) AS subject, \
         argMax(issuer, ts) AS issuer, argMax(not_before, ts) AS not_before, \
         argMax(not_after, ts) AS not_after, argMax(sni, ts) AS sni, \
         count() AS connections, min(ts) AS first_seen, max(ts) AS last_seen \
         FROM tls WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    sql.push_str(" AND fingerprint != '' GROUP BY fingerprint)");
    let mut has_where = false;
    if let Some((micros, fingerprint)) = &cursor {
        sql.push_str(
            " WHERE (last_seen < fromUnixTimestamp64Micro(?, 'UTC') \
             OR (last_seen = fromUnixTimestamp64Micro(?, 'UTC') AND fingerprint < ?))",
        );
        binds.push(Bind::Micros(*micros));
        binds.push(Bind::Micros(*micros));
        binds.push(Bind::Text(fingerprint.clone()));
        has_where = true;
    }
    if let Some(q) = &q {
        sql.push_str(if has_where { " AND " } else { " WHERE " });
        sql.push_str(
            "(positionCaseInsensitiveUTF8(fingerprint, ?) > 0 \
              OR positionCaseInsensitiveUTF8(subject, ?) > 0 \
              OR positionCaseInsensitiveUTF8(issuer, ?) > 0 \
              OR positionCaseInsensitiveUTF8(sni, ?) > 0)",
        );
        for _ in 0..4 {
            binds.push(Bind::Text(q.clone()));
        }
    }
    sql.push_str(" ORDER BY last_seen DESC, fingerprint DESC LIMIT ?");
    binds.push(Bind::U64(u64::from(limit.saturating_add(1))));
    sql.push_str(&settings);

    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(&state, "failed to query passive certificates", async move {
        query.fetch_all::<CertificateListRow>().await
    })
    .await?;
    let has_more = rows.len() > limit as usize;
    let rows: Vec<CertificateListRow> = rows.into_iter().take(limit as usize).collect();
    let next_cursor = if has_more {
        rows.last().map(|row| {
            encode_fingerprint_cursor(row.last_seen.timestamp_micros(), &row.fingerprint)
        })
    } else {
        None
    };
    let items = rows
        .into_iter()
        .map(|row| PassiveCertificateItem {
            fingerprint: row.fingerprint,
            subject: row.subject,
            issuer: row.issuer,
            not_before: rfc3339(row.not_before),
            not_after: rfc3339(row.not_after),
            sni: row.sni,
            connections: row.connections,
            first_seen: rfc3339(row.first_seen),
            last_seen: rfc3339(row.last_seen),
        })
        .collect();
    Ok(Json(PassiveCertificateListResponse {
        items,
        next_cursor,
        window: window_view(from, to),
        retention: passive_retention(),
    }))
}

// --- 6) services ----------------------------------------------------------

/// Observed services aggregated by `(dest_port, proto, app_proto)`.
#[utoipa::path(
    get,
    path = "/api/v1/passive/services",
    tag = "passive",
    params(
        ("days" = Option<u32>, Query, description = "Window length in days, 1-30 (default 7); cannot be combined with from/to", minimum = 1, maximum = 30),
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339; requires to", format = DateTime),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339; requires from", format = DateTime),
        ("sensor_id" = Option<String>, Query, description = "Exact sensor id filter (at most 128 characters)", max_length = 128),
        ("limit" = Option<u32>, Query, description = "Page size, 1-200 (default 50)", minimum = 1, maximum = 200),
        ("port" = Option<u16>, Query, description = "Exact destination port filter, 0-65535", minimum = 0, maximum = 65535),
        ("q" = Option<String>, Query, description = "Case-insensitive substring match on proto or app_proto (at most 128 characters)", max_length = 128)
    ),
    responses(
        (status = 200, description = "Services ordered by (flows DESC, port ASC, proto ASC, app_proto ASC)", body = PassiveServiceListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_services(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<PassiveServiceListResponse>, ApiError> {
    let now = Utc::now();
    let (from, to) = parse_passive_window(&params, now, PASSIVE_MAX_LIST_DAYS)?;
    let limit = parse_passive_limit(&params)?;
    let q = parse_passive_q(&params)?;
    let port = parse_port_filter(&params, "port")?;
    let sensor_id = parse_passive_sensor_id(&params)?;
    let scope = Scope {
        from,
        to,
        sensor_id: sensor_id.as_deref(),
    };
    let settings = passive_settings(state.config.storage.clickhouse.operation_timeout_ms);

    let mut sql = String::from(
        "SELECT dest_port AS port, proto, app_proto, count() AS flows, \
         sum(bytes_toserver + bytes_toclient) AS bytes, \
         uniqExact(dest_ip) AS destinations, \
         min(ts) AS first_seen, max(ts) AS last_seen \
         FROM flows WHERE ",
    );
    let mut binds = Vec::new();
    scope.push(&mut sql, &mut binds);
    if let Some(port) = port {
        sql.push_str(" AND dest_port = ?");
        binds.push(Bind::U16(port));
    }
    if let Some(q) = &q {
        sql.push_str(
            " AND (positionCaseInsensitiveUTF8(app_proto, ?) > 0 \
              OR positionCaseInsensitiveUTF8(proto, ?) > 0)",
        );
        binds.push(Bind::Text(q.clone()));
        binds.push(Bind::Text(q.clone()));
    }
    sql.push_str(
        " GROUP BY dest_port, proto, app_proto \
         ORDER BY flows DESC, dest_port ASC, proto ASC, app_proto ASC LIMIT ?",
    );
    binds.push(Bind::U64(u64::from(limit.saturating_add(1))));
    sql.push_str(&settings);

    let query = bind_all(state.store.client().query(&sql), binds);
    let rows = timed(&state, "failed to query passive services", async move {
        query.fetch_all::<ServiceListRow>().await
    })
    .await?;
    let truncated = rows.len() > limit as usize;
    let items = rows
        .into_iter()
        .take(limit as usize)
        .map(|row| PassiveServiceItem {
            port: row.port,
            proto: row.proto,
            app_proto: row.app_proto,
            flows: row.flows,
            bytes: row.bytes,
            destinations: row.destinations,
            first_seen: rfc3339(row.first_seen),
            last_seen: rfc3339(row.last_seen),
        })
        .collect();
    Ok(Json(PassiveServiceListResponse {
        items,
        truncated,
        window: window_view(from, to),
        retention: passive_retention(),
    }))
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

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn window_defaults_and_days_bounds() {
        let now = at("2026-12-24T00:00:00Z");
        let (from, to) = parse_passive_window(&HashMap::new(), now, 30).unwrap();
        assert_eq!(to, now);
        assert_eq!(from, at("2026-12-17T00:00:00Z"));
        let (from, to) = parse_passive_window(&params(&[("days", "1")]), now, 30).unwrap();
        assert_eq!(to, now);
        assert_eq!(from, at("2026-12-23T00:00:00Z"));
        for bad in ["0", "31", "abc", ""] {
            let err = parse_passive_window(&params(&[("days", bad)]), now, 30).unwrap_err();
            assert_eq!(err.status(), axum::http::StatusCode::BAD_REQUEST);
            assert_eq!(err.field(), Some("days"));
        }
        // Profile allows up to 90 days, lists only up to 30.
        assert!(parse_passive_window(&params(&[("days", "90")]), now, 90).is_ok());
        assert!(parse_passive_window(&params(&[("days", "91")]), now, 90).is_err());
    }

    #[test]
    fn window_from_to_requires_pair_and_validates_bounds() {
        let now = at("2026-12-24T00:00:00Z");
        for (query, field) in [
            (
                vec![("days", "7"), ("from", "2026-12-01T00:00:00Z")],
                "days",
            ),
            (vec![("from", "2026-12-01T00:00:00Z")], "to"),
            (vec![("to", "2026-12-01T00:00:00Z")], "from"),
            (
                vec![
                    ("from", "2026-12-14T02:00:00Z"),
                    ("to", "2026-12-14T01:00:00Z"),
                ],
                "from",
            ),
            (
                vec![
                    ("from", "2025-01-01T00:00:00Z"),
                    ("to", "2026-12-14T00:00:00Z"),
                ],
                "from",
            ),
            (
                vec![("from", "bad"), ("to", "2026-12-14T00:00:00Z")],
                "from",
            ),
            (vec![("from", "2026-12-14T00:00:00Z"), ("to", "bad")], "to"),
            (
                vec![
                    ("from", "1969-12-31T23:59:59Z"),
                    ("to", "1970-01-02T00:00:00Z"),
                ],
                "from",
            ),
            (
                vec![
                    ("from", "2099-12-31T00:00:00Z"),
                    ("to", "2100-01-01T00:00:01Z"),
                ],
                "to",
            ),
        ] {
            let err = parse_passive_window(&params(&query), now, 30).unwrap_err();
            assert_eq!(err.field(), Some(field), "{query:?}");
        }
        let (from, to) = parse_passive_window(
            &params(&[
                ("from", "2026-12-01T00:00:00Z"),
                ("to", "2026-12-08T00:00:00Z"),
            ]),
            now,
            30,
        )
        .unwrap();
        assert_eq!(to.signed_duration_since(from), ChronoDuration::days(7));
    }

    #[test]
    fn limit_q_and_sensor_id_are_bounded() {
        assert_eq!(parse_passive_limit(&HashMap::new()).unwrap(), 50);
        assert_eq!(
            parse_passive_limit(&params(&[("limit", "200")])).unwrap(),
            200
        );
        for bad in ["0", "201", "abc", ""] {
            let err = parse_passive_limit(&params(&[("limit", bad)])).unwrap_err();
            assert_eq!(err.field(), Some("limit"));
        }
        assert_eq!(parse_passive_q(&HashMap::new()).unwrap(), None);
        assert_eq!(parse_passive_q(&params(&[("q", "  ")])).unwrap(), None);
        let long_q = "a".repeat(128);
        assert!(parse_passive_q(&params(&[("q", &long_q)])).is_ok());
        let too_long_q = "a".repeat(129);
        assert!(parse_passive_q(&params(&[("q", &too_long_q)])).is_err());
        assert!(parse_passive_sensor_id(&params(&[("sensor_id", "")])).is_err());
        assert_eq!(
            parse_passive_sensor_id(&params(&[("sensor_id", " s1 ")])).unwrap(),
            Some("s1".to_owned())
        );
        let long_sensor = "s".repeat(129);
        assert!(parse_passive_sensor_id(&params(&[("sensor_id", &long_sensor)])).is_err());
    }

    #[test]
    fn cursors_round_trip_and_reject_garbage() {
        assert_eq!(encode_host_cursor(123, "10.0.0.1"), "123:10.0.0.1");
        assert_eq!(
            parse_host_cursor("123:10.0.0.1").unwrap(),
            (123, "10.0.0.1".to_owned())
        );
        assert_eq!(
            parse_host_cursor("123:2001:db8::1").unwrap(),
            (123, "2001:db8::1".to_owned())
        );
        assert_eq!(
            parse_host_cursor("123:::ffff:10.0.0.1").unwrap(),
            (123, "10.0.0.1".to_owned())
        );
        for bad in ["", "abc", "12:", "x:10.0.0.1", "12:not-an-ip"] {
            assert_eq!(parse_host_cursor(bad).unwrap_err().field(), Some("cursor"));
        }

        assert_eq!(
            parse_name_cursor(&encode_name_cursor(5, "example.test")).unwrap(),
            (5, "example.test".to_owned())
        );
        assert!(parse_name_cursor("5:").is_err());

        let cursor = encode_url_cursor(9, "a.test", "/x?q=1");
        assert_eq!(
            parse_url_cursor(&cursor).unwrap(),
            (9, "a.test".to_owned(), "/x?q=1".to_owned())
        );
        assert_eq!(
            parse_url_cursor(&encode_url_cursor(9, "", "/")).unwrap(),
            (9, String::new(), "/".to_owned())
        );
        for bad in ["", "9:zz:00", "9:613a:zz", "9::", "9:61:2f:00"] {
            assert_eq!(parse_url_cursor(bad).unwrap_err().field(), Some("cursor"));
        }

        let cert = encode_fingerprint_cursor(7, "abc123");
        assert_eq!(
            parse_fingerprint_cursor(&cert).unwrap(),
            (7, "abc123".to_owned())
        );
        for bad in ["", "7:", "7:zz", "7:6162:63"] {
            assert_eq!(
                parse_fingerprint_cursor(bad).unwrap_err().field(),
                Some("cursor")
            );
        }
    }

    #[test]
    fn internal_ip_classification_handles_ipv4_mapped_addresses() {
        for internal in [
            "10.0.0.1",
            "::ffff:10.0.0.1",
            "172.16.0.1",
            "::ffff:172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
        ] {
            let ip: IpAddr = internal.parse().unwrap();
            assert!(is_internal_ip(ip), "{internal} must be internal");
        }
        for external in [
            "8.8.8.8",
            "::ffff:8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "2001:db8::1",
            "127.0.0.1",
        ] {
            let ip: IpAddr = external.parse().unwrap();
            assert!(!is_internal_ip(ip), "{external} must be external");
        }
    }

    #[test]
    fn settings_clause_is_bounded() {
        assert_eq!(
            passive_settings(300),
            " SETTINGS max_execution_time = 1, max_threads = 2, max_result_rows = 10000"
        );
        assert_eq!(
            passive_settings(5_000),
            " SETTINGS max_execution_time = 5, max_threads = 2, max_result_rows = 10000"
        );
        assert_eq!(
            passive_settings(60_000),
            " SETTINGS max_execution_time = 8, max_threads = 2, max_result_rows = 10000"
        );
        assert_eq!(
            passive_settings(0),
            " SETTINGS max_execution_time = 1, max_threads = 2, max_result_rows = 10000"
        );
    }

    #[test]
    fn cursor_micros_must_be_inside_the_supported_range() {
        let max = at("2100-01-01T00:00:00Z").timestamp_micros();
        for bad in [
            format!("{}:10.0.0.1", at("1969-12-31T23:59:59Z").timestamp_micros()),
            "-1:10.0.0.1".to_owned(),
            format!("{}:10.0.0.1", max + 1),
            format!("{}:10.0.0.1", i64::MAX),
        ] {
            let err = parse_host_cursor(&bad).unwrap_err();
            assert_eq!(err.field(), Some("cursor"), "{bad}");
        }
        assert_eq!(
            parse_host_cursor(&format!("{max}:10.0.0.1")).unwrap().0,
            max
        );
        assert!(parse_host_cursor("0:10.0.0.1").is_ok());
        for bad in [
            "-1:example.test".to_owned(),
            format!("{}:example.test", max + 1),
        ] {
            assert_eq!(parse_name_cursor(&bad).unwrap_err().field(), Some("cursor"));
        }
        for bad in [
            format!("-1:{}:{}", hex::encode("a"), hex::encode("/")),
            format!("{}:{}:{}", max + 1, hex::encode("a"), hex::encode("/")),
        ] {
            assert_eq!(parse_url_cursor(&bad).unwrap_err().field(), Some("cursor"));
        }
        for bad in [
            format!("-1:{}", hex::encode("fp")),
            format!("{}:{}", max + 1, hex::encode("fp")),
        ] {
            assert_eq!(
                parse_fingerprint_cursor(&bad).unwrap_err().field(),
                Some("cursor")
            );
        }
    }

    #[tokio::test]
    async fn profile_semaphore_caps_in_flight_queries() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let semaphore = Arc::new(Semaphore::new(PROFILE_CH_CONCURRENCY));
        let current = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..12 {
            let semaphore = Arc::clone(&semaphore);
            let current = Arc::clone(&current);
            let peak = Arc::clone(&peak);
            set.spawn(async move {
                limited(&semaphore, async move {
                    let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    current.fetch_sub(1, Ordering::SeqCst);
                    Ok::<(), ApiError>(())
                })
                .await
            });
        }
        while let Some(result) = set.join_next().await {
            result.expect("task joins").expect("limited succeeds");
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!(
            peak <= PROFILE_CH_CONCURRENCY,
            "peak in-flight {peak} exceeded {PROFILE_CH_CONCURRENCY}"
        );
        assert!(peak > 1, "queries should still overlap up to the cap");
    }

    #[test]
    fn clickhouse_timeout_error_maps_to_unavailable() {
        let err = clickhouse::error::Error::BadResponse(
            "Code: 159. DB::Exception: Timeout exceeded: elapsed 8 seconds".to_owned(),
        );
        let mapped = super::super::clickhouse_error("passive", err);
        assert_eq!(mapped.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let other = clickhouse::error::Error::BadResponse("Code: 62. Syntax error".to_owned());
        let mapped = super::super::clickhouse_error("passive", other);
        assert_eq!(
            mapped.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
