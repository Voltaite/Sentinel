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
//! - Errors are `{"error":{"code","message","field"}}` with status 400, 404,
//!   409, 503 or 500.
//! - Every ClickHouse query runs under an explicit timeout
//!   (`storage.clickhouse.operation_timeout_ms`); a timeout is answered with
//!   503 `unavailable` instead of leaving the request hanging.
//!
//! The handlers live in submodules; this file owns the router, the shared
//! query helpers and the OpenAPI document.

pub mod ai;
pub mod alert_groups;
pub mod alerts;
pub mod assets;
pub mod audit;
pub mod compromise;
pub mod dashboard;
pub mod flows;
pub mod ntp;
pub mod overview;
pub mod passive;
pub mod pcap;
pub mod rules;
pub mod settings;
pub mod stream;
pub mod suppressions;
pub mod system;
pub mod system_control;
pub mod users;
pub mod watchlist;

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::OriginalUri;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use tokio::time::timeout;
use tracing::error;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi, ToSchema};

use crate::auth::{self, AuthState, ClientIp, Principal};
use crate::enrich::asset::{canonical_cidr, canonical_ip, ipv6_range};
use crate::observe;
use crate::server::AppState;

/// Default page size for every list endpoint (PLAN.md appendix C).
pub const DEFAULT_LIMIT: u32 = 50;
/// Maximum page size for every list endpoint (PLAN.md appendix C).
pub const MAX_LIMIT: u32 = 500;

/// Router mounted under `/api/v1`.
///
/// `auth` is captured by the RBAC middleware; handlers read the SQLite store
/// from [`AppState::auth`].
pub fn router(auth: AuthState) -> Router<AppState> {
    Router::new()
        .route("/health", get(system::health))
        .route("/sensor", get(system::sensor))
        .route("/system/restart", post(system_control::restart_sentinel))
        .route(
            "/system/suricata/reload",
            post(system_control::reload_suricata),
        )
        .route("/system/ntp/status", get(ntp::ntp_status))
        .route("/system/ntp/apply", post(ntp::apply_ntp))
        .route("/system/ntp/resync", post(ntp::resync_ntp))
        .route(
            "/system/operations/{id}",
            get(system_control::get_operation),
        )
        .route("/alerts", get(alerts::list_alerts))
        .route("/alerts/timeseries", get(alerts::alert_timeseries))
        .route("/alerts/groups", get(alert_groups::list_alert_groups))
        .route(
            "/alerts/groups/events",
            get(alert_groups::list_alert_group_events),
        )
        .route(
            "/alerts/groups/state",
            post(alert_groups::set_alert_groups_state),
        )
        .route("/alerts/batch-state", post(alerts::batch_set_alert_state))
        .route("/dashboard", get(dashboard::get_dashboard))
        .route("/overview", get(overview::get_overview))
        .route("/alerts/{alert_id}", get(alerts::get_alert))
        .route("/alerts/{alert_id}/related", get(alerts::related_alerts))
        .route("/alerts/{alert_id}/timeline", get(alerts::alert_timeline))
        .route("/alerts/{alert_id}/export", get(alerts::export_alert))
        .route("/alerts/{alert_id}/raw", get(alerts::get_alert_raw))
        .route("/alerts/{alert_id}/payload", get(alerts::get_alert_payload))
        .route(
            "/alerts/{alert_id}/ai",
            get(ai::get_ai_thread).delete(ai::delete_ai_thread),
        )
        .route("/alerts/{alert_id}/ai/analyze", post(ai::analyze_alert_ai))
        .route("/alerts/{alert_id}/ai/messages", post(ai::ask_alert_ai))
        .route(
            "/alerts/{alert_id}/state",
            // PATCH is the documented verb; POST is kept for PLAN.md §7.4's
            // table and for clients that can only send POST.
            get(alerts::get_alert_state)
                .patch(alerts::set_alert_state)
                .post(alerts::set_alert_state_post),
        )
        .route("/pcap", get(pcap::list_pcap))
        .route("/pcap/{flow_id}", get(pcap::download_pcap))
        .route("/rules", get(rules::rules_status))
        .route("/rules/sources", get(rules::rule_sources))
        .route("/rules/effectiveness", get(rules::rules_effectiveness))
        .route("/rules/versions", get(rules::list_rule_versions))
        .route("/rules/versions/{version}", get(rules::get_rule_version))
        .route(
            "/rules/versions/{version}/diff",
            get(rules::rule_version_diff),
        )
        .route("/rules/update", post(rules::update_rules))
        .route("/rules/rollback", post(rules::rollback_rules))
        .route("/stream/alerts", get(stream::alerts_stream))
        .route("/flows", get(flows::list_flows))
        .route("/events/{event_type}", get(flows::list_events))
        .route(
            "/suppressions",
            get(suppressions::list_suppressions).post(suppressions::create_suppression),
        )
        .route(
            "/suppressions/{id}",
            delete(suppressions::delete_suppression),
        )
        .route(
            "/assets",
            get(assets::list_assets).post(assets::create_asset),
        )
        .route(
            "/assets/{id}",
            get(assets::get_asset)
                .patch(assets::update_asset_patch)
                .put(assets::update_asset)
                .delete(assets::delete_asset),
        )
        .route("/assets/{id}/profile", get(assets::get_asset_profile))
        .route("/passive/hosts", get(passive::list_hosts))
        .route(
            "/passive/hosts/{ip}/profile",
            get(passive::get_host_profile),
        )
        .route("/passive/domains", get(passive::list_domains))
        .route("/passive/urls", get(passive::list_urls))
        .route("/passive/certificates", get(passive::list_certificates))
        .route("/passive/services", get(passive::list_services))
        .route("/assets/{id}/networks", post(assets::add_network))
        .route(
            "/assets/{id}/networks/{network_id}",
            delete(assets::remove_network),
        )
        .route("/audit", get(audit::list_audit))
        .route(
            "/watchlist/targets",
            get(watchlist::list_targets).post(watchlist::create_target),
        )
        .route(
            "/watchlist/targets/{id}",
            put(watchlist::update_target).delete(watchlist::delete_target),
        )
        .route(
            "/watchlist/targets/{id}/hits",
            get(watchlist::get_target_hits),
        )
        .route(
            "/watchlist/groups",
            get(watchlist::list_groups).post(watchlist::create_group),
        )
        .route(
            "/watchlist/groups/{id}",
            put(watchlist::update_group).delete(watchlist::delete_group),
        )
        .route("/watchlist/export", get(watchlist::export_watchlist))
        .route("/watchlist/import", post(watchlist::import_watchlist))
        .route(
            "/settings",
            get(settings::get_settings)
                .patch(settings::patch_settings)
                .put(settings::replace_settings),
        )
        .route("/settings/apply", post(settings::apply_settings))
        .route("/settings/export", get(settings::export_settings))
        .route("/settings/import", post(settings::import_settings))
        .route("/settings/syslog/test", post(settings::test_syslog))
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route(
            "/auth/tokens",
            get(auth::list_tokens).post(auth::create_token),
        )
        .route("/auth/tokens/{id}", delete(auth::delete_token))
        .route("/users", get(users::list_users).post(users::create_user))
        .route("/users/{id}", patch(users::update_user))
        .route("/users/{id}/reset-password", post(users::reset_password))
        .route("/openapi.json", get(openapi_json))
        .fallback(api_fallback)
        .method_not_allowed_fallback(api_method_not_allowed)
        // Applied last so the fallback is gated too: an unauthenticated caller
        // learns nothing about which paths exist. Health, the contract and
        // login are exempt inside the middleware.
        .layer(middleware::from_fn_with_state(auth, auth::rbac::authorize))
}

/// JSON 404 for unknown paths under `/api`.
pub fn not_found_response(path: &str) -> Response {
    ApiError::not_found(format!("no route for {path}")).into_response()
}

async fn api_fallback(OriginalUri(uri): OriginalUri) -> Response {
    not_found_response(uri.path())
}

/// JSON 405 for an existing path called with an unsupported method.
async fn api_method_not_allowed(OriginalUri(uri): OriginalUri) -> Response {
    ApiError::method_not_allowed(format!("method not allowed for {}", uri.path())).into_response()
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

// --- shared query helpers -------------------------------------------------

/// Time limit for one ClickHouse operation in API handlers.
#[must_use]
pub(crate) fn query_timeout(state: &AppState) -> Duration {
    Duration::from_millis(state.config.storage.clickhouse.operation_timeout_ms.max(1))
}

/// Upper bound (seconds) for server-side `max_execution_time`.
pub(crate) const CH_MAX_EXECUTION_SECS: u64 = 8;
/// Server-side `max_threads` cap for bounded queries.
pub(crate) const CH_MAX_THREADS: u32 = 2;
/// Server-side `max_result_rows` cap for bounded queries.
pub(crate) const CH_MAX_RESULT_ROWS: u64 = 10_000;

/// Server-side `max_execution_time` seconds for a query: derived from the
/// remaining request budget, clamped to `1..=configured_max` where
/// `configured_max = clamp(ceil(operation_timeout_ms / 1000), 1, 8)`.
#[must_use]
pub(crate) fn clickhouse_execution_secs(operation_timeout_ms: u64, remaining_ms: u64) -> u64 {
    let configured_max = operation_timeout_ms
        .max(1)
        .div_ceil(1_000)
        .clamp(1, CH_MAX_EXECUTION_SECS);
    remaining_ms.max(1).div_ceil(1_000).clamp(1, configured_max)
}

/// Server-side resource limits appended to a bounded ClickHouse query, using
/// the remaining request budget for `max_execution_time`.
#[must_use]
pub(crate) fn clickhouse_query_settings_with_remaining(
    operation_timeout_ms: u64,
    remaining_ms: u64,
) -> String {
    let secs = clickhouse_execution_secs(operation_timeout_ms, remaining_ms);
    format!(
        " SETTINGS max_execution_time = {secs}, max_threads = {CH_MAX_THREADS}, \
         max_result_rows = {CH_MAX_RESULT_ROWS}"
    )
}

/// Server-side resource limits using the full configured operation timeout
/// (callers without a request-level budget, e.g. passive profile queries).
#[must_use]
pub(crate) fn clickhouse_query_settings(operation_timeout_ms: u64) -> String {
    clickhouse_query_settings_with_remaining(operation_timeout_ms, operation_timeout_ms)
}

/// Inclusive IPv6-form address range of one validated CIDR filter.
#[derive(Debug, Clone)]
pub(crate) struct CidrRange {
    /// Inclusive lower bound, IPv6 text.
    pub(crate) start: String,
    /// Inclusive upper bound, IPv6 text.
    pub(crate) end: String,
}

/// Parse one CIDR query parameter, rejecting empty input, invalid CIDRs and
/// zero-length prefixes. Uses the same canonicalization as asset enrichment.
pub(crate) fn parse_cidr_filter(field: &str, raw: &str) -> Result<CidrRange, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    let canonical = canonical_cidr(trimmed).map_err(|_| {
        ApiError::invalid_argument(field, format!("{field} must be a valid IPv4 or IPv6 CIDR"))
    })?;
    let prefix = canonical
        .split_once('/')
        .map(|(_, prefix)| prefix)
        .unwrap_or_default();
    if prefix == "0" {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not use a zero-length prefix"),
        ));
    }
    let (start, end) = ipv6_range(&canonical).map_err(|_| {
        ApiError::invalid_argument(field, format!("{field} must be a valid IPv4 or IPv6 CIDR"))
    })?;
    Ok(CidrRange { start, end })
}

/// Optional CIDR query parameter.
pub(crate) fn parse_cidr_param(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Option<CidrRange>, ApiError> {
    match params.get(field) {
        Some(raw) => parse_cidr_filter(field, raw).map(Some),
        None => Ok(None),
    }
}

/// Run one ClickHouse call under the configured timeout.
///
/// Three outcomes:
///
/// - success;
/// - a transport failure or a timeout, which means ClickHouse is down or too
///   slow and becomes 503 `unavailable` (PLAN.md appendix C) so the client
///   retries instead of treating it as a server bug;
/// - any other server error (bad SQL, schema mismatch), which is a 500 with the
///   detail only in the log.
///
/// The timeout is `storage.clickhouse.operation_timeout_ms`, so a request can
/// never hang on a stuck ClickHouse.
pub(crate) async fn timed<T>(
    state: &AppState,
    what: &str,
    work: impl std::future::Future<Output = Result<T, clickhouse::error::Error>>,
) -> Result<T, ApiError> {
    timed_with(query_timeout(state), what, work).await
}

/// Run one ClickHouse call under an explicit client-side time limit. Used by
/// request-level budgets so every query is bounded by the remaining deadline.
pub(crate) async fn timed_with<T>(
    limit: Duration,
    what: &str,
    work: impl std::future::Future<Output = Result<T, clickhouse::error::Error>>,
) -> Result<T, ApiError> {
    match timeout(limit, work).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(clickhouse_error(what, err)),
        Err(_) => Err(ApiError::unavailable(format!(
            "{what} timed out after {} ms",
            limit.as_millis()
        ))),
    }
}

/// Map a ClickHouse client error to the API envelope. Network failures and
/// ClickHouse-side timeouts become 503 `unavailable`; other errors are 500
/// with the detail logged only.
pub(crate) fn clickhouse_error(what: &str, err: clickhouse::error::Error) -> ApiError {
    match err {
        clickhouse::error::Error::Network(err) => {
            tracing::warn!(
                target: "sentinel::api",
                "{what}: ClickHouse is unreachable: {err}"
            );
            ApiError::unavailable("clickhouse is unavailable")
        }
        clickhouse::error::Error::TimedOut => {
            ApiError::unavailable(format!("{what}: ClickHouse timed out"))
        }
        clickhouse::error::Error::BadResponse(reason) if is_clickhouse_timeout(&reason) => {
            tracing::warn!(
                target: "sentinel::api",
                "{what}: ClickHouse query timed out: {reason}"
            );
            ApiError::unavailable(format!("{what}: ClickHouse timed out"))
        }
        other => ApiError::internal(what, &other),
    }
}

/// Whether a ClickHouse HTTP error body or exception message reports the
/// server-side `max_execution_time` timeout (exception code 159,
/// `TIMEOUT_EXCEEDED`).
fn is_clickhouse_timeout(reason: &str) -> bool {
    reason.contains("Code: 159.") || reason.contains("TIMEOUT_EXCEEDED")
}

/// One value bound to a `?` placeholder, in the order the placeholders appear.
#[derive(Debug, Clone)]
pub(crate) enum Bind {
    /// Microseconds since the Unix epoch.
    Micros(i64),
    /// Unsigned 64-bit integer.
    U64(u64),
    /// Unsigned 32-bit integer.
    U32(u32),
    /// Unsigned 16-bit integer.
    U16(u16),
    /// Unsigned 8-bit integer.
    U8(u8),
    /// Text.
    Text(String),
}

/// Apply all binds in order.
pub(crate) fn bind_all(
    mut query: clickhouse::query::Query,
    binds: Vec<Bind>,
) -> clickhouse::query::Query {
    for bind in binds {
        query = match bind {
            Bind::Micros(value) => query.bind(value),
            Bind::U64(value) => query.bind(value),
            Bind::U32(value) => query.bind(value),
            Bind::U16(value) => query.bind(value),
            Bind::U8(value) => query.bind(value),
            Bind::Text(value) => query.bind(value),
        };
    }
    query
}

/// Keyset cursor for SQLite tables whose ids are UUIDs: `"micros:uuid"`.
#[must_use]
pub(crate) fn encode_id_cursor(micros: i64, id: &str) -> String {
    format!("{micros}:{id}")
}

/// Parse `"micros:uuid"`.
pub(crate) fn parse_id_cursor(field: &str, raw: &str) -> Result<(i64, String), ApiError> {
    let invalid =
        || ApiError::invalid_argument(field, format!("{field} is not a valid cursor value"));
    let (micros, id) = raw.split_once(':').ok_or_else(invalid)?;
    let micros = micros.parse::<i64>().map_err(|_| invalid())?;
    if id.is_empty() {
        return Err(invalid());
    }
    Ok((micros, id.to_owned()))
}

/// RFC 3339 with milliseconds, the shape SQLite stores.
#[must_use]
pub(crate) fn sqlite_timestamp(micros: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp_micros(micros)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Millis, true))
}

/// `limit` from the query string with the default and bounds of appendix C.
pub(crate) fn parse_limit(params: &HashMap<String, String>, default: u32) -> Result<u32, ApiError> {
    let Some(raw) = params.get("limit") else {
        return Ok(default);
    };
    raw.parse::<u32>()
        .ok()
        .filter(|limit| (1..=MAX_LIMIT).contains(limit))
        .ok_or_else(|| {
            ApiError::invalid_argument(
                "limit",
                format!("limit must be an integer between 1 and {MAX_LIMIT}"),
            )
        })
}

/// Optional unsigned integer query parameter.
pub(crate) fn parse_u64(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Option<u64>, ApiError> {
    let Some(raw) = params.get(field) else {
        return Ok(None);
    };
    raw.parse::<u64>().map(Some).map_err(|_| {
        ApiError::invalid_argument(field, format!("{field} must be a positive integer"))
    })
}

/// Parse one RFC 3339 timestamp value with a field-specific error.
pub(crate) fn parse_time_value(field: &str, raw: &str) -> Result<DateTime<Utc>, ApiError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| {
            ApiError::invalid_argument(
                field,
                format!("{field} must be an RFC 3339 timestamp, e.g. 2026-12-14T03:04:05Z"),
            )
        })
}

/// Optional RFC 3339 timestamp query parameter.
pub(crate) fn parse_time(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Option<DateTime<Utc>>, ApiError> {
    let Some(raw) = params.get(field) else {
        return Ok(None);
    };
    parse_time_value(field, raw).map(Some)
}

/// Optional non-empty text query parameter.
pub(crate) fn parse_text(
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
    Ok(Some(trimmed.to_owned()))
}

/// Parse one IP address filter value and canonicalize it the same way asset
/// enrichment canonicalizes addresses: IPv4-mapped IPv6 becomes dotted IPv4
/// and IPv6 is rewritten to its canonical compressed form.
pub(crate) fn parse_ip_value(field: &str, raw: &str) -> Result<String, ApiError> {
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
    Ok(canonical_ip(address).to_string())
}

/// Optional IP address filter. The value is parsed and canonicalized the
/// same way asset enrichment canonicalizes addresses: IPv4-mapped IPv6
/// becomes dotted IPv4 and IPv6 is rewritten to its canonical compressed form.
pub(crate) fn parse_ip_filter(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Option<String>, ApiError> {
    let Some(raw) = params.get(field) else {
        return Ok(None);
    };
    parse_ip_value(field, raw).map(Some)
}

/// Optional port filter, 0-65535 (0 is the unset/missing port value).
pub(crate) fn parse_port_filter(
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

/// Optional non-empty text query parameter with a UTF-8 byte length limit.
pub(crate) fn parse_text_bounded(
    params: &HashMap<String, String>,
    field: &str,
    max_bytes: usize,
) -> Result<Option<String>, ApiError> {
    let Some(value) = parse_text(params, field)? else {
        return Ok(None);
    };
    if value.len() > max_bytes {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must be at most {max_bytes} UTF-8 bytes"),
        ));
    }
    Ok(Some(value))
}

/// Comma separated list of unsigned integers.
pub(crate) fn parse_u32_list(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Vec<u32>, ApiError> {
    parse_list(params, field)?
        .iter()
        .map(|raw| {
            raw.parse::<u32>().map_err(|_| {
                ApiError::invalid_argument(
                    field,
                    format!("{field} must be a comma separated list of integers"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()
}

/// Comma separated list of unsigned 8-bit integers.
pub(crate) fn parse_u8_list(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Vec<u8>, ApiError> {
    parse_list(params, field)?
        .iter()
        .map(|raw| {
            raw.parse::<u8>().map_err(|_| {
                ApiError::invalid_argument(
                    field,
                    format!("{field} must be a comma separated list of integers"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()
}

/// Comma separated list of strings.
pub(crate) fn parse_list(
    params: &HashMap<String, String>,
    field: &str,
) -> Result<Vec<String>, ApiError> {
    let Some(raw) = params.get(field) else {
        return Ok(Vec::new());
    };
    let values: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect();
    if values.is_empty() {
        return Err(ApiError::invalid_argument(
            field,
            format!("{field} must not be empty"),
        ));
    }
    Ok(values)
}

/// Render a timestamp the way every response does.
#[must_use]
pub(crate) fn rfc3339(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Render a timestamp with second precision (for config-ish values).
#[must_use]
pub(crate) fn rfc3339_secs(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Serialize a `u64` as a decimal string so JSON clients in JavaScript keep
/// every bit of a hash-sized value.
pub(crate) fn serialize_u64_as_string<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&value.to_string())
}

/// ClickHouse renders IPv4 addresses in their IPv4-mapped IPv6 form; convert
/// only genuine IPv4-mapped IPv6 addresses back to dotted IPv4. Native IPv6
/// addresses (including ones whose text starts with `::ffff:`, such as
/// `::ffff:1:2:3:4`) keep their original text.
#[must_use]
pub(crate) fn display_ip(raw: &str) -> String {
    if let Ok(IpAddr::V6(address)) = raw.parse::<IpAddr>()
        && let Some(ipv4) = address.to_ipv4_mapped()
    {
        return ipv4.to_string();
    }
    raw.to_owned()
}

/// Append one audit row for a write endpoint. Failures are logged, not
/// returned: the operation already happened.
pub(crate) async fn audit(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: &str,
    object_type: &str,
    object_id: Option<&str>,
) {
    audit_with_details(state, principal, ip, action, object_type, object_id, None).await;
}

/// Append one audit row with optional structured, non-secret details.
///
/// Details are sanitised and bounded by [`auth::audit::record_with_details`];
/// audit write failures are logged but never fail the completed operation,
/// matching [`audit`].
pub(crate) async fn audit_with_details(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: &str,
    object_type: &str,
    object_id: Option<&str>,
    details: Option<serde_json::Value>,
) {
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    auth::audit::record_best_effort_with_details(
        state.auth.pool(),
        actor,
        action,
        object_type,
        object_id,
        auth::audit::SUCCESS,
        Some(&ip.0),
        details.as_ref(),
    )
    .await;
}

// --- errors ---------------------------------------------------------------

/// An API error rendered in the PLAN.md appendix C envelope.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    field: Option<String>,
    retry_after: Option<u64>,
}

impl ApiError {
    /// 400 for a malformed query parameter or body.
    pub fn invalid_argument(field: &str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_argument",
            message: message.into(),
            field: Some(field.to_owned()),
            retry_after: None,
        }
    }

    /// 401 for a missing or invalid credential.
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 403 for an authenticated caller whose role is too low.
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 403 with the `csrf_failed` code for a cookie-authenticated write
    /// without a matching `X-CSRF-Token`.
    pub fn csrf_failed(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "csrf_failed",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 403 for an anonymous open-mode caller trying to manage real user
    /// credentials (which need a `users.id` foreign key).
    pub fn anonymous(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "anonymous",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 429 with a `Retry-After` header for a throttled login attempt.
    pub fn rate_limited(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            message: message.into(),
            field: None,
            retry_after: Some(retry_after_secs.max(1)),
        }
    }

    /// 404 for an unknown path or resource.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 405 for an existing path called with an unsupported method.
    pub fn method_not_allowed(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::METHOD_NOT_ALLOWED,
            code: "method_not_allowed",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 409 for a write that collides with existing state.
    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "conflict",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 409 for a write that collides with existing state, naming the field.
    pub fn conflict_field(field: &str, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "conflict",
            message: message.into(),
            field: Some(field.to_owned()),
            retry_after: None,
        }
    }

    /// 501 for a documented endpoint whose backend is not wired yet.
    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_IMPLEMENTED,
            code: "not_implemented",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 500 for a configuration apply that failed after validation; the
    /// previous configuration remains active and a rejected version is
    /// recorded.
    pub fn apply_failed(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "apply_failed",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 503 for a dependency that is down or too slow.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "unavailable",
            message: message.into(),
            field: None,
            retry_after: None,
        }
    }

    /// 503 when the privileged host-control helper rejected an NTP apply or
    /// resync; `message` is the sanitised helper reason.
    pub fn host_control_failed(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "host_control_failed",
            message: message.into(),
            field: None,
            retry_after: None,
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
            retry_after: None,
        }
    }

    /// HTTP status of the error.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Request field the error refers to, when one applies.
    #[must_use]
    pub fn field(&self) -> Option<&str> {
        self.field.as_deref()
    }

    /// Serialize this error in the standard `{"error":{...}}` envelope shape.
    /// Used by SSE `error` events which cannot reuse the HTTP error response.
    #[must_use]
    pub(crate) fn envelope_json(&self) -> serde_json::Value {
        serde_json::json!({
            "error": {
                "code": self.code,
                "message": self.message,
                "field": self.field,
            }
        })
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.field {
            Some(field) => write!(formatter, "{} ({}): {}", self.code, field, self.message),
            None => write!(formatter, "{}: {}", self.code, self.message),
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
        let mut response = (self.status, Json(body)).into_response();
        if let Some(seconds) = self.retry_after
            && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
    }
}

/// Pure classifier for SQLITE_BUSY / SQLITE_LOCKED result codes (including
/// extended codes) and messages.
pub(crate) fn is_busy_code(code: Option<&str>, message: &str) -> bool {
    if let Some(code) = code {
        let trimmed = code.trim();
        if let Ok(raw) = trimmed.parse::<i32>() {
            let primary = raw & 0xff;
            if primary == 5 || primary == 6 {
                return true;
            }
        }
        if trimmed.eq_ignore_ascii_case("SQLITE_BUSY")
            || trimmed.eq_ignore_ascii_case("SQLITE_LOCKED")
        {
            return true;
        }
    }
    message.contains("database is locked")
        || message.contains("database table is locked")
        || message.contains("database schema is locked")
}

fn is_busy_error(err: &sqlx::Error) -> bool {
    let Some(db) = err.as_database_error() else {
        return false;
    };
    is_busy_code(db.code().as_deref(), db.message())
}

/// Map a SQLite error: lock contention and connection-pool timeouts become
/// retryable 503 `unavailable`, everything else remains 500 internal (detail
/// logged only).
pub(crate) fn db_error(context: &str, err: &sqlx::Error) -> ApiError {
    if matches!(err, sqlx::Error::PoolTimedOut) {
        ApiError::unavailable(format!("{context}: SQLite pool timed out; retry"))
    } else if is_busy_error(err) {
        ApiError::unavailable(format!("{context}: SQLite is busy; retry"))
    } else {
        ApiError::internal(context, err)
    }
}

/// Machine readable error code plus a human readable message.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ErrorDetail {
    /// Stable code such as `invalid_argument`, `not_found` or `unavailable`.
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

// --- OpenAPI document -----------------------------------------------------

/// Adds the two authentication schemes to the generated document.
struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi
            .components
            .get_or_insert_with(utoipa::openapi::Components::new);
        components.add_security_scheme(
            "session_cookie",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(auth::SESSION_COOKIE))),
        );
        components.add_security_scheme(
            "bearer_token",
            SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build()),
        );
    }
}

/// The generated OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(title = "Sentinel API", version = env!("CARGO_PKG_VERSION")),
    modifiers(&SecurityAddon),
    paths(
        openapi_json,
        auth::login,
        auth::logout,
        auth::me,
        auth::list_tokens,
        auth::create_token,
        auth::delete_token,
        system::health,
        system::sensor,
        system_control::restart_sentinel,
        system_control::reload_suricata,
        system_control::get_operation,
        ntp::ntp_status,
        ntp::apply_ntp,
        ntp::resync_ntp,
        alerts::list_alerts,
        alerts::alert_timeseries,
        alert_groups::list_alert_groups,
        alert_groups::list_alert_group_events,
        alert_groups::set_alert_groups_state,
        alerts::batch_set_alert_state,
        alerts::get_alert,
        alerts::related_alerts,
        alerts::alert_timeline,
        alerts::export_alert,
        alerts::get_alert_raw,
        alerts::get_alert_payload,
        ai::get_ai_thread,
        ai::delete_ai_thread,
        ai::analyze_alert_ai,
        ai::ask_alert_ai,
        alerts::get_alert_state,
        alerts::set_alert_state,
        alerts::set_alert_state_post,
        dashboard::get_dashboard,
        overview::get_overview,
        pcap::list_pcap,
        pcap::download_pcap,
        rules::rules_status,
        rules::rule_sources,
        rules::rules_effectiveness,
        rules::list_rule_versions,
        rules::get_rule_version,
        rules::rule_version_diff,
        rules::update_rules,
        rules::rollback_rules,
        stream::alerts_stream,
        flows::list_flows,
        flows::list_events,
        suppressions::list_suppressions,
        suppressions::create_suppression,
        suppressions::delete_suppression,
        assets::list_assets,
        assets::get_asset,
        assets::get_asset_profile,
        assets::create_asset,
        assets::update_asset,
        assets::update_asset_patch,
        assets::delete_asset,
        assets::add_network,
        assets::remove_network,
        passive::list_hosts,
        passive::get_host_profile,
        passive::list_domains,
        passive::list_urls,
        passive::list_certificates,
        passive::list_services,
        audit::list_audit,
        watchlist::list_targets,
        watchlist::create_target,
        watchlist::update_target,
        watchlist::delete_target,
        watchlist::get_target_hits,
        watchlist::list_groups,
        watchlist::create_group,
        watchlist::update_group,
        watchlist::delete_group,
        watchlist::export_watchlist,
        watchlist::import_watchlist,
        settings::get_settings,
        settings::patch_settings,
        settings::replace_settings,
        settings::apply_settings,
        settings::export_settings,
        settings::import_settings,
        settings::test_syslog,
        users::list_users,
        users::create_user,
        users::update_user,
        users::reset_password
    ),
    components(schemas(
        ErrorDetail,
        ErrorResponse,
        system::HealthResponse,
        system::SensorResponse,
        system::CaptureStatus,
        system::IngestStatus,
        system::SpoolStatus,
        system::PcapStatus,
        system::StorageStatus,
        system::DiskStatus,
        system_control::ServiceOperationResponse,
        crate::service_control::ServiceAction,
        crate::service_control::ServiceOperationStatus,
        ntp::NtpStatusResponse,
        ntp::NtpApplyResponse,
        ntp::NtpResyncResponse,
        observe::ActiveAlert,
        observe::RulesSummary,
        observe::DiskTargetStatus,
        observe::MemcapReport,
        observe::ClickHouseStorageReport,
        observe::ClickHouseDiskReport,
        alerts::AlertItem,
        alerts::AlertListResponse,
        alert_groups::AlertGroupItem,
        alert_groups::AlertGroupListResponse,
        alert_groups::AlertGroupRule,
        alert_groups::AlertGroupEventItem,
        alert_groups::AlertGroupEventsResponse,
        alert_groups::AlertGroupKey,
        alert_groups::AlertGroupStateScope,
        alert_groups::AlertGroupStateRequest,
        alert_groups::AlertGroupStateItem,
        alert_groups::AlertGroupStateResponse,
        alerts::AlertRelatedResponse,
        alerts::AlertTimelineResponse,
        alerts::TimelineEntry,
        alerts::AlertStateResponse,
        alerts::AlertStateRequest,
        alerts::AlertBatchStateRequest,
        alerts::AlertBatchStateResponse,
        alerts::AlertTimeseriesResponse,
        alerts::AlertTimeseriesPoint,
        alerts::AlertSeverityCount,
        alerts::AlertExportReport,
        alerts::AlertExportRelated,
        alerts::AlertExportPcap,
        alerts::AlertRawResponse,
        alerts::AlertPayloadResponse,
        alerts::FlowSummary,
        ai::AlertAiMessage,
        ai::AlertAiVerdictEntry,
        ai::AlertAiThreadResponse,
        ai::AlertAiAnalyzeResponse,
        ai::AlertAiAskRequest,
        ai::AlertAiClearResponse,
        crate::ai::verdict::AlertAiVerdict,
        dashboard::DashboardResponse,
        dashboard::DashboardWindow,
        dashboard::Workbench,
        dashboard::StatusCount,
        dashboard::SourceRankItem,
        dashboard::TargetRankItem,
        dashboard::EventTypeStats,
        dashboard::TrendPoint,
        dashboard::RecentEvent,
        dashboard::SankeyData,
        dashboard::SankeyNode,
        dashboard::SankeyLink,
        overview::OverviewResponse,
        overview::OverviewWindow,
        overview::WindowPreset,
        overview::AlertOverview,
        overview::OverviewTrendPoint,
        overview::SignatureRankItem,
        overview::OverviewEventTypeItem,
        overview::PortCountItem,
        overview::TrafficOverview,
        overview::ProtocolTrafficItem,
        overview::TrafficTrendPoint,
        overview::EventsOverview,
        overview::EventTypeOverview,
        overview::EventValueCount,
        pcap::PcapListResponse,
        pcap::PcapItem,
        rules::RuleStatusResponse,
        rules::RuleSourceListResponse,
        rules::RuleSourceView,
        rules::RuleUpdateView,
        rules::RuleTaskView,
        rules::RuleActionResponse,
        rules::RuleEffectivenessWindow,
        rules::RuleEffectivenessDay,
        rules::RuleEffectivenessSummary,
        rules::RuleEffectivenessItem,
        rules::RuleEffectivenessResponse,
        rules::RuleVersionSourceSummary,
        rules::RuleVersionOverrides,
        rules::RuleVersionItem,
        rules::RuleVersionListResponse,
        rules::RuleVersionDetail,
        rules::RuleDiffCounts,
        rules::RuleDiffSide,
        rules::RuleDiffItem,
        rules::RuleDiffResponse,
        flows::FlowListResponse,
        flows::FlowItem,
        flows::EventListResponse,
        flows::EventItem,
        suppressions::SuppressionListResponse,
        suppressions::SuppressionItem,
        suppressions::SuppressionRequest,
        assets::AssetListResponse,
        assets::AssetView,
        assets::AssetNetworkView,
        assets::AssetRequest,
        assets::AssetNetworkRequest,
        assets::AssetProfileResponse,
        assets::AssetProfileWindow,
        assets::AssetProfileAlerts,
        assets::ProfileSeverityCount,
        assets::ProfileEventTypeCount,
        assets::ProfileSignatureItem,
        assets::ProfilePortItem,
        assets::ProfileTargetItem,
        assets::ProfileRecentAlert,
        assets::AssetProfileEvents,
        assets::ProfileEventKindStats,
        assets::ProfileRetention,
        passive::ManualAsset,
        passive::PassiveHost,
        passive::PassiveHostListResponse,
        passive::PassiveHostProfile,
        passive::PassiveHostIdentity,
        passive::PassiveHostTraffic,
        passive::PassiveHostGeo,
        passive::PassiveHostService,
        passive::PassiveHostDomain,
        passive::PassiveHostHttpSample,
        passive::PassiveHostTls,
        passive::PassiveHostAlerts,
        passive::PassiveSeverityCount,
        passive::PassiveStatusCount,
        passive::PassiveRuleSourceCount,
        passive::PassiveSignatureItem,
        passive::PassiveAlertSummary,
        passive::PassiveDomainItem,
        passive::PassiveDomainListResponse,
        passive::PassiveUrlItem,
        passive::PassiveUrlListResponse,
        passive::PassiveCertificateItem,
        passive::PassiveCertificateListResponse,
        passive::PassiveServiceItem,
        passive::PassiveServiceListResponse,
        audit::AuditListResponse,
        audit::AuditItem,
        watchlist::WatchTarget,
        watchlist::WatchTargetListResponse,
        watchlist::WatchHitsResponse,
        watchlist::WatchHitsTarget,
        watchlist::WatchHitsWindow,
        crate::watchlist::stats::WatchHitsAlerts,
        crate::watchlist::stats::WatchHitsTraffic,
        crate::watchlist::stats::WatchAlertSample,
        crate::watchlist::stats::WatchTrafficSample,
        crate::watchlist::stats::WatchSeverityCount,
        crate::watchlist::stats::WatchStatusCount,
        watchlist::WatchTargetRequest,
        watchlist::WatchTargetUpdateRequest,
        watchlist::WatchGroup,
        watchlist::WatchGroupListResponse,
        watchlist::WatchGroupRequest,
        watchlist::WatchGroupUpdateRequest,
        watchlist::WatchImportRequest,
        watchlist::WatchImportResponse,
        crate::watchlist::ImportIssue,
        crate::watchlist::WatchExportTarget,
        crate::watchlist::WatchExportFile,
        crate::watchlist::stats::WatchTargetStats,
        crate::watchlist::stats::WatchStatsMetric,
        settings::SettingsResponse,
        settings::SettingsRuleSource,
        settings::SettingsFileState,
        settings::SettingsFileHash,
        settings::SettingsLastApply,
        settings::SettingsApplyResponse,
        settings::SettingsExportResponse,
        crate::settings::SettingsPatch,
        crate::settings::SettingsImportRequest,
        settings::SyslogTestResponse,
        auth::LoginRequest,
        auth::SessionResponse,
        auth::MeResponse,
        auth::TokenListResponse,
        auth::TokenCreateRequest,
        auth::TokenCreatedResponse,
        auth::Role,
        auth::Scope,
        auth::TokenSummary,
        users::UserView,
        users::UserListResponse,
        users::UserCreateRequest,
        users::UserCreateResponse,
        users::UserUpdateRequest,
        users::ResetPasswordRequest,
        users::ResetPasswordResponse
    )),
    tags(
        (name = "system", description = "Process health, sensor metadata and service control"),
        (name = "alerts", description = "Suricata alerts stored in ClickHouse"),
        (name = "dashboard", description = "Cockpit aggregates over alerts"),
        (name = "overview", description = "Read-only overview aggregates for fixed time windows"),
        (name = "pcap", description = "Extracted per-flow captures"),
        (name = "rules", description = "Rule sources, versions and updates"),
        (name = "stream", description = "Server-sent events for new alerts"),
        (name = "events", description = "Flows and application-layer events"),
        (name = "suppressions", description = "Alert suppression rules"),
        (name = "assets", description = "Asset inventory used for enrichment"),
        (name = "passive", description = "被动发现"),
        (name = "audit", description = "Security-relevant actions"),
        (name = "watchlist", description = "Tracked targets, groups, import/export and hit stats"),
        (name = "settings", description = "Configuration desired state, apply, import/export and drift"),
        (name = "auth", description = "Local login, sessions and API tokens"),
        (name = "users", description = "Local user administration (admin only)")
    )
)]
pub struct ApiDoc;

/// The OpenAPI document, serialised by the `utoipa` types themselves so field
/// order follows the structs and the output is byte-for-byte reproducible.
pub fn openapi_document() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_defaults_and_bounds_are_enforced() {
        let empty = HashMap::new();
        assert_eq!(parse_limit(&empty, DEFAULT_LIMIT).unwrap(), 50);
        let one = HashMap::from([("limit".to_owned(), "1".to_owned())]);
        assert_eq!(parse_limit(&one, DEFAULT_LIMIT).unwrap(), 1);
        let max = HashMap::from([("limit".to_owned(), "500".to_owned())]);
        assert_eq!(parse_limit(&max, DEFAULT_LIMIT).unwrap(), 500);
        for bad in ["0", "501", "ten"] {
            let params = HashMap::from([("limit".to_owned(), bad.to_owned())]);
            assert!(parse_limit(&params, DEFAULT_LIMIT).is_err(), "{bad}");
        }
    }

    #[test]
    fn clickhouse_execution_secs_use_remaining_budget() {
        assert_eq!(clickhouse_execution_secs(60_000, 500), 1);
        assert_eq!(clickhouse_execution_secs(60_000, 3_500), 4);
        assert_eq!(clickhouse_execution_secs(60_000, 10_000), 8);
        assert_eq!(clickhouse_execution_secs(2_000, 5_000), 2);
        assert_eq!(clickhouse_execution_secs(1_500, 1_200), 2);
        assert!(
            clickhouse_query_settings_with_remaining(60_000, 500)
                .contains("max_execution_time = 1")
        );
        assert!(
            clickhouse_query_settings_with_remaining(2_000, 5_000)
                .contains("max_execution_time = 2")
        );
    }

    #[test]
    fn ipv4_mapped_addresses_are_rendered_as_dotted_quads() {
        assert_eq!(display_ip("::ffff:10.0.4.21"), "10.0.4.21");
        assert_eq!(display_ip("::ffff:c000:0201"), "192.0.2.1");
        // Native IPv6 must not have the `::ffff:` text prefix stripped.
        assert_eq!(display_ip("::ffff:1:2:3:4"), "::ffff:1:2:3:4");
        assert_eq!(display_ip("2001:db8::1"), "2001:db8::1");
        assert_eq!(display_ip("10.0.0.1"), "10.0.0.1");
        assert_eq!(display_ip("not-an-ip"), "not-an-ip");
    }

    #[test]
    fn lists_are_split_and_validated() {
        let params = HashMap::from([("severity".to_owned(), "1, 2".to_owned())]);
        assert_eq!(parse_u8_list(&params, "severity").unwrap(), vec![1, 2]);
        let empty = HashMap::from([("severity".to_owned(), " , ".to_owned())]);
        assert!(parse_u8_list(&empty, "severity").is_err());
        let bad = HashMap::from([("signature_id".to_owned(), "1,x".to_owned())]);
        assert!(parse_u32_list(&bad, "signature_id").is_err());
    }

    #[test]
    fn timestamps_are_parsed_as_rfc3339() {
        let params = HashMap::from([("from".to_owned(), "2026-12-14T03:04:05Z".to_owned())]);
        assert!(parse_time(&params, "from").unwrap().is_some());
        let bad = HashMap::from([("from".to_owned(), "yesterday".to_owned())]);
        assert!(parse_time(&bad, "from").is_err());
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
            "/api/v1/system/restart",
            "/api/v1/system/suricata/reload",
            "/api/v1/system/operations/{id}",
            "/api/v1/system/ntp/status",
            "/api/v1/system/ntp/apply",
            "/api/v1/system/ntp/resync",
            "/api/v1/alerts",
            "/api/v1/alerts/timeseries",
            "/api/v1/alerts/groups",
            "/api/v1/alerts/groups/events",
            "/api/v1/alerts/groups/state",
            "/api/v1/alerts/batch-state",
            "/api/v1/dashboard",
            "/api/v1/overview",
            "/api/v1/alerts/{alert_id}",
            "/api/v1/alerts/{alert_id}/related",
            "/api/v1/alerts/{alert_id}/timeline",
            "/api/v1/alerts/{alert_id}/export",
            "/api/v1/alerts/{alert_id}/raw",
            "/api/v1/alerts/{alert_id}/payload",
            "/api/v1/alerts/{alert_id}/ai",
            "/api/v1/alerts/{alert_id}/ai/analyze",
            "/api/v1/alerts/{alert_id}/ai/messages",
            "/api/v1/alerts/{alert_id}/state",
            "/api/v1/pcap",
            "/api/v1/pcap/{flow_id}",
            "/api/v1/rules",
            "/api/v1/rules/sources",
            "/api/v1/rules/effectiveness",
            "/api/v1/rules/versions",
            "/api/v1/rules/versions/{version}",
            "/api/v1/rules/versions/{version}/diff",
            "/api/v1/rules/update",
            "/api/v1/rules/rollback",
            "/api/v1/stream/alerts",
            "/api/v1/flows",
            "/api/v1/events/{event_type}",
            "/api/v1/suppressions",
            "/api/v1/suppressions/{id}",
            "/api/v1/assets",
            "/api/v1/assets/{id}",
            "/api/v1/assets/{id}/profile",
            "/api/v1/assets/{id}/networks",
            "/api/v1/passive/hosts",
            "/api/v1/passive/hosts/{ip}/profile",
            "/api/v1/passive/domains",
            "/api/v1/passive/urls",
            "/api/v1/passive/certificates",
            "/api/v1/passive/services",
            "/api/v1/audit",
            "/api/v1/watchlist/targets",
            "/api/v1/watchlist/targets/{id}",
            "/api/v1/watchlist/targets/{id}/hits",
            "/api/v1/watchlist/groups",
            "/api/v1/watchlist/groups/{id}",
            "/api/v1/watchlist/export",
            "/api/v1/watchlist/import",
            "/api/v1/settings",
            "/api/v1/settings/apply",
            "/api/v1/settings/export",
            "/api/v1/settings/import",
            "/api/v1/settings/syslog/test",
            "/api/v1/openapi.json",
            "/api/v1/auth/login",
            "/api/v1/auth/logout",
            "/api/v1/auth/me",
            "/api/v1/auth/tokens",
            "/api/v1/auth/tokens/{id}",
            "/api/v1/users",
            "/api/v1/users/{id}",
            "/api/v1/users/{id}/reset-password",
        ] {
            assert!(paths.contains_key(path), "missing {path}");
        }

        for schema in [
            "ServiceOperationResponse",
            "ServiceAction",
            "ServiceOperationStatus",
            "NtpStatusResponse",
            "NtpApplyResponse",
            "NtpResyncResponse",
        ] {
            assert!(
                doc["components"]["schemas"].get(schema).is_some(),
                "missing schema {schema}"
            );
        }
        let operation_props =
            &doc["components"]["schemas"]["ServiceOperationResponse"]["properties"];
        for field in [
            "id",
            "action",
            "status",
            "message",
            "started_at",
            "finished_at",
            "previous_uptime_seconds",
        ] {
            assert!(
                operation_props.get(field).is_some(),
                "ServiceOperationResponse missing {field}"
            );
        }
        let suppression_item = &doc["components"]["schemas"]["SuppressionItem"];
        assert!(
            suppression_item["properties"].get("weekdays").is_some(),
            "SuppressionItem missing weekdays"
        );
        assert_eq!(
            suppression_item["properties"]["weekdays"]["type"], "array",
            "SuppressionItem.weekdays must be an array"
        );
        assert_eq!(
            suppression_item["properties"]["weekdays"]["items"]["type"], "integer",
            "SuppressionItem.weekdays items must be integers"
        );
        assert_eq!(
            suppression_item["properties"]["weekdays"]["items"]["minimum"], 1,
            "SuppressionItem.weekdays minimum must be 1"
        );
        assert_eq!(
            suppression_item["properties"]["weekdays"]["items"]["maximum"], 7,
            "SuppressionItem.weekdays maximum must be 7"
        );
        for field in ["start_time", "end_time"] {
            assert!(
                suppression_item["properties"].get(field).is_some(),
                "SuppressionItem missing {field}"
            );
        }
        let suppression_request = &doc["components"]["schemas"]["SuppressionRequest"]["properties"];
        for field in ["weekdays", "start_time", "end_time"] {
            assert!(
                suppression_request.get(field).is_some(),
                "SuppressionRequest missing {field}"
            );
        }
        let request_weekdays = &suppression_request["weekdays"];
        assert_eq!(
            request_weekdays["items"]["type"], "integer",
            "SuppressionRequest.weekdays items must be integers"
        );
        assert_eq!(
            request_weekdays["items"]["minimum"], 1,
            "SuppressionRequest.weekdays minimum must be 1"
        );
        assert_eq!(
            request_weekdays["items"]["maximum"], 7,
            "SuppressionRequest.weekdays maximum must be 7"
        );
        let sensor_props = &doc["components"]["schemas"]["SensorResponse"]["properties"];
        assert_eq!(
            sensor_props["pcap_policy"]["$ref"], "#/components/schemas/PcapPolicyStatus",
            "SensorResponse.pcap_policy must reference PcapPolicyStatus"
        );
        let pcap_policy = &doc["components"]["schemas"]["PcapPolicyStatus"]["properties"];
        for field in [
            "mode",
            "configured_mode",
            "restart_required",
            "retention_days",
            "disk_high_watermark",
            "per_flow_max_bytes",
            "extract_before_sec",
            "extract_after_sec",
            "flows_dir",
            "flows_bytes",
            "flows_files",
            "flows_max_bytes",
            "ring_dir",
            "ring_bytes",
            "ring_files",
            "ring_budget_bytes",
            "ring_file_bytes",
            "ring_max_files",
            "ring_cleanup_enabled",
        ] {
            assert!(
                pcap_policy.get(field).is_some(),
                "PcapPolicyStatus missing {field}"
            );
        }
        let pcap_status = &doc["components"]["schemas"]["PcapStatus"]["properties"];
        for field in [
            "retention_ring_deleted_files",
            "retention_ring_deleted_bytes",
        ] {
            assert!(
                pcap_status.get(field).is_some(),
                "PcapStatus missing {field}"
            );
        }
        let patch_props = &doc["components"]["schemas"]["SettingsPatch"]["properties"];
        for field in [
            "pcap_mode",
            "pcap_ring_file_bytes",
            "pcap_ring_max_files",
            "pcap_ring_budget_bytes",
            "ai_enabled",
            "ai_base_url",
            "ai_model",
            "ai_timeout_secs",
            "ai_max_output_tokens",
            "ai_api_key",
        ] {
            assert!(
                patch_props.get(field).is_some(),
                "SettingsPatch missing {field}"
            );
        }
        let settings_props = &doc["components"]["schemas"]["SettingsResponse"]["properties"];
        for field in [
            "pcap_mode",
            "pcap_ring_file_bytes",
            "pcap_ring_max_files",
            "pcap_ring_budget_bytes",
            "ai_enabled",
            "ai_base_url",
            "ai_model",
            "ai_timeout_secs",
            "ai_max_output_tokens",
            "ai_api_key",
            "ai_api_key_configured",
        ] {
            assert!(
                settings_props.get(field).is_some(),
                "SettingsResponse missing {field}"
            );
        }
        let schemes = doc["components"]["securitySchemes"]
            .as_object()
            .expect("security schemes");
        assert_eq!(schemes["session_cookie"]["type"], "apiKey");
        assert_eq!(schemes["session_cookie"]["in"], "cookie");
        assert_eq!(schemes["session_cookie"]["name"], auth::SESSION_COOKIE);
        assert_eq!(schemes["bearer_token"]["type"], "http");
        assert_eq!(schemes["bearer_token"]["scheme"], "bearer");

        let alerts_security = &doc["paths"]["/api/v1/alerts"]["get"]["security"];
        assert_eq!(alerts_security[0]["session_cookie"], serde_json::json!([]));
        assert_eq!(alerts_security[1]["bearer_token"], serde_json::json!([]));
        let login_security = &doc["paths"]["/api/v1/auth/login"]["post"]["security"];
        assert_eq!(login_security, &serde_json::json!([{}]));

        let alert_id = &doc["components"]["schemas"]["AlertItem"]["properties"]["alert_id"];
        assert_eq!(alert_id["type"], "string", "alert_id must be a string");
        for (schema, field) in [
            ("AlertItem", "signature_zh"),
            ("AlertItem", "category_zh"),
            ("RecentEvent", "signature_zh"),
            ("RuleEffectivenessItem", "signature_zh"),
            ("ProfileSignatureItem", "signature_zh"),
            ("ProfileRecentAlert", "signature_zh"),
        ] {
            let property = &doc["components"]["schemas"][schema]["properties"][field];
            assert!(
                property["type"]
                    .as_array()
                    .is_some_and(|types| types.iter().any(|value| value == "string")
                        && types.iter().any(|value| value == "null")),
                "{schema}.{field} must be a nullable string: {property}"
            );
            let description = property["description"].as_str().unwrap_or_default();
            if field == "category_zh" {
                // Categories only come from the mapping table; there is no
                // signature-template fallback for them.
                assert!(
                    description.contains("未命中映射表")
                        && description.contains("前端回退英文原值"),
                    "{schema}.{field} must explain mapping fallback: {description}"
                );
            } else {
                assert!(
                    description.contains("精确映射未命中且内置签名模板未匹配")
                        && description.contains("前端回退英文原值"),
                    "{schema}.{field} must explain mapping/template fallback: {description}"
                );
            }
        }
        let flow_id = &doc["components"]["schemas"]["AlertItem"]["properties"]["flow_id"];
        assert_eq!(flow_id["type"], "string", "flow_id must be a string");
        for schema in [
            "TimelineEntry",
            "AlertTimelineResponse",
            "PcapItem",
            "FlowItem",
            "EventItem",
        ] {
            assert_eq!(
                doc["components"]["schemas"][schema]["properties"]["flow_id"]["type"], "string",
                "{schema}.flow_id must be a string"
            );
        }
        for path in [
            "/api/v1/alerts",
            "/api/v1/alerts/groups",
            "/api/v1/alerts/groups/events",
            "/api/v1/alerts/timeseries",
            "/api/v1/dashboard",
        ] {
            let params = doc["paths"][path]["get"]["parameters"]
                .as_array()
                .expect("parameters");
            for name in [
                "src_ip",
                "dst_ip",
                "dst_port",
                "proto",
                "asset_group",
                "host_compromised",
            ] {
                assert!(
                    params.iter().any(|parameter| parameter["name"] == name),
                    "{path} missing {name}"
                );
            }
            let dst_port = params
                .iter()
                .find(|parameter| parameter["name"] == "dst_port")
                .expect("dst_port parameter");
            assert_eq!(dst_port["schema"]["type"], "integer");
            assert_eq!(dst_port["schema"]["minimum"], 0);
            assert_eq!(dst_port["schema"]["maximum"], 65535);
            let host_compromised = params
                .iter()
                .find(|parameter| parameter["name"] == "host_compromised")
                .expect("host_compromised parameter");
            assert_eq!(host_compromised["schema"]["type"], "boolean");
        }
        for path in [
            "/api/v1/alerts",
            "/api/v1/alerts/groups",
            "/api/v1/alerts/groups/events",
            "/api/v1/alerts/timeseries",
        ] {
            let params = doc["paths"][path]["get"]["parameters"]
                .as_array()
                .expect("parameters");
            assert!(
                params.iter().any(|parameter| parameter["name"] == "status"),
                "{path} missing status"
            );
        }
        for path in [
            "/api/v1/alerts",
            "/api/v1/alerts/groups",
            "/api/v1/alerts/groups/events",
            "/api/v1/alerts/timeseries",
            "/api/v1/dashboard",
        ] {
            let params = doc["paths"][path]["get"]["parameters"]
                .as_array()
                .expect("parameters");
            assert!(
                params
                    .iter()
                    .any(|parameter| parameter["name"] == "asset_name"),
                "{path} missing asset_name"
            );
        }
        let timeseries_params = doc["paths"]["/api/v1/alerts/timeseries"]["get"]["parameters"]
            .as_array()
            .expect("timeseries parameters");
        let bucket = timeseries_params
            .iter()
            .find(|parameter| parameter["name"] == "bucket_seconds")
            .expect("bucket_seconds parameter");
        assert_eq!(bucket["schema"]["minimum"], 300);
        assert_eq!(bucket["schema"]["maximum"], 300);
        for field in [
            "triage_status",
            "assignee_id",
            "triage_updated_at",
            "host_compromised",
        ] {
            assert!(
                doc["components"]["schemas"]["AlertItem"]["properties"]
                    .get(field)
                    .is_some(),
                "AlertItem missing {field}"
            );
        }
        assert!(
            doc["components"]["schemas"]
                .get("AlertBatchStateRequest")
                .is_some(),
            "missing AlertBatchStateRequest"
        );
        assert!(
            doc["components"]["schemas"]
                .get("AlertExportReport")
                .is_some(),
            "missing AlertExportReport"
        );
        assert!(
            doc["components"]["schemas"]
                .get("AlertRawResponse")
                .is_some(),
            "missing AlertRawResponse"
        );
        assert!(
            doc["components"]["schemas"]
                .get("AlertPayloadResponse")
                .is_some(),
            "missing AlertPayloadResponse"
        );
        assert!(
            doc["components"]["schemas"].get("FlowSummary").is_some(),
            "missing FlowSummary"
        );
        assert!(
            doc["components"]["schemas"]["AlertItem"]["properties"]
                .get("flow_summary")
                .is_some(),
            "AlertItem missing flow_summary"
        );
        for field in [
            "bytes_toserver",
            "bytes_toclient",
            "packets_toserver",
            "packets_toclient",
            "flow_state",
            "flow_start",
            "flow_end",
            "src_ip",
            "dest_ip",
            "source",
        ] {
            assert!(
                doc["components"]["schemas"]["FlowSummary"]["properties"]
                    .get(field)
                    .is_some(),
                "FlowSummary missing {field}"
            );
        }
        for field in [
            "alert_id",
            "has_payload",
            "payload_printable",
            "payload",
            "payload_length",
            "has_response",
            "response_status",
            "response_content_type",
            "response_printable",
            "response_length",
            "response_truncated",
        ] {
            assert!(
                doc["components"]["schemas"]["AlertPayloadResponse"]["properties"]
                    .get(field)
                    .is_some(),
                "AlertPayloadResponse missing {field}"
            );
        }
        for field in [
            "signature",
            "signature_zh",
            "category",
            "action",
            "proto",
            "app_proto",
            "flow_state",
            "bytes_toserver",
            "bytes_toclient",
            "packets_toserver",
            "packets_toclient",
            "flow_start",
            "flow_end",
            "query",
            "query_type",
            "rcode",
            "answers",
            "method",
            "hostname",
            "uri",
            "status",
            "request_body_len",
            "response_body_len",
            "sni",
            "tls_version",
            "ja3",
            "ja4",
        ] {
            assert!(
                doc["components"]["schemas"]["TimelineEntry"]["properties"]
                    .get(field)
                    .is_some(),
                "TimelineEntry missing {field}"
            );
        }
        for schema in [
            "AlertGroupItem",
            "AlertGroupListResponse",
            "AlertGroupRule",
            "AlertGroupEventItem",
            "AlertGroupEventsResponse",
            "AlertGroupKey",
            "AlertGroupStateScope",
            "AlertGroupStateRequest",
            "AlertGroupStateItem",
            "AlertGroupStateResponse",
        ] {
            assert!(
                doc["components"]["schemas"].get(schema).is_some(),
                "missing {schema}"
            );
        }
        let group_props = doc["components"]["schemas"]["AlertGroupItem"]["properties"]
            .as_object()
            .expect("AlertGroupItem properties");
        for field in [
            "sensor_id",
            "src_ip",
            "dst_ip",
            "dst_port",
            "proto",
            "event_count",
            "alert_count",
            "first_ts",
            "last_ts",
            "severity",
            "triage_status",
            "triage_counts",
            "rules",
            "host_compromised",
        ] {
            assert!(
                group_props.contains_key(field),
                "AlertGroupItem missing {field}"
            );
        }
        assert_eq!(group_props["triage_counts"]["type"], "object");
        let scope_props = doc["components"]["schemas"]["AlertGroupStateScope"]["properties"]
            .as_object()
            .expect("AlertGroupStateScope properties");
        assert!(scope_props.contains_key("host_compromised"));
        let rule_props = doc["components"]["schemas"]["AlertGroupRule"]["properties"]
            .as_object()
            .expect("AlertGroupRule properties");
        for field in [
            "signature_id",
            "signature",
            "signature_zh",
            "rule_source",
            "count",
            "severity",
        ] {
            assert!(
                rule_props.contains_key(field),
                "AlertGroupRule missing {field}"
            );
        }
        assert_eq!(
            doc["components"]["schemas"]["AlertGroupListResponse"]["properties"]["total_groups"]["type"],
            "integer"
        );
        assert_eq!(
            doc["components"]["schemas"]["AlertGroupEventsResponse"]["properties"]["total_events"]
                ["type"],
            "integer"
        );
        let group_limit = doc["paths"]["/api/v1/alerts/groups"]["get"]["parameters"]
            .as_array()
            .expect("groups parameters")
            .iter()
            .find(|parameter| parameter["name"] == "limit")
            .expect("groups limit parameter");
        assert_eq!(group_limit["schema"]["minimum"], 1);
        assert_eq!(group_limit["schema"]["maximum"], 200);
        let event_limit = doc["paths"]["/api/v1/alerts/groups/events"]["get"]["parameters"]
            .as_array()
            .expect("events parameters")
            .iter()
            .find(|parameter| parameter["name"] == "limit")
            .expect("events limit parameter");
        assert_eq!(event_limit["schema"]["minimum"], 1);
        assert_eq!(event_limit["schema"]["maximum"], 100);
        let group_state_security = &doc["paths"]["/api/v1/alerts/groups/state"]["post"]["security"];
        assert_eq!(
            group_state_security[0]["session_cookie"],
            serde_json::json!([])
        );
        assert_eq!(
            group_state_security[1]["bearer_token"],
            serde_json::json!([])
        );
        let assert_string_param = |path: &str, method: &str, name: &str, location: &str| {
            let params = doc["paths"][path][method]["parameters"]
                .as_array()
                .expect("parameters");
            let parameter = params
                .iter()
                .find(|parameter| parameter["name"] == name && parameter["in"] == location)
                .unwrap_or_else(|| panic!("missing {path} {method} {location} {name}"));
            assert_eq!(
                parameter["schema"]["type"], "string",
                "{path} {method} {location} {name} must be a string"
            );
        };
        assert_string_param("/api/v1/pcap/{flow_id}", "get", "flow_id", "path");
        for name in ["flow_id", "alert_id"] {
            assert_string_param("/api/v1/pcap", "get", name, "query");
        }
        assert_string_param("/api/v1/flows", "get", "flow_id", "query");
        assert_string_param("/api/v1/events/{event_type}", "get", "flow_id", "query");
        let params_for = |path: &str| -> Vec<&serde_json::Value> {
            doc["paths"][path]["get"]["parameters"]
                .as_array()
                .expect("parameters")
                .iter()
                .collect()
        };
        for name in [
            "ip",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "port",
            "proto",
            "app_proto",
        ] {
            assert!(
                params_for("/api/v1/flows")
                    .iter()
                    .any(|parameter| parameter["name"] == name),
                "/api/v1/flows missing {name}"
            );
        }
        for name in [
            "ip", "src_ip", "dst_ip", "src_port", "dst_port", "port", "domain",
        ] {
            assert!(
                params_for("/api/v1/events/{event_type}")
                    .iter()
                    .any(|parameter| parameter["name"] == name),
                "/api/v1/events/{{event_type}} missing {name}"
            );
        }
        for path in ["/api/v1/flows", "/api/v1/events/{event_type}"] {
            for name in ["src_port", "dst_port", "port"] {
                let port = params_for(path)
                    .into_iter()
                    .find(|parameter| parameter["name"] == name)
                    .unwrap_or_else(|| panic!("{path} missing {name}"));
                assert_eq!(port["schema"]["type"], "integer", "{path} {name}");
                assert_eq!(port["schema"]["minimum"], 0, "{path} {name}");
                assert_eq!(port["schema"]["maximum"], 65535, "{path} {name}");
            }
        }
        assert_string_param("/api/v1/events/{event_type}", "get", "domain", "query");
        assert_string_param("/api/v1/alerts/{alert_id}", "get", "alert_id", "path");
        assert_string_param(
            "/api/v1/alerts/{alert_id}/related",
            "get",
            "alert_id",
            "path",
        );
        assert_string_param(
            "/api/v1/alerts/{alert_id}/timeline",
            "get",
            "alert_id",
            "path",
        );
        assert_string_param(
            "/api/v1/alerts/{alert_id}/payload",
            "get",
            "alert_id",
            "path",
        );
        for method in ["get", "patch", "post"] {
            assert_string_param(
                "/api/v1/alerts/{alert_id}/state",
                method,
                "alert_id",
                "path",
            );
        }
        let limit = &doc["paths"]["/api/v1/alerts"]["get"]["parameters"];
        let limit = limit
            .as_array()
            .expect("alert parameters")
            .iter()
            .find(|parameter| parameter["name"] == "limit")
            .expect("limit parameter");
        assert_eq!(limit["schema"]["minimum"], 1);
        assert_eq!(limit["schema"]["maximum"], 500);

        let effectiveness_params = params_for("/api/v1/rules/effectiveness");
        for name in [
            "days",
            "q",
            "source",
            "status",
            "enabled",
            "sensor_id",
            "sort",
            "order",
            "limit",
            "offset",
        ] {
            assert!(
                effectiveness_params
                    .iter()
                    .any(|parameter| parameter["name"] == name),
                "/api/v1/rules/effectiveness missing {name}"
            );
        }
        let days = effectiveness_params
            .iter()
            .find(|parameter| parameter["name"] == "days")
            .expect("days parameter");
        assert_eq!(days["schema"]["minimum"], 1);
        assert_eq!(days["schema"]["maximum"], 90);
        for path in [
            "/api/v1/rules/versions",
            "/api/v1/rules/versions/{version}/diff",
        ] {
            let params = params_for(path);
            for name in ["limit", "offset"] {
                assert!(
                    params.iter().any(|parameter| parameter["name"] == name),
                    "{path} missing {name}"
                );
            }
        }
        let diff_params = params_for("/api/v1/rules/versions/{version}/diff");
        for name in ["against", "change"] {
            assert!(
                diff_params
                    .iter()
                    .any(|parameter| parameter["name"] == name),
                "diff missing {name}"
            );
        }
        assert!(
            params_for("/api/v1/rules/versions/{version}")
                .iter()
                .any(|parameter| parameter["name"] == "version" && parameter["in"] == "path"),
            "version detail missing version path parameter"
        );
        for schema in [
            "RuleEffectivenessResponse",
            "RuleVersionListResponse",
            "RuleDiffResponse",
            "UserView",
            "UserListResponse",
            "UserCreateRequest",
            "UserCreateResponse",
            "UserUpdateRequest",
            "ResetPasswordRequest",
            "ResetPasswordResponse",
        ] {
            assert!(
                doc["components"]["schemas"].get(schema).is_some(),
                "missing {schema}"
            );
        }
        let user_view = &doc["components"]["schemas"]["UserView"]["properties"];
        for field in [
            "id",
            "username",
            "role",
            "disabled",
            "created_at",
            "updated_at",
        ] {
            assert!(user_view.get(field).is_some(), "UserView missing {field}");
        }
        assert!(
            user_view.get("password_hash").is_none(),
            "UserView must not expose password_hash"
        );
        let audit_item = &doc["components"]["schemas"]["AuditItem"]["properties"];
        assert!(
            audit_item.get("details").is_some(),
            "AuditItem must expose details"
        );
        let update_schema = &doc["components"]["schemas"]["UserUpdateRequest"];
        assert!(
            update_schema["description"]
                .as_str()
                .is_some_and(|text| text.contains("At least one")),
            "UserUpdateRequest description must state the at-least-one-field rule"
        );
        let reset_post = &doc["paths"]["/api/v1/users/{id}/reset-password"]["post"];
        assert!(
            !reset_post["requestBody"]["required"]
                .as_bool()
                .unwrap_or(false),
            "reset-password request body must be optional"
        );
        for (path, method) in [
            ("/api/v1/users", "get"),
            ("/api/v1/users", "post"),
            ("/api/v1/users/{id}", "patch"),
            ("/api/v1/users/{id}/reset-password", "post"),
        ] {
            assert!(
                doc["paths"][path].get(method).is_some(),
                "missing {method} {path}"
            );
        }

        let asset_list_params = params_for("/api/v1/assets");
        for name in ["limit", "cursor", "q"] {
            assert!(
                asset_list_params
                    .iter()
                    .any(|parameter| parameter["name"] == name),
                "/api/v1/assets missing {name}"
            );
        }
        assert!(
            doc["components"]["schemas"]["AssetListResponse"]["properties"]
                .get("next_cursor")
                .is_some(),
            "AssetListResponse missing next_cursor"
        );
        let profile_params = params_for("/api/v1/assets/{id}/profile");
        for name in ["days", "from", "to"] {
            assert!(
                profile_params
                    .iter()
                    .any(|parameter| parameter["name"] == name),
                "/api/v1/assets/{{id}}/profile missing {name}"
            );
        }
        let days = profile_params
            .iter()
            .find(|parameter| parameter["name"] == "days")
            .expect("profile days parameter");
        assert_eq!(days["schema"]["minimum"], 1);
        assert_eq!(days["schema"]["maximum"], 180);
        for schema in [
            "AssetProfileResponse",
            "AssetProfileWindow",
            "AssetProfileAlerts",
            "ProfileSeverityCount",
            "ProfileEventTypeCount",
            "ProfileSignatureItem",
            "ProfilePortItem",
            "ProfileTargetItem",
            "ProfileRecentAlert",
            "AssetProfileEvents",
            "ProfileEventKindStats",
            "ProfileRetention",
        ] {
            assert!(
                doc["components"]["schemas"].get(schema).is_some(),
                "missing {schema}"
            );
        }
        assert!(
            doc["components"]["schemas"]["AssetProfileResponse"]["properties"]
                .get("retention")
                .is_some(),
            "AssetProfileResponse missing retention"
        );
        assert_eq!(
            doc["components"]["schemas"]["ProfileRecentAlert"]["properties"]["alert_id"]["type"],
            "string",
            "ProfileRecentAlert.alert_id must be a string"
        );
        for path in [
            "/api/v1/passive/hosts",
            "/api/v1/passive/hosts/{ip}/profile",
            "/api/v1/passive/domains",
            "/api/v1/passive/urls",
            "/api/v1/passive/certificates",
            "/api/v1/passive/services",
        ] {
            let params = params_for(path);
            for name in ["days", "from", "to", "sensor_id"] {
                assert!(
                    params.iter().any(|parameter| parameter["name"] == name),
                    "{path} missing {name}"
                );
            }
        }
        for path in [
            "/api/v1/passive/hosts",
            "/api/v1/passive/domains",
            "/api/v1/passive/urls",
            "/api/v1/passive/certificates",
            "/api/v1/passive/services",
        ] {
            let params = params_for(path);
            assert!(
                params.iter().any(|parameter| parameter["name"] == "limit"),
                "{path} missing limit"
            );
            let limit = params
                .iter()
                .find(|parameter| parameter["name"] == "limit")
                .expect("passive limit parameter");
            assert_eq!(limit["schema"]["minimum"], 1);
            assert_eq!(limit["schema"]["maximum"], 200);
        }
        let passive_days = params_for("/api/v1/passive/hosts")
            .into_iter()
            .find(|parameter| parameter["name"] == "days")
            .expect("passive days");
        assert_eq!(passive_days["schema"]["maximum"], 30);
        let profile_days = params_for("/api/v1/passive/hosts/{ip}/profile")
            .into_iter()
            .find(|parameter| parameter["name"] == "days")
            .expect("passive profile days");
        assert_eq!(profile_days["schema"]["maximum"], 90);
        for path in [
            "/api/v1/passive/hosts",
            "/api/v1/passive/hosts/{ip}/profile",
            "/api/v1/passive/domains",
            "/api/v1/passive/urls",
            "/api/v1/passive/certificates",
            "/api/v1/passive/services",
        ] {
            let params = params_for(path);
            let from = params
                .iter()
                .find(|parameter| parameter["name"] == "from")
                .expect("from parameter");
            assert_eq!(from["schema"]["format"], "date-time", "{path} from format");
            let to = params
                .iter()
                .find(|parameter| parameter["name"] == "to")
                .expect("to parameter");
            assert_eq!(to["schema"]["format"], "date-time", "{path} to format");
            let sensor = params
                .iter()
                .find(|parameter| parameter["name"] == "sensor_id")
                .expect("sensor_id parameter");
            assert_eq!(
                sensor["schema"]["maxLength"], 128,
                "{path} sensor_id maxLength"
            );
        }
        for path in [
            "/api/v1/passive/hosts",
            "/api/v1/passive/domains",
            "/api/v1/passive/urls",
            "/api/v1/passive/certificates",
        ] {
            let params = params_for(path);
            let cursor = params
                .iter()
                .find(|parameter| parameter["name"] == "cursor")
                .expect("cursor parameter");
            assert_eq!(
                cursor["schema"]["maxLength"], 4096,
                "{path} cursor maxLength"
            );
        }
        for path in [
            "/api/v1/passive/hosts",
            "/api/v1/passive/domains",
            "/api/v1/passive/urls",
            "/api/v1/passive/certificates",
            "/api/v1/passive/services",
        ] {
            let params = params_for(path);
            let q = params
                .iter()
                .find(|parameter| parameter["name"] == "q")
                .expect("q parameter");
            assert_eq!(q["schema"]["maxLength"], 128, "{path} q maxLength");
        }
        for schema in [
            "ManualAsset",
            "PassiveHost",
            "PassiveHostListResponse",
            "PassiveHostProfile",
            "PassiveHostIdentity",
            "PassiveHostTraffic",
            "PassiveHostGeo",
            "PassiveHostService",
            "PassiveHostDomain",
            "PassiveHostHttpSample",
            "PassiveHostTls",
            "PassiveHostAlerts",
            "PassiveSeverityCount",
            "PassiveStatusCount",
            "PassiveRuleSourceCount",
            "PassiveSignatureItem",
            "PassiveAlertSummary",
            "PassiveDomainItem",
            "PassiveDomainListResponse",
            "PassiveUrlItem",
            "PassiveUrlListResponse",
            "PassiveCertificateItem",
            "PassiveCertificateListResponse",
            "PassiveServiceItem",
            "PassiveServiceListResponse",
        ] {
            assert!(
                doc["components"]["schemas"].get(schema).is_some(),
                "missing passive schema {schema}"
            );
        }
        for (schema, field) in [
            ("PassiveSignatureItem", "signature_zh"),
            ("PassiveAlertSummary", "signature_zh"),
        ] {
            let property = &doc["components"]["schemas"][schema]["properties"][field];
            assert!(
                property["type"]
                    .as_array()
                    .is_some_and(|types| types.iter().any(|value| value == "string")
                        && types.iter().any(|value| value == "null")),
                "{schema}.{field} must be a nullable string: {property}"
            );
        }
        assert_eq!(
            doc["components"]["schemas"]["PassiveAlertSummary"]["properties"]["alert_id"]["type"],
            "string",
            "PassiveAlertSummary.alert_id must be a string"
        );
        assert_eq!(
            doc["components"]["schemas"]["PassiveHost"]["properties"]["is_internal"]["type"],
            "boolean"
        );

        let overview_params = params_for("/api/v1/overview");
        let window = overview_params
            .iter()
            .find(|parameter| parameter["name"] == "window")
            .expect("overview window parameter");
        assert_eq!(window["schema"]["type"], "string");
        let preset_values = serde_json::json!(["1h", "24h", "7d"]);
        assert_eq!(
            window["schema"]["enum"], preset_values,
            "overview window parameter must be a strict enum"
        );
        assert!(
            !overview_params
                .iter()
                .any(|parameter| ["from", "to", "sensor_id", "severity"]
                    .contains(&parameter["name"].as_str().unwrap_or_default())),
            "/api/v1/overview must not document alert filters"
        );
        for schema in [
            "OverviewResponse",
            "OverviewWindow",
            "WindowPreset",
            "AlertOverview",
            "OverviewTrendPoint",
            "SignatureRankItem",
            "OverviewEventTypeItem",
            "PortCountItem",
            "TrafficOverview",
            "ProtocolTrafficItem",
            "TrafficTrendPoint",
            "EventsOverview",
            "EventTypeOverview",
            "EventValueCount",
        ] {
            assert!(
                doc["components"]["schemas"].get(schema).is_some(),
                "missing schema {schema}"
            );
        }
        let overview_window = &doc["components"]["schemas"]["OverviewWindow"]["properties"];
        for field in ["preset", "from", "to", "bucket_seconds"] {
            assert!(
                overview_window.get(field).is_some(),
                "OverviewWindow missing {field}"
            );
        }
        assert_eq!(
            overview_window["preset"]["type"], "string",
            "OverviewWindow.preset must be a string enum"
        );
        assert_eq!(
            overview_window["preset"]["enum"], preset_values,
            "OverviewWindow.preset must be a strict enum"
        );
        assert_eq!(
            doc["components"]["schemas"]["WindowPreset"]["type"], "string",
            "WindowPreset must be a string enum"
        );
        assert_eq!(
            doc["components"]["schemas"]["WindowPreset"]["enum"], preset_values,
            "WindowPreset must be a strict enum"
        );
        let alert_overview = &doc["components"]["schemas"]["AlertOverview"]["properties"];
        for field in [
            "total",
            "high",
            "compromised_hosts",
            "pending",
            "status_counts",
            "severity_distribution",
            "trend",
            "top_signatures",
            "top_event_types",
            "top_sources",
            "top_targets",
            "top_ports",
            "recent_high",
            "sankey",
        ] {
            assert!(
                alert_overview.get(field).is_some(),
                "AlertOverview missing {field}"
            );
        }
        let workbench = &doc["components"]["schemas"]["Workbench"]["properties"];
        assert!(
            workbench.get("compromised_hosts").is_some(),
            "Workbench missing compromised_hosts"
        );
        let severity_counts =
            &doc["components"]["schemas"]["OverviewTrendPoint"]["properties"]["severity_counts"];
        assert_eq!(severity_counts["type"], "array");
        assert_eq!(severity_counts["items"]["type"], "integer");
        let traffic_overview_schema = &doc["components"]["schemas"]["TrafficOverview"];
        let traffic_overview = &traffic_overview_schema["properties"];
        for field in ["flows", "bytes", "packets", "protocols", "trend"] {
            assert!(
                traffic_overview.get(field).is_some(),
                "TrafficOverview missing {field}"
            );
        }
        let traffic_overview_required = traffic_overview_schema["required"]
            .as_array()
            .expect("TrafficOverview.required must be an array");
        for field in ["flows", "bytes", "packets", "protocols", "trend"] {
            assert!(
                traffic_overview_required.iter().any(|entry| entry == field),
                "TrafficOverview.required missing {field}"
            );
        }
        let traffic_trend = &traffic_overview["trend"];
        assert_eq!(
            traffic_trend["type"], "array",
            "TrafficOverview.trend must be an array"
        );
        assert_eq!(
            traffic_trend["items"]["$ref"], "#/components/schemas/TrafficTrendPoint",
            "TrafficOverview.trend items must reference TrafficTrendPoint"
        );
        let traffic_trend_point_schema = &doc["components"]["schemas"]["TrafficTrendPoint"];
        let traffic_trend_point = &traffic_trend_point_schema["properties"];
        for field in ["bucket", "flows", "bytes"] {
            assert!(
                traffic_trend_point.get(field).is_some(),
                "TrafficTrendPoint missing {field}"
            );
        }
        assert_eq!(traffic_trend_point["bucket"]["type"], "string");
        assert_eq!(traffic_trend_point["flows"]["type"], "integer");
        assert_eq!(traffic_trend_point["flows"]["format"], "int64");
        assert_eq!(traffic_trend_point["bytes"]["type"], "integer");
        assert_eq!(traffic_trend_point["bytes"]["format"], "int64");
        let traffic_trend_required = traffic_trend_point_schema["required"]
            .as_array()
            .expect("TrafficTrendPoint.required must be an array");
        assert_eq!(
            traffic_trend_required.len(),
            3,
            "TrafficTrendPoint.required must list bucket, flows and bytes"
        );
        for field in ["bucket", "flows", "bytes"] {
            assert!(
                traffic_trend_required.iter().any(|entry| entry == field),
                "TrafficTrendPoint.required missing {field}"
            );
        }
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

    #[derive(Debug)]
    struct FakeDbError {
        code: &'static str,
        message: &'static str,
    }

    impl std::fmt::Display for FakeDbError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(self.message)
        }
    }

    impl std::error::Error for FakeDbError {}

    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            self.message
        }

        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some(std::borrow::Cow::Borrowed(self.code))
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    #[test]
    fn busy_and_locked_sqlite_codes_are_classified() {
        for code in [
            Some("5"),
            Some("6"),
            Some("517"),
            Some("262"),
            Some("SQLITE_BUSY"),
            Some("sqlite_locked"),
        ] {
            assert!(is_busy_code(code, "normal message"), "{code:?}");
        }
        for code in [
            Some("1"),
            Some("19"),
            Some("2067"),
            Some("SQLITE_ERROR"),
            None,
        ] {
            assert!(!is_busy_code(code, "some other error"), "{code:?}");
        }
        assert!(is_busy_code(None, "database is locked"));
        assert!(is_busy_code(None, "database table is locked"));
        assert!(is_busy_code(None, "database schema is locked"));
        assert!(!is_busy_code(None, "UNIQUE constraint failed"));
    }

    #[test]
    fn db_error_maps_busy_and_pool_timeout_to_503_and_others_to_500() {
        let busy = sqlx::Error::Database(Box::new(FakeDbError {
            code: "5",
            message: "database is locked",
        }));
        let busy_error = db_error("failed to read alert_state", &busy);
        assert_eq!(busy_error.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            busy_error.to_string(),
            "unavailable: failed to read alert_state: SQLite is busy; retry"
        );

        let locked = sqlx::Error::Database(Box::new(FakeDbError {
            code: "SQLITE_LOCKED",
            message: "database table is locked",
        }));
        assert_eq!(
            db_error("failed to read alert_state", &locked).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let timed_out = db_error("failed to acquire", &sqlx::Error::PoolTimedOut);
        assert_eq!(timed_out.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            timed_out.to_string(),
            "unavailable: failed to acquire: SQLite pool timed out; retry"
        );

        let other = sqlx::Error::Database(Box::new(FakeDbError {
            code: "1",
            message: "SQL logic error",
        }));
        let other_error = db_error("failed to read alert_state", &other);
        assert_eq!(other_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(other_error.to_string(), "internal: internal server error");

        let protocol = db_error("failed to read", &sqlx::Error::Protocol("boom".to_owned()));
        assert_eq!(
            protocol.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{protocol}"
        );
    }
}
