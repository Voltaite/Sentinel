//! Read-only configuration summary and the syslog test button (PLAN.md §7.4).
//!
//! Editing configuration from the API (draft → apply → rollback,
//! `config_versions`) is not implemented in this slice: `PATCH /settings`
//! answers 501 instead of writing a TOML file behind the operator's back. The
//! response is what the WebUI needs for a settings page that shows the current
//! values and tells the operator to edit the file and restart.

use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::server::AppState;

use super::ApiError;

/// One rule source in the read-only summary.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsRuleSource {
    /// Source name.
    pub name: String,
    /// Public URL (credentials and query strings stripped).
    pub url: String,
    /// Whether the source is switched on.
    pub enabled: bool,
}

/// `GET /api/v1/settings` response: a flat view of the hot-reloadable and
/// operationally interesting keys. Secrets are never included.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsResponse {
    /// `false`: this deployment has no writable settings path yet.
    pub editable: bool,
    /// Why `editable` is false and what to do instead.
    pub note: String,
    /// Configured `sensor.id`.
    pub sensor_id: String,
    /// Interface Suricata captures on.
    pub capture_interface: String,
    /// Configured capture engine.
    pub capture_mode: String,
    /// Ingest queue capacity in rows.
    pub ingest_queue_capacity: u64,
    /// Per-line EVE size cap.
    pub ingest_eve_max_line_bytes: u64,
    /// Whether PCAP extraction is on.
    pub pcap_enabled: bool,
    /// Directory extracted captures are written to.
    pub pcap_flows_dir: String,
    /// How long captures are kept.
    pub pcap_retention_days: u32,
    /// Total size budget for the capture directory.
    pub pcap_max_bytes: u64,
    /// Cap for one extracted flow capture.
    pub pcap_per_flow_max_bytes: u64,
    /// Whether the daily rule update scheduler runs.
    pub rules_enabled: bool,
    /// Version directory.
    pub rules_dir: String,
    /// Configured rule sources.
    pub rule_sources: Vec<SettingsRuleSource>,
    /// Whether syslog forwarding is on.
    pub syslog_enabled: bool,
    /// Collector host.
    pub syslog_host: String,
    /// Collector port.
    pub syslog_port: u16,
    /// `tls`, `tcp` or `udp`.
    pub syslog_protocol: String,
    /// Whether `/api/v1` requires a credential.
    pub auth_require_auth: bool,
    /// Session cookie lifetime.
    pub auth_session_ttl_minutes: u64,
    /// API token lifetime.
    pub auth_token_ttl_days: u64,
    /// ClickHouse endpoint with any userinfo stripped.
    pub storage_clickhouse_url: String,
    /// ClickHouse database.
    pub storage_database: String,
    /// Timeout every API query uses.
    pub storage_operation_timeout_ms: u64,
}

/// `POST /api/v1/settings/syslog/test` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SyslogTestResponse {
    /// Always `true`; a failure is an error response.
    pub sent: bool,
    /// Collector host the message went to.
    pub host: String,
    /// Collector port.
    pub port: u16,
    /// Transport used.
    pub protocol: String,
}

/// Current configuration, read-only.
#[utoipa::path(
    get,
    path = "/api/v1/settings",
    tag = "settings",
    responses(
        (status = 200, description = "Current configuration summary", body = SettingsResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may read settings", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_settings(State(state): State<AppState>) -> Json<SettingsResponse> {
    let config = &state.config;
    Json(SettingsResponse {
        editable: false,
        note: "配置热改尚未实现：修改 sentinel.toml 后重启 serve。".to_owned(),
        sensor_id: config.sensor.id.clone(),
        capture_interface: config.capture_interface().to_owned(),
        capture_mode: config.capture.mode.as_str().to_owned(),
        ingest_queue_capacity: config.ingest.queue_capacity,
        ingest_eve_max_line_bytes: config.ingest.eve_max_line_bytes,
        pcap_enabled: config.pcap.enabled,
        pcap_flows_dir: config.pcap.flows_dir.display().to_string(),
        pcap_retention_days: config.pcap.retention_days,
        pcap_max_bytes: config.pcap.max_bytes,
        pcap_per_flow_max_bytes: config.pcap.per_flow_max_bytes,
        rules_enabled: config.rules.enabled,
        rules_dir: config.rules.rules_dir.display().to_string(),
        rule_sources: config
            .rules
            .sources
            .iter()
            .map(|source| SettingsRuleSource {
                name: source.name.clone(),
                url: crate::rules::source::public_url(&source.url),
                enabled: source.enabled,
            })
            .collect(),
        syslog_enabled: config.syslog.enabled,
        syslog_host: config.syslog.host.clone(),
        syslog_port: config.syslog.port,
        syslog_protocol: config.syslog.protocol.as_str().to_owned(),
        auth_require_auth: config.auth.require_auth,
        auth_session_ttl_minutes: config.auth.session_ttl_minutes,
        auth_token_ttl_days: config.auth.token_ttl_days,
        storage_clickhouse_url: config.storage.clickhouse.display_url(),
        storage_database: config.storage.clickhouse.database.clone(),
        storage_operation_timeout_ms: config.storage.clickhouse.operation_timeout_ms,
    })
}

/// Writing configuration from the API is not implemented yet.
#[utoipa::path(
    patch,
    path = "/api/v1/settings",
    tag = "settings",
    responses(
        (status = 501, description = "Configuration hot-reload is not implemented", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change settings", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn patch_settings() -> Result<StatusCode, ApiError> {
    Err(ApiError::not_implemented(
        "configuration hot-reload is not implemented; edit sentinel.toml and restart serve",
    ))
}

/// Send one test message to the configured syslog collector.
///
/// Builds a throwaway [`crate::syslog::SyslogSender`] directly from the current
/// `[syslog]` section, so the test exercises exactly the TLS/transport settings
/// the forwarder would use without starting a second [`crate::syslog::SyslogService`]
/// (which would send an extra message when `send_test_on_start` is set). The
/// outcome (success or failure) is written to `audit_log` as the row's result.
#[utoipa::path(
    post,
    path = "/api/v1/settings/syslog/test",
    tag = "settings",
    responses(
        (status = 200, description = "Test message delivered", body = SyslogTestResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may test syslog", body = super::ErrorResponse),
        (status = 409, description = "syslog.enabled is false", body = super::ErrorResponse),
        (status = 503, description = "The collector could not be reached", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn test_syslog(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<Json<SyslogTestResponse>, ApiError> {
    if !state.config.syslog.enabled {
        return Err(ApiError::conflict(
            "syslog.enabled is false; enable the section and restart serve before testing",
        ));
    }

    let sender =
        crate::syslog::SyslogSender::test_sender(&state.config, Arc::clone(&state.telemetry))
            .ok_or_else(|| ApiError::unavailable("syslog forwarding is disabled"))?;

    let outcome = sender.send_test().await;
    let result = if outcome.is_ok() {
        crate::auth::audit::SUCCESS
    } else {
        crate::auth::audit::FAILURE
    };
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    crate::auth::audit::record_best_effort(
        state.auth.pool(),
        actor,
        "settings.syslog_test",
        "settings",
        Some("syslog"),
        result,
        Some(&ip.0),
    )
    .await;

    outcome.map_err(|err| ApiError::unavailable(format!("test message failed: {err:#}")))?;
    Ok(Json(SyslogTestResponse {
        sent: true,
        host: state.config.syslog.host.clone(),
        port: state.config.syslog.port,
        protocol: state.config.syslog.protocol.as_str().to_owned(),
    }))
}
