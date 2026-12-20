//! Configuration summary, desired-state editing, apply/rollback and versions
//! (PLAN.md §6.11, §7.4).
//!
//! All routes under `/api/v1/settings*` are admin-only (RBAC middleware) and
//! cookie-authenticated writes require the CSRF header. Secrets are write-only:
//! GET shows a `***` mask / configured flag, PATCH accepts new values or the
//! mask to keep the stored value, and audit rows never carry secret values.

use std::collections::HashMap;

use axum::Extension;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::server::AppState;
use crate::settings::{
    self, ApplyOutcome, FileDrift, FileHash, SECRET_CLICKHOUSE_PASSWORD, SECRET_MASK,
    SettingsError, SettingsImportRequest, SettingsPatch, VersionRecord,
};

use super::alerts::body_error;
use super::{ApiError, DEFAULT_LIMIT, parse_limit};

/// One rule source in the settings summary.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsRuleSource {
    /// Source name.
    pub name: String,
    /// Public URL: query strings and `user:pass@` userinfo are stripped. A
    /// `{auth_key}` URL template is kept literal and never literal-key masked;
    /// for a legacy URL without the placeholder, the configured auth key is
    /// masked as `***` within the path and query.
    pub url: String,
    /// Whether the source is switched on.
    pub enabled: bool,
    /// Configured payload format (`rules`, `tar.gz`, `feodo-csv` or `ip-list`).
    pub format: String,
    /// Whether a write-only `auth_key` is configured for this source.
    pub auth_key_configured: bool,
}

/// One generated file tracked by the last applied version and its drift.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsFileState {
    /// Absolute path of the generated file.
    pub path: String,
    /// SHA-256 recorded when the version was applied.
    pub expected_sha256: String,
    /// Current SHA-256 on disk, `null` when the file is missing.
    pub actual_sha256: Option<String>,
    /// Whether the file exists on disk.
    pub exists: bool,
    /// `true` when the file is missing or differs from the applied hash.
    pub drift: bool,
}

/// One generated file hash recorded by an applied version.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsFileHash {
    /// Absolute path of the generated file.
    pub path: String,
    /// Lower-case hex SHA-256.
    pub sha256: String,
}

/// One configuration version row.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsVersionItem {
    /// Row UUID.
    pub id: String,
    /// Monotonic version number.
    pub version: i64,
    /// `applied`, `superseded` or `rejected`.
    pub status: String,
    /// Line diff against the previous applied configuration.
    pub diff: String,
    /// Actor user id, when known.
    pub actor_id: Option<String>,
    /// Actor username, when known.
    pub actor_username: Option<String>,
    /// When the attempt was recorded, RFC 3339.
    pub created_at: String,
    /// When the row was last updated, RFC 3339.
    pub updated_at: String,
    /// Apply summary or rejection reason.
    pub status_message: Option<String>,
    /// Version this rollback/import was based on.
    pub source_version: Option<i64>,
    /// Generated files written by this version.
    pub files: Vec<SettingsFileHash>,
}

/// `GET /api/v1/settings/versions` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsVersionListResponse {
    /// Versions, newest first.
    pub items: Vec<SettingsVersionItem>,
}

/// `GET /api/v1/settings/versions/{version}` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsVersionDetail {
    /// Row UUID.
    pub id: String,
    /// Version number.
    pub version: i64,
    /// `applied`, `superseded` or `rejected`.
    pub status: String,
    /// Line diff against the previous applied configuration.
    pub diff: String,
    /// Actor user id, when known.
    pub actor_id: Option<String>,
    /// Actor username, when known.
    pub actor_username: Option<String>,
    /// When the attempt was recorded, RFC 3339.
    pub created_at: String,
    /// When the row was last updated, RFC 3339.
    pub updated_at: String,
    /// Apply summary or rejection reason.
    pub status_message: Option<String>,
    /// Version this rollback/import was based on.
    pub source_version: Option<i64>,
    /// Generated files written by this version.
    pub files: Vec<SettingsFileHash>,
    /// Sanitized non-secret TOML snapshot.
    pub config_toml: Option<String>,
    /// Secret keys configured when this version was applied.
    pub secret_keys: Vec<String>,
}

/// `GET /api/v1/settings` response: writable configuration summary.
///
/// Secret fields are returned only as a `***` mask or a configured boolean.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsResponse {
    /// `true`: configuration can be edited through `/api/v1/settings`.
    pub editable: bool,
    /// How to apply an edit.
    pub note: String,
    /// Configured `sensor.id`.
    pub sensor_id: String,
    /// Interface Suricata captures on.
    pub capture_interface: String,
    /// Configured capture engine.
    pub capture_mode: String,
    /// AF_PACKET threads.
    pub capture_threads: u32,
    /// Promiscuous mode.
    pub capture_promisc: bool,
    /// Capture ring directory.
    pub capture_ring_dir: String,
    /// Ingest queue capacity in rows.
    pub ingest_queue_capacity: u64,
    /// Per-line EVE size cap.
    pub ingest_eve_max_line_bytes: u64,
    /// UIDs allowed to connect to the EVE socket.
    pub ingest_accept_uids: Vec<u32>,
    /// Effective PCAP mode: `alerts`, `all` or `off`.
    pub pcap_mode: String,
    /// Whether PCAP extraction is on (effective mode is not `off`).
    pub pcap_enabled: bool,
    /// Directory extracted captures are written to.
    pub pcap_flows_dir: String,
    /// Explicit PCAP ring override, if any.
    pub pcap_ring_dir: Option<String>,
    /// How long captures are kept.
    pub pcap_retention_days: u32,
    /// Total size budget for the capture directory.
    pub pcap_max_bytes: u64,
    /// Stop extraction when the filesystem is this full.
    pub pcap_disk_high_watermark: f64,
    /// Cap for one extracted flow capture.
    pub pcap_per_flow_max_bytes: u64,
    /// Seconds kept before the trigger packet.
    pub pcap_extract_before_sec: u32,
    /// Seconds kept after the trigger packet.
    pub pcap_extract_after_sec: u32,
    /// Full-traffic ring flag (effective mode is `all`).
    pub pcap_full_capture_ring: bool,
    /// Per-file size limit rendered into pcap-log (bytes).
    pub pcap_ring_file_bytes: u64,
    /// Number of ring files Suricata keeps per worker.
    pub pcap_ring_max_files: u32,
    /// Retention budget for the ring directory (bytes).
    pub pcap_ring_budget_bytes: u64,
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
    /// Syslog facility name.
    pub syslog_facility: String,
    /// CA bundle path, if configured.
    pub syslog_tls_ca: Option<String>,
    /// Client certificate path, if configured.
    pub syslog_tls_cert: Option<String>,
    /// Client key path, if configured.
    pub syslog_tls_key: Option<String>,
    /// Syslog queue capacity.
    pub syslog_queue_capacity: u64,
    /// One send timeout in milliseconds.
    pub syslog_timeout_ms: u64,
    /// Detail URL template.
    pub syslog_alert_url_template: String,
    /// Send a test message on start.
    pub syslog_send_test_on_start: bool,
    /// Send attempts per message.
    pub syslog_retry_attempts: u32,
    /// First retry delay in milliseconds.
    pub syslog_retry_backoff_ms: u64,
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
    /// ClickHouse HTTP user.
    pub storage_clickhouse_user: String,
    /// Write-only ClickHouse password placeholder: `***` when configured, `""` otherwise.
    pub storage_clickhouse_password: String,
    /// Whether a ClickHouse password is configured.
    pub storage_clickhouse_password_configured: bool,
    /// Timeout every API query uses.
    pub storage_operation_timeout_ms: u64,
    /// ClickHouse flush interval.
    pub storage_clickhouse_flush_interval_ms: u64,
    /// ClickHouse flush batch size.
    pub storage_clickhouse_flush_max_rows: u64,
    /// Spool byte budget.
    pub storage_clickhouse_spool_max_bytes: u64,
    /// Spool file budget.
    pub storage_clickhouse_spool_max_files: u64,
    /// Spool directory.
    pub storage_clickhouse_spool_dir: String,
    /// GeoIP enrichment switch.
    pub geoip_enabled: bool,
    /// GeoIP database directory.
    pub geoip_dir: String,
    /// GeoIP warning threshold in days.
    pub geoip_warning_days: u32,
    /// Whether Sentinel manages host NTP configuration.
    pub ntp_enabled: bool,
    /// Ordered NTP servers configured for the host.
    pub ntp_servers: Vec<String>,
    /// Latest applied configuration version.
    pub applied_version: Option<i64>,
    /// Whether the desired state differs from the latest applied version.
    pub draft_pending: bool,
    /// Diff between the latest applied snapshot and the desired state.
    pub diff: String,
    /// Whether any generated file drifted from its applied hash.
    pub drift: bool,
    /// Per-file drift detail.
    pub drift_files: Vec<SettingsFileState>,
    /// Config keys whose applied change needs a process restart.
    pub needs_restart: Vec<String>,
    /// When the last version was applied, RFC 3339.
    pub last_applied_at: Option<String>,
}

/// `POST /api/v1/settings/apply` (and rollback/import) response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsApplyResponse {
    /// New version number.
    pub version: i64,
    /// `applied`.
    pub status: String,
    /// Diff against the previous applied configuration.
    pub diff: String,
    /// Config keys applied to live runtime components.
    pub applied_runtime: Vec<String>,
    /// Config keys whose change still needs a restart.
    pub needs_restart: Vec<String>,
    /// Generated files written by this version.
    pub files: Vec<SettingsFileHash>,
    /// Whether desired still differs from the applied version.
    pub draft_pending: bool,
    /// Drift state after apply (normally false).
    pub drift: bool,
    /// Per-file drift detail after apply.
    pub drift_files: Vec<SettingsFileState>,
    /// Human readable summary.
    pub message: String,
    /// Version restored by a rollback; `null` for apply/import.
    pub source_version: Option<i64>,
}

/// `POST /api/v1/settings/rollback` body.
#[derive(Debug, Clone, serde::Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SettingsRollbackRequest {
    /// Version to restore as desired state and apply as a new version.
    pub version: i64,
}

/// `GET /api/v1/settings/export` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsExportResponse {
    /// Export format marker.
    pub format: String,
    /// Export time, RFC 3339.
    pub exported_at: String,
    /// Applied version whose snapshot was exported, when one exists.
    pub version: Option<i64>,
    /// Sanitized non-secret TOML configuration.
    pub config_toml: String,
    /// Secret key names that were configured (values are never exported).
    pub secrets_configured: Vec<String>,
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

// --- mapping helpers ------------------------------------------------------

fn map_error(err: SettingsError) -> ApiError {
    match err {
        SettingsError::InvalidField { field, message } => {
            ApiError::invalid_argument(&field, message)
        }
        SettingsError::InvalidConfig { field, message } => {
            ApiError::invalid_argument(field.as_deref().unwrap_or("body"), message)
        }
        SettingsError::NotFound(message) => ApiError::not_found(message),
        SettingsError::Conflict(message) => ApiError::conflict(message),
        SettingsError::ApplyFailed(message) => {
            tracing::error!(target: "sentinel::api", "settings apply failed: {message}");
            ApiError::apply_failed("configuration apply failed; previous version preserved")
        }
        SettingsError::HostControl(message) => {
            tracing::warn!(target: "sentinel::api", "settings apply host control failed: {message}");
            ApiError::host_control_failed(message)
        }
        SettingsError::Internal(message) => {
            tracing::error!(target: "sentinel::api", "settings operation failed: {message}");
            ApiError::internal("settings operation failed", &message)
        }
    }
}

fn file_states(files: Vec<FileDrift>) -> Vec<SettingsFileState> {
    files
        .into_iter()
        .map(|file| SettingsFileState {
            path: file.path,
            expected_sha256: file.expected_sha256,
            actual_sha256: file.actual_sha256,
            exists: file.exists,
            drift: file.drift,
        })
        .collect()
}

fn file_hashes(files: Vec<FileHash>) -> Vec<SettingsFileHash> {
    files
        .into_iter()
        .map(|file| SettingsFileHash {
            path: file.path,
            sha256: file.sha256,
        })
        .collect()
}

fn version_item(record: VersionRecord) -> SettingsVersionItem {
    SettingsVersionItem {
        id: record.id,
        version: record.version,
        status: record.status,
        diff: record.diff,
        actor_id: record.actor_id,
        actor_username: record.actor_username,
        created_at: record.created_at,
        updated_at: record.updated_at,
        status_message: record.status_message,
        source_version: record.source_version,
        files: file_hashes(record.files),
    }
}

fn version_detail(record: VersionRecord) -> SettingsVersionDetail {
    SettingsVersionDetail {
        id: record.id,
        version: record.version,
        status: record.status,
        diff: record.diff,
        actor_id: record.actor_id,
        actor_username: record.actor_username,
        created_at: record.created_at,
        updated_at: record.updated_at,
        status_message: record.status_message,
        source_version: record.source_version,
        files: file_hashes(record.files),
        config_toml: record.config_toml,
        secret_keys: record.secret_keys,
    }
}

fn apply_response(outcome: ApplyOutcome) -> SettingsApplyResponse {
    SettingsApplyResponse {
        version: outcome.version,
        status: outcome.status,
        diff: outcome.diff,
        applied_runtime: outcome.applied_runtime,
        needs_restart: outcome.needs_restart,
        files: file_hashes(outcome.files),
        draft_pending: outcome.draft_pending,
        drift: outcome.drift.drift,
        drift_files: file_states(outcome.drift.files),
        message: outcome.message,
        source_version: outcome.source_version,
    }
}

fn settings_response(snapshot: settings::SettingsSnapshot) -> SettingsResponse {
    let config = &snapshot.desired;
    let password_configured = snapshot
        .desired_secret_keys
        .iter()
        .any(|key| key == SECRET_CLICKHOUSE_PASSWORD);
    SettingsResponse {
        editable: true,
        note: "PATCH / PUT /api/v1/settings 保存草稿，POST /api/v1/settings/apply 应用并生成版本；标为 needs_restart 的项需重启 serve。".to_owned(),
        sensor_id: config.sensor.id.clone(),
        capture_interface: config.capture_interface().to_owned(),
        capture_mode: config.capture.mode.as_str().to_owned(),
        capture_threads: config.capture.threads,
        capture_promisc: config.capture.promisc,
        capture_ring_dir: config.capture.ring_dir.display().to_string(),
        ingest_queue_capacity: config.ingest.queue_capacity,
        ingest_eve_max_line_bytes: config.ingest.eve_max_line_bytes,
        ingest_accept_uids: config.ingest.accept_uids.clone(),
        pcap_mode: config.pcap.effective_mode().as_str().to_owned(),
        pcap_enabled: config.pcap.effective_mode() != crate::config::PcapMode::Off,
        pcap_flows_dir: config.pcap.flows_dir.display().to_string(),
        pcap_ring_dir: config
            .pcap
            .ring_dir
            .as_ref()
            .map(|path| path.display().to_string()),
        pcap_retention_days: config.pcap.retention_days,
        pcap_max_bytes: config.pcap.max_bytes,
        pcap_disk_high_watermark: config.pcap.disk_high_watermark,
        pcap_per_flow_max_bytes: config.pcap.per_flow_max_bytes,
        pcap_extract_before_sec: config.pcap.extract_before_sec,
        pcap_extract_after_sec: config.pcap.extract_after_sec,
        pcap_full_capture_ring: config.pcap.effective_mode() == crate::config::PcapMode::All,
        pcap_ring_file_bytes: config.pcap.ring_file_bytes,
        pcap_ring_max_files: config.pcap.ring_max_files,
        pcap_ring_budget_bytes: config.pcap.ring_budget_bytes,
        rules_enabled: config.rules.enabled,
        rules_dir: config.rules.rules_dir.display().to_string(),
        rule_sources: config
            .rules
            .sources
            .iter()
            .map(|source| SettingsRuleSource {
                name: source.name.clone(),
                url: crate::rules::source::source_public_url(source),
                enabled: source.enabled,
                format: source.format.as_str().to_owned(),
                auth_key_configured: source
                    .auth_key
                    .as_deref()
                    .is_some_and(|key| !key.is_empty()),
            })
            .collect(),
        syslog_enabled: config.syslog.enabled,
        syslog_host: config.syslog.host.clone(),
        syslog_port: config.syslog.port,
        syslog_protocol: config.syslog.protocol.as_str().to_owned(),
        syslog_facility: settings::syslog_facility_name(config.syslog.facility).to_owned(),
        syslog_tls_ca: config
            .syslog
            .tls_ca
            .as_ref()
            .map(|path| path.display().to_string()),
        syslog_tls_cert: config
            .syslog
            .tls_cert
            .as_ref()
            .map(|path| path.display().to_string()),
        syslog_tls_key: config
            .syslog
            .tls_key
            .as_ref()
            .map(|path| path.display().to_string()),
        syslog_queue_capacity: config.syslog.queue_capacity,
        syslog_timeout_ms: config.syslog.timeout_ms,
        syslog_alert_url_template: config.syslog.alert_url_template.clone(),
        syslog_send_test_on_start: config.syslog.send_test_on_start,
        syslog_retry_attempts: config.syslog.retry_attempts,
        syslog_retry_backoff_ms: config.syslog.retry_backoff_ms,
        auth_require_auth: config.auth.require_auth,
        auth_session_ttl_minutes: config.auth.session_ttl_minutes,
        auth_token_ttl_days: config.auth.token_ttl_days,
        storage_clickhouse_url: config.storage.clickhouse.display_url(),
        storage_database: config.storage.clickhouse.database.clone(),
        storage_clickhouse_user: config.storage.clickhouse.user.clone(),
        storage_clickhouse_password: if password_configured {
            SECRET_MASK.to_owned()
        } else {
            String::new()
        },
        storage_clickhouse_password_configured: password_configured,
        storage_operation_timeout_ms: config.storage.clickhouse.operation_timeout_ms,
        storage_clickhouse_flush_interval_ms: config.storage.clickhouse.flush_interval_ms,
        storage_clickhouse_flush_max_rows: config.storage.clickhouse.flush_max_rows,
        storage_clickhouse_spool_max_bytes: config.storage.clickhouse.spool_max_bytes,
        storage_clickhouse_spool_max_files: config.storage.clickhouse.spool_max_files,
        storage_clickhouse_spool_dir: config.storage.clickhouse.spool_dir.display().to_string(),
        geoip_enabled: config.geoip.enabled,
        geoip_dir: config.geoip.dir.display().to_string(),
        geoip_warning_days: config.geoip.warning_days,
        ntp_enabled: config.ntp.enabled,
        ntp_servers: config.ntp.servers.clone(),
        applied_version: snapshot.applied_version,
        draft_pending: snapshot.draft_pending,
        diff: snapshot.diff,
        drift: snapshot.drift.drift,
        drift_files: file_states(snapshot.drift.files),
        needs_restart: snapshot.needs_restart,
        last_applied_at: snapshot.last_apply.map(|record| record.updated_at),
    }
}

async fn audit_settings(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: &str,
    object_id: Option<&str>,
    result: &str,
) {
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    crate::auth::audit::record_best_effort(
        state.auth.pool(),
        actor,
        action,
        "settings",
        object_id,
        result,
        Some(&ip.0),
    )
    .await;
}

fn parse_regenerate(params: &HashMap<String, String>) -> Result<bool, ApiError> {
    let Some(raw) = params.get("regenerate") else {
        return Ok(false);
    };
    match raw.as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(ApiError::invalid_argument(
            "regenerate",
            "regenerate must be true or false",
        )),
    }
}

// --- handlers -------------------------------------------------------------

/// Current configuration summary, desired/applied state and drift.
#[utoipa::path(
    get,
    path = "/api/v1/settings",
    tag = "settings",
    responses(
        (status = 200, description = "Current configuration summary", body = SettingsResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may read settings", body = super::ErrorResponse),
        (status = 500, description = "SQLite read failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_settings(
    State(state): State<AppState>,
) -> Result<Json<SettingsResponse>, ApiError> {
    let snapshot = settings::current_snapshot(state.auth.pool(), &state.config, &state.settings)
        .await
        .map_err(map_error)?;
    Ok(Json(settings_response(snapshot)))
}

async fn patch_impl(
    state: AppState,
    principal: Principal,
    ip: ClientIp,
    payload: Result<Json<SettingsPatch>, JsonRejection>,
) -> Result<Json<SettingsResponse>, ApiError> {
    let Json(patch) = match payload {
        Ok(payload) => payload,
        Err(rejection) => {
            audit_settings(&state, &principal, &ip, "settings.update", None, "failure").await;
            return Err(body_error(rejection));
        }
    };
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    match settings::patch_desired(state.auth.pool(), &state.config, &patch, actor).await {
        Ok(snapshot) => {
            audit_settings(&state, &principal, &ip, "settings.update", None, "success").await;
            Ok(Json(settings_response(snapshot)))
        }
        Err(err) => {
            audit_settings(&state, &principal, &ip, "settings.update", None, "failure").await;
            Err(map_error(err))
        }
    }
}

/// Save a validated desired-state edit (partial merge); apply explicitly.
#[utoipa::path(
    patch,
    path = "/api/v1/settings",
    tag = "settings",
    request_body = SettingsPatch,
    responses(
        (status = 200, description = "Desired state updated (draft, not yet applied)", body = SettingsResponse),
        (status = 400, description = "Invalid body or configuration value", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change settings", body = super::ErrorResponse),
        (status = 500, description = "SQLite or secret store failure", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn patch_settings(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<SettingsPatch>, JsonRejection>,
) -> Result<Json<SettingsResponse>, ApiError> {
    patch_impl(state, principal, ip, payload).await
}

/// Alias of PATCH for clients that send the whole editable document (PLAN §7.4).
#[utoipa::path(
    put,
    path = "/api/v1/settings",
    tag = "settings",
    request_body = SettingsPatch,
    responses(
        (status = 200, description = "Desired state updated (draft, not yet applied)", body = SettingsResponse),
        (status = 400, description = "Invalid body or configuration value", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may change settings", body = super::ErrorResponse),
        (status = 500, description = "SQLite or secret store failure", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn replace_settings(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<SettingsPatch>, JsonRejection>,
) -> Result<Json<SettingsResponse>, ApiError> {
    patch_impl(state, principal, ip, payload).await
}

/// Validate desired state, generate runtime files, record a version and apply.
#[utoipa::path(
    post,
    path = "/api/v1/settings/apply",
    tag = "settings",
    params(
        ("regenerate" = Option<bool>, Query, description = "Regenerate files even when no draft change is pending")
    ),
    responses(
        (status = 200, description = "Configuration applied", body = SettingsApplyResponse),
        (status = 400, description = "Invalid parameter or configuration", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may apply settings", body = super::ErrorResponse),
        (status = 500, description = "Apply failed; previous version preserved", body = super::ErrorResponse),
        (status = 503, description = "Applying the NTP configuration on the host failed; previous version preserved", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn apply_settings(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<SettingsApplyResponse>, ApiError> {
    let regenerate = match parse_regenerate(&params) {
        Ok(value) => value,
        Err(err) => {
            audit_settings(&state, &principal, &ip, "settings.apply", None, "failure").await;
            return Err(err);
        }
    };
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    match settings::apply_current(
        state.auth.pool(),
        &state.config,
        &state.settings,
        actor,
        regenerate,
    )
    .await
    {
        Ok(outcome) => {
            let version = outcome.version.to_string();
            audit_settings(
                &state,
                &principal,
                &ip,
                "settings.apply",
                Some(&version),
                "success",
            )
            .await;
            Ok(Json(apply_response(outcome)))
        }
        Err(err) => {
            audit_settings(&state, &principal, &ip, "settings.apply", None, "failure").await;
            Err(map_error(err))
        }
    }
}

/// Recent configuration versions, newest first.
#[utoipa::path(
    get,
    path = "/api/v1/settings/versions",
    tag = "settings",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500)
    ),
    responses(
        (status = 200, description = "Configuration versions", body = SettingsVersionListResponse),
        (status = 400, description = "Invalid limit", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may read settings", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_settings_versions(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<SettingsVersionListResponse>, ApiError> {
    let limit = parse_limit(&params, DEFAULT_LIMIT)?;
    let records = settings::list_versions(state.auth.pool(), &state.config, limit)
        .await
        .map_err(map_error)?;
    Ok(Json(SettingsVersionListResponse {
        items: records.into_iter().map(version_item).collect(),
    }))
}

/// One configuration version with its non-secret snapshot and diff.
#[utoipa::path(
    get,
    path = "/api/v1/settings/versions/{version}",
    tag = "settings",
    params(("version" = i64, Path, description = "Version number")),
    responses(
        (status = 200, description = "Configuration version", body = SettingsVersionDetail),
        (status = 400, description = "Version is not a number", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may read settings", body = super::ErrorResponse),
        (status = 404, description = "No such version", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_settings_version(
    State(state): State<AppState>,
    Path(version): Path<String>,
) -> Result<Json<SettingsVersionDetail>, ApiError> {
    let version = version
        .parse::<i64>()
        .map_err(|_| ApiError::invalid_argument("version", "version must be a positive integer"))?;
    if version <= 0 {
        return Err(ApiError::invalid_argument(
            "version",
            "version must be a positive integer",
        ));
    }
    let record = settings::get_version(state.auth.pool(), &state.config, version)
        .await
        .map_err(map_error)?;
    Ok(Json(version_detail(record)))
}

/// Restore desired state from an applied/superseded version and apply it.
#[utoipa::path(
    post,
    path = "/api/v1/settings/rollback",
    tag = "settings",
    request_body = SettingsRollbackRequest,
    responses(
        (status = 200, description = "Rollback applied as a new version", body = SettingsApplyResponse),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may roll back settings", body = super::ErrorResponse),
        (status = 404, description = "No such version", body = super::ErrorResponse),
        (status = 409, description = "Version is not applied/superseded", body = super::ErrorResponse),
        (status = 500, description = "Apply failed; previous version preserved", body = super::ErrorResponse),
        (status = 503, description = "Applying the NTP configuration on the host failed; previous version preserved", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn rollback_settings(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<SettingsRollbackRequest>, JsonRejection>,
) -> Result<Json<SettingsApplyResponse>, ApiError> {
    let Json(request) = match payload {
        Ok(payload) => payload,
        Err(rejection) => {
            audit_settings(
                &state,
                &principal,
                &ip,
                "settings.rollback",
                None,
                "failure",
            )
            .await;
            return Err(body_error(rejection));
        }
    };
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    let object_id = request.version.to_string();
    match settings::rollback(
        state.auth.pool(),
        &state.config,
        &state.settings,
        actor,
        request.version,
    )
    .await
    {
        Ok(outcome) => {
            audit_settings(
                &state,
                &principal,
                &ip,
                "settings.rollback",
                Some(&object_id),
                "success",
            )
            .await;
            Ok(Json(apply_response(outcome)))
        }
        Err(err) => {
            audit_settings(
                &state,
                &principal,
                &ip,
                "settings.rollback",
                Some(&object_id),
                "failure",
            )
            .await;
            Err(map_error(err))
        }
    }
}

/// Export the applied configuration as sanitized TOML (secrets are omitted).
#[utoipa::path(
    get,
    path = "/api/v1/settings/export",
    tag = "settings",
    responses(
        (status = 200, description = "Sanitized configuration export", body = SettingsExportResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may export settings", body = super::ErrorResponse),
        (status = 500, description = "SQLite read failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn export_settings(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<Json<SettingsExportResponse>, ApiError> {
    match settings::export_current(state.auth.pool(), &state.config).await {
        Ok(export) => {
            audit_settings(&state, &principal, &ip, "settings.export", None, "success").await;
            Ok(Json(SettingsExportResponse {
                format: export.format,
                exported_at: export.exported_at,
                version: export.version,
                config_toml: export.config_toml,
                secrets_configured: export.secrets_configured,
            }))
        }
        Err(err) => {
            audit_settings(&state, &principal, &ip, "settings.export", None, "failure").await;
            Err(map_error(err))
        }
    }
}

/// Validate an imported configuration, store it as desired state and apply it.
#[utoipa::path(
    post,
    path = "/api/v1/settings/import",
    tag = "settings",
    request_body = SettingsImportRequest,
    responses(
        (status = 200, description = "Imported configuration applied", body = SettingsApplyResponse),
        (status = 400, description = "Invalid TOML, secret key or configuration value", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may import settings", body = super::ErrorResponse),
        (status = 500, description = "Apply failed; previous version preserved", body = super::ErrorResponse),
        (status = 503, description = "Applying the NTP configuration on the host failed; previous version preserved", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn import_settings(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<SettingsImportRequest>, JsonRejection>,
) -> Result<Json<SettingsApplyResponse>, ApiError> {
    let Json(request) = match payload {
        Ok(payload) => payload,
        Err(rejection) => {
            audit_settings(&state, &principal, &ip, "settings.import", None, "failure").await;
            return Err(body_error(rejection));
        }
    };
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    match settings::import_config(
        state.auth.pool(),
        &state.config,
        &state.settings,
        actor,
        &request,
    )
    .await
    {
        Ok(outcome) => {
            let version = outcome.version.to_string();
            audit_settings(
                &state,
                &principal,
                &ip,
                "settings.import",
                Some(&version),
                "success",
            )
            .await;
            Ok(Json(apply_response(outcome)))
        }
        Err(err) => {
            audit_settings(&state, &principal, &ip, "settings.import", None, "failure").await;
            Err(map_error(err))
        }
    }
}

/// Send one test message to the configured syslog collector.
///
/// Builds a throwaway [`crate::syslog::SyslogSender`] directly from the
/// currently applied `[syslog]` section, so the test exercises exactly the
/// TLS/transport settings the forwarder uses without starting a second
/// service. The outcome (success or failure) is written to `audit_log`.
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
    let config = state.settings.applied_config();
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    if !config.syslog.enabled {
        crate::auth::audit::record_best_effort(
            state.auth.pool(),
            actor,
            "settings.syslog_test",
            "settings",
            Some("syslog"),
            crate::auth::audit::FAILURE,
            Some(&ip.0),
        )
        .await;
        return Err(ApiError::conflict(
            "syslog.enabled is false; apply a configuration with syslog enabled before testing",
        ));
    }

    let Some(sender) =
        crate::syslog::SyslogSender::test_sender(&config, std::sync::Arc::clone(&state.telemetry))
    else {
        crate::auth::audit::record_best_effort(
            state.auth.pool(),
            actor,
            "settings.syslog_test",
            "settings",
            Some("syslog"),
            crate::auth::audit::FAILURE,
            Some(&ip.0),
        )
        .await;
        return Err(ApiError::unavailable("syslog forwarding is disabled"));
    };

    let outcome = sender.send_test().await;
    let result = if outcome.is_ok() {
        crate::auth::audit::SUCCESS
    } else {
        crate::auth::audit::FAILURE
    };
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
        host: config.syslog.host.clone(),
        port: config.syslog.port,
        protocol: config.syslog.protocol.as_str().to_owned(),
    }))
}
