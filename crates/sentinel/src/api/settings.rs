//! Configuration summary, desired-state editing, apply and export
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
use axum::extract::{Query, State};
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::server::AppState;
use crate::settings::{
    self, ApplyOutcome, FileDrift, FileHash, SECRET_AI_API_KEY, SECRET_CLICKHOUSE_PASSWORD,
    SECRET_MASK, SettingsError, SettingsImportRequest, SettingsPatch,
};

use super::ApiError;
use super::alerts::body_error;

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

/// One generated file tracked by the last applied configuration and its drift.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsFileState {
    /// Absolute path of the generated file.
    pub path: String,
    /// SHA-256 recorded when the configuration was applied.
    pub expected_sha256: String,
    /// Current SHA-256 on disk, `null` when the file is missing.
    pub actual_sha256: Option<String>,
    /// Whether the file exists on disk.
    pub exists: bool,
    /// `true` when the file is missing or differs from the applied hash.
    pub drift: bool,
}

/// One generated file hash recorded by an apply.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsFileHash {
    /// Absolute path of the generated file.
    pub path: String,
    /// Lower-case hex SHA-256.
    pub sha256: String,
}

/// Latest applied, rejected or superseded configuration attempt.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsLastApply {
    /// Internal row version number used to verify an apply result.
    pub version: i64,
    /// `applied`, `rejected` or `superseded`.
    pub status: String,
    /// Apply summary or rejection reason.
    pub message: Option<String>,
    /// Generated files written by this attempt.
    pub files: Vec<SettingsFileHash>,
    /// When this attempt was recorded, RFC 3339.
    pub at: String,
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
    /// Whether periodic behavior detection is enabled.
    pub behavior_enabled: bool,
    /// Behavior detection round interval in seconds.
    pub behavior_interval_secs: u64,
    /// Behavior detection lookback window in seconds.
    pub behavior_lookback_secs: u64,
    /// Behavior alert cooldown in seconds.
    pub behavior_cooldown_secs: u64,
    /// Per-query ClickHouse timeout for behavior detection.
    pub behavior_query_timeout_ms: u64,
    /// Maximum alerts per behavior round.
    pub behavior_max_alerts_per_run: u32,
    /// Beacon model switch.
    pub behavior_beacon_enabled: bool,
    /// Beacon minimum connections.
    pub behavior_beacon_min_connections: u32,
    /// Beacon maximum interval jitter.
    pub behavior_beacon_max_jitter: f64,
    /// DNS tunnel model switch.
    pub behavior_dns_tunnel_enabled: bool,
    /// DNS tunnel minimum queries.
    pub behavior_dns_tunnel_min_queries: u32,
    /// DNS tunnel minimum entropy.
    pub behavior_dns_tunnel_min_entropy: f64,
    /// Mining model switch.
    pub behavior_mining_enabled: bool,
    /// Mining minimum connections.
    pub behavior_mining_min_connections: u32,
    /// New-host/new-service and scan model switch.
    pub behavior_discovery_scan_enabled: bool,
    /// Scan minimum distinct ports.
    pub behavior_scan_min_ports: u32,
    /// Scan minimum distinct hosts.
    pub behavior_scan_min_hosts: u32,
    /// Scan aggregation window in seconds.
    pub behavior_scan_window_secs: u64,
    /// New-domain baseline model switch.
    pub behavior_new_domain_enabled: bool,
    /// New-ASN baseline model switch.
    pub behavior_new_asn_enabled: bool,
    /// New TLS fingerprint baseline model switch.
    pub behavior_new_fingerprint_enabled: bool,
    /// Self-signed certificate model switch.
    pub behavior_self_signed_enabled: bool,
    /// Long-lived large outbound exfiltration model switch.
    pub behavior_exfil_enabled: bool,
    /// Minimum flow duration for exfiltration in seconds.
    pub behavior_exfil_min_duration_secs: u64,
    /// Minimum outbound bytes for exfiltration.
    pub behavior_exfil_min_bytes: u64,
    /// Minimum outbound byte ratio for exfiltration.
    pub behavior_exfil_min_ratio: f64,
    /// Baseline warm-up window in seconds.
    pub behavior_baseline_seed_window_secs: u64,
    /// Whether Suricata anomaly alert ingestion is enabled.
    pub anomaly_enabled: bool,
    /// Accept Suricata `decode` anomaly events.
    pub anomaly_decode_enabled: bool,
    /// Accept Suricata `stream` anomaly events.
    pub anomaly_stream_enabled: bool,
    /// Accept Suricata `applayer` anomaly events.
    pub anomaly_applayer_enabled: bool,
    /// `anomaly.event` values ignored by ingest.
    pub anomaly_ignore_events: Vec<String>,
    /// Anomaly alert deduplication window in seconds.
    pub anomaly_dedupe_window_secs: u64,
    /// Maximum anomaly alerts per minute, `0` means unlimited.
    pub anomaly_max_alerts_per_minute: u32,
    /// Whether alert detail AI analysis is enabled.
    pub ai_enabled: bool,
    /// OpenAI-compatible chat/completions prefix (including `/v1`).
    pub ai_base_url: String,
    /// Provider model name.
    pub ai_model: String,
    /// Provider request timeout in seconds.
    pub ai_timeout_secs: u64,
    /// Maximum output tokens requested from the provider.
    pub ai_max_output_tokens: u32,
    /// Write-only AI provider API key placeholder: `***` when configured,
    /// `""` otherwise.
    pub ai_api_key: String,
    /// Whether a write-only AI provider API key is configured.
    pub ai_api_key_configured: bool,
    /// Internal applied version number, used to verify save results.
    pub applied_version: Option<i64>,
    /// Whether any generated file drifted from its applied hash.
    pub drift: bool,
    /// Per-file drift detail.
    pub drift_files: Vec<SettingsFileState>,
    /// Config keys whose applied change needs a process restart.
    pub needs_restart: Vec<String>,
    /// Latest configuration attempt record, if any.
    pub last_apply: Option<SettingsLastApply>,
}

/// `POST /api/v1/settings/apply` (and `/import`) response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsApplyResponse {
    /// Config keys applied to live runtime components.
    pub applied_runtime: Vec<String>,
    /// Config keys whose change still needs a restart.
    pub needs_restart: Vec<String>,
    /// Generated files written by this apply.
    pub files: Vec<SettingsFileHash>,
    /// Drift state after apply (normally false).
    pub drift: bool,
    /// Per-file drift detail after apply.
    pub drift_files: Vec<SettingsFileState>,
    /// Human readable summary.
    pub message: String,
}

/// `GET /api/v1/settings/export` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SettingsExportResponse {
    /// Export format marker.
    pub format: String,
    /// Export time, RFC 3339.
    pub exported_at: String,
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

fn apply_response(outcome: ApplyOutcome) -> SettingsApplyResponse {
    SettingsApplyResponse {
        applied_runtime: outcome.applied_runtime,
        needs_restart: outcome.needs_restart,
        files: file_hashes(outcome.files),
        drift: outcome.drift.drift,
        drift_files: file_states(outcome.drift.files),
        message: outcome.message,
    }
}

fn settings_response(snapshot: settings::SettingsSnapshot) -> SettingsResponse {
    let config = &snapshot.desired;
    let password_configured = snapshot
        .desired_secret_keys
        .iter()
        .any(|key| key == SECRET_CLICKHOUSE_PASSWORD);
    let ai_api_key_configured = snapshot
        .desired_secret_keys
        .iter()
        .any(|key| key == SECRET_AI_API_KEY);
    SettingsResponse {
        editable: true,
        note: "PATCH / PUT /api/v1/settings 保存配置更改，POST /api/v1/settings/apply 使更改生效；标为 needs_restart 的项需重启 serve。".to_owned(),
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
        behavior_enabled: config.behavior.enabled,
        behavior_interval_secs: config.behavior.interval_secs,
        behavior_lookback_secs: config.behavior.lookback_secs,
        behavior_cooldown_secs: config.behavior.cooldown_secs,
        behavior_query_timeout_ms: config.behavior.query_timeout_ms,
        behavior_max_alerts_per_run: config.behavior.max_alerts_per_run,
        behavior_beacon_enabled: config.behavior.beacon_enabled,
        behavior_beacon_min_connections: config.behavior.beacon_min_connections,
        behavior_beacon_max_jitter: config.behavior.beacon_max_jitter,
        behavior_dns_tunnel_enabled: config.behavior.dns_tunnel_enabled,
        behavior_dns_tunnel_min_queries: config.behavior.dns_tunnel_min_queries,
        behavior_dns_tunnel_min_entropy: config.behavior.dns_tunnel_min_entropy,
        behavior_mining_enabled: config.behavior.mining_enabled,
        behavior_mining_min_connections: config.behavior.mining_min_connections,
        behavior_discovery_scan_enabled: config.behavior.discovery_scan_enabled,
        behavior_scan_min_ports: config.behavior.scan_min_ports,
        behavior_scan_min_hosts: config.behavior.scan_min_hosts,
        behavior_scan_window_secs: config.behavior.scan_window_secs,
        behavior_new_domain_enabled: config.behavior.new_domain_enabled,
        behavior_new_asn_enabled: config.behavior.new_asn_enabled,
        behavior_new_fingerprint_enabled: config.behavior.new_fingerprint_enabled,
        behavior_self_signed_enabled: config.behavior.self_signed_enabled,
        behavior_exfil_enabled: config.behavior.exfil_enabled,
        behavior_exfil_min_duration_secs: config.behavior.exfil_min_duration_secs,
        behavior_exfil_min_bytes: config.behavior.exfil_min_bytes,
        behavior_exfil_min_ratio: config.behavior.exfil_min_ratio,
        behavior_baseline_seed_window_secs: config.behavior.baseline_seed_window_secs,
        anomaly_enabled: config.anomaly.enabled,
        anomaly_decode_enabled: config.anomaly.decode_enabled,
        anomaly_stream_enabled: config.anomaly.stream_enabled,
        anomaly_applayer_enabled: config.anomaly.applayer_enabled,
        anomaly_ignore_events: config.anomaly.ignore_events.clone(),
        anomaly_dedupe_window_secs: config.anomaly.dedupe_window_secs,
        anomaly_max_alerts_per_minute: config.anomaly.max_alerts_per_minute,
        ai_enabled: config.ai.enabled,
        ai_base_url: config.ai.base_url.clone(),
        ai_model: config.ai.model.clone(),
        ai_timeout_secs: config.ai.timeout_secs,
        ai_max_output_tokens: config.ai.max_output_tokens,
        ai_api_key: if ai_api_key_configured {
            SECRET_MASK.to_owned()
        } else {
            String::new()
        },
        ai_api_key_configured,
        applied_version: snapshot.applied_version,
        drift: snapshot.drift.drift,
        drift_files: file_states(snapshot.drift.files),
        needs_restart: snapshot.needs_restart,
        last_apply: snapshot.last_apply.map(|record| SettingsLastApply {
            version: record.version,
            status: record.status,
            message: record.status_message,
            files: file_hashes(record.files),
            at: record.created_at,
        }),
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

/// Current configuration summary, desired state and drift.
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
        (status = 200, description = "Configuration saved; apply with POST /api/v1/settings/apply", body = SettingsResponse),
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
        (status = 200, description = "Configuration saved; apply with POST /api/v1/settings/apply", body = SettingsResponse),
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

/// Validate desired state, generate runtime files and apply it.
#[utoipa::path(
    post,
    path = "/api/v1/settings/apply",
    tag = "settings",
    params(
        ("regenerate" = Option<bool>, Query, description = "Regenerate files even when no configuration change is pending")
    ),
    responses(
        (status = 200, description = "Configuration applied", body = SettingsApplyResponse),
        (status = 400, description = "Invalid parameter or configuration", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may apply settings", body = super::ErrorResponse),
        (status = 500, description = "Apply failed; previous configuration preserved", body = super::ErrorResponse),
        (status = 503, description = "Applying the NTP configuration on the host failed; previous configuration preserved", body = super::ErrorResponse)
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
            audit_settings(&state, &principal, &ip, "settings.apply", None, "success").await;
            Ok(Json(apply_response(outcome)))
        }
        Err(err) => {
            audit_settings(&state, &principal, &ip, "settings.apply", None, "failure").await;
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
        (status = 500, description = "Apply failed; previous configuration preserved", body = super::ErrorResponse),
        (status = 503, description = "Applying the NTP configuration on the host failed; previous configuration preserved", body = super::ErrorResponse)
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
            audit_settings(&state, &principal, &ip, "settings.import", None, "success").await;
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
