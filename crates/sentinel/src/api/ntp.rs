//! System NTP status and host control endpoints.
//!
//! - `GET /api/v1/system/ntp/status`: read host NTP status through the
//!   privileged control helper. Helper failures degrade to HTTP 200 with
//!   `available=false` and a sanitised `message`, so the settings page can
//!   still render.
//! - `POST /api/v1/system/ntp/apply`: push the currently applied NTP
//!   configuration to the host. Pending drafts must be applied first.
//! - `POST /api/v1/system/ntp/resync`: ask the host to resynchronise time.
//!
//! All three routes are admin-only. The two mutating routes share a
//! process-wide NTP gate (mutual exclusion with each other and with settings
//! apply) and cooldown ([`crate::service_control::ControlTimings::ntp_cooldown`]),
//! and are audited (`system.ntp_apply`, `system.ntp_resync`).

use axum::Extension;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;

use super::ApiError;
use crate::auth::{self, ClientIp, Principal};
use crate::server::AppState;
use crate::service_control::{ControlError, NtpStatusReport, StartError, sanitize_message};
use crate::settings::{self, SettingsError};

/// Audit object type used by the NTP control actions.
const AUDIT_OBJECT_TYPE: &str = "system";
/// Audit object id used by the NTP control actions.
const AUDIT_OBJECT_ID: &str = "ntp";

/// `GET /api/v1/system/ntp/status` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NtpStatusResponse {
    /// NTP service name on the host (`systemd-timesyncd`, ...), when known.
    pub service: Option<String>,
    /// Whether an NTP implementation/binary is available on the host.
    pub available: bool,
    /// Whether the NTP service is active.
    pub active: bool,
    /// Whether the host clock is synchronised, when known.
    pub synchronized: Option<bool>,
    /// Configured/current NTP server name, when known.
    pub server: Option<String>,
    /// Resolved address of the current NTP server, when known.
    pub server_address: Option<String>,
    /// Clock offset in milliseconds, when known.
    pub offset_ms: Option<f64>,
    /// Last successful synchronisation timestamp, when known.
    pub last_sync: Option<String>,
    /// Whether Sentinel manages the host NTP configuration.
    pub managed: bool,
    /// Optional human readable status/diagnostic message.
    pub message: Option<String>,
}

impl From<NtpStatusReport> for NtpStatusResponse {
    fn from(report: NtpStatusReport) -> Self {
        Self {
            service: report.service,
            available: report.available,
            active: report.active,
            synchronized: report.synchronized,
            server: report.server,
            server_address: report.server_address,
            offset_ms: report.offset_ms,
            last_sync: report.last_sync,
            managed: report.managed,
            message: report.message,
        }
    }
}

impl NtpStatusResponse {
    fn degraded(message: String) -> Self {
        Self {
            service: None,
            available: false,
            active: false,
            synchronized: None,
            server: None,
            server_address: None,
            offset_ms: None,
            last_sync: None,
            managed: false,
            message: Some(message),
        }
    }
}

/// `POST /api/v1/system/ntp/apply` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NtpApplyResponse {
    /// Always `true`; a failure is an error response.
    pub applied: bool,
    /// Whether NTP management is enabled in the pushed configuration.
    pub enabled: bool,
    /// Servers pushed to the host, in order.
    pub servers: Vec<String>,
}

/// `POST /api/v1/system/ntp/resync` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NtpResyncResponse {
    /// Always `true`; a failure is an error response.
    pub resynced: bool,
}

async fn record_audit(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: &str,
    result: &str,
    details: serde_json::Value,
) {
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    auth::audit::record_best_effort_with_details(
        state.auth.pool(),
        actor,
        action,
        AUDIT_OBJECT_TYPE,
        Some(AUDIT_OBJECT_ID),
        result,
        Some(&ip.0),
        Some(&details),
    )
    .await;
}

async fn reject_start(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: &str,
    error: StartError,
) -> Response {
    match error {
        StartError::RateLimited {
            reason,
            retry_after,
            message,
        } => {
            record_audit(
                state,
                principal,
                ip,
                action,
                auth::audit::RATE_LIMITED,
                serde_json::json!({
                    "outcome": "rate_limited",
                    "reason": reason,
                }),
            )
            .await;
            ApiError::rate_limited(message, retry_after).into_response()
        }
        StartError::Conflict { reason, message } => {
            record_audit(
                state,
                principal,
                ip,
                action,
                auth::audit::FAILURE,
                serde_json::json!({
                    "outcome": "busy",
                    "reason": reason,
                }),
            )
            .await;
            ApiError::conflict(message).into_response()
        }
    }
}

async fn reject_control_error(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: &str,
    error: ControlError,
) -> Response {
    match error {
        ControlError::Busy => {
            record_audit(
                state,
                principal,
                ip,
                action,
                auth::audit::FAILURE,
                serde_json::json!({
                    "outcome": "busy",
                    "reason": "helper_busy",
                }),
            )
            .await;
            ApiError::conflict(
                "service control is busy: an upgrade, rollback or other service operation is in progress",
            )
            .into_response()
        }
        ControlError::Unavailable(message) => {
            record_audit(
                state,
                principal,
                ip,
                action,
                auth::audit::FAILURE,
                serde_json::json!({
                    "outcome": "unavailable",
                    "reason": "control_unavailable",
                }),
            )
            .await;
            ApiError::unavailable(sanitize_message(&message)).into_response()
        }
        ControlError::Failed(message) => {
            let reason = sanitize_message(&message);
            record_audit(
                state,
                principal,
                ip,
                action,
                auth::audit::FAILURE,
                serde_json::json!({
                    "outcome": "failed",
                    "reason": reason,
                }),
            )
            .await;
            ApiError::host_control_failed(reason).into_response()
        }
    }
}

/// Host NTP status.
///
/// Helper/transport failures do not become 5xx: the response is HTTP 200 with
/// `available=false` and the sanitised reason in `message`.
#[utoipa::path(
    get,
    path = "/api/v1/system/ntp/status",
    tag = "system",
    responses(
        (status = 200, description = "Host NTP status (degraded with available=false on helper failure)", body = NtpStatusResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may read host NTP status", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn ntp_status(State(state): State<AppState>) -> Json<NtpStatusResponse> {
    let backend = state.control.backend();
    match backend.ntp_status().await {
        Ok(report) => Json(NtpStatusResponse::from(report)),
        Err(error) => {
            let message = match error {
                ControlError::Busy => "service control is busy".to_owned(),
                ControlError::Unavailable(message) | ControlError::Failed(message) => {
                    sanitize_message(&message)
                }
            };
            Json(NtpStatusResponse::degraded(message))
        }
    }
}

/// Push the currently applied NTP configuration to the host.
///
/// Refuses with 409 while a settings draft is pending. Helper failures map to
/// 503 (`host_control_failed` for a rejected command, `unavailable` for a
/// missing/unreachable helper) and a busy helper maps to 409.
#[utoipa::path(
    post,
    path = "/api/v1/system/ntp/apply",
    tag = "system",
    responses(
        (status = 200, description = "NTP configuration pushed to the host", body = NtpApplyResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may push NTP configuration", body = super::ErrorResponse),
        (status = 409, description = "A settings draft is pending or the helper is busy", body = super::ErrorResponse),
        (
            status = 429,
            description = "A recent NTP control request is still in cooldown",
            body = super::ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds before retrying"))
        ),
        (status = 503, description = "The control helper rejected the command or is unavailable", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn apply_ntp(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Response {
    const ACTION: &str = "system.ntp_apply";
    let gate = state.control.ntp_gate();
    let guard = match gate.try_lock_owned() {
        Ok(guard) => guard,
        Err(_) => {
            return reject_start(
                &state,
                &principal,
                &ip,
                ACTION,
                StartError::Conflict {
                    reason: "ntp_busy",
                    message: "another NTP operation is in progress; retry after it finishes"
                        .to_owned(),
                },
            )
            .await;
        }
    };
    // Read the applied config before begin_ntp so a pending-change conflict or
    // configuration-read failure does not consume the NTP cooldown.
    let config = match settings::ntp_config_for_push(
        state.auth.pool(),
        &state.config,
        &state.settings,
    )
    .await
    {
        Ok(config) => config,
        Err(SettingsError::Conflict(message)) => {
            drop(guard);
            record_audit(
                &state,
                &principal,
                &ip,
                ACTION,
                auth::audit::FAILURE,
                serde_json::json!({
                    "outcome": "conflict",
                    "reason": "pending_changes",
                }),
            )
            .await;
            return ApiError::conflict(message).into_response();
        }
        Err(err) => {
            drop(guard);
            record_audit(
                &state,
                &principal,
                &ip,
                ACTION,
                auth::audit::FAILURE,
                serde_json::json!({
                    "outcome": "failed",
                    "reason": "settings_read_failed",
                }),
            )
            .await;
            return ApiError::internal("cannot read NTP configuration", &err).into_response();
        }
    };
    if let Err(error) = state.control.begin_ntp() {
        drop(guard);
        return reject_start(&state, &principal, &ip, ACTION, error).await;
    }
    let backend = state.control.backend();
    let result = backend.apply_ntp(config.enabled, &config.servers).await;
    drop(guard);
    match result {
        Ok(()) => {
            record_audit(
                &state,
                &principal,
                &ip,
                ACTION,
                auth::audit::SUCCESS,
                serde_json::json!({
                    "outcome": "applied",
                    "enabled": config.enabled,
                    "server_count": config.servers.len(),
                }),
            )
            .await;
            (
                StatusCode::OK,
                Json(NtpApplyResponse {
                    applied: true,
                    enabled: config.enabled,
                    servers: config.servers,
                }),
            )
                .into_response()
        }
        Err(error) => reject_control_error(&state, &principal, &ip, ACTION, error).await,
    }
}

/// Force the host to resynchronise its clock.
#[utoipa::path(
    post,
    path = "/api/v1/system/ntp/resync",
    tag = "system",
    responses(
        (status = 200, description = "NTP resynchronisation requested", body = NtpResyncResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may resynchronise host time", body = super::ErrorResponse),
        (status = 409, description = "The helper is busy", body = super::ErrorResponse),
        (
            status = 429,
            description = "A recent NTP control request is still in cooldown",
            body = super::ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds before retrying"))
        ),
        (status = 503, description = "The control helper rejected the command or is unavailable", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn resync_ntp(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Response {
    const ACTION: &str = "system.ntp_resync";
    let gate = state.control.ntp_gate();
    let guard = match gate.try_lock_owned() {
        Ok(guard) => guard,
        Err(_) => {
            return reject_start(
                &state,
                &principal,
                &ip,
                ACTION,
                StartError::Conflict {
                    reason: "ntp_busy",
                    message: "another NTP operation is in progress; retry after it finishes"
                        .to_owned(),
                },
            )
            .await;
        }
    };
    if let Err(error) = state.control.begin_ntp() {
        drop(guard);
        return reject_start(&state, &principal, &ip, ACTION, error).await;
    }
    let backend = state.control.backend();
    let result = backend.resync_ntp().await;
    drop(guard);
    match result {
        Ok(()) => {
            record_audit(
                &state,
                &principal,
                &ip,
                ACTION,
                auth::audit::SUCCESS,
                serde_json::json!({ "outcome": "resynced" }),
            )
            .await;
            (StatusCode::OK, Json(NtpResyncResponse { resynced: true })).into_response()
        }
        Err(error) => reject_control_error(&state, &principal, &ip, ACTION, error).await,
    }
}
