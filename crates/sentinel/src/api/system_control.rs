//! Administrative service control endpoints.
//!
//! - `POST /api/v1/system/restart`: restart `sentinel.service` through the
//!   root-side control helper (202 + watchdog in case the restart never
//!   happens).
//! - `POST /api/v1/system/suricata/reload`: reload Suricata rules, preferring
//!   the command socket and falling back to the helper when it is unreachable.
//! - `GET /api/v1/system/operations/{id}`: poll the in-process operation.
//!
//! All three routes are admin-only. Operations are serialised process-wide
//! and coordinate with rule updates through [`crate::rules::RulesLock`] and
//! the rule task slot.

use axum::Extension;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use tokio::time::sleep;
use tracing::warn;
use utoipa::ToSchema;

use super::ApiError;
use crate::auth::{self, ClientIp, Principal};
use crate::rules::RulesLock;
use crate::server::AppState;
use crate::service_control::{
    ControlError, OPERATION_RETRY_AFTER_SECS, ServiceAction, ServiceOperation,
    ServiceOperationStatus, StartError, release_guard, reload_suricata_with_fallback,
    sanitize_message,
};

/// Audit object type used by both service control actions.
const AUDIT_OBJECT_TYPE: &str = "system";

/// Response body of the three `/api/v1/system/*` endpoints.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ServiceOperationResponse {
    /// Operation id, also used in `Location`.
    pub id: String,
    /// `restart_sentinel` or `reload_suricata`.
    pub action: ServiceAction,
    /// `running`, `succeeded` or `failed`.
    pub status: ServiceOperationStatus,
    /// Readable technical reason when an operation failed; `null` otherwise.
    pub message: Option<String>,
    /// When the operation started (RFC 3339, seconds).
    pub started_at: String,
    /// When the operation finished (RFC 3339, seconds); `null` while running.
    pub finished_at: Option<String>,
    /// Uptime of the process before it was asked to restart; only present in
    /// the `POST /api/v1/system/restart` response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_uptime_seconds: Option<u64>,
}

impl From<ServiceOperation> for ServiceOperationResponse {
    fn from(operation: ServiceOperation) -> Self {
        Self {
            id: operation.id,
            action: operation.action,
            status: operation.status,
            message: operation.message,
            started_at: operation.started_at,
            finished_at: operation.finished_at,
            previous_uptime_seconds: None,
        }
    }
}

/// Best-effort failure audit when a handler or background task is dropped or
/// panics before reaching an explicit `disarm`. The spawned audit task runs on
/// the current Tokio runtime; if none is available the audit is skipped.
struct FailureAudit {
    pool: sqlx::SqlitePool,
    actor: Option<String>,
    source_ip: String,
    action: ServiceAction,
    id: String,
    reason: &'static str,
    armed: bool,
}

impl FailureAudit {
    fn new(
        state: &AppState,
        principal: &Principal,
        ip: &ClientIp,
        action: ServiceAction,
        id: String,
        reason: &'static str,
    ) -> Self {
        Self {
            pool: Clone::clone(state.auth.pool()),
            actor: (!principal.user_id.is_empty()).then(|| principal.user_id.clone()),
            source_ip: ip.0.clone(),
            action,
            id,
            reason,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for FailureAudit {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let pool = self.pool.clone();
        let actor = self.actor.clone();
        let source_ip = self.source_ip.clone();
        let action = self.action;
        let id = self.id.clone();
        let reason = self.reason;
        handle.spawn(async move {
            let details = serde_json::json!({
                "operation_id": id,
                "outcome": "failed",
                "reason": reason,
            });
            auth::audit::record_best_effort_with_details(
                &pool,
                actor.as_deref(),
                action.audit_action(),
                AUDIT_OBJECT_TYPE,
                Some(&id),
                auth::audit::FAILURE,
                Some(&source_ip),
                Some(&details),
            )
            .await;
        });
    }
}

async fn record_audit(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: ServiceAction,
    object_id: Option<&str>,
    result: &str,
    details: serde_json::Value,
) {
    let actor = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    auth::audit::record_best_effort_with_details(
        state.auth.pool(),
        actor,
        action.audit_action(),
        AUDIT_OBJECT_TYPE,
        object_id,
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
    action: ServiceAction,
    error: StartError,
) -> Response {
    let response: Response = match &error {
        StartError::Conflict { message, .. } => ApiError::conflict(message.clone()).into_response(),
        StartError::RateLimited {
            message,
            retry_after,
            ..
        } => ApiError::rate_limited(message.clone(), *retry_after).into_response(),
    };
    let result = if matches!(error, StartError::RateLimited { .. }) {
        auth::audit::RATE_LIMITED
    } else {
        auth::audit::FAILURE
    };
    record_audit(
        state,
        principal,
        ip,
        action,
        None,
        result,
        serde_json::json!({
            "operation_id": null,
            "outcome": error.outcome(),
            "reason": error.reason(),
        }),
    )
    .await;
    response
}

async fn reject_busy(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: ServiceAction,
    reason: &'static str,
    message: String,
) -> Response {
    record_audit(
        state,
        principal,
        ip,
        action,
        None,
        auth::audit::FAILURE,
        serde_json::json!({
            "operation_id": null,
            "outcome": "busy",
            "reason": reason,
        }),
    )
    .await;
    ApiError::conflict(message).into_response()
}

/// Check the rule task slot and take the rules lock, or audit the 409. The
/// caller drops its reservation guard on error, releasing the action slot.
async fn acquire_rules_lock(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: ServiceAction,
) -> Result<RulesLock, Response> {
    if let Some(task) = crate::api::rules::active_task() {
        return Err(reject_busy(
            state,
            principal,
            ip,
            action,
            "rule_task_running",
            format!("a rule {} is running (task {})", task.kind, task.id),
        )
        .await);
    }
    // Rule tasks and the scheduler keep using the startup `state.config`;
    // `rules.rules_dir` is not hot-applied, so the lock must be taken there.
    let rules_dir = state.config.rules.rules_dir.clone();
    match RulesLock::acquire(&rules_dir) {
        Ok(lock) => Ok(lock),
        Err(_) => Err(reject_busy(
            state,
            principal,
            ip,
            action,
            "rules_locked",
            "a rule update is in progress; retry after it finishes".to_owned(),
        )
        .await),
    }
}

/// Map a helper failure from the synchronous start phase to an HTTP error
/// (409 for busy, 503 for unavailable/failed) and write the matching audit.
async fn reject_control_error(
    state: &AppState,
    principal: &Principal,
    ip: &ClientIp,
    action: ServiceAction,
    error: ControlError,
    restart: bool,
) -> Response {
    match error {
        ControlError::Busy => {
            reject_busy(
                state,
                principal,
                ip,
                action,
                "helper_busy",
                "service control is busy: an upgrade, rollback or other service operation is in progress"
                    .to_owned(),
            )
            .await
        }
        ControlError::Unavailable(message) => {
            record_audit(
                state,
                principal,
                ip,
                action,
                None,
                auth::audit::FAILURE,
                serde_json::json!({
                    "operation_id": null,
                    "outcome": "unavailable",
                    "reason": "control_unavailable",
                }),
            )
            .await;
            ApiError::unavailable(sanitize_message(&message)).into_response()
        }
        ControlError::Failed(message) => {
            if restart {
                state.control.record_restart_failure();
            }
            record_audit(
                state,
                principal,
                ip,
                action,
                None,
                auth::audit::FAILURE,
                serde_json::json!({
                    "operation_id": null,
                    "outcome": "failed",
                    "reason": "control_failed",
                }),
            )
            .await;
            ApiError::unavailable(format!(
                "service control failed: {}",
                sanitize_message(&message)
            ))
            .into_response()
        }
    }
}

fn accepted_response(body: ServiceOperationResponse) -> Result<Response, ApiError> {
    let location = HeaderValue::from_str(&format!("/api/v1/system/operations/{}", body.id))
        .map_err(|err| ApiError::internal("invalid operation id for Location header", &err))?;
    let mut response = (StatusCode::ACCEPTED, Json(body)).into_response();
    response.headers_mut().insert(header::LOCATION, location);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    Ok(response)
}

/// Restart `sentinel.service`.
///
/// The helper acknowledges after taking the upgrade lock and restarts the
/// unit about two seconds later from outside this process's cgroup. The
/// operation is accepted with 202 and a watchdog marks it failed (and
/// releases the rules lock) if the process is still alive after the
/// configured timeout.
#[utoipa::path(
    post,
    path = "/api/v1/system/restart",
    tag = "system",
    responses(
        (
            status = 202,
            description = "Restart accepted; the process will exit shortly",
            body = ServiceOperationResponse,
            headers(
                ("Location" = String, description = "URL of the operation to poll"),
                ("Retry-After" = u64, description = "Seconds before polling the operation")
            )
        ),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may restart the service", body = super::ErrorResponse),
        (status = 409, description = "Another operation, a rule task or an upgrade is in progress", body = super::ErrorResponse),
        (
            status = 429,
            description = "A recent failed restart is still in cooldown",
            body = super::ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds before retrying the restart"))
        ),
        (status = 503, description = "The service control helper is unavailable", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn restart_sentinel(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Response {
    let action = ServiceAction::RestartSentinel;
    let mut reservation = match state.control.begin(action) {
        Ok(reservation) => reservation,
        Err(error) => return reject_start(&state, &principal, &ip, action, error).await,
    };
    let id = reservation.id().to_owned();
    let rules_lock = match acquire_rules_lock(&state, &principal, &ip, action).await {
        Ok(lock) => lock,
        Err(response) => {
            drop(reservation);
            return response;
        }
    };
    let ticket = match state.control.backend().begin_restart().await {
        Ok(ticket) => ticket,
        Err(error) => {
            drop(rules_lock);
            drop(reservation);
            return reject_control_error(&state, &principal, &ip, action, error, true).await;
        }
    };

    let operation = reservation.publish();
    let failure_audit = FailureAudit::new(
        &state,
        &principal,
        &ip,
        action,
        id.clone(),
        "operation_task_ended_unexpectedly",
    );
    record_audit(
        &state,
        &principal,
        &ip,
        action,
        Some(&operation.id),
        auth::audit::SUCCESS,
        serde_json::json!({
            "operation_id": operation.id,
            "outcome": "accepted",
        }),
    )
    .await;

    // The helper holds its lock and waits for `commit` before starting the
    // restart delay, so the accepted audit is durable before the restart can
    // begin. A failed commit still drops the connection, which the helper
    // treats like EOF (it restarts anyway); keep the accepted operation.
    if let Err(error) = ticket.commit().await {
        warn!(
            target: "sentinel::api",
            "restart helper commit failed after acknowledgement: {error:?}"
        );
    }

    let control = state.control.clone();
    let task_state = state.clone();
    let task_principal = principal;
    let task_ip = ip;
    let task_id = id;
    let watchdog = control.timings().restart_watchdog;
    tokio::spawn(async move {
        let _rules_lock = rules_lock;
        sleep(watchdog).await;
        if control.is_running(&task_id) {
            let message = format!(
                "Sentinel did not restart within {} seconds",
                watchdog.as_secs().max(1)
            );
            record_audit(
                &task_state,
                &task_principal,
                &task_ip,
                action,
                Some(&task_id),
                auth::audit::FAILURE,
                serde_json::json!({
                    "operation_id": task_id,
                    "outcome": "failed",
                    "reason": "watchdog_timeout",
                }),
            )
            .await;
            control.finish(&task_id, ServiceOperationStatus::Failed, Some(message));
        }
        reservation.disarm();
        failure_audit.disarm();
    });

    let mut body: ServiceOperationResponse = operation.into();
    body.previous_uptime_seconds = Some(state.started.elapsed().as_secs());
    match accepted_response(body) {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

/// Reload Suricata's rules.
///
/// Acquires the upgrade guard and the rules lock synchronously, then reloads
/// through the Suricata command socket in the background. Only an unreachable
/// socket (probe/connect failure) falls back to the helper's `reload-suricata`;
/// a rejected, timed-out or malformed command fails with Suricata's reason.
#[utoipa::path(
    post,
    path = "/api/v1/system/suricata/reload",
    tag = "system",
    responses(
        (
            status = 202,
            description = "Reload accepted and running",
            body = ServiceOperationResponse,
            headers(
                ("Location" = String, description = "URL of the operation to poll"),
                ("Retry-After" = u64, description = "Seconds before polling the operation")
            )
        ),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may reload Suricata rules", body = super::ErrorResponse),
        (status = 409, description = "Another operation, a rule task or an upgrade is in progress", body = super::ErrorResponse),
        (
            status = 429,
            description = "A recent reload is still in cooldown",
            body = super::ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds before retrying the reload"))
        ),
        (status = 503, description = "The service control helper is unavailable", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn reload_suricata(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Response {
    let action = ServiceAction::ReloadSuricata;
    let mut reservation = match state.control.begin(action) {
        Ok(reservation) => reservation,
        Err(error) => return reject_start(&state, &principal, &ip, action, error).await,
    };
    let id = reservation.id().to_owned();
    let rules_lock = match acquire_rules_lock(&state, &principal, &ip, action).await {
        Ok(lock) => lock,
        Err(response) => {
            drop(reservation);
            return response;
        }
    };
    let backend = state.control.backend();
    let guard = match backend.guard_upgrade().await {
        Ok(guard) => guard,
        Err(error) => {
            drop(rules_lock);
            drop(reservation);
            return reject_control_error(&state, &principal, &ip, action, error, false).await;
        }
    };

    let operation = reservation.publish();
    let failure_audit = FailureAudit::new(
        &state,
        &principal,
        &ip,
        action,
        id.clone(),
        "operation_task_ended_unexpectedly",
    );
    record_audit(
        &state,
        &principal,
        &ip,
        action,
        Some(&operation.id),
        auth::audit::SUCCESS,
        serde_json::json!({
            "operation_id": operation.id,
            "outcome": "accepted",
        }),
    )
    .await;

    // Rule tasks/scheduler use the startup config; `suricata.command_socket`,
    // `rules.rules_dir` and `rules.reload_timeout_ms` are not hot-applied
    // (needs_restart).
    let command_socket = state.config.suricata.command_socket.clone();
    let reload_timeout = std::time::Duration::from_millis(state.config.rules.reload_timeout_ms);
    let control = state.control.clone();
    let task_state = state.clone();
    let task_id = id;
    tokio::spawn(async move {
        let _rules_lock = rules_lock;
        let mut guard = Some(guard);
        let result = reload_suricata_with_fallback(
            backend.as_ref(),
            &command_socket,
            reload_timeout,
            &mut guard,
        )
        .await;
        if let Err(error) = release_guard(&mut guard).await {
            warn!(
                target: "sentinel::api",
                "failed to release the upgrade guard after reload: {error}"
            );
        }
        match result {
            Ok(route) => {
                record_audit(
                    &task_state,
                    &principal,
                    &ip,
                    action,
                    Some(&task_id),
                    auth::audit::SUCCESS,
                    serde_json::json!({
                        "operation_id": task_id,
                        "outcome": "succeeded",
                        "route": route.as_str(),
                    }),
                )
                .await;
                control.finish(&task_id, ServiceOperationStatus::Succeeded, None);
            }
            Err(message) => {
                let message = sanitize_message(&message);
                record_audit(
                    &task_state,
                    &principal,
                    &ip,
                    action,
                    Some(&task_id),
                    auth::audit::FAILURE,
                    serde_json::json!({
                        "operation_id": task_id,
                        "outcome": "failed",
                    }),
                )
                .await;
                control.finish(&task_id, ServiceOperationStatus::Failed, Some(message));
            }
        }
        reservation.disarm();
        failure_audit.disarm();
    });

    match accepted_response(operation.into()) {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

/// Poll a service operation by id. Running operations advertise
/// `Retry-After`.
#[utoipa::path(
    get,
    path = "/api/v1/system/operations/{id}",
    tag = "system",
    params(("id" = String, Path, description = "Operation id from the 202 response")),
    responses(
        (
            status = 200,
            description = "Operation state",
            body = ServiceOperationResponse,
            headers(("Retry-After" = u64, description = "Present while the operation is running"))
        ),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may read service operations", body = super::ErrorResponse),
        (status = 404, description = "Unknown operation id", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_operation(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(operation) = state.control.get(&id) else {
        return ApiError::not_found(format!("unknown service operation {id}")).into_response();
    };
    let running = operation.status == ServiceOperationStatus::Running;
    let mut response = (
        StatusCode::OK,
        Json(ServiceOperationResponse::from(operation)),
    )
        .into_response();
    if running {
        response.headers_mut().insert(
            header::RETRY_AFTER,
            HeaderValue::from_str(&OPERATION_RETRY_AFTER_SECS.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("2")),
        );
    }
    response
}
