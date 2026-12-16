//! Rule sources, version status and the asynchronous update/rollback triggers.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use axum::Extension;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::rules::{self, RuleStatus, UpdateOptions, UpdateOutcome};
use crate::server::AppState;

use super::{ApiError, rfc3339_secs};

// --- schemas --------------------------------------------------------------

/// One rule source as configured plus its last known state.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleSourceView {
    /// Source name, e.g. `et/open`.
    pub name: String,
    /// Public URL (query strings and credentials are stripped).
    pub url: String,
    /// Whether the source is switched on.
    pub enabled: bool,
    /// `success`, `not-modified`, `cached`, `failed`, `disabled` or `unknown`.
    pub status: String,
    /// Rules contributed by the last good payload.
    pub rules: u64,
    /// Last successful use, RFC 3339.
    pub last_success: Option<String>,
    /// Failure or fallback reason.
    pub message: Option<String>,
    /// Consecutive failed/fallback attempts for this source.
    pub consecutive_failures: u32,
    /// Next retry for this source's failure backoff, RFC 3339.
    pub next_retry: Option<String>,
}

/// The last completed update attempt.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleUpdateView {
    /// When the attempt finished.
    pub at: String,
    /// `success`, `partial`, `failed`, `error` or `rolled-back`.
    pub status: String,
    /// Version the attempt produced or targeted.
    pub version: Option<String>,
    /// Human readable summary.
    pub message: String,
    /// Rules in the candidate set.
    pub rules: u64,
    /// SIDs only in the candidate.
    pub added: u64,
    /// SIDs only in the current ruleset.
    pub removed: u64,
    /// SIDs present in both with a different revision.
    pub changed: u64,
}

/// An update or rollback running in the background, or the last one.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleTaskView {
    /// Task id, also returned by the trigger endpoint.
    pub id: String,
    /// `update`, `check` or `rollback`.
    pub kind: String,
    /// `running`, `success` or `failed`.
    pub state: String,
    /// Whether the task is `--check` (no writes).
    pub check: bool,
    /// When the task started.
    pub started_at: String,
    /// When the task finished; `null` while it runs.
    pub finished_at: Option<String>,
    /// Result summary or failure reason.
    pub message: Option<String>,
    /// Version the task switched to, when it did.
    pub version: Option<String>,
}

/// `GET /api/v1/rules` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleStatusResponse {
    /// Whether the daily scheduler is enabled (`rules.enabled`).
    pub enabled: bool,
    /// Version `current` points at.
    pub current_version: Option<String>,
    /// Rules in the current version (0 when no version exists).
    pub rules: u64,
    /// Per-source state.
    pub sources: Vec<RuleSourceView>,
    /// Next scheduled run.
    pub next_scheduled: Option<String>,
    /// Next retry after a failure.
    pub next_retry: Option<String>,
    /// Consecutive failed updates.
    pub consecutive_failures: u32,
    /// Last failure reason.
    pub last_error: Option<String>,
    /// Last completed attempt.
    pub last_update: Option<RuleUpdateView>,
    /// Update or rollback running or last run in this process; lost on restart.
    pub task: Option<RuleTaskView>,
}

/// `GET /api/v1/rules/sources` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleSourceListResponse {
    /// One row per configured source.
    pub items: Vec<RuleSourceView>,
}

/// `POST /api/v1/rules/update` and `/rollback` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleActionResponse {
    /// Always `true`: the task was accepted. A conflict is a 409 instead.
    pub accepted: bool,
    /// Task id and its state; poll `GET /api/v1/rules` for progress.
    pub task: RuleTaskView,
}

// --- background task registry ---------------------------------------------

/// The update pipeline writes `status.json`, the staging directory and the
/// rule tables, so two runs in one process would corrupt each other. One slot
/// holds the running task (or the last finished one).
struct TaskSlot {
    view: RuleTaskView,
}

static TASK: LazyLock<Mutex<Option<TaskSlot>>> = LazyLock::new(|| Mutex::new(None));

fn lock() -> std::sync::MutexGuard<'static, Option<TaskSlot>> {
    TASK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn current_task() -> Option<RuleTaskView> {
    lock().as_ref().map(|slot| slot.view.clone())
}

fn begin(kind: &str, check: bool) -> Result<RuleTaskView, ApiError> {
    let mut guard = lock();
    if let Some(slot) = guard.as_ref()
        && slot.view.state == "running"
    {
        return Err(ApiError::conflict(format!(
            "a rule {} is already running (task {})",
            slot.view.kind, slot.view.id
        )));
    }
    let view = RuleTaskView {
        id: uuid::Uuid::new_v4().to_string(),
        kind: kind.to_owned(),
        state: "running".to_owned(),
        check,
        started_at: rfc3339_secs(chrono::Utc::now()),
        finished_at: None,
        message: None,
        version: None,
    };
    *guard = Some(TaskSlot { view: view.clone() });
    Ok(view)
}

fn finish(id: &str, result: Result<UpdateOutcome, anyhow::Error>) {
    let mut guard = lock();
    let Some(slot) = guard.as_mut() else {
        return;
    };
    if slot.view.id != id {
        return;
    }
    slot.view.finished_at = Some(rfc3339_secs(chrono::Utc::now()));
    match result {
        Ok(outcome) => {
            slot.view.state = "success".to_owned();
            slot.view.message = Some(outcome.message);
            slot.view.version = outcome.version;
        }
        Err(err) => {
            slot.view.state = "failed".to_owned();
            slot.view.message = Some(format!("{err:#}"));
        }
    }
}

/// Drop guard ensuring a panicked or cancelled task does not leave the slot
/// permanently `running`.
struct TaskGuard {
    id: String,
}

impl TaskGuard {
    fn new(id: String) -> Self {
        Self { id }
    }

    fn complete(mut self, result: Result<UpdateOutcome, anyhow::Error>) {
        let id = std::mem::take(&mut self.id);
        finish(&id, result);
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if self.id.is_empty() {
            return;
        }
        finish(
            &self.id,
            Err(anyhow::anyhow!(
                "rule task ended unexpectedly (panicked or cancelled)"
            )),
        );
    }
}

fn parse_bool(params: &HashMap<String, String>, field: &str) -> Result<Option<bool>, ApiError> {
    let Some(raw) = params.get(field) else {
        return Ok(None);
    };
    match raw.as_str() {
        "true" | "1" | "yes" => Ok(Some(true)),
        "false" | "0" | "no" => Ok(Some(false)),
        _ => Err(ApiError::invalid_argument(
            field,
            format!("{field} must be true or false"),
        )),
    }
}

// --- handlers -------------------------------------------------------------

/// Current version, rule count, per-source state and the last update result.
#[utoipa::path(
    get,
    path = "/api/v1/rules",
    tag = "rules",
    responses(
        (status = 200, description = "Rule management state", body = RuleStatusResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 500, description = "The rules directory is unreadable", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn rules_status(
    State(state): State<AppState>,
) -> Result<Json<RuleStatusResponse>, ApiError> {
    let config = std::sync::Arc::clone(&state.config);
    let (status, rules) = tokio::task::spawn_blocking(move || {
        let status = rules::status(&config)?;
        let rules = status.current_version.as_deref().map_or(0, |version| {
            rules::versions::read_manifest(&config.rules.rules_dir, version)
                .map(|manifest| manifest.rules_total)
                .unwrap_or(0)
        });
        Ok::<_, rules::StatusError>((status, rules))
    })
    .await
    .map_err(|err| ApiError::internal("rule status task failed", &err))?
    .map_err(|err| ApiError::internal("failed to read the rule status", &err))?;

    Ok(Json(build_status(&state, status, rules)))
}

/// Configured rule sources and their last known state.
#[utoipa::path(
    get,
    path = "/api/v1/rules/sources",
    tag = "rules",
    responses(
        (status = 200, description = "Configured sources", body = RuleSourceListResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 500, description = "The rules directory is unreadable", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn rule_sources(
    State(state): State<AppState>,
) -> Result<Json<RuleSourceListResponse>, ApiError> {
    let config = std::sync::Arc::clone(&state.config);
    let sources = tokio::task::spawn_blocking(move || rules::list_sources(&config))
        .await
        .map_err(|err| ApiError::internal("rule source task failed", &err))?
        .map_err(|err| ApiError::internal("failed to read the rule sources", &err))?;

    Ok(Json(RuleSourceListResponse {
        items: sources
            .into_iter()
            .map(|source| RuleSourceView {
                name: source.name,
                url: source.url,
                enabled: source.enabled,
                status: source.status,
                rules: source.rules,
                last_success: source.last_success.map(rfc3339_secs),
                message: source.message,
                consecutive_failures: source.consecutive_failures,
                next_retry: source.next_retry.map(rfc3339_secs),
            })
            .collect(),
    }))
}

/// Trigger a rule update in the background and answer 202 with a task id.
///
/// The pipeline downloads, validates with `suricata -T`, switches `current`
/// and reloads Suricata, which regularly takes tens of seconds; doing it
/// inline would hold the HTTP request open past every proxy timeout. The task
/// updates `status.json` as it goes, so `GET /api/v1/rules` is the progress
/// endpoint; a second trigger while one runs is a 409.
///
/// `?check=true` runs the read-only variant: no status file, no version
/// directory, no ClickHouse rows. `?force=true` skips the
/// `rules.min_rules_ratio` guard. Task state is in-process and cleared by a
/// restart; the persisted result remains in the status fields.
#[utoipa::path(
    post,
    path = "/api/v1/rules/update",
    tag = "rules",
    params(
        ("check" = Option<bool>, Query, description = "Only compute the diff; write nothing (default false)"),
        ("force" = Option<bool>, Query, description = "Skip the min_rules_ratio guard (default false)")
    ),
    responses(
        (status = 202, description = "Update accepted and running", body = RuleActionResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may update rules", body = super::ErrorResponse),
        (status = 409, description = "Another update is already running", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn update_rules(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<(StatusCode, Json<RuleActionResponse>), ApiError> {
    let check = parse_bool(&params, "check")?.unwrap_or(false);
    let force = parse_bool(&params, "force")?.unwrap_or(false);
    let task = begin(if check { "check" } else { "update" }, check)?;

    super::audit(
        &state,
        &principal,
        &ip,
        if check { "rules.check" } else { "rules.update" },
        "rules",
        Some(&task.id),
    )
    .await;

    let id = task.id.clone();
    tokio::spawn(async move {
        let guard = TaskGuard::new(id);
        let result = if check {
            rules::check_with_options(&state.config, force).await
        } else {
            rules::update_with_config(
                &state.config,
                state.auth.pool(),
                Some(&state.store),
                UpdateOptions {
                    force,
                    ..UpdateOptions::default()
                },
            )
            .await
        };
        guard.complete(result);
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(RuleActionResponse {
            accepted: true,
            task,
        }),
    ))
}

/// Switch back to the previous accepted version, in the background.
/// Task state is in-process and cleared by a restart.
#[utoipa::path(
    post,
    path = "/api/v1/rules/rollback",
    tag = "rules",
    responses(
        (status = 202, description = "Rollback accepted and running", body = RuleActionResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may roll back rules", body = super::ErrorResponse),
        (status = 409, description = "An update or rollback is already running", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn rollback_rules(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<(StatusCode, Json<RuleActionResponse>), ApiError> {
    let task = begin("rollback", false)?;
    super::audit(
        &state,
        &principal,
        &ip,
        "rules.rollback",
        "rules",
        Some(&task.id),
    )
    .await;

    let id = task.id.clone();
    tokio::spawn(async move {
        let guard = TaskGuard::new(id);
        let result =
            rules::rollback_with_config(&state.config, state.auth.pool(), Some(&state.store)).await;
        guard.complete(result);
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(RuleActionResponse {
            accepted: true,
            task,
        }),
    ))
}

// --- response assembly ----------------------------------------------------

fn build_status(state: &AppState, status: RuleStatus, rules: u64) -> RuleStatusResponse {
    let sources: Vec<RuleSourceView> = status
        .sources_for(&state.config.rules)
        .into_iter()
        .map(|source| RuleSourceView {
            name: source.name,
            url: source.url,
            enabled: source.enabled,
            status: source.status,
            rules: source.rules,
            last_success: source.last_success.map(rfc3339_secs),
            message: source.message,
            consecutive_failures: source.consecutive_failures,
            next_retry: source.next_retry.map(rfc3339_secs),
        })
        .collect();
    RuleStatusResponse {
        enabled: state.config.rules.enabled,
        current_version: status.current_version,
        rules,
        sources,
        next_scheduled: status.next_scheduled.map(rfc3339_secs),
        next_retry: status.next_retry.map(rfc3339_secs),
        consecutive_failures: status.consecutive_failures,
        last_error: status.last_error,
        last_update: status.last_update.map(|update| RuleUpdateView {
            at: rfc3339_secs(update.at),
            status: update.status,
            version: update.version,
            message: update.message,
            rules: update.rules,
            added: update.added,
            removed: update.removed,
            changed: update.changed,
        }),
        task: current_task(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The task slot is process-wide; serialise the tests that mutate it.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn a_second_trigger_is_a_conflict_until_the_first_finishes() {
        let _guard = TEST_LOCK.lock().unwrap();
        *lock() = None;
        let task = begin("update", false).unwrap();
        assert_eq!(task.state, "running");
        let conflict = begin("update", false).unwrap_err();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        finish(&task.id, Err(anyhow::anyhow!("boom")));
        let after = current_task().unwrap();
        assert_eq!(after.state, "failed");
        assert!(after.message.unwrap().contains("boom"));
        assert!(begin("rollback", false).is_ok());
        finish("not-the-id", Err(anyhow::anyhow!("ignored")));
    }

    #[test]
    fn a_dropped_task_guard_marks_the_slot_failed() {
        let _guard = TEST_LOCK.lock().unwrap();
        *lock() = None;
        let task = begin("update", false).unwrap();
        let guard = TaskGuard::new(task.id.clone());
        drop(guard);
        let after = current_task().unwrap();
        assert_eq!(after.state, "failed");
        assert!(after.message.unwrap().contains("panicked or cancelled"));
        assert!(after.finished_at.is_some());
        assert!(begin("update", false).is_ok());
    }

    #[test]
    fn check_parameter_accepts_the_usual_spellings() {
        for raw in ["true", "1", "yes"] {
            let params = HashMap::from([("check".to_owned(), raw.to_owned())]);
            assert_eq!(parse_bool(&params, "check").unwrap(), Some(true));
        }
        for raw in ["false", "0", "no"] {
            let params = HashMap::from([("check".to_owned(), raw.to_owned())]);
            assert_eq!(parse_bool(&params, "check").unwrap(), Some(false));
        }
        let params = HashMap::from([("check".to_owned(), "maybe".to_owned())]);
        assert!(parse_bool(&params, "check").is_err());
    }
}
