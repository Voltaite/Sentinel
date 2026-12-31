//! Rule sources, version status and the asynchronous update/rollback triggers.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::SystemTime;

use axum::Extension;
use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;
use sqlx::Row;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::rules::parse::parse_rule_line;
use crate::rules::versions::{self, StoredRule, VersionInfo, VersionManifest};
use crate::rules::{self, RuleStatus, UpdateOptions, UpdateOutcome};
use crate::server::AppState;

use super::{
    ApiError, Bind, bind_all, parse_limit, parse_text_bounded, rfc3339, rfc3339_secs, timed,
};

// --- schemas --------------------------------------------------------------

/// One rule source as configured plus its last known state.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleSourceView {
    /// Source name, e.g. `et/open`.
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
    /// `success`, `not-modified`, `cached`, `failed`, `needs_auth_key`,
    /// `disabled` or `unknown`.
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

/// Effective window of `GET /api/v1/rules/effectiveness`.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleEffectivenessWindow {
    /// Requested window length in UTC calendar days (1-90).
    pub days: u32,
    /// Inclusive lower bound, start of the earliest UTC day in the window.
    pub from: String,
    /// Exclusive upper bound, request time (UTC).
    pub to: String,
    /// Always `UTC`; daily buckets are UTC dates.
    pub timezone: String,
    /// Hits at or above this value are `active`; 1..active_min_hits-1 are
    /// `stale`; 0 is `no_hits`.
    pub active_min_hits: u32,
}

/// One UTC daily bucket of a rule's hit trend.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, ToSchema)]
pub struct RuleEffectivenessDay {
    /// UTC date, `YYYY-MM-DD`.
    pub date: String,
    /// Alerts with this signature id on that date.
    pub count: u64,
}

/// Overall summary across the current catalog plus signatures observed in the
/// window (unaffected by `q`/`source`/`status`/`enabled` table filters).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, ToSchema)]
pub struct RuleEffectivenessSummary {
    /// Rules in the current catalog (`rule_sids`, or current version fallback).
    pub catalog_rules: u64,
    /// Distinct signature ids with at least one alert in the window.
    pub observed_rules: u64,
    /// Union of catalog rules and observed signatures.
    pub total_rules: u64,
    /// Rules with at least `active_min_hits` hits in the window.
    pub active_rules: u64,
    /// Rules with 1..`active_min_hits - 1` hits in the window.
    pub stale_rules: u64,
    /// Rules with no hits in the window.
    pub no_hits_rules: u64,
    /// Alerts in the window (respecting `sensor_id` when supplied).
    pub total_hits: u64,
}

/// One rule row of `GET /api/v1/rules/effectiveness`.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleEffectivenessItem {
    /// Suricata signature id.
    pub signature_id: u32,
    /// Rule message/description; parsed from the rule text, falling back to
    /// the alert signature text for signatures no longer in the catalog.
    pub description: String,
    /// 规则签名的中文标签；精确映射未命中且内置签名模板未匹配，或描述为空时为 `null`，前端回退英文原值。
    #[schema(example = "ET Web 应用 Apache Log4j 远程代码执行尝试")]
    pub signature_zh: Option<String>,
    /// Suricata `classtype`, empty when unknown.
    pub category: String,
    /// Rule source (`et/open`, `local`, ...); empty when unknown.
    pub source: String,
    /// Whether the signature is present in the current rule catalog. Alerts
    /// from retired/disabled rules have `false`.
    pub enabled: bool,
    /// Revision when known.
    pub rev: Option<i64>,
    /// Direction (`to_server`, `to_client`, `->`, ...); empty when unknown.
    pub direction: String,
    /// Alerts with this signature id inside the window.
    pub window_hits: u64,
    /// Most recent alert for this signature inside the window, RFC 3339.
    pub last_hit: Option<String>,
    /// `active`, `stale` or `no_hits`.
    pub verdict: String,
    /// Zero-filled daily hit counts (UTC calendar-day buckets), oldest UTC
    /// day first; populated only for the current page's rows.
    pub daily: Vec<RuleEffectivenessDay>,
}

/// `GET /api/v1/rules/effectiveness` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleEffectivenessResponse {
    /// Effective window and verdict thresholds.
    pub window: RuleEffectivenessWindow,
    /// Overall summary before table filters/search.
    pub summary: RuleEffectivenessSummary,
    /// Rules matching the filters/search (before pagination).
    pub total: u64,
    /// Offset of the first returned row (0-1000000); offset paging over live
    /// alert data can repeat or skip rows between pages.
    pub offset: u32,
    /// Requested page size (1-500). It caps `items` only: `summary` and
    /// `total` always cover the full window, and daily trends are queried
    /// only for the returned page SIDs.
    pub limit: u32,
    /// Whether more rows follow this page.
    pub has_more: bool,
    /// Rule rows for this page, ordered by `sort`/`order` with `signature_id`
    /// tie-break. Daily trends are queried only for these page SIDs; `limit`
    /// caps this list while `summary` and `total` cover the full window.
    pub items: Vec<RuleEffectivenessItem>,
}

/// One source summary recorded in a version manifest.
///
/// Failure messages are deliberately omitted: source errors can contain local
/// filesystem paths and the version API must not expose server paths.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleVersionSourceSummary {
    /// Source name.
    pub name: String,
    /// Public URL: query strings and `user:pass@` userinfo are stripped. A
    /// `{auth_key}` URL template is kept literal and never literal-key masked;
    /// for a legacy URL without the placeholder, the configured auth key is
    /// masked as `***` within the path and query.
    pub url: String,
    /// Rules contributed by this source.
    pub rules: u64,
    /// `success`, `not-modified`, `cached`, `failed` or `needs_auth_key`.
    pub status: String,
}

/// Override report recorded in a version manifest.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleVersionOverrides {
    /// Rules removed by `disable.conf`.
    pub disabled: u64,
    /// Rules kept by `enable.conf`.
    pub enabled: u64,
    /// Rules changed by `modify.conf`.
    pub modified: u64,
    /// Local rules loaded from `*.rules`.
    pub local: u64,
}

/// One version directory in `GET /api/v1/rules/versions`.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleVersionItem {
    /// Version directory name.
    pub version: String,
    /// Manifest creation time, RFC 3339; `null` when the manifest is unreadable.
    pub created_at: Option<String>,
    /// Whether `current` points at this version.
    pub current: bool,
    /// Whether the version passed switch, reload and stats verification.
    pub accepted: bool,
    /// Whether a running Suricata verified the ruleset.
    pub verified: bool,
    /// Rules recorded in the manifest.
    pub rules_total: u64,
    /// Sensor id recorded in the manifest; empty when unreadable.
    pub sensor_id: String,
    /// Failed-rule threshold used after reload.
    pub max_failed_rules: u32,
    /// Per-source summary (no filesystem paths).
    pub sources: Vec<RuleVersionSourceSummary>,
    /// Override counters recorded when the version was built.
    pub overrides: RuleVersionOverrides,
}

/// `GET /api/v1/rules/versions` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleVersionListResponse {
    /// Total complete version directories.
    pub total: u64,
    /// Requested offset.
    pub offset: u32,
    /// Requested page size.
    pub limit: u32,
    /// Version `current` points at, when it names a listed version.
    pub current_version: Option<String>,
    /// Versions, newest first (manifest `created_at`, then name descending).
    pub items: Vec<RuleVersionItem>,
}

/// `GET /api/v1/rules/versions/{version}` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleVersionDetail {
    /// Version directory name.
    pub version: String,
    /// Manifest creation time, RFC 3339; `null` when unreadable.
    pub created_at: Option<String>,
    /// Whether `current` points at this version.
    pub current: bool,
    /// Whether the version passed switch, reload and stats verification.
    pub accepted: bool,
    /// Whether a running Suricata verified the ruleset.
    pub verified: bool,
    /// Rules recorded in the manifest.
    pub rules_total: u64,
    /// Sensor id recorded in the manifest; empty when unreadable.
    pub sensor_id: String,
    /// Failed-rule threshold used after reload.
    pub max_failed_rules: u32,
    /// Per-source summary (no filesystem paths).
    pub sources: Vec<RuleVersionSourceSummary>,
    /// Override counters recorded when the version was built.
    pub overrides: RuleVersionOverrides,
    /// Next older complete version, used as the default diff baseline.
    pub previous_version: Option<String>,
}

/// Counts of a full version-to-version diff (before `change` filtering).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, ToSchema)]
pub struct RuleDiffCounts {
    /// SIDs only in the target version.
    pub added: u64,
    /// SIDs only in the baseline version.
    pub removed: u64,
    /// SIDs in both versions whose rev/source/rule text differs.
    pub changed: u64,
    /// `added + removed + changed`.
    pub total: u64,
}

/// One side of a changed rule (signature text is sanitized and capped).
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleDiffSide {
    /// Revision when known.
    pub rev: Option<i64>,
    /// Rule source name.
    pub source: String,
    /// Direction text.
    pub direction: String,
    /// Full rule line, control characters replaced and at most 2048 bytes;
    /// `null` when the stored row has no signature text.
    pub signature: Option<String>,
    /// Whether `signature` was shortened to the 2048-byte limit.
    pub signature_truncated: bool,
}

/// One per-rule diff row.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleDiffItem {
    /// Suricata signature id.
    pub signature_id: u32,
    /// `added`, `removed` or `changed`.
    pub change: String,
    /// Baseline side; present for `removed` and `changed`.
    pub before: Option<RuleDiffSide>,
    /// Target side; present for `added` and `changed`.
    pub after: Option<RuleDiffSide>,
}

/// `GET /api/v1/rules/versions/{version}/diff` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct RuleDiffResponse {
    /// Target version (path parameter).
    pub version: String,
    /// Requested `against` value (`previous`, `current` or a version name).
    pub against: String,
    /// Resolved baseline version; `null` when `against=previous` had no older
    /// version (the target's rules are then all `added`).
    pub from_version: Option<String>,
    /// Resolved target version.
    pub to_version: String,
    /// Full diff counts, independent of `change` filtering and pagination.
    pub counts: RuleDiffCounts,
    /// Rows matching the `change` filter before pagination.
    pub total: u64,
    /// Requested offset.
    pub offset: u32,
    /// Requested page size.
    pub limit: u32,
    /// Whether more rows follow this page.
    pub has_more: bool,
    /// Diff rows ordered by `signature_id` ascending.
    pub items: Vec<RuleDiffItem>,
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

/// The rule update/check/rollback task currently running in this process, if
/// any. Service control uses this to refuse overlapping work before taking
/// [`crate::rules::RulesLock`].
pub(crate) fn active_task() -> Option<RuleTaskView> {
    current_task().filter(|task| task.state == "running")
}

/// Refuse a rule task while an administrative service operation (restart or
/// Suricata reload) is running, so the API answers 409 before accepting a 202
/// that would only fail later on the rules lock.
fn ensure_no_service_operation(state: &AppState) -> Result<(), ApiError> {
    if let Some((action, id)) = state.control.running_operation() {
        return Err(ApiError::conflict(format!(
            "a {} service operation is running (operation {})",
            action.as_str(),
            id
        )));
    }
    Ok(())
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
                format: source.format.to_owned(),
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
    ensure_no_service_operation(&state)?;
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
    ensure_no_service_operation(&state)?;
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

// --- effectiveness (read-only) -------------------------------------------

const DEFAULT_EFFECTIVENESS_DAYS: u32 = 7;
const MAX_EFFECTIVENESS_DAYS: u32 = 90;
/// Hits at or above this value mark a rule `active`; 1..9 are `stale`.
const ACTIVE_MIN_HITS: u64 = 10;
/// Upper bound on distinct signatures in one effectiveness summary query.
const MAX_EFFECTIVENESS_OBSERVED_SIGNATURES: usize = 200_000;
/// Upper bound on daily trend rows (page_sids <= 500 and days <= 90 implies
/// at most 45,000 rows, so this is a hard safety limit).
const MAX_EFFECTIVENESS_DAILY_ROWS: usize = 50_000;
const MAX_RULE_QUERY_BYTES: usize = 256;
const MAX_SOURCE_FILTER_BYTES: usize = 128;
const MAX_DESCRIPTION_BYTES: usize = 512;
const MAX_DIFF_SIGNATURE_BYTES: usize = 2048;
const MAX_OFFSET: u32 = 1_000_000;
const MAX_DIFF_CACHE_ENTRIES: usize = 4;
const MAX_DIFF_CACHE_ITEMS: usize = 10_000;
const MAX_DIFF_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MAX_DIFF_ITEMS: usize = 20_000;
const MAX_DIFF_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONCURRENT_DIFF_COMPUTATIONS: usize = 2;

fn parse_offset(params: &HashMap<String, String>) -> Result<u32, ApiError> {
    let Some(raw) = params.get("offset") else {
        return Ok(0);
    };
    raw.parse::<u32>()
        .ok()
        .filter(|offset| *offset <= MAX_OFFSET)
        .ok_or_else(|| {
            ApiError::invalid_argument(
                "offset",
                format!("offset must be an integer between 0 and {MAX_OFFSET}"),
            )
        })
}

/// Sanitize control characters and cap `input` at `max_bytes` UTF-8 bytes.
///
/// Returns the cleaned text and whether it was truncated. The suffix is a
/// plain ASCII `...`, so the result never exceeds `max_bytes`.
fn sanitize_and_truncate(input: &str, max_bytes: usize) -> (String, bool) {
    let mut cleaned = String::with_capacity(input.len().min(max_bytes + 1));
    for ch in input.chars() {
        if ch.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    if cleaned.len() <= max_bytes {
        return (cleaned, false);
    }
    let suffix = "...";
    let budget = max_bytes.saturating_sub(suffix.len());
    let mut end = budget.min(cleaned.len());
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    let mut result = cleaned[..end].to_owned();
    if max_bytes >= suffix.len() {
        result.push_str(suffix);
    }
    (result, true)
}

fn clean_text(input: &str, max_bytes: usize) -> String {
    sanitize_and_truncate(input, max_bytes).0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectivenessSort {
    SignatureId,
    Hits,
    LastHit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortOrder {
    Asc,
    Desc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerdictFilter {
    Active,
    Stale,
    NoHits,
}

impl VerdictFilter {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Stale => "stale",
            Self::NoHits => "no_hits",
        }
    }
}

#[derive(Debug, Clone)]
struct EffectivenessQuery {
    days: u32,
    q: Option<String>,
    source: Option<String>,
    verdict: Option<VerdictFilter>,
    enabled: Option<bool>,
    sensor_id: Option<String>,
    sort: EffectivenessSort,
    order: SortOrder,
    offset: u32,
    limit: u32,
}

fn parse_effectiveness_query(
    params: &HashMap<String, String>,
) -> Result<EffectivenessQuery, ApiError> {
    let days = match params.get("days") {
        None => DEFAULT_EFFECTIVENESS_DAYS,
        Some(raw) => raw
            .parse::<u32>()
            .ok()
            .filter(|days| (1..=MAX_EFFECTIVENESS_DAYS).contains(days))
            .ok_or_else(|| {
                ApiError::invalid_argument(
                    "days",
                    format!("days must be an integer between 1 and {MAX_EFFECTIVENESS_DAYS}"),
                )
            })?,
    };
    let q = parse_text_bounded(params, "q", MAX_RULE_QUERY_BYTES)?;
    let source = parse_text_bounded(params, "source", MAX_SOURCE_FILTER_BYTES)?;
    let verdict = match params.get("status") {
        None => None,
        Some(raw) => match raw.trim() {
            "active" => Some(VerdictFilter::Active),
            "stale" => Some(VerdictFilter::Stale),
            "no_hits" => Some(VerdictFilter::NoHits),
            _ => {
                return Err(ApiError::invalid_argument(
                    "status",
                    "status must be one of active, stale or no_hits",
                ));
            }
        },
    };
    let enabled = parse_bool(params, "enabled")?;
    let sensor_id = parse_text_bounded(params, "sensor_id", MAX_RULE_QUERY_BYTES)?;
    let sort = match params.get("sort") {
        None => EffectivenessSort::SignatureId,
        Some(raw) => match raw.trim() {
            "signature_id" => EffectivenessSort::SignatureId,
            "hits" => EffectivenessSort::Hits,
            "last_hit" => EffectivenessSort::LastHit,
            _ => {
                return Err(ApiError::invalid_argument(
                    "sort",
                    "sort must be one of signature_id, hits or last_hit",
                ));
            }
        },
    };
    let order = match params.get("order") {
        None => SortOrder::Asc,
        Some(raw) => match raw.trim() {
            "asc" => SortOrder::Asc,
            "desc" => SortOrder::Desc,
            _ => {
                return Err(ApiError::invalid_argument(
                    "order",
                    "order must be asc or desc",
                ));
            }
        },
    };
    Ok(EffectivenessQuery {
        days,
        q,
        source,
        verdict,
        enabled,
        sensor_id,
        sort,
        order,
        offset: parse_offset(params)?,
        limit: parse_limit(params, super::DEFAULT_LIMIT)?,
    })
}

#[derive(Debug, Clone)]
struct EffectivenessWindow {
    days: u32,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    dates: Vec<String>,
}

fn resolve_effectiveness_window(
    days: u32,
    now: DateTime<Utc>,
) -> Result<EffectivenessWindow, ApiError> {
    if !(1..=MAX_EFFECTIVENESS_DAYS).contains(&days) {
        return Err(ApiError::invalid_argument(
            "days",
            format!("days must be an integer between 1 and {MAX_EFFECTIVENESS_DAYS}"),
        ));
    }
    let today = now.date_naive();
    let start = today
        .checked_sub_signed(ChronoDuration::days(i64::from(days - 1)))
        .ok_or_else(|| ApiError::invalid_argument("days", "days is out of range"))?;
    let midnight = start
        .and_hms_opt(0, 0, 0)
        .map(|naive| DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc))
        .ok_or_else(|| ApiError::invalid_argument("days", "days is out of range"))?;
    let mut dates = Vec::with_capacity(days as usize);
    for offset in 0..days {
        let date = start + ChronoDuration::days(i64::from(offset));
        dates.push(date.format("%Y-%m-%d").to_string());
    }
    Ok(EffectivenessWindow {
        days,
        from: midnight,
        to: now,
        dates,
    })
}

/// Current rule catalog for effectiveness metadata.
///
/// Primary source is SQLite `rule_sids` (the accepted ruleset written by the
/// rule pipeline); when that table is empty or unreadable, the current
/// version's `rules.jsonl` is used as a read-only fallback. The parsed
/// metadata cache is keyed by the directory plus a cheap SQLite snapshot
/// (count, max `updated_at`, aggregate lengths) or the current version and
/// `rules.jsonl` metadata, so unchanged requests never re-read the full table
/// or file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CatalogRule {
    description: String,
    category: String,
    source: String,
    rev: Option<i64>,
    direction: String,
}

#[derive(Debug, Clone, Default)]
struct RuleCatalog {
    rules: HashMap<u32, CatalogRule>,
}

impl RuleCatalog {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.rules.len()
    }
}

struct CatalogRow {
    signature_id: u32,
    rev: Option<i64>,
    source: String,
    direction: String,
    signature: Option<String>,
}

#[derive(Debug, Clone)]
struct CatalogCacheMeta {
    key: String,
    current_stamp: Option<String>,
}

#[derive(Debug)]
struct CatalogCacheEntry {
    key: String,
    current_stamp: Option<String>,
    catalog: Arc<RuleCatalog>,
}

static CATALOG_CACHE: LazyLock<Mutex<Option<CatalogCacheEntry>>> =
    LazyLock::new(|| Mutex::new(None));

fn catalog_cache_get(key: &str) -> Option<Arc<RuleCatalog>> {
    let guard = CATALOG_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .as_ref()
        .filter(|entry| entry.key == key)
        .map(|entry| Arc::clone(&entry.catalog))
}

fn catalog_cache_previous() -> Option<CatalogCacheMeta> {
    let guard = CATALOG_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.as_ref().map(|entry| CatalogCacheMeta {
        key: entry.key.clone(),
        current_stamp: entry.current_stamp.clone(),
    })
}

fn catalog_cache_put(key: String, current_stamp: Option<String>, catalog: Arc<RuleCatalog>) {
    let mut guard = CATALOG_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = Some(CatalogCacheEntry {
        key,
        current_stamp,
        catalog,
    });
}

fn mtime_nanos(meta: &std::fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|delta| delta.as_nanos())
        .unwrap_or(0)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Cheap fingerprint for a file-backed SQLite database: metadata of the main
/// file plus `-wal`/`-shm` (WAL appends change size/mtime), combined with the
/// in-process `rule_sids` write generation. Returns `None` for in-memory
/// databases, which use the test-only aggregate snapshot below.
fn sqlite_file_fingerprint(path: &Path) -> Option<String> {
    if path == Path::new(":memory:") || path.to_string_lossy().starts_with("file::memory:") {
        return None;
    }
    // The main database may not exist before the first migration; in that
    // case fall back to the SQLite query path.
    std::fs::symlink_metadata(path).ok()?;
    let mut parts = Vec::new();
    for (label, suffix) in [("db", ""), ("wal", "-wal"), ("shm", "-shm")] {
        let target = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            with_suffix(path, suffix)
        };
        match std::fs::symlink_metadata(&target) {
            Ok(meta) => parts.push(format!("{label}:{}:{}", meta.len(), mtime_nanos(&meta))),
            Err(_) => parts.push(format!("{label}:missing")),
        }
    }
    let generation = rules::rule_sids_generation();
    Some(format!("file:gen={generation};{}", parts.join(";")))
}

/// In-memory SQLite fingerprint: `PRAGMA data_version`, `total_changes()`
/// (catches same-connection writes in tests) and the aggregate snapshot.
async fn sqlite_memory_catalog_fingerprint(pool: &sqlx::SqlitePool) -> Result<String, sqlx::Error> {
    let data_version: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(pool)
        .await
        .unwrap_or(0);
    let total_changes: i64 = sqlx::query_scalar("SELECT total_changes()")
        .fetch_one(pool)
        .await
        .unwrap_or(0);
    let row = sqlx::query(
        "SELECT count(*) AS n, IFNULL(max(updated_at), '') AS updated, \
         IFNULL(sum(CAST(signature_id AS INTEGER)), 0) AS sid_sum, \
         IFNULL(sum(length(source)), 0) AS source_len, \
         IFNULL(sum(COALESCE(length(signature), 0)), 0) AS text_len \
         FROM rule_sids",
    )
    .fetch_one(pool)
    .await?;
    let count: i64 = row.try_get("n")?;
    let updated: String = row.try_get("updated")?;
    let sid_sum: i64 = row.try_get("sid_sum")?;
    let source_len: i64 = row.try_get("source_len")?;
    let text_len: i64 = row.try_get("text_len")?;
    let generation = rules::rule_sids_generation();
    Ok(format!(
        "memory:gen={generation}:dv={data_version}:tc={total_changes}:n={count}:updated={updated}:sid_sum={sid_sum}:source_len={source_len}:text_len={text_len}"
    ))
}

fn build_catalog_from_rows(rows: Vec<CatalogRow>) -> RuleCatalog {
    let mut rules = HashMap::with_capacity(rows.len());
    for row in rows {
        let (description, category) = match row.signature.as_deref() {
            Some(line) => match parse_rule_line(line, &row.source, "catalog") {
                Ok(rule) => {
                    let description = rule
                        .msg
                        .filter(|msg| !msg.trim().is_empty())
                        .unwrap_or_else(|| line.to_owned());
                    let category = rule.classtype.unwrap_or_default();
                    (
                        clean_text(&description, MAX_DESCRIPTION_BYTES),
                        clean_text(&category, MAX_DESCRIPTION_BYTES),
                    )
                }
                Err(_) => (clean_text(line, MAX_DESCRIPTION_BYTES), String::new()),
            },
            None => (String::new(), String::new()),
        };
        rules.insert(
            row.signature_id,
            CatalogRule {
                description,
                category,
                source: clean_text(&row.source, MAX_SOURCE_FILTER_BYTES),
                rev: row.rev,
                direction: clean_text(&row.direction, 64),
            },
        );
    }
    RuleCatalog { rules }
}

fn stored_to_catalog_row(rule: StoredRule) -> CatalogRow {
    CatalogRow {
        signature_id: rule.signature_id,
        rev: rule.rev,
        source: rule.source,
        direction: rule.direction,
        signature: rule.signature,
    }
}

struct CurrentVersionProbe {
    current_stamp: Option<String>,
    readable_version: Option<String>,
    rules_total: Option<u64>,
}

/// Probe the current version cheaply: version name from `current` and
/// `rules.jsonl` metadata from the safely-listed version directory. No rule
/// file content is read here.
fn current_version_catalog_probe(rules_dir: &Path) -> CurrentVersionProbe {
    let current = versions::current_version(rules_dir).ok().flatten();
    let Some(name) = current else {
        return CurrentVersionProbe {
            current_stamp: None,
            readable_version: None,
            rules_total: None,
        };
    };
    let stamp_base = format!("name={name}");
    if !versions::is_valid_version_name(&name) {
        return CurrentVersionProbe {
            current_stamp: Some(format!("{stamp_base};invalid-name")),
            readable_version: None,
            rules_total: None,
        };
    }
    match versions::find_version(rules_dir, &name) {
        Ok(Some(info)) => {
            let path = info.path.join("rules.jsonl");
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_file() => {
                    let rules_total = info.rules;
                    CurrentVersionProbe {
                        current_stamp: Some(format!(
                            "{stamp_base};jsonl={}:{};rules={}",
                            meta.len(),
                            mtime_nanos(&meta),
                            rules_total.map_or_else(|| "-".to_owned(), |total| total.to_string())
                        )),
                        readable_version: Some(name),
                        rules_total,
                    }
                }
                _ => CurrentVersionProbe {
                    current_stamp: Some(format!("{stamp_base};missing-file")),
                    readable_version: None,
                    rules_total: None,
                },
            }
        }
        Ok(None) => CurrentVersionProbe {
            current_stamp: Some(format!("{stamp_base};not-listed")),
            readable_version: None,
            rules_total: None,
        },
        Err(err) => {
            tracing::warn!(
                target: "sentinel::api",
                "cannot list rule versions for catalog fallback: {err}"
            );
            CurrentVersionProbe {
                current_stamp: Some(format!("{stamp_base};list-error")),
                readable_version: None,
                rules_total: None,
            }
        }
    }
}

async fn sqlite_catalog_rows(pool: &sqlx::SqlitePool) -> Result<Vec<CatalogRow>, sqlx::Error> {
    let rows = sqlx::query("SELECT signature_id, rev, source, direction, signature FROM rule_sids")
        .fetch_all(pool)
        .await?;
    let mut catalog_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let signature_id: i64 = row.try_get("signature_id")?;
        let Ok(signature_id) = u32::try_from(signature_id) else {
            continue;
        };
        catalog_rows.push(CatalogRow {
            signature_id,
            rev: row.try_get("rev")?,
            source: row.try_get("source")?,
            direction: row.try_get("direction")?,
            signature: row.try_get("signature")?,
        });
    }
    Ok(catalog_rows)
}

/// Load the catalog from SQLite `rule_sids`. Returns `None` (after a warning)
/// when the table is empty, unreadable, or its row count no longer matches the
/// current version manifest.
async fn load_sqlite_catalog(
    pool: &sqlx::SqlitePool,
    expected_rules_total: Option<u64>,
) -> Option<Arc<RuleCatalog>> {
    let rows = match sqlite_catalog_rows(pool).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!(
                target: "sentinel::api",
                "cannot load rule_sids rows ({err}); falling back to current rules.jsonl"
            );
            return None;
        }
    };
    if rows.is_empty() {
        return None;
    }
    if let Some(expected) = expected_rules_total
        && rows.len() as u64 != expected
    {
        tracing::warn!(
            target: "sentinel::api",
            "rule_sids has {} rows but the current version manifest reports {expected}; falling back to current rules.jsonl",
            rows.len()
        );
        return None;
    }
    match tokio::task::spawn_blocking(move || build_catalog_from_rows(rows)).await {
        Ok(catalog) => Some(Arc::new(catalog)),
        Err(err) => {
            tracing::warn!(
                target: "sentinel::api",
                "rule catalog parser task failed: {err}; falling back to current rules.jsonl"
            );
            None
        }
    }
}

/// Load the catalog from one listed version's `rules.jsonl`.
async fn load_jsonl_catalog(rules_dir: &Path, name: String) -> Option<Arc<RuleCatalog>> {
    let dir = rules_dir.to_path_buf();
    match tokio::task::spawn_blocking(move || match versions::read_rules(&dir, &name) {
        Ok(stored) => Some(build_catalog_from_rows(
            stored.into_iter().map(stored_to_catalog_row).collect(),
        )),
        Err(err) => {
            tracing::warn!(
                target: "sentinel::api",
                "cannot read rules.jsonl fallback for version {name}: {err}"
            );
            None
        }
    })
    .await
    {
        Ok(catalog) => catalog.map(Arc::new),
        Err(err) => {
            tracing::warn!(
                target: "sentinel::api",
                "rule catalog fallback task failed: {err}"
            );
            None
        }
    }
}

async fn load_rule_catalog(
    pool: &sqlx::SqlitePool,
    rules_dir: &Path,
) -> Result<Arc<RuleCatalog>, ApiError> {
    let sqlite_path = pool.connect_options().get_filename().to_path_buf();
    let probe_dir = rules_dir.to_path_buf();
    let (probe, file_fingerprint) = tokio::task::spawn_blocking(move || {
        let probe = current_version_catalog_probe(&probe_dir);
        let file_fingerprint = sqlite_file_fingerprint(&sqlite_path);
        (probe, file_fingerprint)
    })
    .await
    .map_err(|err| ApiError::internal("rule catalog task failed", &err))?;

    let sqlite_fingerprint = if let Some(fingerprint) = file_fingerprint {
        fingerprint
    } else {
        match sqlite_memory_catalog_fingerprint(pool).await {
            Ok(fingerprint) => fingerprint,
            Err(err) => {
                tracing::warn!(
                    target: "sentinel::api",
                    "cannot compute rule_sids fingerprint ({err}); falling back to current rules.jsonl"
                );
                "memory:error".to_owned()
            }
        }
    };
    let key = format!(
        "{}|{}|{}",
        rules_dir.display(),
        sqlite_fingerprint,
        probe.current_stamp.as_deref().unwrap_or("no-current")
    );
    if let Some(hit) = catalog_cache_get(&key) {
        return Ok(hit);
    }

    let dir_prefix = format!("{}|", rules_dir.display());
    let previous = catalog_cache_previous().filter(|entry| entry.key.starts_with(&dir_prefix));
    let cold = previous.is_none();
    let current_changed = previous
        .as_ref()
        .is_some_and(|entry| entry.current_stamp != probe.current_stamp);
    // Cold cache and every current-version fingerprint change trust the
    // current version's rules.jsonl over rule_sids. This covers a process
    // restart after a switch and consecutive failed rule_sids updates even
    // when the previous cached entry came from rules.jsonl.
    let prefer_jsonl = cold || current_changed;
    if current_changed {
        tracing::warn!(
            target: "sentinel::api",
            "current rule version fingerprint changed since the cached catalog; using current version rules.jsonl over rule_sids"
        );
    }

    let mut loaded: Option<Arc<RuleCatalog>> = None;
    let mut sqlite_attempted = false;
    if !prefer_jsonl {
        sqlite_attempted = true;
        loaded = load_sqlite_catalog(pool, probe.rules_total).await;
    }
    if loaded.is_none()
        && let Some(name) = probe.readable_version.clone()
    {
        loaded = load_jsonl_catalog(rules_dir, name).await;
        if loaded.is_some() && !prefer_jsonl {
            tracing::warn!(
                target: "sentinel::api",
                "rule_sids metadata is stale or unreadable for the unchanged current version; using current version rules.jsonl"
            );
        }
    }
    if loaded.is_none() && !sqlite_attempted {
        tracing::warn!(
            target: "sentinel::api",
            "current rules.jsonl is unavailable for a cold/changed catalog; keeping rule_sids metadata"
        );
        loaded = load_sqlite_catalog(pool, probe.rules_total).await;
    }
    let catalog = loaded.unwrap_or_else(|| Arc::new(RuleCatalog::default()));
    catalog_cache_put(key, probe.current_stamp, Arc::clone(&catalog));
    Ok(catalog)
}

#[derive(Debug, Clone)]
struct ObservedRule {
    hits: u64,
    last_hit: DateTime<Utc>,
    signature: String,
    category: String,
    rule_source: String,
}

impl ObservedRule {
    fn clean_texts(&mut self) {
        self.signature = clean_text(&self.signature, MAX_DESCRIPTION_BYTES);
        self.category = clean_text(&self.category, MAX_DESCRIPTION_BYTES);
        self.rule_source = clean_text(&self.rule_source, MAX_SOURCE_FILTER_BYTES);
    }
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ObservedRuleRow {
    signature_id: u32,
    hits: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_hit: DateTime<Utc>,
    signature: String,
    category: String,
    rule_source: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct DailyHitRow {
    signature_id: u32,
    day: String,
    hits: u64,
}

fn effectiveness_filter_conditions(
    query: &EffectivenessQuery,
    window: &EffectivenessWindow,
) -> (Vec<String>, Vec<Bind>) {
    let mut conditions = vec![
        "ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned(),
        "ts < fromUnixTimestamp64Micro(?, 'UTC')".to_owned(),
    ];
    let mut binds = vec![
        Bind::Micros(window.from.timestamp_micros()),
        Bind::Micros(window.to.timestamp_micros()),
    ];
    if let Some(sensor_id) = &query.sensor_id {
        conditions.push("sensor_id = ?".to_owned());
        binds.push(Bind::Text(sensor_id.clone()));
    }
    (conditions, binds)
}

fn build_summary_effectiveness_query(
    query: &EffectivenessQuery,
    window: &EffectivenessWindow,
) -> (String, Vec<Bind>) {
    let (conditions, binds) = effectiveness_filter_conditions(query, window);
    let where_sql = format!(" WHERE {}", conditions.join(" AND "));
    let sql = format!(
        "SELECT signature_id, count() AS hits, max(ts) AS last_hit, \
         argMax(signature, ts) AS signature, argMax(category, ts) AS category, \
         argMax(rule_source, ts) AS rule_source \
         FROM alerts{where_sql} GROUP BY signature_id LIMIT {}",
        MAX_EFFECTIVENESS_OBSERVED_SIGNATURES + 1
    );
    (sql, binds)
}

async fn fetch_effectiveness_summary(
    state: &AppState,
    query: &EffectivenessQuery,
    window: &EffectivenessWindow,
) -> Result<HashMap<u32, ObservedRule>, ApiError> {
    let (summary_sql, binds) = build_summary_effectiveness_query(query, window);
    let summary_query = bind_all(state.store.client().query(&summary_sql), binds);
    let rows = timed(state, "failed to query rule effectiveness", async move {
        summary_query.fetch_all::<ObservedRuleRow>().await
    })
    .await?;
    if rows.len() > MAX_EFFECTIVENESS_OBSERVED_SIGNATURES {
        return Err(ApiError::invalid_argument(
            "days",
            format!(
                "window contains more than {MAX_EFFECTIVENESS_OBSERVED_SIGNATURES} distinct signatures; narrow days or filter by sensor_id"
            ),
        ));
    }
    let mut observed = HashMap::with_capacity(rows.len());
    for row in rows {
        observed.insert(
            row.signature_id,
            ObservedRule {
                hits: row.hits,
                last_hit: row.last_hit,
                signature: row.signature,
                category: row.category,
                rule_source: row.rule_source,
            },
        );
    }
    Ok(observed)
}

/// SQL and binds for the daily trend query of the current page only.
///
/// Only `sids` (at most `limit <= 500` after pagination/filtering) are bound
/// into `signature_id IN (...)`, so the query never returns daily rows for the
/// whole catalog. Row count is bounded by `page_sids * days` and an explicit
/// `LIMIT`.
fn build_daily_effectiveness_query(
    query: &EffectivenessQuery,
    window: &EffectivenessWindow,
    sids: &[u32],
) -> (String, Vec<Bind>) {
    let (mut conditions, mut binds) = effectiveness_filter_conditions(query, window);
    if sids.is_empty() {
        conditions.push("1 = 0".to_owned());
    } else {
        let placeholders = vec!["?"; sids.len()].join(", ");
        conditions.push(format!("signature_id IN ({placeholders})"));
        binds.extend(sids.iter().map(|sid| Bind::U32(*sid)));
    }
    let where_sql = format!(" WHERE {}", conditions.join(" AND "));
    let sql = format!(
        "SELECT signature_id, toString(toDate(ts, 'UTC')) AS day, count() AS hits \
         FROM alerts{where_sql} GROUP BY signature_id, day LIMIT {}",
        MAX_EFFECTIVENESS_DAILY_ROWS + 1
    );
    (sql, binds)
}

async fn fetch_effectiveness_daily(
    state: &AppState,
    query: &EffectivenessQuery,
    window: &EffectivenessWindow,
    sids: &[u32],
) -> Result<HashMap<u32, HashMap<String, u64>>, ApiError> {
    if sids.is_empty() {
        return Ok(HashMap::new());
    }
    let (daily_sql, binds) = build_daily_effectiveness_query(query, window, sids);
    let daily_query = bind_all(state.store.client().query(&daily_sql), binds);
    let daily_rows = timed(
        state,
        "failed to query rule effectiveness trend",
        async move { daily_query.fetch_all::<DailyHitRow>().await },
    )
    .await?;
    if daily_rows.len() > MAX_EFFECTIVENESS_DAILY_ROWS {
        return Err(ApiError::invalid_argument(
            "days",
            format!(
                "daily trend exceeds {MAX_EFFECTIVENESS_DAILY_ROWS} rows; narrow days or the page size"
            ),
        ));
    }
    let mut daily: HashMap<u32, HashMap<String, u64>> = HashMap::new();
    for row in daily_rows {
        daily
            .entry(row.signature_id)
            .or_default()
            .insert(row.day, row.hits);
    }
    Ok(daily)
}

fn verdict_for_hits(hits: u64) -> &'static str {
    if hits == 0 {
        "no_hits"
    } else if hits >= ACTIVE_MIN_HITS {
        "active"
    } else {
        "stale"
    }
}

fn effective_description<'a>(
    catalog: &'a RuleCatalog,
    observed: &'a HashMap<u32, ObservedRule>,
    sid: u32,
) -> &'a str {
    match catalog.rules.get(&sid) {
        Some(rule) if !rule.description.is_empty() => rule.description.as_str(),
        _ => observed
            .get(&sid)
            .map_or("", |item| item.signature.as_str()),
    }
}

fn effective_category<'a>(
    catalog: &'a RuleCatalog,
    observed: &'a HashMap<u32, ObservedRule>,
    sid: u32,
) -> &'a str {
    match catalog.rules.get(&sid) {
        Some(rule) if !rule.category.is_empty() => rule.category.as_str(),
        _ => observed.get(&sid).map_or("", |item| item.category.as_str()),
    }
}

fn effective_source<'a>(
    catalog: &'a RuleCatalog,
    observed: &'a HashMap<u32, ObservedRule>,
    sid: u32,
) -> &'a str {
    match catalog.rules.get(&sid) {
        Some(rule) if !rule.source.is_empty() => rule.source.as_str(),
        _ => observed
            .get(&sid)
            .map_or("", |item| item.rule_source.as_str()),
    }
}

fn effective_direction(catalog: &RuleCatalog, sid: u32) -> &str {
    catalog
        .rules
        .get(&sid)
        .map_or("", |rule| rule.direction.as_str())
}

#[derive(Debug, Clone)]
struct EffectivenessRow {
    signature_id: u32,
    window_hits: u64,
    last_hit: Option<DateTime<Utc>>,
    enabled: bool,
    verdict: &'static str,
}

#[derive(Debug, Clone)]
struct EffectivenessPageRow {
    signature_id: u32,
    description: String,
    category: String,
    source: String,
    enabled: bool,
    rev: Option<i64>,
    direction: String,
    window_hits: u64,
    last_hit: Option<DateTime<Utc>>,
    verdict: &'static str,
}

struct EffectivenessSelection {
    window: EffectivenessWindow,
    summary: RuleEffectivenessSummary,
    total: u64,
    offset: u32,
    limit: u32,
    has_more: bool,
    page: Vec<EffectivenessPageRow>,
}

fn select_effectiveness_rows(
    catalog: &RuleCatalog,
    mut observed: HashMap<u32, ObservedRule>,
    query: &EffectivenessQuery,
    window: &EffectivenessWindow,
    labels: &crate::labels::SignatureLabels,
) -> EffectivenessSelection {
    for item in observed.values_mut() {
        item.clean_texts();
    }
    let mut sids: BTreeSet<u32> = catalog.rules.keys().copied().collect();
    sids.extend(observed.keys().copied());

    let q_lower = query.q.as_ref().map(|value| value.to_lowercase());
    // Queries with non-ASCII text or punctuation (e.g. hyphenated terms) may
    // need Chinese template labels, whose template regex work is costly. Plain
    // ASCII queries still consult the exact SQLite label map on an English
    // miss, which is a cheap HashMap lookup and lets ASCII tokens that only
    // exist in a Chinese label match.
    let q_may_need_label = q_lower
        .as_deref()
        .is_some_and(|q| q.chars().any(|ch| !ch.is_ascii_alphanumeric()));
    let mut filtered: Vec<EffectivenessRow> = Vec::new();
    let mut total_rules = 0u64;
    let mut active_rules = 0u64;
    let mut stale_rules = 0u64;
    let mut no_hits_rules = 0u64;
    let mut total_hits = 0u64;

    for sid in sids {
        let observed_rule = observed.get(&sid);
        let hits = observed_rule.map_or(0, |item| item.hits);
        let last_hit = observed_rule.map(|item| item.last_hit);
        let verdict = verdict_for_hits(hits);
        total_rules += 1;
        match verdict {
            "active" => active_rules += 1,
            "stale" => stale_rules += 1,
            _ => no_hits_rules += 1,
        }
        total_hits = total_hits.saturating_add(hits);
        let enabled = catalog.rules.contains_key(&sid);

        if let Some(source) = &query.source
            && effective_source(catalog, &observed, sid) != source
        {
            continue;
        }
        if let Some(verdict_filter) = query.verdict
            && verdict != verdict_filter.as_str()
        {
            continue;
        }
        if let Some(enabled_filter) = query.enabled
            && enabled != enabled_filter
        {
            continue;
        }
        if let Some(q) = &q_lower {
            let description = effective_description(catalog, &observed, sid);
            let matches = sid.to_string().contains(q)
                || description.to_lowercase().contains(q)
                || effective_category(catalog, &observed, sid)
                    .to_lowercase()
                    .contains(q)
                || effective_source(catalog, &observed, sid)
                    .to_lowercase()
                    .contains(q)
                || effective_direction(catalog, sid).to_lowercase().contains(q)
                // Labels are checked last, only after every English field
                // misses. Queries that may contain translated text consult
                // templates too; plain ASCII queries only use the exact map
                // (no template regex work).
                || if q_may_need_label {
                    labels
                        .signature_zh(sid, description)
                        .is_some_and(|zh| zh.to_lowercase().contains(q))
                } else {
                    labels
                        .exact_signature_zh(sid, description)
                        .is_some_and(|zh| zh.to_lowercase().contains(q))
                };
            if !matches {
                continue;
            }
        }
        filtered.push(EffectivenessRow {
            signature_id: sid,
            window_hits: hits,
            last_hit,
            enabled,
            verdict,
        });
    }

    let summary = RuleEffectivenessSummary {
        catalog_rules: catalog.rules.len() as u64,
        observed_rules: observed.values().filter(|item| item.hits > 0).count() as u64,
        total_rules,
        active_rules,
        stale_rules,
        no_hits_rules,
        total_hits,
    };

    let descending = query.order == SortOrder::Desc;
    filtered.sort_by(|left, right| {
        let ordering = match query.sort {
            EffectivenessSort::SignatureId => left.signature_id.cmp(&right.signature_id),
            EffectivenessSort::Hits => left.window_hits.cmp(&right.window_hits),
            EffectivenessSort::LastHit => match (&left.last_hit, &right.last_hit) {
                (Some(left_time), Some(right_time)) => {
                    let ordering = left_time.cmp(right_time);
                    if descending {
                        ordering.reverse()
                    } else {
                        ordering
                    }
                }
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            },
        };
        let ordering = if query.sort == EffectivenessSort::LastHit {
            ordering
        } else if descending {
            ordering.reverse()
        } else {
            ordering
        };
        ordering.then_with(|| left.signature_id.cmp(&right.signature_id))
    });

    let total = filtered.len() as u64;
    let start = usize::try_from(query.offset).unwrap_or(usize::MAX);
    let end = start
        .saturating_add(query.limit as usize)
        .min(filtered.len());
    let page: Vec<EffectivenessPageRow> = if start >= filtered.len() {
        Vec::new()
    } else {
        filtered[start..end]
            .iter()
            .map(|row| {
                let sid = row.signature_id;
                EffectivenessPageRow {
                    signature_id: sid,
                    description: effective_description(catalog, &observed, sid).to_owned(),
                    category: effective_category(catalog, &observed, sid).to_owned(),
                    source: effective_source(catalog, &observed, sid).to_owned(),
                    enabled: row.enabled,
                    rev: catalog.rules.get(&sid).and_then(|rule| rule.rev),
                    direction: effective_direction(catalog, sid).to_owned(),
                    window_hits: row.window_hits,
                    last_hit: row.last_hit,
                    verdict: row.verdict,
                }
            })
            .collect()
    };

    EffectivenessSelection {
        window: window.clone(),
        summary,
        total,
        offset: query.offset,
        limit: query.limit,
        has_more: end < filtered.len(),
        page,
    }
}

fn assemble_effectiveness_response(
    selection: EffectivenessSelection,
    daily: &HashMap<u32, HashMap<String, u64>>,
    labels: &crate::labels::SignatureLabels,
) -> RuleEffectivenessResponse {
    let EffectivenessSelection {
        window,
        summary,
        total,
        offset,
        limit,
        has_more,
        page,
    } = selection;
    let dates = window.dates;
    let items = page
        .into_iter()
        .map(|row| {
            let day_map = daily.get(&row.signature_id);
            let daily_points: Vec<RuleEffectivenessDay> = dates
                .iter()
                .map(|date| RuleEffectivenessDay {
                    date: date.clone(),
                    count: day_map.and_then(|map| map.get(date)).copied().unwrap_or(0),
                })
                .collect();
            let signature_zh = labels.signature_zh(row.signature_id, &row.description);
            RuleEffectivenessItem {
                signature_id: row.signature_id,
                description: row.description,
                signature_zh,
                category: row.category,
                source: row.source,
                enabled: row.enabled,
                rev: row.rev,
                direction: row.direction,
                window_hits: row.window_hits,
                last_hit: row.last_hit.map(rfc3339),
                verdict: row.verdict.to_owned(),
                daily: daily_points,
            }
        })
        .collect();
    RuleEffectivenessResponse {
        window: RuleEffectivenessWindow {
            days: window.days,
            from: rfc3339(window.from),
            to: rfc3339(window.to),
            timezone: "UTC".to_owned(),
            active_min_hits: u32::try_from(ACTIVE_MIN_HITS).unwrap_or(u32::MAX),
        },
        summary,
        total,
        offset,
        limit,
        has_more,
        items,
    }
}

/// Rule effectiveness within a window: ClickHouse alert counts per signature
/// joined with the current rule catalog (`rule_sids` with `rules.jsonl`
/// fallback). Daily buckets are UTC calendar days including today; `active`
/// means at least 10 hits, `stale` 1-9 hits, `no_hits` 0.
#[utoipa::path(
    get,
    path = "/api/v1/rules/effectiveness",
    tag = "rules",
    params(
        ("days" = Option<u32>, Query, description = "UTC calendar days to include, 1-90 (default 7)", minimum = 1, maximum = 90),
        ("q" = Option<String>, Query, description = "Case-insensitive substring over signature_id, description, Chinese label, category, source or direction (max 256 bytes)"),
        ("source" = Option<String>, Query, description = "Exact rule source filter (max 128 bytes)"),
        ("status" = Option<String>, Query, description = "Verdict filter: active (>=10 hits), stale (1-9 hits) or no_hits (0 hits)"),
        ("enabled" = Option<bool>, Query, description = "Filter by membership in the current rule catalog (true/false)"),
        ("sensor_id" = Option<String>, Query, description = "Only count alerts from this sensor (max 256 bytes)"),
        ("sort" = Option<String>, Query, description = "Sort key: signature_id (default), hits or last_hit"),
        ("order" = Option<String>, Query, description = "Sort order: asc (default) or desc; null last_hit values always sort last"),
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50); caps items only, while summary and total cover the full window", minimum = 1, maximum = 500),
        ("offset" = Option<u32>, Query, description = "Row offset, 0-1000000 (default 0); offset paging over live alert data can repeat or skip rows between pages", minimum = 0, maximum = 1000000)
    ),
    responses(
        (status = 200, description = "Rule effectiveness summary and paginated rows; daily trends are returned for the current page only (UTC day buckets)", body = RuleEffectivenessResponse),
        (status = 400, description = "Invalid parameter or effectiveness window exceeds the distinct-signature/daily-row limits", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or catalog query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn rules_effectiveness(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<RuleEffectivenessResponse>, ApiError> {
    let query = parse_effectiveness_query(&params)?;
    let now = DateTime::<Utc>::from_timestamp_micros(Utc::now().timestamp_micros())
        .unwrap_or_else(Utc::now);
    let window = resolve_effectiveness_window(query.days, now)?;
    let catalog = load_rule_catalog(state.auth.pool(), &state.config.rules.rules_dir).await?;
    let observed = fetch_effectiveness_summary(&state, &query, &window).await?;

    let selection_query = query.clone();
    let selection_window = window.clone();
    let selection_labels = Arc::clone(&state.labels);
    let selection = tokio::task::spawn_blocking(move || {
        select_effectiveness_rows(
            &catalog,
            observed,
            &selection_query,
            &selection_window,
            &selection_labels,
        )
    })
    .await
    .map_err(|err| ApiError::internal("rule effectiveness merge task failed", &err))?;

    let page_sids: Vec<u32> = selection.page.iter().map(|row| row.signature_id).collect();
    let daily = fetch_effectiveness_daily(&state, &query, &window, &page_sids).await?;
    let labels = Arc::clone(&state.labels);
    let response = tokio::task::spawn_blocking(move || {
        assemble_effectiveness_response(selection, &daily, &labels)
    })
    .await
    .map_err(|err| ApiError::internal("rule effectiveness response task failed", &err))?;
    Ok(Json(response))
}

// --- version history and per-rule diff (read-only) -----------------------

struct VersionManifestFields {
    created_at: Option<String>,
    rules_total: u64,
    sensor_id: String,
    max_failed_rules: u32,
    sources: Vec<RuleVersionSourceSummary>,
    overrides: RuleVersionOverrides,
    verified: bool,
}

fn version_fields(
    manifest: Option<&VersionManifest>,
    info: &VersionInfo,
    source_keys: &HashMap<String, String>,
    config: &crate::config::Config,
) -> VersionManifestFields {
    let created_at = manifest
        .map(|manifest| rfc3339_secs(manifest.created_at))
        .or_else(|| info.created_at.map(rfc3339_secs));
    let rules_total = manifest.map_or_else(|| info.rules.unwrap_or(0), |m| m.rules_total);
    let sensor_id = manifest.map(|m| m.sensor_id.clone()).unwrap_or_default();
    let max_failed_rules = manifest.map_or(0, |m| m.max_failed_rules);
    let verified = manifest.is_some_and(|m| m.verified);
    let sources = manifest
        .map(|manifest| {
            manifest
                .sources
                .iter()
                .map(|source| {
                    let active_key =
                        crate::settings::active_rule_source_auth_key(config, &source.name);
                    let auth_key = source_keys
                        .get(&source.name)
                        .map(String::as_str)
                        .or(active_key.as_deref());
                    RuleVersionSourceSummary {
                        name: clean_text(&source.name, MAX_SOURCE_FILTER_BYTES),
                        url: rules::source::public_url_with_secret(&source.url, auth_key),
                        rules: source.rules,
                        status: source.status.clone(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let overrides = manifest
        .map(|manifest| RuleVersionOverrides {
            disabled: u64::try_from(manifest.overrides.disabled).unwrap_or(u64::MAX),
            enabled: u64::try_from(manifest.overrides.enabled).unwrap_or(u64::MAX),
            modified: u64::try_from(manifest.overrides.modified).unwrap_or(u64::MAX),
            local: u64::try_from(manifest.overrides.local).unwrap_or(u64::MAX),
        })
        .unwrap_or(RuleVersionOverrides {
            disabled: 0,
            enabled: 0,
            modified: 0,
            local: 0,
        });
    VersionManifestFields {
        created_at,
        rules_total,
        sensor_id,
        max_failed_rules,
        sources,
        overrides,
        verified,
    }
}

/// Configured auth keys by source name, used to mask legacy literal keys in
/// version manifest URLs. Templates stay intact. Sources removed from the
/// current config fall back to the read-only active secret store
/// (`settings::active_rule_source_auth_key`).
fn configured_source_keys(config: &crate::config::Config) -> HashMap<String, String> {
    config
        .rules
        .sources
        .iter()
        .filter_map(|source| {
            rules::source::configured_auth_key(source)
                .map(|key| (source.name.clone(), key.to_owned()))
        })
        .collect()
}

fn version_item(
    rules_dir: &Path,
    info: &VersionInfo,
    source_keys: &HashMap<String, String>,
    config: &crate::config::Config,
) -> RuleVersionItem {
    let manifest = versions::read_manifest(rules_dir, &info.name).ok();
    let fields = version_fields(manifest.as_ref(), info, source_keys, config);
    RuleVersionItem {
        version: info.name.clone(),
        created_at: fields.created_at,
        current: info.current,
        accepted: info.accepted,
        verified: fields.verified,
        rules_total: fields.rules_total,
        sensor_id: fields.sensor_id,
        max_failed_rules: fields.max_failed_rules,
        sources: fields.sources,
        overrides: fields.overrides,
    }
}

fn validate_version_payload(raw: &str, field: &str) -> Result<(), ApiError> {
    if versions::is_valid_version_name(raw) {
        Ok(())
    } else {
        Err(ApiError::invalid_argument(
            field,
            format!("{field} must be a listed version directory name"),
        ))
    }
}

fn version_read_error(version: &str, what: &str, err: &versions::VersionError) -> ApiError {
    tracing::warn!(
        target: "sentinel::api",
        "cannot read {what} for rule version {version}: {err}"
    );
    if err.is_unavailable() {
        ApiError::not_found(format!("rule version {version} {what} is not readable"))
    } else {
        ApiError::internal("failed to read rule version file", err)
    }
}

/// List complete rule version directories, newest first.
///
/// A complete version is a real (non-symlink) directory under
/// `<rules.rules_dir>/versions` named with safe ASCII letters/digits/`-`/`_`
/// (not reserved `current`/`previous`), containing regular `sentinel.rules`,
/// regular `rules.jsonl` (<=256 MiB) and a readable regular `manifest.json`
/// (<=1 MiB); older manifests missing `accepted`/`verified` still default to
/// true. Symlinked directories/files, reserved names, missing rule files and
/// unreadable manifests are skipped (details/diff return 404), while a
/// corrupt/non-UTF-8 `rules.jsonl` can still show the manifest summary and is
/// rejected by diff. No absolute paths are returned.
#[utoipa::path(
    get,
    path = "/api/v1/rules/versions",
    tag = "rules",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("offset" = Option<u32>, Query, description = "Row offset, 0-1000000 (default 0)", minimum = 0, maximum = 1000000)
    ),
    responses(
        (status = 200, description = "Rule versions, newest first", body = RuleVersionListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 500, description = "The rules directory is unreadable", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_rule_versions(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<RuleVersionListResponse>, ApiError> {
    let limit = parse_limit(&params, super::DEFAULT_LIMIT)?;
    let offset = parse_offset(&params)?;
    let rules_dir = state.config.rules.rules_dir.clone();
    let source_keys = configured_source_keys(&state.config);
    let config = Arc::clone(&state.config);
    let result = tokio::task::spawn_blocking(move || {
        let versions = versions::list_versions(&rules_dir)
            .map_err(|err| ApiError::internal("failed to list rule versions", &err))?;
        let total = versions.len() as u64;
        let current_version = versions
            .iter()
            .find(|version| version.current)
            .map(|version| version.name.clone());
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = start.saturating_add(limit as usize).min(versions.len());
        let items = if start >= versions.len() {
            Vec::new()
        } else {
            versions[start..end]
                .iter()
                .map(|info| version_item(&rules_dir, info, &source_keys, &config))
                .collect()
        };
        Ok::<_, ApiError>(RuleVersionListResponse {
            total,
            offset,
            limit,
            current_version,
            items,
        })
    })
    .await
    .map_err(|err| ApiError::internal("rule version task failed", &err))?;
    Ok(Json(result?))
}

/// One rule version's manifest summary.
#[utoipa::path(
    get,
    path = "/api/v1/rules/versions/{version}",
    tag = "rules",
    params(("version" = String, Path, description = "Version directory name from GET /rules/versions")),
    responses(
        (status = 200, description = "Rule version manifest summary", body = RuleVersionDetail),
        (status = 400, description = "Invalid version name", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No such version", body = super::ErrorResponse),
        (status = 500, description = "The rules directory or manifest is unreadable", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_rule_version(
    State(state): State<AppState>,
    AxumPath(version): AxumPath<String>,
) -> Result<Json<RuleVersionDetail>, ApiError> {
    validate_version_payload(&version, "version")?;
    let rules_dir = state.config.rules.rules_dir.clone();
    let source_keys = configured_source_keys(&state.config);
    let config = Arc::clone(&state.config);
    let requested = version.clone();
    let result = tokio::task::spawn_blocking(move || {
        let all = versions::list_versions(&rules_dir)
            .map_err(|err| ApiError::internal("failed to list rule versions", &err))?;
        let Some(index) = all.iter().position(|info| info.name == requested) else {
            return Err(ApiError::not_found(format!(
                "rule version {requested} was not found"
            )));
        };
        let info = &all[index];
        let manifest = versions::read_manifest(&rules_dir, &info.name)
            .map_err(|err| version_read_error(&info.name, "manifest", &err))?;
        let fields = version_fields(Some(&manifest), info, &source_keys, &config);
        let previous_version = all.get(index + 1).map(|item| item.name.clone());
        Ok::<_, ApiError>(RuleVersionDetail {
            version: info.name.clone(),
            created_at: fields.created_at,
            current: info.current,
            accepted: info.accepted,
            verified: fields.verified,
            rules_total: fields.rules_total,
            sensor_id: fields.sensor_id,
            max_failed_rules: fields.max_failed_rules,
            sources: fields.sources,
            overrides: fields.overrides,
            previous_version,
        })
    })
    .await
    .map_err(|err| ApiError::internal("rule version task failed", &err))?;
    Ok(Json(result?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangeKind {
    Added,
    Removed,
    Changed,
}

impl ChangeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
        }
    }
}

fn parse_change_filter(
    params: &HashMap<String, String>,
) -> Result<Option<Vec<ChangeKind>>, ApiError> {
    let Some(raw) = params.get("change") else {
        return Ok(None);
    };
    let mut kinds = Vec::new();
    for token in raw.split(',').map(str::trim) {
        if token.is_empty() {
            return Err(ApiError::invalid_argument(
                "change",
                "change must be a comma separated list of added, removed or changed",
            ));
        }
        let kind = match token {
            "added" => ChangeKind::Added,
            "removed" => ChangeKind::Removed,
            "changed" => ChangeKind::Changed,
            _ => {
                return Err(ApiError::invalid_argument(
                    "change",
                    "change must be a comma separated list of added, removed or changed",
                ));
            }
        };
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    if kinds.is_empty() {
        return Err(ApiError::invalid_argument(
            "change",
            "change must be a comma separated list of added, removed or changed",
        ));
    }
    Ok(Some(kinds))
}

#[derive(Debug, Clone)]
struct DiffEntryMeta {
    signature_id: u32,
    change: ChangeKind,
}

/// Materialized per-rule diff. Only changed/added/removed rules are kept (not
/// the full rule maps), and signature text is already sanitized/truncated so
/// cache memory is proportional to the diff size rather than the ruleset.
#[derive(Debug, Clone)]
struct DiffComputation {
    items: Vec<RuleDiffItem>,
    counts: RuleDiffCounts,
}

#[derive(Debug)]
struct DiffCacheEntry {
    key: String,
    computation: Arc<DiffComputation>,
    estimated_bytes: usize,
}

static DIFF_CACHE: LazyLock<Mutex<VecDeque<DiffCacheEntry>>> =
    LazyLock::new(|| Mutex::new(VecDeque::new()));
static DIFF_SEMAPHORE: LazyLock<Arc<tokio::sync::Semaphore>> = LazyLock::new(|| {
    Arc::new(tokio::sync::Semaphore::new(
        MAX_CONCURRENT_DIFF_COMPUTATIONS,
    ))
});

fn diff_file_signature(path: &Path) -> Result<(u64, u128), ApiError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound
            || err.kind() == std::io::ErrorKind::PermissionDenied
        {
            ApiError::not_found("rule version data is not readable")
        } else {
            ApiError::internal("failed to stat version rules", &err)
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(ApiError::not_found("rule version data is not readable"));
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|delta| delta.as_nanos())
        .unwrap_or(0);
    Ok((meta.len(), mtime))
}

fn diff_side_bytes(side: &Option<RuleDiffSide>) -> usize {
    side.as_ref().map_or(0, |side| {
        side.source.len()
            + side.direction.len()
            + side.signature.as_ref().map_or(0, String::len)
            + 32
    })
}

fn diff_rule_bytes(rule: &StoredRule) -> usize {
    32 + rule.source.len() + rule.direction.len() + rule.signature.as_ref().map_or(0, String::len)
}

fn diff_estimated_bytes(items: &[RuleDiffItem]) -> usize {
    items
        .iter()
        .map(|item| 64 + diff_side_bytes(&item.before) + diff_side_bytes(&item.after))
        .sum()
}

fn diff_limit_error() -> ApiError {
    ApiError::invalid_argument(
        "version",
        format!(
            "rule diff exceeds the supported limit (max {MAX_DIFF_ITEMS} changed rules or {MAX_DIFF_BYTES} estimated bytes); compare a closer version or use the CLI"
        ),
    )
}

fn diff_cache_get(key: &str) -> Option<Arc<DiffComputation>> {
    let guard = DIFF_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .iter()
        .find(|entry| entry.key == key)
        .map(|entry| Arc::clone(&entry.computation))
}

fn diff_cache_put(key: String, computation: Arc<DiffComputation>) {
    let estimated_bytes = diff_estimated_bytes(&computation.items);
    if computation.items.len() > MAX_DIFF_CACHE_ITEMS || estimated_bytes > MAX_DIFF_CACHE_BYTES {
        return;
    }
    let mut guard = DIFF_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.retain(|entry| entry.key != key);
    guard.push_front(DiffCacheEntry {
        key,
        computation,
        estimated_bytes,
    });
    let mut total_bytes: usize = guard.iter().map(|entry| entry.estimated_bytes).sum();
    while guard.len() > MAX_DIFF_CACHE_ENTRIES || total_bytes > MAX_DIFF_CACHE_BYTES {
        let Some(evicted) = guard.pop_back() else {
            break;
        };
        total_bytes = total_bytes.saturating_sub(evicted.estimated_bytes);
    }
}

fn stored_rules_map(rules: Vec<StoredRule>) -> HashMap<u32, StoredRule> {
    rules
        .into_iter()
        .map(|rule| (rule.signature_id, rule))
        .collect()
}

fn compute_diff(
    from: Option<HashMap<u32, StoredRule>>,
    to: HashMap<u32, StoredRule>,
) -> Result<DiffComputation, ApiError> {
    let mut entries = Vec::new();
    let mut added = 0u64;
    let mut removed = 0u64;
    let mut changed = 0u64;
    let mut estimated_bytes = 0usize;
    for (sid, after) in &to {
        match from.as_ref().and_then(|map| map.get(sid)) {
            None => {
                added += 1;
                estimated_bytes = estimated_bytes.saturating_add(64 + diff_rule_bytes(after));
                entries.push(DiffEntryMeta {
                    signature_id: *sid,
                    change: ChangeKind::Added,
                });
            }
            Some(before) => {
                if before.rev != after.rev
                    || before.source != after.source
                    || before.signature != after.signature
                {
                    changed += 1;
                    estimated_bytes = estimated_bytes
                        .saturating_add(64 + diff_rule_bytes(before) + diff_rule_bytes(after));
                    entries.push(DiffEntryMeta {
                        signature_id: *sid,
                        change: ChangeKind::Changed,
                    });
                }
            }
        }
        if entries.len() > MAX_DIFF_ITEMS || estimated_bytes > MAX_DIFF_BYTES {
            return Err(diff_limit_error());
        }
    }
    if let Some(from_map) = &from {
        for sid in from_map.keys() {
            if !to.contains_key(sid) {
                if let Some(before) = from_map.get(sid) {
                    estimated_bytes = estimated_bytes.saturating_add(64 + diff_rule_bytes(before));
                }
                removed += 1;
                entries.push(DiffEntryMeta {
                    signature_id: *sid,
                    change: ChangeKind::Removed,
                });
                if entries.len() > MAX_DIFF_ITEMS || estimated_bytes > MAX_DIFF_BYTES {
                    return Err(diff_limit_error());
                }
            }
        }
    }
    entries.sort_by_key(|entry| entry.signature_id);
    let items = entries
        .into_iter()
        .map(|entry| {
            let before = match entry.change {
                ChangeKind::Added => None,
                ChangeKind::Removed | ChangeKind::Changed => from
                    .as_ref()
                    .and_then(|map| map.get(&entry.signature_id))
                    .map(stored_to_diff_side),
            };
            let after = match entry.change {
                ChangeKind::Removed => None,
                ChangeKind::Added | ChangeKind::Changed => {
                    to.get(&entry.signature_id).map(stored_to_diff_side)
                }
            };
            RuleDiffItem {
                signature_id: entry.signature_id,
                change: entry.change.as_str().to_owned(),
                before,
                after,
            }
        })
        .collect();
    let total = added + removed + changed;
    Ok(DiffComputation {
        items,
        counts: RuleDiffCounts {
            added,
            removed,
            changed,
            total,
        },
    })
}

fn stored_to_diff_side(rule: &StoredRule) -> RuleDiffSide {
    let (signature, signature_truncated) = match rule.signature.as_deref() {
        Some(text) => {
            let (cleaned, truncated) = sanitize_and_truncate(text, MAX_DIFF_SIGNATURE_BYTES);
            (Some(cleaned), truncated)
        }
        None => (None, false),
    };
    RuleDiffSide {
        rev: rule.rev,
        source: clean_text(&rule.source, MAX_SOURCE_FILTER_BYTES),
        direction: clean_text(&rule.direction, 64),
        signature,
        signature_truncated,
    }
}

fn build_diff_page(
    computation: &DiffComputation,
    allowed: Option<&[ChangeKind]>,
    offset: u32,
    limit: u32,
) -> (Vec<RuleDiffItem>, u64, bool) {
    let matches = |item: &RuleDiffItem| {
        allowed.is_none_or(|list| list.iter().any(|kind| kind.as_str() == item.change))
    };
    let total = if let Some(allowed) = allowed {
        let mut sum = 0u64;
        for kind in allowed {
            sum += match kind {
                ChangeKind::Added => computation.counts.added,
                ChangeKind::Removed => computation.counts.removed,
                ChangeKind::Changed => computation.counts.changed,
            };
        }
        sum
    } else {
        computation.counts.total
    };
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let items: Vec<RuleDiffItem> = if start >= computation.items.len() {
        Vec::new()
    } else {
        computation
            .items
            .iter()
            .filter(|item| matches(item))
            .skip(start)
            .take(limit as usize)
            .cloned()
            .collect()
    };
    let returned = items.len() as u64;
    let has_more = u64::from(offset).saturating_add(returned) < total;
    (items, total, has_more)
}

#[derive(Debug, Clone)]
struct DiffRequestMeta {
    rules_dir: PathBuf,
    target_name: String,
    baseline_name: Option<String>,
    from_version: Option<String>,
    against: String,
    key: String,
}

fn resolve_diff_request(
    rules_dir: &Path,
    target_version: &str,
    against: &str,
) -> Result<DiffRequestMeta, ApiError> {
    let all = versions::list_versions(rules_dir)
        .map_err(|err| ApiError::internal("failed to list rule versions", &err))?;
    let Some(target_index) = all.iter().position(|info| info.name == target_version) else {
        return Err(ApiError::not_found(format!(
            "rule version {target_version} was not found"
        )));
    };
    let target_info = &all[target_index];
    let baseline_info = if against == "previous" {
        all.get(target_index + 1)
    } else if against == "current" {
        let Some(current_info) = all.iter().find(|info| info.current) else {
            return Err(ApiError::not_found("no current rule version exists"));
        };
        Some(current_info)
    } else {
        match all.iter().find(|info| info.name == against) {
            Some(info) => Some(info),
            None => {
                return Err(ApiError::not_found(format!(
                    "baseline rule version {against} was not found"
                )));
            }
        }
    };
    let from_version = baseline_info.map(|info| info.name.clone());
    let mut key = format!(
        "{}|diff|{}|{}",
        rules_dir.display(),
        from_version.as_deref().unwrap_or(""),
        target_info.name
    );
    if let Some(info) = baseline_info {
        let path = info.path.join("rules.jsonl");
        let (len, mtime) = diff_file_signature(&path)?;
        key.push_str(&format!("|from={}:{len}:{mtime}", info.name));
    }
    {
        let path = target_info.path.join("rules.jsonl");
        let (len, mtime) = diff_file_signature(&path)?;
        key.push_str(&format!("|to={}:{len}:{mtime}", target_info.name));
    }
    Ok(DiffRequestMeta {
        rules_dir: rules_dir.to_path_buf(),
        target_name: target_info.name.clone(),
        baseline_name: baseline_info.map(|info| info.name.clone()),
        from_version,
        against: against.to_owned(),
        key,
    })
}

/// Load and compute one diff. Callers hold [`DIFF_SEMAPHORE`] only when the
/// cache missed, and this function re-checks the cache after waiting.
fn load_diff_computation(meta: &DiffRequestMeta) -> Result<Arc<DiffComputation>, ApiError> {
    if let Some(hit) = diff_cache_get(&meta.key) {
        return Ok(hit);
    }
    let to_rules = versions::read_rules(&meta.rules_dir, &meta.target_name)
        .map_err(|err| version_read_error(&meta.target_name, "data", &err))?;
    let from_rules = match &meta.baseline_name {
        Some(name) => Some(
            versions::read_rules(&meta.rules_dir, name)
                .map_err(|err| version_read_error(name, "data", &err))?,
        ),
        None => None,
    };
    let from_map = from_rules.map(stored_rules_map);
    let to_map = stored_rules_map(to_rules);
    let computation = Arc::new(compute_diff(from_map, to_map)?);
    diff_cache_put(meta.key.clone(), Arc::clone(&computation));
    Ok(computation)
}

/// Per-rule diff between `version` (target) and a baseline selected by
/// `against`: `previous` (default; the next older listed version), `current`
/// (the version `current` points at), or any listed version name. `added`
/// means the SID is only in the target, `removed` only in the baseline,
/// `changed` both with a different rev/source/rule text. When `against=previous`
/// and no older version exists, `from_version` is `null` and every target rule
/// is `added`. Read-only; no writes are performed.
#[utoipa::path(
    get,
    path = "/api/v1/rules/versions/{version}/diff",
    tag = "rules",
    params(
        ("version" = String, Path, description = "Target version directory name from GET /rules/versions"),
        ("against" = Option<String>, Query, description = "Baseline: previous (default), current, or another listed version name"),
        ("change" = Option<String>, Query, description = "Comma separated change filter: added, removed, changed (default all)"),
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("offset" = Option<u32>, Query, description = "Row offset, 0-1000000 (default 0)", minimum = 0, maximum = 1000000)
    ),
    responses(
        (status = 200, description = "Per-rule diff rows with full counts", body = RuleDiffResponse),
        (status = 400, description = "Invalid parameter or version/against name", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "Version not found or not readable", body = super::ErrorResponse),
        (status = 500, description = "The rules directory is unreadable", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn rule_version_diff(
    State(state): State<AppState>,
    AxumPath(version): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<RuleDiffResponse>, ApiError> {
    validate_version_payload(&version, "version")?;
    let against_raw = match params.get("against") {
        None => "previous".to_owned(),
        Some(raw) => raw.trim().to_owned(),
    };
    if against_raw.is_empty() {
        return Err(ApiError::invalid_argument(
            "against",
            "against must be previous, current or a listed version name",
        ));
    }
    if against_raw != "previous"
        && against_raw != "current"
        && !versions::is_valid_version_name(&against_raw)
    {
        return Err(ApiError::invalid_argument(
            "against",
            "against must be previous, current or a listed version name",
        ));
    }
    let change_filter = parse_change_filter(&params)?;
    let limit = parse_limit(&params, super::DEFAULT_LIMIT)?;
    let offset = parse_offset(&params)?;
    let rules_dir = state.config.rules.rules_dir.clone();
    let target_version = version.clone();
    let against = against_raw.clone();
    let meta = tokio::task::spawn_blocking(move || {
        resolve_diff_request(&rules_dir, &target_version, &against)
    })
    .await
    .map_err(|err| ApiError::internal("rule diff task failed", &err))??;

    // Cache hits return without waiting for the semaphore; only a cold
    // computation holds a permit, and load_diff_computation re-checks the
    // cache after acquiring it so waiters can reuse a just-finished result.
    let computation = if let Some(hit) = diff_cache_get(&meta.key) {
        hit
    } else {
        let _permit = DIFF_SEMAPHORE
            .acquire()
            .await
            .map_err(|_| ApiError::unavailable("rule diff concurrency limiter is closed"))?;
        let meta_for_load = meta.clone();
        tokio::task::spawn_blocking(move || load_diff_computation(&meta_for_load))
            .await
            .map_err(|err| ApiError::internal("rule diff task failed", &err))??
    };
    let (items, total, has_more) =
        build_diff_page(&computation, change_filter.as_deref(), offset, limit);
    Ok(Json(RuleDiffResponse {
        version: meta.target_name.clone(),
        against: meta.against,
        from_version: meta.from_version,
        to_version: meta.target_name,
        counts: computation.counts,
        total,
        offset,
        limit,
        has_more,
        items,
    }))
}

// --- response assembly ----------------------------------------------------

fn build_status(state: &AppState, status: RuleStatus, rules: u64) -> RuleStatusResponse {
    let formats: HashMap<&str, &'static str> = state
        .config
        .rules
        .sources
        .iter()
        .map(|source| (source.name.as_str(), source.format.as_str()))
        .collect();
    let sources: Vec<RuleSourceView> = status
        .sources_for(&state.config.rules)
        .into_iter()
        .map(|source| {
            let format = formats
                .get(source.name.as_str())
                .copied()
                .unwrap_or_else(|| crate::config::RuleSourceFormat::default().as_str())
                .to_owned();
            RuleSourceView {
                name: source.name,
                url: source.url,
                enabled: source.enabled,
                format,
                status: source.status,
                rules: source.rules,
                last_success: source.last_success.map(rfc3339_secs),
                message: source.message,
                consecutive_failures: source.consecutive_failures,
                next_retry: source.next_retry.map(rfc3339_secs),
            }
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
    use crate::labels::SignatureLabels;

    /// The task slot is process-wide; serialise the tests that mutate it.
    static TEST_LOCK: Mutex<()> = Mutex::new(());
    /// The catalog cache is process-wide; serialise catalog cache tests.
    static CATALOG_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
        LazyLock::new(|| tokio::sync::Mutex::new(()));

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
    fn active_task_reports_only_running_tasks() {
        let _guard = TEST_LOCK.lock().unwrap();
        *lock() = None;
        assert!(active_task().is_none());
        let task = begin("update", false).unwrap();
        assert_eq!(active_task().unwrap().id, task.id);
        finish(&task.id, Err(anyhow::anyhow!("done")));
        assert!(active_task().is_none());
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

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn effectiveness_parameters_are_validated() {
        let defaults = parse_effectiveness_query(&HashMap::new()).unwrap();
        assert_eq!(defaults.days, 7);
        assert_eq!(defaults.limit, 50);
        assert_eq!(defaults.offset, 0);
        assert_eq!(defaults.sort, EffectivenessSort::SignatureId);
        assert_eq!(defaults.order, SortOrder::Asc);
        assert!(defaults.q.is_none());
        assert!(defaults.verdict.is_none());

        let parsed = parse_effectiveness_query(&params(&[
            ("days", "30"),
            ("q", " Trojan "),
            ("source", "et/open"),
            ("status", "stale"),
            ("enabled", "false"),
            ("sensor_id", "sensor-a"),
            ("sort", "hits"),
            ("order", "desc"),
            ("limit", "10"),
            ("offset", "20"),
        ]))
        .unwrap();
        assert_eq!(parsed.days, 30);
        assert_eq!(parsed.q.as_deref(), Some("Trojan"));
        assert_eq!(parsed.source.as_deref(), Some("et/open"));
        assert_eq!(parsed.verdict, Some(VerdictFilter::Stale));
        assert_eq!(parsed.enabled, Some(false));
        assert_eq!(parsed.sensor_id.as_deref(), Some("sensor-a"));
        assert_eq!(parsed.sort, EffectivenessSort::Hits);
        assert_eq!(parsed.order, SortOrder::Desc);
        assert_eq!(parsed.limit, 10);
        assert_eq!(parsed.offset, 20);

        for bad in ["0", "91", "week", ""] {
            let error = parse_effectiveness_query(&params(&[("days", bad)])).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        for (key, value) in [
            ("status", "weird"),
            ("sort", "name"),
            ("order", "up"),
            ("enabled", "maybe"),
            ("limit", "0"),
            ("limit", "501"),
            ("offset", "-1"),
            ("offset", "1000001"),
        ] {
            let error = parse_effectiveness_query(&params(&[(key, value)])).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{key}={value}");
        }
        let long = "x".repeat(MAX_RULE_QUERY_BYTES + 1);
        assert!(parse_effectiveness_query(&params(&[("q", &long)])).is_err());
    }

    #[test]
    fn effectiveness_window_is_utc_calendar_days_including_today() {
        let now = DateTime::parse_from_rfc3339("2026-12-18T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let window = resolve_effectiveness_window(7, now).unwrap();
        assert_eq!(window.dates.len(), 7);
        assert_eq!(window.dates.first().unwrap(), "2026-12-12");
        assert_eq!(window.dates.last().unwrap(), "2026-12-18");
        assert_eq!(window.from.to_rfc3339(), "2026-12-12T00:00:00+00:00");
        assert_eq!(window.to, now);
        assert!(resolve_effectiveness_window(0, now).is_err());
        assert!(resolve_effectiveness_window(91, now).is_err());
    }

    fn catalog_fixture() -> RuleCatalog {
        RuleCatalog {
            rules: HashMap::from([
                (
                    100,
                    CatalogRule {
                        description: "alpha".to_owned(),
                        category: "trojan".to_owned(),
                        source: "et/open".to_owned(),
                        rev: Some(2),
                        direction: "to_server".to_owned(),
                    },
                ),
                (
                    200,
                    CatalogRule {
                        description: "beta".to_owned(),
                        category: "policy".to_owned(),
                        source: "local".to_owned(),
                        rev: Some(1),
                        direction: "->".to_owned(),
                    },
                ),
                (
                    300,
                    CatalogRule {
                        description: "gamma".to_owned(),
                        category: String::new(),
                        source: "local".to_owned(),
                        rev: None,
                        direction: "to_client".to_owned(),
                    },
                ),
            ]),
        }
    }

    fn observed_fixture(
        now: DateTime<Utc>,
    ) -> (
        HashMap<u32, ObservedRule>,
        HashMap<u32, HashMap<String, u64>>,
    ) {
        let day_old = (now - ChronoDuration::days(1))
            .format("%Y-%m-%d")
            .to_string();
        let day_today = now.format("%Y-%m-%d").to_string();
        let observed = HashMap::from([
            (
                100,
                ObservedRule {
                    hits: 12,
                    last_hit: now - ChronoDuration::minutes(1),
                    signature: "alert sig 100".to_owned(),
                    category: "from-alert".to_owned(),
                    rule_source: "alert-source".to_owned(),
                },
            ),
            (
                200,
                ObservedRule {
                    hits: 2,
                    last_hit: now - ChronoDuration::hours(5),
                    signature: "alert sig 200".to_owned(),
                    category: "from-alert".to_owned(),
                    rule_source: "alert-source".to_owned(),
                },
            ),
            (
                999,
                ObservedRule {
                    hits: 1,
                    last_hit: now - ChronoDuration::minutes(30),
                    signature: "retired rule".to_owned(),
                    category: "retired-cat".to_owned(),
                    rule_source: "old-source".to_owned(),
                },
            ),
        ]);
        let daily = HashMap::from([
            (
                100,
                HashMap::from([(day_old.clone(), 5), (day_today.clone(), 7)]),
            ),
            (200, HashMap::from([(day_old, 2)])),
            (999, HashMap::from([(day_today, 1)])),
        ]);
        (observed, daily)
    }

    fn build_effectiveness_response(
        catalog: &RuleCatalog,
        observed: &HashMap<u32, ObservedRule>,
        daily: &HashMap<u32, HashMap<String, u64>>,
        query: &EffectivenessQuery,
        window: &EffectivenessWindow,
    ) -> RuleEffectivenessResponse {
        let labels = SignatureLabels::empty();
        let selection =
            select_effectiveness_rows(catalog, observed.clone(), query, window, &labels);
        assemble_effectiveness_response(selection, daily, &labels)
    }

    fn effectiveness_query(overrides: &[(&str, &str)]) -> EffectivenessQuery {
        let mut query = parse_effectiveness_query(&HashMap::new()).unwrap();
        for (key, value) in overrides {
            let mut map = HashMap::new();
            map.insert((*key).to_owned(), (*value).to_owned());
            match *key {
                "q" => query.q = parse_text_bounded(&map, "q", 256).unwrap(),
                "source" => query.source = parse_text_bounded(&map, "source", 128).unwrap(),
                "status" => {
                    query.verdict = Some(match *value {
                        "active" => VerdictFilter::Active,
                        "stale" => VerdictFilter::Stale,
                        _ => VerdictFilter::NoHits,
                    });
                }
                "enabled" => query.enabled = Some(*value == "true"),
                "sensor_id" => query.sensor_id = Some((*value).to_owned()),
                "sort" => {
                    query.sort = match *value {
                        "hits" => EffectivenessSort::Hits,
                        "last_hit" => EffectivenessSort::LastHit,
                        _ => EffectivenessSort::SignatureId,
                    };
                }
                "order" => {
                    query.order = if *value == "desc" {
                        SortOrder::Desc
                    } else {
                        SortOrder::Asc
                    }
                }
                "limit" => query.limit = value.parse().unwrap(),
                "offset" => query.offset = value.parse().unwrap(),
                _ => {}
            }
        }
        query
    }

    #[test]
    fn effectiveness_merges_catalog_and_observations_with_filters_and_pagination() {
        let now = DateTime::parse_from_rfc3339("2026-12-18T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let window = resolve_effectiveness_window(7, now).unwrap();
        let catalog = catalog_fixture();
        let (observed, daily) = observed_fixture(now);
        let query = effectiveness_query(&[("limit", "2")]);
        let response = build_effectiveness_response(&catalog, &observed, &daily, &query, &window);

        assert_eq!(response.window.days, 7);
        assert_eq!(response.window.timezone, "UTC");
        assert_eq!(response.window.active_min_hits, 10);
        assert_eq!(response.summary.catalog_rules, 3);
        assert_eq!(response.summary.observed_rules, 3);
        assert_eq!(response.summary.total_rules, 4);
        assert_eq!(response.summary.active_rules, 1);
        assert_eq!(response.summary.stale_rules, 2);
        assert_eq!(response.summary.no_hits_rules, 1);
        assert_eq!(response.summary.total_hits, 15);
        assert_eq!(response.total, 4);
        assert!(response.has_more);
        let ids: Vec<u32> = response
            .items
            .iter()
            .map(|item| item.signature_id)
            .collect();
        assert_eq!(ids, vec![100, 200]);
        let first = &response.items[0];
        assert!(first.enabled);
        assert_eq!(first.description, "alpha");
        assert_eq!(first.category, "trojan");
        assert_eq!(first.source, "et/open");
        assert!(first.signature_zh.is_none());
        assert_eq!(first.rev, Some(2));
        assert_eq!(first.direction, "to_server");
        assert_eq!(first.window_hits, 12);
        assert_eq!(first.verdict, "active");
        assert!(first.last_hit.is_some());
        assert_eq!(first.daily.len(), 7);
        assert_eq!(first.daily.iter().map(|day| day.count).sum::<u64>(), 12);
        assert_eq!(response.items[1].verdict, "stale");

        // Retired/observed-only signature: not enabled, metadata from alerts.
        let retired_query = effectiveness_query(&[("enabled", "false")]);
        let retired =
            build_effectiveness_response(&catalog, &observed, &daily, &retired_query, &window);
        assert_eq!(retired.total, 1);
        let item = &retired.items[0];
        assert_eq!(item.signature_id, 999);
        assert!(!item.enabled);
        assert_eq!(item.description, "retired rule");
        assert_eq!(item.category, "retired-cat");
        assert_eq!(item.source, "old-source");
        assert!(item.signature_zh.is_none());
        assert_eq!(item.direction, "");
        assert_eq!(item.verdict, "stale");

        let active = build_effectiveness_response(
            &catalog,
            &observed,
            &daily,
            &effectiveness_query(&[("status", "active")]),
            &window,
        );
        assert_eq!(active.total, 1);
        assert_eq!(active.items[0].signature_id, 100);

        let no_hits = build_effectiveness_response(
            &catalog,
            &observed,
            &daily,
            &effectiveness_query(&[("status", "no_hits")]),
            &window,
        );
        assert_eq!(no_hits.total, 1);
        assert_eq!(no_hits.items[0].signature_id, 300);
        assert_eq!(no_hits.items[0].window_hits, 0);
        assert!(no_hits.items[0].last_hit.is_none());
        assert!(no_hits.items[0].daily.iter().all(|day| day.count == 0));

        let search = build_effectiveness_response(
            &catalog,
            &observed,
            &daily,
            &effectiveness_query(&[("q", "BETA")]),
            &window,
        );
        assert_eq!(search.total, 1);
        assert_eq!(search.items[0].signature_id, 200);

        let by_source = build_effectiveness_response(
            &catalog,
            &observed,
            &daily,
            &effectiveness_query(&[("source", "et/open")]),
            &window,
        );
        assert_eq!(by_source.total, 1);
        assert_eq!(by_source.items[0].signature_id, 100);

        let by_hits = build_effectiveness_response(
            &catalog,
            &observed,
            &daily,
            &effectiveness_query(&[("sort", "hits"), ("order", "desc")]),
            &window,
        );
        let ids: Vec<u32> = by_hits.items.iter().map(|item| item.signature_id).collect();
        assert_eq!(ids, vec![100, 200, 999, 300]);

        let by_last = build_effectiveness_response(
            &catalog,
            &observed,
            &daily,
            &effectiveness_query(&[("sort", "last_hit"), ("order", "desc")]),
            &window,
        );
        let ids: Vec<u32> = by_last.items.iter().map(|item| item.signature_id).collect();
        assert_eq!(ids, vec![100, 999, 200, 300], "null last_hit always last");

        let second_page = build_effectiveness_response(
            &catalog,
            &observed,
            &daily,
            &effectiveness_query(&[("limit", "2"), ("offset", "2")]),
            &window,
        );
        let ids: Vec<u32> = second_page
            .items
            .iter()
            .map(|item| item.signature_id)
            .collect();
        assert_eq!(ids, vec![300, 999]);
        assert!(!second_page.has_more);
        let beyond = build_effectiveness_response(
            &catalog,
            &observed,
            &daily,
            &effectiveness_query(&[("offset", "99")]),
            &window,
        );
        assert!(beyond.items.is_empty());
        assert!(!beyond.has_more);
        assert_eq!(beyond.total, 4);
    }

    #[tokio::test]
    async fn effectiveness_search_matches_chinese_labels_and_template_translations() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let labels = SignatureLabels::load(store.pool()).await.unwrap();
        assert_eq!(
            labels
                .signature_zh(2013926, "ET INFO HTTP traffic on port 443 (POST)")
                .as_deref(),
            Some("ET 信息 443 端口上的 HTTP 通信（POST）")
        );
        let now = DateTime::parse_from_rfc3339("2026-12-18T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let window = resolve_effectiveness_window(7, now).unwrap();
        let rule = |description: &str, source: &str| CatalogRule {
            description: description.to_owned(),
            category: "test".to_owned(),
            source: source.to_owned(),
            rev: Some(1),
            direction: "to_server".to_owned(),
        };
        let catalog = RuleCatalog {
            rules: HashMap::from([
                (
                    2013926,
                    rule("ET INFO HTTP traffic on port 443 (POST)", "et/open"),
                ),
                (
                    92024574,
                    rule(
                        "ThreatFox NetSupportManager RAT botnet C2 traffic \
                         (ip:port - confidence level: 99%)",
                        "abuse.ch/threatfox",
                    ),
                ),
                (
                    92024575,
                    rule(
                        "ThreatFox Unknown malware payload delivery \
                         (url - confidence level: 85%)",
                        "abuse.ch/threatfox",
                    ),
                ),
            ]),
        };
        let observed: HashMap<u32, ObservedRule> = HashMap::new();

        let chinese_seed = select_effectiveness_rows(
            &catalog,
            observed.clone(),
            &effectiveness_query(&[("q", "443 端口上的 HTTP")]),
            &window,
            &labels,
        );
        assert_eq!(chinese_seed.total, 1);
        assert_eq!(chinese_seed.page[0].signature_id, 2013926);
        assert_eq!(chinese_seed.summary.total_rules, 3);

        let english = select_effectiveness_rows(
            &catalog,
            observed.clone(),
            &effectiveness_query(&[("q", "HTTP TRAFFIC ON PORT 443")]),
            &window,
            &labels,
        );
        assert_eq!(english.total, 1);
        assert_eq!(english.page[0].signature_id, 2013926);

        // "恶意软件情报" only exists in the generated Chinese template labels.
        let q = "恶意软件情报";
        let template_query = effectiveness_query(&[("q", q), ("limit", "1")]);
        let first_page = select_effectiveness_rows(
            &catalog,
            observed.clone(),
            &template_query,
            &window,
            &labels,
        );
        assert_eq!(first_page.total, 2);
        assert_eq!(first_page.page.len(), 1);
        assert_eq!(first_page.page[0].signature_id, 92024574);
        assert!(first_page.has_more);
        let response = assemble_effectiveness_response(first_page, &HashMap::new(), &labels);
        assert_eq!(
            response.items[0].signature_zh.as_deref(),
            Some("恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 99%）")
        );

        let second_query = effectiveness_query(&[("q", q), ("limit", "1"), ("offset", "1")]);
        let second_page =
            select_effectiveness_rows(&catalog, observed.clone(), &second_query, &window, &labels);
        assert_eq!(second_page.total, 2);
        assert_eq!(second_page.page.len(), 1);
        assert_eq!(second_page.page[0].signature_id, 92024575);
        assert!(!second_page.has_more);

        let beyond_query = effectiveness_query(&[("q", q), ("offset", "2")]);
        let beyond = select_effectiveness_rows(&catalog, observed, &beyond_query, &window, &labels);
        assert_eq!(beyond.total, 2);
        assert!(beyond.page.is_empty());
    }

    #[tokio::test]
    async fn effectiveness_search_matches_ascii_tokens_in_exact_labels() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let entry = crate::labels::LabelEntry {
            signature_id: 2013999,
            signature: "plain english description".to_owned(),
            label_zh: "中文标签 专属 Token123".to_owned(),
        };
        crate::labels::import_entries(
            store.pool(),
            &[entry],
            true,
            crate::labels::LabelSource::Import,
        )
        .await
        .unwrap();
        let labels = SignatureLabels::load(store.pool()).await.unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-18T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let window = resolve_effectiveness_window(7, now).unwrap();
        let catalog = RuleCatalog {
            rules: HashMap::from([(
                2013999,
                CatalogRule {
                    description: "plain english description".to_owned(),
                    category: "test".to_owned(),
                    source: "local".to_owned(),
                    rev: Some(1),
                    direction: "to_server".to_owned(),
                },
            )]),
        };

        for q in ["token123", "TOKEN123"] {
            let selection = select_effectiveness_rows(
                &catalog,
                HashMap::new(),
                &effectiveness_query(&[("q", q)]),
                &window,
                &labels,
            );
            assert_eq!(selection.total, 1, "q={q}");
            assert_eq!(selection.page[0].signature_id, 2013999);
        }
        let miss = select_effectiveness_rows(
            &catalog,
            HashMap::new(),
            &effectiveness_query(&[("q", "missingtoken")]),
            &window,
            &labels,
        );
        assert_eq!(miss.total, 0);
    }

    fn stored_rule(sid: u32, rev: Option<i64>, signature: Option<&str>) -> StoredRule {
        StoredRule {
            signature_id: sid,
            rev,
            source: "et/open".to_owned(),
            direction: "to_server".to_owned(),
            signature: signature.map(str::to_owned),
        }
    }

    #[test]
    fn diff_computation_counts_filters_and_paginates() {
        let from = stored_rules_map(vec![
            stored_rule(1, Some(1), Some("rule one")),
            stored_rule(2, Some(1), Some("rule two")),
            stored_rule(3, Some(1), Some("rule three")),
        ]);
        let to = stored_rules_map(vec![
            stored_rule(2, Some(2), Some("rule two")),
            stored_rule(3, Some(1), Some("rule three")),
            stored_rule(4, Some(1), Some("rule four")),
        ]);
        let computation = compute_diff(Some(from), to).unwrap();
        assert_eq!(
            computation.counts,
            RuleDiffCounts {
                added: 1,
                removed: 1,
                changed: 1,
                total: 3,
            }
        );

        let (items, total, has_more) = build_diff_page(&computation, None, 0, 50);
        assert_eq!(total, 3);
        assert!(!has_more);
        let sids: Vec<u32> = items.iter().map(|item| item.signature_id).collect();
        assert_eq!(sids, vec![1, 2, 4]);
        assert_eq!(items[0].change, "removed");
        assert!(items[0].before.is_some());
        assert!(items[0].after.is_none());
        assert_eq!(items[1].change, "changed");
        assert_eq!(items[1].before.as_ref().unwrap().rev, Some(1));
        assert_eq!(items[1].after.as_ref().unwrap().rev, Some(2));
        assert_eq!(items[2].change, "added");
        assert!(items[2].before.is_none());
        assert_eq!(
            items[2].after.as_ref().unwrap().signature.as_deref(),
            Some("rule four")
        );

        let (only_added, total, _) =
            build_diff_page(&computation, Some(&[ChangeKind::Added]), 0, 50);
        assert_eq!(total, 1);
        assert_eq!(only_added.len(), 1);
        assert_eq!(only_added[0].signature_id, 4);

        let (two_kinds, total, _) = build_diff_page(
            &computation,
            Some(&[ChangeKind::Removed, ChangeKind::Changed]),
            0,
            50,
        );
        assert_eq!(total, 2);
        assert_eq!(two_kinds.len(), 2);

        let (page, total, has_more) = build_diff_page(&computation, None, 1, 1);
        assert_eq!(total, 3);
        assert!(has_more);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].signature_id, 2);
        let (last_page, total, has_more) = build_diff_page(&computation, None, 2, 1);
        assert_eq!(total, 3);
        assert!(!has_more);
        assert_eq!(last_page[0].signature_id, 4);

        let long = format!(
            "alert tcp any any -> any any (msg:\"long\")\n{}",
            "x".repeat(3000)
        );
        let side = stored_to_diff_side(&stored_rule(9, None, Some(&long)));
        assert!(side.signature_truncated);
        let text = side.signature.unwrap();
        assert!(text.len() <= MAX_DIFF_SIGNATURE_BYTES);
        assert!(text.ends_with("..."));
        assert!(!text.contains('\n'));
        let empty_side = stored_to_diff_side(&stored_rule(10, None, None));
        assert!(empty_side.signature.is_none());
        assert!(!empty_side.signature_truncated);
    }

    #[test]
    fn version_names_reject_traversal_and_unusual_characters() {
        for valid in ["20260101T000000Z", "20260101T000000Z-2", "v1", "a_b"] {
            assert!(versions::is_valid_version_name(valid), "{valid}");
        }
        for invalid in [
            "",
            "..",
            "../etc",
            "versions/../x",
            "a/b",
            "a.b",
            "a b",
            &"x".repeat(129),
        ] {
            assert!(!versions::is_valid_version_name(invalid), "{invalid}");
            assert!(validate_version_payload(invalid, "version").is_err());
        }
        assert!(validate_version_payload("20260101T000000Z", "version").is_ok());
    }

    #[test]
    fn diff_cache_is_bounded_by_entries_items_and_bytes() {
        DIFF_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        let small = Arc::new(compute_diff(None, HashMap::new()).unwrap());
        for index in 0..(MAX_DIFF_CACHE_ENTRIES + 2) {
            diff_cache_put(format!("test-key-{index}"), Arc::clone(&small));
        }
        assert!(diff_cache_get("test-key-0").is_none());
        assert!(diff_cache_get("test-key-1").is_none());
        assert!(diff_cache_get("test-key-2").is_some());
        assert!(diff_cache_get("test-key-5").is_some());

        // Too many diff items: never cached.
        let too_many_items: Vec<RuleDiffItem> = (0..=u32::try_from(MAX_DIFF_CACHE_ITEMS).unwrap())
            .map(|sid| RuleDiffItem {
                signature_id: sid,
                change: "added".to_owned(),
                before: None,
                after: Some(RuleDiffSide {
                    rev: None,
                    source: "s".to_owned(),
                    direction: "->".to_owned(),
                    signature: None,
                    signature_truncated: false,
                }),
            })
            .collect();
        let too_many = Arc::new(DiffComputation {
            counts: RuleDiffCounts {
                added: too_many_items.len() as u64,
                removed: 0,
                changed: 0,
                total: too_many_items.len() as u64,
            },
            items: too_many_items,
        });
        diff_cache_put("test-too-many".to_owned(), too_many);
        assert!(diff_cache_get("test-too-many").is_none());

        // One entry over the byte budget is not cached; smaller entries evict
        // when the total byte budget is exceeded.
        let big_signature = "x".repeat(MAX_DIFF_SIGNATURE_BYTES);
        let make_big = |count: usize| -> Arc<DiffComputation> {
            let items: Vec<RuleDiffItem> = (0..count)
                .map(|sid| RuleDiffItem {
                    signature_id: sid as u32,
                    change: "changed".to_owned(),
                    before: Some(RuleDiffSide {
                        rev: Some(1),
                        source: "et/open".to_owned(),
                        direction: "->".to_owned(),
                        signature: Some(big_signature.clone()),
                        signature_truncated: false,
                    }),
                    after: Some(RuleDiffSide {
                        rev: Some(2),
                        source: "et/open".to_owned(),
                        direction: "->".to_owned(),
                        signature: Some(big_signature.clone()),
                        signature_truncated: false,
                    }),
                })
                .collect();
            let total = items.len() as u64;
            Arc::new(DiffComputation {
                items,
                counts: RuleDiffCounts {
                    added: 0,
                    removed: 0,
                    changed: total,
                    total,
                },
            })
        };
        let item_bytes = 64 + 2 * (7 + 2 + MAX_DIFF_SIGNATURE_BYTES + 32);
        let per_entry = (MAX_DIFF_CACHE_BYTES / item_bytes) + 2;
        diff_cache_put("test-big".to_owned(), make_big(per_entry));
        assert!(diff_cache_get("test-big").is_none());
        let small_big = make_big(per_entry / 2 + 1);
        let estimated = diff_estimated_bytes(&small_big.items);
        assert!(estimated <= MAX_DIFF_CACHE_BYTES && estimated * 2 > MAX_DIFF_CACHE_BYTES);
        diff_cache_put("test-byte-0".to_owned(), Arc::clone(&small_big));
        diff_cache_put("test-byte-1".to_owned(), Arc::clone(&small_big));
        assert!(diff_cache_get("test-byte-0").is_none());
        assert!(diff_cache_get("test-byte-1").is_some());
        DIFF_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    #[test]
    fn diff_computation_enforces_item_and_byte_limits() {
        let many_to: HashMap<u32, StoredRule> = (0..=u32::try_from(MAX_DIFF_ITEMS).unwrap())
            .map(|sid| (sid, stored_rule(sid, Some(1), Some("rule"))))
            .collect();
        let err = compute_diff(None, many_to).unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);

        // A few large rules exceed the estimated byte budget even though the
        // item count is small.
        let large_sig = "x".repeat(MAX_DIFF_SIGNATURE_BYTES);
        let per_rule = 64 + 32 + 7 + 9 + large_sig.len();
        let count = (MAX_DIFF_BYTES / per_rule) + 2;
        let byte_heavy: HashMap<u32, StoredRule> = (0..u32::try_from(count).unwrap())
            .map(|sid| (sid, stored_rule(sid, Some(1), Some(&large_sig))))
            .collect();
        let err = compute_diff(None, byte_heavy).unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn diff_file_signature_tracks_size_and_rejects_non_regular() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-diff-signature-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.jsonl");
        std::fs::write(&path, b"one\n").unwrap();
        let first = diff_file_signature(&path).unwrap();
        std::fs::write(&path, b"longer\n").unwrap();
        let second = diff_file_signature(&path).unwrap();
        assert_ne!(first.0, second.0);
        assert!(diff_file_signature(&dir.join("missing")).is_err());
        assert!(diff_file_signature(&dir).is_err());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(diff_file_signature(&link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn effectiveness_daily_query_only_requests_page_sids() {
        let now = DateTime::parse_from_rfc3339("2026-12-18T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let window = resolve_effectiveness_window(7, now).unwrap();
        let catalog = catalog_fixture();
        let (observed, _daily) = observed_fixture(now);
        let query = effectiveness_query(&[("limit", "2"), ("sensor_id", "sensor-a")]);
        let selection = select_effectiveness_rows(
            &catalog,
            observed,
            &query,
            &window,
            &crate::labels::SignatureLabels::empty(),
        );
        let page_sids: Vec<u32> = selection.page.iter().map(|row| row.signature_id).collect();
        assert_eq!(page_sids, vec![100, 200]);
        let (sql, binds) = build_daily_effectiveness_query(&query, &window, &page_sids);
        assert!(sql.contains("signature_id IN (?, ?)"), "{sql}");
        assert!(sql.contains("LIMIT 50001"), "{sql}");
        let (summary_sql, summary_binds) = build_summary_effectiveness_query(&query, &window);
        assert!(summary_sql.contains("LIMIT 200001"), "{summary_sql}");
        assert_eq!(summary_binds.len(), 3, "2 time bounds + sensor_id");
        let bound_sids: Vec<u32> = binds
            .iter()
            .filter_map(|bind| match bind {
                Bind::U32(value) => Some(*value),
                _ => None,
            })
            .collect();
        assert_eq!(bound_sids, vec![100, 200]);
        let placeholders = sql.matches('?').count();
        assert_eq!(
            placeholders, 5,
            "2 time bounds + sensor_id + 2 signature ids"
        );
        // Empty page never issues a daily query with an empty IN list.
        let (empty_sql, _) = build_daily_effectiveness_query(&query, &window, &[]);
        assert!(empty_sql.contains("1 = 0"), "{empty_sql}");
        // Non-page SIDs (999, 300) are not bound in the daily query.
        assert!(!bound_sids.contains(&999));
        assert!(!bound_sids.contains(&300));
    }

    #[test]
    fn effectiveness_selection_handles_50k_rules_without_daily_fill() {
        let now = DateTime::parse_from_rfc3339("2026-12-18T09:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let window = resolve_effectiveness_window(7, now).unwrap();
        let mut rules = HashMap::with_capacity(50_000);
        for sid in 1..=50_000u32 {
            rules.insert(
                sid,
                CatalogRule {
                    description: format!("rule {sid}"),
                    category: "test".to_owned(),
                    source: "et/open".to_owned(),
                    rev: Some(1),
                    direction: "to_server".to_owned(),
                },
            );
        }
        let catalog = RuleCatalog { rules };
        let observed: HashMap<u32, ObservedRule> = (1..=10_000u32)
            .map(|sid| {
                (
                    sid,
                    ObservedRule {
                        hits: if sid % 100 == 0 { 12 } else { 1 },
                        last_hit: now,
                        signature: format!("sig {sid}"),
                        category: "test".to_owned(),
                        rule_source: "et/open".to_owned(),
                    },
                )
            })
            .collect();
        let query = effectiveness_query(&[("limit", "50"), ("sort", "hits"), ("order", "desc")]);
        let started = std::time::Instant::now();
        let selection = select_effectiveness_rows(
            &catalog,
            observed,
            &query,
            &window,
            &crate::labels::SignatureLabels::empty(),
        );
        let elapsed = started.elapsed();
        assert_eq!(selection.summary.catalog_rules, 50_000);
        assert_eq!(selection.summary.total_rules, 50_000);
        assert_eq!(selection.summary.observed_rules, 10_000);
        assert_eq!(selection.total, 50_000);
        assert_eq!(selection.page.len(), 50);
        assert!(selection.has_more);
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "50k selection took {elapsed:?}"
        );
        // Assembly only builds daily arrays for the 50 page rows.
        let response = assemble_effectiveness_response(
            selection,
            &HashMap::new(),
            &crate::labels::SignatureLabels::empty(),
        );
        assert_eq!(response.items.len(), 50);
        assert_eq!(response.items[0].daily.len(), 7);
        assert_eq!(
            response
                .items
                .iter()
                .map(|item| item.daily.len())
                .sum::<usize>(),
            350
        );
    }

    #[test]
    fn sanitize_and_truncate_respects_utf8_boundaries() {
        let text = format!("规则检测{}\n控制", "测".repeat(300));
        let (out, truncated) = sanitize_and_truncate(&text, 512);
        assert!(truncated);
        assert!(out.len() <= 512);
        assert!(out.ends_with("..."));
        assert!(!out.contains('\n'));
        assert!(!out.contains('\u{FFFD}'));
        assert!(std::str::from_utf8(out.as_bytes()).is_ok());
        let (tiny, tiny_truncated) = sanitize_and_truncate(&text, 2);
        assert!(tiny_truncated);
        assert!(tiny.len() <= 2);
        assert!(tiny.is_empty());
        let (short, short_truncated) = sanitize_and_truncate("abc", 512);
        assert_eq!(short, "abc");
        assert!(!short_truncated);
    }

    #[tokio::test]
    async fn rule_catalog_prefers_sqlite_caches_and_falls_back_to_current_jsonl() {
        let _guard = CATALOG_TEST_LOCK.lock().await;
        let dir =
            std::env::temp_dir().join(format!("sentinel-api-rules-catalog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rules_dir = dir.join("rules");
        let version = "20260101T000000Z";
        let manifest = VersionManifest {
            version: version.to_owned(),
            created_at: Utc::now(),
            sensor_id: "sensor-a".to_owned(),
            rules_total: 1,
            max_failed_rules: 0,
            sources: Vec::new(),
            overrides: crate::rules::parse::OverrideReport::default(),
            accepted: true,
            verified: true,
        };
        versions::write_version(
            &rules_dir,
            &manifest,
            "alert tcp any any -> any any (msg:\"from version\"; classtype:trojan-activity; sid:1; rev:1;)\n",
            &[stored_rule(
                1,
                Some(1),
                Some(
                    "alert tcp any any -> any any (msg:\"from version\"; classtype:trojan-activity; sid:1; rev:1;)",
                ),
            )],
            &[],
        )
        .unwrap();
        versions::switch_current(&rules_dir, version).unwrap();

        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        *CATALOG_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;

        let fallback = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert_eq!(fallback.len(), 1);
        let rule = fallback.rules.get(&1).unwrap();
        assert_eq!(rule.description, "from version");
        assert_eq!(rule.category, "trojan-activity");
        assert_eq!(rule.source, "et/open");
        assert_eq!(rule.direction, "to_server");

        sqlx::query(
            "INSERT INTO rule_sids (signature_id, rev, source, direction, signature, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(500_i64)
        .bind(Some(3_i64))
        .bind("et/open")
        .bind("to_server")
        .bind("alert tcp any any -> any 80 (msg:\"from sqlite\"; classtype:policy-violation; sid:500; rev:3;)")
        .bind("2026-01-01T00:00:00.000Z")
        .execute(store.pool())
        .await
        .unwrap();

        let from_sqlite = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert_eq!(from_sqlite.len(), 1);
        assert!(!from_sqlite.rules.contains_key(&1));
        let rule = from_sqlite.rules.get(&500).unwrap();
        assert_eq!(rule.description, "from sqlite");
        assert_eq!(rule.category, "policy-violation");
        assert_eq!(rule.source, "et/open");
        assert_eq!(rule.rev, Some(3));

        let cached = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert!(Arc::ptr_eq(&from_sqlite, &cached), "second read uses cache");

        sqlx::query(
            "UPDATE rule_sids SET signature = ?, source = ?, updated_at = ? \
             WHERE signature_id = 500",
        )
        .bind("alert udp any any -> any 53 (msg:\"updated sqlite\"; sid:500; rev:4;)")
        .bind("local")
        .bind("2026-01-01T00:00:01.000Z")
        .execute(store.pool())
        .await
        .unwrap();
        let updated = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        let rule = updated.rules.get(&500).unwrap();
        assert_eq!(rule.description, "updated sqlite");
        assert_eq!(rule.source, "local");
        assert_eq!(rule.rev, Some(3));

        // Same row count, same timestamp and same byte lengths: the in-memory
        // fallback still detects the write through total_changes/data_version.
        sqlx::query("UPDATE rule_sids SET source = 'other' WHERE signature_id = 500")
            .execute(store.pool())
            .await
            .unwrap();
        let same_shape = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert_eq!(same_shape.rules.get(&500).unwrap().source, "other");

        sqlx::query("DELETE FROM rule_sids")
            .execute(store.pool())
            .await
            .unwrap();
        let back_to_fallback = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert_eq!(back_to_fallback.len(), 1);
        assert!(back_to_fallback.rules.contains_key(&1));

        // Replacing the fallback rules.jsonl invalidates the cached catalog.
        let rules_path = versions::version_dir(&rules_dir, version).join("rules.jsonl");
        std::fs::write(
            &rules_path,
            "{\"signature_id\":2,\"rev\":1,\"source\":\"et/open\",\"direction\":\"to_server\",\"signature\":\"alert tcp any any -> any any (msg:\\\"changed\\\"; sid:2; rev:1;)\"}\n",
        )
        .unwrap();
        let refreshed = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert_eq!(refreshed.len(), 1);
        assert!(refreshed.rules.contains_key(&2));
        assert_eq!(refreshed.rules.get(&2).unwrap().description, "changed");

        *CATALOG_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rule_catalog_cold_cache_and_consecutive_switches_ignore_stale_sqlite() {
        let _guard = CATALOG_TEST_LOCK.lock().await;
        let dir = std::env::temp_dir().join(format!(
            "sentinel-api-rules-catalog-switch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let rules_dir = dir.join("rules");
        let v1 = "20260101T000000Z";
        let v2 = "20260102T000000Z";
        let v3 = "20260103T000000Z";
        let write_version = |name: &str, created: &str, rule: StoredRule| {
            let manifest = VersionManifest {
                version: name.to_owned(),
                created_at: DateTime::parse_from_rfc3339(created)
                    .unwrap()
                    .with_timezone(&Utc),
                sensor_id: "sensor-a".to_owned(),
                rules_total: 1,
                max_failed_rules: 0,
                sources: Vec::new(),
                overrides: crate::rules::parse::OverrideReport::default(),
                accepted: true,
                verified: true,
            };
            let text = rule.signature.clone().unwrap_or_default();
            versions::write_version(&rules_dir, &manifest, &text, &[rule], &[]).unwrap();
        };
        write_version(
            v1,
            "2026-01-01T00:00:00Z",
            stored_rule(1, Some(1), Some("rule one")),
        );
        write_version(
            v2,
            "2026-01-02T00:00:00Z",
            stored_rule(2, Some(1), Some("rule two")),
        );
        write_version(
            v3,
            "2026-01-03T00:00:00Z",
            stored_rule(3, Some(1), Some("rule three")),
        );
        versions::switch_current(&rules_dir, v1).unwrap();

        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        *CATALOG_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        sqlx::query(
            "INSERT INTO rule_sids (signature_id, rev, source, direction, signature, updated_at) \
             VALUES (500, 1, 'local', 'to_server', 'sqlite rule', '2026-01-01T00:00:00.000Z')",
        )
        .execute(store.pool())
        .await
        .unwrap();

        // Cold cache with a same-count stale rule_sids row: the current
        // version's rules.jsonl wins.
        let cold = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert!(cold.rules.contains_key(&1));
        assert!(!cold.rules.contains_key(&500));

        // Touch SQLite while current is unchanged so the next load refreshes
        // from rule_sids (and matches the manifest count).
        sqlx::query("UPDATE rule_sids SET source = 'other' WHERE signature_id = 500")
            .execute(store.pool())
            .await
            .unwrap();
        let from_sqlite = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert!(from_sqlite.rules.contains_key(&500));

        // Switch current with rule_sids unchanged (failed update): even though
        // the previous cached value came from rule_sids, the new current
        // version must be used.
        versions::switch_current(&rules_dir, v2).unwrap();
        let switched = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert_eq!(switched.len(), 1);
        assert!(switched.rules.contains_key(&2));
        assert!(!switched.rules.contains_key(&500));

        // A second consecutive failed switch (previous cache came from
        // rules.jsonl, not SQLite) must still detect the current change and
        // not fall back to the matching-count stale SQLite row.
        versions::switch_current(&rules_dir, v3).unwrap();
        let switched_again = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert_eq!(switched_again.len(), 1);
        assert!(switched_again.rules.contains_key(&3));
        assert!(!switched_again.rules.contains_key(&500));

        // Cold cache again after another switch: still prefers current JSONL.
        *CATALOG_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        versions::switch_current(&rules_dir, v2).unwrap();
        let cold_again = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert!(cold_again.rules.contains_key(&2));
        assert!(!cold_again.rules.contains_key(&500));

        // Same current version but SQLite changes to a count that no longer
        // matches the manifest: fall back to current rules.jsonl.
        sqlx::query(
            "INSERT INTO rule_sids (signature_id, rev, source, direction, signature, updated_at) \
             VALUES (501, 1, 'local', 'to_server', 'second sqlite rule', '2026-01-01T00:00:01.000Z')",
        )
        .execute(store.pool())
        .await
        .unwrap();
        let after_mismatch = load_rule_catalog(store.pool(), &rules_dir).await.unwrap();
        assert_eq!(after_mismatch.len(), 1);
        assert!(after_mismatch.rules.contains_key(&2));
        assert!(!after_mismatch.rules.contains_key(&500));
        assert!(!after_mismatch.rules.contains_key(&501));

        *CATALOG_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
