//! Watchlist targets and groups (`/api/v1/watchlist/*`).
//!
//! Targets and groups live in SQLite (`watchlist_targets`,
//! `watchlist_groups`, migration 0009). Normalization, validation and the
//! CSV/JSON import planner live in [`crate::watchlist`]; hit statistics are
//! delegated to [`crate::watchlist::stats`].

use std::collections::{HashMap, HashSet};

use axum::Extension;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::server::AppState;
use crate::watchlist::stats::{
    self, StatsBundle, WatchHitsAlerts, WatchHitsTraffic, WatchTargetStats,
};
use crate::watchlist::{
    self, ImportFormat, ImportIssue, MAX_GROUPS, MAX_IMPORT_BYTES, MAX_Q_CHARS, MAX_TAG_CHARS,
    MAX_TARGETS, Priority, TargetType, WatchExportFile, WatchExportTarget, default_name_from_value,
    normalize_group_description, normalize_group_name, normalize_name, normalize_note,
    normalize_priority, normalize_tags,
};

use super::alerts::body_error;
use super::{
    ApiError, audit_with_details, db_error, encode_id_cursor, parse_id_cursor, rfc3339,
    sqlite_timestamp,
};

/// Default page size for the watchlist target list.
const DEFAULT_WATCHLIST_LIMIT: u32 = 50;
/// Maximum page size for the watchlist target list.
const MAX_WATCHLIST_LIMIT: u32 = 200;

const SELECT_TARGET_SQL: &str = "SELECT t.id, t.target_type, t.value, t.name, t.note, \
    t.group_id, g.name AS group_name, t.tags, t.priority, t.enabled, \
    t.created_by, u.username AS created_by_name, t.created_at, t.updated_at \
    FROM watchlist_targets t \
    LEFT JOIN watchlist_groups g ON g.id = t.group_id \
    LEFT JOIN users u ON u.id = t.created_by \
    WHERE 1 = 1";

const SELECT_GROUP_SQL: &str = "SELECT g.id, g.name, g.description, g.created_at, \
    g.updated_at, (SELECT count(*) FROM watchlist_targets t WHERE t.group_id = g.id) \
    AS target_count FROM watchlist_groups g";

// --- schemas --------------------------------------------------------------

/// One watchlist target with its group, creator and optional hit stats.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchTarget {
    /// Row id.
    pub id: String,
    /// `ip`, `cidr`, `port` or `domain`.
    #[schema(example = "ip")]
    pub target_type: String,
    /// Canonical value (`10.0.0.0/8`, `443`, `example.com`, ...).
    #[schema(example = "192.0.2.10")]
    pub value: String,
    /// Display name.
    pub name: String,
    /// Operator note.
    pub note: String,
    /// Group id, or `null` when ungrouped.
    pub group_id: Option<String>,
    /// Group name, or `null` when ungrouped.
    pub group_name: Option<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// `low`, `normal`, `high` or `critical`.
    pub priority: String,
    /// Whether the target is enabled.
    pub enabled: bool,
    /// User id that created the target; `null` for anonymous or legacy rows.
    pub created_by: Option<String>,
    /// Username of the creator, or `null` when unknown.
    pub created_by_name: Option<String>,
    /// Creation time, RFC 3339 UTC.
    pub created_at: String,
    /// Last update time, RFC 3339 UTC.
    pub updated_at: String,
    /// Per-target hit stats; `null` on create/update/delete responses and
    /// when the target was not enriched by a list/hits query.
    pub stats: Option<WatchTargetStats>,
}

/// `GET /api/v1/watchlist/targets` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchTargetListResponse {
    /// Targets ordered by `(updated_at DESC, id DESC)`.
    pub items: Vec<WatchTarget>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Requested hit-statistics window in days.
    pub window_days: u32,
    /// `ok`, `partial` or `unavailable`.
    pub stats_status: String,
    /// When statistics were computed, RFC 3339 UTC.
    pub stats_at: String,
}

/// Target fields embedded in a hits response (same as `WatchTarget` without
/// the `stats` field).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchHitsTarget {
    /// Row id.
    pub id: String,
    /// `ip`, `cidr`, `port` or `domain`.
    pub target_type: String,
    /// Canonical value.
    pub value: String,
    /// Display name.
    pub name: String,
    /// Operator note.
    pub note: String,
    /// Group id, or `null` when ungrouped.
    pub group_id: Option<String>,
    /// Group name, or `null` when ungrouped.
    pub group_name: Option<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// `low`, `normal`, `high` or `critical`.
    pub priority: String,
    /// Whether the target is enabled.
    pub enabled: bool,
    /// User id that created the target.
    pub created_by: Option<String>,
    /// Username of the creator.
    pub created_by_name: Option<String>,
    /// Creation time, RFC 3339 UTC.
    pub created_at: String,
    /// Last update time, RFC 3339 UTC.
    pub updated_at: String,
}

impl From<WatchTarget> for WatchHitsTarget {
    fn from(target: WatchTarget) -> Self {
        Self {
            id: target.id,
            target_type: target.target_type,
            value: target.value,
            name: target.name,
            note: target.note,
            group_id: target.group_id,
            group_name: target.group_name,
            tags: target.tags,
            priority: target.priority,
            enabled: target.enabled,
            created_by: target.created_by,
            created_by_name: target.created_by_name,
            created_at: target.created_at,
            updated_at: target.updated_at,
        }
    }
}

/// Effective time window of a hits response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchHitsWindow {
    /// Window length in days.
    pub days: u32,
    /// Inclusive lower bound, RFC 3339 UTC.
    pub from: String,
    /// Inclusive upper bound (request time), RFC 3339 UTC.
    pub to: String,
}

/// `GET /api/v1/watchlist/targets/{id}/hits` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchHitsResponse {
    /// Target metadata without per-target stats.
    pub target: WatchHitsTarget,
    /// Effective time window.
    pub window: WatchHitsWindow,
    /// Same statistics shape as a list item's `stats`.
    pub stats: WatchTargetStats,
    /// Alert matches and samples; `status` is `unsupported` for domain targets.
    pub alerts: WatchHitsAlerts,
    /// Traffic matches and samples; `kind` is `flows` or `events`.
    pub traffic: WatchHitsTraffic,
}

/// `POST /api/v1/watchlist/targets` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct WatchTargetRequest {
    /// `ip`, `cidr`, `port` or `domain`.
    #[schema(example = "ip")]
    pub target_type: String,
    /// Value to normalize; CIDR is rejected for `ip`.
    #[schema(example = "192.0.2.10")]
    pub value: String,
    /// Display name; omitted defaults to the normalized value.
    #[schema(example = "网关")]
    pub name: Option<String>,
    /// Operator note, at most 500 characters.
    pub note: Option<String>,
    /// Existing group id, or `null`/omitted for ungrouped.
    pub group_id: Option<String>,
    /// Tags; trimmed, empty entries dropped, duplicates removed, at most 10 x 32 characters.
    pub tags: Option<Vec<String>>,
    /// `low`, `normal`, `high` or `critical`; defaults to `normal`.
    pub priority: Option<String>,
    /// Whether the target is enabled; defaults to `true`.
    pub enabled: Option<bool>,
}

/// `PUT /api/v1/watchlist/targets/{id}` body. Full replacement of the mutable
/// fields; `target_type` and `value` are immutable. Omitted optional fields
/// reset to their defaults (`note` `""`, `group_id` `null`, `tags` `[]`,
/// `priority` `normal`, `enabled` `true`).
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct WatchTargetUpdateRequest {
    /// Display name, 1-128 characters.
    pub name: String,
    /// Operator note, at most 500 characters; omitted resets to `""`.
    pub note: Option<String>,
    /// Existing group id or `null`; omitted resets to ungrouped.
    pub group_id: Option<String>,
    /// Tags; omitted resets to `[]`.
    pub tags: Option<Vec<String>>,
    /// `low`, `normal`, `high` or `critical`; omitted resets to `normal`.
    pub priority: Option<String>,
    /// Enabled flag; omitted resets to `true`.
    pub enabled: Option<bool>,
}

/// One watchlist group with its target count.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchGroup {
    /// Row id.
    pub id: String,
    /// Unique group name, 1-64 characters.
    pub name: String,
    /// Description, at most 200 characters.
    pub description: String,
    /// Number of targets currently assigned to this group.
    pub target_count: i64,
    /// Creation time, RFC 3339 UTC.
    pub created_at: String,
    /// Last update time, RFC 3339 UTC.
    pub updated_at: String,
}

/// `GET /api/v1/watchlist/groups` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchGroupListResponse {
    /// Groups ordered by `(name COLLATE NOCASE ASC, id ASC)`.
    pub items: Vec<WatchGroup>,
}

/// `POST /api/v1/watchlist/groups` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct WatchGroupRequest {
    /// Unique group name, 1-64 characters.
    pub name: String,
    /// Optional description, at most 200 characters.
    pub description: Option<String>,
}

/// `PUT /api/v1/watchlist/groups/{id}` body. Omitted fields keep their
/// current value.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct WatchGroupUpdateRequest {
    /// New name, 1-64 characters.
    pub name: Option<String>,
    /// New description, at most 200 characters.
    pub description: Option<String>,
}

/// `POST /api/v1/watchlist/import` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct WatchImportRequest {
    /// `csv` or `json`.
    #[schema(example = "csv")]
    pub format: String,
    /// Payload text, at most 256 KiB and 500 data rows.
    pub content: String,
    /// Validate and plan without writing to SQLite or auditing.
    pub dry_run: Option<bool>,
}

/// `POST /api/v1/watchlist/import` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchImportResponse {
    /// Requested format.
    pub format: String,
    /// Whether this was a dry run.
    pub dry_run: bool,
    /// Number of data rows parsed.
    pub total_rows: u64,
    /// Rows that were (or would be) created.
    pub created: u64,
    /// Rows skipped as duplicates of existing targets or earlier rows.
    pub skipped: u64,
    /// Rows that failed validation, group lookup or the total limit.
    pub failed: u64,
    /// Failed and skipped rows in row order.
    pub issues: Vec<ImportIssue>,
}

// --- helpers --------------------------------------------------------------

#[derive(Debug, Clone)]
enum GroupFilter {
    Any,
    Ungrouped,
    Id(String),
}

#[derive(Debug, Clone)]
struct TargetFilters {
    q: Option<String>,
    target_type: Option<String>,
    group: GroupFilter,
    enabled: Option<bool>,
    priority: Option<String>,
    tag: Option<String>,
    match_filter: String,
    days: u32,
}

fn parse_list_limit(params: &HashMap<String, String>) -> Result<u32, ApiError> {
    let Some(raw) = params.get("limit") else {
        return Ok(DEFAULT_WATCHLIST_LIMIT);
    };
    raw.trim()
        .parse::<u32>()
        .ok()
        .filter(|limit| (1..=MAX_WATCHLIST_LIMIT).contains(limit))
        .ok_or_else(|| {
            ApiError::invalid_argument(
                "limit",
                format!("limit must be an integer between 1 and {MAX_WATCHLIST_LIMIT}"),
            )
        })
}

fn parse_hits_days(params: &HashMap<String, String>) -> Result<u32, ApiError> {
    let Some(raw) = params.get("days") else {
        return Ok(7);
    };
    raw.trim()
        .parse::<u32>()
        .ok()
        .filter(|days| (1..=90).contains(days))
        .ok_or_else(|| {
            ApiError::invalid_argument("days", "days must be an integer between 1 and 90")
        })
}

fn parse_watch_cursor(
    params: &HashMap<String, String>,
) -> Result<Option<(String, String)>, ApiError> {
    let Some(raw) = params.get("cursor") else {
        return Ok(None);
    };
    let (micros, id) = parse_id_cursor("cursor", raw)?;
    let id = uuid::Uuid::parse_str(&id)
        .map_err(|_| ApiError::invalid_argument("cursor", "cursor must be <micros>:<uuid>"))?
        .to_string();
    let timestamp = sqlite_timestamp(micros)
        .ok_or_else(|| ApiError::invalid_argument("cursor", "cursor is out of range"))?;
    Ok(Some((timestamp, id)))
}

fn parse_filters(
    params: &HashMap<String, String>,
    include_match: bool,
) -> Result<TargetFilters, ApiError> {
    let q = match params.get("q") {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                if trimmed.chars().count() > MAX_Q_CHARS {
                    return Err(ApiError::invalid_argument(
                        "q",
                        format!("q must be at most {MAX_Q_CHARS} characters"),
                    ));
                }
                Some(trimmed.to_owned())
            }
        }
        None => None,
    };
    let target_type = match params.get("target_type") {
        Some(raw) => Some(
            TargetType::parse(raw)
                .map_err(|message| ApiError::invalid_argument("target_type", message))?
                .as_str()
                .to_owned(),
        ),
        None => None,
    };
    let group = match params.get("group_id") {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("ungrouped") {
                GroupFilter::Ungrouped
            } else {
                let id = uuid::Uuid::parse_str(trimmed).map_err(|_| {
                    ApiError::invalid_argument(
                        "group_id",
                        "group_id must be a group UUID or the literal ungrouped",
                    )
                })?;
                GroupFilter::Id(id.to_string())
            }
        }
        None => GroupFilter::Any,
    };
    let enabled = match params.get("enabled") {
        Some(raw) => match raw.trim() {
            "true" => Some(true),
            "false" => Some(false),
            _ => {
                return Err(ApiError::invalid_argument(
                    "enabled",
                    "enabled must be true or false",
                ));
            }
        },
        None => None,
    };
    let priority = match params.get("priority") {
        Some(raw) => Some(
            Priority::parse(raw)
                .map_err(|message| ApiError::invalid_argument("priority", message))?
                .as_str()
                .to_owned(),
        ),
        None => None,
    };
    let tag = match params.get("tag") {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::invalid_argument("tag", "tag must not be empty"));
            }
            if trimmed.chars().count() > MAX_TAG_CHARS {
                return Err(ApiError::invalid_argument(
                    "tag",
                    format!("tag must be at most {MAX_TAG_CHARS} characters"),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let (match_filter, days) = if include_match {
        let match_filter = match params.get("match") {
            Some(raw) => {
                let lowered = raw.trim().to_ascii_lowercase();
                if matches!(
                    lowered.as_str(),
                    "any" | "hit" | "alerts" | "traffic" | "no_hit" | "no_traffic"
                ) {
                    lowered
                } else {
                    return Err(ApiError::invalid_argument(
                        "match",
                        "match must be one of any, hit, alerts, traffic, no_hit or no_traffic",
                    ));
                }
            }
            None => "any".to_owned(),
        };
        let days = match params.get("days") {
            Some(raw) => raw
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|days| (1..=30).contains(days))
                .ok_or_else(|| {
                    ApiError::invalid_argument("days", "days must be an integer between 1 and 30")
                })?,
            None => 7,
        };
        (match_filter, days)
    } else {
        ("any".to_owned(), 7)
    };
    Ok(TargetFilters {
        q,
        target_type,
        group,
        enabled,
        priority,
        tag,
        match_filter,
        days,
    })
}

fn parse_group_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    let id = uuid::Uuid::parse_str(trimmed)
        .map_err(|_| ApiError::invalid_argument("group_id", "group_id must be a UUID or null"))?;
    Ok(id.to_string())
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}

fn is_foreign_key_violation(err: &sqlx::Error) -> bool {
    err.as_database_error().is_some_and(|db| {
        db.is_foreign_key_violation() || db.message().contains("FOREIGN KEY constraint failed")
    })
}

fn record_import_duplicate_existing(
    outcome: &mut watchlist::ImportOutcome,
    target: &watchlist::ImportTarget,
) {
    outcome.created = outcome.created.saturating_sub(1);
    outcome.skipped += 1;
    outcome.issues.push(ImportIssue {
        row: target.row,
        field: "value".to_owned(),
        code: "duplicate_existing".to_owned(),
        message: format!(
            "target {} {:?} already exists",
            target.target_type, target.value
        ),
        value: target.value.clone(),
    });
}

fn group_missing_error() -> ApiError {
    ApiError::invalid_argument(
        "group_id",
        "group_id does not refer to an existing watchlist group",
    )
}

fn parse_tags_or_error(raw: Option<&[String]>, field: &str) -> Result<Vec<String>, ApiError> {
    normalize_tags(raw.unwrap_or(&[])).map_err(|message| ApiError::invalid_argument(field, message))
}

fn tags_json(tags: &[String]) -> String {
    serde_json::to_string(tags).unwrap_or_else(|_| "[]".to_owned())
}

async fn fetch_target(state: &AppState, id: &str) -> Result<Option<WatchTarget>, ApiError> {
    let sql = format!("{SELECT_TARGET_SQL} AND t.id = ?");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(state.auth.pool())
        .await
        .map_err(|err| db_error("failed to read a watchlist target", &err))?;
    row.as_ref().map(target_from_row).transpose()
}

fn target_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<WatchTarget, ApiError> {
    let column = |name: &str| {
        row.try_get::<String, _>(name)
            .map_err(|err| db_error("failed to read a watchlist target column", &err))
    };
    let optional = |name: &str| {
        row.try_get::<Option<String>, _>(name)
            .map_err(|err| db_error("failed to read a watchlist target column", &err))
    };
    let id = column("id")?;
    let tags_text = column("tags")?;
    let tags: Vec<String> = serde_json::from_str(&tags_text).unwrap_or_else(|err| {
        tracing::warn!(
            target: "sentinel::api",
            target_id = %id,
            "watchlist target has corrupt tags JSON ({err}); treating tags as empty"
        );
        Vec::new()
    });
    let enabled_raw = row
        .try_get::<i64, _>("enabled")
        .map_err(|err| db_error("failed to read watchlist_targets.enabled", &err))?;
    Ok(WatchTarget {
        id,
        target_type: column("target_type")?,
        value: column("value")?,
        name: column("name")?,
        note: column("note")?,
        group_id: optional("group_id")?,
        group_name: optional("group_name")?,
        tags,
        priority: column("priority")?,
        enabled: enabled_raw != 0,
        created_by: optional("created_by")?,
        created_by_name: optional("created_by_name")?,
        created_at: column("created_at")?,
        updated_at: column("updated_at")?,
        stats: None,
    })
}

async fn query_targets(
    state: &AppState,
    filters: &TargetFilters,
    cursor: Option<&(String, String)>,
    limit: i64,
) -> Result<Vec<WatchTarget>, ApiError> {
    let mut sql = String::from(SELECT_TARGET_SQL);
    if cursor.is_some() {
        sql.push_str(" AND (t.updated_at, t.id) < (?, ?)");
    }
    if filters.q.is_some() {
        sql.push_str(
            " AND (LOWER(t.name) LIKE LOWER(?) ESCAPE '\\' \
             OR LOWER(t.value) LIKE LOWER(?) ESCAPE '\\' \
             OR LOWER(t.note) LIKE LOWER(?) ESCAPE '\\' \
             OR LOWER(COALESCE(g.name, '')) LIKE LOWER(?) ESCAPE '\\' \
             OR (json_valid(t.tags) AND EXISTS ( \
                SELECT 1 FROM json_each(t.tags) AS tag \
                WHERE LOWER(CAST(tag.value AS TEXT)) LIKE LOWER(?) ESCAPE '\\')))",
        );
    }
    if filters.target_type.is_some() {
        sql.push_str(" AND t.target_type = ?");
    }
    match &filters.group {
        GroupFilter::Any => {}
        GroupFilter::Ungrouped => sql.push_str(" AND t.group_id IS NULL"),
        GroupFilter::Id(_) => sql.push_str(" AND t.group_id = ?"),
    }
    if filters.enabled.is_some() {
        sql.push_str(" AND t.enabled = ?");
    }
    if filters.priority.is_some() {
        sql.push_str(" AND t.priority = ?");
    }
    if filters.tag.is_some() {
        sql.push_str(
            " AND (json_valid(t.tags) AND EXISTS ( \
             SELECT 1 FROM json_each(t.tags) AS tag \
             WHERE CAST(tag.value AS TEXT) = ?))",
        );
    }
    sql.push_str(" ORDER BY t.updated_at DESC, t.id DESC LIMIT ?");

    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    if let Some((timestamp, id)) = cursor {
        query = query.bind(timestamp).bind(id);
    }
    if let Some(q) = &filters.q {
        let pattern = format!("%{}%", watchlist::escape_like(q));
        for _ in 0..5 {
            query = query.bind(&pattern);
        }
    }
    if let Some(target_type) = &filters.target_type {
        query = query.bind(target_type);
    }
    if let GroupFilter::Id(id) = &filters.group {
        query = query.bind(id);
    }
    if let Some(enabled) = filters.enabled {
        query = query.bind(if enabled { 1_i64 } else { 0_i64 });
    }
    if let Some(priority) = &filters.priority {
        query = query.bind(priority);
    }
    if let Some(tag) = &filters.tag {
        query = query.bind(tag);
    }
    let rows = query
        .bind(limit)
        .fetch_all(state.auth.pool())
        .await
        .map_err(|err| db_error("failed to query watchlist targets", &err))?;
    rows.iter().map(target_from_row).collect()
}

fn group_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<WatchGroup, ApiError> {
    let column = |name: &str| {
        row.try_get::<String, _>(name)
            .map_err(|err| db_error("failed to read a watchlist group column", &err))
    };
    let target_count = row
        .try_get::<i64, _>("target_count")
        .map_err(|err| db_error("failed to read watchlist group target_count", &err))?;
    Ok(WatchGroup {
        id: column("id")?,
        name: column("name")?,
        description: column("description")?,
        target_count,
        created_at: column("created_at")?,
        updated_at: column("updated_at")?,
    })
}

async fn load_import_context(
    conn: &mut sqlx::SqliteConnection,
) -> Result<(HashSet<(String, String)>, HashMap<String, String>, usize), ApiError> {
    let existing_rows = sqlx::query("SELECT target_type, value FROM watchlist_targets")
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| db_error("failed to load watchlist targets", &err))?;
    let existing_total = existing_rows.len();
    let mut existing_keys: HashSet<(String, String)> = HashSet::with_capacity(existing_total);
    for row in &existing_rows {
        let target_type: String = row
            .try_get("target_type")
            .map_err(|err| db_error("failed to read watchlist target_type", &err))?;
        let value: String = row
            .try_get("value")
            .map_err(|err| db_error("failed to read watchlist target value", &err))?;
        existing_keys.insert((target_type, value));
    }
    let group_rows = sqlx::query("SELECT id, name FROM watchlist_groups")
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| db_error("failed to load watchlist groups", &err))?;
    let mut groups: HashMap<String, String> = HashMap::with_capacity(group_rows.len());
    for row in &group_rows {
        let id: String = row
            .try_get("id")
            .map_err(|err| db_error("failed to read watchlist group id", &err))?;
        let name: String = row
            .try_get("name")
            .map_err(|err| db_error("failed to read watchlist group name", &err))?;
        groups.insert(name.trim().to_ascii_lowercase(), id);
    }
    Ok((existing_keys, groups, existing_total))
}

async fn fetch_group(state: &AppState, id: &str) -> Result<Option<WatchGroup>, ApiError> {
    let sql = format!("{SELECT_GROUP_SQL} WHERE g.id = ?");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(state.auth.pool())
        .await
        .map_err(|err| db_error("failed to read a watchlist group", &err))?;
    row.as_ref().map(group_from_row).transpose()
}

async fn attach_stats(
    state: &AppState,
    items: &mut [WatchTarget],
    window_days: u32,
) -> Result<StatsBundle, ApiError> {
    let bundle = stats::compute_stats(state, items, window_days).await;
    for (item, computed) in items.iter_mut().zip(bundle.items.iter()) {
        item.stats = Some(computed.clone());
    }
    Ok(bundle)
}

fn item_keyset(item: &WatchTarget) -> (String, String) {
    (item.updated_at.clone(), item.id.clone())
}

fn encode_item_cursor(item: &WatchTarget) -> Result<String, ApiError> {
    let parsed = chrono::DateTime::parse_from_rfc3339(&item.updated_at)
        .map_err(|_| ApiError::internal("stored updated_at is not RFC 3339", &item.updated_at))?;
    Ok(encode_id_cursor(parsed.timestamp_micros(), &item.id))
}

struct TargetScanResult {
    items: Vec<WatchTarget>,
    next_cursor: Option<String>,
    stats_status: String,
    stats_at: String,
}

const SCAN_BATCH_SIZE: usize = 200;

async fn scan_matching_targets(
    state: &AppState,
    filters: &TargetFilters,
    cursor: Option<(String, String)>,
    limit: u32,
) -> Result<TargetScanResult, ApiError> {
    let needs = stats::MetricNeeds::for_match(&filters.match_filter);
    let ctx = stats::StatsContext::new(state);
    // One fixed window/computed_at for the entire scan so every batch and the
    // top-level stats_at agree.
    let now = Utc::now();
    let (from, to) = stats::stats_window(now, filters.days);
    let computed_text = rfc3339(now);
    let mut scan_cursor = cursor;
    let mut matches: Vec<WatchTarget> = Vec::new();
    let mut last_returned_cursor: Option<String> = None;
    let mut next_cursor: Option<String> = None;
    let mut need_lookahead = false;
    let mut any_batch = false;
    // Scan until the SQL cursor is truly exhausted or a next match after the
    // returned page is confirmed. The total request budget bounds the query
    // time; the target table's own limit keeps the normal case bounded.
    'scan: loop {
        if ctx.budget.exhausted() {
            return Err(ApiError::unavailable(
                "watchlist hit statistics request deadline exhausted while scanning matches",
            ));
        }
        let mut batch =
            query_targets(state, filters, scan_cursor.as_ref(), SCAN_BATCH_SIZE as i64).await?;
        if batch.is_empty() {
            break;
        }
        any_batch = true;
        let fetched_len = batch.len();
        let bundle = stats::compute_stats_window_with(
            state,
            &ctx,
            needs,
            &batch,
            filters.days,
            from,
            to,
            now,
        )
        .await;
        for (item, computed) in batch.iter_mut().zip(bundle.items.iter()) {
            item.stats = Some(computed.clone());
        }
        for computed in &bundle.items {
            if !stats::required_metrics_available(computed, &filters.match_filter) {
                return Err(ApiError::unavailable(
                    "watchlist hit statistics are unavailable for match filtering",
                ));
            }
        }
        for (index, item) in batch.iter().enumerate() {
            let encoded = encode_item_cursor(item)?;
            let matched = stats::stats_match(&filters.match_filter, &bundle.items[index]);
            if !need_lookahead {
                if matched {
                    matches.push(item.clone());
                    last_returned_cursor = Some(encoded);
                    if matches.len() == limit as usize {
                        need_lookahead = true;
                    }
                }
            } else if matched {
                // Another matching target exists after the returned page, so
                // the client can continue without an empty trailing page.
                next_cursor = last_returned_cursor.clone();
                break 'scan;
            }
        }
        if let Some(last) = batch.last() {
            scan_cursor = Some(item_keyset(last));
        }
        if fetched_len < SCAN_BATCH_SIZE {
            break;
        }
    }
    Ok(TargetScanResult {
        items: matches,
        next_cursor,
        stats_status: if any_batch {
            stats::STATUS_OK.to_owned()
        } else {
            stats::STATUS_UNAVAILABLE.to_owned()
        },
        stats_at: computed_text,
    })
}

// --- targets --------------------------------------------------------------

/// Watchlist targets ordered by `(updated_at DESC, id DESC)`, keyset paginated
/// and filterable. `stats` carries per-target ClickHouse hit statistics for
/// the requested window; `stats_status` is `ok` when every queried metric is
/// ok/unsupported, `partial` when some are unavailable, and `unavailable`
/// when all queries failed or no stats exist. With `match=any` only the
/// current page is evaluated; other `match` values scan candidates from the
/// cursor in batches of 200 until the cursor is exhausted or a next match is
/// confirmed, and answer 503 `unavailable` when any needed metric is
/// unavailable or the request budget expires. Domain targets report
/// `alerts_status: "unsupported"`.
#[utoipa::path(
    get,
    path = "/api/v1/watchlist/targets",
    tag = "watchlist",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-200 (default 50)", minimum = 1, maximum = 200),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` (`micros:uuid`) from the previous page"),
        ("q" = Option<String>, Query, description = "Case-insensitive substring search over name, value, note, group name and tags (at most 128 characters)"),
        ("target_type" = Option<String>, Query, description = "Filter by target kind: ip, cidr, port or domain"),
        ("group_id" = Option<String>, Query, description = "Group UUID, or the literal `ungrouped` for targets with no group"),
        ("enabled" = Option<bool>, Query, description = "Filter by enabled state: true or false"),
        ("priority" = Option<String>, Query, description = "Filter by priority: low, normal, high or critical"),
        ("tag" = Option<String>, Query, description = "Exact tag match"),
        ("match" = Option<String>, Query, description = "Hit filter: any (default), hit, alerts, traffic, no_hit or no_traffic; non-any scans candidate targets in batches and returns 503 unavailable when a needed metric is unavailable"),
        ("days" = Option<u32>, Query, description = "Hit-statistics window in days, 1-30 (default 7)", minimum = 1, maximum = 30)
    ),
    responses(
        (status = 200, description = "Targets ordered by (updated_at DESC, id DESC), each with per-target hit stats and top-level stats_status/stats_at", body = WatchTargetListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "A needed ClickHouse metric is unavailable while applying a match filter", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_targets(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<WatchTargetListResponse>, ApiError> {
    let limit = parse_list_limit(&params)?;
    let cursor = parse_watch_cursor(&params)?;
    let filters = parse_filters(&params, true)?;
    if filters.match_filter != "any" {
        let scan = scan_matching_targets(&state, &filters, cursor, limit).await?;
        return Ok(Json(WatchTargetListResponse {
            items: scan.items,
            next_cursor: scan.next_cursor,
            window_days: filters.days,
            stats_status: scan.stats_status,
            stats_at: scan.stats_at,
        }));
    }
    let mut items = query_targets(
        &state,
        &filters,
        cursor.as_ref(),
        i64::from(limit.saturating_add(1)),
    )
    .await?;
    let has_more = items.len() > limit as usize;
    if has_more {
        items.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        items.last().map(encode_item_cursor).transpose()?
    } else {
        None
    };
    let bundle = attach_stats(&state, &mut items, filters.days).await?;
    Ok(Json(WatchTargetListResponse {
        items,
        next_cursor,
        window_days: filters.days,
        stats_status: bundle.status,
        stats_at: bundle.at,
    }))
}

/// Create one watchlist target.
#[utoipa::path(
    post,
    path = "/api/v1/watchlist/targets",
    tag = "watchlist",
    request_body = WatchTargetRequest,
    responses(
        (status = 201, description = "Created", body = WatchTarget),
        (status = 400, description = "Invalid body or group_id", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 409, description = "Target already exists or target limit reached", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn create_target(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<WatchTargetRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<WatchTarget>), ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    let target_type = TargetType::parse(&body.target_type)
        .map_err(|message| ApiError::invalid_argument("target_type", message))?;
    let value = watchlist::normalize_target_value(target_type, &body.value)
        .map_err(|message| ApiError::invalid_argument("value", message))?;
    let name_source = match body.name.as_deref() {
        Some(raw) => raw.to_owned(),
        None => default_name_from_value(&value),
    };
    let name = normalize_name(&name_source)
        .map_err(|message| ApiError::invalid_argument("name", message))?;
    let note = normalize_note(body.note.as_deref().unwrap_or(""))
        .map_err(|message| ApiError::invalid_argument("note", message))?;
    let tags = parse_tags_or_error(body.tags.as_deref(), "tags")?;
    let priority = normalize_priority(body.priority.as_deref())
        .map_err(|message| ApiError::invalid_argument("priority", message))?
        .as_str()
        .to_owned();
    let enabled = body.enabled.unwrap_or(true);
    let group_id = match body.group_id.as_deref() {
        Some(raw) => Some(parse_group_id(raw)?),
        None => None,
    };
    let id = uuid::Uuid::new_v4().to_string();
    let created_by = (!principal.user_id.is_empty()).then(|| principal.user_id.clone());
    let tags_text = tags_json(&tags);
    // Serialize the limit check and insert in one immediate transaction so
    // concurrent creates cannot exceed MAX_TARGETS.
    let mut tx = state
        .auth
        .pool()
        .begin_with(sqlx::AssertSqlSafe("BEGIN IMMEDIATE"))
        .await
        .map_err(|err| db_error("failed to start watchlist target create", &err))?;
    if let Some(group_id) = &group_id {
        let exists: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_groups WHERE id = ?")
            .bind(group_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| db_error("failed to look up a watchlist group", &err))?;
        if exists == 0 {
            return Err(ApiError::invalid_argument(
                "group_id",
                "group_id does not refer to an existing watchlist group",
            ));
        }
    }
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_targets")
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| db_error("failed to count watchlist targets", &err))?;
    if total >= MAX_TARGETS as i64 {
        return Err(ApiError::conflict(format!(
            "watchlist target limit of {MAX_TARGETS} reached"
        )));
    }
    let result = sqlx::query(
        "INSERT INTO watchlist_targets \
         (id, target_type, value, name, note, group_id, tags, priority, enabled, \
          created_by, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \
                 strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), \
                 strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
    )
    .bind(&id)
    .bind(target_type.as_str())
    .bind(&value)
    .bind(&name)
    .bind(&note)
    .bind(group_id.as_deref())
    .bind(&tags_text)
    .bind(&priority)
    .bind(if enabled { 1_i64 } else { 0_i64 })
    .bind(created_by.as_deref())
    .execute(&mut *tx)
    .await;
    match result {
        Ok(_) => {}
        Err(err) if is_unique_violation(&err) => {
            return Err(ApiError::conflict_field(
                "value",
                format!("target {} {:?} already exists", target_type.as_str(), value),
            ));
        }
        Err(err) if is_foreign_key_violation(&err) => return Err(group_missing_error()),
        Err(err) => {
            return Err(db_error("failed to insert the watchlist target", &err));
        }
    }
    tx.commit()
        .await
        .map_err(|err| db_error("failed to commit watchlist target create", &err))?;
    let details = serde_json::json!({
        "target_type": target_type.as_str(),
        "value": value,
        "name": name,
        "group_id": group_id,
        "priority": priority,
        "enabled": enabled,
        "tags": tags,
    });
    audit_with_details(
        &state,
        &principal,
        &ip,
        "watchlist.target.create",
        "watchlist_target",
        Some(&id),
        Some(details),
    )
    .await;
    let target = fetch_target(&state, &id)
        .await?
        .ok_or_else(|| ApiError::internal("inserted watchlist target vanished", &"not found"))?;
    Ok((StatusCode::CREATED, Json(target)))
}

/// Replace the mutable fields of one watchlist target. `target_type` and
/// `value` cannot be changed; omitted optional fields reset to their defaults.
#[utoipa::path(
    put,
    path = "/api/v1/watchlist/targets/{id}",
    tag = "watchlist",
    params(("id" = String, Path, description = "Watchlist target id")),
    request_body = WatchTargetUpdateRequest,
    responses(
        (status = 200, description = "Updated", body = WatchTarget),
        (status = 400, description = "Invalid body or group_id", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 404, description = "No such target", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn update_target(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<WatchTargetUpdateRequest>, JsonRejection>,
) -> Result<Json<WatchTarget>, ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    let existing = fetch_target(&state, &id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("watchlist target {id} was not found")))?;
    let name = normalize_name(&body.name)
        .map_err(|message| ApiError::invalid_argument("name", message))?;
    let note = normalize_note(body.note.as_deref().unwrap_or(""))
        .map_err(|message| ApiError::invalid_argument("note", message))?;
    let tags = parse_tags_or_error(body.tags.as_deref(), "tags")?;
    let priority = normalize_priority(body.priority.as_deref())
        .map_err(|message| ApiError::invalid_argument("priority", message))?
        .as_str()
        .to_owned();
    let enabled = body.enabled.unwrap_or(true);
    let group_id = match body.group_id.as_deref() {
        Some(raw) => Some(parse_group_id(raw)?),
        None => None,
    };
    let mut changed: Vec<&str> = Vec::new();
    if existing.name != name {
        changed.push("name");
    }
    if existing.note != note {
        changed.push("note");
    }
    if existing.group_id != group_id {
        changed.push("group_id");
    }
    if existing.tags != tags {
        changed.push("tags");
    }
    if existing.priority != priority {
        changed.push("priority");
    }
    if existing.enabled != enabled {
        changed.push("enabled");
    }
    let tags_text = tags_json(&tags);
    // Check the group and update the row in one immediate transaction so a
    // concurrent group deletion either happens before the check (400) or
    // after the update (ON DELETE SET NULL), never leaving an FK 500.
    let mut tx = state
        .auth
        .pool()
        .begin_with(sqlx::AssertSqlSafe("BEGIN IMMEDIATE"))
        .await
        .map_err(|err| db_error("failed to start watchlist target update", &err))?;
    if let Some(group_id) = &group_id {
        let exists: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_groups WHERE id = ?")
            .bind(group_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| db_error("failed to look up a watchlist group", &err))?;
        if exists == 0 {
            return Err(group_missing_error());
        }
    }
    let result = sqlx::query(
        "UPDATE watchlist_targets SET name = ?, note = ?, group_id = ?, tags = ?, \
         priority = ?, enabled = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') \
         WHERE id = ?",
    )
    .bind(&name)
    .bind(&note)
    .bind(group_id.as_deref())
    .bind(&tags_text)
    .bind(&priority)
    .bind(if enabled { 1_i64 } else { 0_i64 })
    .bind(&id)
    .execute(&mut *tx)
    .await;
    match result {
        Ok(updated) if updated.rows_affected() == 0 => {
            return Err(ApiError::not_found(format!(
                "watchlist target {id} was not found"
            )));
        }
        Ok(_) => {}
        Err(err) if is_foreign_key_violation(&err) => return Err(group_missing_error()),
        Err(err) => {
            return Err(db_error("failed to update the watchlist target", &err));
        }
    }
    tx.commit()
        .await
        .map_err(|err| db_error("failed to commit watchlist target update", &err))?;
    let details = serde_json::json!({
        "target_type": existing.target_type,
        "value": existing.value,
        "changed": changed,
    });
    audit_with_details(
        &state,
        &principal,
        &ip,
        "watchlist.target.update",
        "watchlist_target",
        Some(&id),
        Some(details),
    )
    .await;
    let updated = fetch_target(&state, &id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("watchlist target {id} was not found")))?;
    Ok(Json(updated))
}

/// Delete one watchlist target.
#[utoipa::path(
    delete,
    path = "/api/v1/watchlist/targets/{id}",
    tag = "watchlist",
    params(("id" = String, Path, description = "Watchlist target id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 404, description = "No such target", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn delete_target(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<StatusCode, ApiError> {
    let existing = fetch_target(&state, &id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("watchlist target {id} was not found")))?;
    let result = sqlx::query("DELETE FROM watchlist_targets WHERE id = ?")
        .bind(&id)
        .execute(state.auth.pool())
        .await
        .map_err(|err| db_error("failed to delete the watchlist target", &err))?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found(format!(
            "watchlist target {id} was not found"
        )));
    }
    let details = serde_json::json!({
        "target_type": existing.target_type,
        "value": existing.value,
        "name": existing.name,
    });
    audit_with_details(
        &state,
        &principal,
        &ip,
        "watchlist.target.delete",
        "watchlist_target",
        Some(&id),
        Some(details),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Hit statistics and recent alert/traffic samples for one watchlist target.
/// `days` is 1-90 (default 7); ClickHouse failures still return 200 with the
/// affected section `status: "unavailable"` (alerts and traffic degrade
/// independently). Domain targets return alerts `status: "unsupported"`.
#[utoipa::path(
    get,
    path = "/api/v1/watchlist/targets/{id}/hits",
    tag = "watchlist",
    params(
        ("id" = String, Path, description = "Watchlist target id"),
        ("days" = Option<u32>, Query, description = "Window length in days, 1-90 (default 7)", minimum = 1, maximum = 90)
    ),
    responses(
        (status = 200, description = "Target metadata, effective window, stats summary and alert/traffic detail sections", body = WatchHitsResponse),
        (status = 400, description = "Invalid days parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 404, description = "No such target", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_target_hits(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<WatchHitsResponse>, ApiError> {
    let days = parse_hits_days(&params)?;
    let target = fetch_target(&state, &id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("watchlist target {id} was not found")))?;
    let now = Utc::now();
    let (from, to) = stats::stats_window(now, days);
    let (stats_value, alerts, traffic) =
        stats::compute_hits_for_target(&state, &target, days, from, to, now).await?;
    Ok(Json(WatchHitsResponse {
        target: WatchHitsTarget::from(target),
        window: WatchHitsWindow {
            days,
            from: rfc3339(from),
            to: rfc3339(now),
        },
        stats: stats_value,
        alerts,
        traffic,
    }))
}

// --- groups ---------------------------------------------------------------

/// List watchlist groups ordered by `(name COLLATE NOCASE, id)`.
#[utoipa::path(
    get,
    path = "/api/v1/watchlist/groups",
    tag = "watchlist",
    responses(
        (status = 200, description = "All watchlist groups (at most 100)", body = WatchGroupListResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_groups(
    State(state): State<AppState>,
) -> Result<Json<WatchGroupListResponse>, ApiError> {
    let sql = format!("{SELECT_GROUP_SQL} ORDER BY g.name COLLATE NOCASE ASC, g.id ASC");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .fetch_all(state.auth.pool())
        .await
        .map_err(|err| db_error("failed to query watchlist groups", &err))?;
    let items = rows
        .iter()
        .map(group_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(WatchGroupListResponse { items }))
}

/// Create one watchlist group.
#[utoipa::path(
    post,
    path = "/api/v1/watchlist/groups",
    tag = "watchlist",
    request_body = WatchGroupRequest,
    responses(
        (status = 201, description = "Created", body = WatchGroup),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 409, description = "Group name collides or group limit reached", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn create_group(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<WatchGroupRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<WatchGroup>), ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    let name = normalize_group_name(&body.name)
        .map_err(|message| ApiError::invalid_argument("name", message))?;
    let description = normalize_group_description(body.description.as_deref().unwrap_or(""))
        .map_err(|message| ApiError::invalid_argument("description", message))?;
    let id = uuid::Uuid::new_v4().to_string();
    let mut tx = state
        .auth
        .pool()
        .begin_with(sqlx::AssertSqlSafe("BEGIN IMMEDIATE"))
        .await
        .map_err(|err| db_error("failed to start watchlist group create", &err))?;
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM watchlist_groups")
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| db_error("failed to count watchlist groups", &err))?;
    if total >= MAX_GROUPS as i64 {
        return Err(ApiError::conflict(format!(
            "watchlist group limit of {MAX_GROUPS} reached"
        )));
    }
    let result = sqlx::query(
        "INSERT INTO watchlist_groups (id, name, description, created_at, updated_at) \
         VALUES (?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), \
                 strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
    )
    .bind(&id)
    .bind(&name)
    .bind(&description)
    .execute(&mut *tx)
    .await;
    match result {
        Ok(_) => {}
        Err(err) if is_unique_violation(&err) => {
            return Err(ApiError::conflict_field(
                "name",
                format!("watchlist group {name:?} already exists"),
            ));
        }
        Err(err) => {
            return Err(db_error("failed to insert the watchlist group", &err));
        }
    }
    tx.commit()
        .await
        .map_err(|err| db_error("failed to commit watchlist group create", &err))?;
    let details = serde_json::json!({
        "name": name,
        "description": description,
    });
    audit_with_details(
        &state,
        &principal,
        &ip,
        "watchlist.group.create",
        "watchlist_group",
        Some(&id),
        Some(details),
    )
    .await;
    let group = fetch_group(&state, &id)
        .await?
        .ok_or_else(|| ApiError::internal("inserted watchlist group vanished", &"not found"))?;
    Ok((StatusCode::CREATED, Json(group)))
}

/// Update a watchlist group; omitted fields keep their current value.
#[utoipa::path(
    put,
    path = "/api/v1/watchlist/groups/{id}",
    tag = "watchlist",
    params(("id" = String, Path, description = "Watchlist group id")),
    request_body = WatchGroupUpdateRequest,
    responses(
        (status = 200, description = "Updated", body = WatchGroup),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 404, description = "No such group", body = super::ErrorResponse),
        (status = 409, description = "Group name collides", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn update_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<WatchGroupUpdateRequest>, JsonRejection>,
) -> Result<Json<WatchGroup>, ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    let existing = fetch_group(&state, &id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("watchlist group {id} was not found")))?;
    let name = match body.name.as_deref() {
        Some(raw) => normalize_group_name(raw)
            .map_err(|message| ApiError::invalid_argument("name", message))?,
        None => existing.name.clone(),
    };
    let description = match body.description.as_deref() {
        Some(raw) => normalize_group_description(raw)
            .map_err(|message| ApiError::invalid_argument("description", message))?,
        None => existing.description.clone(),
    };
    let mut changed: Vec<&str> = Vec::new();
    if existing.name != name {
        changed.push("name");
    }
    if existing.description != description {
        changed.push("description");
    }
    let result = sqlx::query(
        "UPDATE watchlist_groups SET name = ?, description = ?, \
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
    )
    .bind(&name)
    .bind(&description)
    .bind(&id)
    .execute(state.auth.pool())
    .await;
    match result {
        Ok(result) if result.rows_affected() == 0 => {
            return Err(ApiError::not_found(format!(
                "watchlist group {id} was not found"
            )));
        }
        Ok(_) => {}
        Err(err) if is_unique_violation(&err) => {
            return Err(ApiError::conflict_field(
                "name",
                format!("watchlist group {name:?} already exists"),
            ));
        }
        Err(err) => {
            return Err(db_error("failed to update the watchlist group", &err));
        }
    }
    let details = serde_json::json!({
        "name": name,
        "description": description,
        "changed": changed,
    });
    audit_with_details(
        &state,
        &principal,
        &ip,
        "watchlist.group.update",
        "watchlist_group",
        Some(&id),
        Some(details),
    )
    .await;
    let updated = fetch_group(&state, &id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("watchlist group {id} was not found")))?;
    Ok(Json(updated))
}

/// Delete one watchlist group; targets keep existing with `group_id = null`.
#[utoipa::path(
    delete,
    path = "/api/v1/watchlist/groups/{id}",
    tag = "watchlist",
    params(("id" = String, Path, description = "Watchlist group id")),
    responses(
        (status = 204, description = "Deleted; assigned targets become ungrouped"),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 404, description = "No such group", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn delete_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<StatusCode, ApiError> {
    let existing = fetch_group(&state, &id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("watchlist group {id} was not found")))?;
    let result = sqlx::query("DELETE FROM watchlist_groups WHERE id = ?")
        .bind(&id)
        .execute(state.auth.pool())
        .await
        .map_err(|err| db_error("failed to delete the watchlist group", &err))?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found(format!(
            "watchlist group {id} was not found"
        )));
    }
    let details = serde_json::json!({
        "name": existing.name,
        "target_count": existing.target_count,
    });
    audit_with_details(
        &state,
        &principal,
        &ip,
        "watchlist.group.delete",
        "watchlist_group",
        Some(&id),
        Some(details),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// --- export / import ------------------------------------------------------

/// Export filtered watchlist targets as CSV (default) or JSON. Accepts the
/// list filters `q`, `target_type`, `group_id`, `enabled`, `priority` and
/// `tag`; `match` and `days` are ignored. At most 1000 targets are returned.
#[utoipa::path(
    get,
    path = "/api/v1/watchlist/export",
    tag = "watchlist",
    params(
        ("format" = Option<String>, Query, description = "Export format: csv (default) or json"),
        ("q" = Option<String>, Query, description = "Case-insensitive substring search (at most 128 characters)"),
        ("target_type" = Option<String>, Query, description = "Filter by target kind: ip, cidr, port or domain"),
        ("group_id" = Option<String>, Query, description = "Group UUID, or the literal `ungrouped`"),
        ("enabled" = Option<bool>, Query, description = "Filter by enabled state: true or false"),
        ("priority" = Option<String>, Query, description = "Filter by priority: low, normal, high or critical"),
        ("tag" = Option<String>, Query, description = "Exact tag match")
    ),
    responses(
        (status = 200, description = "Attachment: format=csv returns text/csv; charset=utf-8; format=json returns application/json; charset=utf-8", content(
            (String = "text/csv"),
            (String = "application/json")
        )),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn export_watchlist(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let format = match params.get("format") {
        Some(raw) => ImportFormat::parse(raw)
            .ok_or_else(|| ApiError::invalid_argument("format", "format must be csv or json"))?,
        None => ImportFormat::Csv,
    };
    let filters = parse_filters(&params, false)?;
    let fetch_limit = i64::try_from(MAX_TARGETS.saturating_add(1)).unwrap_or(i64::MAX);
    let mut rows = query_targets(&state, &filters, None, fetch_limit).await?;
    if rows.len() > MAX_TARGETS {
        let omitted = rows.len().saturating_sub(MAX_TARGETS);
        tracing::warn!(
            target: "sentinel::api",
            omitted,
            "watchlist export exceeded {MAX_TARGETS} targets; exporting the first {MAX_TARGETS}"
        );
        rows.truncate(MAX_TARGETS);
    }
    let targets: Vec<WatchExportTarget> = rows
        .into_iter()
        .map(|target| WatchExportTarget {
            target_type: target.target_type,
            value: target.value,
            name: target.name,
            note: target.note,
            group: target.group_name,
            tags: target.tags,
            priority: target.priority,
            enabled: target.enabled,
        })
        .collect();
    let now = chrono::Utc::now();
    let filename = format!(
        "watchlist-{}.{}",
        now.format("%Y%m%d-%H%M%S"),
        format.as_str()
    );
    let (content_type, body) = match format {
        ImportFormat::Csv => ("text/csv; charset=utf-8", watchlist::write_csv(&targets)),
        ImportFormat::Json => {
            let file = WatchExportFile {
                version: 1,
                exported_at: rfc3339(now),
                targets,
            };
            let text = serde_json::to_string(&file)
                .map_err(|err| ApiError::internal("failed to serialize watchlist export", &err))?;
            ("application/json; charset=utf-8", text)
        }
    };
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    let disposition = format!("attachment; filename=\"{filename}\"");
    let value = HeaderValue::from_str(&disposition)
        .map_err(|err| ApiError::internal("invalid export disposition header", &err))?;
    headers.insert(header::CONTENT_DISPOSITION, value);
    Ok(response)
}

/// Import targets from CSV or JSON. Rows are validated and deduplicated
/// against existing targets and the same payload; duplicates are skipped,
/// invalid rows fail, and valid rows are written in one transaction unless
/// `dry_run` is true. CSV row numbers start at 2 (line after the header);
/// JSON row numbers start at 1. The summary audit `watchlist.target.import`
/// is written only when `dry_run` is false.
#[utoipa::path(
    post,
    path = "/api/v1/watchlist/import",
    tag = "watchlist",
    request_body = WatchImportRequest,
    responses(
        (status = 200, description = "Import summary (also returned for dry_run); failed rows are listed in issues", body = WatchImportResponse),
        (status = 400, description = "Invalid body format, payload size/rows or malformed CSV/JSON", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn import_watchlist(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<WatchImportRequest>, JsonRejection>,
) -> Result<Json<WatchImportResponse>, ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    let format = ImportFormat::parse(&body.format)
        .ok_or_else(|| ApiError::invalid_argument("format", "format must be csv or json"))?;
    if body.content.len() > MAX_IMPORT_BYTES {
        return Err(ApiError::invalid_argument(
            "content",
            format!("content must be at most {MAX_IMPORT_BYTES} bytes"),
        ));
    }
    let dry_run = body.dry_run.unwrap_or(false);
    let pool = state.auth.pool();
    let outcome = if dry_run {
        let mut conn = pool
            .acquire()
            .await
            .map_err(|err| db_error("failed to acquire SQLite connection", &err))?;
        let (existing_keys, groups, existing_total) = load_import_context(&mut conn).await?;
        watchlist::process_import(
            format,
            &body.content,
            &existing_keys,
            &groups,
            existing_total,
        )
        .map_err(|message| ApiError::invalid_argument("content", message))?
    } else {
        // Load the dedup set, enforce the capacity limit and write all rows
        // in one immediate transaction so concurrent imports/creates cannot
        // race past the limit or produce duplicate-key 500s.
        let mut tx = pool
            .begin_with(sqlx::AssertSqlSafe("BEGIN IMMEDIATE"))
            .await
            .map_err(|err| db_error("failed to start watchlist import", &err))?;
        let (existing_keys, groups, existing_total) = load_import_context(&mut tx).await?;
        let mut outcome = watchlist::process_import(
            format,
            &body.content,
            &existing_keys,
            &groups,
            existing_total,
        )
        .map_err(|message| ApiError::invalid_argument("content", message))?;
        let created_by = (!principal.user_id.is_empty()).then(|| principal.user_id.clone());
        let targets = std::mem::take(&mut outcome.targets);
        for target in &targets {
            let tags_text = tags_json(&target.tags);
            let result = sqlx::query(
                "INSERT INTO watchlist_targets \
                 (id, target_type, value, name, note, group_id, tags, priority, enabled, \
                  created_by, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \
                         strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), \
                         strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(&target.target_type)
            .bind(&target.value)
            .bind(&target.name)
            .bind(&target.note)
            .bind(target.group_id.as_deref())
            .bind(&tags_text)
            .bind(&target.priority)
            .bind(if target.enabled { 1_i64 } else { 0_i64 })
            .bind(created_by.as_deref())
            .execute(&mut *tx)
            .await;
            match result {
                Ok(_) => {}
                Err(err) if is_unique_violation(&err) => {
                    record_import_duplicate_existing(&mut outcome, target);
                }
                Err(err) => {
                    return Err(db_error(
                        "failed to insert an imported watchlist target",
                        &err,
                    ));
                }
            }
        }
        tx.commit()
            .await
            .map_err(|err| db_error("failed to commit watchlist import", &err))?;
        let details = serde_json::json!({
            "format": format.as_str(),
            "total": outcome.total_rows,
            "created": outcome.created,
            "skipped": outcome.skipped,
            "failed": outcome.failed,
        });
        audit_with_details(
            &state,
            &principal,
            &ip,
            "watchlist.target.import",
            "watchlist_target",
            None,
            Some(details),
        )
        .await;
        outcome
    };
    Ok(Json(WatchImportResponse {
        format: format.as_str().to_owned(),
        dry_run,
        total_rows: outcome.total_rows,
        created: outcome.created,
        skipped: outcome.skipped,
        failed: outcome.failed,
        issues: outcome.issues,
    }))
}

#[cfg(test)]
mod tests {
    use super::record_import_duplicate_existing;

    #[test]
    fn duplicate_insert_fallback_adjusts_counts_and_issue() {
        let mut outcome = crate::watchlist::ImportOutcome {
            total_rows: 1,
            created: 1,
            skipped: 0,
            failed: 0,
            issues: Vec::new(),
            targets: Vec::new(),
        };
        let target = crate::watchlist::ImportTarget {
            row: 3,
            target_type: "ip".to_owned(),
            value: "10.0.0.1".to_owned(),
            name: "gw".to_owned(),
            note: String::new(),
            group_id: None,
            tags: Vec::new(),
            priority: "normal".to_owned(),
            enabled: true,
        };
        record_import_duplicate_existing(&mut outcome, &target);
        assert_eq!(outcome.created, 0);
        assert_eq!(outcome.skipped, 1);
        assert_eq!(outcome.failed, 0);
        assert_eq!(outcome.issues.len(), 1);
        assert_eq!(outcome.issues[0].row, 3);
        assert_eq!(outcome.issues[0].code, "duplicate_existing");
        assert_eq!(outcome.issues[0].value, "10.0.0.1");
    }
}
