//! Audit trail (`audit_log`) for operators: who did what, when, from where.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Query, State};
use chrono::DateTime;
use serde::Serialize;
use sqlx::Row;
use utoipa::ToSchema;

use crate::server::AppState;

use super::{
    ApiError, encode_id_cursor, parse_id_cursor, parse_limit, parse_text, sqlite_timestamp,
};

/// One `audit_log` row.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditItem {
    /// Row id.
    pub id: String,
    /// User id that performed the action; `null` for the CLI and failed or
    /// rate-limited logins (the username is then in `object_id`).
    pub actor_id: Option<String>,
    /// Action name, e.g. `auth.login`, `alert.state`, `pcap.download`.
    pub action: String,
    /// Object kind, e.g. `user`, `alert`, `pcap`.
    pub object_type: String,
    /// Object id, when the action has one.
    pub object_id: Option<String>,
    /// `success`, `failure` or `rate_limited`.
    pub result: Option<String>,
    /// Peer address, or `cli` for local commands.
    pub source_ip: Option<String>,
    /// Optional JSON details (non-secret context); `null` when absent.
    pub details: Option<String>,
    /// When it happened, RFC 3339.
    pub created_at: String,
}

/// `GET /api/v1/audit` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditListResponse {
    /// Rows, newest first.
    pub items: Vec<AuditItem>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Audit rows, newest first, keyset paginated (admin).
#[utoipa::path(
    get,
    path = "/api/v1/audit",
    tag = "audit",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page"),
        ("action" = Option<String>, Query, description = "Exact action name, e.g. auth.login"),
        ("actor_id" = Option<String>, Query, description = "Only rows written by this user id")
    ),
    responses(
        (status = 200, description = "Audit rows, newest first", body = AuditListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may read the audit log", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_audit(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AuditListResponse>, ApiError> {
    let limit = parse_limit(&params, super::DEFAULT_LIMIT)?;
    let action = parse_text(&params, "action")?;
    let actor_id = parse_text(&params, "actor_id")?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_id_cursor("cursor", raw))
        .transpose()?;

    let mut sql = String::from(
        "SELECT id, actor_id, action, object_type, object_id, result, source_ip, details, \
         created_at FROM audit_log WHERE 1 = 1",
    );
    if cursor.is_some() {
        sql.push_str(" AND (created_at, id) < (?, ?)");
    }
    if action.is_some() {
        sql.push_str(" AND action = ?");
    }
    if actor_id.is_some() {
        sql.push_str(" AND actor_id = ?");
    }
    sql.push_str(" ORDER BY created_at DESC, id DESC LIMIT ?");

    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    if let Some((micros, id)) = cursor {
        let created_at = sqlite_timestamp(micros)
            .ok_or_else(|| ApiError::invalid_argument("cursor", "cursor is out of range"))?;
        query = query.bind(created_at).bind(id);
    }
    if let Some(action) = action {
        query = query.bind(action);
    }
    if let Some(actor_id) = actor_id {
        query = query.bind(actor_id);
    }
    let rows = query
        .bind(i64::from(limit))
        .fetch_all(state.auth.pool())
        .await
        .map_err(|err| ApiError::internal("failed to query audit_log", &err))?;

    let items: Vec<AuditItem> = rows.iter().map(audit_from_row).collect::<Result<_, _>>()?;
    let next_cursor = if items.len() as u32 == limit {
        items.last().map(|item| {
            let micros = DateTime::parse_from_rfc3339(&item.created_at)
                .map(|value| value.timestamp_micros())
                .unwrap_or_default();
            encode_id_cursor(micros, &item.id)
        })
    } else {
        None
    };

    Ok(Json(AuditListResponse { items, next_cursor }))
}

fn audit_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<AuditItem, ApiError> {
    let text = |name: &str| {
        row.try_get::<String, _>(name)
            .map_err(|err| ApiError::internal("failed to read an audit_log column", &err))
    };
    let optional = |name: &str| {
        row.try_get::<Option<String>, _>(name)
            .map_err(|err| ApiError::internal("failed to read an audit_log column", &err))
    };
    Ok(AuditItem {
        id: text("id")?,
        actor_id: optional("actor_id")?,
        action: text("action")?,
        object_type: text("object_type")?,
        object_id: optional("object_id")?,
        result: optional("result")?,
        source_ip: optional("source_ip")?,
        details: optional("details")?,
        created_at: text("created_at")?,
    })
}
