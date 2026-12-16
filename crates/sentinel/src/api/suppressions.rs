//! Alert suppressions stored in SQLite (`suppressions`).

use std::collections::HashMap;

use axum::Extension;
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sqlx::Row;
use utoipa::ToSchema;

use crate::auth::{ClientIp, Principal};
use crate::server::AppState;

use super::alerts::body_error;
use super::{ApiError, encode_id_cursor, parse_id_cursor, parse_limit, sqlite_timestamp};

/// Match kinds allowed by the `suppressions.match_type` CHECK constraint.
const MATCH_TYPES: [&str; 4] = ["category", "tag", "mitre_tactic", "signature"];

/// One suppression row.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SuppressionItem {
    /// Row id.
    pub id: String,
    /// `category`, `tag`, `mitre_tactic` or `signature`.
    pub match_type: String,
    /// Value matched against the alert field.
    pub match_value: String,
    /// Why the suppression exists.
    pub reason: Option<String>,
    /// Expiry, RFC 3339; `null` means "never".
    pub expires_at: Option<String>,
    /// User that created it, `null` for rows written before auth existed.
    pub created_by: Option<String>,
    /// Creation time, RFC 3339.
    pub created_at: String,
}

/// `GET /api/v1/suppressions` response.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SuppressionListResponse {
    /// Suppressions, newest first.
    pub items: Vec<SuppressionItem>,
    /// Cursor for the next page. Omitted on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// `POST /api/v1/suppressions` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct SuppressionRequest {
    /// `category`, `tag`, `mitre_tactic` or `signature`.
    #[schema(example = "category")]
    pub match_type: String,
    /// Value to suppress, e.g. `ET SCAN`.
    #[schema(example = "ET SCAN")]
    pub match_value: String,
    /// Optional reason shown in the WebUI.
    pub reason: Option<String>,
    /// Optional expiry, RFC 3339.
    pub expires_at: Option<String>,
}

/// Suppressions, newest first, keyset paginated.
#[utoipa::path(
    get,
    path = "/api/v1/suppressions",
    tag = "suppressions",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1-500 (default 50)", minimum = 1, maximum = 500),
        ("cursor" = Option<String>, Query, description = "Opaque `next_cursor` from the previous page")
    ),
    responses(
        (status = 200, description = "Suppressions, newest first", body = SuppressionListResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_suppressions(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<SuppressionListResponse>, ApiError> {
    let limit = parse_limit(&params, super::DEFAULT_LIMIT)?;
    let cursor = params
        .get("cursor")
        .map(|raw| parse_id_cursor("cursor", raw))
        .transpose()?;

    let rows = if let Some((micros, id)) = cursor {
        let created_at = sqlite_timestamp(micros)
            .ok_or_else(|| ApiError::invalid_argument("cursor", "cursor is out of range"))?;
        sqlx::query(
            "SELECT id, match_type, match_value, reason, expires_at, created_by, created_at \
             FROM suppressions WHERE (created_at, id) < (?, ?) \
             ORDER BY created_at DESC, id DESC LIMIT ?",
        )
        .bind(created_at)
        .bind(id)
        .bind(i64::from(limit))
        .fetch_all(state.auth.pool())
        .await
    } else {
        sqlx::query(
            "SELECT id, match_type, match_value, reason, expires_at, created_by, created_at \
             FROM suppressions ORDER BY created_at DESC, id DESC LIMIT ?",
        )
        .bind(i64::from(limit))
        .fetch_all(state.auth.pool())
        .await
    }
    .map_err(|err| ApiError::internal("failed to query suppressions", &err))?;

    let items: Vec<SuppressionItem> = rows
        .iter()
        .map(suppression_from_row)
        .collect::<Result<_, _>>()?;
    let next_cursor = if items.len() as u32 == limit {
        items
            .last()
            .map(|item| {
                DateTime::parse_from_rfc3339(&item.created_at)
                    .map(|value| encode_id_cursor(value.timestamp_micros(), &item.id))
                    .map_err(|_| {
                        ApiError::invalid_argument(
                            "cursor",
                            "stored created_at is not a valid RFC 3339 timestamp",
                        )
                    })
            })
            .transpose()?
    } else {
        None
    };

    Ok(Json(SuppressionListResponse { items, next_cursor }))
}

/// Create one suppression.
#[utoipa::path(
    post,
    path = "/api/v1/suppressions",
    tag = "suppressions",
    request_body = SuppressionRequest,
    responses(
        (status = 201, description = "Created", body = SuppressionItem),
        (status = 400, description = "Invalid body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 409, description = "The same match already exists", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn create_suppression(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    payload: Result<Json<SuppressionRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<SuppressionItem>), ApiError> {
    let Json(body) = payload.map_err(body_error)?;
    if !MATCH_TYPES.contains(&body.match_type.as_str()) {
        return Err(ApiError::invalid_argument(
            "match_type",
            "match_type must be one of category, tag, mitre_tactic or signature",
        ));
    }
    let match_value = body.match_value.trim();
    if match_value.is_empty() {
        return Err(ApiError::invalid_argument(
            "match_value",
            "match_value must not be empty",
        ));
    }
    let expires_at = match &body.expires_at {
        Some(raw) => Some(
            DateTime::parse_from_rfc3339(raw)
                .map_err(|_| {
                    ApiError::invalid_argument(
                        "expires_at",
                        "expires_at must be an RFC 3339 timestamp",
                    )
                })?
                .with_timezone(&Utc)
                .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        ),
        None => None,
    };

    let id = uuid::Uuid::new_v4().to_string();
    let created_by = (!principal.user_id.is_empty()).then(|| principal.user_id.clone());
    let result = sqlx::query(
        "INSERT INTO suppressions \
         (id, match_type, match_value, reason, expires_at, created_by, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), \
                 strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
    )
    .bind(&id)
    .bind(&body.match_type)
    .bind(match_value)
    .bind(body.reason.as_deref())
    .bind(expires_at.as_deref())
    .bind(created_by)
    .execute(state.auth.pool())
    .await;

    match result {
        Ok(_) => {}
        Err(err) if is_unique_violation(&err) => {
            return Err(ApiError::conflict(format!(
                "{} {match_value:?} is already suppressed",
                body.match_type
            )));
        }
        Err(err) => return Err(ApiError::internal("failed to insert the suppression", &err)),
    }

    super::audit(
        &state,
        &principal,
        &ip,
        "suppression.create",
        "suppression",
        Some(&id),
    )
    .await;

    let row = fetch_suppression(&state, &id)
        .await?
        .ok_or_else(|| ApiError::internal("inserted suppression vanished", &"not found"))?;
    Ok((StatusCode::CREATED, Json(row)))
}

/// Delete one suppression.
#[utoipa::path(
    delete,
    path = "/api/v1/suppressions/{id}",
    tag = "suppressions",
    params(("id" = String, Path, description = "Suppression id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not perform this operation", body = super::ErrorResponse),
        (status = 404, description = "No such suppression", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn delete_suppression(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
) -> Result<StatusCode, ApiError> {
    let result = sqlx::query("DELETE FROM suppressions WHERE id = ?")
        .bind(&id)
        .execute(state.auth.pool())
        .await
        .map_err(|err| ApiError::internal("failed to delete the suppression", &err))?;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found(format!(
            "suppression {id} was not found"
        )));
    }
    super::audit(
        &state,
        &principal,
        &ip,
        "suppression.delete",
        "suppression",
        Some(&id),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn fetch_suppression(
    state: &AppState,
    id: &str,
) -> Result<Option<SuppressionItem>, ApiError> {
    let row = sqlx::query(
        "SELECT id, match_type, match_value, reason, expires_at, created_by, created_at \
         FROM suppressions WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(state.auth.pool())
    .await
    .map_err(|err| ApiError::internal("failed to read the suppression", &err))?;
    row.as_ref().map(suppression_from_row).transpose()
}

fn suppression_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<SuppressionItem, ApiError> {
    let field = |name: &str| {
        row.try_get::<Option<String>, _>(name)
            .map_err(|err| ApiError::internal("failed to read a suppression column", &err))
    };
    Ok(SuppressionItem {
        id: row
            .try_get::<String, _>("id")
            .map_err(|err| ApiError::internal("failed to read suppressions.id", &err))?,
        match_type: row
            .try_get::<String, _>("match_type")
            .map_err(|err| ApiError::internal("failed to read suppressions.match_type", &err))?,
        match_value: row
            .try_get::<String, _>("match_value")
            .map_err(|err| ApiError::internal("failed to read suppressions.match_value", &err))?,
        reason: field("reason")?,
        expires_at: field("expires_at")?,
        created_by: field("created_by")?,
        created_at: row
            .try_get::<String, _>("created_at")
            .map_err(|err| ApiError::internal("failed to read suppressions.created_at", &err))?,
    })
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}
