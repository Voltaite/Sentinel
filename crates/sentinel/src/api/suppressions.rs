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
use tracing::warn;
use utoipa::ToSchema;
use utoipa::openapi::RefOr;
use utoipa::openapi::schema::{
    Array, KnownFormat, Object, ObjectBuilder, Schema, SchemaFormat, Type,
};

use crate::auth::{ClientIp, Principal};
use crate::server::AppState;
use crate::syslog::{
    SUPPRESSION_ALL_WEEKDAYS, SUPPRESSION_MATCH_TYPES, normalize_suppression_value,
};

use super::alerts::body_error;
use super::{
    ApiError, audit_with_details, encode_id_cursor, parse_id_cursor, parse_limit, sqlite_timestamp,
};

fn weekday_items() -> Object {
    ObjectBuilder::new()
        .schema_type(Type::Integer)
        .format(Some(SchemaFormat::KnownFormat(KnownFormat::Int32)))
        .minimum(Some(1))
        .maximum(Some(7))
        .build()
}

fn weekdays_schema() -> RefOr<Schema> {
    Array::new(weekday_items()).into()
}

fn nullable_weekdays_schema() -> RefOr<Schema> {
    Array::new_nullable(weekday_items()).into()
}

/// One suppression row.
#[derive(Debug, Clone, serde::Serialize, ToSchema)]
pub struct SuppressionItem {
    /// Row id.
    pub id: String,
    /// `category`, `tag`, `mitre_tactic`, `signature`, `src_ip`, `dst_ip`,
    /// `cidr`, `port` or `domain`.
    pub match_type: String,
    /// Canonical value matched against the alert field.
    pub match_value: String,
    /// Why the suppression exists.
    pub reason: Option<String>,
    /// Expiry, RFC 3339; `null` means "never".
    pub expires_at: Option<String>,
    /// Selected weekdays, `1` = Monday .. `7` = Sunday; every day is `[1,2,3,4,5,6,7]`.
    #[schema(schema_with = weekdays_schema)]
    pub weekdays: Vec<u8>,
    /// Local window start `HH:MM` in `rules.timezone`; `null` means all day.
    pub start_time: Option<String>,
    /// Local window end `HH:MM` in `rules.timezone`; `null` means all day.
    /// An end earlier than `start_time` spans midnight.
    pub end_time: Option<String>,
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
    /// `category`, `tag`, `mitre_tactic`, `signature`, `src_ip`, `dst_ip`,
    /// `cidr`, `port` or `domain`.
    #[schema(example = "category")]
    pub match_type: String,
    /// Value to suppress, e.g. `ET SCAN`, an IP/CIDR, a port or a domain.
    #[schema(example = "ET SCAN")]
    pub match_value: String,
    /// Optional reason shown in the WebUI.
    pub reason: Option<String>,
    /// Optional expiry, RFC 3339.
    pub expires_at: Option<String>,
    /// Optional selected weekdays, `1` = Monday .. `7` = Sunday; duplicates
    /// are ignored. Omitted, `null` or `[]` selects every day.
    #[schema(schema_with = nullable_weekdays_schema)]
    pub weekdays: Option<Vec<serde_json::Value>>,
    /// Optional local window start `HH:MM` in `rules.timezone` (default UTC);
    /// must be paired with `end_time`. Omit both for all day.
    pub start_time: Option<String>,
    /// Optional local window end `HH:MM` in `rules.timezone` (exclusive);
    /// earlier than `start_time` means the window crosses midnight.
    pub end_time: Option<String>,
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
            "SELECT id, match_type, match_value, reason, expires_at, weekday_mask, \
                    start_minute, end_minute, created_by, created_at \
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
            "SELECT id, match_type, match_value, reason, expires_at, weekday_mask, \
                    start_minute, end_minute, created_by, created_at \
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
    if !SUPPRESSION_MATCH_TYPES.contains(&body.match_type.as_str()) {
        return Err(ApiError::invalid_argument(
            "match_type",
            "match_type must be one of category, tag, mitre_tactic, signature, src_ip, dst_ip, cidr, port or domain",
        ));
    }
    let match_value = normalize_suppression_value(&body.match_type, &body.match_value)
        .map_err(|message| ApiError::invalid_argument("match_value", message))?;
    let (weekday_mask, weekdays) = parse_weekdays(body.weekdays.as_deref())?;
    let (start_minute, end_minute) =
        parse_time_window(body.start_time.as_deref(), body.end_time.as_deref())?;
    let start_time = start_minute.map(format_hhmm);
    let end_time = end_minute.map(format_hhmm);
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
         (id, match_type, match_value, reason, expires_at, weekday_mask, start_minute, \
          end_minute, created_by, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), \
                 strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
    )
    .bind(&id)
    .bind(&body.match_type)
    .bind(&match_value)
    .bind(body.reason.as_deref())
    .bind(expires_at.as_deref())
    .bind(i64::from(weekday_mask))
    .bind(start_minute.map(i64::from))
    .bind(end_minute.map(i64::from))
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

    let details = serde_json::json!({
        "match_type": body.match_type,
        "match_value": match_value,
        "weekdays": weekdays,
        "start_time": start_time,
        "end_time": end_time,
        "has_expiry": expires_at.is_some(),
        "timezone": state.config.rules.timezone,
    });
    audit_with_details(
        &state,
        &principal,
        &ip,
        "suppression.create",
        "suppression",
        Some(&id),
        Some(details),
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
    let existing = fetch_suppression(&state, &id).await?;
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
    let timezone = state.config.rules.timezone.clone();
    let details = existing.map(|item| {
        let has_expiry = item.expires_at.is_some();
        serde_json::json!({
            "match_type": item.match_type,
            "match_value": item.match_value,
            "weekdays": item.weekdays,
            "start_time": item.start_time,
            "end_time": item.end_time,
            "has_expiry": has_expiry,
            "timezone": timezone,
        })
    });
    audit_with_details(
        &state,
        &principal,
        &ip,
        "suppression.delete",
        "suppression",
        Some(&id),
        details,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn fetch_suppression(
    state: &AppState,
    id: &str,
) -> Result<Option<SuppressionItem>, ApiError> {
    let row = sqlx::query(
        "SELECT id, match_type, match_value, reason, expires_at, weekday_mask, \
                start_minute, end_minute, created_by, created_at \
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
    let id = row
        .try_get::<String, _>("id")
        .map_err(|err| ApiError::internal("failed to read suppressions.id", &err))?;
    let raw_mask = match row.try_get::<i64, _>("weekday_mask") {
        Ok(value) => value,
        Err(err) => {
            warn!(
                target: "sentinel::api",
                "suppression {id}: unreadable weekday_mask ({err}); degrading to every day"
            );
            127
        }
    };
    let weekday_mask = match u8::try_from(raw_mask)
        .ok()
        .filter(|mask| (1..=SUPPRESSION_ALL_WEEKDAYS).contains(mask))
    {
        Some(mask) => mask,
        None => {
            warn!(
                target: "sentinel::api",
                "suppression {id}: weekday_mask {raw_mask} is out of range; degrading to every day"
            );
            SUPPRESSION_ALL_WEEKDAYS
        }
    };
    let mut start_minute = read_minute(row, &id, "start_minute");
    let mut end_minute = read_minute(row, &id, "end_minute");
    if start_minute.is_some() != end_minute.is_some() {
        warn!(
            target: "sentinel::api",
            "suppression {id}: incomplete time window; degrading to all day"
        );
        start_minute = None;
        end_minute = None;
    }
    Ok(SuppressionItem {
        id,
        match_type: row
            .try_get::<String, _>("match_type")
            .map_err(|err| ApiError::internal("failed to read suppressions.match_type", &err))?,
        match_value: row
            .try_get::<String, _>("match_value")
            .map_err(|err| ApiError::internal("failed to read suppressions.match_value", &err))?,
        reason: field("reason")?,
        expires_at: field("expires_at")?,
        weekdays: weekdays_from_mask(weekday_mask),
        start_time: start_minute.map(format_hhmm),
        end_time: end_minute.map(format_hhmm),
        created_by: field("created_by")?,
        created_at: row
            .try_get::<String, _>("created_at")
            .map_err(|err| ApiError::internal("failed to read suppressions.created_at", &err))?,
    })
}

fn read_minute(row: &sqlx::sqlite::SqliteRow, id: &str, name: &str) -> Option<u16> {
    match row.try_get::<Option<i64>, _>(name) {
        Ok(None) => None,
        Ok(Some(raw)) => match u16::try_from(raw).ok().filter(|minute| *minute < 1440) {
            Some(minute) => Some(minute),
            None => {
                warn!(
                    target: "sentinel::api",
                    "suppression {id}: {name} {raw} is out of range; degrading to all day"
                );
                None
            }
        },
        Err(err) => {
            warn!(
                target: "sentinel::api",
                "suppression {id}: unreadable {name} ({err}); degrading to all day"
            );
            None
        }
    }
}

fn parse_weekdays(raw: Option<&[serde_json::Value]>) -> Result<(u8, Vec<u8>), ApiError> {
    let Some(days) = raw else {
        return Ok((
            SUPPRESSION_ALL_WEEKDAYS,
            weekdays_from_mask(SUPPRESSION_ALL_WEEKDAYS),
        ));
    };
    let mut mask = 0u8;
    for value in days {
        let invalid = || {
            ApiError::invalid_argument(
                "weekdays",
                "weekdays must contain integers from 1 (Monday) to 7 (Sunday)",
            )
        };
        let Some(day) = value.as_u64().filter(|day| (1..=7).contains(day)) else {
            return Err(invalid());
        };
        let day = u8::try_from(day).map_err(|_| invalid())?;
        mask |= 1 << (day - 1);
    }
    if mask == 0 {
        mask = SUPPRESSION_ALL_WEEKDAYS;
    }
    Ok((mask, weekdays_from_mask(mask)))
}

fn weekdays_from_mask(mask: u8) -> Vec<u8> {
    (1..=7).filter(|day| mask & (1 << (day - 1)) != 0).collect()
}

fn parse_time_window(
    start_time: Option<&str>,
    end_time: Option<&str>,
) -> Result<(Option<u16>, Option<u16>), ApiError> {
    match (start_time, end_time) {
        (None, None) => Ok((None, None)),
        (Some(_), None) => Err(ApiError::invalid_argument(
            "end_time",
            "start_time and end_time must be provided together",
        )),
        (None, Some(_)) => Err(ApiError::invalid_argument(
            "start_time",
            "start_time and end_time must be provided together",
        )),
        (Some(start), Some(end)) => {
            let start = parse_hhmm("start_time", start)?;
            let end = parse_hhmm("end_time", end)?;
            if start == end {
                return Err(ApiError::invalid_argument(
                    "end_time",
                    "start_time and end_time must differ; omit both for all day",
                ));
            }
            Ok((Some(start), Some(end)))
        }
    }
}

fn parse_hhmm(field: &str, raw: &str) -> Result<u16, ApiError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let valid = bytes.len() == 5
        && bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[2] == b':'
        && bytes[3].is_ascii_digit()
        && bytes[4].is_ascii_digit();
    let invalid = || {
        ApiError::invalid_argument(
            field,
            format!("{field} must be a local time in HH:MM (00:00-23:59)"),
        )
    };
    if !valid {
        return Err(invalid());
    }
    let hour: u16 = trimmed[0..2].parse().map_err(|_| invalid())?;
    let minute: u16 = trimmed[3..5].parse().map_err(|_| invalid())?;
    if hour > 23 || minute > 59 {
        return Err(invalid());
    }
    Ok(hour * 60 + minute)
}

fn format_hhmm(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}
