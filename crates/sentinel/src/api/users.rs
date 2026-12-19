//! HTTP user administration (`/api/v1/users`, admin only).
//!
//! The handlers delegate every SQL statement to the `auth` module so the user
//! table stays owned by one layer. Password hashes never appear in responses,
//! audit details or logs; temporary passwords are returned once in the create
//! or reset response and stored only as an Argon2id hash.

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::auth::{self, AuthError, ClientIp, Principal, Role, UserRecord};
use crate::server::AppState;

use super::alerts::body_error;
use super::{ApiError, audit_with_details};

/// One user without credentials.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserView {
    /// `users.id`.
    pub id: String,
    /// `users.username`.
    pub username: String,
    /// `admin`, `analyst` or `viewer`.
    pub role: Role,
    /// Whether login and credentials are disabled.
    pub disabled: bool,
    /// Creation time, RFC 3339.
    pub created_at: String,
    /// Last update time, RFC 3339.
    pub updated_at: String,
}

impl From<UserRecord> for UserView {
    fn from(record: UserRecord) -> Self {
        Self {
            id: record.id,
            username: record.username,
            role: record.role,
            disabled: record.disabled,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// `GET /api/v1/users` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserListResponse {
    /// Users ordered by username.
    pub items: Vec<UserView>,
}

/// `POST /api/v1/users` request.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UserCreateRequest {
    /// Username; control characters rejected anywhere, leading/trailing
    /// whitespace trimmed, then 1-64 UTF-8 bytes with no internal whitespace.
    /// Duplicate checks are ASCII case-insensitive.
    #[schema(example = "alice")]
    pub username: String,
    /// `admin`, `analyst` or `viewer`.
    pub role: Role,
    /// Optional password. Omitted, `null` or an empty string: the backend
    /// generates a temporary password and returns it once in
    /// `temporary_password`; any other value must satisfy the password policy.
    #[serde(default)]
    pub password: Option<String>,
}

/// `POST /api/v1/users` response. `temporary_password` is present only when
/// the backend generated one and is shown exactly once.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserCreateResponse {
    /// `users.id`.
    pub id: String,
    /// `users.username`.
    pub username: String,
    /// `admin`, `analyst` or `viewer`.
    pub role: Role,
    /// Whether the account starts disabled (always false for a new user).
    pub disabled: bool,
    /// Creation time, RFC 3339.
    pub created_at: String,
    /// Last update time, RFC 3339.
    pub updated_at: String,
    /// One-time temporary password when no `password` was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temporary_password: Option<String>,
}

/// `PATCH /api/v1/users/{id}` request.
///
/// At least one of `role` or `disabled` must be present; an empty object is
/// rejected with 400 `invalid_argument` (`field: "body"`).
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UserUpdateRequest {
    /// New role; omitted keeps the current role.
    #[serde(default)]
    pub role: Option<Role>,
    /// Enable or disable the account; omitted keeps the current state.
    /// Any role/disabled change (including enabling) revokes that user's
    /// sessions and API tokens.
    #[serde(default)]
    pub disabled: Option<bool>,
}

/// `POST /api/v1/users/{id}/reset-password` request.
///
/// The request body itself is optional; an empty body, `{}` or
/// `{"password": null}` generate a temporary password. An empty-string
/// password is treated like an omitted password; any other value must satisfy
/// the configured password policy.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct ResetPasswordRequest {
    /// Optional explicit password. Omitted/`null`/empty: a temporary password
    /// is generated and returned once in `temporary_password`.
    #[serde(default)]
    pub password: Option<String>,
}

/// `POST /api/v1/users/{id}/reset-password` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ResetPasswordResponse {
    /// `users.id`.
    pub id: String,
    /// `users.username`.
    pub username: String,
    /// Whether a temporary password was generated and returned.
    pub password_generated: bool,
    /// One-time temporary password; omitted when the caller supplied one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temporary_password: Option<String>,
    /// Sessions revoked by the reset.
    pub sessions_revoked: u64,
    /// API tokens revoked by the reset.
    pub tokens_revoked: u64,
}

fn client_ip(client: Option<Extension<ClientIp>>) -> ClientIp {
    client.map_or_else(
        || ClientIp("unknown".to_owned()),
        |Extension(ClientIp(ip))| ClientIp(ip),
    )
}

fn password_policy_error(err: AuthError) -> ApiError {
    match err {
        AuthError::BadRequest(message) => ApiError::invalid_argument("password", message),
        other => other.into(),
    }
}

fn parse_reset_request(body: &Bytes) -> Result<ResetPasswordRequest, ApiError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(ResetPasswordRequest::default());
    }
    serde_json::from_slice(body).map_err(|err| {
        ApiError::invalid_argument("body", format!("failed to parse JSON body: {err}"))
    })
}

/// Treat an explicitly empty password string like an omitted password.
fn optional_password(password: Option<String>) -> Option<String> {
    password.filter(|value| !value.is_empty())
}

/// List every user, ordered by username.
#[utoipa::path(
    get,
    path = "/api/v1/users",
    tag = "users",
    responses(
        (status = 200, description = "Users ordered by username; password hashes are never returned", body = UserListResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may list users", body = super::ErrorResponse),
        (status = 500, description = "SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_users(State(state): State<AppState>) -> Result<Json<UserListResponse>, ApiError> {
    let records = auth::list_users(state.auth.pool()).await?;
    Ok(Json(UserListResponse {
        items: records.into_iter().map(UserView::from).collect(),
    }))
}

/// Create a user. When `password` is omitted a temporary password is generated
/// and returned once in the response.
#[utoipa::path(
    post,
    path = "/api/v1/users",
    tag = "users",
    request_body = UserCreateRequest,
    responses(
        (status = 201, description = "User created; a generated `temporary_password` is returned once", body = UserCreateResponse),
        (status = 400, description = "Invalid username, role or password policy violation", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may create users", body = super::ErrorResponse),
        (status = 409, description = "Username already exists (ASCII case-insensitive) or SQLite is busy", body = super::ErrorResponse),
        (status = 500, description = "SQLite or password hashing failure", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn create_user(
    State(state): State<AppState>,
    client: Option<Extension<ClientIp>>,
    Extension(principal): Extension<Principal>,
    payload: Result<Json<UserCreateRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<UserCreateResponse>), ApiError> {
    let Json(request) = payload.map_err(body_error)?;
    let username = auth::validate_username(&request.username).map_err(|err| match err {
        AuthError::BadRequest(message) => ApiError::invalid_argument("username", message),
        other => other.into(),
    })?;
    let min_length = state.auth.config.password_min_length;
    let (password, temporary_password, generated) = match optional_password(request.password) {
        Some(password) => {
            auth::check_password_policy(&password, min_length).map_err(password_policy_error)?;
            (password, None, false)
        }
        None => {
            let temporary = auth::generate_policy_temporary_password(min_length)?;
            (temporary.clone(), Some(temporary), true)
        }
    };
    let record = auth::create_user(
        state.auth.pool(),
        &username,
        &password,
        request.role,
        state.auth.password_config(),
    )
    .await?;
    let ip = client_ip(client);
    audit_with_details(
        &state,
        &principal,
        &ip,
        "user.create",
        "user",
        Some(&record.id),
        Some(serde_json::json!({
            "username": record.username,
            "role": record.role.as_str(),
            "password_generated": generated,
        })),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(UserCreateResponse {
            id: record.id,
            username: record.username,
            role: record.role,
            disabled: record.disabled,
            created_at: record.created_at,
            updated_at: record.updated_at,
            temporary_password,
        }),
    ))
}

/// Update a user's role and/or disabled flag.
///
/// Disabling an account or changing its role revokes all of that user's
/// sessions and API tokens in the same transaction. The last enabled admin
/// cannot be disabled or demoted, and an admin cannot disable or demote
/// themselves.
#[utoipa::path(
    patch,
    path = "/api/v1/users/{id}",
    tag = "users",
    params(("id" = String, Path, description = "User id")),
    request_body = UserUpdateRequest,
    responses(
        (status = 200, description = "Updated user", body = UserView),
        (status = 400, description = "Empty or invalid update body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may update users", body = super::ErrorResponse),
        (status = 404, description = "No such user", body = super::ErrorResponse),
        (status = 409, description = "Guard conflict (self disable/demote or last enabled admin) or SQLite busy", body = super::ErrorResponse),
        (status = 500, description = "SQLite failure", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn update_user(
    State(state): State<AppState>,
    client: Option<Extension<ClientIp>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    payload: Result<Json<UserUpdateRequest>, JsonRejection>,
) -> Result<Json<UserView>, ApiError> {
    let Json(request) = payload.map_err(body_error)?;
    if request.role.is_none() && request.disabled.is_none() {
        return Err(ApiError::invalid_argument(
            "body",
            "at least one of role or disabled is required",
        ));
    }
    let actor_id = (!principal.user_id.is_empty()).then_some(principal.user_id.as_str());
    let update = auth::update_user(
        state.auth.pool(),
        &id,
        request.role,
        request.disabled,
        actor_id,
    )
    .await?;
    let ip = client_ip(client);
    audit_with_details(
        &state,
        &principal,
        &ip,
        "user.update",
        "user",
        Some(&update.after.id),
        Some(serde_json::json!({
            "username": update.after.username,
            "before": {
                "role": update.before.role.as_str(),
                "disabled": update.before.disabled,
            },
            "after": {
                "role": update.after.role.as_str(),
                "disabled": update.after.disabled,
            },
            "role_changed": update.before.role != update.after.role,
            "disabled_changed": update.before.disabled != update.after.disabled,
            "sessions_revoked": update.sessions_removed,
            "tokens_revoked": update.tokens_removed,
        })),
    )
    .await;
    Ok(Json(UserView::from(update.after)))
}

/// Reset a user's password (generated temporary password by default) and
/// revoke every session and API token of that user.
#[utoipa::path(
    post,
    path = "/api/v1/users/{id}/reset-password",
    tag = "users",
    params(("id" = String, Path, description = "User id")),
    request_body = Option<ResetPasswordRequest>,
    responses(
        (status = 200, description = "Password reset; generated `temporary_password` is returned once and all sessions/tokens are revoked", body = ResetPasswordResponse),
        (status = 400, description = "Invalid password policy or body", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an admin may reset passwords", body = super::ErrorResponse),
        (status = 404, description = "No such user", body = super::ErrorResponse),
        (status = 409, description = "SQLite is busy; retry the operation", body = super::ErrorResponse),
        (status = 500, description = "SQLite or password hashing failure", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn reset_password(
    State(state): State<AppState>,
    client: Option<Extension<ClientIp>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<ResetPasswordResponse>, ApiError> {
    let request = parse_reset_request(&body)?;
    let target = auth::find_user_by_id(state.auth.pool(), &id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("no user {id:?}")))?;
    let min_length = state.auth.config.password_min_length;
    let (password, temporary_password, generated) = match optional_password(request.password) {
        Some(password) => {
            auth::check_password_policy(&password, min_length).map_err(password_policy_error)?;
            (password, None, false)
        }
        None => {
            let temporary = auth::generate_policy_temporary_password(min_length)?;
            (temporary.clone(), Some(temporary), true)
        }
    };
    let change = auth::set_password_by_id(
        state.auth.pool(),
        &target.id,
        &password,
        state.auth.password_config(),
    )
    .await?;
    let ip = client_ip(client);
    audit_with_details(
        &state,
        &principal,
        &ip,
        "user.reset_password",
        "user",
        Some(&target.id),
        Some(serde_json::json!({
            "username": target.username,
            "password_generated": generated,
            "sessions_revoked": change.sessions_removed,
            "tokens_revoked": change.tokens_removed,
        })),
    )
    .await;
    Ok(Json(ResetPasswordResponse {
        id: target.id,
        username: target.username,
        password_generated: generated,
        temporary_password,
        sessions_revoked: change.sessions_removed,
        tokens_revoked: change.tokens_removed,
    }))
}
