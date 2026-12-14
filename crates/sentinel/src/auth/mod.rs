//! Local authentication: users, Argon2id passwords, sessions, API tokens,
//! RBAC and the audit trail.
//!
//! The model is deliberately local: SQLite holds `users`, `sessions`,
//! `api_tokens` and `audit_log`; there is no external identity provider.
//!
//! - **Passwords** are Argon2id PHC strings, cost from `[auth]`
//!   ([`password`]).
//! - **Sessions** are random 256-bit secrets in an HttpOnly, SameSite=Lax
//!   cookie. Only `sha256(secret)` is stored, in `sessions` ([`session`]).
//! - **API tokens** are `Authorization: Bearer snl_...` secrets with a scope
//!   and an optional expiry. Only `sha256(secret)` is stored ([`token`]).
//! - **Authorisation** is one axum middleware over `/api/v1` ([`rbac`]).
//! - **Every security action** lands in `audit_log` ([`audit`]).
//!
//! The role vocabulary is the one the P1 schema chose: `admin`, `analyst`,
//! `viewer`. PLAN.md §6.10 names the middle role `operator`; the SQL CHECK
//! constraint predates this slice, so `analyst` is authoritative. This is
//! recorded in `CONTEXT.md`.

pub mod audit;
pub mod password;
pub mod rbac;
pub mod session;
pub mod token;

use std::str::FromStr;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqlitePool;
use utoipa::ToSchema;

use crate::api::ApiError;
use crate::config::AuthConfig;
use crate::server::AppState;
use crate::store::SqliteStore;

pub use password::PasswordConfig;
pub use token::{CreatedToken, Scope, TokenSummary, generate_secret};

/// Session cookie name. The value is the plaintext secret.
pub const SESSION_COOKIE: &str = "sentinel_session";

/// An authenticated (or, in open mode, anonymous) caller.
#[derive(Debug, Clone)]
pub struct Principal {
    /// `users.id`.
    pub user_id: String,
    /// `users.username`.
    pub username: String,
    /// Role from `users.role`.
    pub role: Role,
    /// How the request authenticated.
    pub via: AuthVia,
    /// Token scope when authenticated with a bearer token.
    pub token_scope: Option<Scope>,
    /// `sessions.id` for a cookie session.
    pub session_id: Option<String>,
    /// `api_tokens.id` for a bearer token.
    pub token_id: Option<String>,
}

impl Principal {
    /// The principal used when `auth.require_auth = false`.
    ///
    /// It has `admin` rights so a deliberately open API behaves as before
    /// authentication existed. Every `serve` startup warns about this mode.
    #[must_use]
    pub fn anonymous() -> Self {
        Self {
            user_id: String::new(),
            username: "anonymous".to_owned(),
            role: Role::Admin,
            via: AuthVia::Anonymous,
            token_scope: None,
            session_id: None,
            token_id: None,
        }
    }
}

/// How a request proved its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthVia {
    /// Session cookie.
    Session,
    /// Bearer API token.
    Token,
    /// `auth.require_auth = false` and no credential was supplied.
    Anonymous,
}

impl AuthVia {
    /// Spelling used in `GET /api/v1/auth/me`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AuthVia::Session => "session",
            AuthVia::Token => "token",
            AuthVia::Anonymous => "anonymous",
        }
    }
}

/// A user role. Ordering is `viewer < analyst < admin`, which the RBAC checks
/// rely on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Read-only.
    Viewer,
    /// Read plus alert-state and suppression writes.
    Analyst,
    /// Everything.
    Admin,
}

impl Role {
    /// Database and JSON spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Analyst => "analyst",
            Role::Admin => "admin",
        }
    }

    /// Parse a database/JSON value.
    #[must_use]
    pub fn from_db(raw: &str) -> Option<Self> {
        match raw {
            "viewer" => Some(Role::Viewer),
            "analyst" => Some(Role::Analyst),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::from_db(raw)
            .ok_or_else(|| format!("role must be admin, analyst or viewer, got {raw:?}"))
    }
}

/// Errors of this module. The API maps them onto the existing envelope.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// Wrong username or password, expired credential, disabled account.
    #[error("invalid username or password")]
    InvalidCredentials,
    /// The account exists but is disabled.
    #[error("account is disabled")]
    Disabled,
    /// A request value the caller must fix.
    #[error("{0}")]
    BadRequest(String),
    /// The named user or token does not exist.
    #[error("{0}")]
    NotFound(String),
    /// Argon2 parameters the configuration cannot satisfy.
    #[error("{0}")]
    Config(String),
    /// SQLite failure.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// PHC parsing or hashing failure.
    #[error(transparent)]
    Hash(#[from] argon2::password_hash::Error),
}

impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::InvalidCredentials | AuthError::Disabled => {
                ApiError::unauthorized("invalid username or password")
            }
            AuthError::BadRequest(message) => ApiError::invalid_argument("body", message),
            AuthError::NotFound(message) => ApiError::not_found(message),
            AuthError::Config(message) => {
                ApiError::internal("authentication is misconfigured", &message)
            }
            AuthError::Database(err) => ApiError::internal("authentication database failed", &err),
            AuthError::Hash(err) => ApiError::internal("password hashing failed", &err),
        }
    }
}

/// Shared authentication state placed in [`AppState`].
#[derive(Clone)]
pub struct AuthState {
    /// SQLite store holding users, sessions, tokens and the audit log.
    pub store: SqliteStore,
    /// `[auth]` configuration.
    pub config: AuthConfig,
}

impl AuthState {
    /// Build the state from the opened SQLite store.
    #[must_use]
    pub fn new(store: SqliteStore, config: AuthConfig) -> Self {
        Self { store, config }
    }

    /// Borrow the connection pool.
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        self.store.pool()
    }

    /// Password cost parameters.
    #[must_use]
    pub fn password_config(&self) -> PasswordConfig {
        PasswordConfig {
            memory_kib: self.config.argon2_memory_kib,
            iterations: self.config.argon2_iterations,
        }
    }
}

/// The peer address (or proxy header) of the request, inserted by the RBAC
/// middleware so handlers can put it in the audit log.
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

/// RFC 3339 UTC with milliseconds: the format the SQLite schema stores.
pub(crate) fn timestamp(now: DateTime<Utc>) -> String {
    now.to_rfc3339_opts(SecondsFormat::Millis, true)
}

// --- user administration ---------------------------------------------------

/// One `users` row, without the password hash.
#[derive(Debug, Clone, Serialize)]
pub struct UserRecord {
    /// `users.id`.
    pub id: String,
    /// `users.username`.
    pub username: String,
    /// `users.role`.
    pub role: Role,
    /// `users.disabled`.
    pub disabled: bool,
    /// `users.created_at`.
    pub created_at: String,
}

/// Create a user and hash `password` with the configured Argon2id cost.
pub async fn create_user(
    pool: &SqlitePool,
    username: &str,
    password: &str,
    role: Role,
    password_config: PasswordConfig,
) -> Result<UserRecord, AuthError> {
    let username = username.trim();
    if username.is_empty() {
        return Err(AuthError::BadRequest(
            "username must not be empty".to_owned(),
        ));
    }
    if password.is_empty() {
        return Err(AuthError::BadRequest(
            "password must not be empty".to_owned(),
        ));
    }
    let hash = password::hash_password(password_config, password)?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = timestamp(Utc::now());

    let result = sqlx::query(
        "INSERT INTO users (id, username, password_hash, role, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(username)
    .bind(&hash)
    .bind(role.as_str())
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await;

    match result {
        Ok(_) => Ok(UserRecord {
            id,
            username: username.to_owned(),
            role,
            disabled: false,
            created_at: now,
        }),
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => Err(AuthError::BadRequest(
            format!("username {username:?} already exists"),
        )),
        Err(err) => Err(err.into()),
    }
}

/// Every user, by username.
pub async fn list_users(pool: &SqlitePool) -> Result<Vec<UserRecord>, AuthError> {
    let rows = sqlx::query_as::<_, (String, String, String, i64, String)>(
        "SELECT id, username, role, disabled, created_at FROM users ORDER BY username",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|(id, username, role, disabled, created_at)| UserRecord {
            id,
            username,
            role: Role::from_db(&role).unwrap_or(Role::Viewer),
            disabled: disabled != 0,
            created_at,
        })
        .collect())
}

/// One user by username.
pub async fn find_user(pool: &SqlitePool, username: &str) -> Result<Option<UserRecord>, AuthError> {
    let row = sqlx::query_as::<_, (String, String, String, i64, String)>(
        "SELECT id, username, role, disabled, created_at FROM users WHERE username = ?",
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;
    Ok(
        row.map(|(id, username, role, disabled, created_at)| UserRecord {
            id,
            username,
            role: Role::from_db(&role).unwrap_or(Role::Viewer),
            disabled: disabled != 0,
            created_at,
        }),
    )
}

/// Replace a user's password hash.
pub async fn set_password(
    pool: &SqlitePool,
    username: &str,
    password: &str,
    password_config: PasswordConfig,
) -> Result<(), AuthError> {
    if password.is_empty() {
        return Err(AuthError::BadRequest(
            "password must not be empty".to_owned(),
        ));
    }
    let hash = password::hash_password(password_config, password)?;
    let now = timestamp(Utc::now());
    let result =
        sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE username = ?")
            .bind(&hash)
            .bind(&now)
            .bind(username)
            .execute(pool)
            .await?;
    if result.rows_affected() == 0 {
        return Err(AuthError::NotFound(format!("no user {username:?}")));
    }
    Ok(())
}

/// Disable an account and drop its sessions.
///
/// API tokens are intentionally left in place: they stop working because the
/// user is disabled, and re-enabling the account does not silently revive
/// forgotten tokens that were never deleted.
pub async fn disable_user(pool: &SqlitePool, username: &str) -> Result<(), AuthError> {
    let now = timestamp(Utc::now());
    let mut tx = pool.begin().await?;
    let result = sqlx::query("UPDATE users SET disabled = 1, updated_at = ? WHERE username = ?")
        .bind(&now)
        .bind(username)
        .execute(&mut *tx)
        .await?;
    if result.rows_affected() == 0 {
        tx.rollback().await?;
        return Err(AuthError::NotFound(format!("no user {username:?}")));
    }
    sqlx::query("DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ?)")
        .bind(username)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

// --- HTTP schemas ----------------------------------------------------------

/// `POST /api/v1/auth/login` request.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct LoginRequest {
    /// `users.username`.
    pub username: String,
    /// Plaintext password, verified against the Argon2id hash.
    pub password: String,
}

/// The authenticated identity.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MeResponse {
    /// `users.id`.
    pub id: String,
    /// `users.username`.
    pub username: String,
    /// Role.
    pub role: Role,
    /// `session`, `token` or `anonymous`.
    #[schema(example = "session")]
    pub auth: String,
}

impl From<&Principal> for MeResponse {
    fn from(principal: &Principal) -> Self {
        Self {
            id: principal.user_id.clone(),
            username: principal.username.clone(),
            role: principal.role,
            auth: principal.via.as_str().to_owned(),
        }
    }
}

/// `POST /api/v1/auth/login` response; the cookie is set on the same response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SessionResponse {
    /// The signed-in user.
    pub user: MeResponse,
    /// Session expiry, RFC 3339.
    pub expires_at: String,
}

/// `GET /api/v1/auth/tokens` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TokenListResponse {
    /// Tokens owned by the caller, newest first.
    pub items: Vec<TokenSummary>,
}

/// `POST /api/v1/auth/tokens` request.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct TokenCreateRequest {
    /// Label; defaults to `token-<UTC timestamp>`.
    #[serde(default)]
    pub name: Option<String>,
    /// Scope; defaults to `read`.
    #[serde(default)]
    pub scope: Option<Scope>,
    /// Lifetime in days; 0 means no expiry, omitted means
    /// `auth.token_ttl_days`.
    #[serde(default)]
    pub ttl_days: Option<u64>,
}

/// `POST /api/v1/auth/tokens` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TokenCreatedResponse {
    /// Token id.
    pub id: String,
    /// Label.
    pub name: String,
    /// Effective scope.
    pub scope: Scope,
    /// Expiry, `null` when it does not expire.
    pub expires_at: Option<String>,
    /// Creation time.
    pub created_at: String,
    /// The plaintext secret. It is shown exactly once and never stored.
    #[schema(example = "snl_0123456789abcdef")]
    pub token: String,
}

// --- HTTP handlers ---------------------------------------------------------

fn body_error(rejection: JsonRejection) -> ApiError {
    ApiError::invalid_argument("body", rejection.body_text())
}

fn cookie(max_age_secs: i64, secret: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={secret}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}"
    ))
    .expect("a hex secret is a valid cookie value")
}

fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static("sentinel_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
}

fn request_ip(client: Option<Extension<ClientIp>>) -> String {
    client
        .map(|Extension(ClientIp(ip))| ip)
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Sign in with a username and password; sets the session cookie.
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Signed in; the session cookie is set", body = SessionResponse),
        (status = 401, description = "Invalid username or password", body = crate::api::ErrorResponse)
    ),
    security(())
)]
pub async fn login(
    State(state): State<AppState>,
    client: Option<Extension<ClientIp>>,
    payload: Result<Json<LoginRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(request) = payload.map_err(body_error)?;
    let ip = request_ip(client);
    let auth = &state.auth;
    let now = Utc::now();

    let row = sqlx::query_as::<_, (String, String, String, i64)>(
        "SELECT id, password_hash, role, disabled FROM users WHERE username = ?",
    )
    .bind(&request.username)
    .fetch_optional(auth.pool())
    .await
    .map_err(AuthError::from)?;

    let Some((user_id, password_hash, role, disabled)) = row else {
        audit::record_best_effort(
            auth.pool(),
            None,
            "auth.login",
            "user",
            Some(&request.username),
            audit::FAILURE,
            Some(&ip),
        )
        .await;
        return Err(ApiError::unauthorized("invalid username or password"));
    };

    let verified = password::verify_password(&password_hash, &request.password);
    match verified {
        Ok(true) if disabled == 0 => {}
        Ok(true) => {
            audit::record_best_effort(
                auth.pool(),
                Some(&user_id),
                "auth.login",
                "user",
                Some(&request.username),
                audit::FAILURE,
                Some(&ip),
            )
            .await;
            return Err(ApiError::unauthorized("account is disabled"));
        }
        Ok(false) => {
            audit::record_best_effort(
                auth.pool(),
                Some(&user_id),
                "auth.login",
                "user",
                Some(&request.username),
                audit::FAILURE,
                Some(&ip),
            )
            .await;
            return Err(ApiError::unauthorized("invalid username or password"));
        }
        Err(err) => return Err(err.into()),
    }

    let Some(role) = Role::from_db(&role) else {
        let reason = "not one of admin/analyst/viewer";
        return Err(ApiError::internal("user has an unknown role", &reason));
    };

    let record =
        session::create_session(auth.pool(), &user_id, auth.config.session_ttl_minutes, now)
            .await?;

    audit::record_best_effort(
        auth.pool(),
        Some(&user_id),
        "auth.login",
        "user",
        Some(&user_id),
        audit::SUCCESS,
        Some(&ip),
    )
    .await;

    let max_age =
        i64::try_from(auth.config.session_ttl_minutes.saturating_mul(60)).unwrap_or(i64::MAX);
    let mut headers = HeaderMap::new();
    headers.insert(header::SET_COOKIE, cookie(max_age, &record.secret));

    let body = SessionResponse {
        user: MeResponse {
            id: user_id,
            username: request.username,
            role,
            auth: AuthVia::Session.as_str().to_owned(),
        },
        expires_at: record.expires_at,
    };
    Ok((StatusCode::OK, headers, Json(body)).into_response())
}

/// Sign out; deletes the session and clears the cookie.
#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    tag = "auth",
    responses(
        (status = 204, description = "Session removed"),
        (status = 401, description = "Authentication required", body = crate::api::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn logout(
    State(state): State<AppState>,
    client: Option<Extension<ClientIp>>,
    principal: Option<Extension<Principal>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let auth = &state.auth;
    let ip = request_ip(client);
    let mut removed = false;
    if let Some(secret) = rbac::cookie_value(&headers, SESSION_COOKIE) {
        removed = session::delete_session(auth.pool(), &secret).await?;
    }
    if let Some(Extension(principal)) = principal {
        audit::record_best_effort(
            auth.pool(),
            (!principal.user_id.is_empty()).then_some(principal.user_id.as_str()),
            "auth.logout",
            "user",
            Some(&principal.user_id),
            audit::SUCCESS,
            Some(&ip),
        )
        .await;
    }

    let mut response_headers = HeaderMap::new();
    response_headers.insert(header::SET_COOKIE, clear_cookie());
    let status = if removed {
        StatusCode::NO_CONTENT
    } else {
        // Idempotent: logging out without a live session is still a success.
        StatusCode::NO_CONTENT
    };
    Ok((status, response_headers).into_response())
}

/// The caller's identity.
#[utoipa::path(
    get,
    path = "/api/v1/auth/me",
    tag = "auth",
    responses(
        (status = 200, description = "Authenticated identity", body = MeResponse),
        (status = 401, description = "Authentication required", body = crate::api::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn me(Extension(principal): Extension<Principal>) -> Json<MeResponse> {
    Json(MeResponse::from(&principal))
}

/// List the caller's API tokens. Secrets are not returned.
#[utoipa::path(
    get,
    path = "/api/v1/auth/tokens",
    tag = "auth",
    responses(
        (status = 200, description = "Tokens owned by the caller", body = TokenListResponse),
        (status = 401, description = "Authentication required", body = crate::api::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn list_tokens(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<TokenListResponse>, ApiError> {
    let items = token::list_tokens(state.auth.pool(), &principal.user_id).await?;
    Ok(Json(TokenListResponse { items }))
}

/// Create an API token; the plaintext secret is returned once.
#[utoipa::path(
    post,
    path = "/api/v1/auth/tokens",
    tag = "auth",
    request_body = TokenCreateRequest,
    responses(
        (status = 200, description = "Token created; `token` holds the plaintext secret", body = TokenCreatedResponse),
        (status = 401, description = "Authentication required", body = crate::api::ErrorResponse),
        (status = 403, description = "Only admin may manage tokens", body = crate::api::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn create_token(
    State(state): State<AppState>,
    client: Option<Extension<ClientIp>>,
    Extension(principal): Extension<Principal>,
    payload: Result<Json<TokenCreateRequest>, JsonRejection>,
) -> Result<Json<TokenCreatedResponse>, ApiError> {
    let Json(request) = payload.map_err(body_error)?;
    let now = Utc::now();
    let name = request
        .name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| format!("token-{}", now.format("%Y%m%dT%H%M%SZ")));
    let scope = request.scope.unwrap_or_default();
    let ttl_days = request.ttl_days.unwrap_or(state.auth.config.token_ttl_days);

    let created = token::create_api_token(
        state.auth.pool(),
        &principal.user_id,
        &name,
        scope,
        ttl_days,
        now,
    )
    .await?;

    audit::record_best_effort(
        state.auth.pool(),
        Some(&principal.user_id),
        "token.create",
        "api_token",
        Some(&created.summary.id),
        audit::SUCCESS,
        Some(&request_ip(client)),
    )
    .await;

    Ok(Json(TokenCreatedResponse {
        id: created.summary.id,
        name: created.summary.name,
        scope: created.summary.scope,
        expires_at: created.summary.expires_at,
        created_at: created.summary.created_at,
        token: created.secret,
    }))
}

/// Delete one of the caller's API tokens.
#[utoipa::path(
    delete,
    path = "/api/v1/auth/tokens/{id}",
    tag = "auth",
    params(("id" = String, Path, description = "Token id from `GET /api/v1/auth/tokens`")),
    responses(
        (status = 204, description = "Token deleted"),
        (status = 401, description = "Authentication required", body = crate::api::ErrorResponse),
        (status = 403, description = "Only admin may manage tokens", body = crate::api::ErrorResponse),
        (status = 404, description = "No such token", body = crate::api::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn delete_token(
    State(state): State<AppState>,
    client: Option<Extension<ClientIp>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let removed = token::delete_token(state.auth.pool(), &principal.user_id, &id).await?;
    audit::record_best_effort(
        state.auth.pool(),
        Some(&principal.user_id),
        "token.delete",
        "api_token",
        Some(&id),
        if removed {
            audit::SUCCESS
        } else {
            audit::FAILURE
        },
        Some(&request_ip(client)),
    )
    .await;
    if !removed {
        return Err(ApiError::not_found(format!("no token {id}")));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_round_trip_and_order() {
        assert_eq!(Role::from_db("admin"), Some(Role::Admin));
        assert_eq!(Role::from_db("analyst"), Some(Role::Analyst));
        assert_eq!(Role::from_db("operator"), None);
        assert_eq!(Role::from_db("viewer"), Some(Role::Viewer));
        assert!(Role::Viewer < Role::Analyst);
        assert!(Role::Analyst < Role::Admin);
        assert_eq!("admin".parse::<Role>().unwrap(), Role::Admin);
        assert!("operator".parse::<Role>().is_err());
    }

    #[test]
    fn a_me_response_reports_the_authentication_method() {
        let principal = Principal {
            user_id: "id".to_owned(),
            username: "alice".to_owned(),
            role: Role::Analyst,
            via: AuthVia::Token,
            token_scope: Some(Scope::Write),
            session_id: None,
            token_id: Some("t".to_owned()),
        };
        let me = MeResponse::from(&principal);
        assert_eq!(me.auth, "token");
        assert_eq!(me.role, Role::Analyst);
    }

    #[test]
    fn the_session_cookie_is_http_only_and_same_site_lax() {
        let value = cookie(600, "abc");
        let text = value.to_str().unwrap();
        assert!(text.contains("HttpOnly"));
        assert!(text.contains("SameSite=Lax"));
        assert!(text.contains("Path=/"));
        assert!(text.contains("Max-Age=600"));
    }
}
