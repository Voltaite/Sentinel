//! Local authentication: users, Argon2id passwords, sessions, API tokens,
//! RBAC and the audit trail.
//!
//! The model is deliberately local: SQLite holds `users`, `sessions`,
//! `api_tokens` and `audit_log`; there is no external identity provider.
//!
//! - **Passwords** are Argon2id PHC strings, cost from `[auth]`
//!   ([`password`]).
//! - **Sessions** are random 256-bit secrets in an HttpOnly, SameSite=Lax
//!   (and `Secure` by default) cookie. Only `sha256(secret)` is stored, in
//!   `sessions` ([`session`]). The CSRF token is derived from the session
//!   secret (`sha256("sentinel-csrf:" + secret)`), returned in the login body
//!   and mirrored into a readable `sentinel_csrf` cookie so the WebUI can send
//!   it as `X-CSRF-Token` on cookie-authenticated writes.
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
pub mod login_limit;
pub mod password;
pub mod rbac;
pub mod session;
pub mod token;

use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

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
use crate::config::{AuthConfig, MAX_AUTH_TOKEN_TTL_DAYS};
use crate::server::AppState;
use crate::store::SqliteStore;

use login_limit::LoginLimiter;
pub use password::PasswordConfig;
pub use token::{CreatedToken, Scope, TokenSummary, generate_secret};

/// Session cookie name. The value is the plaintext secret.
pub const SESSION_COOKIE: &str = "sentinel_session";
/// Readable CSRF cookie; mirrors the `csrf_token` login response field.
pub const CSRF_COOKIE: &str = "sentinel_csrf";
/// Request header that must carry the CSRF token on cookie writes.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// CSRF token derived from a session secret. It is not stored separately:
/// knowing the token requires the HttpOnly session cookie, and the token is
/// invalidated when the session is deleted or rotated.
#[must_use]
pub fn csrf_token_for_session(secret: &str) -> String {
    token::hash_secret(&format!("sentinel-csrf:{secret}"))
}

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
    /// The write collides with existing state (duplicate username, guard).
    #[error("{0}")]
    Conflict(String),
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
            AuthError::Conflict(message) => ApiError::conflict(message),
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
    /// Process-local failed-login counters and lockouts.
    pub login_limiter: Arc<LoginLimiter>,
}

impl AuthState {
    /// Build the state from the opened SQLite store.
    #[must_use]
    pub fn new(store: SqliteStore, config: AuthConfig) -> Self {
        Self {
            store,
            config,
            login_limiter: Arc::new(LoginLimiter::new()),
        }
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

/// Maximum username size in UTF-8 bytes.
pub const MAX_USERNAME_BYTES: usize = 64;

/// Validate and normalise a username for creation.
///
/// Control characters are rejected anywhere (including at the beginning or end,
/// so tabs/newlines are never trimmed away). Leading/trailing ordinary
/// whitespace is then trimmed (existing CLI behaviour); the trimmed value must
/// be non-empty, at most [`MAX_USERNAME_BYTES`] UTF-8 bytes, and contain no
/// internal whitespace or control characters. Duplicate checks use
/// `COLLATE NOCASE` in SQLite (ASCII case-insensitive); login still matches the
/// stored username exactly.
pub fn validate_username(username: &str) -> Result<String, AuthError> {
    if username.chars().any(char::is_control) {
        return Err(AuthError::BadRequest(
            "username must not contain control characters or whitespace".to_owned(),
        ));
    }
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return Err(AuthError::BadRequest(
            "username must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_USERNAME_BYTES {
        return Err(AuthError::BadRequest(format!(
            "username must be at most {MAX_USERNAME_BYTES} UTF-8 bytes"
        )));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(AuthError::BadRequest(
            "username must not contain control characters or whitespace".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn is_busy_sqlite_error(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db) => {
            let code = db
                .code()
                .map(|value| value.into_owned())
                .unwrap_or_default();
            let message = db.message().to_ascii_lowercase();
            matches!(code.as_str(), "5" | "6" | "517")
                || message.contains("database is locked")
                || message.contains("database table is locked")
                || message.contains("database schema is locked")
                || message.contains("sqlite_busy")
        }
        sqlx::Error::PoolTimedOut => true,
        _ => false,
    }
}

fn map_busy_error(err: sqlx::Error) -> AuthError {
    if is_busy_sqlite_error(&err) {
        AuthError::Conflict("database is busy; retry the operation".to_owned())
    } else {
        err.into()
    }
}

fn map_busy_auth_error(err: AuthError) -> AuthError {
    match err {
        AuthError::Database(err) => map_busy_error(err),
        other => other,
    }
}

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
    /// `users.updated_at`.
    pub updated_at: String,
}

fn user_from_row(
    (id, username, role, disabled, created_at, updated_at): (
        String,
        String,
        String,
        i64,
        String,
        String,
    ),
) -> UserRecord {
    UserRecord {
        id,
        username,
        role: Role::from_db(&role).unwrap_or(Role::Viewer),
        disabled: disabled != 0,
        created_at,
        updated_at,
    }
}

/// Create a user and hash `password` with the configured Argon2id cost.
pub async fn create_user(
    pool: &SqlitePool,
    username: &str,
    password: &str,
    role: Role,
    password_config: PasswordConfig,
) -> Result<UserRecord, AuthError> {
    let username = validate_username(username)?;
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
         SELECT ?, ?, ?, ?, ?, ? \
         WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = ? COLLATE NOCASE)",
    )
    .bind(&id)
    .bind(&username)
    .bind(&hash)
    .bind(role.as_str())
    .bind(&now)
    .bind(&now)
    .bind(&username)
    .execute(pool)
    .await
    .map_err(|err| {
        if matches!(&err, sqlx::Error::Database(db) if db.is_unique_violation()) {
            AuthError::Conflict(format!("username {username:?} already exists"))
        } else {
            map_busy_error(err)
        }
    });

    match result {
        Ok(done) if done.rows_affected() == 0 => Err(AuthError::Conflict(format!(
            "username {username:?} already exists"
        ))),
        Ok(_) => Ok(UserRecord {
            id,
            username,
            role,
            disabled: false,
            created_at: now.clone(),
            updated_at: now,
        }),
        Err(err) => Err(err),
    }
}

/// Every user, by username.
pub async fn list_users(pool: &SqlitePool) -> Result<Vec<UserRecord>, AuthError> {
    let rows = sqlx::query_as::<_, (String, String, String, i64, String, String)>(
        "SELECT id, username, role, disabled, created_at, updated_at \
         FROM users ORDER BY username",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows.into_iter().map(user_from_row).collect())
}

/// One user by username.
pub async fn find_user(pool: &SqlitePool, username: &str) -> Result<Option<UserRecord>, AuthError> {
    let row = sqlx::query_as::<_, (String, String, String, i64, String, String)>(
        "SELECT id, username, role, disabled, created_at, updated_at \
         FROM users WHERE username = ?",
    )
    .bind(username)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(user_from_row))
}

/// One user by id.
pub async fn find_user_by_id(pool: &SqlitePool, id: &str) -> Result<Option<UserRecord>, AuthError> {
    let row = sqlx::query_as::<_, (String, String, String, i64, String, String)>(
        "SELECT id, username, role, disabled, created_at, updated_at \
         FROM users WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(user_from_row))
}

/// Result of an administrative user update.
#[derive(Debug, Clone)]
pub struct UserUpdate {
    /// State before the change.
    pub before: UserRecord,
    /// State after the change.
    pub after: UserRecord,
    /// Sessions deleted because role or disabled state changed.
    pub sessions_removed: u64,
    /// API tokens deleted because role or disabled state changed.
    pub tokens_removed: u64,
}

/// Update a user's role and/or disabled flag, enforcing the admin guard rails.
///
/// - The last enabled admin cannot be disabled or demoted.
/// - An admin cannot disable or demote themselves.
/// - Any change to `role` or `disabled` (including re-enabling a disabled
///   account) revokes every session and API token of that user in the same
///   transaction. This also clears tokens retained by the CLI `disable_user`
///   path, so they cannot come back when the account is enabled via HTTP.
/// - The transaction starts with `BEGIN IMMEDIATE`; concurrent guard losers
///   receive 409 `conflict` (SQLite busy/locked is mapped to 409 rather than
///   500).
///
/// `actor_user_id` is `None` for the local CLI/open-mode anonymous caller.
pub async fn update_user(
    pool: &SqlitePool,
    id: &str,
    role: Option<Role>,
    disabled: Option<bool>,
    actor_user_id: Option<&str>,
) -> Result<UserUpdate, AuthError> {
    if role.is_none() && disabled.is_none() {
        return Err(AuthError::BadRequest(
            "at least one of role or disabled is required".to_owned(),
        ));
    }
    let now = timestamp(Utc::now());
    let mut conn = pool.acquire().await.map_err(map_busy_error)?;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *conn)
        .await
        .map_err(map_busy_error)?;
    let result = update_user_locked(&mut conn, id, role, disabled, actor_user_id, &now).await;
    match result {
        Ok(update) => {
            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(map_busy_error(err));
            }
            Ok(update)
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            Err(err)
        }
    }
}

async fn update_user_locked(
    conn: &mut sqlx::SqliteConnection,
    id: &str,
    role: Option<Role>,
    disabled: Option<bool>,
    actor_user_id: Option<&str>,
    now: &str,
) -> Result<UserUpdate, AuthError> {
    let row = sqlx::query_as::<_, (String, String, String, i64, String, String)>(
        "SELECT id, username, role, disabled, created_at, updated_at \
         FROM users WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_busy_error)?;
    let Some(row) = row else {
        return Err(AuthError::NotFound(format!("no user {id:?}")));
    };
    let before = user_from_row(row);
    let new_role = role.unwrap_or(before.role);
    let new_disabled = disabled.unwrap_or(before.disabled);

    let removes_enabled_admin =
        before.role == Role::Admin && !before.disabled && (new_role != Role::Admin || new_disabled);
    if removes_enabled_admin {
        let other_admins: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM users \
             WHERE role = 'admin' AND disabled = 0 AND id <> ?",
        )
        .bind(id)
        .fetch_one(&mut *conn)
        .await
        .map_err(map_busy_error)?;
        if other_admins == 0 {
            return Err(AuthError::Conflict(
                "cannot disable or demote the last enabled admin".to_owned(),
            ));
        }
    }
    if actor_user_id.is_some_and(|actor| actor == id) {
        if new_disabled && !before.disabled {
            return Err(AuthError::Conflict(
                "an administrator cannot disable their own account".to_owned(),
            ));
        }
        if before.role == Role::Admin && new_role != Role::Admin {
            return Err(AuthError::Conflict(
                "an administrator cannot demote their own admin role".to_owned(),
            ));
        }
    }

    let role_changed = new_role != before.role;
    let disabled_changed = new_disabled != before.disabled;
    let mut sessions_removed = 0;
    let mut tokens_removed = 0;
    let after = if role_changed || disabled_changed {
        sqlx::query("UPDATE users SET role = ?, disabled = ?, updated_at = ? WHERE id = ?")
            .bind(new_role.as_str())
            .bind(if new_disabled { 1_i64 } else { 0_i64 })
            .bind(now)
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(map_busy_error)?;
        sessions_removed = session::delete_user_sessions(&mut *conn, id)
            .await
            .map_err(map_busy_auth_error)?;
        tokens_removed = token::delete_user_tokens(&mut *conn, id)
            .await
            .map_err(map_busy_auth_error)?;
        UserRecord {
            role: new_role,
            disabled: new_disabled,
            updated_at: now.to_owned(),
            ..before.clone()
        }
    } else {
        before.clone()
    };
    Ok(UserUpdate {
        before,
        after,
        sessions_removed,
        tokens_removed,
    })
}

/// Counts of credentials invalidated by [`set_password`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PasswordChange {
    /// Sessions deleted in the same transaction.
    pub sessions_removed: u64,
    /// API tokens deleted in the same transaction.
    pub tokens_removed: u64,
}

/// Replace a user's password hash and revoke every existing credential of
/// that user (sessions and API tokens) in one transaction.
///
/// Removing tokens too is deliberate: a password reset is the escape hatch
/// after a compromise, and a forgotten browser token must not outlive it.
pub async fn set_password(
    pool: &SqlitePool,
    username: &str,
    password: &str,
    password_config: PasswordConfig,
) -> Result<PasswordChange, AuthError> {
    if password.is_empty() {
        return Err(AuthError::BadRequest(
            "password must not be empty".to_owned(),
        ));
    }
    let hash = password::hash_password(password_config, password)?;
    let now = timestamp(Utc::now());
    let mut tx = pool.begin().await?;
    let result =
        sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE username = ?")
            .bind(&hash)
            .bind(&now)
            .bind(username)
            .execute(&mut *tx)
            .await?;
    if result.rows_affected() == 0 {
        tx.rollback().await?;
        return Err(AuthError::NotFound(format!("no user {username:?}")));
    }
    let user_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(username)
        .fetch_one(&mut *tx)
        .await?;
    let sessions_removed = session::delete_user_sessions(&mut tx, &user_id).await?;
    let tokens_removed = token::delete_user_tokens(&mut tx, &user_id).await?;
    tx.commit().await?;
    Ok(PasswordChange {
        sessions_removed,
        tokens_removed,
    })
}

/// Replace a user's password hash by id and revoke every session and API token
/// of that user in one `BEGIN IMMEDIATE` transaction; SQLite busy/locked
/// conflicts map to 409 `conflict` like [`update_user`].
pub async fn set_password_by_id(
    pool: &SqlitePool,
    id: &str,
    password: &str,
    password_config: PasswordConfig,
) -> Result<PasswordChange, AuthError> {
    if password.is_empty() {
        return Err(AuthError::BadRequest(
            "password must not be empty".to_owned(),
        ));
    }
    let hash = password::hash_password(password_config, password)?;
    let now = timestamp(Utc::now());
    let mut conn = pool.acquire().await.map_err(map_busy_error)?;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *conn)
        .await
        .map_err(map_busy_error)?;
    let result = set_password_by_id_locked(&mut conn, id, &hash, &now).await;
    match result {
        Ok(change) => {
            if let Err(err) = sqlx::query("COMMIT").execute(&mut *conn).await {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                return Err(map_busy_error(err));
            }
            Ok(change)
        }
        Err(err) => {
            let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
            Err(err)
        }
    }
}

async fn set_password_by_id_locked(
    conn: &mut sqlx::SqliteConnection,
    id: &str,
    hash: &str,
    now: &str,
) -> Result<PasswordChange, AuthError> {
    let result = sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(hash)
        .bind(now)
        .bind(id)
        .execute(&mut *conn)
        .await
        .map_err(map_busy_error)?;
    if result.rows_affected() == 0 {
        return Err(AuthError::NotFound(format!("no user {id:?}")));
    }
    let sessions_removed = session::delete_user_sessions(&mut *conn, id)
        .await
        .map_err(map_busy_auth_error)?;
    let tokens_removed = token::delete_user_tokens(&mut *conn, id)
        .await
        .map_err(map_busy_auth_error)?;
    Ok(PasswordChange {
        sessions_removed,
        tokens_removed,
    })
}

/// Generate a random temporary password that satisfies the configured policy.
///
/// Mirrors `sentinel user reset`: at most 32 attempts, each generated by
/// [`password::generate_temporary_password`].
pub fn generate_policy_temporary_password(min_length: u32) -> Result<String, AuthError> {
    const MAX_TEMPORARY_ATTEMPTS: u32 = 32;
    for _ in 0..MAX_TEMPORARY_ATTEMPTS {
        let candidate = password::generate_temporary_password(min_length);
        if check_password_policy(&candidate, min_length).is_ok() {
            return Ok(candidate);
        }
    }
    Err(AuthError::Config(format!(
        "could not generate a temporary password satisfying the policy after \
         {MAX_TEMPORARY_ATTEMPTS} attempts"
    )))
}

/// Password policy shared by the user CLI (`min_length = 0` disables the
/// length and weak-password checks).
///
/// Empty and whitespace-only passwords are always refused, including when
/// `min_length = 0`. Otherwise the configured minimum length is enforced
/// first; obviously weak passwords (common words with trivial suffixes or
/// simple leet substitutions, single-character repeats, repeated patterns,
/// pure ascending/descending runs) are rejected on top of it.
pub fn check_password_policy(password: &str, min_length: u32) -> Result<(), AuthError> {
    if password.trim().is_empty() {
        return Err(AuthError::BadRequest(
            "password must not be empty or whitespace-only".to_owned(),
        ));
    }
    if min_length == 0 {
        return Ok(());
    }
    if password.chars().count() < min_length as usize {
        return Err(AuthError::BadRequest(format!(
            "password must be at least {min_length} characters"
        )));
    }
    if let Some(reason) = password::weak_password_reason(password) {
        return Err(AuthError::BadRequest(format!(
            "password is too weak: {reason}"
        )));
    }
    Ok(())
}

/// Disable an account and drop its sessions.
///
/// The CLI path intentionally leaves API tokens in place: they stop working
/// because the user is disabled. HTTP `update_user` revokes every session and
/// API token on any role/disabled change (including enabling the account), so
/// tokens retained here never revive when the account is re-enabled via HTTP.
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
    let user_id: String = sqlx::query_scalar("SELECT id FROM users WHERE username = ?")
        .bind(username)
        .fetch_one(&mut *tx)
        .await?;
    session::delete_user_sessions(&mut tx, &user_id).await?;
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
    /// Role from `users.role`, before any token scope cap (kept for
    /// compatibility).
    pub role: Role,
    /// Role the request actually acts with after applying `token_scope`.
    pub effective_role: Role,
    /// Bearer token scope; `null` for sessions and anonymous callers.
    pub token_scope: Option<Scope>,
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
            effective_role: rbac::effective_role(principal),
            token_scope: principal.token_scope,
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
    /// CSRF token for cookie-authenticated writes (`X-CSRF-Token`); also set
    /// in the readable `sentinel_csrf` cookie.
    pub csrf_token: String,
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
    /// Lifetime in days, 1..=3650; omitted means `auth.token_ttl_days`.
    /// `0` is rejected with 400 (not treated as "never expires").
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

fn cookie(max_age_secs: i64, secret: &str, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={secret}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}"
    ))
    .expect("a hex secret is a valid cookie value")
}

fn clear_cookie(secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}"
    ))
    .expect("a static cookie header is valid")
}

fn csrf_cookie(max_age_secs: i64, csrf: &str, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{CSRF_COOKIE}={csrf}; Path=/; SameSite=Lax; Max-Age={max_age_secs}{secure}"
    ))
    .expect("a hex csrf token is a valid cookie value")
}

fn clear_csrf_cookie(secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{CSRF_COOKIE}=; Path=/; SameSite=Lax; Max-Age=0{secure}"
    ))
    .expect("a static cookie header is valid")
}

fn request_ip(client: Option<Extension<ClientIp>>) -> String {
    client
        .map(|Extension(ClientIp(ip))| ip)
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Record a failed credential check and pick the response: 429 when this
/// failure reaches the lockout threshold, otherwise the uniform 401.
async fn reject_login(
    auth: &AuthState,
    username: &str,
    ip: &str,
    key: &(String, String),
) -> ApiError {
    let lockout = StdDuration::from_secs(auth.config.login_lockout_secs.max(1));
    let outcome =
        auth.login_limiter
            .failure(key, Instant::now(), auth.config.login_max_attempts, lockout);
    match outcome {
        Some(remaining) => {
            audit::record_best_effort(
                auth.pool(),
                None,
                "auth.login",
                "user",
                Some(username),
                audit::RATE_LIMITED,
                Some(ip),
            )
            .await;
            ApiError::rate_limited(
                "too many failed login attempts; try again later",
                login_limit::retry_after_secs(remaining),
            )
        }
        None => {
            audit::record_best_effort(
                auth.pool(),
                None,
                "auth.login",
                "user",
                Some(username),
                audit::FAILURE,
                Some(ip),
            )
            .await;
            ApiError::unauthorized("invalid username or password")
        }
    }
}

/// Sign in with a username and password; sets the session and CSRF cookies.
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Signed in; the session and CSRF cookies are set and `csrf_token` is returned", body = SessionResponse),
        (status = 401, description = "Invalid username or password", body = crate::api::ErrorResponse),
        (status = 429, description = "Too many failed attempts; see Retry-After", body = crate::api::ErrorResponse)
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
    let key = (request.username.clone(), ip.clone());
    let window = StdDuration::from_secs(auth.config.login_window_secs.max(1));
    let lockout = StdDuration::from_secs(auth.config.login_lockout_secs.max(1));

    if let Err(remaining) = auth.login_limiter.begin(
        &key,
        Instant::now(),
        window,
        lockout,
        auth.config.login_max_attempts,
    ) {
        audit::record_best_effort(
            auth.pool(),
            None,
            "auth.login",
            "user",
            Some(&request.username),
            audit::RATE_LIMITED,
            Some(&ip),
        )
        .await;
        return Err(ApiError::rate_limited(
            "too many failed login attempts; try again later",
            login_limit::retry_after_secs(remaining),
        ));
    }

    let row = match sqlx::query_as::<_, (String, String, String, i64)>(
        "SELECT id, password_hash, role, disabled FROM users WHERE username = ?",
    )
    .bind(&request.username)
    .fetch_optional(auth.pool())
    .await
    {
        Ok(row) => row,
        Err(err) => {
            auth.login_limiter.release(&key);
            return Err(AuthError::from(err).into());
        }
    };

    let Some((user_id, password_hash, role, disabled)) = row else {
        // Pay the same Argon2id cost for an unknown username so the response
        // time does not reveal whether the account exists.
        password::verify_dummy_password(&request.password);
        return Err(reject_login(auth, &request.username, &ip, &key).await);
    };

    match password::verify_password(&password_hash, &request.password) {
        Ok(true) if disabled == 0 => {}
        Ok(true) | Ok(false) => {
            return Err(reject_login(auth, &request.username, &ip, &key).await);
        }
        Err(err) => {
            auth.login_limiter.release(&key);
            return Err(err.into());
        }
    }

    auth.login_limiter.clear(&key);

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
        Some(&request.username),
        audit::SUCCESS,
        Some(&ip),
    )
    .await;

    let max_age =
        i64::try_from(auth.config.session_ttl_minutes.saturating_mul(60)).unwrap_or(i64::MAX);
    let secure = auth.config.cookie_secure;
    let csrf = csrf_token_for_session(&record.secret);
    let mut headers = HeaderMap::new();
    headers.append(header::SET_COOKIE, cookie(max_age, &record.secret, secure));
    headers.append(header::SET_COOKIE, csrf_cookie(max_age, &csrf, secure));

    let body = SessionResponse {
        user: MeResponse {
            id: user_id,
            username: request.username,
            role,
            effective_role: role,
            token_scope: None,
            auth: AuthVia::Session.as_str().to_owned(),
        },
        expires_at: record.expires_at,
        csrf_token: csrf,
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
            Some(&principal.username),
            audit::SUCCESS,
            Some(&ip),
        )
        .await;
    }

    let secure = auth.config.cookie_secure;
    let mut response_headers = HeaderMap::new();
    response_headers.append(header::SET_COOKIE, clear_cookie(secure));
    response_headers.append(header::SET_COOKIE, clear_csrf_cookie(secure));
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
    let items = token::list_tokens(state.auth.pool(), &principal.user_id, Utc::now()).await?;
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
        (status = 403, description = "Only admin may manage tokens; anonymous open-mode callers are rejected", body = crate::api::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn create_token(
    State(state): State<AppState>,
    client: Option<Extension<ClientIp>>,
    Extension(principal): Extension<Principal>,
    payload: Result<Json<TokenCreateRequest>, JsonRejection>,
) -> Result<Json<TokenCreatedResponse>, ApiError> {
    require_named_user(&principal)?;
    let Json(request) = payload.map_err(body_error)?;
    let now = Utc::now();
    let name = request
        .name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| format!("token-{}", now.format("%Y%m%dT%H%M%SZ")));
    let scope = request.scope.unwrap_or_default();
    if let Some(ttl_days) = request.ttl_days
        && (ttl_days == 0 || ttl_days > MAX_AUTH_TOKEN_TTL_DAYS)
    {
        return Err(ApiError::invalid_argument(
            "ttl_days",
            format!("ttl_days must be between 1 and {MAX_AUTH_TOKEN_TTL_DAYS}"),
        ));
    }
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

/// Reject an open-mode anonymous caller before a write that needs `users.id`.
fn require_named_user(principal: &Principal) -> Result<(), ApiError> {
    if principal.via == AuthVia::Anonymous || principal.user_id.is_empty() {
        return Err(ApiError::anonymous(
            "anonymous open-mode callers cannot manage API tokens; sign in or use a credential",
        ));
    }
    Ok(())
}

/// Delete an API token: admins may delete anyone's token, other roles only
/// their own.
#[utoipa::path(
    delete,
    path = "/api/v1/auth/tokens/{id}",
    tag = "auth",
    params(("id" = String, Path, description = "Token id")),
    responses(
        (status = 204, description = "Token deleted"),
        (status = 401, description = "Authentication required", body = crate::api::ErrorResponse),
        (status = 403, description = "Anonymous open-mode callers are rejected; other roles may delete only their own tokens", body = crate::api::ErrorResponse),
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
    require_named_user(&principal)?;
    let removed = if rbac::effective_role(&principal) == Role::Admin {
        token::delete_token_any(state.auth.pool(), &id).await?
    } else {
        token::delete_token(state.auth.pool(), &principal.user_id, &id).await?
    };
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

/// Delete expired sessions and API tokens. Called by `serve` at startup.
pub async fn cleanup_expired(
    pool: &SqlitePool,
    now: DateTime<Utc>,
) -> Result<(u64, u64), AuthError> {
    let sessions = session::delete_expired_sessions(pool, now).await?;
    let tokens = token::delete_expired_tokens(pool, now).await?;
    Ok((sessions, tokens))
}

/// Re-check that a previously authenticated [`Principal`] is still valid.
///
/// Long-lived connections (SSE) call this periodically so a deleted session,
/// revoked token, disabled account, expired credential or role change takes
/// effect without waiting for the client to reconnect. `Ok(None)` means the
/// caller must stop treating the connection as authenticated; an `Anonymous`
/// principal is valid only while `auth.require_auth` is false.
pub async fn revalidate_principal(
    auth: &AuthState,
    principal: &Principal,
) -> Result<Option<Principal>, AuthError> {
    let now_text = timestamp(Utc::now());
    match principal.via {
        AuthVia::Anonymous => Ok((!auth.config.require_auth).then(Principal::anonymous)),
        AuthVia::Session => {
            let Some(session_id) = principal.session_id.as_deref() else {
                return Ok(None);
            };
            let row = sqlx::query_as::<_, (String, String, String, String, i64)>(
                "SELECT s.expires_at, u.id, u.username, u.role, u.disabled \
                 FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?",
            )
            .bind(session_id)
            .fetch_optional(auth.pool())
            .await?;
            let Some((expires_at, user_id, username, role, disabled)) = row else {
                return Ok(None);
            };
            if expires_at.as_str() <= now_text.as_str() || disabled != 0 {
                return Ok(None);
            }
            let Some(role) = Role::from_db(&role) else {
                return Ok(None);
            };
            Ok(Some(Principal {
                user_id,
                username,
                role,
                via: AuthVia::Session,
                token_scope: None,
                session_id: Some(session_id.to_owned()),
                token_id: None,
            }))
        }
        AuthVia::Token => {
            let Some(token_id) = principal.token_id.as_deref() else {
                return Ok(None);
            };
            let row = sqlx::query_as::<_, (String, Option<String>, String, String, String, i64)>(
                "SELECT t.scope, t.expires_at, u.id, u.username, u.role, u.disabled \
                 FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.id = ?",
            )
            .bind(token_id)
            .fetch_optional(auth.pool())
            .await?;
            let Some((scope, expires_at, user_id, username, role, disabled)) = row else {
                return Ok(None);
            };
            if expires_at
                .as_deref()
                .is_some_and(|expires| expires <= now_text.as_str())
                || disabled != 0
            {
                return Ok(None);
            }
            let Some(role) = Role::from_db(&role) else {
                return Ok(None);
            };
            let Some(scope) = Scope::from_db(&scope) else {
                return Ok(None);
            };
            Ok(Some(Principal {
                user_id,
                username,
                role,
                via: AuthVia::Token,
                token_scope: Some(scope),
                session_id: None,
                token_id: Some(token_id.to_owned()),
            }))
        }
    }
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
        assert_eq!(me.effective_role, Role::Analyst);
        assert_eq!(me.token_scope, Some(Scope::Write));

        let read_admin = Principal {
            role: Role::Admin,
            token_scope: Some(Scope::Read),
            ..principal
        };
        let me = MeResponse::from(&read_admin);
        assert_eq!(me.role, Role::Admin, "role keeps the account role");
        assert_eq!(me.effective_role, Role::Viewer);
    }

    #[test]
    fn the_session_cookie_is_http_only_and_same_site_lax() {
        let value = cookie(600, "abc", false);
        let text = value.to_str().unwrap();
        assert!(text.contains("HttpOnly"));
        assert!(text.contains("SameSite=Lax"));
        assert!(text.contains("Path=/"));
        assert!(text.contains("Max-Age=600"));
        assert!(!text.contains("Secure"));
        assert!(
            cookie(600, "abc", true)
                .to_str()
                .unwrap()
                .contains("Secure")
        );
    }

    #[test]
    fn password_policy_enforces_the_configured_minimum() {
        assert!(check_password_policy("short", 8).is_err());
        assert!(check_password_policy("long-enough", 8).is_ok());
        assert!(check_password_policy("x", 0).is_ok());
        assert!(check_password_policy("", 0).is_err());
    }

    #[test]
    fn whitespace_only_passwords_are_always_rejected() {
        for (password, min_length) in [
            ("", 0),
            (" ", 0),
            ("        ", 0),
            ("\t\n", 0),
            ("        ", 8),
            ("\t\n\r ", 8),
        ] {
            let error = check_password_policy(password, min_length)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("empty") || error.contains("whitespace"),
                "{password:?} min={min_length}: {error}"
            );
        }
        // `min_length = 0` still disables the length and weak-password checks
        // for non-blank passwords.
        assert!(check_password_policy("password", 0).is_ok());
        assert!(check_password_policy("x", 0).is_ok());
    }

    #[test]
    fn password_policy_rejects_obvious_weak_passwords() {
        for weak in [
            "password",
            "password1!",
            "P@ssw0rd",
            "p@ssw0rd!",
            "12345678",
            "qwertyuiop",
            "sentinel",
            "aaaaaaaa",
            "abababab",
            "abcdefgh",
        ] {
            let error = check_password_policy(weak, 8).unwrap_err().to_string();
            assert!(error.contains("weak"), "{weak:?}: {error}");
        }
        assert!(check_password_policy("correct horse battery staple", 8).is_ok());
        assert!(check_password_policy("Tz9#vK2mQp7!long", 8).is_ok());
    }

    #[test]
    fn the_csrf_cookie_is_readable_and_bound_to_the_session_secret() {
        let value = csrf_cookie(600, "token", true);
        let text = value.to_str().unwrap();
        assert!(text.starts_with("sentinel_csrf=token;"));
        assert!(!text.contains("HttpOnly"));
        assert!(text.contains("Secure"));
        assert_ne!(
            csrf_token_for_session("secret-a"),
            csrf_token_for_session("secret-b")
        );
        assert_eq!(
            csrf_token_for_session("secret-a"),
            csrf_token_for_session("secret-a")
        );
    }
}
