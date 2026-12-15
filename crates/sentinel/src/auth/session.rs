//! Browser sessions.
//!
//! A login mints a random secret, stores only its SHA-256 in `sessions`, and
//! hands the secret to the browser in an HttpOnly cookie. Authenticated
//! requests refresh `updated_at` (the "last used" timestamp) at most once per
//! minute; rows older than `auth.session_ttl_minutes` are rejected and removed
//! lazily, and `serve` sweeps expired rows at startup.

use chrono::{DateTime, Utc};
use sqlx::SqlitePool;

use crate::auth::token::hash_secret;
use crate::auth::{AuthError, AuthVia, Principal, Role, generate_secret, timestamp};
use crate::config::MAX_AUTH_SESSION_TTL_MINUTES;

/// Minimum interval between `updated_at` writes on an active session.
const TOUCH_INTERVAL_SECS: i64 = 60;

/// A newly created session.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    /// Row id.
    pub id: String,
    /// Plaintext secret handed to the client.
    pub secret: String,
    /// Expiry as an RFC 3339 string (what the response reports).
    pub expires_at: String,
}

/// Create a session for `user_id` that lives `ttl_minutes`.
pub async fn create_session(
    pool: &SqlitePool,
    user_id: &str,
    ttl_minutes: u64,
    now: DateTime<Utc>,
) -> Result<SessionRecord, AuthError> {
    if ttl_minutes == 0 || ttl_minutes > MAX_AUTH_SESSION_TTL_MINUTES {
        return Err(AuthError::BadRequest(format!(
            "session ttl must be between 1 and {MAX_AUTH_SESSION_TTL_MINUTES} minutes"
        )));
    }
    let ttl_minutes = i64::try_from(ttl_minutes)
        .map_err(|_| AuthError::BadRequest("session ttl is out of range".to_owned()))?;
    let expiry = chrono::Duration::try_minutes(ttl_minutes)
        .and_then(|duration| now.checked_add_signed(duration))
        .ok_or_else(|| AuthError::BadRequest("session ttl is out of range".to_owned()))?;
    let id = uuid::Uuid::new_v4().to_string();
    let secret = generate_secret();
    let created_at = timestamp(now);
    let expires_at = timestamp(expiry);

    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(user_id)
    .bind(hash_secret(&secret))
    .bind(&expires_at)
    .bind(&created_at)
    .bind(&created_at)
    .execute(pool)
    .await?;

    Ok(SessionRecord {
        id,
        secret,
        expires_at,
    })
}

/// Resolve a session cookie secret to its owner, refreshing the last-used time.
pub async fn load_session(
    pool: &SqlitePool,
    secret: &str,
    now: DateTime<Utc>,
) -> Result<Option<Principal>, AuthError> {
    let hash = hash_secret(secret);
    let row = sqlx::query_as::<_, (String, String, String, String, String, i64, String)>(
        "SELECT s.id, s.expires_at, u.id, u.username, u.role, u.disabled, s.updated_at \
         FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.token_hash = ?",
    )
    .bind(&hash)
    .fetch_optional(pool)
    .await?;

    let Some((session_id, expires_at, user_id, username, role, disabled, updated_at)) = row else {
        return Ok(None);
    };
    let now_text = timestamp(now);
    if expires_at.as_str() <= now_text.as_str() {
        // Expired rows are dead weight; remove this one now rather than wait
        // for a sweep that does not exist yet.
        sqlx::query("DELETE FROM sessions WHERE id = ?")
            .bind(&session_id)
            .execute(pool)
            .await?;
        return Ok(None);
    }
    if disabled != 0 {
        return Ok(None);
    }
    let Some(role) = Role::from_db(&role) else {
        return Ok(None);
    };

    let touch_cutoff = timestamp(now - chrono::Duration::seconds(TOUCH_INTERVAL_SECS));
    if updated_at.as_str() <= touch_cutoff.as_str() {
        sqlx::query("UPDATE sessions SET updated_at = ? WHERE id = ?")
            .bind(&now_text)
            .bind(&session_id)
            .execute(pool)
            .await?;
    }

    Ok(Some(Principal {
        user_id,
        username,
        role,
        via: AuthVia::Session,
        token_scope: None,
        session_id: Some(session_id),
        token_id: None,
    }))
}

/// Delete a session by its cookie secret. Returns whether a row was removed.
pub async fn delete_session(pool: &SqlitePool, secret: &str) -> Result<bool, AuthError> {
    let result = sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
        .bind(hash_secret(secret))
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Remove every session of a user inside an existing transaction (used when
/// disabling an account or changing its password).
pub async fn delete_user_sessions(
    conn: &mut sqlx::SqliteConnection,
    user_id: &str,
) -> Result<u64, AuthError> {
    let result = sqlx::query("DELETE FROM sessions WHERE user_id = ?")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(result.rows_affected())
}

/// Delete sessions that expired at or before `now`. Returns the number removed.
pub async fn delete_expired_sessions(
    pool: &SqlitePool,
    now: DateTime<Utc>,
) -> Result<u64, AuthError> {
    let now_text = timestamp(now);
    let result = sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
        .bind(&now_text)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}
