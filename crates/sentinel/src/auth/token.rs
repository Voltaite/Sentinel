//! API tokens and the SHA-256 hashing shared with sessions.
//!
//! The plaintext secret is returned exactly once, when the token is created.
//! The database only ever holds `sha256(secret)` as lowercase hex, so a leaked
//! SQLite file does not yield usable credentials. Tokens carry a scope
//! (`read` or `write`) and an optional expiry.

use argon2::password_hash::rand_core::{OsRng, RngCore};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use utoipa::ToSchema;

use crate::auth::{AuthError, AuthVia, Principal, Role, timestamp};
use crate::config::MAX_AUTH_TOKEN_TTL_DAYS;

/// Minimum interval between `last_used_at` writes for an actively used token.
const TOUCH_INTERVAL_SECS: i64 = 60;

/// Prefix of an API token. It makes a leaked token recognisable in logs and
/// scanners.
pub const TOKEN_PREFIX: &str = "snl_";

/// What a token may do, independent of its owner's role.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Read-only: `viewer` permissions at most.
    #[default]
    Read,
    /// Writes allowed, still bounded by the owner's role.
    Write,
}

impl Scope {
    /// Stable database and JSON spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Write => "write",
        }
    }

    /// Parse a database/JSON value.
    #[must_use]
    pub fn from_db(raw: &str) -> Option<Self> {
        match raw {
            "read" => Some(Scope::Read),
            "write" => Some(Scope::Write),
            _ => None,
        }
    }
}

impl std::str::FromStr for Scope {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::from_db(raw).ok_or_else(|| format!("scope must be read or write, got {raw:?}"))
    }
}

/// A token row as shown by `GET /api/v1/auth/tokens`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TokenSummary {
    /// Token id (UUID), the handle used by `DELETE`.
    pub id: String,
    /// Operator supplied label.
    pub name: String,
    /// Effective scope.
    pub scope: Scope,
    /// RFC 3339 expiry; `null` means the token does not expire.
    pub expires_at: Option<String>,
    /// Last time the token authenticated a request.
    pub last_used_at: Option<String>,
    /// Creation time.
    pub created_at: String,
}

/// A freshly created token plus the one and only plaintext copy of its secret.
#[derive(Debug, Clone)]
pub struct CreatedToken {
    /// What the CLI/API reports.
    pub summary: TokenSummary,
    /// Plaintext; never persisted.
    pub secret: String,
}

/// Generate a 256-bit secret with the API token prefix.
#[must_use]
pub fn generate_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{TOKEN_PREFIX}{}", hex::encode(bytes))
}

/// SHA-256 of a session or API secret, lowercase hex.
#[must_use]
pub fn hash_secret(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Create a token row. `ttl_days` must be between 1 and
/// [`MAX_AUTH_TOKEN_TTL_DAYS`]; `0` (never expires) and overflowing values are
/// rejected rather than silently becoming a zero-length lifetime.
pub async fn create_api_token(
    pool: &SqlitePool,
    user_id: &str,
    name: &str,
    scope: Scope,
    ttl_days: u64,
    now: DateTime<Utc>,
) -> Result<CreatedToken, AuthError> {
    if ttl_days == 0 || ttl_days > MAX_AUTH_TOKEN_TTL_DAYS {
        return Err(AuthError::BadRequest(format!(
            "token ttl must be between 1 and {MAX_AUTH_TOKEN_TTL_DAYS} days"
        )));
    }
    let ttl_days = i64::try_from(ttl_days)
        .map_err(|_| AuthError::BadRequest("token ttl is out of range".to_owned()))?;
    let expiry = chrono::Duration::try_days(ttl_days)
        .and_then(|duration| now.checked_add_signed(duration))
        .ok_or_else(|| AuthError::BadRequest("token ttl is out of range".to_owned()))?;
    let id = uuid::Uuid::new_v4().to_string();
    let secret = generate_secret();
    let hash = hash_secret(&secret);
    let created_at = timestamp(now);
    let expires_at = Some(timestamp(expiry));

    sqlx::query(
        "INSERT INTO api_tokens \
         (id, user_id, name, token_hash, scope, expires_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(user_id)
    .bind(name)
    .bind(&hash)
    .bind(scope.as_str())
    .bind(expires_at.as_deref())
    .bind(&created_at)
    .bind(&created_at)
    .execute(pool)
    .await?;

    Ok(CreatedToken {
        summary: TokenSummary {
            id,
            name: name.to_owned(),
            scope,
            expires_at,
            last_used_at: None,
            created_at,
        },
        secret,
    })
}

/// Resolve a bearer secret to its owner, touching `last_used_at`.
///
/// Returns `None` for an unknown, expired or disabled credential. The caller
/// cannot tell those apart, which keeps the API response uniform.
pub async fn load_token(
    pool: &SqlitePool,
    secret: &str,
    now: DateTime<Utc>,
) -> Result<Option<Principal>, AuthError> {
    let hash = hash_secret(secret);
    let row = sqlx::query_as::<
        _,
        (
            String,
            String,
            Option<String>,
            String,
            String,
            String,
            i64,
            Option<String>,
        ),
    >(
        "SELECT t.id, t.scope, t.expires_at, u.id, u.username, u.role, u.disabled, t.last_used_at \
         FROM api_tokens t JOIN users u ON u.id = t.user_id \
         WHERE t.token_hash = ?",
    )
    .bind(&hash)
    .fetch_optional(pool)
    .await?;

    let Some((token_id, scope, expires_at, user_id, username, role, disabled, last_used_at)) = row
    else {
        return Ok(None);
    };
    let now_text = timestamp(now);
    if let Some(expires_at) = &expires_at
        && expires_at.as_str() <= now_text.as_str()
    {
        return Ok(None);
    }
    if disabled != 0 {
        return Ok(None);
    }
    let Some(role) = Role::from_db(&role) else {
        return Ok(None);
    };
    let Some(scope) = Scope::from_db(&scope) else {
        return Ok(None);
    };

    let touch_cutoff = timestamp(now - chrono::Duration::seconds(TOUCH_INTERVAL_SECS));
    if last_used_at
        .as_deref()
        .is_none_or(|last| last <= touch_cutoff.as_str())
    {
        sqlx::query("UPDATE api_tokens SET last_used_at = ?, updated_at = ? WHERE id = ?")
            .bind(&now_text)
            .bind(&now_text)
            .bind(&token_id)
            .execute(pool)
            .await?;
    }

    Ok(Some(Principal {
        user_id,
        username,
        role,
        via: AuthVia::Token,
        token_scope: Some(scope),
        session_id: None,
        token_id: Some(token_id),
    }))
}

/// List one user's unexpired tokens, newest first.
pub async fn list_tokens(
    pool: &SqlitePool,
    user_id: &str,
    now: DateTime<Utc>,
) -> Result<Vec<TokenSummary>, AuthError> {
    let now_text = timestamp(now);
    let rows = sqlx::query_as::<
        _,
        (
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            String,
        ),
    >(
        "SELECT id, name, scope, expires_at, last_used_at, created_at \
         FROM api_tokens WHERE user_id = ? \
           AND (expires_at IS NULL OR expires_at > ?) \
         ORDER BY created_at DESC, id DESC",
    )
    .bind(user_id)
    .bind(&now_text)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(id, name, scope, expires_at, last_used_at, created_at)| TokenSummary {
                id,
                name,
                scope: Scope::from_db(&scope).unwrap_or_default(),
                expires_at,
                last_used_at,
                created_at,
            },
        )
        .collect())
}

/// Delete one of `user_id`'s tokens. Returns whether a row was removed.
pub async fn delete_token(
    pool: &SqlitePool,
    user_id: &str,
    token_id: &str,
) -> Result<bool, AuthError> {
    let result = sqlx::query("DELETE FROM api_tokens WHERE id = ? AND user_id = ?")
        .bind(token_id)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Delete any user's token (admin path). Returns whether a row was removed.
pub async fn delete_token_any(pool: &SqlitePool, token_id: &str) -> Result<bool, AuthError> {
    let result = sqlx::query("DELETE FROM api_tokens WHERE id = ?")
        .bind(token_id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Delete every token owned by `user_id` inside an existing transaction.
pub async fn delete_user_tokens(
    conn: &mut sqlx::SqliteConnection,
    user_id: &str,
) -> Result<u64, AuthError> {
    let result = sqlx::query("DELETE FROM api_tokens WHERE user_id = ?")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(result.rows_affected())
}

/// Delete tokens that expired at or before `now`. Returns the number removed.
pub async fn delete_expired_tokens(
    pool: &SqlitePool,
    now: DateTime<Utc>,
) -> Result<u64, AuthError> {
    let now_text = timestamp(now);
    let result =
        sqlx::query("DELETE FROM api_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?")
            .bind(&now_text)
            .execute(pool)
            .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_has_the_prefix_and_hashing_is_deterministic() {
        let secret = generate_secret();
        assert!(secret.starts_with(TOKEN_PREFIX));
        assert_eq!(secret.len(), TOKEN_PREFIX.len() + 64);
        assert_eq!(hash_secret(&secret), hash_secret(&secret));
        assert_ne!(hash_secret(&secret), secret);
    }

    #[test]
    fn scope_parses_both_spellings() {
        assert_eq!(Scope::from_db("read"), Some(Scope::Read));
        assert_eq!(Scope::from_db("write"), Some(Scope::Write));
        assert_eq!(Scope::from_db("admin"), None);
    }
}
