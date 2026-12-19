//! Append-only audit trail (`audit_log`).
//!
//! Every security-relevant action goes through [`record`]: logins (success and
//! failure), logouts, API-token creation and deletion, and user administration.
//! The helper is deliberately small so later write endpoints can call it
//! without a new abstraction.
//!
//! Rows optionally carry a `details` JSON string. The application enforces two
//! rules centrally in [`sanitize_details`]: sensitive keys/values are redacted
//! and oversized payloads are replaced with a small marker, so callers cannot
//! accidentally persist passwords, tokens, hashes or unbounded blobs.

use serde_json::Value;
use sqlx::SqlitePool;

/// Outcome written to `audit_log.result`.
pub const SUCCESS: &str = "success";
/// Outcome written to `audit_log.result`.
pub const FAILURE: &str = "failure";
/// Outcome written to `audit_log.result` when login throttling rejected an
/// attempt before the password was checked.
pub const RATE_LIMITED: &str = "rate_limited";

/// Maximum size of the serialised `audit_log.details` JSON string in bytes.
pub const MAX_DETAILS_BYTES: usize = 2048;

/// Append one audit row without details.
///
/// For `auth.login`, a failed or rate-limited attempt has `actor_id = None` and
/// `object_id = username` (the caller is not proven to own the account); a
/// successful login has `actor_id = Some(users.id)` and `object_id = username`.
/// Local CLI rows also have `actor_id = None`, because there is no HTTP
/// identity. `source_ip` is the resolved peer address or `cli`.
pub async fn record(
    pool: &SqlitePool,
    actor_id: Option<&str>,
    action: &str,
    object_type: &str,
    object_id: Option<&str>,
    result: &str,
    source_ip: Option<&str>,
) -> Result<(), sqlx::Error> {
    record_with_details(
        pool,
        actor_id,
        action,
        object_type,
        object_id,
        result,
        source_ip,
        None,
    )
    .await
}

/// Append one audit row with optional structured details.
///
/// `details` is sanitised and serialised to JSON; sensitive keys/values are
/// redacted and anything larger than [`MAX_DETAILS_BYTES`] becomes
/// `{"truncated":true}`. `None` stores SQL NULL.
#[allow(clippy::too_many_arguments)]
pub async fn record_with_details(
    pool: &SqlitePool,
    actor_id: Option<&str>,
    action: &str,
    object_type: &str,
    object_id: Option<&str>,
    result: &str,
    source_ip: Option<&str>,
    details: Option<&Value>,
) -> Result<(), sqlx::Error> {
    let details = details.and_then(encode_details);
    sqlx::query(
        "INSERT INTO audit_log \
         (id, actor_id, action, object_type, object_id, result, source_ip, details) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(actor_id)
    .bind(action)
    .bind(object_type)
    .bind(object_id)
    .bind(result)
    .bind(source_ip)
    .bind(details)
    .execute(pool)
    .await?;
    Ok(())
}

/// [`record`] whose failure is only logged: used on the authentication path,
/// where a broken audit table must not lock every operator out.
pub async fn record_best_effort(
    pool: &SqlitePool,
    actor_id: Option<&str>,
    action: &str,
    object_type: &str,
    object_id: Option<&str>,
    result: &str,
    source_ip: Option<&str>,
) {
    record_best_effort_with_details(
        pool,
        actor_id,
        action,
        object_type,
        object_id,
        result,
        source_ip,
        None,
    )
    .await;
}

/// [`record_with_details`] whose failure is only logged.
#[allow(clippy::too_many_arguments)]
pub async fn record_best_effort_with_details(
    pool: &SqlitePool,
    actor_id: Option<&str>,
    action: &str,
    object_type: &str,
    object_id: Option<&str>,
    result: &str,
    source_ip: Option<&str>,
    details: Option<&Value>,
) {
    if let Err(err) = record_with_details(
        pool,
        actor_id,
        action,
        object_type,
        object_id,
        result,
        source_ip,
        details,
    )
    .await
    {
        tracing::error!(target: "sentinel::auth", "failed to write audit log for {action}: {err}");
    }
}

/// Serialise details for storage after redaction and size bounding.
pub fn encode_details(details: &Value) -> Option<String> {
    let mut sanitized = details.clone();
    sanitize_details(&mut sanitized, 0);
    let mut encoded = serde_json::to_string(&sanitized).ok()?;
    if encoded.len() > MAX_DETAILS_BYTES {
        encoded = serde_json::json!({ "truncated": true }).to_string();
    }
    Some(encoded)
}

fn sanitize_details(value: &mut Value, depth: usize) {
    if depth > 8 {
        *value = Value::String("[TRUNCATED]".to_owned());
        return;
    }
    match value {
        Value::Object(map) => {
            map.retain(|key, _| !is_sensitive_key(key));
            for entry in map.values_mut() {
                sanitize_details(entry, depth + 1);
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize_details(item, depth + 1);
            }
        }
        Value::String(text) if looks_like_secret(text) => {
            *text = "[REDACTED]".to_owned();
        }
        _ => {}
    }
}

fn normalize_key(key: &str) -> String {
    let chars: Vec<char> = key.trim().chars().collect();
    let mut out = String::new();
    for (index, ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            if index > 0
                && (chars[index - 1].is_ascii_lowercase() || chars[index - 1].is_ascii_digit())
                && !out.ends_with('_')
            {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}

fn is_sensitive_key(key: &str) -> bool {
    let normalized = normalize_key(key);
    let compact: String = normalized.chars().filter(|ch| *ch != '_').collect();
    if matches!(
        normalized.as_str(),
        "password"
            | "passwd"
            | "passphrase"
            | "password_hash"
            | "token"
            | "token_hash"
            | "secret"
            | "hash"
            | "key"
            | "api_key"
            | "apikey"
            | "auth_key"
            | "authorization"
            | "cookie"
            | "credential"
            | "credentials"
    ) || matches!(
        compact.as_str(),
        "password"
            | "passwd"
            | "passphrase"
            | "passwordhash"
            | "token"
            | "tokenhash"
            | "secret"
            | "hash"
            | "key"
            | "apikey"
            | "authkey"
            | "authorization"
            | "cookie"
            | "credential"
            | "credentials"
    ) {
        return true;
    }
    let suffixes = [
        "_password",
        "_passwd",
        "_password_hash",
        "_token",
        "_token_hash",
        "_secret",
        "_hash",
        "_key",
        "_api_key",
        "_auth_key",
    ];
    suffixes.iter().any(|suffix| normalized.ends_with(suffix))
}

fn looks_like_secret(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.starts_with("$argon2")
        || trimmed.starts_with("$2a$")
        || trimmed.starts_with("$2b$")
        || trimmed.starts_with("$2x$")
        || trimmed.starts_with("$2y$")
        || trimmed.starts_with("$2$")
        || trimmed.starts_with("snl_")
        || trimmed.to_ascii_lowercase().starts_with("bearer ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SqliteStore;

    #[tokio::test]
    async fn a_row_keeps_actor_action_result_and_ip() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();

        record(
            store.pool(),
            None,
            "auth.login",
            "user",
            Some("alice"),
            FAILURE,
            Some("192.0.2.10"),
        )
        .await
        .unwrap();

        let row =
            sqlx::query_as::<
                _,
                (
                    Option<String>,
                    String,
                    String,
                    Option<String>,
                    Option<String>,
                ),
            >("SELECT actor_id, action, object_type, object_id, result FROM audit_log")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(row.0, None);
        assert_eq!(row.1, "auth.login");
        assert_eq!(row.2, "user");
        assert_eq!(row.3.as_deref(), Some("alice"));
        assert_eq!(row.4.as_deref(), Some(FAILURE));

        let ip: Option<String> = sqlx::query_scalar("SELECT source_ip FROM audit_log")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(ip.as_deref(), Some("192.0.2.10"));

        let details: Option<String> = sqlx::query_scalar("SELECT details FROM audit_log")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(details, None);
    }

    #[tokio::test]
    async fn details_are_redacted_bounded_and_round_trip_as_json() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();

        record_with_details(
            store.pool(),
            None,
            "user.update",
            "user",
            Some("user-1"),
            SUCCESS,
            Some("127.0.0.1"),
            Some(&serde_json::json!({
                "username": "alice",
                "password": "super-secret",
                "nested": { "token_hash": "deadbeef", "note": "ok" },
                "value": "snl_plaintext",
                "after": { "role": "analyst", "disabled": false }
            })),
        )
        .await
        .unwrap();

        let row: (String, String) = sqlx::query_as("SELECT action, details FROM audit_log")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(row.0, "user.update");
        assert!(!row.1.contains("super-secret"));
        assert!(!row.1.contains("deadbeef"));
        assert!(!row.1.contains("snl_plaintext"));
        let parsed: Value = serde_json::from_str(&row.1).unwrap();
        assert_eq!(parsed["username"], "alice");
        assert!(parsed.get("password").is_none());
        assert!(parsed["nested"].get("token_hash").is_none());
        assert_eq!(parsed["nested"]["note"], "ok");
        assert_eq!(parsed["value"], "[REDACTED]");
        assert_eq!(parsed["after"]["role"], "analyst");

        let huge = serde_json::json!({ "blob": "x".repeat(MAX_DETAILS_BYTES * 2) });
        let encoded = encode_details(&huge).unwrap();
        assert_eq!(encoded, "{\"truncated\":true}");
        assert!(encoded.len() <= MAX_DETAILS_BYTES);
    }

    #[test]
    fn sensitive_keys_and_values_cover_camel_case_hash_prefixes_and_arrays() {
        let details = serde_json::json!({
            "passwordHash": "x",
            "apiKey": "x",
            "authKey": "x",
            "accessToken": "x",
            "clientSecret": "x",
            "session_key": "x",
            "nested": [
                { "password": "x", "keep": "ok" },
                "Bearer abcdef",
                "$argon2id$v=19$m=8,t=1,p=1$c2FsdA$aGFzaA",
                "$2b$10$abcdefghijklmnopqrstuv",
                "$2x$10$abcdefghijklmnopqrstuv",
                "$2$10$abcdefghijklmnopqrstuv",
                "snl_secret",
                "plain"
            ]
        });
        let encoded = encode_details(&details).unwrap();
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        for key in [
            "passwordHash",
            "apiKey",
            "authKey",
            "accessToken",
            "clientSecret",
            "session_key",
        ] {
            assert!(parsed.get(key).is_none(), "{key} must be stripped");
        }
        let nested = parsed["nested"].as_array().unwrap();
        assert_eq!(nested[0], serde_json::json!({ "keep": "ok" }));
        assert_eq!(nested[1], "[REDACTED]");
        assert_eq!(nested[2], "[REDACTED]");
        assert_eq!(nested[3], "[REDACTED]");
        assert_eq!(nested[4], "[REDACTED]");
        assert_eq!(nested[5], "[REDACTED]");
        assert_eq!(nested[6], "[REDACTED]");
        assert_eq!(nested[7], "plain");
        assert!(!encoded.contains("passwordHash"));
        assert!(!encoded.contains("abcdefgh"));
    }
}
