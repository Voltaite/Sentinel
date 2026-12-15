//! Append-only audit trail (`audit_log`).
//!
//! Every security-relevant action goes through [`record`]: logins (success and
//! failure), logouts, API-token creation and deletion, and user administration.
//! The helper is deliberately small so later write endpoints can call it
//! without a new abstraction.

use sqlx::SqlitePool;

/// Outcome written to `audit_log.result`.
pub const SUCCESS: &str = "success";
/// Outcome written to `audit_log.result`.
pub const FAILURE: &str = "failure";
/// Outcome written to `audit_log.result` when login throttling rejected an
/// attempt before the password was checked.
pub const RATE_LIMITED: &str = "rate_limited";

/// Append one audit row.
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
    sqlx::query(
        "INSERT INTO audit_log \
         (id, actor_id, action, object_type, object_id, result, source_ip) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(actor_id)
    .bind(action)
    .bind(object_type)
    .bind(object_id)
    .bind(result)
    .bind(source_ip)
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
    if let Err(err) = record(
        pool,
        actor_id,
        action,
        object_type,
        object_id,
        result,
        source_ip,
    )
    .await
    {
        tracing::error!(target: "sentinel::auth", "failed to write audit log for {action}: {err}");
    }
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
    }
}
