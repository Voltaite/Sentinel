//! SQLite state for behavior detection: cooldowns and new-asset baselines.

use std::collections::HashSet;

use anyhow::{Context, Result};
use sqlx::SqlitePool;

/// Cooldown history older than this is removed during cleanup (30 days).
pub const COOLDOWN_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
/// Seen-key state older than this is removed during cleanup (180 days).
pub const SEEN_RETENTION_SECS: i64 = 180 * 24 * 60 * 60;

fn bounded_key(key: &str) -> String {
    super::models::truncate_chars(key, super::models::MAX_STATE_KEY_CHARS)
}

/// Whether `(sensor_id, model, dedup_key)` alerted within `cooldown_secs`.
pub async fn in_cooldown(
    pool: &SqlitePool,
    sensor_id: &str,
    model: &str,
    dedup_key: &str,
    now_secs: i64,
    cooldown_secs: u64,
) -> Result<bool> {
    let dedup_key = bounded_key(dedup_key);
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT last_alert_at FROM behavior_cooldowns \
         WHERE sensor_id = ? AND model = ? AND dedup_key = ?",
    )
    .bind(sensor_id)
    .bind(model)
    .bind(&dedup_key)
    .fetch_optional(pool)
    .await
    .context("failed to read behavior cooldown")?;
    let Some(last) = last else {
        return Ok(false);
    };
    let Ok(cooldown) = i64::try_from(cooldown_secs) else {
        return Ok(true);
    };
    Ok(now_secs.saturating_sub(last) < cooldown)
}

/// Record a successfully delivered behavior alert.
pub async fn record_alert(
    pool: &SqlitePool,
    sensor_id: &str,
    model: &str,
    dedup_key: &str,
    now_secs: i64,
    score: f64,
) -> Result<()> {
    let dedup_key = bounded_key(dedup_key);
    sqlx::query(
        "INSERT INTO behavior_cooldowns \
         (sensor_id, model, dedup_key, first_alert_at, last_alert_at, alert_count, last_score, updated_at) \
         VALUES (?, ?, ?, ?, ?, 1, ?, ?) \
         ON CONFLICT(sensor_id, model, dedup_key) DO UPDATE SET \
         last_alert_at = excluded.last_alert_at, \
         alert_count = behavior_cooldowns.alert_count + 1, \
         last_score = excluded.last_score, \
         updated_at = excluded.updated_at",
    )
    .bind(sensor_id)
    .bind(model)
    .bind(&dedup_key)
    .bind(now_secs)
    .bind(now_secs)
    .bind(score)
    .bind(now_secs)
    .execute(pool)
    .await
    .context("failed to record behavior cooldown")?;
    Ok(())
}

/// Whether any seen key exists for `(sensor_id, kind)`.
///
/// A missing row means the first round for this sensor/kind: callers seed the
/// baseline and must not emit new-host/new-service alerts.
pub async fn has_seen_kind(pool: &SqlitePool, sensor_id: &str, kind: &str) -> Result<bool> {
    let row: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM behavior_seen WHERE sensor_id = ? AND kind = ? LIMIT 1")
            .bind(sensor_id)
            .bind(kind)
            .fetch_optional(pool)
            .await
            .context("failed to inspect behavior seen baseline")?;
    Ok(row.is_some())
}

/// Load all seen keys for `(sensor_id, kind)`.
pub async fn load_seen_keys(
    pool: &SqlitePool,
    sensor_id: &str,
    kind: &str,
) -> Result<HashSet<String>> {
    let keys: Vec<String> =
        sqlx::query_scalar("SELECT seen_key FROM behavior_seen WHERE sensor_id = ? AND kind = ?")
            .bind(sensor_id)
            .bind(kind)
            .fetch_all(pool)
            .await
            .context("failed to load behavior seen keys")?;
    Ok(keys.into_iter().collect())
}

/// Insert or update one seen key. On conflict `first_seen_at` is preserved.
pub async fn upsert_seen(
    pool: &SqlitePool,
    sensor_id: &str,
    kind: &str,
    seen_key: &str,
    first_seen_at: i64,
    last_seen_at: i64,
    observed_count: i64,
) -> Result<()> {
    let seen_key = bounded_key(seen_key);
    sqlx::query(
        "INSERT INTO behavior_seen \
         (sensor_id, kind, seen_key, first_seen_at, last_seen_at, observed_count) \
         VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT(sensor_id, kind, seen_key) DO UPDATE SET \
         last_seen_at = excluded.last_seen_at, \
         observed_count = excluded.observed_count",
    )
    .bind(sensor_id)
    .bind(kind)
    .bind(&seen_key)
    .bind(first_seen_at)
    .bind(last_seen_at)
    .bind(observed_count)
    .execute(pool)
    .await
    .context("failed to update behavior seen state")?;
    Ok(())
}

/// Atomically seed the first-round baseline for `(sensor_id, kind)`.
pub async fn seed_seen_baseline(
    pool: &SqlitePool,
    sensor_id: &str,
    kind: &str,
    entries: &[(String, i64, i64)],
) -> Result<()> {
    let mut transaction = pool
        .begin()
        .await
        .context("failed to begin behavior baseline transaction")?;
    for (seen_key, first_seen_at, observed_count) in entries {
        let bounded_key = bounded_key(seen_key);
        sqlx::query(
            "INSERT INTO behavior_seen \
             (sensor_id, kind, seen_key, first_seen_at, last_seen_at, observed_count) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(sensor_id, kind, seen_key) DO UPDATE SET \
             last_seen_at = excluded.last_seen_at, \
             observed_count = excluded.observed_count",
        )
        .bind(sensor_id)
        .bind(kind)
        .bind(&bounded_key)
        .bind(first_seen_at)
        .bind(first_seen_at)
        .bind(observed_count)
        .execute(&mut *transaction)
        .await
        .context("failed to seed behavior baseline")?;
    }
    transaction
        .commit()
        .await
        .context("failed to commit behavior baseline")?;
    Ok(())
}

/// Remove state older than the retention windows.
pub async fn cleanup(pool: &SqlitePool, now_secs: i64) -> Result<(u64, u64)> {
    let cooldown_cutoff = now_secs.saturating_sub(COOLDOWN_RETENTION_SECS);
    let seen_cutoff = now_secs.saturating_sub(SEEN_RETENTION_SECS);
    let cooldowns = sqlx::query("DELETE FROM behavior_cooldowns WHERE last_alert_at < ?")
        .bind(cooldown_cutoff)
        .execute(pool)
        .await
        .context("failed to prune behavior cooldowns")?
        .rows_affected();
    let seen = sqlx::query("DELETE FROM behavior_seen WHERE last_seen_at < ?")
        .bind(seen_cutoff)
        .execute(pool)
        .await
        .context("failed to prune behavior seen state")?
        .rows_affected();
    Ok((cooldowns, seen))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SqliteStore;

    async fn migrated_pool() -> SqlitePool {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        store.pool().clone()
    }

    #[tokio::test]
    async fn cooldown_blocks_within_window_and_allows_after_expiry() {
        let pool = migrated_pool().await;
        assert!(
            !in_cooldown(&pool, "s", "beacon", "k", 1_000, 60)
                .await
                .unwrap()
        );
        record_alert(&pool, "s", "beacon", "k", 1_000, 80.0)
            .await
            .unwrap();
        assert!(
            in_cooldown(&pool, "s", "beacon", "k", 1_001, 60)
                .await
                .unwrap()
        );
        assert!(
            !in_cooldown(&pool, "s", "beacon", "k", 1_060, 60)
                .await
                .unwrap()
        );
        // Other models/keys do not share the cooldown.
        assert!(
            !in_cooldown(&pool, "s", "scan", "k", 1_001, 60)
                .await
                .unwrap()
        );
        assert!(
            !in_cooldown(&pool, "s", "beacon", "other", 1_001, 60)
                .await
                .unwrap()
        );

        record_alert(&pool, "s", "beacon", "k", 1_100, 90.0)
            .await
            .unwrap();
        let row: (i64, i64, f64) = sqlx::query_as(
            "SELECT first_alert_at, alert_count, last_score FROM behavior_cooldowns \
             WHERE sensor_id = 's' AND model = 'beacon' AND dedup_key = 'k'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row, (1_000, 2, 90.0));
    }

    #[tokio::test]
    async fn long_state_keys_are_truncated_to_the_bounded_length() {
        let pool = migrated_pool().await;
        let max = crate::behavior::models::MAX_STATE_KEY_CHARS;
        let long = format!("键{}", "x".repeat(max + 100));
        record_alert(&pool, "s", "beacon", &long, 1_000, 80.0)
            .await
            .unwrap();
        assert!(
            in_cooldown(&pool, "s", "beacon", &long, 1_001, 60)
                .await
                .unwrap()
        );
        let stored: String = sqlx::query_scalar("SELECT dedup_key FROM behavior_cooldowns LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored.chars().count(), max);
        assert!(stored.starts_with("键"));

        upsert_seen(&pool, "s", "service", &long, 10, 20, 1)
            .await
            .unwrap();
        let stored: String = sqlx::query_scalar("SELECT seen_key FROM behavior_seen LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored.chars().count(), max);
    }

    #[tokio::test]
    async fn seen_baseline_keys_preserve_first_seen_and_cleanup_prunes_old_rows() {
        let pool = migrated_pool().await;
        assert!(!has_seen_kind(&pool, "s", "host").await.unwrap());
        upsert_seen(&pool, "s", "host", "10.0.0.1", 100, 100, 1)
            .await
            .unwrap();
        assert!(has_seen_kind(&pool, "s", "host").await.unwrap());
        assert!(
            load_seen_keys(&pool, "s", "host")
                .await
                .unwrap()
                .contains("10.0.0.1")
        );
        assert!(!has_seen_kind(&pool, "s", "service").await.unwrap());

        upsert_seen(&pool, "s", "host", "10.0.0.1", 999, 200, 5)
            .await
            .unwrap();
        let (first, last, count): (i64, i64, i64) = sqlx::query_as(
            "SELECT first_seen_at, last_seen_at, observed_count FROM behavior_seen \
             WHERE sensor_id = 's' AND kind = 'host' AND seen_key = '10.0.0.1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((first, last, count), (100, 200, 5));

        record_alert(&pool, "s", "scan", "k", 10, 80.0)
            .await
            .unwrap();
        let (cooldowns, seen) = cleanup(&pool, 200 + SEEN_RETENTION_SECS + 1).await.unwrap();
        assert_eq!(cooldowns, 1);
        assert_eq!(seen, 1);
    }
}
