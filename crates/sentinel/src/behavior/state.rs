//! SQLite state for behavior detection: cooldowns and new-asset baselines.

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result};
use sqlx::SqlitePool;

/// Cooldown history older than this is removed during cleanup (30 days).
pub const COOLDOWN_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
/// Seen-key state older than this is removed during cleanup (180 days).
pub const SEEN_RETENTION_SECS: i64 = 180 * 24 * 60 * 60;
/// Sentinel key written together with host/service/new-ASN baseline seeds so
/// an empty baseline still marks the `(sensor_id, kind)` as initialized. Never
/// pruned by cleanup.
pub const BASELINE_MARKER_KEY: &str = "__baseline__";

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

/// Load dedup keys of `(sensor_id, model)` whose cooldown is still active.
///
/// Semantics match [`in_cooldown`] exactly, including the `i64::try_from`
/// fallback for `cooldown_secs` larger than `i64::MAX` (any existing row is
/// active). Keys are compared in their stored, bounded form.
pub async fn load_active_cooldown_keys(
    pool: &SqlitePool,
    sensor_id: &str,
    model: &str,
    now_secs: i64,
    cooldown_secs: u64,
) -> Result<HashSet<String>> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT dedup_key, last_alert_at FROM behavior_cooldowns \
         WHERE sensor_id = ? AND model = ?",
    )
    .bind(sensor_id)
    .bind(model)
    .fetch_all(pool)
    .await
    .context("failed to read behavior cooldowns")?;
    if i64::try_from(cooldown_secs).is_err() {
        return Ok(rows.into_iter().map(|(key, _)| key).collect());
    }
    let cooldown = i64::try_from(cooldown_secs).expect("checked conversion above");
    Ok(rows
        .into_iter()
        .filter(|(_, last)| now_secs.saturating_sub(*last) < cooldown)
        .map(|(key, _)| key)
        .collect())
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

/// Load every manually maintained asset network CIDR (all asset types).
pub async fn load_asset_network_cidrs(pool: &SqlitePool) -> Result<Vec<String>> {
    let cidrs: Vec<String> = sqlx::query_scalar("SELECT cidr FROM asset_networks ORDER BY cidr")
        .fetch_all(pool)
        .await
        .context("failed to load asset networks")?;
    Ok(cidrs)
}

/// SQLite `IN (...)` chunk size for [`load_existing_seen_keys`].
pub const SEEN_KEY_QUERY_CHUNK: usize = 100;
/// Rows per multi-row INSERT statement in [`seed_seen_baseline`].
/// 150 rows * 6 bindings = 900 placeholders, staying below legacy SQLite's
/// 999 variable limit.
pub const SEED_UPSERT_BATCH_SIZE: usize = 150;

/// Load which of the `keys` already exist in `behavior_seen` for
/// `(sensor_id, kind)`. Keys are normalized/truncated exactly like
/// [`upsert_seen`]; the deduplicated candidate list is queried in
/// `IN (...)` chunks so a large domain/fingerprint baseline is never loaded
/// in full. Callers pass only their own bounded candidate lists, so no
/// candidate is silently dropped here.
pub async fn load_existing_seen_keys(
    pool: &SqlitePool,
    sensor_id: &str,
    kind: &str,
    keys: &[String],
) -> Result<HashSet<String>> {
    let mut candidates: Vec<String> = keys.iter().map(|key| bounded_key(key)).collect();
    candidates.sort();
    candidates.dedup();
    let mut found = HashSet::new();
    for chunk in candidates.chunks(SEEN_KEY_QUERY_CHUNK) {
        // Only `?` placeholders are interpolated; every value is bound.
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT seen_key FROM behavior_seen \
             WHERE sensor_id = ? AND kind = ? AND seen_key IN ({placeholders})"
        );
        let mut query = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(sql))
            .bind(sensor_id)
            .bind(kind);
        for key in chunk {
            query = query.bind(key);
        }
        let rows = query
            .fetch_all(pool)
            .await
            .context("failed to query behavior seen keys")?;
        found.extend(rows);
    }
    Ok(found)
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

/// Atomically seed the first-round baseline for `(sensor_id, kind)` using
/// batched multi-row upserts inside one transaction. On conflict
/// `first_seen_at` is preserved while `last_seen_at` and `observed_count`
/// are updated, so re-seeding the same keys is idempotent.
///
/// Duplicate keys inside the same call are collapsed before batching, after
/// applying the same bounded-key truncation used for storage. This matches
/// the old sequential-upsert semantics: the first occurrence contributes
/// `first_seen_at`, the last occurrence contributes `last_seen_at` and
/// `observed_count`, and no duplicate conflict rows appear in one INSERT.
pub async fn seed_seen_baseline(
    pool: &SqlitePool,
    sensor_id: &str,
    kind: &str,
    entries: &[(String, i64, i64)],
) -> Result<()> {
    let mut deduped: BTreeMap<String, (i64, i64, i64)> = BTreeMap::new();
    for (seen_key, timestamp, observed_count) in entries {
        let key = bounded_key(seen_key);
        deduped
            .entry(key)
            .and_modify(|(_, last_seen_at, seen_observed)| {
                *last_seen_at = *timestamp;
                *seen_observed = *observed_count;
            })
            .or_insert((*timestamp, *timestamp, *observed_count));
    }
    if deduped.is_empty() {
        return Ok(());
    }
    let deduped: Vec<(String, i64, i64, i64)> = deduped
        .into_iter()
        .map(|(key, (first_seen_at, last_seen_at, observed_count))| {
            (key, first_seen_at, last_seen_at, observed_count)
        })
        .collect();
    let mut transaction = pool
        .begin()
        .await
        .context("failed to begin behavior baseline transaction")?;
    for chunk in deduped.chunks(SEED_UPSERT_BATCH_SIZE) {
        // Only `(?, ?, ?, ?, ?, ?)` tuples are interpolated; every value is
        // bound below.
        let row_placeholder = "(?, ?, ?, ?, ?, ?)";
        let values = vec![row_placeholder; chunk.len()].join(", ");
        let sql = format!(
            "INSERT INTO behavior_seen \
             (sensor_id, kind, seen_key, first_seen_at, last_seen_at, observed_count) \
             VALUES {values} \
             ON CONFLICT(sensor_id, kind, seen_key) DO UPDATE SET \
             last_seen_at = excluded.last_seen_at, \
             observed_count = excluded.observed_count"
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
        for (seen_key, first_seen_at, last_seen_at, observed_count) in chunk {
            query = query
                .bind(sensor_id)
                .bind(kind)
                .bind(seen_key)
                .bind(first_seen_at)
                .bind(last_seen_at)
                .bind(observed_count);
        }
        query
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
    let seen = sqlx::query("DELETE FROM behavior_seen WHERE last_seen_at < ? AND seen_key != ?")
        .bind(seen_cutoff)
        .bind(BASELINE_MARKER_KEY)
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
    async fn active_cooldown_key_loading_matches_in_cooldown_semantics() {
        let pool = migrated_pool().await;
        record_alert(&pool, "s", "scan", "active", 1_000, 80.0)
            .await
            .unwrap();
        record_alert(&pool, "s", "scan", "expired", 100, 80.0)
            .await
            .unwrap();
        record_alert(&pool, "s", "scan", "future", 1_100, 80.0)
            .await
            .unwrap();
        record_alert(&pool, "s", "beacon", "other-model", 1_000, 80.0)
            .await
            .unwrap();
        record_alert(&pool, "s2", "scan", "other-sensor", 1_000, 80.0)
            .await
            .unwrap();
        let max = crate::behavior::models::MAX_STATE_KEY_CHARS;
        let long = format!("k{}", "x".repeat(max + 50));
        record_alert(&pool, "s", "scan", &long, 1_000, 80.0)
            .await
            .unwrap();
        let bounded_long = long.chars().take(max).collect::<String>();

        let now = 1_000i64;
        for cooldown in [0u64, 300, u64::MAX] {
            let active = load_active_cooldown_keys(&pool, "s", "scan", now, cooldown)
                .await
                .unwrap();
            for key in [
                "active",
                "expired",
                "future",
                "other-model",
                "other-sensor",
                &bounded_long,
            ] {
                let expected = in_cooldown(&pool, "s", "scan", key, now, cooldown)
                    .await
                    .unwrap();
                assert_eq!(
                    active.contains(key),
                    expected,
                    "cooldown={cooldown}, key={key}"
                );
            }
            assert!(!active.contains("other-model"));
            assert!(!active.contains("other-sensor"));
            if cooldown == 300 {
                assert!(active.contains("active"));
                assert!(active.contains("future"));
                assert!(active.contains(&bounded_long));
                assert!(!active.contains("expired"));
            }
            if cooldown == u64::MAX {
                assert!(active.contains("expired"));
            }
        }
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

    #[tokio::test]
    async fn cleanup_preserves_baseline_marker_and_marker_initializes_kind() {
        let pool = migrated_pool().await;
        assert!(!has_seen_kind(&pool, "s", "host").await.unwrap());
        // An empty baseline seeds only the marker and must still initialize
        // the kind.
        seed_seen_baseline(
            &pool,
            "s",
            "host",
            &[(BASELINE_MARKER_KEY.to_owned(), 10, 0)],
        )
        .await
        .unwrap();
        assert!(has_seen_kind(&pool, "s", "host").await.unwrap());
        assert!(
            load_seen_keys(&pool, "s", "host")
                .await
                .unwrap()
                .contains(BASELINE_MARKER_KEY)
        );

        upsert_seen(&pool, "s", "host", "10.0.0.1", 10, 10, 1)
            .await
            .unwrap();
        let (_cooldowns, seen) = cleanup(&pool, 10 + SEEN_RETENTION_SECS + 1).await.unwrap();
        assert_eq!(seen, 1, "only the ordinary seen row is pruned");
        let keys = load_seen_keys(&pool, "s", "host").await.unwrap();
        assert!(!keys.contains("10.0.0.1"));
        assert!(
            keys.contains(BASELINE_MARKER_KEY),
            "baseline marker must survive cleanup"
        );
        assert!(has_seen_kind(&pool, "s", "host").await.unwrap());
    }

    #[tokio::test]
    async fn existing_seen_keys_query_chunks_candidates_and_refresh_last_seen() {
        let pool = migrated_pool().await;
        // Store keys across more than one IN (...) chunk, plus a long key that
        // must be matched after bounded truncation.
        let mut stored = Vec::new();
        for index in 0..(SEEN_KEY_QUERY_CHUNK + 25) {
            let key = format!("k{index:03}.example.test");
            upsert_seen(&pool, "s", "domain", &key, 10, 10, 1)
                .await
                .unwrap();
            stored.push(key);
        }
        let long_key = "长".repeat(crate::behavior::models::MAX_STATE_KEY_CHARS + 40);
        upsert_seen(&pool, "s", "domain", &long_key, 10, 10, 1)
            .await
            .unwrap();
        // Another kind with the same key must not leak into the result.
        upsert_seen(&pool, "s", "asn", "k000.example.test", 10, 10, 1)
            .await
            .unwrap();
        upsert_seen(&pool, "s", "asn", "asn:64500", 10, 10, 1)
            .await
            .unwrap();

        let mut candidates = stored.clone();
        candidates.push(long_key.clone());
        candidates.push("missing.example.test".to_owned());
        candidates.push("asn:64500".to_owned());
        let found = load_existing_seen_keys(&pool, "s", "domain", &candidates)
            .await
            .unwrap();
        assert_eq!(found.len(), stored.len() + 1);
        assert!(found.contains("k000.example.test"));
        assert!(found.contains(&stored[stored.len() - 1]));
        assert!(found.contains(&crate::behavior::models::truncate_chars(
            &long_key,
            crate::behavior::models::MAX_STATE_KEY_CHARS
        )));
        assert!(!found.contains("missing.example.test"));
        assert!(!found.contains("asn:64500"));

        let asn_found = load_existing_seen_keys(&pool, "s", "asn", &["asn:64500".to_owned()])
            .await
            .unwrap();
        assert!(asn_found.contains("asn:64500"));

        // Refreshing an existing key updates last_seen_at and preserves
        // first_seen_at.
        upsert_seen(&pool, "s", "domain", "k001.example.test", 999, 500, 7)
            .await
            .unwrap();
        let (first, last, count): (i64, i64, i64) = sqlx::query_as(
            "SELECT first_seen_at, last_seen_at, observed_count FROM behavior_seen \
             WHERE sensor_id = 's' AND kind = 'domain' AND seen_key = 'k001.example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((first, last, count), (10, 500, 7));

        // Domain/asn/fingerprint rows are pruned by the existing cleanup.
        upsert_seen(&pool, "s", "fingerprint", "ja4:abcdef", 100, 500, 2)
            .await
            .unwrap();
        let (_cooldowns, seen) = cleanup(&pool, 500 + SEEN_RETENTION_SECS).await.unwrap();
        assert_eq!(seen, (SEEN_KEY_QUERY_CHUNK + 27) as u64);
        assert!(has_seen_kind(&pool, "s", "domain").await.unwrap());
        assert!(has_seen_kind(&pool, "s", "fingerprint").await.unwrap());
        let (_cooldowns, seen) = cleanup(&pool, 501 + SEEN_RETENTION_SECS).await.unwrap();
        assert_eq!(seen, 2);
        assert!(!has_seen_kind(&pool, "s", "domain").await.unwrap());
        assert!(!has_seen_kind(&pool, "s", "fingerprint").await.unwrap());
    }

    #[tokio::test]
    async fn seed_seen_baseline_batches_over_1000_rows_and_is_idempotent() {
        let pool = migrated_pool().await;
        let entries: Vec<(String, i64, i64)> = (0..1_205)
            .map(|index| (format!("s{index:04}.example.test"), 100, 1))
            .collect();
        seed_seen_baseline(&pool, "s", "domain", &entries)
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_seen WHERE sensor_id = 's' AND kind = 'domain'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 1_205);

        // Re-seeding the same keys preserves first_seen_at and updates
        // last_seen_at / observed_count in place.
        let updated: Vec<(String, i64, i64)> = entries
            .iter()
            .map(|(key, _, _)| (key.clone(), 999, 7))
            .collect();
        seed_seen_baseline(&pool, "s", "domain", &updated)
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_seen WHERE sensor_id = 's' AND kind = 'domain'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 1_205);
        let rows: Vec<(i64, i64, i64)> = sqlx::query_as(
            "SELECT first_seen_at, last_seen_at, observed_count FROM behavior_seen \
             WHERE sensor_id = 's' AND kind = 'domain' \
             AND seen_key IN ('s0000.example.test', 's0600.example.test', 's1204.example.test')",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|row| *row == (100, 999, 7)));

        // Empty input is a no-op.
        seed_seen_baseline(&pool, "s", "domain", &[]).await.unwrap();
    }

    #[tokio::test]
    async fn existing_seen_keys_query_finds_more_than_1000_candidates() {
        let pool = migrated_pool().await;
        let mut stored = Vec::new();
        let entries: Vec<(String, i64, i64)> = (0..1_200)
            .map(|index| (format!("ja4:fp{index:04}"), 50, 1))
            .collect();
        for (key, _, _) in &entries {
            stored.push(key.clone());
        }
        seed_seen_baseline(&pool, "s", "fingerprint", &entries)
            .await
            .unwrap();
        let mut candidates = stored.clone();
        candidates.push("ja4:missing".to_owned());
        // Duplicates must not change the result.
        candidates.extend(stored.iter().take(50).cloned());
        let found = load_existing_seen_keys(&pool, "s", "fingerprint", &candidates)
            .await
            .unwrap();
        assert_eq!(found.len(), 1_200);
        assert!(found.contains("ja4:fp0000"));
        assert!(found.contains("ja4:fp0600"));
        assert!(found.contains("ja4:fp1199"));
        assert!(!found.contains("ja4:missing"));
    }
    #[tokio::test]
    async fn seed_seen_baseline_dedups_duplicate_keys_alongside_over_1000_rows() {
        let pool = migrated_pool().await;
        let mut entries: Vec<(String, i64, i64)> = (0..1_200)
            .map(|index| (format!("m{index:04}.example.test"), 100, 1))
            .collect();
        entries.push(("dup.example.test".to_owned(), 50, 2));
        entries.push(("other.example.test".to_owned(), 10, 1));
        entries.push(("dup.example.test".to_owned(), 60, 4));
        entries.push(("dup.example.test".to_owned(), 70, 7));
        seed_seen_baseline(&pool, "s", "domain", &entries)
            .await
            .unwrap();

        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_seen WHERE sensor_id = 's' AND kind = 'domain'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 1_202, "1200 unique + dup + other");

        let dup: (i64, i64, i64) = sqlx::query_as(
            "SELECT first_seen_at, last_seen_at, observed_count FROM behavior_seen \
             WHERE sensor_id = 's' AND kind = 'domain' AND seen_key = 'dup.example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(dup, (50, 70, 7));

        let untouched: (i64, i64, i64) = sqlx::query_as(
            "SELECT first_seen_at, last_seen_at, observed_count FROM behavior_seen \
             WHERE sensor_id = 's' AND kind = 'domain' AND seen_key = 'm0600.example.test'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(untouched, (100, 100, 1));
    }
}
