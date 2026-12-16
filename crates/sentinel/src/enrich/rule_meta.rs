//! Rule source and direction per Suricata signature id (PLAN.md §6.2).
//!
//! The rule-management slice owns the `rule_sids` table: it parses each rule
//! file, knows which source it came from and which direction its header has.
//! This module only provides the write path (`upsert_many`), the read cache
//! ([`RuleMetaCache`]) and the migration-created table, so enrichment can
//! resolve `rule_source`/`rule_direction` without depending on that slice.
//!
//! The resident cache holds only the two short strings per signature that the
//! ingest path needs. A ruleset can carry a few hundred thousand full rule
//! texts; keeping those in memory to answer two columns per alert would cost
//! tens of megabytes for nothing. The full row is read on demand
//! ([`RuleMetaCache::full`], [`RuleMetaCache::signature`]), which is what the
//! rule browser uses.
//!
//! A signature id that is not in the table yields empty strings in ClickHouse,
//! which is what an alert from a locally added rule looks like.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use sqlx::{Row, SqlitePool};

/// What the enrichment keeps for one signature id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMeta {
    /// Source name as it appears in `rule_sources.name` (`et/open`, ...).
    pub source: Arc<str>,
    /// Rule header direction or `flow` keyword text (`->`, `<>`, `to_server`,
    /// ...). The rule slice decides the vocabulary; enrichment copies it.
    pub direction: Arc<str>,
}

/// One full `rule_sids` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSid {
    /// Suricata signature id.
    pub signature_id: u32,
    /// Revision.
    pub rev: Option<i64>,
    /// Source name.
    pub source: String,
    /// Direction text.
    pub direction: String,
    /// Full rule text.
    pub signature: Option<String>,
}

/// Signature id to metadata, swapped as a whole when the table changes.
#[derive(Debug, Clone, Default)]
pub struct RuleMetaIndex {
    rules: HashMap<u32, RuleMeta>,
}

impl RuleMetaIndex {
    /// Metadata for one signature id.
    #[must_use]
    pub fn get(&self, signature_id: u32) -> Option<&RuleMeta> {
        self.rules.get(&signature_id)
    }

    /// Number of cached rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// Cached `rule_sids` lookups plus change detection.
#[derive(Debug)]
pub struct RuleMetaCache {
    pool: SqlitePool,
    index: ArcSwap<RuleMetaIndex>,
    /// Signature of the rows the cache was built from.
    signature: AtomicU64,
}

impl RuleMetaCache {
    /// Load the table and build the cache.
    ///
    /// # Errors
    ///
    /// [`sqlx::Error`] when the rows cannot be read.
    pub async fn load(pool: SqlitePool) -> Result<Self, sqlx::Error> {
        let cache = Self {
            pool,
            index: ArcSwap::from_pointee(RuleMetaIndex::default()),
            signature: AtomicU64::new(0),
        };
        cache.reload().await?;
        Ok(cache)
    }

    /// Metadata for one signature id.
    #[must_use]
    pub fn get(&self, signature_id: u32) -> Option<RuleMeta> {
        self.index.load().get(signature_id).cloned()
    }

    /// Number of cached rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.load().len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.index.load().is_empty()
    }

    /// Full rule text for one signature id, read from SQLite on demand.
    ///
    /// # Errors
    ///
    /// [`sqlx::Error`] when the row cannot be read.
    pub async fn signature(&self, signature_id: u32) -> Result<Option<String>, sqlx::Error> {
        let row = sqlx::query("SELECT signature FROM rule_sids WHERE signature_id = ?")
            .bind(i64::from(signature_id))
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.and_then(|row| row.try_get("signature").ok().flatten()))
    }

    /// Full row for one signature id, for the rule browser.
    ///
    /// # Errors
    ///
    /// [`sqlx::Error`] when the row cannot be read.
    pub async fn full(&self, signature_id: u32) -> Result<Option<RuleSid>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT signature_id, rev, source, direction, signature FROM rule_sids \
             WHERE signature_id = ?",
        )
        .bind(i64::from(signature_id))
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(RuleSid {
            signature_id,
            rev: row.try_get("rev")?,
            source: row.try_get("source")?,
            direction: row.try_get("direction")?,
            signature: row.try_get("signature")?,
        }))
    }

    /// Re-read the table and swap the cache.
    ///
    /// # Errors
    ///
    /// [`sqlx::Error`] when the rows cannot be read; the previous cache stays.
    pub async fn reload(&self) -> Result<(), sqlx::Error> {
        let rows = sqlx::query("SELECT signature_id, source, direction FROM rule_sids")
            .fetch_all(&self.pool)
            .await?;

        let mut rules = HashMap::with_capacity(rows.len());
        for row in rows {
            let signature_id: i64 = row.try_get("signature_id")?;
            let Ok(signature_id) = u32::try_from(signature_id) else {
                continue;
            };
            let source: String = row.try_get("source")?;
            let direction: String = row.try_get("direction")?;
            rules.insert(
                signature_id,
                RuleMeta {
                    source: Arc::from(source),
                    direction: Arc::from(direction),
                },
            );
        }
        self.signature
            .store(signature_now(&self.pool).await, Ordering::Relaxed);
        self.index.store(Arc::new(RuleMetaIndex { rules }));
        Ok(())
    }

    /// Reload only when another process changed `rule_sids`.
    pub async fn refresh_if_changed(&self) {
        let signature = signature_now(&self.pool).await;
        if signature == self.signature.load(Ordering::Relaxed) {
            return;
        }
        if let Err(err) = self.reload().await {
            tracing::warn!(
                target: "sentinel::enrich::rule",
                "cannot reload rule_sids ({err}); keeping the previous cache"
            );
        }
    }
}

/// Signature of the table: row count plus the newest `updated_at`.
async fn signature_now(pool: &SqlitePool) -> u64 {
    use std::hash::{Hash, Hasher};

    let row = sqlx::query(
        "SELECT count(*) AS rules, IFNULL(max(updated_at), '') AS updated FROM rule_sids",
    )
    .fetch_one(pool)
    .await;

    let Ok(row) = row else {
        return 0;
    };
    let count: i64 = row.try_get("rules").unwrap_or(0);
    let updated: String = row.try_get("updated").unwrap_or_default();

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    count.hash(&mut hasher);
    updated.hash(&mut hasher);
    hasher.finish()
}

/// Insert or update rows in `rule_sids` in one transaction.
///
/// The rule-management slice calls this after parsing a ruleset; the cache in
/// the consumer picks the change up on its next refresh. A failure part-way
/// leaves the table as it was, instead of a ruleset that only half updated.
///
/// # Errors
///
/// [`sqlx::Error`] when the transaction fails.
pub async fn upsert_many(pool: &SqlitePool, rules: &[RuleSid]) -> Result<usize, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let mut written = 0;
    for rule in rules {
        let result = sqlx::query(
            "INSERT INTO rule_sids (signature_id, rev, source, direction, signature, updated_at) \
             VALUES (?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) \
             ON CONFLICT(signature_id) DO UPDATE SET rev = excluded.rev, \
             source = excluded.source, direction = excluded.direction, \
             signature = excluded.signature, updated_at = excluded.updated_at",
        )
        .bind(i64::from(rule.signature_id))
        .bind(rule.rev)
        .bind(&rule.source)
        .bind(&rule.direction)
        .bind(rule.signature.as_deref())
        .execute(&mut *tx)
        .await?;
        written += usize::try_from(result.rows_affected()).unwrap_or(0);
    }
    tx.commit().await?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SqliteStore;

    async fn store() -> SqliteStore {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        store
    }

    #[tokio::test]
    async fn upsert_then_read_round_trips() {
        let store = store().await;
        let written = upsert_many(
            store.pool(),
            &[
                RuleSid {
                    signature_id: 2010935,
                    rev: Some(3),
                    source: "et/open".to_owned(),
                    direction: "to_server".to_owned(),
                    signature: Some("alert http any any -> any any".to_owned()),
                },
                RuleSid {
                    signature_id: 2030000,
                    rev: None,
                    source: "abuse.ch/urlhaus".to_owned(),
                    direction: "->".to_owned(),
                    signature: None,
                },
            ],
        )
        .await
        .unwrap();
        assert_eq!(written, 2);

        let cache = RuleMetaCache::load(store.pool().clone()).await.unwrap();
        assert_eq!(cache.len(), 2);
        let rule = cache.get(2010935).expect("rule");
        assert_eq!(&*rule.source, "et/open");
        assert_eq!(&*rule.direction, "to_server");
        assert!(cache.get(9999).is_none());
    }

    #[tokio::test]
    async fn the_full_row_and_signature_are_read_on_demand() {
        let store = store().await;
        upsert_many(
            store.pool(),
            &[RuleSid {
                signature_id: 2010935,
                rev: Some(3),
                source: "et/open".to_owned(),
                direction: "to_server".to_owned(),
                signature: Some("alert http any any -> any any".to_owned()),
            }],
        )
        .await
        .unwrap();
        let cache = RuleMetaCache::load(store.pool().clone()).await.unwrap();

        assert_eq!(
            cache.signature(2010935).await.unwrap().as_deref(),
            Some("alert http any any -> any any")
        );
        assert!(cache.signature(9999).await.unwrap().is_none());

        let full = cache.full(2010935).await.unwrap().expect("row");
        assert_eq!(full.rev, Some(3));
        assert_eq!(full.source, "et/open");
        assert!(cache.full(9999).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn upsert_replaces_the_existing_row() {
        let store = store().await;
        let original = RuleSid {
            signature_id: 1,
            rev: Some(1),
            source: "et/open".to_owned(),
            direction: "->".to_owned(),
            signature: None,
        };
        upsert_many(store.pool(), &[original]).await.unwrap();
        upsert_many(
            store.pool(),
            &[RuleSid {
                signature_id: 1,
                rev: Some(2),
                source: "et/open".to_owned(),
                direction: "<>".to_owned(),
                signature: Some("updated".to_owned()),
            }],
        )
        .await
        .unwrap();

        let cache = RuleMetaCache::load(store.pool().clone()).await.unwrap();
        let rule = cache.get(1).expect("rule");
        assert_eq!(&*rule.direction, "<>");
        let full = cache.full(1).await.unwrap().expect("row");
        assert_eq!(full.rev, Some(2));
        assert_eq!(full.signature.as_deref(), Some("updated"));
    }

    #[tokio::test]
    async fn the_cache_only_reloads_on_change() {
        let store = store().await;
        let cache = RuleMetaCache::load(store.pool().clone()).await.unwrap();
        assert!(cache.is_empty());

        upsert_many(
            store.pool(),
            &[RuleSid {
                signature_id: 7,
                rev: None,
                source: "local".to_owned(),
                direction: "->".to_owned(),
                signature: None,
            }],
        )
        .await
        .unwrap();
        assert!(cache.get(7).is_none(), "cache must not read through");

        cache.refresh_if_changed().await;
        assert_eq!(&*cache.get(7).unwrap().source, "local");
    }
}
