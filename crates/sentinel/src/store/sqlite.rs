//! SQLite store.
//!
//! The database is created on connect (`create_if_missing`) together with its
//! parent directory. Foreign keys are enforced on every pooled connection.
//! Migrations are embedded at compile time from `crates/sentinel/migrations/sqlite`
//! and tracked by sqlx in `_sqlx_migrations`, so [`SqliteStore::migrate`] is
//! idempotent.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

/// Embedded migrations. The path is relative to the crate root, so the
/// directory must contain at least one migration when the crate is compiled.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");

/// How long a connection waits for a competing SQLite writer before returning
/// `SQLITE_BUSY`. Five seconds absorbs normal request-sized write bursts while
/// still letting the API answer 503 `unavailable` instead of hanging.
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// SQLite-backed control-plane state.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    /// Open (or create) the database at `path`.
    ///
    /// The parent directory is created first. WAL mode keeps readers from
    /// blocking the writer, which matters once the API and the EVE consumer
    /// run as separate tasks.
    pub async fn connect(path: &Path) -> Result<Self> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            tokio::fs::create_dir_all(parent).await.with_context(|| {
                format!(
                    "failed to create SQLite parent directory {}",
                    parent.display()
                )
            })?;
        }

        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(SQLITE_BUSY_TIMEOUT);

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .with_context(|| format!("failed to open SQLite database {}", path.display()))?;

        Ok(Self { pool })
    }

    /// Open a private in-memory database.
    ///
    /// The pool is capped at one connection because each SQLite connection to
    /// `:memory:` gets its own database; a second pooled connection would see
    /// an empty schema.
    pub async fn connect_in_memory() -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .in_memory(true)
            .foreign_keys(true)
            .busy_timeout(SQLITE_BUSY_TIMEOUT);

        let pool = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .connect_with(options)
            .await
            .context("failed to open in-memory SQLite database")?;

        Ok(Self { pool })
    }

    /// Apply all pending migrations, creating the schema on a fresh database.
    ///
    /// After migrating, the embedded Chinese signature-label seed is imported
    /// (or upgraded to the current seed version) unless the `seed_imported`
    /// marker already equals [`crate::labels::SEED_VERSION`]; operator
    /// `manual`/`import` rows are kept and rows removed from the TSV but still
    /// present as `seed` stay in place (see
    /// [`crate::labels::ensure_seed_imported`]). Legacy `"1"` markers trigger
    /// the current-seed upsert, which restores missing seed rows. A current
    /// marker prevents a cleared table from being repopulated on the next
    /// start. Migration 0005 keeps its original comment because sqlx checksums
    /// migration bytes.
    pub async fn migrate(&self) -> Result<()> {
        MIGRATOR
            .run(&self.pool)
            .await
            .context("failed to apply SQLite migrations")?;
        crate::labels::ensure_seed_imported(&self.pool).await?;
        Ok(())
    }

    /// Borrow the connection pool.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use sqlx::Row;

    use super::*;

    /// Tables from PLAN.md §7.2 plus `rule_sids` (migration 0002), the
    /// signature label tables `signature_labels`/`signature_label_meta`
    /// (migration 0005), the behavior detection state tables
    /// `behavior_cooldowns`/`behavior_seen` (migration 0008), the watchlist
    /// tables `watchlist_groups`/`watchlist_targets` (migration 0009) and the
    /// alert AI analysis table `alert_ai_messages` (migration 0010); the
    /// migrations must create exactly these.
    const EXPECTED_TABLES: [&str; 21] = [
        "alert_ai_messages",
        "alert_state",
        "api_tokens",
        "asset_networks",
        "assets",
        "audit_log",
        "behavior_cooldowns",
        "behavior_seen",
        "config_versions",
        "event_type_map",
        "geoip_files",
        "rule_sids",
        "rule_sources",
        "sessions",
        "settings_desired",
        "signature_label_meta",
        "signature_labels",
        "suppressions",
        "users",
        "watchlist_groups",
        "watchlist_targets",
    ];

    async fn migrated_memory_store() -> SqliteStore {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        store
    }

    #[tokio::test]
    async fn migrate_creates_all_expected_tables() {
        let store = migrated_memory_store().await;
        let mut names: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master \
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations' \
             ORDER BY name",
        )
        .fetch_all(store.pool())
        .await
        .unwrap();

        names.sort();
        let mut expected: Vec<String> = EXPECTED_TABLES
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        expected.sort();
        assert_eq!(names, expected);
    }

    #[tokio::test]
    async fn foreign_keys_are_enabled() {
        let store = migrated_memory_store().await;
        let enabled: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(enabled, 1);
    }

    #[tokio::test]
    async fn migrate_is_idempotent() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();

        let applied: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(applied, 10, "each migration file must be recorded once");
    }

    #[tokio::test]
    async fn migrate_writes_and_upgrades_the_seed_version_marker() {
        let store = migrated_memory_store().await;
        let pool = store.pool();
        let marker: Option<String> = sqlx::query_scalar(
            "SELECT value FROM signature_label_meta WHERE key = 'seed_imported'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        assert_eq!(marker.as_deref(), Some(crate::labels::SEED_VERSION));

        sqlx::query(
            "INSERT INTO signature_labels (signature_id, signature, label_zh, source) \
             VALUES (4242, 'operator row', '人工', 'manual')",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("UPDATE signature_label_meta SET value = '1' WHERE key = 'seed_imported'")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM signature_labels WHERE signature_id = 2071744")
            .execute(pool)
            .await
            .unwrap();

        store.migrate().await.unwrap();
        let marker: Option<String> = sqlx::query_scalar(
            "SELECT value FROM signature_label_meta WHERE key = 'seed_imported'",
        )
        .fetch_optional(pool)
        .await
        .unwrap();
        assert_eq!(marker.as_deref(), Some(crate::labels::SEED_VERSION));
        let manual: (String, String) = sqlx::query_as(
            "SELECT label_zh, source FROM signature_labels WHERE signature_id = 4242",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(manual.0, "人工");
        assert_eq!(manual.1, "manual");
        let upgraded: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM signature_labels WHERE signature_id = 2071744",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(upgraded, 1);
    }

    #[tokio::test]
    async fn delete_cascades_to_child_rows() {
        let store = migrated_memory_store().await;
        let pool = store.pool();

        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) \
             VALUES ('0193a5b0-0000-7000-8000-000000000001', 'alice', '$argon2id$hash', 'admin')",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES \
             ('0193a5b0-0000-7000-8000-000000000002', \
              '0193a5b0-0000-7000-8000-000000000001', 'deadbeef', '2027-01-01T00:00:00.000Z')",
        )
        .execute(pool)
        .await
        .unwrap();

        sqlx::query("DELETE FROM users WHERE username = 'alice'")
            .execute(pool)
            .await
            .unwrap();

        let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(sessions, 0, "sessions must cascade with their user");
    }

    #[tokio::test]
    async fn connect_creates_parent_directories() {
        let root = std::env::temp_dir().join(temp_name("sqlite-dirs"));
        let path: PathBuf = root.join("nested").join("sentinel.db");
        assert!(!root.exists());

        let store = SqliteStore::connect(&path).await.unwrap();
        store.migrate().await.unwrap();
        assert!(
            path.exists(),
            "database file must be created at {}",
            path.display()
        );

        let tables: i64 =
            sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE type = 'table'")
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert!(tables > 0);

        drop(store);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn migration_0007_preserves_legacy_suppressions_and_adds_window_columns() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        let pool = store.pool();
        // Pre-0007 shape from 0001_init.sql with foreign keys enabled and two
        // legacy rows that must survive the table rebuild untouched.
        sqlx::raw_sql(
            "CREATE TABLE users (
                id TEXT PRIMARY KEY NOT NULL,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
                disabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
             );
             CREATE TABLE suppressions (
                id TEXT PRIMARY KEY NOT NULL,
                match_type TEXT NOT NULL
                    CHECK (match_type IN ('category', 'tag', 'mitre_tactic', 'signature')),
                match_value TEXT NOT NULL,
                reason TEXT,
                expires_at TEXT,
                created_by TEXT REFERENCES users (id) ON DELETE SET NULL,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                UNIQUE (match_type, match_value)
             );
             CREATE INDEX idx_suppressions_expires_at ON suppressions (expires_at);
             INSERT INTO users (id, username, password_hash, role, created_at, updated_at)
             VALUES ('u-legacy', 'alice', 'hash', 'admin', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
             INSERT INTO suppressions
             (id, match_type, match_value, reason, expires_at, created_by, created_at, updated_at)
             VALUES
             ('s-1', 'category', 'ET SCAN', 'noise', '2030-01-01T00:00:00.000Z', 'u-legacy',
              '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z'),
             ('s-2', 'signature', '9001', NULL, NULL, NULL,
              '2026-01-03T00:00:00.000Z', '2026-01-03T00:00:00.000Z');",
        )
        .execute(pool)
        .await
        .unwrap();

        sqlx::raw_sql(include_str!(
            "../../migrations/sqlite/0007_suppressions_window.sql"
        ))
        .execute(pool)
        .await
        .unwrap();

        let rows = sqlx::query(
            "SELECT id, match_type, match_value, reason, expires_at, weekday_mask, \
                    start_minute, end_minute, created_by, created_at, updated_at \
             FROM suppressions ORDER BY id",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].try_get::<String, _>("id").unwrap(), "s-1");
        assert_eq!(
            rows[0].try_get::<String, _>("match_type").unwrap(),
            "category"
        );
        assert_eq!(
            rows[0].try_get::<String, _>("match_value").unwrap(),
            "ET SCAN"
        );
        assert_eq!(
            rows[0]
                .try_get::<Option<String>, _>("reason")
                .unwrap()
                .as_deref(),
            Some("noise")
        );
        assert_eq!(
            rows[0]
                .try_get::<Option<String>, _>("expires_at")
                .unwrap()
                .as_deref(),
            Some("2030-01-01T00:00:00.000Z")
        );
        assert_eq!(
            rows[0].try_get::<i64, _>("weekday_mask").unwrap(),
            127,
            "legacy rows default to every weekday"
        );
        assert_eq!(
            rows[0].try_get::<Option<i64>, _>("start_minute").unwrap(),
            None
        );
        assert_eq!(
            rows[0].try_get::<Option<i64>, _>("end_minute").unwrap(),
            None
        );
        assert_eq!(
            rows[0]
                .try_get::<Option<String>, _>("created_by")
                .unwrap()
                .as_deref(),
            Some("u-legacy")
        );
        assert_eq!(
            rows[0].try_get::<String, _>("created_at").unwrap(),
            "2026-01-01T00:00:00.000Z"
        );
        assert_eq!(
            rows[0].try_get::<String, _>("updated_at").unwrap(),
            "2026-01-02T00:00:00.000Z"
        );
        assert_eq!(
            rows[1].try_get::<String, _>("match_type").unwrap(),
            "signature"
        );
        assert_eq!(rows[1].try_get::<String, _>("match_value").unwrap(), "9001");
        assert_eq!(rows[1].try_get::<i64, _>("weekday_mask").unwrap(), 127);

        // Foreign keys stay enforced (both outgoing SET NULL and integrity).
        let fk_check = sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(pool)
            .await
            .unwrap();
        assert!(fk_check.is_empty(), "migration must not break foreign keys");
        sqlx::query("DELETE FROM users WHERE id = 'u-legacy'")
            .execute(pool)
            .await
            .unwrap();
        let created_by: Option<String> =
            sqlx::query_scalar("SELECT created_by FROM suppressions WHERE id = 's-1'")
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(
            created_by, None,
            "ON DELETE SET NULL must survive the rebuild"
        );

        // New match kinds and window encoding are accepted.
        sqlx::query(
            "INSERT INTO suppressions
             (id, match_type, match_value, weekday_mask, start_minute, end_minute)
             VALUES ('s-3', 'domain', 'example.com', 21, 1320, 360)",
        )
        .execute(pool)
        .await
        .unwrap();
        for invalid in [
            "INSERT INTO suppressions (id, match_type, match_value) VALUES ('bad-1', 'ip', '10.0.0.1')",
            "INSERT INTO suppressions (id, match_type, match_value, weekday_mask) VALUES ('bad-2', 'port', '443', 0)",
            "INSERT INTO suppressions (id, match_type, match_value, start_minute) VALUES ('bad-3', 'src_ip', '10.0.0.1', 60)",
            "INSERT INTO suppressions (id, match_type, match_value, start_minute, end_minute) VALUES ('bad-4', 'dst_ip', '10.0.0.2', -1, 60)",
            "INSERT INTO suppressions (id, match_type, match_value, start_minute, end_minute) VALUES ('bad-5', 'dst_ip', '10.0.0.3', 60, 60)",
            "INSERT INTO suppressions (id, match_type, match_value) VALUES ('bad-6', 'category', 'ET SCAN')",
        ] {
            assert!(
                sqlx::query(invalid).execute(pool).await.is_err(),
                "must reject: {invalid}"
            );
        }

        // The rebuilt table still enforces the parent unique key and both indexes.
        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'suppressions' \
             AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        assert_eq!(indexes, vec!["idx_suppressions_expires_at"]);
    }

    #[tokio::test]
    async fn migration_0007_rolls_back_atomically_on_failure() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        let pool = store.pool();
        sqlx::raw_sql(
            "CREATE TABLE users (
                id TEXT PRIMARY KEY NOT NULL,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
             );
             CREATE TABLE suppressions (
                id TEXT PRIMARY KEY NOT NULL,
                match_type TEXT NOT NULL
                    CHECK (match_type IN ('category', 'tag', 'mitre_tactic', 'signature')),
                match_value TEXT NOT NULL,
                reason TEXT,
                expires_at TEXT,
                created_by TEXT REFERENCES users (id) ON DELETE SET NULL,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                UNIQUE (match_type, match_value)
             );
             CREATE INDEX idx_suppressions_expires_at ON suppressions (expires_at);
             INSERT INTO suppressions (id, match_type, match_value, reason)
             VALUES ('old-1', 'signature', '9001', 'keep me');",
        )
        .execute(pool)
        .await
        .unwrap();

        // 0007 runs inside one transaction (sqlx migrations do the same);
        // rollback after either the full DDL or a later failing statement must
        // restore the old table, its rows and the old CHECK constraints.
        let mut tx = pool.begin().await.unwrap();
        sqlx::raw_sql(include_str!(
            "../../migrations/sqlite/0007_suppressions_window.sql"
        ))
        .execute(&mut *tx)
        .await
        .unwrap();
        let probe = sqlx::query_scalar::<_, i64>(
            "SELECT weekday_mask FROM suppressions WHERE id = 'old-1'",
        )
        .fetch_optional(&mut *tx)
        .await;
        assert!(
            matches!(probe, Ok(Some(127))),
            "migration must have temporarily rebuilt the table: {probe:?}"
        );
        // Simulate a later failure inside the same transaction and roll back.
        assert!(
            sqlx::raw_sql("INSERT INTO definitely_missing_table (id) VALUES ('x');")
                .execute(&mut *tx)
                .await
                .is_err()
        );
        tx.rollback().await.unwrap();

        let column_names: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('suppressions') ORDER BY cid")
                .fetch_all(pool)
                .await
                .unwrap();
        assert!(!column_names.iter().any(|name| name == "weekday_mask"));
        assert!(!column_names.iter().any(|name| name == "start_minute"));
        let (match_type, match_value, reason): (String, String, Option<String>) = sqlx::query_as(
            "SELECT match_type, match_value, reason FROM suppressions WHERE id = 'old-1'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(match_type, "signature");
        assert_eq!(match_value, "9001");
        assert_eq!(reason.as_deref(), Some("keep me"));
        assert!(
            sqlx::query(
                "INSERT INTO suppressions (id, match_type, match_value) VALUES ('new', 'domain', 'example.com')"
            )
            .execute(pool)
            .await
            .is_err(),
            "old match_type CHECK must be intact after rollback"
        );
        let index: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_suppressions_expires_at'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(index, 1, "old index must survive rollback");
    }

    #[tokio::test]
    async fn fresh_migration_accepts_extended_suppression_rows() {
        let store = migrated_memory_store().await;
        type Row<'a> = (&'a str, &'a str, &'a str, i64, Option<i64>, Option<i64>);
        let rows: [Row<'_>; 4] = [
            ("s-1", "src_ip", "192.0.2.10", 127, None, None),
            ("s-2", "cidr", "10.0.0.0/8", 31, Some(1320), Some(360)),
            ("s-3", "port", "443", 127, Some(540), Some(1080)),
            ("s-4", "domain", "example.com", 127, None, None),
        ];
        for (id, match_type, match_value, mask, start, end) in rows {
            sqlx::query(
                "INSERT INTO suppressions
                 (id, match_type, match_value, weekday_mask, start_minute, end_minute)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(match_type)
            .bind(match_value)
            .bind(mask)
            .bind(start)
            .bind(end)
            .execute(store.pool())
            .await
            .unwrap_or_else(|err| panic!("insert {id} failed: {err}"));
        }
    }

    #[tokio::test]
    async fn migration_0009_watchlist_constraints_unique_and_set_null() {
        let store = migrated_memory_store().await;
        let pool = store.pool();
        let now = "2026-12-24T00:00:00.000Z";

        sqlx::query(
            "INSERT INTO watchlist_groups (id, name, description, created_at, updated_at) \
             VALUES ('g-1', '核心', '', ?, ?)",
        )
        .bind(now)
        .bind(now)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO watchlist_groups (id, name, description, created_at, updated_at) \
             VALUES ('g-core', 'CORE', '', ?, ?)",
        )
        .bind(now)
        .bind(now)
        .execute(pool)
        .await
        .unwrap();
        // Group names are unique case-insensitively.
        assert!(
            sqlx::query(
                "INSERT INTO watchlist_groups (id, name, description, created_at, updated_at) \
                 VALUES ('g-2', 'core', '', ?, ?)"
            )
            .bind(now)
            .bind(now)
            .execute(pool)
            .await
            .is_err()
        );

        sqlx::query(
            "INSERT INTO watchlist_targets \
             (id, target_type, value, name, note, group_id, tags, priority, enabled, \
              created_by, created_at, updated_at) \
             VALUES ('t-1', 'ip', '10.0.0.1', 'gw', '', 'g-1', '[\"a\"]', 'high', 1, \
              'u-1', ?, ?)",
        )
        .bind(now)
        .bind(now)
        .execute(pool)
        .await
        .unwrap();

        // UNIQUE(target_type, value): same pair conflicts, different type is fine.
        assert!(
            sqlx::query(
                "INSERT INTO watchlist_targets \
                 (id, target_type, value, name, created_at, updated_at) \
                 VALUES ('t-dup', 'ip', '10.0.0.1', 'dup', ?, ?)"
            )
            .bind(now)
            .bind(now)
            .execute(pool)
            .await
            .is_err()
        );
        sqlx::query(
            "INSERT INTO watchlist_targets \
             (id, target_type, value, name, created_at, updated_at) \
             VALUES ('t-2', 'domain', '10.0.0.1', 'same value other type', ?, ?)",
        )
        .bind(now)
        .bind(now)
        .execute(pool)
        .await
        .unwrap();

        for invalid in [
            "INSERT INTO watchlist_targets (id, target_type, value, name, created_at, updated_at) \
             VALUES ('bad-1', 'url', 'https://example.com', 'x', 'now', 'now')",
            "INSERT INTO watchlist_targets (id, target_type, value, name, priority, created_at, updated_at) \
             VALUES ('bad-2', 'ip', '10.0.0.2', 'x', 'urgent', 'now', 'now')",
            "INSERT INTO watchlist_targets (id, target_type, value, name, enabled, created_at, updated_at) \
             VALUES ('bad-3', 'ip', '10.0.0.3', 'x', 2, 'now', 'now')",
            "INSERT INTO watchlist_targets (id, target_type, value, name, group_id, created_at, updated_at) \
             VALUES ('bad-4', 'ip', '10.0.0.4', 'x', 'missing-group', 'now', 'now')",
        ] {
            assert!(
                sqlx::query(invalid).execute(pool).await.is_err(),
                "must reject: {invalid}"
            );
        }

        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' \
             AND tbl_name = 'watchlist_targets' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        assert_eq!(
            indexes,
            vec![
                "idx_watchlist_targets_group",
                "idx_watchlist_targets_updated"
            ]
        );

        sqlx::query("DELETE FROM watchlist_groups WHERE id = 'g-1'")
            .execute(pool)
            .await
            .unwrap();
        let group_id: Option<String> =
            sqlx::query_scalar("SELECT group_id FROM watchlist_targets WHERE id = 't-1'")
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(group_id, None, "ON DELETE SET NULL must clear group_id");
    }

    #[tokio::test]
    async fn migration_0010_alert_ai_messages_constraints_unique_and_set_null() {
        let store = migrated_memory_store().await;
        let pool = store.pool();

        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) \
             VALUES ('0193a5b0-0000-7000-8000-000000000101', 'ai-actor', '$argon2id$hash', 'admin')",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO alert_ai_messages \
             (id, alert_id, seq, kind, content, context_json, model, actor_id, complete) \
             VALUES ('m-1', 'alert-1', 1, 'verdict', 'benign?', '{}', 'm', \
              '0193a5b0-0000-7000-8000-000000000101', 1)",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO alert_ai_messages (id, alert_id, seq, kind, content) \
             VALUES ('m-2', 'alert-1', 2, 'question', 'why?')",
        )
        .execute(pool)
        .await
        .unwrap();

        // UNIQUE(alert_id, seq): the same alert may not repeat a sequence
        // number, while a different alert may reuse it.
        assert!(
            sqlx::query(
                "INSERT INTO alert_ai_messages (id, alert_id, seq, kind, content) \
                 VALUES ('m-dup', 'alert-1', 1, 'answer', 'dup')",
            )
            .execute(pool)
            .await
            .is_err()
        );
        sqlx::query(
            "INSERT INTO alert_ai_messages (id, alert_id, seq, kind, content) \
             VALUES ('m-3', 'alert-2', 1, 'answer', 'other alert')",
        )
        .execute(pool)
        .await
        .unwrap();

        for invalid in [
            "INSERT INTO alert_ai_messages (id, alert_id, seq, kind, content) \
             VALUES ('bad-1', 'alert-1', 3, 'system', 'x')",
            "INSERT INTO alert_ai_messages (id, alert_id, seq, kind, content, complete) \
             VALUES ('bad-2', 'alert-1', 4, 'verdict', 'x', 2)",
            "INSERT INTO alert_ai_messages (id, alert_id, seq, kind, content, actor_id) \
             VALUES ('bad-3', 'alert-1', 5, 'verdict', 'x', 'missing-user')",
        ] {
            assert!(
                sqlx::query(invalid).execute(pool).await.is_err(),
                "must reject: {invalid}"
            );
        }

        let indexes: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' \
             AND tbl_name = 'alert_ai_messages' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        assert_eq!(indexes, vec!["idx_alert_ai_messages_seq"]);

        sqlx::query("DELETE FROM users WHERE id = '0193a5b0-0000-7000-8000-000000000101'")
            .execute(pool)
            .await
            .unwrap();
        let actor_id: Option<String> =
            sqlx::query_scalar("SELECT actor_id FROM alert_ai_messages WHERE id = 'm-1'")
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(actor_id, None, "ON DELETE SET NULL must clear actor_id");
    }

    fn temp_name(tag: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("sentinel-{tag}-{}-{nanos}", std::process::id())
    }
}
