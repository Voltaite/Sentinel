//! SQLite store.
//!
//! The database is created on connect (`create_if_missing`) together with its
//! parent directory. Foreign keys are enforced on every pooled connection.
//! Migrations are embedded at compile time from `crates/sentinel/migrations/sqlite`
//! and tracked by sqlx in `_sqlx_migrations`, so [`SqliteStore::migrate`] is
//! idempotent.

use std::path::Path;

use anyhow::{Context, Result};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

/// Embedded migrations. The path is relative to the crate root, so the
/// directory must contain at least one migration when the crate is compiled.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");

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
            .journal_mode(SqliteJournalMode::Wal);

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
            .foreign_keys(true);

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
    /// when this database has never run the seed step and the table is empty
    /// (see [`crate::labels::ensure_seed_imported`]). The marker row prevents
    /// a cleared table from being repopulated on the next start.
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

    use super::*;

    /// Tables from PLAN.md §7.2 plus `rule_sids` (migration 0002) and the
    /// signature label tables `signature_labels`/`signature_label_meta`
    /// (migration 0005); the migrations must create exactly these.
    const EXPECTED_TABLES: [&str; 16] = [
        "alert_state",
        "api_tokens",
        "asset_networks",
        "assets",
        "audit_log",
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
        assert_eq!(applied, 5, "each migration file must be recorded once");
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

    fn temp_name(tag: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("sentinel-{tag}-{}-{nanos}", std::process::id())
    }
}
