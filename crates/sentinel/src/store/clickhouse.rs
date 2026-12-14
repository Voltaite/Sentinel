//! ClickHouse store.
//!
//! Two clients are kept: [`ClickHouseStore::client`] is bound to the configured
//! database for ordinary queries, while an unscoped "bootstrap" client handles
//! `CREATE DATABASE`, the migration bookkeeping table and pings. A fresh
//! install has no database yet, so a client whose default database does not
//! exist cannot even answer `SELECT 1`.
//!
//! Schema migrations live in `crates/sentinel/migrations/clickhouse` and are
//! embedded at compile time. The runner records applied files in
//! `<database>.schema_migrations`, applies new files in file-name order, and
//! exposes a `{{database}}` placeholder so the same files fit any database
//! name (production `sentinel`, the test database `sentinel_p1_test`, ...).

use anyhow::{Context, Result};
use clickhouse::sql::Identifier;
use serde::Deserialize;
use tracing::warn;

use crate::config::ClickHouseConfig;

/// Placeholder replaced with the configured database name in migration files.
const DATABASE_PLACEHOLDER: &str = "{{database}}";
/// Coordination table used as an exclusive migration lock.
///
/// The lock lives in ClickHouse rather than in a local file so two processes
/// (a `serve` restart overlapping the old process, a `doctor`/`replay` run
/// against the same database) serialise on one object. ClickHouse DDL on a
/// name is atomic: exactly one `CREATE TABLE` succeeds and the other gets
/// `TABLE_ALREADY_EXISTS`.
const LOCK_TABLE: &str = "schema_migrations_lock";
/// A lock older than this is considered left behind by a crashed process.
const LOCK_STALE_SECS: u64 = 300;
/// How long to wait for another process to finish migrating.
const LOCK_TIMEOUT_SECS: u64 = 60;
/// Poll interval while waiting for the lock.
const LOCK_POLL_MILLIS: u64 = 250;

/// ClickHouse migrations, embedded in compile-time order (file-name order).
/// Add new files here as well as under `migrations/clickhouse/`.
const MIGRATIONS: &[(&str, &str)] = &[(
    "0001_schema.sql",
    include_str!("../../migrations/clickhouse/0001_schema.sql"),
)];

/// ClickHouse-backed telemetry storage.
pub struct ClickHouseStore {
    client: clickhouse::Client,
    bootstrap: clickhouse::Client,
    database: String,
}

impl ClickHouseStore {
    /// Build the HTTP clients for `cfg`. No query is sent here; use
    /// [`ClickHouseStore::ping`] or [`ClickHouseStore::migrate`] to talk to the
    /// server.
    pub async fn connect(cfg: &ClickHouseConfig) -> Result<Self> {
        let bootstrap = clickhouse::Client::default()
            .with_url(&cfg.url)
            .with_user(&cfg.user)
            .with_password(&cfg.password);
        let client = bootstrap.clone().with_database(&cfg.database);

        Ok(Self {
            client,
            bootstrap,
            database: cfg.database.clone(),
        })
    }

    /// Round-trip `SELECT 1` to check the server is reachable.
    pub async fn ping(&self) -> Result<()> {
        self.bootstrap
            .query("SELECT 1")
            .execute()
            .await
            .context("ClickHouse ping failed")
    }

    /// Apply pending migrations and return the files applied by this call.
    ///
    /// The database and `schema_migrations` table are created if missing, so
    /// this is safe to run on a fresh install. Already-applied files are
    /// skipped; a second call returns an empty vector. A failing statement is
    /// reported with the file name, its 1-based statement number and the
    /// server error.
    ///
    /// Concurrent callers (two processes against one database) serialise on a
    /// ClickHouse-side lock table: exactly one applies the pending files, the
    /// other waits and then finds nothing to do.
    pub async fn migrate(&self) -> Result<Vec<String>> {
        self.ensure_database().await?;
        self.ensure_migrations_table().await?;

        self.acquire_migration_lock().await?;
        let outcome = self.apply_pending_migrations().await;
        self.release_migration_lock().await;

        outcome
    }

    /// Apply the files that are still missing. Callers must hold the migration
    /// lock.
    async fn apply_pending_migrations(&self) -> Result<Vec<String>> {
        let applied = self.applied_migrations().await?;
        let mut newly_applied = Vec::new();

        for &(file, sql) in MIGRATIONS {
            if applied.iter().any(|version| version == file) {
                continue;
            }

            let checksum = sha256_hex(sql);
            let statements = split_statements(sql, &self.database);
            for (index, statement) in statements.iter().enumerate() {
                self.bootstrap
                    .query(statement)
                    .execute()
                    .await
                    .with_context(|| {
                        format!(
                            "ClickHouse migration {file} failed at statement #{}",
                            index + 1
                        )
                    })?;
            }

            self.bootstrap
                .query("INSERT INTO ?.schema_migrations (version, checksum) VALUES (?, ?)")
                .bind(Identifier(&self.database))
                .bind(file)
                .bind(checksum.as_str())
                .execute()
                .await
                .with_context(|| format!("failed to record ClickHouse migration {file}"))?;

            newly_applied.push(file.to_owned());
        }

        Ok(newly_applied)
    }

    /// Take the exclusive migration lock, waiting up to [`LOCK_TIMEOUT_SECS`].
    ///
    /// A lock table older than [`LOCK_STALE_SECS`] is treated as a crash
    /// leftover and dropped once, then acquisition is retried.
    async fn acquire_migration_lock(&self) -> Result<()> {
        let attempts = LOCK_TIMEOUT_SECS * 1000 / LOCK_POLL_MILLIS;
        for _ in 0..attempts {
            match self.create_lock_table().await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if !is_lock_conflict(&err) {
                        return Err(err).context("failed to create the migration lock");
                    }
                    if self.lock_is_stale().await? {
                        warn!(
                            target: "sentinel::clickhouse",
                            "dropping a stale {} lock left by a crashed migration",
                            LOCK_TABLE
                        );
                        self.bootstrap
                            .query("DROP TABLE IF EXISTS ?.?")
                            .bind(Identifier(&self.database))
                            .bind(Identifier(LOCK_TABLE))
                            .execute()
                            .await
                            .context("failed to drop the stale migration lock")?;
                        continue;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(LOCK_POLL_MILLIS)).await;
        }

        anyhow::bail!(
            "another process is still migrating {} (lock table {LOCK_TABLE} is held); \
             waited {LOCK_TIMEOUT_SECS}s",
            self.database
        )
    }

    async fn create_lock_table(&self) -> Result<()> {
        self.bootstrap
            .query(
                "CREATE TABLE ?.? \
                 (holder String, acquired_at DateTime DEFAULT now()) ENGINE = Memory",
            )
            .bind(Identifier(&self.database))
            .bind(Identifier(LOCK_TABLE))
            .execute()
            .await
            .context("CREATE TABLE for the migration lock failed")
    }

    async fn lock_is_stale(&self) -> Result<bool> {
        let rows = self
            .bootstrap
            .query(
                "SELECT toUnixTimestamp(metadata_modification_time) AS modified \
                 FROM system.tables WHERE database = ? AND name = ?",
            )
            .bind(self.database.as_str())
            .bind(LOCK_TABLE)
            .fetch_all::<LockRow>()
            .await
            .context("failed to inspect the migration lock")?;

        let Some(row) = rows.into_iter().next() else {
            // The other process released it between our two calls.
            return Ok(true);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or_default();
        Ok(now.saturating_sub(u64::from(row.modified)) > LOCK_STALE_SECS)
    }

    async fn release_migration_lock(&self) {
        if let Err(err) = self
            .bootstrap
            .query("DROP TABLE IF EXISTS ?.?")
            .bind(Identifier(&self.database))
            .bind(Identifier(LOCK_TABLE))
            .execute()
            .await
        {
            // The lock goes stale after LOCK_STALE_SECS, so a failure here
            // delays the next migration instead of corrupting anything.
            warn!(
                target: "sentinel::clickhouse",
                "failed to drop the migration lock: {err:#}"
            );
        }
    }

    /// Names of the tables in the configured database, sorted.
    pub async fn list_tables(&self) -> Result<Vec<String>> {
        let rows = self
            .bootstrap
            .query("SELECT name FROM system.tables WHERE database = ? ORDER BY name")
            .bind(self.database.as_str())
            .fetch_all::<TableRow>()
            .await
            .context("failed to list ClickHouse tables")?;

        Ok(rows.into_iter().map(|row| row.name).collect())
    }

    /// Client bound to the configured database, for inserts and queries.
    pub fn client(&self) -> &clickhouse::Client {
        &self.client
    }

    /// Client without a default database. The migration runner uses it to
    /// create the database itself; tests use it to reset the test database.
    pub fn bootstrap_client(&self) -> &clickhouse::Client {
        &self.bootstrap
    }

    /// Configured database name.
    pub fn database(&self) -> &str {
        &self.database
    }

    async fn ensure_database(&self) -> Result<()> {
        self.bootstrap
            .query("CREATE DATABASE IF NOT EXISTS ?")
            .bind(Identifier(&self.database))
            .execute()
            .await
            .with_context(|| format!("failed to create ClickHouse database {}", self.database))
    }

    async fn ensure_migrations_table(&self) -> Result<()> {
        // ReplacingMergeTree deduplicates the bookkeeping row when two
        // processes race to record the same file. Databases created before
        // this change keep MergeTree; `applied_migrations` reads DISTINCT, so
        // duplicate rows are harmless either way.
        self.bootstrap
            .query(
                "CREATE TABLE IF NOT EXISTS ?.schema_migrations \
                 (version String, applied_at DateTime DEFAULT now(), checksum String) \
                 ENGINE = ReplacingMergeTree(applied_at) ORDER BY version",
            )
            .bind(Identifier(&self.database))
            .execute()
            .await
            .with_context(|| format!("failed to create {}.schema_migrations", self.database))
    }

    async fn applied_migrations(&self) -> Result<Vec<String>> {
        let rows = self
            .bootstrap
            .query("SELECT DISTINCT version FROM ?.schema_migrations")
            .bind(Identifier(&self.database))
            .fetch_all::<MigrationRow>()
            .await
            .with_context(|| format!("failed to read applied migrations from {}", self.database))?;

        Ok(rows.into_iter().map(|row| row.version).collect())
    }
}

/// Whether a ClickHouse error means "that table already exists", i.e. another
/// process holds the migration lock.
fn is_lock_conflict(err: &anyhow::Error) -> bool {
    let message = format!("{err:#}").to_ascii_lowercase();
    message.contains("already exists") || message.contains("code: 57")
}

/// One row of `system.tables` for the lock staleness probe.
#[derive(clickhouse::Row, Deserialize)]
struct LockRow {
    modified: u32,
}

/// One row of `<database>.schema_migrations`.
#[derive(clickhouse::Row, Deserialize)]
struct MigrationRow {
    version: String,
}

/// One row of `system.tables`.
#[derive(clickhouse::Row, Deserialize)]
struct TableRow {
    name: String,
}

/// Split a migration file on `;`, substitute `{{database}}` and drop chunks
/// that only contain whitespace and `--` comments.
///
/// The files are written so that no statement, string or comment contains a
/// semicolon, which keeps this deliberately simple split exact.
fn split_statements(sql: &str, database: &str) -> Vec<String> {
    sql.split(';')
        .map(str::trim)
        .filter(|statement| has_executable_sql(statement))
        .map(|statement| statement.replace(DATABASE_PLACEHOLDER, database))
        .collect()
}

fn has_executable_sql(statement: &str) -> bool {
    statement.lines().any(|line| {
        let line = line.trim_start();
        !line.is_empty() && !line.starts_with("--")
    })
}

fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(input.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_are_split_and_substituted() {
        let sql = "-- header\nCREATE DATABASE IF NOT EXISTS {{database}};\n\n\
                   -- second\nCREATE TABLE {{database}}.t (x UInt8);\n";
        let statements = split_statements(sql, "sentinel_test");
        assert_eq!(statements.len(), 2);
        assert!(statements[0].contains("CREATE DATABASE IF NOT EXISTS sentinel_test"));
        assert!(!statements[0].contains(DATABASE_PLACEHOLDER));
        assert!(statements[1].contains("sentinel_test.t"));
        assert!(!statements[1].contains(DATABASE_PLACEHOLDER));
    }

    #[test]
    fn comment_only_chunks_are_dropped() {
        let statements = split_statements("-- just a comment\n;\n-- another;\n", "db");
        assert!(statements.is_empty());
    }

    #[test]
    fn embedded_schema_covers_all_tables() {
        let (file, sql) = MIGRATIONS[0];
        assert_eq!(file, "0001_schema.sql");
        let statements = split_statements(sql, "db");
        // 1 database + 10 tables.
        assert_eq!(statements.len(), 11);
        for table in [
            "alerts",
            "flows",
            "flows_1m",
            "dns",
            "tls",
            "http",
            "sensor_stats",
            "pcap",
            "rule_updates",
            "rule_sources",
        ] {
            let needle = format!("db.{table} (");
            assert!(
                statements
                    .iter()
                    .any(|statement| statement.contains(&needle)),
                "schema is missing table {table}"
            );
        }
    }

    #[test]
    fn checksum_is_stable_hex() {
        let first = sha256_hex("abc");
        assert_eq!(first, sha256_hex("abc"));
        assert_eq!(first.len(), 64);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn lock_conflicts_are_recognised_from_the_error_text() {
        let conflict = anyhow::anyhow!(
            "CREATE TABLE for the migration lock failed: Code: 57. DB::Exception: \
             Table sentinel.schema_migrations_lock already exists"
        );
        assert!(is_lock_conflict(&conflict));
        let other = anyhow::anyhow!("connection refused");
        assert!(!is_lock_conflict(&other));
    }
}
