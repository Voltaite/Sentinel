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

use crate::config::ClickHouseConfig;

/// Placeholder replaced with the configured database name in migration files.
const DATABASE_PLACEHOLDER: &str = "{{database}}";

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
    pub async fn migrate(&self) -> Result<Vec<String>> {
        self.ensure_database().await?;
        self.ensure_migrations_table().await?;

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
        self.bootstrap
            .query(
                "CREATE TABLE IF NOT EXISTS ?.schema_migrations \
                 (version String, applied_at DateTime DEFAULT now(), checksum String) \
                 ENGINE = MergeTree ORDER BY version",
            )
            .bind(Identifier(&self.database))
            .execute()
            .await
            .with_context(|| format!("failed to create {}.schema_migrations", self.database))
    }

    async fn applied_migrations(&self) -> Result<Vec<String>> {
        let rows = self
            .bootstrap
            .query("SELECT version FROM ?.schema_migrations")
            .bind(Identifier(&self.database))
            .fetch_all::<MigrationRow>()
            .await
            .with_context(|| format!("failed to read applied migrations from {}", self.database))?;

        Ok(rows.into_iter().map(|row| row.version).collect())
    }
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
}
