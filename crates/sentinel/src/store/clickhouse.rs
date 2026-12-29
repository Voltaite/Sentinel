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

use std::future::Future;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use clickhouse::sql::Identifier;
use serde::Deserialize;
use tracing::{debug, warn};

use crate::config::ClickHouseConfig;

/// Placeholder replaced with the configured database name in migration files.
const DATABASE_PLACEHOLDER: &str = "{{database}}";
/// Coordination table used as an exclusive migration lock.
///
/// The lock lives in ClickHouse rather than in a local file so two processes
/// (a `serve` restart overlapping the old process, a `doctor`/`replay` run
/// against the same database) serialise on one object. The table keeps one
/// logical row (`name = 'migration'`) with an owner token and `updated_at`;
/// `ReplacingMergeTree(updated_at)` means "the newest claim wins", and a
/// reader uses `FINAL` so unmerged parts still produce the same answer.
const LOCK_TABLE: &str = "schema_migrations_lock";
/// The single row key in the lock table.
const LOCK_NAME: &str = "migration";
/// A lock whose `updated_at` is older than this is considered abandoned.
const LOCK_TTL_SECS: u64 = 300;
/// How long to wait for another process to finish migrating.
const LOCK_TIMEOUT_SECS: u64 = 60;
/// Poll interval while waiting for the lock.
const LOCK_POLL_MILLIS: u64 = 250;
/// How long to re-read the lock row after inserting a claim. `FINAL` normally
/// makes the row visible immediately, but a database that was just dropped
/// and recreated can briefly hide it; polling here avoids a full 60s retry.
const LOCK_CLAIM_TIMEOUT_MILLIS: u64 = 2_000;
/// Poll interval while waiting for a claim to become visible.
const LOCK_CLAIM_POLL_MILLIS: u64 = 50;
/// Backoff after a claim did not become visible, starting here and doubling.
const LOCK_CLAIM_BACKOFF_START_MILLIS: u64 = 200;
/// Upper bound of the claim backoff.
const LOCK_CLAIM_BACKOFF_MAX_MILLIS: u64 = 2_000;

/// ClickHouse migrations, embedded in compile-time order (file-name order).
/// Add new files here as well as under `migrations/clickhouse/`.
const MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_schema.sql",
        include_str!("../../migrations/clickhouse/0001_schema.sql"),
    ),
    (
        "0002_alert_criticality.sql",
        include_str!("../../migrations/clickhouse/0002_alert_criticality.sql"),
    ),
    (
        "0003_rule_sources_snapshot.sql",
        include_str!("../../migrations/clickhouse/0003_rule_sources_snapshot.sql"),
    ),
    (
        "0004_compromised_alerts.sql",
        include_str!("../../migrations/clickhouse/0004_compromised_alerts.sql"),
    ),
    (
        "0005_alert_responses.sql",
        include_str!("../../migrations/clickhouse/0005_alert_responses.sql"),
    ),
];

/// ClickHouse-backed telemetry storage.
pub struct ClickHouseStore {
    client: clickhouse::Client,
    bootstrap: clickhouse::Client,
    database: String,
    operation_timeout: Duration,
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
            operation_timeout: Duration::from_millis(cfg.operation_timeout_ms.max(1)),
        })
    }

    /// Timeout applied to one ClickHouse operation, from
    /// `storage.clickhouse.operation_timeout_ms`.
    #[must_use]
    pub fn operation_timeout(&self) -> Duration {
        self.operation_timeout
    }

    /// Run one ClickHouse request under the configured operation timeout.
    async fn timed<T, F>(&self, label: &str, future: F) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        match tokio::time::timeout(self.operation_timeout, future).await {
            Ok(result) => result,
            Err(_) => Err(anyhow!(
                "ClickHouse {label} timed out after {} ms",
                self.operation_timeout.as_millis()
            )),
        }
    }

    /// Round-trip `SELECT 1` to check the server is reachable.
    pub async fn ping(&self) -> Result<()> {
        self.timed("ping", async {
            self.bootstrap
                .query("SELECT 1")
                .execute()
                .await
                .context("ClickHouse ping failed")
        })
        .await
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

        let token = lock_token();
        // The guard must exist before the first claim is written: a timeout
        // can cancel the future while `acquire_migration_lock` is still
        // running, and a claim inserted there would otherwise leak.
        let guard = self.spawn_release_guard(&token);

        self.acquire_migration_lock(&token).await?;

        let outcome = self.apply_pending_migrations(&token).await;
        match self.release_migration_lock(&token).await {
            Ok(()) => {
                // Release succeeded; the guard can stop without deleting.
                let _ = guard.send(());
            }
            Err(err) => {
                warn!(
                    target: "sentinel::clickhouse",
                    "failed to release the migration lock: {err:#}; the guard will retry"
                );
                // Dropping the sender makes the guard retry until it can
                // delete the row.
            }
        }

        outcome
    }

    /// Owner and age (measured by the ClickHouse server) of the lock row.
    ///
    /// Exposed for integration tests; not part of the supported API.
    #[doc(hidden)]
    pub async fn migration_lock_age_ms(&self) -> Result<Option<i64>> {
        Ok(self.current_lock().await?.map(|lock| lock.age_ms))
    }

    /// Owner of the current migration lock, if any.
    ///
    /// Exposed for the concurrency integration test; not part of the supported
    /// API.
    #[doc(hidden)]
    pub async fn migration_lock_owner(&self) -> Result<Option<String>> {
        Ok(self.current_lock().await?.map(|lock| lock.owner))
    }

    /// Apply the files that are still missing. Callers must hold the migration
    /// lock.
    async fn apply_pending_migrations(&self, token: &str) -> Result<Vec<String>> {
        let applied = self.applied_migrations().await?;
        let mut newly_applied = Vec::new();

        for &(file, sql) in MIGRATIONS {
            if applied.iter().any(|version| version == file) {
                continue;
            }

            // Refresh the heartbeat before a possibly slow file so a healthy
            // holder is not mistaken for a crashed one.
            self.refresh_lock(token).await?;

            let checksum = sha256_hex(sql);
            let statements = split_statements(sql, &self.database);
            for (index, statement) in statements.iter().enumerate() {
                self.timed("migration", async {
                    self.bootstrap
                        .query(statement)
                        .execute()
                        .await
                        .with_context(|| {
                            format!(
                                "ClickHouse migration {file} failed at statement #{}",
                                index + 1
                            )
                        })
                })
                .await?;
            }

            self.timed("record migration", async {
                self.bootstrap
                    .query("INSERT INTO ?.schema_migrations (version, checksum) VALUES (?, ?)")
                    .bind(Identifier(&self.database))
                    .bind(file)
                    .bind(checksum.as_str())
                    .execute()
                    .await
                    .with_context(|| format!("failed to record ClickHouse migration {file}"))
            })
            .await?;

            newly_applied.push(file.to_owned());
        }

        Ok(newly_applied)
    }

    /// Take the exclusive migration lock, waiting up to [`LOCK_TIMEOUT_SECS`].
    ///
    /// The algorithm is a small lease:
    ///
    /// 1. Read the newest row (`FINAL`).
    /// 2. If it is ours and not expired, the lock is held.
    /// 3. If it is someone else's and not expired, wait.
    /// 4. Otherwise publish a claim and poll `FINAL` until it is visible
    ///    (bounded by [`LOCK_CLAIM_TIMEOUT_MILLIS`]). Concurrent claims order
    ///    by `(updated_at, owner)`, so both processes see the same winner; the
    ///    loser keeps waiting.
    async fn acquire_migration_lock(&self, token: &str) -> Result<()> {
        self.ensure_lock_table().await?;
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(LOCK_TIMEOUT_SECS);
        let mut claim_backoff = std::time::Duration::from_millis(LOCK_CLAIM_BACKOFF_START_MILLIS);

        loop {
            if std::time::Instant::now() >= deadline {
                anyhow::bail!(
                    "another process is still migrating {} (lock table {LOCK_TABLE} is held); \
                     waited {LOCK_TIMEOUT_SECS}s",
                    self.database
                );
            }

            match self.current_lock().await? {
                Some(lock) if lock.owner == token => {
                    if lock_expired(lock.age_ms, LOCK_TTL_SECS) {
                        // Our own claim is older than the lease; refresh it.
                        self.insert_lock(token).await?;
                    } else {
                        return Ok(());
                    }
                }
                Some(lock) if !lock_expired(lock.age_ms, LOCK_TTL_SECS) => {
                    // A live holder; wait for it to release or expire.
                    debug!(
                        target: "sentinel::clickhouse",
                        "migration lock held by {}; waiting",
                        lock.owner
                    );
                }
                Some(_) => {
                    // Expired owner: purge it (ClickHouse evaluates the TTL
                    // against its own clock), then publish our claim.
                    self.purge_expired_lock().await?;
                    self.insert_lock(token).await?;
                    if self.await_lock_claim(token).await? {
                        return Ok(());
                    }
                    claim_backoff = self.sleep_backoff(&deadline, claim_backoff).await;
                    continue;
                }
                None => {
                    self.insert_lock(token).await?;
                    if self.await_lock_claim(token).await? {
                        return Ok(());
                    }
                    claim_backoff = self.sleep_backoff(&deadline, claim_backoff).await;
                    continue;
                }
            }

            tokio::time::sleep(std::time::Duration::from_millis(LOCK_POLL_MILLIS)).await;
        }
    }

    /// Sleep for `backoff` (clamped to the remaining lock deadline) and return
    /// the next, doubled backoff capped at [`LOCK_CLAIM_BACKOFF_MAX_MILLIS`].
    async fn sleep_backoff(
        &self,
        deadline: &std::time::Instant,
        backoff: std::time::Duration,
    ) -> std::time::Duration {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        tokio::time::sleep(backoff.min(remaining)).await;
        (backoff * 2).min(std::time::Duration::from_millis(
            LOCK_CLAIM_BACKOFF_MAX_MILLIS,
        ))
    }

    async fn ensure_lock_table(&self) -> Result<()> {
        // A lock table left by an older schema (no `owner` column) cannot be
        // used for ownership checks; drop it and recreate.
        let columns = self
            .timed("inspect lock table", async {
                self.bootstrap
                    .query("SELECT name, type FROM system.columns WHERE database = ? AND table = ?")
                    .bind(self.database.as_str())
                    .bind(LOCK_TABLE)
                    .fetch_all::<ColumnRow>()
                    .await
                    .context("failed to inspect the migration lock table")
            })
            .await?;
        if !columns.is_empty() && !columns.iter().any(|column| column.name == "owner") {
            warn!(
                target: "sentinel::clickhouse",
                "replacing the legacy {} lock table (no owner column)",
                LOCK_TABLE
            );
            self.timed("drop legacy lock table", async {
                self.bootstrap
                    .query("DROP TABLE IF EXISTS ?.?")
                    .bind(Identifier(&self.database))
                    .bind(Identifier(LOCK_TABLE))
                    .execute()
                    .await
                    .context("failed to drop the legacy migration lock table")
            })
            .await?;
        } else if let Some(updated_at) = columns.iter().find(|column| column.name == "updated_at")
            && !updated_at.type_name.starts_with("DateTime64(9")
        {
            // Older releases used millisecond precision, which lets two
            // claims in the same millisecond tie in ReplacingMergeTree. Raise
            // it to nanoseconds; owner is the query-side tie-breaker.
            warn!(
                target: "sentinel::clickhouse",
                "upgrading {} lock timestamp precision from {} to DateTime64(9)",
                LOCK_TABLE,
                updated_at.type_name
            );
            self.timed("upgrade lock table", async {
                self.bootstrap
                    .query(
                        "ALTER TABLE ?.? MODIFY COLUMN \
                         updated_at DateTime64(9, 'UTC') DEFAULT now64(9)",
                    )
                    .bind(Identifier(&self.database))
                    .bind(Identifier(LOCK_TABLE))
                    .execute()
                    .await
                    .context("failed to upgrade the migration lock timestamp precision")
            })
            .await?;
        }

        self.timed("create lock table", async {
            self.bootstrap
                .query(
                    "CREATE TABLE IF NOT EXISTS ?.? \
                     (name String, owner String, updated_at DateTime64(9, 'UTC') DEFAULT now64(9)) \
                     ENGINE = ReplacingMergeTree(updated_at) ORDER BY name",
                )
                .bind(Identifier(&self.database))
                .bind(Identifier(LOCK_TABLE))
                .execute()
                .await
                .context("CREATE TABLE for the migration lock failed")
        })
        .await
    }

    /// Newest lock row, if the table has one. `age_ms` is computed by
    /// ClickHouse (`now64()` minus `updated_at`), so a skewed Sentinel clock
    /// cannot make a live lock look expired.
    async fn current_lock(&self) -> Result<Option<LockRow>> {
        let rows = self
            .timed("inspect migration lock", async {
                self.bootstrap
                    .query(
                        "SELECT owner, toUnixTimestamp64Milli(now64(9, 'UTC')) \
                                - toUnixTimestamp64Milli(updated_at) AS age_ms \
                         FROM ?.? FINAL WHERE name = ? \
                         ORDER BY updated_at DESC, owner DESC LIMIT 1",
                    )
                    .bind(Identifier(&self.database))
                    .bind(Identifier(LOCK_TABLE))
                    .bind(LOCK_NAME)
                    .fetch_all::<LockRow>()
                    .await
                    .context("failed to inspect the migration lock")
            })
            .await?;
        Ok(rows.into_iter().next())
    }

    async fn insert_lock(&self, token: &str) -> Result<()> {
        self.timed("publish migration lock", async {
            self.bootstrap
                .query(
                    "INSERT INTO ?.? (name, owner, updated_at) \
                     VALUES (?, ?, now64(9, 'UTC'))",
                )
                .bind(Identifier(&self.database))
                .bind(Identifier(LOCK_TABLE))
                .bind(LOCK_NAME)
                .bind(token)
                .execute()
                .await
                .context("failed to publish the migration lock claim")
        })
        .await
    }

    /// Poll `FINAL` until the just-published claim is visible.
    ///
    /// Returns `true` when the newest row is ours, `false` when another owner
    /// won or the claim did not become visible within the short window (the
    /// caller then continues the outer wait loop).
    async fn await_lock_claim(&self, token: &str) -> Result<bool> {
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(LOCK_CLAIM_TIMEOUT_MILLIS);
        loop {
            if let Some(lock) = self.current_lock().await?
                && lock.owner == token
                && !lock_expired(lock.age_ms, LOCK_TTL_SECS)
            {
                return Ok(true);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            tokio::time::sleep(std::time::Duration::from_millis(LOCK_CLAIM_POLL_MILLIS)).await;
        }
    }

    /// Delete lock rows older than the TTL. The cutoff is computed by
    /// ClickHouse (`now64()`), never from the Sentinel host clock.
    async fn purge_expired_lock(&self) -> Result<()> {
        self.timed("purge expired migration lock", async {
            self.bootstrap
                .query(
                    "DELETE FROM ?.? WHERE name = ? \
                     AND updated_at < now64(9, 'UTC') - toIntervalSecond(?)",
                )
                .bind(Identifier(&self.database))
                .bind(Identifier(LOCK_TABLE))
                .bind(LOCK_NAME)
                .bind(LOCK_TTL_SECS)
                .execute()
                .await
                .context("failed to purge an expired migration lock")
        })
        .await
    }

    /// Extend our lease, refusing to continue if another owner took over.
    async fn refresh_lock(&self, token: &str) -> Result<()> {
        match self.current_lock().await? {
            Some(lock) if lock.owner == token => self.insert_lock(token).await,
            Some(lock) => anyhow::bail!(
                "migration lock was taken over by {} while this process still needed it",
                lock.owner
            ),
            None => anyhow::bail!("migration lock disappeared during migration"),
        }
    }

    /// Release only our own lock row; a takeover by another process is left
    /// untouched.
    async fn release_migration_lock(&self, token: &str) -> Result<()> {
        release_lock_once(
            &self.bootstrap,
            &self.database,
            token,
            self.operation_timeout,
        )
        .await
    }

    /// Spawn a task that releases the lock if the migration future is
    /// cancelled before it can release normally.
    fn spawn_release_guard(&self, token: &str) -> tokio::sync::oneshot::Sender<()> {
        let (disarm, cancelled) = tokio::sync::oneshot::channel();
        let client = self.bootstrap.clone();
        let database = self.database.clone();
        let token = token.to_owned();
        let timeout = self.operation_timeout;

        tokio::spawn(async move {
            if cancelled.await.is_ok() {
                return;
            }
            // The HTTP insert may still be executing on the server when the
            // future is cancelled. Give it time to land, then keep deleting
            // our token for a short window: a single delete can run before a
            // late insert and leak its row.
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut delay = std::time::Duration::from_millis(500);
            loop {
                if let Err(err) = release_lock_once(&client, &database, &token, timeout).await {
                    warn!(
                        target: "sentinel::clickhouse",
                        "cannot release the migration lock after cancellation ({err:#}); retrying"
                    );
                }
                if std::time::Instant::now() >= deadline {
                    warn!(
                        target: "sentinel::clickhouse",
                        "giving up on the cancelled migration lock after 10s; it will expire"
                    );
                    return;
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(std::time::Duration::from_secs(2));
            }
        });

        disarm
    }

    /// Names of the tables in the configured database, sorted.
    pub async fn list_tables(&self) -> Result<Vec<String>> {
        let rows = self
            .timed("list tables", async {
                self.bootstrap
                    .query("SELECT name FROM system.tables WHERE database = ? ORDER BY name")
                    .bind(self.database.as_str())
                    .fetch_all::<TableRow>()
                    .await
                    .context("failed to list ClickHouse tables")
            })
            .await?;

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
        self.timed("create database", async {
            self.bootstrap
                .query("CREATE DATABASE IF NOT EXISTS ?")
                .bind(Identifier(&self.database))
                .execute()
                .await
                .with_context(|| format!("failed to create ClickHouse database {}", self.database))
        })
        .await
    }

    async fn ensure_migrations_table(&self) -> Result<()> {
        // ReplacingMergeTree deduplicates the bookkeeping row when two
        // processes race to record the same file. Databases created before
        // this change keep MergeTree; `applied_migrations` reads DISTINCT, so
        // duplicate rows are harmless either way.
        self.timed("create schema_migrations", async {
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
        })
        .await
    }

    async fn applied_migrations(&self) -> Result<Vec<String>> {
        let rows = self
            .timed("read applied migrations", async {
                self.bootstrap
                    .query("SELECT DISTINCT version FROM ?.schema_migrations")
                    .bind(Identifier(&self.database))
                    .fetch_all::<MigrationRow>()
                    .await
                    .with_context(|| {
                        format!("failed to read applied migrations from {}", self.database)
                    })
            })
            .await?;

        Ok(rows.into_iter().map(|row| row.version).collect())
    }
}

/// Release the lock row owned by `token`. Deleting nothing is success.
async fn release_lock_once(
    client: &clickhouse::Client,
    database: &str,
    token: &str,
    timeout: Duration,
) -> Result<()> {
    let release = async {
        client
            .query("DELETE FROM ?.? WHERE name = ? AND owner = ?")
            .bind(Identifier(database))
            .bind(Identifier(LOCK_TABLE))
            .bind(LOCK_NAME)
            .bind(token)
            .execute()
            .await
            .context("failed to release the migration lock")
    };
    match tokio::time::timeout(timeout, release).await {
        Ok(result) => result,
        Err(_) => Err(anyhow!(
            "failed to release the migration lock: timed out after {} ms",
            timeout.as_millis()
        )),
    }
}

/// One row of `system.columns`.
#[derive(clickhouse::Row, Deserialize)]
struct ColumnRow {
    name: String,
    #[serde(rename = "type")]
    type_name: String,
}

/// One row of `<database>.schema_migrations_lock`.
#[derive(clickhouse::Row, Deserialize)]
struct LockRow {
    owner: String,
    /// Milliseconds between ClickHouse's `now64()` and `updated_at`.
    age_ms: i64,
}

/// A unique-enough owner token: process id plus a nanosecond timestamp.
fn lock_token() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    format!("{}-{nanos:x}", std::process::id())
}

/// Whether a lock row whose ClickHouse-computed age is `age_ms` is older than
/// `ttl_secs`. A negative age (row timestamp in the future) is not expired.
fn lock_expired(age_ms: i64, ttl_secs: u64) -> bool {
    let ttl_ms = i64::try_from(ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    age_ms > ttl_ms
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
    fn lock_expiry_uses_the_ttl_and_tolerates_clock_skew() {
        assert!(!lock_expired(0, 300));
        assert!(!lock_expired(300_000, 300)); // exactly at the TTL
        assert!(lock_expired(300_001, 300));
        assert!(!lock_expired(-5_000, 300)); // row timestamp in the future
    }

    #[test]
    fn lock_tokens_differ_between_calls() {
        let first = lock_token();
        let second = lock_token();
        assert_ne!(first, second);
        assert!(first.contains('-'));
    }
}
