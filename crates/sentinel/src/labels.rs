//! Alert signature Chinese labels (B-layer mapping).
//!
//! SQLite table `signature_labels` maps `(signature_id, signature)` to a
//! Chinese label. The pair is the key: the same SID may appear with different
//! signature texts across rule revisions, so a label only applies when both
//! the SID and the exact original text match.
//!
//! [`SignatureLabels`] keeps the whole table in an `ArcSwap` map. Reads are
//! lock-free; [`spawn_refresh_loop`] re-reads the table every 15 seconds so
//! operator edits, imports and clears take effect without a restart.
//!
//! The seed file [`SEED_TSV`] is embedded in the binary
//! (`deploy/labels/signature_zh.tsv`). [`ensure_seed_imported`] runs right
//! after SQLite migrations: if the marker table has no `seed_imported` row
//! and `signature_labels` is empty, the seed is imported and the marker is
//! written. The marker keeps the seed from coming back after an operator
//! clears the table.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use arc_swap::ArcSwap;
use serde::Serialize;
use sqlx::{Row, SqlitePool};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use tracing::{debug, info, warn};

/// Embedded seed mapping file (`deploy/labels/signature_zh.tsv`).
pub const SEED_TSV: &str = include_str!("../../../deploy/labels/signature_zh.tsv");

/// Refresh interval for [`spawn_refresh_loop`].
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// Maximum accepted size of a labels TSV input (4 MiB).
pub const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted number of physical lines in a labels TSV input.
pub const MAX_IMPORT_LINES: usize = 10_000;

/// Marker key written to `signature_label_meta` once the seed step ran.
pub const SEED_MARKER_KEY: &str = "seed_imported";
const SEED_MARKER_VALUE: &str = "1";
const SHUTDOWN_WAIT: Duration = Duration::from_secs(1);

/// Where a `signature_labels` row came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelSource {
    /// Embedded seed file.
    Seed,
    /// Operator edit.
    Manual,
    /// Imported from a file with `sentinel labels import --file`.
    Import,
}

impl LabelSource {
    /// Database value stored in `signature_labels.source`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            LabelSource::Seed => "seed",
            LabelSource::Manual => "manual",
            LabelSource::Import => "import",
        }
    }
}

impl fmt::Display for LabelSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LabelSource {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "seed" => Ok(LabelSource::Seed),
            "manual" => Ok(LabelSource::Manual),
            "import" => Ok(LabelSource::Import),
            other => Err(format!(
                "unknown label source {other:?}; expected seed, manual or import"
            )),
        }
    }
}

/// One parsed TSV mapping row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelEntry {
    /// Suricata signature id.
    pub signature_id: i64,
    /// Exact original signature text.
    pub signature: String,
    /// Chinese label.
    pub label_zh: String,
}

/// One row of `signature_labels`, as printed by `sentinel labels list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureLabelRow {
    /// Row id.
    pub id: i64,
    /// Suricata signature id.
    pub signature_id: i64,
    /// Exact original signature text.
    pub signature: String,
    /// Chinese label.
    pub label_zh: String,
    /// `seed`, `manual` or `import`.
    pub source: String,
    /// Insert time, UTC RFC 3339.
    pub created_at: String,
    /// Last update time, UTC RFC 3339.
    pub updated_at: String,
}

/// Result of an import run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportStats {
    /// Number of validated rows in the input.
    pub total: usize,
    /// Rows actually inserted or updated (`0` for ignored duplicates).
    pub changed: u64,
}

/// Parse the tab-separated seed/import format.
///
/// Blank lines and lines starting with `#` are ignored. Every other line must
/// contain exactly three tab-separated columns: `signature_id`, `signature`,
/// `label_zh`. The SID must be a non-negative integer no greater than
/// `u32::MAX` (the type used by alerts); signature and label must be non-empty
/// and contain no control characters (including NUL, tab and CR/LF). The
/// input is limited to [`MAX_IMPORT_BYTES`] bytes and [`MAX_IMPORT_LINES`]
/// physical lines. The first invalid line stops parsing with its 1-based line
/// number in the error message.
///
/// # Errors
///
/// Returns the validation message for malformed or oversized input.
pub fn parse_tsv(text: &str) -> std::result::Result<Vec<LabelEntry>, String> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "TSV is too large: {} bytes (limit {} bytes)",
            text.len(),
            MAX_IMPORT_BYTES
        ));
    }
    let line_count = text.lines().count();
    if line_count > MAX_IMPORT_LINES {
        return Err(format!(
            "TSV has too many lines: {line_count} (limit {MAX_IMPORT_LINES})"
        ));
    }
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = line.split('\t').collect();
        if columns.len() != 3 {
            return Err(format!(
                "line {line_no}: expected 3 tab-separated columns (signature_id, signature, label_zh), got {}",
                columns.len()
            ));
        }
        for (field, value) in [
            ("signature_id", columns[0]),
            ("signature", columns[1]),
            ("label_zh", columns[2]),
        ] {
            if let Some(control) = value.chars().find(|ch| ch.is_control()) {
                return Err(format!(
                    "line {line_no}: {field} must not contain control characters (found U+{:04X})",
                    control as u32
                ));
            }
        }
        let signature_id = columns[0].trim().parse::<i64>().map_err(|_| {
            let shown = if columns[0].chars().count() > 64 {
                let mut value: String = columns[0].chars().take(61).collect();
                value.push_str("...");
                value
            } else {
                columns[0].to_owned()
            };
            format!("line {line_no}: signature_id {shown:?} is not an integer")
        })?;
        if signature_id < 0 {
            return Err(format!("line {line_no}: signature_id must not be negative"));
        }
        if signature_id > i64::from(u32::MAX) {
            return Err(format!(
                "line {line_no}: signature_id {signature_id} exceeds u32::MAX ({})",
                u32::MAX
            ));
        }
        let signature = columns[1].trim();
        if signature.is_empty() {
            return Err(format!("line {line_no}: signature must not be empty"));
        }
        let label_zh = columns[2].trim();
        if label_zh.is_empty() {
            return Err(format!("line {line_no}: label_zh must not be empty"));
        }
        entries.push(LabelEntry {
            signature_id,
            signature: signature.to_owned(),
            label_zh: label_zh.to_owned(),
        });
    }
    Ok(entries)
}

/// Insert (or with `overwrite`, update) label rows inside one transaction.
///
/// Every value is bound with a placeholder; no SQL is built from input text.
///
/// # Errors
///
/// Returns an error when SQLite rejects a statement or the commit fails.
pub async fn import_entries(
    pool: &SqlitePool,
    entries: &[LabelEntry],
    overwrite: bool,
    source: LabelSource,
) -> Result<ImportStats> {
    let mut tx = pool
        .begin()
        .await
        .context("cannot begin signature_labels transaction")?;
    let mut changed = 0u64;
    for entry in entries {
        let result = if overwrite {
            sqlx::query(
                "INSERT INTO signature_labels \
                 (signature_id, signature, label_zh, source, updated_at) \
                 VALUES (?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) \
                 ON CONFLICT (signature_id, signature) DO UPDATE SET \
                 label_zh = excluded.label_zh, source = excluded.source, \
                 updated_at = excluded.updated_at",
            )
            .bind(entry.signature_id)
            .bind(&entry.signature)
            .bind(&entry.label_zh)
            .bind(source.as_str())
            .execute(&mut *tx)
            .await
            .context("cannot upsert signature_labels row")?
        } else {
            sqlx::query(
                "INSERT OR IGNORE INTO signature_labels \
                 (signature_id, signature, label_zh, source) VALUES (?, ?, ?, ?)",
            )
            .bind(entry.signature_id)
            .bind(&entry.signature)
            .bind(&entry.label_zh)
            .bind(source.as_str())
            .execute(&mut *tx)
            .await
            .context("cannot insert signature_labels row")?
        };
        changed += result.rows_affected();
    }
    tx.commit()
        .await
        .context("cannot commit signature_labels transaction")?;
    Ok(ImportStats {
        total: entries.len(),
        changed,
    })
}

/// Import the embedded seed when the database has never run the seed step.
///
/// Called by [`crate::store::SqliteStore::migrate`] after migrations. When the
/// `seed_imported` marker is absent and `signature_labels` is empty, the seed
/// is imported with source `seed`; when the marker is absent but the table
/// already holds rows (for example an upgraded database), only the marker is
/// written. Either way a later `clear` is not undone by a restart.
///
/// # Errors
///
/// Returns an error when SQLite cannot be read or written; the embedded seed
/// failing to parse is also an error because that would be a build defect.
pub async fn ensure_seed_imported(pool: &SqlitePool) -> Result<bool> {
    let existing: Option<String> =
        sqlx::query_scalar("SELECT value FROM signature_label_meta WHERE key = ?")
            .bind(SEED_MARKER_KEY)
            .fetch_optional(pool)
            .await
            .context("cannot read signature_label_meta")?;
    if existing.is_some() {
        return Ok(false);
    }

    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM signature_labels")
        .fetch_one(pool)
        .await
        .context("cannot count signature_labels rows")?;
    let imported = if count == 0 {
        let entries = parse_tsv(SEED_TSV)
            .map_err(|message| anyhow!("embedded signature label seed is invalid: {message}"))?;
        let stats = import_entries(pool, &entries, false, LabelSource::Seed).await?;
        info!(
            target: "sentinel::labels",
            "imported {} embedded signature labels ({} rows written)",
            stats.total, stats.changed
        );
        true
    } else {
        false
    };

    sqlx::query(
        "INSERT INTO signature_label_meta (key, value, updated_at) \
         VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value, \
         updated_at = excluded.updated_at",
    )
    .bind(SEED_MARKER_KEY)
    .bind(SEED_MARKER_VALUE)
    .execute(pool)
    .await
    .context("cannot write signature_label_meta marker")?;
    Ok(imported)
}

/// Read every label row.
///
/// # Errors
///
/// Returns an error when SQLite rejects the query.
pub async fn list_rows(pool: &SqlitePool) -> Result<Vec<SignatureLabelRow>> {
    let rows = sqlx::query(
        "SELECT id, signature_id, signature, label_zh, source, created_at, updated_at \
         FROM signature_labels ORDER BY signature_id ASC, signature ASC, id ASC",
    )
    .fetch_all(pool)
    .await
    .context("cannot read signature_labels")?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(SignatureLabelRow {
            id: row.try_get("id").context("decode signature_labels.id")?,
            signature_id: row
                .try_get("signature_id")
                .context("decode signature_labels.signature_id")?,
            signature: row
                .try_get("signature")
                .context("decode signature_labels.signature")?,
            label_zh: row
                .try_get("label_zh")
                .context("decode signature_labels.label_zh")?,
            source: row
                .try_get("source")
                .context("decode signature_labels.source")?,
            created_at: row
                .try_get("created_at")
                .context("decode signature_labels.created_at")?,
            updated_at: row
                .try_get("updated_at")
                .context("decode signature_labels.updated_at")?,
        });
    }
    Ok(out)
}

/// Delete label rows, optionally limited to one source.
///
/// # Errors
///
/// Returns an error when SQLite rejects the delete.
pub async fn clear_rows(pool: &SqlitePool, source: Option<LabelSource>) -> Result<u64> {
    let result = if let Some(source) = source {
        sqlx::query("DELETE FROM signature_labels WHERE source = ?")
            .bind(source.as_str())
            .execute(pool)
            .await
    } else {
        sqlx::query("DELETE FROM signature_labels")
            .execute(pool)
            .await
    }
    .context("cannot clear signature_labels")?;
    Ok(result.rows_affected())
}

async fn load_map(pool: &SqlitePool) -> Result<HashMap<(i64, String), String>> {
    let rows = sqlx::query("SELECT signature_id, signature, label_zh FROM signature_labels")
        .fetch_all(pool)
        .await
        .context("cannot read signature_labels")?;
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        let signature_id: i64 = row
            .try_get("signature_id")
            .context("decode signature_labels.signature_id")?;
        let signature: String = row
            .try_get("signature")
            .context("decode signature_labels.signature")?;
        let label_zh: String = row
            .try_get("label_zh")
            .context("decode signature_labels.label_zh")?;
        if signature.is_empty() || label_zh.is_empty() {
            continue;
        }
        map.insert((signature_id, signature), label_zh);
    }
    Ok(map)
}

/// In-memory signature label cache, hot-swappable through `ArcSwap`.
#[derive(Debug)]
pub struct SignatureLabels {
    map: ArcSwap<HashMap<(i64, String), String>>,
}

impl SignatureLabels {
    /// An empty cache; every lookup misses.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            map: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    /// Shared empty cache, for tests and degraded startup.
    #[must_use]
    pub fn empty_shared() -> Arc<Self> {
        Arc::new(Self::empty())
    }

    /// Load the cache from SQLite.
    ///
    /// # Errors
    ///
    /// Returns an error when the table cannot be read.
    pub async fn load(pool: &SqlitePool) -> Result<Self> {
        let map = load_map(pool).await?;
        Ok(Self {
            map: ArcSwap::from_pointee(map),
        })
    }

    /// Replace the map with a fresh read, returning the number of rows loaded.
    ///
    /// # Errors
    ///
    /// Returns an error when the table cannot be read; the old map stays
    /// active in that case.
    pub async fn force_load(&self, pool: &SqlitePool) -> Result<usize> {
        let map = load_map(pool).await?;
        let len = map.len();
        self.map.store(Arc::new(map));
        Ok(len)
    }

    /// Re-read the table and swap the map if it changed.
    ///
    /// Returns `true` when the cache was updated.
    ///
    /// # Errors
    ///
    /// Returns an error when the table cannot be read; the old map stays
    /// active in that case.
    pub async fn refresh(&self, pool: &SqlitePool) -> Result<bool> {
        let map = load_map(pool).await?;
        if self.map.load().as_ref() != &map {
            self.map.store(Arc::new(map));
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Number of cached label rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.load().len()
    }

    /// Whether the cache contains no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.load().is_empty()
    }

    /// Look up the Chinese label by the exact `(signature_id, signature)` key.
    ///
    /// An empty signature always misses.
    #[must_use]
    pub fn signature_zh(&self, signature_id: u32, signature: &str) -> Option<String> {
        if signature.is_empty() {
            return None;
        }
        let key = (i64::from(signature_id), signature.to_owned());
        self.map.load().get(&key).cloned()
    }
}

/// Re-read `signature_labels` every [`REFRESH_INTERVAL`] until shutdown.
pub fn spawn_refresh_loop(
    labels: Arc<SignatureLabels>,
    pool: SqlitePool,
    mut stop: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *stop.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                () = sleep(REFRESH_INTERVAL) => {
                    match labels.refresh(&pool).await {
                        Ok(true) => info!(
                            target: "sentinel::labels",
                            "signature_labels changed; using the new Chinese labels"
                        ),
                        Ok(false) => {}
                        Err(err) => warn!(
                            target: "sentinel::labels",
                            "cannot reload signature_labels: {err:#}"
                        ),
                    }
                }
            }
        }
        debug!(target: "sentinel::labels", "signature label refresh loop stopped");
    })
}

/// Wait for a refresh task to stop, aborting it after [`SHUTDOWN_WAIT`].
pub async fn shutdown_refresh_loop(mut task: tokio::task::JoinHandle<()>) {
    match timeout(SHUTDOWN_WAIT, &mut task).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => warn!(
            target: "sentinel::labels",
            "signature label refresh task ended abnormally: {err}"
        ),
        Err(_) => {
            task.abort();
            let _ = task.await;
        }
    }
}
