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
//! after SQLite migrations and compares the `seed_imported` marker with
//! [`SEED_VERSION`]: a missing or older marker imports the current seed
//! (inserting new rows and refreshing existing `seed` rows, never touching
//! `manual`/`import` rows) and writes the version. Once the marker equals the
//! current version, an operator `clear` is not undone by a restart.
//!
//! Signatures produced by fixed rule templates (ThreatFox, SSLBL, URLhaus,
//! Feodo, IPsum) are translated at lookup time by [`translate_signature`]
//! when the exact SQLite pair misses.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use arc_swap::ArcSwap;
use regex::Regex;
use serde::Serialize;
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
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
/// Current embedded seed revision. Bump this whenever `SEED_TSV` changes so
/// upgraded databases re-import new rows and refresh still-seed rows; existing
/// `manual`/`import` rows are never overwritten.
///
/// The marker stores this version string, not a boolean. Older databases may
/// still hold the legacy value `"1"` from migration 0005's original comment;
/// any value other than the current version is treated as needing an upgrade.
/// Migration 0005's file is intentionally left byte-for-byte unchanged because
/// sqlx checksums migration files (comments included) against
/// `_sqlx_migrations`.
pub const SEED_VERSION: &str = "2";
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

/// Insert new seed rows and refresh existing `source='seed'` rows in one
/// transaction. Rows owned by an operator (`manual`/`import`) are left
/// untouched, and unchanged seed rows are not counted as changed.
async fn upsert_seed_entries(
    tx: &mut Transaction<'_, Sqlite>,
    entries: &[LabelEntry],
) -> Result<u64> {
    let mut changed = 0u64;
    for entry in entries {
        let result = sqlx::query(
            "INSERT INTO signature_labels \
             (signature_id, signature, label_zh, source) VALUES (?, ?, ?, ?) \
             ON CONFLICT (signature_id, signature) DO UPDATE SET \
             label_zh = excluded.label_zh, \
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') \
             WHERE signature_labels.source = 'seed' \
             AND signature_labels.label_zh <> excluded.label_zh",
        )
        .bind(entry.signature_id)
        .bind(&entry.signature)
        .bind(&entry.label_zh)
        .bind(LabelSource::Seed.as_str())
        .execute(&mut **tx)
        .await
        .context("cannot upsert signature_labels seed row")?;
        changed += result.rows_affected();
    }
    Ok(changed)
}

/// Import the embedded seed unless `seed_imported` already holds
/// [`SEED_VERSION`].
///
/// Called by [`crate::store::SqliteStore::migrate`] after migrations. When the
/// marker is missing or records an older seed version, new seed entries are
/// inserted, existing `source='seed'` entries are refreshed to the current
/// label, and all other rows (including `manual`/`import` rows) are kept; the
/// marker is then updated to [`SEED_VERSION`]. Everything happens in one
/// transaction. Once the marker matches the current version, an operator
/// `clear` is not undone by a restart.
///
/// Returns `true` when at least one seed row was inserted or updated.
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
    if existing.as_deref() == Some(SEED_VERSION) {
        return Ok(false);
    }

    let entries = parse_tsv(SEED_TSV)
        .map_err(|message| anyhow!("embedded signature label seed is invalid: {message}"))?;
    let mut tx = pool
        .begin()
        .await
        .context("cannot begin signature_labels seed transaction")?;
    let changed = upsert_seed_entries(&mut tx, &entries).await?;
    sqlx::query(
        "INSERT INTO signature_label_meta (key, value, updated_at) \
         VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value, \
         updated_at = excluded.updated_at",
    )
    .bind(SEED_MARKER_KEY)
    .bind(SEED_VERSION)
    .execute(&mut *tx)
    .await
    .context("cannot write signature_label_meta marker")?;
    tx.commit()
        .await
        .context("cannot commit signature_labels seed transaction")?;
    if changed > 0 {
        info!(
            target: "sentinel::labels",
            "imported embedded signature labels version {SEED_VERSION} \
             ({} entries, {changed} rows written)",
            entries.len()
        );
    }
    Ok(changed > 0)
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

static THREATFOX_SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^ThreatFox (?:(.+?) )?(botnet C2 traffic|payload delivery|credit card skimming) \((ip:port|domain|url) - confidence level: (\d{1,3})%\)$",
    )
    .expect("ThreatFox signature template regex")
});
static SSLBL_SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^SSLBL: Malicious SSL certificate detected \((.+)\)$")
        .expect("SSLBL signature template regex")
});
static URLHAUS_SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^URLhaus Known malware download URL detected \((\d+)\)$")
        .expect("URLhaus signature template regex")
});
static FEODO_SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Feodo Tracker C2 (\S+) \((online|offline)\) (.+)$")
        .expect("Feodo signature template regex")
});

fn strip_ascii_suffix<'a>(content: &'a str, lower: &str, suffix: &str) -> Option<&'a str> {
    if lower.ends_with(suffix) {
        Some(&content[..content.len() - suffix.len()])
    } else {
        None
    }
}

/// Translate a signature that follows one of the fixed feed rule templates.
///
/// Returns `None` for signatures that do not match a known template; callers
/// fall back to the original English signature. The output never contains the
/// upstream feed brand names (`ThreatFox`, `SSLBL`, `URLhaus`, `Feodo`,
/// `IPsum`) and keeps only technical family names and indicator types.
#[must_use]
pub fn translate_signature(signature: &str) -> Option<String> {
    if signature == "IPsum listed scanner or abusive host" {
        return Some("IP 情报：已知扫描或滥用主机".to_owned());
    }

    if let Some(caps) = THREATFOX_SIGNATURE.captures(signature) {
        let family = caps
            .get(1)
            .map(|value| value.as_str())
            .filter(|value| !value.is_empty());
        let action = match caps.get(2)?.as_str() {
            "botnet C2 traffic" => "僵尸网络 C2 通信",
            "payload delivery" => "载荷投递",
            "credit card skimming" => "信用卡盗刷",
            _ => return None,
        };
        let ioc = match caps.get(3)?.as_str() {
            "ip:port" => "IP:端口",
            "domain" => "域名",
            "url" => "URL",
            _ => return None,
        };
        let confidence = caps.get(4)?.as_str();
        return Some(match family {
            Some(family) if family.eq_ignore_ascii_case("Unknown malware") => {
                format!("恶意软件情报：未知恶意软件{action}（{ioc}，置信度 {confidence}%）")
            }
            Some(family) => {
                format!("恶意软件情报：{family} {action}（{ioc}，置信度 {confidence}%）")
            }
            None => format!("恶意软件情报：{action}（{ioc}，置信度 {confidence}%）"),
        });
    }

    if let Some(caps) = SSLBL_SIGNATURE.captures(signature) {
        let content = caps.get(1)?.as_str();
        let lower = content.to_ascii_lowercase();
        let translated = if let Some(base) = strip_ascii_suffix(content, &lower, " c&c") {
            if base.is_empty() {
                "命令与控制".to_owned()
            } else {
                format!("{base} 命令与控制")
            }
        } else if let Some(base) = strip_ascii_suffix(content, &lower, " mitm") {
            if base.is_empty() {
                "中间人攻击".to_owned()
            } else {
                format!("{base} 中间人攻击")
            }
        } else if let Some(base) = strip_ascii_suffix(content, &lower, " malware distribution") {
            if base.is_empty() {
                "恶意软件分发".to_owned()
            } else {
                format!("{base} 恶意软件分发")
            }
        } else if lower == "malware distribution" {
            "恶意软件分发".to_owned()
        } else if lower == "c&c" {
            "命令与控制".to_owned()
        } else if lower == "mitm" {
            "中间人攻击".to_owned()
        } else {
            content.to_owned()
        };
        return Some(format!("恶意 SSL 证书：{translated}"));
    }

    if let Some(caps) = URLHAUS_SIGNATURE.captures(signature) {
        let id = caps.get(1)?.as_str();
        return Some(format!("已知恶意软件下载链接（编号 {id}）"));
    }

    if let Some(caps) = FEODO_SIGNATURE.captures(signature) {
        let ip = caps.get(1)?.as_str();
        let status = match caps.get(2)?.as_str() {
            "online" => "在线",
            "offline" => "离线",
            _ => return None,
        };
        let malware = caps.get(3)?.as_str();
        return Some(format!(
            "恶意软件情报：C2 服务器 {ip}（{status}，{malware}）"
        ));
    }

    None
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

    /// Look up the Chinese label strictly from the SQLite map by the exact
    /// `(signature_id, signature)` key, without the fixed-template fallback.
    ///
    /// Kept separate for search paths that must stay cheap for many rows
    /// (no template regex work). An empty signature always misses.
    #[must_use]
    pub fn exact_signature_zh(&self, signature_id: u32, signature: &str) -> Option<String> {
        if signature.is_empty() {
            return None;
        }
        let key = (i64::from(signature_id), signature.to_owned());
        self.map.load().get(&key).cloned()
    }

    /// Look up the Chinese label by the exact `(signature_id, signature)` key,
    /// falling back to [`translate_signature`] for fixed feed rule templates
    /// and to built-in labels for fixed behavior-detection and protocol
    /// anomaly signatures.
    ///
    /// An empty signature always misses.
    #[must_use]
    pub fn signature_zh(&self, signature_id: u32, signature: &str) -> Option<String> {
        self.exact_signature_zh(signature_id, signature)
            .or_else(|| translate_signature(signature))
            .or_else(|| builtin_behavior_signature_zh(signature_id, signature))
            .or_else(|| builtin_anomaly_signature_zh(signature_id, signature))
    }
}

/// Fixed behavior signatures whose text is already Chinese. Returning the
/// signature text from [`SignatureLabels::signature_zh`] gives the API a
/// non-null `signature_zh` without adding operator-overwritable SQLite seed
/// rows or touching upstream rule brands.
const BUILTIN_BEHAVIOR_SIGNATURES: [(u32, &str); 11] = [
    (9_100_001, "行为检测：周期性信标通信"),
    (9_100_002, "行为检测：DNS 隧道或隐蔽信道"),
    (9_100_003, "行为检测：疑似加密货币挖矿通信"),
    (9_100_004, "行为检测：内网新主机首次发现"),
    (9_100_005, "行为检测：内网新服务首次发现"),
    (9_100_006, "行为检测：端口或主机扫描"),
    (9_100_007, "行为检测：新增域名"),
    (9_100_008, "行为检测：新增外联 ASN"),
    (9_100_009, "行为检测：新增 TLS 指纹"),
    (9_100_010, "行为检测：自签证书"),
    (9_100_011, "行为检测：长连接大流量外传"),
];

fn builtin_behavior_signature_zh(signature_id: u32, signature: &str) -> Option<String> {
    BUILTIN_BEHAVIOR_SIGNATURES
        .iter()
        .find(|(id, text)| *id == signature_id && *text == signature)
        .map(|(_, text)| (*text).to_owned())
}

/// Fixed protocol anomaly signatures are already Chinese. The signature id
/// range plus the fixed prefix keep the fallback from matching unrelated
/// operator labels or upstream rules.
fn builtin_anomaly_signature_zh(signature_id: u32, signature: &str) -> Option<String> {
    if (crate::anomaly::SID_MIN..=crate::anomaly::SID_MAX).contains(&signature_id)
        && signature.starts_with(crate::anomaly::SIGNATURE_PREFIX)
    {
        Some(signature.to_owned())
    } else {
        None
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_threatfox_template_variants() {
        for (signature, expected) in [
            (
                "ThreatFox NetSupportManager RAT botnet C2 traffic \
                 (ip:port - confidence level: 99%)",
                "恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 99%）",
            ),
            (
                "ThreatFox botnet C2 traffic (domain - confidence level: 100%)",
                "恶意软件情报：僵尸网络 C2 通信（域名，置信度 100%）",
            ),
            (
                "ThreatFox Unknown malware payload delivery \
                 (url - confidence level: 85%)",
                "恶意软件情报：未知恶意软件载荷投递（URL，置信度 85%）",
            ),
            (
                "ThreatFox Loki (Mythic) botnet C2 traffic \
                 (ip:port - confidence level: 75%)",
                "恶意软件情报：Loki (Mythic) 僵尸网络 C2 通信（IP:端口，置信度 75%）",
            ),
            (
                "ThreatFox credit card skimming (domain - confidence level: 100%)",
                "恶意软件情报：信用卡盗刷（域名，置信度 100%）",
            ),
            (
                "ThreatFox Hermes (Stealer) credit card skimming \
                 (url - confidence level: 80%)",
                "恶意软件情报：Hermes (Stealer) 信用卡盗刷（URL，置信度 80%）",
            ),
        ] {
            assert_eq!(
                translate_signature(signature).as_deref(),
                Some(expected),
                "{signature}"
            );
        }
    }

    #[test]
    fn translates_sslbl_template_variants() {
        for (signature, expected) in [
            (
                "SSLBL: Malicious SSL certificate detected (Amadey C&C)",
                "恶意 SSL 证书：Amadey 命令与控制",
            ),
            (
                "SSLBL: Malicious SSL certificate detected (Vawtrak MITM)",
                "恶意 SSL 证书：Vawtrak 中间人攻击",
            ),
            (
                "SSLBL: Malicious SSL certificate detected \
                 (NetSupport RAT malware distribution)",
                "恶意 SSL 证书：NetSupport RAT 恶意软件分发",
            ),
            (
                "SSLBL: Malicious SSL certificate detected (Malware distribution)",
                "恶意 SSL 证书：恶意软件分发",
            ),
            (
                "SSLBL: Malicious SSL certificate detected (QuasarRAT)",
                "恶意 SSL 证书：QuasarRAT",
            ),
            (
                "SSLBL: Malicious SSL certificate detected (Sinkhole)",
                "恶意 SSL 证书：Sinkhole",
            ),
            (
                "SSLBL: Malicious SSL certificate detected (FIN7)",
                "恶意 SSL 证书：FIN7",
            ),
        ] {
            assert_eq!(
                translate_signature(signature).as_deref(),
                Some(expected),
                "{signature}"
            );
        }
    }

    #[test]
    fn translates_urlhaus_feodo_and_ipsum_templates() {
        assert_eq!(
            translate_signature("URLhaus Known malware download URL detected (1234567)").as_deref(),
            Some("已知恶意软件下载链接（编号 1234567）")
        );
        assert_eq!(
            translate_signature("Feodo Tracker C2 203.0.113.9 (online) Dridex").as_deref(),
            Some("恶意软件情报：C2 服务器 203.0.113.9（在线，Dridex）")
        );
        assert_eq!(
            translate_signature("Feodo Tracker C2 203.0.113.9 (offline) Qakbot").as_deref(),
            Some("恶意软件情报：C2 服务器 203.0.113.9（离线，Qakbot）")
        );
        assert_eq!(
            translate_signature("IPsum listed scanner or abusive host").as_deref(),
            Some("IP 情报：已知扫描或滥用主机")
        );
        // Unknown status stays untranslated so the frontend falls back to English.
        assert_eq!(
            translate_signature("Feodo Tracker C2 203.0.113.9 (pending) Dridex"),
            None
        );
    }

    #[test]
    fn builtin_behavior_signatures_have_a_chinese_fallback() {
        let labels = SignatureLabels::empty();
        for (signature_id, signature) in [
            (9_100_001, "行为检测：周期性信标通信"),
            (9_100_002, "行为检测：DNS 隧道或隐蔽信道"),
            (9_100_003, "行为检测：疑似加密货币挖矿通信"),
            (9_100_004, "行为检测：内网新主机首次发现"),
            (9_100_005, "行为检测：内网新服务首次发现"),
            (9_100_006, "行为检测：端口或主机扫描"),
            (9_100_007, "行为检测：新增域名"),
            (9_100_008, "行为检测：新增外联 ASN"),
            (9_100_009, "行为检测：新增 TLS 指纹"),
            (9_100_010, "行为检测：自签证书"),
            (9_100_011, "行为检测：长连接大流量外传"),
        ] {
            assert_eq!(
                labels.signature_zh(signature_id, signature).as_deref(),
                Some(signature)
            );
            assert_eq!(
                labels.exact_signature_zh(signature_id, signature),
                None,
                "built-in fallback must not require a SQLite row"
            );
            assert_eq!(labels.signature_zh(signature_id, "wrong text"), None);
            assert_eq!(labels.signature_zh(9_100_099, signature), None);
        }
    }

    #[test]
    fn builtin_anomaly_signatures_have_a_chinese_fallback() {
        let labels = SignatureLabels::empty();
        for (signature_id, signature) in [
            (9_200_001, "协议异常：抓包截断报文"),
            (9_200_005, "协议异常：IPv4 报文截断"),
            (9_200_081, "协议异常：协议识别失败"),
            (9_200_091, "协议异常：解码未归类事件（custom）"),
            (9_200_099, "协议异常：未知异常事件"),
        ] {
            assert_eq!(
                labels.signature_zh(signature_id, signature).as_deref(),
                Some(signature)
            );
            assert_eq!(
                labels.exact_signature_zh(signature_id, signature),
                None,
                "built-in fallback must not require a SQLite row"
            );
            assert_eq!(labels.signature_zh(signature_id, "其他签名"), None);
            assert_eq!(labels.signature_zh(9_200_000, signature), None);
            assert_eq!(labels.signature_zh(9_200_100, signature), None);
        }
        // Behavior signatures keep their exact-match fallback.
        assert_eq!(
            labels
                .signature_zh(9_100_001, "行为检测：周期性信标通信")
                .as_deref(),
            Some("行为检测：周期性信标通信")
        );
        assert_eq!(
            labels.signature_zh(9_100_001, "协议异常：IPv4 报文截断"),
            None
        );
        assert_eq!(
            labels.signature_zh(9_200_005, "行为检测：周期性信标通信"),
            None
        );
    }

    #[test]
    fn unmatched_signatures_return_none() {
        for signature in [
            "ET SCAN Potential SSH Scan",
            "ET INFO HTTP traffic on port 443 (POST)",
            "ThreatFox botnet C2 traffic (asn - confidence level: 100%)",
            "ThreatFox unknown action (domain - confidence level: 100%)",
            "SSLBL: Malicious SSL certificate detected (",
            "URLhaus Known malware download URL detected ()",
            "Feodo Tracker C2 203.0.113.9 (online)",
            "IPsum listed scanner or abusive host extra",
            "",
        ] {
            assert_eq!(translate_signature(signature), None, "{signature}");
        }
    }

    #[test]
    fn signature_zh_falls_back_to_templates_on_miss() {
        let labels = SignatureLabels::empty();
        assert_eq!(
            labels
                .signature_zh(
                    92024574,
                    "ThreatFox Malware botnet C2 traffic (domain - confidence level: 100%)",
                )
                .as_deref(),
            Some("恶意软件情报：Malware 僵尸网络 C2 通信（域名，置信度 100%）")
        );
        assert_eq!(
            labels.exact_signature_zh(
                92024574,
                "ThreatFox Malware botnet C2 traffic (domain - confidence level: 100%)",
            ),
            None
        );
        assert_eq!(labels.signature_zh(1234, "no such signature"), None);
        assert_eq!(labels.signature_zh(1234, ""), None);
    }
}
