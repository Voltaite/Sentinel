//! Backup, verification and restore (PLAN.md §11.3, §12.6).
//!
//! A backup is a directory bundle (mode 0700, files 0600) containing:
//!
//! - `manifest.json`: format marker, sentinel version, timestamps, per-file
//!   SHA-256, SQLite/ClickHouse schema versions, table row counts and
//!   ClickHouse table digests.
//! - `config/settings-export.json`: `GET /api/v1/settings/export` equivalent
//!   with secrets masked (`***`) and secret key names only.
//! - `config/sentinel.toml`: sanitized copy of the source configuration file.
//! - `secrets/active/<key>`: active secret files (values are sensitive; the
//!   bundle itself must be protected). Pending values and the read-only
//!   credentials directory are not backed up.
//! - `sqlite/sentinel.db`: online consistent snapshot created with
//!   `VACUUM INTO` (safe while `serve` is writing in WAL mode).
//! - `clickhouse/backup.zip`: single-file archive created by ClickHouse
//!   `BACKUP DATABASE <db> TO File('<path>.zip')`.
//! - `pcap/flows/...`: optional copies of `*.pcap.zst` under
//!   `pcap.flows_dir` (the ring buffer is not backed up).
//!
//! ClickHouse backups need a staging directory that is both inside the
//! server's `backups.allowed_path` and readable by Sentinel; see
//! [`CreateOptions::clickhouse_server_dir`] and
//! [`CreateOptions::clickhouse_local_dir`]. The two paths differ when the
//! ClickHouse server runs in a container with a bind mount.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row as _;
use tokio::time::timeout;
use tracing::warn;

use crate::config::Config;
use crate::settings::{
    self, SECRET_AI_API_KEY, SECRET_CLICKHOUSE_PASSWORD, SecretStore, SettingsExport,
};
use crate::store::{ClickHouseStore, SqliteStore};
use crate::timefmt::format_rfc3339_or_original;

/// Manifest format marker written into every bundle.
pub const BACKUP_FORMAT: &str = "sentinel-backup/v1";
/// Manifest file name at the bundle root.
pub const MANIFEST_FILE: &str = "manifest.json";
/// Settings export format marker (matches the HTTP endpoint).
pub const SETTINGS_EXPORT_FORMAT: &str = "sentinel-settings/v1";

const CONFIG_EXPORT_PATH: &str = "config/settings-export.json";
const CONFIG_FILE_PATH: &str = "config/sentinel.toml";
const SQLITE_SNAPSHOT_PATH: &str = "sqlite/sentinel.db";
const SECRETS_DIR_PATH: &str = "secrets/active";
const CLICKHOUSE_ARCHIVE_PATH: &str = "clickhouse/backup.zip";
const PCAP_FLOWS_PATH: &str = "pcap/flows";

const CH_BACKUP_TIMEOUT: Duration = Duration::from_secs(600);
const CH_RESTORE_TIMEOUT: Duration = Duration::from_secs(600);
const CH_QUERY_TIMEOUT: Duration = Duration::from_secs(120);
const CH_DROP_TIMEOUT: Duration = Duration::from_secs(120);
const CH_PING_TIMEOUT: Duration = Duration::from_secs(15);

// --- public report types --------------------------------------------------

/// One check outcome in a verification/restore report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Whether the check passed.
    pub ok: bool,
    /// Whether this line is an explicit N/A (not evaluated) note.
    pub not_applicable: bool,
    /// Component name, e.g. `sqlite` or `clickhouse table alerts`.
    pub component: String,
    /// Human-readable detail, never containing secret values or passwords.
    pub detail: String,
}

/// Human-readable report shared by `backup verify` and `backup restore`.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// `false` if any check failed.
    pub ok: bool,
    /// Individual component checks.
    pub checks: Vec<Check>,
    /// Non-failing notes (warnings, skipped components, semantics).
    pub notes: Vec<String>,
}

impl Report {
    /// An initially passing report.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ok: true,
            checks: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Record one check.
    pub fn check(&mut self, ok: bool, component: impl Into<String>, detail: impl Into<String>) {
        if !ok {
            self.ok = false;
        }
        self.checks.push(Check {
            ok,
            not_applicable: false,
            component: component.into(),
            detail: detail.into(),
        });
    }

    /// Record an explicit N/A line (does not change `ok`).
    pub fn na(&mut self, component: impl Into<String>, detail: impl Into<String>) {
        self.checks.push(Check {
            ok: true,
            not_applicable: true,
            component: component.into(),
            detail: detail.into(),
        });
    }

    /// Record a non-failing note.
    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    /// Render the report for a terminal.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        for check in &self.checks {
            let label = if check.not_applicable {
                "N/A "
            } else if check.ok {
                " OK "
            } else {
                "FAIL"
            };
            out.push_str(&format!(
                "[{}] {}: {}\n",
                label, check.component, check.detail
            ));
        }
        for note in &self.notes {
            out.push_str(&format!("[NOTE] {note}\n"));
        }
        out
    }
}

// --- manifest types -------------------------------------------------------

/// One file in the bundle (path relative to the bundle root).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Relative path using `/` separators.
    pub path: String,
    /// File size in bytes.
    pub size: u64,
    /// Lower-case hex SHA-256.
    pub sha256: String,
}

/// One active secret file entry (name only, never the value).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretFileEntry {
    /// File name inside the active secret directory.
    pub name: String,
    /// File size in bytes.
    pub size: u64,
    /// Lower-case hex SHA-256 of the secret file content.
    pub sha256: String,
}

/// Secret backup metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretsManifest {
    /// Bundle-relative directory holding active secret files.
    pub active_dir: String,
    /// Active secret files included in the bundle.
    pub files: Vec<SecretFileEntry>,
    /// Whether draft/pending secrets were excluded (always `true`).
    pub pending_excluded: bool,
    /// Whether a pending secret directory had entries at backup time.
    pub pending_present: bool,
    /// Whether `$CREDENTIALS_DIRECTORY` existed on the source host.
    pub credentials_dir_present: bool,
    /// Operator note about secret handling.
    pub note: String,
}

/// Configuration backup metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigManifest {
    /// Bundle-relative settings export JSON path.
    pub settings_export: String,
    /// Bundle-relative sanitized source config file path.
    pub config_file: String,
    /// Applied version captured by the export, when one existed.
    pub applied_version: Option<i64>,
    /// Secret logical key names configured in the exported config.
    pub secrets_configured: Vec<String>,
    /// Active secrets metadata.
    pub secrets: SecretsManifest,
}

/// One applied SQLite migration from `_sqlx_migrations`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SqliteMigration {
    /// Numeric migration version.
    pub version: i64,
    /// Migration file description.
    pub description: String,
    /// Whether the migration completed successfully.
    pub success: bool,
}

/// SQLite backup metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SqliteManifest {
    /// Bundle-relative snapshot path.
    pub path: String,
    /// Snapshot file SHA-256.
    pub sha256: String,
    /// `PRAGMA integrity_check` result at backup time (`ok`).
    pub integrity_check: String,
    /// Applied SQLx migrations.
    pub migrations: Vec<SqliteMigration>,
    /// Row count of every user table (sorted by name).
    pub tables: BTreeMap<String, u64>,
}

/// One ClickHouse table's rows and digest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClickHouseTable {
    /// Table name.
    pub name: String,
    /// Exact row count.
    pub rows: u64,
    /// `toString(groupBitXor(cityHash64(*)))` over all rows.
    pub checksum: String,
}

/// ClickHouse backup metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClickHouseManifest {
    /// Whether ClickHouse was skipped.
    pub skipped: bool,
    /// Reason when skipped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    /// Source database name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// ClickHouse server version string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    /// Bundle-relative backup archive path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_file: Option<String>,
    /// Backup archive SHA-256.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_sha256: Option<String>,
    /// Applied migration versions from `schema_migrations`.
    pub schema_versions: Vec<String>,
    /// Tables with row counts and digests.
    pub tables: Vec<ClickHouseTable>,
}

/// One backed-up PCAP file (path relative to `pcap.flows_dir`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PcapFileEntry {
    /// Path relative to `pcap.flows_dir` (`YYYY/MM/DD/<flow>.pcap.zst`).
    pub path: String,
    /// File size in bytes.
    pub size: u64,
    /// Lower-case hex SHA-256.
    pub sha256: String,
}

/// PCAP backup metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PcapManifest {
    /// Whether extracted captures were included.
    pub skipped: bool,
    /// Reason when skipped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    /// Source `pcap.flows_dir` (absolutised), used to rebase `pcap.path` rows
    /// during a restore to a different directory.
    pub source_flows_dir: String,
    /// Source `pcap.flows_dir` exactly as configured (may be relative); used
    /// to rebase historical relative `pcap.path` rows.
    #[serde(default)]
    pub source_flows_dir_configured: String,
    /// Whether the alert-triggered ring was backed up (always `false`).
    pub ring_backed_up: bool,
    /// Operator note about ring/retention.
    pub note: String,
    /// Backed-up capture files.
    pub files: Vec<PcapFileEntry>,
    /// Total bytes of backed-up captures.
    pub total_bytes: u64,
    /// Source `pcap` table row count, when ClickHouse was included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pcap_table_rows: Option<u64>,
    /// Source `pcap` table distinct path count, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pcap_table_distinct_paths: Option<u64>,
    /// Source `pcap` table checksum when ClickHouse was included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pcap_table_checksum: Option<String>,
    /// Distinct source `pcap.path` values that did not map to a backed-up
    /// file (orphan rows), when PCAP files were included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orphan_distinct_paths: Option<u64>,
    /// XOR digest over sorted orphan path identities.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orphan_paths_digest: Option<String>,
}

/// Consistency contract recorded in the manifest.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ConsistencyMode {
    /// Components were verified unchanged before/after collection; restore
    /// performs exact per-table ClickHouse row/checksum comparison.
    #[default]
    Strict,
    /// Explicit `--allow-concurrent-writes` online backup: ClickHouse
    /// rows/checksums are informational only and restore verifies archive
    /// integrity plus table structure instead of exact per-table state.
    Concurrent,
}

/// Complete bundle manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Format marker (`sentinel-backup/v1`).
    pub format: String,
    /// Creation time, RFC 3339.
    pub created_at: String,
    /// Sentinel binary version that created the bundle.
    pub sentinel_version: String,
    /// Consistency contract (`strict` or `concurrent`).
    #[serde(default)]
    pub consistency: ConsistencyMode,
    /// Human-readable note about the consistency contract/limitations.
    #[serde(default)]
    pub consistency_note: Option<String>,
    /// Configuration metadata.
    pub config: ConfigManifest,
    /// SQLite metadata.
    pub sqlite: SqliteManifest,
    /// ClickHouse metadata.
    pub clickhouse: ClickHouseManifest,
    /// PCAP metadata.
    pub pcap: PcapManifest,
    /// Every non-manifest file in the bundle.
    pub files: Vec<FileEntry>,
}

// --- options/reports ------------------------------------------------------

/// Options for `backup create`.
#[derive(Debug, Clone)]
pub struct CreateOptions {
    /// Fresh output bundle directory.
    pub out_dir: PathBuf,
    /// Copy `*.pcap.zst` under `pcap.flows_dir`.
    pub include_pcap: bool,
    /// Skip the ClickHouse component explicitly.
    pub skip_clickhouse: bool,
    /// Directory inside the ClickHouse server namespace used to stage the
    /// archive (must be under `backups.allowed_path`).
    pub clickhouse_server_dir: Option<PathBuf>,
    /// Host path corresponding to `clickhouse_server_dir` when the server is
    /// containerised; defaults to `clickhouse_server_dir`.
    pub clickhouse_local_dir: Option<PathBuf>,
    /// Config file path used for the sanitized copy fingerprint consistency
    /// check (optional for library callers).
    pub config_path: Option<PathBuf>,
    /// Allow concurrent writes while backing up (online backup): skips strict
    /// pre/post consistency failure and records `consistency: concurrent`.
    pub allow_concurrent_writes: bool,
}

/// Summary returned by `backup create`.
#[derive(Debug, Clone)]
pub struct CreateReport {
    /// Output bundle directory.
    pub out_dir: PathBuf,
    /// Written manifest.
    pub manifest: Manifest,
    /// Number of files in the bundle (excluding the manifest).
    pub file_count: usize,
}

/// Options for `backup restore`.
#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Overwrite non-empty targets.
    pub force: bool,
    /// Override the target ClickHouse database name.
    pub target_clickhouse_database: Option<String>,
    /// ClickHouse server-side staging directory.
    pub clickhouse_server_dir: Option<PathBuf>,
    /// Host-side view of the staging directory.
    pub clickhouse_local_dir: Option<PathBuf>,
}

/// Result of `backup restore`.
#[derive(Debug, Clone)]
pub struct RestoreReport {
    /// Verification report; `ok` is false on any mismatch.
    pub report: Report,
    /// ClickHouse database restored into.
    pub target_clickhouse_database: String,
    /// Target SQLite path.
    pub target_sqlite: PathBuf,
    /// Target active secret directory.
    pub target_secrets_dir: PathBuf,
    /// Target PCAP flows directory.
    pub target_flows_dir: PathBuf,
}

// --- manifest verify / create high level ----------------------------------

/// Verify a backup bundle without restoring it.
pub async fn verify(bundle: &Path) -> Result<Report> {
    let (_manifest, report) = verify_manifest(bundle).await?;
    Ok(report)
}

/// Create a backup bundle from `file_config`'s environment.
///
/// In the default strict mode, each component's pre/post state is compared;
/// concurrent changes trigger a retry (up to 3 attempts) and then a clear
/// error instead of producing a bundle whose verification and restore would
/// disagree. `options.allow_concurrent_writes` marks the bundle
/// `consistency: concurrent` and relaxes ClickHouse restore checks to archive
/// integrity plus table structure.
pub async fn create(file_config: &Config, options: &CreateOptions) -> Result<CreateReport> {
    const MAX_ATTEMPTS: usize = 3;
    let attempts = if options.allow_concurrent_writes {
        1
    } else {
        MAX_ATTEMPTS
    };
    for attempt in 1..=attempts {
        prepare_output_dir(&options.out_dir)?;
        match create_inner(file_config, options).await {
            Ok(report) => return Ok(report),
            Err(err) => {
                let concurrency = err.downcast_ref::<ConcurrencyChanged>().is_some();
                let _ = fs::remove_dir_all(&options.out_dir);
                if concurrency && !options.allow_concurrent_writes && attempt < attempts {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                if concurrency && !options.allow_concurrent_writes {
                    return Err(anyhow!(
                        "backup consistency check failed after {attempts} attempt(s): {err}; \
                         retry during a low-write window or stop/quiesce writes, or pass \
                         --allow-concurrent-writes for an online backup with reduced \
                         ClickHouse consistency guarantees"
                    ));
                }
                return Err(err);
            }
        }
    }
    bail!("backup create failed")
}

#[derive(Debug)]
struct ConcurrencyChanged {
    component: String,
    detail: String,
}

impl std::fmt::Display for ConcurrencyChanged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} changed during backup: {}",
            self.component, self.detail
        )
    }
}

impl std::error::Error for ConcurrencyChanged {}

fn concurrency_changed(component: impl Into<String>, detail: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ConcurrencyChanged {
        component: component.into(),
        detail: detail.into(),
    })
}

/// Restore a backup bundle into the clean environment described by
/// `target_config`.
pub async fn restore(
    bundle: &Path,
    target_config: &Config,
    options: &RestoreOptions,
) -> Result<RestoreReport> {
    let (manifest, verify_report) = verify_manifest(bundle).await?;
    if !verify_report.ok {
        let mut report = Report::new();
        for check in verify_report.checks.iter().filter(|check| !check.ok) {
            report.check(
                false,
                format!("bundle verify: {}", check.component),
                check.detail.clone(),
            );
        }
        report.note("bundle verification failed; target environment was not modified");
        return Ok(RestoreReport {
            report,
            target_clickhouse_database: target_clickhouse_database(target_config, options)?,
            target_sqlite: target_config.storage.sqlite.path.clone(),
            target_secrets_dir: SecretStore::for_config(target_config)
                .active_dir()
                .to_path_buf(),
            target_flows_dir: crate::pcap::absolute_flows_dir(&target_config.pcap.flows_dir),
        });
    }
    let report = Report::new();
    restore_inner(bundle, &manifest, target_config, options, report).await
}

fn prepare_output_dir(out: &Path) -> Result<()> {
    match fs::symlink_metadata(out) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            let mut entries =
                fs::read_dir(out).with_context(|| format!("cannot read {}", out.display()))?;
            if entries.next().is_some() {
                bail!("backup output directory {} is not empty", out.display());
            }
        }
        Ok(_) => bail!(
            "backup output path {} exists and is not a directory",
            out.display()
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ensure_dir_private(out)?;
        }
        Err(err) => {
            return Err(err).with_context(|| format!("cannot inspect {}", out.display()));
        }
    }
    fs::set_permissions(out, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot restrict {}", out.display()))?;
    Ok(())
}

async fn create_inner(file_config: &Config, options: &CreateOptions) -> Result<CreateReport> {
    let out = &options.out_dir;
    let sqlite_path = &file_config.storage.sqlite.path;
    if !sqlite_path.is_file() {
        bail!(
            "SQLite database {} does not exist; cannot create a complete backup",
            sqlite_path.display()
        );
    }
    let store = SecretStore::for_config(file_config);

    // Open the source database once for the pre-flight state, effective
    // configuration and the online snapshot. The exported configuration is
    // produced from the snapshot later so it always matches the snapshot even
    // in concurrent mode.
    let source_pool = crate::observe::open_existing_sqlite_read_only(sqlite_path)
        .await
        .map_err(|err| anyhow!("{err}"))?
        .ok_or_else(|| anyhow!("SQLite database {} does not exist", sqlite_path.display()))?;
    let sqlite_pre = sqlite_source_fingerprint(&source_pool, sqlite_path, file_config).await?;
    let source_effective = settings::applied_config_read_only(&source_pool, file_config)
        .await
        .unwrap_or_else(|| file_config.clone());
    let config_file_pre = file_digest_optional(options.config_path.as_deref())?;
    let secrets_pre = active_secret_hashes(&store)?;
    let pcap_source_dir = crate::pcap::absolute_flows_dir(&source_effective.pcap.flows_dir);
    let pcap_source_configured = source_effective
        .pcap
        .flows_dir
        .to_string_lossy()
        .into_owned();
    let pcap_entries = if options.include_pcap {
        collect_pcap_files(&pcap_source_dir)?
    } else {
        Vec::new()
    };
    let pcap_pre = if options.include_pcap {
        Some(pcap_fingerprint(&pcap_entries)?)
    } else {
        None
    };

    // --- SQLite online snapshot ------------------------------------------
    ensure_dir_private(&out.join("sqlite"))?;
    let snapshot_path = out.join(SQLITE_SNAPSHOT_PATH);
    vacuum_into(&source_pool, &snapshot_path).await?;
    drop(source_pool);
    fs::set_permissions(&snapshot_path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot restrict {}", snapshot_path.display()))?;
    let (sqlite_size, sqlite_sha) = sha256_file(&snapshot_path)?;
    let inspection = inspect_sqlite(&snapshot_path).await?;

    // Export/effective config from the snapshot itself so configuration and
    // SQLite always describe the same point in time.
    let snapshot_pool = crate::observe::open_existing_sqlite_read_only(&snapshot_path)
        .await
        .map_err(|err| anyhow!("{err}"))?
        .ok_or_else(|| anyhow!("SQLite snapshot {} is missing", snapshot_path.display()))?;
    let effective_config = settings::applied_config_read_only(&snapshot_pool, file_config)
        .await
        .unwrap_or_else(|| file_config.clone());
    let export = settings::export_current(&snapshot_pool, file_config)
        .await
        .map_err(|err| anyhow!("cannot export applied settings: {err}"))?;
    drop(snapshot_pool);

    let mut files: Vec<FileEntry> = vec![FileEntry {
        path: SQLITE_SNAPSHOT_PATH.to_owned(),
        size: sqlite_size,
        sha256: sqlite_sha.clone(),
    }];

    // --- configuration ----------------------------------------------------
    ensure_dir_private(&out.join("config"))?;
    let export_bytes =
        serde_json::to_vec_pretty(&export).context("cannot serialize settings export")?;
    let (export_size, export_sha) =
        write_bytes_new(&out.join(CONFIG_EXPORT_PATH), &export_bytes, 0o600)?;
    files.push(FileEntry {
        path: CONFIG_EXPORT_PATH.to_owned(),
        size: export_size,
        sha256: export_sha,
    });

    let sanitized_toml = settings::sanitized_toml_redacted(file_config, &export.secrets_configured)
        .map_err(|err| anyhow!("cannot serialize sanitized configuration: {err}"))?;
    let (config_size, config_sha) = write_bytes_new(
        &out.join(CONFIG_FILE_PATH),
        sanitized_toml.as_bytes(),
        0o600,
    )?;
    files.push(FileEntry {
        path: CONFIG_FILE_PATH.to_owned(),
        size: config_size,
        sha256: config_sha,
    });

    // --- secrets ----------------------------------------------------------
    let secrets = backup_secrets(&store, out, &mut files)?;

    // --- PCAP -------------------------------------------------------------
    let mut pcap_files = Vec::new();
    let mut pcap_total_bytes = 0u64;
    let mut pcap_file_set = BTreeSet::new();
    if options.include_pcap {
        for item in &pcap_entries {
            let rel = pcap_relative_string(&item.relative)?;
            let bundle_rel = format!("{PCAP_FLOWS_PATH}/{rel}");
            let dest = safe_bundle_dest(out, &bundle_rel)?;
            let (size, sha) = copy_file_hashed(&item.absolute, &dest, 0o600)?;
            pcap_total_bytes = pcap_total_bytes.saturating_add(size);
            pcap_file_set.insert(rel.clone());
            files.push(FileEntry {
                path: bundle_rel,
                size,
                sha256: sha.clone(),
            });
            pcap_files.push(PcapFileEntry {
                path: rel,
                size,
                sha256: sha,
            });
        }
    }
    let mut pcap_manifest = if options.include_pcap {
        PcapManifest {
            skipped: false,
            skip_reason: None,
            source_flows_dir: pcap_source_dir.to_string_lossy().into_owned(),
            source_flows_dir_configured: pcap_source_configured.clone(),
            ring_backed_up: false,
            note: "Extracted *.pcap.zst under pcap.flows_dir are included; the alert-triggered ring is not backed up".to_owned(),
            files: pcap_files,
            total_bytes: pcap_total_bytes,
            pcap_table_rows: None,
            pcap_table_distinct_paths: None,
            pcap_table_checksum: None,
            orphan_distinct_paths: None,
            orphan_paths_digest: None,
        }
    } else {
        PcapManifest {
            skipped: true,
            skip_reason: Some("not requested (use --include-pcap)".to_owned()),
            source_flows_dir: pcap_source_dir.to_string_lossy().into_owned(),
            source_flows_dir_configured: pcap_source_configured.clone(),
            ring_backed_up: false,
            note: "PCAP files were skipped; the ring is never backed up".to_owned(),
            files: Vec::new(),
            total_bytes: 0,
            pcap_table_rows: None,
            pcap_table_distinct_paths: None,
            pcap_table_checksum: None,
            orphan_distinct_paths: None,
            orphan_paths_digest: None,
        }
    };

    // --- ClickHouse -------------------------------------------------------
    let pcap_context = options.include_pcap.then(|| PcapPathContext {
        source_abs: pcap_source_dir.to_string_lossy().into_owned(),
        source_configured: pcap_source_configured.clone(),
        files: pcap_file_set.clone(),
    });
    let mut consistency_note = None;
    let clickhouse = if options.skip_clickhouse {
        ClickHouseManifest {
            skipped: true,
            skip_reason: Some("skipped by --skip-clickhouse".to_owned()),
            database: None,
            server_version: None,
            backup_file: None,
            backup_sha256: None,
            schema_versions: Vec::new(),
            tables: Vec::new(),
        }
    } else {
        let ch_config = effective_config.storage.clickhouse.clone();
        let ch_store = crate::store::ClickHouseStore::connect(&ch_config)
            .await
            .context("cannot build the ClickHouse client")?;
        let metadata =
            read_clickhouse_metadata(&ch_store, &ch_config.database, true, pcap_context.as_ref())
                .await?;
        let (server_dir, local_dir) = staging_dirs(
            &effective_config,
            options.clickhouse_server_dir.as_deref(),
            options.clickhouse_local_dir.as_deref(),
        );
        let archive = backup_clickhouse_archive(
            &ch_store,
            &ch_config.database,
            &server_dir,
            &local_dir,
            out,
            &mut files,
        )
        .await?;
        if !options.allow_concurrent_writes {
            let metadata_post = read_clickhouse_metadata(
                &ch_store,
                &ch_config.database,
                true,
                pcap_context.as_ref(),
            )
            .await?;
            if metadata_post != metadata {
                return Err(concurrency_changed(
                    "clickhouse",
                    format!(
                        "database {} metadata/pcap path summary differs between pre- and post-backup reads",
                        ch_config.database
                    ),
                ));
            }
        }
        if let Some(pcap_table) = metadata.tables.iter().find(|table| table.name == "pcap") {
            pcap_manifest.pcap_table_rows = Some(pcap_table.rows);
            pcap_manifest.pcap_table_checksum = Some(pcap_table.checksum.clone());
        }
        if let Some(summary) = &metadata.pcap_summary {
            pcap_manifest.pcap_table_distinct_paths = Some(summary.distinct_paths);
            if options.include_pcap {
                pcap_manifest.orphan_distinct_paths = Some(summary.orphan_distinct_paths);
                pcap_manifest.orphan_paths_digest = Some(summary.orphan_paths_digest.clone());
            }
        }
        ClickHouseManifest {
            skipped: false,
            skip_reason: None,
            database: Some(ch_config.database.clone()),
            server_version: Some(metadata.server_version),
            backup_file: Some(CLICKHOUSE_ARCHIVE_PATH.to_owned()),
            backup_sha256: Some(archive.sha256),
            schema_versions: metadata.schema_versions,
            tables: metadata.tables,
        }
    };

    // --- pre/post consistency for local components ------------------------
    let sqlite_post = sqlite_source_fingerprint_from_path(sqlite_path, file_config).await?;
    let config_file_post = file_digest_optional(options.config_path.as_deref())?;
    let secrets_post = active_secret_hashes(&store)?;
    let pcap_post = if options.include_pcap {
        let entries_post = collect_pcap_files(&pcap_source_dir)?;
        Some(pcap_fingerprint(&entries_post)?)
    } else {
        None
    };
    let mut local_changes = Vec::new();
    if sqlite_pre != sqlite_post {
        local_changes.push("source SQLite database/WAL/config state changed".to_owned());
    }
    if config_file_pre != config_file_post {
        local_changes.push("config file changed".to_owned());
    }
    if secrets_pre != secrets_post {
        local_changes.push("active secret files changed".to_owned());
    }
    if pcap_pre != pcap_post {
        local_changes.push("PCAP file set/size/mtime changed".to_owned());
    }
    if !local_changes.is_empty() {
        if options.allow_concurrent_writes {
            consistency_note = Some(format!(
                "created with --allow-concurrent-writes; local changes observed during collection ({}); SQLite/config/secrets/PCAP snapshots are self-consistent and hash-verified, ClickHouse rows/checksums are informational only",
                local_changes.join("; ")
            ));
        } else {
            return Err(concurrency_changed(
                "local components",
                local_changes.join("; "),
            ));
        }
    }
    let consistency = if options.allow_concurrent_writes {
        ConsistencyMode::Concurrent
    } else {
        ConsistencyMode::Strict
    };
    if options.allow_concurrent_writes && consistency_note.is_none() {
        consistency_note = Some(
            "created with --allow-concurrent-writes: ClickHouse rows/checksums are informational only; restore verifies archive integrity and table structure but skips exact per-table state comparison; SQLite/config/secrets/PCAP snapshots are self-consistent and hash-verified".to_owned(),
        );
    }

    files.sort_by(|left, right| left.path.cmp(&right.path));
    let manifest = Manifest {
        format: BACKUP_FORMAT.to_owned(),
        created_at: rfc3339_now(),
        sentinel_version: env!("CARGO_PKG_VERSION").to_owned(),
        consistency,
        consistency_note,
        config: ConfigManifest {
            settings_export: CONFIG_EXPORT_PATH.to_owned(),
            config_file: CONFIG_FILE_PATH.to_owned(),
            applied_version: export.version,
            secrets_configured: export.secrets_configured.clone(),
            secrets,
        },
        sqlite: SqliteManifest {
            path: SQLITE_SNAPSHOT_PATH.to_owned(),
            sha256: sqlite_sha,
            integrity_check: "ok".to_owned(),
            migrations: inspection.migrations,
            tables: inspection.tables,
        },
        clickhouse,
        pcap: pcap_manifest,
        files: files.clone(),
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).context("cannot serialize backup manifest")?;
    write_bytes_new(&out.join(MANIFEST_FILE), &manifest_bytes, 0o600)?;
    lock_bundle_permissions(out)?;
    let file_count = manifest.files.len();
    Ok(CreateReport {
        out_dir: out.clone(),
        manifest,
        file_count,
    })
}

// --- bundle verification --------------------------------------------------

fn load_manifest(bundle: &Path) -> Result<Manifest> {
    let path = bundle.join(MANIFEST_FILE);
    let meta = fs::symlink_metadata(&path)
        .with_context(|| format!("cannot read backup manifest {}", path.display()))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        bail!("backup manifest {} is not a regular file", path.display());
    }
    let bytes = fs::read(&path)
        .with_context(|| format!("cannot read backup manifest {}", path.display()))?;
    let manifest: Manifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("cannot parse backup manifest {}", path.display()))?;
    Ok(manifest)
}

async fn verify_manifest(bundle: &Path) -> Result<(Manifest, Report)> {
    if !bundle.is_dir() {
        bail!("backup bundle {} is not a directory", bundle.display());
    }
    let manifest = load_manifest(bundle)?;
    let mut report = Report::new();

    let format_ok = manifest.format == BACKUP_FORMAT;
    report.check(
        format_ok,
        "manifest",
        format!(
            "format={} created={} sentinel_version={} consistency={}",
            manifest.format,
            format_rfc3339_or_original(&manifest.created_at),
            manifest.sentinel_version,
            match manifest.consistency {
                ConsistencyMode::Strict => "strict",
                ConsistencyMode::Concurrent => "concurrent",
            }
        ),
    );
    if !format_ok {
        return Ok((manifest, report));
    }
    if manifest.consistency == ConsistencyMode::Concurrent {
        let detail = manifest
            .consistency_note
            .clone()
            .unwrap_or_else(|| "created with --allow-concurrent-writes".to_owned());
        report.na(
            "clickhouse consistency",
            format!("concurrent mode: {detail}"),
        );
    }

    // Validate manifest file paths and check every file hash/size.
    let mut manifest_paths: BTreeMap<String, FileEntry> = BTreeMap::new();
    let mut duplicate = false;
    for entry in &manifest.files {
        if entry.path == MANIFEST_FILE
            || validate_relative_path(&entry.path).is_err()
            || manifest_paths
                .insert(entry.path.clone(), entry.clone())
                .is_some()
        {
            duplicate = true;
            report.check(
                false,
                "files",
                format!("invalid or duplicate path in manifest: {}", entry.path),
            );
        }
    }
    if !duplicate {
        let mut bad_files = Vec::new();
        for entry in &manifest.files {
            let path = bundle.join(&entry.path);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
                    match sha256_file(&path) {
                        Ok((size, sha)) if size == entry.size && sha == entry.sha256 => {}
                        Ok((size, sha)) => bad_files.push(format!(
                            "{}: size/sha256 mismatch (manifest size={} sha256={}, actual size={} sha256={})",
                            entry.path, entry.size, entry.sha256, size, sha
                        )),
                        Err(err) => bad_files.push(format!("{}: {err:#}", entry.path)),
                    }
                }
                Ok(_) => bad_files.push(format!("{}: not a regular file", entry.path)),
                Err(err) => bad_files.push(format!("{}: {err}", entry.path)),
            }
        }
        let actual = match list_bundle_files(bundle) {
            Ok(actual) => actual,
            Err(err) => {
                bad_files.push(format!("{err:#}"));
                BTreeSet::new()
            }
        };
        let expected: BTreeSet<String> = manifest
            .files
            .iter()
            .map(|entry| entry.path.clone())
            .chain(std::iter::once(MANIFEST_FILE.to_owned()))
            .collect();
        for extra in actual.difference(&expected) {
            bad_files.push(format!("unexpected file in bundle: {extra}"));
        }
        for missing in expected.difference(&actual) {
            if missing != MANIFEST_FILE {
                bad_files.push(format!("missing file in bundle: {missing}"));
            }
        }
        if bad_files.is_empty() {
            report.check(
                true,
                "files",
                format!(
                    "{} file(s) sha256 verified, no unexpected files",
                    manifest.files.len()
                ),
            );
        } else {
            for problem in bad_files {
                report.check(false, "files", problem);
            }
        }
    }

    verify_config_manifest(bundle, &manifest, &manifest_paths, &mut report)?;
    verify_secrets_manifest(bundle, &manifest, &manifest_paths, &mut report)?;
    verify_sqlite_manifest(bundle, &manifest, &manifest_paths, &mut report).await?;
    verify_clickhouse_manifest(&manifest, &manifest_paths, &mut report);
    verify_pcap_manifest(bundle, &manifest, &manifest_paths, &mut report)?;

    Ok((manifest, report))
}

fn verify_config_manifest(
    bundle: &Path,
    manifest: &Manifest,
    paths: &BTreeMap<String, FileEntry>,
    report: &mut Report,
) -> Result<()> {
    let export_rel = &manifest.config.settings_export;
    let file_rel = &manifest.config.config_file;
    if export_rel != CONFIG_EXPORT_PATH || file_rel != CONFIG_FILE_PATH {
        report.check(
            false,
            "config",
            format!("unexpected config paths {export_rel:?} / {file_rel:?}"),
        );
        return Ok(());
    }
    let export_path = bundle.join(export_rel);
    let export_bytes = match fs::read(&export_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            report.check(false, "config", format!("cannot read {export_rel}: {err}"));
            return Ok(());
        }
    };
    let export: SettingsExport = match serde_json::from_slice(&export_bytes) {
        Ok(export) => export,
        Err(err) => {
            report.check(false, "config", format!("invalid settings export: {err}"));
            return Ok(());
        }
    };
    let mut problems = Vec::new();
    if export.format != SETTINGS_EXPORT_FORMAT {
        problems.push(format!("unexpected export format {:?}", export.format));
    }
    if export.version != manifest.config.applied_version {
        problems.push(format!(
            "export version {:?} differs from manifest {:?}",
            export.version, manifest.config.applied_version
        ));
    }
    if export.secrets_configured != manifest.config.secrets_configured {
        problems.push("secrets_configured differs from manifest".to_owned());
    }
    for key in &export.secrets_configured {
        if !settings::is_supported_secret_key(key) {
            problems.push(format!("unknown secret key name {key:?}"));
        }
    }
    match toml::from_str::<Config>(&export.config_toml) {
        Ok(config) => {
            check_sanitized_config(
                &config,
                Some(&export.secrets_configured),
                "export config_toml",
                &mut problems,
            );
        }
        Err(err) => problems.push(format!("export config_toml is invalid TOML: {err}")),
    }
    let config_file = match fs::read_to_string(bundle.join(file_rel)) {
        Ok(text) => text,
        Err(err) => {
            report.check(false, "config", format!("cannot read {file_rel}: {err}"));
            return Ok(());
        }
    };
    match toml::from_str::<Config>(&config_file) {
        Ok(config) => {
            check_sanitized_config(&config, None, "config file copy", &mut problems);
        }
        Err(err) => problems.push(format!("config file copy is invalid TOML: {err}")),
    }
    if paths.get(export_rel).is_none() || paths.get(file_rel).is_none() {
        problems.push("config files are missing from the manifest file list".to_owned());
    }
    if problems.is_empty() {
        report.check(
            true,
            "config",
            format!(
                "version={} secrets_configured={} export sanitized and valid",
                manifest
                    .config
                    .applied_version
                    .map_or_else(|| "-".to_owned(), |version| version.to_string()),
                manifest.config.secrets_configured.len()
            ),
        );
    } else {
        for problem in problems {
            report.check(false, "config", problem);
        }
    }
    Ok(())
}

/// Reject plaintext secrets, credential-bearing rule URLs and invalid values in
/// an exported (masked) or sanitized config copy.
fn check_sanitized_config(
    config: &Config,
    export_secret_keys: Option<&[String]>,
    label: &str,
    problems: &mut Vec<String>,
) {
    if let Err(err) = config.validate() {
        problems.push(format!("{label} is invalid: {err}"));
    }
    match export_secret_keys {
        Some(keys) => {
            let expected = if keys.iter().any(|key| key == SECRET_CLICKHOUSE_PASSWORD) {
                settings::SECRET_MASK
            } else {
                ""
            };
            if config.storage.clickhouse.password != expected {
                problems.push(format!(
                    "{label} ClickHouse password must be {expected:?} (masked or empty)"
                ));
            }
            let expected_ai = if keys.iter().any(|key| key == SECRET_AI_API_KEY) {
                settings::SECRET_MASK
            } else {
                ""
            };
            if config.ai.api_key != expected_ai {
                problems.push(format!(
                    "{label} AI API key must be {expected_ai:?} (masked or empty)"
                ));
            }
        }
        None => {
            if !config.storage.clickhouse.password.is_empty() {
                problems.push(format!(
                    "{label} contains a ClickHouse password (must be sanitized)"
                ));
            }
            if !config.ai.api_key.is_empty() {
                problems.push(format!(
                    "{label} contains an AI API key (must be sanitized)"
                ));
            }
            if config.storage.clickhouse.url.contains('@') {
                problems.push(format!("{label} ClickHouse URL contains userinfo"));
            }
        }
    }
    for source in &config.rules.sources {
        if source.auth_key.is_some() {
            problems.push(format!("{label} contains a rule source auth_key"));
        }
        if source.url != crate::config::sanitize_rule_url(&source.url) {
            problems.push(format!(
                "{label} rule source {:?} URL contains credentials/query secrets",
                source.name
            ));
        }
    }
    if export_secret_keys.is_some() && config.storage.clickhouse.url.contains('@') {
        problems.push(format!("{label} ClickHouse URL contains userinfo"));
    }
}

fn verify_secrets_manifest(
    bundle: &Path,
    manifest: &Manifest,
    paths: &BTreeMap<String, FileEntry>,
    report: &mut Report,
) -> Result<()> {
    let secrets = &manifest.config.secrets;
    if secrets.active_dir != SECRETS_DIR_PATH {
        report.check(
            false,
            "secrets",
            format!(
                "unexpected active secret directory {:?}",
                secrets.active_dir
            ),
        );
        return Ok(());
    }
    if !secrets.pending_excluded {
        report.check(
            false,
            "secrets",
            "manifest does not mark pending secrets excluded".to_owned(),
        );
    }
    let mut problems = Vec::new();
    let mut names = BTreeSet::new();
    for file in &secrets.files {
        if validate_secret_name(&file.name).is_err() || !names.insert(file.name.clone()) {
            problems.push(format!(
                "invalid or duplicate secret file name {:?}",
                file.name
            ));
            continue;
        }
        let global = format!("{SECRETS_DIR_PATH}/{}", file.name);
        match paths.get(&global) {
            Some(entry) if entry.size == file.size && entry.sha256 == file.sha256 => {}
            Some(_) => problems.push(format!("{global}: manifest entry differs from file list")),
            None => problems.push(format!("{global}: missing from manifest file list")),
        }
        let path = bundle.join(&global);
        match sha256_file(&path) {
            Ok((size, sha)) if size == file.size && sha == file.sha256 => {}
            Ok(_) => problems.push(format!("{global}: size/sha256 mismatch")),
            Err(err) => problems.push(format!("{global}: {err:#}")),
        }
    }
    // No extra files under secrets/active beyond the listed ones.
    let active_dir = bundle.join(SECRETS_DIR_PATH);
    if active_dir.is_dir() {
        for entry in fs::read_dir(&active_dir)
            .with_context(|| format!("cannot read {}", active_dir.display()))?
        {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !names.contains(&name) {
                problems.push(format!("unexpected secret file in bundle: {name}"));
            }
        }
    } else if !secrets.files.is_empty() {
        problems.push("secrets/active directory is missing".to_owned());
    }
    if problems.is_empty() {
        report.check(
            true,
            "secrets",
            format!(
                "{} active secret file(s) sha256 verified (pending excluded={}, credentials_dir present={})",
                secrets.files.len(),
                secrets.pending_present,
                secrets.credentials_dir_present
            ),
        );
    } else {
        for problem in problems {
            report.check(false, "secrets", problem);
        }
    }
    Ok(())
}

async fn verify_sqlite_manifest(
    bundle: &Path,
    manifest: &Manifest,
    paths: &BTreeMap<String, FileEntry>,
    report: &mut Report,
) -> Result<()> {
    if manifest.sqlite.path != SQLITE_SNAPSHOT_PATH {
        report.check(
            false,
            "sqlite",
            format!("unexpected snapshot path {:?}", manifest.sqlite.path),
        );
        return Ok(());
    }
    let mut problems = Vec::new();
    match paths.get(&manifest.sqlite.path) {
        Some(entry) if entry.sha256 == manifest.sqlite.sha256 => {}
        Some(_) => problems.push("manifest sqlite.sha256 differs from file list".to_owned()),
        None => problems.push("sqlite snapshot is missing from manifest file list".to_owned()),
    }
    if manifest.sqlite.migrations.is_empty() {
        problems.push("manifest records no SQLite migrations".to_owned());
    }
    if manifest.sqlite.integrity_check != "ok" {
        problems.push(format!(
            "manifest integrity_check is {:?}",
            manifest.sqlite.integrity_check
        ));
    }
    let snapshot = bundle.join(&manifest.sqlite.path);
    match inspect_sqlite(&snapshot).await {
        Ok(inspection) => {
            if inspection.migrations != manifest.sqlite.migrations {
                problems.push(format!(
                    "SQLite migrations differ: snapshot has {:?}, manifest has {:?}",
                    inspection.migrations, manifest.sqlite.migrations
                ));
            }
            if inspection.tables != manifest.sqlite.tables {
                problems.push(format!(
                    "SQLite table row counts differ: snapshot has {:?}, manifest has {:?}",
                    inspection.tables, manifest.sqlite.tables
                ));
            }
        }
        Err(err) => problems.push(format!("SQLite snapshot check failed: {err:#}")),
    }
    if problems.is_empty() {
        report.check(
            true,
            "sqlite",
            format!(
                "integrity=ok schema=[{}] tables={} rows={}",
                manifest
                    .sqlite
                    .migrations
                    .iter()
                    .map(|migration| migration.version.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                manifest.sqlite.tables.len(),
                manifest.sqlite.tables.values().sum::<u64>()
            ),
        );
    } else {
        for problem in problems {
            report.check(false, "sqlite", problem);
        }
    }
    Ok(())
}

fn verify_clickhouse_manifest(
    manifest: &Manifest,
    paths: &BTreeMap<String, FileEntry>,
    report: &mut Report,
) {
    let ch = &manifest.clickhouse;
    if ch.skipped {
        report.check(
            true,
            "clickhouse",
            format!(
                "skipped ({})",
                ch.skip_reason.as_deref().unwrap_or("no reason recorded")
            ),
        );
        return;
    }
    let mut problems = Vec::new();
    match &ch.database {
        Some(database) if validate_ch_identifier(database).is_ok() => {}
        Some(database) => problems.push(format!("invalid ClickHouse database name {database:?}")),
        None => problems.push("clickhouse.database is missing".to_owned()),
    }
    if ch.schema_versions.is_empty() {
        problems.push("no ClickHouse schema versions recorded".to_owned());
    }
    if ch.tables.is_empty() {
        problems.push("no ClickHouse table metadata recorded".to_owned());
    }
    let mut table_names = BTreeSet::new();
    for table in &ch.tables {
        if validate_ch_identifier(&table.name).is_err() || !table_names.insert(table.name.clone()) {
            problems.push(format!(
                "invalid or duplicate ClickHouse table name {:?}",
                table.name
            ));
        }
        if table.checksum.is_empty() || table.checksum.parse::<u64>().is_err() {
            problems.push(format!(
                "invalid checksum for ClickHouse table {}",
                table.name
            ));
        }
    }
    match &ch.backup_file {
        Some(file) if file == CLICKHOUSE_ARCHIVE_PATH => match paths.get(file) {
            Some(entry) if Some(entry.sha256.as_str()) == ch.backup_sha256.as_deref() => {}
            Some(_) => problems.push("clickhouse backup sha256 differs from file list".to_owned()),
            None => problems.push("clickhouse backup archive missing from file list".to_owned()),
        },
        Some(file) => problems.push(format!("unexpected clickhouse backup path {file:?}")),
        None => problems.push("clickhouse backup_file is missing".to_owned()),
    }
    if problems.is_empty() {
        report.check(
            true,
            "clickhouse",
            format!(
                "database={} schema=[{}] tables={} rows={} backup_archive=sha256",
                ch.database.as_deref().unwrap_or("-"),
                ch.schema_versions.join(","),
                ch.tables.len(),
                ch.tables.iter().map(|table| table.rows).sum::<u64>()
            ),
        );
    } else {
        for problem in problems {
            report.check(false, "clickhouse", problem);
        }
    }
}

fn verify_pcap_manifest(
    _bundle: &Path,
    manifest: &Manifest,
    paths: &BTreeMap<String, FileEntry>,
    report: &mut Report,
) -> Result<()> {
    let pcap = &manifest.pcap;
    if pcap.ring_backed_up {
        report.check(
            false,
            "pcap",
            "manifest claims the ring was backed up".to_owned(),
        );
    }
    if pcap.skipped {
        if !pcap.files.is_empty() {
            report.check(
                false,
                "pcap",
                "skipped pcap manifest lists files".to_owned(),
            );
        } else {
            report.check(
                true,
                "pcap",
                format!(
                    "skipped ({})",
                    pcap.skip_reason.as_deref().unwrap_or("no reason recorded")
                ),
            );
        }
        return Ok(());
    }
    let mut problems = Vec::new();
    let mut total = 0u64;
    let mut seen = BTreeSet::new();
    for file in &pcap.files {
        if validate_relative_path(&file.path).is_err() || !seen.insert(file.path.clone()) {
            problems.push(format!("invalid or duplicate PCAP path {:?}", file.path));
            continue;
        }
        let global = format!("{PCAP_FLOWS_PATH}/{}", file.path);
        match paths.get(&global) {
            Some(entry) if entry.size == file.size && entry.sha256 == file.sha256 => {}
            Some(_) => problems.push(format!("{global}: manifest entry differs from file list")),
            None => problems.push(format!("{global}: missing from manifest file list")),
        }
        total = total.saturating_add(file.size);
    }
    if total != pcap.total_bytes {
        problems.push(format!(
            "PCAP total_bytes {} differs from sum of files {}",
            pcap.total_bytes, total
        ));
    }
    if problems.is_empty() {
        report.check(
            true,
            "pcap",
            format!(
                "{} file(s), {} bytes, sha256 verified (ring not backed up)",
                pcap.files.len(),
                pcap.total_bytes
            ),
        );
    } else {
        for problem in problems {
            report.check(false, "pcap", problem);
        }
    }
    Ok(())
}

// --- restore --------------------------------------------------------------

async fn restore_inner(
    bundle: &Path,
    manifest: &Manifest,
    target_config: &Config,
    options: &RestoreOptions,
    mut report: Report,
) -> Result<RestoreReport> {
    let mut target = target_config.clone();
    let target_db = target_clickhouse_database(target_config, options)?;
    target.storage.clickhouse.database = target_db.clone();
    let target_sqlite = target.storage.sqlite.path.clone();
    let target_flows_dir = crate::pcap::absolute_flows_dir(&target.pcap.flows_dir);
    let secret_store = SecretStore::for_config(&target);
    let target_secrets_dir = secret_store.active_dir().to_path_buf();
    let protected_roots = protected_target_roots(&target);

    report.check(
        true,
        "bundle",
        format!(
            "verified: {} file(s), schema=[{}], clickhouse={}",
            manifest.files.len(),
            manifest
                .sqlite
                .migrations
                .iter()
                .map(|migration| migration.version.to_string())
                .collect::<Vec<_>>()
                .join(","),
            if manifest.clickhouse.skipped {
                "skipped"
            } else {
                "included"
            }
        ),
    );
    if manifest.consistency == ConsistencyMode::Concurrent {
        let detail = manifest
            .consistency_note
            .clone()
            .unwrap_or_else(|| "created with --allow-concurrent-writes".to_owned());
        report.na("consistency", format!("concurrent mode: {detail}"));
    }

    // --- preflight: refuse non-empty targets unless --force ---------------
    let mut non_empty = Vec::new();
    match fs::symlink_metadata(&target_sqlite) {
        Ok(_) => non_empty.push(format!("SQLite {}", target_sqlite.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => bail!(
            "cannot inspect target SQLite {}: {err}",
            target_sqlite.display()
        ),
    }
    for suffix in ["-wal", "-shm"] {
        let sidecar = sqlite_sidecar(&target_sqlite, suffix);
        if sidecar.exists() {
            non_empty.push(format!("SQLite sidecar {}", sidecar.display()));
        }
    }
    if dir_has_any_entry(secret_store.active_dir())? {
        non_empty.push(format!("secrets {}", secret_store.active_dir().display()));
    }
    if dir_has_any_entry(secret_store.pending_dir())? {
        non_empty.push(format!(
            "pending secrets {}",
            secret_store.pending_dir().display()
        ));
    }
    if !manifest.pcap.skipped && dir_has_any_entry(&target_flows_dir)? {
        non_empty.push(format!("PCAP {}", target_flows_dir.display()));
    }
    if !options.force && !non_empty.is_empty() {
        bail!(
            "target environment is not empty ({}); pass --force to overwrite",
            non_empty.join(", ")
        );
    }

    let restored_secret_password = secret_from_bundle(bundle, &manifest.config.secrets)?;
    let ch_store = if manifest.clickhouse.skipped {
        None
    } else {
        let ch_config = target_ch_config(&target, &target_db, restored_secret_password.as_deref());
        let store = ClickHouseStore::connect(&ch_config)
            .await
            .context("cannot build target ClickHouse client")?;
        let ping = timeout(CH_PING_TIMEOUT, store.ping())
            .await
            .map_err(|_| anyhow!("target ClickHouse ping timed out"))?;
        ping.with_context(|| {
            format!(
                "cannot reach target ClickHouse at {}",
                ch_config.display_url()
            )
        })?;
        let tables = read_ch_table_names(&store, &target_db).await?;
        if !tables.is_empty() && !options.force {
            non_empty.push(format!(
                "ClickHouse database {target_db} ({} table(s))",
                tables.len()
            ));
        }
        if !options.force && !non_empty.is_empty() {
            bail!(
                "target environment is not empty ({}); pass --force to overwrite",
                non_empty.join(", ")
            );
        }
        Some((store, ch_config, tables))
    };
    if options.force {
        report.note(format!(
            "force enabled: overwriting existing target data ({})",
            if non_empty.is_empty() {
                "none detected".to_owned()
            } else {
                non_empty.join(", ")
            }
        ));
        if !manifest.pcap.skipped {
            validate_force_directory(&target_flows_dir, &protected_roots, "PCAP flows_dir")?;
        }
        validate_force_directory(
            secret_store.active_dir(),
            &protected_roots,
            "active secret directory",
        )?;
        validate_force_directory(
            secret_store.pending_dir(),
            &protected_roots,
            "pending secret directory",
        )?;
    }

    // --- restore SQLite ---------------------------------------------------
    // Stage and validate the snapshot on a temporary file; only replace the
    // target once integrity/schema/row counts match the manifest.
    if let Some(parent) = target_sqlite.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_if_missing(parent)?;
    }
    validate_target_sqlite_slots(&target_sqlite)?;
    let (tmp_sqlite, snapshot_inspection) =
        match stage_sqlite_snapshot(bundle, &manifest.sqlite, &target_sqlite).await? {
            Ok(staged) => staged,
            Err(problem) => {
                report.check(false, "sqlite snapshot", problem);
                return Ok(build_restore_report(
                    report,
                    target_db,
                    &target_sqlite,
                    &target_secrets_dir,
                    &target_flows_dir,
                ));
            }
        };
    let mut tmp_guard = StagingFileGuard::new(tmp_sqlite.clone());
    if options.force {
        remove_file_if_exists(&target_sqlite)?;
    } else if target_sqlite.exists() {
        bail!(
            "target SQLite {} appeared during restore; refusing to overwrite",
            target_sqlite.display()
        );
    }
    for suffix in ["-wal", "-shm"] {
        remove_file_if_exists(&sqlite_sidecar(&target_sqlite, suffix))?;
    }
    fs::rename(&tmp_sqlite, &target_sqlite).with_context(|| {
        format!(
            "cannot move SQLite snapshot into {}",
            target_sqlite.display()
        )
    })?;
    tmp_guard.disarm();
    fs::set_permissions(&target_sqlite, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot restrict {}", target_sqlite.display()))?;
    report.check(
        true,
        "sqlite snapshot",
        format!(
            "sha256 match; integrity=ok; schema=[{}]; row counts match manifest ({} tables, {} rows)",
            snapshot_inspection
                .migrations
                .iter()
                .map(|migration| migration.version.to_string())
                .collect::<Vec<_>>()
                .join(","),
            snapshot_inspection.tables.len(),
            snapshot_inspection.tables.values().sum::<u64>()
        ),
    );

    // Rebase environment-specific configuration fields onto the target host
    // so `serve` (which prefers the applied SQLite snapshot) uses target
    // paths/connection settings and never silently points at the source host.
    let rebase = rebase_sqlite_config(&target_sqlite, &target).await?;

    // --- restore secrets ---------------------------------------------------
    if options.force {
        clear_secret_flat_dir(
            secret_store.active_dir(),
            &protected_roots,
            "active secret directory",
        )?;
        clear_secret_flat_dir(
            secret_store.pending_dir(),
            &protected_roots,
            "pending secret directory",
        )?;
    }
    ensure_dir_private(secret_store.active_dir())?;
    let mut secret_problems = Vec::new();
    for file in &manifest.config.secrets.files {
        validate_secret_name(&file.name)?;
        let source = bundle.join(format!("{SECRETS_DIR_PATH}/{}", file.name));
        let dest = secret_store.active_dir().join(&file.name);
        match copy_file_hashed(&source, &dest, 0o600) {
            Ok((size, sha)) if size == file.size && sha == file.sha256 => {}
            Ok(_) => {
                secret_problems.push(format!("{}: size/sha256 mismatch after restore", file.name))
            }
            Err(err) => secret_problems.push(format!("{}: {err:#}", file.name)),
        }
    }
    let restored_names = list_secret_active_names(secret_store.active_dir())?;
    let expected_names = sorted_unique(
        &manifest
            .config
            .secrets
            .files
            .iter()
            .map(|file| file.name.clone())
            .collect::<Vec<_>>(),
    );
    let names_ok = restored_names == expected_names;
    let secrets_ok = names_ok && secret_problems.is_empty();
    if !names_ok {
        secret_problems.push(format!(
            "restored active secret file set differs: expected {}, found {}",
            expected_names.len(),
            restored_names.len()
        ));
    }
    report.check(
        secrets_ok,
        "secrets",
        if secrets_ok {
            format!(
                "{} active file(s) restored, hashes match, 0600 in 0700 dir; pending excluded",
                manifest.config.secrets.files.len()
            )
        } else {
            format!(
                "restore verification failed: {}",
                secret_problems.join("; ")
            )
        },
    );
    if manifest.config.secrets.credentials_dir_present {
        report.note(
            "source $CREDENTIALS_DIRECTORY fallback was present and is not included in the bundle",
        );
    }
    if let Some(bundle_password) = &restored_secret_password
        && !target.storage.clickhouse.password.is_empty()
        && target.storage.clickhouse.password != settings::SECRET_MASK
        && target.storage.clickhouse.password.as_bytes() != bundle_password.as_bytes()
    {
        report.note(
            "target config ClickHouse password differs from the restored secret; `serve` will use the restored secret (storage-clickhouse-password)",
        );
    }

    // --- restore PCAP ------------------------------------------------------
    let mut restored_pcap_files: Option<BTreeSet<String>> = None;
    if manifest.pcap.skipped {
        report.check(
            true,
            "pcap",
            format!(
                "skipped ({})",
                manifest
                    .pcap
                    .skip_reason
                    .as_deref()
                    .unwrap_or("no reason recorded")
            ),
        );
    } else {
        if options.force {
            clear_managed_flows_dir(&target_flows_dir, &protected_roots)?;
        }
        ensure_dir_private(&target_flows_dir)?;
        // Create the managed directory skeleton (`YYYY/MM/DD` components are
        // created/tightened per file below; `tmp` is part of the extractor
        // layout). Every existing component must be a real directory and ends
        // up 0700; symlinks are refused.
        ensure_private_subdirs(&target_flows_dir, Path::new("tmp"))?;
        let mut bad = Vec::new();
        for file in &manifest.pcap.files {
            let rel = validate_relative_path(&file.path)?;
            let source = bundle.join(format!("{PCAP_FLOWS_PATH}/{}", file.path));
            if let Some(parent) = rel.parent() {
                ensure_private_subdirs(&target_flows_dir, parent)?;
            }
            let dest = target_flows_dir.join(&rel);
            match copy_file_hashed(&source, &dest, 0o600) {
                Ok((size, sha)) if size == file.size && sha == file.sha256 => {}
                Ok(_) => bad.push(format!("{}: size/sha256 mismatch after restore", file.path)),
                Err(err) => bad.push(format!("{}: {err:#}", file.path)),
            }
        }
        let restored = collect_pcap_files(&target_flows_dir)?;
        let expected: BTreeSet<String> = manifest
            .pcap
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect();
        let actual: BTreeSet<String> = restored
            .iter()
            .map(|item| rel_string(&item.relative))
            .collect();
        restored_pcap_files = Some(actual.clone());
        if actual != expected {
            bad.push(format!(
                "restored PCAP file set differs: expected {} file(s), found {}",
                expected.len(),
                actual.len()
            ));
        }
        if bad.is_empty() {
            report.check(
                true,
                "pcap",
                format!(
                    "{} file(s), {} bytes restored, sha256 verified, 0600 files in 0700 dirs (ring skipped)",
                    manifest.pcap.files.len(),
                    manifest.pcap.total_bytes
                ),
            );
        } else {
            for problem in bad {
                report.check(false, "pcap", problem);
            }
        }
    }

    // --- restore ClickHouse + compare -------------------------------------
    let mut ch_store_for_pcap = None;
    if manifest.clickhouse.skipped {
        report.check(
            true,
            "clickhouse",
            format!(
                "skipped ({})",
                manifest
                    .clickhouse
                    .skip_reason
                    .as_deref()
                    .unwrap_or("no reason recorded")
            ),
        );
    } else {
        let Some((store, _ch_config, existing_tables)) = ch_store.as_ref() else {
            bail!("internal error: ClickHouse preflight missing");
        };
        let drop_existing = options.force && !existing_tables.is_empty();
        if drop_existing {
            drop_ch_database(store, &target_db).await?;
        }
        let (server_dir, local_dir) = staging_dirs(
            &target,
            options.clickhouse_server_dir.as_deref(),
            options.clickhouse_local_dir.as_deref(),
        );
        restore_clickhouse_archive(store, manifest, bundle, &target_db, &server_dir, &local_dir)
            .await?;
        let actual = read_clickhouse_metadata(store, &target_db, true, None).await?;
        verify_ch_matches_manifest(
            &manifest.clickhouse,
            &actual,
            manifest.consistency,
            &mut report,
        );
        ch_store_for_pcap = Some((store, target_db.clone()));
    }

    // --- PCAP table path rebase + consistency -----------------------------
    if let Some((store, db)) = &ch_store_for_pcap {
        let target_dir = {
            let text = target_flows_dir.to_string_lossy().into_owned();
            text.trim_end_matches('/').to_owned()
        };
        let source_abs = manifest.pcap.source_flows_dir.trim_end_matches('/');
        let source_configured = manifest.pcap.source_flows_dir_configured.as_str();
        if manifest
            .clickhouse
            .tables
            .iter()
            .any(|table| table.name == "pcap")
        {
            let rewrite = rewrite_pcap_paths(
                store,
                db,
                source_abs,
                source_configured,
                &target_dir,
                Some(&manifest.pcap),
            )
            .await?;
            if rewrite.updated > 0 {
                report.check(
                    true,
                    "clickhouse pcap paths",
                    format!(
                        "rebased {} row(s)/path(s) (absolute {} -> {}, relative-prefix {} -> {}, manifest-file relative {} -> {}); rows={} remaining_old=0",
                        rewrite.updated,
                        rewrite.updated_absolute,
                        source_abs,
                        rewrite.updated_relative,
                        target_dir,
                        rewrite.updated_manifest_relative,
                        target_dir,
                        rewrite.rows_after
                    ),
                );
                report.note(
                    "pcap.path values were rebased because the target flows_dir differs; the pcap table checksum was verified before this rewrite",
                );
            } else {
                report.check(
                    true,
                    "clickhouse pcap paths",
                    format!(
                        "no pcap.path rows matched source prefixes under {}; nothing to rebase",
                        source_abs
                    ),
                );
            }
        }
        if !manifest.pcap.skipped {
            if manifest.consistency == ConsistencyMode::Concurrent {
                report.na(
                    "clickhouse pcap rows",
                    "N/A: consistency=concurrent; restored pcap.path rows are not compared with backup metadata (restored PCAP files are still hash-verified)",
                );
            } else if let Some(restored_files) = &restored_pcap_files {
                verify_restored_pcap_rows(
                    store,
                    db,
                    &manifest.pcap,
                    &target_dir,
                    restored_files,
                    &mut report,
                )
                .await?;
            }
        }
    }

    // --- verify restored configuration ------------------------------------
    verify_restored_config(bundle, manifest, &target, &rebase, &mut report).await?;

    // Final SQLite invariant after rebase: counts unchanged.
    let final_sqlite = inspect_sqlite(&target_sqlite).await?;
    report.check(
        final_sqlite.migrations == manifest.sqlite.migrations
            && final_sqlite.tables == manifest.sqlite.tables,
        "sqlite",
        format!(
            "rewritten config keeps schema and row counts: {} table(s), {} row(s)",
            final_sqlite.tables.len(),
            final_sqlite.tables.values().sum::<u64>()
        ),
    );

    Ok(RestoreReport {
        report,
        target_clickhouse_database: target_db,
        target_sqlite,
        target_secrets_dir,
        target_flows_dir,
    })
}

async fn verify_restored_config(
    bundle: &Path,
    manifest: &Manifest,
    target: &Config,
    rebase: &RebaseOutcome,
    report: &mut Report,
) -> Result<()> {
    let pool = crate::observe::open_existing_sqlite_read_only(&target.storage.sqlite.path)
        .await
        .map_err(|err| anyhow!("{err}"))?
        .ok_or_else(|| {
            anyhow!(
                "restored SQLite database {} is missing",
                target.storage.sqlite.path.display()
            )
        })?;
    let actual = settings::export_current(&pool, target)
        .await
        .map_err(|err| anyhow!("cannot export restored settings: {err}"))?;
    drop(pool);

    let export_bytes = fs::read(bundle.join(&manifest.config.settings_export))
        .with_context(|| format!("cannot read {}", CONFIG_EXPORT_PATH))?;
    let expected_export: SettingsExport = serde_json::from_slice(&export_bytes)
        .context("cannot parse settings export from bundle")?;

    if manifest.config.applied_version.is_some() {
        let mut expected_config: Config = toml::from_str(&expected_export.config_toml)
            .context("backup settings export contains invalid TOML")?;
        rebase_config(&mut expected_config, target);
        let expected_toml =
            settings::export_toml(&expected_config, &manifest.config.secrets_configured)
                .map_err(|err| anyhow!("cannot rebuild expected export: {err}"))?;
        let version_ok = actual.version == manifest.config.applied_version;
        let export_ok = actual.config_toml == expected_toml;
        let secrets_ok = sorted_unique(&actual.secrets_configured)
            == sorted_unique(&manifest.config.secrets_configured);
        let mut problems = Vec::new();
        if !version_ok {
            problems.push(format!(
                "version differs (restored {:?}, manifest {:?})",
                actual.version, manifest.config.applied_version
            ));
        }
        if !export_ok {
            problems.push("exported config TOML differs after environment rebase".to_owned());
        }
        if !secrets_ok {
            problems.push("secrets_configured differs".to_owned());
        }
        if problems.is_empty() {
            report.check(
                true,
                "config",
                format!(
                    "version={} export matches manifest after environment rebase ({} wrote {})",
                    actual
                        .version
                        .map_or_else(|| "-".to_owned(), |version| version.to_string()),
                    if rebase.applied_rebased {
                        "rebased"
                    } else {
                        "no change"
                    },
                    rebase
                        .applied_version
                        .map_or_else(|| "-".to_owned(), |version| version.to_string())
                ),
            );
        } else {
            for problem in problems {
                report.check(false, "config", problem);
            }
        }
        if rebase.applied_rebased {
            report.note(
                "applied config environment fields (paths, SQLite path, ClickHouse url/database/user/spool_dir, PCAP/rules/GeoIP/server/suricata paths) were overlaid from the target config",
            );
        }
        if rebase.desired_rebased {
            report.note(
                "settings_desired draft configuration was also rebased to the target environment",
            );
        }
    } else {
        report.check(
            actual.version.is_none(),
            "config",
            format!(
                "no applied config snapshot in backup; target config file is in effect (restored export version={:?})",
                actual.version
            ),
        );
        report.note(
            "source sanitized config is preserved at config/sentinel.toml in the bundle; with no applied snapshot `serve` uses the target --config file",
        );
    }
    Ok(())
}

// --- SQLite helpers -------------------------------------------------------

struct SqliteInspection {
    migrations: Vec<SqliteMigration>,
    tables: BTreeMap<String, u64>,
}

async fn vacuum_into(pool: &sqlx::SqlitePool, destination: &Path) -> Result<()> {
    if destination.exists() {
        bail!(
            "SQLite snapshot destination {} already exists",
            destination.display()
        );
    }
    let text = destination
        .to_str()
        .ok_or_else(|| anyhow!("SQLite snapshot path is not valid UTF-8"))?;
    let escaped = text.replace('\'', "''");
    sqlx::query(sqlx::AssertSqlSafe(format!("VACUUM INTO '{escaped}'")))
        .execute(pool)
        .await
        .with_context(|| format!("SQLite VACUUM INTO {} failed", destination.display()))?;
    Ok(())
}

/// Pre-check the target SQLite path and WAL/SHM sidecars before any force
/// removal: existing entries must be regular files (not directories/symlinks).
fn validate_target_sqlite_slots(target_sqlite: &Path) -> Result<()> {
    for (path, label) in [
        (target_sqlite.to_path_buf(), "SQLite database"),
        (sqlite_sidecar(target_sqlite, "-wal"), "SQLite -wal sidecar"),
        (sqlite_sidecar(target_sqlite, "-shm"), "SQLite -shm sidecar"),
    ] {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {}
            Ok(_) => {
                bail!(
                    "refusing to replace {label} {}: existing path is not a regular file",
                    path.display()
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("cannot inspect {}", path.display()));
            }
        }
    }
    Ok(())
}

/// Copy the bundle snapshot to a sibling temp file and validate it against
/// the manifest (SHA-256, integrity, migrations, table row counts). On any
/// validation failure the temp file is removed and `Ok(Err(message))` is
/// returned; the target path is not touched by this helper.
async fn stage_sqlite_snapshot(
    bundle: &Path,
    sqlite: &SqliteManifest,
    target_sqlite: &Path,
) -> Result<std::result::Result<(PathBuf, SqliteInspection), String>> {
    let snapshot_source = bundle.join(&sqlite.path);
    let tmp_sqlite = target_sqlite.with_file_name(format!(
        ".{}.restore-{}",
        target_sqlite.file_name().map_or_else(
            || "sentinel.db".to_owned(),
            |name| name.to_string_lossy().into_owned()
        ),
        uuid::Uuid::new_v4()
    ));
    match copy_file_hashed(&snapshot_source, &tmp_sqlite, 0o600) {
        Ok((_size, sha)) if sha == sqlite.sha256 => {}
        Ok(_) => {
            let _ = fs::remove_file(&tmp_sqlite);
            return Ok(Err(
                "staged snapshot sha256 mismatch; target not modified".to_owned()
            ));
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_sqlite);
            return Err(err).context("cannot stage SQLite snapshot");
        }
    }
    let inspection = match inspect_sqlite(&tmp_sqlite).await {
        Ok(inspection) => inspection,
        Err(err) => {
            let _ = fs::remove_file(&tmp_sqlite);
            return Ok(Err(format!(
                "staged snapshot validation failed ({err:#}); target not modified"
            )));
        }
    };
    if inspection.migrations != sqlite.migrations || inspection.tables != sqlite.tables {
        let _ = fs::remove_file(&tmp_sqlite);
        return Ok(Err(format!(
            "staged snapshot schema/row counts differ from manifest (schema=[{}], tables={}); target not modified",
            inspection
                .migrations
                .iter()
                .map(|migration| migration.version.to_string())
                .collect::<Vec<_>>()
                .join(","),
            inspection.tables.len()
        )));
    }
    Ok(Ok((tmp_sqlite, inspection)))
}

async fn inspect_sqlite(path: &Path) -> Result<SqliteInspection> {
    let pool = crate::observe::open_existing_sqlite_read_only(path)
        .await
        .map_err(|err| anyhow!("{err}"))?
        .ok_or_else(|| anyhow!("SQLite database {} does not exist", path.display()))?;
    let integrity: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(&pool)
        .await
        .with_context(|| format!("PRAGMA integrity_check failed on {}", path.display()))?;
    if integrity != vec!["ok".to_owned()] {
        bail!(
            "SQLite integrity_check failed on {}: {}",
            path.display(),
            integrity.join("; ")
        );
    }
    let migration_rows =
        sqlx::query("SELECT version, description, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .context("cannot read _sqlx_migrations")?;
    let mut migrations = Vec::new();
    for row in migration_rows {
        let version: i64 = row.try_get("version").context("decode migration version")?;
        let description: String = row
            .try_get("description")
            .context("decode migration description")?;
        let success: i64 = row.try_get("success").context("decode migration success")?;
        migrations.push(SqliteMigration {
            version,
            description,
            success: success != 0,
        });
    }
    let table_names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master \
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .context("cannot list SQLite tables")?;
    let mut tables = BTreeMap::new();
    for name in table_names {
        let sql = format!("SELECT count(*) FROM {}", quote_sqlite_ident(&name));
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&pool)
            .await
            .with_context(|| format!("cannot count SQLite table {name}"))?;
        tables.insert(name, u64::try_from(count).unwrap_or(0));
    }
    drop(pool);
    Ok(SqliteInspection { migrations, tables })
}

fn quote_sqlite_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn sqlite_sidecar(path: &Path, suffix: &str) -> PathBuf {
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    path.with_file_name(format!("{name}{suffix}"))
}

struct RebaseOutcome {
    applied_version: Option<i64>,
    applied_rebased: bool,
    desired_rebased: bool,
}

async fn rebase_sqlite_config(path: &Path, target: &Config) -> Result<RebaseOutcome> {
    let read_pool = crate::observe::open_existing_sqlite_read_only(path)
        .await
        .map_err(|err| anyhow!("{err}"))?
        .ok_or_else(|| anyhow!("restored SQLite database {} is missing", path.display()))?;
    let applied_row = sqlx::query(
        "SELECT id, config_toml, version FROM config_versions \
         WHERE status = 'applied' ORDER BY version DESC LIMIT 1",
    )
    .fetch_optional(&read_pool)
    .await
    .context("cannot read applied config row")?;
    let applied_id: Option<String> = applied_row
        .as_ref()
        .map(|row| row.try_get::<String, _>("id").unwrap_or_default());
    let applied_toml: Option<String> = applied_row.as_ref().and_then(|row| {
        row.try_get::<Option<String>, _>("config_toml")
            .ok()
            .flatten()
    });
    let applied_version: Option<i64> = applied_row
        .as_ref()
        .and_then(|row| row.try_get::<i64, _>("version").ok());
    let desired_toml: Option<String> =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_optional(&read_pool)
            .await
            .context("cannot read settings_desired")?;
    drop(read_pool);

    let mut applied_new = None;
    if let (Some(id), Some(toml)) = (applied_id.as_deref(), applied_toml.as_deref())
        && let Some(after) = rebase_config_toml(toml, target, "applied configuration")?
    {
        applied_new = Some((id.to_owned(), after));
    }
    let desired_new = match desired_toml.as_deref() {
        Some(toml) => rebase_config_toml(toml, target, "desired configuration")?,
        None => None,
    };

    let applied_rebased = applied_new.is_some();
    let desired_rebased = desired_new.is_some();
    if applied_rebased || desired_rebased {
        let store = SqliteStore::connect(path)
            .await
            .context("cannot open restored SQLite for configuration rebase")?;
        let mut tx = store
            .pool()
            .begin()
            .await
            .context("cannot start SQLite rebase transaction")?;
        if let Some((id, toml)) = &applied_new {
            sqlx::query("UPDATE config_versions SET config_toml = ? WHERE id = ?")
                .bind(toml)
                .bind(id)
                .execute(&mut *tx)
                .await
                .context("cannot rebase applied configuration")?;
        }
        if let Some(toml) = &desired_new {
            sqlx::query("UPDATE settings_desired SET config_toml = ? WHERE id = 1")
                .bind(toml)
                .execute(&mut *tx)
                .await
                .context("cannot rebase desired configuration")?;
        }
        tx.commit()
            .await
            .context("cannot commit SQLite configuration rebase")?;
        let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(store.pool())
            .await;
        drop(store);
        for suffix in ["-wal", "-shm"] {
            let sidecar = sqlite_sidecar(path, suffix);
            if sidecar.exists() {
                let _ = fs::remove_file(sidecar);
            }
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot restrict {}", path.display()))?;
    }
    Ok(RebaseOutcome {
        applied_version,
        applied_rebased,
        desired_rebased,
    })
}

/// Rebase one stored config TOML snapshot; empty/whitespace snapshots are
/// skipped instead of being parsed into a default configuration.
fn rebase_config_toml(toml: &str, target: &Config, label: &str) -> Result<Option<String>> {
    if toml.trim().is_empty() {
        return Ok(None);
    }
    let mut config: Config =
        toml::from_str(toml).with_context(|| format!("restored {label} is not valid TOML"))?;
    let before = settings::sanitized_toml(&config)
        .map_err(|err| anyhow!("cannot normalize {label}: {err}"))?;
    rebase_config(&mut config, target);
    let after = settings::sanitized_toml(&config)
        .map_err(|err| anyhow!("cannot serialize rebased {label}: {err}"))?;
    Ok((after != before).then_some(after))
}

/// Overlay host/environment-specific fields from the target config onto a
/// restored configuration snapshot. Behavioral settings (sensor id, detections,
/// syslog, thresholds, rules sources, etc.) stay from the backup. Secret values
/// are never copied here.
pub fn rebase_config(config: &mut Config, target: &Config) {
    config.paths = target.paths.clone();
    config.storage.sqlite = target.storage.sqlite.clone();
    config.storage.clickhouse.url = target.storage.clickhouse.url.clone();
    config.storage.clickhouse.database = target.storage.clickhouse.database.clone();
    config.storage.clickhouse.user = target.storage.clickhouse.user.clone();
    config.storage.clickhouse.spool_dir = target.storage.clickhouse.spool_dir.clone();
    config.pcap.flows_dir = target.pcap.flows_dir.clone();
    config.pcap.ring_dir = target.pcap.ring_dir.clone();
    config.capture.ring_dir = target.capture.ring_dir.clone();
    config.rules.sources_dir = target.rules.sources_dir.clone();
    config.rules.rules_dir = target.rules.rules_dir.clone();
    config.rules.staging_dir = target.rules.staging_dir.clone();
    config.rules.overrides_dir = target.rules.overrides_dir.clone();
    config.geoip.dir = target.geoip.dir.clone();
    config.server.bind = target.server.bind.clone();
    config.server.web_root = target.server.web_root.clone();
    config.suricata.binary = target.suricata.binary.clone();
    config.suricata.eve_socket = target.suricata.eve_socket.clone();
    config.suricata.command_socket = target.suricata.command_socket.clone();
    config.suricata.config_path = target.suricata.config_path.clone();
}

// --- consistency fingerprints ---------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FileDigest {
    exists: bool,
    size: u64,
    sha256: String,
}

fn file_digest(path: &Path) -> Result<FileDigest> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FileDigest::default());
        }
        Err(err) => {
            return Err(err).with_context(|| format!("cannot open {}", path.display()));
        }
    };
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size = size.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    Ok(FileDigest {
        exists: true,
        size,
        sha256: hex::encode(hasher.finalize()),
    })
}

fn file_digest_optional(path: Option<&Path>) -> Result<Option<FileDigest>> {
    path.map(file_digest).transpose()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SqliteSourceFingerprint {
    main: FileDigest,
    wal: FileDigest,
    applied_version: Option<i64>,
    export_config_sha256: String,
    secrets_configured: Vec<String>,
}

async fn sqlite_source_fingerprint(
    pool: &sqlx::SqlitePool,
    sqlite_path: &Path,
    file_config: &Config,
) -> Result<SqliteSourceFingerprint> {
    let main = file_digest(sqlite_path)?;
    let wal = file_digest(&sqlite_sidecar(sqlite_path, "-wal"))?;
    let export = settings::export_current(pool, file_config)
        .await
        .map_err(|err| anyhow!("cannot read source settings for consistency check: {err}"))?;
    Ok(SqliteSourceFingerprint {
        main,
        wal,
        applied_version: export.version,
        export_config_sha256: sha256_bytes(export.config_toml.as_bytes()),
        secrets_configured: sorted_unique(&export.secrets_configured),
    })
}

async fn sqlite_source_fingerprint_from_path(
    sqlite_path: &Path,
    file_config: &Config,
) -> Result<SqliteSourceFingerprint> {
    let pool = crate::observe::open_existing_sqlite_read_only(sqlite_path)
        .await
        .map_err(|err| anyhow!("{err}"))?
        .ok_or_else(|| {
            anyhow!(
                "SQLite database {} disappeared during backup",
                sqlite_path.display()
            )
        })?;
    let fingerprint = sqlite_source_fingerprint(&pool, sqlite_path, file_config).await?;
    drop(pool);
    Ok(fingerprint)
}

fn active_secret_hashes(store: &SecretStore) -> Result<BTreeMap<String, (u64, String)>> {
    let active_dir = store.active_dir();
    let mut result = BTreeMap::new();
    if !active_dir.exists() {
        return Ok(result);
    }
    let meta = fs::symlink_metadata(active_dir)
        .with_context(|| format!("cannot inspect secret dir {}", active_dir.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        bail!(
            "active secret path {} is not a directory",
            active_dir.display()
        );
    }
    let mut entries: Vec<_> = fs::read_dir(active_dir)
        .with_context(|| format!("cannot read secret dir {}", active_dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("cannot read secret dir {}", active_dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        validate_secret_name(&name)?;
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.file_type().is_file() || meta.file_type().is_symlink() {
            bail!(
                "active secret path {} is not a regular file",
                entry.path().display()
            );
        }
        let (size, sha) = sha256_file(&entry.path())?;
        result.insert(name, (size, sha));
    }
    Ok(result)
}

fn pcap_fingerprint(files: &[PcapFile]) -> Result<Vec<(String, u64, u128)>> {
    let mut entries = Vec::with_capacity(files.len());
    for file in files {
        let relative = pcap_relative_string(&file.relative)?;
        let modified = file
            .modified
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        entries.push((relative, file.size, modified));
    }
    entries.sort();
    Ok(entries)
}

// --- secret helpers -------------------------------------------------------

fn backup_secrets(
    store: &SecretStore,
    out: &Path,
    files: &mut Vec<FileEntry>,
) -> Result<SecretsManifest> {
    ensure_dir_private(&out.join(SECRETS_DIR_PATH))?;
    let active_dir = store.active_dir();
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    if active_dir.exists() {
        let meta = fs::symlink_metadata(active_dir)
            .with_context(|| format!("cannot inspect secret dir {}", active_dir.display()))?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            bail!(
                "active secret path {} is not a directory",
                active_dir.display()
            );
        }
        for entry in fs::read_dir(active_dir)
            .with_context(|| format!("cannot read secret dir {}", active_dir.display()))?
        {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            validate_secret_name(&name)?;
            let meta = fs::symlink_metadata(entry.path())?;
            if !meta.file_type().is_file() || meta.file_type().is_symlink() {
                bail!(
                    "active secret path {} is not a regular file",
                    entry.path().display()
                );
            }
            entries.push((name, entry.path()));
        }
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let mut secret_files = Vec::new();
    for (name, source) in entries {
        let rel = format!("{SECRETS_DIR_PATH}/{name}");
        let dest = out.join(&rel);
        let (size, sha) = copy_file_hashed(&source, &dest, 0o600)?;
        files.push(FileEntry {
            path: rel,
            size,
            sha256: sha.clone(),
        });
        secret_files.push(SecretFileEntry {
            name,
            size,
            sha256: sha,
        });
    }
    let pending_present = store.has_any_pending();
    let credentials_dir_present = store.credentials_dir().is_some_and(|dir| dir.is_dir());
    Ok(SecretsManifest {
        active_dir: SECRETS_DIR_PATH.to_owned(),
        files: secret_files,
        pending_excluded: true,
        pending_present,
        credentials_dir_present,
        note: "Active secret files are stored in plaintext inside this bundle (0600); protect the backup medium. Pending drafts and the read-only CREDENTIALS_DIRECTORY fallback are not backed up.".to_owned(),
    })
}

/// Read the restored ClickHouse password from the bundle without logging it.
fn secret_from_bundle(bundle: &Path, secrets: &SecretsManifest) -> Result<Option<String>> {
    let file_name = SecretStore::file_name(SECRET_CLICKHOUSE_PASSWORD);
    if !secrets.files.iter().any(|file| file.name == file_name) {
        return Ok(None);
    }
    let path = bundle.join(format!("{SECRETS_DIR_PATH}/{file_name}"));
    let bytes = fs::read(&path)
        .with_context(|| format!("cannot read restored secret file {}", path.display()))?;
    let text = String::from_utf8(bytes).context("ClickHouse secret file is not UTF-8")?;
    Ok(Some(text))
}

fn list_secret_active_names(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    if !dir.exists() {
        return Ok(names);
    }
    for entry in
        fs::read_dir(dir).with_context(|| format!("cannot read secret dir {}", dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            bail!(
                "restored secret path {} is not a regular file",
                entry.path().display()
            );
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

// --- PCAP helpers ---------------------------------------------------------

struct PcapFile {
    relative: PathBuf,
    absolute: PathBuf,
    size: u64,
    modified: SystemTime,
}

fn collect_pcap_files(root: &Path) -> Result<Vec<PcapFile>> {
    let mut files = Vec::new();
    if !root.exists() {
        return Ok(files);
    }
    let meta = fs::symlink_metadata(root)
        .with_context(|| format!("cannot inspect PCAP directory {}", root.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        bail!("PCAP flows path {} is not a directory", root.display());
    }
    walk_pcap(root, root, 0, &mut files)?;
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(files)
}

fn walk_pcap(root: &Path, dir: &Path, depth: usize, files: &mut Vec<PcapFile>) -> Result<()> {
    if depth > 8 {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("cannot read {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("cannot read {}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_pcap(root, &path, depth + 1, files)?;
        } else if meta.is_file()
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".pcap.zst"))
        {
            let relative = path
                .strip_prefix(root)
                .with_context(|| format!("cannot relativize {}", path.display()))?
                .to_path_buf();
            // Validate before recording anything: a Linux filename may legally
            // contain `..` or backslashes, which must never become path
            // separators in the bundle.
            pcap_relative_string(&relative)?;
            files.push(PcapFile {
                relative,
                absolute: path,
                size: meta.len(),
                modified: meta.modified().unwrap_or(UNIX_EPOCH),
            });
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
struct PcapRowAccumulator {
    total_distinct: u64,
    attributed: u64,
    orphan_count: u64,
    orphan_xor: u64,
    missing_files_count: u64,
    missing_examples: Vec<String>,
    orphan_examples: Vec<String>,
}

impl PcapRowAccumulator {
    fn observe(
        &mut self,
        path: &str,
        manifest_files: &BTreeSet<String>,
        pcap: &PcapManifest,
        target_dir: &str,
        restored_files: &BTreeSet<String>,
    ) {
        self.total_distinct = self.total_distinct.saturating_add(1);
        let identity = restored_pcap_identity(
            path,
            &pcap.source_flows_dir,
            &pcap.source_flows_dir_configured,
            target_dir,
        );
        if manifest_files.contains(&identity) {
            if restored_files.contains(&identity) {
                self.attributed = self.attributed.saturating_add(1);
            } else {
                self.missing_files_count = self.missing_files_count.saturating_add(1);
                if self.missing_examples.len() < 5 {
                    self.missing_examples.push(path.to_owned());
                }
            }
        } else {
            self.orphan_count = self.orphan_count.saturating_add(1);
            self.orphan_xor ^= identity_digest(&identity);
            if self.orphan_examples.len() < 5 {
                self.orphan_examples.push(identity);
            }
        }
    }

    fn orphan_digest(&self) -> String {
        format!("{:016x}", self.orphan_xor)
    }
}

fn restored_pcap_identity(
    path: &str,
    source_abs: &str,
    source_configured: &str,
    target_dir: &str,
) -> String {
    let target_prefix = pcap_path_prefix(target_dir);
    if let Some(relative) = path.strip_prefix(&target_prefix) {
        return relative.to_owned();
    }
    if !path.starts_with('/') {
        let normalized = strip_leading_dot_slash(path);
        if let Some(prefix) = configured_relative_prefix(source_configured)
            && let Some(relative) = normalized.strip_prefix(&prefix)
        {
            return relative.to_owned();
        }
        return normalized.to_owned();
    }
    if !source_abs.trim().is_empty()
        && let Some(relative) = path.strip_prefix(&pcap_path_prefix(source_abs))
    {
        return relative.to_owned();
    }
    path.to_owned()
}

async fn verify_restored_pcap_rows(
    store: &ClickHouseStore,
    database: &str,
    pcap: &PcapManifest,
    target_dir: &str,
    restored_files: &BTreeSet<String>,
    report: &mut Report,
) -> Result<()> {
    let manifest_files: BTreeSet<String> =
        pcap.files.iter().map(|file| file.path.clone()).collect();
    let sql = format!(
        "SELECT DISTINCT path FROM {}.{} ORDER BY path",
        quote_ch_ident(database),
        quote_ch_ident("pcap")
    );
    let client = store.bootstrap_client();
    let accumulator = ch_timeout("read restored pcap paths", CH_QUERY_TIMEOUT, async {
        let mut cursor = client.query(&sql).fetch::<ChPathRow>()?;
        let mut accumulator = PcapRowAccumulator::default();
        while let Some(row) = cursor.next().await? {
            accumulator.observe(&row.path, &manifest_files, pcap, target_dir, restored_files);
        }
        Ok::<_, clickhouse::error::Error>(accumulator)
    })
    .await?;
    let expected_orphans = match (
        pcap.orphan_distinct_paths,
        pcap.orphan_paths_digest.as_deref(),
    ) {
        (Some(count), Some(digest)) => Some((count, digest.to_owned())),
        _ => None,
    };
    let orphans_ok = match &expected_orphans {
        Some((count, digest)) => {
            accumulator.orphan_count == *count && accumulator.orphan_digest() == *digest
        }
        None => accumulator.orphan_count == 0,
    };
    let rows_ok = accumulator.missing_files_count == 0 && orphans_ok;
    report.check(
        rows_ok,
        "clickhouse pcap rows",
        if rows_ok {
            format!(
                "{} distinct pcap.path value(s): {} attributed to restored files{}",
                accumulator.total_distinct,
                accumulator.attributed,
                if accumulator.orphan_count > 0 {
                    format!(
                        ", {} source orphan path(s) recorded in manifest and preserved",
                        accumulator.orphan_count
                    )
                } else {
                    String::new()
                }
            )
        } else {
            let expected_text = expected_orphans
                .as_ref()
                .map_or_else(
                    || "none".to_owned(),
                    |(count, digest)| format!("count={count} digest={digest}"),
                );
            format!(
                "rows pointing at missing restored files={} (examples: {:?}); orphan paths={} digest={} expected={} (examples: {:?})",
                accumulator.missing_files_count,
                accumulator.missing_examples,
                accumulator.orphan_count,
                accumulator.orphan_digest(),
                expected_text,
                accumulator.orphan_examples
            )
        },
    );
    if rows_ok && accumulator.orphan_count > 0 {
        report.note(format!(
            "{} distinct source orphan pcap.path value(s) (files not present in the backup bundle) were preserved and accepted as orphan rows",
            accumulator.orphan_count
        ));
    }
    if let Some(expected) = pcap.pcap_table_rows {
        let count_sql = format!(
            "SELECT count() AS n FROM {}.{}",
            quote_ch_ident(database),
            quote_ch_ident("pcap")
        );
        let count = ch_timeout(
            "count restored pcap rows",
            CH_QUERY_TIMEOUT,
            store
                .bootstrap_client()
                .query(&count_sql)
                .fetch_one::<ChCountRow>(),
        )
        .await?;
        report.check(
            count.n == expected,
            "clickhouse pcap table",
            format!(
                "rows={} expected={} {}",
                count.n,
                expected,
                if count.n == expected {
                    "match"
                } else {
                    "MISMATCH"
                }
            ),
        );
    }
    if let Some(expected_distinct) = pcap.pcap_table_distinct_paths {
        report.check(
            accumulator.total_distinct == expected_distinct,
            "clickhouse pcap distinct paths",
            format!(
                "distinct_paths={} expected={} {}",
                accumulator.total_distinct,
                expected_distinct,
                if accumulator.total_distinct == expected_distinct {
                    "match"
                } else {
                    "MISMATCH"
                }
            ),
        );
    }
    Ok(())
}

#[derive(clickhouse::Row, Deserialize)]
struct ChPathRow {
    path: String,
}

// --- ClickHouse helpers ---------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct PcapPathSummary {
    distinct_paths: u64,
    orphan_distinct_paths: u64,
    orphan_paths_digest: String,
}

struct PcapPathContext {
    source_abs: String,
    source_configured: String,
    files: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChMetadata {
    server_version: String,
    schema_versions: Vec<String>,
    tables: Vec<ClickHouseTable>,
    pcap_summary: Option<PcapPathSummary>,
}

struct ChArchive {
    sha256: String,
}

#[derive(clickhouse::Row, Deserialize)]
struct ChStatRow {
    n: u64,
    h: String,
}

#[derive(clickhouse::Row, Deserialize)]
struct ChCountRow {
    n: u64,
}

#[derive(clickhouse::Row, Deserialize)]
struct ChNameRow {
    name: String,
}

#[derive(clickhouse::Row, Deserialize)]
struct ChVersionRow {
    v: String,
}

#[derive(clickhouse::Row, Deserialize)]
struct ChSchemaVersionRow {
    version: String,
}

async fn ch_timeout<T, E, F>(label: &str, limit: Duration, future: F) -> Result<T>
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
    E: std::error::Error + Send + Sync + 'static,
{
    match timeout(limit, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(anyhow::Error::new(err).context(format!("ClickHouse {label} failed"))),
        Err(_) => Err(anyhow!(
            "ClickHouse {label} timed out after {}s",
            limit.as_secs()
        )),
    }
}

fn validate_ch_identifier(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        bail!("invalid ClickHouse identifier {name:?}");
    }
    Ok(())
}

fn quote_ch_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn ch_quote_string(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn target_clickhouse_database(config: &Config, options: &RestoreOptions) -> Result<String> {
    let database = options
        .target_clickhouse_database
        .clone()
        .unwrap_or_else(|| config.storage.clickhouse.database.clone());
    validate_ch_identifier(&database)?;
    if matches!(
        database.as_str(),
        "system" | "default" | "INFORMATION_SCHEMA" | "information_schema"
    ) {
        bail!("refusing to restore into reserved ClickHouse database {database:?}");
    }
    Ok(database)
}

fn target_ch_config(
    target: &Config,
    target_db: &str,
    restored_secret_password: Option<&str>,
) -> crate::config::ClickHouseConfig {
    let mut ch_config = target.storage.clickhouse.clone();
    ch_config.database = target_db.to_owned();
    if (ch_config.password.is_empty() || ch_config.password == settings::SECRET_MASK)
        && let Some(password) = restored_secret_password
    {
        ch_config.password = password.to_owned();
    }
    ch_config
}

async fn read_ch_table_names(store: &ClickHouseStore, database: &str) -> Result<Vec<String>> {
    validate_ch_identifier(database)?;
    let rows = ch_timeout(
        "list tables",
        CH_QUERY_TIMEOUT,
        store
            .bootstrap_client()
            .query("SELECT name FROM system.tables WHERE database = ? ORDER BY name")
            .bind(database)
            .fetch_all::<ChNameRow>(),
    )
    .await?;
    Ok(rows.into_iter().map(|row| row.name).collect())
}

async fn read_clickhouse_metadata(
    store: &ClickHouseStore,
    database: &str,
    require_initialized: bool,
    pcap_context: Option<&PcapPathContext>,
) -> Result<ChMetadata> {
    validate_ch_identifier(database)?;
    let tables = read_ch_table_names(store, database).await?;
    if require_initialized && tables.is_empty() {
        bail!("ClickHouse database {database} has no tables; run migrations before using it");
    }
    let version_row = ch_timeout(
        "server version",
        CH_QUERY_TIMEOUT,
        store
            .bootstrap_client()
            .query("SELECT version() AS v")
            .fetch_one::<ChVersionRow>(),
    )
    .await?;
    let schema_versions = if tables.iter().any(|table| table == "schema_migrations") {
        let sql = format!(
            "SELECT DISTINCT version FROM {}.schema_migrations ORDER BY version",
            quote_ch_ident(database)
        );
        ch_timeout(
            "schema versions",
            CH_QUERY_TIMEOUT,
            store
                .bootstrap_client()
                .query(&sql)
                .fetch_all::<ChSchemaVersionRow>(),
        )
        .await?
        .into_iter()
        .map(|row| row.version)
        .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    if require_initialized && schema_versions.is_empty() {
        bail!(
            "ClickHouse database {database} has no schema_migrations rows; run migrations before using it"
        );
    }
    let mut table_stats = Vec::with_capacity(tables.len());
    for table in &tables {
        validate_ch_identifier(table)?;
        let sql = format!(
            "SELECT count() AS n, toString(groupBitXor(cityHash64(*))) AS h FROM {}.{}",
            quote_ch_ident(database),
            quote_ch_ident(table)
        );
        let stats = ch_timeout(
            &format!("table stats {table}"),
            CH_QUERY_TIMEOUT,
            store
                .bootstrap_client()
                .query(&sql)
                .fetch_one::<ChStatRow>(),
        )
        .await?;
        table_stats.push(ClickHouseTable {
            name: table.clone(),
            rows: stats.n,
            checksum: stats.h,
        });
    }
    let pcap_summary = if let Some(context) = pcap_context {
        if tables.iter().any(|table| table == "pcap") {
            Some(read_pcap_path_summary(store, database, context).await?)
        } else {
            Some(PcapPathSummary {
                distinct_paths: 0,
                orphan_distinct_paths: 0,
                orphan_paths_digest: "0000000000000000".to_owned(),
            })
        }
    } else {
        None
    };
    Ok(ChMetadata {
        server_version: version_row.v,
        schema_versions,
        tables: table_stats,
        pcap_summary,
    })
}

fn pcap_path_prefix(dir: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("{trimmed}/")
    }
}

fn configured_relative_prefix(configured: &str) -> Option<String> {
    let mut text = configured.trim();
    while let Some(rest) = text.strip_prefix("./") {
        text = rest;
    }
    let text = text.trim_end_matches('/');
    if text.is_empty() || Path::new(text).is_absolute() {
        return None;
    }
    Some(format!("{text}/"))
}

fn strip_leading_dot_slash(path: &str) -> &str {
    let mut remaining = path;
    while let Some(rest) = remaining.strip_prefix("./") {
        remaining = rest;
    }
    remaining
}

fn source_pcap_identity(path: &str, source_abs: &str, source_configured: &str) -> String {
    if path.starts_with('/') {
        let abs_prefix = pcap_path_prefix(source_abs);
        if let Some(relative) = path.strip_prefix(&abs_prefix) {
            return relative.to_owned();
        }
        return path.to_owned();
    }
    let normalized = strip_leading_dot_slash(path);
    if let Some(prefix) = configured_relative_prefix(source_configured)
        && let Some(relative) = normalized.strip_prefix(&prefix)
    {
        return relative.to_owned();
    }
    normalized.to_owned()
}

fn identity_digest(identity: &str) -> u64 {
    let digest = Sha256::digest(identity.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(bytes)
}

async fn read_pcap_path_summary(
    store: &ClickHouseStore,
    database: &str,
    context: &PcapPathContext,
) -> Result<PcapPathSummary> {
    let sql = format!(
        "SELECT DISTINCT path FROM {}.{} ORDER BY path",
        quote_ch_ident(database),
        quote_ch_ident("pcap")
    );
    let client = store.bootstrap_client();
    ch_timeout("pcap path summary", CH_QUERY_TIMEOUT, async {
        let mut cursor = client.query(&sql).fetch::<ChPathRow>()?;
        let mut distinct_paths = 0u64;
        let mut orphan_distinct_paths = 0u64;
        let mut orphan_xor = 0u64;
        while let Some(row) = cursor.next().await? {
            distinct_paths = distinct_paths.saturating_add(1);
            let identity =
                source_pcap_identity(&row.path, &context.source_abs, &context.source_configured);
            if !context.files.contains(&identity) {
                orphan_distinct_paths = orphan_distinct_paths.saturating_add(1);
                orphan_xor ^= identity_digest(&identity);
            }
        }
        Ok::<_, clickhouse::error::Error>(PcapPathSummary {
            distinct_paths,
            orphan_distinct_paths,
            orphan_paths_digest: format!("{orphan_xor:016x}"),
        })
    })
    .await
}

fn staging_dirs(
    config: &Config,
    server_dir: Option<&Path>,
    local_dir: Option<&Path>,
) -> (PathBuf, PathBuf) {
    let server = absolute_path(
        server_dir.unwrap_or(&config.paths.data_dir.join("backups").join("clickhouse")),
    );
    let local = local_dir.map_or_else(|| server.clone(), absolute_path);
    (server, local)
}

async fn backup_clickhouse_archive(
    store: &ClickHouseStore,
    database: &str,
    server_dir: &Path,
    local_dir: &Path,
    bundle: &Path,
    files: &mut Vec<FileEntry>,
) -> Result<ChArchive> {
    validate_ch_identifier(database)?;
    require_staging_dir(local_dir)?;
    let name = format!("sentinel-backup-{}.zip", uuid::Uuid::new_v4());
    let server_path = server_dir.join(&name);
    let local_path = local_dir.join(&name);
    if local_path.exists() {
        bail!(
            "ClickHouse staging file {} already exists",
            local_path.display()
        );
    }
    let mut guard = StagingFileGuard::new(local_path.clone());
    let server_text = path_text(&server_path)?;
    let sql = format!(
        "BACKUP DATABASE {} TO File({}) SETTINGS async = 0",
        quote_ch_ident(database),
        ch_quote_string(&server_text)
    );
    ch_timeout(
        "backup",
        CH_BACKUP_TIMEOUT,
        store.bootstrap_client().query(&sql).execute(),
    )
    .await?;
    let meta = fs::symlink_metadata(&local_path).with_context(|| {
        format!(
            "ClickHouse backup file {} was not created; check backups.allowed_path and staging directory permissions",
            local_path.display()
        )
    })?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        bail!(
            "ClickHouse backup staging path {} is not a regular file",
            local_path.display()
        );
    }
    ensure_dir_private(&bundle.join("clickhouse"))?;
    let dest = bundle.join(CLICKHOUSE_ARCHIVE_PATH);
    let (size, sha) = copy_file_hashed(&local_path, &dest, 0o600)?;
    files.push(FileEntry {
        path: CLICKHOUSE_ARCHIVE_PATH.to_owned(),
        size,
        sha256: sha.clone(),
    });
    fs::remove_file(&local_path).with_context(|| {
        format!(
            "cannot remove ClickHouse staging file {}",
            local_path.display()
        )
    })?;
    guard.disarm();
    Ok(ChArchive { sha256: sha })
}

async fn restore_clickhouse_archive(
    store: &ClickHouseStore,
    manifest: &Manifest,
    bundle: &Path,
    target_database: &str,
    server_dir: &Path,
    local_dir: &Path,
) -> Result<()> {
    let ch = &manifest.clickhouse;
    let source_database = ch
        .database
        .as_deref()
        .ok_or_else(|| anyhow!("manifest has no ClickHouse database"))?;
    validate_ch_identifier(source_database)?;
    validate_ch_identifier(target_database)?;
    require_staging_dir(local_dir)?;
    let archive_rel = ch
        .backup_file
        .as_deref()
        .ok_or_else(|| anyhow!("manifest has no ClickHouse backup file"))?;
    if archive_rel != CLICKHOUSE_ARCHIVE_PATH {
        bail!("unexpected ClickHouse backup path {archive_rel:?}");
    }
    let name = format!("sentinel-restore-{}.zip", uuid::Uuid::new_v4());
    let server_path = server_dir.join(&name);
    let local_path = local_dir.join(&name);
    if local_path.exists() {
        bail!(
            "ClickHouse restore staging file {} already exists",
            local_path.display()
        );
    }
    let mut guard = StagingFileGuard::new(local_path.clone());
    let source = bundle.join(archive_rel);
    // The archive is transient in the operator-controlled shared staging
    // directory, so grant read access for a ClickHouse server running as a
    // different user; it is removed immediately after RESTORE.
    let (size, sha) = copy_file_hashed(&source, &local_path, 0o644)?;
    if Some(sha) != ch.backup_sha256
        || Some(size)
            != manifest
                .files
                .iter()
                .find(|entry| entry.path == CLICKHOUSE_ARCHIVE_PATH)
                .map(|entry| entry.size)
    {
        let _ = fs::remove_file(&local_path);
        bail!("ClickHouse backup archive changed while copying to staging");
    }
    let server_text = path_text(&server_path)?;
    let sql = if source_database == target_database {
        format!(
            "RESTORE DATABASE {} FROM File({}) SETTINGS async = 0",
            quote_ch_ident(source_database),
            ch_quote_string(&server_text)
        )
    } else {
        format!(
            "RESTORE DATABASE {} AS {} FROM File({}) SETTINGS async = 0",
            quote_ch_ident(source_database),
            quote_ch_ident(target_database),
            ch_quote_string(&server_text)
        )
    };
    let result = ch_timeout(
        "restore",
        CH_RESTORE_TIMEOUT,
        store.bootstrap_client().query(&sql).execute(),
    )
    .await;
    let cleanup = fs::remove_file(&local_path);
    if let Err(err) = cleanup {
        warn!(
            target: "sentinel::backup",
            "cannot remove ClickHouse restore staging file {}: {err}",
            local_path.display()
        );
    } else {
        guard.disarm();
    }
    result?;
    Ok(())
}

async fn drop_ch_database(store: &ClickHouseStore, database: &str) -> Result<()> {
    validate_ch_identifier(database)?;
    let sql = format!("DROP DATABASE IF EXISTS {}", quote_ch_ident(database));
    ch_timeout(
        "drop database",
        CH_DROP_TIMEOUT,
        store.bootstrap_client().query(&sql).execute(),
    )
    .await?;
    Ok(())
}

fn pcap_rebase_condition(source_prefix: &str, target_prefix: &str) -> String {
    if target_prefix.starts_with(source_prefix) {
        format!(
            "startsWith(path, {}) AND NOT startsWith(path, {})",
            ch_quote_string(source_prefix),
            ch_quote_string(target_prefix)
        )
    } else {
        format!("startsWith(path, {})", ch_quote_string(source_prefix))
    }
}

async fn ch_count_where(
    store: &ClickHouseStore,
    table: &str,
    condition: Option<&str>,
) -> Result<u64> {
    let sql = match condition {
        Some(condition) => format!("SELECT count() AS n FROM {table} WHERE {condition}"),
        None => format!("SELECT count() AS n FROM {table}"),
    };
    let row = ch_timeout(
        &format!("count rows in {table}"),
        CH_QUERY_TIMEOUT,
        store
            .bootstrap_client()
            .query(&sql)
            .fetch_one::<ChCountRow>(),
    )
    .await?;
    Ok(row.n)
}

async fn rewrite_pcap_paths(
    store: &ClickHouseStore,
    database: &str,
    source_dir: &str,
    source_configured: &str,
    target_dir: &str,
    pcap: Option<&PcapManifest>,
) -> Result<PcapRewrite> {
    let pcap_table = format!("{}.{}", quote_ch_ident(database), quote_ch_ident("pcap"));
    let target_prefix = pcap_path_prefix(target_dir);
    let rows_before = ch_count_where(store, &pcap_table, None).await?;
    let mut updated_absolute = 0u64;
    let mut updated_relative = 0u64;
    let mut updated_manifest_relative = 0u64;

    let source_prefix = pcap_path_prefix(source_dir);
    if !source_dir.trim().is_empty() && source_prefix != target_prefix {
        let condition = pcap_rebase_condition(&source_prefix, &target_prefix);
        let before = ch_count_where(store, &pcap_table, Some(&condition)).await?;
        if before > 0 {
            let alter_sql = format!(
                "ALTER TABLE {pcap_table} UPDATE path = replaceOne(path, {}, {}) \
                 WHERE {condition} SETTINGS mutations_sync = 1",
                ch_quote_string(&source_prefix),
                ch_quote_string(&target_prefix)
            );
            ch_timeout(
                "rebased absolute pcap paths",
                CH_RESTORE_TIMEOUT,
                store.bootstrap_client().query(&alter_sql).execute(),
            )
            .await?;
            let remaining = ch_count_where(store, &pcap_table, Some(&condition)).await?;
            if remaining != 0 {
                bail!(
                    "ClickHouse pcap path rebase left {remaining} absolute row(s) under {source_prefix}"
                );
            }
            updated_absolute = before;
        }
    }

    if let Some(configured_prefix) = configured_relative_prefix(source_configured) {
        let aliases = [configured_prefix.clone(), format!("./{configured_prefix}")];
        for prefix in aliases {
            let condition = format!(
                "NOT startsWith(path, '/') AND startsWith(path, {})",
                ch_quote_string(&prefix)
            );
            let before = ch_count_where(store, &pcap_table, Some(&condition)).await?;
            if before > 0 {
                let alter_sql = format!(
                    "ALTER TABLE {pcap_table} UPDATE path = replaceOne(path, {}, {}) \
                     WHERE {condition} SETTINGS mutations_sync = 1",
                    ch_quote_string(&prefix),
                    ch_quote_string(&target_prefix)
                );
                ch_timeout(
                    "rebased historical relative pcap paths",
                    CH_RESTORE_TIMEOUT,
                    store.bootstrap_client().query(&alter_sql).execute(),
                )
                .await?;
                let remaining = ch_count_where(store, &pcap_table, Some(&condition)).await?;
                if remaining != 0 {
                    bail!(
                        "ClickHouse pcap path rebase left {remaining} relative row(s) under {prefix}"
                    );
                }
                updated_relative = updated_relative.saturating_add(before);
            }
        }
    }

    // Bare relative rows (or `./...` forms) whose normalized path matches a
    // backed-up manifest file are mapped to the target absolute prefix.
    if let Some(pcap) = pcap
        && !pcap.files.is_empty()
    {
        let manifest_files: BTreeSet<String> =
            pcap.files.iter().map(|file| file.path.clone()).collect();
        let client = store.bootstrap_client();
        let sql = format!(
            "SELECT DISTINCT path FROM {pcap_table} WHERE NOT startsWith(path, '/') ORDER BY path"
        );
        let matched = ch_timeout("find relative pcap paths", CH_QUERY_TIMEOUT, async {
            let mut cursor = client.query(&sql).fetch::<ChPathRow>()?;
            let mut matched: Vec<(String, String)> = Vec::new();
            while let Some(row) = cursor.next().await? {
                let normalized = strip_leading_dot_slash(&row.path);
                if manifest_files.contains(normalized) {
                    let target = format!("{target_prefix}{normalized}");
                    if row.path != target {
                        matched.push((row.path, target));
                    }
                }
            }
            Ok::<_, clickhouse::error::Error>(matched)
        })
        .await?;
        for chunk in matched.chunks(100) {
            let old_list = chunk
                .iter()
                .map(|(old, _)| ch_quote_string(old))
                .collect::<Vec<_>>()
                .join(", ");
            let new_list = chunk
                .iter()
                .map(|(_, new)| ch_quote_string(new))
                .collect::<Vec<_>>()
                .join(", ");
            let alter_sql = format!(
                "ALTER TABLE {pcap_table} UPDATE path = transform(path, [{old_list}], [{new_list}], path) \
                 WHERE path IN ({old_list}) SETTINGS mutations_sync = 1"
            );
            ch_timeout(
                "rebased manifest-matched relative pcap paths",
                CH_RESTORE_TIMEOUT,
                store.bootstrap_client().query(&alter_sql).execute(),
            )
            .await?;
            let remaining_sql =
                format!("SELECT count() AS n FROM {pcap_table} WHERE path IN ({old_list})");
            let remaining = ch_timeout(
                "verify relative pcap path rewrite",
                CH_QUERY_TIMEOUT,
                store
                    .bootstrap_client()
                    .query(&remaining_sql)
                    .fetch_one::<ChCountRow>(),
            )
            .await?;
            if remaining.n != 0 {
                bail!(
                    "ClickHouse pcap path rebase left {} relative row(s) matching bundle files",
                    remaining.n
                );
            }
            updated_manifest_relative = updated_manifest_relative
                .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        }
    }

    let rows_after = ch_count_where(store, &pcap_table, None).await?;
    if rows_after != rows_before {
        bail!(
            "ClickHouse pcap row count changed during path rebase ({rows_before} -> {rows_after})"
        );
    }
    Ok(PcapRewrite {
        updated: updated_absolute
            .saturating_add(updated_relative)
            .saturating_add(updated_manifest_relative),
        updated_absolute,
        updated_relative,
        updated_manifest_relative,
        rows_after,
    })
}

struct PcapRewrite {
    updated: u64,
    updated_absolute: u64,
    updated_relative: u64,
    updated_manifest_relative: u64,
    rows_after: u64,
}

fn verify_ch_matches_manifest(
    expected: &ClickHouseManifest,
    actual: &ChMetadata,
    consistency: ConsistencyMode,
    report: &mut Report,
) {
    let schema_ok = actual.schema_versions == expected.schema_versions;
    report.check(
        schema_ok,
        "clickhouse schema",
        format!(
            "restored schema=[{}] manifest=[{}] {}",
            actual.schema_versions.join(","),
            expected.schema_versions.join(","),
            if schema_ok { "match" } else { "MISMATCH" }
        ),
    );
    let actual_tables: BTreeMap<&str, &ClickHouseTable> = actual
        .tables
        .iter()
        .map(|table| (table.name.as_str(), table))
        .collect();
    let expected_names: BTreeSet<&str> = expected
        .tables
        .iter()
        .map(|table| table.name.as_str())
        .collect();
    let actual_names: BTreeSet<&str> = actual_tables.keys().copied().collect();
    let names_ok = expected_names == actual_names;
    report.check(
        names_ok,
        "clickhouse tables",
        format!(
            "restored {} table(s), manifest {} table(s) {}",
            actual_names.len(),
            expected_names.len(),
            if names_ok { "match" } else { "MISMATCH" }
        ),
    );
    if consistency == ConsistencyMode::Concurrent {
        report.na(
            "clickhouse table rows/checksums",
            format!(
                "N/A: consistency=concurrent; archive integrity and structure checked for {} table(s), per-table row counts/checksums skipped",
                expected.tables.len()
            ),
        );
        return;
    }
    for table in &expected.tables {
        match actual_tables.get(table.name.as_str()) {
            Some(restored) => {
                let ok = restored.rows == table.rows && restored.checksum == table.checksum;
                report.check(
                    ok,
                    format!("clickhouse table {}", table.name),
                    format!(
                        "rows {} (manifest {}) {}, checksum {} (manifest {}) {}",
                        restored.rows,
                        table.rows,
                        if restored.rows == table.rows {
                            "match"
                        } else {
                            "MISMATCH"
                        },
                        restored.checksum,
                        table.checksum,
                        if restored.checksum == table.checksum {
                            "match"
                        } else {
                            "MISMATCH"
                        }
                    ),
                );
            }
            None => report.check(
                false,
                format!("clickhouse table {}", table.name),
                "missing from restored database".to_owned(),
            ),
        }
    }
    for name in actual_names.difference(&expected_names) {
        report.check(
            false,
            format!("clickhouse table {name}"),
            "unexpected table in restored database".to_owned(),
        );
    }
}

// --- filesystem / hashing helpers ----------------------------------------

struct StagingFileGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn require_staging_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir).with_context(|| {
        format!(
            "ClickHouse staging directory {} does not exist; create a shared directory under ClickHouse backups.allowed_path",
            dir.display()
        )
    })?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        bail!(
            "ClickHouse staging path {} is not a directory",
            dir.display()
        );
    }
    Ok(())
}

fn path_text(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("path {} is not valid UTF-8", path.display()))
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

fn rfc3339_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn validate_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty()
        || raw.contains('\\')
        || raw.contains('\0')
        || raw.split('/').any(str::is_empty)
    {
        bail!("invalid relative path {raw:?}");
    }
    let path = Path::new(raw);
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => result.push(part),
            _ => bail!("invalid relative path {raw:?}"),
        }
    }
    if result.as_os_str().is_empty() {
        bail!("invalid relative path {raw:?}");
    }
    Ok(result)
}

fn validate_secret_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name == ".."
    {
        bail!("invalid secret file name {name:?}");
    }
    Ok(())
}

fn rel_string(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Validate and render a relative PCAP/ bundle path. Rejects `..`, empty
/// components, absolute paths, NUL and backslashes; never rewrites separators.
fn pcap_relative_string(relative: &Path) -> Result<String> {
    let text = relative
        .to_str()
        .ok_or_else(|| anyhow!("relative capture path is not valid UTF-8"))?;
    let validated = validate_relative_path(text)?;
    if validated != relative {
        bail!("invalid relative path {text:?}");
    }
    Ok(text.to_owned())
}

/// Safe destination inside a fresh bundle: validates the manifest-relative
/// path, checks lexical containment, and refuses existing symlink components.
fn safe_bundle_dest(root: &Path, relative: &str) -> Result<PathBuf> {
    let rel_path = validate_relative_path(relative)?;
    let dest = root.join(&rel_path);
    if !dest.starts_with(root) {
        bail!(
            "bundle destination {} escapes bundle root {}",
            dest.display(),
            root.display()
        );
    }
    let mut current = root.to_path_buf();
    for component in rel_path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing symlink in bundle path {}", current.display());
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("cannot inspect {}", current.display()));
            }
        }
    }
    Ok(dest)
}

fn list_bundle_files(bundle: &Path) -> Result<BTreeSet<String>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> Result<()> {
        for entry in fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                bail!("backup bundle contains a symlink: {}", path.display());
            }
            if meta.is_dir() {
                walk(root, &path, out)?;
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .with_context(|| format!("cannot relativize {}", path.display()))?;
                out.insert(rel_string(rel));
            }
        }
        Ok(())
    }
    let mut out = BTreeSet::new();
    walk(bundle, bundle, &mut out)?;
    Ok(out)
}

fn lock_bundle_permissions(root: &Path) -> Result<()> {
    fn walk(path: &Path) -> Result<()> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            bail!(
                "backup bundle must not contain symlinks: {}",
                path.display()
            );
        }
        if meta.is_dir() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("cannot chmod {}", path.display()))?;
            for entry in fs::read_dir(path)? {
                walk(&entry?.path())?;
            }
        } else if meta.is_file() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("cannot chmod {}", path.display()))?;
        } else {
            bail!("unexpected entry in backup bundle: {}", path.display());
        }
        Ok(())
    }
    walk(root)
}

fn ensure_dir_private(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            bail!("refusing non-directory/symlink path {}", path.display());
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)
                .with_context(|| format!("cannot create {}", path.display()))?;
        }
        Err(err) => {
            return Err(err).with_context(|| format!("cannot inspect {}", path.display()));
        }
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot restrict {}", path.display()))?;
    Ok(())
}

/// Create/tighten one real directory component under `parent`, refusing
/// symlinks and non-directories. Always 0700.
fn ensure_private_child_dir(parent: &Path, name: &std::ffi::OsStr) -> Result<PathBuf> {
    let path = parent.join(name);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing symlink directory component {}", path.display());
        }
        Ok(meta) if !meta.is_dir() => {
            bail!("{} exists and is not a directory", path.display());
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .with_context(|| format!("cannot create {}", path.display()))?;
        }
        Err(err) => {
            return Err(err).with_context(|| format!("cannot inspect {}", path.display()));
        }
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot restrict {}", path.display()))?;
    Ok(path)
}

/// Ensure every component of `relative_dir` below `root` exists as a real
/// 0700 directory (tightening existing directories), rejecting symlinks.
fn ensure_private_subdirs(root: &Path, relative_dir: &Path) -> Result<()> {
    let mut current = root.to_path_buf();
    for component in relative_dir.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                current = ensure_private_child_dir(&current, part)?;
            }
            _ => bail!("invalid relative directory {:?}", relative_dir),
        }
    }
    Ok(())
}

fn ensure_dir_if_missing(path: &Path) -> Result<()> {
    if path.exists() {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            bail!("{} exists and is not a directory", path.display());
        }
        return Ok(());
    }
    let mut create = Vec::new();
    let mut current = path;
    while !current.exists() {
        create.push(current.to_path_buf());
        let Some(parent) = current.parent() else {
            break;
        };
        if parent == current {
            break;
        }
        current = parent;
    }
    fs::create_dir_all(path).with_context(|| format!("cannot create {}", path.display()))?;
    for dir in create.iter().rev() {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot restrict {}", dir.display()))?;
    }
    Ok(())
}

fn protected_target_roots(config: &Config) -> Vec<PathBuf> {
    let mut roots = vec![
        config.paths.data_dir.clone(),
        config.paths.log_dir.clone(),
        config.paths.run_dir.clone(),
        config.paths.pcap_dir.clone(),
        config.storage.sqlite.path.clone(),
        config.capture.ring_dir.clone(),
        config.rules.sources_dir.clone(),
        config.rules.rules_dir.clone(),
        config.rules.staging_dir.clone(),
        config.rules.overrides_dir.clone(),
        config.geoip.dir.clone(),
    ];
    if let Some(parent) = config.storage.sqlite.path.parent() {
        roots.push(parent.to_path_buf());
    }
    if let Some(ring) = &config.pcap.ring_dir {
        roots.push(ring.clone());
    }
    roots
}

fn is_shared_system_directory(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some(
            "/" | "/tmp"
                | "/var"
                | "/var/tmp"
                | "/var/lib"
                | "/var/log"
                | "/etc"
                | "/usr"
                | "/home"
                | "/root"
                | "/run"
                | "/dev"
                | "/dev/shm"
                | "/proc"
                | "/sys"
                | "/opt"
                | "/srv"
        )
    )
}

/// Best-effort canonical resolution that works even when the tail of the
/// path does not exist yet (resolves the nearest existing ancestor first).
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let abs = absolute_path(path);
    let mut existing = abs.clone();
    let mut suffix = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(|name| name.to_os_string()) else {
            break;
        };
        suffix.push(name);
        let Some(parent) = existing.parent() else {
            break;
        };
        if parent == existing {
            break;
        }
        existing = parent.to_path_buf();
    }
    let mut resolved = fs::canonicalize(&existing).unwrap_or(existing);
    for part in suffix.iter().rev() {
        resolved.push(part);
    }
    resolved
}

/// Reject dangerous `--force` cleanup targets: root, empty, symlink/非目录 or
/// symlink ancestors, paths with `..`, shared system/temp directories, or a
/// directory that equals/contains a protected config root (after resolving
/// ancestors on both sides).
fn validate_force_directory(dir: &Path, protected: &[PathBuf], label: &str) -> Result<()> {
    if dir.as_os_str().is_empty() {
        bail!("refusing --force cleanup of empty {label}");
    }
    if dir
        .components()
        .any(|component| component == Component::ParentDir)
    {
        bail!(
            "refusing --force cleanup of {label} {}: path contains '..'",
            dir.display()
        );
    }
    let abs = absolute_path(dir);
    if abs == Path::new("/") || abs.parent().is_none() {
        bail!("refusing --force cleanup of filesystem root for {label}");
    }
    // Walk existing lexical components and reject any symlink/non-directory.
    let mut current = PathBuf::new();
    for component in abs.components() {
        match component {
            Component::RootDir => current.push("/"),
            Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                bail!(
                    "refusing --force cleanup of {label} {}: path contains '..'",
                    dir.display()
                );
            }
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        bail!(
                            "refusing --force cleanup of {label} {}: symlink component {}",
                            dir.display(),
                            current.display()
                        );
                    }
                    Ok(meta) if !meta.is_dir() => {
                        bail!(
                            "refusing --force cleanup of {label} {}: {} is not a directory",
                            dir.display(),
                            current.display()
                        );
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("cannot inspect {}", current.display()));
                    }
                }
            }
        }
    }
    let resolved = canonicalize_best_effort(&abs);
    if resolved == Path::new("/")
        || resolved.parent().is_none()
        || is_shared_system_directory(&resolved)
        || is_shared_system_directory(&abs)
    {
        bail!(
            "refusing --force cleanup of shared/system directory {} for {label}",
            resolved.display()
        );
    }
    for root in protected {
        let root_lexical = absolute_path(root);
        let root_resolved = canonicalize_best_effort(root);
        if root_lexical == abs
            || root_lexical.starts_with(&abs)
            || root_resolved == resolved
            || root_resolved.starts_with(&resolved)
        {
            bail!(
                "refusing --force cleanup of {label} {}: it equals or contains protected path {}",
                resolved.display(),
                root_resolved.display()
            );
        }
    }
    Ok(())
}

fn clear_managed_flows_dir(dir: &Path, protected: &[PathBuf]) -> Result<()> {
    validate_force_directory(dir, protected, "PCAP flows_dir")?;
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("cannot inspect {}", dir.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!(
            "target flows path {} is not a real directory",
            dir.display()
        );
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot restrict {}", dir.display()))?;
    clear_managed_flows_in(dir, 0)
}

fn clear_managed_flows_in(dir: &Path, depth: usize) -> Result<()> {
    if depth > 8 {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("cannot read {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("cannot read {}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if meta.file_type().is_symlink() {
            // Never preserve or follow symlinks inside a managed flows tree.
            fs::remove_file(&path)
                .with_context(|| format!("cannot remove symlink {}", path.display()))?;
            continue;
        }
        if meta.is_dir() {
            if file_name == "tmp" && depth == 0 {
                fs::remove_dir_all(&path)
                    .with_context(|| format!("cannot remove {}", path.display()))?;
            } else {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("cannot restrict {}", path.display()))?;
                clear_managed_flows_in(&path, depth + 1)?;
            }
        } else if meta.is_file() && file_name.ends_with(".pcap.zst") {
            fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
        }
    }
    Ok(())
}

fn clear_secret_flat_dir(dir: &Path, protected: &[PathBuf], label: &str) -> Result<()> {
    validate_force_directory(dir, protected, label)?;
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).with_context(|| format!("cannot inspect {}", dir.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("{} {} is not a real directory", label, dir.display());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("cannot read {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("cannot read {}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            bail!(
                "refusing to clear nested directory {} inside {}",
                path.display(),
                label
            );
        }
        fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot restrict {}", dir.display()))?;
    Ok(())
}

fn build_restore_report(
    report: Report,
    target_clickhouse_database: String,
    target_sqlite: &Path,
    target_secrets_dir: &Path,
    target_flows_dir: &Path,
) -> RestoreReport {
    RestoreReport {
        report,
        target_clickhouse_database,
        target_sqlite: target_sqlite.to_path_buf(),
        target_secrets_dir: target_secrets_dir.to_path_buf(),
        target_flows_dir: target_flows_dir.to_path_buf(),
    }
}

fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            bail!("{} is a directory; refusing to remove", path.display());
        }
        Ok(_) => {
            fs::remove_file(path).with_context(|| format!("cannot remove {}", path.display()))?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("cannot inspect {}", path.display())),
    }
}

fn dir_has_any_entry(dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            let mut entries =
                fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))?;
            Ok(entries.next().is_some())
        }
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("cannot inspect {}", dir.display())),
    }
}

fn sorted_unique(values: &[String]) -> Vec<String> {
    let set: BTreeSet<&str> = values.iter().map(String::as_str).collect();
    set.into_iter().map(str::to_owned).collect()
}

fn write_bytes_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(u64, String)> {
    if let Some(parent) = path.parent() {
        ensure_dir_private(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write {}", path.display()))?;
    drop(file);
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("cannot restrict {}", path.display()))?;
    let sha = sha256_bytes(bytes);
    Ok((u64::try_from(bytes.len()).unwrap_or(u64::MAX), sha))
}

fn copy_file_hashed(src: &Path, dest: &Path, mode: u32) -> Result<(u64, String)> {
    let meta =
        fs::symlink_metadata(src).with_context(|| format!("cannot inspect {}", src.display()))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        bail!("refusing to copy non-regular file {}", src.display());
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let mut input = File::open(src).with_context(|| format!("cannot open {}", src.display()))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(dest)
        .with_context(|| format!("cannot create {}", dest.display()))?;
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = vec![0u8; 64 * 1024];
    let result = (|| -> Result<()> {
        loop {
            let read = input
                .read(&mut buffer)
                .with_context(|| format!("cannot read {}", src.display()))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            output
                .write_all(&buffer[..read])
                .with_context(|| format!("cannot write {}", dest.display()))?;
            size = size.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        }
        output
            .sync_all()
            .with_context(|| format!("cannot fsync {}", dest.display()))?;
        Ok(())
    })();
    drop(output);
    if let Err(err) = result {
        let _ = fs::remove_file(dest);
        return Err(err);
    }
    fs::set_permissions(dest, fs::Permissions::from_mode(mode))
        .with_context(|| format!("cannot restrict {}", dest.display()))?;
    Ok((size, hex::encode(hasher.finalize())))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn sha256_file(path: &Path) -> Result<(u64, String)> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("cannot inspect {}", path.display()))?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        bail!("{} is not a regular file", path.display());
    }
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size = size.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
    Ok((size, hex::encode(hasher.finalize())))
}

/// Create a new 0600 output file without following symlinks or overwriting
/// existing paths. The temporary sibling uses a random UUID name with
/// `create_new` (`O_EXCL`) and is removed on every error path; the final path
/// is committed with `hard_link`, which also fails if the target appeared in
/// the meantime.
pub fn write_private_output_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", path.display()))?
        .to_str()
        .ok_or_else(|| anyhow!("{} is not valid UTF-8", path.display()))?
        .to_owned();
    if name.is_empty() {
        bail!("{} has no file name", path.display());
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_safe_output_parent(parent)?;
    match fs::symlink_metadata(path) {
        Ok(_) => bail!(
            "refusing to overwrite existing output path {}; remove it first",
            path.display()
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("cannot inspect {}", path.display())),
    }
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", uuid::Uuid::new_v4()));
    let mut guard = StagingFileGuard::new(tmp.clone());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("cannot create temporary output {}", tmp.display()))?;
    let write_result = (|| -> Result<()> {
        file.write_all(bytes)
            .with_context(|| format!("cannot write temporary output {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot fsync temporary output {}", tmp.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot restrict temporary output {}", tmp.display()))?;
        Ok(())
    })();
    drop(file);
    write_result?;
    fs::hard_link(&tmp, path).with_context(|| {
        format!(
            "cannot move {} into place (destination may already exist)",
            path.display()
        )
    })?;
    if let Err(err) = fs::remove_file(&tmp) {
        let _ = fs::remove_file(path);
        return Err(err)
            .with_context(|| format!("cannot remove temporary output {}", tmp.display()));
    }
    guard.disarm();
    Ok(())
}

fn ensure_safe_output_parent(parent: &Path) -> Result<()> {
    let absolute = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .context("cannot resolve current directory")?
            .join(parent)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::RootDir => current.push("/"),
            Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                bail!(
                    "refusing output parent {} containing '..'",
                    parent.display()
                );
            }
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        bail!(
                            "refusing output path with symlink parent component {}",
                            current.display()
                        );
                    }
                    Ok(meta) if !meta.is_dir() => {
                        bail!("output parent {} is not a directory", current.display());
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        fs::DirBuilder::new()
                            .mode(0o700)
                            .create(&current)
                            .with_context(|| format!("cannot create {}", current.display()))?;
                    }
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("cannot inspect {}", current.display()));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Export the settings document for `sentinel config export`.
///
/// Uses the original SQLite read-only helper when the database exists and
/// falls back to the sanitized file configuration (no secret values, masked
/// ClickHouse password) when there is no database yet.
pub async fn export_settings_for_cli(config: &Config) -> Result<SettingsExport> {
    let path = &config.storage.sqlite.path;
    if path.is_file() {
        let pool = crate::observe::open_existing_sqlite_read_only(path)
            .await
            .map_err(|err| anyhow!("{err}"))?
            .ok_or_else(|| anyhow!("SQLite database {} does not exist", path.display()))?;
        let export = settings::export_current(&pool, config)
            .await
            .map_err(|err| anyhow!("cannot read settings from SQLite: {err}"))?;
        drop(pool);
        return Ok(export);
    }
    let keys = settings::configured_secret_keys(config);
    let toml = settings::export_toml(config, &keys)
        .map_err(|err| anyhow!("cannot export configuration: {err}"))?;
    Ok(SettingsExport {
        format: SETTINGS_EXPORT_FORMAT.to_owned(),
        exported_at: rfc3339_now(),
        version: None,
        config_toml: toml,
        secrets_configured: keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_reject_traversal_and_absolute_paths() {
        assert!(validate_relative_path("config/sentinel.toml").is_ok());
        assert!(validate_relative_path("../etc/passwd").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("a/../../b").is_err());
        assert!(validate_relative_path("").is_err());
        assert!(validate_relative_path("a\\b").is_err());
        assert!(validate_relative_path("a//b").is_err());
        assert!(validate_relative_path("a/").is_err());
        assert!(validate_relative_path("a\0b").is_err());
        assert!(validate_relative_path(".").is_err());
    }

    #[test]
    fn clickhouse_identifiers_are_restricted() {
        assert!(validate_ch_identifier("sentinel_p4_ok").is_ok());
        assert!(validate_ch_identifier("bad-name").is_err());
        assert!(validate_ch_identifier("db; DROP TABLE x").is_err());
        assert_eq!(quote_ch_ident("alerts"), "`alerts`");
        assert_eq!(ch_quote_string("/a'b"), "'/a\\'b'");
    }

    #[test]
    fn report_marks_failure_and_renders() {
        let mut report = Report::new();
        report.check(true, "files", "2 verified");
        report.check(false, "sqlite", "row counts differ");
        assert!(!report.ok);
        let text = report.render();
        assert!(text.contains("[ OK ] files: 2 verified"));
        assert!(text.contains("[FAIL] sqlite: row counts differ"));
    }

    #[test]
    fn rebase_config_overlays_environment_but_keeps_behavioral_settings() {
        let mut source = Config::default();
        source.sensor.id = "sensor-from-backup".to_owned();
        source.syslog.host = "10.0.0.9".to_owned();
        source.paths.data_dir = PathBuf::from("/source/data");
        source.storage.sqlite.path = PathBuf::from("/source/data/sentinel.db");
        source.storage.clickhouse.url = "http://source:8123".to_owned();
        source.storage.clickhouse.database = "source_db".to_owned();
        source.storage.clickhouse.password = String::new();
        source.pcap.flows_dir = PathBuf::from("/source/pcap/flows");

        let mut target = Config::default();
        target.paths.data_dir = PathBuf::from("/target/data");
        target.storage.sqlite.path = PathBuf::from("/target/data/sentinel.db");
        target.storage.clickhouse.url = "http://target:8123".to_owned();
        target.storage.clickhouse.database = "target_db".to_owned();
        target.storage.clickhouse.password = "target-secret".to_owned();
        target.pcap.flows_dir = PathBuf::from("/target/pcap/flows");

        rebase_config(&mut source, &target);
        assert_eq!(source.sensor.id, "sensor-from-backup");
        assert_eq!(source.syslog.host, "10.0.0.9");
        assert_eq!(source.paths.data_dir, PathBuf::from("/target/data"));
        assert_eq!(
            source.storage.sqlite.path,
            PathBuf::from("/target/data/sentinel.db")
        );
        assert_eq!(source.storage.clickhouse.url, "http://target:8123");
        assert_eq!(source.storage.clickhouse.database, "target_db");
        assert_eq!(source.pcap.flows_dir, PathBuf::from("/target/pcap/flows"));
        assert!(
            source.storage.clickhouse.password.is_empty(),
            "rebase must never copy target secret values into stored config"
        );
    }

    fn sample_pcap_manifest(files: &[&str], orphans: Option<(u64, &str)>) -> PcapManifest {
        PcapManifest {
            skipped: false,
            skip_reason: None,
            source_flows_dir: "/src/flows".to_owned(),
            source_flows_dir_configured: "/src/flows".to_owned(),
            ring_backed_up: false,
            note: String::new(),
            files: files
                .iter()
                .map(|path| PcapFileEntry {
                    path: (*path).to_owned(),
                    size: 1,
                    sha256: "00".repeat(32),
                })
                .collect(),
            total_bytes: files.len() as u64,
            pcap_table_rows: None,
            pcap_table_distinct_paths: None,
            pcap_table_checksum: None,
            orphan_distinct_paths: orphans.map(|value| value.0),
            orphan_paths_digest: orphans.map(|value| value.1.to_owned()),
        }
    }

    #[test]
    fn pcap_identity_normalises_relative_and_absolute_forms() {
        assert_eq!(
            source_pcap_identity(
                "/src/cwd/pcap/flows/2026/12/16/42.pcap.zst",
                "/src/cwd/pcap/flows",
                "pcap/flows"
            ),
            "2026/12/16/42.pcap.zst"
        );
        assert_eq!(
            source_pcap_identity(
                "pcap/flows/2026/12/16/42.pcap.zst",
                "/src/cwd/pcap/flows",
                "pcap/flows"
            ),
            "2026/12/16/42.pcap.zst"
        );
        assert_eq!(
            restored_pcap_identity(
                "pcap/flows/2026/12/16/42.pcap.zst",
                "/src/cwd/pcap/flows",
                "pcap/flows",
                "/dst/flows"
            ),
            "2026/12/16/42.pcap.zst"
        );
        assert_eq!(
            restored_pcap_identity(
                "/dst/flows/2026/12/16/42.pcap.zst",
                "/src/flows",
                "/src/flows",
                "/dst/flows"
            ),
            "2026/12/16/42.pcap.zst"
        );
        assert_eq!(
            restored_pcap_identity("old/orphan.pcap.zst", "/src/flows", "", "/dst/flows"),
            "old/orphan.pcap.zst"
        );
        // Leading `./` and configured relative flows_dir forms normalise to
        // the same file-relative identity.
        assert_eq!(strip_leading_dot_slash("././a/b"), "a/b");
        assert_eq!(
            source_pcap_identity(
                "./pcap/flows/2026/12/16/42.pcap.zst",
                "/src/cwd/pcap/flows",
                "./pcap/flows"
            ),
            "2026/12/16/42.pcap.zst"
        );
        assert_eq!(
            source_pcap_identity("./2026/12/16/42.pcap.zst", "/src/flows", "/src/flows"),
            "2026/12/16/42.pcap.zst"
        );
        assert_eq!(
            restored_pcap_identity(
                "./pcap/flows/2026/12/16/42.pcap.zst",
                "/src/cwd/pcap/flows",
                "./pcap/flows",
                "/dst/flows"
            ),
            "2026/12/16/42.pcap.zst"
        );
        assert_eq!(
            restored_pcap_identity(
                "./2026/12/16/42.pcap.zst",
                "/src/flows",
                "/src/flows",
                "/dst/flows"
            ),
            "2026/12/16/42.pcap.zst"
        );
    }

    #[test]
    fn nested_pcap_prefix_rebase_condition_excludes_target_prefix() {
        let condition = pcap_rebase_condition("/src/flows/", "/src/flows/restored/");
        assert!(condition.contains("startsWith(path, '/src/flows/')"));
        assert!(condition.contains("NOT startsWith(path, '/src/flows/restored/')"));
        let disjoint = pcap_rebase_condition("/src/flows/", "/dst/flows/");
        assert_eq!(disjoint, "startsWith(path, '/src/flows/')");
    }

    #[test]
    fn pcap_row_accumulator_attributes_files_and_accepts_recorded_orphans() {
        let files = ["2026/12/16/42.pcap.zst"];
        let pcap = sample_pcap_manifest(&files, Some((1, "101b1a45c5e90a9c")));
        let manifest_files: BTreeSet<String> =
            files.iter().map(|value| (*value).to_owned()).collect();
        let restored_files = manifest_files.clone();
        let mut accumulator = PcapRowAccumulator::default();
        accumulator.observe(
            "/dst/flows/2026/12/16/42.pcap.zst",
            &manifest_files,
            &pcap,
            "/dst/flows",
            &restored_files,
        );
        accumulator.observe(
            "old/orphan.pcap.zst",
            &manifest_files,
            &pcap,
            "/dst/flows",
            &restored_files,
        );
        assert_eq!(accumulator.total_distinct, 2);
        assert_eq!(accumulator.attributed, 1);
        assert_eq!(accumulator.orphan_count, 1);
        assert_eq!(accumulator.missing_files_count, 0);
        assert_eq!(
            accumulator.orphan_digest(),
            format!("{:016x}", identity_digest("old/orphan.pcap.zst"))
        );
    }

    #[test]
    fn pcap_row_accumulator_reports_missing_restored_file() {
        let files = ["2026/12/16/42.pcap.zst"];
        let pcap = sample_pcap_manifest(&files, Some((0, "0000000000000000")));
        let manifest_files: BTreeSet<String> =
            files.iter().map(|value| (*value).to_owned()).collect();
        let restored_files = BTreeSet::new();
        let mut accumulator = PcapRowAccumulator::default();
        accumulator.observe(
            "/dst/flows/2026/12/16/42.pcap.zst",
            &manifest_files,
            &pcap,
            "/dst/flows",
            &restored_files,
        );
        assert_eq!(accumulator.attributed, 0);
        assert_eq!(accumulator.missing_files_count, 1);
        assert!(!accumulator.missing_examples.is_empty());
    }

    #[test]
    fn pcap_row_accumulator_keeps_absolute_orphans_distinct() {
        let files = ["2026/12/16/42.pcap.zst"];
        let pcap = sample_pcap_manifest(&files, Some((1, "0000000000000000")));
        let manifest_files: BTreeSet<String> =
            files.iter().map(|value| (*value).to_owned()).collect();
        let restored_files = manifest_files.clone();
        let mut accumulator = PcapRowAccumulator::default();
        accumulator.observe(
            "/dst/flows/missing.pcap.zst",
            &manifest_files,
            &pcap,
            "/dst/flows",
            &restored_files,
        );
        assert_eq!(accumulator.orphan_count, 1);
        assert_eq!(
            accumulator.orphan_digest(),
            format!("{:016x}", identity_digest("missing.pcap.zst"))
        );
    }

    #[test]
    fn empty_config_snapshot_is_not_rebased_into_default_config() {
        let target = Config::default();
        assert!(
            rebase_config_toml("", &target, "applied")
                .unwrap()
                .is_none()
        );
        assert!(
            rebase_config_toml("  \n\t", &target, "desired")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rebase_config_toml_updates_environment_paths() {
        let mut source = Config::default();
        source.paths.data_dir = PathBuf::from("/src/data");
        source.pcap.flows_dir = PathBuf::from("/src/flows");
        let toml = settings::sanitized_toml(&source).unwrap();
        let mut target = Config::default();
        target.paths.data_dir = PathBuf::from("/dst/data");
        target.pcap.flows_dir = PathBuf::from("/dst/flows");
        let rebased = rebase_config_toml(&toml, &target, "applied")
            .unwrap()
            .expect("changed environment should rebase");
        assert!(rebased.contains("/dst/data"));
        assert!(rebased.contains("/dst/flows"));
        assert!(!rebased.contains("/src/data"));
    }

    #[test]
    fn force_cleanup_guard_rejects_dangerous_directories() {
        let protected = vec![
            PathBuf::from("/var/lib/sentinel"),
            PathBuf::from("/var/lib/sentinel/pcap"),
            PathBuf::from("/var/lib/sentinel/pcap/flows"),
        ];
        assert!(validate_force_directory(Path::new("/"), &protected, "test").is_err());
        assert!(validate_force_directory(Path::new(""), &protected, "test").is_err());
        assert!(
            validate_force_directory(Path::new("/var/lib/sentinel"), &protected, "test").is_err()
        );
        assert!(validate_force_directory(Path::new("/var/lib"), &protected, "test").is_err());
        assert!(
            validate_force_directory(
                Path::new("/var/lib/sentinel/../sentinel"),
                &protected,
                "test"
            )
            .is_err()
        );
        // Normal flows dir inside data_dir is allowed (does not exist here);
        // use a readable temporary parent so the check is independent of host
        // permissions on /var/lib/sentinel.
        let allowed =
            std::env::temp_dir().join(format!("sentinel-force-guard-{}-flows", std::process::id()));
        assert!(validate_force_directory(&allowed.join("..renamed"), &protected, "test").is_ok());
    }

    #[test]
    fn sanitized_config_checks_reject_secrets_and_userinfo() {
        let mut problems = Vec::new();
        let mut config = Config::default();
        check_sanitized_config(&config, None, "copy", &mut problems);
        assert!(problems.is_empty(), "{problems:?}");

        config.storage.clickhouse.password = "plaintext".to_owned();
        problems.clear();
        check_sanitized_config(&config, None, "copy", &mut problems);
        assert!(problems.iter().any(|item| item.contains("password")));

        config.storage.clickhouse.password = settings::SECRET_MASK.to_owned();
        problems.clear();
        let keys = vec![SECRET_CLICKHOUSE_PASSWORD.to_owned()];
        check_sanitized_config(&config, Some(&keys), "export", &mut problems);
        assert!(problems.is_empty(), "{problems:?}");

        config.storage.clickhouse.password.clear();
        problems.clear();
        check_sanitized_config(&config, Some(&keys), "export", &mut problems);
        assert!(problems.iter().any(|item| item.contains("password")));

        // AI API key follows the same export mask / copy empty rules.
        let mut ai_config = Config::default();
        ai_config.ai.api_key = "plaintext-ai-key".to_owned();
        problems.clear();
        check_sanitized_config(&ai_config, None, "copy", &mut problems);
        assert!(
            problems.iter().any(|item| item.contains("AI API key")),
            "{problems:?}"
        );
        ai_config.ai.api_key = settings::SECRET_MASK.to_owned();
        problems.clear();
        let ai_keys = vec![SECRET_AI_API_KEY.to_owned()];
        check_sanitized_config(&ai_config, Some(&ai_keys), "export", &mut problems);
        assert!(problems.is_empty(), "{problems:?}");
        ai_config.ai.api_key.clear();
        problems.clear();
        check_sanitized_config(&ai_config, Some(&ai_keys), "export", &mut problems);
        assert!(
            problems.iter().any(|item| item.contains("AI API key")),
            "{problems:?}"
        );

        let mut with_url = Config::default();
        with_url.rules.sources = vec![crate::config::RuleSourceConfig {
            name: "demo".to_owned(),
            url: "https://user:secret@example.test/rules".to_owned(),
            ..crate::config::RuleSourceConfig::default()
        }];
        problems.clear();
        check_sanitized_config(&with_url, None, "copy", &mut problems);
        assert!(
            problems.iter().any(|item| item.contains("URL")),
            "{problems:?}"
        );
    }

    #[tokio::test]
    async fn staged_sqlite_validation_failure_preserves_target_and_cleans_temp() {
        let root =
            std::env::temp_dir().join(format!("sentinel-backup-stage-{}", uuid::Uuid::new_v4()));
        let bundle = root.join("bundle");
        fs::create_dir_all(bundle.join("sqlite")).unwrap();
        let source_db = root.join("source.db");
        let store = SqliteStore::connect(&source_db).await.unwrap();
        store.migrate().await.unwrap();
        drop(store);
        let snapshot = bundle.join(SQLITE_SNAPSHOT_PATH);
        let source_pool = crate::observe::open_existing_sqlite_read_only(&source_db)
            .await
            .unwrap()
            .unwrap();
        vacuum_into(&source_pool, &snapshot).await.unwrap();
        drop(source_pool);
        fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o600)).unwrap();
        let (_size, sha) = sha256_file(&snapshot).unwrap();
        let inspection = inspect_sqlite(&snapshot).await.unwrap();
        let mut manifest = SqliteManifest {
            path: SQLITE_SNAPSHOT_PATH.to_owned(),
            sha256: sha,
            integrity_check: "ok".to_owned(),
            migrations: inspection.migrations,
            tables: inspection.tables,
        };
        manifest.tables.insert("users".to_owned(), 999);
        let target = root.join("target").join("sentinel.db");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"ORIGINAL-TARGET").unwrap();

        let result = stage_sqlite_snapshot(&bundle, &manifest, &target)
            .await
            .unwrap();
        let Err(problem) = result else {
            panic!("mismatched manifest must fail staging validation");
        };
        assert!(problem.contains("differ from manifest"), "{problem}");
        assert_eq!(fs::read(&target).unwrap(), b"ORIGINAL-TARGET");
        let leftovers: Vec<String> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".restore-"))
            .collect();
        assert!(leftovers.is_empty(), "temp leftover: {leftovers:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn settings_export_cli_falls_back_to_file_config_without_sqlite() {
        let mut config = Config::default();
        config.paths.data_dir =
            std::env::temp_dir().join(format!("sentinel-backup-unit-{}", uuid::Uuid::new_v4()));
        config.storage.sqlite.path = config.paths.data_dir.join("missing.db");
        config.storage.clickhouse.password = "super-secret-value".to_owned();
        let export = export_settings_for_cli(&config).await.unwrap();
        assert_eq!(export.format, SETTINGS_EXPORT_FORMAT);
        assert!(export.version.is_none());
        assert!(export.config_toml.contains("***"));
        assert!(!export.config_toml.contains("super-secret-value"));
        assert!(
            export
                .secrets_configured
                .iter()
                .any(|key| key == SECRET_CLICKHOUSE_PASSWORD)
        );
    }
}
