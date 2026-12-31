//! Rule management: the nine-step update pipeline of PLAN.md §6.3.
//!
//! ```text
//! 1. download to staging, SHA-256, safe unpack      rules::source
//! 2. parse and check SID conflicts/ranges           rules::parse
//! 3. apply disable/enable/modify + local rules      rules::parse
//! 4. merge the candidate set, run suricata -T       rules::validate
//! 5. atomically switch rules/current                rules::versions
//! 6. ruleset-reload-rules over the command socket   rules::reload
//! 7. read ruleset-stats / ruleset-failed-rules      rules::reload
//! 8. roll back and reload when the threshold trips  this module
//! 9. keep five versions, write rule_updates         rules::versions + this
//! ```
//!
//! A source that cannot be downloaded falls back to its last good payload.
//! Only when no source has any usable payload is the update rejected: the
//! live ruleset is not replaced with an empty set. Every accepted version is
//! also written to SQLite `rule_sids` (`rule_meta::upsert_many`, one
//! transaction) so the next alert can be enriched with `rule_source` /
//! `rule_direction`.

pub mod parse;
pub mod reload;
pub mod schedule;
pub mod source;
pub mod validate;
pub mod versions;

use std::collections::HashMap;
use std::fs;
use std::fs::OpenOptions;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use tracing::{error, info, warn};

use crate::config::{Config, RuleSourceConfig};
use crate::store::ClickHouseStore;
pub use crate::telemetry::RuleAlert;

use self::parse::Rule;
use self::reload::{CommandSender, CommandSocket, RulesetStats};
use self::source::{AuxFile, Fetcher, HttpFetcher};
use self::versions::{SourceManifestEntry, StoredRule, VersionManifest};

/// `rule_updates` table name.
const RULE_UPDATES_TABLE: &str = "rule_updates";
/// `rule_sources` table name.
const RULE_SOURCES_TABLE: &str = "rule_sources";

/// Baseline floor for one update run's wall-clock budget. Covers downloads,
/// Suricata validation, reload and ClickHouse writes. Hitting the effective
/// budget records a failure and releases the rules lock.
///
/// Downloads themselves have no total timeout (connect timeout plus read/idle
/// timeout only), so a slow link can transfer a large export for hours; the
/// 206 MiB URLhaus export measured at about 15.5 KiB/s takes roughly 3.8
/// hours. The floor is eight hours so one update finishes that download and
/// still has time for `suricata -T` and reload. [`update_budget`] may grow
/// beyond this floor when `check_timeout_ms` or `reload_timeout_ms` are
/// configured higher.
pub const UPDATE_BUDGET: StdDuration = StdDuration::from_secs(8 * 60 * 60);
/// Baseline floor for one rollback run's wall-clock budget. [`rollback_budget`]
/// may grow beyond this floor when `reload_timeout_ms` is configured higher.
pub const ROLLBACK_BUDGET: StdDuration = StdDuration::from_secs(15 * 60);

/// Effective rollback budget: at least [`ROLLBACK_BUDGET`], but never less
/// than two full reload cycles (the rollback reload plus restoring the
/// previous version when it fails) plus 120 seconds of overhead.
#[must_use]
pub fn rollback_budget(reload_timeout_ms: u64) -> StdDuration {
    let derived = StdDuration::from_millis(reload_timeout_ms)
        .saturating_mul(2)
        .saturating_add(StdDuration::from_secs(120));
    ROLLBACK_BUDGET.max(derived)
}

/// Effective update budget: at least [`UPDATE_BUDGET`], but large enough for
/// `suricata -T` and two reload cycles (the candidate reload plus the
/// automatic rollback reload on failure) with overhead.
///
/// Source downloads share the overall update budget and rely on per-request
/// connect/read timeouts plus in-fetch retries rather than a total timeout.
/// The automatic rollback inside an update (`rollback_to`) is bounded by this
/// budget, not [`rollback_budget`].
#[must_use]
pub fn update_budget(config: &Config) -> StdDuration {
    let derived = StdDuration::from_millis(config.rules.check_timeout_ms)
        .saturating_add(StdDuration::from_millis(config.rules.reload_timeout_ms).saturating_mul(2))
        .saturating_add(StdDuration::from_secs(120));
    UPDATE_BUDGET.max(derived)
}

/// Process-wide exclusive lock for one `rules_dir`.
///
/// `flock` on `<rules_dir>/.lock`; the lock is released when the guard drops.
/// This keeps a CLI update and the `serve` scheduler from pruning or rolling
/// back each other's versions.
#[derive(Debug)]
pub struct RulesLock {
    _lock: nix::fcntl::Flock<fs::File>,
}

impl RulesLock {
    /// Take the lock without waiting.
    ///
    /// # Errors
    ///
    /// Returns an error when another process holds it, or when the lock file
    /// cannot be created.
    pub fn acquire(rules_dir: &Path) -> Result<Self> {
        fs::create_dir_all(rules_dir)
            .with_context(|| format!("cannot create {}", rules_dir.display()))?;
        let path = rules_dir.join(".lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("cannot open rule lock {}", path.display()))?;
        match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock) {
            Ok(lock) => Ok(Self { _lock: lock }),
            Err((_file, nix::errno::Errno::EAGAIN)) => {
                bail!(
                    "another rule update is in progress (lock {})",
                    path.display()
                )
            }
            Err((_file, err)) => Err(anyhow!("cannot lock {}: {err}", path.display())),
        }
    }
}

/// Options of one update run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpdateOptions {
    /// Compute the diff against `current` and stop; do not validate, switch,
    /// reload, write status or write ClickHouse.
    pub check_only: bool,
    /// Ignore `rules.min_rules_ratio` for this run.
    pub force: bool,
}

/// One source's contribution to an update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceOutcome {
    /// Source name.
    pub name: String,
    /// `success`, `not-modified`, `cached`, `failed`, `needs_auth_key` or
    /// `disabled`.
    pub status: String,
    /// Rules used from this source.
    pub rules: u64,
    /// SHA-256 of the payload.
    pub sha256: String,
    /// Whether the payload came from a 304.
    pub not_modified: bool,
    /// Failure or fallback reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Result of an accepted (or checked) update.
#[derive(Debug, Clone)]
pub struct UpdateOutcome {
    /// Whether this was `--check`.
    pub check_only: bool,
    /// Active version after the run. With `--check` this is still the current
    /// version.
    pub version: Option<String>,
    /// Rules in the candidate ruleset.
    pub rules: u64,
    /// SIDs only in the candidate.
    pub added: u64,
    /// SIDs only in the current ruleset.
    pub removed: u64,
    /// SIDs present in both with a different revision or rule text.
    pub changed: u64,
    /// Whether a reload was sent.
    pub reloaded: bool,
    /// `ruleset-stats` after the reload.
    pub reload_stats: Option<RulesetStats>,
    /// Whether the new version was rolled back.
    pub rolled_back: bool,
    /// Per-source result.
    pub sources: Vec<SourceOutcome>,
    /// One-line summary for the CLI.
    pub message: String,
}

/// Per-source state persisted in `status.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceStatus {
    /// Source name.
    pub name: String,
    /// Download URL.
    pub url: String,
    /// Configured switch.
    pub enabled: bool,
    /// `success`, `not-modified`, `cached`, `failed`, `needs_auth_key`,
    /// `disabled` or `unknown`.
    pub status: String,
    /// Last successful use.
    pub last_success: Option<DateTime<Utc>>,
    /// SHA-256 of the last good payload.
    pub sha256: String,
    /// Rules in the last good payload.
    pub rules: u64,
    /// Last failure or fallback reason.
    pub message: Option<String>,
    /// Whether the last payload came from a 304.
    pub not_modified: bool,
    /// Version this source most recently contributed to.
    pub last_good_version: Option<String>,
    /// Consecutive failed/fallback attempts.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// Next retry for this source's failure backoff.
    #[serde(default)]
    pub next_retry: Option<DateTime<Utc>>,
}

impl SourceStatus {
    fn from_config(source: &RuleSourceConfig) -> Self {
        let needs_auth_key = source.enabled && source::source_needs_auth_key(source);
        Self {
            name: source.name.clone(),
            url: source::source_public_url(source),
            enabled: source.enabled,
            status: if !source.enabled {
                "disabled".to_owned()
            } else if needs_auth_key {
                source::NEEDS_AUTH_KEY_STATUS.to_owned()
            } else {
                "unknown".to_owned()
            },
            last_success: None,
            sha256: String::new(),
            rules: 0,
            message: needs_auth_key.then(|| source::NEEDS_AUTH_KEY_MESSAGE.to_owned()),
            not_modified: false,
            last_good_version: None,
            consecutive_failures: 0,
            next_retry: None,
        }
    }
}

/// The last update attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastUpdate {
    /// When it finished.
    pub at: DateTime<Utc>,
    /// `success`, `partial`, `failed`, `error` or `rolled-back`.
    pub status: String,
    /// Version related to the attempt.
    pub version: Option<String>,
    /// Human-readable reason.
    pub message: String,
    /// Rules in the candidate.
    pub rules: u64,
    /// Diff counts.
    pub added: u64,
    /// Diff counts.
    pub removed: u64,
    /// Diff counts.
    pub changed: u64,
}

/// Contents of `<rules_dir>/status.json`, exposed by `sentinel rules status`
/// and later by the `/rules` API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleStatus {
    /// Active version.
    pub current_version: Option<String>,
    /// When the next daily run is expected.
    pub next_scheduled: Option<DateTime<Utc>>,
    /// When the next retry is expected after failures.
    pub next_retry: Option<DateTime<Utc>>,
    /// Consecutive failed updates.
    pub consecutive_failures: u32,
    /// Last failure reason.
    pub last_error: Option<String>,
    /// Last attempt.
    pub last_update: Option<LastUpdate>,
    /// Per-source state.
    pub sources: Vec<SourceStatus>,
}

impl RuleStatus {
    /// Per-source state, falling back to the configuration for a source that
    /// has never run.
    #[must_use]
    pub fn sources_for(&self, config: &crate::config::RulesConfig) -> Vec<SourceStatus> {
        config
            .sources
            .iter()
            .map(|source| {
                let mut status = self
                    .sources
                    .iter()
                    .find(|status| status.name == source.name)
                    .cloned()
                    .unwrap_or_else(|| SourceStatus::from_config(source));
                status.url = source::source_public_url(source);
                status.enabled = source.enabled;
                if !source.enabled {
                    status.status = "disabled".to_owned();
                    status.message = None;
                    status.not_modified = false;
                    status.consecutive_failures = 0;
                    status.next_retry = None;
                } else if source::source_needs_auth_key(source) {
                    status.status = source::NEEDS_AUTH_KEY_STATUS.to_owned();
                    status.message = Some(source::NEEDS_AUTH_KEY_MESSAGE.to_owned());
                    status.not_modified = false;
                    status.consecutive_failures = 0;
                    status.next_retry = None;
                }
                status
            })
            .collect()
    }
}

/// Read `status.json`; a missing file yields the default state.
///
/// # Errors
///
/// [`RuleStatusError`] when the file exists but cannot be read or parsed.
pub fn read_status(config: &crate::config::RulesConfig) -> Result<RuleStatus, RuleStatusError> {
    let path = config.rules_dir.join("status.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(RuleStatus::default()),
        Err(source) => {
            return Err(RuleStatusError::Io {
                path: path.display().to_string(),
                source,
            });
        }
    };
    let mut status: RuleStatus = serde_json::from_slice(&bytes)
        .map_err(|err| RuleStatusError::Parse(format!("{}: {err}", path.display())))?;
    for source in &mut status.sources {
        let auth_key = config
            .sources
            .iter()
            .find(|configured| configured.name == source.name)
            .and_then(|configured| configured.auth_key.as_deref());
        source.url = source::public_url_with_secret(&source.url, auth_key);
    }
    Ok(status)
}

/// Write `status.json` atomically.
///
/// # Errors
///
/// [`RuleStatusError`] when the directory or file cannot be written.
pub fn write_status(
    config: &crate::config::RulesConfig,
    status: &RuleStatus,
) -> Result<(), RuleStatusError> {
    let mut cleaned = status.clone();
    for source in &mut cleaned.sources {
        let auth_key = config
            .sources
            .iter()
            .find(|configured| configured.name == source.name)
            .and_then(|configured| configured.auth_key.as_deref());
        source.url = source::public_url_with_secret(&source.url, auth_key);
    }
    let json = serde_json::to_vec_pretty(&cleaned)
        .map_err(|err| RuleStatusError::Parse(err.to_string()))?;
    fs::create_dir_all(&config.rules_dir).map_err(|source| RuleStatusError::Io {
        path: config.rules_dir.display().to_string(),
        source,
    })?;
    let path = config.rules_dir.join("status.json");
    let temporary = config
        .rules_dir
        .join(format!(".status.{}.json", std::process::id()));
    fs::write(&temporary, json).map_err(|source| RuleStatusError::Io {
        path: temporary.display().to_string(),
        source,
    })?;
    fs::rename(&temporary, &path).map_err(|source| RuleStatusError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Status file failure.
#[derive(Debug, thiserror::Error)]
pub enum RuleStatusError {
    /// Filesystem failure.
    #[error("{path}: {source}")]
    Io {
        /// Path.
        path: String,
        /// I/O error.
        #[source]
        source: std::io::Error,
    },
    /// JSON failure.
    #[error("rule status: {0}")]
    Parse(String),
}

/// Per-source snapshot for `sentinel rules list-sources`.
#[derive(Debug, Clone, Serialize)]
pub struct SourceInfo {
    /// Name.
    pub name: String,
    /// URL.
    pub url: String,
    /// Configured switch.
    pub enabled: bool,
    /// Configured format.
    pub format: &'static str,
    /// Last known status.
    pub status: String,
    /// Rules in the last good payload.
    pub rules: u64,
    /// Last success.
    pub last_success: Option<DateTime<Utc>>,
    /// Last error.
    pub message: Option<String>,
    /// Consecutive failed/fallback attempts.
    pub consecutive_failures: u32,
    /// Next retry for this source's backoff.
    pub next_retry: Option<DateTime<Utc>>,
}

/// Build `list-sources` rows from configuration plus the status file.
///
/// # Errors
///
/// [`RuleStatusError`] when the status file cannot be read.
pub fn list_sources(config: &Config) -> Result<Vec<SourceInfo>, RuleStatusError> {
    let status = read_status(&config.rules)?;
    Ok(config
        .rules
        .sources
        .iter()
        .map(|source| {
            let state = status
                .sources
                .iter()
                .find(|state| state.name == source.name)
                .cloned()
                .unwrap_or_else(|| SourceStatus::from_config(source));
            let needs_auth_key = source.enabled && source::source_needs_auth_key(source);
            SourceInfo {
                name: source.name.clone(),
                url: source::source_public_url(source),
                enabled: source.enabled,
                format: source.format.as_str(),
                status: if !source.enabled {
                    "disabled".to_owned()
                } else if needs_auth_key {
                    source::NEEDS_AUTH_KEY_STATUS.to_owned()
                } else {
                    state.status
                },
                rules: state.rules,
                last_success: state.last_success,
                message: if !source.enabled {
                    None
                } else if needs_auth_key {
                    Some(source::NEEDS_AUTH_KEY_MESSAGE.to_owned())
                } else {
                    state.message
                },
                consecutive_failures: if !source.enabled || needs_auth_key {
                    0
                } else {
                    state.consecutive_failures
                },
                next_retry: if !source.enabled || needs_auth_key {
                    None
                } else {
                    state.next_retry
                },
            }
        })
        .collect())
}

/// Current status with `current_version` refreshed from the symlink.
///
/// # Errors
///
/// [`RuleStatusError`] when the status file or the `current` link is unreadable.
pub fn status(config: &Config) -> Result<RuleStatus, StatusError> {
    let mut status = read_status(&config.rules)?;
    status.current_version = versions::current_version(&config.rules.rules_dir)
        .map_err(|err| StatusError::Versions(err.to_string()))?;
    Ok(status)
}

/// Combined status error.
#[derive(Debug, thiserror::Error)]
pub enum StatusError {
    /// Status file failure.
    #[error(transparent)]
    Status(#[from] RuleStatusError),
    /// Version directory failure.
    #[error("versions: {0}")]
    Versions(String),
}

/// Run one update.
///
/// `sqlite` is `None` for `--check` (and tests of the read-only path); a real
/// update always passes the pool that owns `rule_sids`. `check_only` performs
/// no writes at all: no status file, no ClickHouse row, no cached source
/// payload, no version directory.
///
/// The `fetcher` and `sender` traits are what tests replace; the CLI and the
/// scheduler pass [`HttpFetcher`] and [`CommandSocket`].
///
/// # Errors
///
/// Returns an error after recording the failure in `status.json` and
/// `rule_updates` (except in check mode). The `current` pointer is never left
/// at a version that failed validation, reload or the stats check.
#[allow(clippy::too_many_arguments)]
pub async fn run_update(
    config: &Config,
    sqlite: Option<&SqlitePool>,
    clickhouse: Option<&ClickHouseStore>,
    fetcher: &dyn Fetcher,
    sender: &dyn CommandSender,
    options: UpdateOptions,
) -> Result<UpdateOutcome> {
    run_update_with_budget(
        config,
        sqlite,
        clickhouse,
        fetcher,
        sender,
        options,
        update_budget(config),
    )
    .await
}

/// [`run_update`] with an explicit total budget (tests use a short one).
///
/// # Errors
///
/// Same as [`run_update`]; a budget expiry is recorded as a failed update and
/// releases the rules lock before returning.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn run_update_with_budget(
    config: &Config,
    sqlite: Option<&SqlitePool>,
    clickhouse: Option<&ClickHouseStore>,
    fetcher: &dyn Fetcher,
    sender: &dyn CommandSender,
    options: UpdateOptions,
    budget: StdDuration,
) -> Result<UpdateOutcome> {
    let check = options.check_only;
    // `--check` is read-only and does not take the writer lock; a real update
    // and a rollback must never prune/switch each other's versions.
    let lock = if check {
        None
    } else {
        Some(RulesLock::acquire(&config.rules.rules_dir)?)
    };
    let result = match tokio::time::timeout(
        budget,
        run_update_inner(config, sqlite, clickhouse, fetcher, sender, options),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            // Release the lock before recording the failure so a subsequent
            // run is not blocked behind a slow ClickHouse write.
            drop(lock);
            let message = format!("rule update timed out after {}s", budget.as_secs());
            error!(target: "sentinel::rules", "{message}");
            if !check {
                let mut status = read_status(&config.rules).unwrap_or_default();
                let _ = fail(
                    config,
                    &mut status,
                    clickhouse,
                    "update",
                    message.clone(),
                    &[],
                    false,
                )
                .await;
            }
            return Err(anyhow!("{message}"));
        }
    };
    drop(lock);
    match result {
        Ok(outcome) => Ok(outcome),
        Err(err) => {
            // Full anyhow chains belong in the log; status.json and the API
            // only carry the short top-level reason.
            error!(target: "sentinel::rules", "rule update failed: {err:#}");
            Err(anyhow!("{err}"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_update_inner(
    config: &Config,
    sqlite: Option<&SqlitePool>,
    clickhouse: Option<&ClickHouseStore>,
    fetcher: &dyn Fetcher,
    sender: &dyn CommandSender,
    options: UpdateOptions,
) -> Result<UpdateOutcome> {
    let started = Utc::now();
    let check = options.check_only;
    let mut status = read_status(&config.rules)?;
    if let Ok(current) = versions::current_version(&config.rules.rules_dir) {
        status.current_version = current;
    }

    let staging = if check {
        None
    } else {
        for directory in [
            &config.rules.rules_dir,
            &config.rules.sources_dir,
            &config.rules.staging_dir,
        ] {
            fs::create_dir_all(directory)
                .with_context(|| format!("cannot create {}", directory.display()))?;
        }
        let staging = staging_run_dir(&config.rules.staging_dir);
        fs::create_dir_all(&staging)
            .with_context(|| format!("cannot create {}", staging.display()))?;
        Some(staging)
    };
    let _cleanup = staging.clone().map(Cleanup);

    let overrides = match parse::load_overrides(&config.rules.overrides_dir) {
        Ok(overrides) => overrides,
        Err(err) => {
            return Err(fail(
                config,
                &mut status,
                clickhouse,
                "update",
                err.to_string(),
                &[],
                check,
            )
            .await);
        }
    };

    let mut candidate: Vec<Rule> = Vec::new();
    let mut aux_inputs: Vec<(String, Vec<AuxFile>)> = Vec::new();
    let mut aux_parse_duplicates = 0usize;
    let mut aux_parse_warnings: Vec<String> = Vec::new();
    let mut outcomes: Vec<SourceOutcome> = Vec::new();
    let mut entries: Vec<SourceManifestEntry> = Vec::new();
    let mut used: HashMap<String, source::SourceFetch> = HashMap::new();
    let mut enabled_sources = 0usize;
    let mut usable_sources = 0usize;

    for source in config.rules.sources.iter().filter(|source| source.enabled) {
        enabled_sources += 1;
        if source::source_needs_auth_key(source) {
            let reason = source::NEEDS_AUTH_KEY_MESSAGE.to_owned();
            warn!(
                target: "sentinel::rules",
                "{}: {reason}; skipping source until an auth_key is configured",
                source.name
            );
            outcomes.push(SourceOutcome {
                name: source.name.clone(),
                status: source::NEEDS_AUTH_KEY_STATUS.to_owned(),
                rules: 0,
                sha256: String::new(),
                not_modified: false,
                message: Some(reason.clone()),
            });
            entries.push(SourceManifestEntry {
                name: source.name.clone(),
                url: source::source_public_url(source),
                sha256: String::new(),
                rules: 0,
                status: source::NEEDS_AUTH_KEY_STATUS.to_owned(),
                message: Some(reason),
            });
            continue;
        }
        let result = source::obtain(
            fetcher,
            source,
            &config.rules.sources_dir,
            config.rules.allow_insecure_http,
            check,
        )
        .await;
        let (mut rules, aux_files, fetch, failure) = match result {
            Ok(fetch) => match source::parse_payload_with_aux(source, &fetch.body) {
                Ok(parsed) if !parsed.rules.is_empty() => {
                    aux_parse_duplicates += parsed.aux_duplicates;
                    aux_parse_warnings.extend(parsed.aux_warnings);
                    (parsed.rules, parsed.aux_files, Some(fetch), None)
                }
                Ok(_) => (
                    Vec::new(),
                    Vec::new(),
                    None,
                    Some("payload contains no rules".to_owned()),
                ),
                Err(err) => (
                    Vec::new(),
                    Vec::new(),
                    None,
                    Some(source::redact_error_text(source, &err.to_string())),
                ),
            },
            Err(err) => (
                Vec::new(),
                Vec::new(),
                None,
                Some(source::redact_error_text(source, &err.to_string())),
            ),
        };

        if let Some(fetch) = fetch {
            let count = rules.len() as u64;
            let mut payload = fetch.payload.clone();
            payload.rules = count;
            let mut state = fetch.state.clone();
            if !fetch.not_modified {
                state.last_download = Some(payload.clone());
            }
            let fetch = source::SourceFetch {
                state,
                payload,
                body: fetch.body,
                not_modified: fetch.not_modified,
            };
            if !check && let Err(err) = source::commit_download(&config.rules.sources_dir, &fetch) {
                warn!(
                    target: "sentinel::rules",
                    "{}: cannot persist last_download: {err}",
                    source.name
                );
            }
            let status = if fetch.not_modified {
                "not-modified"
            } else {
                "success"
            };
            outcomes.push(SourceOutcome {
                name: source.name.clone(),
                status: status.to_owned(),
                rules: count,
                sha256: fetch.payload.sha256.clone(),
                not_modified: fetch.not_modified,
                message: None,
            });
            entries.push(SourceManifestEntry {
                name: source.name.clone(),
                url: source::source_public_url(source),
                sha256: fetch.payload.sha256.clone(),
                rules: count,
                status: status.to_owned(),
                message: None,
            });
            candidate.append(&mut rules);
            if !aux_files.is_empty() {
                aux_inputs.push((source.name.clone(), aux_files));
            }
            used.insert(source.name.clone(), fetch);
            usable_sources += 1;
            continue;
        }

        let reason = failure.unwrap_or_else(|| "no usable payload".to_owned());
        warn!(
            target: "sentinel::rules",
            "{}: {reason}; trying the last good payload",
            source.name
        );
        if let Some((mut parsed, fetch)) = cached_fetch(source, &config.rules.sources_dir, check) {
            aux_parse_duplicates += parsed.aux_duplicates;
            aux_parse_warnings.extend(std::mem::take(&mut parsed.aux_warnings));
            let count = parsed.rules.len() as u64;
            outcomes.push(SourceOutcome {
                name: source.name.clone(),
                status: "cached".to_owned(),
                rules: count,
                sha256: fetch.payload.sha256.clone(),
                not_modified: false,
                message: Some(reason.clone()),
            });
            entries.push(SourceManifestEntry {
                name: source.name.clone(),
                url: source::source_public_url(source),
                sha256: fetch.payload.sha256.clone(),
                rules: count,
                status: "cached".to_owned(),
                message: Some(reason),
            });
            candidate.append(&mut parsed.rules);
            if !parsed.aux_files.is_empty() {
                aux_inputs.push((source.name.clone(), parsed.aux_files));
            }
            used.insert(source.name.clone(), fetch);
            usable_sources += 1;
        } else {
            let reason = source::redact_error_text(source, &reason);
            outcomes.push(failed_source(source, reason.clone()));
            entries.push(failed_entry(source, reason));
        }
    }

    if enabled_sources == 0 {
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            "no rule source is enabled".to_owned(),
            &outcomes,
            check,
        )
        .await);
    }
    if usable_sources == 0 || candidate.is_empty() {
        let only_needs_auth_key = !outcomes.is_empty()
            && outcomes
                .iter()
                .all(|outcome| outcome.status == source::NEEDS_AUTH_KEY_STATUS);
        let message = if only_needs_auth_key {
            "no source produced rules: enabled sources require an Auth-Key; configure auth_key or disable the source"
        } else {
            "no source produced rules; keeping the last good ruleset"
        };
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            message.to_owned(),
            &outcomes,
            check,
        )
        .await);
    }

    let (aux_files, mut aux_report) = source::aggregate_aux_files(
        aux_inputs
            .iter()
            .map(|(name, files)| (name.as_str(), files.as_slice())),
    );
    aux_report.duplicates += aux_parse_duplicates;
    aux_report.warnings.extend(aux_parse_warnings);
    log_aux_report(&aux_report);
    if let Some((bytes, limit)) = aux_report.limit_exceeded {
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            format!("auxiliary data files total {bytes} bytes exceeds the {limit} byte limit"),
            &outcomes,
            check,
        )
        .await);
    }

    // Accumulate both dedupe passes so one update logs at most one warning
    // batch (20 details + omitted count) and one summary info line.
    let mut dedupe_totals = parse::DedupeReport::default();
    extend_dedupe_report(&mut dedupe_totals, parse::dedupe_rules(&mut candidate));
    let conflicts = parse::find_sid_conflicts(&candidate);
    for warning in &conflicts.warnings {
        warn!(target: "sentinel::rules", "{warning}");
    }
    if let Some(conflict) = &conflicts.fatal {
        log_dedupe_report(&dedupe_totals);
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            conflict.clone(),
            &outcomes,
            check,
        )
        .await);
    }

    let override_report = match overrides.apply(&mut candidate) {
        Ok(report) => report,
        Err(err) => {
            log_dedupe_report(&dedupe_totals);
            return Err(fail(
                config,
                &mut status,
                clickhouse,
                "update",
                err.to_string(),
                &outcomes,
                check,
            )
            .await);
        }
    };
    if candidate.is_empty() {
        log_dedupe_report(&dedupe_totals);
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            "the local overrides removed every rule".to_owned(),
            &outcomes,
            check,
        )
        .await);
    }
    extend_dedupe_report(&mut dedupe_totals, parse::dedupe_rules(&mut candidate));
    log_dedupe_report(&dedupe_totals);
    let conflicts = parse::find_sid_conflicts(&candidate);
    for warning in &conflicts.warnings {
        warn!(target: "sentinel::rules", "{warning}");
    }
    if let Some(conflict) = &conflicts.fatal {
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            conflict.clone(),
            &outcomes,
            check,
        )
        .await);
    }

    let current = versions::current_version(&config.rules.rules_dir)?;
    if !options.force
        && let Some(current) = &current
        && let Ok(manifest) = versions::read_manifest(&config.rules.rules_dir, current)
        && manifest.accepted
        && config.rules.min_rules_ratio > 0.0
    {
        let floor = (manifest.rules_total as f64 * config.rules.min_rules_ratio).ceil() as u64;
        if (candidate.len() as u64) < floor {
            return Err(fail(
                config,
                &mut status,
                clickhouse,
                "update",
                format!(
                    "candidate has {} rules, below {}% of the last accepted {} (minimum {floor}); keeping last good",
                    candidate.len(),
                    (config.rules.min_rules_ratio * 100.0).round(),
                    manifest.rules_total
                ),
                &outcomes,
                check,
            )
            .await);
        }
    }

    let diff = diff_against_current(&config.rules.rules_dir, &candidate);
    let aux_diff = if check || (current.is_some() && diff.total() == 0) {
        aux_diff_against_current(&config.rules.rules_dir, current.as_deref(), &aux_files)
    } else {
        AuxDiff::default()
    };

    if check {
        let message = if aux_diff.total() > 0 {
            format!(
                "check only: +{} -{} ~{} SIDs, {} rules, data files +{} -{} ~{}{}",
                diff.added,
                diff.removed,
                diff.changed,
                candidate.len(),
                aux_diff.added,
                aux_diff.removed,
                aux_diff.changed,
                aux_diff.unreadable_suffix()
            )
        } else {
            format!(
                "check only: +{} -{} ~{} SIDs, {} rules",
                diff.added,
                diff.removed,
                diff.changed,
                candidate.len()
            )
        };
        return Ok(UpdateOutcome {
            check_only: true,
            version: current,
            rules: candidate.len() as u64,
            added: diff.added,
            removed: diff.removed,
            changed: diff.changed,
            reloaded: false,
            reload_stats: None,
            rolled_back: false,
            sources: outcomes,
            message,
        });
    }

    // No rule change means no new version and no reload, even when a source
    // was re-downloaded byte-for-byte or another source is unavailable and
    // falls back to its cached copy (PLAN.md: "没变不下载、不 reload").
    // Auxiliary data files are compared too: a changed `.lst`/`.txt` must be
    // installed even when the rule text itself is unchanged.
    let aux_changed = current.is_some() && diff.total() == 0 && aux_diff.total() > 0;
    if current.is_some() && diff.total() == 0 && !aux_changed {
        // A previous update may have crashed between `switch_current` and
        // `mark_accepted`, or installed while Suricata was down. Verify it
        // now instead of leaving `current` permanently unaccepted.
        let pending = current.as_ref().is_some_and(|name| {
            versions::read_manifest(&config.rules.rules_dir, name)
                .is_ok_and(|manifest| !manifest.accepted || !manifest.verified)
        });
        let verified_now = if pending {
            match verify_current_locked(config, sender).await {
                Ok(verified) => verified,
                Err(err) => {
                    warn!(target: "sentinel::rules", "cannot verify current ruleset: {err:#}");
                    None
                }
            }
        } else {
            None
        };
        let message = if verified_now.is_some() {
            "no rule difference; current ruleset verified".to_owned()
        } else if pending {
            "no rule difference; current ruleset is waiting for Suricata verification".to_owned()
        } else {
            "no rule difference; nothing to reload".to_owned()
        };
        status.consecutive_failures = 0;
        status.next_retry = None;
        status.last_error = None;
        status.current_version = current.clone();
        status.last_update = Some(LastUpdate {
            at: Utc::now(),
            status: "success".to_owned(),
            version: current.clone(),
            message: message.clone(),
            rules: candidate.len() as u64,
            added: 0,
            removed: 0,
            changed: 0,
        });
        let sources = merge_source_status(config, &status, &outcomes, &entries, None);
        status.sources = sources;
        let _ = write_status(&config.rules, &status);
        record_updates(
            config,
            clickhouse,
            "update",
            "unchanged",
            current.as_deref().unwrap_or("-"),
            candidate.len() as u64,
            &message,
            &outcomes,
        )
        .await;
        return Ok(UpdateOutcome {
            check_only: false,
            version: current,
            rules: candidate.len() as u64,
            added: 0,
            removed: 0,
            changed: 0,
            reloaded: false,
            reload_stats: None,
            rolled_back: false,
            sources: outcomes,
            message,
        });
    }

    let staging = staging.expect("staging exists for a non-check run");
    let rule_text = merged_text(&candidate, &entries);
    let candidate_path = staging.join("candidate.rules");
    if let Err(err) = fs::write(&candidate_path, &rule_text) {
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            format!("cannot write {}: {err}", candidate_path.display()),
            &outcomes,
            check,
        )
        .await);
    }
    if let Err(err) = write_aux_files(&staging, &aux_files) {
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            format!(
                "cannot write auxiliary data files to {}: {err}",
                staging.display()
            ),
            &outcomes,
            check,
        )
        .await);
    }

    let validation = match validate::check(
        &config.suricata.binary,
        config.suricata.config_path.as_deref(),
        &candidate_path,
        StdDuration::from_millis(config.rules.check_timeout_ms),
    )
    .await
    {
        Ok(validation) => validation,
        Err(err) => {
            return Err(fail(
                config,
                &mut status,
                clickhouse,
                "update",
                format!("suricata -T could not run: {err}"),
                &outcomes,
                check,
            )
            .await);
        }
    };
    if !validation.ok {
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            format!(
                "suricata -T rejected the candidate (exit {:?}): {}",
                validation.exit_code, validation.message
            ),
            &outcomes,
            check,
        )
        .await);
    }
    if let Some(failed) = validation.failed_rules {
        if failed > config.rules.max_failed_rules {
            return Err(fail(
                config,
                &mut status,
                clickhouse,
                "update",
                format!(
                    "suricata -T reported {failed} failed rules, above rules.max_failed_rules={}",
                    config.rules.max_failed_rules
                ),
                &outcomes,
                check,
            )
            .await);
        }
        info!(
            target: "sentinel::rules",
            "suricata -T loaded the candidate with {failed} failed rules"
        );
    }

    let version = versions::new_version_name(&config.rules.rules_dir);
    let manifest = VersionManifest {
        version: version.clone(),
        created_at: Utc::now(),
        sensor_id: config.sensor.id.clone(),
        rules_total: candidate.len() as u64,
        max_failed_rules: config.rules.max_failed_rules,
        sources: entries.clone(),
        overrides: override_report,
        accepted: false,
        verified: false,
    };
    let stored: Vec<StoredRule> = candidate.iter().map(stored_rule).collect();
    if let Err(err) = versions::write_version(
        &config.rules.rules_dir,
        &manifest,
        &rule_text,
        &stored,
        &aux_files,
    ) {
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            format!("cannot write version {version}: {err}"),
            &outcomes,
            check,
        )
        .await);
    }

    let previous = current.clone();
    if let Err(err) = versions::switch_current(&config.rules.rules_dir, &version) {
        let _ = fs::remove_dir_all(versions::version_dir(&config.rules.rules_dir, &version));
        return Err(fail(
            config,
            &mut status,
            clickhouse,
            "update",
            format!("cannot switch current to {version}: {err}"),
            &outcomes,
            check,
        )
        .await);
    }

    let reload_available = match sender.available() {
        Ok(available) => available,
        Err(err) => {
            let message = format!("cannot use the Suricata command socket: {err}");
            let rollback = rollback_to(config, sender, previous.as_deref(), Some(&version)).await;
            return Err(fail(
                config,
                &mut status,
                clickhouse,
                "update",
                format!("{message}; {rollback}"),
                &outcomes,
                check,
            )
            .await);
        }
    };
    let reload_outcome = if reload_available {
        match reload::reload_and_inspect(
            sender,
            StdDuration::from_millis(config.rules.reload_timeout_ms),
            StdDuration::from_millis(config.rules.reload_settle_ms),
            candidate.len() as u64,
        )
        .await
        {
            Ok(outcome) => Some(outcome),
            Err(err) => {
                let message = format!("reload failed: {err}; rolling back");
                let rollback =
                    rollback_to(config, sender, previous.as_deref(), Some(&version)).await;
                return Err(fail(
                    config,
                    &mut status,
                    clickhouse,
                    "update",
                    format!("{message} ({rollback})"),
                    &outcomes,
                    check,
                )
                .await);
            }
        }
    } else {
        warn!(
            target: "sentinel::rules",
            "Suricata command socket {} is not available; the new version takes effect on the next start",
            CommandSocket::new(&config.suricata.command_socket).path().display()
        );
        None
    };

    if let Some(reload_outcome) = &reload_outcome {
        let failed_count = reload_outcome.failed_count();
        if failed_count > u64::from(config.rules.max_failed_rules) {
            let message = format!(
                "{failed_count} failed rules exceed rules.max_failed_rules={}; rolling back",
                config.rules.max_failed_rules
            );
            let rollback = rollback_to(config, sender, previous.as_deref(), Some(&version)).await;
            return Err(fail(
                config,
                &mut status,
                clickhouse,
                "update",
                format!("{message} ({rollback})"),
                &outcomes,
                check,
            )
            .await);
        }
    }

    let verified = reload_outcome.is_some();
    if verified {
        if let Err(err) = versions::mark_accepted(&config.rules.rules_dir, &version) {
            let message = format!("cannot mark {version} accepted: {err}; rolling back");
            let rollback = rollback_to(config, sender, previous.as_deref(), Some(&version)).await;
            return Err(fail(
                config,
                &mut status,
                clickhouse,
                "update",
                format!("{message} ({rollback})"),
                &outcomes,
                check,
            )
            .await);
        }
    } else {
        info!(
            target: "sentinel::rules",
            "installed {version} without Suricata verification; the next available update will check it"
        );
    }
    if let Err(err) = versions::prune(&config.rules.rules_dir, config.rules.max_versions) {
        warn!(target: "sentinel::rules", "cannot prune old rule versions: {err}");
    }

    // The candidate is live; cache it as each source's last good payload.
    for (name, fetch) in &used {
        if let Some(source) = config
            .rules
            .sources
            .iter()
            .find(|source| source.name == *name)
            && let Err(err) = source::commit_good(&config.rules.sources_dir, source, fetch)
        {
            warn!(
                target: "sentinel::rules",
                "{name}: cannot commit last_good: {err}"
            );
        }
    }

    if let Some(sqlite) = sqlite
        && let Err(err) = replace_rule_sids(sqlite, &stored).await
    {
        error!(
            target: "sentinel::rules",
            "cannot update rule_sids ({err}); alerts will keep the previous metadata"
        );
    }

    let aux_suffix = if aux_changed {
        format!(
            ", data files +{} -{} ~{}{}",
            aux_diff.added,
            aux_diff.removed,
            aux_diff.changed,
            aux_diff.unreadable_suffix()
        )
    } else {
        String::new()
    };
    let update_message = format!(
        "updated to {version}: +{} -{} ~{} SIDs, {} rules{aux_suffix}{}{}",
        diff.added,
        diff.removed,
        diff.changed,
        candidate.len(),
        if options.force { " (forced)" } else { "" },
        if verified {
            ""
        } else {
            " [installed, waiting for Suricata verification]"
        }
    );
    status.consecutive_failures = 0;
    status.next_retry = None;
    status.last_error = None;
    status.current_version = Some(version.clone());
    status.last_update = Some(LastUpdate {
        at: Utc::now(),
        status: "success".to_owned(),
        version: Some(version.clone()),
        message: update_message,
        rules: candidate.len() as u64,
        added: diff.added,
        removed: diff.removed,
        changed: diff.changed,
    });
    let sources = merge_source_status(config, &status, &outcomes, &entries, Some(version.as_str()));
    status.sources = sources;
    let _ = write_status(&config.rules, &status);
    record_updates(
        config,
        clickhouse,
        "update",
        "success",
        &version,
        candidate.len() as u64,
        &status
            .last_update
            .as_ref()
            .map(|update| update.message.clone())
            .unwrap_or_default(),
        &outcomes,
    )
    .await;
    record_rule_sources(config, clickhouse, &status, &version).await;
    info!(
        target: "sentinel::rules",
        "switched current to {version} ({} rules, +{} -{} ~{}), started {started}",
        candidate.len(),
        diff.added,
        diff.removed,
        diff.changed
    );

    Ok(UpdateOutcome {
        check_only: false,
        version: Some(version),
        rules: candidate.len() as u64,
        added: diff.added,
        removed: diff.removed,
        changed: diff.changed,
        reloaded: reload_outcome.is_some(),
        reload_stats: reload_outcome.map(|outcome| outcome.stats),
        rolled_back: false,
        sources: outcomes,
        message: status
            .last_update
            .as_ref()
            .map(|update| update.message.clone())
            .unwrap_or_default(),
    })
}

/// Verify the installed `current` version against a running Suricata.
///
/// Used when an earlier update switched `current` but could not mark it
/// accepted (crashed, or no command socket). Reads `ruleset-stats` without a
/// reload and flips the manifest to accepted when the rule count matches and
/// failed rules are within the threshold.
///
/// # Errors
///
/// [`versions::VersionError`] or command-socket errors when the manifest or
/// stats cannot be read.
pub async fn verify_current(config: &Config, sender: &dyn CommandSender) -> Result<Option<String>> {
    if versions::current_version(&config.rules.rules_dir)?.is_none() {
        return Ok(None);
    }
    // Take the non-blocking update lock so verification cannot race an update
    // or rollback that is switching versions and mark stale state accepted.
    // If another run holds the lock, skip quietly; the next run verifies it.
    let _lock = match RulesLock::acquire(&config.rules.rules_dir) {
        Ok(lock) => lock,
        Err(err) => {
            tracing::debug!(
                target: "sentinel::rules",
                "skipping ruleset verification: {err}"
            );
            return Ok(None);
        }
    };
    verify_current_locked(config, sender).await
}

async fn verify_current_locked(
    config: &Config,
    sender: &dyn CommandSender,
) -> Result<Option<String>> {
    let Some(version) = versions::current_version(&config.rules.rules_dir)? else {
        return Ok(None);
    };
    let manifest = versions::read_manifest(&config.rules.rules_dir, &version)?;
    if manifest.accepted && manifest.verified {
        return Ok(Some(version));
    }
    match sender.available() {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(err) => bail!("cannot probe the Suricata command socket: {err}"),
    }
    let stats = reload::ruleset_stats(sender).await?;
    if stats.rules_loaded != Some(manifest.rules_total) {
        warn!(
            target: "sentinel::rules",
            "{version} is not verified: Suricata reports {:?} loaded rules, manifest has {}",
            stats.rules_loaded,
            manifest.rules_total
        );
        return Ok(None);
    }
    let failed = reload::failed_rules(sender).await?;
    if failed.len() as u64 > u64::from(config.rules.max_failed_rules) {
        warn!(
            target: "sentinel::rules",
            "{version} is not verified: {} failed rules exceed the threshold",
            failed.len()
        );
        return Ok(None);
    }
    versions::mark_accepted(&config.rules.rules_dir, &version)?;
    info!(target: "sentinel::rules", "verified current ruleset {version}");
    Ok(Some(version))
}

/// Switch back to the previous version and reload it.
///
/// # Errors
///
/// [`RollbackError`] when there is no previous version, the pointer cannot be
/// switched, or Suricata rejects the reload.
pub async fn run_rollback(
    config: &Config,
    sqlite: &SqlitePool,
    clickhouse: Option<&ClickHouseStore>,
    sender: &dyn CommandSender,
) -> Result<UpdateOutcome> {
    run_rollback_with_budget(
        config,
        sqlite,
        clickhouse,
        sender,
        rollback_budget(config.rules.reload_timeout_ms),
    )
    .await
}

/// [`run_rollback`] with an explicit total budget.
///
/// # Errors
///
/// Same as [`run_rollback`]; a budget expiry is recorded as a rollback failure
/// and releases the rules lock before returning.
#[doc(hidden)]
pub async fn run_rollback_with_budget(
    config: &Config,
    sqlite: &SqlitePool,
    clickhouse: Option<&ClickHouseStore>,
    sender: &dyn CommandSender,
    budget: StdDuration,
) -> Result<UpdateOutcome> {
    let lock = RulesLock::acquire(&config.rules.rules_dir)?;
    let result = match tokio::time::timeout(
        budget,
        run_rollback_inner(config, sqlite, clickhouse, sender),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            drop(lock);
            let message = format!("rule rollback timed out after {}s", budget.as_secs());
            error!(target: "sentinel::rules", "{message}");
            let mut status = read_status(&config.rules).unwrap_or_default();
            let _ = record_rollback_failure(config, &mut status, clickhouse, &message).await;
            return Err(anyhow!("{message}"));
        }
    };
    drop(lock);
    match result {
        Ok(outcome) => Ok(outcome),
        Err(err) => {
            error!(target: "sentinel::rules", "rule rollback failed: {err:#}");
            Err(anyhow!("{err}"))
        }
    }
}

async fn run_rollback_inner(
    config: &Config,
    sqlite: &SqlitePool,
    clickhouse: Option<&ClickHouseStore>,
    sender: &dyn CommandSender,
) -> Result<UpdateOutcome> {
    let mut status = read_status(&config.rules).unwrap_or_default();
    let current = versions::current_version(&config.rules.rules_dir)?;
    if current.is_none() {
        bail!("no current ruleset to roll back from");
    }
    let previous = versions::previous_version(&config.rules.rules_dir)?
        .ok_or_else(|| anyhow!("no previous ruleset version is available"))?;
    let stored = versions::read_rules(&config.rules.rules_dir, &previous)?;
    // Restoring after a failed rollback reload must expect the restored
    // version's manifest count, not the rollback target's count.
    let restore_rules_total = current
        .as_deref()
        .and_then(|name| versions::read_manifest(&config.rules.rules_dir, name).ok())
        .map(|manifest| manifest.rules_total);
    versions::switch_current(&config.rules.rules_dir, &previous)
        .map_err(|err| anyhow!("cannot switch current to {previous}: {err}"))?;

    let mut reloaded = false;
    let available = match sender.available() {
        Ok(available) => available,
        Err(err) => {
            let message = format!("rolled back to {previous} but command socket failed: {err}");
            error!(target: "sentinel::rules", "{message}");
            if let Some(current) = &current {
                let _ = versions::switch_current(&config.rules.rules_dir, current);
            }
            return Err(record_rollback_failure(config, &mut status, clickhouse, &message).await);
        }
    };
    if available {
        match reload::reload_and_inspect(
            sender,
            StdDuration::from_millis(config.rules.reload_timeout_ms),
            StdDuration::from_millis(config.rules.reload_settle_ms),
            stored.len() as u64,
        )
        .await
        {
            Ok(outcome) => {
                reloaded = true;
                if outcome.failed_count() > u64::from(config.rules.max_failed_rules) {
                    let message = format!(
                        "rolled back to {previous} but {} rules failed; restoring {current:?}",
                        outcome.failed_count()
                    );
                    error!(target: "sentinel::rules", "{message}");
                    if let Some(current) = &current {
                        let _ = versions::switch_current(&config.rules.rules_dir, current);
                        let _ = reload::reload_and_inspect(
                            sender,
                            StdDuration::from_millis(config.rules.reload_timeout_ms),
                            StdDuration::from_millis(config.rules.reload_settle_ms),
                            restore_rules_total.unwrap_or(stored.len() as u64),
                        )
                        .await;
                    }
                    return Err(
                        record_rollback_failure(config, &mut status, clickhouse, &message).await,
                    );
                }
            }
            Err(err) => {
                let message = format!("rolled back to {previous} but reload failed: {err}");
                error!(target: "sentinel::rules", "{message}");
                if let Some(current) = &current {
                    let _ = versions::switch_current(&config.rules.rules_dir, current);
                    let _ = reload::reload_and_inspect(
                        sender,
                        StdDuration::from_millis(config.rules.reload_timeout_ms),
                        StdDuration::from_millis(config.rules.reload_settle_ms),
                        restore_rules_total.unwrap_or(stored.len() as u64),
                    )
                    .await;
                }
                return Err(
                    record_rollback_failure(config, &mut status, clickhouse, &message).await,
                );
            }
        }
    } else {
        warn!(
            target: "sentinel::rules",
            "Suricata is not running; {previous} takes effect on the next start"
        );
    }

    if let Err(err) = replace_rule_sids(sqlite, &stored).await {
        error!(target: "sentinel::rules", "cannot update rule_sids after rollback: {err}");
    }

    status.current_version = Some(previous.clone());
    status.consecutive_failures = 0;
    status.next_retry = None;
    status.last_error = None;
    status.last_update = Some(LastUpdate {
        at: Utc::now(),
        status: "rolled-back".to_owned(),
        version: Some(previous.clone()),
        message: format!("rolled back to {previous}"),
        rules: stored.len() as u64,
        added: 0,
        removed: 0,
        changed: 0,
    });
    let _ = write_status(&config.rules, &status);
    record_updates(
        config,
        clickhouse,
        "rollback",
        "success",
        &previous,
        stored.len() as u64,
        &format!("rolled back to {previous}"),
        &[],
    )
    .await;
    record_rule_sources(config, clickhouse, &status, &previous).await;

    Ok(UpdateOutcome {
        check_only: false,
        version: Some(previous),
        rules: stored.len() as u64,
        added: 0,
        removed: 0,
        changed: 0,
        reloaded,
        reload_stats: None,
        rolled_back: true,
        sources: Vec::new(),
        message: status
            .last_update
            .as_ref()
            .map(|update| update.message.clone())
            .unwrap_or_default(),
    })
}

async fn record_rollback_failure(
    config: &Config,
    status: &mut RuleStatus,
    clickhouse: Option<&ClickHouseStore>,
    message: &str,
) -> anyhow::Error {
    status.consecutive_failures = status.consecutive_failures.saturating_add(1);
    status.last_error = Some(message.to_owned());
    status.last_update = Some(LastUpdate {
        at: Utc::now(),
        status: "error".to_owned(),
        version: None,
        message: message.to_owned(),
        rules: 0,
        added: 0,
        removed: 0,
        changed: 0,
    });
    let _ = write_status(&config.rules, status);
    record_updates(
        config,
        clickhouse,
        "rollback",
        "failed",
        "-",
        0,
        message,
        &[],
    )
    .await;
    anyhow!("{message}")
}

async fn rollback_to(
    config: &Config,
    sender: &dyn CommandSender,
    previous: Option<&str>,
    failed_version: Option<&str>,
) -> String {
    let mut notes = Vec::new();
    let mut switched_ok = false;
    match previous {
        Some(previous) => {
            if let Err(err) = versions::switch_current(&config.rules.rules_dir, previous) {
                notes.push(format!("cannot switch back to {previous}: {err}"));
            } else {
                switched_ok = true;
            }
            match sender.available() {
                Ok(true) => match reload::reload_and_inspect(
                    sender,
                    StdDuration::from_millis(config.rules.reload_timeout_ms),
                    StdDuration::from_millis(config.rules.reload_settle_ms),
                    versions::read_manifest(&config.rules.rules_dir, previous)
                        .map(|manifest| manifest.rules_total)
                        .unwrap_or_default(),
                )
                .await
                {
                    Ok(outcome) => notes.push(format!(
                        "rolled back to {previous}, {} rules loaded, {} failed",
                        outcome
                            .stats
                            .rules_loaded
                            .map_or_else(|| "?".to_owned(), |count| count.to_string()),
                        outcome.failed_count()
                    )),
                    Err(err) => notes.push(format!(
                        "rolled back to {previous} but reload failed: {err}"
                    )),
                },
                Ok(false) => notes.push(format!(
                    "rolled back to {previous}; Suricata is not running"
                )),
                Err(err) => notes.push(format!(
                    "rolled back to {previous} but command socket failed: {err}"
                )),
            }
        }
        None => match versions::clear_current(&config.rules.rules_dir) {
            Ok(()) => {
                switched_ok = true;
                notes.push("no previous version; removed current".to_owned());
            }
            Err(err) => notes.push(format!(
                "no previous version and cannot remove current: {err}"
            )),
        },
    }
    if let Some(failed) = failed_version.filter(|_| switched_ok) {
        let path = versions::version_dir(&config.rules.rules_dir, failed);
        match fs::remove_dir_all(&path) {
            Ok(()) => notes.push(format!("removed rejected version {failed}")),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => notes.push(format!("cannot remove rejected version {failed}: {err}")),
        }
    }
    if let Err(err) = versions::prune(&config.rules.rules_dir, config.rules.max_versions) {
        notes.push(format!("cannot prune versions: {err}"));
    }
    notes.join("; ")
}

/// Process-local generation of successful `rule_sids` replacements.
///
/// The rules API uses this together with SQLite file metadata (and a heavy
/// fallback snapshot for in-memory test databases) to invalidate its parsed
/// catalog cache without scanning `rule_sids` on every request.
static RULE_SIDS_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Current `rule_sids` generation; increments after each committed
/// [`replace_rule_sids`].
#[must_use]
pub(crate) fn rule_sids_generation() -> u64 {
    RULE_SIDS_GENERATION.load(std::sync::atomic::Ordering::Relaxed)
}

/// Replace the contents of `rule_sids` with `rules`.
///
/// The upserts and the stale-SID deletes run inside one SQLite transaction,
/// so a failure leaves the previous enrichment table intact and an enriched
/// alert can never point at a SID that was removed from the ruleset. Without
/// the delete a rollback (or a feed that dropped a rule) would leave stale
/// rows behind.
async fn replace_rule_sids(pool: &SqlitePool, rules: &[StoredRule]) -> Result<()> {
    let started = std::time::Instant::now();
    let mut tx = pool
        .begin()
        .await
        .context("cannot begin rule_sids transaction")?;
    let existing: Vec<i64> = sqlx::query_scalar("SELECT signature_id FROM rule_sids")
        .fetch_all(&mut *tx)
        .await
        .context("cannot read rule_sids")?;
    let keep: std::collections::HashSet<u32> = rules.iter().map(|rule| rule.signature_id).collect();
    let stale: Vec<i64> = existing
        .into_iter()
        .filter(|sid| u32::try_from(*sid).is_ok_and(|sid| !keep.contains(&sid)))
        .collect();

    let rows: Vec<crate::enrich::RuleSid> = rules.iter().map(StoredRule::to_rule_sid).collect();
    let mut written = 0usize;
    for rule in &rows {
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
        .await
        .context("cannot upsert rule_sids")?;
        written += usize::try_from(result.rows_affected()).unwrap_or(0);
    }
    for sid in &stale {
        sqlx::query("DELETE FROM rule_sids WHERE signature_id = ?")
            .bind(sid)
            .execute(&mut *tx)
            .await
            .context("cannot delete stale rule_sids rows")?;
    }
    tx.commit()
        .await
        .context("cannot commit rule_sids transaction")?;
    RULE_SIDS_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    info!(
        target: "sentinel::rules",
        "rule_sids: {written} rows upserted, {} stale removed in {} ms",
        stale.len(),
        started.elapsed().as_millis()
    );
    Ok(())
}

fn cached_fetch(
    source: &RuleSourceConfig,
    sources_dir: &Path,
    read_only: bool,
) -> Option<(source::ParsedPayload, source::SourceFetch)> {
    let state = source::load_state(sources_dir, &source.name, read_only)
        .ok()
        .flatten()?;
    let expected = source::source_public_url(source);
    if state.url != expected {
        let cached_url =
            crate::config::redact_secret_from_url(&state.url, source.auth_key.as_deref());
        warn!(
            target: "sentinel::rules",
            "{}: cached last_good belongs to {}, not {}; ignoring it",
            source.name,
            cached_url,
            expected
        );
        return None;
    }
    if !state.matches_format(source.format) {
        warn!(
            target: "sentinel::rules",
            "{}: cached last_good was parsed as format {}, not {}; ignoring it",
            source.name,
            state.format.as_deref().unwrap_or("unknown"),
            source.format.as_str()
        );
        return None;
    }
    let mut state = state;
    state.format = Some(source.format.as_str().to_owned());
    let good = state.last_good.clone()?;
    let path = sources_dir.join(&good.raw_file);
    let body = fs::read(path).ok()?;
    match source::parse_payload_with_aux(source, &body) {
        Ok(parsed) if !parsed.rules.is_empty() => Some((
            parsed,
            source::SourceFetch {
                state,
                payload: good,
                body,
                not_modified: false,
            },
        )),
        Ok(_) => {
            warn!(
                target: "sentinel::rules",
                "{}: the cached last_good payload contains no rules",
                source.name
            );
            None
        }
        Err(err) => {
            let reason = source::redact_error_text(source, &err.to_string());
            warn!(
                target: "sentinel::rules",
                "{}: the cached last_good payload is unusable: {reason}",
                source.name
            );
            None
        }
    }
}

fn failed_source(source: &RuleSourceConfig, message: String) -> SourceOutcome {
    SourceOutcome {
        name: source.name.clone(),
        status: "failed".to_owned(),
        rules: 0,
        sha256: String::new(),
        not_modified: false,
        message: Some(message),
    }
}

fn failed_entry(source: &RuleSourceConfig, message: String) -> SourceManifestEntry {
    SourceManifestEntry {
        name: source.name.clone(),
        url: source::source_public_url(source),
        sha256: String::new(),
        rules: 0,
        status: "failed".to_owned(),
        message: Some(source::redact_error_text(source, &message)),
    }
}

fn extend_dedupe_report(total: &mut parse::DedupeReport, report: parse::DedupeReport) {
    total.removed_same_sid += report.removed_same_sid;
    total.removed_same_content += report.removed_same_content;
    total.warnings.extend(report.warnings);
}

/// Maximum per-duplicate detail warnings logged in one update run.
const MAX_DEDUPE_WARNINGS_LOGGED: usize = 20;

fn log_aux_report(report: &source::AuxReport) {
    for warning in report.warnings.iter().take(MAX_DEDUPE_WARNINGS_LOGGED) {
        warn!(target: "sentinel::rules", "{warning}");
    }
    if report.warnings.len() > MAX_DEDUPE_WARNINGS_LOGGED {
        warn!(
            target: "sentinel::rules",
            "{} more auxiliary data file conflict warnings omitted",
            report.warnings.len() - MAX_DEDUPE_WARNINGS_LOGGED
        );
    }
    if report.kept > 0 || report.duplicates > 0 || report.conflicts > 0 {
        info!(
            target: "sentinel::rules",
            "rule auxiliary data files: {} kept ({} bytes total), {} duplicate, {} conflicting path(s)",
            report.kept,
            report.total_bytes,
            report.duplicates,
            report.conflicts
        );
    }
}

fn write_aux_files(directory: &Path, aux_files: &[AuxFile]) -> Result<()> {
    let mut validated: Vec<PathBuf> = Vec::with_capacity(aux_files.len());
    for file in aux_files {
        let relative = source::validate_aux_file_path(Path::new(&file.path))
            .map_err(|message| anyhow!("invalid auxiliary data file {}: {message}", file.path))?;
        if validated.iter().any(|existing| {
            existing == &relative || {
                source::aux_paths_parent_child_conflict(existing, &relative)
            }
        }) {
            return Err(anyhow!(
                "conflicting auxiliary data file path {}",
                file.path
            ));
        }
        validated.push(relative);
    }
    for (file, relative) in aux_files.iter().zip(validated) {
        let target = directory.join(&relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
        fs::write(&target, &file.bytes)
            .with_context(|| format!("cannot write {}", target.display()))?;
    }
    Ok(())
}

fn collect_aux_files(
    root: &Path,
    directory: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            collect_aux_files(root, &path, out)?;
        } else if file_type.is_file() && source::is_aux_extension(&path) {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let bytes = fs::read(&path)?;
            out.push((relative, bytes));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AuxDiff {
    added: u64,
    removed: u64,
    changed: u64,
    unreadable: bool,
}

impl AuxDiff {
    fn total(&self) -> u64 {
        self.added + self.removed + self.changed + u64::from(self.unreadable)
    }

    fn unreadable_suffix(&self) -> &'static str {
        if self.unreadable {
            " (current version data files unreadable)"
        } else {
            ""
        }
    }
}

fn diff_aux_files(aux_files: &[AuxFile], existing: Result<Vec<(String, Vec<u8>)>>) -> AuxDiff {
    let existing = match existing {
        Ok(existing) => existing,
        Err(_) => {
            // A collection failure means we cannot prove the old version
            // already matches; conservatively rebuild/change the version.
            return AuxDiff {
                added: 0,
                removed: 0,
                changed: aux_files.len() as u64,
                unreadable: true,
            };
        }
    };
    let added = aux_files
        .iter()
        .filter(|file| !existing.iter().any(|(path, _)| path == &file.path))
        .count() as u64;
    let removed = existing
        .iter()
        .filter(|(path, _)| !aux_files.iter().any(|file| &file.path == path))
        .count() as u64;
    let changed = aux_files
        .iter()
        .filter(|file| {
            existing
                .iter()
                .find(|(path, _)| path == &file.path)
                .is_some_and(|(_, bytes)| bytes != &file.bytes)
        })
        .count() as u64;
    AuxDiff {
        added,
        removed,
        changed,
        unreadable: false,
    }
}

fn aux_diff_against_current(
    rules_dir: &Path,
    current: Option<&str>,
    aux_files: &[AuxFile],
) -> AuxDiff {
    let existing = match current {
        Some(current) => {
            let directory = versions::version_dir(rules_dir, current);
            let mut existing = Vec::new();
            collect_aux_files(&directory, &directory, &mut existing).map(|()| existing)
        }
        None => Ok(Vec::new()),
    };
    diff_aux_files(aux_files, existing)
}

fn log_dedupe_report(report: &parse::DedupeReport) {
    for warning in report.warnings.iter().take(MAX_DEDUPE_WARNINGS_LOGGED) {
        warn!(target: "sentinel::rules", "{warning}");
    }
    if report.warnings.len() > MAX_DEDUPE_WARNINGS_LOGGED {
        warn!(
            target: "sentinel::rules",
            "{} more duplicate-SID warnings omitted",
            report.warnings.len() - MAX_DEDUPE_WARNINGS_LOGGED
        );
    }
    info!(
        target: "sentinel::rules",
        "rule dedupe removed {} duplicate-SID rules and {} identical-content rules",
        report.removed_same_sid,
        report.removed_same_content
    );
}

fn stored_rule(rule: &Rule) -> StoredRule {
    StoredRule {
        signature_id: rule.sid,
        rev: rule.rev,
        source: rule.source.clone(),
        direction: rule.direction.clone(),
        signature: Some(rule.raw.clone()),
    }
}

fn merged_text(rules: &[Rule], entries: &[SourceManifestEntry]) -> String {
    let mut text = String::new();
    text.push_str("# Sentinel merged ruleset; generated by `sentinel rules update`.\n");
    text.push_str(&format!("# generated at {}\n", Utc::now().to_rfc3339()));
    for entry in entries {
        text.push_str(&format!(
            "# source {} ({}, {} rules, {})\n",
            entry.name, entry.sha256, entry.rules, entry.status
        ));
    }
    for rule in rules {
        text.push_str(&rule.raw);
        text.push('\n');
    }
    text
}

struct Diff {
    added: u64,
    removed: u64,
    changed: u64,
}

impl Diff {
    fn total(&self) -> u64 {
        self.added + self.removed + self.changed
    }
}

fn diff_against_current(rules_dir: &Path, candidate: &[Rule]) -> Diff {
    let Ok(Some(current)) = versions::current_version(rules_dir) else {
        return Diff {
            added: candidate.len() as u64,
            removed: 0,
            changed: 0,
        };
    };
    let Ok(previous) = versions::read_rules(rules_dir, &current) else {
        return Diff {
            added: candidate.len() as u64,
            removed: 0,
            changed: 0,
        };
    };
    let previous_by_sid: HashMap<u32, &StoredRule> = previous
        .iter()
        .map(|rule| (rule.signature_id, rule))
        .collect();
    let candidate_by_sid: HashMap<u32, &Rule> =
        candidate.iter().map(|rule| (rule.sid, rule)).collect();

    let added = candidate
        .iter()
        .filter(|rule| !previous_by_sid.contains_key(&rule.sid))
        .count() as u64;
    let removed = previous
        .iter()
        .filter(|rule| !candidate_by_sid.contains_key(&rule.signature_id))
        .count() as u64;
    let changed = candidate
        .iter()
        .filter(|rule| {
            previous_by_sid.get(&rule.sid).is_some_and(|before| {
                before.rev != rule.rev
                    || before.source != rule.source
                    || before.signature.as_deref() != Some(rule.raw.as_str())
            })
        })
        .count() as u64;
    Diff {
        added,
        removed,
        changed,
    }
}

fn merge_source_status(
    config: &Config,
    previous: &RuleStatus,
    outcomes: &[SourceOutcome],
    entries: &[SourceManifestEntry],
    accepted_version: Option<&str>,
) -> Vec<SourceStatus> {
    config
        .rules
        .sources
        .iter()
        .map(|source| {
            let mut status = previous
                .sources
                .iter()
                .find(|status| status.name == source.name)
                .cloned()
                .unwrap_or_else(|| SourceStatus::from_config(source));
            status.url = source::source_public_url(source);
            status.enabled = source.enabled;
            if !source.enabled {
                status.status = "disabled".to_owned();
                status.message = None;
                status.not_modified = false;
                status.consecutive_failures = 0;
                status.next_retry = None;
                return status;
            }
            if source::source_needs_auth_key(source) {
                status.status = source::NEEDS_AUTH_KEY_STATUS.to_owned();
                status.message = Some(source::NEEDS_AUTH_KEY_MESSAGE.to_owned());
                status.not_modified = false;
                status.consecutive_failures = 0;
                status.next_retry = None;
                return status;
            }
            let Some(outcome) = outcomes.iter().find(|outcome| outcome.name == source.name) else {
                return status;
            };
            let now = Utc::now();
            status.status = outcome.status.clone();
            status.message = outcome.message.clone();
            status.not_modified = outcome.not_modified;
            if outcome.status == source::NEEDS_AUTH_KEY_STATUS {
                status.consecutive_failures = 0;
                status.next_retry = None;
            } else if matches!(outcome.status.as_str(), "success" | "not-modified") {
                status.consecutive_failures = 0;
                status.next_retry = None;
                status.last_success = Some(now);
            } else {
                // `cached` means the upstream fetch failed and the last good
                // payload was used. It is not a healthy source sample, so it
                // feeds the per-source failure streak and alerting.
                status.consecutive_failures = status.consecutive_failures.saturating_add(1);
                status.next_retry = schedule::retry_delay(status.consecutive_failures)
                    .and_then(|delay| chrono::Duration::from_std(delay).ok())
                    .map(|delay| now + delay);
            }
            if outcome.rules > 0 {
                status.rules = outcome.rules;
                status.sha256 = outcome.sha256.clone();
            } else if let Some(entry) = entries.iter().find(|entry| entry.name == source.name) {
                status.message = entry.message.clone();
            }
            if let Some(version) = accepted_version
                && !matches!(outcome.status.as_str(), "failed" | "needs_auth_key")
            {
                status.last_good_version = Some(version.to_owned());
            }
            status
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn fail(
    config: &Config,
    status: &mut RuleStatus,
    clickhouse: Option<&ClickHouseStore>,
    action: &str,
    message: String,
    outcomes: &[SourceOutcome],
    check_only: bool,
) -> anyhow::Error {
    if check_only {
        // `--check` is read-only: no status file, no ClickHouse row, no
        // scheduler backoff change. The message is returned to the caller.
        error!(target: "sentinel::rules", "{message}");
        return anyhow!("{message}");
    }
    let now = Utc::now();
    status.consecutive_failures = status.consecutive_failures.saturating_add(1);
    status.last_error = Some(message.clone());
    status.next_retry = schedule::retry_delay(status.consecutive_failures)
        .and_then(|delay| chrono::Duration::from_std(delay).ok())
        .map(|delay| now + delay);
    status.last_update = Some(LastUpdate {
        at: now,
        status: if status.consecutive_failures >= schedule::ERROR_AFTER_FAILURES {
            "error".to_owned()
        } else {
            "failed".to_owned()
        },
        version: status.current_version.clone(),
        message: message.clone(),
        rules: 0,
        added: 0,
        removed: 0,
        changed: 0,
    });
    if !outcomes.is_empty() {
        let sources = merge_source_status(config, status, outcomes, &[], None);
        status.sources = sources;
    }
    let _ = write_status(&config.rules, status);
    record_updates(
        config,
        clickhouse,
        action,
        "failed",
        status.current_version.as_deref().unwrap_or("-"),
        0,
        &message,
        outcomes,
    )
    .await;
    error!(target: "sentinel::rules", "{message}");
    anyhow!("{message}")
}

fn staging_run_dir(staging_dir: &Path) -> PathBuf {
    staging_dir.join(format!(
        "run-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ))
}

struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The ClickHouse `rule_updates` row.
#[derive(Debug, Clone, clickhouse::Row, Serialize)]
struct RuleUpdateRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    source: String,
    version: String,
    action: String,
    status: String,
    rules_loaded: u32,
    message: String,
    raw: String,
}

/// The ClickHouse `rule_sources` snapshot row. The table is a
/// `ReplacingMergeTree(ts)` ordered by `(sensor_id, source)`, so a query that
/// wants the current snapshot uses `FINAL` (or `argMax(..., ts)`).
#[derive(Debug, Clone, clickhouse::Row, Serialize)]
struct RuleSourceRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    sensor_id: String,
    source: String,
    url: String,
    license: String,
    enabled: u8,
    update_interval_hours: u16,
    last_good_version: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_good_at: DateTime<Utc>,
    raw: String,
}

#[allow(clippy::too_many_arguments)]
async fn record_updates(
    config: &Config,
    clickhouse: Option<&ClickHouseStore>,
    action: &str,
    status: &str,
    version: &str,
    rules: u64,
    message: &str,
    outcomes: &[SourceOutcome],
) {
    let Some(clickhouse) = clickhouse else {
        return;
    };
    let mut rows: Vec<(String, String, u64)> = outcomes
        .iter()
        .map(|outcome| {
            let mapped = match outcome.status.as_str() {
                "success" | "not-modified" | "cached" => "success",
                source::NEEDS_AUTH_KEY_STATUS => source::NEEDS_AUTH_KEY_STATUS,
                _ => "failed",
            };
            (outcome.name.clone(), mapped.to_owned(), outcome.rules)
        })
        .collect();
    // A pipeline-level row records failures (and rollbacks) even when the
    // per-source rows all look fine; it is also the only row for a rollback,
    // which has no source work of its own.
    if status != "success" || rows.is_empty() {
        rows.push(("pipeline".to_owned(), status.to_owned(), rules));
    }
    for (source, source_status, source_rules) in rows {
        let row = RuleUpdateRow {
            ts: Utc::now(),
            sensor_id: config.sensor.id.clone(),
            source,
            version: version.to_owned(),
            action: action.to_owned(),
            status: if status == "success" {
                source_status
            } else {
                status.to_owned()
            },
            rules_loaded: u32::try_from(source_rules).unwrap_or(u32::MAX),
            message: message.to_owned(),
            raw: String::new(),
        };
        insert_row(clickhouse, RULE_UPDATES_TABLE, &row).await;
    }
}

/// Last good version written to `rule_sources` for one source row.
///
/// Failed, skipped (`needs_auth_key`) and disabled sources keep their own
/// recorded last good version and are never attributed to the current
/// candidate.
fn rule_source_last_good_version(state: Option<&SourceStatus>, version: &str) -> String {
    state
        .and_then(|state| state.last_good_version.clone())
        .or_else(|| {
            state
                .is_some_and(|state| {
                    !matches!(
                        state.status.as_str(),
                        "failed" | "needs_auth_key" | "disabled"
                    )
                })
                .then(|| version.to_owned())
        })
        .unwrap_or_default()
}

async fn record_rule_sources(
    config: &Config,
    clickhouse: Option<&ClickHouseStore>,
    status: &RuleStatus,
    version: &str,
) {
    let Some(clickhouse) = clickhouse else {
        return;
    };
    for source in config.rules.sources.iter() {
        let state = status
            .sources
            .iter()
            .find(|state| state.name == source.name);
        let row = RuleSourceRow {
            ts: Utc::now(),
            sensor_id: config.sensor.id.clone(),
            source: source.name.clone(),
            url: source::source_public_url(source),
            license: source::license_for(&source.name).to_owned(),
            enabled: u8::from(source.enabled),
            update_interval_hours: 24,
            last_good_version: rule_source_last_good_version(state, version),
            last_good_at: state
                .and_then(|state| state.last_success)
                .unwrap_or(DateTime::<Utc>::UNIX_EPOCH),
            raw: state
                .and_then(|state| state.message.clone())
                .unwrap_or_default(),
        };
        insert_row(clickhouse, RULE_SOURCES_TABLE, &row).await;
    }
}

async fn insert_row<T>(store: &ClickHouseStore, table: &str, row: &T)
where
    T: clickhouse::RowOwned + clickhouse::RowWrite + Sync,
{
    let write = async {
        let mut insert = store.client().insert::<T>(table).await?;
        insert.write(row).await?;
        insert.end().await
    };
    let result = match tokio::time::timeout(store.operation_timeout(), write).await {
        Ok(result) => result,
        Err(_) => {
            warn!(
                target: "sentinel::rules",
                "cannot write {table}: timed out after {} ms",
                store.operation_timeout().as_millis()
            );
            return;
        }
    };
    if let Err(err) = result {
        warn!(target: "sentinel::rules", "cannot write {table}: {err:#}");
    }
}

/// Open the HTTP fetcher and command client used by the CLI.
///
/// # Errors
///
/// [`source::SourceError`] when the reqwest client cannot be built.
pub fn default_clients(
    config: &Config,
) -> Result<(HttpFetcher, CommandSocket), source::SourceError> {
    Ok((
        HttpFetcher::new(config.rules.allow_insecure_http)?,
        CommandSocket::new(&config.suricata.command_socket),
    ))
}

/// Convenience wrapper used by the CLI.
pub async fn update_with_config(
    config: &Config,
    sqlite: &SqlitePool,
    clickhouse: Option<&ClickHouseStore>,
    options: UpdateOptions,
) -> Result<UpdateOutcome> {
    let (fetcher, sender) = default_clients(config).map_err(|err| anyhow!("{err}"))?;
    run_update(config, Some(sqlite), clickhouse, &fetcher, &sender, options).await
}

/// `--check`: no SQLite, no ClickHouse, no writes.
///
/// # Errors
///
/// [`source::SourceError`] when the HTTP client cannot be built, or any
/// pipeline error (returned with the reason and without recording it).
pub async fn check_with_config(config: &Config) -> Result<UpdateOutcome> {
    check_with_options(config, false).await
}

/// `--check --force`: same as [`check_with_config`], but ignores
/// `rules.min_rules_ratio`.
///
/// # Errors
///
/// Same as [`check_with_config`].
pub async fn check_with_options(config: &Config, force: bool) -> Result<UpdateOutcome> {
    let (fetcher, sender) = default_clients(config).map_err(|err| anyhow!("{err}"))?;
    run_update(
        config,
        None,
        None,
        &fetcher,
        &sender,
        UpdateOptions {
            check_only: true,
            force,
        },
    )
    .await
}

/// Convenience wrapper used by the CLI.
pub async fn rollback_with_config(
    config: &Config,
    sqlite: &SqlitePool,
    clickhouse: Option<&ClickHouseStore>,
) -> Result<UpdateOutcome> {
    let (_, sender) = default_clients(config).map_err(|err| anyhow!("{err}"))?;
    run_rollback(config, sqlite, clickhouse, &sender).await
}

/// Boxed delivery future, so the sink trait is object-safe.
pub type AlertFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Destination for a [`RuleAlert`]. The P2 pipeline logs and records it in
/// telemetry; this trait lets `serve` also write ClickHouse, and lets the
/// syslog slice add another implementation without touching the scheduler.
pub trait RuleAlertSink: Send + Sync {
    /// Deliver one alert. Implementations should log their own failures.
    fn deliver<'a>(&'a self, alert: &'a RuleAlert) -> AlertFuture<'a>;
}

/// ClickHouse `rule_updates` sink for third-failure alerts.
pub struct ClickHouseAlertSink {
    store: Arc<ClickHouseStore>,
    sensor_id: String,
}

impl ClickHouseAlertSink {
    /// Build a sink for `store` and the configured sensor id.
    #[must_use]
    pub fn new(store: Arc<ClickHouseStore>, sensor_id: String) -> Self {
        Self { store, sensor_id }
    }
}

impl RuleAlertSink for ClickHouseAlertSink {
    fn deliver<'a>(&'a self, alert: &'a RuleAlert) -> AlertFuture<'a> {
        Box::pin(async move {
            let row = RuleUpdateRow {
                ts: Utc::now(),
                sensor_id: self.sensor_id.clone(),
                source: alert.source.clone(),
                version: "-".to_owned(),
                action: "alert".to_owned(),
                // `rule_updates` has no severity column; `status=error` is
                // the severity marker for this table.
                status: "error".to_owned(),
                rules_loaded: 0,
                message: format!(
                    "{} consecutive failures: {} (next retry {})",
                    alert.consecutive_failures,
                    alert.last_error,
                    alert
                        .next_retry
                        .map(|retry| retry.to_rfc3339())
                        .unwrap_or_else(|| "none".to_owned())
                ),
                raw: String::new(),
            };
            insert_row(&self.store, RULE_UPDATES_TABLE, &row).await;
        })
    }
}

/// No-op sink used by tests and by callers that only want tracing.
#[derive(Debug, Default)]
pub struct NoopAlertSink;

impl RuleAlertSink for NoopAlertSink {
    fn deliver<'a>(&'a self, _alert: &'a RuleAlert) -> AlertFuture<'a> {
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClickHouseConfig;

    #[test]
    fn the_update_lock_is_exclusive() {
        let dir = std::env::temp_dir().join(format!("sentinel-rules-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = RulesLock::acquire(&dir).unwrap();
        let error = RulesLock::acquire(&dir).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("another rule update is in progress"),
            "{error}"
        );
        drop(first);
        RulesLock::acquire(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rollback_budget_covers_two_reload_cycles_when_longer() {
        // Default 180 s reload: 2*180+120 = 480 s, still below the 15 min floor.
        assert_eq!(
            rollback_budget(crate::config::DEFAULT_RULES_RELOAD_TIMEOUT_MS),
            ROLLBACK_BUDGET
        );
        assert_eq!(rollback_budget(0), ROLLBACK_BUDGET);
        assert_eq!(
            rollback_budget(600_000),
            StdDuration::from_secs(2 * 600 + 120)
        );
        assert_eq!(
            rollback_budget(crate::config::MAX_RULES_RELOAD_TIMEOUT_MS),
            StdDuration::from_secs(2 * 3_600 + 120)
        );
    }

    #[test]
    fn update_budget_keeps_its_eight_hour_floor() {
        let mut config = Config::default();
        // Defaults: 15m check + 2*3m reload + 2m overhead = 23m < 8h floor.
        assert_eq!(UPDATE_BUDGET, StdDuration::from_secs(8 * 60 * 60));
        assert_eq!(update_budget(&config), UPDATE_BUDGET);

        // check 15m + reload 1h: 15 + 120 + 2 = 137m, still below 8h.
        config.rules.check_timeout_ms = 900_000;
        config.rules.reload_timeout_ms = crate::config::MAX_RULES_RELOAD_TIMEOUT_MS;
        assert_eq!(update_budget(&config), UPDATE_BUDGET);

        // check 30m + reload 30m: 30 + 60 + 2 = 92m, still below 8h.
        config.rules.check_timeout_ms = 1_800_000;
        config.rules.reload_timeout_ms = 1_800_000;
        assert_eq!(update_budget(&config), UPDATE_BUDGET);
    }

    #[test]
    fn missing_status_is_default_and_a_corrupt_file_is_an_error() {
        let dir = std::env::temp_dir().join(format!("sentinel-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = crate::config::RulesConfig {
            rules_dir: dir.clone(),
            ..crate::config::RulesConfig::default()
        };
        assert_eq!(read_status(&config).unwrap(), RuleStatus::default());
        std::fs::write(dir.join("status.json"), b"{not json").unwrap();
        let error = read_status(&config).unwrap_err();
        assert!(matches!(error, RuleStatusError::Parse(_)), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cached_last_good_from_another_format_is_not_used() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-cached-format-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = RuleSourceConfig {
            name: "s".to_owned(),
            url: "https://example.test/feed".to_owned(),
            auth_key: None,
            enabled: true,
            format: crate::config::RuleSourceFormat::IpList,
        };
        let payload = source::PayloadState {
            sha256: "x".to_owned(),
            etag: None,
            last_modified: None,
            fetched_at: Utc::now(),
            rules: 1,
            raw_file: "s.good.rules".to_owned(),
        };
        std::fs::write(
            dir.join("s.good.rules"),
            "alert ip any any -> any any (sid:1;)\n",
        )
        .unwrap();
        source::save_state(
            &dir,
            &source::SourceState {
                name: "s".to_owned(),
                url: "https://example.test/feed".to_owned(),
                format: Some("rules".to_owned()),
                last_good: Some(payload.clone()),
                last_download: Some(payload),
            },
        )
        .unwrap();
        assert!(cached_fetch(&source, &dir, false).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cached_last_good_from_another_url_is_not_used() {
        let dir = std::env::temp_dir().join(format!("sentinel-cached-url-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = RuleSourceConfig {
            name: "s".to_owned(),
            url: "https://example.test/new.rules".to_owned(),
            auth_key: None,
            enabled: true,
            format: crate::config::RuleSourceFormat::Rules,
        };
        let payload = source::PayloadState {
            sha256: "x".to_owned(),
            etag: None,
            last_modified: None,
            fetched_at: Utc::now(),
            rules: 1,
            raw_file: "s.good.rules".to_owned(),
        };
        std::fs::write(
            dir.join("s.good.rules"),
            "alert ip any any -> any any (sid:1;)\n",
        )
        .unwrap();
        source::save_state(
            &dir,
            &source::SourceState {
                name: "s".to_owned(),
                url: "https://example.test/old.rules".to_owned(),
                format: None,
                last_good: Some(payload.clone()),
                last_download: Some(payload),
            },
        )
        .unwrap();
        assert!(cached_fetch(&source, &dir, false).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn source_failure_streaks_and_retries_are_tracked() {
        let config = Config {
            rules: crate::config::RulesConfig {
                sources: vec![RuleSourceConfig {
                    name: "s".to_owned(),
                    url: "https://example.test/s.rules".to_owned(),
                    auth_key: None,
                    enabled: true,
                    format: crate::config::RuleSourceFormat::Rules,
                }],
                ..crate::config::RulesConfig::default()
            },
            ..Config::default()
        };
        let mut status = RuleStatus::default();
        for expected in 1..=3 {
            let outcomes = [SourceOutcome {
                name: "s".to_owned(),
                status: "cached".to_owned(),
                rules: 10,
                sha256: "x".to_owned(),
                not_modified: false,
                message: Some("HTTP 410".to_owned()),
            }];
            let sources = merge_source_status(&config, &status, &outcomes, &[], None);
            status.sources = sources;
            assert_eq!(status.sources[0].consecutive_failures, expected);
            assert!(status.sources[0].next_retry.is_some());
        }
        let outcomes = [SourceOutcome {
            name: "s".to_owned(),
            status: "success".to_owned(),
            rules: 10,
            sha256: "x".to_owned(),
            not_modified: false,
            message: None,
        }];
        let sources = merge_source_status(&config, &status, &outcomes, &[], None);
        assert_eq!(sources[0].consecutive_failures, 0);
        assert!(sources[0].next_retry.is_none());
    }

    #[test]
    fn needs_auth_key_status_is_stable_before_and_after_merge() {
        let template = "https://example.test/v2/exports/{auth_key}/feed.rules";
        let mut config = Config {
            rules: crate::config::RulesConfig {
                sources: vec![RuleSourceConfig {
                    name: "s".to_owned(),
                    url: template.to_owned(),
                    auth_key: None,
                    enabled: true,
                    format: crate::config::RuleSourceFormat::Rules,
                }],
                ..crate::config::RulesConfig::default()
            },
            ..Config::default()
        };
        let initial = SourceStatus::from_config(&config.rules.sources[0]);
        assert_eq!(initial.status, "needs_auth_key");
        assert_eq!(initial.url, template);
        assert!(initial.message.is_some());
        let merged = merge_source_status(&config, &RuleStatus::default(), &[], &[], None);
        assert_eq!(merged[0].status, "needs_auth_key");
        assert_eq!(merged[0].message, initial.message);
        assert_eq!(merged[0].consecutive_failures, 0);
        assert!(merged[0].next_retry.is_none());

        let mut previous = RuleStatus::default();
        let mut stuck = initial.clone();
        stuck.status = "failed".to_owned();
        stuck.consecutive_failures = 3;
        stuck.next_retry = Some(Utc::now());
        previous.sources = vec![stuck];
        let merged = merge_source_status(&config, &previous, &[], &[], None);
        assert_eq!(merged[0].status, "needs_auth_key");
        assert_eq!(merged[0].consecutive_failures, 0);
        assert!(merged[0].next_retry.is_none());

        config.rules.sources[0].enabled = false;
        let disabled = SourceStatus::from_config(&config.rules.sources[0]);
        assert_eq!(disabled.status, "disabled");
        assert!(disabled.message.is_none());
        let merged = merge_source_status(&config, &previous, &[], &[], None);
        assert_eq!(merged[0].status, "disabled");
        // Disabled rows reset stale failures/messages instead of carrying a
        // previous needs_auth_key/failure state.
        let mut stale = previous.clone();
        stale.sources[0].message = Some("stale failure".to_owned());
        stale.sources[0].status = "failed".to_owned();
        stale.sources[0].consecutive_failures = 5;
        stale.sources[0].next_retry = Some(Utc::now());
        stale.sources[0].last_good_version = Some("v1".to_owned());
        let merged = merge_source_status(&config, &stale, &[], &[], None);
        assert_eq!(merged[0].status, "disabled");
        assert!(merged[0].message.is_none());
        assert_eq!(merged[0].consecutive_failures, 0);
        assert!(merged[0].next_retry.is_none());
        assert_eq!(merged[0].last_good_version.as_deref(), Some("v1"));
        let projected = stale
            .sources_for(&config.rules)
            .into_iter()
            .find(|source| source.name == "s")
            .unwrap();
        assert_eq!(projected.status, "disabled");
        assert!(projected.message.is_none());
        assert_eq!(projected.consecutive_failures, 0);
        assert!(projected.next_retry.is_none());
        assert_eq!(projected.last_good_version.as_deref(), Some("v1"));
    }

    #[test]
    fn disabled_source_rows_are_not_attributed_to_the_current_version() {
        let mut state = SourceStatus {
            name: "s".to_owned(),
            status: "success".to_owned(),
            ..SourceStatus::default()
        };
        assert_eq!(rule_source_last_good_version(Some(&state), "v2"), "v2");
        for status in ["failed", "needs_auth_key", "disabled"] {
            state.status = status.to_owned();
            assert_eq!(
                rule_source_last_good_version(Some(&state), "v2"),
                "",
                "status {status} must not be attributed to v2"
            );
        }
        state.status = "disabled".to_owned();
        state.last_good_version = Some("v1".to_owned());
        assert_eq!(rule_source_last_good_version(Some(&state), "v2"), "v1");
        assert_eq!(rule_source_last_good_version(None, "v2"), "");
    }

    #[tokio::test]
    async fn a_failed_rule_sids_upsert_leaves_the_previous_table_intact() {
        use crate::store::SqliteStore;
        use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

        let dir =
            std::env::temp_dir().join(format!("sentinel-rule-sids-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sentinel.db");
        let store = SqliteStore::connect(&path).await.unwrap();
        store.migrate().await.unwrap();
        crate::enrich::rule_meta::upsert_many(
            store.pool(),
            &[crate::enrich::RuleSid {
                signature_id: 1,
                rev: Some(1),
                source: "before".to_owned(),
                direction: "->".to_owned(),
                signature: None,
            }],
        )
        .await
        .unwrap();

        let read_only = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(&path).read_only(true))
            .await
            .unwrap();
        let error = replace_rule_sids(
            &read_only,
            &[StoredRule {
                signature_id: 2,
                rev: Some(1),
                source: "after".to_owned(),
                direction: "->".to_owned(),
                signature: None,
            }],
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("rule_sids"), "{error}");

        let rows: Vec<(i64, String)> =
            sqlx::query_as("SELECT signature_id, source FROM rule_sids ORDER BY signature_id")
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert_eq!(rows, vec![(1, "before".to_owned())]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn clickhouse_alert_sink_is_bounded_by_the_operation_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Accept and hold connections without ever answering, like a stalled
        // ClickHouse HTTP endpoint.
        let acceptor = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let config = ClickHouseConfig {
            url: format!("http://{addr}"),
            database: "sentinel_rules_timeout".to_owned(),
            operation_timeout_ms: 200,
            ..ClickHouseConfig::default()
        };
        let store = Arc::new(ClickHouseStore::connect(&config).await.unwrap());
        let sink = ClickHouseAlertSink::new(store, "sensor-test".to_owned());
        let started = std::time::Instant::now();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            sink.deliver(&RuleAlert {
                source: "et/open".to_owned(),
                consecutive_failures: 3,
                last_error: "upstream unavailable".to_owned(),
                next_retry: None,
            }),
        )
        .await
        .expect("the sink must return within its operation timeout");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the sink ignored operation_timeout_ms: {:?}",
            started.elapsed()
        );
        acceptor.abort();
    }

    #[tokio::test]
    #[ignore = "requires a live ClickHouse server"]
    async fn clickhouse_alert_sink_writes_an_error_row() {
        let config = ClickHouseConfig {
            url: std::env::var("SENTINEL_TEST_CLICKHOUSE_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8123".to_owned()),
            database: "sentinel_p2_rules_alert".to_owned(),
            user: std::env::var("SENTINEL_TEST_CLICKHOUSE_USER")
                .unwrap_or_else(|_| "default".to_owned()),
            password: std::env::var("SENTINEL_TEST_CLICKHOUSE_PASSWORD").unwrap_or_default(),
            ..ClickHouseConfig::default()
        };
        let store = Arc::new(ClickHouseStore::connect(&config).await.unwrap());
        store.migrate().await.unwrap();
        let sink = ClickHouseAlertSink::new(Arc::clone(&store), "sensor-test".to_owned());
        sink.deliver(&RuleAlert {
            source: "et/open".to_owned(),
            consecutive_failures: 3,
            last_error: "upstream unavailable".to_owned(),
            next_retry: Some(Utc::now()),
        })
        .await;
        let count: u64 = store
            .client()
            .query(
                "SELECT count() FROM rule_updates \
                 WHERE sensor_id = 'sensor-test' AND action = 'alert' AND status = 'error'",
            )
            .fetch_one()
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn unreadable_current_aux_files_are_treated_as_a_change() {
        let candidate = vec![AuxFile {
            path: "datasets/uas.lst".to_owned(),
            bytes: b"new".to_vec(),
        }];
        let denied = || anyhow!("permission denied");
        let diff = diff_aux_files(&candidate, Err(denied()));
        assert!(diff.unreadable);
        assert!(diff.total() > 0);
        assert_eq!(diff.changed, 1);
        assert!(diff.unreadable_suffix().contains("unreadable"));

        // Even with no candidate aux files, an unreadable current version must
        // be rebuilt rather than treated as unchanged.
        let diff = diff_aux_files(&[], Err(denied()));
        assert!(diff.unreadable);
        assert_eq!(diff.total(), 1);
        assert_eq!(diff.changed, 0);

        let existing = vec![("datasets/uas.lst".to_owned(), b"old".to_vec())];
        let diff = diff_aux_files(&candidate, Ok(existing));
        assert!(!diff.unreadable);
        assert_eq!(diff.changed, 1);
        assert_eq!(diff.total(), 1);
    }
}
