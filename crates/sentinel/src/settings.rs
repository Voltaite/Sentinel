//! Configuration desired state, apply, drift and internal apply records (PLAN.md §6.11).
//!
//! The WebUI and automation share one REST surface. Mutations (`PATCH`/`PUT
//! /api/v1/settings`) persist a validated desired state in SQLite
//! (`settings_desired`); `POST /api/v1/settings/apply` renders the runtime
//! files, records a `config_versions` row, atomically replaces the files, and
//! activates the parts that can be hot-updated (syslog forwarding and PCAP
//! retention/extraction settings). Anything else is reported back as
//! `needs_restart` instead of pretending it took effect.
//!
//! Secrets are write-only: they are never stored in the SQLite configuration
//! document, never returned by the API and never written to audit rows. Values
//! live in a small 0600 secret store under `paths.data_dir/secrets` (or a
//! read-only systemd `CREDENTIALS_DIRECTORY` credential when present). Draft
//! secret changes stay in a pending directory until apply succeeds.
//!
//! Generated files are tracked by SHA-256 in the applied version's `files`
//! column; [`drift_report`] compares them with what is on disk so a manual
//! edit is visible as `drift=true` and a re-apply regenerates them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, RwLock};

use arc_swap::ArcSwap;
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{info, warn};

use crate::config::{
    CaptureMode, Config, ConfigError, NtpConfig, PcapMode, SyslogFacility, SyslogProtocol,
};
use crate::pcap::{PcapRunningPolicy, PcapRuntimeSettings};
use crate::service_control::{ControlBackend, ControlError, sanitize_message};
use crate::syslog::{AlertFilter, AlertForwarder, SyslogSender, SyslogService};
use crate::telemetry::Telemetry;

/// Placeholder returned by GET for a configured secret and accepted by PATCH
/// to mean "leave the stored value unchanged".
pub const SECRET_MASK: &str = "***";
/// Logical secret key for the ClickHouse password.
pub const SECRET_CLICKHOUSE_PASSWORD: &str = "storage.clickhouse.password";
/// Logical secret key for the AI provider API key.
pub const SECRET_AI_API_KEY: &str = "ai.api_key";
/// Grace period for draining an old syslog sender when the target changes.
const SYSLOG_RESTART_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
/// Maximum accepted import TOML size.
const MAX_IMPORT_CONFIG_BYTES: usize = 256 * 1024;
/// Maximum number of secret map entries in one import.
const MAX_SECRET_ACTIONS: usize = 128;
/// Diff inputs larger than this are summarized instead of LCS-diffed.
const MAX_DIFF_LINES: usize = 2000;
/// Maximum LCS cells (rows*cols) before falling back to a summary.
const MAX_DIFF_CELLS: usize = 1_000_000;
/// Maximum diff output size.
const MAX_DIFF_BYTES: usize = 512 * 1024;

/// Serialise settings mutations within one process. The SQLite transaction
/// also protects version numbering; this lock keeps apply/rollback/import
/// from interleaving file writes and desired-state updates.
static SETTINGS_LOCK: LazyLock<AsyncMutex<()>> = LazyLock::new(|| AsyncMutex::new(()));

/// A settings-layer failure mapped into the API error envelope by the handler.
#[derive(Debug, Clone)]
pub enum SettingsError {
    /// A request field had an invalid type/shape or violated a constraint.
    InvalidField {
        /// Field name for `error.field`.
        field: String,
        /// Human readable reason.
        message: String,
    },
    /// The merged configuration failed `Config::validate`.
    InvalidConfig {
        /// Field extracted from the validation message, when available.
        field: Option<String>,
        /// Concatenated validation problems.
        message: String,
    },
    /// A requested version does not exist.
    NotFound(String),
    /// A version exists but cannot be used for this operation.
    Conflict(String),
    /// Apply failed after validation; previous runtime state is preserved.
    ApplyFailed(String),
    /// Pushing the configuration to the host through the control helper
    /// failed (HTTP 503 `host_control_failed`).
    HostControl(String),
    /// Internal storage or file-system failure.
    Internal(String),
}

impl std::fmt::Display for SettingsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SettingsError::InvalidField { field, message } => {
                write!(formatter, "{field}: {message}")
            }
            SettingsError::InvalidConfig { message, .. } => formatter.write_str(message),
            SettingsError::NotFound(message)
            | SettingsError::Conflict(message)
            | SettingsError::ApplyFailed(message)
            | SettingsError::HostControl(message)
            | SettingsError::Internal(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for SettingsError {}

fn invalid_field(field: &str, message: impl Into<String>) -> SettingsError {
    SettingsError::InvalidField {
        field: field.to_owned(),
        message: message.into(),
    }
}

fn internal(message: impl Into<String>) -> SettingsError {
    SettingsError::Internal(message.into())
}

// --- secret store ---------------------------------------------------------

/// File-backed write-only secret store.
///
/// PLAN.md §6.11 suggests systemd credentials or a system keyring. Sentinel is
/// a headless daemon without a desktop session bus / Secret Service keyring,
/// and a systemd `CREDENTIALS_DIRECTORY` is mounted read-only for the unit, so
/// it cannot accept values written at runtime through the settings API.
/// Therefore the store keeps active/pending values in
/// `paths.data_dir/secrets/{active,pending}` with directory mode 0700 and file
/// mode 0600, while also reading (never writing) a credential supplied through
/// `$CREDENTIALS_DIRECTORY` as a read-only fallback. `$SENTINEL_SECRET_DIR`
/// can relocate the active directory to an operator-managed encrypted/credential
/// mount. Values are never written to SQLite, logs or audit rows.
///
/// `active` holds values of the applied configuration; `pending` holds draft
/// values written by PATCH/import until a successful apply. A pending
/// `*.clear` marker records an explicit clear. Pending files are removed only
/// after the SQLite version transaction commits (or when a failed apply is
/// rolled back to the previous applied desired state).
#[derive(Clone, Debug)]
pub struct SecretStore {
    active_dir: PathBuf,
    pending_dir: PathBuf,
    credentials_dir: Option<PathBuf>,
}

/// Durable secret mutation derived from PATCH/import. `***` is handled while
/// planning and never stored as a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SecretAction {
    Set { key: String, value: String },
    Clear { key: String },
}

/// Rollback guard for pending-secret writes (snapshot of all pending files).
pub(crate) struct PendingUndo {
    store: SecretStore,
    snapshot: Vec<(String, Vec<u8>)>,
    committed: bool,
}

impl PendingUndo {
    /// Keep the new pending state.
    pub fn disarm(mut self) {
        self.committed = true;
    }

    /// Restore the previous pending state.
    pub fn rollback(mut self) {
        if let Err(err) = self.restore() {
            warn!(target: "sentinel::settings", "cannot restore pending secrets: {err}");
        }
        self.committed = true;
    }

    fn restore(&self) -> Result<(), String> {
        let entries = fs::read_dir(&self.store.pending_dir);
        if let Ok(entries) = entries {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() || path.is_symlink() {
                    fs::remove_file(&path)
                        .map_err(|err| format!("cannot clear pending secret file: {err}"))?;
                }
            }
        }
        for (name, bytes) in &self.snapshot {
            SecretStore::write_private_file(&self.store.pending_dir, name, bytes)?;
        }
        Ok(())
    }
}

impl Drop for PendingUndo {
    fn drop(&mut self) {
        if !self.committed
            && let Err(err) = self.restore()
        {
            warn!(target: "sentinel::settings", "cannot restore pending secrets: {err}");
        }
    }
}

/// Backups taken while committing pending secrets so a later step of the same
/// apply (for example the SQLite transaction) can restore the previous values.
pub struct SecretCommit {
    backups: Vec<(PathBuf, Option<Vec<u8>>)>,
    committed: bool,
}

impl SecretCommit {
    /// Keep the committed values.
    pub fn disarm(mut self) {
        self.committed = true;
    }

    /// Restore every file touched by [`SecretStore::commit`].
    pub fn rollback(mut self) {
        self.restore_all();
        self.committed = true;
    }

    fn restore_all(&mut self) {
        for (path, previous) in self.backups.drain(..).rev() {
            if let Err(err) = restore_file(&path, previous.as_deref(), true) {
                warn!(
                    target: "sentinel::settings",
                    "cannot restore secret file {} during rollback: {err}",
                    path.display()
                );
            }
        }
    }
}

impl Drop for SecretCommit {
    fn drop(&mut self) {
        if !self.committed {
            self.restore_all();
        }
    }
}

impl SecretStore {
    /// Build the store for `config`'s `paths.data_dir`.
    #[must_use]
    pub fn for_config(config: &Config) -> Self {
        let base = config.paths.data_dir.join("secrets");
        let active_dir = std::env::var_os("SENTINEL_SECRET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| base.join("active"));
        Self {
            active_dir,
            pending_dir: base.join("pending"),
            credentials_dir: std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from),
        }
    }

    /// Active secret directory (0700), honoring `$SENTINEL_SECRET_DIR`.
    #[must_use]
    pub fn active_dir(&self) -> &Path {
        &self.active_dir
    }

    /// Pending (unapplied) secret directory.
    #[must_use]
    pub fn pending_dir(&self) -> &Path {
        &self.pending_dir
    }

    /// Read-only systemd credentials fallback directory, when configured.
    #[must_use]
    pub fn credentials_dir(&self) -> Option<&Path> {
        self.credentials_dir.as_deref()
    }

    /// Unified canonical file name for a logical secret key.
    ///
    /// Uses the same slug rules as rule-source names in `Config::validate`
    /// (so `et.open` -> `et-open`, `et_open` stays `et_open`); callers must
    /// also reject two different logical keys that map to the same slug.
    #[must_use]
    pub fn file_name(key: &str) -> String {
        crate::config::rule_source_slug(key)
    }

    fn clear_marker(key: &str) -> String {
        format!("{}.clear", Self::file_name(key))
    }

    fn pending_value_path_key(&self, key: &str) -> PathBuf {
        self.pending_dir.join(Self::file_name(key))
    }

    fn pending_clear_path(&self, key: &str) -> PathBuf {
        self.pending_dir.join(Self::clear_marker(key))
    }

    fn active_path(&self, key: &str) -> PathBuf {
        self.active_dir.join(Self::file_name(key))
    }

    /// Reject distinct logical keys whose canonical file names collide.
    pub fn validate_unique_keys<'a>(keys: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
        let mut seen: BTreeMap<String, &str> = BTreeMap::new();
        for key in keys {
            let file = Self::file_name(key);
            if let Some(previous) = seen.insert(file.clone(), key)
                && previous != key
            {
                return Err(format!(
                    "secret keys {previous:?} and {key:?} collide on file name {file:?}"
                ));
            }
        }
        Ok(())
    }

    fn ensure_private_dir(dir: &Path) -> Result<(), String> {
        fs::create_dir_all(dir)
            .map_err(|err| format!("cannot create secret directory {}: {err}", dir.display()))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| format!("cannot restrict secret directory permissions: {err}"))?;
        Ok(())
    }

    fn write_private_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
        Self::ensure_private_dir(dir)?;
        let target = dir.join(name);
        let tmp = dir.join(format!(".{name}.tmp-{}", uuid::Uuid::new_v4()));
        let write_result = (|| -> Result<(), String> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|err| format!("cannot create temporary secret file: {err}"))?;
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|err| format!("cannot write temporary secret file: {err}"))?;
            drop(file);
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .map_err(|err| format!("cannot restrict secret file permissions: {err}"))?;
            fs::rename(&tmp, &target)
                .map_err(|err| format!("cannot move secret file into place: {err}"))
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_result
    }

    fn read_file(path: &Path) -> Option<String> {
        fs::read_to_string(path).ok()
    }

    fn read_active(&self, key: &str) -> Option<String> {
        if let Some(value) = Self::read_file(&self.active_path(key)) {
            return Some(value);
        }
        self.credentials_dir
            .as_ref()
            .and_then(|dir| Self::read_file(&dir.join(Self::file_name(key))))
    }

    /// Effective value for `key` when it is declared configured.
    ///
    /// With `include_pending`, a draft value or clear marker overrides the
    /// active value. Startup uses active values only.
    #[must_use]
    pub fn read_effective(
        &self,
        key: &str,
        configured: bool,
        include_pending: bool,
    ) -> Option<String> {
        if !configured {
            return None;
        }
        if include_pending {
            if self.pending_clear_path(key).exists() {
                return None;
            }
            if let Some(value) = Self::read_file(&self.pending_value_path_key(key)) {
                return Some(value);
            }
        }
        self.read_active(key)
    }

    /// Whether `key` has a draft value or clear marker waiting for apply.
    #[must_use]
    pub fn has_pending(&self, key: &str) -> bool {
        self.pending_value_path_key(key).exists() || self.pending_clear_path(key).exists()
    }

    /// Whether any pending file/marker exists.
    #[must_use]
    pub fn has_any_pending(&self) -> bool {
        fs::read_dir(&self.pending_dir)
            .map(|mut entries| {
                entries.any(|entry| {
                    entry.is_ok_and(|entry| {
                        let name = entry.file_name();
                        let name = name.to_string_lossy();
                        !name.starts_with('.')
                    })
                })
            })
            .unwrap_or(false)
    }

    /// Take a snapshot of the pending directory for transactional writes.
    pub(crate) fn begin_pending(&self) -> Result<PendingUndo, String> {
        let mut snapshot = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.pending_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let meta = match fs::symlink_metadata(&path) {
                    Ok(meta) => meta,
                    Err(_) => continue,
                };
                if !meta.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                let bytes = fs::read(&path)
                    .map_err(|err| format!("cannot read pending secret snapshot: {err}"))?;
                snapshot.push((name, bytes));
            }
        }
        Ok(PendingUndo {
            store: self.clone(),
            snapshot,
            committed: false,
        })
    }

    /// Write a draft value (or clear marker when `value` is `None`).
    pub fn set_pending(&self, key: &str, value: Option<&str>) -> Result<(), String> {
        Self::ensure_private_dir(&self.pending_dir)?;
        let value_path = self.pending_value_path_key(key);
        let clear_path = self.pending_clear_path(key);
        match value {
            Some(value) => {
                remove_optional_file(&clear_path)?;
                Self::write_private_file(&self.pending_dir, &Self::file_name(key), value.as_bytes())
            }
            None => {
                remove_optional_file(&value_path)?;
                Self::write_private_file(&self.pending_dir, &Self::clear_marker(key), b"1")
            }
        }
    }

    /// Apply a set of pending actions transactionally. On any failure the
    /// previous pending directory content is restored and temporary files are
    /// removed; the returned guard must be disarmed after SQLite commits.
    pub(crate) fn apply_pending_actions(
        &self,
        actions: &[SecretAction],
    ) -> Result<PendingUndo, String> {
        let touched: Vec<&str> = actions.iter().map(SecretAction::key).collect();
        Self::validate_unique_keys(touched)?;
        let undo = self.begin_pending()?;
        for action in actions {
            let result = match action {
                SecretAction::Set { key, value } => self.set_pending(key, Some(value)),
                SecretAction::Clear { key } => self.set_pending(key, None),
            };
            if let Err(err) = result {
                undo.rollback();
                return Err(err);
            }
        }
        Ok(undo)
    }

    /// Remove draft markers/values and any temporary files left behind.
    pub fn discard_pending(&self) {
        if let Ok(entries) = fs::read_dir(&self.pending_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() || path.is_symlink() {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    /// Apply draft secrets on top of active files and return a rollback guard.
    ///
    /// All touched active files are backed up before any change; a failure
    /// halfway restores already-changed files and leaves pending files in
    /// place. Callers disarm the guard only after the version transaction
    /// commits and then call [`SecretStore::discard_pending`].
    pub fn commit(&self, old_keys: &[String], new_keys: &[String]) -> Result<SecretCommit, String> {
        let old_set: BTreeSet<&str> = old_keys.iter().map(String::as_str).collect();
        let new_set: BTreeSet<&str> = new_keys.iter().map(String::as_str).collect();
        let mut touched: BTreeSet<&str> = BTreeSet::new();
        touched.extend(old_set.iter().copied());
        touched.extend(new_set.iter().copied());
        Self::validate_unique_keys(touched.iter().copied())?;

        if !touched.is_empty() {
            Self::ensure_private_dir(&self.active_dir)?;
        }
        let mut backups = Vec::new();
        for key in &touched {
            let path = self.active_path(key);
            let previous = match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_file() => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(
                        |err| format!("cannot restrict existing secret file permissions: {err}"),
                    )?;
                    Some(
                        fs::read(&path)
                            .map_err(|err| format!("cannot read existing secret file: {err}"))?,
                    )
                }
                Ok(_) => {
                    return Err(format!(
                        "active secret path {} is not a regular file",
                        Self::file_name(key)
                    ));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(format!("cannot inspect active secret file: {err}")),
            };
            backups.push((path, previous));
        }
        let mut guard = SecretCommit {
            backups,
            committed: false,
        };

        let apply = (|| -> Result<(), String> {
            for (path, _) in &guard.backups {
                let key = touched
                    .iter()
                    .copied()
                    .find(|key| self.active_path(key) == *path)
                    .ok_or_else(|| "internal secret path mismatch".to_owned())?;
                if new_set.contains(key) {
                    if self.pending_clear_path(key).exists() {
                        if path.exists() {
                            fs::remove_file(path)
                                .map_err(|err| format!("cannot clear secret: {err}"))?;
                        }
                    } else if self.pending_value_path_key(key).exists() {
                        let pending = self.pending_value_path_key(key);
                        let bytes = fs::read(&pending)
                            .map_err(|err| format!("cannot read pending secret: {err}"))?;
                        Self::write_private_file(&self.active_dir, &Self::file_name(key), &bytes)?;
                    }
                } else if path.exists() {
                    fs::remove_file(path)
                        .map_err(|err| format!("cannot remove retired secret: {err}"))?;
                }
            }
            Ok(())
        })();
        if let Err(err) = apply {
            guard.restore_all();
            return Err(err);
        }
        Ok(guard)
    }
}

impl SecretAction {
    fn key(&self) -> &str {
        match self {
            SecretAction::Set { key, .. } | SecretAction::Clear { key } => key,
        }
    }
}

fn remove_optional_file(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot remove secret file: {err}")),
    }
}

fn restore_file(path: &Path, previous: Option<&[u8]>, private_dir: bool) -> Result<(), String> {
    match previous {
        Some(bytes) => {
            let Some(parent) = path.parent() else {
                return Err("restore target has no parent directory".to_owned());
            };
            if private_dir {
                SecretStore::ensure_private_dir(parent)?;
            } else {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("cannot restore directory: {err}"))?;
            }
            let name = path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            let tmp = path.with_file_name(format!(".{name}.restore-{}", uuid::Uuid::new_v4()));
            let result = (|| -> Result<(), String> {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)
                    .map_err(|err| format!("cannot create restore file: {err}"))?;
                file.write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|err| format!("cannot write restore file: {err}"))?;
                drop(file);
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                    .map_err(|err| format!("cannot restrict restore file permissions: {err}"))?;
                fs::rename(&tmp, path).map_err(|err| format!("cannot restore file: {err}"))
            })();
            if result.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            result
        }
        None => remove_optional_file(path),
    }
}

/// Logical secret key for one rule source's `auth_key`.
fn rule_auth_key_secret(source: &str) -> String {
    format!("rules.sources.{source}.auth_key")
}

/// Read-only lookup of the active `auth_key` for one rule source name.
///
/// Used by read paths (for example rule version manifests) that may reference
/// a source no longer present in the current configuration. This never writes
/// to the active or pending secret directories.
#[must_use]
pub fn active_rule_source_auth_key(config: &Config, source_name: &str) -> Option<String> {
    let store = SecretStore::for_config(config);
    store
        .read_active(&rule_auth_key_secret(source_name))
        .filter(|value| !value.is_empty())
}

/// Whether a logical secret key may be imported through the `secrets` map.
#[must_use]
pub fn is_supported_secret_key(key: &str) -> bool {
    key == SECRET_CLICKHOUSE_PASSWORD
        || key == SECRET_AI_API_KEY
        || key
            .strip_prefix("rules.sources.")
            .and_then(|rest| rest.strip_suffix(".auth_key"))
            .is_some_and(|name| !name.is_empty())
}

/// Secret logical keys configured in `config` (names only, never values).
#[must_use]
pub fn configured_secret_keys(config: &Config) -> Vec<String> {
    secret_keys_from_config(config)
}

/// Configured secret keys implied by a full `Config` (non-empty values).
fn secret_keys_from_config(config: &Config) -> Vec<String> {
    let mut keys = Vec::new();
    if !config.storage.clickhouse.password.is_empty() {
        keys.push(SECRET_CLICKHOUSE_PASSWORD.to_owned());
    }
    if !config.ai.api_key.is_empty() {
        keys.push(SECRET_AI_API_KEY.to_owned());
    }
    for source in &config.rules.sources {
        if source
            .auth_key
            .as_deref()
            .is_some_and(|key| !key.is_empty())
        {
            keys.push(rule_auth_key_secret(&source.name));
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Load configured secrets from `store` into `config`.
fn apply_secrets(config: &mut Config, store: &SecretStore, keys: &[String], include_pending: bool) {
    let configured: BTreeSet<&str> = keys.iter().map(String::as_str).collect();
    config.storage.clickhouse.password = store
        .read_effective(
            SECRET_CLICKHOUSE_PASSWORD,
            configured.contains(SECRET_CLICKHOUSE_PASSWORD),
            include_pending,
        )
        .unwrap_or_default();
    config.ai.api_key = store
        .read_effective(
            SECRET_AI_API_KEY,
            configured.contains(SECRET_AI_API_KEY),
            include_pending,
        )
        .unwrap_or_default();
    for source in &mut config.rules.sources {
        let key = rule_auth_key_secret(&source.name);
        source.auth_key =
            store.read_effective(&key, configured.contains(key.as_str()), include_pending);
    }
}

fn parse_secret_keys(raw: Option<&str>) -> Vec<String> {
    raw.and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default()
}

fn encode_secret_keys(keys: &[String]) -> Result<String, SettingsError> {
    serde_json::to_string(keys).map_err(|err| internal(format!("cannot encode secret keys: {err}")))
}

/// Copy of `config` with every secret value removed and rule source URLs
/// normalized to their credential-free form. This is the only form written to
/// SQLite, version snapshots, diffs, exports and generated `sentinel.toml`.
#[must_use]
pub fn sanitized_config(config: &Config) -> Config {
    let mut clone = config.clone();
    clone.storage.clickhouse.password.clear();
    clone.ai.api_key.clear();
    clone.ai.base_url = crate::config::redact_userinfo(&clone.ai.base_url);
    for source in &mut clone.rules.sources {
        let auth_key = source.auth_key.clone();
        source.url = crate::config::sanitize_rule_source_url(&source.url, auth_key.as_deref());
        source.auth_key = None;
    }
    clone
}

/// Literal secret values that must be masked in operator-facing snapshots,
/// diffs and exports.
///
/// Normal configurations only ever contain `{auth_key}` templates and the
/// sanitized form has no secret values at all. Legacy snapshots and diffs may
/// still embed an `auth_key` literally in a rule-source URL; whenever an
/// active secret for the same source exists, read paths replace that literal
/// value in the URL path and query with `***`. URLs containing `{auth_key}`
/// are never literal-masked, so a secret equal to a fixed template segment
/// (`v2`, `files`, `exports`, `open`) cannot alter the template.
///
/// TOML redaction only uses each source's own secret (`by_source`); diffs use
/// the source-block context when present and fall back to the shared value set
/// only when no source can be identified. Values may be short or common
/// (`rules`, `a`, `*`), so only rule-source URL fields and URL path/query text
/// are touched; section names, keys, hosts, filesystem paths, comments and
/// other fields stay intact.
#[derive(Debug, Clone, Default)]
pub(crate) struct SecretRedaction {
    values: Vec<String>,
    by_source: BTreeMap<String, String>,
}

fn rule_source_name_from_secret_key(key: &str) -> Option<&str> {
    key.strip_prefix("rules.sources.")
        .and_then(|rest| rest.strip_suffix(".auth_key"))
        .filter(|name| !name.is_empty())
}

impl SecretRedaction {
    fn from_parts(
        by_source: BTreeMap<String, String>,
        values: impl IntoIterator<Item = String>,
    ) -> Self {
        let mut set: BTreeSet<String> = BTreeSet::new();
        for value in values.into_iter().chain(by_source.values().cloned()) {
            if !value.is_empty() {
                set.insert(value);
            }
        }
        let mut values: Vec<String> = set.into_iter().collect();
        // Longest first keeps path/query substring replacement deterministic.
        values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        Self { values, by_source }
    }

    /// Active secret values for `extra_keys` / `desired_keys`, the keys named
    /// by `file_config`, and any literal secrets still present in
    /// `file_config`.
    pub(crate) fn for_config(
        file_config: &Config,
        extra_keys: &[String],
        desired_keys: &[String],
    ) -> Self {
        let store = SecretStore::for_config(file_config);
        let mut keys: BTreeSet<String> = BTreeSet::new();
        keys.extend(extra_keys.iter().cloned());
        keys.extend(desired_keys.iter().cloned());
        keys.extend(secret_keys_from_config(file_config));
        keys.insert(SECRET_CLICKHOUSE_PASSWORD.to_owned());
        keys.insert(SECRET_AI_API_KEY.to_owned());
        for source in &file_config.rules.sources {
            keys.insert(rule_auth_key_secret(&source.name));
        }
        let mut values: Vec<String> = Vec::new();
        let mut by_source: BTreeMap<String, String> = BTreeMap::new();
        for key in &keys {
            if let Some(value) = store.read_active(key)
                && !value.is_empty()
            {
                if let Some(name) = rule_source_name_from_secret_key(key) {
                    by_source
                        .entry(name.to_owned())
                        .or_insert_with(|| value.clone());
                }
                values.push(value);
            }
        }
        if !file_config.storage.clickhouse.password.is_empty() {
            values.push(file_config.storage.clickhouse.password.clone());
        }
        if !file_config.ai.api_key.is_empty() {
            values.push(file_config.ai.api_key.clone());
        }
        for source in &file_config.rules.sources {
            if let Some(key) = source.auth_key.as_deref().filter(|key| !key.is_empty()) {
                by_source
                    .entry(source.name.clone())
                    .or_insert_with(|| key.to_owned());
                values.push(key.to_owned());
            }
        }
        Self::from_parts(by_source, values)
    }

    /// Mask literal secret values in the path/query of one URL.
    ///
    /// When `source` names a configured source, only that source's own secret
    /// is used (and no fallback happens when it has none); `None` uses the
    /// shared value set for diffs without source context. URLs containing
    /// `{auth_key}` are left unchanged by the helper.
    fn redact_url(&self, url: &str, source: Option<&str>) -> String {
        match source {
            Some(name) => self.by_source.get(name).map_or_else(
                || url.to_owned(),
                |secret| crate::config::redact_url_literal_secret(url, secret),
            ),
            None => crate::config::redact_url_literal_secrets(url, &self.values),
        }
    }

    /// Redact literal legacy keys in rule-source `url` values of a TOML
    /// document, using only the enclosing source block's own secret.
    ///
    /// Section headers, keys, comments, hosts, other fields and template URLs
    /// are left untouched. Only canonical TOML emitted by `toml::to_string`
    /// is rewritten: lines are matched as `[[rules.sources]]` array-table
    /// blocks with single-line basic/literal `name`/`url` strings; non-canonical
    /// forms (inline tables, multi-line strings, escaped keys) are not
    /// rewritten. Production callers pass canonical serialization output (or
    /// a stored snapshot that was parsed and re-serialized first).
    pub(crate) fn redact_toml(&self, text: &str) -> String {
        if text.is_empty() || (self.values.is_empty() && self.by_source.is_empty()) {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut multiline = TomlMultiline::None;
        let mut in_sources = false;
        let mut source_name: Option<String> = None;
        for line in text.split_inclusive('\n') {
            let (body, newline) = split_line_ending(line);
            let was_multiline = multiline != TomlMultiline::None;
            let mut rewritten = None;
            if !was_multiline {
                let trimmed = body.trim_start();
                if let Some(is_rules_sources) = table_header_kind(trimmed) {
                    in_sources = is_rules_sources;
                    source_name = None;
                } else if in_sources && let Some(assignment) = parse_line_string_assignment(body) {
                    if assignment.key == "name" {
                        source_name = Some(assignment.content.to_owned());
                    } else if assignment.key == "url" {
                        // Strict per-source isolation: a block with no name or
                        // no matching secret is left byte-for-byte unchanged.
                        let redacted = source_name.as_deref().map_or_else(
                            || assignment.content.to_owned(),
                            |name| self.redact_url(assignment.content, Some(name)),
                        );
                        if redacted != assignment.content {
                            let mut line_out = String::with_capacity(body.len());
                            line_out.push_str(&body[..assignment.content_start]);
                            line_out.push_str(&redacted);
                            line_out.push_str(&body[assignment.content_end..]);
                            rewritten = Some(line_out);
                        }
                    }
                }
            }
            scan_toml_multiline(body, &mut multiline);
            match rewritten {
                Some(line) => out.push_str(&line),
                None => out.push_str(body),
            }
            out.push_str(newline);
        }
        out
    }

    /// Redact credential-bearing URLs in a stored diff line-by-line. Legacy
    /// diffs could contain rule source URLs before URL sanitization was added.
    /// Only URL tokens are rewritten. The source-block context (`+`, `-` or
    /// context-space prefixes) selects that source's own secret; lines with no
    /// identifiable source fall back to the shared value set, still limited to
    /// non-template URL paths and queries.
    pub(crate) fn redact_diff(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut old_context = DiffSourceContext::default();
        let mut new_context = DiffSourceContext::default();
        for line in text.split_inclusive('\n') {
            let (body, newline) = split_line_ending(line);
            let (prefix, content) = diff_line_prefix(body);
            match prefix {
                Some('-') => old_context.apply(content),
                Some('+') => new_context.apply(content),
                Some(' ') => {
                    old_context.apply(content);
                    new_context.apply(content);
                }
                _ => {}
            }
            let source = match prefix {
                Some('-') => old_context.known_source(),
                Some('+') | Some(' ') => new_context.known_source(),
                _ => None,
            };
            out.push_str(&self.redact_url_tokens(body, source));
            out.push_str(newline);
        }
        out
    }

    fn redact_url_tokens(&self, line: &str, source: Option<&str>) -> String {
        let mut out = String::with_capacity(line.len());
        let mut rest = line;
        loop {
            let http = rest.find("http://");
            let https = rest.find("https://");
            let index = match (http, https) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (Some(left), None) => Some(left),
                (None, Some(right)) => Some(right),
                (None, None) => None,
            };
            let Some(index) = index else {
                out.push_str(rest);
                break;
            };
            out.push_str(&rest[..index]);
            let after = &rest[index..];
            let end = after
                .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | '\\'))
                .unwrap_or(after.len());
            let token = &after[..end];
            let sanitized = crate::config::sanitize_rule_url(token);
            out.push_str(&self.redact_url(&sanitized, source));
            rest = &after[end..];
        }
        out
    }
}

#[derive(Debug, Default)]
struct DiffSourceContext {
    in_sources: bool,
    source_name: Option<String>,
}

impl DiffSourceContext {
    fn apply(&mut self, content: &str) {
        let trimmed = content.trim_start();
        if let Some(is_rules_sources) = table_header_kind(trimmed) {
            self.in_sources = is_rules_sources;
            self.source_name = None;
        } else if self.in_sources
            && let Some(assignment) = parse_line_string_assignment(content)
            && assignment.key == "name"
        {
            self.source_name = Some(assignment.content.to_owned());
        }
    }

    fn known_source(&self) -> Option<&str> {
        if self.in_sources {
            self.source_name.as_deref()
        } else {
            None
        }
    }
}

fn diff_line_prefix(body: &str) -> (Option<char>, &str) {
    if body.starts_with("--- ") || body.starts_with("+++ ") {
        return (None, body);
    }
    match body.as_bytes().first() {
        Some(b'+') => (Some('+'), &body[1..]),
        Some(b'-') => (Some('-'), &body[1..]),
        Some(b' ') => (Some(' '), &body[1..]),
        _ => (None, body),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TomlMultiline {
    None,
    Basic,
    Literal,
}

fn split_line_ending(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

/// Return `Some(true)` only for the `[[rules.sources]]` array-table header,
/// `Some(false)` for any other table header, and `None` for non-headers.
fn table_header_kind(trimmed: &str) -> Option<bool> {
    if !trimmed.starts_with('[') {
        return None;
    }
    let (name, rest) = if let Some(inner) = trimmed.strip_prefix("[[") {
        let end = inner.find("]]")?;
        (&inner[..end], &inner[end + 2..])
    } else {
        let inner = trimmed.strip_prefix('[')?;
        let end = inner.find(']')?;
        (&inner[..end], &inner[end + 1..])
    };
    let trailing = rest.trim_start();
    if !(trailing.is_empty() || trailing.starts_with('#')) {
        return None;
    }
    Some(name == "rules.sources" && trimmed.starts_with("[[rules.sources]]"))
}

struct TomlStringAssignment<'a> {
    key: &'a str,
    content: &'a str,
    content_start: usize,
    content_end: usize,
}

/// Parse a top-level `name = "..."` / `url = "..."` / single-quoted assignment
/// on one line. Multi-line strings and non-string values are skipped.
fn parse_line_string_assignment(body: &str) -> Option<TomlStringAssignment<'_>> {
    let indent = body.len() - body.trim_start().len();
    let trimmed = &body[indent..];
    let eq = trimmed.find('=')?;
    let key = trimmed[..eq].trim();
    if key != "name" && key != "url" {
        return None;
    }
    let bytes = body.as_bytes();
    let mut cursor = indent + eq + 1;
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
        cursor += 1;
    }
    let quote = *bytes.get(cursor)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    if bytes.get(cursor..cursor + 3) == Some(&[quote, quote, quote][..]) {
        return None;
    }
    let content_start = cursor + 1;
    let mut index = content_start;
    if quote == b'"' {
        while index < bytes.len() {
            match bytes[index] {
                b'\\' => index += 2,
                b'"' => {
                    return Some(TomlStringAssignment {
                        key,
                        content: &body[content_start..index],
                        content_start,
                        content_end: index,
                    });
                }
                _ => index += 1,
            }
        }
    } else {
        while index < bytes.len() {
            if bytes[index] == b'\'' {
                return Some(TomlStringAssignment {
                    key,
                    content: &body[content_start..index],
                    content_start,
                    content_end: index,
                });
            }
            index += 1;
        }
    }
    None
}

/// Track whether the following line starts inside a TOML multi-line string.
fn scan_toml_multiline(line: &str, state: &mut TomlMultiline) {
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match *state {
            TomlMultiline::Basic => {
                if bytes[index] == b'\\' {
                    index += 2;
                    continue;
                }
                if bytes[index..].starts_with(b"\"\"\"") {
                    *state = TomlMultiline::None;
                    index += 3;
                    continue;
                }
                index += 1;
            }
            TomlMultiline::Literal => {
                if bytes[index..].starts_with(b"'''") {
                    *state = TomlMultiline::None;
                    index += 3;
                    continue;
                }
                index += 1;
            }
            TomlMultiline::None => match bytes[index] {
                b'#' => break,
                b'"' if bytes[index..].starts_with(b"\"\"\"") => {
                    *state = TomlMultiline::Basic;
                    index += 3;
                }
                b'\'' if bytes[index..].starts_with(b"'''") => {
                    *state = TomlMultiline::Literal;
                    index += 3;
                }
                b'"' => {
                    index += 1;
                    while index < bytes.len() {
                        if bytes[index] == b'\\' {
                            index += 2;
                            continue;
                        }
                        if bytes[index] == b'"' {
                            index += 1;
                            break;
                        }
                        index += 1;
                    }
                }
                b'\'' => {
                    index += 1;
                    while index < bytes.len() && bytes[index] != b'\'' {
                        index += 1;
                    }
                    if index < bytes.len() {
                        index += 1;
                    }
                }
                _ => index += 1,
            },
        }
    }
}

/// Secret keys recorded in `settings_desired`, used as display redaction
/// context alongside the active store.
async fn desired_secret_keys(pool: &SqlitePool) -> Vec<String> {
    desired_row_optional(pool)
        .await
        .ok()
        .flatten()
        .map(|(_, keys)| keys)
        .unwrap_or_default()
}

/// Build a display redaction context from the file config, the active secret
/// store, the current desired keys and extra logical keys.
async fn secret_redaction_for_pool(
    pool: &SqlitePool,
    file_config: &Config,
    extra_keys: &[String],
) -> SecretRedaction {
    let desired_keys = desired_secret_keys(pool).await;
    SecretRedaction::for_config(file_config, extra_keys, &desired_keys)
}

/// Sanitized TOML with known active/literal secret values masked, for backup
/// config copies and other operator-facing exports.
pub(crate) fn sanitized_toml_redacted(
    file_config: &Config,
    extra_keys: &[String],
) -> Result<String, SettingsError> {
    let redaction = SecretRedaction::for_config(file_config, extra_keys, extra_keys);
    Ok(redaction.redact_toml(&sanitized_toml(file_config)?))
}

fn redact_version_record(mut record: VersionRecord, redaction: &SecretRedaction) -> VersionRecord {
    record.diff = redaction.redact_diff(&record.diff);
    record.status_message = record
        .status_message
        .take()
        .map(|message| redaction.redact_diff(&message));
    record.config_toml = record
        .config_toml
        .take()
        .map(|toml| redaction.redact_toml(&toml));
    record
}

/// Serialise the non-secret form of `config` to TOML.
pub fn sanitized_toml(config: &Config) -> Result<String, SettingsError> {
    sanitized_config(config).to_toml_string().map_err(|err| {
        tracing::error!(target: "sentinel::settings", "cannot serialise settings TOML: {err}");
        SettingsError::InvalidConfig {
            field: None,
            message: "configuration could not be serialised to TOML".to_owned(),
        }
    })
}

/// Export form: like [`sanitized_toml`] but configured ClickHouse password
/// and AI API key are replaced by `"***"` so a round-trip through import keeps
/// them (the import rules treat `"***"` as keep, `""` as clear).
pub fn export_toml(config: &Config, secret_keys: &[String]) -> Result<String, SettingsError> {
    let mut clone = sanitized_config(config);
    if secret_keys
        .iter()
        .any(|key| key == SECRET_CLICKHOUSE_PASSWORD)
    {
        clone.storage.clickhouse.password = SECRET_MASK.to_owned();
    }
    if secret_keys.iter().any(|key| key == SECRET_AI_API_KEY) {
        clone.ai.api_key = SECRET_MASK.to_owned();
    }
    clone.to_toml_string().map_err(|err| {
        tracing::error!(target: "sentinel::settings", "cannot serialise export TOML: {err}");
        SettingsError::InvalidConfig {
            field: None,
            message: "configuration could not be serialised to TOML".to_owned(),
        }
    })
}

fn config_validation_error(err: ConfigError) -> SettingsError {
    match err {
        ConfigError::Validation(message) => {
            let first = message.split("; ").next().unwrap_or(&message);
            let field = first
                .split_once(": ")
                .map(|(name, _)| name.split('[').next().unwrap_or(name).to_owned());
            SettingsError::InvalidConfig { field, message }
        }
        ConfigError::Parse { source, .. } => {
            let summary = source
                .to_string()
                .lines()
                .next()
                .unwrap_or("invalid TOML")
                .to_owned();
            SettingsError::InvalidConfig {
                field: None,
                message: format!("invalid TOML configuration ({summary})"),
            }
        }
        other => SettingsError::InvalidConfig {
            field: None,
            message: other.to_string(),
        },
    }
}

/// Parse a sanitized configuration snapshot, re-sanitizing legacy snapshots
/// before validation so a stored credential-bearing URL cannot be echoed back.
fn parse_stored_config(toml: &str) -> Result<Config, SettingsError> {
    if toml.trim().is_empty() {
        warn!(
            target: "sentinel::settings",
            "stored configuration snapshot is empty; refusing to parse it as defaults"
        );
        return Err(SettingsError::InvalidConfig {
            field: Some("config_toml".to_owned()),
            message: "stored configuration is empty".to_owned(),
        });
    }
    let parsed: Config = toml::from_str(toml).map_err(|err| {
        warn!(
            target: "sentinel::settings",
            "stored configuration TOML parse failed: {}",
            err.to_string().lines().next().unwrap_or("invalid TOML")
        );
        SettingsError::InvalidConfig {
            field: Some("config_toml".to_owned()),
            message: "stored configuration is not valid TOML".to_owned(),
        }
    })?;
    let sanitized = sanitized_config(&parsed);
    sanitized.validate().map_err(config_validation_error)?;
    Ok(sanitized)
}

fn table_has_leaf(table: &toml::Table) -> bool {
    table.values().any(|value| match value {
        toml::Value::Table(inner) => table_has_leaf(inner),
        _ => true,
    })
}

fn sanitize_snapshot_toml(raw: &str, redaction: &SecretRedaction) -> String {
    if raw.trim().is_empty() {
        return String::new();
    }
    // `Config` has `#[serde(default)]`, so empty/comment-only/header-only TOML
    // would parse as a valid default Config and serialize into a non-empty
    // snapshot. Treat such snapshots as unparseable/empty so callers fall back
    // to the configuration file instead of silently using defaults.
    let Ok(table) = toml::from_str::<toml::Table>(raw) else {
        return String::new();
    };
    if !table_has_leaf(&table) {
        return String::new();
    }
    toml::from_str::<Config>(raw)
        .ok()
        .and_then(|config| sanitized_toml(&config).ok())
        .map(|toml| redaction.redact_toml(&toml))
        .unwrap_or_default()
}

/// Redact credential-bearing URLs in a stored diff line-by-line. Legacy diffs
/// could contain rule source URLs before URL sanitization was added.
fn sanitize_diff_text(raw: &str, redaction: &SecretRedaction) -> String {
    redaction.redact_diff(raw)
}

fn parse_sanitized_config(toml: &str) -> Result<Config, SettingsError> {
    let config = parse_stored_config(toml)?;
    Ok(config)
}

// --- version/drift/snapshot records --------------------------------------

/// One generated file and its SHA-256, stored in `config_versions.files`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileHash {
    /// Absolute path of the generated file.
    pub path: String,
    /// Lower-case hex SHA-256 of the content that was written.
    pub sha256: String,
}

/// One version row from `config_versions`.
#[derive(Debug, Clone)]
pub struct VersionRecord {
    /// Row UUID.
    pub id: String,
    /// Monotonic version number.
    pub version: i64,
    /// `applied`, `superseded` or `rejected`.
    pub status: String,
    /// Line diff against the previous applied configuration.
    pub diff: String,
    /// Actor user id, when known.
    pub actor_id: Option<String>,
    /// Actor username (joined from `users`), when known.
    pub actor_username: Option<String>,
    /// When the row was created, RFC 3339.
    pub created_at: String,
    /// When the row was last updated, RFC 3339.
    pub updated_at: String,
    /// Failure reason or apply summary.
    pub status_message: Option<String>,
    /// Generated files written by this apply.
    pub files: Vec<FileHash>,
    /// Version this apply was rolled back/imported from.
    pub source_version: Option<i64>,
    /// Non-secret configuration snapshot (present on details and applied rows).
    pub config_toml: Option<String>,
    /// Secret keys configured when this version was applied.
    pub secret_keys: Vec<String>,
}

/// Drift state of one generated file.
#[derive(Debug, Clone, Serialize)]
pub struct FileDrift {
    /// Generated file path.
    pub path: String,
    /// SHA-256 recorded at apply time.
    pub expected_sha256: String,
    /// Current SHA-256 on disk, `null` when the file is missing/unreadable.
    pub actual_sha256: Option<String>,
    /// Whether the file exists.
    pub exists: bool,
    /// `true` when missing or hash differs.
    pub drift: bool,
}

/// Drift report of the currently applied version.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DriftReport {
    /// Any generated file differs from the recorded hash.
    pub drift: bool,
    /// Per-file detail.
    pub files: Vec<FileDrift>,
}

/// Full settings view used by `GET /api/v1/settings`.
#[derive(Debug, Clone)]
pub struct SettingsSnapshot {
    /// Effective desired configuration including secret values (internal).
    pub desired: Config,
    /// Secret key inventory of the desired state.
    pub desired_secret_keys: Vec<String>,
    /// Latest applied version, if any.
    pub applied_version: Option<i64>,
    /// Whether desired differs from the last applied version.
    pub draft_pending: bool,
    /// Drift of files generated by the last applied version.
    pub drift: DriftReport,
    /// Config keys whose applied change needs a process restart.
    pub needs_restart: Vec<String>,
    /// Latest applied, rejected or superseded attempt metadata.
    pub last_apply: Option<VersionRecord>,
}

/// `POST /api/v1/settings/apply` (and `/import`) result.
#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    /// Keys that were applied to live runtime components.
    pub applied_runtime: Vec<String>,
    /// Keys whose change still needs a restart.
    pub needs_restart: Vec<String>,
    /// Generated files written by this apply.
    pub files: Vec<FileHash>,
    /// Drift after apply (normally false).
    pub drift: DriftReport,
    /// Human readable summary.
    pub message: String,
}

/// Export payload returned by `GET /api/v1/settings/export` and
/// `sentinel config export`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsExport {
    /// Format marker.
    pub format: String,
    /// Export time, RFC 3339.
    pub exported_at: String,
    /// Version whose snapshot was exported, when one exists.
    pub version: Option<i64>,
    /// Sanitized TOML configuration.
    pub config_toml: String,
    /// Secret keys that were configured (names only).
    pub secrets_configured: Vec<String>,
}

// --- runtime hot-apply ----------------------------------------------------

/// In-process runtime state updated by a successful apply.
pub struct SettingsRuntime {
    startup: Arc<Config>,
    applied: ArcSwap<Config>,
    forwarder: Arc<HotAlertForwarder>,
    hooks: RwLock<Option<HotHooks>>,
    pcap: RwLock<Option<PcapRuntimeSettings>>,
    syslog: AsyncMutex<Option<SyslogService>>,
    control: RwLock<Option<Arc<dyn ControlBackend>>>,
    ntp_gate: RwLock<Option<Arc<tokio::sync::Mutex<()>>>>,
    /// Shared per-process AI concurrency gate (global limit 2, per-alert
    /// serialisation).
    ai: Arc<crate::ai::Runtime>,
}

struct HotHooks {
    telemetry: Arc<Telemetry>,
    filter: Option<Arc<dyn AlertFilter>>,
}

type RuntimeHooks = (Arc<Telemetry>, Option<Arc<dyn AlertFilter>>);

/// Swappable syslog forwarder handed to the ClickHouse writer.
///
/// The writer holds this for its whole lifetime, so enabling, disabling or
/// retargeting syslog through `settings/apply` does not need a restart.
#[derive(Default)]
pub struct HotAlertForwarder {
    sender: RwLock<Option<SyslogSender>>,
}

impl HotAlertForwarder {
    fn set(&self, sender: Option<SyslogSender>) {
        *self
            .sender
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = sender;
    }

    /// Current syslog sender, if forwarding is enabled.
    #[must_use]
    pub fn current(&self) -> Option<SyslogSender> {
        self.sender
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl AlertForwarder for HotAlertForwarder {
    fn forward(&self, alert: &crate::ingest::AlertRow) {
        if let Some(sender) = self.current() {
            sender.forward(alert);
        }
    }
}

/// A prepared, infallible runtime activation. Built before the SQLite version
/// transaction so a failure to construct the new syslog service leaves the
/// previous runtime, files and secrets untouched.
pub struct PreparedRuntimeApply {
    config: Config,
    syslog: Option<PreparedSyslog>,
    update_pcap: bool,
}

struct PreparedSyslog {
    service: Option<SyslogService>,
    sender: Option<SyslogSender>,
}

impl SettingsRuntime {
    /// Build runtime state from the configuration the process started with.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            startup: Arc::new(config.clone()),
            applied: ArcSwap::from_pointee(config),
            forwarder: Arc::new(HotAlertForwarder::default()),
            hooks: RwLock::new(None),
            pcap: RwLock::new(None),
            syslog: AsyncMutex::new(None),
            control: RwLock::new(None),
            ntp_gate: RwLock::new(None),
            ai: Arc::new(crate::ai::Runtime::new()),
        }
    }

    /// Attach the privileged control backend used to push NTP changes to the
    /// host during apply/rollback/import.
    pub fn attach_control_backend(&self, backend: Arc<dyn ControlBackend>) {
        *self
            .control
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(backend);
    }

    /// Attach the shared NTP gate used to serialise settings apply with the
    /// system NTP control endpoints. When absent, apply uses a private gate.
    pub fn attach_ntp_gate(&self, gate: Arc<tokio::sync::Mutex<()>>) {
        *self
            .ntp_gate
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(gate);
    }

    fn ntp_gate(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.ntp_gate
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .unwrap_or_else(|| Arc::new(tokio::sync::Mutex::new(())))
    }

    fn control_backend(&self) -> Option<Arc<dyn ControlBackend>> {
        self.control
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Attach the telemetry/filter needed to start a syslog service on apply.
    pub fn enable_hot_runtime(
        &self,
        telemetry: Arc<Telemetry>,
        filter: Option<Arc<dyn AlertFilter>>,
    ) {
        *self
            .hooks
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(HotHooks { telemetry, filter });
    }

    /// Attach PCAP runtime settings so retention/extraction can be hot-updated.
    pub fn attach_pcap_settings(&self, settings: Option<PcapRuntimeSettings>) {
        *self
            .pcap
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = settings;
    }

    /// Effective configuration currently applied in this process.
    #[must_use]
    pub fn applied_config(&self) -> Arc<Config> {
        self.applied.load_full()
    }

    /// Shared forwarder handle for the writer and rule alert sink.
    #[must_use]
    pub fn forwarder(&self) -> Arc<HotAlertForwarder> {
        Arc::clone(&self.forwarder)
    }

    /// Shared AI request concurrency gate.
    #[must_use]
    pub fn ai_runtime(&self) -> Arc<crate::ai::Runtime> {
        Arc::clone(&self.ai)
    }

    /// Acquire the AI request gate for `alert_id`, waiting at most the applied
    /// `ai.timeout_secs`.
    pub async fn acquire_ai(
        &self,
        alert_id: &str,
    ) -> Result<crate::ai::AiPermit, crate::ai::AiError> {
        let timeout = std::time::Duration::from_secs(self.applied_config().ai.timeout_secs.max(1));
        self.ai.acquire(alert_id, timeout).await
    }

    /// Current syslog sender, if forwarding is enabled.
    #[must_use]
    pub fn current_syslog_sender(&self) -> Option<SyslogSender> {
        self.forwarder.current()
    }

    /// Effective capture flows directory of the running extractor/retention
    /// loop. `pcap.flows_dir` changes need a restart, so this stays at the
    /// startup path until the process is restarted.
    #[must_use]
    pub fn pcap_flows_dir(&self) -> PathBuf {
        self.pcap
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map_or_else(
                || crate::pcap::absolute_flows_dir(&self.startup.pcap.flows_dir),
                PcapRuntimeSettings::flows_dir,
            )
    }

    /// Policy of the PCAP tasks actually running in this process. When no
    /// PCAP service is attached (for example `pcap.mode = off`), this falls
    /// back to the startup configuration so non-hot differences from the
    /// applied config still show up as `restart_required`.
    #[must_use]
    pub fn running_pcap_policy(&self) -> PcapRunningPolicy {
        self.pcap
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .map(|settings| settings.running_policy())
            .unwrap_or_else(|| PcapRuntimeSettings::from_config(&self.startup).running_policy())
    }

    fn hooks(&self) -> Option<RuntimeHooks> {
        let guard = self
            .hooks
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .map(|hooks| (Arc::clone(&hooks.telemetry), hooks.filter.clone()))
    }

    /// Start the syslog service for the initial configuration (serve only).
    pub async fn start_initial_syslog(&self, config: &Config) {
        let Some((telemetry, filter)) = self.hooks() else {
            return;
        };
        if !config.syslog.enabled {
            return;
        }
        let Some(service) = SyslogService::start(config, telemetry, filter) else {
            return;
        };
        let sender = service.sender().clone();
        self.forwarder.set(Some(sender));
        *self.syslog.lock().await = Some(service);
    }

    /// Construct the new syslog service (if the syslog section changed) before
    /// any SQLite commit. Returns an error instead of panicking on bad bounds.
    pub fn prepare_apply(
        &self,
        new_config: &Config,
    ) -> Result<PreparedRuntimeApply, SettingsError> {
        let capacity = usize::try_from(new_config.syslog.queue_capacity).map_err(|_| {
            SettingsError::ApplyFailed("syslog.queue_capacity is out of range".to_owned())
        })?;
        if capacity == 0 || capacity > crate::config::MAX_SYSLOG_QUEUE_CAPACITY as usize {
            return Err(SettingsError::ApplyFailed(
                "syslog.queue_capacity is out of range".to_owned(),
            ));
        }
        let previous = self.applied.load_full();
        let syslog_changed = new_config.syslog != previous.syslog;
        let syslog = if syslog_changed {
            match self.hooks() {
                Some((telemetry, filter)) => {
                    if new_config.syslog.enabled {
                        let service = SyslogService::start(new_config, telemetry, filter)
                            .ok_or_else(|| {
                                SettingsError::ApplyFailed(
                                    "cannot construct the syslog sender".to_owned(),
                                )
                            })?;
                        let sender = Some(service.sender().clone());
                        Some(PreparedSyslog {
                            service: Some(service),
                            sender,
                        })
                    } else {
                        Some(PreparedSyslog {
                            service: None,
                            sender: None,
                        })
                    }
                }
                None => None,
            }
        } else {
            None
        };
        let update_pcap = self
            .pcap
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some();
        Ok(PreparedRuntimeApply {
            config: new_config.clone(),
            syslog,
            update_pcap,
        })
    }

    /// Activate a prepared runtime change (infallible after preparation).
    pub async fn commit_apply(&self, plan: PreparedRuntimeApply) {
        if let Some(syslog) = plan.syslog {
            let mut slot = self.syslog.lock().await;
            let old = slot.take();
            self.forwarder.set(syslog.sender);
            *slot = syslog.service;
            drop(slot);
            if let Some(old) = old {
                old.shutdown(SYSLOG_RESTART_GRACE).await;
            }
        }
        if plan.update_pcap
            && let Some(pcap) = self
                .pcap
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        {
            pcap.update(&plan.config);
        }
        self.applied.store(Arc::new(plan.config));
    }

    /// Discard a prepared runtime change that will not be activated.
    pub async fn abort_apply(&self, plan: PreparedRuntimeApply) {
        if let Some(syslog) = plan.syslog
            && let Some(service) = syslog.service
        {
            service
                .shutdown(std::time::Duration::from_millis(100))
                .await;
        }
    }

    /// Apply a validated configuration to hot-swappable components and update
    /// the in-memory applied snapshot.
    pub async fn apply_runtime(&self, new_config: &Config) -> Result<(), SettingsError> {
        let plan = self.prepare_apply(new_config)?;
        self.commit_apply(plan).await;
        Ok(())
    }

    /// Stop and drain the syslog sender at shutdown.
    pub async fn shutdown_syslog(&self, grace: std::time::Duration) {
        self.forwarder.set(None);
        let service = self.syslog.lock().await.take();
        if let Some(service) = service {
            service.shutdown(grace).await;
        }
    }

    /// Whether a hot-classified key has a live runtime hook attached.
    #[must_use]
    pub fn can_hot(&self, key: &str) -> bool {
        if key.starts_with("ntp.") || key.starts_with("ai.") {
            return true;
        }
        if key.starts_with("syslog.") {
            return self
                .hooks
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_some();
        }
        if key.starts_with("pcap.") {
            return self
                .pcap
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_some();
        }
        false
    }

    /// Keys whose applied value differs from process start and need a restart.
    #[must_use]
    pub fn needs_restart(&self) -> Vec<String> {
        let current = self.applied.load_full();
        changed_keys(&self.startup, &current)
            .into_iter()
            .filter(|(key, hot)| !hot || !self.can_hot(key))
            .map(|(key, _)| key.to_owned())
            .collect()
    }

    /// Split keys changed by this apply into runtime-applied and restart-needed.
    pub fn classify_apply(&self, old: &Config, new: &Config) -> (Vec<String>, Vec<String>) {
        let changed = changed_keys(old, new);
        let applied_runtime: Vec<String> = changed
            .iter()
            .filter(|(key, hot)| *hot && self.can_hot(key))
            .map(|(key, _)| (*key).to_owned())
            .collect();
        let current = self.applied.load_full();
        let needs_restart: Vec<String> = changed_keys(&self.startup, &current)
            .into_iter()
            .filter(|(key, hot)| !hot || !self.can_hot(key))
            .map(|(key, _)| key.to_owned())
            .collect();
        (applied_runtime, needs_restart)
    }
}

/// Compare two configurations and return changed keys with a hot flag.
fn changed_keys(old: &Config, new: &Config) -> Vec<(&'static str, bool)> {
    let mut keys = Vec::new();
    macro_rules! check {
        ($key:literal, $hot:expr, $a:expr, $b:expr) => {
            if $a != $b {
                keys.push(($key, $hot));
            }
        };
    }
    check!("server.bind", false, old.server.bind, new.server.bind);
    check!(
        "server.web_root",
        false,
        old.server.web_root,
        new.server.web_root
    );
    check!("sensor.id", false, old.sensor.id, new.sensor.id);
    check!(
        "sensor.interface",
        false,
        old.sensor.interface,
        new.sensor.interface
    );
    check!(
        "sensor.home_net",
        false,
        old.sensor.home_net,
        new.sensor.home_net
    );
    check!(
        "capture.interface",
        false,
        old.capture.interface,
        new.capture.interface
    );
    check!("capture.mode", false, old.capture.mode, new.capture.mode);
    check!(
        "capture.threads",
        false,
        old.capture.threads,
        new.capture.threads
    );
    check!(
        "capture.promisc",
        false,
        old.capture.promisc,
        new.capture.promisc
    );
    check!(
        "capture.ring_dir",
        false,
        old.capture.ring_dir,
        new.capture.ring_dir
    );
    check!(
        "ingest.eve_max_line_bytes",
        false,
        old.ingest.eve_max_line_bytes,
        new.ingest.eve_max_line_bytes
    );
    check!(
        "ingest.queue_capacity",
        false,
        old.ingest.queue_capacity,
        new.ingest.queue_capacity
    );
    check!(
        "ingest.accept_uids",
        false,
        old.ingest.accept_uids,
        new.ingest.accept_uids
    );
    check!(
        "pcap.mode",
        false,
        old.pcap.effective_mode(),
        new.pcap.effective_mode()
    );
    check!("pcap.ring_dir", false, old.pcap.ring_dir, new.pcap.ring_dir);
    check!(
        "pcap.flows_dir",
        false,
        old.pcap.flows_dir,
        new.pcap.flows_dir
    );
    check!(
        "pcap.retention_days",
        true,
        old.pcap.retention_days,
        new.pcap.retention_days
    );
    check!(
        "pcap.max_bytes",
        true,
        old.pcap.max_bytes,
        new.pcap.max_bytes
    );
    check!(
        "pcap.disk_high_watermark",
        true,
        old.pcap.disk_high_watermark,
        new.pcap.disk_high_watermark
    );
    check!(
        "pcap.per_flow_max_bytes",
        true,
        old.pcap.per_flow_max_bytes,
        new.pcap.per_flow_max_bytes
    );
    check!(
        "pcap.extract_before_sec",
        true,
        old.pcap.extract_before_sec,
        new.pcap.extract_before_sec
    );
    check!(
        "pcap.extract_after_sec",
        true,
        old.pcap.extract_after_sec,
        new.pcap.extract_after_sec
    );
    check!(
        "pcap.ring_file_bytes",
        false,
        old.pcap.ring_file_bytes,
        new.pcap.ring_file_bytes
    );
    check!(
        "pcap.ring_max_files",
        false,
        old.pcap.ring_max_files,
        new.pcap.ring_max_files
    );
    check!(
        "pcap.ring_budget_bytes",
        true,
        old.pcap.ring_budget_bytes,
        new.pcap.ring_budget_bytes
    );
    check!(
        "syslog.enabled",
        true,
        old.syslog.enabled,
        new.syslog.enabled
    );
    check!("syslog.host", true, old.syslog.host, new.syslog.host);
    check!("syslog.port", true, old.syslog.port, new.syslog.port);
    check!(
        "syslog.protocol",
        true,
        old.syslog.protocol,
        new.syslog.protocol
    );
    check!(
        "syslog.facility",
        true,
        old.syslog.facility,
        new.syslog.facility
    );
    check!("syslog.tls_ca", true, old.syslog.tls_ca, new.syslog.tls_ca);
    check!(
        "syslog.tls_cert",
        true,
        old.syslog.tls_cert,
        new.syslog.tls_cert
    );
    check!(
        "syslog.tls_key",
        true,
        old.syslog.tls_key,
        new.syslog.tls_key
    );
    check!(
        "syslog.queue_capacity",
        true,
        old.syslog.queue_capacity,
        new.syslog.queue_capacity
    );
    check!(
        "syslog.timeout_ms",
        true,
        old.syslog.timeout_ms,
        new.syslog.timeout_ms
    );
    check!(
        "syslog.alert_url_template",
        true,
        old.syslog.alert_url_template,
        new.syslog.alert_url_template
    );
    check!(
        "syslog.send_test_on_start",
        true,
        old.syslog.send_test_on_start,
        new.syslog.send_test_on_start
    );
    check!(
        "syslog.retry_attempts",
        true,
        old.syslog.retry_attempts,
        new.syslog.retry_attempts
    );
    check!(
        "syslog.retry_backoff_ms",
        true,
        old.syslog.retry_backoff_ms,
        new.syslog.retry_backoff_ms
    );
    check!(
        "auth.session_ttl_minutes",
        false,
        old.auth.session_ttl_minutes,
        new.auth.session_ttl_minutes
    );
    check!(
        "auth.token_ttl_days",
        false,
        old.auth.token_ttl_days,
        new.auth.token_ttl_days
    );
    check!(
        "auth.argon2_memory_kib",
        false,
        old.auth.argon2_memory_kib,
        new.auth.argon2_memory_kib
    );
    check!(
        "auth.argon2_iterations",
        false,
        old.auth.argon2_iterations,
        new.auth.argon2_iterations
    );
    check!(
        "auth.require_auth",
        false,
        old.auth.require_auth,
        new.auth.require_auth
    );
    check!(
        "auth.login_max_attempts",
        false,
        old.auth.login_max_attempts,
        new.auth.login_max_attempts
    );
    check!(
        "auth.login_window_secs",
        false,
        old.auth.login_window_secs,
        new.auth.login_window_secs
    );
    check!(
        "auth.login_lockout_secs",
        false,
        old.auth.login_lockout_secs,
        new.auth.login_lockout_secs
    );
    check!(
        "auth.cookie_secure",
        false,
        old.auth.cookie_secure,
        new.auth.cookie_secure
    );
    check!(
        "auth.trusted_proxies",
        false,
        old.auth.trusted_proxies,
        new.auth.trusted_proxies
    );
    check!(
        "auth.password_min_length",
        false,
        old.auth.password_min_length,
        new.auth.password_min_length
    );
    check!(
        "storage.sqlite.path",
        false,
        old.storage.sqlite.path,
        new.storage.sqlite.path
    );
    check!(
        "storage.clickhouse.url",
        false,
        old.storage.clickhouse.url,
        new.storage.clickhouse.url
    );
    check!(
        "storage.clickhouse.database",
        false,
        old.storage.clickhouse.database,
        new.storage.clickhouse.database
    );
    check!(
        "storage.clickhouse.user",
        false,
        old.storage.clickhouse.user,
        new.storage.clickhouse.user
    );
    check!(
        "storage.clickhouse.password",
        false,
        old.storage.clickhouse.password,
        new.storage.clickhouse.password
    );
    check!(
        "storage.clickhouse.flush_interval_ms",
        false,
        old.storage.clickhouse.flush_interval_ms,
        new.storage.clickhouse.flush_interval_ms
    );
    check!(
        "storage.clickhouse.flush_max_rows",
        false,
        old.storage.clickhouse.flush_max_rows,
        new.storage.clickhouse.flush_max_rows
    );
    check!(
        "storage.clickhouse.spool_max_bytes",
        false,
        old.storage.clickhouse.spool_max_bytes,
        new.storage.clickhouse.spool_max_bytes
    );
    check!(
        "storage.clickhouse.spool_max_files",
        false,
        old.storage.clickhouse.spool_max_files,
        new.storage.clickhouse.spool_max_files
    );
    check!(
        "storage.clickhouse.operation_timeout_ms",
        false,
        old.storage.clickhouse.operation_timeout_ms,
        new.storage.clickhouse.operation_timeout_ms
    );
    check!(
        "storage.clickhouse.spool_dir",
        false,
        old.storage.clickhouse.spool_dir,
        new.storage.clickhouse.spool_dir
    );
    check!(
        "paths.data_dir",
        false,
        old.paths.data_dir,
        new.paths.data_dir
    );
    check!("paths.log_dir", false, old.paths.log_dir, new.paths.log_dir);
    check!("paths.run_dir", false, old.paths.run_dir, new.paths.run_dir);
    check!(
        "paths.pcap_dir",
        false,
        old.paths.pcap_dir,
        new.paths.pcap_dir
    );
    check!(
        "suricata.binary",
        false,
        old.suricata.binary,
        new.suricata.binary
    );
    check!(
        "suricata.eve_socket",
        false,
        old.suricata.eve_socket,
        new.suricata.eve_socket
    );
    check!(
        "suricata.socket_group",
        false,
        old.suricata.socket_group,
        new.suricata.socket_group
    );
    check!(
        "suricata.command_socket",
        false,
        old.suricata.command_socket,
        new.suricata.command_socket
    );
    check!(
        "suricata.config_path",
        false,
        old.suricata.config_path,
        new.suricata.config_path
    );
    check!(
        "suricata.reload_command",
        false,
        old.suricata.reload_command,
        new.suricata.reload_command
    );
    check!("geoip.dir", false, old.geoip.dir, new.geoip.dir);
    check!("geoip.enabled", false, old.geoip.enabled, new.geoip.enabled);
    check!(
        "geoip.warning_days",
        false,
        old.geoip.warning_days,
        new.geoip.warning_days
    );
    check!("rules.enabled", false, old.rules.enabled, new.rules.enabled);
    check!(
        "rules.sources_dir",
        false,
        old.rules.sources_dir,
        new.rules.sources_dir
    );
    check!(
        "rules.rules_dir",
        false,
        old.rules.rules_dir,
        new.rules.rules_dir
    );
    check!(
        "rules.staging_dir",
        false,
        old.rules.staging_dir,
        new.rules.staging_dir
    );
    check!(
        "rules.overrides_dir",
        false,
        old.rules.overrides_dir,
        new.rules.overrides_dir
    );
    check!(
        "rules.daily_at",
        false,
        old.rules.daily_at,
        new.rules.daily_at
    );
    check!(
        "rules.timezone",
        false,
        old.rules.timezone,
        new.rules.timezone
    );
    check!(
        "rules.max_versions",
        false,
        old.rules.max_versions,
        new.rules.max_versions
    );
    check!(
        "rules.max_failed_rules",
        false,
        old.rules.max_failed_rules,
        new.rules.max_failed_rules
    );
    check!(
        "rules.check_timeout_ms",
        false,
        old.rules.check_timeout_ms,
        new.rules.check_timeout_ms
    );
    check!(
        "rules.jitter_secs",
        false,
        old.rules.jitter_secs,
        new.rules.jitter_secs
    );
    check!(
        "rules.min_rules_ratio",
        false,
        old.rules.min_rules_ratio,
        new.rules.min_rules_ratio
    );
    check!(
        "rules.reload_settle_ms",
        false,
        old.rules.reload_settle_ms,
        new.rules.reload_settle_ms
    );
    check!(
        "rules.reload_timeout_ms",
        false,
        old.rules.reload_timeout_ms,
        new.rules.reload_timeout_ms
    );
    check!(
        "rules.allow_insecure_http",
        false,
        old.rules.allow_insecure_http,
        new.rules.allow_insecure_http
    );
    check!("rules.sources", false, old.rules.sources, new.rules.sources);
    check!(
        "behavior.enabled",
        false,
        old.behavior.enabled,
        new.behavior.enabled
    );
    check!(
        "behavior.interval_secs",
        false,
        old.behavior.interval_secs,
        new.behavior.interval_secs
    );
    check!(
        "behavior.lookback_secs",
        false,
        old.behavior.lookback_secs,
        new.behavior.lookback_secs
    );
    check!(
        "behavior.cooldown_secs",
        false,
        old.behavior.cooldown_secs,
        new.behavior.cooldown_secs
    );
    check!(
        "behavior.query_timeout_ms",
        false,
        old.behavior.query_timeout_ms,
        new.behavior.query_timeout_ms
    );
    check!(
        "behavior.max_alerts_per_run",
        false,
        old.behavior.max_alerts_per_run,
        new.behavior.max_alerts_per_run
    );
    check!(
        "behavior.beacon_enabled",
        false,
        old.behavior.beacon_enabled,
        new.behavior.beacon_enabled
    );
    check!(
        "behavior.beacon_min_connections",
        false,
        old.behavior.beacon_min_connections,
        new.behavior.beacon_min_connections
    );
    check!(
        "behavior.beacon_max_jitter",
        false,
        old.behavior.beacon_max_jitter,
        new.behavior.beacon_max_jitter
    );
    check!(
        "behavior.dns_tunnel_enabled",
        false,
        old.behavior.dns_tunnel_enabled,
        new.behavior.dns_tunnel_enabled
    );
    check!(
        "behavior.dns_tunnel_min_queries",
        false,
        old.behavior.dns_tunnel_min_queries,
        new.behavior.dns_tunnel_min_queries
    );
    check!(
        "behavior.dns_tunnel_min_entropy",
        false,
        old.behavior.dns_tunnel_min_entropy,
        new.behavior.dns_tunnel_min_entropy
    );
    check!(
        "behavior.mining_enabled",
        false,
        old.behavior.mining_enabled,
        new.behavior.mining_enabled
    );
    check!(
        "behavior.mining_min_connections",
        false,
        old.behavior.mining_min_connections,
        new.behavior.mining_min_connections
    );
    check!(
        "behavior.discovery_scan_enabled",
        false,
        old.behavior.discovery_scan_enabled,
        new.behavior.discovery_scan_enabled
    );
    check!(
        "behavior.scan_min_ports",
        false,
        old.behavior.scan_min_ports,
        new.behavior.scan_min_ports
    );
    check!(
        "behavior.scan_min_hosts",
        false,
        old.behavior.scan_min_hosts,
        new.behavior.scan_min_hosts
    );
    check!(
        "behavior.scan_window_secs",
        false,
        old.behavior.scan_window_secs,
        new.behavior.scan_window_secs
    );
    check!(
        "behavior.new_domain_enabled",
        false,
        old.behavior.new_domain_enabled,
        new.behavior.new_domain_enabled
    );
    check!(
        "behavior.new_asn_enabled",
        false,
        old.behavior.new_asn_enabled,
        new.behavior.new_asn_enabled
    );
    check!(
        "behavior.new_fingerprint_enabled",
        false,
        old.behavior.new_fingerprint_enabled,
        new.behavior.new_fingerprint_enabled
    );
    check!(
        "behavior.self_signed_enabled",
        false,
        old.behavior.self_signed_enabled,
        new.behavior.self_signed_enabled
    );
    check!(
        "behavior.exfil_enabled",
        false,
        old.behavior.exfil_enabled,
        new.behavior.exfil_enabled
    );
    check!(
        "behavior.exfil_min_duration_secs",
        false,
        old.behavior.exfil_min_duration_secs,
        new.behavior.exfil_min_duration_secs
    );
    check!(
        "behavior.exfil_min_bytes",
        false,
        old.behavior.exfil_min_bytes,
        new.behavior.exfil_min_bytes
    );
    check!(
        "behavior.exfil_min_ratio",
        false,
        old.behavior.exfil_min_ratio,
        new.behavior.exfil_min_ratio
    );
    check!(
        "behavior.baseline_seed_window_secs",
        false,
        old.behavior.baseline_seed_window_secs,
        new.behavior.baseline_seed_window_secs
    );
    check!(
        "anomaly.enabled",
        false,
        old.anomaly.enabled,
        new.anomaly.enabled
    );
    check!(
        "anomaly.decode_enabled",
        false,
        old.anomaly.decode_enabled,
        new.anomaly.decode_enabled
    );
    check!(
        "anomaly.stream_enabled",
        false,
        old.anomaly.stream_enabled,
        new.anomaly.stream_enabled
    );
    check!(
        "anomaly.applayer_enabled",
        false,
        old.anomaly.applayer_enabled,
        new.anomaly.applayer_enabled
    );
    check!(
        "anomaly.ignore_events",
        false,
        old.anomaly.ignore_events,
        new.anomaly.ignore_events
    );
    check!(
        "anomaly.dedupe_window_secs",
        false,
        old.anomaly.dedupe_window_secs,
        new.anomaly.dedupe_window_secs
    );
    check!(
        "anomaly.max_alerts_per_minute",
        false,
        old.anomaly.max_alerts_per_minute,
        new.anomaly.max_alerts_per_minute
    );
    check!("ai.enabled", true, old.ai.enabled, new.ai.enabled);
    check!("ai.base_url", true, old.ai.base_url, new.ai.base_url);
    check!("ai.model", true, old.ai.model, new.ai.model);
    check!("ai.api_key", true, old.ai.api_key, new.ai.api_key);
    check!(
        "ai.timeout_secs",
        true,
        old.ai.timeout_secs,
        new.ai.timeout_secs
    );
    check!(
        "ai.max_output_tokens",
        true,
        old.ai.max_output_tokens,
        new.ai.max_output_tokens
    );
    check!("ntp.enabled", true, old.ntp.enabled, new.ntp.enabled);
    check!("ntp.servers", true, old.ntp.servers, new.ntp.servers);
    check!(
        "doctor.min_free_bytes",
        false,
        old.doctor.min_free_bytes,
        new.doctor.min_free_bytes
    );
    check!(
        "doctor.required_kernel_major",
        false,
        old.doctor.required_kernel_major,
        new.doctor.required_kernel_major
    );
    keys
}

// --- files ----------------------------------------------------------------

struct FileTransaction {
    backups: Vec<(PathBuf, Option<Vec<u8>>, bool)>,
    temps: Vec<PathBuf>,
}

impl FileTransaction {
    fn rollback(&mut self) {
        for temp in self.temps.drain(..) {
            let _ = fs::remove_file(temp);
        }
        for (path, previous, replaced) in self.backups.drain(..).rev() {
            if replaced && let Err(err) = restore_file(&path, previous.as_deref(), false) {
                warn!(
                    target: "sentinel::settings",
                    "cannot restore {} during rollback: {err}",
                    path.display()
                );
            }
        }
    }

    fn commit(mut self) {
        self.backups.clear();
    }
}

impl Drop for FileTransaction {
    fn drop(&mut self) {
        if !self.backups.is_empty() {
            self.rollback();
        }
        for temp in self.temps.drain(..) {
            let _ = fs::remove_file(temp);
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

fn json_pretty<T: Serialize>(value: &T) -> Result<Vec<u8>, SettingsError> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|err| internal(format!("cannot render generated config: {err}")))?;
    text.push('\n');
    Ok(text.into_bytes())
}

/// Reject any change to keys that are fixed at process/bootstrap time and
/// must come from the configuration file, never from SQLite desired state.
fn ensure_bootstrap_unchanged(
    candidate: &Config,
    file_config: &Config,
) -> Result<(), SettingsError> {
    let mut diffs: Vec<&'static str> = Vec::new();
    macro_rules! check {
        ($key:literal, $a:expr, $b:expr) => {
            if $a != $b {
                diffs.push($key);
            }
        };
    }
    check!(
        "server.bind",
        candidate.server.bind,
        file_config.server.bind
    );
    check!(
        "server.web_root",
        candidate.server.web_root,
        file_config.server.web_root
    );
    check!(
        "paths.data_dir",
        candidate.paths.data_dir,
        file_config.paths.data_dir
    );
    check!(
        "paths.log_dir",
        candidate.paths.log_dir,
        file_config.paths.log_dir
    );
    check!(
        "paths.run_dir",
        candidate.paths.run_dir,
        file_config.paths.run_dir
    );
    check!(
        "paths.pcap_dir",
        candidate.paths.pcap_dir,
        file_config.paths.pcap_dir
    );
    check!(
        "storage.sqlite.path",
        candidate.storage.sqlite.path,
        file_config.storage.sqlite.path
    );
    check!(
        "suricata.binary",
        candidate.suricata.binary,
        file_config.suricata.binary
    );
    check!(
        "suricata.eve_socket",
        candidate.suricata.eve_socket,
        file_config.suricata.eve_socket
    );
    check!(
        "suricata.socket_group",
        candidate.suricata.socket_group,
        file_config.suricata.socket_group
    );
    check!(
        "suricata.command_socket",
        candidate.suricata.command_socket,
        file_config.suricata.command_socket
    );
    check!(
        "suricata.config_path",
        candidate.suricata.config_path,
        file_config.suricata.config_path
    );
    check!(
        "suricata.reload_command",
        candidate.suricata.reload_command,
        file_config.suricata.reload_command
    );
    check!("doctor", candidate.doctor, file_config.doctor);
    if let Some(key) = diffs.first() {
        return Err(SettingsError::InvalidField {
            field: (*key).to_owned(),
            message: format!(
                "{key} is a bootstrap-only key and cannot be changed through settings"
            ),
        });
    }
    Ok(())
}

/// Canonicalize and confine every generated file to the controlled
/// `paths.run_dir` / `paths.data_dir/generated` directories. Symlink targets,
/// non-regular targets and paths that escape the roots are rejected.
fn normalize_generated_targets(
    files: Vec<(PathBuf, Vec<u8>)>,
    config: &Config,
) -> Result<Vec<(PathBuf, Vec<u8>)>, SettingsError> {
    fs::create_dir_all(&config.paths.run_dir).map_err(|err| {
        SettingsError::ApplyFailed(format!(
            "cannot create run_dir {}: {err}",
            config.paths.run_dir.display()
        ))
    })?;
    let run_root = fs::canonicalize(&config.paths.run_dir).map_err(|err| {
        SettingsError::ApplyFailed(format!(
            "cannot resolve run_dir {}: {err}",
            config.paths.run_dir.display()
        ))
    })?;
    let generated_root = config.paths.data_dir.join("generated");
    SecretStore::ensure_private_dir(&generated_root).map_err(SettingsError::ApplyFailed)?;
    let generated_root = fs::canonicalize(&generated_root).map_err(|err| {
        SettingsError::ApplyFailed(format!(
            "cannot resolve generated dir {}: {err}",
            generated_root.display()
        ))
    })?;

    let mut normalized = Vec::with_capacity(files.len());
    for (target, content) in files {
        if target.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        }) {
            return Err(SettingsError::ApplyFailed(
                "generated file path contains a traversal component".to_owned(),
            ));
        }
        let file_name = target
            .file_name()
            .ok_or_else(|| SettingsError::ApplyFailed("generated file has no name".to_owned()))?
            .to_string_lossy()
            .into_owned();
        let canonical = if target == config.paths.run_dir.join("suricata.yaml") {
            run_root.join(&file_name)
        } else if target.parent() == Some(config.paths.data_dir.join("generated").as_path()) {
            generated_root.join(&file_name)
        } else {
            return Err(SettingsError::ApplyFailed(format!(
                "generated file {} is outside the controlled directories",
                target.display()
            )));
        };
        if canonical.parent() != Some(run_root.as_path())
            && canonical.parent() != Some(generated_root.as_path())
        {
            return Err(SettingsError::ApplyFailed(
                "generated file resolved outside the controlled directories".to_owned(),
            ));
        }
        match fs::symlink_metadata(&canonical) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(SettingsError::ApplyFailed(format!(
                    "refusing to overwrite {}: exists and is not a regular file",
                    canonical.display()
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(SettingsError::ApplyFailed(format!(
                    "cannot inspect {}: {err}",
                    canonical.display()
                )));
            }
        }
        normalized.push((canonical, content));
    }
    Ok(normalized)
}

fn generated_files(config: &Config) -> Result<Vec<(PathBuf, Vec<u8>)>, SettingsError> {
    let mut files = Vec::new();

    let log_dir = config.paths.log_dir.join("suricata-log");
    fs::create_dir_all(&log_dir).map_err(|err| {
        SettingsError::ApplyFailed(format!("cannot create {}: {err}", log_dir.display()))
    })?;
    let suricata = crate::cli::render_suricata_yaml(config).map_err(|err| {
        SettingsError::ApplyFailed(format!("cannot render suricata.yaml: {err:#}"))
    })?;
    files.push((
        config.paths.run_dir.join("suricata.yaml"),
        suricata.into_bytes(),
    ));

    let generated_dir = config.paths.data_dir.join("generated");
    let rule_path = config.rules.rules_dir.join("current");
    let rules_include = format!(
        "# Generated by Sentinel settings apply; do not edit.\ndefault-rule-path: {}\nrule-files:\n  - sentinel.rules\n",
        crate::cli::yaml_string(&rule_path.display().to_string())
    );
    files.push((
        generated_dir.join("rules-include.yaml"),
        rules_include.into_bytes(),
    ));

    #[derive(Serialize)]
    struct RetentionPolicy<'a> {
        mode: &'a str,
        flows_dir: String,
        retention_days: u32,
        max_bytes: u64,
        disk_high_watermark: f64,
        per_flow_max_bytes: u64,
        extract_before_sec: u32,
        extract_after_sec: u32,
        enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        ring_dir: Option<&'a str>,
        effective_ring_dir: String,
        ring_cleanup_enabled: bool,
        ring_file_bytes: u64,
        ring_max_files: u32,
        ring_budget_bytes: u64,
    }
    let effective_mode = config.pcap.effective_mode();
    let ring = config
        .pcap
        .ring_dir
        .as_ref()
        .map(|path| path.to_string_lossy());
    let retention = RetentionPolicy {
        mode: effective_mode.as_str(),
        flows_dir: config.pcap.flows_dir.display().to_string(),
        retention_days: config.pcap.retention_days,
        max_bytes: config.pcap.max_bytes,
        disk_high_watermark: config.pcap.disk_high_watermark,
        per_flow_max_bytes: config.pcap.per_flow_max_bytes,
        extract_before_sec: config.pcap.extract_before_sec,
        extract_after_sec: config.pcap.extract_after_sec,
        enabled: effective_mode != PcapMode::Off,
        ring_dir: ring.as_deref(),
        effective_ring_dir: config.pcap_ring_dir().display().to_string(),
        ring_cleanup_enabled: effective_mode == PcapMode::All,
        ring_file_bytes: config.pcap.ring_file_bytes,
        ring_max_files: config.pcap.ring_max_files,
        ring_budget_bytes: config.pcap.ring_budget_bytes,
    };
    files.push((
        generated_dir.join("retention-policy.json"),
        json_pretty(&retention)?,
    ));

    #[derive(Serialize)]
    struct SyslogFile<'a> {
        enabled: bool,
        host: &'a str,
        port: u16,
        protocol: &'a str,
        facility: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_ca: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_cert: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_key: Option<String>,
        queue_capacity: u64,
        timeout_ms: u64,
        alert_url_template: &'a str,
        send_test_on_start: bool,
        retry_attempts: u32,
        retry_backoff_ms: u64,
    }
    let syslog = SyslogFile {
        enabled: config.syslog.enabled,
        host: &config.syslog.host,
        port: config.syslog.port,
        protocol: config.syslog.protocol.as_str(),
        facility: syslog_facility_name(config.syslog.facility),
        tls_ca: config
            .syslog
            .tls_ca
            .as_ref()
            .map(|path| path.display().to_string()),
        tls_cert: config
            .syslog
            .tls_cert
            .as_ref()
            .map(|path| path.display().to_string()),
        tls_key: config
            .syslog
            .tls_key
            .as_ref()
            .map(|path| path.display().to_string()),
        queue_capacity: config.syslog.queue_capacity,
        timeout_ms: config.syslog.timeout_ms,
        alert_url_template: &config.syslog.alert_url_template,
        send_test_on_start: config.syslog.send_test_on_start,
        retry_attempts: config.syslog.retry_attempts,
        retry_backoff_ms: config.syslog.retry_backoff_ms,
    };
    files.push((generated_dir.join("syslog.json"), json_pretty(&syslog)?));

    let sanitized = sanitized_config(config)
        .to_toml_string()
        .map_err(|err| SettingsError::ApplyFailed(format!("cannot render sentinel.toml: {err}")))?;
    files.push((generated_dir.join("sentinel.toml"), sanitized.into_bytes()));

    normalize_generated_targets(files, config)
}

fn write_generated_files(files: Vec<(PathBuf, Vec<u8>)>) -> Result<FileTransaction, String> {
    let mut prepared: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (target, content) in &files {
        let parent = target
            .parent()
            .ok_or_else(|| format!("{} has no parent directory", target.display()))?;
        fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
        let name = target
            .file_name()
            .ok_or_else(|| format!("{} has no file name", target.display()))?
            .to_string_lossy()
            .into_owned();
        let tmp = target.with_file_name(format!(".{name}.tmp-{}", uuid::Uuid::new_v4()));
        let write_result = (|| -> Result<(), String> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|err| format!("cannot create temporary generated file: {err}"))?;
            file.write_all(content)
                .and_then(|()| file.sync_all())
                .map_err(|err| format!("cannot write temporary generated file: {err}"))?;
            drop(file);
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .map_err(|err| format!("cannot restrict generated file permissions: {err}"))
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp);
            cleanup_temps(&prepared);
            return Err(err);
        }
        prepared.push((target.clone(), tmp));
    }

    // Capture previous contents and reject non-file/symlink targets before
    // renaming anything.
    let mut backups = Vec::new();
    for (target, _) in &prepared {
        match fs::symlink_metadata(target) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
                let bytes = match fs::read(target) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        cleanup_temps(&prepared);
                        return Err(format!("cannot read existing generated file: {err}"));
                    }
                };
                backups.push((target.clone(), Some(bytes), false));
            }
            Ok(_) => {
                cleanup_temps(&prepared);
                return Err(format!(
                    "refusing to overwrite {}: exists and is not a regular file",
                    target.display()
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                backups.push((target.clone(), None, false));
            }
            Err(err) => {
                cleanup_temps(&prepared);
                return Err(format!("cannot inspect {}: {err}", target.display()));
            }
        }
    }

    let mut tx = FileTransaction {
        backups,
        temps: prepared.iter().map(|(_, tmp)| tmp.clone()).collect(),
    };
    for (index, (target, tmp)) in prepared.into_iter().enumerate() {
        if let Err(err) = fs::rename(&tmp, &target) {
            tx.rollback();
            return Err(format!(
                "cannot move {} into place: {err}",
                target.display()
            ));
        }
        if let Some(entry) = tx.backups.get_mut(index) {
            entry.2 = true;
        }
    }
    tx.temps.clear();
    Ok(tx)
}

fn cleanup_temps(prepared: &[(PathBuf, PathBuf)]) {
    for (_, tmp) in prepared {
        let _ = fs::remove_file(tmp);
    }
}

/// Write files, commit secrets and record a version in one coordinated apply.
#[allow(clippy::too_many_arguments)]
async fn apply_prepared(
    pool: &SqlitePool,
    store: &SecretStore,
    runtime: &SettingsRuntime,
    file_config: &Config,
    candidate: &Config,
    candidate_toml: &str,
    candidate_keys: &[String],
    previous_toml: &str,
    previous_keys: &[String],
    actor_id: Option<&str>,
    source_version: Option<i64>,
    regenerate: bool,
    extra_notes: &[String],
) -> Result<ApplyOutcome, SettingsError> {
    let previous_effective = runtime.applied_config();
    let mut notes = secret_change_notes(store, previous_keys, candidate_keys);
    notes.extend(extra_notes.iter().cloned());
    if regenerate {
        notes.push("# regenerate requested".to_owned());
    }
    let diff = build_diff(previous_toml, candidate_toml, &notes);

    if let Err(err) = candidate.validate() {
        let error = config_validation_error(err);
        let summary = "candidate configuration failed validation";
        fail_apply(
            pool,
            store,
            candidate_toml,
            candidate_keys,
            previous_toml,
            previous_keys,
            &diff,
            actor_id,
            source_version,
            summary,
        )
        .await;
        return Err(error);
    }
    if let Err(err) = ensure_bootstrap_unchanged(candidate, file_config) {
        let summary = "bootstrap-only keys cannot be changed through settings";
        fail_apply(
            pool,
            store,
            candidate_toml,
            candidate_keys,
            previous_toml,
            previous_keys,
            &diff,
            actor_id,
            source_version,
            summary,
        )
        .await;
        return Err(err);
    }

    let keys_json = match encode_secret_keys(candidate_keys) {
        Ok(value) => value,
        Err(err) => {
            let detail = err.to_string();
            warn!(target: "sentinel::settings", "cannot encode secret key list: {detail}");
            let summary = "cannot record secret key list";
            fail_apply(
                pool,
                store,
                candidate_toml,
                candidate_keys,
                previous_toml,
                previous_keys,
                &diff,
                actor_id,
                source_version,
                summary,
            )
            .await;
            return Err(SettingsError::ApplyFailed(summary.to_owned()));
        }
    };

    let files = match generated_files(candidate) {
        Ok(files) => files,
        Err(err) => {
            warn!(target: "sentinel::settings", "cannot generate runtime files: {err}");
            let summary = "cannot generate runtime configuration files";
            fail_apply(
                pool,
                store,
                candidate_toml,
                candidate_keys,
                previous_toml,
                previous_keys,
                &diff,
                actor_id,
                source_version,
                summary,
            )
            .await;
            return Err(SettingsError::ApplyFailed(summary.to_owned()));
        }
    };
    let hashes: Vec<FileHash> = files
        .iter()
        .map(|(path, content)| FileHash {
            path: path.display().to_string(),
            sha256: sha256_hex(content),
        })
        .collect();

    let mut file_tx = match write_generated_files(files) {
        Ok(tx) => tx,
        Err(detail) => {
            warn!(target: "sentinel::settings", "cannot install generated files: {detail}");
            let summary = "cannot install generated configuration files";
            fail_apply(
                pool,
                store,
                candidate_toml,
                candidate_keys,
                previous_toml,
                previous_keys,
                &diff,
                actor_id,
                source_version,
                summary,
            )
            .await;
            return Err(SettingsError::ApplyFailed(summary.to_owned()));
        }
    };

    let secret_commit = match store.commit(previous_keys, candidate_keys) {
        Ok(commit) => commit,
        Err(detail) => {
            warn!(target: "sentinel::settings", "cannot commit secrets: {detail}");
            file_tx.rollback();
            let summary = "cannot update stored secrets";
            fail_apply(
                pool,
                store,
                candidate_toml,
                candidate_keys,
                previous_toml,
                previous_keys,
                &diff,
                actor_id,
                source_version,
                summary,
            )
            .await;
            return Err(SettingsError::ApplyFailed(summary.to_owned()));
        }
    };

    let plan = match runtime.prepare_apply(candidate) {
        Ok(plan) => plan,
        Err(err) => {
            warn!(target: "sentinel::settings", "cannot prepare runtime activation: {err}");
            secret_commit.rollback();
            file_tx.rollback();
            let summary = "cannot prepare runtime configuration";
            fail_apply(
                pool,
                store,
                candidate_toml,
                candidate_keys,
                previous_toml,
                previous_keys,
                &diff,
                actor_id,
                source_version,
                summary,
            )
            .await;
            return Err(SettingsError::ApplyFailed(summary.to_owned()));
        }
    };

    let files_json = match serde_json::to_string(&hashes) {
        Ok(value) => value,
        Err(err) => {
            warn!(target: "sentinel::settings", "cannot encode generated file list: {err}");
            secret_commit.rollback();
            file_tx.rollback();
            runtime.abort_apply(plan).await;
            let summary = "cannot record generated file hashes";
            fail_apply(
                pool,
                store,
                candidate_toml,
                candidate_keys,
                previous_toml,
                previous_keys,
                &diff,
                actor_id,
                source_version,
                summary,
            )
            .await;
            return Err(SettingsError::ApplyFailed(summary.to_owned()));
        }
    };
    let ntp_backend = runtime.control_backend();
    let ntp_gate = runtime.ntp_gate();
    let ntp_guard = ntp_gate.lock().await;
    let mut host_ntp_applied = false;
    if previous_effective.ntp != candidate.ntp {
        let host_result = match ntp_backend.as_ref() {
            Some(backend) => {
                backend
                    .apply_ntp(candidate.ntp.enabled, &candidate.ntp.servers)
                    .await
            }
            None => Err(ControlError::Unavailable(
                "service control channel is not available".to_owned(),
            )),
        };
        match host_result {
            Ok(()) => host_ntp_applied = true,
            Err(err) => {
                let reason = match err {
                    ControlError::Busy => "service control is busy".to_owned(),
                    ControlError::Unavailable(message) | ControlError::Failed(message) => {
                        sanitize_message(&message)
                    }
                };
                warn!(
                    target: "sentinel::settings",
                    "cannot apply NTP configuration on the host: {reason}"
                );
                secret_commit.rollback();
                file_tx.rollback();
                runtime.abort_apply(plan).await;
                let summary = format!("cannot apply NTP configuration on the host: {reason}");
                fail_apply(
                    pool,
                    store,
                    candidate_toml,
                    candidate_keys,
                    previous_toml,
                    previous_keys,
                    &diff,
                    actor_id,
                    source_version,
                    &summary,
                )
                .await;
                return Err(SettingsError::HostControl(reason));
            }
        }
    }
    let now = timestamp();
    let db_result: Result<i64, String> = async {
        let mut db_tx = pool.begin().await.map_err(|err| err.to_string())?;
        let version: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) + 1 FROM config_versions")
                .fetch_one(&mut *db_tx)
                .await
                .map_err(|err| err.to_string())?;
        sqlx::query(
            "UPDATE config_versions SET status = 'superseded', updated_at = ? \
             WHERE status = 'applied'",
        )
        .bind(&now)
        .execute(&mut *db_tx)
        .await
        .map_err(|err| err.to_string())?;
        sqlx::query(
            "INSERT INTO config_versions \
             (id, version, diff, status, actor_id, created_at, updated_at, \
              config_toml, secret_keys, status_message, files, source_version) \
             VALUES (?, ?, ?, 'applied', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(version)
        .bind(&diff)
        .bind(actor_id)
        .bind(&now)
        .bind(&now)
        .bind(candidate_toml)
        .bind(&keys_json)
        .bind("applied")
        .bind(&files_json)
        .bind(source_version)
        .execute(&mut *db_tx)
        .await
        .map_err(|err| err.to_string())?;
        sqlx::query(
            "UPDATE settings_desired \
             SET config_toml = ?, secret_keys = ?, updated_by = ?, updated_at = ? \
             WHERE id = 1",
        )
        .bind(candidate_toml)
        .bind(&keys_json)
        .bind(actor_id)
        .bind(&now)
        .execute(&mut *db_tx)
        .await
        .map_err(|err| err.to_string())?;
        db_tx.commit().await.map_err(|err| err.to_string())?;
        Ok(version)
    }
    .await;

    let version = match db_result {
        Ok(version) => version,
        Err(detail) => {
            let mut summary = "cannot record configuration version".to_owned();
            if host_ntp_applied {
                let rollback = match ntp_backend.as_ref() {
                    Some(backend) => {
                        backend
                            .apply_ntp(
                                previous_effective.ntp.enabled,
                                &previous_effective.ntp.servers,
                            )
                            .await
                    }
                    None => Err(ControlError::Unavailable(
                        "service control channel is not available".to_owned(),
                    )),
                };
                match rollback {
                    Ok(()) => {
                        info!(
                            target: "sentinel::settings",
                            "rolled back host NTP configuration after version commit failure"
                        );
                        summary.push_str(" (host NTP rolled back)");
                    }
                    Err(err) => {
                        let reason = match err {
                            ControlError::Busy => "service control is busy".to_owned(),
                            ControlError::Unavailable(message) | ControlError::Failed(message) => {
                                sanitize_message(&message)
                            }
                        };
                        warn!(
                            target: "sentinel::settings",
                            "cannot roll back host NTP configuration after version commit failure: {reason}"
                        );
                        summary.push_str(" (host NTP rollback failed)");
                    }
                }
            }
            warn!(target: "sentinel::settings", "cannot record configuration version: {detail}");
            secret_commit.rollback();
            file_tx.rollback();
            runtime.abort_apply(plan).await;
            fail_apply(
                pool,
                store,
                candidate_toml,
                candidate_keys,
                previous_toml,
                previous_keys,
                &diff,
                actor_id,
                source_version,
                &summary,
            )
            .await;
            return Err(SettingsError::ApplyFailed(summary));
        }
    };

    // Only after the SQLite commit succeeded: keep files/secrets, remove
    // pending markers and activate the prepared runtime.
    secret_commit.disarm();
    file_tx.commit();
    store.discard_pending();
    runtime.commit_apply(plan).await;
    drop(ntp_guard);

    let (applied_runtime, needs_restart) = runtime.classify_apply(&previous_effective, candidate);
    let drift = drift_for_files(&hashes);
    info!(
        target: "sentinel::settings",
        "applied configuration version {version} ({} generated files)",
        hashes.len()
    );
    Ok(ApplyOutcome {
        applied_runtime,
        needs_restart,
        files: hashes,
        drift,
        message: "configuration applied".to_owned(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn fail_apply(
    pool: &SqlitePool,
    store: &SecretStore,
    candidate_toml: &str,
    candidate_keys: &[String],
    previous_toml: &str,
    previous_keys: &[String],
    diff: &str,
    actor_id: Option<&str>,
    source_version: Option<i64>,
    message: &str,
) {
    store.discard_pending();
    let previous_keys_json = encode_secret_keys(previous_keys).unwrap_or_else(|_| "[]".to_owned());
    let candidate_keys_json =
        encode_secret_keys(candidate_keys).unwrap_or_else(|_| "[]".to_owned());
    let now = timestamp();
    let recorded = async {
        let mut tx = pool.begin().await?;
        let version: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) + 1 FROM config_versions")
                .fetch_one(&mut *tx)
                .await?;
        sqlx::query(
            "INSERT INTO config_versions \
             (id, version, diff, status, actor_id, created_at, updated_at, \
              config_toml, secret_keys, status_message, source_version) \
             VALUES (?, ?, ?, 'rejected', ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(version)
        .bind(diff)
        .bind(actor_id)
        .bind(&now)
        .bind(&now)
        .bind(candidate_toml)
        .bind(&candidate_keys_json)
        .bind(message)
        .bind(source_version)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE settings_desired \
             SET config_toml = ?, secret_keys = ?, updated_by = ?, updated_at = ? \
             WHERE id = 1",
        )
        .bind(previous_toml)
        .bind(&previous_keys_json)
        .bind(actor_id)
        .bind(&now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok::<_, sqlx::Error>(version)
    }
    .await;
    match recorded {
        Ok(version) => warn!(
            target: "sentinel::settings",
            "configuration apply rejected as version {version}: {message}"
        ),
        Err(err) => {
            warn!(target: "sentinel::settings", "cannot record rejected configuration version: {err}");
            // Even if recording the rejected row failed, restore desired state
            // so SQLite does not claim a failed configuration is configured.
            let _ = sqlx::query(
                "UPDATE settings_desired \
                 SET config_toml = ?, secret_keys = ?, updated_by = ?, updated_at = ? \
                 WHERE id = 1",
            )
            .bind(previous_toml)
            .bind(&previous_keys_json)
            .bind(actor_id)
            .bind(&now)
            .execute(pool)
            .await;
        }
    }
}

fn secret_change_notes(
    store: &SecretStore,
    old_keys: &[String],
    new_keys: &[String],
) -> Vec<String> {
    let old: BTreeSet<&str> = old_keys.iter().map(String::as_str).collect();
    let new: BTreeSet<&str> = new_keys.iter().map(String::as_str).collect();
    let mut notes = Vec::new();
    for key in new.difference(&old) {
        notes.push(format!("# secret {key}: configured"));
    }
    for key in new.intersection(&old) {
        if store.has_pending(key) {
            notes.push(format!("# secret {key}: updated (***)"));
        }
    }
    for key in old.difference(&new) {
        notes.push(format!("# secret {key}: cleared"));
    }
    notes
}

fn truncate_diff(mut diff: String) -> String {
    if diff.len() <= MAX_DIFF_BYTES {
        return diff;
    }
    let mut cut = MAX_DIFF_BYTES;
    while cut > 0 && !diff.is_char_boundary(cut) {
        cut -= 1;
    }
    diff.truncate(cut);
    diff.push_str("\n# diff truncated: output too large\n");
    diff
}

fn build_diff(old: &str, new: &str, notes: &[String]) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let mut diff = String::new();
    diff.push_str("--- applied\n+++ desired\n");
    for note in notes {
        diff.push_str(note);
        diff.push('\n');
    }
    if old_lines == new_lines {
        if notes.is_empty() {
            diff.push_str("# no configuration changes\n");
        }
        return truncate_diff(diff);
    }
    let cells = (old_lines.len() + 1).saturating_mul(new_lines.len() + 1);
    if old.len().saturating_add(new.len()) > MAX_DIFF_BYTES
        || old_lines.len() > MAX_DIFF_LINES
        || new_lines.len() > MAX_DIFF_LINES
        || cells > MAX_DIFF_CELLS
    {
        diff.push_str(&format!(
            "# diff omitted: input too large (old {} bytes/{} lines, new {} bytes/{} lines)\n",
            old.len(),
            old_lines.len(),
            new.len(),
            new_lines.len()
        ));
        return truncate_diff(diff);
    }
    // LCS table bounded by MAX_DIFF_LINES / MAX_DIFF_CELLS above.
    let rows = old_lines.len() + 1;
    let cols = new_lines.len() + 1;
    let mut lcs = vec![0u32; rows * cols];
    for i in (0..old_lines.len()).rev() {
        for j in (0..new_lines.len()).rev() {
            let value = if old_lines[i] == new_lines[j] {
                lcs[(i + 1) * cols + j + 1] + 1
            } else {
                lcs[(i + 1) * cols + j].max(lcs[i * cols + j + 1])
            };
            lcs[i * cols + j] = value;
        }
    }
    let mut i = 0;
    let mut j = 0;
    while i < old_lines.len() && j < new_lines.len() {
        if old_lines[i] == new_lines[j] {
            diff.push(' ');
            diff.push_str(old_lines[i]);
            diff.push('\n');
            i += 1;
            j += 1;
        } else if lcs[(i + 1) * cols + j] >= lcs[i * cols + j + 1] {
            diff.push('-');
            diff.push_str(old_lines[i]);
            diff.push('\n');
            i += 1;
        } else {
            diff.push('+');
            diff.push_str(new_lines[j]);
            diff.push('\n');
            j += 1;
        }
    }
    while i < old_lines.len() {
        diff.push('-');
        diff.push_str(old_lines[i]);
        diff.push('\n');
        i += 1;
    }
    while j < new_lines.len() {
        diff.push('+');
        diff.push_str(new_lines[j]);
        diff.push('\n');
        j += 1;
    }
    truncate_diff(diff)
}

fn drift_for_files(hashes: &[FileHash]) -> DriftReport {
    let files: Vec<FileDrift> = hashes
        .iter()
        .map(|file| match fs::read(&file.path) {
            Ok(bytes) => {
                let actual = sha256_hex(&bytes);
                let drift = actual != file.sha256;
                FileDrift {
                    path: file.path.clone(),
                    expected_sha256: file.sha256.clone(),
                    actual_sha256: Some(actual),
                    exists: true,
                    drift,
                }
            }
            Err(_) => FileDrift {
                path: file.path.clone(),
                expected_sha256: file.sha256.clone(),
                actual_sha256: None,
                exists: false,
                drift: true,
            },
        })
        .collect();
    DriftReport {
        drift: files.iter().any(|file| file.drift),
        files,
    }
}

// --- SQLite helpers -------------------------------------------------------

fn timestamp() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Seed `settings_desired` from the configuration file on first mutation
/// (and at serve startup). Only called while holding `SETTINGS_LOCK` or
/// before the server starts; read APIs never call it.
async fn ensure_initialized(
    pool: &SqlitePool,
    file_config: &Config,
    store: &SecretStore,
) -> Result<(), SettingsError> {
    if desired_row_optional(pool).await?.is_some() {
        return Ok(());
    }
    let keys = secret_keys_from_config(file_config);
    let pending_undo = store.begin_pending().map_err(SettingsError::Internal)?;
    let seed_actions = || -> Result<(), String> {
        for key in &keys {
            let value = if key == SECRET_CLICKHOUSE_PASSWORD {
                file_config.storage.clickhouse.password.as_str()
            } else if key == SECRET_AI_API_KEY {
                file_config.ai.api_key.as_str()
            } else {
                let name = key
                    .strip_prefix("rules.sources.")
                    .and_then(|rest| rest.strip_suffix(".auth_key"))
                    .unwrap_or_default();
                file_config
                    .rules
                    .sources
                    .iter()
                    .find(|source| source.name == name)
                    .and_then(|source| source.auth_key.as_deref())
                    .unwrap_or_default()
            };
            store.set_pending(key, Some(value))?;
        }
        Ok(())
    };
    if let Err(err) = seed_actions() {
        pending_undo.rollback();
        return Err(internal(err));
    }
    let active_commit = if keys.is_empty() {
        None
    } else {
        match store.commit(&[], &keys) {
            Ok(commit) => Some(commit),
            Err(err) => {
                pending_undo.rollback();
                return Err(internal(err));
            }
        }
    };
    let redaction = SecretRedaction::for_config(file_config, &keys, &keys);
    let toml = redaction.redact_toml(&sanitized_toml(file_config)?);
    let keys_json = encode_secret_keys(&keys)?;
    let inserted = sqlx::query(
        "INSERT INTO settings_desired (id, config_toml, secret_keys, updated_by, updated_at) \
         VALUES (1, ?, ?, NULL, ?) ON CONFLICT(id) DO NOTHING",
    )
    .bind(&toml)
    .bind(&keys_json)
    .bind(timestamp())
    .execute(pool)
    .await;
    match inserted {
        Ok(_) => {
            if let Some(commit) = active_commit {
                commit.disarm();
            }
            pending_undo.disarm();
            store.discard_pending();
            Ok(())
        }
        Err(err) => {
            if let Some(commit) = active_commit {
                commit.rollback();
            }
            pending_undo.rollback();
            Err(internal(format!(
                "cannot initialise settings_desired: {err}"
            )))
        }
    }
}

async fn desired_row_optional(
    pool: &SqlitePool,
) -> Result<Option<(String, Vec<String>)>, SettingsError> {
    let row = sqlx::query("SELECT config_toml, secret_keys FROM settings_desired WHERE id = 1")
        .fetch_optional(pool)
        .await
        .map_err(|err| internal(format!("cannot read settings_desired: {err}")))?;
    let Some(row) = row else {
        return Ok(None);
    };
    let toml: String = row
        .try_get("config_toml")
        .map_err(|err| internal(format!("cannot decode settings_desired: {err}")))?;
    let keys_raw: Option<String> = row.try_get("secret_keys").ok();
    Ok(Some((toml, parse_secret_keys(keys_raw.as_deref()))))
}

/// Read-only view of desired state. When no row exists yet (fresh database
/// before the first mutation/startup seed), the configuration file is the
/// desired state and nothing is written to disk or SQLite.
async fn read_desired_effective(
    pool: &SqlitePool,
    file_config: &Config,
    include_pending: bool,
) -> Result<(Config, String, Vec<String>), SettingsError> {
    let Some((toml, keys)) = desired_row_optional(pool).await? else {
        let keys = secret_keys_from_config(file_config);
        let redaction = SecretRedaction::for_config(file_config, &keys, &keys);
        let toml = redaction.redact_toml(&sanitized_toml(file_config)?);
        return Ok((file_config.clone(), toml, keys));
    };
    let store = SecretStore::for_config(file_config);
    let mut config = parse_stored_config(&toml)?;
    apply_secrets(&mut config, &store, &keys, include_pending);
    if let Err(err) = config.validate() {
        return Err(config_validation_error(err));
    }
    let redaction = SecretRedaction::for_config(file_config, &keys, &keys);
    let canonical_toml = redaction.redact_toml(&sanitized_toml(&config)?);
    Ok((config, canonical_toml, keys))
}

fn version_from_row(
    row: &sqlx::sqlite::SqliteRow,
    include_snapshot: bool,
    redaction: Option<&SecretRedaction>,
) -> Result<VersionRecord, SettingsError> {
    let text = |name: &str| -> Result<String, SettingsError> {
        row.try_get::<String, _>(name)
            .map_err(|err| internal(format!("cannot decode config_versions.{name}: {err}")))
    };
    let optional = |name: &str| -> Result<Option<String>, SettingsError> {
        row.try_get::<Option<String>, _>(name)
            .map_err(|err| internal(format!("cannot decode config_versions.{name}: {err}")))
    };
    let files_raw = optional("files")?;
    let files: Vec<FileHash> = files_raw
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    let empty = SecretRedaction::default();
    let redaction = redaction.unwrap_or(&empty);
    Ok(VersionRecord {
        id: text("id")?,
        version: row
            .try_get::<i64, _>("version")
            .map_err(|err| internal(format!("cannot decode config_versions.version: {err}")))?,
        status: text("status")?,
        diff: sanitize_diff_text(&text("diff")?, redaction),
        actor_id: optional("actor_id")?,
        actor_username: optional("actor_username").unwrap_or(None),
        created_at: text("created_at")?,
        updated_at: text("updated_at")?,
        status_message: optional("status_message")?.map(|message| redaction.redact_diff(&message)),
        files,
        source_version: row
            .try_get::<Option<i64>, _>("source_version")
            .ok()
            .flatten(),
        config_toml: if include_snapshot {
            optional("config_toml")?.map(|raw| sanitize_snapshot_toml(&raw, redaction))
        } else {
            None
        },
        secret_keys: parse_secret_keys(optional("secret_keys")?.as_deref()),
    })
}

const VERSION_COLUMNS: &str = "v.id, v.version, v.status, v.diff, v.actor_id, u.username AS actor_username, \
    v.created_at, v.updated_at, v.status_message, v.files, v.source_version, v.config_toml, v.secret_keys";

async fn latest_applied_row(pool: &SqlitePool) -> Result<Option<VersionRecord>, SettingsError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_COLUMNS} FROM config_versions v \
         LEFT JOIN users u ON u.id = v.actor_id \
         WHERE v.status = 'applied' ORDER BY v.version DESC LIMIT 1"
    )))
    .fetch_optional(pool)
    .await
    .map_err(|err| internal(format!("cannot read config_versions: {err}")))?;
    row.as_ref()
        .map(|row| version_from_row(row, true, None))
        .transpose()
}

async fn latest_any_applied_row(pool: &SqlitePool) -> Result<Option<VersionRecord>, SettingsError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_COLUMNS} FROM config_versions v \
         LEFT JOIN users u ON u.id = v.actor_id \
         WHERE v.status IN ('applied', 'superseded') AND v.config_toml IS NOT NULL \
         ORDER BY v.version DESC LIMIT 1"
    )))
    .fetch_optional(pool)
    .await
    .map_err(|err| internal(format!("cannot read config_versions: {err}")))?;
    row.as_ref()
        .map(|row| version_from_row(row, true, None))
        .transpose()
}

async fn latest_row(pool: &SqlitePool) -> Result<Option<VersionRecord>, SettingsError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {VERSION_COLUMNS} FROM config_versions v \
         LEFT JOIN users u ON u.id = v.actor_id \
         ORDER BY v.version DESC LIMIT 1"
    )))
    .fetch_optional(pool)
    .await
    .map_err(|err| internal(format!("cannot read config_versions: {err}")))?;
    row.as_ref()
        .map(|row| version_from_row(row, false, None))
        .transpose()
}

// --- desired-state patch --------------------------------------------------

/// Partial settings body accepted by `PATCH` and `PUT /api/v1/settings`.
#[derive(Clone, Default, Deserialize, utoipa::ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SettingsPatch {
    /// `sensor.id`.
    pub sensor_id: Option<String>,
    /// Effective capture interface (`capture.interface`).
    pub capture_interface: Option<String>,
    /// `capture.mode`: `auto`, `af-xdp` or `af-packet`.
    pub capture_mode: Option<String>,
    /// `capture.threads`.
    pub capture_threads: Option<u32>,
    /// `capture.promisc`.
    pub capture_promisc: Option<bool>,
    /// `capture.ring_dir`.
    pub capture_ring_dir: Option<String>,
    /// `ingest.queue_capacity`.
    pub ingest_queue_capacity: Option<u64>,
    /// `ingest.eve_max_line_bytes`.
    pub ingest_eve_max_line_bytes: Option<u64>,
    /// `ingest.accept_uids`.
    pub ingest_accept_uids: Option<Vec<u32>>,
    /// `pcap.mode`: `alerts`, `all` or `off`. Explicit mode wins over the
    /// legacy `pcap_enabled` / `pcap_full_capture_ring` flags.
    pub pcap_mode: Option<String>,
    /// `pcap.enabled` (legacy compatibility flag).
    pub pcap_enabled: Option<bool>,
    /// `pcap.flows_dir`.
    pub pcap_flows_dir: Option<String>,
    /// `pcap.ring_dir`; empty string clears the override.
    pub pcap_ring_dir: Option<String>,
    /// `pcap.retention_days`.
    pub pcap_retention_days: Option<u32>,
    /// `pcap.max_bytes`.
    pub pcap_max_bytes: Option<u64>,
    /// `pcap.per_flow_max_bytes`.
    pub pcap_per_flow_max_bytes: Option<u64>,
    /// `pcap.disk_high_watermark`.
    pub pcap_disk_high_watermark: Option<f64>,
    /// `pcap.extract_before_sec`.
    pub pcap_extract_before_sec: Option<u32>,
    /// `pcap.extract_after_sec`.
    pub pcap_extract_after_sec: Option<u32>,
    /// `pcap.full_capture_ring` (legacy compatibility flag).
    pub pcap_full_capture_ring: Option<bool>,
    /// `pcap.ring_file_bytes`.
    pub pcap_ring_file_bytes: Option<u64>,
    /// `pcap.ring_max_files`.
    pub pcap_ring_max_files: Option<u32>,
    /// `pcap.ring_budget_bytes`.
    pub pcap_ring_budget_bytes: Option<u64>,
    /// `rules.enabled`.
    pub rules_enabled: Option<bool>,
    /// `rules.rules_dir`.
    pub rules_dir: Option<String>,
    /// Write-only rule source `auth_key` values keyed by source name.
    /// `"***"` keeps the current value, `""` clears it and any other value
    /// sets or replaces it. Values are never returned by GET and never stored
    /// in SQLite, versions, exports, diffs or generated files.
    #[serde(default)]
    pub rule_source_auth_keys: Option<BTreeMap<String, String>>,
    /// `syslog.enabled`.
    pub syslog_enabled: Option<bool>,
    /// `syslog.host`.
    pub syslog_host: Option<String>,
    /// `syslog.port`.
    pub syslog_port: Option<u16>,
    /// `syslog.protocol`: `tls`, `tcp` or `udp`.
    pub syslog_protocol: Option<String>,
    /// `syslog.facility`.
    pub syslog_facility: Option<String>,
    /// `syslog.tls_ca`; empty string clears it.
    pub syslog_tls_ca: Option<String>,
    /// `syslog.tls_cert`; empty string clears it.
    pub syslog_tls_cert: Option<String>,
    /// `syslog.tls_key`; empty string clears it.
    pub syslog_tls_key: Option<String>,
    /// `syslog.queue_capacity`.
    pub syslog_queue_capacity: Option<u64>,
    /// `syslog.timeout_ms`.
    pub syslog_timeout_ms: Option<u64>,
    /// `syslog.alert_url_template`.
    pub syslog_alert_url_template: Option<String>,
    /// `syslog.send_test_on_start`.
    pub syslog_send_test_on_start: Option<bool>,
    /// `syslog.retry_attempts`.
    pub syslog_retry_attempts: Option<u32>,
    /// `syslog.retry_backoff_ms`.
    pub syslog_retry_backoff_ms: Option<u64>,
    /// `auth.require_auth`.
    pub auth_require_auth: Option<bool>,
    /// `auth.session_ttl_minutes`.
    pub auth_session_ttl_minutes: Option<u64>,
    /// `auth.token_ttl_days`.
    pub auth_token_ttl_days: Option<u64>,
    /// `storage.clickhouse.url`.
    pub storage_clickhouse_url: Option<String>,
    /// `storage.clickhouse.database`.
    pub storage_database: Option<String>,
    /// `storage.clickhouse.user`.
    pub storage_clickhouse_user: Option<String>,
    /// `storage.clickhouse.password`; write-only. `"***"` keeps the value,
    /// empty string clears it.
    pub storage_clickhouse_password: Option<String>,
    /// `storage.clickhouse.operation_timeout_ms`.
    pub storage_operation_timeout_ms: Option<u64>,
    /// `storage.clickhouse.flush_interval_ms`.
    pub storage_clickhouse_flush_interval_ms: Option<u64>,
    /// `storage.clickhouse.flush_max_rows`.
    pub storage_clickhouse_flush_max_rows: Option<u64>,
    /// `storage.clickhouse.spool_max_bytes`.
    pub storage_clickhouse_spool_max_bytes: Option<u64>,
    /// `storage.clickhouse.spool_max_files`.
    pub storage_clickhouse_spool_max_files: Option<u64>,
    /// `storage.clickhouse.spool_dir`.
    pub storage_clickhouse_spool_dir: Option<String>,
    /// `geoip.enabled`.
    pub geoip_enabled: Option<bool>,
    /// `geoip.dir`.
    pub geoip_dir: Option<String>,
    /// `geoip.warning_days`.
    pub geoip_warning_days: Option<u32>,
    /// `ntp.enabled`: whether Sentinel manages host NTP configuration.
    pub ntp_enabled: Option<bool>,
    /// `ntp.servers`: ordered NTP server hostnames or IP addresses (max 8).
    pub ntp_servers: Option<Vec<String>>,
    /// `behavior.enabled`: run the periodic behavior detection engine.
    pub behavior_enabled: Option<bool>,
    /// `behavior.interval_secs`.
    pub behavior_interval_secs: Option<u64>,
    /// `behavior.lookback_secs`.
    pub behavior_lookback_secs: Option<u64>,
    /// `behavior.cooldown_secs`.
    pub behavior_cooldown_secs: Option<u64>,
    /// `behavior.query_timeout_ms`.
    pub behavior_query_timeout_ms: Option<u64>,
    /// `behavior.max_alerts_per_run`.
    pub behavior_max_alerts_per_run: Option<u32>,
    /// `behavior.beacon_enabled`.
    pub behavior_beacon_enabled: Option<bool>,
    /// `behavior.beacon_min_connections`.
    pub behavior_beacon_min_connections: Option<u32>,
    /// `behavior.beacon_max_jitter`.
    pub behavior_beacon_max_jitter: Option<f64>,
    /// `behavior.dns_tunnel_enabled`.
    pub behavior_dns_tunnel_enabled: Option<bool>,
    /// `behavior.dns_tunnel_min_queries`.
    pub behavior_dns_tunnel_min_queries: Option<u32>,
    /// `behavior.dns_tunnel_min_entropy`.
    pub behavior_dns_tunnel_min_entropy: Option<f64>,
    /// `behavior.mining_enabled`.
    pub behavior_mining_enabled: Option<bool>,
    /// `behavior.mining_min_connections`.
    pub behavior_mining_min_connections: Option<u32>,
    /// `behavior.discovery_scan_enabled`.
    pub behavior_discovery_scan_enabled: Option<bool>,
    /// `behavior.scan_min_ports`.
    pub behavior_scan_min_ports: Option<u32>,
    /// `behavior.scan_min_hosts`.
    pub behavior_scan_min_hosts: Option<u32>,
    /// `behavior.scan_window_secs`.
    pub behavior_scan_window_secs: Option<u64>,
    /// `behavior.new_domain_enabled`.
    pub behavior_new_domain_enabled: Option<bool>,
    /// `behavior.new_asn_enabled`.
    pub behavior_new_asn_enabled: Option<bool>,
    /// `behavior.new_fingerprint_enabled`.
    pub behavior_new_fingerprint_enabled: Option<bool>,
    /// `behavior.self_signed_enabled`.
    pub behavior_self_signed_enabled: Option<bool>,
    /// `behavior.exfil_enabled`.
    pub behavior_exfil_enabled: Option<bool>,
    /// `behavior.exfil_min_duration_secs`.
    pub behavior_exfil_min_duration_secs: Option<u64>,
    /// `behavior.exfil_min_bytes`.
    pub behavior_exfil_min_bytes: Option<u64>,
    /// `behavior.exfil_min_ratio`.
    pub behavior_exfil_min_ratio: Option<f64>,
    /// `behavior.baseline_seed_window_secs`.
    pub behavior_baseline_seed_window_secs: Option<u64>,
    /// `anomaly.enabled`: master switch for Suricata anomaly alert ingestion.
    pub anomaly_enabled: Option<bool>,
    /// `anomaly.decode_enabled`.
    pub anomaly_decode_enabled: Option<bool>,
    /// `anomaly.stream_enabled`.
    pub anomaly_stream_enabled: Option<bool>,
    /// `anomaly.applayer_enabled`.
    pub anomaly_applayer_enabled: Option<bool>,
    /// `anomaly.ignore_events`: anomaly event names to ignore.
    pub anomaly_ignore_events: Option<Vec<String>>,
    /// `anomaly.dedupe_window_secs`.
    pub anomaly_dedupe_window_secs: Option<u64>,
    /// `anomaly.max_alerts_per_minute`.
    pub anomaly_max_alerts_per_minute: Option<u32>,
    /// `ai.enabled`: allow alert detail AI analysis (off by default).
    pub ai_enabled: Option<bool>,
    /// `ai.base_url`: OpenAI-compatible chat/completions prefix (including `/v1`).
    pub ai_base_url: Option<String>,
    /// `ai.model`: provider model name.
    pub ai_model: Option<String>,
    /// `ai.timeout_secs` (5..=600).
    pub ai_timeout_secs: Option<u64>,
    /// `ai.max_output_tokens` (64..=8192).
    pub ai_max_output_tokens: Option<u32>,
    /// Write-only provider API key (`ai.api_key`). `"***"` keeps the stored
    /// value, `""` clears it and any other value sets or replaces it. GET
    /// returns only `"***"` when configured or `""` otherwise and never the
    /// plaintext; the key is never stored in SQLite, versions, exports, diffs
    /// or generated files.
    pub ai_api_key: Option<String>,
}

impl std::fmt::Debug for SettingsPatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let masked_auth_keys: Option<BTreeMap<&str, &str>> =
            self.rule_source_auth_keys.as_ref().map(|keys| {
                keys.keys()
                    .map(|name| (name.as_str(), SECRET_MASK))
                    .collect()
            });
        formatter
            .debug_struct("SettingsPatch")
            .field("sensor_id", &self.sensor_id)
            .field("capture_interface", &self.capture_interface)
            .field("syslog_host", &self.syslog_host)
            .field("storage_clickhouse_url", &self.storage_clickhouse_url)
            .field(
                "storage_clickhouse_password",
                &self
                    .storage_clickhouse_password
                    .as_deref()
                    .map(|_| SECRET_MASK),
            )
            .field("rule_source_auth_keys", &masked_auth_keys)
            .field(
                "ai_api_key",
                &self.ai_api_key.as_deref().map(|_| SECRET_MASK),
            )
            .finish_non_exhaustive()
    }
}

fn non_empty_path(field: &str, value: &str) -> Result<PathBuf, SettingsError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(invalid_field(field, format!("{field} must not be empty")));
    }
    Ok(PathBuf::from(trimmed))
}

fn optional_path(value: &str) -> Option<PathBuf> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

fn apply_patch(
    config: &mut Config,
    patch: &SettingsPatch,
    actions: &mut Vec<SecretAction>,
    secret_keys: &mut Vec<String>,
) -> Result<(), SettingsError> {
    if let Some(value) = &patch.sensor_id {
        config.sensor.id = value.trim().to_owned();
    }
    if let Some(value) = &patch.capture_interface {
        config.capture.interface = Some(value.trim().to_owned());
    }
    if let Some(value) = &patch.capture_mode {
        config.capture.mode = match value.as_str() {
            "auto" => CaptureMode::Auto,
            "af-xdp" => CaptureMode::AfXdp,
            "af-packet" => CaptureMode::AfPacket,
            _ => {
                return Err(invalid_field(
                    "capture_mode",
                    "capture_mode must be auto, af-xdp or af-packet",
                ));
            }
        };
    }
    if let Some(value) = patch.capture_threads {
        config.capture.threads = value;
    }
    if let Some(value) = patch.capture_promisc {
        config.capture.promisc = value;
    }
    if let Some(value) = &patch.capture_ring_dir {
        config.capture.ring_dir = non_empty_path("capture_ring_dir", value)?;
    }
    if let Some(value) = patch.ingest_queue_capacity {
        config.ingest.queue_capacity = value;
    }
    if let Some(value) = patch.ingest_eve_max_line_bytes {
        config.ingest.eve_max_line_bytes = value;
    }
    if let Some(value) = &patch.ingest_accept_uids {
        config.ingest.accept_uids = value.clone();
    }
    let requested_mode =
        match &patch.pcap_mode {
            Some(value) => Some(PcapMode::parse(value).ok_or_else(|| {
                invalid_field("pcap_mode", "pcap.mode: must be alerts, all or off")
            })?),
            None => None,
        };
    if let Some(mode) = requested_mode {
        let expected_enabled = mode != PcapMode::Off;
        let expected_full = mode == PcapMode::All;
        if let Some(enabled) = patch.pcap_enabled
            && enabled != expected_enabled
        {
            return Err(invalid_field(
                "pcap_mode",
                "pcap.mode conflicts with pcap_enabled; omit the legacy flag or make it consistent",
            ));
        }
        if let Some(full) = patch.pcap_full_capture_ring
            && full != expected_full
        {
            return Err(invalid_field(
                "pcap_mode",
                "pcap.mode conflicts with pcap_full_capture_ring; omit the legacy flag or make it consistent",
            ));
        }
        config.pcap.mode = Some(mode);
        config.pcap.enabled = expected_enabled;
        config.pcap.full_capture_ring = expected_full;
    } else if patch.pcap_enabled.is_some() || patch.pcap_full_capture_ring.is_some() {
        let before_effective = config.pcap.effective_mode();
        if let Some(enabled) = patch.pcap_enabled {
            config.pcap.enabled = enabled;
        }
        if let Some(full) = patch.pcap_full_capture_ring {
            config.pcap.full_capture_ring = full;
        }
        // Legacy precedence: enabled=false wins over full_capture_ring=true.
        let effective = if !config.pcap.enabled {
            PcapMode::Off
        } else if config.pcap.full_capture_ring {
            PcapMode::All
        } else {
            PcapMode::Alerts
        };
        if effective != before_effective {
            config.pcap.mode = Some(effective);
            config.pcap.enabled = effective != PcapMode::Off;
            config.pcap.full_capture_ring = effective == PcapMode::All;
        }
    }
    if let Some(value) = &patch.pcap_flows_dir {
        config.pcap.flows_dir = non_empty_path("pcap_flows_dir", value)?;
    }
    if let Some(value) = &patch.pcap_ring_dir {
        config.pcap.ring_dir = optional_path(value);
    }
    if let Some(value) = patch.pcap_retention_days {
        config.pcap.retention_days = value;
    }
    if let Some(value) = patch.pcap_max_bytes {
        config.pcap.max_bytes = value;
    }
    if let Some(value) = patch.pcap_per_flow_max_bytes {
        config.pcap.per_flow_max_bytes = value;
    }
    if let Some(value) = patch.pcap_disk_high_watermark {
        config.pcap.disk_high_watermark = value;
    }
    if let Some(value) = patch.pcap_extract_before_sec {
        config.pcap.extract_before_sec = value;
    }
    if let Some(value) = patch.pcap_extract_after_sec {
        config.pcap.extract_after_sec = value;
    }
    if let Some(value) = patch.pcap_ring_file_bytes {
        config.pcap.ring_file_bytes = value;
    }
    if let Some(value) = patch.pcap_ring_max_files {
        config.pcap.ring_max_files = value;
    }
    if let Some(value) = patch.pcap_ring_budget_bytes {
        config.pcap.ring_budget_bytes = value;
    }
    if let Some(value) = patch.rules_enabled {
        config.rules.enabled = value;
    }
    if let Some(value) = &patch.rules_dir {
        config.rules.rules_dir = non_empty_path("rules_dir", value)?;
    }
    if let Some(auth_keys) = &patch.rule_source_auth_keys {
        let initial_keys: BTreeSet<String> = secret_keys.iter().cloned().collect();
        let mut planned_keys = initial_keys.clone();
        let mut planned_actions: BTreeMap<String, SecretAction> = BTreeMap::new();
        for (name, raw) in auth_keys {
            let field = format!("rule_source_auth_keys.{name}");
            let source = config
                .rules
                .sources
                .iter_mut()
                .find(|source| source.name == *name)
                .ok_or_else(|| invalid_field(&field, "unknown rule source"))?;
            if raw != SECRET_MASK
                && !raw.is_empty()
                && let Err(message) =
                    crate::config::validate_rule_auth_key_value_for_url(raw, &source.url)
            {
                return Err(invalid_field(&field, message));
            }
            let key = rule_auth_key_secret(name);
            plan_secret_action_with_field(
                &field,
                &mut planned_actions,
                &mut planned_keys,
                &initial_keys,
                &key,
                raw,
            )?;
            match planned_actions.get(&key) {
                Some(SecretAction::Set { value, .. }) => {
                    source.auth_key = Some(value.clone());
                }
                Some(SecretAction::Clear { .. }) => source.auth_key = None,
                None => {}
            }
        }
        actions.extend(planned_actions.into_values());
        *secret_keys = planned_keys.into_iter().collect();
    }
    if let Some(value) = patch.syslog_enabled {
        config.syslog.enabled = value;
    }
    if let Some(value) = &patch.syslog_host {
        config.syslog.host = value.trim().to_owned();
    }
    if let Some(value) = patch.syslog_port {
        config.syslog.port = value;
    }
    if let Some(value) = &patch.syslog_protocol {
        config.syslog.protocol = match value.as_str() {
            "tls" => SyslogProtocol::Tls,
            "tcp" => SyslogProtocol::Tcp,
            "udp" => SyslogProtocol::Udp,
            _ => {
                return Err(invalid_field(
                    "syslog_protocol",
                    "syslog_protocol must be tls, tcp or udp",
                ));
            }
        };
    }
    if let Some(value) = &patch.syslog_facility {
        config.syslog.facility = parse_syslog_facility(value)
            .ok_or_else(|| invalid_field("syslog_facility", "unknown syslog facility"))?;
    }
    if let Some(value) = &patch.syslog_tls_ca {
        config.syslog.tls_ca = optional_path(value);
    }
    if let Some(value) = &patch.syslog_tls_cert {
        config.syslog.tls_cert = optional_path(value);
    }
    if let Some(value) = &patch.syslog_tls_key {
        config.syslog.tls_key = optional_path(value);
    }
    if let Some(value) = patch.syslog_queue_capacity {
        config.syslog.queue_capacity = value;
    }
    if let Some(value) = patch.syslog_timeout_ms {
        config.syslog.timeout_ms = value;
    }
    if let Some(value) = &patch.syslog_alert_url_template {
        config.syslog.alert_url_template = value.clone();
    }
    if let Some(value) = patch.syslog_send_test_on_start {
        config.syslog.send_test_on_start = value;
    }
    if let Some(value) = patch.syslog_retry_attempts {
        config.syslog.retry_attempts = value;
    }
    if let Some(value) = patch.syslog_retry_backoff_ms {
        config.syslog.retry_backoff_ms = value;
    }
    if let Some(value) = patch.auth_require_auth {
        config.auth.require_auth = value;
    }
    if let Some(value) = patch.auth_session_ttl_minutes {
        config.auth.session_ttl_minutes = value;
    }
    if let Some(value) = patch.auth_token_ttl_days {
        config.auth.token_ttl_days = value;
    }
    if let Some(value) = &patch.storage_clickhouse_url {
        config.storage.clickhouse.url = value.trim().to_owned();
    }
    if let Some(value) = &patch.storage_database {
        config.storage.clickhouse.database = value.trim().to_owned();
    }
    if let Some(value) = &patch.storage_clickhouse_user {
        config.storage.clickhouse.user = value.trim().to_owned();
    }
    if let Some(value) = &patch.storage_clickhouse_password
        && value != SECRET_MASK
    {
        let key = SECRET_CLICKHOUSE_PASSWORD;
        if value.is_empty() {
            config.storage.clickhouse.password.clear();
            secret_keys.retain(|existing| existing != key);
            actions.push(SecretAction::Clear {
                key: key.to_owned(),
            });
        } else {
            config.storage.clickhouse.password = value.clone();
            if !secret_keys.iter().any(|existing| existing == key) {
                secret_keys.push(key.to_owned());
                secret_keys.sort();
            }
            actions.push(SecretAction::Set {
                key: key.to_owned(),
                value: value.clone(),
            });
        }
    }
    if let Some(value) = patch.storage_operation_timeout_ms {
        config.storage.clickhouse.operation_timeout_ms = value;
    }
    if let Some(value) = patch.storage_clickhouse_flush_interval_ms {
        config.storage.clickhouse.flush_interval_ms = value;
    }
    if let Some(value) = patch.storage_clickhouse_flush_max_rows {
        config.storage.clickhouse.flush_max_rows = value;
    }
    if let Some(value) = patch.storage_clickhouse_spool_max_bytes {
        config.storage.clickhouse.spool_max_bytes = value;
    }
    if let Some(value) = patch.storage_clickhouse_spool_max_files {
        config.storage.clickhouse.spool_max_files = value;
    }
    if let Some(value) = &patch.storage_clickhouse_spool_dir {
        config.storage.clickhouse.spool_dir =
            non_empty_path("storage_clickhouse_spool_dir", value)?;
    }
    if let Some(value) = patch.geoip_enabled {
        config.geoip.enabled = value;
    }
    if let Some(value) = &patch.geoip_dir {
        config.geoip.dir = non_empty_path("geoip_dir", value)?;
    }
    if let Some(value) = patch.geoip_warning_days {
        config.geoip.warning_days = value;
    }
    if let Some(value) = patch.ntp_enabled {
        config.ntp.enabled = value;
    }
    if let Some(value) = &patch.ntp_servers {
        config.ntp.servers = value.clone();
    }
    if let Some(value) = patch.behavior_enabled {
        config.behavior.enabled = value;
    }
    if let Some(value) = patch.behavior_interval_secs {
        config.behavior.interval_secs = value;
    }
    if let Some(value) = patch.behavior_lookback_secs {
        config.behavior.lookback_secs = value;
    }
    if let Some(value) = patch.behavior_cooldown_secs {
        config.behavior.cooldown_secs = value;
    }
    if let Some(value) = patch.behavior_query_timeout_ms {
        config.behavior.query_timeout_ms = value;
    }
    if let Some(value) = patch.behavior_max_alerts_per_run {
        config.behavior.max_alerts_per_run = value;
    }
    if let Some(value) = patch.behavior_beacon_enabled {
        config.behavior.beacon_enabled = value;
    }
    if let Some(value) = patch.behavior_beacon_min_connections {
        config.behavior.beacon_min_connections = value;
    }
    if let Some(value) = patch.behavior_beacon_max_jitter {
        config.behavior.beacon_max_jitter = value;
    }
    if let Some(value) = patch.behavior_dns_tunnel_enabled {
        config.behavior.dns_tunnel_enabled = value;
    }
    if let Some(value) = patch.behavior_dns_tunnel_min_queries {
        config.behavior.dns_tunnel_min_queries = value;
    }
    if let Some(value) = patch.behavior_dns_tunnel_min_entropy {
        config.behavior.dns_tunnel_min_entropy = value;
    }
    if let Some(value) = patch.behavior_mining_enabled {
        config.behavior.mining_enabled = value;
    }
    if let Some(value) = patch.behavior_mining_min_connections {
        config.behavior.mining_min_connections = value;
    }
    if let Some(value) = patch.behavior_discovery_scan_enabled {
        config.behavior.discovery_scan_enabled = value;
    }
    if let Some(value) = patch.behavior_scan_min_ports {
        config.behavior.scan_min_ports = value;
    }
    if let Some(value) = patch.behavior_scan_min_hosts {
        config.behavior.scan_min_hosts = value;
    }
    if let Some(value) = patch.behavior_scan_window_secs {
        config.behavior.scan_window_secs = value;
    }
    if let Some(value) = patch.behavior_new_domain_enabled {
        config.behavior.new_domain_enabled = value;
    }
    if let Some(value) = patch.behavior_new_asn_enabled {
        config.behavior.new_asn_enabled = value;
    }
    if let Some(value) = patch.behavior_new_fingerprint_enabled {
        config.behavior.new_fingerprint_enabled = value;
    }
    if let Some(value) = patch.behavior_self_signed_enabled {
        config.behavior.self_signed_enabled = value;
    }
    if let Some(value) = patch.behavior_exfil_enabled {
        config.behavior.exfil_enabled = value;
    }
    if let Some(value) = patch.behavior_exfil_min_duration_secs {
        config.behavior.exfil_min_duration_secs = value;
    }
    if let Some(value) = patch.behavior_exfil_min_bytes {
        config.behavior.exfil_min_bytes = value;
    }
    if let Some(value) = patch.behavior_exfil_min_ratio {
        config.behavior.exfil_min_ratio = value;
    }
    if let Some(value) = patch.behavior_baseline_seed_window_secs {
        config.behavior.baseline_seed_window_secs = value;
    }
    if let Some(value) = patch.anomaly_enabled {
        config.anomaly.enabled = value;
    }
    if let Some(value) = patch.anomaly_decode_enabled {
        config.anomaly.decode_enabled = value;
    }
    if let Some(value) = patch.anomaly_stream_enabled {
        config.anomaly.stream_enabled = value;
    }
    if let Some(value) = patch.anomaly_applayer_enabled {
        config.anomaly.applayer_enabled = value;
    }
    if let Some(value) = &patch.anomaly_ignore_events {
        config.anomaly.ignore_events = value.clone();
    }
    if let Some(value) = patch.anomaly_dedupe_window_secs {
        config.anomaly.dedupe_window_secs = value;
    }
    if let Some(value) = patch.anomaly_max_alerts_per_minute {
        config.anomaly.max_alerts_per_minute = value;
    }
    if let Some(value) = patch.ai_enabled {
        config.ai.enabled = value;
    }
    if let Some(value) = &patch.ai_base_url {
        config.ai.base_url = value.trim().to_owned();
    }
    if let Some(value) = &patch.ai_model {
        config.ai.model = value.trim().to_owned();
    }
    if let Some(value) = patch.ai_timeout_secs {
        config.ai.timeout_secs = value;
    }
    if let Some(value) = patch.ai_max_output_tokens {
        config.ai.max_output_tokens = value;
    }
    if let Some(value) = &patch.ai_api_key
        && value != SECRET_MASK
    {
        let key = SECRET_AI_API_KEY;
        if value.is_empty() {
            config.ai.api_key.clear();
            secret_keys.retain(|existing| existing != key);
            actions.push(SecretAction::Clear {
                key: key.to_owned(),
            });
        } else {
            config.ai.api_key = value.clone();
            if !secret_keys.iter().any(|existing| existing == key) {
                secret_keys.push(key.to_owned());
                secret_keys.sort();
            }
            actions.push(SecretAction::Set {
                key: key.to_owned(),
                value: value.clone(),
            });
        }
    }
    Ok(())
}

/// Map a ring budget validation error back to the field the PATCH actually
/// changed when exactly one of the three ring fields moved; otherwise keep
/// the relation's `pcap.ring_budget_bytes` field.
fn patch_validation_error(err: ConfigError, previous: &Config, updated: &Config) -> SettingsError {
    let mapped = config_validation_error(err);
    if let SettingsError::InvalidConfig {
        field: Some(field),
        message,
    } = &mapped
        && field == "pcap.ring_budget_bytes"
    {
        let changed_file = previous.pcap.ring_file_bytes != updated.pcap.ring_file_bytes;
        let changed_max = previous.pcap.ring_max_files != updated.pcap.ring_max_files;
        let changed_budget = previous.pcap.ring_budget_bytes != updated.pcap.ring_budget_bytes;
        let changed_count =
            usize::from(changed_file) + usize::from(changed_max) + usize::from(changed_budget);
        let target = if changed_count == 1 {
            if changed_file {
                Some("pcap.ring_file_bytes")
            } else if changed_max {
                Some("pcap.ring_max_files")
            } else {
                Some("pcap.ring_budget_bytes")
            }
        } else if changed_budget {
            Some("pcap.ring_budget_bytes")
        } else if changed_file {
            Some("pcap.ring_file_bytes")
        } else if changed_max {
            Some("pcap.ring_max_files")
        } else {
            None
        };
        if let Some(target) = target {
            return SettingsError::InvalidConfig {
                field: Some(target.to_owned()),
                message: message.clone(),
            };
        }
    }
    if let SettingsError::InvalidConfig {
        field: Some(field),
        message,
    } = &mapped
        && field == "ntp.servers"
    {
        return SettingsError::InvalidConfig {
            field: Some("ntp_servers".to_owned()),
            message: message.clone(),
        };
    }
    if let SettingsError::InvalidConfig {
        field: Some(field),
        message,
    } = &mapped
        && let Some(api_field) = anomaly_config_field_to_api(field)
    {
        return SettingsError::InvalidConfig {
            field: Some(api_field.to_owned()),
            message: message.clone(),
        };
    }
    mapped
}

/// Map a validated `anomaly.*` config key to its snake_case settings API field.
fn anomaly_config_field_to_api(field: &str) -> Option<&'static str> {
    match field {
        "anomaly.enabled" => Some("anomaly_enabled"),
        "anomaly.decode_enabled" => Some("anomaly_decode_enabled"),
        "anomaly.stream_enabled" => Some("anomaly_stream_enabled"),
        "anomaly.applayer_enabled" => Some("anomaly_applayer_enabled"),
        "anomaly.ignore_events" => Some("anomaly_ignore_events"),
        "anomaly.dedupe_window_secs" => Some("anomaly_dedupe_window_secs"),
        "anomaly.max_alerts_per_minute" => Some("anomaly_max_alerts_per_minute"),
        _ => None,
    }
}

fn parse_syslog_facility(value: &str) -> Option<SyslogFacility> {
    let facility = match value {
        "kern" => SyslogFacility::Kern,
        "user" => SyslogFacility::User,
        "mail" => SyslogFacility::Mail,
        "daemon" => SyslogFacility::Daemon,
        "auth" => SyslogFacility::Auth,
        "syslog" => SyslogFacility::Syslog,
        "lpr" => SyslogFacility::Lpr,
        "news" => SyslogFacility::News,
        "uucp" => SyslogFacility::Uucp,
        "cron" => SyslogFacility::Cron,
        "authpriv" => SyslogFacility::AuthPriv,
        "ftp" => SyslogFacility::Ftp,
        "local0" => SyslogFacility::Local0,
        "local1" => SyslogFacility::Local1,
        "local2" => SyslogFacility::Local2,
        "local3" => SyslogFacility::Local3,
        "local4" => SyslogFacility::Local4,
        "local5" => SyslogFacility::Local5,
        "local6" => SyslogFacility::Local6,
        "local7" => SyslogFacility::Local7,
        _ => return None,
    };
    Some(facility)
}

pub(crate) fn syslog_facility_name(facility: SyslogFacility) -> &'static str {
    match facility {
        SyslogFacility::Kern => "kern",
        SyslogFacility::User => "user",
        SyslogFacility::Mail => "mail",
        SyslogFacility::Daemon => "daemon",
        SyslogFacility::Auth => "auth",
        SyslogFacility::Syslog => "syslog",
        SyslogFacility::Lpr => "lpr",
        SyslogFacility::News => "news",
        SyslogFacility::Uucp => "uucp",
        SyslogFacility::Cron => "cron",
        SyslogFacility::AuthPriv => "authpriv",
        SyslogFacility::Ftp => "ftp",
        SyslogFacility::Local0 => "local0",
        SyslogFacility::Local1 => "local1",
        SyslogFacility::Local2 => "local2",
        SyslogFacility::Local3 => "local3",
        SyslogFacility::Local4 => "local4",
        SyslogFacility::Local5 => "local5",
        SyslogFacility::Local6 => "local6",
        SyslogFacility::Local7 => "local7",
    }
}

async fn store_desired(
    pool: &SqlitePool,
    config: &Config,
    secret_keys: &[String],
    actor_id: Option<&str>,
) -> Result<(), SettingsError> {
    let toml = sanitized_toml(config)?;
    let keys_json = encode_secret_keys(secret_keys)?;
    sqlx::query(
        "UPDATE settings_desired \
         SET config_toml = ?, secret_keys = ?, updated_by = ?, updated_at = ? \
         WHERE id = 1",
    )
    .bind(&toml)
    .bind(&keys_json)
    .bind(actor_id)
    .bind(timestamp())
    .execute(pool)
    .await
    .map_err(|err| internal(format!("cannot update settings_desired: {err}")))?;
    Ok(())
}

/// Persist a validated desired state from a PATCH/PUT body.
pub async fn patch_desired(
    pool: &SqlitePool,
    file_config: &Config,
    patch: &SettingsPatch,
    actor_id: Option<&str>,
) -> Result<SettingsSnapshot, SettingsError> {
    let _guard = SETTINGS_LOCK.lock().await;
    let store = SecretStore::for_config(file_config);
    ensure_initialized(pool, file_config, &store).await?;
    let (mut config, _toml, mut keys) = read_desired_effective(pool, file_config, true).await?;
    let previous = config.clone();
    let mut actions = Vec::new();
    apply_patch(&mut config, patch, &mut actions, &mut keys)?;
    if let Err(err) = config.validate() {
        return Err(patch_validation_error(err, &previous, &config));
    }
    keys.sort();
    keys.dedup();
    let pending_undo = store
        .apply_pending_actions(&actions)
        .map_err(SettingsError::Internal)?;
    if let Err(err) = store_desired(pool, &config, &keys, actor_id).await {
        pending_undo.rollback();
        return Err(err);
    }
    pending_undo.disarm();
    snapshot_from_pool(pool, file_config, None).await
}

// --- apply/import/export --------------------------------------------------

/// Apply the current desired state, generating files and recording a version.
pub async fn apply_current(
    pool: &SqlitePool,
    file_config: &Config,
    runtime: &SettingsRuntime,
    actor_id: Option<&str>,
    regenerate: bool,
) -> Result<ApplyOutcome, SettingsError> {
    let _guard = SETTINGS_LOCK.lock().await;
    apply_locked(
        pool,
        file_config,
        runtime,
        actor_id,
        None,
        regenerate,
        Vec::new(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn apply_locked(
    pool: &SqlitePool,
    file_config: &Config,
    runtime: &SettingsRuntime,
    actor_id: Option<&str>,
    source_version: Option<i64>,
    regenerate: bool,
    extra_notes: Vec<String>,
) -> Result<ApplyOutcome, SettingsError> {
    let store = SecretStore::for_config(file_config);
    ensure_initialized(pool, file_config, &store).await?;
    let (candidate, candidate_toml, candidate_keys) =
        read_desired_effective(pool, file_config, true).await?;

    let baseline_raw = latest_applied_row(pool).await?;
    let mut baseline_redaction_keys = candidate_keys.clone();
    if let Some(record) = &baseline_raw {
        baseline_redaction_keys.extend(record.secret_keys.clone());
    }
    let baseline_redaction =
        secret_redaction_for_pool(pool, file_config, &baseline_redaction_keys).await;
    let baseline = baseline_raw.map(|record| redact_version_record(record, &baseline_redaction));
    let (baseline_toml, baseline_keys) = match baseline.as_ref().filter(|record| {
        record
            .config_toml
            .as_deref()
            .is_some_and(|toml| !toml.is_empty())
    }) {
        Some(record) => (
            record.config_toml.clone().unwrap_or_default(),
            record.secret_keys.clone(),
        ),
        None => (
            baseline_redaction.redact_toml(&sanitized_toml(file_config)?),
            secret_keys_from_config(file_config),
        ),
    };

    apply_prepared(
        pool,
        &store,
        runtime,
        file_config,
        &candidate,
        &candidate_toml,
        &candidate_keys,
        &baseline_toml,
        &baseline_keys,
        actor_id,
        source_version,
        regenerate,
        &extra_notes,
    )
    .await
}

/// Body of `POST /api/v1/settings/import`.
#[derive(Clone, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SettingsImportRequest {
    /// Complete configuration TOML (snapshot from export). Bootstrap keys
    /// (`paths.*`, `server.*`, `storage.sqlite.*`, `suricata.*`, `doctor.*`)
    /// must match the configuration file and are rejected when changed.
    /// Inline `storage.clickhouse.password`, `ai.api_key` and
    /// `rules.sources[].auth_key` follow the same mask rules as `secrets`:
    /// `"***"` keeps the current value, `""` clears it and anything else sets
    /// it.
    pub config_toml: String,
    /// Write-only secret overrides/additions keyed by logical name, e.g.
    /// `storage.clickhouse.password`, `ai.api_key` or
    /// `rules.sources.<name>.auth_key`.
    /// `"***"` keeps the current value, `""` clears it, anything else sets it.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
}

impl std::fmt::Debug for SettingsImportRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secrets: BTreeMap<&str, &str> = self
            .secrets
            .keys()
            .map(|key| (key.as_str(), SECRET_MASK))
            .collect();
        formatter
            .debug_struct("SettingsImportRequest")
            .field("config_toml_len", &self.config_toml.len())
            .field("config_toml", &"<redacted>")
            .field("secrets", &secrets)
            .finish()
    }
}

fn parse_import_config(text: &str) -> Result<Config, SettingsError> {
    toml::from_str::<Config>(text).map_err(|err| {
        warn!(
            target: "sentinel::settings",
            "settings import TOML parse failed: {}",
            err.to_string().lines().next().unwrap_or("invalid TOML")
        );
        SettingsError::InvalidConfig {
            field: Some("config_toml".to_owned()),
            message: "config_toml is not valid TOML".to_owned(),
        }
    })
}

type InlineSecretValues = (Option<String>, Option<String>, BTreeMap<usize, String>);

fn inline_secret_values(text: &str) -> Result<InlineSecretValues, SettingsError> {
    let value: toml::Value = toml::from_str::<toml::Value>(text).map_err(|err| {
        warn!(
            target: "sentinel::settings",
            "settings import TOML parse failed: {}",
            err.to_string().lines().next().unwrap_or("invalid TOML")
        );
        SettingsError::InvalidConfig {
            field: Some("config_toml".to_owned()),
            message: "config_toml is not valid TOML".to_owned(),
        }
    })?;
    let password = value
        .get("storage")
        .and_then(|value| value.get("clickhouse"))
        .and_then(|value| value.get("password"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned);
    let ai_api_key = value
        .get("ai")
        .and_then(|value| value.get("api_key"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned);
    let mut auth_keys = BTreeMap::new();
    if let Some(sources) = value
        .get("rules")
        .and_then(|value| value.get("sources"))
        .and_then(toml::Value::as_array)
    {
        for (index, source) in sources.iter().enumerate() {
            if let Some(raw) = source.get("auth_key").and_then(toml::Value::as_str) {
                auth_keys.insert(index, raw.to_owned());
            }
        }
    }
    Ok((password, ai_api_key, auth_keys))
}

fn plan_secret_action(
    actions: &mut BTreeMap<String, SecretAction>,
    keys: &mut BTreeSet<String>,
    initial: &BTreeSet<String>,
    key: &str,
    raw: &str,
) -> Result<(), SettingsError> {
    plan_secret_action_with_field("secrets", actions, keys, initial, key, raw)
}

fn plan_secret_action_with_field(
    field: &str,
    actions: &mut BTreeMap<String, SecretAction>,
    keys: &mut BTreeSet<String>,
    initial: &BTreeSet<String>,
    key: &str,
    raw: &str,
) -> Result<(), SettingsError> {
    if raw == SECRET_MASK {
        actions.remove(key);
        if initial.contains(key) {
            keys.insert(key.to_owned());
        } else {
            keys.remove(key);
        }
        return Ok(());
    }
    if raw.is_empty() {
        keys.remove(key);
        actions.insert(
            key.to_owned(),
            SecretAction::Clear {
                key: key.to_owned(),
            },
        );
        return Ok(());
    }
    if raw.len() > crate::config::MAX_SECRET_LENGTH {
        return Err(invalid_field(
            field,
            format!("secret {key} value is too long"),
        ));
    }
    keys.insert(key.to_owned());
    actions.insert(
        key.to_owned(),
        SecretAction::Set {
            key: key.to_owned(),
            value: raw.to_owned(),
        },
    );
    Ok(())
}

/// Validate an imported configuration, store it as desired state and apply it.
pub async fn import_config(
    pool: &SqlitePool,
    file_config: &Config,
    runtime: &SettingsRuntime,
    actor_id: Option<&str>,
    request: &SettingsImportRequest,
) -> Result<ApplyOutcome, SettingsError> {
    let _guard = SETTINGS_LOCK.lock().await;
    let store = SecretStore::for_config(file_config);
    ensure_initialized(pool, file_config, &store).await?;
    if request.config_toml.len() > MAX_IMPORT_CONFIG_BYTES {
        return Err(invalid_field(
            "config_toml",
            format!("config_toml must be at most {MAX_IMPORT_CONFIG_BYTES} bytes"),
        ));
    }
    if request.secrets.len() > MAX_SECRET_ACTIONS {
        return Err(invalid_field(
            "secrets",
            format!("secrets must have at most {MAX_SECRET_ACTIONS} entries"),
        ));
    }
    let parsed = parse_import_config(&request.config_toml)?;
    ensure_bootstrap_unchanged(&parsed, file_config)?;
    let (inline_password, inline_ai_key, inline_auth_keys) =
        inline_secret_values(&request.config_toml)?;
    let (_current, _toml, initial_keys) = read_desired_effective(pool, file_config, true).await?;
    let initial_set: BTreeSet<String> = initial_keys.iter().cloned().collect();
    let mut keys = initial_set.clone();
    let mut actions: BTreeMap<String, SecretAction> = BTreeMap::new();

    if let Some(raw) = &inline_password {
        plan_secret_action(
            &mut actions,
            &mut keys,
            &initial_set,
            SECRET_CLICKHOUSE_PASSWORD,
            raw,
        )?;
    }
    if let Some(raw) = &inline_ai_key {
        plan_secret_action(
            &mut actions,
            &mut keys,
            &initial_set,
            SECRET_AI_API_KEY,
            raw,
        )?;
    }
    for (index, raw) in &inline_auth_keys {
        let source = parsed.rules.sources.get(*index).ok_or_else(|| {
            invalid_field(
                "config_toml",
                "rules.sources entry does not match the config",
            )
        })?;
        plan_secret_action(
            &mut actions,
            &mut keys,
            &initial_set,
            &rule_auth_key_secret(&source.name),
            raw,
        )?;
    }
    // Secrets attached to rule sources removed by the import are retired.
    let new_source_names: BTreeSet<&str> = parsed
        .rules
        .sources
        .iter()
        .map(|source| source.name.as_str())
        .collect();
    let removed_keys: Vec<String> = initial_set
        .iter()
        .filter(|key| {
            key.strip_prefix("rules.sources.")
                .and_then(|rest| rest.strip_suffix(".auth_key"))
                .is_some_and(|name| !new_source_names.contains(name))
        })
        .cloned()
        .collect();
    for key in removed_keys {
        keys.remove(&key);
        actions
            .entry(key.clone())
            .or_insert(SecretAction::Clear { key });
    }
    for (key, raw) in &request.secrets {
        if !is_supported_secret_key(key) {
            return Err(invalid_field(
                "secrets",
                format!("unsupported secret key {key:?}"),
            ));
        }
        let source_url = key
            .strip_prefix("rules.sources.")
            .and_then(|rest| rest.strip_suffix(".auth_key"))
            .and_then(|name| {
                parsed
                    .rules
                    .sources
                    .iter()
                    .find(|source| source.name == name)
            })
            .map(|source| source.url.as_str())
            .unwrap_or_default();
        if key.starts_with("rules.sources.")
            && raw != SECRET_MASK
            && !raw.is_empty()
            && let Err(message) =
                crate::config::validate_rule_auth_key_value_for_url(raw, source_url)
        {
            return Err(invalid_field("secrets", message));
        }
        plan_secret_action(&mut actions, &mut keys, &initial_set, key, raw)?;
    }
    let touched: Vec<&str> = initial_set
        .iter()
        .map(String::as_str)
        .chain(keys.iter().map(String::as_str))
        .chain(actions.keys().map(String::as_str))
        .collect();
    SecretStore::validate_unique_keys(touched).map_err(|err| invalid_field("secrets", err))?;
    let keys_vec: Vec<String> = keys.iter().cloned().collect();

    let existing = |key: &str| store.read_effective(key, initial_set.contains(key), true);
    let effective_password = if keys.contains(SECRET_CLICKHOUSE_PASSWORD) {
        match actions.get(SECRET_CLICKHOUSE_PASSWORD) {
            Some(SecretAction::Set { value, .. }) => value.clone(),
            Some(SecretAction::Clear { .. }) => String::new(),
            None => existing(SECRET_CLICKHOUSE_PASSWORD).unwrap_or_default(),
        }
    } else {
        String::new()
    };
    let effective_ai_key = if keys.contains(SECRET_AI_API_KEY) {
        match actions.get(SECRET_AI_API_KEY) {
            Some(SecretAction::Set { value, .. }) => value.clone(),
            Some(SecretAction::Clear { .. }) => String::new(),
            None => existing(SECRET_AI_API_KEY).unwrap_or_default(),
        }
    } else {
        String::new()
    };
    let mut effective_auth = BTreeMap::new();
    for source in &parsed.rules.sources {
        let key = rule_auth_key_secret(&source.name);
        let value = if keys.contains(&key) {
            match actions.get(&key) {
                Some(SecretAction::Set { value, .. }) => Some(value.clone()),
                Some(SecretAction::Clear { .. }) => None,
                None => existing(&key),
            }
        } else {
            None
        };
        effective_auth.insert(source.name.clone(), value);
    }
    // Validate the imported configuration with the effective secrets and the
    // original URLs, so credential-bearing URLs are rejected instead of being
    // silently stripped by sanitization.
    let mut validation = parsed.clone();
    validation.storage.clickhouse.password = effective_password.clone();
    validation.ai.api_key = effective_ai_key.clone();
    for source in &mut validation.rules.sources {
        source.auth_key = effective_auth.get(&source.name).cloned().flatten();
    }
    if let Err(err) = validation.validate() {
        return Err(config_validation_error(err));
    }
    let mut candidate = sanitized_config(&validation);
    candidate.storage.clickhouse.password = effective_password;
    candidate.ai.api_key = effective_ai_key;
    for source in &mut candidate.rules.sources {
        source.auth_key = effective_auth.get(&source.name).cloned().flatten();
    }
    if let Err(err) = candidate.validate() {
        return Err(config_validation_error(err));
    }
    let actions_vec: Vec<SecretAction> = actions.values().cloned().collect();
    let pending_undo = store
        .apply_pending_actions(&actions_vec)
        .map_err(SettingsError::Internal)?;
    if let Err(err) = store_desired(pool, &candidate, &keys_vec, actor_id).await {
        pending_undo.rollback();
        return Err(err);
    }
    pending_undo.disarm();
    apply_locked(
        pool,
        file_config,
        runtime,
        actor_id,
        None,
        false,
        Vec::new(),
    )
    .await
}

/// Export the currently applied configuration (or desired when none applied).
pub async fn export_current(
    pool: &SqlitePool,
    file_config: &Config,
) -> Result<SettingsExport, SettingsError> {
    if let Some(record) = latest_any_applied_row(pool).await?
        && let Some(raw) = record.config_toml.as_deref()
        && let Ok(config) = parse_stored_config(raw)
    {
        let redaction = secret_redaction_for_pool(pool, file_config, &record.secret_keys).await;
        let toml = redaction.redact_toml(&export_toml(&config, &record.secret_keys)?);
        return Ok(SettingsExport {
            format: "sentinel-settings/v1".to_owned(),
            exported_at: timestamp(),
            version: Some(record.version),
            config_toml: toml,
            secrets_configured: record.secret_keys,
        });
    }
    let (desired, _toml, keys) = read_desired_effective(pool, file_config, true).await?;
    let redaction = secret_redaction_for_pool(pool, file_config, &keys).await;
    let toml = redaction.redact_toml(&export_toml(&desired, &keys)?);
    Ok(SettingsExport {
        format: "sentinel-settings/v1".to_owned(),
        exported_at: timestamp(),
        version: None,
        config_toml: toml,
        secrets_configured: keys,
    })
}

// --- read snapshot --------------------------------------------------------

/// Build the full settings view for `GET /api/v1/settings`.
pub async fn snapshot(
    pool: &SqlitePool,
    file_config: &Config,
    runtime: &SettingsRuntime,
) -> Result<SettingsSnapshot, SettingsError> {
    snapshot_from_pool(pool, file_config, Some(runtime)).await
}

async fn snapshot_from_pool(
    pool: &SqlitePool,
    file_config: &Config,
    runtime: Option<&SettingsRuntime>,
) -> Result<SettingsSnapshot, SettingsError> {
    let (desired, toml, keys) = read_desired_effective(pool, file_config, true).await?;
    let applied_raw = latest_applied_row(pool).await?;
    let mut applied_redaction_keys = keys.clone();
    if let Some(record) = &applied_raw {
        applied_redaction_keys.extend(record.secret_keys.clone());
    }
    let applied_redaction =
        secret_redaction_for_pool(pool, file_config, &applied_redaction_keys).await;
    let applied = applied_raw.map(|record| redact_version_record(record, &applied_redaction));
    let applied_version = applied.as_ref().map(|record| record.version);
    let (baseline_toml, baseline_keys) = match applied.as_ref().filter(|record| {
        record
            .config_toml
            .as_deref()
            .is_some_and(|toml| !toml.is_empty())
    }) {
        Some(record) => (
            record.config_toml.clone().unwrap_or_default(),
            record.secret_keys.clone(),
        ),
        None => (
            applied_redaction.redact_toml(&sanitized_toml(file_config)?),
            secret_keys_from_config(file_config),
        ),
    };
    let store = SecretStore::for_config(file_config);
    let draft_pending = toml != baseline_toml || keys != baseline_keys || store.has_any_pending();
    let drift = applied
        .as_ref()
        .map(|record| drift_for_files(&record.files))
        .unwrap_or_default();
    let needs_restart = runtime
        .map(SettingsRuntime::needs_restart)
        .unwrap_or_default();
    let last_apply_raw = latest_row(pool).await?;
    let mut last_apply_redaction_keys = keys.clone();
    if let Some(record) = &last_apply_raw {
        last_apply_redaction_keys.extend(record.secret_keys.clone());
    }
    let last_apply_redaction =
        secret_redaction_for_pool(pool, file_config, &last_apply_redaction_keys).await;
    let last_apply =
        last_apply_raw.map(|record| redact_version_record(record, &last_apply_redaction));
    Ok(SettingsSnapshot {
        desired,
        desired_secret_keys: keys,
        applied_version,
        draft_pending,
        drift,
        needs_restart,
        last_apply,
    })
}

/// Read a settings snapshot without holding the mutation lock.
pub async fn current_snapshot(
    pool: &SqlitePool,
    file_config: &Config,
    runtime: &SettingsRuntime,
) -> Result<SettingsSnapshot, SettingsError> {
    snapshot(pool, file_config, runtime).await
}

/// Effective NTP section for `POST /api/v1/system/ntp/apply`.
///
/// Refuses while pending settings changes have not been applied. With no
/// applied version the desired state (initialised from the startup
/// configuration) is returned so the first explicit host push uses the
/// configured values.
pub async fn ntp_config_for_push(
    pool: &SqlitePool,
    file_config: &Config,
    runtime: &SettingsRuntime,
) -> Result<NtpConfig, SettingsError> {
    let snapshot = snapshot(pool, file_config, runtime).await?;
    if snapshot.draft_pending {
        return Err(SettingsError::Conflict(
            "pending settings changes must be applied before pushing NTP configuration to the host"
                .to_owned(),
        ));
    }
    Ok(snapshot.desired.ntp)
}

/// Load the applied configuration snapshot for a read-only CLI command.
///
/// This is the read-only counterpart of [`initialize_for_serve`]: it never
/// creates rows, migrates or writes SQLite or secrets. It returns `None` when
/// the database has no applied snapshot, or when the persisted snapshot cannot
/// be parsed/validated (the caller then falls back to the configuration file).
/// Only active secrets are applied (`include_pending = false`), matching the
/// runtime configuration a restarted `serve` would load.
pub async fn applied_config_read_only(pool: &SqlitePool, file_config: &Config) -> Option<Config> {
    let record = match latest_applied_row(pool).await {
        Ok(Some(record)) => record,
        Ok(None) => return None,
        Err(err) => {
            warn!(
                target: "sentinel::settings",
                "cannot read applied configuration from SQLite ({err}); using the config file"
            );
            return None;
        }
    };
    let toml = record.config_toml.as_deref()?;
    if toml.trim().is_empty() {
        // `sanitize_snapshot_toml` collapses an unparseable stored snapshot to
        // an empty string; never turn that into a built-in default config.
        warn!(
            target: "sentinel::settings",
            "persisted configuration version {} is empty or unparseable; using the config file",
            record.version
        );
        return None;
    }
    match parse_sanitized_config(toml) {
        Ok(mut config) => {
            let store = SecretStore::for_config(file_config);
            apply_secrets(&mut config, &store, &record.secret_keys, false);
            if let Err(err) = config.validate() {
                warn!(
                    target: "sentinel::settings",
                    "persisted configuration version {} is invalid ({err}); using the config file",
                    record.version
                );
                None
            } else {
                Some(config)
            }
        }
        Err(err) => {
            warn!(
                target: "sentinel::settings",
                "persisted configuration version {} cannot be parsed ({err}); using the config file",
                record.version
            );
            None
        }
    }
}

/// Build a ready-to-use runtime with the persisted applied configuration.
///
/// Called by `serve` after SQLite migration: an applied version stored in
/// SQLite wins over the TOML the process was started with, so a WebUI apply
/// survives a restart. Unapplied drafts stay in `settings_desired` (with
/// pending secrets in the pending secret directory) but are ignored for the
/// runtime until the operator applies them.
pub async fn initialize_for_serve(
    pool: &SqlitePool,
    file_config: &Config,
) -> Result<Config, SettingsError> {
    let _guard = SETTINGS_LOCK.lock().await;
    let store = SecretStore::for_config(file_config);
    ensure_initialized(pool, file_config, &store).await?;
    if let Some(record) = latest_applied_row(pool).await?
        && let Some(toml) = record.config_toml
        && !toml.trim().is_empty()
    {
        match parse_sanitized_config(&toml) {
            Ok(mut config) => {
                apply_secrets(&mut config, &store, &record.secret_keys, false);
                if let Err(err) = config.validate() {
                    warn!(
                        target: "sentinel::settings",
                        "persisted configuration version {} is invalid ({err}); using the config file",
                        record.version
                    );
                } else {
                    info!(
                        target: "sentinel::settings",
                        "using applied configuration version {} from SQLite",
                        record.version
                    );
                    return Ok(config);
                }
            }
            Err(err) => warn!(
                target: "sentinel::settings",
                "persisted configuration version {} cannot be parsed ({err}); using the config file",
                record.version
            ),
        }
    }
    Ok(file_config.clone())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn temp_config(tag: &str) -> (Config, PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "sentinel-settings-unit-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let mut config = Config::default();
        config.paths.data_dir = root.join("data");
        config.paths.run_dir = root.join("run");
        config.paths.log_dir = root.join("log");
        config.paths.pcap_dir = root.join("pcap");
        config.storage.sqlite.path = root.join("data").join("sentinel.db");
        (config, root)
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn secret_file_names_are_sanitized_and_collisions_are_detected() {
        assert_eq!(
            SecretStore::file_name("storage.clickhouse.password"),
            "storage-clickhouse-password"
        );
        assert_eq!(
            SecretStore::file_name("rules.sources.et/open.auth_key"),
            "rules-sources-et-open-auth_key"
        );
        assert_ne!(
            SecretStore::file_name("rules.sources.et.open.auth_key"),
            SecretStore::file_name("rules.sources.et_open.auth_key")
        );
        assert!(
            SecretStore::validate_unique_keys([
                "rules.sources.et.open.auth_key",
                "rules.sources.et.open.auth_key"
            ])
            .is_ok()
        );
        assert!(
            SecretStore::validate_unique_keys([
                "rules.sources.et.open.auth_key",
                "rules.sources.et-open.auth_key"
            ])
            .is_err()
        );
    }

    #[test]
    fn diff_marks_added_and_removed_lines() {
        let diff = build_diff("a = 1\nb = 2\n", "a = 1\nb = 3\nc = 4\n", &[]);
        assert!(diff.contains("-b = 2"), "{diff}");
        assert!(diff.contains("+b = 3"), "{diff}");
        assert!(diff.contains("+c = 4"), "{diff}");
        assert!(!diff.contains("password"), "{diff}");
    }

    #[test]
    fn diff_bounds_huge_inputs() {
        let old: String = (0..5000)
            .map(|index| format!("key{index} = {index}\n"))
            .collect();
        let mut new = old.clone();
        new.push_str("extra = 1\n");
        let diff = build_diff(&old, &new, &[]);
        assert!(diff.contains("diff omitted"), "{diff}");
        assert!(diff.len() <= MAX_DIFF_BYTES + 128);
    }

    #[test]
    fn supported_secret_keys_are_whitelisted() {
        assert!(is_supported_secret_key(SECRET_CLICKHOUSE_PASSWORD));
        assert!(is_supported_secret_key(SECRET_AI_API_KEY));
        assert!(is_supported_secret_key("rules.sources.et/open.auth_key"));
        assert!(!is_supported_secret_key("auth.password"));
        assert!(!is_supported_secret_key("rules.sources..auth_key"));
    }

    #[test]
    fn ai_patch_secret_mask_keep_set_clear_and_export() {
        let (mut config, root) = temp_config("ai-patch");
        let secret = "sk-ai-secret-value";

        let mut actions = Vec::new();
        let mut keys = Vec::new();
        let set_patch = SettingsPatch {
            ai_enabled: Some(true),
            ai_base_url: Some(" https://api.example.test/v1 ".to_owned()),
            ai_model: Some(" gpt-4o-mini ".to_owned()),
            ai_timeout_secs: Some(30),
            ai_max_output_tokens: Some(2048),
            ai_api_key: Some(secret.to_owned()),
            ..SettingsPatch::default()
        };
        apply_patch(&mut config, &set_patch, &mut actions, &mut keys).unwrap();
        assert!(config.ai.enabled);
        assert_eq!(config.ai.base_url, "https://api.example.test/v1");
        assert_eq!(config.ai.model, "gpt-4o-mini");
        assert_eq!(config.ai.timeout_secs, 30);
        assert_eq!(config.ai.max_output_tokens, 2048);
        assert_eq!(config.ai.api_key, secret);
        assert_eq!(keys, vec![SECRET_AI_API_KEY.to_owned()]);
        assert_eq!(
            actions,
            vec![SecretAction::Set {
                key: SECRET_AI_API_KEY.to_owned(),
                value: secret.to_owned(),
            }]
        );
        config.validate().unwrap();

        let debug_patch = format!("{set_patch:?}");
        assert!(!debug_patch.contains(secret), "{debug_patch}");

        let sanitized = sanitized_config(&config);
        assert!(sanitized.ai.api_key.is_empty());
        let sanitized_toml = sanitized_toml(&config).unwrap();
        assert!(!sanitized_toml.contains(secret), "{sanitized_toml}");
        assert!(
            !sanitized_toml
                .lines()
                .any(|line| line.trim_start().starts_with("api_key")),
            "{sanitized_toml}"
        );
        let exported = export_toml(&config, &keys).unwrap();
        assert!(!exported.contains(secret), "{exported}");
        assert!(exported.contains("api_key = \"***\""), "{exported}");
        assert!(exported.contains("enabled = true"), "{exported}");
        assert!(
            exported.contains("base_url = \"https://api.example.test/v1\""),
            "{exported}"
        );
        assert!(
            Config::from_toml_str(&exported).unwrap().validate().is_ok(),
            "{exported}"
        );
        let mut unsafe_url = config.clone();
        unsafe_url.ai.enabled = false;
        unsafe_url.ai.base_url = "https://user:pass@api.example.test/v1".to_owned();
        let redacted_toml = crate::settings::sanitized_toml(&unsafe_url).unwrap();
        assert!(!redacted_toml.contains("user:pass"), "{redacted_toml}");
        assert!(
            redacted_toml.contains("base_url = \"https://api.example.test/v1\""),
            "{redacted_toml}"
        );

        // `***` keeps the stored value and plans no action.
        let mut actions = Vec::new();
        let keep_patch = SettingsPatch {
            ai_api_key: Some(SECRET_MASK.to_owned()),
            ..SettingsPatch::default()
        };
        apply_patch(&mut config, &keep_patch, &mut actions, &mut keys).unwrap();
        assert_eq!(config.ai.api_key, secret);
        assert_eq!(keys, vec![SECRET_AI_API_KEY.to_owned()]);
        assert!(actions.is_empty());

        // Empty string clears the value and retires the secret key.
        let clear_patch = SettingsPatch {
            ai_api_key: Some(String::new()),
            ..SettingsPatch::default()
        };
        apply_patch(&mut config, &clear_patch, &mut actions, &mut keys).unwrap();
        assert!(config.ai.api_key.is_empty());
        assert!(keys.is_empty());
        assert_eq!(
            actions,
            vec![SecretAction::Clear {
                key: SECRET_AI_API_KEY.to_owned(),
            }]
        );
        config.validate().unwrap();

        // Inline export/import parsing recognizes ai.api_key masks.
        let (_, ai_key, _) = inline_secret_values("[ai]\napi_key = \"***\"\n").unwrap();
        assert_eq!(ai_key.as_deref(), Some(SECRET_MASK));

        // Validation interaction: enabling AI requires a valid base URL and
        // model; ranges are always enforced.
        let mut invalid = Config::default();
        let mut actions = Vec::new();
        let mut keys = Vec::new();
        apply_patch(
            &mut invalid,
            &SettingsPatch {
                ai_enabled: Some(true),
                ..SettingsPatch::default()
            },
            &mut actions,
            &mut keys,
        )
        .unwrap();
        let err = invalid.validate().unwrap_err().to_string();
        assert!(err.contains("ai.base_url"), "{err}");
        assert!(err.contains("ai.model"), "{err}");

        let mut invalid_url = Config::default();
        let mut actions = Vec::new();
        let mut keys = Vec::new();
        apply_patch(
            &mut invalid_url,
            &SettingsPatch {
                ai_enabled: Some(true),
                ai_base_url: Some("https://user:pass@api.example.test/v1".to_owned()),
                ai_model: Some("m".to_owned()),
                ..SettingsPatch::default()
            },
            &mut actions,
            &mut keys,
        )
        .unwrap();
        let err = invalid_url.validate().unwrap_err().to_string();
        assert!(err.contains("ai.base_url"), "{err}");

        for (patch, field) in [
            (
                SettingsPatch {
                    ai_timeout_secs: Some(4),
                    ..SettingsPatch::default()
                },
                "ai.timeout_secs",
            ),
            (
                SettingsPatch {
                    ai_max_output_tokens: Some(8193),
                    ..SettingsPatch::default()
                },
                "ai.max_output_tokens",
            ),
        ] {
            let mut range = Config::default();
            let mut actions = Vec::new();
            let mut keys = Vec::new();
            apply_patch(&mut range, &patch, &mut actions, &mut keys).unwrap();
            let err = range.validate().unwrap_err().to_string();
            assert!(err.contains(field), "{err}");
        }

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn sanitized_config_redacts_rule_url_credentials_but_keeps_benign_query() {
        let (mut config, root) = temp_config("sanitize-url");
        config.rules.sources[0].url =
            "https://user:secret@example.test/feed.rules?auth_key=leak&format=rules#frag"
                .to_owned();
        let toml = sanitized_toml(&config).unwrap();
        assert!(
            toml.contains("https://example.test/feed.rules?format=rules"),
            "{toml}"
        );
        assert!(!toml.contains("user:secret"), "{toml}");
        assert!(!toml.contains("auth_key=leak"), "{toml}");
        assert!(!toml.contains("frag"), "{toml}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn secret_commit_rolls_back_partial_failure_and_keeps_pending() {
        let (config, root) = temp_config("partial-commit");
        let store = SecretStore::for_config(&config);
        let key_a = "rules.sources.a.auth_key";
        let key_b = "rules.sources.b.auth_key";
        let keys = vec![key_a.to_owned(), key_b.to_owned()];
        store.set_pending(key_a, Some("old-a")).unwrap();
        store.set_pending(key_b, Some("old-b")).unwrap();
        let commit = store.commit(&[], &keys).unwrap();
        commit.disarm();
        store.discard_pending();
        assert_eq!(mode(&store.active_path(key_a)), 0o600);
        assert_eq!(mode(&store.active_dir), 0o700);

        store.set_pending(key_a, Some("new-a")).unwrap();
        // A directory at the second pending value path makes reading it fail
        // after the first secret was already written.
        let sabotage = store.pending_dir.join(SecretStore::file_name(key_b));
        fs::create_dir_all(&sabotage).unwrap();
        assert!(store.commit(&keys, &keys).is_err(), "commit must fail");
        assert_eq!(
            fs::read_to_string(store.active_path(key_a)).unwrap(),
            "old-a"
        );
        assert_eq!(
            fs::read_to_string(store.active_path(key_b)).unwrap(),
            "old-b"
        );
        assert_eq!(mode(&store.active_path(key_a)), 0o600);
        assert_eq!(mode(&store.active_dir), 0o700);
        // Pending files are untouched by a failed commit.
        assert_eq!(
            fs::read_to_string(store.pending_value_path_key(key_a)).unwrap(),
            "new-a"
        );
        assert!(
            !fs::read_dir(&store.active_dir)
                .unwrap()
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().starts_with('.'))
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn pending_actions_rollback_cleans_orphans_and_temp_files() {
        let (config, root) = temp_config("pending-undo");
        let store = SecretStore::for_config(&config);
        let key_a = "rules.sources.a.auth_key";
        let key_b = "rules.sources.b.auth_key";
        store.set_pending(key_a, Some("draft-old")).unwrap();

        let undo = store
            .apply_pending_actions(&[
                SecretAction::Set {
                    key: key_a.to_owned(),
                    value: "draft-new".to_owned(),
                },
                SecretAction::Set {
                    key: key_b.to_owned(),
                    value: "draft-b".to_owned(),
                },
            ])
            .unwrap();
        drop(undo);
        assert_eq!(
            fs::read_to_string(store.pending_value_path_key(key_a)).unwrap(),
            "draft-old"
        );
        assert!(!store.pending_value_path_key(key_b).exists());

        let sabotage = store.pending_dir.join(SecretStore::file_name(key_b));
        fs::create_dir_all(&sabotage).unwrap();
        let result = store.apply_pending_actions(&[
            SecretAction::Set {
                key: key_a.to_owned(),
                value: "draft-orphan".to_owned(),
            },
            SecretAction::Set {
                key: key_b.to_owned(),
                value: "draft-b".to_owned(),
            },
        ]);
        assert!(result.is_err());
        assert_eq!(
            fs::read_to_string(store.pending_value_path_key(key_a)).unwrap(),
            "draft-old"
        );
        assert!(
            !fs::read_dir(&store.pending_dir)
                .unwrap()
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().starts_with('.'))
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn restore_file_uses_private_permissions_and_cleans_temporary_files() {
        let (config, root) = temp_config("restore-perms");
        let store = SecretStore::for_config(&config);
        let target = store.active_dir.join("secret-file");
        restore_file(&target, Some(b"restored"), true).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "restored");
        assert_eq!(mode(&target), 0o600);
        assert_eq!(mode(&store.active_dir), 0o700);
        assert!(
            !fs::read_dir(&store.active_dir)
                .unwrap()
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().starts_with('.'))
        );
        restore_file(&target, None, true).unwrap();
        assert!(!target.exists());
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn rules_include_escapes_newlines_and_carriage_returns() {
        let (mut config, root) = temp_config("yaml-escape");
        config.rules.rules_dir = root.join("rules\nwith\rcontrol");
        let files = generated_files(&config).unwrap();
        let (_, content) = files
            .iter()
            .find(|(path, _)| {
                path.file_name()
                    .is_some_and(|name| name == "rules-include.yaml")
            })
            .unwrap();
        let text = String::from_utf8(content.clone()).unwrap();
        assert!(text.contains("rules\\nwith\\rcontrol/current"), "{text}");
        assert_eq!(text.lines().count(), 4, "{text}");
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn apply_patch_plans_rule_source_auth_keys() {
        let (mut config, root) = temp_config("patch-auth-keys");
        let source = "et/open";
        let key = "rules.sources.et/open.auth_key";

        let mut actions = Vec::new();
        let mut keys = Vec::new();
        let set_patch = SettingsPatch {
            rule_source_auth_keys: Some(BTreeMap::from([(
                source.to_owned(),
                "api-key-123".to_owned(),
            )])),
            ..SettingsPatch::default()
        };
        apply_patch(&mut config, &set_patch, &mut actions, &mut keys).unwrap();
        assert_eq!(
            config.rules.sources[0].auth_key.as_deref(),
            Some("api-key-123")
        );
        assert_eq!(keys, vec![key.to_owned()]);
        assert_eq!(
            actions,
            vec![SecretAction::Set {
                key: key.to_owned(),
                value: "api-key-123".to_owned(),
            }]
        );

        // `***` keeps the stored value and plans no action.
        let mut actions = Vec::new();
        let keep_patch = SettingsPatch {
            rule_source_auth_keys: Some(BTreeMap::from([(
                source.to_owned(),
                SECRET_MASK.to_owned(),
            )])),
            ..SettingsPatch::default()
        };
        apply_patch(&mut config, &keep_patch, &mut actions, &mut keys).unwrap();
        assert_eq!(
            config.rules.sources[0].auth_key.as_deref(),
            Some("api-key-123")
        );
        assert_eq!(keys, vec![key.to_owned()]);
        assert!(actions.is_empty());

        // An empty string clears the value and retires the secret key.
        let mut actions = Vec::new();
        let clear_patch = SettingsPatch {
            rule_source_auth_keys: Some(BTreeMap::from([(source.to_owned(), String::new())])),
            ..SettingsPatch::default()
        };
        apply_patch(&mut config, &clear_patch, &mut actions, &mut keys).unwrap();
        assert!(config.rules.sources[0].auth_key.is_none());
        assert!(keys.is_empty());
        assert_eq!(
            actions,
            vec![SecretAction::Clear {
                key: key.to_owned(),
            }]
        );

        // Unknown sources are rejected instead of being silently dropped.
        let unknown = SettingsPatch {
            rule_source_auth_keys: Some(BTreeMap::from([(
                "missing/source".to_owned(),
                "value".to_owned(),
            )])),
            ..SettingsPatch::default()
        };
        let mut actions = Vec::new();
        let err = apply_patch(&mut config, &unknown, &mut actions, &mut keys).unwrap_err();
        match err {
            SettingsError::InvalidField { field, message } => {
                assert_eq!(field, "rule_source_auth_keys.missing/source");
                assert!(!message.contains("value"), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(actions.is_empty());

        // Over-long values are rejected without echoing the value.
        let long_secret = "x".repeat(crate::config::MAX_SECRET_LENGTH + 1);
        let long_patch = SettingsPatch {
            rule_source_auth_keys: Some(BTreeMap::from([(source.to_owned(), long_secret.clone())])),
            ..SettingsPatch::default()
        };
        let err = apply_patch(&mut config, &long_patch, &mut actions, &mut keys).unwrap_err();
        match err {
            SettingsError::InvalidField { field, message } => {
                assert_eq!(field, "rule_source_auth_keys.et/open");
                assert!(!message.contains(&long_secret), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }

        // Header-invalid values (control characters/newlines) are rejected
        // with the same field location and without echoing the value.
        for invalid in ["bad\nvalue", "bad\rvalue", "bad\0value", "中文密钥"] {
            let invalid_patch = SettingsPatch {
                rule_source_auth_keys: Some(BTreeMap::from([(
                    source.to_owned(),
                    invalid.to_owned(),
                )])),
                ..SettingsPatch::default()
            };
            let mut invalid_actions = Vec::new();
            let result = apply_patch(&mut config, &invalid_patch, &mut invalid_actions, &mut keys);
            let err = result.unwrap_err();
            match err {
                SettingsError::InvalidField { field, message } => {
                    assert_eq!(field, "rule_source_auth_keys.et/open");
                    assert!(!message.contains(invalid), "{message}");
                    assert!(!message.contains("bad"), "{message}");
                }
                other => panic!("unexpected error: {other:?}"),
            }
            assert!(invalid_actions.is_empty());
        }
        assert!(config.rules.sources[0].auth_key.is_none());
        assert!(keys.is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn apply_patch_validates_placeholder_source_auth_keys_as_path_segments() {
        let (mut config, root) = temp_config("patch-placeholder-key");
        let source_name = config.rules.sources[0].name.clone();
        config.rules.sources[0].url =
            "https://example.test/v2/exports/{auth_key}/feed.rules".to_owned();
        let key = rule_auth_key_secret(&source_name);

        let mut actions = Vec::new();
        let mut keys = Vec::new();
        for invalid in [
            "bad/key",
            "bad?key",
            "bad#key",
            "bad%20key",
            "bad key",
            "中文",
        ] {
            let patch = SettingsPatch {
                rule_source_auth_keys: Some(BTreeMap::from([(
                    source_name.clone(),
                    invalid.to_owned(),
                )])),
                ..SettingsPatch::default()
            };
            let err = apply_patch(&mut config, &patch, &mut actions, &mut keys).unwrap_err();
            match err {
                SettingsError::InvalidField { field, message } => {
                    assert_eq!(field, format!("rule_source_auth_keys.{source_name}"));
                    assert!(!message.contains(invalid), "{message}");
                }
                other => panic!("unexpected error: {other:?}"),
            }
            assert!(config.rules.sources[0].auth_key.is_none());
        }

        let patch = SettingsPatch {
            rule_source_auth_keys: Some(BTreeMap::from([(
                source_name.clone(),
                "good-key_1.~".to_owned(),
            )])),
            ..SettingsPatch::default()
        };
        apply_patch(&mut config, &patch, &mut actions, &mut keys).unwrap();
        assert_eq!(
            config.rules.sources[0].auth_key.as_deref(),
            Some("good-key_1.~")
        );
        assert_eq!(keys, vec![key.clone()]);
        assert_eq!(
            actions,
            vec![SecretAction::Set {
                key: key.clone(),
                value: "good-key_1.~".to_owned(),
            }]
        );

        let mut actions = Vec::new();
        let keep = SettingsPatch {
            rule_source_auth_keys: Some(BTreeMap::from([(
                source_name.clone(),
                SECRET_MASK.to_owned(),
            )])),
            ..SettingsPatch::default()
        };
        apply_patch(&mut config, &keep, &mut actions, &mut keys).unwrap();
        assert_eq!(
            config.rules.sources[0].auth_key.as_deref(),
            Some("good-key_1.~")
        );
        assert!(actions.is_empty());

        let clear = SettingsPatch {
            rule_source_auth_keys: Some(BTreeMap::from([(source_name, String::new())])),
            ..SettingsPatch::default()
        };
        apply_patch(&mut config, &clear, &mut actions, &mut keys).unwrap();
        assert!(config.rules.sources[0].auth_key.is_none());
        assert!(keys.is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn sanitized_config_redacts_literal_auth_keys_and_keeps_placeholder() {
        let (mut config, root) = temp_config("sanitize-source-url");
        config.rules.sources[0].url =
            "https://example.test/literal-key/feed.rules?format=rules".to_owned();
        config.rules.sources[0].auth_key = Some("literal-key".to_owned());
        config.rules.sources[1].url =
            "https://example.test/v2/exports/{auth_key}/feed.rules".to_owned();
        config.rules.sources[1].auth_key = Some("auth_key".to_owned());

        let sanitized = sanitized_config(&config);
        assert_eq!(
            sanitized.rules.sources[0].url,
            "https://example.test/***/feed.rules?format=rules"
        );
        assert!(sanitized.rules.sources[0].auth_key.is_none());
        assert_eq!(
            sanitized.rules.sources[1].url,
            "https://example.test/v2/exports/{auth_key}/feed.rules"
        );
        assert!(sanitized.rules.sources[1].auth_key.is_none());
        let toml = sanitized_toml(&config).unwrap();
        assert!(!toml.contains("literal-key"), "{toml}");
        assert!(toml.contains("{auth_key}"), "{toml}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn secret_redaction_uses_each_source_secret_and_masks_url_path_query_literals() {
        let mut by_source = BTreeMap::new();
        by_source.insert("legacy".to_owned(), "rules".to_owned());
        by_source.insert("short-a".to_owned(), "a".to_owned());
        by_source.insert("star".to_owned(), "*".to_owned());
        by_source.insert("template-v2".to_owned(), "v2".to_owned());
        by_source.insert("template-open".to_owned(), "open".to_owned());
        let redaction = SecretRedaction::from_parts(
            by_source,
            ["rules", "sentinel", "a", "*", "***"].map(str::to_owned),
        );
        let toml = r#"[rules]
enabled = false

[[rules.sources]]
name = "et/open"
url = "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz"
format = "tar.gz"

[[rules.sources]]
name = "rules"
url = "https://example.test/v2/exports/{auth_key}/feed.rules"
format = "rules"

[[rules.sources]]
name = "legacy"
# url = "https://example.test/rules/comment.rules"
url = "https://example.test/rules/a/feed.rules?format=rules"
format = "rules"

[[rules.sources]]
name = "short-a"
url = "https://example.test/a/b/feed.rules?x=a"
format = "rules"

[[rules.sources]]
name = "star"
url = 'https://example.test/*/feed*.rules?x=*&y=***'
format = "rules"

[[rules.sources]]
name = "unmapped"
url = "https://example.test/sentinel/feed.rules?format=sentinel"
format = "rules"

[[rules.sources]]
name = "template-v2"
url = "https://example.test/v2/files/exports/{auth_key}/feed.rules"
format = "rules"

[[rules.sources]]
name = "template-open"
url = "https://example.test/v2/files/exports/{auth_key}/feed.rules?format=open"
format = "rules"

[storage.clickhouse]
url = "https://example.test/rules/clickhouse"
password = "rules"

[paths]
data_dir = "/var/lib/sentinel"

[notes]
multiline = """
url = "https://example.test/rules/multiline.rules"
"""
"#;
        let redacted = redaction.redact_toml(toml);
        let parsed: toml::Table = toml::from_str(&redacted).expect("redacted TOML must parse");
        assert!(parsed.contains_key("rules"));
        let sources = parsed["rules"]["sources"].as_array().unwrap();
        let url_of = |name: &str| {
            sources
                .iter()
                .find(|source| source["name"].as_str() == Some(name))
                .unwrap()["url"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            url_of("et/open"),
            "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz",
            "a source without its own secret must not be rewritten by other secrets"
        );
        assert_eq!(
            url_of("rules"),
            "https://example.test/v2/exports/{auth_key}/feed.rules"
        );
        assert_eq!(
            url_of("legacy"),
            "https://example.test/***/a/feed.***?format=***",
            "only the legacy source's own secret masks path/query substrings"
        );
        assert_eq!(
            url_of("short-a"),
            "https://example.test/***/b/feed.rules?x=***"
        );
        assert_eq!(
            url_of("star"),
            "https://example.test/***/feed***.rules?x=***&y=***",
            "existing *** must not grow"
        );
        assert_eq!(
            url_of("unmapped"),
            "https://example.test/sentinel/feed.rules?format=sentinel",
            "shared/other values must not touch a source with no own secret"
        );
        assert_eq!(
            url_of("template-v2"),
            "https://example.test/v2/files/exports/{auth_key}/feed.rules"
        );
        assert_eq!(
            url_of("template-open"),
            "https://example.test/v2/files/exports/{auth_key}/feed.rules?format=open",
            "template URLs keep fixed segments and benign query verbatim"
        );
        assert_eq!(parsed["rules"]["enabled"].as_bool(), Some(false));
        assert_eq!(
            parsed["storage"]["clickhouse"]["url"].as_str(),
            Some("https://example.test/rules/clickhouse")
        );
        assert_eq!(
            parsed["paths"]["data_dir"].as_str(),
            Some("/var/lib/sentinel")
        );
        assert!(
            redacted.contains("# url = \"https://example.test/rules/comment.rules\""),
            "{redacted}"
        );
        assert!(
            redacted.contains("url = \"https://example.test/rules/multiline.rules\""),
            "{redacted}"
        );
        assert!(redacted.contains("name = \"rules\""), "{redacted}");
        assert!(redacted.contains("format = \"rules\""), "{redacted}");

        let diff = redaction.redact_diff(concat!(
            "--- applied\n",
            "+++ desired\n",
            "-rules.sources[0].url = \"https://example.test/rules/feed.rules\"\n",
            "+url = \"https://example.test/{auth_key}/feed.rules\"\n",
            "-# secret rules.sources.legacy.auth_key: configured\n",
            "+[rules]\n",
            "+data_dir = \"/var/lib/sentinel\"\n",
            " [[rules.sources]]\n",
            " name = \"legacy\"\n",
            "-url = \"https://example.test/rules/feed.rules?format=rules\"\n",
            "+url = \"https://example.test/v2/exports/{auth_key}/feed.rules\"\n",
            " [[rules.sources]]\n",
            " name = \"et/open\"\n",
            " url = \"https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz\"\n",
            "-[[rules.sources]]\n",
            "-name = \"short-a\"\n",
            "-url = \"https://example.test/a/feed.rules?x=a\"\n",
            "+[[rules.sources]]\n",
            "+name = \"legacy\"\n",
            "+url = \"https://example.test/rules/feed.rules?format=rules\"\n",
        ));
        assert!(
            diff.contains("-rules.sources[0].url = \"https://example.test/***/feed.***\""),
            "{diff}"
        );
        assert!(
            diff.contains("+url = \"https://example.test/{auth_key}/feed.rules\""),
            "{diff}"
        );
        assert!(
            diff.contains("-# secret rules.sources.legacy.auth_key: configured"),
            "{diff}"
        );
        assert!(diff.contains("+[rules]\n"), "{diff}");
        assert!(diff.contains("+data_dir = \"/var/lib/sentinel\""), "{diff}");
        assert!(
            diff.contains("-url = \"https://example.test/***/feed.***?format=***\""),
            "source context selects the legacy secret: {diff}"
        );
        assert!(
            diff.contains(
                " url = \"https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz\""
            ),
            "et/open has no own secret and must stay unchanged: {diff}"
        );
        assert!(
            diff.contains("-url = \"https://example.test/***/feed.rules?x=***\""),
            "old-side source context selects short-a: {diff}"
        );
        assert!(
            diff.contains("+url = \"https://example.test/***/feed.***?format=***\""),
            "new-side source context selects legacy: {diff}"
        );
    }

    #[test]
    fn behavior_patch_fields_validate_and_need_restart() {
        let mut config = Config::default();
        assert!(!config.behavior.enabled);
        let patch = SettingsPatch {
            behavior_enabled: Some(true),
            behavior_interval_secs: Some(120),
            behavior_lookback_secs: Some(1_200),
            behavior_cooldown_secs: Some(600),
            behavior_query_timeout_ms: Some(2_000),
            behavior_max_alerts_per_run: Some(7),
            behavior_beacon_enabled: Some(false),
            behavior_beacon_min_connections: Some(20),
            behavior_beacon_max_jitter: Some(0.1),
            behavior_dns_tunnel_enabled: Some(false),
            behavior_dns_tunnel_min_queries: Some(40),
            behavior_dns_tunnel_min_entropy: Some(4.0),
            behavior_mining_enabled: Some(false),
            behavior_mining_min_connections: Some(8),
            behavior_discovery_scan_enabled: Some(false),
            behavior_scan_min_ports: Some(25),
            behavior_scan_min_hosts: Some(12),
            behavior_scan_window_secs: Some(120),
            behavior_new_domain_enabled: Some(false),
            behavior_new_asn_enabled: Some(false),
            behavior_new_fingerprint_enabled: Some(false),
            behavior_self_signed_enabled: Some(false),
            behavior_exfil_enabled: Some(false),
            behavior_exfil_min_duration_secs: Some(600),
            behavior_exfil_min_bytes: Some(2_097_152),
            behavior_exfil_min_ratio: Some(0.6),
            behavior_baseline_seed_window_secs: Some(7_200),
            ..SettingsPatch::default()
        };
        let mut actions = Vec::new();
        let mut keys = Vec::new();
        apply_patch(&mut config, &patch, &mut actions, &mut keys).unwrap();
        assert!(config.validate().is_ok());
        assert!(config.behavior.enabled);
        assert_eq!(config.behavior.interval_secs, 120);
        assert_eq!(config.behavior.lookback_secs, 1_200);
        assert_eq!(config.behavior.cooldown_secs, 600);
        assert_eq!(config.behavior.query_timeout_ms, 2_000);
        assert_eq!(config.behavior.max_alerts_per_run, 7);
        assert!(!config.behavior.beacon_enabled);
        assert_eq!(config.behavior.beacon_min_connections, 20);
        assert!((config.behavior.beacon_max_jitter - 0.1).abs() < f64::EPSILON);
        assert!(!config.behavior.dns_tunnel_enabled);
        assert_eq!(config.behavior.dns_tunnel_min_queries, 40);
        assert!((config.behavior.dns_tunnel_min_entropy - 4.0).abs() < f64::EPSILON);
        assert!(!config.behavior.mining_enabled);
        assert_eq!(config.behavior.mining_min_connections, 8);
        assert!(!config.behavior.discovery_scan_enabled);
        assert_eq!(config.behavior.scan_min_ports, 25);
        assert_eq!(config.behavior.scan_min_hosts, 12);
        assert_eq!(config.behavior.scan_window_secs, 120);
        assert!(!config.behavior.new_domain_enabled);
        assert!(!config.behavior.new_asn_enabled);
        assert!(!config.behavior.new_fingerprint_enabled);
        assert!(!config.behavior.self_signed_enabled);
        assert!(!config.behavior.exfil_enabled);
        assert_eq!(config.behavior.exfil_min_duration_secs, 600);
        assert_eq!(config.behavior.exfil_min_bytes, 2_097_152);
        assert!((config.behavior.exfil_min_ratio - 0.6).abs() < f64::EPSILON);
        assert_eq!(config.behavior.baseline_seed_window_secs, 7_200);

        let changed = changed_keys(&Config::default(), &config);
        for key in [
            "behavior.enabled",
            "behavior.interval_secs",
            "behavior.lookback_secs",
            "behavior.cooldown_secs",
            "behavior.query_timeout_ms",
            "behavior.max_alerts_per_run",
            "behavior.beacon_enabled",
            "behavior.beacon_min_connections",
            "behavior.beacon_max_jitter",
            "behavior.dns_tunnel_enabled",
            "behavior.dns_tunnel_min_queries",
            "behavior.dns_tunnel_min_entropy",
            "behavior.mining_enabled",
            "behavior.mining_min_connections",
            "behavior.discovery_scan_enabled",
            "behavior.scan_min_ports",
            "behavior.scan_min_hosts",
            "behavior.scan_window_secs",
            "behavior.new_domain_enabled",
            "behavior.new_asn_enabled",
            "behavior.new_fingerprint_enabled",
            "behavior.self_signed_enabled",
            "behavior.exfil_enabled",
            "behavior.exfil_min_duration_secs",
            "behavior.exfil_min_bytes",
            "behavior.exfil_min_ratio",
            "behavior.baseline_seed_window_secs",
        ] {
            let entry = changed
                .iter()
                .find(|(name, _)| *name == key)
                .unwrap_or_else(|| panic!("missing changed key {key}"));
            assert!(!entry.1, "{key} must require a restart, not hot apply");
        }

        let mut invalid = config.clone();
        let invalid_patch = SettingsPatch {
            behavior_lookback_secs: Some(600),
            behavior_scan_window_secs: Some(601),
            ..SettingsPatch::default()
        };
        apply_patch(&mut invalid, &invalid_patch, &mut actions, &mut keys).unwrap();
        let err = invalid.validate().unwrap_err();
        let mapped = config_validation_error(err);
        let SettingsError::InvalidConfig { field, message } = mapped else {
            panic!("expected invalid config");
        };
        assert_eq!(field.as_deref(), Some("behavior.scan_window_secs"));
        assert!(message.contains("behavior.scan_window_secs"), "{message}");

        // baseline_seed_window_secs must be at least lookback_secs.
        let mut invalid_seed = Config::default();
        let seed_patch = SettingsPatch {
            behavior_lookback_secs: Some(7_200),
            behavior_baseline_seed_window_secs: Some(3_600),
            ..SettingsPatch::default()
        };
        apply_patch(&mut invalid_seed, &seed_patch, &mut actions, &mut keys).unwrap();
        let err = invalid_seed.validate().unwrap_err();
        let mapped = config_validation_error(err);
        let SettingsError::InvalidConfig { field, message } = mapped else {
            panic!("expected invalid config");
        };
        assert_eq!(field.as_deref(), Some("behavior.baseline_seed_window_secs"));
        assert!(
            message.contains("behavior.baseline_seed_window_secs"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn rules_reload_timeout_changes_are_reported_as_needs_restart() {
        let runtime = SettingsRuntime::new(Config::default());
        let mut updated = Config::default();
        updated.rules.reload_timeout_ms = 1_800_000;
        runtime.apply_runtime(&updated).await.unwrap();
        let restart = runtime.needs_restart();
        assert!(
            restart.iter().any(|key| key == "rules.reload_timeout_ms"),
            "{restart:?}"
        );
        assert!(!runtime.can_hot("rules.reload_timeout_ms"));
    }

    #[tokio::test]
    async fn behavior_changes_are_reported_as_needs_restart() {
        let runtime = SettingsRuntime::new(Config::default());
        let mut updated = Config::default();
        updated.behavior.enabled = true;
        updated.behavior.interval_secs = 60;
        runtime.apply_runtime(&updated).await.unwrap();
        let restart = runtime.needs_restart();
        assert!(restart.iter().any(|key| key == "behavior.enabled"));
        assert!(restart.iter().any(|key| key == "behavior.interval_secs"));
        assert!(!runtime.can_hot("behavior.enabled"));
    }

    #[test]
    fn anomaly_patch_fields_validate_and_need_restart() {
        let mut config = Config::default();
        assert!(config.anomaly.enabled);
        assert!(!config.anomaly.decode_enabled);
        assert!(!config.anomaly.stream_enabled);
        assert!(config.anomaly.applayer_enabled);
        assert_eq!(config.anomaly.ignore_events.len(), 8);
        assert_eq!(config.anomaly.max_alerts_per_minute, 20);
        let patch = SettingsPatch {
            anomaly_enabled: Some(false),
            anomaly_decode_enabled: Some(true),
            anomaly_stream_enabled: Some(true),
            anomaly_applayer_enabled: Some(false),
            anomaly_ignore_events: Some(vec![" applayer ".to_owned(), "stream".to_owned()]),
            anomaly_dedupe_window_secs: Some(0),
            anomaly_max_alerts_per_minute: Some(0),
            ..SettingsPatch::default()
        };
        let mut actions = Vec::new();
        let mut keys = Vec::new();
        apply_patch(&mut config, &patch, &mut actions, &mut keys).unwrap();
        assert!(config.validate().is_ok());
        assert!(!config.anomaly.enabled);
        assert!(config.anomaly.decode_enabled);
        assert!(config.anomaly.stream_enabled);
        assert!(!config.anomaly.applayer_enabled);
        assert_eq!(
            config.anomaly.ignore_events,
            vec![" applayer ".to_owned(), "stream".to_owned()]
        );
        assert_eq!(config.anomaly.dedupe_window_secs, 0);
        assert_eq!(config.anomaly.max_alerts_per_minute, 0);

        let changed = changed_keys(&Config::default(), &config);
        for key in [
            "anomaly.enabled",
            "anomaly.decode_enabled",
            "anomaly.stream_enabled",
            "anomaly.applayer_enabled",
            "anomaly.ignore_events",
            "anomaly.dedupe_window_secs",
            "anomaly.max_alerts_per_minute",
        ] {
            let entry = changed
                .iter()
                .find(|(name, _)| *name == key)
                .unwrap_or_else(|| panic!("missing changed key {key}"));
            assert!(!entry.1, "{key} must require a restart, not hot apply");
        }

        let too_many: Vec<String> = (0..257).map(|index| format!("evt-{index}")).collect();
        for (patch, expected_field) in [
            (
                SettingsPatch {
                    anomaly_dedupe_window_secs: Some(86_401),
                    ..SettingsPatch::default()
                },
                "anomaly_dedupe_window_secs",
            ),
            (
                SettingsPatch {
                    anomaly_max_alerts_per_minute: Some(100_001),
                    ..SettingsPatch::default()
                },
                "anomaly_max_alerts_per_minute",
            ),
            (
                SettingsPatch {
                    anomaly_ignore_events: Some(vec![String::new()]),
                    ..SettingsPatch::default()
                },
                "anomaly_ignore_events",
            ),
            (
                SettingsPatch {
                    anomaly_ignore_events: Some(vec!["a".repeat(129)]),
                    ..SettingsPatch::default()
                },
                "anomaly_ignore_events",
            ),
            (
                SettingsPatch {
                    anomaly_ignore_events: Some(vec!["bad\nname".to_owned()]),
                    ..SettingsPatch::default()
                },
                "anomaly_ignore_events",
            ),
            (
                SettingsPatch {
                    anomaly_ignore_events: Some(too_many),
                    ..SettingsPatch::default()
                },
                "anomaly_ignore_events",
            ),
        ] {
            let mut invalid = Config::default();
            apply_patch(&mut invalid, &patch, &mut actions, &mut keys).unwrap();
            let err = invalid.validate().unwrap_err();
            let mapped = patch_validation_error(err, &Config::default(), &invalid);
            let SettingsError::InvalidConfig { field, message } = mapped else {
                panic!("expected invalid config");
            };
            assert_eq!(field.as_deref(), Some(expected_field), "{message}");
            assert!(message.contains("anomaly."), "{message}");
        }
    }

    #[tokio::test]
    async fn anomaly_changes_are_reported_as_needs_restart() {
        let runtime = SettingsRuntime::new(Config::default());
        let mut updated = Config::default();
        updated.anomaly.enabled = false;
        updated.anomaly.dedupe_window_secs = 600;
        runtime.apply_runtime(&updated).await.unwrap();
        let restart = runtime.needs_restart();
        assert!(restart.iter().any(|key| key == "anomaly.enabled"));
        assert!(
            restart
                .iter()
                .any(|key| key == "anomaly.dedupe_window_secs")
        );
        assert!(!runtime.can_hot("anomaly.enabled"));
        let mut old = Config::default();
        old.anomaly.enabled = false;
        let (applied, restart) = runtime.classify_apply(&old, &updated);
        assert!(!applied.iter().any(|key| key.starts_with("anomaly.")));
        assert!(restart.iter().any(|key| key == "anomaly.enabled"));
    }

    #[test]
    fn debug_redacts_secret_fields() {
        let patch = SettingsPatch {
            storage_clickhouse_password: Some("patch-secret".to_owned()),
            rule_source_auth_keys: Some(BTreeMap::from([(
                "et/open".to_owned(),
                "rule-source-secret".to_owned(),
            )])),
            ..SettingsPatch::default()
        };
        let debug = format!("{patch:?}");
        assert!(!debug.contains("patch-secret"), "{debug}");
        assert!(!debug.contains("rule-source-secret"), "{debug}");
        assert!(debug.contains("rule_source_auth_keys"), "{debug}");
        assert!(debug.contains("et/open"), "{debug}");
        assert!(debug.contains("***"), "{debug}");
        let request = SettingsImportRequest {
            config_toml: "password = \"inline-secret\"".to_owned(),
            secrets: BTreeMap::from([(
                SECRET_CLICKHOUSE_PASSWORD.to_owned(),
                "map-secret".to_owned(),
            )]),
        };
        let debug = format!("{request:?}");
        assert!(!debug.contains("inline-secret"), "{debug}");
        assert!(!debug.contains("map-secret"), "{debug}");
        assert!(debug.contains("***"), "{debug}");
    }
}
