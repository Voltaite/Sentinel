//! Version directories and the atomic `current` pointer (PLAN.md §6.3 steps
//! 5, 9 and the rollback path).
//!
//! Layout below `rules.rules_dir`:
//!
//! ```text
//! versions/20261214T031512Z/
//!     sentinel.rules      merged, overrides already applied
//!     manifest.json       sources, hashes, counts, override report
//!     rules.jsonl         one rule_sids row per line (for rollback)
//! current -> versions/20261214T031512Z
//! ```
//!
//! `current` is a relative symlink replaced with `rename(2)`, so a reader
//! (Suricata on reload) either sees the old target or the new one, never a
//! half-written link. `sentinel rules rollback` is another pointer switch to
//! the newest other version.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::enrich::RuleSid;

use super::parse::OverrideReport;
use super::source::{AuxFile, aux_paths_parent_child_conflict, validate_aux_file_path};

/// Upper bound for one `manifest.json` (regular file, parsed whole).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Upper bound for one `rules.jsonl` file.
pub const MAX_RULES_JSONL_BYTES: u64 = 256 * 1024 * 1024;
/// Upper bound for one line of `rules.jsonl` including its newline.
pub const MAX_RULE_LINE_BYTES: usize = 1024 * 1024;

fn default_accepted() -> bool {
    true
}

/// One version manifest, written next to its rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionManifest {
    /// Version directory name.
    pub version: String,
    /// When the version was created.
    pub created_at: DateTime<Utc>,
    /// Sensor the update ran for.
    pub sensor_id: String,
    /// Rules in `sentinel.rules`.
    pub rules_total: u64,
    /// Threshold used after the reload.
    pub max_failed_rules: u32,
    /// Per-source download facts.
    pub sources: Vec<SourceManifestEntry>,
    /// What the override files changed.
    pub overrides: OverrideReport,
    /// Set only after the switch, reload and stats check all succeeded.
    ///
    /// Manifests written before this field existed came from an update that
    /// was accepted at the time, so the deserialization default is `true`.
    /// New manifests write `false` explicitly and are flipped by
    /// [`mark_accepted`].
    #[serde(default = "default_accepted")]
    pub accepted: bool,
    /// Whether the version was verified by a running Suricata. An installed
    /// version with no command socket stays `false` until a later run reads
    /// `ruleset-stats` and matches its rule count.
    #[serde(default = "default_accepted")]
    pub verified: bool,
}

/// One source as recorded in a version manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceManifestEntry {
    /// Source name.
    pub name: String,
    /// Download URL.
    pub url: String,
    /// SHA-256 of the raw payload.
    pub sha256: String,
    /// Rules parsed from this source.
    pub rules: u64,
    /// `success`, `not-modified` or `failed`.
    pub status: String,
    /// Why the source failed, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// One stored `rule_sids` row, read back on rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRule {
    /// Signature id.
    pub signature_id: u32,
    /// Revision.
    pub rev: Option<i64>,
    /// Source name.
    pub source: String,
    /// Direction text.
    pub direction: String,
    /// Full rule text.
    pub signature: Option<String>,
}

impl StoredRule {
    /// Convert to the row type `rule_meta::upsert_many` takes.
    #[must_use]
    pub fn to_rule_sid(&self) -> RuleSid {
        RuleSid {
            signature_id: self.signature_id,
            rev: self.rev,
            source: self.source.clone(),
            direction: self.direction.clone(),
            signature: self.signature.clone(),
        }
    }
}

/// Version directory summary for `rules status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionInfo {
    /// Directory name.
    pub name: String,
    /// Directory path.
    pub path: PathBuf,
    /// Creation time from the manifest.
    pub created_at: Option<DateTime<Utc>>,
    /// Rule count from the manifest.
    pub rules: Option<u64>,
    /// Whether this is the active version.
    pub current: bool,
    /// Whether the version passed the full switch + reload + stats check.
    pub accepted: bool,
}

/// Write a new version directory. The `current` pointer is not touched.
///
/// Auxiliary data files are written below the version directory at the same
/// relative paths they had in the rule archive, next to `sentinel.rules`, so
/// Suricata finds them under `<rules_dir>/current/` (or relative to the rules
/// file during `suricata -T`).
///
/// # Errors
///
/// [`VersionError::Io`] when a file cannot be written,
/// [`VersionError::Manifest`] when the manifest does not match `version` or
/// an auxiliary path is invalid, or [`VersionError::InvalidFile`] when an
/// auxiliary path fails validation.
pub fn write_version(
    rules_dir: &Path,
    manifest: &VersionManifest,
    rules_text: &str,
    rules: &[StoredRule],
    aux_files: &[AuxFile],
) -> Result<PathBuf, VersionError> {
    let directory = version_dir(rules_dir, &manifest.version);
    if directory.exists() {
        return Err(VersionError::Manifest(format!(
            "version directory {} already exists",
            directory.display()
        )));
    }
    let mut validated_aux = Vec::with_capacity(aux_files.len());
    for file in aux_files {
        let relative = validate_aux_file_path(Path::new(&file.path)).map_err(|reason| {
            VersionError::InvalidFile {
                file: format!("auxiliary data file {}", file.path),
                reason,
            }
        })?;
        if validated_aux
            .iter()
            .any(|existing: &(PathBuf, &AuxFile)| existing.0 == relative)
        {
            return Err(VersionError::Manifest(format!(
                "duplicate auxiliary data file path {}",
                file.path
            )));
        }
        if validated_aux.iter().any(|existing: &(PathBuf, &AuxFile)| {
            aux_paths_parent_child_conflict(&existing.0, &relative)
        }) {
            return Err(VersionError::Manifest(format!(
                "auxiliary data file path {} conflicts with another path",
                file.path
            )));
        }
        validated_aux.push((relative, file));
    }
    fs::create_dir_all(&directory).map_err(|source| VersionError::Io {
        path: directory.display().to_string(),
        source,
    })?;

    let write_result = (|| -> Result<(), VersionError> {
        write_file(&directory.join("sentinel.rules"), rules_text.as_bytes())?;
        let manifest_json = serde_json::to_vec_pretty(manifest)
            .map_err(|err| VersionError::Manifest(err.to_string()))?;
        write_file(&directory.join("manifest.json"), &manifest_json)?;

        for (relative, file) in &validated_aux {
            let target = directory.join(relative);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|source| VersionError::Io {
                    path: parent.display().to_string(),
                    source,
                })?;
            }
            write_file(&target, &file.bytes)?;
            if let Some(parent) = target.parent() {
                sync_dir(parent);
            }
        }

        let mut jsonl = Vec::new();
        for rule in rules {
            serde_json::to_writer(&mut jsonl, rule)
                .map_err(|err| VersionError::Manifest(err.to_string()))?;
            jsonl.push(b'\n');
        }
        write_file(&directory.join("rules.jsonl"), &jsonl)?;
        sync_dir(&directory);
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_dir_all(&directory);
        return Err(err);
    }
    Ok(directory)
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), VersionError> {
    let mut file = fs::File::create(path).map_err(|source| VersionError::Io {
        path: path.display().to_string(),
        source,
    })?;
    file.write_all(bytes).map_err(|source| VersionError::Io {
        path: path.display().to_string(),
        source,
    })?;
    file.sync_all().map_err(|source| VersionError::Io {
        path: path.display().to_string(),
        source,
    })
}

fn sync_dir(path: &Path) {
    if let Ok(directory) = fs::File::open(path) {
        let _ = directory.sync_all();
    }
}

/// Reserved directory-like names that cannot be used as version names.
pub const RESERVED_VERSION_NAMES: [&str; 2] = ["current", "previous"];

/// Whether `name` is a syntactically valid version directory name.
///
/// Version names are generated as `YYYYMMDDTHHMMSSZ` (optionally `-2`, `-3`,
/// ...), so only ASCII letters, digits, `-` and `_` are accepted. `current`
/// and `previous` are reserved for the pointer link and diff keywords. This is
/// the first gate for user-supplied version identifiers; callers must still
/// check that the name is present in [`list_versions`] before reading any
/// file.
#[must_use]
pub fn is_valid_version_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !RESERVED_VERSION_NAMES.contains(&name)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false)
}

fn is_regular_file_within(path: &Path, max_bytes: u64) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file() && meta.len() <= max_bytes)
        .unwrap_or(false)
}

/// Open a version file read-only without following a final symlink.
///
/// `O_NOFOLLOW` only covers the final component; the version directory and
/// `versions/` ancestry are still resolved by path, so an attacker able to
/// rename directories inside a writable `rules_dir` between listing and open
/// has a narrow TOCTOU window. The data directory is expected to be owned by
/// the service user; this guard prevents a crafted version file symlink from
/// escaping to another readable file.
fn open_version_file(path: &Path) -> Result<fs::File, VersionError> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)
        .map_err(|source| VersionError::Io {
            path: path.display().to_string(),
            source,
        })?;
    let meta = file.metadata().map_err(|source| VersionError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(VersionError::InvalidFile {
            file: path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("version file")
                .to_owned(),
            reason: "not a regular file".to_owned(),
        });
    }
    Ok(file)
}

fn read_bounded_line(
    reader: &mut BufReader<fs::File>,
    line: &mut Vec<u8>,
    total: &mut u64,
) -> Result<bool, VersionError> {
    line.clear();
    loop {
        let buffer = reader.fill_buf().map_err(|source| VersionError::Io {
            path: "rules.jsonl".to_owned(),
            source,
        })?;
        if buffer.is_empty() {
            return Ok(!line.is_empty());
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(buffer.len(), |index| index + 1);
        if line.len().saturating_add(take) > MAX_RULE_LINE_BYTES {
            return Err(VersionError::InvalidFile {
                file: "rules.jsonl".to_owned(),
                reason: format!("line exceeds {MAX_RULE_LINE_BYTES} bytes"),
            });
        }
        let next_total = total.saturating_add(take as u64);
        if next_total > MAX_RULES_JSONL_BYTES {
            return Err(VersionError::TooLarge {
                file: "rules.jsonl",
                limit: MAX_RULES_JSONL_BYTES,
            });
        }
        line.extend_from_slice(&buffer[..take]);
        *total = next_total;
        reader.consume(take);
        if newline.is_some() {
            return Ok(true);
        }
    }
}

/// Path of `name` below `versions/`.
#[must_use]
pub fn version_dir(rules_dir: &Path, name: &str) -> PathBuf {
    rules_dir.join("versions").join(name)
}

/// Write `current` as an atomic relative symlink to `versions/name`.
///
/// # Errors
///
/// [`VersionError`] when the target is missing or the link cannot be replaced.
pub fn switch_current(rules_dir: &Path, name: &str) -> Result<(), VersionError> {
    let target = version_dir(rules_dir, name);
    if !target.is_dir() {
        return Err(VersionError::Missing(name.to_owned()));
    }
    fs::create_dir_all(rules_dir).map_err(|source| VersionError::Io {
        path: rules_dir.display().to_string(),
        source,
    })?;
    let link = rules_dir.join("current");
    let temporary = rules_dir.join(format!(
        ".current.{}.{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let _ = fs::remove_file(&temporary);
    std::os::unix::fs::symlink(Path::new("versions").join(name), &temporary).map_err(|source| {
        VersionError::Io {
            path: temporary.display().to_string(),
            source,
        }
    })?;
    fs::rename(&temporary, &link).map_err(|source| {
        let _ = fs::remove_file(&temporary);
        VersionError::Io {
            path: link.display().to_string(),
            source,
        }
    })?;
    sync_dir(rules_dir);
    Ok(())
}

/// Remove the `current` pointer. Used when the first-ever reload fails: with
/// no previous version there is nothing to point at.
///
/// # Errors
///
/// [`VersionError::Io`] when the link exists but cannot be removed.
pub fn clear_current(rules_dir: &Path) -> Result<(), VersionError> {
    let link = rules_dir.join("current");
    match fs::remove_file(&link) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(VersionError::Io {
            path: link.display().to_string(),
            source,
        }),
    }
}

/// Name of the version `current` points at.
///
/// # Errors
///
/// [`VersionError::Io`] when `current` exists but cannot be read.
pub fn current_version(rules_dir: &Path) -> Result<Option<String>, VersionError> {
    let link = rules_dir.join("current");
    match fs::read_link(&link) {
        Ok(target) => Ok(target
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(VersionError::Io {
            path: link.display().to_string(),
            source,
        }),
    }
}

/// Every complete version directory, newest first.
///
/// A complete version (current layout) is a real, non-symlink directory whose
/// name is allowed by [`is_valid_version_name`] (not reserved `current` /
/// `previous`), with regular non-symlink files `sentinel.rules`,
/// `manifest.json` (readable valid JSON, <=[`MAX_MANIFEST_BYTES`]) and
/// `rules.jsonl` (<=[`MAX_RULES_JSONL_BYTES`]). Older manifests missing
/// `accepted`/`verified` still deserialize with `true`. Symlinked or
/// incomplete directories, reserved names and malformed manifests are skipped,
/// matching [`prune`], which removes real version subdirectories outside this
/// complete list (apart from `current`/kept versions).
///
/// # Errors
///
/// [`VersionError::Io`] when the versions directory cannot be listed.
pub fn list_versions(rules_dir: &Path) -> Result<Vec<VersionInfo>, VersionError> {
    let current = current_version(rules_dir)?;
    let versions = rules_dir.join("versions");
    let entries = match fs::read_dir(&versions) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(VersionError::Io {
                path: versions.display().to_string(),
                source,
            });
        }
    };
    let mut result = Vec::new();
    for entry in entries.flatten() {
        // `file_type()` does not follow symlinks: a version entry must be a
        // real directory with regular files, never a link to another path.
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        // Reserved pointer/keyword names and malformed names are never
        // versions, even if a real directory with that name exists.
        if !is_valid_version_name(&name) {
            continue;
        }
        let path = entry.path();
        // A complete version (current layout since the rule-management slice)
        // has three regular files: sentinel.rules, manifest.json and
        // rules.jsonl. Directories left by older/interrupted runs without
        // rules.jsonl are skipped; manifests without accepted/verified still
        // deserialize with the historical default (true).
        if !is_regular_file(&path.join("sentinel.rules"))
            || !is_regular_file_within(&path.join("rules.jsonl"), MAX_RULES_JSONL_BYTES)
        {
            continue;
        }
        let Ok(manifest) = read_manifest(rules_dir, &name) else {
            continue;
        };
        result.push(VersionInfo {
            current: current.as_deref() == Some(name.as_str()),
            name,
            path,
            created_at: Some(manifest.created_at),
            rules: Some(manifest.rules_total),
            accepted: manifest.accepted,
        });
    }
    result.sort_by(|a, b| match (&a.created_at, &b.created_at) {
        (Some(a_time), Some(b_time)) => b_time.cmp(a_time).then_with(|| b.name.cmp(&a.name)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b.name.cmp(&a.name),
    });
    Ok(result)
}

/// Find one complete, safely-listed version by name.
///
/// The name is first checked syntactically and then matched against
/// [`list_versions`]; user input is never joined into a filesystem path
/// directly.
///
/// # Errors
///
/// [`VersionError::Io`] when the versions directory cannot be listed.
pub fn find_version(rules_dir: &Path, name: &str) -> Result<Option<VersionInfo>, VersionError> {
    if !is_valid_version_name(name) {
        return Ok(None);
    }
    Ok(list_versions(rules_dir)?
        .into_iter()
        .find(|version| version.name == name))
}

/// The newest accepted version that is not current, i.e. the rollback target.
///
/// # Errors
///
/// [`VersionError::Io`] when the versions cannot be listed.
pub fn previous_version(rules_dir: &Path) -> Result<Option<String>, VersionError> {
    let current = current_version(rules_dir)?;
    let versions = list_versions(rules_dir)?;
    Ok(versions
        .into_iter()
        .find(|version| version.accepted && current.as_deref() != Some(version.name.as_str()))
        .map(|version| version.name))
}

/// Mark a version as accepted after the switch, reload and stats check all
/// passed. The manifest is rewritten atomically.
///
/// # Errors
///
/// [`VersionError`] when the manifest cannot be read or written.
pub fn mark_accepted(rules_dir: &Path, name: &str) -> Result<(), VersionError> {
    let mut manifest = read_manifest(rules_dir, name)?;
    if manifest.accepted && manifest.verified {
        return Ok(());
    }
    manifest.accepted = true;
    manifest.verified = true;
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| VersionError::Manifest(err.to_string()))?;
    let directory = version_dir(rules_dir, name);
    let path = directory.join("manifest.json");
    let temporary = directory.join(format!(".manifest.{}.json", std::process::id()));
    write_file(&temporary, &json)?;
    fs::rename(&temporary, &path).map_err(|source| VersionError::Io {
        path: path.display().to_string(),
        source,
    })?;
    sync_dir(&directory);
    Ok(())
}

/// Read a version manifest.
///
/// # Errors
///
/// [`VersionError::Io`] / [`VersionError::Manifest`] when it cannot be read.
pub fn read_manifest(rules_dir: &Path, name: &str) -> Result<VersionManifest, VersionError> {
    let path = version_dir(rules_dir, name).join("manifest.json");
    let file = open_version_file(&path)?;
    let meta = file.metadata().map_err(|source| VersionError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(VersionError::TooLarge {
            file: "manifest.json",
            limit: MAX_MANIFEST_BYTES,
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| VersionError::Io {
            path: path.display().to_string(),
            source,
        })?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(VersionError::TooLarge {
            file: "manifest.json",
            limit: MAX_MANIFEST_BYTES,
        });
    }
    serde_json::from_slice(&bytes).map_err(|err| VersionError::Manifest(err.to_string()))
}

/// Read the `rule_sids` rows of a version.
///
/// The file must be a regular, non-symlink file within the size limit; each
/// line is read with a bounded buffer and must be valid UTF-8 JSON. Errors use
/// stable file labels (`rules.jsonl`) without exposing server paths.
///
/// # Errors
///
/// [`VersionError`] when the file is missing, not regular, too large, not
/// valid UTF-8 or contains malformed JSON.
pub fn read_rules(rules_dir: &Path, name: &str) -> Result<Vec<StoredRule>, VersionError> {
    let path = version_dir(rules_dir, name).join("rules.jsonl");
    let file = open_version_file(&path)?;
    let meta = file.metadata().map_err(|source| VersionError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if meta.len() > MAX_RULES_JSONL_BYTES {
        return Err(VersionError::TooLarge {
            file: "rules.jsonl",
            limit: MAX_RULES_JSONL_BYTES,
        });
    }
    let mut reader = BufReader::new(file);
    let mut rules = Vec::new();
    let mut line = Vec::new();
    let mut total = 0u64;
    let mut line_no = 0usize;
    while read_bounded_line(&mut reader, &mut line, &mut total)? {
        line_no += 1;
        let text = std::str::from_utf8(&line).map_err(|_| VersionError::InvalidFile {
            file: "rules.jsonl".to_owned(),
            reason: format!("line {line_no} is not valid UTF-8"),
        })?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rule: StoredRule =
            serde_json::from_str(trimmed).map_err(|err| VersionError::InvalidFile {
                file: "rules.jsonl".to_owned(),
                reason: format!("line {line_no}: {err}"),
            })?;
        rules.push(rule);
    }
    Ok(rules)
}

/// Delete versions beyond `max_versions`, keeping accepted versions plus the
/// current pointer target (even if it is not yet accepted). Returns the removed
/// names.
///
/// # Errors
///
/// [`VersionError::Io`] when a directory cannot be removed. Listing errors are
/// reported the same way.
pub fn prune(rules_dir: &Path, max_versions: usize) -> Result<Vec<String>, VersionError> {
    let versions = list_versions(rules_dir)?;
    let current = current_version(rules_dir)?;
    let mut keep: Vec<String> = Vec::new();
    if let Some(current) = &current {
        // Never leave `current` dangling, even if an interrupted run left it
        // on an unaccepted version.
        keep.push(current.clone());
    }
    for version in &versions {
        if keep.len() >= max_versions {
            break;
        }
        if version.accepted && !keep.contains(&version.name) {
            keep.push(version.name.clone());
        }
    }
    let mut removed = Vec::new();
    for version in versions {
        if keep.contains(&version.name) {
            continue;
        }
        fs::remove_dir_all(&version.path).map_err(|source| VersionError::Io {
            path: version.path.display().to_string(),
            source,
        })?;
        removed.push(version.name);
    }
    // Clean up every real subdirectory that is not a kept complete version
    // and not the `current` pointer target. This covers half-written runs
    // (missing files), missing `rules.jsonl`, corrupt manifests, reserved
    // names and any other directory `list_versions` would skip. Symlinks and
    // non-directories are left untouched (no symlink following).
    let versions_dir = rules_dir.join("versions");
    match fs::read_dir(&versions_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let file_type = match entry.file_type() {
                    Ok(file_type) => file_type,
                    Err(_) => continue,
                };
                if !file_type.is_dir() {
                    continue;
                }
                let path = entry.path();
                if path.parent() != Some(versions_dir.as_path()) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if current.as_deref() == Some(name.as_str()) || keep.contains(&name) {
                    continue;
                }
                fs::remove_dir_all(&path).map_err(|source| VersionError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
                removed.push(name);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(VersionError::Io {
                path: versions_dir.display().to_string(),
                source,
            });
        }
    }
    Ok(removed)
}

/// A sortable UTC version name; a same-second collision gets `-2`, `-3`, ...
#[must_use]
pub fn new_version_name(rules_dir: &Path) -> String {
    let base = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    if !version_dir(rules_dir, &base).exists() {
        return base;
    }
    for suffix in 2..1000 {
        let candidate = format!("{base}-{suffix}");
        if !version_dir(rules_dir, &candidate).exists() {
            return candidate;
        }
    }
    format!(
        "{base}-{}",
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    )
}

/// Format a version timestamp for status output.
#[must_use]
pub fn format_time(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Version storage failure.
#[derive(Debug, thiserror::Error)]
pub enum VersionError {
    /// Filesystem error.
    #[error("{path}: {source}")]
    Io {
        /// Path.
        path: String,
        /// I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Manifest encode/decode error.
    #[error("version manifest: {0}")]
    Manifest(String),
    /// The requested version directory does not exist.
    #[error("version {0} does not exist")]
    Missing(String),
    /// A version file is not a regular file or has malformed content.
    #[error("{file}: {reason}")]
    InvalidFile {
        /// Stable file label such as `rules.jsonl`.
        file: String,
        /// Stable reason without server paths.
        reason: String,
    },
    /// A version file exceeds its size limit.
    #[error("{file}: exceeds size limit ({limit} bytes)")]
    TooLarge {
        /// Stable file label.
        file: &'static str,
        /// Limit in bytes.
        limit: u64,
    },
}

impl VersionError {
    /// Whether API callers should treat this as an unavailable version (404).
    ///
    /// Missing/non-regular/oversized/malformed version data and permission
    /// errors on a listed version are reported as not found; directory listing
    /// failures stay internal errors.
    #[must_use]
    pub fn is_unavailable(&self) -> bool {
        match self {
            Self::Io { source, .. } => {
                matches!(
                    source.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) || source.raw_os_error() == Some(nix::libc::ELOOP)
            }
            Self::Missing(_)
            | Self::Manifest(_)
            | Self::InvalidFile { .. }
            | Self::TooLarge { .. } => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_rules(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sentinel-versions-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("versions")).unwrap();
        dir
    }

    fn manifest(name: &str) -> VersionManifest {
        VersionManifest {
            version: name.to_owned(),
            created_at: Utc::now(),
            sensor_id: "s".to_owned(),
            rules_total: 1,
            max_failed_rules: 0,
            sources: Vec::new(),
            overrides: OverrideReport::default(),
            accepted: true,
            verified: true,
        }
    }

    fn write(dir: &Path, name: &str) {
        write_version(
            dir,
            &manifest(name),
            "alert ip any any -> any any (sid:1;)\n",
            &[StoredRule {
                signature_id: 1,
                rev: Some(1),
                source: "s".to_owned(),
                direction: "->".to_owned(),
                signature: Some("alert ip any any -> any any (sid:1;)".to_owned()),
            }],
            &[],
        )
        .unwrap();
    }

    #[test]
    fn switch_is_atomic_and_reads_back() {
        let dir = temp_rules("switch");
        write(&dir, "20260101T000000Z");
        write(&dir, "20260102T000000Z");
        switch_current(&dir, "20260101T000000Z").unwrap();
        assert_eq!(
            current_version(&dir).unwrap().as_deref(),
            Some("20260101T000000Z")
        );
        assert_eq!(
            previous_version(&dir).unwrap().as_deref(),
            Some("20260102T000000Z")
        );
        let versions = list_versions(&dir).unwrap();
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].name, "20260102T000000Z");
        assert!(versions[1].current);

        switch_current(&dir, "20260102T000000Z").unwrap();
        assert_eq!(
            current_version(&dir).unwrap().as_deref(),
            Some("20260102T000000Z")
        );
        assert_eq!(
            previous_version(&dir).unwrap().as_deref(),
            Some("20260101T000000Z")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn auxiliary_data_files_are_written_and_visible_through_current() {
        let dir = temp_rules("aux");
        let v1 = "20260101T000000Z";
        let v2 = "20260102T000000Z";
        let aux = vec![
            AuxFile {
                path: "datasets/uas.lst".to_owned(),
                bytes: b"ua\n".to_vec(),
            },
            AuxFile {
                path: "paw.lst".to_owned(),
                bytes: b"TYPE string\n".to_vec(),
            },
        ];
        write_version(
            &dir,
            &manifest(v1),
            "alert ip any any -> any any (sid:1;)\n",
            &[StoredRule {
                signature_id: 1,
                rev: Some(1),
                source: "s".to_owned(),
                direction: "->".to_owned(),
                signature: Some("alert ip any any -> any any (sid:1;)".to_owned()),
            }],
            &aux,
        )
        .unwrap();
        switch_current(&dir, v1).unwrap();
        let current = dir.join("current");
        assert_eq!(fs::read(current.join("datasets/uas.lst")).unwrap(), b"ua\n");
        assert_eq!(fs::read(current.join("paw.lst")).unwrap(), b"TYPE string\n");
        assert_eq!(
            fs::read(version_dir(&dir, v1).join("datasets/uas.lst")).unwrap(),
            b"ua\n"
        );

        // A later old-style version without data files stays valid and is
        // still listed; rollback to v1 keeps its data files.
        write(&dir, v2);
        assert_eq!(list_versions(&dir).unwrap().len(), 2);
        switch_current(&dir, v2).unwrap();
        assert_eq!(previous_version(&dir).unwrap().as_deref(), Some(v1));
        switch_current(&dir, v1).unwrap();
        assert_eq!(
            fs::read(dir.join("current/datasets/uas.lst")).unwrap(),
            b"ua\n"
        );

        // Pruning removes the whole old directory, data files included.
        switch_current(&dir, v2).unwrap();
        let removed = prune(&dir, 1).unwrap();
        assert!(removed.contains(&v1.to_owned()), "{removed:?}");
        assert!(!version_dir(&dir, v1).exists());
        assert!(version_dir(&dir, v2).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_version_rejects_unsafe_auxiliary_paths() {
        let dir = temp_rules("aux-paths");
        for (index, path) in [
            "../evil.lst",
            "/abs/evil.lst",
            "sentinel.rules",
            "foo.config",
            "a/../../b.lst",
            "manifest.json/x.lst",
            "datasets/rules.jsonl/y.lst",
            "candidate.rules/x.lst",
            "datasets/bad\nname.lst",
        ]
        .iter()
        .enumerate()
        {
            let name = format!("20260101T000000Z-{}", index + 1);
            let manifest = manifest(&name);
            let aux = vec![AuxFile {
                path: (*path).to_owned(),
                bytes: b"x".to_vec(),
            }];
            let error = write_version(
                &dir,
                &manifest,
                "alert ip any any -> any any (sid:1;)\n",
                &[],
                &aux,
            )
            .unwrap_err();
            assert!(
                matches!(
                    error,
                    VersionError::InvalidFile { .. } | VersionError::Manifest(_)
                ),
                "{path}: {error}"
            );
            assert!(
                !version_dir(&dir, &name).exists(),
                "{path}: directory must not be created"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_version_rejects_parent_child_auxiliary_paths() {
        let dir = temp_rules("aux-parent-child");
        for index in 0..2 {
            let name = format!("20260101T000000Z-{}", index + 1);
            let manifest = manifest(&name);
            let (first, second) = if index == 0 {
                ("a.lst".to_owned(), "a.lst/x.lst".to_owned())
            } else {
                ("a.lst/x.lst".to_owned(), "a.lst".to_owned())
            };
            let aux = vec![
                AuxFile {
                    path: first,
                    bytes: b"one".to_vec(),
                },
                AuxFile {
                    path: second,
                    bytes: b"two".to_vec(),
                },
            ];
            let error = write_version(
                &dir,
                &manifest,
                "alert ip any any -> any any (sid:1;)\n",
                &[],
                &aux,
            )
            .unwrap_err();
            assert!(
                matches!(error, VersionError::Manifest(_)),
                "{index}: {error}"
            );
            assert!(!version_dir(&dir, &name).exists());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_version_removes_the_new_directory_when_writing_fails() {
        let dir = temp_rules("aux-cleanup");
        let name = "20260101T000000Z";
        let manifest = manifest(name);
        let long_name = format!("{}.lst", "x".repeat(300));
        let aux = vec![AuxFile {
            path: long_name,
            bytes: b"data".to_vec(),
        }];
        let error = write_version(
            &dir,
            &manifest,
            "alert ip any any -> any any (sid:1;)\n",
            &[],
            &aux,
        )
        .unwrap_err();
        assert!(matches!(error, VersionError::Io { .. }), "{error}");
        assert!(
            !version_dir(&dir, name).exists(),
            "failed version write must remove the partial directory"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn switching_to_a_missing_version_fails_without_touching_current() {
        let dir = temp_rules("missing");
        write(&dir, "20260101T000000Z");
        switch_current(&dir, "20260101T000000Z").unwrap();
        assert!(switch_current(&dir, "nope").is_err());
        assert_eq!(
            current_version(&dir).unwrap().as_deref(),
            Some("20260101T000000Z")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_keeps_five_and_the_current_version() {
        let dir = temp_rules("prune");
        let names = [
            "20260101T000000Z",
            "20260102T000000Z",
            "20260103T000000Z",
            "20260104T000000Z",
            "20260105T000000Z",
            "20260106T000000Z",
            "20260107T000000Z",
        ];
        for name in names {
            write(&dir, name);
        }
        switch_current(&dir, "20260101T000000Z").unwrap();
        let removed = prune(&dir, 5).unwrap();
        assert_eq!(removed.len(), 2);
        assert!(!removed.contains(&"20260101T000000Z".to_owned()));
        let left = list_versions(&dir).unwrap();
        assert_eq!(left.len(), 5);
        assert!(
            left.iter()
                .any(|version| version.name == "20260101T000000Z")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unaccepted_versions_are_not_rollback_targets_and_are_pruned() {
        let dir = temp_rules("accepted");
        write(&dir, "20260101T000000Z");
        // A newer candidate that was never accepted.
        let mut manifest = manifest("20260102T000000Z");
        manifest.accepted = false;
        write_version(
            &dir,
            &manifest,
            "alert ip any any -> any any (sid:2;)\n",
            &[],
            &[],
        )
        .unwrap();

        switch_current(&dir, "20260102T000000Z").unwrap();
        assert_eq!(
            previous_version(&dir).unwrap().as_deref(),
            Some("20260101T000000Z")
        );
        mark_accepted(&dir, "20260101T000000Z").unwrap();
        mark_accepted(&dir, "20260102T000000Z").unwrap();
        assert_eq!(
            previous_version(&dir).unwrap().as_deref(),
            Some("20260101T000000Z")
        );
        assert!(
            list_versions(&dir)
                .unwrap()
                .iter()
                .all(|version| version.accepted)
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_keeps_unaccepted_current_but_removes_other_unaccepted() {
        let dir = temp_rules("prune-unaccepted");
        write(&dir, "20260101T000000Z");
        let mut manifest = manifest("20260102T000000Z");
        manifest.accepted = false;
        write_version(
            &dir,
            &manifest,
            "alert ip any any -> any any (sid:2;)\n",
            &[],
            &[],
        )
        .unwrap();
        switch_current(&dir, "20260102T000000Z").unwrap();
        prune(&dir, 5).unwrap();
        assert_eq!(
            current_version(&dir).unwrap().as_deref(),
            Some("20260102T000000Z")
        );
        let left = list_versions(&dir).unwrap();
        assert!(
            left.iter()
                .any(|version| version.name == "20260101T000000Z")
        );
        // The unaccepted current is kept so the pointer never dangles.
        assert!(
            left.iter()
                .any(|version| version.name == "20260102T000000Z")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_old_manifest_without_accepted_is_a_rollback_target() {
        let dir = temp_rules("old-manifest");
        write(&dir, "20260101T000000Z");
        write(&dir, "20260102T000000Z");
        // Remove `accepted` from the older manifest, as an old release wrote it.
        let path = version_dir(&dir, "20260101T000000Z").join("manifest.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("accepted");
        value.as_object_mut().unwrap().remove("verified");
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();

        switch_current(&dir, "20260102T000000Z").unwrap();
        assert_eq!(
            previous_version(&dir).unwrap().as_deref(),
            Some("20260101T000000Z")
        );
        prune(&dir, 5).unwrap();
        assert!(
            list_versions(&dir)
                .unwrap()
                .iter()
                .any(|version| version.name == "20260101T000000Z")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn incomplete_directories_are_ignored() {
        let dir = temp_rules("incomplete");
        fs::create_dir_all(dir.join("versions/20260101T000000Z")).unwrap();
        assert!(list_versions(&dir).unwrap().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn previous_version_orders_by_manifest_created_at_not_name() {
        let dir = temp_rules("created-at");
        let mut older = manifest("20260102T000000Z");
        older.created_at = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        write_version(
            &dir,
            &older,
            "alert ip any any -> any any (sid:1;)\n",
            &[StoredRule {
                signature_id: 1,
                rev: Some(1),
                source: "s".to_owned(),
                direction: "->".to_owned(),
                signature: None,
            }],
            &[],
        )
        .unwrap();
        let mut newer = manifest("20260101T000000Z");
        newer.created_at = DateTime::parse_from_rfc3339("2026-01-03T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        write_version(
            &dir,
            &newer,
            "alert ip any any -> any any (sid:2;)\n",
            &[StoredRule {
                signature_id: 2,
                rev: Some(1),
                source: "s".to_owned(),
                direction: "->".to_owned(),
                signature: None,
            }],
            &[],
        )
        .unwrap();
        write(&dir, "20260104T000000Z");
        switch_current(&dir, "20260104T000000Z").unwrap();
        // The newer manifest timestamp wins even though its directory name
        // sorts before the older one.
        assert_eq!(
            previous_version(&dir).unwrap().as_deref(),
            Some("20260101T000000Z")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_removes_incomplete_directories() {
        let dir = temp_rules("prune-incomplete");
        write(&dir, "20260101T000000Z");
        fs::create_dir_all(dir.join("versions/20260102T000000Z")).unwrap();
        fs::write(
            dir.join("versions/20260102T000000Z/sentinel.rules"),
            "alert ip any any -> any any (sid:2;)\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("versions/20260103T000000Z")).unwrap();
        fs::write(dir.join("versions/20260103T000000Z/manifest.json"), b"{}").unwrap();
        switch_current(&dir, "20260101T000000Z").unwrap();

        let removed = prune(&dir, 5).unwrap();
        assert!(
            removed.contains(&"20260102T000000Z".to_owned()),
            "{removed:?}"
        );
        assert!(
            removed.contains(&"20260103T000000Z".to_owned()),
            "{removed:?}"
        );
        assert!(!dir.join("versions/20260102T000000Z").exists());
        assert!(!dir.join("versions/20260103T000000Z").exists());
        assert!(dir.join("versions/20260101T000000Z").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_removes_directories_outside_the_complete_version_list() {
        let dir = temp_rules("prune-noncomplete");
        write(&dir, "20260101T000000Z");
        switch_current(&dir, "20260101T000000Z").unwrap();

        // Missing rules.jsonl.
        write(&dir, "20260102T000000Z");
        fs::remove_file(version_dir(&dir, "20260102T000000Z").join("rules.jsonl")).unwrap();
        // Corrupt manifest.json.
        write(&dir, "20260103T000000Z");
        fs::write(
            version_dir(&dir, "20260103T000000Z").join("manifest.json"),
            b"{bad-json}",
        )
        .unwrap();
        // Reserved directory name (even with complete-looking files).
        let reserved = version_dir(&dir, "previous");
        fs::create_dir_all(&reserved).unwrap();
        fs::write(reserved.join("sentinel.rules"), "rule\n").unwrap();
        fs::write(
            reserved.join("manifest.json"),
            serde_json::to_vec(&manifest("previous")).unwrap(),
        )
        .unwrap();
        fs::write(reserved.join("rules.jsonl"), "").unwrap();
        // A symlink to an outside complete directory must not be followed or
        // removed.
        let outside = dir.parent().unwrap().join(format!(
            "sentinel-versions-prune-outside-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&outside);
        write(&outside, "20260104T000000Z");
        let link = dir.join("versions").join("linked");
        std::os::unix::fs::symlink(outside.join("versions/20260104T000000Z"), &link).unwrap();

        let removed = prune(&dir, 5).unwrap();
        for name in ["20260102T000000Z", "20260103T000000Z", "previous"] {
            assert!(removed.contains(&name.to_owned()), "{removed:?}");
            assert!(!version_dir(&dir, name).exists(), "{name}");
        }
        assert!(version_dir(&dir, "20260101T000000Z").exists());
        assert!(outside.join("versions/20260104T000000Z").exists());
        assert!(link.symlink_metadata().is_ok());
        let _ = fs::remove_dir_all(&outside);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn version_names_do_not_collide() {
        let dir = temp_rules("names");
        let first = new_version_name(&dir);
        write(&dir, &first);
        let second = new_version_name(&dir);
        assert_ne!(first, second);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stored_rules_round_trip() {
        let dir = temp_rules("rules");
        write(&dir, "20260101T000000Z");
        let rules = read_rules(&dir, "20260101T000000Z").unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].to_rule_sid().source, "s");
        // Make sure the test directory is writable by the current user.
        let mode = fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o700, 0o700);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn symlinked_and_incomplete_version_directories_are_ignored() {
        let dir = temp_rules("symlink");
        write(&dir, "20260101T000000Z");
        let outside = dir
            .parent()
            .unwrap()
            .join(format!("sentinel-versions-outside-{}", std::process::id()));
        let _ = fs::remove_dir_all(&outside);
        write(&outside, "20260102T000000Z");
        std::os::unix::fs::symlink(
            outside.join("versions/20260102T000000Z"),
            dir.join("versions/20260102T000000Z"),
        )
        .unwrap();
        // A version directory whose rules.jsonl is a symlink is not a
        // complete version: list_versions skips it and read_rules refuses it.
        write(&dir, "20260103T000000Z");
        let outside_rules = outside.join("rules.jsonl");
        fs::write(
            &outside_rules,
            "{\"signature_id\":9,\"rev\":1,\"source\":\"s\",\"direction\":\"->\",\"signature\":null}\n",
        )
        .unwrap();
        fs::remove_file(version_dir(&dir, "20260103T000000Z").join("rules.jsonl")).unwrap();
        std::os::unix::fs::symlink(
            &outside_rules,
            version_dir(&dir, "20260103T000000Z").join("rules.jsonl"),
        )
        .unwrap();

        let versions = list_versions(&dir).unwrap();
        let names: Vec<&str> = versions
            .iter()
            .map(|version| version.name.as_str())
            .collect();
        assert!(names.contains(&"20260101T000000Z"), "{names:?}");
        assert!(!names.contains(&"20260102T000000Z"), "{names:?}");
        assert!(!names.contains(&"20260103T000000Z"), "{names:?}");
        assert!(find_version(&dir, "20260102T000000Z").unwrap().is_none());
        assert!(find_version(&dir, "20260103T000000Z").unwrap().is_none());
        assert!(read_rules(&dir, "20260103T000000Z").is_err());
        assert!(!is_valid_version_name("../20260101T000000Z"));
        let _ = fs::remove_dir_all(&outside);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn version_files_are_bounded_and_validated() {
        let dir = temp_rules("files");
        let name = "20260101T000000Z";
        write(&dir, name);
        let version = version_dir(&dir, name);

        // Missing rules.jsonl: not a complete version.
        fs::remove_file(version.join("rules.jsonl")).unwrap();
        assert!(list_versions(&dir).unwrap().is_empty());
        let err = read_rules(&dir, name).unwrap_err();
        assert!(err.is_unavailable(), "{err}");
        assert!(matches!(err, VersionError::Io { .. }));
        write(&dir, "20260102T000000Z");

        // Corrupt JSON.
        let bad_json = version_dir(&dir, "20260102T000000Z");
        fs::write(bad_json.join("rules.jsonl"), b"{not-json}\n").unwrap();
        let err = read_rules(&dir, "20260102T000000Z").unwrap_err();
        assert!(matches!(err, VersionError::InvalidFile { .. }), "{err}");
        assert!(err.is_unavailable());

        // Invalid UTF-8.
        fs::write(bad_json.join("rules.jsonl"), [0xff_u8, 0xfe, b'\n']).unwrap();
        let err = read_rules(&dir, "20260102T000000Z").unwrap_err();
        assert!(
            matches!(err, VersionError::InvalidFile { .. }) && err.to_string().contains("UTF-8"),
            "{err}"
        );

        // Oversized single line (limit + 1 bytes without newline).
        fs::write(
            bad_json.join("rules.jsonl"),
            vec![b'x'; MAX_RULE_LINE_BYTES + 1],
        )
        .unwrap();
        let err = read_rules(&dir, "20260102T000000Z").unwrap_err();
        assert!(matches!(err, VersionError::InvalidFile { .. }), "{err}");

        // Manifest symlink, oversize and non-UTF8 JSON fail symmetrically.
        let good_manifest = fs::read(bad_json.join("manifest.json")).unwrap();
        fs::write(bad_json.join("rules.jsonl"), b"").unwrap();
        let manifest_path = bad_json.join("manifest.json");
        let outside = dir.parent().unwrap().join(format!(
            "sentinel-versions-manifest-outside-{}.json",
            std::process::id()
        ));
        fs::write(&outside, &good_manifest).unwrap();
        fs::write(&manifest_path, b"not-json").unwrap();
        let err = read_manifest(&dir, "20260102T000000Z").unwrap_err();
        assert!(matches!(err, VersionError::Manifest(_)), "{err}");
        assert!(
            list_versions(&dir)
                .unwrap()
                .iter()
                .all(|version| version.name != "20260102T000000Z")
        );
        fs::write(&manifest_path, [0xff_u8, 0xfe]).unwrap();
        assert!(read_manifest(&dir, "20260102T000000Z").is_err());
        fs::write(
            &manifest_path,
            vec![b' '; (MAX_MANIFEST_BYTES + 1) as usize],
        )
        .unwrap();
        let err = read_manifest(&dir, "20260102T000000Z").unwrap_err();
        assert!(matches!(err, VersionError::TooLarge { .. }), "{err}");
        fs::remove_file(&manifest_path).unwrap();
        std::os::unix::fs::symlink(&outside, &manifest_path).unwrap();
        let err = read_manifest(&dir, "20260102T000000Z").unwrap_err();
        assert!(err.is_unavailable(), "{err}");
        let err = open_version_file(&manifest_path).unwrap_err();
        assert!(err.is_unavailable(), "{err}");
        let _ = fs::remove_file(&outside);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reserved_version_names_are_rejected_and_skipped() {
        for name in ["current", "previous"] {
            assert!(!is_valid_version_name(name), "{name}");
        }
        assert!(is_valid_version_name("CURRENT"));
        let dir = temp_rules("reserved");
        write(&dir, "20260101T000000Z");
        // A real directory named like a reserved keyword must never be listed
        // or resolved as a version (the pointer/keyword pairs conflict).
        for reserved in ["current", "previous"] {
            let directory = dir.join("versions").join(reserved);
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join("sentinel.rules"), "rule\n").unwrap();
            fs::write(
                directory.join("manifest.json"),
                serde_json::to_vec(&manifest(reserved)).unwrap(),
            )
            .unwrap();
            fs::write(directory.join("rules.jsonl"), "").unwrap();
        }
        let names: Vec<String> = list_versions(&dir)
            .unwrap()
            .into_iter()
            .map(|version| version.name)
            .collect();
        assert_eq!(names, vec!["20260101T000000Z".to_owned()]);
        assert!(find_version(&dir, "current").unwrap().is_none());
        assert!(find_version(&dir, "previous").unwrap().is_none());
        assert!(!is_valid_version_name(".."));
        assert!(!is_valid_version_name("a.b"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
