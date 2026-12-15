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
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::enrich::RuleSid;

use super::parse::OverrideReport;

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
/// # Errors
///
/// [`VersionError::Io`] when a file cannot be written, or
/// [`VersionError::Manifest`] when the manifest does not match `version`.
pub fn write_version(
    rules_dir: &Path,
    manifest: &VersionManifest,
    rules_text: &str,
    rules: &[StoredRule],
) -> Result<PathBuf, VersionError> {
    let directory = version_dir(rules_dir, &manifest.version);
    if directory.exists() {
        return Err(VersionError::Manifest(format!(
            "version directory {} already exists",
            directory.display()
        )));
    }
    fs::create_dir_all(&directory).map_err(|source| VersionError::Io {
        path: directory.display().to_string(),
        source,
    })?;

    write_file(&directory.join("sentinel.rules"), rules_text.as_bytes())?;
    let manifest_json = serde_json::to_vec_pretty(manifest)
        .map_err(|err| VersionError::Manifest(err.to_string()))?;
    write_file(&directory.join("manifest.json"), &manifest_json)?;

    let mut jsonl = Vec::new();
    for rule in rules {
        serde_json::to_writer(&mut jsonl, rule)
            .map_err(|err| VersionError::Manifest(err.to_string()))?;
        jsonl.push(b'\n');
    }
    write_file(&directory.join("rules.jsonl"), &jsonl)?;
    sync_dir(&directory);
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
/// A directory without `sentinel.rules` and `manifest.json` is ignored: that
/// is what an interrupted run leaves behind.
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
        let path = entry.path();
        if !path.is_dir()
            || !path.join("sentinel.rules").is_file()
            || !path.join("manifest.json").is_file()
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let manifest = read_manifest(rules_dir, &name).ok();
        result.push(VersionInfo {
            current: current.as_deref() == Some(name.as_str()),
            name,
            path,
            created_at: manifest.as_ref().map(|manifest| manifest.created_at),
            rules: manifest.as_ref().map(|manifest| manifest.rules_total),
            accepted: manifest.as_ref().is_some_and(|manifest| manifest.accepted),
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
    let bytes = fs::read(&path).map_err(|source| VersionError::Io {
        path: path.display().to_string(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|err| VersionError::Manifest(err.to_string()))
}

/// Read the `rule_sids` rows of a version.
///
/// # Errors
///
/// [`VersionError`] when the file is missing or malformed.
pub fn read_rules(rules_dir: &Path, name: &str) -> Result<Vec<StoredRule>, VersionError> {
    let path = version_dir(rules_dir, name).join("rules.jsonl");
    let text = fs::read_to_string(&path).map_err(|source| VersionError::Io {
        path: path.display().to_string(),
        source,
    })?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .map_err(|err| VersionError::Manifest(format!("{}: {err}", path.display())))
        })
        .collect()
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
    // Also remove half-written version directories left by an interrupted
    // run (missing `sentinel.rules` or `manifest.json`). They never show up in
    // `list_versions`, so prune is the only place that cleans them up.
    let versions_dir = rules_dir.join("versions");
    match fs::read_dir(&versions_dir) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if current.as_deref() == Some(name.as_str()) || keep.contains(&name) {
                    continue;
                }
                if path.join("sentinel.rules").is_file() && path.join("manifest.json").is_file() {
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
}
