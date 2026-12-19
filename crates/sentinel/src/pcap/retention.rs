//! Retention for extracted captures and the full-traffic ring.
//!
//! Three independent rules, applied oldest-first on every run:
//!
//! 1. `retention_days`: delete a file once it is that old.
//! 2. `max_bytes` (flows) / `ring_budget_bytes` (ring): delete the oldest
//!    files until the directory fits its budget.
//! 3. `disk_high_watermark`: when `df` reports the filesystem above the
//!    watermark, delete the oldest files until the projected usage is back
//!    under it.
//!
//! For `flows_dir`, a deleted file is also removed from the `pcap` table
//! through [`PcapIndex`]. Ring files are never indexed in `pcap` (only
//! alert-triggered extractions are), so ring retention only unlinks the files.
//! Ring cleanup runs only in `pcap.mode = "all"`; `alerts` keeps Suricata's
//! own `max-files` ring rotation and `off` runs no PCAP task at all. The
//! newest ring file per worker (parsed from `sentinel-alert-<worker>-<ts>.pcap`)
//! and any file modified within [`RING_ACTIVE_GRACE`] are protected so a file
//! Suricata is still writing is never unlinked.
//!
//! The job runs once at startup and then every [`RETENTION_INTERVAL`].

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};
use tracing::{debug, info, warn};

use crate::config::{Config, PcapMode};

use super::PcapMetrics;
use super::store::PcapIndex;

/// How often the retention job runs after the initial pass.
pub const RETENTION_INTERVAL: Duration = Duration::from_secs(60);
/// Ring files modified within this window are treated as active and never
/// deleted (two retention intervals; also protects the newest file per
/// worker regardless of mtime).
pub const RING_ACTIVE_GRACE: Duration = Duration::from_secs(120);

/// Retention keys copied out of `[pcap]` at startup.
#[derive(Debug, Clone)]
pub struct RetentionSettings {
    /// Directory holding `YYYY/MM/DD/<flow>.pcap.zst`, absolutised.
    pub flows_dir: PathBuf,
    /// `pcap.flows_dir` exactly as configured when it was relative, used to
    /// delete historical relative `pcap.path` rows (pre-P4 rows stored the
    /// configured relative path verbatim).
    pub configured_flows_dir: Option<PathBuf>,
    /// Ring directory holding Suricata's `*.pcap` files, absolutised.
    pub ring_dir: PathBuf,
    /// Files older than this many days are deleted (0 deletes everything).
    pub retention_days: u32,
    /// Total size budget for `flows_dir`.
    pub max_bytes: u64,
    /// Total size budget for `ring_dir`.
    pub ring_budget_bytes: u64,
    /// Delete the oldest files while the filesystem is above this ratio.
    pub disk_high_watermark: f64,
    /// Effective PCAP mode; ring cleanup only runs for `all`.
    pub mode: PcapMode,
}

impl RetentionSettings {
    /// Copy the retention keys out of the loaded configuration.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        Self {
            flows_dir: super::absolute_flows_dir(&config.pcap.flows_dir),
            configured_flows_dir: (!config.pcap.flows_dir.is_absolute())
                .then(|| config.pcap.flows_dir.clone()),
            ring_dir: super::absolute_pcap_dir(config.pcap_ring_dir()),
            retention_days: config.pcap.retention_days,
            max_bytes: config.pcap.max_bytes,
            ring_budget_bytes: config.pcap.ring_budget_bytes,
            disk_high_watermark: config.pcap.disk_high_watermark,
            mode: config.pcap.effective_mode(),
        }
    }
}

/// Outcome of the ring part of one retention pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RingRetentionSummary {
    /// Files deleted because they were older than `retention_days`.
    pub age_files: u64,
    /// Files deleted to stay under `ring_budget_bytes`.
    pub budget_files: u64,
    /// Files deleted because the filesystem was above the watermark.
    pub disk_files: u64,
    /// Total files deleted.
    pub deleted_files: u64,
    /// Total bytes deleted.
    pub deleted_bytes: u64,
    /// Files that remain in `ring_dir`.
    pub kept_files: u64,
    /// Bytes that remain in `ring_dir`.
    pub kept_bytes: u64,
    /// Active/newest files that were protected from deletion.
    pub protected_files: u64,
    /// Files that could not be removed from disk.
    pub io_failures: u64,
    /// The ring directory could not be read (permissions, not a directory).
    pub read_failures: u64,
}

/// Outcome of one retention pass, also logged as one summary line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RetentionSummary {
    /// Files deleted because they were older than `retention_days`.
    pub age_files: u64,
    /// Files deleted to stay under `max_bytes`.
    pub budget_files: u64,
    /// Files deleted because the filesystem was above the watermark.
    pub disk_files: u64,
    /// Total files deleted.
    pub deleted_files: u64,
    /// Total bytes deleted.
    pub deleted_bytes: u64,
    /// Files that remain in `flows_dir`.
    pub kept_files: u64,
    /// Bytes that remain in `flows_dir`.
    pub kept_bytes: u64,
    /// Files whose `pcap` row could not be deleted.
    pub index_failures: u64,
    /// Files that could not be removed from disk.
    pub io_failures: u64,
    /// `flows_dir` could not be read (permissions/not a directory); ring
    /// cleanup still runs in `all` mode.
    pub read_failures: u64,
    /// Ring cleanup outcome; all zero in modes other than `all`.
    pub ring: RingRetentionSummary,
}

#[derive(Debug, Clone)]
struct CaptureFile {
    path: PathBuf,
    size: u64,
    modified: SystemTime,
}

/// Run one retention pass now.
///
/// Flow and ring cleanup run independently: an unreadable `flows_dir` is
/// counted and logged but still allows `mode = all` ring cleanup (and vice
/// versa) to proceed in the same pass.
pub async fn run_once(
    settings: &RetentionSettings,
    index: &dyn PcapIndex,
    metrics: &PcapMetrics,
) -> Result<RetentionSummary> {
    if settings.mode == PcapMode::Off {
        debug!(
            target: "sentinel::pcap",
            "PCAP mode is off; retention pass skipped"
        );
        return Ok(RetentionSummary::default());
    }
    let mut summary = match run_flows_cleanup(settings, index, metrics).await {
        Ok(summary) => summary,
        Err(err) => {
            warn!(
                target: "sentinel::pcap",
                "flow retention cannot read {}: {err:#}",
                settings.flows_dir.display()
            );
            metrics.record_retention_failure();
            RetentionSummary {
                read_failures: 1,
                ..RetentionSummary::default()
            }
        }
    };

    if settings.mode == PcapMode::All {
        summary.ring = run_ring_cleanup(settings, metrics);
    }
    Ok(summary)
}

async fn run_flows_cleanup(
    settings: &RetentionSettings,
    index: &dyn PcapIndex,
    metrics: &PcapMetrics,
) -> Result<RetentionSummary> {
    let mut files = collect(&settings.flows_dir)?;
    files.sort_by(|left, right| {
        left.modified
            .cmp(&right.modified)
            .then_with(|| left.path.cmp(&right.path))
    });

    let mut summary = RetentionSummary {
        kept_bytes: files.iter().map(|file| file.size).sum(),
        kept_files: u64::try_from(files.len()).unwrap_or(u64::MAX),
        ..RetentionSummary::default()
    };
    let now = SystemTime::now();
    let mut delete: HashSet<PathBuf> = HashSet::new();

    // 1. Age.
    let max_age = Duration::from_secs(u64::from(settings.retention_days) * 86_400);
    for file in &files {
        let age = now.duration_since(file.modified).unwrap_or_default();
        if age >= max_age {
            summary.age_files += 1;
            delete.insert(file.path.clone());
        }
    }

    // 2. Total size budget.
    let mut kept_bytes: u64 = files
        .iter()
        .filter(|file| !delete.contains(&file.path))
        .map(|file| file.size)
        .sum();
    for file in &files {
        if kept_bytes <= settings.max_bytes {
            break;
        }
        if delete.insert(file.path.clone()) {
            summary.budget_files += 1;
            kept_bytes = kept_bytes.saturating_sub(file.size);
        }
    }

    // 3. Filesystem watermark. Files already selected by age/budget are
    // subtracted from the projected usage so they are not counted twice.
    if let Some(usage) = disk_usage(&settings.flows_dir)
        && usage.ratio() > settings.disk_high_watermark
    {
        let target = (usage.total as f64 * settings.disk_high_watermark) as u64;
        let mut freed = 0u64;
        let mut projected = projected_after_selected(&files, &delete, usage.used);
        for file in &files {
            if projected <= target {
                break;
            }
            if delete.insert(file.path.clone()) {
                summary.disk_files += 1;
                projected = projected.saturating_sub(file.size);
                freed = freed.saturating_add(file.size);
            }
        }
        if freed > 0 {
            debug!(
                target: "sentinel::pcap",
                "disk usage {:.1}% is above {:.0}%; freeing {freed} bytes",
                usage.ratio() * 100.0,
                settings.disk_high_watermark * 100.0
            );
        }
    }

    for file in files.iter().filter(|file| delete.contains(&file.path)) {
        let mut row_failure = false;
        for alias in deletion_aliases(settings, &file.path) {
            if let Err(err) = index.delete_path(alias).await {
                row_failure = true;
                warn!(
                    target: "sentinel::pcap",
                    "cannot delete pcap rows for {}: {err:#}",
                    file.path.display()
                );
            }
        }
        if row_failure {
            summary.index_failures += 1;
        }
        match fs::remove_file(&file.path) {
            Ok(()) => {
                summary.deleted_files += 1;
                summary.deleted_bytes += file.size;
                summary.kept_files = summary.kept_files.saturating_sub(1);
                summary.kept_bytes = summary.kept_bytes.saturating_sub(file.size);
            }
            Err(err) => {
                summary.io_failures += 1;
                warn!(
                    target: "sentinel::pcap",
                    "cannot delete {}: {err:#}",
                    file.path.display()
                );
            }
        }
    }
    if summary.io_failures > 0 {
        metrics.record_retention_failure();
    }

    metrics.record_retention(summary.deleted_files, summary.deleted_bytes);
    if summary.deleted_files > 0 {
        info!(
            target: "sentinel::pcap",
            "retention deleted {} file(s), {} bytes (age {}, budget {}, disk {}); {} file(s), {} bytes remain",
            summary.deleted_files,
            summary.deleted_bytes,
            summary.age_files,
            summary.budget_files,
            summary.disk_files,
            summary.kept_files,
            summary.kept_bytes
        );
    } else {
        debug!(
            target: "sentinel::pcap",
            "retention kept {} file(s), {} bytes",
            summary.kept_files,
            summary.kept_bytes
        );
    }
    Ok(summary)
}

/// Clean the full-traffic ring directory. Ring files are not indexed in the
/// `pcap` table, so only files are unlinked (never [`PcapIndex::delete_path`]).
fn run_ring_cleanup(settings: &RetentionSettings, metrics: &PcapMetrics) -> RingRetentionSummary {
    if settings.ring_dir == settings.flows_dir {
        warn!(
            target: "sentinel::pcap",
            "refusing ring retention: ring_dir and flows_dir are the same directory ({})",
            settings.ring_dir.display()
        );
        metrics.record_ring_retention_failure();
        return RingRetentionSummary {
            read_failures: 1,
            ..RingRetentionSummary::default()
        };
    }
    if settings.ring_dir.file_name().is_none() {
        warn!(
            target: "sentinel::pcap",
            "refusing ring retention for unsafe root path {}",
            settings.ring_dir.display()
        );
        metrics.record_ring_retention_failure();
        return RingRetentionSummary {
            read_failures: 1,
            ..RingRetentionSummary::default()
        };
    }
    let mut files = match collect_ring(&settings.ring_dir) {
        Ok(files) => files,
        Err(err) => {
            warn!(
                target: "sentinel::pcap",
                "ring retention cannot read {}: {err:#}",
                settings.ring_dir.display()
            );
            metrics.record_ring_retention_failure();
            return RingRetentionSummary {
                read_failures: 1,
                ..RingRetentionSummary::default()
            };
        }
    };
    files.sort_by(|left, right| {
        left.modified
            .cmp(&right.modified)
            .then_with(|| left.path.cmp(&right.path))
    });

    let now = SystemTime::now();
    let protected = ring_active_paths(&files, now);
    let usage = disk_usage(&settings.ring_dir);
    let plan = plan_ring_deletions(&files, &protected, settings, usage.as_ref(), now);
    let mut summary = plan.summary;
    let delete = plan.delete;

    for file in files.iter().filter(|file| delete.contains(&file.path)) {
        match fs::remove_file(&file.path) {
            Ok(()) => {
                summary.deleted_files += 1;
                summary.deleted_bytes += file.size;
                summary.kept_files = summary.kept_files.saturating_sub(1);
                summary.kept_bytes = summary.kept_bytes.saturating_sub(file.size);
            }
            Err(err) => {
                summary.io_failures += 1;
                warn!(
                    target: "sentinel::pcap",
                    "cannot delete ring file {}: {err:#}",
                    file.path.display()
                );
            }
        }
    }
    if summary.io_failures > 0 {
        metrics.record_ring_retention_failure();
    }

    metrics.record_ring_retention(summary.deleted_files, summary.deleted_bytes);
    if summary.deleted_files > 0 {
        info!(
            target: "sentinel::pcap",
            "ring retention deleted {} file(s), {} bytes (age {}, budget {}, disk {}); {} file(s), {} bytes remain ({} active protected)",
            summary.deleted_files,
            summary.deleted_bytes,
            summary.age_files,
            summary.budget_files,
            summary.disk_files,
            summary.kept_files,
            summary.kept_bytes,
            summary.protected_files
        );
    } else {
        debug!(
            target: "sentinel::pcap",
            "ring retention kept {} file(s), {} bytes ({} active protected)",
            summary.kept_files, summary.kept_bytes, summary.protected_files
        );
    }
    summary
}

/// Usage projected after deleting files already selected by age/budget.
fn projected_after_selected(files: &[CaptureFile], delete: &HashSet<PathBuf>, used: u64) -> u64 {
    let selected_bytes: u64 = files
        .iter()
        .filter(|file| delete.contains(&file.path))
        .map(|file| file.size)
        .sum();
    used.saturating_sub(selected_bytes)
}

struct RingDeletionPlan {
    delete: HashSet<PathBuf>,
    summary: RingRetentionSummary,
}

/// Decide which ring files age/budget/watermark remove, without touching disk.
/// `files` must be sorted oldest-first; files already selected for age/budget
/// deletion are subtracted from the watermark projection.
fn plan_ring_deletions(
    files: &[CaptureFile],
    protected: &HashSet<PathBuf>,
    settings: &RetentionSettings,
    usage: Option<&DiskUsage>,
    now: SystemTime,
) -> RingDeletionPlan {
    let mut summary = RingRetentionSummary {
        kept_bytes: files.iter().map(|file| file.size).sum(),
        kept_files: u64::try_from(files.len()).unwrap_or(u64::MAX),
        protected_files: u64::try_from(protected.len()).unwrap_or(u64::MAX),
        ..RingRetentionSummary::default()
    };
    let mut delete: HashSet<PathBuf> = HashSet::new();

    // 1. Age.
    let max_age = Duration::from_secs(u64::from(settings.retention_days) * 86_400);
    for file in files {
        if protected.contains(&file.path) {
            continue;
        }
        let age = now.duration_since(file.modified).unwrap_or_default();
        if age >= max_age && delete.insert(file.path.clone()) {
            summary.age_files += 1;
        }
    }

    // 2. Ring byte budget.
    let mut kept_bytes: u64 = files
        .iter()
        .filter(|file| !delete.contains(&file.path))
        .map(|file| file.size)
        .sum();
    for file in files {
        if kept_bytes <= settings.ring_budget_bytes {
            break;
        }
        if protected.contains(&file.path) {
            continue;
        }
        if delete.insert(file.path.clone()) {
            summary.budget_files += 1;
            kept_bytes = kept_bytes.saturating_sub(file.size);
        }
    }
    if kept_bytes > settings.ring_budget_bytes {
        debug!(
            target: "sentinel::pcap",
            "ring budget {} bytes exceeds ring_budget_bytes={} because active files are protected",
            kept_bytes,
            settings.ring_budget_bytes
        );
    }

    // 3. Filesystem watermark. Subtract files already selected by age/budget
    // so they are not counted twice and no extra files are deleted.
    if let Some(usage) = usage
        && usage.ratio() > settings.disk_high_watermark
    {
        let target = (usage.total as f64 * settings.disk_high_watermark) as u64;
        let mut projected = projected_after_selected(files, &delete, usage.used);
        for file in files {
            if projected <= target {
                break;
            }
            if protected.contains(&file.path) {
                continue;
            }
            if delete.insert(file.path.clone()) {
                summary.disk_files += 1;
                projected = projected.saturating_sub(file.size);
            }
        }
    }

    RingDeletionPlan { delete, summary }
}

/// All top-level regular `*.pcap` files in the ring directory. Missing
/// directories are an empty ring; symlinks and subdirectories are skipped.
fn collect_ring(ring_dir: &Path) -> std::io::Result<Vec<CaptureFile>> {
    match fs::symlink_metadata(ring_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ring_dir is a symlink",
            ));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotADirectory,
                "ring_dir is not a directory",
            ));
        }
        Ok(_) => {}
    }
    let entries = fs::read_dir(ring_dir)?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("pcap") {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        files.push(CaptureFile {
            path,
            size: metadata.len(),
            modified: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        });
    }
    Ok(files)
}

/// Files Suricata may still be writing: the newest file overall, the newest
/// file per pcap-log worker (`sentinel-alert-<worker>-<ts>.pcap`), and anything
/// modified within [`RING_ACTIVE_GRACE`].
fn ring_active_paths(files: &[CaptureFile], now: SystemTime) -> HashSet<PathBuf> {
    let mut protected = HashSet::new();
    let mut newest_by_worker: HashMap<String, &CaptureFile> = HashMap::new();
    let mut newest_overall: Option<&CaptureFile> = None;
    for file in files {
        if newest_overall.is_none_or(|current| file_is_newer(file, current)) {
            newest_overall = Some(file);
        }
        if let Some(worker) = ring_worker_key(&file.path) {
            match newest_by_worker.get(&worker) {
                Some(current) if !file_is_newer(file, current) => {}
                _ => {
                    newest_by_worker.insert(worker, file);
                }
            }
        }
        if now.duration_since(file.modified).unwrap_or_default() < RING_ACTIVE_GRACE {
            protected.insert(file.path.clone());
        }
    }
    if let Some(file) = newest_overall {
        protected.insert(file.path.clone());
    }
    for file in newest_by_worker.values() {
        protected.insert(file.path.clone());
    }
    protected
}

fn file_is_newer(left: &CaptureFile, right: &CaptureFile) -> bool {
    left.modified
        .cmp(&right.modified)
        .then_with(|| left.path.cmp(&right.path))
        .is_gt()
}

/// Worker number from `sentinel-alert-<worker>-<epoch>.pcap`, if present.
fn ring_worker_key(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_str()?;
    let rest = stem.strip_prefix("sentinel-alert-")?;
    let (worker, epoch) = rest.rsplit_once('-')?;
    if worker.is_empty() || epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(worker.to_owned())
}

/// Run retention until `stop` flips.
///
/// The settings are read from a shared lock on every pass so a settings apply
/// can change retention thresholds without restarting the task.
pub async fn run_loop(
    settings: Arc<RwLock<RetentionSettings>>,
    index: Arc<dyn PcapIndex>,
    metrics: Arc<PcapMetrics>,
    mut stop: watch::Receiver<bool>,
) {
    let mut ticker = interval(RETENTION_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        if *stop.borrow() {
            return;
        }
        let snapshot = settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match run_once(&snapshot, index.as_ref(), &metrics).await {
            Ok(_) => {}
            Err(err) => {
                metrics.record_retention_failure();
                warn!(target: "sentinel::pcap", "retention pass failed: {err:#}");
            }
        }
        tokio::select! {
            _ = stop.changed() => return,
            _ = ticker.tick() => {}
        }
    }
}

/// Every stored `pcap.path` spelling that can refer to `file`: the absolute
/// path written by current extractors, the path relative to the absolute
/// `flows_dir`, and the relative path produced by a historical relative
/// `pcap.flows_dir`. Deleting all aliases avoids orphan rows after retention.
fn deletion_aliases(settings: &RetentionSettings, path: &Path) -> Vec<String> {
    let mut aliases = vec![path.to_string_lossy().into_owned()];
    if let Ok(relative) = path.strip_prefix(&settings.flows_dir)
        && !relative.as_os_str().is_empty()
    {
        let relative_text = relative.to_string_lossy().into_owned();
        if !aliases.contains(&relative_text) {
            aliases.push(relative_text);
        }
        if let Some(configured) = &settings.configured_flows_dir {
            let legacy = configured.join(relative).to_string_lossy().into_owned();
            if !aliases.contains(&legacy) {
                aliases.push(legacy);
            }
        }
    }
    aliases
}

/// Bytes and files currently present in a PCAP directory.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryUsage {
    /// Total size of matching regular files.
    pub bytes: u64,
    /// Number of matching regular files.
    pub files: u64,
}

impl DirectoryUsage {
    fn from_files(files: &[CaptureFile]) -> Self {
        Self {
            bytes: files.iter().map(|file| file.size).sum(),
            files: u64::try_from(files.len()).unwrap_or(u64::MAX),
        }
    }
}

/// Occupancy of `flows_dir` (`*.pcap.zst`, same collection rules as retention).
/// Missing or unreadable directories report zero rather than failing the
/// status endpoint.
#[must_use]
pub fn flows_usage(flows_dir: &Path) -> DirectoryUsage {
    collect(flows_dir)
        .map(|files| DirectoryUsage::from_files(&files))
        .unwrap_or_default()
}

/// Occupancy of `ring_dir` (top-level `*.pcap` files). Missing or unreadable
/// directories report zero.
#[must_use]
pub fn ring_usage(ring_dir: &Path) -> DirectoryUsage {
    collect_ring(ring_dir)
        .map(|files| DirectoryUsage::from_files(&files))
        .unwrap_or_default()
}

/// All `*.pcap.zst` files below `flows_dir`, at most a few directories deep.
fn collect(flows_dir: &Path) -> std::io::Result<Vec<CaptureFile>> {
    let mut files = Vec::new();
    collect_into(flows_dir, 0, &mut files)?;
    Ok(files)
}

fn collect_into(dir: &Path, depth: usize, files: &mut Vec<CaptureFile>) -> std::io::Result<()> {
    if depth > 4 {
        return Ok(());
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && depth == 0 => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.is_dir() {
            collect_into(&path, depth + 1, files)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("zst") {
            files.push(CaptureFile {
                path,
                size: metadata.len(),
                modified: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            });
        }
    }
    Ok(())
}

struct DiskUsage {
    total: u64,
    used: u64,
}

impl DiskUsage {
    fn ratio(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.used as f64 / self.total as f64
        }
    }
}

/// `df -Pk` for the filesystem holding `path` (POSIX output, 1024-byte blocks).
fn disk_usage(path: &Path) -> Option<DiskUsage> {
    crate::observe::disk_usage(path)
        .ok()
        .map(|usage| DiskUsage {
            total: usage.total_bytes,
            used: usage.used_bytes,
        })
}

#[cfg(test)]
fn parse_df(text: &str) -> Option<DiskUsage> {
    crate::observe::parse_df(text).map(|usage| DiskUsage {
        total: usage.total_bytes,
        used: usage.used_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::store::{BoxFuture, PcapRow, RecordOutcome};
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemoryIndex {
        deleted: Mutex<Vec<String>>,
    }

    impl PcapIndex for MemoryIndex {
        fn record(&self, _row: PcapRow) -> BoxFuture<'_, Result<RecordOutcome>> {
            Box::pin(async { Ok(RecordOutcome::Inserted) })
        }

        fn latest_for_path(&self, _path: String) -> BoxFuture<'_, Result<Option<PcapRow>>> {
            Box::pin(async { Ok(None) })
        }

        fn delete_path(&self, path: String) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                self.deleted.lock().unwrap().push(path);
                Ok(())
            })
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-retention-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn capture(dir: &Path, day: &str, flow: u64, size: usize, age: Duration) -> PathBuf {
        let path = dir.join(day).join(format!("{flow}.pcap.zst"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![7u8; size]).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(SystemTime::now() - age).unwrap();
        path
    }

    fn settings(dir: &Path) -> RetentionSettings {
        RetentionSettings {
            flows_dir: dir.to_path_buf(),
            configured_flows_dir: None,
            ring_dir: dir.join("ring-not-used"),
            retention_days: 3650,
            max_bytes: u64::MAX,
            ring_budget_bytes: u64::MAX,
            disk_high_watermark: 1.0,
            mode: PcapMode::Alerts,
        }
    }

    #[test]
    fn relative_flows_dir_becomes_absolute_in_retention_settings() {
        let cwd = std::env::current_dir().unwrap();
        let mut config = crate::config::Config::default();
        config.pcap.flows_dir = PathBuf::from("relative-retention-flows");
        let settings = RetentionSettings::from_config(&config);
        assert_eq!(settings.flows_dir, cwd.join("relative-retention-flows"));
        assert_eq!(settings.mode, crate::config::PcapMode::Alerts);
        assert_eq!(
            settings.ring_budget_bytes,
            crate::config::DEFAULT_PCAP_RING_BUDGET_BYTES
        );
        config.pcap.mode = Some(crate::config::PcapMode::All);
        assert_eq!(
            RetentionSettings::from_config(&config).mode,
            crate::config::PcapMode::All
        );
    }

    #[tokio::test]
    async fn old_files_are_deleted_and_their_rows_follow() {
        let dir = temp_dir("age");
        let old = capture(&dir, "2020/01/01", 1, 100, Duration::from_secs(40 * 86_400));
        let young = capture(&dir, "2026/01/01", 2, 100, Duration::from_secs(86_400));
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = settings(&dir);
        settings.retention_days = 30;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.deleted_files, 1);
        assert_eq!(summary.age_files, 1);
        assert!(!old.exists());
        assert!(young.exists());
        let mut deleted = index.deleted.lock().unwrap().clone();
        deleted.sort();
        let mut expected = vec![
            old.to_string_lossy().into_owned(),
            "2020/01/01/1.pcap.zst".to_owned(),
        ];
        expected.sort();
        assert_eq!(deleted, expected, "absolute and relative aliases both go");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_oldest_files_go_until_the_budget_holds() {
        let dir = temp_dir("budget");
        let oldest = capture(&dir, "2026/01/01", 1, 100, Duration::from_secs(3 * 86_400));
        let middle = capture(&dir, "2026/01/02", 2, 100, Duration::from_secs(2 * 86_400));
        let newest = capture(&dir, "2026/01/03", 3, 100, Duration::from_secs(86_400));
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = settings(&dir);
        settings.max_bytes = 250;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.deleted_files, 1);
        assert_eq!(summary.budget_files, 1);
        assert!(!oldest.exists());
        assert!(middle.exists());
        assert!(newest.exists());
        assert_eq!(summary.kept_bytes, 200);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn df_output_is_parsed_in_kib_blocks() {
        let usage = parse_df(
            "Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
             /dev/sda1         1000000    800000    200000      80% /\n",
        )
        .unwrap();
        assert_eq!(usage.total, 1_000_000 * 1024);
        assert_eq!(usage.used, 800_000 * 1024);
        assert!((usage.ratio() - 0.8).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn historical_relative_rows_for_a_relative_flows_dir_are_removed() {
        let dir = temp_dir("legacy-relative");
        let old = capture(&dir, "2020/01/01", 9, 100, Duration::from_secs(40 * 86_400));
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = settings(&dir);
        settings.configured_flows_dir = Some(PathBuf::from("relative/pcap/flows"));
        settings.retention_days = 30;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.deleted_files, 1);
        assert_eq!(summary.index_failures, 0);
        assert!(!old.exists());
        let deleted = index.deleted.lock().unwrap().clone();
        assert!(deleted.contains(&old.to_string_lossy().into_owned()));
        assert!(deleted.contains(&"2020/01/01/9.pcap.zst".to_owned()));
        assert!(deleted.contains(&"relative/pcap/flows/2020/01/01/9.pcap.zst".to_owned()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_empty_directory_is_a_no_op() {
        let dir = temp_dir("empty");
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let summary = run_once(&settings(&dir), &index, &metrics).await.unwrap();
        assert_eq!(summary.deleted_files, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    fn ring_file(dir: &Path, name: &str, size: usize, age: Duration) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, vec![9u8; size]).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(SystemTime::now() - age).unwrap();
        path
    }

    fn ring_settings(dir: &Path, ring: &Path) -> RetentionSettings {
        RetentionSettings {
            flows_dir: dir.to_path_buf(),
            configured_flows_dir: None,
            ring_dir: ring.to_path_buf(),
            retention_days: 3650,
            max_bytes: u64::MAX,
            ring_budget_bytes: u64::MAX,
            disk_high_watermark: 1.0,
            mode: PcapMode::All,
        }
    }

    #[tokio::test]
    async fn ring_cleanup_is_skipped_outside_all_mode() {
        let flows = temp_dir("ring-skip-flows");
        let ring = temp_dir("ring-skip");
        let old = ring_file(
            &ring,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&flows, &ring);
        settings.retention_days = 1;
        settings.ring_budget_bytes = 1;
        settings.mode = PcapMode::Alerts;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring, RingRetentionSummary::default());
        assert!(old.exists(), "alerts mode must not run ring cleanup");
        assert!(index.deleted.lock().unwrap().is_empty());

        settings.mode = PcapMode::Off;
        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring, RingRetentionSummary::default());
        assert!(old.exists(), "off mode must not touch ring files");

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&ring);
    }

    #[tokio::test]
    async fn ring_budget_deletes_oldest_and_protects_newest_active_file() {
        let flows = temp_dir("ring-budget-flows");
        let ring = temp_dir("ring-budget");
        let oldest = ring_file(
            &ring,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(4 * 86_400),
        );
        let middle = ring_file(
            &ring,
            "sentinel-alert-1-200.pcap",
            100,
            Duration::from_secs(3 * 86_400),
        );
        let newer = ring_file(
            &ring,
            "sentinel-alert-1-300.pcap",
            100,
            Duration::from_secs(2 * 86_400),
        );
        let active = ring_file(
            &ring,
            "sentinel-alert-1-400.pcap",
            100,
            Duration::from_secs(0),
        );
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&flows, &ring);
        settings.ring_budget_bytes = 250;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.deleted_files, 2);
        assert_eq!(summary.ring.budget_files, 2);
        assert_eq!(summary.ring.kept_files, 2);
        assert_eq!(summary.ring.kept_bytes, 200);
        assert_eq!(summary.ring.protected_files, 1);
        assert!(!oldest.exists());
        assert!(!middle.exists());
        assert!(newer.exists());
        assert!(active.exists(), "newest/recent file must be protected");
        assert!(
            index.deleted.lock().unwrap().is_empty(),
            "ring files are never indexed in the pcap table"
        );
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.retention_ring_deleted_files, 2);
        assert_eq!(snapshot.retention_ring_deleted_bytes, 200);

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&ring);
    }

    #[tokio::test]
    async fn ring_age_deletes_old_files_but_keeps_newest_per_worker() {
        let flows = temp_dir("ring-age-flows");
        let ring = temp_dir("ring-age");
        let old_w1 = ring_file(
            &ring,
            "sentinel-alert-1-100.pcap",
            50,
            Duration::from_secs(40 * 86_400),
        );
        let new_w1 = ring_file(
            &ring,
            "sentinel-alert-1-200.pcap",
            50,
            Duration::from_secs(20 * 86_400),
        );
        let old_w2 = ring_file(
            &ring,
            "sentinel-alert-2-100.pcap",
            50,
            Duration::from_secs(40 * 86_400),
        );
        let new_w2 = ring_file(
            &ring,
            "sentinel-alert-2-150.pcap",
            50,
            Duration::from_secs(15 * 86_400),
        );
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&flows, &ring);
        settings.retention_days = 30;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.deleted_files, 2);
        assert_eq!(summary.ring.age_files, 2);
        assert_eq!(summary.ring.protected_files, 2);
        assert!(!old_w1.exists());
        assert!(!old_w2.exists());
        assert!(new_w1.exists(), "newest file per worker is protected");
        assert!(new_w2.exists());

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&ring);
    }

    #[tokio::test]
    async fn ring_active_grace_protects_recent_files_even_over_budget() {
        let flows = temp_dir("ring-grace-flows");
        let ring = temp_dir("ring-grace");
        let old = ring_file(
            &ring,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let recent = ring_file(
            &ring,
            "sentinel-alert-1-200.pcap",
            100,
            Duration::from_secs(10),
        );
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&flows, &ring);
        settings.ring_budget_bytes = 50;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.deleted_files, 1);
        assert_eq!(summary.ring.kept_bytes, 100);
        assert!(!old.exists());
        assert!(recent.exists(), "freshly modified file is protected");
        assert_eq!(summary.ring.protected_files, 1);

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&ring);
    }

    #[tokio::test]
    async fn ring_disk_watermark_deletes_unprotected_old_files() {
        let flows = temp_dir("ring-water-flows");
        let ring = temp_dir("ring-water");
        let oldest = ring_file(
            &ring,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(4 * 86_400),
        );
        let middle = ring_file(
            &ring,
            "sentinel-alert-1-200.pcap",
            100,
            Duration::from_secs(3 * 86_400),
        );
        let newest = ring_file(
            &ring,
            "sentinel-alert-1-300.pcap",
            100,
            Duration::from_secs(2 * 86_400),
        );
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&flows, &ring);
        // Any real filesystem usage is above 1e-9, so the watermark triggers.
        settings.disk_high_watermark = 1e-9;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.deleted_files, 2);
        assert_eq!(summary.ring.disk_files, 2);
        assert!(!oldest.exists());
        assert!(!middle.exists());
        assert!(newest.exists(), "newest file stays protected");
        assert_eq!(summary.ring.kept_files, 1);

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&ring);
    }

    #[tokio::test]
    async fn ring_missing_directory_is_a_no_op_and_non_directory_is_safe() {
        let flows = temp_dir("ring-special-flows");
        let missing = temp_dir("ring-missing-parent").join("missing-ring");
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();

        let settings = ring_settings(&flows, &missing);
        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.deleted_files, 0);
        assert_eq!(summary.ring.read_failures, 0);

        let marker = temp_dir("ring-not-dir");
        let not_dir = marker.join("file-ring");
        fs::write(&not_dir, b"x").unwrap();
        let settings = ring_settings(&flows, &not_dir);
        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.read_failures, 1);
        assert_eq!(summary.ring.deleted_files, 0);
        assert_eq!(summary.deleted_files, 0, "flows retention still completes");
        assert_eq!(metrics.snapshot().retention_failures, 1);

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&marker);
        let _ = missing.parent().map(fs::remove_dir_all);
    }

    #[tokio::test]
    async fn ring_cleanup_keeps_flows_retention_behavior_in_all_mode() {
        use std::os::unix::fs::PermissionsExt;

        let flows = temp_dir("ring-both-flows");
        let ring = temp_dir("ring-both");
        let old_flow = capture(
            &flows,
            "2020/01/01",
            7,
            100,
            Duration::from_secs(40 * 86_400),
        );
        let old_ring = ring_file(
            &ring,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let new_ring = ring_file(
            &ring,
            "sentinel-alert-1-200.pcap",
            100,
            Duration::from_secs(0),
        );
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&flows, &ring);
        settings.retention_days = 30;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.deleted_files, 1);
        assert_eq!(summary.ring.deleted_files, 1);
        assert!(!old_flow.exists());
        assert!(!old_ring.exists());
        assert!(new_ring.exists());
        let deleted = index.deleted.lock().unwrap().clone();
        assert!(deleted.iter().any(|path| path.contains("7.pcap.zst")));
        assert!(
            !deleted
                .iter()
                .any(|path| path.contains(".pcap") && !path.ends_with(".zst"))
        );

        // Unreadable ring dir (permission) must not abort flows retention.
        let blocked = temp_dir("ring-blocked");
        let blocked_file = ring_file(
            &blocked,
            "sentinel-alert-1-100.pcap",
            10,
            Duration::from_secs(40 * 86_400),
        );
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = fs::read_dir(&blocked).is_err();
        if unreadable {
            let settings = ring_settings(&flows, &blocked);
            let summary = run_once(&settings, &index, &metrics).await.unwrap();
            assert_eq!(summary.ring.read_failures, 1);
        }
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            blocked_file.exists(),
            "unreadable ring file must not be deleted"
        );

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&ring);
        let _ = fs::remove_dir_all(&blocked);
    }

    #[tokio::test]
    async fn flows_read_failure_does_not_skip_ring_cleanup() {
        let root = temp_dir("flows-read-fail");
        let flows_file = root.join("flows-as-file");
        fs::write(&flows_file, b"not a directory").unwrap();
        let ring = temp_dir("flows-read-fail-ring");
        let old = ring_file(
            &ring,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let active = ring_file(
            &ring,
            "sentinel-alert-1-200.pcap",
            100,
            Duration::from_secs(0),
        );
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&flows_file, &ring);
        settings.retention_days = 30;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.read_failures, 1);
        assert_eq!(summary.deleted_files, 0);
        assert_eq!(summary.ring.deleted_files, 1);
        assert_eq!(summary.ring.age_files, 1);
        assert!(!old.exists());
        assert!(active.exists());
        assert_eq!(metrics.snapshot().retention_failures, 1);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&ring);
    }

    #[test]
    fn ring_age_plus_watermark_subtracts_selected_files() {
        let now = SystemTime::now();
        let files = vec![
            CaptureFile {
                path: PathBuf::from("/tmp/ring-old.pcap"),
                size: 100,
                modified: now - Duration::from_secs(2 * 86_400),
            },
            CaptureFile {
                path: PathBuf::from("/tmp/ring-young.pcap"),
                size: 100,
                modified: now - Duration::from_secs(3_600),
            },
        ];
        let protected = HashSet::new();
        let mut settings = ring_settings(
            Path::new("/tmp/flows-unused"),
            Path::new("/tmp/ring-unused"),
        );
        settings.retention_days = 1;
        settings.disk_high_watermark = 0.45;
        // target = 2000 * 0.45 = 900; used 1000 - age-selected 100 = 900 -> no extra delete.
        let usage = DiskUsage {
            total: 2_000,
            used: 1_000,
        };
        let plan = plan_ring_deletions(&files, &protected, &settings, Some(&usage), now);
        assert_eq!(plan.summary.age_files, 1);
        assert_eq!(plan.summary.disk_files, 0);
        assert_eq!(plan.delete.len(), 1);
        assert!(plan.delete.contains(Path::new("/tmp/ring-old.pcap")));
        assert!(!plan.delete.contains(Path::new("/tmp/ring-young.pcap")));
    }

    #[tokio::test]
    async fn ring_rejects_root_symlink_and_unsafe_root() {
        use std::os::unix::fs::symlink;

        let flows = temp_dir("ring-symlink-flows");
        let base = temp_dir("ring-symlink-base");
        let real = base.join("real");
        let old = ring_file(
            &real,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let link = base.join("link");
        symlink(&real, &link).unwrap();
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&flows, &link);
        settings.retention_days = 30;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.read_failures, 1);
        assert_eq!(summary.ring.deleted_files, 0);
        assert!(old.exists(), "a symlinked ring_dir must never be cleaned");
        assert_eq!(metrics.snapshot().retention_failures, 1);

        settings.ring_dir = PathBuf::from("/");
        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.read_failures, 1);
        assert_eq!(metrics.snapshot().retention_failures, 2);

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn ring_skips_entry_symlinks_subdirs_and_non_pcap_files() {
        use std::os::unix::fs::symlink;

        let flows = temp_dir("ring-entries-flows");
        let ring = temp_dir("ring-entries");
        let outside = temp_dir("ring-entries-outside");
        let target = ring_file(
            &outside,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let old = ring_file(
            &ring,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let active = ring_file(
            &ring,
            "sentinel-alert-1-200.pcap",
            100,
            Duration::from_secs(0),
        );
        let subdir = ring.join("subdir");
        fs::create_dir_all(&subdir).unwrap();
        let nested = ring_file(
            &subdir,
            "sentinel-alert-2-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let note = ring.join("notes.txt");
        fs::write(&note, b"keep me").unwrap();
        symlink(&target, ring.join("link.pcap")).unwrap();
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&flows, &ring);
        settings.retention_days = 30;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.deleted_files, 1);
        assert!(!old.exists());
        assert!(active.exists());
        assert!(target.exists(), "symlink target outside ring must stay");
        assert!(nested.exists(), "subdirectories are not cleaned");
        assert!(note.exists(), "non-.pcap files are not touched");
        assert!(ring.join("link.pcap").symlink_metadata().is_ok());

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&ring);
        let _ = fs::remove_dir_all(&outside);
    }

    #[tokio::test]
    async fn ring_overlap_with_flows_dir_is_skipped() {
        let dir = temp_dir("ring-overlap");
        let old_ring = ring_file(
            &dir,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let old_flow = capture(&dir, "2020/01/01", 5, 100, Duration::from_secs(40 * 86_400));
        let index = MemoryIndex::default();
        let metrics = PcapMetrics::default();
        let mut settings = ring_settings(&dir, &dir);
        settings.retention_days = 30;

        let summary = run_once(&settings, &index, &metrics).await.unwrap();
        assert_eq!(summary.ring.read_failures, 1);
        assert_eq!(summary.ring.deleted_files, 0);
        assert!(old_ring.exists());
        assert!(
            !old_flow.exists(),
            "flows retention still runs independently"
        );
        assert_eq!(metrics.snapshot().retention_failures, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ring_remove_failure_counts_as_retention_failure() {
        use std::os::unix::fs::PermissionsExt;

        let flows = temp_dir("ring-remove-flows");
        let ring = temp_dir("ring-remove");
        let old = ring_file(
            &ring,
            "sentinel-alert-1-100.pcap",
            100,
            Duration::from_secs(40 * 86_400),
        );
        let active = ring_file(
            &ring,
            "sentinel-alert-1-200.pcap",
            100,
            Duration::from_secs(0),
        );
        let probe = ring.join("probe.tmp");
        fs::write(&probe, b"x").unwrap();
        fs::set_permissions(&ring, fs::Permissions::from_mode(0o500)).unwrap();
        let blocked = fs::remove_file(&probe).is_err();
        fs::set_permissions(&ring, fs::Permissions::from_mode(0o700)).unwrap();
        let _ = fs::remove_file(&probe);

        if blocked {
            let index = MemoryIndex::default();
            let metrics = PcapMetrics::default();
            let mut settings = ring_settings(&flows, &ring);
            settings.retention_days = 30;
            fs::set_permissions(&ring, fs::Permissions::from_mode(0o500)).unwrap();
            let summary = run_once(&settings, &index, &metrics).await.unwrap();
            fs::set_permissions(&ring, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(summary.ring.io_failures, 1);
            assert_eq!(summary.ring.deleted_files, 0);
            assert!(old.exists());
            assert!(active.exists());
            assert_eq!(metrics.snapshot().retention_failures, 1);
        }

        let _ = fs::remove_dir_all(&flows);
        let _ = fs::remove_dir_all(&ring);
    }

    #[test]
    fn watermark_projection_subtracts_already_selected_files() {
        let files = vec![
            CaptureFile {
                path: PathBuf::from("/tmp/a.pcap"),
                size: 40,
                modified: SystemTime::UNIX_EPOCH,
            },
            CaptureFile {
                path: PathBuf::from("/tmp/b.pcap"),
                size: 60,
                modified: SystemTime::UNIX_EPOCH,
            },
        ];
        let delete = HashSet::from([PathBuf::from("/tmp/a.pcap")]);
        assert_eq!(projected_after_selected(&files, &delete, 1_000), 960);
        assert_eq!(projected_after_selected(&files, &delete, 10), 0);
    }

    #[tokio::test]
    async fn flows_remove_failure_counts_as_retention_failure() {
        use std::os::unix::fs::PermissionsExt;

        let flows = temp_dir("flows-remove-fail");
        let old = capture(
            &flows,
            "2020/01/01",
            7,
            100,
            Duration::from_secs(40 * 86_400),
        );
        let parent = old.parent().unwrap().to_path_buf();
        let probe = parent.join("probe.tmp");
        fs::write(&probe, b"x").unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();
        let blocked = fs::remove_file(&probe).is_err();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let _ = fs::remove_file(&probe);

        if blocked {
            let index = MemoryIndex::default();
            let metrics = PcapMetrics::default();
            let mut settings = settings(&flows);
            settings.retention_days = 30;
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();
            let summary = run_once(&settings, &index, &metrics).await.unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(summary.io_failures, 1);
            assert_eq!(summary.deleted_files, 0);
            assert!(old.exists());
            assert_eq!(metrics.snapshot().retention_failures, 1);
        }
        let _ = fs::remove_dir_all(&flows);
    }
}
