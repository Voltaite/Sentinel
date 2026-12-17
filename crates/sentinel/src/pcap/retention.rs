//! Retention for extracted captures.
//!
//! Three independent rules, applied oldest-first on every run:
//!
//! 1. `retention_days`: delete a file once it is that old.
//! 2. `max_bytes`: delete the oldest files until `flows_dir` fits the budget.
//! 3. `disk_high_watermark`: when `df` reports the filesystem above the
//!    watermark, delete the oldest files until the projected usage is back
//!    under it.
//!
//! A deleted file is also removed from the `pcap` table through [`PcapIndex`].
//! The job runs once at startup and then every [`RETENTION_INTERVAL`].

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};
use tracing::{debug, info, warn};

use crate::config::Config;

use super::PcapMetrics;
use super::store::PcapIndex;

/// How often the retention job runs after the initial pass.
pub const RETENTION_INTERVAL: Duration = Duration::from_secs(60);

/// Retention keys copied out of `[pcap]` at startup.
#[derive(Debug, Clone)]
pub struct RetentionSettings {
    /// Directory holding `YYYY/MM/DD/<flow>.pcap.zst`, absolutised.
    pub flows_dir: PathBuf,
    /// `pcap.flows_dir` exactly as configured when it was relative, used to
    /// delete historical relative `pcap.path` rows (pre-P4 rows stored the
    /// configured relative path verbatim).
    pub configured_flows_dir: Option<PathBuf>,
    /// Files older than this many days are deleted (0 deletes everything).
    pub retention_days: u32,
    /// Total size budget for `flows_dir`.
    pub max_bytes: u64,
    /// Delete the oldest files while the filesystem is above this ratio.
    pub disk_high_watermark: f64,
}

impl RetentionSettings {
    /// Copy the retention keys out of the loaded configuration.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        Self {
            flows_dir: super::absolute_flows_dir(&config.pcap.flows_dir),
            configured_flows_dir: (!config.pcap.flows_dir.is_absolute())
                .then(|| config.pcap.flows_dir.clone()),
            retention_days: config.pcap.retention_days,
            max_bytes: config.pcap.max_bytes,
            disk_high_watermark: config.pcap.disk_high_watermark,
        }
    }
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
}

#[derive(Debug, Clone)]
struct CaptureFile {
    path: PathBuf,
    size: u64,
    modified: SystemTime,
}

/// Run one retention pass now.
pub async fn run_once(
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

    // 3. Filesystem watermark.
    if let Some(usage) = disk_usage(&settings.flows_dir)
        && usage.ratio() > settings.disk_high_watermark
    {
        let target = (usage.total as f64 * settings.disk_high_watermark) as u64;
        let mut freed = 0u64;
        let mut projected = usage.used;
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
            retention_days: 3650,
            max_bytes: u64::MAX,
            disk_high_watermark: 1.0,
        }
    }

    #[test]
    fn relative_flows_dir_becomes_absolute_in_retention_settings() {
        let cwd = std::env::current_dir().unwrap();
        let mut config = crate::config::Config::default();
        config.pcap.flows_dir = PathBuf::from("relative-retention-flows");
        let settings = RetentionSettings::from_config(&config);
        assert_eq!(settings.flows_dir, cwd.join("relative-retention-flows"));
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
}
