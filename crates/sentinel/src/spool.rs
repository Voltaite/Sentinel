//! On-disk spool for batches ClickHouse could not accept.
//!
//! One file holds one failed flush attempt. The format is newline-delimited
//! JSON so it can be inspected with `cat`/`jq` on a live sensor:
//!
//! ```text
//! {"format":"sentinel-spool/2","format_version":2,"created_at":"...","note":"..."}
//! {"table":"alerts","row":{"ts":...,"sensor_id":...,"src_asset":"..."}}
//! ```
//!
//! `format_version: 2` stores **mapped rows** (the exact `TableRow` the writer
//! was about to insert), not the raw EVE line. That keeps enrichment values
//! (`src_asset`, `criticality`, GeoIP, rule source), the classified
//! `event_type` and every `sensor_stats` counter exactly as they were when the
//! event was first handled. Replaying a v2 file deserialises the row and
//! inserts it directly; it does not re-run mapping or enrichment.
//!
//! Files written by the previous format (`format` `sentinel-spool/1`, no
//! `format_version`, entries `{"table":..., "line":...}`) are still readable:
//! they fall back to re-parsing the EVE line with
//! [`crate::ingest::map_event`]. That downgrade loses enrichment (it did not
//! exist when those files were written) and re-classifies with the built-in
//! event type table; the writer logs nothing extra because the result is the
//! same as the old code.
//!
//! Safety properties:
//!
//! - The directory is created with mode 0700 and files with mode 0600.
//! - Files are created with `create_new(true)`, so a pre-existing path (in
//!   particular a symlink) is never followed, written through or truncated.
//! - A batch is written under a temporary name and renamed into place, then
//!   the parent directory is synced. A replay never sees a half-written file.
//! - `read` accepts only regular files (symlinks are skipped by `list`) and
//!   rejects files larger than the configured cap, moving them to
//!   `<name>.bad` instead of deleting evidence.
//! - Files are removed only after ClickHouse accepted their rows.
//!
//! The spool is bounded ([`SpoolLimits`]): when it is full the writer keeps
//! alerts and drops non-alert tables first; it never silently drops alerts.

use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use sentinel_eve::Event;
use serde::{Deserialize, Serialize};

use crate::ingest::{self, AlertRow, DnsRow, FlowRow, HttpRow, StatsRow, TableRow, TlsRow};

/// Format marker written on the first line of new spool files.
pub const SPOOL_FORMAT: &str = "sentinel-spool/2";
/// Version written into new spool headers.
pub const SPOOL_FORMAT_VERSION: u32 = 2;
/// Format marker of files written before mapped rows were stored.
pub const SPOOL_FORMAT_V1: &str = "sentinel-spool/1";
/// File extension of spool batches.
pub const SPOOL_EXTENSION: &str = "jsonl";

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Bounds for the spool directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpoolLimits {
    /// Maximum total size of the spool files, in bytes.
    pub max_bytes: u64,
    /// Maximum number of spool files.
    pub max_files: usize,
}

impl Default for SpoolLimits {
    fn default() -> Self {
        Self {
            max_bytes: crate::config::DEFAULT_CLICKHOUSE_SPOOL_MAX_BYTES,
            max_files: usize::try_from(crate::config::DEFAULT_CLICKHOUSE_SPOOL_MAX_FILES)
                .unwrap_or(usize::MAX),
        }
    }
}

/// Current size of the spool directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpoolStats {
    /// Total size of the spool files, in bytes.
    pub bytes: u64,
    /// Number of spool files.
    pub files: usize,
}

/// Why a batch could not be spooled.
#[derive(Debug, thiserror::Error)]
pub enum SpoolError {
    /// Writing the batch would exceed [`SpoolLimits`].
    #[error("spool is full ({bytes} bytes in {files} files)")]
    Full {
        /// Bytes already stored.
        bytes: u64,
        /// Files already stored.
        files: usize,
    },
    /// The filesystem refused the write.
    #[error(transparent)]
    Io(#[from] anyhow::Error),
}

/// A spool directory plus its limits.
#[derive(Debug, Clone)]
pub struct Spool {
    dir: PathBuf,
    limits: SpoolLimits,
}

/// First line of a spool file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    /// Format marker, [`SPOOL_FORMAT`] or [`SPOOL_FORMAT_V1`].
    pub format: String,
    /// Format version; absent means version 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_version: Option<u32>,
    /// When the batch was spooled.
    pub created_at: DateTime<Utc>,
    /// Human-readable description of the entry format.
    pub note: String,
}

/// One mapped row exactly as it was about to be inserted.
///
/// Serialised as `{"table":"alerts","row":{...}}`, matching the columns of
/// `crate::ingest`'s row structs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "table", content = "row", rename_all = "snake_case")]
pub enum MappedRow {
    /// `alerts` row.
    Alerts(Box<AlertRow>),
    /// `flows` row.
    Flows(Box<FlowRow>),
    /// `dns` row.
    Dns(Box<DnsRow>),
    /// `http` row.
    Http(Box<HttpRow>),
    /// `tls` row.
    Tls(Box<TlsRow>),
    /// `sensor_stats` row.
    #[serde(rename = "sensor_stats")]
    Stats(Box<StatsRow>),
}

impl MappedRow {
    /// Clone one [`TableRow`] into its serialisable form.
    #[must_use]
    pub fn from_table_row(row: &TableRow) -> Self {
        match row {
            TableRow::Alert(row) => MappedRow::Alerts(row.clone()),
            TableRow::Flow(row) => MappedRow::Flows(row.clone()),
            TableRow::Dns(row) => MappedRow::Dns(row.clone()),
            TableRow::Http(row) => MappedRow::Http(row.clone()),
            TableRow::Tls(row) => MappedRow::Tls(row.clone()),
            TableRow::Stats(row) => MappedRow::Stats(row.clone()),
        }
    }

    /// Convert back into the row the writer inserts.
    #[must_use]
    pub fn into_table_row(self) -> TableRow {
        match self {
            MappedRow::Alerts(row) => TableRow::Alert(row),
            MappedRow::Flows(row) => TableRow::Flow(row),
            MappedRow::Dns(row) => TableRow::Dns(row),
            MappedRow::Http(row) => TableRow::Http(row),
            MappedRow::Tls(row) => TableRow::Tls(row),
            MappedRow::Stats(row) => TableRow::Stats(row),
        }
    }

    /// Destination table name.
    #[must_use]
    pub fn table(&self) -> &'static str {
        match self {
            MappedRow::Alerts(_) => "alerts",
            MappedRow::Flows(_) => "flows",
            MappedRow::Dns(_) => "dns",
            MappedRow::Http(_) => "http",
            MappedRow::Tls(_) => "tls",
            MappedRow::Stats(_) => "sensor_stats",
        }
    }
}

/// Entry of a pre-v2 spool file: the raw EVE line plus its table.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyEntry {
    table: String,
    line: String,
}

/// One entry read from a spool file.
#[derive(Debug, Clone)]
pub enum Entry {
    /// A mapped row from a version 2 file.
    Mapped(Box<MappedRow>),
    /// A raw EVE line from a version 1 file.
    Raw {
        /// Recorded destination table.
        table: String,
        /// Original EVE JSON line.
        line: String,
    },
}

impl Entry {
    /// Destination table name.
    #[must_use]
    pub fn table(&self) -> &str {
        match self {
            Entry::Mapped(row) => row.table(),
            Entry::Raw { table, .. } => table,
        }
    }
}

impl Spool {
    /// Point at `dir` with the given limits.
    #[must_use]
    pub fn new(dir: PathBuf, limits: SpoolLimits) -> Self {
        Self { dir, limits }
    }

    /// Directory the spool writes to.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Configured limits.
    #[must_use]
    pub fn limits(&self) -> SpoolLimits {
        self.limits
    }

    /// Whether at least one spool file is waiting for replay.
    #[must_use]
    pub fn has_files(&self) -> bool {
        self.list().is_ok_and(|files| !files.is_empty())
    }

    /// Total size and file count of the spool.
    pub fn stats(&self) -> io::Result<SpoolStats> {
        let mut stats = SpoolStats::default();
        for path in self.list()? {
            let metadata = std::fs::symlink_metadata(&path)?;
            stats.bytes = stats.bytes.saturating_add(metadata.len());
            stats.files += 1;
        }
        Ok(stats)
    }

    /// Spool files, oldest name first (names carry a sortable timestamp).
    ///
    /// Only regular files with the spool extension are returned: symlinks and
    /// directories are ignored so a hostile entry cannot redirect the reader.
    pub fn list(&self) -> io::Result<Vec<PathBuf>> {
        if !self.dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.dir)?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext == SPOOL_EXTENSION)
                    && std::fs::symlink_metadata(path)
                        .map(|metadata| metadata.file_type().is_file())
                        .unwrap_or(false)
            })
            .collect();
        files.sort();
        Ok(files)
    }

    /// Write `rows` as one spool file and return its path.
    ///
    /// The serialised batch is checked against [`SpoolLimits`] before anything
    /// is written; a full spool returns [`SpoolError::Full`] and leaves the
    /// directory untouched.
    pub fn write_batch(&self, rows: &[TableRow]) -> Result<PathBuf, SpoolError> {
        if rows.is_empty() {
            return Err(anyhow!("refusing to spool an empty batch").into());
        }
        self.ensure_dir().map_err(SpoolError::Io)?;

        let now = Utc::now();
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis())
            .unwrap_or_default();
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let file_name = format!(
            "spool-{stamp}-{pid}-{sequence}.{SPOOL_EXTENSION}",
            pid = std::process::id()
        );

        let header = Header {
            format: SPOOL_FORMAT.to_owned(),
            format_version: Some(SPOOL_FORMAT_VERSION),
            created_at: now,
            note: "format_version 2: one mapped row per entry \
                   ({\"table\":..., \"row\":{...}}); fields mirror crates/sentinel/src/ingest.rs"
                .to_owned(),
        };
        let mut text = serde_json::to_string(&header)
            .map_err(|err| anyhow!("cannot encode the spool header: {err}"))?;
        text.push('\n');
        for row in rows {
            let mapped = MappedRow::from_table_row(row);
            text.push_str(
                &serde_json::to_string(&mapped)
                    .map_err(|err| anyhow!("cannot encode a spool entry: {err}"))?,
            );
            text.push('\n');
        }

        let stats = self
            .stats()
            .map_err(|err| SpoolError::Io(anyhow::Error::from(err)))?;
        if stats.files >= self.limits.max_files
            || stats.bytes.saturating_add(text.len() as u64) > self.limits.max_bytes
        {
            return Err(SpoolError::Full {
                bytes: stats.bytes,
                files: stats.files,
            });
        }

        let final_path = self.dir.join(&file_name);
        let temp_path = self.dir.join(format!(".{file_name}.partial"));

        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp_path)
                .with_context(|| format!("cannot create the spool file {}", temp_path.display()))
                .map_err(SpoolError::Io)?;
            file.write_all(text.as_bytes())
                .with_context(|| format!("cannot write the spool file {}", temp_path.display()))
                .map_err(SpoolError::Io)?;
            file.sync_all()
                .with_context(|| format!("cannot sync the spool file {}", temp_path.display()))
                .map_err(SpoolError::Io)?;
        }
        std::fs::rename(&temp_path, &final_path)
            .with_context(|| {
                format!(
                    "cannot move the spool file {} into place",
                    final_path.display()
                )
            })
            .map_err(SpoolError::Io)?;
        sync_directory(&self.dir).map_err(SpoolError::Io)?;

        Ok(final_path)
    }

    /// Read one spool file back into `(header, entries)`.
    ///
    /// A symlink or a non-regular file is refused without touching it. Any
    /// other failure (oversized file, empty file, bad header, bad entry,
    /// truncated JSON, unsupported version) moves the file to `<name>.bad` and
    /// returns an error describing where it went. Quarantined files never take
    /// part in replay and are never deleted, so the bytes stay available for
    /// an operator instead of disappearing when the rest of a batch succeeds.
    pub fn read(&self, path: &Path) -> Result<(Header, Vec<Entry>)> {
        let metadata = std::fs::symlink_metadata(path)
            .with_context(|| format!("cannot stat the spool file {}", path.display()))?;
        if !metadata.file_type().is_file() {
            bail!("spool path {} is not a regular file", path.display());
        }
        if metadata.len() > self.limits.max_bytes {
            let err = anyhow!(
                "spool file {} is {} bytes, over the {} byte limit",
                path.display(),
                metadata.len(),
                self.limits.max_bytes
            );
            return Err(self.quarantine_error(path, err));
        }

        match self.parse_file(path) {
            Ok(parsed) => Ok(parsed),
            Err(err) => Err(self.quarantine_error(path, err)),
        }
    }

    /// Parse a spool file; the caller has already checked it is a regular file
    /// within the size limit.
    fn parse_file(&self, path: &Path) -> Result<(Header, Vec<Entry>)> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read the spool file {}", path.display()))?;
        let mut lines = text.lines().filter(|line| !line.trim().is_empty());
        let header = lines
            .next()
            .ok_or_else(|| anyhow!("spool file {} is empty", path.display()))?;
        let header: Header = serde_json::from_str(header)
            .with_context(|| format!("cannot parse the spool header of {}", path.display()))?;

        let version = header
            .format_version
            .unwrap_or(match header.format.as_str() {
                SPOOL_FORMAT_V1 => 1,
                SPOOL_FORMAT => SPOOL_FORMAT_VERSION,
                _ => 0,
            });
        if version == 0 {
            bail!(
                "spool file {} has format {:?}, expected {SPOOL_FORMAT} or {SPOOL_FORMAT_V1}",
                path.display(),
                header.format
            );
        }
        if version > SPOOL_FORMAT_VERSION {
            bail!(
                "spool file {} uses format_version {version}, this binary supports up to {SPOOL_FORMAT_VERSION}",
                path.display()
            );
        }

        let mut entries = Vec::new();
        for line in lines {
            if version == 1 {
                let legacy: LegacyEntry = serde_json::from_str(line)
                    .with_context(|| format!("cannot parse a spool entry of {}", path.display()))?;
                entries.push(Entry::Raw {
                    table: legacy.table,
                    line: legacy.line,
                });
            } else {
                let row: MappedRow = serde_json::from_str(line).with_context(|| {
                    format!("cannot parse a mapped spool entry of {}", path.display())
                })?;
                entries.push(Entry::Mapped(Box::new(row)));
            }
        }
        Ok((header, entries))
    }

    /// Attach the quarantine location to `err`, or explain why moving the file
    /// failed. The original parse error is preserved.
    fn quarantine_error(&self, path: &Path, err: anyhow::Error) -> anyhow::Error {
        match self.quarantine(path) {
            Ok(target) => err.context(format!(
                "moved the corrupt spool file to {}",
                target.display()
            )),
            Err(quarantine) => err.context(format!(
                "cannot move the corrupt file aside: {quarantine:#}"
            )),
        }
    }

    /// Move a corrupt/oversized file aside so it is not replayed forever.
    pub fn quarantine(&self, path: &Path) -> Result<PathBuf> {
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("spool");
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis())
            .unwrap_or_default();
        let target = self.dir.join(format!("{file_name}.{stamp}.bad"));
        std::fs::rename(path, &target).with_context(|| {
            format!(
                "cannot move the corrupt spool file {} to {}",
                path.display(),
                target.display()
            )
        })?;
        sync_directory(&self.dir)?;
        Ok(target)
    }

    /// Delete a spool file after its rows were accepted.
    pub fn remove(&self, path: &Path) -> Result<()> {
        std::fs::remove_file(path)
            .with_context(|| format!("cannot remove the spool file {}", path.display()))?;
        sync_directory(&self.dir)?;
        Ok(())
    }

    fn ensure_dir(&self) -> Result<()> {
        if self.dir.is_dir() {
            return Ok(());
        }
        if self.dir.exists() {
            bail!("spool path {} is not a directory", self.dir.display());
        }
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("cannot create spool directory {}", self.dir.display()))?;
        std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot restrict {} to mode 0700", self.dir.display()))?;
        Ok(())
    }
}

/// Flush the directory entry so a rename survives a crash.
fn sync_directory(dir: &Path) -> Result<()> {
    match std::fs::File::open(dir) {
        Ok(handle) => {
            handle
                .sync_all()
                .with_context(|| format!("cannot sync the spool directory {}", dir.display()))?;
            Ok(())
        }
        Err(err) => Err(anyhow!(
            "cannot open the spool directory {} for sync: {err}",
            dir.display()
        )),
    }
}

/// Rebuild mapped rows from spool entries.
///
/// Version 2 entries are already mapped: they are converted back to
/// [`TableRow`] without re-running enrichment. Version 1 entries are re-parsed
/// from their EVE line (enrichment did not exist then); entries that no longer
/// map to their recorded table are counted and skipped.
#[must_use]
pub fn rows_from_entries(entries: &[Entry], sensor_id: &str) -> (Vec<TableRow>, u64) {
    let mut rows = Vec::new();
    let mut errors = 0u64;
    for entry in entries {
        match entry {
            Entry::Mapped(mapped) => rows.push((**mapped).clone().into_table_row()),
            Entry::Raw { table, line } => {
                let Ok(event) = Event::parse_line(line) else {
                    errors += 1;
                    continue;
                };
                let row = if let Event::Stats(stats) = &event {
                    TableRow::Stats(Box::new(ingest::map_stats(
                        stats,
                        sensor_id,
                        chrono::Duration::zero(),
                    )))
                } else {
                    match ingest::map_event(
                        &event,
                        sensor_id,
                        sentinel_eve::classify(&event, &sentinel_eve::EventTypeMap::builtin()),
                        chrono::Duration::zero(),
                    ) {
                        Some(row) => row,
                        None => {
                            errors += 1;
                            continue;
                        }
                    }
                };
                if row.table() != table {
                    errors += 1;
                    continue;
                }
                rows.push(row);
            }
        }
    }
    (rows, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{Enrichment, map_event_with};
    use sentinel_eve::EventType;
    use sentinel_eve::EventTypeMap;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-spool-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn spool(dir: &Path) -> Spool {
        Spool::new(dir.to_path_buf(), SpoolLimits::default())
    }

    fn fixture_rows() -> Vec<TableRow> {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let mut rows = Vec::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let event = Event::parse_line(line).unwrap();
            rows.push(
                ingest::map_event(
                    &event,
                    "sensor-test",
                    sentinel_eve::classify(&event, &EventTypeMap::builtin()),
                    chrono::Duration::zero(),
                )
                .unwrap(),
            );
        }
        rows
    }

    fn enriched_alert_row() -> TableRow {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let line = text.lines().next().unwrap();
        let event = Event::parse_line(line).unwrap();
        let enrichment = Enrichment {
            rule_source: "et-open".to_owned(),
            rule_direction: "to_server".to_owned(),
            src_asset: "asset-src".to_owned(),
            dst_asset: "asset-dst".to_owned(),
            asset_group: "servers".to_owned(),
            criticality: "high".to_owned(),
            src_country: "US".to_owned(),
            src_asn: 64500,
            src_org: "Example Source".to_owned(),
            dst_country: "DE".to_owned(),
            dst_asn: 64501,
            dst_org: "Example Destination".to_owned(),
            pcap_ref: "ring/2026/12/alert.pcap".to_owned(),
        };
        map_event_with(
            &event,
            "sensor-test",
            EventType::NetworkAttack,
            chrono::Duration::zero(),
            Some(&enrichment),
        )
        .unwrap()
    }

    #[test]
    fn batch_round_trips_through_the_spool() {
        let dir = temp_dir("roundtrip");
        let spool = spool(&dir);
        assert!(!spool.has_files());

        let rows = fixture_rows();
        let path = spool.write_batch(&rows).unwrap();
        assert!(spool.has_files());
        assert_eq!(spool.list().unwrap(), vec![path.clone()]);

        let (header, entries) = spool.read(&path).unwrap();
        assert_eq!(header.format, SPOOL_FORMAT);
        assert_eq!(header.format_version, Some(SPOOL_FORMAT_VERSION));
        assert_eq!(entries.len(), rows.len());
        assert_eq!(entries[0].table(), "alerts");

        let (restored, errors) = rows_from_entries(&entries, "sensor-test");
        assert_eq!(errors, 0);
        assert_eq!(restored.len(), rows.len());
        for (before, after) in rows.iter().zip(restored.iter()) {
            assert_eq!(before.table(), after.table());
            assert_eq!(before.raw(), after.raw());
        }

        spool.remove(&path).unwrap();
        assert!(!spool.has_files());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mapped_rows_keep_enrichment_event_type_and_stats_values() {
        let dir = temp_dir("mapped");
        let spool = spool(&dir);

        let alert = enriched_alert_row();
        let TableRow::Alert(original) = alert.clone() else {
            panic!("enriched alert row");
        };
        let mut stats_event = {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/eve/stats.jsonl");
            let text = std::fs::read_to_string(path).unwrap();
            let line = text.lines().next().unwrap();
            let event = Event::parse_line(line).unwrap();
            let Event::Stats(stats) = &event else {
                panic!("fixture is a stats event");
            };
            ingest::map_stats(stats, "sensor-test", chrono::Duration::zero())
        };
        stats_event.eve_events = 42;
        stats_event.eve_lag_ms = 7;
        stats_event.insert_queue_depth = 3;
        let stats = TableRow::Stats(Box::new(stats_event.clone()));

        let path = spool.write_batch(&[alert, stats]).unwrap();
        let (_, entries) = spool.read(&path).unwrap();
        let (rows, errors) = rows_from_entries(&entries, "sensor-test");
        assert_eq!(errors, 0);
        assert_eq!(rows.len(), 2);

        let Some(TableRow::Alert(restored)) = rows.first() else {
            panic!("first row must be the alert");
        };
        assert_eq!(
            serde_json::to_value(&original).unwrap(),
            serde_json::to_value(&**restored).unwrap(),
            "every alert field, including enrichment, must survive the spool"
        );
        assert_eq!(restored.src_asset, "asset-src");
        assert_eq!(restored.criticality, "high");
        assert_eq!(restored.event_type, "network_attack");
        assert_eq!(restored.src_asn, 64500);

        let Some(TableRow::Stats(restored)) = rows.get(1) else {
            panic!("second row must be the stats row");
        };
        assert_eq!(
            serde_json::to_value(&stats_event).unwrap(),
            serde_json::to_value(&**restored).unwrap(),
            "sensor_stats counters must not be reset by a replay"
        );
        assert_eq!(restored.eve_events, 42);
        assert_eq!(restored.eve_lag_ms, 7);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_v1_raw_entries_are_still_replayed() {
        let dir = temp_dir("legacy");
        let spool = spool(&dir);
        let path = dir.join("spool-legacy.jsonl");
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl"),
        )
        .unwrap();
        let line = text.lines().next().unwrap();
        let info_line = r#"{"timestamp":"2026-01-12T08:15:30.000000+0000","event_type":"alert","flow_id":11,"src_ip":"192.0.2.10","dest_ip":"198.51.100.20","alert":{"signature":"ET INFO HTTP traffic on port 443 (POST)","category":"Misc activity","severity":3,"metadata":{}}}"#;
        let remote_line = r#"{"timestamp":"2026-01-12T08:15:31.000000+0000","event_type":"alert","flow_id":12,"src_ip":"192.0.2.10","dest_ip":"198.51.100.20","alert":{"signature":"ET REMOTE_ACCESS NetSupport Remote Admin Checkin","category":"Misc activity","severity":3,"metadata":{"signature_severity":"Informational"}}}"#;
        let escaped = serde_json::to_string(line).unwrap();
        let escaped_info = serde_json::to_string(info_line).unwrap();
        let escaped_remote = serde_json::to_string(remote_line).unwrap();
        std::fs::write(
            &path,
            format!(
                "{{\"format\":\"{SPOOL_FORMAT_V1}\",\"created_at\":\"2026-01-01T00:00:00Z\",\"note\":\"\"}}\n\
                 {{\"table\":\"alerts\",\"line\":{escaped}}}\n\
                 {{\"table\":\"alerts\",\"line\":{escaped_info}}}\n\
                 {{\"table\":\"alerts\",\"line\":{escaped_remote}}}\n"
            ),
        )
        .unwrap();

        let (header, entries) = spool.read(&path).unwrap();
        assert_eq!(header.format_version, None, "v1 has no format_version");
        let (rows, errors) = rows_from_entries(&entries, "sensor-test");
        assert_eq!(errors, 0);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].table(), "alerts");
        assert_eq!(rows[0].raw(), line);

        let Some(TableRow::Alert(info)) = rows.get(1) else {
            panic!("second row must be the ET INFO alert");
        };
        assert_eq!(info.event_type, "other");
        assert_eq!(info.severity, 4);
        let Some(TableRow::Alert(remote)) = rows.get(2) else {
            panic!("third row must be the ET REMOTE_ACCESS alert");
        };
        assert_eq!(remote.event_type, "remote_access");
        assert_eq!(remote.severity, 3);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_batches_are_refused() {
        let dir = temp_dir("empty");
        let spool = spool(&dir);
        assert!(matches!(spool.write_batch(&[]), Err(SpoolError::Io(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_directory_lists_nothing() {
        let spool = Spool::new(
            PathBuf::from("/nonexistent/sentinel/spool"),
            SpoolLimits::default(),
        );
        assert!(!spool.has_files());
        assert!(spool.list().unwrap().is_empty());
    }

    #[test]
    fn a_foreign_format_is_rejected() {
        let dir = temp_dir("format");
        let spool = spool(&dir);
        let file = dir.join("bad.jsonl");
        std::fs::write(
            &file,
            "{\"format\":\"other/9\",\"created_at\":\"2026-01-01T00:00:00Z\",\"note\":\"\"}\n",
        )
        .unwrap();
        assert!(spool.read(&file).is_err());
        assert!(!file.exists(), "a foreign header is quarantined");
        assert!(
            std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(|entry| entry.ok())
                .any(|entry| entry.path().to_string_lossy().ends_with(".bad")),
            "the bad file is preserved as .bad"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_truncated_file_is_quarantined_not_deleted() {
        let dir = temp_dir("truncated");
        let spool = spool(&dir);
        let path = dir.join("spool-truncated.jsonl");
        std::fs::write(
            &path,
            "{\"format\":\"sentinel-spool/2\",\"format_version\":2,\
             \"created_at\":\"2026-01-01T00:00:00Z\",\"note\":\"\"}\n\
             {\"table\":\"alerts\",\"row\":",
        )
        .unwrap();

        let error = spool.read(&path).unwrap_err().to_string();
        assert!(error.contains("moved the corrupt spool file"), "{error}");
        assert!(!path.exists());
        let bad: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.to_string_lossy().ends_with(".bad"))
            .collect();
        assert_eq!(bad.len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn spool_limits_refuse_a_batch_before_writing() {
        let dir = temp_dir("limits");
        let spool = Spool::new(
            dir.clone(),
            SpoolLimits {
                max_bytes: 64,
                max_files: 1,
            },
        );
        let error = spool.write_batch(&fixture_rows()).unwrap_err();
        assert!(matches!(error, SpoolError::Full { .. }), "{error:?}");
        assert!(spool.list().unwrap().is_empty(), "nothing was written");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_over_the_cap_is_quarantined_not_deleted_or_read() {
        let dir = temp_dir("oversized");
        let spool = Spool::new(
            dir.clone(),
            SpoolLimits {
                max_bytes: 16,
                max_files: 100,
            },
        );
        let path = dir.join("spool-1-1-1.jsonl");
        std::fs::write(&path, "x".repeat(1024)).unwrap();
        let error = spool.read(&path).unwrap_err().to_string();
        assert!(error.contains("moved the corrupt spool file"), "{error}");
        assert!(!path.exists());
        let bad: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| path.to_string_lossy().ends_with(".bad"))
            .collect();
        assert_eq!(bad.len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn spool_files_are_private_and_the_directory_is_0700() {
        use std::os::unix::fs::PermissionsExt;

        let parent = temp_dir("perms");
        let dir = parent.join("spool");
        let spool = spool(&dir);
        let path = spool.write_batch(&fixture_rows()).unwrap();

        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "spool directory must be 0700");
        assert_eq!(file_mode, 0o600, "spool files must be 0600");
        std::fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn symlinks_are_ignored_by_list_and_read() {
        let dir = temp_dir("symlink");
        let spool = spool(&dir);
        let target = dir.join("outside.jsonl");
        std::fs::write(&target, "not a spool").unwrap();
        let link = dir.join("spool-link.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // The real file is listed; the symlink is not.
        assert_eq!(spool.list().unwrap(), vec![target.clone()]);
        assert!(!spool.list().unwrap().contains(&link));
        assert!(spool.read(&link).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
