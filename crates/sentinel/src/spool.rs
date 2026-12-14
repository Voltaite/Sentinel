//! On-disk spool for batches ClickHouse could not accept.
//!
//! One file holds one failed flush attempt. The format is newline-delimited
//! JSON so it can be inspected with `cat`/`jq` on a live sensor:
//!
//! ```text
//! {"format":"sentinel-spool/1","created_at":"...","note":"one EVE line per entry; ..."}
//! {"table":"alerts","line":"{\"timestamp\":...}"}
//! ```
//!
//! The first line is a header that names the format; every later line is one
//! entry. Entries keep the original EVE line rather than the mapped row, so a
//! replay re-runs [`crate::ingest`] and therefore produces the same `alert_id`
//! (the hash is taken from the EVE timestamp). That is what makes alert replay
//! idempotent once the writer checks `alerts.alert_id` before inserting.
//!
//! Files are written to a temporary name and renamed, so a replay never sees a
//! half-written batch. Files are removed only after their rows were accepted
//! by ClickHouse.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use sentinel_eve::Event;
use serde::{Deserialize, Serialize};

use crate::ingest::{self, TableRow};

/// Format marker written on the first line of every spool file.
pub const SPOOL_FORMAT: &str = "sentinel-spool/1";
/// File extension of spool batches.
pub const SPOOL_EXTENSION: &str = "jsonl";

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A spool directory.
#[derive(Debug, Clone)]
pub struct Spool {
    dir: PathBuf,
}

/// First line of a spool file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    /// Format marker, [`SPOOL_FORMAT`].
    pub format: String,
    /// When the batch was spooled.
    pub created_at: DateTime<Utc>,
    /// Human-readable description of the entry format.
    pub note: String,
}

/// One spooled event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    /// Destination table (`alerts`, `flows`, ...).
    pub table: String,
    /// The original EVE JSON line.
    pub line: String,
}

impl Spool {
    /// Point at `dir`; nothing is created until the first batch is written.
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Directory the spool writes to.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether at least one spool file is waiting for replay.
    #[must_use]
    pub fn has_files(&self) -> bool {
        self.list().is_ok_and(|files| !files.is_empty())
    }

    /// Spool files, oldest name first (names carry a sortable timestamp).
    pub fn list(&self) -> io::Result<Vec<PathBuf>> {
        if !self.dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(&self.dir)?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext == SPOOL_EXTENSION)
            })
            .collect();
        files.sort();
        Ok(files)
    }

    /// Write `rows` as one spool file and return its path.
    pub fn write_batch(&self, rows: &[TableRow]) -> Result<PathBuf> {
        if rows.is_empty() {
            bail!("refusing to spool an empty batch");
        }
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("cannot create spool directory {}", self.dir.display()))?;

        let now = Utc::now();
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis())
            .unwrap_or_default();
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let final_path = self.dir.join(format!(
            "spool-{stamp}-{pid}-{sequence}.{SPOOL_EXTENSION}",
            pid = std::process::id()
        ));
        let temp_path = final_path.with_extension("partial");

        let header = Header {
            format: SPOOL_FORMAT.to_owned(),
            created_at: now,
            note: "one EVE line per entry; replay reparses each line and re-maps it".to_owned(),
        };
        let mut text = serde_json::to_string(&header).context("cannot encode the spool header")?;
        text.push('\n');
        for row in rows {
            let entry = Entry {
                table: row.table().to_owned(),
                line: row.raw().to_owned(),
            };
            text.push_str(&serde_json::to_string(&entry).context("cannot encode a spool entry")?);
            text.push('\n');
        }

        {
            let mut file = std::fs::File::create(&temp_path)
                .with_context(|| format!("cannot create the spool file {}", temp_path.display()))?;
            file.write_all(text.as_bytes())
                .with_context(|| format!("cannot write the spool file {}", temp_path.display()))?;
            file.sync_all()
                .with_context(|| format!("cannot sync the spool file {}", temp_path.display()))?;
        }
        std::fs::rename(&temp_path, &final_path).with_context(|| {
            format!(
                "cannot move the spool file {} into place",
                final_path.display()
            )
        })?;

        Ok(final_path)
    }

    /// Read one spool file back into `(header, entries)`.
    pub fn read(&self, path: &Path) -> Result<(Header, Vec<Entry>)> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read the spool file {}", path.display()))?;
        let mut lines = text.lines().filter(|line| !line.trim().is_empty());
        let header = lines
            .next()
            .ok_or_else(|| anyhow!("spool file {} is empty", path.display()))?;
        let header: Header = serde_json::from_str(header)
            .with_context(|| format!("cannot parse the spool header of {}", path.display()))?;
        if header.format != SPOOL_FORMAT {
            bail!(
                "spool file {} has format {:?}, expected {SPOOL_FORMAT}",
                path.display(),
                header.format
            );
        }
        let mut entries = Vec::new();
        for line in lines {
            let entry: Entry = serde_json::from_str(line)
                .with_context(|| format!("cannot parse a spool entry of {}", path.display()))?;
            entries.push(entry);
        }
        Ok((header, entries))
    }

    /// Delete a spool file after its rows were accepted.
    pub fn remove(&self, path: &Path) -> Result<()> {
        std::fs::remove_file(path)
            .with_context(|| format!("cannot remove the spool file {}", path.display()))
    }
}

/// Rebuild mapped rows from spool entries.
///
/// Returns the rows plus the number of entries that no longer map to their
/// recorded table (a corrupted or hand-edited file); those are skipped rather
/// than failing the whole batch.
#[must_use]
pub fn rows_from_entries(entries: &[Entry], sensor_id: &str) -> (Vec<TableRow>, u64) {
    let mut rows = Vec::new();
    let mut errors = 0u64;
    for entry in entries {
        let Ok(event) = Event::parse_line(&entry.line) else {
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
        if row.table() != entry.table {
            errors += 1;
            continue;
        }
        rows.push(row);
    }
    (rows, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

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
                    sentinel_eve::classify(&event, &sentinel_eve::EventTypeMap::builtin()),
                    chrono::Duration::zero(),
                )
                .unwrap(),
            );
        }
        rows
    }

    #[test]
    fn batch_round_trips_through_the_spool() {
        let dir = temp_dir("roundtrip");
        let spool = Spool::new(dir.clone());
        assert!(!spool.has_files());

        let rows = fixture_rows();
        let path = spool.write_batch(&rows).unwrap();
        assert!(spool.has_files());
        assert_eq!(spool.list().unwrap(), vec![path.clone()]);

        let (header, entries) = spool.read(&path).unwrap();
        assert_eq!(header.format, SPOOL_FORMAT);
        assert_eq!(entries.len(), rows.len());
        assert_eq!(entries[0].table, "alerts");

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
    fn empty_batches_are_refused() {
        let dir = temp_dir("empty");
        let spool = Spool::new(dir.clone());
        assert!(spool.write_batch(&[]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_directory_lists_nothing() {
        let spool = Spool::new(PathBuf::from("/nonexistent/sentinel/spool"));
        assert!(!spool.has_files());
        assert!(spool.list().unwrap().is_empty());
    }

    #[test]
    fn a_foreign_format_is_rejected() {
        let dir = temp_dir("format");
        let spool = Spool::new(dir.clone());
        let file = dir.join("bad.jsonl");
        std::fs::write(
            &file,
            "{\"format\":\"other/9\",\"created_at\":\"2026-01-01T00:00:00Z\",\"note\":\"\"}\n",
        )
        .unwrap();
        assert!(spool.read(&file).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
