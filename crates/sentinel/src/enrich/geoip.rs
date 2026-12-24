//! Offline GeoIP enrichment from MaxMind-format `.mmdb` files (PLAN.md §6.6).
//!
//! MaxMind GeoLite2 and DB-IP Lite both publish the MaxMind DB format, so one
//! reader handles both. A directory may hold a city database, an ASN database
//! or both; each file is classified by its `database_type` metadata
//! (`GeoLite2-City`, `dbip-city-lite`, `GeoLite2-ASN`, `dbip-asn-lite`, ...).
//! The legacy GeoIP `.dat` format is not read: it has not been updated since
//! 2019, and a `.dat` file in the directory is ignored, never guessed at.
//!
//! Files are loaded into memory once and published through an [`ArcSwap`], so
//! the ingest path reads them without a lock and a replacement database can be
//! swapped in while events keep arriving. Every load records path, source,
//! database type, build date and SHA-256 in the SQLite `geoip_files` table;
//! [`GeoIpStore::status`] reports the age of each kind separately, so a fresh
//! ASN database does not hide a stale city database.
//!
//! Loading is defensive, because a half-written download is the normal failure
//! mode:
//!
//! - only regular files are opened (a symlink, FIFO or device in the directory
//!   is skipped), and a file larger than [`MAX_DATABASE_BYTES`] is refused;
//! - the read runs on a blocking thread, so a slow disk cannot stall the EVE
//!   consumer's async loop;
//! - a file that fails to parse is reported and the **previously loaded
//!   database of that kind stays active**. A broken city download must not
//!   blank `src_country` while the old city database was fine.
//!
//! `src_org`/`dst_org` come from `autonomous_system_organization` in the ASN
//! database. With only a city database the English country name is used, which
//! is the closest thing that format carries. The ClickHouse column is `String`,
//! empty when unknown.
//!
//! [`GeoDatabase`] is the seam the unit tests use: they inject fake records
//! instead of a checked-in `.mmdb`. The real binary format is covered by the
//! environment-gated `tests/geoip_mmdb.rs`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arc_swap::ArcSwap;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use maxminddb::{Reader, geoip2};
use sqlx::{Row, SqlitePool};
use tracing::{debug, info, warn};

use crate::config::GeoIpConfig;

/// Largest database file accepted. A GeoLite2-City database is around 60 MiB
/// and DB-IP's city-lite around 130 MiB; 512 MiB leaves room for the paid
/// databases while still refusing an accidental disk image in the directory.
pub const MAX_DATABASE_BYTES: u64 = 512 * 1024 * 1024;

/// What one address lookup found. Empty fields mean "unknown" and are written
/// as empty values into ClickHouse.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoInfo {
    /// ISO 3166-1 alpha-2 country code.
    pub country: String,
    /// English city name from a city database; empty when unknown or when
    /// only an ASN database is loaded.
    pub city: String,
    /// Autonomous system number; `0` when unknown.
    pub asn: u32,
    /// Autonomous system organisation, or the English country name when the
    /// ASN database is absent.
    pub org: String,
}

/// The two kinds of database the enricher uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DatabaseKind {
    /// A city or country database (`country` in the row is enough for us).
    City,
    /// An ASN database.
    Asn,
}

impl DatabaseKind {
    /// Label used in logs and the CLI.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            DatabaseKind::City => "city",
            DatabaseKind::Asn => "asn",
        }
    }
}

impl std::fmt::Display for DatabaseKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One record decoded from one database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoRecord {
    /// Country code; empty for an ASN database.
    pub country: String,
    /// English city name; empty for an ASN database or when unknown.
    pub city: String,
    /// ASN; `0` for a city database.
    pub asn: u32,
    /// Organisation or country name.
    pub org: String,
}

/// Metadata of one loaded database file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIpFile {
    /// Absolute path as configured.
    pub path: PathBuf,
    /// Publisher, derived from `database_type` (`maxmind` or `dbip`).
    pub source: String,
    /// `database_type` metadata, e.g. `GeoLite2-City`.
    pub version: String,
    /// Build time from the file metadata.
    pub build_date: Option<DateTime<Utc>>,
    /// SHA-256 of the file bytes.
    pub sha256: String,
    /// File size in bytes.
    pub bytes: u64,
}

impl GeoIpFile {
    /// `source` for a `database_type`, guessing the publisher from its prefix.
    fn publisher(database_type: &str) -> &'static str {
        let lower = database_type.to_ascii_lowercase();
        if lower.starts_with("dbip") {
            "dbip"
        } else if lower.starts_with("geo") {
            "maxmind"
        } else {
            "unknown"
        }
    }

    /// Kind of database, from its `database_type`.
    #[must_use]
    pub fn kind(&self) -> DatabaseKind {
        kind_of(&self.version)
    }
}

fn kind_of(database_type: &str) -> DatabaseKind {
    if database_type.to_ascii_lowercase().contains("asn") {
        DatabaseKind::Asn
    } else {
        DatabaseKind::City
    }
}

/// One loaded database.
///
/// The trait exists so the merge, fallback and expiry logic can be tested with
/// fake records instead of a checked-in `.mmdb`.
pub trait GeoDatabase: Send + Sync {
    /// Which kind this database answers.
    fn kind(&self) -> DatabaseKind;
    /// Metadata of the file it came from.
    fn file(&self) -> &GeoIpFile;
    /// Decode one address. `Ok(None)` means "no record for this address"; an
    /// error means the record could not be decoded.
    ///
    /// # Errors
    ///
    /// Returns a printable error when the record cannot be decoded.
    fn lookup(&self, ip: IpAddr) -> Result<Option<GeoRecord>, String>;
}

/// The MaxMind DB implementation of [`GeoDatabase`].
#[derive(Debug)]
struct MmdbDatabase {
    file: GeoIpFile,
    reader: Reader<Vec<u8>>,
}

impl GeoDatabase for MmdbDatabase {
    fn kind(&self) -> DatabaseKind {
        self.file.kind()
    }

    fn file(&self) -> &GeoIpFile {
        &self.file
    }

    fn lookup(&self, ip: IpAddr) -> Result<Option<GeoRecord>, String> {
        match self.kind() {
            DatabaseKind::City => {
                let record = self
                    .reader
                    .lookup(ip)
                    .map_err(|err| err.to_string())?
                    .decode::<geoip2::City>()
                    .map_err(|err| err.to_string())?;
                let Some(city) = record else {
                    return Ok(None);
                };
                Ok(Some(GeoRecord {
                    country: city.country.iso_code.unwrap_or_default().to_owned(),
                    city: city.city.names.english.unwrap_or_default().to_owned(),
                    asn: 0,
                    org: city.country.names.english.unwrap_or_default().to_owned(),
                }))
            }
            DatabaseKind::Asn => {
                let record = self
                    .reader
                    .lookup(ip)
                    .map_err(|err| err.to_string())?
                    .decode::<geoip2::Asn>()
                    .map_err(|err| err.to_string())?;
                let Some(asn) = record else {
                    return Ok(None);
                };
                Ok(Some(GeoRecord {
                    country: String::new(),
                    city: String::new(),
                    asn: asn.autonomous_system_number.unwrap_or(0),
                    org: asn
                        .autonomous_system_organization
                        .unwrap_or_default()
                        .to_owned(),
                }))
            }
        }
    }
}

/// The currently published pair of databases.
#[derive(Default)]
pub struct GeoIp {
    city: Option<Arc<dyn GeoDatabase>>,
    asn: Option<Arc<dyn GeoDatabase>>,
}

impl std::fmt::Debug for GeoIp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GeoIp")
            .field("files", &self.files())
            .finish()
    }
}

impl GeoIp {
    /// A database set with no files loaded.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Build a set from already-loaded databases.
    #[must_use]
    pub fn from_databases(
        city: Option<Arc<dyn GeoDatabase>>,
        asn: Option<Arc<dyn GeoDatabase>>,
    ) -> Self {
        Self { city, asn }
    }

    /// Whether neither a city nor an ASN database is loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.city.is_none() && self.asn.is_none()
    }

    /// Whether a city/country database is loaded.
    #[must_use]
    pub fn has_city(&self) -> bool {
        self.city.is_some()
    }

    /// Whether an ASN database is loaded.
    #[must_use]
    pub fn has_asn(&self) -> bool {
        self.asn.is_some()
    }

    /// Metadata of the loaded files, city first.
    #[must_use]
    pub fn files(&self) -> Vec<GeoIpFile> {
        [&self.city, &self.asn]
            .into_iter()
            .flatten()
            .map(|database| database.file().clone())
            .collect()
    }

    /// Look up one address.
    ///
    /// The two kinds are decoded independently: a broken city record still
    /// leaves the ASN answer in place (and vice versa). The first decode error
    /// is returned next to the partial answer so the caller can count it.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> (GeoInfo, Option<String>) {
        let mut info = GeoInfo::default();
        let mut error = None;

        if let Some(city) = &self.city {
            match city.lookup(ip) {
                Ok(Some(record)) => {
                    info.country = record.country;
                    info.city = record.city;
                    info.org = record.org;
                }
                Ok(None) => {}
                Err(err) => error = Some(err),
            }
        }
        if let Some(asn) = &self.asn {
            match asn.lookup(ip) {
                Ok(Some(record)) => {
                    info.asn = record.asn;
                    if !record.org.is_empty() {
                        info.org = record.org;
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    if error.is_none() {
                        error = Some(err);
                    }
                }
            }
        }

        (info, error)
    }
}

/// GeoIP failure surfaced to the CLI; the ingest path only logs it.
#[derive(Debug)]
pub enum GeoIpError {
    /// The SQLite bookkeeping failed.
    Database(sqlx::Error),
    /// The directory scan task failed.
    Scan(String),
}

impl std::fmt::Display for GeoIpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GeoIpError::Database(err) => write!(formatter, "SQLite error: {err}"),
            GeoIpError::Scan(message) => {
                write!(formatter, "cannot scan the GeoIP directory: {message}")
            }
        }
    }
}

impl std::error::Error for GeoIpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GeoIpError::Database(err) => Some(err),
            GeoIpError::Scan(_) => None,
        }
    }
}

impl From<sqlx::Error> for GeoIpError {
    fn from(err: sqlx::Error) -> Self {
        GeoIpError::Database(err)
    }
}

/// One `geoip_files` row as reported by [`GeoIpStore::status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIpFileRow {
    /// File path.
    pub path: String,
    /// City or ASN.
    pub kind: DatabaseKind,
    /// Publisher.
    pub source: Option<String>,
    /// Database type.
    pub version: Option<String>,
    /// Build time.
    pub build_date: Option<DateTime<Utc>>,
    /// SHA-256.
    pub sha256: String,
}

/// Age and staleness of one kind of database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoIpKindStatus {
    /// Number of recorded files of this kind.
    pub files: usize,
    /// Newest build time, `None` when no file of this kind was recorded.
    pub newest_build_date: Option<DateTime<Utc>>,
    /// Age of `newest_build_date` in whole days.
    pub age_days: Option<i64>,
    /// `newest_build_date` is older than `geoip.warning_days`.
    ///
    /// A kind with no database at all is *missing*, not expired; the caller
    /// shows the two states differently.
    pub expired: bool,
}

/// Result of loading the configured directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIpReport {
    /// Files active after the load, city first.
    pub files: Vec<GeoIpFile>,
    /// Whether a city database is loaded.
    pub city: bool,
    /// Whether an ASN database is loaded.
    pub asn: bool,
    /// Kinds whose previous database was kept because the new file was
    /// unusable.
    pub kept: Vec<DatabaseKind>,
}

impl GeoIpReport {
    /// Whether nothing usable is loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// GeoIP status for the CLI and the future `/api/v1/settings` page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIpStatus {
    /// `geoip.enabled`.
    pub enabled: bool,
    /// Configured directory.
    pub dir: PathBuf,
    /// Rows recorded in SQLite `geoip_files`.
    pub files: Vec<GeoIpFileRow>,
    /// City database age.
    pub city: GeoIpKindStatus,
    /// ASN database age.
    pub asn: GeoIpKindStatus,
    /// `city.expired || asn.expired`.
    pub expired: bool,
    /// Configured threshold.
    pub warning_days: u32,
}

/// Counters of the enrichment lookups, logged by the consumer.
#[derive(Debug, Default)]
struct GeoIpCounters {
    degraded: AtomicU64,
    errors: AtomicU64,
}

/// Current counter values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GeoIpCounterSnapshot {
    /// Lookups answered while no database was loaded.
    pub degraded: u64,
    /// Lookups whose record could not be decoded.
    pub errors: u64,
}

/// One file found in the directory.
struct Candidate {
    file: GeoIpFile,
    database: Arc<dyn GeoDatabase>,
}

/// What one directory scan found.
#[derive(Default)]
struct DirScan {
    city: Option<Candidate>,
    asn: Option<Candidate>,
    /// Problems that do not identify a kind (the file header did not parse).
    failures: Vec<String>,
    /// At least one `.mmdb` file was present, readable or not.
    saw_mmdb: bool,
    /// The directory itself could not be read.
    dir_error: Option<String>,
}

/// GeoIP lookups plus the reload machinery.
#[derive(Debug)]
pub struct GeoIpStore {
    config: GeoIpConfig,
    pool: Option<SqlitePool>,
    current: ArcSwap<GeoIp>,
    /// Signature of the files the published set came from.
    signature: AtomicU64,
    /// Reloads performed, including the initial one. Diagnostics and tests.
    reloads: AtomicU64,
    /// A "no database available" message was already logged at `warn`.
    warned_unavailable: AtomicBool,
    counters: GeoIpCounters,
    /// Serialises reloads so a concurrent upload and the refresh loop cannot
    /// race. Async because a reload awaits SQLite writes.
    reload_lock: tokio::sync::Mutex<()>,
}

impl GeoIpStore {
    /// Build a store and load whatever is already in the directory.
    ///
    /// A missing directory or a broken file leaves the store empty (or keeps
    /// whatever was published before) and logs it; enrichment then contributes
    /// empty values and counts every lookup as degraded. PLAN.md §6.2 does not
    /// allow an event to be dropped because enrichment failed.
    pub async fn load(pool: Option<SqlitePool>, config: &GeoIpConfig) -> Arc<Self> {
        let store = Arc::new(Self::empty(pool, config));

        if !config.enabled {
            info!(target: "sentinel::enrich::geoip", "geoip.enabled = false; country/ASN columns stay empty");
            return store;
        }

        if let Err(err) = store.reload().await {
            warn!(
                target: "sentinel::enrich::geoip",
                "cannot load GeoIP databases ({err}); country/ASN enrichment degrades to empty values"
            );
        }
        store
    }

    fn empty(pool: Option<SqlitePool>, config: &GeoIpConfig) -> Self {
        Self {
            config: config.clone(),
            pool,
            current: ArcSwap::from_pointee(GeoIp::empty()),
            signature: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            warned_unavailable: AtomicBool::new(false),
            counters: GeoIpCounters::default(),
            reload_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Build a store around an already-constructed [`GeoIp`] set without
    /// touching the filesystem or SQLite.
    ///
    /// Intended for tests and embedders that inject fake [`GeoDatabase`]
    /// implementations. The store has no pool and no configured directory, so
    /// `status`/`reload` see an unconfigured directory; `current`/`lookup`/
    /// `peek` answer from `geoip`.
    #[doc(hidden)]
    #[must_use]
    pub fn from_geoip(geoip: Arc<GeoIp>) -> Arc<Self> {
        let config = GeoIpConfig::default();
        let store = Self::empty(None, &config);
        store.current.store(geoip);
        Arc::new(store)
    }

    /// A snapshot of the loaded databases.
    #[must_use]
    pub fn current(&self) -> Arc<GeoIp> {
        self.current.load_full()
    }

    /// Look up one address, counting degraded and failed lookups.
    ///
    /// A lookup never fails the caller: a decode error becomes empty values and
    /// increments `errors`, and one kind failing does not erase the other's
    /// answer.
    pub fn lookup(&self, ip: IpAddr) -> GeoInfo {
        let geoip = self.current.load();
        if geoip.is_empty() {
            if self.config.enabled {
                self.counters.degraded.fetch_add(1, Ordering::Relaxed);
            }
            return GeoInfo::default();
        }
        let (info, error) = geoip.lookup(ip);
        if let Some(err) = error {
            self.counters.errors.fetch_add(1, Ordering::Relaxed);
            debug!(
                target: "sentinel::enrich::geoip",
                "lookup of {ip} failed: {err}"
            );
        }
        info
    }

    /// Read-only lookup that does not touch counters or logs.
    ///
    /// The passive asset API answers user-initiated profile reads from the
    /// current snapshot; those lookups must not inflate the ingest enrichment
    /// counters (`geoip_degraded` / `geoip_errors`) that operators watch.
    #[must_use]
    pub fn peek(&self, ip: IpAddr) -> GeoInfo {
        let geoip = self.current.load();
        if geoip.is_empty() {
            return GeoInfo::default();
        }
        geoip.lookup(ip).0
    }

    /// Current counters.
    #[must_use]
    pub fn counters(&self) -> GeoIpCounterSnapshot {
        GeoIpCounterSnapshot {
            degraded: self.counters.degraded.load(Ordering::Relaxed),
            errors: self.counters.errors.load(Ordering::Relaxed),
        }
    }

    /// Number of reloads (including the initial load); diagnostics and tests.
    #[must_use]
    pub fn reload_count(&self) -> u64 {
        self.reloads.load(Ordering::Relaxed)
    }

    /// Reload the directory and record the files in SQLite.
    ///
    /// This is the entry point a future upload API calls after writing a new
    /// file; the CLI `sentinel geoip reload` uses it for a separate process,
    /// and the consumer's refresh loop calls it when the directory changes.
    ///
    /// # Errors
    ///
    /// Returns [`GeoIpError`] when the scan task fails. A directory that cannot
    /// be read, or a file that cannot be parsed, is not an error: the previous
    /// databases stay active.
    pub async fn reload(&self) -> Result<GeoIpReport, GeoIpError> {
        let _guard = self.reload_lock.lock().await;
        self.reloads.fetch_add(1, Ordering::Relaxed);

        if !self.config.enabled {
            self.current.store(Arc::new(GeoIp::empty()));
            return Ok(GeoIpReport {
                files: Vec::new(),
                city: false,
                asn: false,
                kept: Vec::new(),
            });
        }

        // The directory can change while it is being read. Storing the
        // signature from *before* the scan means a change during the scan is
        // seen by the next refresh and triggers one more reload; when both
        // agree the stored value is the after-signature.
        let before = dir_signature(&self.config.dir);
        let dir = self.config.dir.clone();
        let scan = match tokio::task::spawn_blocking(move || scan_dir(&dir)).await {
            Ok(scan) => scan,
            Err(err) => {
                self.log_unavailable(&format!("directory scan task failed: {err}"));
                self.signature.store(before, Ordering::Relaxed);
                return Ok(self.report_of_current(Vec::new()));
            }
        };
        let after = dir_signature(&self.config.dir);
        self.signature.store(
            if before == after { after } else { before },
            Ordering::Relaxed,
        );

        if let Some(message) = scan.dir_error {
            self.log_unavailable(&message);
            return Ok(self.report_of_current(Vec::new()));
        }

        for failure in &scan.failures {
            warn!(target: "sentinel::enrich::geoip", "{failure}");
        }

        let previous = self.current.load_full();
        let mut kept = Vec::new();
        let city = merge_kind(
            DatabaseKind::City,
            previous.city.clone(),
            scan.city,
            scan.saw_mmdb,
            &mut kept,
        );
        let asn = merge_kind(
            DatabaseKind::Asn,
            previous.asn.clone(),
            scan.asn,
            scan.saw_mmdb,
            &mut kept,
        );
        let geoip = GeoIp::from_databases(city, asn);

        if let Some(pool) = &self.pool
            && let Err(err) = record_files(pool, &geoip.files()).await
        {
            warn!(
                target: "sentinel::enrich::geoip",
                "cannot record GeoIP files in SQLite: {err}"
            );
        }

        let report = GeoIpReport {
            files: geoip.files(),
            city: geoip.has_city(),
            asn: geoip.has_asn(),
            kept: kept.clone(),
        };
        if report.is_empty() {
            self.log_unavailable(&format!(
                "no usable .mmdb database under {}",
                self.config.dir.display()
            ));
        } else {
            self.warned_unavailable.store(false, Ordering::Relaxed);
            info!(
                target: "sentinel::enrich::geoip",
                "GeoIP databases loaded: city={}, asn={}, files={}",
                report.city,
                report.asn,
                report.files.len()
            );
        }
        for kind in &kept {
            warn!(
                target: "sentinel::enrich::geoip",
                "keeping the previous {kind} database: the new file could not be parsed"
            );
        }

        self.current.store(Arc::new(geoip));
        Ok(report)
    }

    fn report_of_current(&self, kept: Vec<DatabaseKind>) -> GeoIpReport {
        let current = self.current.load_full();
        GeoIpReport {
            files: current.files(),
            city: current.has_city(),
            asn: current.has_asn(),
            kept,
        }
    }

    /// Log "no database" at `warn` once, then at `debug`: the refresh loop runs
    /// every few seconds and an operator who has not installed a database yet
    /// should not get a warning each time.
    fn log_unavailable(&self, message: &str) {
        if self.warned_unavailable.swap(true, Ordering::Relaxed) {
            debug!(target: "sentinel::enrich::geoip", "{message}");
        } else {
            warn!(
                target: "sentinel::enrich::geoip",
                "{message}; country/ASN enrichment degrades to empty values"
            );
        }
    }

    /// Reload only when the directory's files changed.
    pub async fn refresh_if_changed(&self) {
        if !self.config.enabled {
            return;
        }
        let signature = dir_signature(&self.config.dir);
        if signature == self.signature.load(Ordering::Relaxed) {
            return;
        }
        if let Err(err) = self.reload().await {
            warn!(
                target: "sentinel::enrich::geoip",
                "GeoIP reload failed ({err}); keeping the previous databases"
            );
        }
    }

    /// Read the recorded files and compute the staleness verdict per kind.
    ///
    /// # Errors
    ///
    /// [`GeoIpError::Database`] when `geoip_files` cannot be read.
    pub async fn status(&self, now: DateTime<Utc>) -> Result<GeoIpStatus, GeoIpError> {
        read_status(self.pool.as_ref(), &self.config, now).await
    }
}

/// Decide which database of one kind to publish after a scan.
///
/// A file that exists but cannot be read means "keep the previous one": a
/// half-written download must not blank the columns. No file at all means the
/// operator removed it, so the kind is dropped.
fn merge_kind(
    kind: DatabaseKind,
    previous: Option<Arc<dyn GeoDatabase>>,
    candidate: Option<Candidate>,
    saw_mmdb: bool,
    kept: &mut Vec<DatabaseKind>,
) -> Option<Arc<dyn GeoDatabase>> {
    match candidate {
        Some(Candidate { file, database }) => {
            debug!(
                target: "sentinel::enrich::geoip",
                "loaded {} {} ({}, built {:?})",
                kind,
                file.path.display(),
                file.version,
                file.build_date
            );
            Some(database)
        }
        None if saw_mmdb && previous.is_some() => {
            kept.push(kind);
            previous
        }
        None => None,
    }
}

/// Read `geoip_files` and compute the staleness verdict without loading a
/// database. The CLI `sentinel geoip show` uses this so a report never has to
/// pull tens of megabytes into memory.
///
/// # Errors
///
/// [`GeoIpError::Database`] when the rows cannot be read.
pub async fn read_status(
    pool: Option<&SqlitePool>,
    config: &GeoIpConfig,
    now: DateTime<Utc>,
) -> Result<GeoIpStatus, GeoIpError> {
    let mut files = Vec::new();
    if let Some(pool) = pool {
        let rows = sqlx::query(
            "SELECT path, source, version, build_date, sha256 FROM geoip_files ORDER BY path",
        )
        .fetch_all(pool)
        .await?;

        for row in rows {
            let path: String = row.try_get("path")?;
            let version: Option<String> = row.try_get("version")?;
            let build_date: Option<String> = row.try_get("build_date")?;
            files.push(GeoIpFileRow {
                kind: kind_of(version.as_deref().unwrap_or(&path)),
                path,
                source: row.try_get("source")?,
                version,
                build_date: build_date.as_deref().and_then(parse_date),
                sha256: row.try_get("sha256")?,
            });
        }
    }

    let city = kind_status(&files, DatabaseKind::City, config.warning_days, now);
    let asn = kind_status(&files, DatabaseKind::Asn, config.warning_days, now);
    let expired = city.expired || asn.expired;
    Ok(GeoIpStatus {
        enabled: config.enabled,
        dir: config.dir.clone(),
        files,
        city,
        asn,
        expired,
        warning_days: config.warning_days,
    })
}

fn kind_status(
    files: &[GeoIpFileRow],
    kind: DatabaseKind,
    warning_days: u32,
    now: DateTime<Utc>,
) -> GeoIpKindStatus {
    let of_kind: Vec<&GeoIpFileRow> = files.iter().filter(|file| file.kind == kind).collect();
    let newest = of_kind.iter().filter_map(|file| file.build_date).max();
    let age_days = newest.map(|date| now.signed_duration_since(date).num_days().max(0));
    let expired = newest.is_some_and(|date| {
        now.signed_duration_since(date) > Duration::days(i64::from(warning_days))
    });
    GeoIpKindStatus {
        files: of_kind.len(),
        newest_build_date: newest,
        age_days,
        expired,
    }
}

/// Scan the directory, keeping the newest readable database per kind.
///
/// Runs on a blocking thread. Every failure is collected rather than returned:
/// one broken file must not hide the other kind.
fn scan_dir(dir: &Path) -> DirScan {
    let mut scan = DirScan::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            scan.dir_error = Some(format!("cannot read {}: {err}", dir.display()));
            return scan;
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                scan.failures
                    .push(format!("cannot read an entry in {}: {err}", dir.display()));
                continue;
            }
        };
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("mmdb") {
            debug!(
                target: "sentinel::enrich::geoip",
                "ignoring {}: not a .mmdb file",
                path.display()
            );
            continue;
        }
        scan.saw_mmdb = true;

        // `file_type` does not follow symlinks, which is what we want: only a
        // regular file is a database an operator meant to install.
        match entry.file_type() {
            Ok(kind) if kind.is_file() => {}
            Ok(_) => {
                debug!(
                    target: "sentinel::enrich::geoip",
                    "ignoring {}: not a regular file",
                    path.display()
                );
                continue;
            }
            Err(err) => {
                scan.failures
                    .push(format!("cannot stat {}: {err}", path.display()));
                continue;
            }
        }
        let size = entry.metadata().map(|metadata| metadata.len()).unwrap_or(0);

        match load_file(&path, size) {
            Ok((file, reader)) => {
                let kind = file.kind();
                let candidate = Candidate {
                    database: Arc::new(MmdbDatabase {
                        file: file.clone(),
                        reader,
                    }),
                    file,
                };
                let slot = match kind {
                    DatabaseKind::City => &mut scan.city,
                    DatabaseKind::Asn => &mut scan.asn,
                };
                let newer = slot
                    .as_ref()
                    .is_none_or(|existing| candidate.file.build_date > existing.file.build_date);
                if newer {
                    *slot = Some(candidate);
                }
            }
            Err(err) => scan.failures.push(err),
        }
    }

    scan
}

/// Read one file and parse its header.
///
/// `size` comes from the directory entry so the size check does not race with
/// the read: an oversized file is refused before it is loaded into memory.
fn load_file(path: &Path, size: u64) -> Result<(GeoIpFile, Reader<Vec<u8>>), String> {
    if size > MAX_DATABASE_BYTES {
        return Err(format!(
            "ignoring {}: {size} bytes is larger than the {MAX_DATABASE_BYTES} byte limit",
            path.display()
        ));
    }
    let bytes =
        std::fs::read(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let sha256 = sha256_hex(&bytes);
    let bytes_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let reader = Reader::from_source(bytes)
        .map_err(|err| format!("{} is not a readable MaxMind DB: {err}", path.display()))?;
    let metadata = reader.metadata();
    let build_date =
        DateTime::<Utc>::from_timestamp(i64::try_from(metadata.build_epoch).unwrap_or(i64::MAX), 0);
    let file = GeoIpFile {
        path: path.to_path_buf(),
        source: GeoIpFile::publisher(&metadata.database_type).to_owned(),
        version: metadata.database_type.clone(),
        build_date,
        sha256,
        bytes: bytes_len,
    };
    Ok((file, reader))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    hex::encode(Sha256::digest(bytes))
}

/// Write the loaded files into `geoip_files`, replacing the rows of files that
/// are no longer present.
async fn record_files(pool: &SqlitePool, files: &[GeoIpFile]) -> Result<(), sqlx::Error> {
    for file in files {
        let build_date = file
            .build_date
            .map(|date| date.to_rfc3339_opts(SecondsFormat::Secs, true));
        sqlx::query(
            "INSERT INTO geoip_files (id, path, source, version, build_date, sha256) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(path) DO UPDATE SET source = excluded.source, \
             version = excluded.version, build_date = excluded.build_date, \
             sha256 = excluded.sha256, \
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(file.path.display().to_string())
        .bind(&file.source)
        .bind(&file.version)
        .bind(build_date)
        .bind(&file.sha256)
        .execute(pool)
        .await?;
    }

    // Drop rows for files that disappeared, so removing a database is visible
    // in the status report instead of leaving a stale row behind.
    let known: Vec<String> = files
        .iter()
        .map(|file| file.path.display().to_string())
        .collect();
    let existing: Vec<String> = sqlx::query_scalar("SELECT path FROM geoip_files")
        .fetch_all(pool)
        .await?;
    for path in existing {
        if !known.contains(&path) {
            sqlx::query("DELETE FROM geoip_files WHERE path = ?")
                .bind(&path)
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}

/// Parse an RFC 3339 timestamp, falling back to a plain `YYYY-MM-DD` date.
fn parse_date(text: &str) -> Option<DateTime<Utc>> {
    if let Ok(date) = DateTime::parse_from_rfc3339(text) {
        return Some(date.with_timezone(&Utc));
    }
    chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d")
        .ok()
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .map(|date| date.and_utc())
}

/// Identity of the directory contents: every `*.mmdb` path with its inode,
/// size and modification time in nanoseconds.
///
/// Content-based (SHA-256) would be exact but costs a full read of up to
/// 512 MiB every refresh. Inode plus nanosecond mtime detects an in-place
/// rewrite, a rename over the old file and a re-download that lands in the same
/// second; only a writer that also restores the original mtime is missed.
fn dir_signature(dir: &Path) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut entries: Vec<(String, u64, u64, u64)> = Vec::new();
    if let Ok(read_dir) = std::fs::read_dir(dir) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("mmdb") {
                continue;
            }
            let (inode, size, modified) = entry
                .metadata()
                .ok()
                .map(|metadata| {
                    (
                        file_inode(&metadata),
                        metadata.len(),
                        file_mtime_nanos(&metadata),
                    )
                })
                .unwrap_or((0, 0, 0));
            entries.push((path.display().to_string(), inode, size, modified));
        }
    }
    entries.sort();

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for entry in entries {
        entry.hash(&mut hasher);
    }
    hasher.finish()
}

#[cfg(unix)]
fn file_inode(metadata: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;

    metadata.ino()
}

#[cfg(not(unix))]
fn file_inode(_metadata: &std::fs::Metadata) -> u64 {
    0
}

fn file_mtime_nanos(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |duration| {
            u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use chrono::Timelike;

    use super::*;
    use crate::store::SqliteStore;

    struct FakeDatabase {
        file: GeoIpFile,
        record: Option<GeoRecord>,
        error: Option<String>,
    }

    fn fake_file(path: &str, version: &str, build: Option<DateTime<Utc>>) -> GeoIpFile {
        GeoIpFile {
            path: PathBuf::from(path),
            source: GeoIpFile::publisher(version).to_owned(),
            version: version.to_owned(),
            build_date: build,
            sha256: "00".repeat(32),
            bytes: 1,
        }
    }

    impl FakeDatabase {
        fn new(
            path: &str,
            version: &str,
            build: Option<DateTime<Utc>>,
            record: Option<GeoRecord>,
        ) -> Arc<Self> {
            Arc::new(Self {
                file: fake_file(path, version, build),
                record,
                error: None,
            })
        }

        fn failing(path: &str, version: &str) -> Arc<Self> {
            Arc::new(Self {
                file: fake_file(path, version, None),
                record: None,
                error: Some("record undecodable".to_owned()),
            })
        }
    }

    impl GeoDatabase for FakeDatabase {
        fn kind(&self) -> DatabaseKind {
            self.file.kind()
        }

        fn file(&self) -> &GeoIpFile {
            &self.file
        }

        fn lookup(&self, _ip: IpAddr) -> Result<Option<GeoRecord>, String> {
            match &self.error {
                Some(err) => Err(err.clone()),
                None => Ok(self.record.clone()),
            }
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sentinel-geoip-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config(dir: &Path) -> GeoIpConfig {
        GeoIpConfig {
            dir: dir.to_path_buf(),
            enabled: true,
            warning_days: 45,
        }
    }

    async fn pool() -> SqlitePool {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        store.pool().clone()
    }

    fn store_with(pool: Option<SqlitePool>, config: &GeoIpConfig, geoip: GeoIp) -> Arc<GeoIpStore> {
        let store = GeoIpStore::empty(pool, config);
        store.current.store(Arc::new(geoip));
        Arc::new(store)
    }

    #[test]
    fn database_type_selects_kind_and_publisher() {
        assert_eq!(kind_of("GeoLite2-City"), DatabaseKind::City);
        assert_eq!(kind_of("GeoLite2-ASN"), DatabaseKind::Asn);
        assert_eq!(kind_of("dbip-city-lite"), DatabaseKind::City);
        assert_eq!(kind_of("dbip-asn-lite"), DatabaseKind::Asn);
        assert_eq!(
            kind_of("DBIP-ASN-Lite (compat=GeoLite2-ASN)"),
            DatabaseKind::Asn
        );

        assert_eq!(GeoIpFile::publisher("GeoLite2-City"), "maxmind");
        assert_eq!(GeoIpFile::publisher("DBIP-City-Lite"), "dbip");
        assert_eq!(GeoIpFile::publisher("custom"), "unknown");
    }

    #[test]
    fn dates_parse_in_both_recorded_shapes() {
        assert_eq!(
            parse_date("2026-12-01T00:00:00Z").unwrap().to_rfc3339(),
            "2026-12-01T00:00:00+00:00"
        );
        assert_eq!(
            parse_date("2026-12-01").unwrap().to_rfc3339(),
            "2026-12-01T00:00:00+00:00"
        );
        assert!(parse_date("not a date").is_none());
    }

    #[test]
    fn city_and_asn_records_merge_and_asn_org_wins() {
        let city = FakeDatabase::new(
            "city.mmdb",
            "GeoLite2-City",
            None,
            Some(GeoRecord {
                country: "US".to_owned(),
                city: "Mountain View".to_owned(),
                asn: 0,
                org: "United States".to_owned(),
            }),
        );
        let asn = FakeDatabase::new(
            "asn.mmdb",
            "GeoLite2-ASN",
            None,
            Some(GeoRecord {
                country: String::new(),
                city: String::new(),
                asn: 15169,
                org: "Google LLC".to_owned(),
            }),
        );
        let geoip = GeoIp::from_databases(Some(city), Some(asn));
        let (info, error) = geoip.lookup(ip("8.8.8.8"));
        assert!(error.is_none());
        assert_eq!(
            info,
            GeoInfo {
                country: "US".to_owned(),
                city: "Mountain View".to_owned(),
                asn: 15169,
                org: "Google LLC".to_owned(),
            }
        );
        assert_eq!(
            info.city, "Mountain View",
            "the ASN record must not clear the city from the city database"
        );
    }

    #[test]
    fn peek_does_not_touch_counters_and_from_geoip_answers_lookups() {
        let dir = temp_dir("peek");
        let cfg = config(&dir);
        let empty = store_with(None, &cfg, GeoIp::empty());
        assert_eq!(empty.peek(ip("8.8.8.8")), GeoInfo::default());
        assert_eq!(empty.counters().degraded, 0);
        let _ = empty.lookup(ip("8.8.8.8"));
        assert_eq!(empty.counters().degraded, 1);

        let city = FakeDatabase::new(
            "city.mmdb",
            "GeoLite2-City",
            None,
            Some(GeoRecord {
                country: "US".to_owned(),
                city: "Mountain View".to_owned(),
                asn: 0,
                org: "United States".to_owned(),
            }),
        );
        let asn = FakeDatabase::new(
            "asn.mmdb",
            "GeoLite2-ASN",
            None,
            Some(GeoRecord {
                country: String::new(),
                city: String::new(),
                asn: 15169,
                org: "Google LLC".to_owned(),
            }),
        );
        let populated =
            GeoIpStore::from_geoip(Arc::new(GeoIp::from_databases(Some(city), Some(asn))));
        let info = populated.peek(ip("8.8.8.8"));
        assert_eq!(info.country, "US");
        assert_eq!(info.city, "Mountain View");
        assert_eq!(info.asn, 15169);
        assert_eq!(info.org, "Google LLC");
        assert_eq!(populated.counters(), GeoIpCounterSnapshot::default());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn city_only_uses_the_country_name_as_the_organisation() {
        let city = FakeDatabase::new(
            "city.mmdb",
            "dbip-city-lite",
            None,
            Some(GeoRecord {
                country: "DE".to_owned(),
                city: "Berlin".to_owned(),
                asn: 0,
                org: "Germany".to_owned(),
            }),
        );
        let geoip = GeoIp::from_databases(Some(city), None);
        let info = geoip.lookup(ip("1.1.1.1")).0;
        assert_eq!(info.country, "DE");
        assert_eq!(info.city, "Berlin");
        assert_eq!(info.asn, 0);
        assert_eq!(info.org, "Germany");
    }

    #[test]
    fn asn_only_sets_the_asn_without_a_country() {
        let asn = FakeDatabase::new(
            "asn.mmdb",
            "dbip-asn-lite",
            None,
            Some(GeoRecord {
                country: String::new(),
                city: String::new(),
                asn: 13335,
                org: "Cloudflare, Inc.".to_owned(),
            }),
        );
        let geoip = GeoIp::from_databases(None, Some(asn));
        let info = geoip.lookup(ip("1.1.1.1")).0;
        assert_eq!(info.country, "");
        assert_eq!(info.city, "");
        assert_eq!(info.asn, 13335);
        assert_eq!(info.org, "Cloudflare, Inc.");
    }

    #[test]
    fn a_broken_city_record_does_not_blank_the_asn_answer() {
        let city = FakeDatabase::failing("city.mmdb", "GeoLite2-City");
        let asn = FakeDatabase::new(
            "asn.mmdb",
            "GeoLite2-ASN",
            None,
            Some(GeoRecord {
                country: String::new(),
                city: String::new(),
                asn: 15169,
                org: "Google LLC".to_owned(),
            }),
        );
        let geoip = GeoIp::from_databases(Some(city), Some(asn));
        let (info, error) = geoip.lookup(ip("8.8.8.8"));
        assert_eq!(info.asn, 15169);
        assert_eq!(info.org, "Google LLC");
        assert!(error.is_some());
    }

    #[test]
    fn a_missing_record_is_not_an_error() {
        let city = FakeDatabase::new("city.mmdb", "GeoLite2-City", None, None);
        let geoip = GeoIp::from_databases(Some(city), None);
        let (info, error) = geoip.lookup(ip("192.0.2.1"));
        assert_eq!(info, GeoInfo::default());
        assert!(error.is_none());
    }

    #[test]
    fn dat_files_are_ignored() {
        let dir = temp_dir("dat");
        fs::write(dir.join("GeoIPCity.dat"), b"legacy format").unwrap();
        let scan = scan_dir(&dir);
        assert!(scan.dir_error.is_none());
        assert!(scan.city.is_none());
        assert!(scan.asn.is_none());
        assert!(!scan.saw_mmdb);
        assert!(scan.failures.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        let dir = temp_dir("symlink");
        let target = dir.join("real.mmdb");
        fs::write(&target, b"not a database").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("link.mmdb")).unwrap();

        let scan = scan_dir(&dir);
        // The regular file is attempted (and fails to parse); the symlink is
        // not opened at all.
        assert_eq!(scan.failures.len(), 1, "{:?}", scan.failures);
        assert!(scan.failures[0].contains("real.mmdb"));
        assert!(scan.city.is_none() && scan.asn.is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn oversized_files_are_refused_before_reading() {
        let dir = temp_dir("oversize");
        let path = dir.join("huge.mmdb");
        fs::write(&path, b"small on disk").unwrap();
        let err = load_file(&path, MAX_DATABASE_BYTES + 1).unwrap_err();
        assert!(err.contains("larger than"), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_corrupt_download_keeps_the_previous_database() {
        let dir = temp_dir("corrupt");
        fs::write(dir.join("broken.mmdb"), b"half a download").unwrap();
        let pool = pool().await;
        let previous = FakeDatabase::new(
            "/var/lib/sentinel/geoip/dbip-city-lite.mmdb",
            "DBIP-City-Lite",
            Some(Utc::now()),
            Some(GeoRecord {
                country: "US".to_owned(),
                city: "Mountain View".to_owned(),
                asn: 0,
                org: "United States".to_owned(),
            }),
        );
        let store = store_with(
            Some(pool.clone()),
            &config(&dir),
            GeoIp::from_databases(Some(previous), None),
        );

        let report = store.reload().await.unwrap();
        assert!(report.city, "the previous city database must stay active");
        assert_eq!(report.kept, vec![DatabaseKind::City]);
        assert_eq!(
            store.current().files()[0].path,
            Path::new("/var/lib/sentinel/geoip/dbip-city-lite.mmdb")
        );
        assert_eq!(
            store.lookup(ip("8.8.8.8")).country,
            "US",
            "lookups keep using the old database"
        );

        // The recorded row is not deleted when a broken file replaces it.
        let status = store.status(Utc::now()).await.unwrap();
        assert_eq!(status.files.len(), 1);
        assert!(status.files[0].path.ends_with("dbip-city-lite.mmdb"));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn removing_the_file_drops_the_kind() {
        let dir = temp_dir("removed");
        let pool = pool().await;
        let previous = FakeDatabase::new("old.mmdb", "GeoLite2-City", None, None);
        let store = store_with(
            Some(pool),
            &config(&dir),
            GeoIp::from_databases(Some(previous), None),
        );

        let report = store.reload().await.unwrap();
        assert!(!report.city, "no file of this kind means no database");
        assert!(report.kept.is_empty());
        assert!(store.current().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_missing_directory_keeps_the_databases_and_reloads_once() {
        let config = config(Path::new("/nonexistent/sentinel/geoip"));
        let previous = FakeDatabase::new("old.mmdb", "GeoLite2-City", None, None);
        let store = store_with(None, &config, GeoIp::from_databases(Some(previous), None));

        let report = store.reload().await.unwrap();
        assert!(report.city);
        assert_eq!(store.reload_count(), 1);

        // The stored signature makes the refresh loop a no-op; no 15 s
        // warning and no repeated reload.
        store.refresh_if_changed().await;
        store.refresh_if_changed().await;
        assert_eq!(store.reload_count(), 1);
    }

    #[tokio::test]
    async fn the_refresh_loop_reloads_only_when_a_file_changes() {
        let dir = temp_dir("refresh");
        let config = config(&dir);
        let store = GeoIpStore::load(None, &config).await;
        assert_eq!(store.reload_count(), 1);

        store.refresh_if_changed().await;
        assert_eq!(store.reload_count(), 1, "nothing changed");

        // A new file changes the signature; the reload runs once more.
        fs::write(dir.join("new.mmdb"), b"not a database").unwrap();
        store.refresh_if_changed().await;
        assert_eq!(store.reload_count(), 2);

        // Same directory, same signature: no further reload.
        store.refresh_if_changed().await;
        assert_eq!(store.reload_count(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_directory_signature_tracks_identity_and_size() {
        let dir = temp_dir("signature");
        let path = dir.join("a.mmdb");
        fs::write(&path, b"one").unwrap();
        let first = dir_signature(&dir);

        fs::write(&path, b"a different size").unwrap();
        let second = dir_signature(&dir);
        assert_ne!(first, second, "a rewrite must change the signature");

        fs::write(dir.join("b.mmdb"), b"one").unwrap();
        let third = dir_signature(&dir);
        assert_ne!(second, third, "a new file must change the signature");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn expiry_is_judged_per_kind_with_a_hard_boundary() {
        let pool = pool().await;
        // Whole seconds, because the recorded build date has second precision.
        let now = Utc::now().with_nanosecond(0).unwrap();
        let insert = |id: &str, path: &str, version: &str, build: DateTime<Utc>| {
            let pool = pool.clone();
            let id = id.to_owned();
            let path = path.to_owned();
            let version = version.to_owned();
            async move {
                sqlx::query(
                    "INSERT INTO geoip_files (id, path, source, version, build_date, sha256) \
                     VALUES (?, ?, 'dbip', ?, ?, '00')",
                )
                .bind(id)
                .bind(path)
                .bind(version)
                .bind(build.to_rfc3339_opts(SecondsFormat::Secs, true))
                .execute(&pool)
                .await
                .unwrap();
            }
        };

        // City exactly 45 days old: not expired. ASN 46 days old: expired.
        insert(
            "c",
            "/geoip/city.mmdb",
            "DBIP-City-Lite",
            now - Duration::days(45),
        )
        .await;
        insert(
            "a",
            "/geoip/asn.mmdb",
            "DBIP-ASN-Lite",
            now - Duration::days(46),
        )
        .await;

        let status = read_status(Some(&pool), &config(Path::new("/geoip")), now)
            .await
            .unwrap();
        assert_eq!(status.city.age_days, Some(45));
        assert!(!status.city.expired, "exactly 45 days is not stale yet");
        assert_eq!(status.asn.age_days, Some(46));
        assert!(status.asn.expired);
        assert!(status.expired, "either kind stale makes the report stale");

        // One second past the boundary flips it.
        sqlx::query("UPDATE geoip_files SET build_date = ? WHERE id = 'c'")
            .bind(
                (now - Duration::days(45) - Duration::seconds(1))
                    .to_rfc3339_opts(SecondsFormat::Secs, true),
            )
            .execute(&pool)
            .await
            .unwrap();
        let status = read_status(Some(&pool), &config(Path::new("/geoip")), now)
            .await
            .unwrap();
        assert!(status.city.expired);
    }

    #[tokio::test]
    async fn a_missing_kind_is_not_reported_as_expired() {
        let pool = pool().await;
        let status = read_status(Some(&pool), &config(Path::new("/geoip")), Utc::now())
            .await
            .unwrap();
        assert_eq!(status.city.files, 0);
        assert!(!status.city.expired);
        assert!(!status.expired);
    }

    #[tokio::test]
    async fn disabled_geoip_does_not_touch_the_directory() {
        let config = GeoIpConfig {
            dir: PathBuf::from("/nonexistent/sentinel/geoip"),
            enabled: false,
            warning_days: 45,
        };
        let store = GeoIpStore::load(None, &config).await;
        assert!(store.current().is_empty());
        assert_eq!(store.reload_count(), 0);
        assert_eq!(store.lookup(ip("192.0.2.1")), GeoInfo::default());
        // Counters stay at zero: enrichment is off, not degraded.
        assert_eq!(store.counters().degraded, 0);
    }

    #[tokio::test]
    async fn enabled_geoip_without_files_counts_degraded_lookups() {
        let config = GeoIpConfig {
            dir: PathBuf::from("/nonexistent/sentinel/geoip"),
            enabled: true,
            warning_days: 45,
        };
        let store = GeoIpStore::load(None, &config).await;
        assert!(store.current().is_empty());
        store.lookup(ip("192.0.2.1"));
        store.lookup(ip("192.0.2.2"));
        assert_eq!(store.counters().degraded, 2);
        assert_eq!(store.counters().errors, 0);
    }
}
