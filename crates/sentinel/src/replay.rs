//! `sentinel pcap replay`: EVE JSON or a pcap in, ClickHouse rows out.
//!
//! Two input modes:
//!
//! - **eve**: the file (or every `*.jsonl` in a directory, sorted by name) is
//!   read line by line as EVE JSON.
//! - **suricata**: the input is a `.pcap`/`.pcapng`; Suricata replays it with
//!   an embedded minimal configuration and the bundled local test rules into a
//!   temporary directory, and the resulting `eve.json` is read. No system
//!   `suricata.yaml` or rule set is consulted.
//!
//! The mode follows the file extension unless `--mode` overrides it.
//!
//! Rows are written on the replay's own timeline: the first event lands at the
//! moment the replay starts and every later event keeps its distance to it.
//! ClickHouse applies the table TTLs on read (alerts 180 days, flows 14 days),
//! so replaying a capture that is older than the retention window would
//! otherwise store rows that no query ever returns. The original timestamps
//! stay in the `raw` column, and `alert_id` hashes the recorded timestamp, so
//! the same capture always yields the same alert ids. `--preserve-timestamps`
//! disables the shift and writes the recorded times as they are.
//!
//! Parse errors never abort the run: every bad line is logged, counted in the
//! summary and the exit code becomes `2`. Rows that were already written stay
//! written (ClickHouse inserts are batched but never retracted).
//!
//! `anomaly` events are stored as `protocol_anomaly` alerts like any other row.
//! Replay does not apply the live `[anomaly]` gate (switches, dedupe and
//! rate limit); the built-in self-alert filter still applies, so local-source
//! anomalies without an explicit `to_server` direction are not written.
//!
//! The replay summary always counts parsed events, including alerts dropped by
//! the self-alert filter; only the ClickHouse writes are filtered.
//!
//! `--dry-run` parses and counts only: no ClickHouse client is built and no
//! SQLite overrides are read. In `suricata` mode the pcap still has to run
//! through Suricata, because its `eve.json` is the input that is being
//! counted.

use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration, Utc};
use clap::ValueEnum;
use sentinel_eve::{Event, EventTypeMap};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::ingest::{self, AlertRow, DnsRow, FlowRow, HttpRow, StatsRow, TableRow, TlsRow};
use crate::self_alerts::SelfAlertFilter;
use crate::store::{ClickHouseStore, SqliteStore};

/// Suricata configuration for pcap replay, embedded so the replay does not
/// depend on `/etc/suricata/suricata.yaml`. `{{rule_path}}` is replaced with
/// the replay's temporary directory.
const SURICATA_REPLAY_CONFIG: &str = include_str!("../assets/replay.yaml");

/// Local rules replayed by Suricata in the pcap mode. Embedded in the binary
/// so the replay works from any working directory.
const LOCAL_RULES: &str = include_str!("../../../fixtures/rules/local.rules");

/// How many parse errors are logged at `warn`; the rest are logged at `debug`.
const REPORTED_PARSE_ERRORS: u64 = 20;

/// Input mode for [`run`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum ReplayMode {
    /// Read EVE JSON lines directly.
    Eve,
    /// Replay a pcap through Suricata.
    Suricata,
}

impl ReplayMode {
    /// Stable name used in logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayMode::Eve => "eve",
            ReplayMode::Suricata => "suricata",
        }
    }
}

/// Everything `sentinel pcap replay` needs from the command line.
#[derive(Debug, Clone)]
pub struct ReplayOptions {
    /// File or directory to replay.
    pub input: PathBuf,
    /// Forced mode, or `None` to infer it from the extension.
    pub mode: Option<ReplayMode>,
    /// Parse and count only.
    pub dry_run: bool,
    /// Write the recorded EVE timestamps instead of shifting them onto the
    /// replay start.
    pub preserve_timestamps: bool,
    /// Overrides `sensor.id` on the written rows.
    pub sensor_id: Option<String>,
}

/// Event counts by EVE kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// `alert` events.
    pub alert: u64,
    /// `flow` events.
    pub flow: u64,
    /// `dns` events.
    pub dns: u64,
    /// `http` events.
    pub http: u64,
    /// `tls` events.
    pub tls: u64,
    /// `anomaly` events (stored as `protocol_anomaly` alerts).
    pub anomaly: u64,
    /// `stats` events (counted, not stored).
    pub stats: u64,
    /// Events whose type is not modeled (counted, not stored).
    pub unknown: u64,
}

impl Counts {
    /// Events that parsed but were not written to a table.
    #[must_use]
    pub fn skipped(&self) -> u64 {
        self.stats + self.unknown
    }
}

/// Outcome of one replay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    /// Lines that parsed into an event.
    pub parsed: u64,
    /// Lines that did not parse.
    pub errors: u64,
    /// Per-kind counts.
    pub counts: Counts,
}

impl Summary {
    /// The machine-friendly one-liner, e.g.
    /// `parsed=4 alerts=4 flows=0 dns=0 http=0 tls=0 anomaly=0 skipped=0 errors=0`.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "parsed={} alerts={} flows={} dns={} http={} tls={} anomaly={} skipped={} errors={}",
            self.parsed,
            self.counts.alert,
            self.counts.flow,
            self.counts.dns,
            self.counts.http,
            self.counts.tls,
            self.counts.anomaly,
            self.counts.skipped(),
            self.errors
        )
    }

    /// Per EVE event type breakdown, printed by `--dry-run`.
    #[must_use]
    pub fn event_type_line(&self) -> String {
        format!(
            "alert={} flow={} dns={} http={} tls={} anomaly={} stats={} unknown={}",
            self.counts.alert,
            self.counts.flow,
            self.counts.dns,
            self.counts.http,
            self.counts.tls,
            self.counts.anomaly,
            self.counts.stats,
            self.counts.unknown
        )
    }
}

/// Outcome of one replay.
#[derive(Debug, Clone, Copy)]
pub struct Outcome {
    /// What was parsed and counted.
    pub summary: Summary,
    /// `0` when every line parsed, `2` when some lines failed.
    pub exit_code: u8,
}

/// Replay `options.input` and return what was seen plus the process exit code.
///
/// The exit code is `2` when at least one line failed to parse and `0`
/// otherwise; hard failures (unreadable input, Suricata failure, unreachable
/// ClickHouse) are returned as `Err` and end up as exit code `1` in the CLI.
pub async fn run(config: &Config, options: &ReplayOptions) -> Result<Outcome> {
    let mode = resolve_mode(&options.input, options.mode);
    let sensor_id = options
        .sensor_id
        .clone()
        .unwrap_or_else(|| config.sensor.id.clone());

    info!(
        target: "sentinel::replay",
        "replay input={} mode={} dry_run={} sensor_id={}",
        options.input.display(),
        mode.as_str(),
        options.dry_run,
        sensor_id
    );

    // The replay rebases the capture timeline onto "now": ClickHouse applies
    // the table TTLs on read, so a capture recorded longer ago than the
    // retention window (14 days for flows, 180 days for alerts) would be
    // stored but silently invisible. Alert ids still hash the original EVE
    // timestamp, so two replays of one capture agree on the id.
    // `--preserve-timestamps` writes the recorded times instead; the shift is
    // then zero and nothing is logged.
    let replay_start = Utc::now();
    let mut shift: Option<Duration> = None;

    let event_type_map = if options.dry_run {
        EventTypeMap::builtin()
    } else {
        load_event_type_map(config).await?
    };

    let mut sink = open_sink(config, options.dry_run).await?;

    if options.dry_run && mode == ReplayMode::Suricata {
        info!(
            target: "sentinel::replay",
            "--dry-run in suricata mode still runs Suricata: its eve.json is the input that is counted, and nothing is written to ClickHouse"
        );
    }

    let (_temp, sources) = match mode {
        ReplayMode::Eve => (None, eve_sources(&options.input)?),
        ReplayMode::Suricata => {
            let temp = TempDir::create()?;
            let eve = run_suricata(config, &options.input, &temp.path).await?;
            (Some(temp), vec![eve])
        }
    };

    let mut parsed = 0u64;
    let mut errors = 0u64;
    let mut counts = Counts::default();

    for source in &sources {
        debug!(target: "sentinel::replay", "reading {}", source.display());
        let file = fs::File::open(source)
            .with_context(|| format!("cannot open EVE input {}", source.display()))?;
        for item in Event::iter_reader(BufReader::new(file)) {
            match item {
                Ok(event) => {
                    parsed += 1;
                    count_event(&mut counts, &event);
                    let offset = match shift {
                        Some(offset) => offset,
                        None => {
                            let offset = timeline_shift(
                                options.preserve_timestamps,
                                replay_start,
                                event.common().timestamp,
                            );
                            if !options.preserve_timestamps {
                                info!(
                                    target: "sentinel::replay",
                                    "timeline shifted by {}s: recorded {} -> replay {}",
                                    offset.num_seconds(),
                                    event.common().timestamp.to_rfc3339(),
                                    replay_start.to_rfc3339()
                                );
                            }
                            shift = Some(offset);
                            offset
                        }
                    };
                    if !options.dry_run {
                        let event_type = sentinel_eve::classify(&event, &event_type_map);
                        if let Some(row) = ingest::map_event(&event, &sensor_id, event_type, offset)
                        {
                            sink.write(row).await?;
                        }
                    }
                }
                Err(err) => {
                    errors += 1;
                    if errors <= REPORTED_PARSE_ERRORS {
                        warn!(target: "sentinel::replay", "{err}");
                    } else {
                        debug!(target: "sentinel::replay", "{err}");
                    }
                }
            }
        }
    }

    sink.flush_all().await?;

    let summary = Summary {
        parsed,
        errors,
        counts,
    };
    info!(target: "sentinel::replay", "summary {}", summary.line());
    if options.dry_run {
        info!(
            target: "sentinel::replay",
            "event types {}",
            summary.event_type_line()
        );
    }
    if errors > 0 {
        warn!(
            target: "sentinel::replay",
            "{errors} line(s) could not be parsed and were skipped; written rows are kept"
        );
    }

    Ok(Outcome {
        summary,
        exit_code: if errors > 0 { 2 } else { 0 },
    })
}

/// Offset added to every event time of one replay.
///
/// The default moves the first event to `replay_start` and keeps the rest of
/// the capture's spacing; `--preserve-timestamps` leaves the recorded times
/// untouched, so the offset is zero.
fn timeline_shift(
    preserve_timestamps: bool,
    replay_start: DateTime<Utc>,
    first_timestamp: DateTime<Utc>,
) -> Duration {
    if preserve_timestamps {
        Duration::zero()
    } else {
        replay_start - first_timestamp
    }
}

/// `--mode` when given, otherwise the extension decides.
fn resolve_mode(input: &Path, forced: Option<ReplayMode>) -> ReplayMode {
    if let Some(mode) = forced {
        return mode;
    }
    if input.is_dir() {
        return ReplayMode::Eve;
    }
    match input.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("pcap") || ext.eq_ignore_ascii_case("pcapng") => {
            ReplayMode::Suricata
        }
        _ => ReplayMode::Eve,
    }
}

/// EVE inputs: the file itself, or every `*.jsonl` in a directory, sorted.
fn eve_sources(input: &Path) -> Result<Vec<PathBuf>> {
    if input.is_dir() {
        let mut files: Vec<PathBuf> = fs::read_dir(input)
            .with_context(|| format!("cannot read directory {}", input.display()))?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
            })
            .collect();
        files.sort();
        if files.is_empty() {
            bail!("no *.jsonl files found in {}", input.display());
        }
        Ok(files)
    } else if input.is_file() {
        Ok(vec![input.to_path_buf()])
    } else {
        bail!(
            "input {} does not exist (a file, a *.jsonl directory or a pcap is expected)",
            input.display()
        )
    }
}

/// Destination for mapped rows: ClickHouse when a client is present, a no-op
/// otherwise (used by `--dry-run`).
struct Sink {
    client: Option<clickhouse::Client>,
    max_rows: usize,
    self_alerts: SelfAlertFilter,
    alerts: Vec<AlertRow>,
    flows: Vec<FlowRow>,
    dns: Vec<DnsRow>,
    http: Vec<HttpRow>,
    tls: Vec<TlsRow>,
    stats: Vec<StatsRow>,
}

impl Sink {
    fn new(
        client: Option<clickhouse::Client>,
        max_rows: u64,
        self_alerts: SelfAlertFilter,
    ) -> Self {
        let max_rows = usize::try_from(max_rows).unwrap_or(usize::MAX).max(1);
        Self {
            client,
            max_rows,
            self_alerts,
            alerts: Vec::new(),
            flows: Vec::new(),
            dns: Vec::new(),
            http: Vec::new(),
            tls: Vec::new(),
            stats: Vec::new(),
        }
    }

    async fn write(&mut self, row: TableRow) -> Result<()> {
        match row {
            TableRow::Alert(row) => {
                // Replay uses the same built-in non-configurable self-alert
                // predicate as the live writer; filtered alerts are not written
                // to ClickHouse (the summary still counts the parsed event).
                if self.self_alerts.is_self_generated_row(&row) {
                    return Ok(());
                }
                self.alerts.push(*row);
                if self.alerts.len() >= self.max_rows {
                    flush_rows(self.client.as_ref(), "alerts", &mut self.alerts).await?;
                }
            }
            TableRow::Flow(row) => {
                self.flows.push(*row);
                if self.flows.len() >= self.max_rows {
                    flush_rows(self.client.as_ref(), "flows", &mut self.flows).await?;
                }
            }
            TableRow::Dns(row) => {
                self.dns.push(*row);
                if self.dns.len() >= self.max_rows {
                    flush_rows(self.client.as_ref(), "dns", &mut self.dns).await?;
                }
            }
            TableRow::Http(row) => {
                self.http.push(*row);
                if self.http.len() >= self.max_rows {
                    flush_rows(self.client.as_ref(), "http", &mut self.http).await?;
                }
            }
            TableRow::Tls(row) => {
                self.tls.push(*row);
                if self.tls.len() >= self.max_rows {
                    flush_rows(self.client.as_ref(), "tls", &mut self.tls).await?;
                }
            }
            TableRow::Stats(row) => {
                self.stats.push(*row);
                if self.stats.len() >= self.max_rows {
                    flush_rows(self.client.as_ref(), "sensor_stats", &mut self.stats).await?;
                }
            }
        }
        Ok(())
    }

    async fn flush_all(&mut self) -> Result<()> {
        flush_rows(self.client.as_ref(), "alerts", &mut self.alerts).await?;
        flush_rows(self.client.as_ref(), "flows", &mut self.flows).await?;
        flush_rows(self.client.as_ref(), "dns", &mut self.dns).await?;
        flush_rows(self.client.as_ref(), "http", &mut self.http).await?;
        flush_rows(self.client.as_ref(), "tls", &mut self.tls).await?;
        flush_rows(self.client.as_ref(), "sensor_stats", &mut self.stats).await?;
        Ok(())
    }
}

async fn flush_rows<T>(
    client: Option<&clickhouse::Client>,
    table: &str,
    rows: &mut Vec<T>,
) -> Result<()>
where
    T: clickhouse::RowOwned + clickhouse::RowWrite,
{
    if rows.is_empty() {
        return Ok(());
    }
    let Some(client) = client else {
        rows.clear();
        return Ok(());
    };

    let mut insert = client
        .insert::<T>(table)
        .await
        .with_context(|| format!("cannot start an INSERT into {table}"))?;
    for row in rows.iter() {
        insert
            .write(row)
            .await
            .with_context(|| format!("cannot write a row into {table}"))?;
    }
    insert
        .end()
        .await
        .with_context(|| format!("cannot finish the INSERT into {table}"))?;
    let len = rows.len();
    debug!(target: "sentinel::replay", "wrote {len} rows into {table}");
    rows.clear();
    Ok(())
}

/// Build the sink; unless `dry_run`, migrate the ClickHouse schema first so a
/// fresh install works without a separate migration step.
async fn open_sink(config: &Config, dry_run: bool) -> Result<Sink> {
    let self_alerts = SelfAlertFilter::from_config(config);
    if dry_run {
        return Ok(Sink::new(None, 1, self_alerts));
    }

    let store = ClickHouseStore::connect(&config.storage.clickhouse)
        .await
        .context("failed to build the ClickHouse client")?;
    let applied = store
        .migrate()
        .await
        .context("failed to migrate the ClickHouse schema")?;
    if applied.is_empty() {
        debug!(target: "sentinel::replay", "ClickHouse schema is up to date");
    } else {
        info!(
            target: "sentinel::replay",
            "applied ClickHouse migrations: {}",
            applied.join(", ")
        );
    }

    Ok(Sink::new(
        Some(store.client().clone()),
        config.storage.clickhouse.flush_max_rows,
        self_alerts,
    ))
}

/// Load `event_type_map` overrides from SQLite when the database exists.
///
/// The table read and the override order live in
/// [`crate::enrich::load_event_type_map`], which the resident consumer also
/// uses, so replay and live classification cannot drift.
pub(crate) async fn load_event_type_map(config: &Config) -> Result<EventTypeMap> {
    let path = &config.storage.sqlite.path;
    if !path.exists() {
        debug!(
            target: "sentinel::replay",
            "no SQLite database at {}; using the built-in event type table",
            path.display()
        );
        return Ok(EventTypeMap::builtin());
    }

    let store = SqliteStore::connect(path)
        .await
        .with_context(|| format!("failed to open SQLite database {}", path.display()))?;
    store
        .migrate()
        .await
        .context("failed to migrate the SQLite schema")?;

    crate::enrich::load_event_type_map(store.pool()).await
}

fn count_event(counts: &mut Counts, event: &Event) {
    match event {
        Event::Alert(_) => counts.alert += 1,
        Event::Flow(_) => counts.flow += 1,
        Event::Dns(_) => counts.dns += 1,
        Event::Http(_) => counts.http += 1,
        Event::Tls(_) => counts.tls += 1,
        Event::Anomaly(_) => counts.anomaly += 1,
        Event::Stats(_) => counts.stats += 1,
        Event::Unknown(_) => counts.unknown += 1,
    }
}

/// Replay `input` through Suricata and return the path of its `eve.json`.
async fn run_suricata(config: &Config, input: &Path, dir: &Path) -> Result<PathBuf> {
    let binary = &config.suricata.binary;
    if !binary.is_file() {
        bail!(
            "suricata binary {} not found; install Suricata 8.0+ or pass `--mode eve` to replay an EVE JSON file",
            binary.display()
        );
    }

    let rules = dir.join("local.rules");
    fs::write(&rules, LOCAL_RULES)
        .with_context(|| format!("cannot write the replay rules to {}", rules.display()))?;

    let suricata_config = dir.join("replay.yaml");
    let yaml = SURICATA_REPLAY_CONFIG.replace("{{rule_path}}", &dir.display().to_string());
    fs::write(&suricata_config, yaml).with_context(|| {
        format!(
            "cannot write the replay configuration to {}",
            suricata_config.display()
        )
    })?;

    debug!(
        target: "sentinel::replay",
        "running {} -c {} -r {} -S {} -l {}",
        binary.display(),
        suricata_config.display(),
        input.display(),
        rules.display(),
        dir.display()
    );

    let output = tokio::process::Command::new(binary)
        .arg("-c")
        .arg(&suricata_config)
        .arg("-r")
        .arg(input)
        .arg("-S")
        .arg(&rules)
        .arg("-l")
        .arg(dir)
        .output()
        .await
        .with_context(|| format!("failed to run {}", binary.display()))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Suricata 8 writes its console log to stdout (`i:`, `w:`, `W:`, ...) and
    // keeps stderr for fatal start-up errors; both are surfaced.
    for line in stdout.lines().chain(stderr.lines()) {
        let level = line.trim_start();
        if line.is_empty() {
            continue;
        }
        if level.starts_with("i:")
            || level.starts_with("w:")
            || level.starts_with("W:")
            || level.starts_with("e:")
            || level.starts_with("E:")
        {
            info!(target: "sentinel::replay", "suricata: {line}");
        } else {
            debug!(target: "sentinel::replay", "suricata: {line}");
        }
    }

    if !output.status.success() {
        bail!(
            "suricata replay of {} failed ({}); pass `--mode eve` to replay an EVE JSON file instead\n{}",
            input.display(),
            output.status,
            tail(&format!("{stdout}\n{stderr}"), 20)
        );
    }

    // Suricata exits 0 even when it cannot read the pcap (`E: pcap: unknown
    // file format`), so error-level console lines are treated as failure too.
    let errors: Vec<&str> = stdout
        .lines()
        .chain(stderr.lines())
        .filter(|line| line.trim_start().starts_with("E:"))
        .collect();
    if !errors.is_empty() {
        bail!(
            "suricata replay of {} reported errors; pass `--mode eve` to replay an EVE JSON file instead\n{}",
            input.display(),
            errors.join("\n")
        );
    }

    let eve = dir.join("eve.json");
    if !eve.is_file() {
        bail!(
            "suricata finished but did not write {}; check {}",
            eve.display(),
            suricata_config.display()
        );
    }
    Ok(eve)
}

fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let start = all.len().saturating_sub(lines);
    all[start..].join("\n")
}

/// A uniquely named directory below `std::env::temp_dir`, removed on drop.
///
/// The directory is created with mode `0700`: the replay writes the rules,
/// the generated Suricata config and `eve.json` there, and EVE records can
/// carry payload-adjacent data.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn create() -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let path =
            std::env::temp_dir().join(format!("sentinel-replay-{}-{unique}", std::process::id()));
        // `create_dir` (not `create_dir_all`) fails when the path already
        // exists, which is what we want: never reuse another run's directory.
        fs::create_dir(&path)
            .with_context(|| format!("cannot create the temporary directory {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot restrict {} to mode 0700", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.path) {
            debug!(
                target: "sentinel::replay",
                "cannot remove {}: {err}",
                self.path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
    }

    #[test]
    fn mode_follows_the_extension() {
        assert_eq!(
            resolve_mode(Path::new("x.pcap"), None),
            ReplayMode::Suricata
        );
        assert_eq!(
            resolve_mode(Path::new("x.PCAPNG"), None),
            ReplayMode::Suricata
        );
        assert_eq!(resolve_mode(Path::new("x.jsonl"), None), ReplayMode::Eve);
        assert_eq!(resolve_mode(Path::new("x.json"), None), ReplayMode::Eve);
        assert_eq!(
            resolve_mode(Path::new("fixtures/eve"), None),
            ReplayMode::Eve
        );
    }

    #[test]
    fn forced_mode_wins() {
        assert_eq!(
            resolve_mode(Path::new("x.pcap"), Some(ReplayMode::Eve)),
            ReplayMode::Eve
        );
        assert_eq!(
            resolve_mode(Path::new("x.jsonl"), Some(ReplayMode::Suricata)),
            ReplayMode::Suricata
        );
    }

    #[test]
    fn preserve_timestamps_keeps_the_recorded_time() {
        let text = fs::read_to_string(fixtures().join("eve/alert.jsonl")).unwrap();
        let line = text.lines().next().unwrap();
        let event = Event::parse_line(line).unwrap();
        let event_type = sentinel_eve::classify(&event, &EventTypeMap::builtin());
        let replay_start = Utc::now();

        let default_shift = timeline_shift(false, replay_start, event.common().timestamp);
        let preserved_shift = timeline_shift(true, replay_start, event.common().timestamp);
        assert_ne!(default_shift, Duration::zero());
        assert_eq!(preserved_shift, Duration::zero());

        let Some(ingest::TableRow::Alert(default_row)) =
            ingest::map_event(&event, "s", event_type, default_shift)
        else {
            panic!("alert event must map to an alert row");
        };
        let Some(ingest::TableRow::Alert(preserved_row)) =
            ingest::map_event(&event, "s", event_type, preserved_shift)
        else {
            panic!("alert event must map to an alert row");
        };

        assert_ne!(default_row.ts, preserved_row.ts);
        assert_eq!(preserved_row.ts, event.common().timestamp);
        assert_eq!(default_row.raw, preserved_row.raw);
        assert_eq!(default_row.alert_id, preserved_row.alert_id);
    }

    #[test]
    fn summary_line_matches_the_documented_format() {
        let summary = Summary {
            parsed: 4,
            errors: 0,
            counts: Counts {
                alert: 4,
                ..Counts::default()
            },
        };
        assert_eq!(
            summary.line(),
            "parsed=4 alerts=4 flows=0 dns=0 http=0 tls=0 anomaly=0 skipped=0 errors=0"
        );
    }

    #[test]
    fn skipped_counts_stats_and_unknown_but_not_anomaly() {
        let counts = Counts {
            anomaly: 2,
            stats: 1,
            unknown: 3,
            ..Counts::default()
        };
        assert_eq!(counts.skipped(), 4);
    }

    #[test]
    fn event_type_names_round_trip() {
        for value in [
            "scan_probe",
            "network_attack",
            "brute_force",
            "malware_c2",
            "anomalous_service",
            "anomalous_traffic",
            "dns_event",
            "mining",
            "exfiltration",
            "remote_access",
            "protocol_anomaly",
            "other",
        ] {
            assert_eq!(
                crate::enrich::parse_event_type(value).map(sentinel_eve::EventType::as_str),
                Some(value)
            );
        }
        assert_eq!(crate::enrich::parse_event_type("nope"), None);
    }

    #[tokio::test]
    async fn dry_run_counts_the_alert_fixture() {
        let options = ReplayOptions {
            input: fixtures().join("eve/alert.jsonl"),
            mode: None,
            dry_run: true,
            preserve_timestamps: false,
            sensor_id: Some("test-sensor".to_owned()),
        };
        let outcome = run(&Config::default(), &options).await.unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(outcome.summary.parsed, 4);
        assert_eq!(outcome.summary.counts.alert, 4);
        assert_eq!(outcome.summary.errors, 0);
    }

    #[tokio::test]
    async fn malformed_lines_are_counted_and_exit_with_two() {
        let options = ReplayOptions {
            input: fixtures().join("eve/malformed.jsonl"),
            mode: None,
            dry_run: true,
            preserve_timestamps: false,
            sensor_id: None,
        };
        let outcome = run(&Config::default(), &options).await.unwrap();
        assert_eq!(outcome.exit_code, 2);
        assert_eq!(outcome.summary.parsed, 1);
        assert_eq!(outcome.summary.errors, 3);
    }

    #[tokio::test]
    async fn a_directory_is_read_as_sorted_eve_files() {
        let options = ReplayOptions {
            input: fixtures().join("eve"),
            mode: None,
            dry_run: true,
            preserve_timestamps: false,
            sensor_id: None,
        };
        // The malformed fixture is part of the directory, so the run reports
        // its three bad lines and exits 2.
        let outcome = run(&Config::default(), &options).await.unwrap();
        assert_eq!(outcome.exit_code, 2);
        assert_eq!(outcome.summary.parsed, 25);
        assert_eq!(outcome.summary.errors, 3);
        assert_eq!(outcome.summary.counts.alert, 4);
        assert_eq!(outcome.summary.counts.flow, 3);
        assert_eq!(outcome.summary.counts.dns, 3);
        assert_eq!(outcome.summary.counts.http, 2);
        assert_eq!(outcome.summary.counts.tls, 5);
        assert_eq!(outcome.summary.counts.anomaly, 5);
        assert_eq!(outcome.summary.counts.stats, 2);
        assert_eq!(outcome.summary.counts.unknown, 1);
        assert_eq!(outcome.summary.counts.skipped(), 3);
    }

    #[tokio::test]
    async fn dry_run_counts_anomaly_fixtures_without_skipping_them() {
        let options = ReplayOptions {
            input: fixtures().join("eve/anomaly.jsonl"),
            mode: None,
            dry_run: true,
            preserve_timestamps: false,
            sensor_id: None,
        };
        let outcome = run(&Config::default(), &options).await.unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert_eq!(outcome.summary.parsed, 2);
        assert_eq!(outcome.summary.counts.anomaly, 2);
        assert_eq!(outcome.summary.counts.skipped(), 0);
        assert!(outcome.summary.line().contains(" anomaly=2 "));
    }

    #[test]
    fn a_missing_input_is_an_error() {
        let err = eve_sources(Path::new("/nonexistent/input.jsonl")).unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");
    }

    #[test]
    fn replay_temp_dir_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::create().unwrap();
        let mode = std::fs::metadata(&temp.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "replay temp dir must not be group/world readable"
        );
    }

    #[test]
    fn embedded_suricata_config_logs_eve_to_a_regular_file() {
        assert!(SURICATA_REPLAY_CONFIG.contains("filetype: regular"));
        assert!(SURICATA_REPLAY_CONFIG.contains("filename: eve.json"));
        for event_type in ["alert", "flow", "http", "dns", "tls"] {
            assert!(
                SURICATA_REPLAY_CONFIG.contains(&format!("        - {event_type}")),
                "replay config is missing {event_type}"
            );
        }
        assert!(
            SURICATA_REPLAY_CONFIG.contains("        - tls:\n            extended: yes"),
            "replay config tls type must enable extended fields"
        );
        assert!(
            SURICATA_REPLAY_CONFIG.contains(
                "        - anomaly:\n            enabled: yes\n            types:\n              decode: yes\n              stream: yes\n              applayer: yes"
            ),
            "replay config anomaly type must enable decode, stream and applayer"
        );
        assert!(
            SURICATA_REPLAY_CONFIG.contains(
                "        - alert:\n            # Keep replay EVE records shaped like the live capture templates:\n            # rule metadata, rule payload (Base64 + printable + length), and\n            # the alert-time flow counters. Suricata 8 emits payload fields at\n            # the top level of the alert record.\n            metadata:\n              rule:\n                metadata: yes\n              flow: true\n            payload: yes\n            payload-printable: yes\n            payload-length: yes\n            payload-buffer-size: 4kb"
            ),
            "replay config alert type must enable rule metadata, flow metadata and payload options"
        );
        assert!(
            SURICATA_REPLAY_CONFIG.contains(
                "app-layer:\n  protocols:\n    tls:\n      enabled: yes\n      ja3-fingerprints: yes\n      ja4-fingerprints: yes"
            ),
            "replay config must enable TLS JA3/JA4 fingerprints"
        );
        assert!(SURICATA_REPLAY_CONFIG.contains("{{rule_path}}"));
    }

    #[tokio::test]
    async fn sqlite_event_type_map_overrides_the_builtin_table() {
        use crate::config::{SqliteConfig, StorageConfig};

        let dir = std::env::temp_dir().join(format!(
            "sentinel-replay-map-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        let database = dir.join("sentinel.db");

        let store = SqliteStore::connect(&database).await.unwrap();
        store.migrate().await.unwrap();
        sqlx::query(
            "INSERT INTO event_type_map (id, match_type, match_value, event_type, priority) \
             VALUES ('map-1', 'category', 'Web Application Attack', 'brute_force', 5)",
        )
        .execute(store.pool())
        .await
        .unwrap();
        drop(store);

        let config = Config {
            storage: StorageConfig {
                sqlite: SqliteConfig {
                    path: database.clone(),
                },
                ..StorageConfig::default()
            },
            ..Config::default()
        };
        let map = load_event_type_map(&config).await.unwrap();

        let text = fs::read_to_string(fixtures().join("eve/alert.jsonl")).unwrap();
        let line = text.lines().next().unwrap();
        let event = Event::parse_line(line).unwrap();
        assert_eq!(
            sentinel_eve::classify(&event, &EventTypeMap::builtin()),
            sentinel_eve::EventType::NetworkAttack
        );
        assert_eq!(
            sentinel_eve::classify(&event, &map),
            sentinel_eve::EventType::BruteForce,
            "the SQLite row must override the built-in category mapping"
        );

        fs::remove_dir_all(&dir).unwrap();
    }
    #[tokio::test]
    async fn replay_sink_filters_self_generated_alerts() {
        use std::net::{IpAddr, Ipv4Addr};

        let text = fs::read_to_string(fixtures().join("eve/alert.jsonl")).unwrap();
        let line = text.lines().next().unwrap();
        let event = Event::parse_line(line).unwrap();
        let Some(ingest::TableRow::Alert(base)) = ingest::map_event(
            &event,
            "s",
            sentinel_eve::EventType::Other,
            Duration::zero(),
        ) else {
            panic!("fixture alert maps to AlertRow");
        };

        let make = |alert_id: u64, src: IpAddr, direction: Option<&str>| {
            let mut row = (*base).clone();
            row.alert_id = alert_id;
            row.src_ip = crate::ingest::ip_bytes(Some(src));
            let mut value: serde_json::Value = serde_json::from_str(&row.raw).unwrap();
            match direction {
                Some(direction) => {
                    value["direction"] = serde_json::Value::String(direction.to_owned());
                }
                None => {
                    if let Some(object) = value.as_object_mut() {
                        object.remove("direction");
                    }
                }
            }
            row.raw = value.to_string();
            row
        };

        let local = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let external = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        let mut sink = Sink::new(None, 10, SelfAlertFilter::from_ips([local]));
        // Local to_client and local missing-direction are dropped; external
        // to_client and local explicit to_server are retained.
        sink.write(TableRow::Alert(Box::new(make(1, local, Some("to_client")))))
            .await
            .unwrap();
        sink.write(TableRow::Alert(Box::new(make(2, local, Some("to_server")))))
            .await
            .unwrap();
        sink.write(TableRow::Alert(Box::new(make(3, local, None))))
            .await
            .unwrap();
        sink.write(TableRow::Alert(Box::new(make(
            4,
            external,
            Some("to_client"),
        ))))
        .await
        .unwrap();

        let ids: Vec<u64> = sink.alerts.iter().map(|row| row.alert_id).collect();
        assert_eq!(
            ids,
            vec![2, 4],
            "replay sink must drop self-generated alerts"
        );
    }
}
