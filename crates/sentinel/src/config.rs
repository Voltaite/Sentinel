//! Typed Sentinel configuration.
//!
//! The configuration is a TOML document with one table per concern (server,
//! sensor, capture, ingest, storage, paths, suricata, doctor). Every table is optional: a
//! missing table, or a missing key inside it, falls back to the built-in
//! defaults below, so an empty file is a valid configuration.
//!
//! Unknown keys are rejected. TOML parse errors (including an unknown key)
//! carry the line and column of the offending key, which is what `sentinel
//! config check` and `sentinel doctor` surface to operators.
//!
//! Defaults mirror [`Config::default`] and the checked-in example at
//! `config/sentinel.example.toml`; a test keeps the two from drifting.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Default listen address for the WebUI/API server.
pub const DEFAULT_BIND: &str = "127.0.0.1:8080";
/// Default sensor identifier written to ClickHouse rows.
pub const DEFAULT_SENSOR_ID: &str = "sensor-local";
/// Default capture interface.
pub const DEFAULT_INTERFACE: &str = "lo";
/// RFC 1918 networks treated as the home network unless configured otherwise.
pub const DEFAULT_HOME_NET: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
/// Default SQLite database file.
pub const DEFAULT_SQLITE_PATH: &str = "/var/lib/sentinel/sentinel.db";
/// Default ClickHouse HTTP endpoint.
pub const DEFAULT_CLICKHOUSE_URL: &str = "http://127.0.0.1:8123";
/// Default ClickHouse database.
pub const DEFAULT_CLICKHOUSE_DATABASE: &str = "sentinel";
/// Default ClickHouse user.
pub const DEFAULT_CLICKHOUSE_USER: &str = "default";
/// Default ClickHouse flush interval (PLAN.md §7.1: write every second).
pub const DEFAULT_CLICKHOUSE_FLUSH_INTERVAL_MS: u64 = 1_000;
/// Default ClickHouse flush batch size (PLAN.md §7.1: or every 10k rows).
pub const DEFAULT_CLICKHOUSE_FLUSH_MAX_ROWS: u64 = 10_000;
/// Default spool directory for batches ClickHouse could not accept.
pub const DEFAULT_SPOOL_DIR: &str = "/var/lib/sentinel/spool";
/// Default PCAP ring directory written by Suricata's `pcap-log`.
pub const DEFAULT_RING_DIR: &str = "/var/lib/sentinel/pcap/ring";
/// Default capture engine selection (`auto`: AF_XDP when usable, else AF_PACKET).
pub const DEFAULT_CAPTURE_MODE: CaptureMode = CaptureMode::Auto;
/// Default AF_PACKET thread count.
pub const DEFAULT_CAPTURE_THREADS: u32 = 2;
/// Capture in promiscuous mode by default (a TAP/SPAN port needs it).
pub const DEFAULT_CAPTURE_PROMISC: bool = true;
/// Default EVE line length cap: 1 MiB. Longer lines are discarded and counted.
pub const DEFAULT_EVE_MAX_LINE_BYTES: u64 = 1024 * 1024;
/// Default bounded queue between the EVE consumer and the ClickHouse writer.
pub const DEFAULT_INGEST_QUEUE_CAPACITY: u64 = 8192;
/// Default data directory (SQLite, spool, GeoIP, ...).
pub const DEFAULT_DATA_DIR: &str = "/var/lib/sentinel";
/// Default log directory.
pub const DEFAULT_LOG_DIR: &str = "/var/log/sentinel";
/// Default runtime directory (sockets, pid file).
pub const DEFAULT_RUN_DIR: &str = "/run/sentinel";
/// Default PCAP root (PLAN.md §7.3 places `ring/` and `flows/` below it).
pub const DEFAULT_PCAP_DIR: &str = "/var/lib/sentinel/pcap";
/// Default Suricata binary.
pub const DEFAULT_SURICATA_BINARY: &str = "/usr/bin/suricata";
/// Default EVE unix stream socket.
pub const DEFAULT_EVE_SOCKET: &str = "/run/sentinel/eve.sock";
/// Default Suricata command socket (matches `suricata.yaml`'s `unix-command`).
pub const DEFAULT_SURICATA_COMMAND_SOCKET: &str = "/var/run/suricata/suricata-command.socket";
/// Default minimum free disk space for `sentinel doctor` (10 GiB).
pub const DEFAULT_DOCTOR_MIN_FREE_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// Default minimum kernel major version (5, for eBPF/AF_XDP options).
pub const DEFAULT_REQUIRED_KERNEL_MAJOR: u32 = 5;
/// Default directory holding the offline `.mmdb` GeoIP databases.
pub const DEFAULT_GEOIP_DIR: &str = "/var/lib/sentinel/geoip";
/// GeoIP enrichment is on by default; with no database the columns stay empty.
pub const DEFAULT_GEOIP_ENABLED: bool = true;
/// Default GeoIP age threshold before the UI warns (PLAN.md §6.6: 45 days).
pub const DEFAULT_GEOIP_WARNING_DAYS: u32 = 45;
/// Rule management is opt-in: a fresh install must not start fetching feeds
/// from the internet before the operator asked for it.
pub const DEFAULT_RULES_ENABLED: bool = false;
/// Root for downloaded source copies, version directories and the `current`
/// symlink (PLAN.md §6.3).
pub const DEFAULT_RULES_DIR: &str = "/var/lib/sentinel/rules";
/// Last good raw download per source.
pub const DEFAULT_RULES_SOURCES_DIR: &str = "/var/lib/sentinel/rules/sources";
/// Scratch space for a download-and-merge run.
pub const DEFAULT_RULES_STAGING_DIR: &str = "/var/lib/sentinel/rules/staging";
/// Local override files (`disable.conf`, `enable.conf`, `modify.conf`, `*.rules`).
pub const DEFAULT_RULES_OVERRIDES_DIR: &str = "/etc/sentinel/rules/overrides";
/// Daily update time of day, in `timezone`.
pub const DEFAULT_RULES_DAILY_AT: &str = "03:00";
/// Timezone used for `daily_at`; an IANA name.
pub const DEFAULT_RULES_TIMEZONE: &str = "UTC";
/// Number of version directories to keep, including the current one.
pub const DEFAULT_RULES_MAX_VERSIONS: usize = 5;
/// Failed rules tolerated after a reload before the previous version is
/// restored. `0` means any failed rule is a failure.
pub const DEFAULT_RULES_MAX_FAILED_RULES: u32 = 0;
/// How long `suricata -T -S <candidate>` may run.
pub const DEFAULT_RULES_CHECK_TIMEOUT_MS: u64 = 120_000;
/// Upper bound of the random delay added to the daily run.
pub const DEFAULT_RULES_JITTER_SECS: u64 = 300;

/// Root configuration document.
///
/// Missing tables and keys use [`Default`]; unknown keys are an error.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// WebUI/API server settings.
    pub server: ServerConfig,
    /// Capture identity and home networks.
    pub sensor: SensorConfig,
    /// How Suricata captures packets.
    pub capture: CaptureConfig,
    /// EVE consumption and ingest queue settings.
    pub ingest: IngestConfig,
    /// Database settings.
    pub storage: StorageConfig,
    /// Filesystem locations owned by Sentinel.
    pub paths: PathsConfig,
    /// Suricata process integration.
    pub suricata: SuricataConfig,
    /// Offline GeoIP enrichment.
    pub geoip: GeoIpConfig,
    /// Rule sources, version directories and the update schedule.
    pub rules: RulesConfig,
    /// Preflight checks run by `sentinel doctor`.
    pub doctor: DoctorConfig,
}

/// WebUI/API listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    /// `host:port` to bind, e.g. `127.0.0.1:8080`.
    pub bind: String,
    /// Optional directory with the built WebUI. When absent (or when the
    /// directory is missing at runtime) the server falls back to the embedded
    /// assets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_root: Option<PathBuf>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND.to_owned(),
            web_root: None,
        }
    }
}

/// Sensor identity and the networks considered local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SensorConfig {
    /// Sensor identifier stored with every ClickHouse row.
    pub id: String,
    /// Capture interface.
    pub interface: String,
    /// CIDR list treated as the home network for direction/asset enrichment.
    pub home_net: Vec<String>,
}

impl Default for SensorConfig {
    fn default() -> Self {
        Self {
            id: DEFAULT_SENSOR_ID.to_owned(),
            interface: DEFAULT_INTERFACE.to_owned(),
            home_net: DEFAULT_HOME_NET.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

/// Packet capture engine. `auto` prefers AF_XDP and falls back to AF_PACKET.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureMode {
    /// Try AF_XDP first, use AF_PACKET when the host or interface lacks it.
    #[default]
    Auto,
    /// Force AF_XDP; the capture process fails when it is unusable.
    AfXdp,
    /// Force AF_PACKET (available on every Linux host).
    AfPacket,
}

impl CaptureMode {
    /// Stable name used in logs, the API and `suricata-dev.sh`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            CaptureMode::Auto => "auto",
            CaptureMode::AfXdp => "af-xdp",
            CaptureMode::AfPacket => "af-packet",
        }
    }
}

impl std::fmt::Display for CaptureMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// How Suricata captures packets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureConfig {
    /// Interface Suricata listens on. `None` uses `sensor.interface`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Engine selection; see [`CaptureMode`].
    pub mode: CaptureMode,
    /// AF_PACKET threads (one queue/thread per value).
    pub threads: u32,
    /// Put the interface into promiscuous mode.
    pub promisc: bool,
    /// Suricata `pcap-log` ring directory for alert-triggered captures.
    pub ring_dir: PathBuf,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            interface: None,
            mode: DEFAULT_CAPTURE_MODE,
            threads: DEFAULT_CAPTURE_THREADS,
            promisc: DEFAULT_CAPTURE_PROMISC,
            ring_dir: PathBuf::from(DEFAULT_RING_DIR),
        }
    }
}

/// EVE consumption settings for the resident pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct IngestConfig {
    /// Longest EVE line accepted, in bytes. Longer lines are dropped and
    /// counted instead of being buffered (protects against a malformed record
    /// exhausting memory).
    pub eve_max_line_bytes: u64,
    /// Bounded queue between the EVE consumer and the ClickHouse writer.
    pub queue_capacity: u64,
}

impl Default for IngestConfig {
    fn default() -> Self {
        Self {
            eve_max_line_bytes: DEFAULT_EVE_MAX_LINE_BYTES,
            queue_capacity: DEFAULT_INGEST_QUEUE_CAPACITY,
        }
    }
}

/// Database settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    /// SQLite database.
    pub sqlite: SqliteConfig,
    /// ClickHouse database.
    pub clickhouse: ClickHouseConfig,
}

/// SQLite database location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SqliteConfig {
    /// Database file; the parent directory is created on connect.
    pub path: PathBuf,
}

impl Default for SqliteConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from(DEFAULT_SQLITE_PATH),
        }
    }
}

/// ClickHouse connection and batching settings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct ClickHouseConfig {
    /// HTTP endpoint, e.g. `http://127.0.0.1:8123`.
    pub url: String,
    /// Database name. Restricted to `[A-Za-z0-9_]` so it can be interpolated
    /// into DDL by the migration runner.
    pub database: String,
    /// HTTP user.
    pub user: String,
    /// HTTP password; the empty string means no password.
    pub password: String,
    /// Flush the write queue at least this often.
    pub flush_interval_ms: u64,
    /// Flush the write queue once it holds this many rows.
    pub flush_max_rows: u64,
    /// Directory for batches ClickHouse could not accept. Files are replayed
    /// automatically once the server answers again.
    pub spool_dir: PathBuf,
}

impl Default for ClickHouseConfig {
    fn default() -> Self {
        Self {
            url: DEFAULT_CLICKHOUSE_URL.to_owned(),
            database: DEFAULT_CLICKHOUSE_DATABASE.to_owned(),
            user: DEFAULT_CLICKHOUSE_USER.to_owned(),
            password: String::new(),
            flush_interval_ms: DEFAULT_CLICKHOUSE_FLUSH_INTERVAL_MS,
            flush_max_rows: DEFAULT_CLICKHOUSE_FLUSH_MAX_ROWS,
            spool_dir: PathBuf::from(DEFAULT_SPOOL_DIR),
        }
    }
}

impl ClickHouseConfig {
    /// URL safe to print: any `user:password@` authority is stripped. Logs and
    /// `sentinel doctor` use this so credentials never reach the terminal.
    #[must_use]
    pub fn display_url(&self) -> String {
        redact_userinfo(&self.url)
    }
}

/// The password is redacted so a `{:?}` of the configuration never leaks it.
impl std::fmt::Debug for ClickHouseConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClickHouseConfig")
            .field("url", &redact_userinfo(&self.url))
            .field("database", &self.database)
            .field("user", &self.user)
            .field("password", &"***")
            .field("flush_interval_ms", &self.flush_interval_ms)
            .field("flush_max_rows", &self.flush_max_rows)
            .field("spool_dir", &self.spool_dir)
            .finish()
    }
}

/// Remove a `user:password@` (or `user@`) authority from `url`.
fn redact_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    match authority.rsplit_once('@') {
        Some((_, host)) => format!("{scheme}://{host}{}", &rest[authority_end..]),
        None => url.to_owned(),
    }
}

/// Whether the URL's authority carries `user[:password]@`.
fn url_has_userinfo(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..authority_end].contains('@')
}

/// Filesystem layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct PathsConfig {
    /// Data root (SQLite, spool).
    pub data_dir: PathBuf,
    /// Log root.
    pub log_dir: PathBuf,
    /// Runtime root (sockets, pid file).
    pub run_dir: PathBuf,
    /// PCAP root; `ring/`, `flows/` and `tmp/` live below it.
    pub pcap_dir: PathBuf,
}

impl Default for PathsConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            log_dir: PathBuf::from(DEFAULT_LOG_DIR),
            run_dir: PathBuf::from(DEFAULT_RUN_DIR),
            pcap_dir: PathBuf::from(DEFAULT_PCAP_DIR),
        }
    }
}

/// Suricata process integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SuricataConfig {
    /// Suricata binary.
    pub binary: PathBuf,
    /// Unix stream socket Suricata writes EVE JSON to.
    pub eve_socket: PathBuf,
    /// Suricata's command socket (`unix-command` in `suricata.yaml`), used to
    /// trigger `ruleset-reload-rules` and read `ruleset-stats`.
    pub command_socket: PathBuf,
    /// Optional `suricata.yaml` passed to `suricata -T`. Without it the
    /// binary's default configuration is used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_path: Option<PathBuf>,
    /// Optional command used to reload rules (e.g. `suricatasc -c reload-rules`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reload_command: Option<String>,
}

impl Default for SuricataConfig {
    fn default() -> Self {
        Self {
            binary: PathBuf::from(DEFAULT_SURICATA_BINARY),
            eve_socket: PathBuf::from(DEFAULT_EVE_SOCKET),
            command_socket: PathBuf::from(DEFAULT_SURICATA_COMMAND_SOCKET),
            config_path: None,
            reload_command: None,
        }
    }
}

/// Offline GeoIP databases (PLAN.md §6.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct GeoIpConfig {
    /// Directory searched for `*.mmdb` files; the newest city and ASN
    /// databases are loaded.
    pub dir: PathBuf,
    /// When false, country/ASN columns stay empty and nothing is loaded.
    pub enabled: bool,
    /// Warn once the newest database is older than this many days.
    pub warning_days: u32,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from(DEFAULT_GEOIP_DIR),
            enabled: DEFAULT_GEOIP_ENABLED,
            warning_days: DEFAULT_GEOIP_WARNING_DAYS,
        }
    }
}

/// Rule source management (PLAN.md §6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RulesConfig {
    /// Start the daily update task inside `sentinel serve` and let
    /// `sentinel rules update` download sources. Manual commands still work
    /// when this is false.
    pub enabled: bool,
    /// Last good raw download, one file per source.
    pub sources_dir: PathBuf,
    /// Root holding `versions/` and the `current` symlink.
    pub rules_dir: PathBuf,
    /// Scratch directory for one update run; emptied after use.
    pub staging_dir: PathBuf,
    /// Local `disable.conf`, `enable.conf`, `modify.conf` and `*.rules`.
    pub overrides_dir: PathBuf,
    /// Local time of the daily update, `HH:MM`.
    pub daily_at: String,
    /// IANA timezone for `daily_at`, e.g. `UTC` or `Asia/Shanghai`.
    pub timezone: String,
    /// Version directories kept, including the current one (PLAN.md: 5).
    pub max_versions: usize,
    /// Failed rules tolerated after a reload before rolling back; `0` means
    /// any failed rule rolls back.
    pub max_failed_rules: u32,
    /// Timeout for `suricata -T -S <candidate>`.
    pub check_timeout_ms: u64,
    /// Upper bound of the random delay added to the daily run, in seconds.
    pub jitter_secs: u64,
    /// The fixed source list (four by default).
    pub sources: Vec<RuleSourceConfig>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_RULES_ENABLED,
            sources_dir: PathBuf::from(DEFAULT_RULES_SOURCES_DIR),
            rules_dir: PathBuf::from(DEFAULT_RULES_DIR),
            staging_dir: PathBuf::from(DEFAULT_RULES_STAGING_DIR),
            overrides_dir: PathBuf::from(DEFAULT_RULES_OVERRIDES_DIR),
            daily_at: DEFAULT_RULES_DAILY_AT.to_owned(),
            timezone: DEFAULT_RULES_TIMEZONE.to_owned(),
            max_versions: DEFAULT_RULES_MAX_VERSIONS,
            max_failed_rules: DEFAULT_RULES_MAX_FAILED_RULES,
            check_timeout_ms: DEFAULT_RULES_CHECK_TIMEOUT_MS,
            jitter_secs: DEFAULT_RULES_JITTER_SECS,
            sources: default_rule_sources(),
        }
    }
}

/// One configured rule source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RuleSourceConfig {
    /// Stable name stored in `rule_sids.source` and `rule_sources.source`.
    pub name: String,
    /// Download URL. `https://` is expected; `http://` is accepted for a
    /// local mirror.
    pub url: String,
    /// Whether the update includes this source.
    pub enabled: bool,
    /// How the downloaded bytes are interpreted.
    pub format: RuleSourceFormat,
}

impl Default for RuleSourceConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            enabled: true,
            format: RuleSourceFormat::Rules,
        }
    }
}

/// The four supported payload shapes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RuleSourceFormat {
    /// Plain Suricata rule file.
    #[default]
    Rules,
    /// `.tar.gz` archive; every `*.rules` file inside is loaded.
    #[serde(rename = "tar.gz")]
    TarGz,
    /// Feodo Tracker CSV export (`first_seen,dst_ip,dst_port,...`), converted
    /// to `alert ip` rules with generated, stable SIDs.
    FeodoCsv,
}

impl RuleSourceFormat {
    /// Text used in configuration and status output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RuleSourceFormat::Rules => "rules",
            RuleSourceFormat::TarGz => "tar.gz",
            RuleSourceFormat::FeodoCsv => "feodo-csv",
        }
    }
}

/// The built-in source list: ET Open plus three abuse.ch feeds (PLAN.md §6.3).
#[must_use]
pub fn default_rule_sources() -> Vec<RuleSourceConfig> {
    vec![
        RuleSourceConfig {
            name: "et/open".to_owned(),
            url: "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz"
                .to_owned(),
            enabled: true,
            format: RuleSourceFormat::TarGz,
        },
        RuleSourceConfig {
            name: "abuse.ch/feodotracker".to_owned(),
            url: "https://feodotracker.abuse.ch/downloads/ipblocklist.csv".to_owned(),
            enabled: true,
            format: RuleSourceFormat::FeodoCsv,
        },
        RuleSourceConfig {
            name: "abuse.ch/urlhaus".to_owned(),
            // The legacy export answers 410 since 2026-10-21; abuse.ch now
            // requires an Auth-Key. Replace this URL when a key is available.
            url: "https://urlhaus.abuse.ch/downloads/rules/".to_owned(),
            enabled: true,
            format: RuleSourceFormat::Rules,
        },
        RuleSourceConfig {
            name: "abuse.ch/sslbl-ja3".to_owned(),
            url: "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.rules".to_owned(),
            enabled: true,
            format: RuleSourceFormat::Rules,
        },
    ]
}

/// `sentinel doctor` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DoctorConfig {
    /// Minimum free space on the data filesystem, in bytes.
    pub min_free_bytes: u64,
    /// Minimum kernel major version.
    pub required_kernel_major: u32,
    /// Per-check switches.
    pub checks: DoctorChecks,
}

impl Default for DoctorConfig {
    fn default() -> Self {
        Self {
            min_free_bytes: DEFAULT_DOCTOR_MIN_FREE_BYTES,
            required_kernel_major: DEFAULT_REQUIRED_KERNEL_MAJOR,
            checks: DoctorChecks::default(),
        }
    }
}

/// Individual `sentinel doctor` checks; all enabled by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct DoctorChecks {
    /// Kernel version is at least `doctor.required_kernel_major`.
    pub kernel_version: bool,
    /// The capture interface exists and is up.
    pub interfaces: bool,
    /// Capture engine (AF_XDP availability) and interface readiness.
    pub capture: bool,
    /// Suricata binary exists and passes `--build-info`.
    pub suricata: bool,
    /// ClickHouse answers a ping.
    pub clickhouse: bool,
    /// Free disk space is above `doctor.min_free_bytes`.
    pub disk_space: bool,
    /// The process can write the configured directories/socket.
    pub permissions: bool,
    /// Configured paths exist or can be created.
    pub paths: bool,
}

impl Default for DoctorChecks {
    fn default() -> Self {
        Self {
            kernel_version: true,
            interfaces: true,
            capture: true,
            suricata: true,
            clickhouse: true,
            disk_space: true,
            permissions: true,
            paths: true,
        }
    }
}

/// Configuration failure, split by stage so callers can react differently.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("failed to read configuration file {path}: {source}")]
    Io {
        /// Path that was read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// TOML was malformed or contained an unknown key.
    #[error("failed to parse TOML from {origin}: {source}")]
    Parse {
        /// File path or a placeholder such as `<inline TOML>`.
        origin: String,
        /// Parser error with line/column and the offending key.
        #[source]
        source: toml::de::Error,
    },
    /// TOML was well formed but semantically invalid.
    #[error("invalid configuration: {0}")]
    Validation(String),
    /// The configuration could not be serialised back to TOML.
    #[error("failed to serialize configuration to TOML: {0}")]
    Serialize(String),
}

impl Config {
    /// Load and validate a configuration file.
    ///
    /// Missing keys use the defaults, so a partial file is valid. Read errors
    /// become [`ConfigError::Io`], TOML errors [`ConfigError::Parse`] and
    /// semantic errors [`ConfigError::Validation`].
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_with_origin(&text, &path.display().to_string())
    }

    /// Parse and validate an inline TOML document.
    pub fn from_toml_str(s: &str) -> Result<Self, ConfigError> {
        Self::from_toml_with_origin(s, "<inline TOML>")
    }

    /// Render the configuration back to TOML.
    ///
    /// Optional keys that are `None` are omitted, so the output can be fed
    /// back into [`Config::from_toml_str`].
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|err| ConfigError::Serialize(err.to_string()))
    }

    /// JSON Schema (draft 2020-12) describing the TOML document.
    ///
    /// Useful for editor completion and for documenting the file format.
    pub fn json_schema() -> serde_json::Value {
        serde_json::to_value(schemars::schema_for!(Config))
            .expect("configuration schema is always serialisable to JSON")
    }

    /// Check semantic constraints that TOML cannot express.
    ///
    /// Called by [`Config::load`] and [`Config::from_toml_str`]; exposed for
    /// callers that build a [`Config`] programmatically.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut problems: Vec<String> = Vec::new();

        if self.server.bind.parse::<SocketAddr>().is_err() {
            problems.push(format!(
                "server.bind: {:?} is not a host:port socket address",
                self.server.bind
            ));
        }

        if self.sensor.id.trim().is_empty() {
            problems.push("sensor.id: must not be empty".to_owned());
        }
        if self.sensor.interface.trim().is_empty() {
            problems.push("sensor.interface: must not be empty".to_owned());
        }
        if self
            .capture
            .interface
            .as_deref()
            .is_some_and(|iface| iface.trim().is_empty())
        {
            problems.push("capture.interface: must not be empty when set".to_owned());
        }
        if self.capture.threads == 0 {
            problems.push("capture.threads: must be greater than 0".to_owned());
        }
        if self.capture.ring_dir.as_os_str().is_empty() {
            problems.push("capture.ring_dir: must not be empty".to_owned());
        }
        if self.ingest.eve_max_line_bytes == 0 {
            problems.push("ingest.eve_max_line_bytes: must be greater than 0".to_owned());
        }
        if self.ingest.queue_capacity == 0 {
            problems.push("ingest.queue_capacity: must be greater than 0".to_owned());
        }
        for (index, cidr) in self.sensor.home_net.iter().enumerate() {
            if !is_cidr(cidr) {
                problems.push(format!(
                    "sensor.home_net[{index}]: {cidr:?} is not a CIDR network"
                ));
            }
        }

        if self.storage.sqlite.path.as_os_str().is_empty() {
            problems.push("storage.sqlite.path: must not be empty".to_owned());
        }

        if !(self.storage.clickhouse.url.starts_with("http://")
            || self.storage.clickhouse.url.starts_with("https://"))
        {
            problems.push(format!(
                "storage.clickhouse.url: {:?} must start with http:// or https://",
                self.storage.clickhouse.url
            ));
        }
        if url_has_userinfo(&self.storage.clickhouse.url) {
            problems.push(
                "storage.clickhouse.url: must not embed credentials; set \
                 storage.clickhouse.user and storage.clickhouse.password instead"
                    .to_owned(),
            );
        }
        let database = &self.storage.clickhouse.database;
        if database.is_empty()
            || !database
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            problems.push(format!(
                "storage.clickhouse.database: {database:?} must be non-empty and use only A-Z, a-z, 0-9 or _"
            ));
        }
        if self.storage.clickhouse.user.trim().is_empty() {
            problems.push("storage.clickhouse.user: must not be empty".to_owned());
        }
        if self.storage.clickhouse.flush_interval_ms == 0 {
            problems
                .push("storage.clickhouse.flush_interval_ms: must be greater than 0".to_owned());
        }
        if self.storage.clickhouse.flush_max_rows == 0 {
            problems.push("storage.clickhouse.flush_max_rows: must be greater than 0".to_owned());
        }
        if self.storage.clickhouse.spool_dir.as_os_str().is_empty() {
            problems.push("storage.clickhouse.spool_dir: must not be empty".to_owned());
        }

        for (name, path) in [
            ("paths.data_dir", &self.paths.data_dir),
            ("paths.log_dir", &self.paths.log_dir),
            ("paths.run_dir", &self.paths.run_dir),
            ("paths.pcap_dir", &self.paths.pcap_dir),
        ] {
            if path.as_os_str().is_empty() {
                problems.push(format!("{name}: must not be empty"));
            }
        }

        if self.suricata.binary.as_os_str().is_empty() {
            problems.push("suricata.binary: must not be empty".to_owned());
        }
        if self.suricata.eve_socket.as_os_str().is_empty() {
            problems.push("suricata.eve_socket: must not be empty".to_owned());
        }

        if self.geoip.dir.as_os_str().is_empty() {
            problems.push("geoip.dir: must not be empty".to_owned());
        }
        if self.geoip.warning_days == 0 {
            problems.push("geoip.warning_days: must be greater than 0".to_owned());
        }

        for (name, path) in [
            ("rules.sources_dir", &self.rules.sources_dir),
            ("rules.rules_dir", &self.rules.rules_dir),
            ("rules.staging_dir", &self.rules.staging_dir),
            ("rules.overrides_dir", &self.rules.overrides_dir),
        ] {
            if path.as_os_str().is_empty() {
                problems.push(format!("{name}: must not be empty"));
            }
        }
        if parse_time_of_day(&self.rules.daily_at).is_none() {
            problems.push(format!(
                "rules.daily_at: {:?} must be a 24-hour HH:MM time",
                self.rules.daily_at
            ));
        }
        if self.rules.timezone.parse::<chrono_tz::Tz>().is_err() {
            problems.push(format!(
                "rules.timezone: {:?} is not an IANA timezone name",
                self.rules.timezone
            ));
        }
        if self.rules.max_versions < 2 {
            problems.push("rules.max_versions: must be at least 2 to allow rollback".to_owned());
        }
        if self.rules.check_timeout_ms == 0 {
            problems.push("rules.check_timeout_ms: must be greater than 0".to_owned());
        }
        let mut seen_sources = std::collections::HashSet::new();
        for (index, source) in self.rules.sources.iter().enumerate() {
            if source.name.trim().is_empty() {
                problems.push(format!("rules.sources[{index}].name: must not be empty"));
            } else if !seen_sources.insert(source.name.as_str()) {
                problems.push(format!(
                    "rules.sources[{index}].name: {:?} is used by another source",
                    source.name
                ));
            }
            if !(source.url.starts_with("https://") || source.url.starts_with("http://")) {
                problems.push(format!(
                    "rules.sources[{index}].url: {:?} must start with https:// or http://",
                    source.url
                ));
            }
        }

        if self.doctor.required_kernel_major == 0 {
            problems.push("doctor.required_kernel_major: must be greater than 0".to_owned());
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(problems.join("; ")))
        }
    }

    /// Interface Suricata should capture on: `capture.interface` when set,
    /// otherwise `sensor.interface`.
    #[must_use]
    pub fn capture_interface(&self) -> &str {
        self.capture
            .interface
            .as_deref()
            .unwrap_or(&self.sensor.interface)
    }

    fn from_toml_with_origin(s: &str, origin: &str) -> Result<Self, ConfigError> {
        let config: Config = toml::from_str(s).map_err(|source| ConfigError::Parse {
            origin: origin.to_owned(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }
}

/// Parse `HH:MM` in 24-hour form. Returns seconds since midnight.
#[must_use]
pub fn parse_time_of_day(value: &str) -> Option<u32> {
    let (hour, minute) = value.split_once(':')?;
    if hour.len() != 2 || minute.len() != 2 {
        return None;
    }
    let hour: u32 = hour.parse().ok()?;
    let minute: u32 = minute.parse().ok()?;
    if hour > 23 || minute > 59 {
        return None;
    }
    Some(hour * 3600 + minute * 60)
}

/// Whether `value` looks like `address/prefix` with a prefix valid for the
/// address family. This is deliberately local: the only consumer today is
/// configuration validation, and it avoids pulling in an extra crate.
fn is_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => prefix <= 32,
        Ok(IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example file must stay byte-for-byte equivalent, semantically, to
    /// the built-in defaults; otherwise docs and code drift.
    #[test]
    fn example_file_matches_defaults() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/sentinel.example.toml");
        let config = Config::load(&path).expect("example configuration must load");
        assert_eq!(config, Config::default());
    }

    #[test]
    fn defaults_are_well_formed() {
        Config::default()
            .validate()
            .expect("built-in defaults must validate");
        assert_eq!(Config::default().sensor.home_net.len(), 3);
        assert_eq!(Config::default().storage.clickhouse.flush_max_rows, 10_000);
    }

    #[test]
    fn empty_document_uses_defaults() {
        assert_eq!(Config::from_toml_str("").unwrap(), Config::default());
    }

    #[test]
    fn partial_document_keeps_section_defaults() {
        let config = Config::from_toml_str("[sensor]\nid = \"edge-1\"\n").unwrap();
        assert_eq!(config.sensor.id, "edge-1");
        assert_eq!(config.sensor.interface, DEFAULT_INTERFACE);
        assert_eq!(config.storage, StorageConfig::default());
        assert_eq!(config.capture, CaptureConfig::default());
        assert_eq!(config.ingest, IngestConfig::default());
    }

    #[test]
    fn capture_mode_parses_every_spelling() {
        for (text, expected) in [
            ("auto", CaptureMode::Auto),
            ("af-xdp", CaptureMode::AfXdp),
            ("af-packet", CaptureMode::AfPacket),
        ] {
            let config = Config::from_toml_str(&format!("[capture]\nmode = \"{text}\"\n")).unwrap();
            assert_eq!(config.capture.mode, expected);
            assert_eq!(expected.as_str(), text);
        }
        assert!(Config::from_toml_str("[capture]\nmode = \"xdp\"\n").is_err());
    }

    #[test]
    fn capture_interface_falls_back_to_the_sensor_interface() {
        let mut config = Config::default();
        assert_eq!(config.capture_interface(), DEFAULT_INTERFACE);
        config.sensor.interface = "eth0".to_owned();
        assert_eq!(config.capture_interface(), "eth0");
        config.capture.interface = Some("ens3".to_owned());
        assert_eq!(config.capture_interface(), "ens3");
    }

    #[test]
    fn new_capture_and_ingest_values_are_validated() {
        let err = Config::from_toml_str("[capture]\nthreads = 0\n").unwrap_err();
        assert!(err.to_string().contains("capture.threads"), "{err}");

        let err = Config::from_toml_str("[ingest]\nqueue_capacity = 0\n").unwrap_err();
        assert!(err.to_string().contains("ingest.queue_capacity"), "{err}");

        let err = Config::from_toml_str("[ingest]\neve_max_line_bytes = 0\n").unwrap_err();
        assert!(
            err.to_string().contains("ingest.eve_max_line_bytes"),
            "{err}"
        );

        let err = Config::from_toml_str("[storage.clickhouse]\nspool_dir = \"\"\n").unwrap_err();
        assert!(err.to_string().contains("spool_dir"), "{err}");
    }

    #[test]
    fn geoip_values_are_validated() {
        let err = Config::from_toml_str("[geoip]\ndir = \"\"\n").unwrap_err();
        assert!(matches!(err, ConfigError::Validation(_)), "{err:?}");
        assert!(err.to_string().contains("geoip.dir"), "{err}");

        let err = Config::from_toml_str("[geoip]\nwarning_days = 0\n").unwrap_err();
        assert!(matches!(err, ConfigError::Validation(_)), "{err:?}");
        assert!(err.to_string().contains("geoip.warning_days"), "{err}");

        // A partial section keeps the other defaults.
        let config = Config::from_toml_str("[geoip]\nwarning_days = 30\n").unwrap();
        assert_eq!(config.geoip.warning_days, 30);
        assert_eq!(config.geoip.dir, PathBuf::from(DEFAULT_GEOIP_DIR));
        assert!(config.geoip.enabled);
    }

    #[test]
    fn rules_values_are_validated() {
        let err = Config::from_toml_str("[rules]\ndaily_at = \"25:00\"\n").unwrap_err();
        assert!(err.to_string().contains("rules.daily_at"), "{err}");

        let err = Config::from_toml_str("[rules]\ntimezone = \"Mars/Olympus\"\n").unwrap_err();
        assert!(err.to_string().contains("rules.timezone"), "{err}");

        let err = Config::from_toml_str("[rules]\nmax_versions = 1\n").unwrap_err();
        assert!(err.to_string().contains("rules.max_versions"), "{err}");

        let config = Config::from_toml_str(
            "[[rules.sources]]\nname = \"a\"\nurl = \"https://example.test/a.rules\"\n\
             [[rules.sources]]\nname = \"a\"\nurl = \"https://example.test/b.rules\"\n",
        )
        .unwrap_err();
        assert!(
            config.to_string().contains("rules.sources[1].name"),
            "{config}"
        );

        let config = Config::from_toml_str("[rules]\ndaily_at = \"03:30\"\n").unwrap();
        assert_eq!(config.rules.daily_at, "03:30");
        // A partial table keeps the four built-in sources.
        assert_eq!(config.rules.sources.len(), 4);
        assert_eq!(config.rules.sources[0].format, RuleSourceFormat::TarGz);
        assert_eq!(config.rules.sources[1].format, RuleSourceFormat::FeodoCsv);
    }

    #[test]
    fn time_of_day_parser_accepts_only_hh_mm() {
        assert_eq!(parse_time_of_day("03:00"), Some(10_800));
        assert_eq!(parse_time_of_day("23:59"), Some(86_340));
        assert_eq!(parse_time_of_day("24:00"), None);
        assert_eq!(parse_time_of_day("3:00"), None);
        assert_eq!(parse_time_of_day("03:60"), None);
        assert_eq!(parse_time_of_day("nope"), None);
    }

    #[test]
    fn unknown_key_is_reported_with_its_name() {
        let err =
            Config::from_toml_str("[server]\nbind = \"127.0.0.1:8080\"\nbonud = 1\n").unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }), "{err:?}");
        let message = err.to_string();
        assert!(message.contains("bonud"), "{message}");
        assert!(message.contains("<inline TOML>"), "{message}");
    }

    #[test]
    fn unknown_section_is_rejected() {
        let err = Config::from_toml_str("[suricataa]\nbinary = \"/bin/true\"\n").unwrap_err();
        assert!(err.to_string().contains("suricataa"), "{err}");
    }

    #[test]
    fn invalid_values_fail_validation() {
        let err = Config::from_toml_str("[sensor]\nhome_net = [\"10.0.0.0/33\"]\n").unwrap_err();
        assert!(matches!(err, ConfigError::Validation(_)), "{err:?}");
        assert!(err.to_string().contains("home_net[0]"), "{err}");

        let err =
            Config::from_toml_str("[storage.clickhouse]\ndatabase = \"bad-name\"\n").unwrap_err();
        assert!(err.to_string().contains("database"), "{err}");
    }

    #[test]
    fn missing_file_is_an_io_error() {
        let err = Config::load(Path::new("/nonexistent/sentinel/does-not-exist.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Io { .. }), "{err:?}");
    }

    #[test]
    fn toml_round_trip_preserves_values() {
        let config = Config::default();
        let encoded = config.to_toml_string().unwrap();
        let decoded = Config::from_toml_str(&encoded).unwrap();
        assert_eq!(config, decoded);
    }

    #[test]
    fn optional_keys_are_omitted_round_trip() {
        let config = Config::default();
        let encoded = config.to_toml_string().unwrap();
        assert!(!encoded.contains("web_root"), "{encoded}");
        assert!(!encoded.contains("reload_command"), "{encoded}");
        assert!(encoded.contains("[storage.clickhouse]"), "{encoded}");
    }

    #[test]
    fn debug_redacts_the_password_and_display_url_strips_userinfo() {
        let config = ClickHouseConfig {
            url: "http://alice:s3cret@127.0.0.1:8123".to_owned(),
            password: "s3cret".to_owned(),
            ..ClickHouseConfig::default()
        };

        let debug = format!("{config:?}");
        assert!(debug.contains("***"), "{debug}");
        assert!(!debug.contains("s3cret"), "{debug}");

        assert_eq!(config.display_url(), "http://127.0.0.1:8123");
        assert_eq!(
            redact_userinfo("http://127.0.0.1:8123"),
            "http://127.0.0.1:8123"
        );
        assert_eq!(
            redact_userinfo("https://user@example.test:8443/db?x=1"),
            "https://example.test:8443/db?x=1"
        );
    }

    #[test]
    fn credentials_in_the_clickhouse_url_are_rejected() {
        let err = Config::from_toml_str(
            "[storage.clickhouse]\nurl = \"http://alice:secret@127.0.0.1:8123\"\n",
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Validation(_)), "{err:?}");
        assert!(
            err.to_string().contains("must not embed credentials"),
            "{err}"
        );

        let err = Config::from_toml_str("[storage.clickhouse]\nurl = \"http://user@host:8123\"\n")
            .unwrap_err();
        assert!(
            err.to_string().contains("must not embed credentials"),
            "{err}"
        );
    }

    #[test]
    fn schema_is_valid_json_with_title() {
        let schema = Config::json_schema();
        assert!(
            schema
                .get("title")
                .and_then(|title| title.as_str())
                .is_some()
        );
        assert_eq!(schema["type"], "object");
        // The document round-trips through JSON, which is what the WebUI and
        // editor integrations consume.
        let text = serde_json::to_string(&schema).unwrap();
        let reparsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(reparsed, schema);
        assert!(schema["properties"].get("storage").is_some());
    }
}
