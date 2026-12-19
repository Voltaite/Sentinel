//! Host and dependency observability shared by `sentinel sensor status` and
//! `/api/v1/sensor` (PLAN.md §6.12).
//!
//! The CLI runs on an operations host without a live `serve` process, so it
//! collects the same facts from the filesystem, `df -Pk`, SQLite, the rules
//! status file and ClickHouse where available. Every dependency failure is
//! reported as `degraded`/unavailable instead of aborting the command.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tokio::time::timeout;
use utoipa::ToSchema;

use crate::config::{Config, GeoIpConfig};
use crate::enrich::geoip::{GeoIpStatus, read_status};
use crate::rules::{self, RuleStatus};
use crate::store::ClickHouseStore;
use crate::timefmt::format_rfc3339_or_original;

/// Tables whose absence means the API schema was never migrated (same
/// contract as `/api/v1/health`).
pub const REQUIRED_TABLES: [&str; 6] = ["alerts", "flows", "dns", "tls", "http", "pcap"];
/// `sensor_stats` is queried by `sentinel sensor status` and must exist in
/// addition to the six `/health` tables for that report to be usable.
pub const SENSOR_STATS_TABLE: &str = "sensor_stats";
/// No events for this many seconds raises the `no_events` alert.
pub const NO_EVENTS_ALERT_SECS: i64 = 600;
/// Disk usage at or above this ratio raises the `disk_high` alert when
/// `pcap.disk_high_watermark` is not usable.
pub const DEFAULT_DISK_ALERT_RATIO: f64 = 0.80;
/// `IFF_UP` from `net/if.h`.
pub const IFF_UP: u64 = 0x1;
/// `IFF_PROMISC` from `net/if.h`.
pub const IFF_PROMISC: u64 = 0x100;
/// How long the CLI waits for a ClickHouse ping.
const PING_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the CLI waits for one ClickHouse status query.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long `/api/v1/sensor` waits for a blocking host/rules read.
const BLOCKING_TIMEOUT: Duration = Duration::from_secs(2);
/// How long `/api/v1/sensor` waits for the GeoIP SQLite query.
const GEOIP_TIMEOUT: Duration = Duration::from_secs(2);

/// Free/used bytes from `df -Pk` (1024-byte blocks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskUsage {
    /// Filesystem size.
    pub total_bytes: u64,
    /// Bytes in use.
    pub used_bytes: u64,
    /// Bytes available to unprivileged users.
    pub available_bytes: u64,
}

impl DiskUsage {
    /// Used fraction in `0.0..=1.0`; `0.0` when the total is unknown.
    #[must_use]
    pub fn ratio(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            self.used_bytes as f64 / self.total_bytes as f64
        }
    }

    /// Used percentage in `0.0..=100.0`.
    #[must_use]
    pub fn used_percent(&self) -> f64 {
        self.ratio() * 100.0
    }
}

/// One `df -Pk` sample: filesystem identity plus the usage numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskSample {
    /// Filesystem column of `df -Pk` (used to deduplicate targets on one fs).
    pub filesystem: Option<String>,
    /// Usage numbers.
    pub usage: DiskUsage,
}

/// `df -Pk` for the filesystem holding `path`.
///
/// A path that does not exist yet is resolved to its nearest existing
/// ancestor, which is the filesystem it will be created on.
///
/// # Errors
///
/// Returns an error when `df` fails or its POSIX output cannot be parsed.
pub fn disk_sample(path: &Path) -> Result<DiskSample> {
    let target = nearest_existing_ancestor(path)
        .ok_or_else(|| anyhow!("no existing ancestor of {}", path.display()))?;
    let output = Command::new("df")
        .arg("-Pk")
        .arg("--")
        .arg(target)
        .output()
        .context("failed to run df")?;
    if !output.status.success() {
        bail!(
            "df -Pk -- {} failed ({}): {}",
            target.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_df_sample(&text).ok_or_else(|| anyhow!("cannot parse df -Pk output: {text:?}"))
}

/// Free/used bytes for the filesystem holding `path`.
pub fn disk_usage(path: &Path) -> Result<DiskUsage> {
    disk_sample(path).map(|sample| sample.usage)
}

/// Parse POSIX `df -Pk` output (columns: filesystem, total, used, available).
#[must_use]
pub fn parse_df(text: &str) -> Option<DiskUsage> {
    parse_df_sample(text).map(|sample| sample.usage)
}

fn parse_df_sample(text: &str) -> Option<DiskSample> {
    let line = text.lines().filter(|line| !line.trim().is_empty()).nth(1)?;
    let fields: Vec<&str> = line.split_whitespace().collect();
    let total = fields.get(1)?.parse::<u64>().ok()?;
    let used = fields.get(2)?.parse::<u64>().ok()?;
    let available = fields.get(3)?.parse::<u64>().ok()?;
    let filesystem = fields
        .first()
        .filter(|value| !value.is_empty())
        .map(|value| (*value).to_owned());
    Some(DiskSample {
        filesystem,
        usage: DiskUsage {
            total_bytes: total.saturating_mul(1024),
            used_bytes: used.saturating_mul(1024),
            available_bytes: available.saturating_mul(1024),
        },
    })
}

fn nearest_existing_ancestor(path: &Path) -> Option<&Path> {
    path.ancestors().find(|candidate| candidate.exists())
}

/// Used filesystem target shared by CLI and `/api/v1/sensor`.
///
/// `paths.data_dir`, `pcap.flows_dir` and the resolved `pcap.ring_dir`
/// (`pcap.ring_dir` or `capture.ring_dir`) are sampled; targets on the same
/// `df` filesystem are merged into one entry whose `paths` lists every
/// configured path on that filesystem.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DiskTargetStatus {
    /// Configured paths measured on this filesystem.
    pub paths: Vec<String>,
    /// `df -Pk` filesystem column, when available.
    pub filesystem: Option<String>,
    /// Filesystem size in bytes.
    pub total_bytes: Option<u64>,
    /// Bytes in use.
    pub used_bytes: Option<u64>,
    /// Bytes available.
    pub free_bytes: Option<u64>,
    /// Used percentage in `0..=100`.
    pub used_percent: Option<f64>,
    /// Alert threshold ratio from `pcap.disk_high_watermark`.
    pub threshold_ratio: f64,
    /// Why `df -Pk` failed for these paths.
    pub error: Option<String>,
}

fn sanitized_disk_threshold(value: f64) -> f64 {
    if value > 0.0 && value <= 1.0 {
        value
    } else {
        DEFAULT_DISK_ALERT_RATIO
    }
}

/// Sample `paths.data_dir`, `pcap.flows_dir` and the resolved ring directory,
/// merging targets that share a filesystem (same `df -Pk` filesystem source).
#[must_use]
pub fn collect_disk_targets(config: &Config) -> Vec<DiskTargetStatus> {
    let threshold = sanitized_disk_threshold(config.pcap.disk_high_watermark);
    let mut targets: Vec<DiskTargetStatus> = Vec::new();
    let ring_dir = config.pcap_ring_dir();
    for path in [
        config.paths.data_dir.as_path(),
        config.pcap.flows_dir.as_path(),
        ring_dir,
    ] {
        let path_string = path.display().to_string();
        if targets
            .iter()
            .any(|target| target.paths.iter().any(|existing| existing == &path_string))
        {
            continue;
        }
        match disk_sample(path) {
            Ok(sample) => {
                if let Some(existing) = targets.iter_mut().find(|target| {
                    match (&target.filesystem, &sample.filesystem) {
                        (Some(left), Some(right)) => !left.is_empty() && left == right,
                        _ => false,
                    }
                }) {
                    existing.paths.push(path_string);
                    continue;
                }
                targets.push(DiskTargetStatus {
                    paths: vec![path_string],
                    filesystem: sample.filesystem,
                    total_bytes: Some(sample.usage.total_bytes),
                    used_bytes: Some(sample.usage.used_bytes),
                    free_bytes: Some(sample.usage.available_bytes),
                    used_percent: Some(sample.usage.used_percent()),
                    threshold_ratio: threshold,
                    error: None,
                });
            }
            Err(err) => targets.push(DiskTargetStatus {
                paths: vec![path_string],
                filesystem: None,
                total_bytes: None,
                used_bytes: None,
                free_bytes: None,
                used_percent: None,
                threshold_ratio: threshold,
                error: Some(format!("{err:#}")),
            }),
        }
    }
    targets
}

/// Convert disk targets to the pure alert evaluator inputs.
#[must_use]
pub fn disk_alert_inputs(targets: &[DiskTargetStatus]) -> Vec<DiskAlertInput> {
    targets
        .iter()
        .filter_map(|target| {
            target.used_percent.map(|percent| DiskAlertInput {
                label: target.paths.join(", "),
                ratio: percent / 100.0,
            })
        })
        .collect()
}

/// Parse a sysfs `flags` value such as `0x1003`.
#[must_use]
pub fn parse_flags(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(digits, 16).ok()
}

/// Interface state read from `/sys/class/net/<iface>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InterfaceState {
    /// Configured interface name.
    pub name: String,
    /// `Some(true)` up, `Some(false)` down/missing, `None` when sysfs could
    /// not be read well enough to judge (no interface_down alert).
    pub up: Option<bool>,
    /// Contents of `operstate`, when readable.
    pub operstate: Option<String>,
    /// `IFF_PROMISC`, when flags are readable.
    pub promiscuous: Option<bool>,
    /// Why the state could not be read completely.
    pub error: Option<String>,
}

/// Read one interface's flags and operstate from sysfs without failing.
///
/// A missing interface is reported as `up: Some(false)` (the configured
/// capture interface is absent), while an unreadable flags file reports
/// `up: None` plus `error` so a permissions/sysfs problem is not confused with
/// a real down state.
#[must_use]
pub fn interface_state(name: &str) -> InterfaceState {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed == "."
        || trimmed == ".."
        || trimmed != name
    {
        return InterfaceState {
            name: name.to_owned(),
            up: None,
            operstate: None,
            promiscuous: None,
            error: Some(format!(
                "capture interface {name:?} is not a usable interface name"
            )),
        };
    }

    let base = Path::new("/sys/class/net").join(trimmed);
    let flags_path = base.join("flags");
    let operstate = fs::read_to_string(base.join("operstate"))
        .ok()
        .map(|text| text.trim().to_owned());
    let flags = fs::read_to_string(&flags_path)
        .ok()
        .and_then(|text| parse_flags(text.trim()));

    let (up, promiscuous, error) = match flags {
        Some(flags) => (
            Some(flags & IFF_UP != 0),
            Some(flags & IFF_PROMISC != 0),
            None,
        ),
        None if !base.exists() => (
            Some(false),
            None,
            Some(format!(
                "interface {trimmed} not found under /sys/class/net"
            )),
        ),
        None => (
            None,
            None,
            Some(format!("cannot read {}", flags_path.display())),
        ),
    };

    InterfaceState {
        name: trimmed.to_owned(),
        up,
        operstate,
        promiscuous,
        error,
    }
}

/// One filesystem target of the disk alert evaluation.
#[derive(Debug, Clone)]
pub struct DiskAlertInput {
    /// Human-readable path label (joined configured paths on this fs).
    pub label: String,
    /// Used ratio in `0.0..=1.0`.
    pub ratio: f64,
}

/// One active operational alert (PLAN.md §6.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ActiveAlert {
    /// Stable alert code, e.g. `kernel_drops` or `disk_high`.
    pub code: String,
    /// Human-readable explanation with the observed values.
    pub message: String,
    /// UTC RFC 3339 timestamp of `last_event_at` for the `no_events` alert.
    /// The CLI renderer converts it to Beijing time; it is excluded from the
    /// JSON/API contract by `serde(skip)`.
    #[serde(skip)]
    pub last_event_at: Option<String>,
}

/// Inputs of the pure §6.12 alert evaluation.
#[derive(Debug, Clone)]
pub struct AlertInputs {
    /// Evaluation time.
    pub now: DateTime<Utc>,
    /// Latest `capture.kernel_drops`; `None` before the first stats record.
    pub kernel_drops: Option<u64>,
    /// Capture interface name used in messages.
    pub interface_name: String,
    /// Interface up state; `None` when it could not be observed or is unknown.
    pub interface_up: Option<bool>,
    /// Timestamp of the newest EVE event; `None` when none was recorded.
    pub last_event_at: Option<DateTime<Utc>>,
    /// Fallback reference when no event has ever been seen (process start).
    pub observation_since: Option<DateTime<Utc>>,
    /// Set when a successful query proves that no event has ever been stored
    /// (so the ten-minute condition is certainly true).
    pub no_events_recorded: bool,
    /// Filesystem usage targets (data_dir and flows_dir, deduplicated by fs).
    pub disks: Vec<DiskAlertInput>,
    /// `pcap.disk_high_watermark`, or the 0.80 default.
    pub disk_threshold: f64,
    /// ClickHouse ping/schema reachability.
    pub clickhouse_available: bool,
    /// Extra detail for the ClickHouse alert.
    pub clickhouse_detail: Option<String>,
    /// `last_update.status` from the rules status file.
    pub rules_last_update_status: Option<String>,
    /// `last_update.message` from the rules status file.
    pub rules_last_update_message: Option<String>,
    /// Whether `geoip.enabled` is on.
    pub geoip_enabled: bool,
    /// Whether the city or ASN database exceeds `geoip.warning_days`.
    pub geoip_expired: bool,
}

impl Default for AlertInputs {
    fn default() -> Self {
        Self {
            now: Utc::now(),
            kernel_drops: None,
            interface_name: String::new(),
            interface_up: None,
            last_event_at: None,
            observation_since: None,
            no_events_recorded: false,
            disks: Vec::new(),
            disk_threshold: DEFAULT_DISK_ALERT_RATIO,
            clickhouse_available: true,
            clickhouse_detail: None,
            rules_last_update_status: None,
            rules_last_update_message: None,
            geoip_enabled: false,
            geoip_expired: false,
        }
    }
}

/// Evaluate the PLAN.md §6.12 alerts from already-collected facts.
///
/// Rules semantics:
/// - `last_update.status` `failed`/`error` covers failed automatic updates,
///   failed automatic reloads (which roll the candidate back and record
///   `failed`/`error`) and failed manual rollbacks. It raises
///   `rule_reload_failed`.
/// - `rolled-back` is only written by a *successful* manual
///   `sentinel rules rollback`; the restored ruleset is serving, so it is
///   informational and does not raise an alert. Manual rollback failures
///   record `error` and do raise one.
#[must_use]
pub fn evaluate_alerts(input: &AlertInputs) -> Vec<ActiveAlert> {
    let mut alerts = Vec::new();
    let mut push = |code: &str, message: String, last_event_at: Option<String>| {
        alerts.push(ActiveAlert {
            code: code.to_owned(),
            message,
            last_event_at,
        });
    };

    if let Some(drops) = input.kernel_drops
        && drops > 0
    {
        push(
            "kernel_drops",
            format!("Suricata kernel_drops={drops} in the latest stats record"),
            None,
        );
    }

    if input.interface_up == Some(false) {
        push(
            "interface_down",
            format!("capture interface {} is down", input.interface_name),
            None,
        );
    }

    let baseline = input.last_event_at.or(input.observation_since);
    if let Some(last) = baseline {
        // Future timestamps (clock skew, replayed data) are clamped to age 0
        // rather than producing a negative age or a false no_events alert.
        let age_secs = input.now.signed_duration_since(last).num_seconds().max(0);
        if age_secs >= NO_EVENTS_ALERT_SECS {
            if let Some(event_at) = input.last_event_at {
                let timestamp = rfc3339(event_at);
                push(
                    "no_events",
                    format!("no EVE events for {age_secs}s (last event at {timestamp})"),
                    Some(timestamp),
                );
            } else {
                push(
                    "no_events",
                    format!("no EVE events since observation started {age_secs}s ago"),
                    None,
                );
            }
        }
    } else if input.no_events_recorded {
        push(
            "no_events",
            "no EVE events have been recorded".to_owned(),
            None,
        );
    }

    let threshold = if input.disk_threshold > 0.0 && input.disk_threshold <= 1.0 {
        input.disk_threshold
    } else {
        DEFAULT_DISK_ALERT_RATIO
    };
    let over: Vec<&DiskAlertInput> = input
        .disks
        .iter()
        .filter(|disk| disk.ratio.is_finite() && disk.ratio >= threshold)
        .collect();
    if !over.is_empty() {
        let details = over
            .iter()
            .map(|disk| format!("{} {:.1}%", disk.label, disk.ratio * 100.0))
            .collect::<Vec<_>>()
            .join(", ");
        push(
            "disk_high",
            format!(
                "disk usage {details} is at or above the {:.1}% threshold",
                threshold * 100.0
            ),
            None,
        );
    }

    if !input.clickhouse_available {
        let message = match &input.clickhouse_detail {
            Some(detail) if !detail.is_empty() => format!("ClickHouse is unavailable: {detail}"),
            _ => "ClickHouse is unavailable".to_owned(),
        };
        push("clickhouse_unavailable", message, None);
    }

    match input.rules_last_update_status.as_deref() {
        Some("failed" | "error") => {
            let message = match &input.rules_last_update_message {
                Some(detail) if !detail.is_empty() => {
                    format!("rule update/reload failed: {detail}")
                }
                _ => "the last rule update/reload failed".to_owned(),
            };
            push("rule_reload_failed", message, None);
        }
        Some("rolled-back") => {
            // Successful manual rollback: the previous ruleset is serving.
        }
        _ => {}
    }

    if input.geoip_enabled && input.geoip_expired {
        push(
            "geoip_expired",
            "GeoIP city/ASN database is older than geoip.warning_days".to_owned(),
            None,
        );
    }

    alerts
}

/// Summary of the rules status file, shared by the CLI and `/api/v1/sensor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct RulesSummary {
    /// Version `current` points at.
    pub current_version: Option<String>,
    /// Rules in the current version manifest (0 when no version exists).
    pub loaded_count: u64,
    /// `success`, `partial`, `failed`, `error` or `rolled-back`.
    pub last_update_status: Option<String>,
    /// When the last attempt finished, RFC 3339.
    pub last_update_at: Option<String>,
    /// Last attempt message.
    pub last_update_message: Option<String>,
    /// Last failure reason from the status file.
    pub last_error: Option<String>,
    /// Set when the status file or `current` link could not be read.
    pub error: Option<String>,
    /// `true` when the last attempt was a successful manual rollback.
    pub last_update_was_manual_rollback: bool,
}

/// Read the rules status file and the current manifest without failing.
///
/// If `current` symlink/version lookup fails but `status.json` itself is
/// readable, keep the last-update fields and report the error alongside them.
#[must_use]
pub fn rules_summary(config: &Config) -> RulesSummary {
    match rules::status(config) {
        Ok(status) => rules_summary_from_status(config, &status, None),
        Err(err) => match rules::read_status(&config.rules) {
            Ok(status) => rules_summary_from_status(config, &status, Some(err.to_string())),
            Err(_) => RulesSummary {
                error: Some(err.to_string()),
                ..RulesSummary::default()
            },
        },
    }
}

fn rules_summary_from_status(
    config: &Config,
    status: &RuleStatus,
    error: Option<String>,
) -> RulesSummary {
    let current_version = status.current_version.clone();
    let loaded_count = current_version.as_deref().map_or(0, |version| {
        rules::versions::read_manifest(&config.rules.rules_dir, version)
            .map(|manifest| manifest.rules_total)
            .unwrap_or_else(|_| {
                status
                    .last_update
                    .as_ref()
                    .filter(|update| update.version.as_deref() == Some(version))
                    .map_or(0, |update| update.rules)
            })
    });
    let last_update_status = status
        .last_update
        .as_ref()
        .map(|update| update.status.clone());
    RulesSummary {
        current_version,
        loaded_count,
        last_update_was_manual_rollback: last_update_status.as_deref() == Some("rolled-back"),
        last_update_status,
        last_update_at: status.last_update.as_ref().map(|update| rfc3339(update.at)),
        last_update_message: status
            .last_update
            .as_ref()
            .map(|update| update.message.clone()),
        last_error: status.last_error.clone(),
        error,
    }
}

/// GeoIP status summary shared by the CLI and `/api/v1/sensor`.
#[derive(Debug, Clone, Serialize)]
pub struct GeoIpSummary {
    /// Whether the status could be read from SQLite.
    pub available: bool,
    /// `geoip.enabled`.
    pub enabled: bool,
    /// Whether city or ASN database is expired.
    pub expired: bool,
    /// Configured threshold.
    pub warning_days: u32,
    /// City database expiry.
    pub city_expired: bool,
    /// ASN database expiry.
    pub asn_expired: bool,
    /// City database age in days.
    pub city_age_days: Option<i64>,
    /// ASN database age in days.
    pub asn_age_days: Option<i64>,
    /// City newest build date, RFC 3339.
    pub city_newest_build_date: Option<String>,
    /// ASN newest build date, RFC 3339.
    pub asn_newest_build_date: Option<String>,
    /// Number of recorded files.
    pub files: usize,
    /// Why the status could not be read.
    pub error: Option<String>,
}

impl GeoIpSummary {
    /// Build a summary from a loaded status.
    #[must_use]
    pub fn from_status(status: &GeoIpStatus) -> Self {
        Self {
            available: true,
            enabled: status.enabled,
            expired: status.expired,
            warning_days: status.warning_days,
            city_expired: status.city.expired,
            asn_expired: status.asn.expired,
            city_age_days: status.city.age_days,
            asn_age_days: status.asn.age_days,
            city_newest_build_date: status.city.newest_build_date.map(rfc3339),
            asn_newest_build_date: status.asn.newest_build_date.map(rfc3339),
            files: status.files.len(),
            error: None,
        }
    }

    /// Summary when the SQLite status query failed.
    #[must_use]
    pub fn unavailable(config: &GeoIpConfig, error: impl Into<String>) -> Self {
        Self {
            available: false,
            enabled: config.enabled,
            expired: false,
            warning_days: config.warning_days,
            city_expired: false,
            asn_expired: false,
            city_age_days: None,
            asn_age_days: None,
            city_newest_build_date: None,
            asn_newest_build_date: None,
            files: 0,
            error: Some(error.into()),
        }
    }
}

/// Read the GeoIP summary from an existing SQLite pool.
pub async fn geoip_summary_from_pool(
    pool: &SqlitePool,
    config: &GeoIpConfig,
    now: DateTime<Utc>,
) -> GeoIpSummary {
    match read_status(Some(pool), config, now).await {
        Ok(status) => GeoIpSummary::from_status(&status),
        Err(err) => GeoIpSummary::unavailable(config, format!("{err:#}")),
    }
}

/// Format a UTC timestamp the same way the HTTP API does.
#[must_use]
pub fn rfc3339(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

// --- CLI `sentinel sensor status` ----------------------------------------

/// One ClickHouse disk row (`system.disks`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ClickHouseDiskReport {
    /// Disk name.
    pub name: String,
    /// Total space in bytes.
    pub total_bytes: u64,
    /// Free space in bytes.
    pub free_bytes: u64,
    /// Used space in bytes (`total - free`, saturated).
    pub used_bytes: u64,
}

/// ClickHouse `system.parts`/`system.disks` metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ClickHouseStorageReport {
    /// `ok`, `partial` or `not_collected`.
    pub status: String,
    /// Active parts in the configured database.
    pub parts_active: Option<u64>,
    /// Bytes on disk for active parts in the configured database.
    pub parts_bytes: Option<u64>,
    /// Rows from `system.disks`; `None` when the query failed/was denied.
    pub disks: Option<Vec<ClickHouseDiskReport>>,
    /// Why a metric is unavailable.
    pub error: Option<String>,
}

impl Default for ClickHouseStorageReport {
    fn default() -> Self {
        Self::not_collected(None)
    }
}

impl ClickHouseStorageReport {
    /// Report a metrics query that was not collected.
    #[must_use]
    pub fn not_collected(error: Option<String>) -> Self {
        Self {
            status: "not_collected".to_owned(),
            parts_active: None,
            parts_bytes: None,
            disks: None,
            error,
        }
    }
}

/// Disk block of the CLI report (legacy `paths.data_dir` view).
#[derive(Debug, Clone, Serialize)]
pub struct DiskReport {
    /// Path whose filesystem was measured (`paths.data_dir`).
    pub path: String,
    /// `df -Pk` filesystem column, when available.
    pub filesystem: Option<String>,
    /// Filesystem size.
    pub total_bytes: Option<u64>,
    /// Bytes in use.
    pub used_bytes: Option<u64>,
    /// Bytes available.
    pub free_bytes: Option<u64>,
    /// Used percentage `0..=100`.
    pub used_percent: Option<f64>,
    /// Alert threshold ratio from `pcap.disk_high_watermark`.
    pub threshold_ratio: f64,
    /// Why `df -Pk` failed.
    pub error: Option<String>,
}

/// Latest `sensor_stats` facts and related ClickHouse queries.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ClickHouseReport {
    /// `ping` answered.
    pub available: bool,
    /// Ping/connection failure.
    pub error: Option<String>,
    /// Failure of the latest `sensor_stats` query.
    pub stats_error: Option<String>,
    /// Failure of the latest-event query.
    pub last_event_error: Option<String>,
    /// Latest stats event timestamp, RFC 3339.
    pub stats_at: Option<String>,
    /// Latest `capture.kernel_packets`.
    pub kernel_packets: Option<u64>,
    /// Latest `capture.kernel_drops`.
    pub kernel_drops: Option<u64>,
    /// Latest `capture.kernel_ifdrops`.
    pub kernel_ifdrops: Option<u64>,
    /// Latest `decoder.invalid` mapped to `decode_errors`.
    pub decode_errors: Option<u64>,
    /// Latest `capture.errors` mapped to `stream_errors`.
    pub stream_errors: Option<u64>,
    /// Latest `eve_lag_ms`.
    pub eve_lag_ms: Option<u32>,
    /// Latest `sensor_stats.eve_events`.
    pub eve_events: Option<u64>,
    /// Latest `sensor_stats.insert_queue_depth`.
    pub insert_queue_depth: Option<u32>,
    /// Latest `sensor_stats.clickhouse_parts` column value (not observed by
    /// the pipeline, normally `0`).
    pub clickhouse_parts: Option<u32>,
    /// Newest `max(ts)` across the event tables and `sensor_stats` for this
    /// sensor.
    pub last_event_at: Option<String>,
    /// Average packets/s over the interval between the latest two
    /// `sensor_stats` rows (`delta kernel_packets / delta ts`); this is a
    /// window average, not instantaneous pps.
    pub capture_pps: Option<f64>,
    /// How `capture_pps` is derived.
    pub capture_pps_basis: String,
    /// ClickHouse `system.parts` / `system.disks` metrics.
    pub storage: ClickHouseStorageReport,
}

/// Flow/stream memcap availability.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MemcapReport {
    /// Flow memcap, if collected.
    pub flow: Option<u64>,
    /// Stream memcap, if collected.
    pub stream: Option<u64>,
    /// Always `not_collected` until the stats mapping stores memcap.
    pub status: String,
    /// Explanation of the missing value.
    pub note: String,
}

impl MemcapReport {
    /// The current schema stores no flow/stream memcap value.
    #[must_use]
    pub fn not_collected() -> Self {
        Self {
            flow: None,
            stream: None,
            status: "not_collected".to_owned(),
            note: "not collected: sensor_stats does not store Suricata flow/stream memcap"
                .to_owned(),
        }
    }
}

/// Spool directory file count and bytes.
#[derive(Debug, Clone, Serialize)]
pub struct SpoolDirReport {
    /// Configured spool directory.
    pub path: String,
    /// Regular files currently in the directory.
    pub files: u64,
    /// Sum of their sizes in bytes.
    pub bytes: u64,
    /// Why the directory could not be read.
    pub error: Option<String>,
}

/// `sentinel sensor status` report (JSON shape and human renderer input).
#[derive(Debug, Clone, Serialize)]
pub struct SensorStatusReport {
    /// `sensor.id`.
    pub sensor_id: String,
    /// Effective capture interface.
    pub interface: String,
    /// Binary version.
    pub version: String,
    /// Configured ClickHouse database.
    pub clickhouse_database: String,
    /// Evaluation time, RFC 3339.
    pub generated_at: String,
    /// Sysfs interface state.
    pub interface_state: InterfaceState,
    /// Data directory filesystem usage (legacy single-target view).
    pub disk: DiskReport,
    /// Distinct filesystem targets for `paths.data_dir`, `pcap.flows_dir` and
    /// the resolved ring directory.
    pub disks: Vec<DiskTargetStatus>,
    /// ClickHouse health, latest stats and event activity.
    pub clickhouse: ClickHouseReport,
    /// Bandwidth is not collected because Suricata decoder bytes are not
    /// mapped into `sensor_stats`; always `null`.
    pub bandwidth_bps: Option<u64>,
    /// Explanation of the missing bandwidth value.
    pub bandwidth_note: String,
    /// Flow/stream memcap status.
    pub memcap: MemcapReport,
    /// Rules version, loaded count and last update summary.
    pub rules: RulesSummary,
    /// GeoIP city/ASN summary.
    pub geoip: GeoIpSummary,
    /// Spool directory file count and bytes.
    pub spool: SpoolDirReport,
    /// Active operational alerts (PLAN.md §6.12).
    pub alerts: Vec<ActiveAlert>,
}

fn disk_report_for_targets(
    targets: &[DiskTargetStatus],
    path: &Path,
    threshold: f64,
) -> DiskReport {
    let path_string = path.display().to_string();
    match targets
        .iter()
        .find(|target| target.paths.iter().any(|existing| existing == &path_string))
    {
        Some(target) => DiskReport {
            path: path_string,
            filesystem: target.filesystem.clone(),
            total_bytes: target.total_bytes,
            used_bytes: target.used_bytes,
            free_bytes: target.free_bytes,
            used_percent: target.used_percent,
            threshold_ratio: target.threshold_ratio,
            error: target.error.clone(),
        },
        None => DiskReport {
            path: path_string,
            filesystem: None,
            total_bytes: None,
            used_bytes: None,
            free_bytes: None,
            used_percent: None,
            threshold_ratio: sanitized_disk_threshold(threshold),
            error: Some("no disk sample for this path".to_owned()),
        },
    }
}

/// Collect every `sentinel sensor status` field without failing on a missing
/// dependency (ClickHouse, SQLite, rules status or `df`).
///
/// The SQLite database is opened read-only (never created or migrated, and
/// never creating WAL/SHM sidecars) and an applied configuration snapshot plus
/// active secrets wins over the config file, matching what a restarted `serve`
/// would use. When the database cannot be read without side effects (for
/// example a WAL file without its existing `-shm`, or an unreadable directory)
/// the file configuration is used and GeoIP reports unavailable.
pub async fn collect_sensor_status(file_config: &Config, now: DateTime<Utc>) -> SensorStatusReport {
    let sqlite_path = file_config.storage.sqlite.path.clone();
    let (sqlite_pool, sqlite_error) = match open_existing_sqlite_read_only(&sqlite_path).await {
        Ok(Some(pool)) => (Some(pool), None),
        Ok(None) => (
            None,
            Some(format!(
                "SQLite database {} does not exist",
                sqlite_path.display()
            )),
        ),
        Err(err) => (None, Some(err)),
    };

    let effective_config = match &sqlite_pool {
        Some(pool) => crate::settings::applied_config_read_only(pool, file_config)
            .await
            .unwrap_or_else(|| file_config.clone()),
        None => file_config.clone(),
    };
    let config = &effective_config;

    let interface_name = config.capture_interface().to_owned();
    let interface_status = interface_state(&interface_name);

    let disks = collect_disk_targets(config);
    let disk = disk_report_for_targets(
        &disks,
        &config.paths.data_dir,
        config.pcap.disk_high_watermark,
    );

    let rules = rules_summary(config);

    let geoip = match &sqlite_pool {
        Some(pool) => geoip_summary_from_pool(pool, &config.geoip, now).await,
        None => GeoIpSummary::unavailable(
            &config.geoip,
            sqlite_error
                .clone()
                .unwrap_or_else(|| "SQLite database is unavailable".to_owned()),
        ),
    };
    drop(sqlite_pool);

    let spool = spool_dir_report(&config.storage.clickhouse.spool_dir);

    let clickhouse = collect_clickhouse(config).await;

    let inputs = AlertInputs {
        now,
        kernel_drops: clickhouse.kernel_drops,
        interface_name: interface_name.clone(),
        interface_up: interface_status.up,
        last_event_at: clickhouse.last_event_at.as_deref().and_then(parse_rfc3339),
        observation_since: None,
        no_events_recorded: clickhouse.available
            && clickhouse.last_event_error.is_none()
            && clickhouse.last_event_at.is_none(),
        disks: disk_alert_inputs(&disks),
        disk_threshold: config.pcap.disk_high_watermark,
        clickhouse_available: clickhouse.available,
        clickhouse_detail: clickhouse.error.clone(),
        rules_last_update_status: rules.last_update_status.clone(),
        rules_last_update_message: rules.last_update_message.clone(),
        geoip_enabled: geoip.enabled,
        geoip_expired: geoip.expired,
    };
    let alerts = evaluate_alerts(&inputs);

    SensorStatusReport {
        sensor_id: config.sensor.id.clone(),
        interface: interface_name,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        clickhouse_database: config.storage.clickhouse.database.clone(),
        generated_at: rfc3339(now),
        interface_state: interface_status,
        disk,
        disks,
        clickhouse,
        bandwidth_bps: None,
        bandwidth_note:
            "not collected: Suricata decoder byte counters are not mapped into sensor_stats"
                .to_owned(),
        memcap: MemcapReport::not_collected(),
        rules,
        geoip,
        spool,
        alerts,
    }
}

fn sqlite_sidecar(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    std::path::PathBuf::from(name)
}

/// Open an existing SQLite database without creating or modifying any file.
///
/// - Missing database: `Ok(None)` (the caller reports unavailable).
/// - No sidecars (checkpointed database): opened with SQLite `immutable=1` +
///   `read_only`, which reads the main file without creating `-wal`/`-shm`,
///   even when the directory is not writable.
/// - `-wal` exists: SQLite needs the existing `-shm` index to read committed
///   WAL pages. If `-shm` is missing we degrade (`Err`) rather than create
///   sidecars. If both exist we open read-only; SQLite does not create new
///   files, but it may update existing `-shm` lock/read-mark bytes (it never
///   writes the main DB or `-wal` as a reader). If the open fails (for
///   example a read-only directory), the caller degrades to the file config.
/// - Only `-shm` exists: a concurrent writer is or was active; degrade rather
///   than use `immutable=1` and bypass locking/change detection.
pub(crate) async fn open_existing_sqlite_read_only(
    path: &Path,
) -> std::result::Result<Option<SqlitePool>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let wal = sqlite_sidecar(path, "-wal");
    let shm = sqlite_sidecar(path, "-shm");
    let has_wal = wal.exists();
    let has_shm = shm.exists();
    if has_wal && !has_shm {
        return Err(format!(
            "SQLite database {} has a -wal sidecar but no -shm; refusing to create \
             sidecars in read-only mode",
            path.display()
        ));
    }
    if has_shm && !has_wal {
        return Err(format!(
            "SQLite database {} has a -shm sidecar without -wal; refusing immutable \
             read while a WAL writer sidecar is present",
            path.display()
        ));
    }
    let immutable = !has_wal;
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false)
        .immutable(immutable);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|err| {
            format!(
                "cannot open SQLite database {} read-only: {err}",
                path.display()
            )
        })?;
    Ok(Some(pool))
}

fn parse_rfc3339(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|parsed| parsed.with_timezone(&Utc))
}

fn spool_dir_report(dir: &Path) -> SpoolDirReport {
    let path = dir.display().to_string();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return SpoolDirReport {
                path,
                files: 0,
                bytes: 0,
                error: None,
            };
        }
        Err(err) => {
            return SpoolDirReport {
                path,
                files: 0,
                bytes: 0,
                error: Some(format!("cannot read {}: {err}", dir.display())),
            };
        }
    };
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut error = None;
    for entry in entries {
        match entry {
            Ok(entry) => match entry.metadata() {
                Ok(metadata) if metadata.is_file() => {
                    files = files.saturating_add(1);
                    bytes = bytes.saturating_add(metadata.len());
                }
                Ok(_) => {}
                Err(err) => {
                    error = Some(format!("cannot stat {}: {err}", entry.path().display()));
                }
            },
            Err(err) => {
                error = Some(format!("cannot read an entry in {}: {err}", dir.display()));
            }
        }
    }
    SpoolDirReport {
        path,
        files,
        bytes,
        error,
    }
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct StatsQueryRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    capture_kernel_packets: u64,
    capture_kernel_drops: u64,
    capture_kernel_ifdrops: u64,
    decode_errors: u64,
    stream_errors: u64,
    eve_events: u64,
    eve_lag_ms: u32,
    insert_queue_depth: u32,
    clickhouse_parts: u32,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct LastEventQueryRow {
    micros: i64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TableNameRow {
    name: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct PartsQueryRow {
    parts: u64,
    bytes: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct DiskQueryRow {
    name: String,
    total_space: u64,
    free_space: u64,
}

fn redact_secrets(text: &str, config: &Config) -> String {
    let mut redacted = text.to_owned();
    let password = &config.storage.clickhouse.password;
    if !password.is_empty() {
        redacted = redacted.replace(password, "***");
    }
    for source in &config.rules.sources {
        if let Some(key) = source.auth_key.as_deref()
            && !key.is_empty()
        {
            redacted = redacted.replace(key, "***");
        }
    }
    redacted
}

fn describe_clickhouse_error(context: &str, raw: &str, config: &Config) -> String {
    let redacted = redact_secrets(raw, config);
    let lower = redacted.to_ascii_lowercase();
    let kind = if lower.contains("authentication failed")
        || lower.contains("required_password")
        || lower.contains("code: 516")
        || lower.contains("code: 194")
        || lower.contains("password")
    {
        "authentication failed"
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "timeout"
    } else if lower.contains("unknown_table")
        || lower.contains("doesn't exist")
        || lower.contains("does not exist")
        || lower.contains("missing table")
        || lower.contains("no such table")
    {
        "schema error"
    } else if lower.contains("connect")
        || lower.contains("network")
        || lower.contains("refused")
        || lower.contains("error sending request")
    {
        "connection failed"
    } else {
        "query failed"
    };
    format!("{context}: {kind}: {redacted}")
}

/// Reduce a ClickHouse diagnostic string to a coarse category safe for API
/// responses. Raw server text (hostnames, SQL, user names, etc.) is dropped;
/// schema errors keep the fixed required-table list so operators know what is
/// missing.
#[must_use]
pub fn summarize_clickhouse_error(detail: &str) -> String {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("clickhouse is unreachable") || lower.contains("unavailable") {
        return "unavailable".to_owned();
    }
    let mut categories: Vec<&str> = Vec::new();
    fn add(categories: &mut Vec<&'static str>, category: &'static str) {
        if !categories.contains(&category) {
            categories.push(category);
        }
    }
    if lower.contains("authentication failed")
        || lower.contains("required_password")
        || lower.contains("code: 516")
        || lower.contains("code: 194")
        || lower.contains("password")
    {
        add(&mut categories, "authentication");
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        add(&mut categories, "timeout");
    }
    if lower.contains("schema not ready")
        || lower.contains("missing required table")
        || lower.contains("schema error")
        || lower.contains("unknown_table")
        || lower.contains("missing table")
        || lower.contains("doesn't exist")
        || lower.contains("does not exist")
    {
        add(&mut categories, "schema");
    }
    if lower.contains("connection failed")
        || lower.contains("connect")
        || lower.contains("network")
        || lower.contains("refused")
        || lower.contains("error sending request")
    {
        add(&mut categories, "connection");
    }
    if categories.is_empty() {
        add(&mut categories, "query");
    }
    if categories.contains(&"schema") {
        let mut tables: Vec<&str> = REQUIRED_TABLES.to_vec();
        tables.push(SENSOR_STATS_TABLE);
        format!("schema error (required tables: {})", tables.join(", "))
    } else {
        format!("ClickHouse error: {}", categories.join(", "))
    }
}

fn missing_tables(expected: &[&str], present: &[String]) -> Vec<String> {
    expected
        .iter()
        .filter(|name| !present.iter().any(|found| found == **name))
        .map(|name| (*name).to_owned())
        .collect()
}

async fn check_sensor_tables(
    store: &ClickHouseStore,
    config: &Config,
) -> std::result::Result<Vec<String>, String> {
    let mut expected: Vec<&str> = REQUIRED_TABLES.to_vec();
    expected.push(SENSOR_STATS_TABLE);
    let list = expected
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT name FROM system.tables \
         WHERE database = currentDatabase() AND name IN ({list}) ORDER BY name"
    );
    match timeout(
        QUERY_TIMEOUT,
        store.client().query(&sql).fetch_all::<TableNameRow>(),
    )
    .await
    {
        Ok(Ok(rows)) => {
            let present: Vec<String> = rows.into_iter().map(|row| row.name).collect();
            Ok(missing_tables(&expected, &present))
        }
        Ok(Err(err)) => Err(describe_clickhouse_error(
            "schema check",
            &format!("{err:#}"),
            config,
        )),
        Err(_) => Err(format!(
            "schema check: timeout: timed out after {}s",
            QUERY_TIMEOUT.as_secs()
        )),
    }
}

/// Query `system.parts` and `system.disks`; failures are reported as
/// `not_collected`/`partial` rather than guessing values.
///
/// Both queries run concurrently and each is bounded by `query_timeout`, so
/// the whole collection is bounded by one timeout rather than two sequential
/// ones.
pub async fn collect_clickhouse_storage(
    store: &ClickHouseStore,
    query_timeout: Duration,
    config: &Config,
) -> ClickHouseStorageReport {
    let mut parts_active = None;
    let mut parts_bytes = None;
    let mut disks = None;
    let mut errors: Vec<String> = Vec::new();

    let (parts_result, disks_result) = tokio::join!(
        timeout(query_timeout, async {
            store
                .client()
                .query(
                    "SELECT toUInt64(count()) AS parts, \
                     toUInt64(ifNull(sum(bytes_on_disk), 0)) AS bytes \
                     FROM system.parts \
                     WHERE database = currentDatabase() AND active = 1",
                )
                .fetch_one::<PartsQueryRow>()
                .await
        }),
        timeout(query_timeout, async {
            store
                .client()
                .query(
                    "SELECT name, toUInt64(total_space) AS total_space, \
                     toUInt64(free_space) AS free_space \
                     FROM system.disks ORDER BY name",
                )
                .fetch_all::<DiskQueryRow>()
                .await
        })
    );
    match parts_result {
        Ok(Ok(row)) => {
            parts_active = Some(row.parts);
            parts_bytes = Some(row.bytes);
        }
        Ok(Err(err)) => errors.push(describe_clickhouse_error(
            "system.parts",
            &format!("{err:#}"),
            config,
        )),
        Err(_) => errors.push(format!(
            "system.parts: timeout: timed out after {}s",
            query_timeout.as_secs()
        )),
    }

    match disks_result {
        Ok(Ok(rows)) => {
            disks = Some(
                rows.into_iter()
                    .map(|row| ClickHouseDiskReport {
                        name: row.name,
                        total_bytes: row.total_space,
                        free_bytes: row.free_space,
                        used_bytes: row.total_space.saturating_sub(row.free_space),
                    })
                    .collect(),
            );
        }
        Ok(Err(err)) => errors.push(describe_clickhouse_error(
            "system.disks",
            &format!("{err:#}"),
            config,
        )),
        Err(_) => errors.push(format!(
            "system.disks: timeout: timed out after {}s",
            query_timeout.as_secs()
        )),
    }

    let status = if errors.is_empty() {
        "ok"
    } else if parts_active.is_some() || disks.is_some() {
        "partial"
    } else {
        "not_collected"
    };
    ClickHouseStorageReport {
        status: status.to_owned(),
        parts_active,
        parts_bytes,
        disks,
        error: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
    }
}

async fn collect_clickhouse(config: &Config) -> ClickHouseReport {
    let mut report = ClickHouseReport {
        capture_pps_basis:
            "average over the interval between the latest two sensor_stats rows (delta kernel_packets / delta ts); not instantaneous pps".to_owned(),
        storage: ClickHouseStorageReport::not_collected(Some(
            "not queried: ClickHouse is unavailable".to_owned(),
        )),
        ..ClickHouseReport::default()
    };

    let store = match ClickHouseStore::connect(&config.storage.clickhouse).await {
        Ok(store) => store,
        Err(err) => {
            report.error = Some(describe_clickhouse_error(
                "connect",
                &format!("{err:#}"),
                config,
            ));
            return report;
        }
    };

    match timeout(PING_TIMEOUT, store.ping()).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            report.error = Some(describe_clickhouse_error(
                "ping",
                &format!("{err:#}"),
                config,
            ));
            return report;
        }
        Err(_) => {
            report.error = Some(format!(
                "ping: timeout: timed out after {}s",
                PING_TIMEOUT.as_secs()
            ));
            return report;
        }
    }

    match check_sensor_tables(&store, config).await {
        Ok(missing) if missing.is_empty() => {}
        Ok(missing) => {
            report.error = Some(format!(
                "schema not ready: missing required table(s): {}",
                missing.join(", ")
            ));
            report.storage = ClickHouseStorageReport::not_collected(Some(
                "schema not ready; storage metrics not queried".to_owned(),
            ));
            return report;
        }
        Err(detail) => {
            report.error = Some(detail);
            return report;
        }
    }
    report.available = true;

    let stats_sql = "SELECT ts, capture_kernel_packets, capture_kernel_drops, \
         capture_kernel_ifdrops, decode_errors, stream_errors, eve_events, \
         eve_lag_ms, insert_queue_depth, clickhouse_parts \
         FROM sensor_stats WHERE sensor_id = ? ORDER BY ts DESC LIMIT 2";
    let mut query_errors: Vec<String> = Vec::new();
    match timeout(
        QUERY_TIMEOUT,
        store
            .client()
            .query(stats_sql)
            .bind(config.sensor.id.as_str())
            .fetch_all::<StatsQueryRow>(),
    )
    .await
    {
        Ok(Ok(rows)) => {
            if let Some(latest) = rows.first() {
                report.stats_at = Some(rfc3339(latest.ts));
                report.kernel_packets = Some(latest.capture_kernel_packets);
                report.kernel_drops = Some(latest.capture_kernel_drops);
                report.kernel_ifdrops = Some(latest.capture_kernel_ifdrops);
                report.decode_errors = Some(latest.decode_errors);
                report.stream_errors = Some(latest.stream_errors);
                report.eve_events = Some(latest.eve_events);
                report.eve_lag_ms = Some(latest.eve_lag_ms);
                report.insert_queue_depth = Some(latest.insert_queue_depth);
                report.clickhouse_parts = Some(latest.clickhouse_parts);
                if let Some(previous) = rows.get(1) {
                    let elapsed = latest
                        .ts
                        .signed_duration_since(previous.ts)
                        .num_microseconds()
                        .map(|micros| micros as f64 / 1_000_000.0);
                    report.capture_pps = elapsed.and_then(|seconds| {
                        if seconds > 0.0 {
                            latest
                                .capture_kernel_packets
                                .checked_sub(previous.capture_kernel_packets)
                                .map(|delta| delta as f64 / seconds)
                        } else {
                            None
                        }
                    });
                }
            }
        }
        Ok(Err(err)) => {
            let detail =
                describe_clickhouse_error("sensor_stats query", &format!("{err:#}"), config);
            report.stats_error = Some(detail.clone());
            query_errors.push(detail);
        }
        Err(_) => {
            let detail = format!(
                "sensor_stats query: timeout: timed out after {}s",
                QUERY_TIMEOUT.as_secs()
            );
            report.stats_error = Some(detail.clone());
            query_errors.push(detail);
        }
    }

    let last_event_sql = "SELECT ifNull(toUnixTimestamp64Micro(max(ts)), 0) AS micros FROM (\
         SELECT ts FROM alerts WHERE sensor_id = ? UNION ALL \
         SELECT ts FROM flows WHERE sensor_id = ? UNION ALL \
         SELECT ts FROM dns WHERE sensor_id = ? UNION ALL \
         SELECT ts FROM tls WHERE sensor_id = ? UNION ALL \
         SELECT ts FROM http WHERE sensor_id = ? UNION ALL \
         SELECT ts FROM sensor_stats WHERE sensor_id = ?)";
    let mut query = store.client().query(last_event_sql);
    for _ in 0..6 {
        query = query.bind(config.sensor.id.as_str());
    }
    match timeout(QUERY_TIMEOUT, query.fetch_one::<LastEventQueryRow>()).await {
        Ok(Ok(row)) => {
            if row.micros > 0 {
                report.last_event_at =
                    DateTime::<Utc>::from_timestamp_micros(row.micros).map(rfc3339);
            }
        }
        Ok(Err(err)) => {
            let detail = describe_clickhouse_error("last event query", &format!("{err:#}"), config);
            report.last_event_error = Some(detail.clone());
            query_errors.push(detail);
        }
        Err(_) => {
            let detail = format!(
                "last event query: timeout: timed out after {}s",
                QUERY_TIMEOUT.as_secs()
            );
            report.last_event_error = Some(detail.clone());
            query_errors.push(detail);
        }
    }

    if !query_errors.is_empty() {
        report.available = false;
        report.error = Some(format!("key query failed: {}", query_errors.join("; ")));
    }

    report.storage = collect_clickhouse_storage(&store, QUERY_TIMEOUT, config).await;
    report
}

/// Human-readable rendering of a [`SensorStatusReport`].
#[must_use]
pub fn render_sensor_status(report: &SensorStatusReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "sensor: id={} interface={} version={} clickhouse_database={}\n",
        report.sensor_id, report.interface, report.version, report.clickhouse_database
    ));
    out.push_str(&format!(
        "interface: {} {}{}{}\n",
        report.interface_state.name,
        match report.interface_state.up {
            Some(true) => "up",
            Some(false) => "down",
            None => "unknown",
        },
        report
            .interface_state
            .operstate
            .as_deref()
            .map_or_else(String::new, |state| format!(" operstate={state}")),
        report
            .interface_state
            .error
            .as_deref()
            .map_or_else(String::new, |error| format!(" ({error})"))
    ));
    match (
        &report.disk.used_percent,
        &report.disk.free_bytes,
        &report.disk.total_bytes,
    ) {
        (Some(percent), Some(free), Some(total)) => out.push_str(&format!(
            "disk: {} {percent:.1}% used, {free} bytes free of {total} bytes (threshold {:.1}%)\n",
            report.disk.path,
            report.disk.threshold_ratio * 100.0
        )),
        _ => out.push_str(&format!(
            "disk: {} unavailable{}\n",
            report.disk.path,
            report
                .disk
                .error
                .as_deref()
                .map_or_else(String::new, |error| format!(" ({error})"))
        )),
    }
    for target in &report.disks {
        let label = target.paths.join(", ");
        match (target.used_percent, target.free_bytes, target.total_bytes) {
            (Some(percent), Some(free), Some(total)) => out.push_str(&format!(
                "disk target: {label} {} {percent:.1}% used, {free} bytes free of {total} bytes (threshold {:.1}%)\n",
                target.filesystem.as_deref().unwrap_or("-"),
                target.threshold_ratio * 100.0
            )),
            _ => out.push_str(&format!(
                "disk target: {label} unavailable{}\n",
                target
                    .error
                    .as_deref()
                    .map_or_else(String::new, |error| format!(" ({error})"))
            )),
        }
    }
    if report.clickhouse.available {
        out.push_str("clickhouse: ok\n");
    } else {
        out.push_str(&format!(
            "clickhouse: degraded{}\n",
            report
                .clickhouse
                .error
                .as_deref()
                .map_or_else(String::new, |error| format!(" ({error})"))
        ));
    }
    if let Some(at) = &report.clickhouse.stats_at {
        let at = format_rfc3339_or_original(at);
        out.push_str(&format!(
            "  stats at {at}: kernel_packets={} kernel_drops={} kernel_ifdrops={} decode_errors={} stream_errors={} eve_events={} insert_queue_depth={} clickhouse_parts={}\n",
            report.clickhouse.kernel_packets.unwrap_or(0),
            report.clickhouse.kernel_drops.unwrap_or(0),
            report.clickhouse.kernel_ifdrops.unwrap_or(0),
            report.clickhouse.decode_errors.unwrap_or(0),
            report.clickhouse.stream_errors.unwrap_or(0),
            report
                .clickhouse
                .eve_events
                .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
            report
                .clickhouse
                .insert_queue_depth
                .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
            report
                .clickhouse
                .clickhouse_parts
                .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
        ));
    } else if let Some(error) = &report.clickhouse.stats_error {
        out.push_str(&format!("  sensor_stats: unavailable ({error})\n"));
    } else if report.clickhouse.available {
        out.push_str("  sensor_stats: no records\n");
    }
    out.push_str(&format!(
        "  eve_lag_ms: {}\n",
        report
            .clickhouse
            .eve_lag_ms
            .map_or_else(|| "unknown".to_owned(), |lag| lag.to_string())
    ));
    out.push_str(&format!(
        "  last_event_at: {}\n",
        report
            .clickhouse
            .last_event_at
            .as_deref()
            .map(format_rfc3339_or_original)
            .unwrap_or_else(|| "unknown".to_owned())
    ));
    if let Some(error) = &report.clickhouse.last_event_error {
        out.push_str(&format!("  last_event_at: unavailable ({error})\n"));
    }
    out.push_str(&format!(
        "  capture_pps: {} ({})\n",
        report
            .clickhouse
            .capture_pps
            .map_or_else(|| "unknown".to_owned(), |pps| format!("{pps:.1}")),
        report.clickhouse.capture_pps_basis
    ));
    out.push_str(&format!(
        "  bandwidth_bps: {} ({})\n",
        report
            .bandwidth_bps
            .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
        report.bandwidth_note
    ));
    out.push_str(&format!(
        "  memcap: flow={} stream={} status={} ({})\n",
        report
            .memcap
            .flow
            .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
        report
            .memcap
            .stream
            .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
        report.memcap.status,
        report.memcap.note
    ));
    out.push_str(&format!(
        "  clickhouse_storage: status={} parts_active={} parts_bytes={} disks={}{}\n",
        report.clickhouse.storage.status,
        report
            .clickhouse
            .storage
            .parts_active
            .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
        report
            .clickhouse
            .storage
            .parts_bytes
            .map_or_else(|| "unknown".to_owned(), |value| value.to_string()),
        report.clickhouse.storage.disks.as_ref().map_or_else(
            || "not_collected".to_owned(),
            |disks| disks
                .iter()
                .map(|disk| format!("{}({}/{})", disk.name, disk.used_bytes, disk.total_bytes))
                .collect::<Vec<_>>()
                .join(",")
        ),
        report
            .clickhouse
            .storage
            .error
            .as_deref()
            .map_or_else(String::new, |error| format!(" ({error})"))
    ));
    let last_update_at = report
        .rules
        .last_update_at
        .as_deref()
        .map_or_else(|| "-".to_owned(), format_rfc3339_or_original);
    out.push_str(&format!(
        "rules: current={} loaded={} last_update={} at={} message={}{}\n",
        report.rules.current_version.as_deref().unwrap_or("-"),
        report.rules.loaded_count,
        report.rules.last_update_status.as_deref().unwrap_or("-"),
        last_update_at,
        report.rules.last_update_message.as_deref().unwrap_or("-"),
        report
            .rules
            .error
            .as_deref()
            .map_or_else(String::new, |error| format!(" error={error}"))
    ));
    out.push_str(&format!(
        "geoip: available={} enabled={} expired={} warning_days={} city_expired={} asn_expired={} city_age_days={} asn_age_days={}{}\n",
        report.geoip.available,
        report.geoip.enabled,
        report.geoip.expired,
        report.geoip.warning_days,
        report.geoip.city_expired,
        report.geoip.asn_expired,
        report
            .geoip
            .city_age_days
            .map_or_else(|| "unknown".to_owned(), |days| days.to_string()),
        report
            .geoip
            .asn_age_days
            .map_or_else(|| "unknown".to_owned(), |days| days.to_string()),
        report
            .geoip
            .error
            .as_deref()
            .map_or_else(String::new, |error| format!(" error={error}"))
    ));
    out.push_str(&format!(
        "spool: {} files={} bytes={}{}\n",
        report.spool.path,
        report.spool.files,
        report.spool.bytes,
        report
            .spool
            .error
            .as_deref()
            .map_or_else(String::new, |error| format!(" error={error}"))
    ));
    if report.alerts.is_empty() {
        out.push_str("alerts: none\n");
    } else {
        out.push_str("alerts:\n");
        for alert in &report.alerts {
            out.push_str(&format!(
                "  - {}: {}\n",
                alert.code,
                render_alert_message(alert)
            ));
        }
    }
    out
}

/// Render an alert message for the terminal, converting any structured UTC
/// timestamp to Beijing time while leaving the JSON message untouched.
fn render_alert_message(alert: &ActiveAlert) -> String {
    match alert.last_event_at.as_deref() {
        Some(last_event_at) => {
            let local = format_rfc3339_or_original(last_event_at);
            alert.message.replace(last_event_at, &local)
        }
        None => alert.message.clone(),
    }
}

/// Build the `/api/v1/sensor` host fields for the HTTP handler.
pub struct HostSnapshot {
    /// Sysfs interface state, `None` when the blocking task timed out.
    pub interface: Option<InterfaceState>,
    /// Distinct filesystem targets (empty when the blocking task timed out).
    pub disks: Vec<DiskTargetStatus>,
}

/// Collect sysfs interface state and disk targets off the async runtime thread.
///
/// The blocking task is bounded by [`BLOCKING_TIMEOUT`]; on timeout the
/// handler returns `null`/empty host fields immediately. A `spawn_blocking`
/// task is not cancelled by dropping its handle, so a stalled `df` may finish
/// in the background; this is a recorded limitation rather than a request
/// stall.
pub async fn host_snapshot(config: &Config) -> HostSnapshot {
    let config = config.clone();
    let task = tokio::task::spawn_blocking(move || {
        let interface = interface_state(config.capture_interface());
        let disks = collect_disk_targets(&config);
        (interface, disks)
    });
    match timeout(BLOCKING_TIMEOUT, task).await {
        Ok(Ok((interface, disks))) => HostSnapshot {
            interface: Some(interface),
            disks,
        },
        _ => HostSnapshot {
            interface: None,
            disks: Vec::new(),
        },
    }
}

/// Read rules status off the async runtime thread; `None` when it timed out.
pub async fn rules_summary_async(config: Config) -> Option<RulesSummary> {
    let task = tokio::task::spawn_blocking(move || rules_summary(&config));
    match timeout(BLOCKING_TIMEOUT, task).await {
        Ok(Ok(summary)) => Some(summary),
        _ => None,
    }
}

/// Read the GeoIP summary with a timeout.
pub async fn geoip_summary_for_api(
    pool: &SqlitePool,
    config: &GeoIpConfig,
    now: DateTime<Utc>,
) -> GeoIpSummary {
    match timeout(GEOIP_TIMEOUT, read_status(Some(pool), config, now)).await {
        Ok(Ok(status)) => GeoIpSummary::from_status(&status),
        Ok(Err(err)) => GeoIpSummary::unavailable(config, format!("{err:#}")),
        Err(_) => GeoIpSummary::unavailable(config, "GeoIP status query timed out"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn base_inputs(now: DateTime<Utc>) -> AlertInputs {
        AlertInputs {
            now,
            interface_name: "eth0".to_owned(),
            interface_up: Some(true),
            last_event_at: Some(now),
            disks: vec![DiskAlertInput {
                label: "data".to_owned(),
                ratio: 0.1,
            }],
            clickhouse_available: true,
            ..AlertInputs::default()
        }
    }

    fn codes(alerts: &[ActiveAlert]) -> Vec<&str> {
        alerts.iter().map(|alert| alert.code.as_str()).collect()
    }

    #[test]
    fn df_output_parses_total_used_and_available() {
        let usage = parse_df(
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
             /dev/sda1 1000000 800000 200000 80% /\n",
        )
        .unwrap();
        assert_eq!(usage.total_bytes, 1_000_000 * 1024);
        assert_eq!(usage.used_bytes, 800_000 * 1024);
        assert_eq!(usage.available_bytes, 200_000 * 1024);
        assert!((usage.ratio() - 0.8).abs() < f64::EPSILON);
        assert_eq!(parse_df("garbage"), None);
    }

    #[test]
    fn interface_names_are_validated_before_reading_sysfs() {
        let state = interface_state("../etc");
        assert_eq!(state.up, None);
        assert!(state.error.unwrap().contains("not a usable interface name"));
    }

    #[test]
    fn missing_interface_is_down_but_unreadable_is_unknown() {
        let missing = interface_state("sentinel-no-such-iface");
        assert_eq!(missing.up, Some(false));
        assert!(missing.error.unwrap().contains("not found"));
        // The unreadable branch cannot be created on a normal /sys mount;
        // exercise its classification through the missing-vs-unknown contract
        // and the alert evaluator below.
        let mut inputs = base_inputs(Utc::now());
        inputs.interface_up = None;
        assert!(evaluate_alerts(&inputs).is_empty());
    }

    #[test]
    fn missing_required_tables_are_reported() {
        let expected = ["alerts", "sensor_stats"];
        let present = vec!["alerts".to_owned()];
        assert_eq!(missing_tables(&expected, &present), vec!["sensor_stats"]);
        let present = vec!["alerts".to_owned(), "sensor_stats".to_owned()];
        assert!(missing_tables(&expected, &present).is_empty());
    }

    #[test]
    fn kernel_drops_raise_an_alert() {
        let now = Utc::now();
        let mut inputs = base_inputs(now);
        assert!(evaluate_alerts(&inputs).is_empty());

        inputs.kernel_drops = Some(0);
        assert!(evaluate_alerts(&inputs).is_empty());

        inputs.kernel_drops = Some(3);
        let alerts = evaluate_alerts(&inputs);
        assert_eq!(codes(&alerts), vec!["kernel_drops"]);
        assert!(alerts[0].message.contains("3"));
    }

    #[test]
    fn interface_down_raises_an_alert() {
        let now = Utc::now();
        let mut inputs = base_inputs(now);
        inputs.interface_up = Some(false);
        let alerts = evaluate_alerts(&inputs);
        assert_eq!(codes(&alerts), vec!["interface_down"]);
        assert!(alerts[0].message.contains("eth0"));

        inputs.interface_up = None;
        assert!(evaluate_alerts(&inputs).is_empty());
    }

    #[test]
    fn no_events_uses_a_ten_minute_window() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).unwrap();
        let mut inputs = base_inputs(now);
        inputs.last_event_at = Some(now - chrono::Duration::minutes(9));
        assert!(!codes(&evaluate_alerts(&inputs)).contains(&"no_events"));

        inputs.last_event_at = Some(now - chrono::Duration::seconds(600));
        assert!(codes(&evaluate_alerts(&inputs)).contains(&"no_events"));

        inputs.last_event_at = Some(now - chrono::Duration::seconds(601));
        assert!(codes(&evaluate_alerts(&inputs)).contains(&"no_events"));

        // Before the first event the process-start reference is used.
        inputs.last_event_at = None;
        inputs.observation_since = Some(now - chrono::Duration::minutes(11));
        let alerts = evaluate_alerts(&inputs);
        assert!(codes(&alerts).contains(&"no_events"));
        assert!(alerts[0].message.contains("observation started"));

        inputs.observation_since = Some(now - chrono::Duration::minutes(1));
        assert!(!codes(&evaluate_alerts(&inputs)).contains(&"no_events"));

        inputs.observation_since = None;
        inputs.no_events_recorded = true;
        assert!(codes(&evaluate_alerts(&inputs)).contains(&"no_events"));

        // Future timestamps are clamped to age 0 (no false no_events alert).
        inputs.no_events_recorded = false;
        inputs.last_event_at = Some(now + chrono::Duration::minutes(5));
        assert!(!codes(&evaluate_alerts(&inputs)).contains(&"no_events"));
    }

    #[test]
    fn disk_alert_uses_the_eighty_percent_boundary() {
        let now = Utc::now();
        let mut inputs = base_inputs(now);
        let set = |inputs: &mut AlertInputs, ratio: f64| {
            inputs.disks = vec![DiskAlertInput {
                label: "data".to_owned(),
                ratio,
            }];
        };

        set(&mut inputs, 0.7999);
        assert!(!codes(&evaluate_alerts(&inputs)).contains(&"disk_high"));

        set(&mut inputs, 0.80);
        let alerts = evaluate_alerts(&inputs);
        assert_eq!(codes(&alerts), vec!["disk_high"]);
        assert!(alerts[0].message.contains("80.0%"));

        set(&mut inputs, 0.8001);
        assert!(codes(&evaluate_alerts(&inputs)).contains(&"disk_high"));

        // A configured watermark is honoured.
        set(&mut inputs, 0.85);
        inputs.disk_threshold = 0.90;
        assert!(!codes(&evaluate_alerts(&inputs)).contains(&"disk_high"));

        // Either target over the threshold triggers one disk_high alert.
        inputs.disk_threshold = 0.80;
        inputs.disks = vec![
            DiskAlertInput {
                label: "/data".to_owned(),
                ratio: 0.40,
            },
            DiskAlertInput {
                label: "/pcap".to_owned(),
                ratio: 0.81,
            },
        ];
        let alerts = evaluate_alerts(&inputs);
        assert_eq!(codes(&alerts), vec!["disk_high"]);
        assert!(alerts[0].message.contains("/pcap"));
        assert!(!alerts[0].message.contains("/data"));
    }

    #[test]
    fn clickhouse_unavailable_raises_an_alert() {
        let now = Utc::now();
        let mut inputs = base_inputs(now);
        inputs.clickhouse_available = false;
        inputs.clickhouse_detail = Some("connection refused".to_owned());
        let alerts = evaluate_alerts(&inputs);
        assert_eq!(codes(&alerts), vec!["clickhouse_unavailable"]);
        assert!(alerts[0].message.contains("connection refused"));
    }

    #[test]
    fn rule_failures_raise_an_alert_but_successful_manual_rollback_does_not() {
        let now = Utc::now();
        let mut inputs = base_inputs(now);

        for status in ["failed", "error"] {
            inputs.rules_last_update_status = Some(status.to_owned());
            inputs.rules_last_update_message = Some("reload failed: timeout".to_owned());
            let alerts = evaluate_alerts(&inputs);
            assert_eq!(codes(&alerts), vec!["rule_reload_failed"], "{status}");
            assert!(alerts[0].message.contains("reload failed"));
        }

        // A manual rollback that succeeded restores the previous ruleset.
        inputs.rules_last_update_status = Some("rolled-back".to_owned());
        assert!(evaluate_alerts(&inputs).is_empty());

        inputs.rules_last_update_status = Some("success".to_owned());
        assert!(evaluate_alerts(&inputs).is_empty());
    }

    #[test]
    fn geoip_expiry_raises_an_alert_only_when_enabled() {
        let now = Utc::now();
        let mut inputs = base_inputs(now);
        inputs.geoip_expired = true;
        assert!(evaluate_alerts(&inputs).is_empty());

        inputs.geoip_enabled = true;
        let alerts = evaluate_alerts(&inputs);
        assert_eq!(codes(&alerts), vec!["geoip_expired"]);

        inputs.geoip_expired = false;
        assert!(evaluate_alerts(&inputs).is_empty());
    }

    #[test]
    fn multiple_conditions_accumulate() {
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).unwrap();
        let mut inputs = base_inputs(now);
        inputs.kernel_drops = Some(7);
        inputs.interface_up = Some(false);
        inputs.last_event_at = Some(now - chrono::Duration::minutes(30));
        inputs.disks = vec![DiskAlertInput {
            label: "data".to_owned(),
            ratio: 0.95,
        }];
        inputs.clickhouse_available = false;
        inputs.rules_last_update_status = Some("error".to_owned());
        inputs.geoip_enabled = true;
        inputs.geoip_expired = true;
        let alerts = evaluate_alerts(&inputs);
        assert_eq!(
            codes(&alerts),
            vec![
                "kernel_drops",
                "interface_down",
                "no_events",
                "disk_high",
                "clickhouse_unavailable",
                "rule_reload_failed",
                "geoip_expired",
            ]
        );
    }

    #[test]
    fn render_sensor_status_uses_beijing_time_while_json_stays_utc() {
        let now = Utc.with_ymd_and_hms(2026, 12, 16, 17, 30, 0).unwrap();
        let last_event_at = now - chrono::Duration::minutes(30);
        let rules_at = Utc.with_ymd_and_hms(2026, 12, 16, 16, 0, 0).unwrap();
        let mut inputs = base_inputs(now);
        inputs.last_event_at = Some(last_event_at);
        let alerts = evaluate_alerts(&inputs);
        assert_eq!(codes(&alerts), vec!["no_events"]);
        assert_eq!(
            alerts[0].last_event_at.as_deref(),
            Some("2026-12-16T17:00:00.000Z")
        );

        let report = SensorStatusReport {
            sensor_id: "sensor-1".to_owned(),
            interface: "eth0".to_owned(),
            version: "1.0.0".to_owned(),
            clickhouse_database: "sentinel".to_owned(),
            generated_at: rfc3339(now),
            interface_state: InterfaceState {
                name: "eth0".to_owned(),
                up: Some(true),
                operstate: Some("up".to_owned()),
                promiscuous: Some(true),
                error: None,
            },
            disk: DiskReport {
                path: "/data".to_owned(),
                filesystem: Some("/dev/sda1".to_owned()),
                total_bytes: Some(1000),
                used_bytes: Some(100),
                free_bytes: Some(900),
                used_percent: Some(10.0),
                threshold_ratio: 0.8,
                error: None,
            },
            disks: Vec::new(),
            clickhouse: ClickHouseReport {
                available: true,
                error: None,
                stats_error: None,
                last_event_error: None,
                stats_at: Some(rfc3339(now)),
                kernel_packets: Some(10),
                kernel_drops: Some(0),
                kernel_ifdrops: Some(0),
                decode_errors: Some(0),
                stream_errors: Some(0),
                eve_lag_ms: Some(5),
                eve_events: Some(99),
                insert_queue_depth: Some(1),
                clickhouse_parts: Some(0),
                last_event_at: Some(rfc3339(last_event_at)),
                capture_pps: Some(1.0),
                capture_pps_basis: "test".to_owned(),
                storage: ClickHouseStorageReport::default(),
            },
            bandwidth_bps: None,
            bandwidth_note: "not collected".to_owned(),
            memcap: MemcapReport::not_collected(),
            rules: RulesSummary {
                current_version: Some("v1".to_owned()),
                loaded_count: 10,
                last_update_status: Some("success".to_owned()),
                last_update_at: Some(rfc3339(rules_at)),
                last_update_message: None,
                last_error: None,
                error: None,
                last_update_was_manual_rollback: false,
            },
            geoip: GeoIpSummary {
                available: false,
                enabled: false,
                expired: false,
                warning_days: 30,
                city_expired: false,
                asn_expired: false,
                city_age_days: None,
                asn_age_days: None,
                city_newest_build_date: None,
                asn_newest_build_date: None,
                files: 0,
                error: None,
            },
            spool: SpoolDirReport {
                path: "/spool".to_owned(),
                files: 0,
                bytes: 0,
                error: None,
            },
            alerts,
        };

        let text = render_sensor_status(&report);
        assert!(
            text.contains("  stats at 2026-12-17 01:30:00: kernel_packets=10"),
            "{text}"
        );
        assert!(
            text.contains("  last_event_at: 2026-12-17 01:00:00\n"),
            "{text}"
        );
        assert!(
            text.contains("rules: current=v1 loaded=10 last_update=success at=2026-12-17 00:00:00"),
            "{text}"
        );
        assert!(
            text.contains(
                "  - no_events: no EVE events for 1800s (last event at 2026-12-17 01:00:00)\n"
            ),
            "{text}"
        );
        let utc_tokens: Vec<&str> = text
            .split_whitespace()
            .filter(|token| {
                let token = token.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';' | ':'));
                token.len() >= 20
                    && token.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
                    && token.contains('T')
                    && token.ends_with('Z')
            })
            .collect();
        assert!(utc_tokens.is_empty(), "{utc_tokens:?}\n{text}");

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["generated_at"], "2026-12-16T17:30:00.000Z");
        assert_eq!(json["clickhouse"]["stats_at"], "2026-12-16T17:30:00.000Z");
        assert_eq!(
            json["clickhouse"]["last_event_at"],
            "2026-12-16T17:00:00.000Z"
        );
        assert_eq!(json["rules"]["last_update_at"], "2026-12-16T16:00:00.000Z");
        assert_eq!(
            json["alerts"][0]["message"],
            "no EVE events for 1800s (last event at 2026-12-16T17:00:00.000Z)"
        );
        assert!(json["alerts"][0].get("last_event_at").is_none(), "{json}");
    }

    #[test]
    fn spool_report_counts_regular_files() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-observe-spool-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.jsonl"), b"12345").unwrap();
        fs::write(dir.join("b.jsonl"), b"123").unwrap();
        fs::write(dir.join("c.bad"), b"1").unwrap();
        fs::create_dir(dir.join("subdir")).unwrap();
        let report = spool_dir_report(&dir);
        assert_eq!(report.files, 3);
        assert_eq!(report.bytes, 9);
        assert!(report.error.is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn clickhouse_storage_errors_redact_secrets_and_api_summary_drops_details() {
        let mut config = Config::default();
        config.storage.clickhouse.password = "super-secret".to_owned();
        config.rules.sources[0].auth_key = Some("rule-auth-secret".to_owned());
        let detail = describe_clickhouse_error(
            "ping",
            "Authentication failed for user default with super-secret",
            &config,
        );
        assert!(detail.contains("authentication failed"), "{detail}");
        assert!(!detail.contains("super-secret"), "{detail}");
        assert!(detail.contains("***"), "{detail}");

        let detail = describe_clickhouse_error(
            "system.parts",
            "connection failed for rule-auth-secret and super-secret",
            &config,
        );
        assert!(!detail.contains("super-secret"), "{detail}");
        assert!(!detail.contains("rule-auth-secret"), "{detail}");
        let summary = summarize_clickhouse_error(&detail);
        assert_eq!(summary, "ClickHouse error: connection");
        assert!(!summary.contains("super-secret"));
        assert!(!summary.contains("rule-auth-secret"));

        let schema =
            summarize_clickhouse_error("schema not ready: missing required table(s): sensor_stats");
        assert!(
            schema.starts_with("schema error (required tables: "),
            "{schema}"
        );
        assert!(schema.contains("sensor_stats"), "{schema}");
        assert!(!schema.contains("missing required table"));
        assert_eq!(
            summarize_clickhouse_error("ClickHouse is unreachable"),
            "unavailable"
        );
        assert_eq!(
            summarize_clickhouse_error("system.disks: query failed: secret SQL text"),
            "ClickHouse error: query"
        );
    }

    #[test]
    fn rules_summary_keeps_last_update_when_current_link_read_fails() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-observe-rules-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("status.json"),
            r#"{
                "current_version": "v1",
                "consecutive_failures": 1,
                "last_error": "reload failed: timeout",
                "last_update": {
                    "at": "2026-01-01T00:00:00Z",
                    "status": "failed",
                    "version": "v1",
                    "message": "reload failed: timeout",
                    "rules": 42,
                    "added": 0,
                    "removed": 0,
                    "changed": 0
                }
            }"#,
        )
        .unwrap();
        // `current` read_link fails when it is a directory, so `rules::status`
        // errors after `read_status` succeeded.
        fs::create_dir_all(dir.join("current")).unwrap();
        let mut config = Config::default();
        config.rules.rules_dir = dir.clone();
        let summary = rules_summary(&config);
        assert!(summary.error.is_some(), "{summary:?}");
        assert_eq!(summary.current_version.as_deref(), Some("v1"));
        assert_eq!(summary.last_update_status.as_deref(), Some("failed"));
        assert_eq!(
            summary.last_update_message.as_deref(),
            Some("reload failed: timeout")
        );
        assert_eq!(summary.loaded_count, 42);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn disk_targets_deduplicate_same_filesystem() {
        let mut config = Config::default();
        let dir = std::env::temp_dir().join(format!(
            "sentinel-observe-disks-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let data = dir.join("data");
        let flows = dir.join("flows");
        let ring = dir.join("ring");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&flows).unwrap();
        fs::create_dir_all(&ring).unwrap();
        config.paths.data_dir = data.clone();
        config.pcap.flows_dir = flows.clone();
        config.pcap.ring_dir = Some(ring.clone());
        let targets = collect_disk_targets(&config);
        assert_eq!(targets.len(), 1, "same temp fs must dedup: {targets:?}");
        assert_eq!(targets[0].paths.len(), 3);
        assert!(targets[0].paths.contains(&data.display().to_string()));
        assert!(targets[0].paths.contains(&flows.display().to_string()));
        assert!(targets[0].paths.contains(&ring.display().to_string()));
        assert!(targets[0].used_percent.is_some());
        fs::remove_dir_all(&dir).unwrap();
    }
}
