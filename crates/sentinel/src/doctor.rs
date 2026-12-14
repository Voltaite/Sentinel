//! `sentinel doctor`: preflight checks against the local host.
//!
//! Each check is independent: a missing tool, an unreadable file or an
//! unreachable server becomes a `fail` or `warn` result with a human-readable
//! detail, never a panic. The exit code is `1` when at least one check fails
//! and `0` otherwise; warnings do not fail the command.
//!
//! Two implementation choices worth knowing:
//!
//! - Free disk space comes from `df -Pk` rather than `statvfs`, because
//!   `statvfs` needs `unsafe` and the workspace forbids it (`unsafe_code =
//!   "forbid"`). `df -Pk` is POSIX and reports 1024-byte blocks.
//! - Kernel tuning, capabilities and process identity are read from `/proc`
//!   directly, so no extra crate is needed.
//!
//! Human-readable output goes through `tracing` (stderr); `--json` writes only
//! JSON to stdout, so scripts can redirect it.

use std::fs;
use std::io::{self, ErrorKind, Write as _};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

use crate::config::{CaptureMode, Config};
use crate::store::ClickHouseStore;

/// Tables expected after `ClickHouseStore::migrate`.
pub const EXPECTED_CLICKHOUSE_TABLES: [&str; 10] = [
    "alerts",
    "dns",
    "flows",
    "flows_1m",
    "http",
    "pcap",
    "rule_sources",
    "rule_updates",
    "sensor_stats",
    "tls",
];

/// Minimum `net.core.rmem_max` considered adequate for capture buffers.
pub const MIN_RMEM_MAX: u64 = 16 * 1024 * 1024;
/// Minimum `net.core.netdev_max_backlog` considered adequate.
pub const MIN_NETDEV_MAX_BACKLOG: u64 = 8192;
/// How long `suricata --build-info` may take before the doctor gives up.
const BUILD_INFO_TIMEOUT: Duration = Duration::from_secs(5);

/// Outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Everything looks right.
    Pass,
    /// Usable, but something should be fixed before production.
    Warn,
    /// The sensor cannot work as configured.
    Fail,
}

impl Status {
    /// Lowercase label used in both the table and the JSON output.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Warn => "warn",
            Status::Fail => "fail",
        }
    }
}

/// One line of the report.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    /// Stable check name (`kernel`, `interfaces`, ...).
    pub name: &'static str,
    /// Result.
    pub status: Status,
    /// One-line explanation, including the values that were inspected.
    pub detail: String,
}

/// Totals over a [`Report`].
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Summary {
    /// Number of checks that ran.
    pub total: usize,
    /// Checks that passed.
    pub ok: usize,
    /// Checks that warned.
    pub warn: usize,
    /// Checks that failed.
    pub fail: usize,
}

impl Summary {
    fn of(checks: &[Check]) -> Self {
        let mut summary = Summary {
            total: checks.len(),
            ..Summary::default()
        };
        for check in checks {
            match check.status {
                Status::Pass => summary.ok += 1,
                Status::Warn => summary.warn += 1,
                Status::Fail => summary.fail += 1,
            }
        }
        summary
    }

    /// Trailing summary line, e.g. `7 checks, 6 ok, 1 warn, 0 fail`.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{} checks, {} ok, {} warn, {} fail",
            self.total, self.ok, self.warn, self.fail
        )
    }
}

/// The whole doctor result.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// One entry per check, in a fixed order.
    pub checks: Vec<Check>,
    /// Totals.
    pub summary: Summary,
}

impl Report {
    /// Build a report from already-run checks.
    ///
    /// Details are collapsed to a single line: a server error often carries
    /// its own newlines, and the table has one row per check.
    #[must_use]
    pub fn new(checks: Vec<Check>) -> Self {
        let checks: Vec<Check> = checks
            .into_iter()
            .map(|check| Check {
                detail: one_line(&check.detail),
                ..check
            })
            .collect();
        let summary = Summary::of(&checks);
        Self { checks, summary }
    }

    /// Process exit code: `1` if any check failed, else `0`.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.summary.fail > 0 { 1 } else { 0 }
    }

    /// Render the human-readable table plus the summary line.
    #[must_use]
    pub fn render(&self) -> String {
        let name_width = self
            .checks
            .iter()
            .map(|check| check.name.len())
            .max()
            .unwrap_or(0)
            .max("name".len());
        let status_width = "status".len().max(4);

        let mut out = String::new();
        out.push_str(&format!(
            "{:<name_width$}  {:<status_width$}  detail\n",
            "name", "status"
        ));
        for check in &self.checks {
            out.push_str(&format!(
                "{:<name_width$}  {:<status_width$}  {}\n",
                check.name,
                check.status.label(),
                check.detail
            ));
        }
        out.push_str(&self.summary.line());
        out
    }
}

/// Run every enabled check and return the process exit code.
///
/// `json` selects machine-readable output on stdout; the human table goes to
/// `tracing` (stderr).
pub async fn run(config: &Config, json: bool) -> u8 {
    let report = collect(config).await;

    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(err) => {
                tracing::error!("failed to serialize the doctor report: {err}");
                return 2;
            }
        }
    } else {
        tracing::info!(target: "sentinel::doctor", "{}", report.render());
    }

    report.exit_code()
}

/// Run the checks configured in `config`, in a fixed order.
pub async fn collect(config: &Config) -> Report {
    let mut checks = Vec::new();
    let switches = &config.doctor.checks;

    // `--build-info` starts Suricata once; run it at most once per report.
    let build_info = if switches.capture || switches.suricata {
        suricata_build_info(config).await
    } else {
        Err("the capture and suricata checks are disabled".to_owned())
    };

    if switches.kernel_version {
        checks.push(check_kernel(config));
    }
    if switches.interfaces {
        checks.push(check_interfaces(config));
    }
    if switches.capture {
        checks.push(check_capture(config, &build_info));
    }
    if switches.suricata {
        checks.push(check_suricata(config, &build_info));
    }
    if switches.clickhouse {
        checks.push(check_clickhouse(config).await);
    }
    if switches.disk_space {
        checks.push(check_disk(config));
    }
    if switches.permissions {
        checks.push(check_permissions(config));
    }
    if switches.paths {
        checks.push(check_paths(config));
    }

    Report::new(checks)
}

fn check_kernel(config: &Config) -> Check {
    let required = u64::from(config.doctor.required_kernel_major);
    let release = fs::read_to_string("/proc/sys/kernel/osrelease");

    let mut status = Status::Pass;
    let mut detail = match &release {
        Ok(text) => {
            let release = text.trim();
            match kernel_major(release) {
                Some(major) if major >= required => {
                    format!("kernel {release} (major {major} >= {required})")
                }
                Some(major) => {
                    status = Status::Fail;
                    format!("kernel {release} (major {major} < required {required})")
                }
                None => {
                    status = Status::Fail;
                    format!("kernel {release} (cannot parse the major version)")
                }
            }
        }
        Err(err) => {
            status = Status::Fail;
            format!("cannot read /proc/sys/kernel/osrelease: {err}")
        }
    };

    for (path, minimum, label) in [
        (
            "/proc/sys/net/core/rmem_max",
            MIN_RMEM_MAX,
            "net.core.rmem_max",
        ),
        (
            "/proc/sys/net/core/netdev_max_backlog",
            MIN_NETDEV_MAX_BACKLOG,
            "net.core.netdev_max_backlog",
        ),
    ] {
        match read_u64(path) {
            Ok(value) if value >= minimum => {
                detail.push_str(&format!("; {label}={value}"));
            }
            Ok(value) => {
                if status == Status::Pass {
                    status = Status::Warn;
                }
                detail.push_str(&format!(
                    "; {label}={value} (below {minimum}, raise it before enabling capture)"
                ));
            }
            Err(err) => {
                if status == Status::Pass {
                    status = Status::Warn;
                }
                detail.push_str(&format!("; {label} unreadable: {err}"));
            }
        }
    }

    Check {
        name: "kernel",
        status,
        detail,
    }
}

fn check_interfaces(config: &Config) -> Check {
    let interface = config.capture_interface().trim();
    if interface.is_empty() || interface.contains('/') || interface == "." || interface == ".." {
        return Check {
            name: "interfaces",
            status: Status::Fail,
            detail: format!("capture interface {interface:?} is not a usable interface name"),
        };
    }

    let flags_path = format!("/sys/class/net/{interface}/flags");
    match fs::read_to_string(&flags_path) {
        Ok(text) => match parse_flags(text.trim()) {
            Some(flags) => {
                let promiscuous = flags & IFF_PROMISC != 0;
                let state = if flags & IFF_UP != 0 { "up" } else { "down" };
                if promiscuous {
                    Check {
                        name: "interfaces",
                        status: Status::Pass,
                        detail: format!("{interface} exists, {state}, IFF_PROMISC set"),
                    }
                } else {
                    Check {
                        name: "interfaces",
                        status: Status::Warn,
                        detail: format!(
                            "{interface} exists, {state}, promiscuous mode off (capture will only see unicast to the host; `ip link set {interface} promisc on`)"
                        ),
                    }
                }
            }
            None => Check {
                name: "interfaces",
                status: Status::Warn,
                detail: format!("{interface} exists but {flags_path} is unparseable: {text:?}"),
            },
        },
        Err(err) => Check {
            name: "interfaces",
            status: Status::Fail,
            detail: format!(
                "interface {interface} not found ({flags_path}: {err}); available: {}",
                available_interfaces()
            ),
        },
    }
}

/// Capture readiness: engine choice versus Suricata's build, promiscuous mode
/// and the two sysctls that size the capture ring. `build_info` is computed
/// once by [`collect`].
fn check_capture(config: &Config, build_info: &Result<String, String>) -> Check {
    let interface = config.capture_interface();
    let mode = config.capture.mode;
    let mut parts: Vec<String> = Vec::new();
    let mut status = Status::Pass;

    let xdp_supported = build_info
        .as_ref()
        .map(|text| has_af_xdp(text))
        .unwrap_or(false);

    match mode {
        CaptureMode::AfPacket => parts.push("engine af-packet (always available)".to_owned()),
        CaptureMode::AfXdp if xdp_supported => {
            parts.push("engine af-xdp (compiled into Suricata)".to_owned());
        }
        CaptureMode::AfXdp => {
            status = Status::Fail;
            let reason = match build_info {
                Ok(_) => "this Suricata build has no AF_XDP support".to_owned(),
                Err(err) => format!("cannot confirm AF_XDP support: {err}"),
            };
            parts.push(format!("engine af-xdp requested but {reason}"));
        }
        CaptureMode::Auto if xdp_supported => parts
            .push("engine auto: AF_XDP is compiled in, AF_PACKET remains the fallback".to_owned()),
        CaptureMode::Auto => {
            if let Err(err) = build_info {
                if status == Status::Pass {
                    status = Status::Warn;
                }
                parts.push(format!(
                    "engine auto: cannot determine AF_XDP support ({err}); AF_PACKET works"
                ));
            } else {
                parts.push(
                    "engine auto: no AF_XDP in this Suricata build, capture falls back to AF_PACKET"
                        .to_owned(),
                );
            }
        }
    }

    // Without a PCI/USB device node the interface has no driver to attach an
    // XDP program to (loopback, veth, bridges). This is the case
    // `suricata-dev.sh` observes as "using: 0 thread(s)".
    if !matches!(mode, CaptureMode::AfPacket) && xdp_supported {
        let has_driver = Path::new("/sys/class/net")
            .join(interface)
            .join("device")
            .exists();
        if has_driver {
            parts.push(format!("{interface} has a driver-backed netdev for XDP"));
        } else if matches!(mode, CaptureMode::AfXdp) {
            status = Status::Fail;
            parts.push(format!(
                "{interface} has no driver-backed netdev; AF_XDP cannot attach, use af-packet"
            ));
        } else {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!(
                "{interface} has no driver-backed netdev; auto falls back to AF_PACKET"
            ));
        }
    }

    let flags_path = format!("/sys/class/net/{interface}/flags");
    match fs::read_to_string(&flags_path)
        .ok()
        .and_then(|text| parse_flags(text.trim()))
    {
        Some(flags) if flags & IFF_PROMISC != 0 => {
            parts.push(format!("{interface} is promiscuous"));
        }
        Some(_) => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!(
                "{interface} is not promiscuous (run `ip link set {interface} promisc on`)"
            ));
        }
        None => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!("cannot read {flags_path}"));
        }
    }

    match read_u64("/proc/sys/net/core/rmem_max") {
        Ok(value) if value >= MIN_RMEM_MAX => parts.push(format!("net.core.rmem_max={value}")),
        Ok(value) => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!(
                "net.core.rmem_max={value} is below {MIN_RMEM_MAX}; the capture ring may drop packets"
            ));
        }
        Err(err) => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!("net.core.rmem_max unreadable: {err}"));
        }
    }

    match read_u64("/proc/sys/net/core/netdev_max_backlog") {
        Ok(value) if value >= MIN_NETDEV_MAX_BACKLOG => {
            parts.push(format!("net.core.netdev_max_backlog={value}"));
        }
        Ok(value) => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!(
                "net.core.netdev_max_backlog={value} is below {MIN_NETDEV_MAX_BACKLOG}"
            ));
        }
        Err(err) => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!("net.core.netdev_max_backlog unreadable: {err}"));
        }
    }

    // The capture templates are rendered by `sentinel capture render`; a
    // missing file means Suricata has no generated configuration yet. The
    // check is structural (a full parse would run `suricata -T`, which the
    // rules update path already does for a candidate ruleset).
    let rendered = config.paths.run_dir.join("suricata.yaml");
    match fs::read_to_string(&rendered) {
        Ok(text) if text.contains("{{") => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!(
                "{} still contains template placeholders; rerun `sentinel capture render`",
                rendered.display()
            ));
        }
        Ok(text) if !text.contains("eve-log:") || !text.contains("outputs:") => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!(
                "{} does not look like a Suricata capture config (no outputs/eve-log); \
                 rerun `sentinel capture render`",
                rendered.display()
            ));
        }
        Ok(_) => parts.push(format!("rendered Suricata config {}", rendered.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!(
                "no rendered Suricata config at {}; run `sentinel capture render`",
                rendered.display()
            ));
        }
        Err(err) => {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!(
                "cannot read the rendered Suricata config {}: {err}",
                rendered.display()
            ));
        }
    }

    Check {
        name: "capture",
        status,
        detail: parts.join("; "),
    }
}

/// Run `suricata --build-info` once, with a timeout.
async fn suricata_build_info(config: &Config) -> Result<String, String> {
    let binary = &config.suricata.binary;
    if !binary.is_file() {
        return Err(format!(
            "suricata binary {} is missing or not a regular file",
            binary.display()
        ));
    }

    let output = tokio::time::timeout(
        BUILD_INFO_TIMEOUT,
        tokio::process::Command::new(binary)
            .arg("--build-info")
            .output(),
    )
    .await
    .map_err(|_| {
        format!(
            "{} --build-info timed out after {}s",
            binary.display(),
            BUILD_INFO_TIMEOUT.as_secs()
        )
    })?
    .map_err(|err| format!("cannot run {} --build-info: {err}", binary.display()))?;

    if !output.status.success() {
        return Err(format!(
            "{} --build-info exited with {}",
            binary.display(),
            output.status
        ));
    }

    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok(text)
}

/// Whether `suricata --build-info` mentions AF_XDP as available.
fn has_af_xdp(build_info: &str) -> bool {
    build_info.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        if lower.contains("af_xdp support") {
            !lower.contains("no") && !lower.contains("false")
        } else {
            lower.contains("af_xdp")
        }
    })
}

fn check_suricata(config: &Config, build_info: &Result<String, String>) -> Check {
    let binary = &config.suricata.binary;
    if !binary.exists() {
        return Check {
            name: "suricata",
            status: Status::Fail,
            detail: format!(
                "suricata binary {} not found; install Suricata 8.0+ (e.g. `apt install suricata`)",
                binary.display()
            ),
        };
    }
    if !binary.is_file() {
        return Check {
            name: "suricata",
            status: Status::Fail,
            detail: format!("{} exists but is not a regular file", binary.display()),
        };
    }

    let text = match build_info {
        Ok(text) => text,
        Err(err) => {
            return Check {
                name: "suricata",
                status: Status::Fail,
                detail: err.clone(),
            };
        }
    };

    match suricata_version(text) {
        Some((major, minor, patch)) if major >= 8 => Check {
            name: "suricata",
            status: Status::Pass,
            detail: format!(
                "{} reports Suricata {major}.{minor}.{patch}",
                binary.display()
            ),
        },
        Some((major, minor, patch)) => Check {
            name: "suricata",
            status: Status::Fail,
            detail: format!(
                "{} reports Suricata {major}.{minor}.{patch}; 8.0 or newer is required",
                binary.display()
            ),
        },
        None => Check {
            name: "suricata",
            status: Status::Warn,
            detail: format!(
                "{} runs but its version could not be parsed from --build-info",
                binary.display()
            ),
        },
    }
}

async fn check_clickhouse(config: &Config) -> Check {
    let clickhouse = &config.storage.clickhouse;
    let display_url = clickhouse.display_url();
    let store = match ClickHouseStore::connect(clickhouse).await {
        Ok(store) => store,
        Err(err) => {
            return Check {
                name: "clickhouse",
                status: Status::Fail,
                detail: format!("cannot build a client for {display_url}: {err:#}"),
            };
        }
    };

    if let Err(err) = store.ping().await {
        return Check {
            name: "clickhouse",
            status: Status::Fail,
            detail: format!("ping to {display_url} failed: {err:#}"),
        };
    }

    match store.list_tables().await {
        Ok(tables) => {
            let missing: Vec<&str> = EXPECTED_CLICKHOUSE_TABLES
                .iter()
                .copied()
                .filter(|table| !tables.iter().any(|name| name == table))
                .collect();
            if missing.is_empty() {
                Check {
                    name: "clickhouse",
                    status: Status::Pass,
                    detail: format!(
                        "{display_url} reachable, database {} has all {} tables",
                        clickhouse.database,
                        EXPECTED_CLICKHOUSE_TABLES.len()
                    ),
                }
            } else {
                Check {
                    name: "clickhouse",
                    status: Status::Warn,
                    detail: format!(
                        "database {} is missing {} table(s): {}; `sentinel pcap replay` migrates first",
                        clickhouse.database,
                        missing.len(),
                        missing.join(", ")
                    ),
                }
            }
        }
        Err(err) => Check {
            name: "clickhouse",
            status: Status::Fail,
            detail: format!("cannot list tables in {}: {err:#}", clickhouse.database),
        },
    }
}

fn check_disk(config: &Config) -> Check {
    let dir = &config.paths.data_dir;
    let minimum = config.doctor.min_free_bytes;
    let exists = dir.is_dir();

    match free_bytes(dir) {
        Ok(free) if free >= minimum => Check {
            name: "disk",
            status: if exists { Status::Pass } else { Status::Warn },
            detail: if exists {
                format!(
                    "{} has {} free (>= {})",
                    dir.display(),
                    human_bytes(free),
                    human_bytes(minimum)
                )
            } else {
                format!(
                    "{} does not exist yet; its filesystem has {} free (>= {}, it is created on first use)",
                    dir.display(),
                    human_bytes(free),
                    human_bytes(minimum)
                )
            },
        },
        Ok(free) => Check {
            name: "disk",
            status: Status::Fail,
            detail: format!(
                "{} has only {} free (< {})",
                dir.display(),
                human_bytes(free),
                human_bytes(minimum)
            ),
        },
        Err(err) => Check {
            name: "disk",
            status: Status::Fail,
            detail: format!("cannot determine free space for {}: {err:#}", dir.display()),
        },
    }
}

fn check_permissions(config: &Config) -> Check {
    let mut problems: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut writable: Vec<String> = Vec::new();

    for dir in [
        &config.paths.data_dir,
        &config.paths.log_dir,
        &config.paths.run_dir,
        &config.paths.pcap_dir,
        &config.storage.clickhouse.spool_dir,
    ] {
        if dir.is_dir() {
            match probe_writable(dir) {
                Ok(()) => writable.push(dir.display().to_string()),
                Err(err) => problems.push(format!("{} is not writable: {err}", dir.display())),
            }
            if let Ok(metadata) = fs::metadata(dir) {
                let mode = metadata.permissions().mode();
                if has_group_or_other_write(mode) {
                    warnings.push(format!(
                        "{} mode {:04o} allows group/other writes (tighten it for PCAP data)",
                        dir.display(),
                        mode & 0o7777
                    ));
                }
            }
        } else if dir.exists() {
            problems.push(format!("{} exists but is not a directory", dir.display()));
        } else if nearest_existing_ancestor(dir).is_some_and(is_writable_dir) {
            warnings.push(format!(
                "{} does not exist yet (parent is writable)",
                dir.display()
            ));
        } else {
            problems.push(format!(
                "{} does not exist and cannot be created",
                dir.display()
            ));
        }
    }

    // Sentinel does not write PCAPs; Suricata does. We cannot know Suricata's
    // uid/groups from here, so the verdict is derived from the directory mode
    // and anything short of "certainly writable" is a warning with the
    // operation the operator has to perform.
    let ring = &config.capture.ring_dir;
    if ring.is_dir() {
        match fs::metadata(ring) {
            Ok(metadata) => {
                let mode = metadata.permissions().mode();
                if suricata_write_uncertain(mode & 0o777, effective_uid()) {
                    warnings.push(format!(
                        "cannot confirm Suricata can write {} (mode {:04o}, owner {}:{}, sentinel uid {:?}); \
                         add Suricata to the owning group and grant group write (e.g. sentinel-capture)",
                        ring.display(),
                        mode & 0o7777,
                        metadata.uid(),
                        metadata.gid(),
                        effective_uid()
                    ));
                }
            }
            Err(err) => warnings.push(format!(
                "cannot inspect {} to confirm Suricata can write it: {err}",
                ring.display()
            )),
        }
    } else if !ring.exists() {
        warnings.push(format!(
            "capture.ring_dir {} does not exist yet (Suricata creates it on start)",
            ring.display()
        ));
    }

    let status = if !problems.is_empty() {
        Status::Fail
    } else if !warnings.is_empty() {
        Status::Warn
    } else {
        Status::Pass
    };

    let mut parts = Vec::new();
    if !writable.is_empty() {
        parts.push(format!("writable: {}", writable.join(", ")));
    }
    parts.extend(warnings);
    parts.extend(problems);
    let detail = if parts.is_empty() {
        "directories writable; capture ring writable by Suricata".to_owned()
    } else {
        parts.join("; ")
    };

    Check {
        name: "permissions",
        status,
        detail,
    }
}

fn check_paths(config: &Config) -> Check {
    let dirs = [
        ("pcap", &config.paths.pcap_dir),
        ("ring", &config.capture.ring_dir),
        ("spool", &config.storage.clickhouse.spool_dir),
    ];
    let mut status = Status::Pass;
    let mut parts: Vec<String> = Vec::new();

    for (label, dir) in dirs {
        if dir.is_dir() {
            parts.push(format!("{label} {} exists", dir.display()));
        } else if dir.exists() {
            status = Status::Fail;
            parts.push(format!("{label} {} is not a directory", dir.display()));
        } else if nearest_existing_ancestor(dir).is_some_and(is_writable_dir) {
            if status == Status::Pass {
                status = Status::Warn;
            }
            parts.push(format!(
                "{label} {} does not exist yet (the parent is writable; it is created on first use)",
                dir.display()
            ));
        } else {
            status = Status::Fail;
            parts.push(format!(
                "{label} {} does not exist and cannot be created",
                dir.display()
            ));
        }
    }

    Check {
        name: "paths",
        status,
        detail: parts.join("; "),
    }
}

/// IFF_UP from `net/if.h`.
const IFF_UP: u64 = 0x1;
/// IFF_PROMISC from `net/if.h`.
const IFF_PROMISC: u64 = 0x100;

/// Parse a sysfs `flags` value such as `0x1003`.
fn parse_flags(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(digits, 16).ok()
}

/// Read a single positive integer from a sysctl file.
fn read_u64(path: &str) -> Result<u64> {
    let text = fs::read_to_string(path).with_context(|| format!("cannot read {path}"))?;
    text.trim()
        .parse::<u64>()
        .with_context(|| format!("{path} does not hold a number: {text:?}"))
}

/// Major component of a kernel release such as `6.12.100+deb13-cloud-amd64`.
fn kernel_major(release: &str) -> Option<u64> {
    let digits: String = release.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// Parse `Suricata version X.Y.Z` out of `suricata --build-info` output.
fn suricata_version(text: &str) -> Option<(u64, u64, u64)> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let Some(position) = lower.find("suricata version") else {
            continue;
        };
        let rest = &line[position + "suricata version".len()..];
        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        let mut parts = token.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts
            .next()
            .and_then(|part| part.parse::<u64>().ok())
            .unwrap_or(0);
        let patch = parts
            .next()
            .and_then(|part| part.parse::<u64>().ok())
            .unwrap_or(0);
        return Some((major, minor, patch));
    }
    None
}

/// Free bytes on the filesystem that holds `path`, from `df -Pk`.
///
/// A path that does not exist yet is resolved to its nearest existing
/// ancestor, which is the filesystem it will be created on.
fn free_bytes(path: &Path) -> Result<u64> {
    let target = nearest_existing_ancestor(path)
        .ok_or_else(|| anyhow!("no existing ancestor of {}", path.display()))?;
    let output = Command::new("df")
        .arg("-Pk")
        .arg(target)
        .output()
        .context("failed to run df")?;
    if !output.status.success() {
        bail!(
            "df -Pk {} failed ({}): {}",
            target.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_df_available(&text).ok_or_else(|| anyhow!("cannot parse df -Pk output: {text:?}"))
}

/// Available 1024-byte blocks (column 4) from `df -Pk`, converted to bytes.
fn parse_df_available(text: &str) -> Option<u64> {
    let line = text.lines().filter(|line| !line.trim().is_empty()).nth(1)?;
    let blocks: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    Some(blocks.saturating_mul(1024))
}

fn human_bytes(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    const KIB: u64 = 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Collapse newlines and repeated whitespace into single spaces.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn nearest_existing_ancestor(path: &Path) -> Option<&Path> {
    path.ancestors().find(|candidate| candidate.exists())
}

fn is_writable_dir(path: &Path) -> bool {
    path.is_dir() && probe_writable(path).is_ok()
}

/// Group or other write bit set in a `st_mode` value.
fn has_group_or_other_write(mode: u32) -> bool {
    mode & 0o022 != 0
}

/// Create, write and remove a uniquely named probe file to prove `dir` is
/// writable.
///
/// The name carries the pid, a timestamp and an attempt counter so two doctors
/// (or two concurrent runs) do not collide. An existing file is retried with a
/// fresh name; any other error is returned as-is.
fn probe_writable(dir: &Path) -> io::Result<()> {
    let mut last_collision = None;
    for attempt in 0..8u32 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let file = dir.join(format!(
            ".sentinel-doctor-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
        {
            Ok(mut handle) => {
                handle.write_all(b"ok")?;
                drop(handle);
                return fs::remove_file(&file);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => last_collision = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_collision.unwrap_or_else(|| {
        io::Error::new(
            ErrorKind::AlreadyExists,
            "could not find a free probe file name",
        )
    }))
}

/// Effective UID from a `/proc/self/status` body: `Uid:` holds real,
/// effective, saved and filesystem ids in that order.
fn uid_from_status(text: &str) -> Option<u32> {
    let line = text.lines().find(|line| line.starts_with("Uid:"))?;
    line["Uid:".len()..].split_whitespace().nth(1)?.parse().ok()
}

fn effective_uid() -> Option<u32> {
    uid_from_status(&fs::read_to_string("/proc/self/status").ok()?)
}

/// Whether it is impossible to prove (from the directory mode alone) that the
/// Suricata process can write `dir`.
///
/// `mode` is the permission bits (`st_mode & 0o777`). Root can always write;
/// a world-writable directory is writable by everyone. Anything else depends
/// on the uid/gid Suricata runs as, which Sentinel cannot observe.
fn suricata_write_uncertain(mode: u32, euid: Option<u32>) -> bool {
    euid != Some(0) && mode & 0o002 == 0
}

fn available_interfaces() -> String {
    let mut names: Vec<String> = fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, DoctorChecks, DoctorConfig};

    fn check(name: &'static str, status: Status, detail: &str) -> Check {
        Check {
            name,
            status,
            detail: detail.to_owned(),
        }
    }

    #[test]
    fn kernel_major_parses_common_releases() {
        assert_eq!(kernel_major("6.12.100+deb13-cloud-amd64"), Some(6));
        assert_eq!(kernel_major("5.15.0-91-generic"), Some(5));
        assert_eq!(kernel_major("rc1"), None);
        assert_eq!(kernel_major(""), None);
    }

    #[test]
    fn flags_parse_hex_with_and_without_prefix() {
        assert_eq!(parse_flags("0x1003"), Some(0x1003));
        assert_eq!(parse_flags("0x9"), Some(0x9));
        assert_eq!(parse_flags("1003"), Some(0x1003));
        assert_eq!(parse_flags("nope"), None);
    }

    #[test]
    fn interface_flag_bits_are_detected() {
        let up_and_promisc = parse_flags("0x1103").unwrap();
        assert_ne!(up_and_promisc & IFF_UP, 0);
        assert_ne!(up_and_promisc & IFF_PROMISC, 0);

        let down = parse_flags("0x1002").unwrap();
        assert_eq!(down & IFF_UP, 0);
        assert_eq!(down & IFF_PROMISC, 0);
    }

    #[test]
    fn suricata_version_is_read_from_build_info() {
        let text = "This is Suricata version 8.0.8 RELEASE\nFeatures: NFQ PCAP_SET_BUFF\n";
        assert_eq!(suricata_version(text), Some((8, 0, 8)));

        let text = "suricata: This is Suricata version 7.0.3 RELEASE";
        assert_eq!(suricata_version(text), Some((7, 0, 3)));

        assert_eq!(suricata_version("no version here"), None);
    }

    #[test]
    fn af_xdp_support_is_detected_from_build_info() {
        assert!(has_af_xdp("AF_XDP support: yes"));
        assert!(has_af_xdp("Features: PCAP_SET_BUFF AF_PACKET AF_XDP"));
        assert!(!has_af_xdp("AF_XDP support: no"));
        assert!(!has_af_xdp("This is Suricata version 8.0.8 RELEASE"));
    }

    #[test]
    fn df_output_is_parsed() {
        let text = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                    /dev/sda1 1000000 400000 600000 40% /\n";
        assert_eq!(parse_df_available(text), Some(600_000 * 1024));
        assert_eq!(parse_df_available("garbage"), None);
    }

    #[test]
    fn human_bytes_uses_binary_units() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(10 * 1024 * 1024 * 1024), "10.0 GiB");
    }

    #[test]
    fn effective_uid_reads_the_second_status_column() {
        let status = "Name:\tsentinel\nUid:\t1000\t0\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(uid_from_status(status), Some(0));
        assert_eq!(uid_from_status("Name:\tsentinel\n"), None);
    }

    #[test]
    fn group_and_other_write_bits_are_detected() {
        assert!(has_group_or_other_write(0o775));
        assert!(has_group_or_other_write(0o757));
        assert!(!has_group_or_other_write(0o700));
        assert!(!has_group_or_other_write(0o750));
    }

    #[test]
    fn suricata_write_certainty_uses_mode_and_uid() {
        // Root can write anything.
        assert!(!suricata_write_uncertain(0o750, Some(0)));
        // World-writable is certain regardless of uid.
        assert!(!suricata_write_uncertain(0o777, Some(1000)));
        // Group-owned but not world-writable: Sentinel cannot know Suricata's
        // groups, so this is uncertain.
        assert!(suricata_write_uncertain(0o770, Some(1000)));
        assert!(suricata_write_uncertain(0o750, Some(1000)));
        assert!(suricata_write_uncertain(0o750, None));
    }

    #[test]
    fn probe_writable_cleans_up_after_itself() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-doctor-probe-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        probe_writable(&dir).unwrap();
        let leftover: Vec<_> = fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).collect();
        assert!(leftover.is_empty(), "probe file was not removed");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn report_summarises_and_renders() {
        let report = Report::new(vec![
            check("kernel", Status::Pass, "kernel 6.12"),
            check("interfaces", Status::Warn, "promiscuous mode off"),
        ]);
        assert_eq!(report.summary.total, 2);
        assert_eq!(report.summary.ok, 1);
        assert_eq!(report.summary.warn, 1);
        assert_eq!(report.exit_code(), 0);

        let rendered = report.render();
        assert!(rendered.contains("kernel"), "{rendered}");
        assert!(rendered.contains("warn"), "{rendered}");
        assert!(
            rendered.ends_with("2 checks, 1 ok, 1 warn, 0 fail"),
            "{rendered}"
        );
    }

    #[test]
    fn fail_sets_the_exit_code() {
        let report = Report::new(vec![check("suricata", Status::Fail, "missing")]);
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.summary.line(), "1 checks, 0 ok, 0 warn, 1 fail");
    }

    #[test]
    fn multi_line_details_are_collapsed() {
        let report = Report::new(vec![check(
            "clickhouse",
            Status::Fail,
            "ping failed: Code: 194\nAuthentication failed\n\t(REQUIRED_PASSWORD)",
        )]);
        assert_eq!(
            report.checks[0].detail,
            "ping failed: Code: 194 Authentication failed (REQUIRED_PASSWORD)"
        );
        assert_eq!(report.render().lines().count(), 3);
    }

    #[test]
    fn report_serializes_to_json_with_a_summary_object() {
        let report = Report::new(vec![check("kernel", Status::Pass, "ok")]);
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["checks"][0]["name"], "kernel");
        assert_eq!(value["checks"][0]["status"], "pass");
        assert_eq!(value["summary"]["total"], 1);
        assert_eq!(value["summary"]["fail"], 0);
    }

    #[tokio::test]
    async fn disabled_checks_are_skipped() {
        let config = Config {
            doctor: DoctorConfig {
                checks: DoctorChecks {
                    kernel_version: false,
                    interfaces: false,
                    capture: false,
                    suricata: false,
                    clickhouse: false,
                    disk_space: false,
                    permissions: false,
                    paths: false,
                },
                ..DoctorConfig::default()
            },
            ..Config::default()
        };
        let report = collect(&config).await;
        assert!(report.checks.is_empty());
        assert_eq!(report.exit_code(), 0);
    }
}
