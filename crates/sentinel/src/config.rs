//! Typed Sentinel configuration.
//!
//! The configuration is a TOML document with one table per concern (server,
//! sensor, capture, ingest, pcap, syslog, storage, paths, suricata, auth,
//! geoip, rules, behavior, anomaly, ai, ntp, doctor). Every table is optional: a
//! missing table, or a missing key inside it, falls back to the built-in
//! defaults below, so an empty file is a valid configuration.
//!
//! Unknown keys are rejected. TOML parse errors (including an unknown key)
//! carry the line and column of the offending key, which is what `sentinel
//! config check` and `sentinel doctor` surface to operators.
//!
//! Defaults mirror [`Config::default`] and the checked-in example at
//! `config/sentinel.example.toml`; a test keeps the two from drifting.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
/// Default cap on the total bytes held by the spool (2 GiB).
pub const DEFAULT_CLICKHOUSE_SPOOL_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default cap on the number of spool files.
pub const DEFAULT_CLICKHOUSE_SPOOL_MAX_FILES: u64 = 20_000;
/// Default timeout for one ClickHouse operation (insert, select, ping).
pub const DEFAULT_CLICKHOUSE_OPERATION_TIMEOUT_MS: u64 = 10_000;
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
/// Legacy PCAP enable switch; on by default (with `mode` absent this maps to
/// `alerts`).
pub const DEFAULT_PCAP_ENABLED: bool = true;
/// Default directory for extracted per-flow captures.
pub const DEFAULT_PCAP_FLOWS_DIR: &str = "/var/lib/sentinel/pcap/flows";
/// Default retention of extracted per-flow captures, in days.
pub const DEFAULT_PCAP_RETENTION_DAYS: u32 = 90;
/// Default total size budget for per-flow captures (100 GiB).
pub const DEFAULT_PCAP_MAX_BYTES: u64 = 100 * 1024 * 1024 * 1024;
/// Default filesystem usage above which extraction stops (80%).
pub const DEFAULT_PCAP_DISK_HIGH_WATERMARK: f64 = 0.80;
/// Default cap for one extracted flow capture (50 MiB).
pub const DEFAULT_PCAP_PER_FLOW_MAX_BYTES: u64 = 50 * 1024 * 1024;
/// Default seconds kept before the trigger packet of an extracted flow.
pub const DEFAULT_PCAP_EXTRACT_BEFORE_SEC: u32 = 60;
/// Default seconds kept after the trigger packet of an extracted flow.
pub const DEFAULT_PCAP_EXTRACT_AFTER_SEC: u32 = 60;
/// A full-traffic PCAP ring is off by default; only alert-triggered captures
/// are written unless the operator asks for everything.
pub const DEFAULT_PCAP_FULL_CAPTURE_RING: bool = false;
/// Default per-file size limit for the Suricata `pcap-log` ring (128 MiB).
pub const DEFAULT_PCAP_RING_FILE_BYTES: u64 = 128 * 1024 * 1024;
/// Suricata `pcap-log.limit` minimum accepted by Suricata 8 (4 MiB).
pub const MIN_PCAP_RING_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Default number of files Suricata keeps per pcap-log worker (32).
pub const DEFAULT_PCAP_RING_MAX_FILES: u32 = 32;
/// Default total retention budget for the ring directory (8 GiB: 128 MiB x
/// 32 files x 2 workers by default).
pub const DEFAULT_PCAP_RING_BUDGET_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Syslog forwarding is off by default.
pub const DEFAULT_SYSLOG_ENABLED: bool = false;
/// Default syslog collector host, used only when forwarding is enabled.
pub const DEFAULT_SYSLOG_HOST: &str = "127.0.0.1";
/// Default syslog collector port (TLS syslog, RFC 5425).
pub const DEFAULT_SYSLOG_PORT: u16 = 6514;
/// Default syslog transport.
pub const DEFAULT_SYSLOG_PROTOCOL: SyslogProtocol = SyslogProtocol::Tls;
/// Default syslog facility.
pub const DEFAULT_SYSLOG_FACILITY: SyslogFacility = SyslogFacility::Local0;
/// Default bounded queue between the alert pipeline and the syslog sender.
pub const DEFAULT_SYSLOG_QUEUE_CAPACITY: u64 = 4096;
/// Default timeout for one syslog send attempt (connect plus write).
pub const DEFAULT_SYSLOG_TIMEOUT_MS: u64 = 2_000;
/// Default detail-page URL written into the syslog message; `{alert_id}` is
/// replaced with the alert id.
pub const DEFAULT_SYSLOG_ALERT_URL_TEMPLATE: &str = "http://localhost:8080/alerts/{alert_id}";
/// Send one test message at startup. Off; it exists so a deployment can prove
/// the collector is reachable without waiting for a real alert.
pub const DEFAULT_SYSLOG_SEND_TEST_ON_START: bool = false;
/// Send attempts per message, including the first one.
///
/// With `timeout_ms = 2000` and `retry_backoff_ms = 500` the worst case for
/// one message is `2 * 2000 + 500 = 4500ms`, below the 6s shutdown budget in
/// `server::SYSLOG_SHUTDOWN_TIMEOUT`.
pub const DEFAULT_SYSLOG_RETRY_ATTEMPTS: u32 = 2;
/// First retry delay; doubles per attempt.
pub const DEFAULT_SYSLOG_RETRY_BACKOFF_MS: u64 = 500;
/// Default session lifetime (8 hours).
pub const DEFAULT_AUTH_SESSION_TTL_MINUTES: u64 = 480;
/// Default API token lifetime (90 days).
pub const DEFAULT_AUTH_TOKEN_TTL_DAYS: u64 = 90;
/// Default Argon2id memory cost, in KiB (19 MiB per OWASP).
pub const DEFAULT_AUTH_ARGON2_MEMORY_KIB: u32 = 19_456;
/// Default Argon2id iteration count.
pub const DEFAULT_AUTH_ARGON2_ITERATIONS: u32 = 2;
/// The API requires authentication from P2 on.
pub const DEFAULT_AUTH_REQUIRE_AUTH: bool = true;
/// Failed logins allowed per `(username, client_ip)` within the window.
pub const DEFAULT_AUTH_LOGIN_MAX_ATTEMPTS: u32 = 5;
/// Window in seconds for counting failed logins.
pub const DEFAULT_AUTH_LOGIN_WINDOW_SECS: u64 = 600;
/// How long a `(username, client_ip)` stays locked after too many failures.
pub const DEFAULT_AUTH_LOGIN_LOCKOUT_SECS: u64 = 300;
/// Add `Secure` to session and CSRF cookies. Local plain-HTTP testing may turn
/// this off explicitly.
pub const DEFAULT_AUTH_COOKIE_SECURE: bool = true;
/// Minimum password length enforced by the user CLI; `0` disables the check.
pub const DEFAULT_AUTH_PASSWORD_MIN_LENGTH: u32 = 8;
/// Upper bound for `auth.session_ttl_minutes` (one year).
pub const MAX_AUTH_SESSION_TTL_MINUTES: u64 = 525_600;
/// Upper bound for `auth.token_ttl_days` and per-token `ttl_days` (ten years).
pub const MAX_AUTH_TOKEN_TTL_DAYS: u64 = 3_650;
/// Upper bound for `syslog.queue_capacity` (bounded channel allocation).
pub const MAX_SYSLOG_QUEUE_CAPACITY: u64 = 1_000_000;
/// Upper bound for `syslog.timeout_ms`.
pub const MAX_SYSLOG_TIMEOUT_MS: u64 = 300_000;
/// Upper bound for `syslog.retry_attempts`.
pub const MAX_SYSLOG_RETRY_ATTEMPTS: u32 = 64;
/// Upper bound for `syslog.retry_backoff_ms`.
pub const MAX_SYSLOG_RETRY_BACKOFF_MS: u64 = 300_000;
/// Upper bound for `ingest.queue_capacity`.
pub const MAX_INGEST_QUEUE_CAPACITY: u64 = 10_000_000;
/// Upper bound for `ingest.eve_max_line_bytes` (256 MiB).
pub const MAX_EVE_LINE_BYTES: u64 = 256 * 1024 * 1024;
/// Upper bound for `capture.threads`.
pub const MAX_CAPTURE_THREADS: u32 = 1024;
/// Upper bound for `pcap.retention_days`.
pub const MAX_RETENTION_DAYS: u32 = 36_500;
/// Upper bound for `pcap.extract_before_sec` / `extract_after_sec`.
pub const MAX_PCAP_WINDOW_SECS: u32 = 86_400;
/// Upper bound for array/list configuration keys.
pub const MAX_CONFIG_LIST_ITEMS: usize = 1024;
/// Upper bound for `rules.sources` entries.
pub const MAX_RULE_SOURCES: usize = 64;
/// Upper bound for one rule source URL.
pub const MAX_RULE_URL_LENGTH: usize = 2048;
/// Upper bound for `syslog.alert_url_template`.
pub const MAX_SYSLOG_TEMPLATE_LENGTH: usize = 4096;
/// Upper bound for a hostname/address string.
pub const MAX_HOST_LENGTH: usize = 255;
/// Upper bound for a write-only secret value.
pub const MAX_SECRET_LENGTH: usize = 4096;
/// Path-segment placeholder expanded with the source's configured `auth_key`
/// at request time. The literal template stays in state, status and manifests.
pub const RULE_AUTH_KEY_PLACEHOLDER: &str = "{auth_key}";

/// Whether a rule source URL contains the `{auth_key}` placeholder literal.
#[must_use]
pub fn rule_url_uses_auth_key_placeholder(url: &str) -> bool {
    url.contains(RULE_AUTH_KEY_PLACEHOLDER)
}

/// Validate a rule-source `auth_key` value for `Config::validate`.
///
/// The value must be non-empty, at most [`MAX_SECRET_LENGTH`] bytes, visible
/// ASCII (`0x20..=0x7e`) and accepted as an HTTP header value. Error text is
/// fixed and never includes the rejected value.
pub fn validate_rule_auth_key_value(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("must not be empty when set".to_owned());
    }
    if value.len() > MAX_SECRET_LENGTH {
        return Err(format!("must be at most {MAX_SECRET_LENGTH} characters"));
    }
    if value.contains('{') || value.contains('}') {
        return Err("must not contain '{' or '}'".to_owned());
    }
    if !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        || reqwest::header::HeaderValue::from_str(value).is_err()
    {
        return Err("must be a valid visible-ASCII HTTP header value".to_owned());
    }
    Ok(())
}

/// Validate an `auth_key` that will be expanded into a URL path segment.
///
/// Only ASCII letters, digits and `-._~` are allowed so the key cannot alter
/// the URL structure, query, fragment or percent encoding. Error text is fixed
/// and never includes the rejected value.
pub fn validate_rule_auth_key_path_segment(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("must not be empty when set".to_owned());
    }
    if value.len() > MAX_SECRET_LENGTH {
        return Err(format!("must be at most {MAX_SECRET_LENGTH} bytes"));
    }
    if value.contains('{') || value.contains('}') {
        return Err("must not contain '{' or '}'".to_owned());
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(
            "must use only ASCII letters, digits and -._~ when the URL contains {auth_key}"
                .to_owned(),
        );
    }
    if value == "." || value == ".." {
        return Err("must not be . or .. when the URL contains {auth_key}".to_owned());
    }
    Ok(())
}

/// Validate a rule-source `auth_key` in the context of its URL: placeholder
/// URLs require a path-safe key, header URLs keep the legacy header rules.
///
/// # Errors
///
/// Returns a fixed message (never containing the key) when invalid.
pub fn validate_rule_auth_key_value_for_url(value: &str, url: &str) -> Result<(), String> {
    if rule_url_uses_auth_key_placeholder(url) {
        validate_rule_auth_key_path_segment(value)
    } else {
        validate_rule_auth_key_value(value)
    }
}

/// Check that `url` uses `{auth_key}` only as a single complete path segment
/// and contains no other braces.
///
/// Returns `Ok(true)` when the URL uses the placeholder, `Ok(false)` when it
/// does not, and a fixed error message (never containing the URL or a key
/// value) when the placeholder/braces are misplaced.
fn rule_url_placeholder_check(url: &str) -> Result<bool, &'static str> {
    let occurrences = url.matches(RULE_AUTH_KEY_PLACEHOLDER).count();
    if occurrences > 1 {
        return Err("must contain {auth_key} at most once");
    }
    let without_placeholder = if occurrences == 1 {
        url.replacen(RULE_AUTH_KEY_PLACEHOLDER, "", 1)
    } else {
        url.to_owned()
    };
    if without_placeholder.contains('{') || without_placeholder.contains('}') {
        return Err("must not contain braces other than the {auth_key} placeholder");
    }
    if occurrences == 0 {
        return Ok(false);
    }
    let Some((_, rest)) = url.split_once("://") else {
        return Err("must use {auth_key} as a complete path segment");
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let tail = &rest[authority_end..];
    if !tail.starts_with('/') {
        return Err("must use {auth_key} as a complete path segment");
    }
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    let path = &tail[..path_end];
    let placeholder_offset = url.find(RULE_AUTH_KEY_PLACEHOLDER).unwrap_or(usize::MAX);
    let scheme_len = url.len() - rest.len();
    let path_range_start = scheme_len + authority_end;
    let path_range_end = path_range_start + path_end;
    if placeholder_offset < path_range_start
        || placeholder_offset + RULE_AUTH_KEY_PLACEHOLDER.len() > path_range_end
    {
        return Err("must use {auth_key} as a complete path segment");
    }
    if !path
        .split('/')
        .any(|segment| segment == RULE_AUTH_KEY_PLACEHOLDER)
    {
        return Err("must use {auth_key} as a complete path segment");
    }
    Ok(true)
}

/// Replace every literal `secret` in `text` with `***`, leaving the
/// `{auth_key}` placeholder intact even when the secret happens to share a
/// substring with it.
#[must_use]
pub fn redact_secret(text: &str, secret: Option<&str>) -> String {
    let Some(secret) = secret.filter(|secret| !secret.is_empty()) else {
        return text.to_owned();
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find(RULE_AUTH_KEY_PLACEHOLDER) {
        out.push_str(&rest[..index].replace(secret, "***"));
        out.push_str(RULE_AUTH_KEY_PLACEHOLDER);
        rest = &rest[index + RULE_AUTH_KEY_PLACEHOLDER.len()..];
    }
    out.push_str(&rest.replace(secret, "***"));
    out
}

/// Replace literal secret values in the path and query of a URL with `***`.
///
/// URLs containing the `{auth_key}` placeholder are returned unchanged: the
/// template itself never contains the key, and masking a key that equals a
/// fixed template segment (`v2`, `files`, `exports`, `open`) would corrupt it.
/// For legacy URLs without the placeholder only the path and query are
/// rewritten as substrings; the scheme, authority (userinfo/host/port) and
/// fragment are preserved byte-for-byte. Empty secrets are skipped, longer
/// secrets are matched first, and an existing `***` mask is copied as a unit
/// so a short secret such as `*` cannot make it grow and repeated redaction is
/// idempotent.
#[must_use]
fn redact_url_literals<'a>(url: &str, secrets: impl IntoIterator<Item = &'a str>) -> String {
    if rule_url_uses_auth_key_placeholder(url) {
        return url.to_owned();
    }
    let mut candidates: Vec<&str> = secrets
        .into_iter()
        .filter(|secret| !secret.is_empty())
        .collect();
    if candidates.is_empty() {
        return url.to_owned();
    }
    candidates.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    candidates.dedup();
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let tail = &rest[authority_end..];
    let fragment_start = tail.find('#').unwrap_or(tail.len());
    let region = &tail[..fragment_start];
    if !candidates.iter().any(|secret| region.contains(*secret)) {
        return url.to_owned();
    }
    let mut masked = String::with_capacity(region.len());
    let mut index = 0;
    while index < region.len() {
        let remaining = &region[index..];
        if remaining.starts_with("***") {
            masked.push_str("***");
            index += 3;
            continue;
        }
        if let Some(secret) = candidates
            .iter()
            .find(|secret| remaining.starts_with(**secret))
        {
            masked.push_str("***");
            index += secret.len();
            continue;
        }
        let character = remaining.chars().next().expect("remaining is non-empty");
        masked.push(character);
        index += character.len_utf8();
    }
    format!(
        "{scheme}://{}{}{}",
        &rest[..authority_end],
        masked,
        &tail[fragment_start..]
    )
}

/// Replace literal occurrences of one secret in the URL path and query with
/// `***`; URLs using the `{auth_key}` placeholder are left unchanged.
#[must_use]
pub(crate) fn redact_url_literal_secret(url: &str, secret: &str) -> String {
    redact_url_literals(url, std::iter::once(secret))
}

/// Replace literal occurrences of any of `secrets` in the URL path and query
/// with `***`; URLs using the `{auth_key}` placeholder are left unchanged.
#[must_use]
pub(crate) fn redact_url_literal_secrets(url: &str, secrets: &[String]) -> String {
    redact_url_literals(url, secrets.iter().map(String::as_str))
}

/// Redact an already public/sanitized URL when a legacy configuration embedded
/// the source's `auth_key` literally in the path or query. Template URLs with
/// `{auth_key}` are returned unchanged.
#[must_use]
pub fn redact_secret_from_url(url: &str, auth_key: Option<&str>) -> String {
    let Some(secret) = auth_key.filter(|secret| !secret.is_empty()) else {
        return url.to_owned();
    };
    redact_url_literal_secret(url, secret)
}

/// `sanitize_rule_url` plus legacy literal auth-key redaction for source URLs
/// that are shown to operators or persisted outside the secret store. Template
/// URLs keep `{auth_key}` verbatim while still having query/userinfo removed.
#[must_use]
pub fn sanitize_rule_source_url(url: &str, auth_key: Option<&str>) -> String {
    redact_secret_from_url(&sanitize_rule_url(url), auth_key)
}

/// Default Suricata binary.
pub const DEFAULT_SURICATA_BINARY: &str = "/usr/bin/suricata";
/// Default EVE unix stream socket.
pub const DEFAULT_EVE_SOCKET: &str = "/run/sentinel/eve.sock";
/// Default group that owns the EVE socket and the PCAP ring (PLAN.md §5).
pub const DEFAULT_SOCKET_GROUP: &str = "sentinel-capture";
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
///
/// The full default source set (ET Open plus the abuse.ch exports) is tens of
/// megabytes and Suricata's MPM compilation can take several minutes on a
/// small host; 15 minutes leaves room for ~150 MB candidates.
pub const DEFAULT_RULES_CHECK_TIMEOUT_MS: u64 = 900_000;
/// Upper bound of `rules.check_timeout_ms` (1 hour).
pub const MAX_RULES_CHECK_TIMEOUT_MS: u64 = 3_600_000;
/// Upper bound of the random delay added to the daily run.
pub const DEFAULT_RULES_JITTER_SECS: u64 = 300;
/// Reject a candidate whose rule count is below this fraction of the last
/// accepted version.
pub const DEFAULT_RULES_MIN_RULES_RATIO: f64 = 0.5;
/// How long to poll `ruleset-stats` for the candidate's rule count after the
/// reload command returns; clamped by the remaining `reload_timeout_ms`.
pub const DEFAULT_RULES_RELOAD_SETTLE_MS: u64 = 5_000;
/// Total budget for the reload command wait plus `ruleset-stats` polling
/// within `reload_settle_ms`; after stats matches, `ruleset-failed-rules`
/// shares the settle deadline's remaining time (and is truncated by this
/// total budget too). Defaults to 180 s for the whole cycle.
pub const DEFAULT_RULES_RELOAD_TIMEOUT_MS: u64 = 180_000;
/// Upper bound of `rules.reload_timeout_ms` (1 hour).
pub const MAX_RULES_RELOAD_TIMEOUT_MS: u64 = 3_600_000;
/// Plain `http://` source URLs are refused unless explicitly allowed.
pub const DEFAULT_RULES_ALLOW_INSECURE_HTTP: bool = false;
/// Whether Sentinel manages host NTP configuration by default.
pub const DEFAULT_NTP_ENABLED: bool = true;
/// Default NTP servers. The list mixes domestically reachable servers with
/// redundancy and one international Cloudflare server. Order is fixed.
pub const DEFAULT_NTP_SERVERS: &[&str] = &[
    "ntp.aliyun.com",
    "ntp.tencent.com",
    "cn.pool.ntp.org",
    "time.cloudflare.com",
];
/// Maximum number of configured NTP servers.
pub const MAX_NTP_SERVERS: usize = 8;
/// Periodic behavior detection is off by default; operators enable it
/// explicitly so existing deployments keep their ClickHouse query load.
pub const DEFAULT_BEHAVIOR_ENABLED: bool = false;
/// How often the behavior detection engine runs, in seconds.
pub const DEFAULT_BEHAVIOR_INTERVAL_SECS: u64 = 300;
/// How far back each behavior detection round looks, in seconds.
pub const DEFAULT_BEHAVIOR_LOOKBACK_SECS: u64 = 3_600;
/// Minimum time between two alerts with the same model and dedup key.
pub const DEFAULT_BEHAVIOR_COOLDOWN_SECS: u64 = 21_600;
/// Timeout for one behavior detection ClickHouse query, in milliseconds.
pub const DEFAULT_BEHAVIOR_QUERY_TIMEOUT_MS: u64 = 10_000;
/// Maximum alerts emitted by one behavior detection round.
pub const DEFAULT_BEHAVIOR_MAX_ALERTS_PER_RUN: u32 = 100;
/// Enable the periodic beacon model.
pub const DEFAULT_BEHAVIOR_BEACON_ENABLED: bool = true;
/// Minimum connections for a beacon finding.
pub const DEFAULT_BEHAVIOR_BEACON_MIN_CONNECTIONS: u32 = 12;
/// Maximum coefficient of variation accepted for a beacon finding.
pub const DEFAULT_BEHAVIOR_BEACON_MAX_JITTER: f64 = 0.25;
/// Enable the DNS tunnel / hidden channel model.
pub const DEFAULT_BEHAVIOR_DNS_TUNNEL_ENABLED: bool = true;
/// Minimum DNS queries for a DNS tunnel finding.
pub const DEFAULT_BEHAVIOR_DNS_TUNNEL_MIN_QUERIES: u32 = 20;
/// Minimum Shannon entropy for a DNS tunnel finding.
pub const DEFAULT_BEHAVIOR_DNS_TUNNEL_MIN_ENTROPY: f64 = 3.5;
/// Enable the cryptocurrency mining model.
pub const DEFAULT_BEHAVIOR_MINING_ENABLED: bool = true;
/// Minimum flow connections for a mining finding.
pub const DEFAULT_BEHAVIOR_MINING_MIN_CONNECTIONS: u32 = 5;
/// Enable new-host/new-service discovery and port/host scan models.
pub const DEFAULT_BEHAVIOR_DISCOVERY_SCAN_ENABLED: bool = true;
/// Minimum distinct destination ports for a scan finding.
pub const DEFAULT_BEHAVIOR_SCAN_MIN_PORTS: u32 = 15;
/// Minimum distinct source hosts scanning one destination for a scan finding.
pub const DEFAULT_BEHAVIOR_SCAN_MIN_HOSTS: u32 = 10;
/// Scan aggregation window in seconds, within `lookback_secs`.
pub const DEFAULT_BEHAVIOR_SCAN_WINDOW_SECS: u64 = 60;
/// Enable the new-domain baseline model.
pub const DEFAULT_BEHAVIOR_NEW_DOMAIN_ENABLED: bool = true;
/// Enable the new-ASN baseline model.
pub const DEFAULT_BEHAVIOR_NEW_ASN_ENABLED: bool = true;
/// Enable the new TLS fingerprint baseline model.
pub const DEFAULT_BEHAVIOR_NEW_FINGERPRINT_ENABLED: bool = true;
/// Enable the self-signed certificate model.
pub const DEFAULT_BEHAVIOR_SELF_SIGNED_ENABLED: bool = true;
/// Enable the long-lived large outbound exfiltration model.
pub const DEFAULT_BEHAVIOR_EXFIL_ENABLED: bool = true;
/// Minimum flow duration for an exfiltration finding (seconds).
pub const DEFAULT_BEHAVIOR_EXFIL_MIN_DURATION_SECS: u64 = 1_800;
/// Minimum bytes sent by the internal source for an exfiltration finding.
pub const DEFAULT_BEHAVIOR_EXFIL_MIN_BYTES: u64 = 104_857_600;
/// Minimum outbound byte ratio for an exfiltration finding.
pub const DEFAULT_BEHAVIOR_EXFIL_MIN_RATIO: f64 = 0.8;
/// Baseline warm-up window used to seed seen keys (seconds).
pub const DEFAULT_BEHAVIOR_BASELINE_SEED_WINDOW_SECS: u64 = 86_400;
/// Suricata protocol anomaly alerts are ingested by default.
pub const DEFAULT_ANOMALY_ENABLED: bool = true;
/// Suricata `decode` anomaly events are dropped by default.
pub const DEFAULT_ANOMALY_DECODE_ENABLED: bool = false;
/// Suricata `stream` anomaly events are dropped by default.
pub const DEFAULT_ANOMALY_STREAM_ENABLED: bool = false;
/// Accept Suricata `applayer` anomaly events by default.
pub const DEFAULT_ANOMALY_APPLAYER_ENABLED: bool = true;
/// Default `anomaly.event` names ignored by ingest.
///
/// These are the high-noise, low-value app-layer events observed in
/// production traffic. Matching trims, lower-cases ASCII and normalises dots
/// to underscores (dropping `decoder.` and prefixing `STREAM_` for `stream.`)
/// but does **not** drop `applayer.`, so the prefixed and unprefixed spellings
/// are distinct keys and both are listed.
pub const DEFAULT_ANOMALY_IGNORE_EVENTS: [&str; 8] = [
    "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
    "DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
    "RESPONSE_HEADER_REPETITION",
    "APPLAYER_RESPONSE_HEADER_REPETITION",
    "WRONG_DIRECTION_FIRST_DATA",
    "APPLAYER_WRONG_DIRECTION_FIRST_DATA",
    "UNABLE_TO_MATCH_RESPONSE_TO_REQUEST",
    "APPLAYER_UNABLE_TO_MATCH_RESPONSE_TO_REQUEST",
];
/// Default deduplication window for anomaly alerts, in seconds.
pub const DEFAULT_ANOMALY_DEDUPE_WINDOW_SECS: u64 = 300;
/// Default per-minute cap on anomaly alerts; `0` disables the cap.
pub const DEFAULT_ANOMALY_MAX_ALERTS_PER_MINUTE: u32 = 20;
/// Upper bound for `anomaly.dedupe_window_secs`.
pub const MAX_ANOMALY_DEDUPE_WINDOW_SECS: u64 = 86_400;
/// Upper bound for `anomaly.max_alerts_per_minute`.
pub const MAX_ANOMALY_ALERTS_PER_MINUTE: u32 = 100_000;
/// Maximum number of ignored anomaly events.
pub const MAX_ANOMALY_IGNORE_EVENTS: usize = 256;
/// Maximum trimmed length of one ignored anomaly event name.
pub const MAX_ANOMALY_IGNORE_EVENT_LENGTH: usize = 128;
/// Alert detail AI analysis is off by default; enabling it must be explicit
/// because it sends alert context to an external provider.
pub const DEFAULT_AI_ENABLED: bool = false;
/// Default timeout for one AI provider request, in seconds.
pub const DEFAULT_AI_TIMEOUT_SECS: u64 = 60;
/// Default maximum output tokens requested from the AI provider.
pub const DEFAULT_AI_MAX_OUTPUT_TOKENS: u32 = 1024;
/// Lower bound for `ai.timeout_secs`.
pub const MIN_AI_TIMEOUT_SECS: u64 = 5;
/// Upper bound for `ai.timeout_secs`.
pub const MAX_AI_TIMEOUT_SECS: u64 = 600;
/// Lower bound for `ai.max_output_tokens`.
pub const MIN_AI_MAX_OUTPUT_TOKENS: u32 = 64;
/// Upper bound for `ai.max_output_tokens`.
pub const MAX_AI_MAX_OUTPUT_TOKENS: u32 = 8192;

/// Root configuration document.
///
/// Missing tables and keys use [`Default`]; unknown keys are an error.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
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
    /// Per-flow PCAP extraction, ring capture mode and retention budgets.
    pub pcap: PcapConfig,
    /// Alert forwarding to a remote syslog collector.
    pub syslog: SyslogConfig,
    /// Database settings.
    pub storage: StorageConfig,
    /// Filesystem locations owned by Sentinel.
    pub paths: PathsConfig,
    /// Suricata process integration.
    pub suricata: SuricataConfig,
    /// API authentication settings.
    pub auth: AuthConfig,
    /// Offline GeoIP enrichment.
    pub geoip: GeoIpConfig,
    /// Rule sources, version directories and the update schedule.
    pub rules: RulesConfig,
    /// Periodic behavior detection models and scheduling.
    pub behavior: BehaviorConfig,
    /// Suricata protocol anomaly alert ingestion.
    pub anomaly: AnomalyConfig,
    /// Alert detail AI analysis (decision assistance).
    pub ai: AiConfig,
    /// Host NTP configuration settings.
    pub ntp: NtpConfig,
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
    /// Suricata `pcap-log` ring directory (alert-triggered or full, depending
    /// on `[pcap].mode`).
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
    /// Peer uids allowed to connect to the EVE socket. Empty means any local
    /// user may connect (the historical behaviour, convenient for dev hosts).
    /// `sentinel serve` rejects every other peer and counts the rejection.
    pub accept_uids: Vec<u32>,
}

impl Default for IngestConfig {
    fn default() -> Self {
        Self {
            eve_max_line_bytes: DEFAULT_EVE_MAX_LINE_BYTES,
            queue_capacity: DEFAULT_INGEST_QUEUE_CAPACITY,
            accept_uids: Vec::new(),
        }
    }
}

/// What the PCAP ring captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PcapMode {
    /// Only alert-triggered captures (`pcap-log conditional: alerts`).
    Alerts,
    /// Capture all traffic into the ring (`pcap-log` without conditional).
    All,
    /// Disable the PCAP ring and extraction entirely.
    Off,
}

impl PcapMode {
    /// Stable string used in configuration, logs and the API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            PcapMode::Alerts => "alerts",
            PcapMode::All => "all",
            PcapMode::Off => "off",
        }
    }

    /// Parse the three accepted spellings.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "alerts" => Some(PcapMode::Alerts),
            "all" => Some(PcapMode::All),
            "off" => Some(PcapMode::Off),
            _ => None,
        }
    }
}

/// Per-flow PCAP extraction and ring retention (PLAN.md §7.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct PcapConfig {
    /// Canonical capture mode: `alerts`, `all` or `off`. When present it takes
    /// precedence over the legacy `enabled`/`full_capture_ring` flags; when
    /// absent (old configurations) `enabled = false` maps to `off`,
    /// `full_capture_ring = true` maps to `all`, and everything else maps to
    /// `alerts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<PcapMode>,
    /// Legacy switch: turn PCAP extraction on. Kept for compatibility; ignored
    /// for mode resolution when `mode` is explicitly set.
    pub enabled: bool,
    /// Directory with the ring. `None` reuses `capture.ring_dir`, so the ring
    /// has a single source of truth.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ring_dir: Option<PathBuf>,
    /// Directory for extracted per-flow captures. An absolute path is
    /// recommended; a relative path is resolved against the process working
    /// directory when the extractor builds paths (new `pcap.path` rows store
    /// the absolute result).
    pub flows_dir: PathBuf,
    /// Delete extracted captures and ring files older than this many days.
    pub retention_days: u32,
    /// Total size budget for `flows_dir`, in bytes.
    pub max_bytes: u64,
    /// Stop extracting once the filesystem holding `flows_dir` is this full
    /// (0.0-1.0).
    pub disk_high_watermark: f64,
    /// Cap for one extracted flow capture, in bytes.
    pub per_flow_max_bytes: u64,
    /// Seconds of context kept before the trigger packet.
    pub extract_before_sec: u32,
    /// Seconds of context kept after the trigger packet.
    pub extract_after_sec: u32,
    /// Legacy full-ring switch: `true` maps to `all` when `mode` is absent.
    /// Kept in sync by settings writes; ignored for mode resolution when
    /// `mode` is explicitly set.
    pub full_capture_ring: bool,
    /// Per-file size limit rendered into Suricata `pcap-log.limit`, in bytes.
    pub ring_file_bytes: u64,
    /// Number of ring files Suricata keeps per worker (`pcap-log.max-files`).
    pub ring_max_files: u32,
    /// Total retention budget for the ring directory, in bytes.
    pub ring_budget_bytes: u64,
}

impl Default for PcapConfig {
    fn default() -> Self {
        Self {
            mode: None,
            enabled: DEFAULT_PCAP_ENABLED,
            ring_dir: None,
            flows_dir: PathBuf::from(DEFAULT_PCAP_FLOWS_DIR),
            retention_days: DEFAULT_PCAP_RETENTION_DAYS,
            max_bytes: DEFAULT_PCAP_MAX_BYTES,
            disk_high_watermark: DEFAULT_PCAP_DISK_HIGH_WATERMARK,
            per_flow_max_bytes: DEFAULT_PCAP_PER_FLOW_MAX_BYTES,
            extract_before_sec: DEFAULT_PCAP_EXTRACT_BEFORE_SEC,
            extract_after_sec: DEFAULT_PCAP_EXTRACT_AFTER_SEC,
            full_capture_ring: DEFAULT_PCAP_FULL_CAPTURE_RING,
            ring_file_bytes: DEFAULT_PCAP_RING_FILE_BYTES,
            ring_max_files: DEFAULT_PCAP_RING_MAX_FILES,
            ring_budget_bytes: DEFAULT_PCAP_RING_BUDGET_BYTES,
        }
    }
}

impl PcapConfig {
    /// Ring directory actually used: `pcap.ring_dir` when set, otherwise
    /// `capture.ring_dir`.
    #[must_use]
    pub fn resolved_ring_dir<'a>(&'a self, capture: &'a CaptureConfig) -> &'a Path {
        self.ring_dir.as_deref().unwrap_or(&capture.ring_dir)
    }

    /// Effective capture mode, applying the documented precedence: explicit
    /// `mode` wins; otherwise legacy `enabled = false` is `off`,
    /// `full_capture_ring = true` is `all`, and the fallback is `alerts`.
    #[must_use]
    pub fn effective_mode(&self) -> PcapMode {
        if let Some(mode) = self.mode {
            return mode;
        }
        if !self.enabled {
            PcapMode::Off
        } else if self.full_capture_ring {
            PcapMode::All
        } else {
            PcapMode::Alerts
        }
    }
}

/// Transport used to reach the syslog collector.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SyslogProtocol {
    /// TLS over TCP (RFC 5425, port 6514 by default).
    #[default]
    Tls,
    /// Plain TCP (RFC 6587).
    Tcp,
    /// UDP (RFC 5426).
    Udp,
}

impl SyslogProtocol {
    /// Stable name used in configuration and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SyslogProtocol::Tls => "tls",
            SyslogProtocol::Tcp => "tcp",
            SyslogProtocol::Udp => "udp",
        }
    }
}

/// Syslog facility, encoded the usual way in the PRI field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SyslogFacility {
    /// Kernel messages.
    Kern,
    /// User-level messages.
    User,
    /// Mail system.
    Mail,
    /// System daemons.
    Daemon,
    /// Security/authorization messages.
    Auth,
    /// Messages generated internally by syslogd.
    Syslog,
    /// Line printer subsystem.
    Lpr,
    /// Network news subsystem.
    News,
    /// UUCP subsystem.
    Uucp,
    /// Clock daemon.
    Cron,
    /// Security/authorization messages (private).
    AuthPriv,
    /// FTP daemon.
    Ftp,
    /// Local use.
    #[default]
    Local0,
    /// Local use.
    Local1,
    /// Local use.
    Local2,
    /// Local use.
    Local3,
    /// Local use.
    Local4,
    /// Local use.
    Local5,
    /// Local use.
    Local6,
    /// Local use.
    Local7,
}

impl SyslogFacility {
    /// Numeric facility code (`facility << 3` goes into the PRI field).
    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            SyslogFacility::Kern => 0,
            SyslogFacility::User => 1,
            SyslogFacility::Mail => 2,
            SyslogFacility::Daemon => 3,
            SyslogFacility::Auth => 4,
            SyslogFacility::Syslog => 5,
            SyslogFacility::Lpr => 6,
            SyslogFacility::News => 7,
            SyslogFacility::Uucp => 8,
            SyslogFacility::Cron => 9,
            SyslogFacility::AuthPriv => 10,
            SyslogFacility::Ftp => 11,
            SyslogFacility::Local0 => 16,
            SyslogFacility::Local1 => 17,
            SyslogFacility::Local2 => 18,
            SyslogFacility::Local3 => 19,
            SyslogFacility::Local4 => 20,
            SyslogFacility::Local5 => 21,
            SyslogFacility::Local6 => 22,
            SyslogFacility::Local7 => 23,
        }
    }
}

/// Alert forwarding to a remote syslog collector. Consumed by
/// [`crate::syslog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct SyslogConfig {
    /// Start forwarding alerts. Off by default.
    pub enabled: bool,
    /// Collector host or address.
    pub host: String,
    /// Collector port.
    pub port: u16,
    /// Transport; see [`SyslogProtocol`].
    pub protocol: SyslogProtocol,
    /// Syslog facility; see [`SyslogFacility`].
    pub facility: SyslogFacility,
    /// CA bundle used to verify the collector (`protocol = "tls"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<PathBuf>,
    /// Client certificate (`protocol = "tls"`); requires `tls_key`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<PathBuf>,
    /// Client private key (`protocol = "tls"`); requires `tls_cert`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<PathBuf>,
    /// Bounded queue between the alert pipeline and the sender.
    pub queue_capacity: u64,
    /// Timeout for one send.
    pub timeout_ms: u64,
    /// Detail-page URL written into the JSON body; `{alert_id}` is replaced
    /// with the alert id.
    pub alert_url_template: String,
    /// Send one test message when `serve` starts.
    pub send_test_on_start: bool,
    /// Send attempts per message, including the first one.
    pub retry_attempts: u32,
    /// First retry delay; doubles per attempt.
    pub retry_backoff_ms: u64,
}

impl Default for SyslogConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_SYSLOG_ENABLED,
            host: DEFAULT_SYSLOG_HOST.to_owned(),
            port: DEFAULT_SYSLOG_PORT,
            protocol: DEFAULT_SYSLOG_PROTOCOL,
            facility: DEFAULT_SYSLOG_FACILITY,
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
            queue_capacity: DEFAULT_SYSLOG_QUEUE_CAPACITY,
            timeout_ms: DEFAULT_SYSLOG_TIMEOUT_MS,
            alert_url_template: DEFAULT_SYSLOG_ALERT_URL_TEMPLATE.to_owned(),
            send_test_on_start: DEFAULT_SYSLOG_SEND_TEST_ON_START,
            retry_attempts: DEFAULT_SYSLOG_RETRY_ATTEMPTS,
            retry_backoff_ms: DEFAULT_SYSLOG_RETRY_BACKOFF_MS,
        }
    }
}

/// API authentication, session, token and login-hardening settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AuthConfig {
    /// Session cookie lifetime, in minutes.
    pub session_ttl_minutes: u64,
    /// API token lifetime, in days.
    pub token_ttl_days: u64,
    /// Argon2id memory cost, in KiB.
    pub argon2_memory_kib: u32,
    /// Argon2id iteration count.
    pub argon2_iterations: u32,
    /// Require authentication for `/api/v1`. Defaults to true.
    pub require_auth: bool,
    /// Failed logins before `(username, client_ip)` is locked.
    pub login_max_attempts: u32,
    /// Counting window for `login_max_attempts`, in seconds.
    pub login_window_secs: u64,
    /// Lockout duration after the failures threshold, in seconds.
    pub login_lockout_secs: u64,
    /// Add `Secure` to the session and CSRF cookies; disable only for local
    /// plain-HTTP testing.
    pub cookie_secure: bool,
    /// Proxy IPs or CIDR networks whose `X-Forwarded-For` is trusted.
    pub trusted_proxies: Vec<String>,
    /// Minimum password length for CLI user management (`user add/passwd/reset`);
    /// `0` disables the length and weak-password checks. Empty and
    /// whitespace-only passwords are refused regardless of this value.
    pub password_min_length: u32,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_ttl_minutes: DEFAULT_AUTH_SESSION_TTL_MINUTES,
            token_ttl_days: DEFAULT_AUTH_TOKEN_TTL_DAYS,
            argon2_memory_kib: DEFAULT_AUTH_ARGON2_MEMORY_KIB,
            argon2_iterations: DEFAULT_AUTH_ARGON2_ITERATIONS,
            require_auth: DEFAULT_AUTH_REQUIRE_AUTH,
            login_max_attempts: DEFAULT_AUTH_LOGIN_MAX_ATTEMPTS,
            login_window_secs: DEFAULT_AUTH_LOGIN_WINDOW_SECS,
            login_lockout_secs: DEFAULT_AUTH_LOGIN_LOCKOUT_SECS,
            cookie_secure: DEFAULT_AUTH_COOKIE_SECURE,
            trusted_proxies: Vec::new(),
            password_min_length: DEFAULT_AUTH_PASSWORD_MIN_LENGTH,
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
    /// Maximum total bytes held by the spool directory.
    pub spool_max_bytes: u64,
    /// Maximum number of files in the spool directory.
    pub spool_max_files: u64,
    /// Timeout for one ClickHouse operation (insert, select, ping).
    pub operation_timeout_ms: u64,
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
            spool_max_bytes: DEFAULT_CLICKHOUSE_SPOOL_MAX_BYTES,
            spool_max_files: DEFAULT_CLICKHOUSE_SPOOL_MAX_FILES,
            operation_timeout_ms: DEFAULT_CLICKHOUSE_OPERATION_TIMEOUT_MS,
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
            .field("spool_max_bytes", &self.spool_max_bytes)
            .field("spool_max_files", &self.spool_max_files)
            .field("operation_timeout_ms", &self.operation_timeout_ms)
            .field("spool_dir", &self.spool_dir)
            .finish()
    }
}

/// Remove a `user:password@` (or `user@`) authority from `url`.
pub(crate) fn redact_userinfo(url: &str) -> String {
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

/// Safety checks for any non-empty AI provider base URL, even while AI is
/// disabled: no embedded credentials, query string or fragment.
fn validate_ai_base_url_safety(url: &str) -> Result<(), &'static str> {
    if url_has_userinfo(url) {
        return Err("must not embed credentials; set ai.api_key instead");
    }
    if url.contains('?') {
        return Err("must not include a query string");
    }
    if url.contains('#') {
        return Err("must not include a fragment");
    }
    Ok(())
}

/// Validate the AI provider base URL when enabled: an absolute `http://` or
/// `https://` URL with a host, no embedded userinfo, query string or fragment.
fn validate_ai_base_url(url: &str) -> Result<(), &'static str> {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return Err("must start with http:// or https://");
    };
    if url.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("must not contain whitespace or control characters");
    }
    validate_ai_base_url_safety(url)?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err("must be an absolute URL with a host");
    }
    Ok(())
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
    /// Group the EVE socket is chowned to after binding (and the group that
    /// shares the PCAP ring). A missing group only logs a warning.
    pub socket_group: String,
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
            socket_group: DEFAULT_SOCKET_GROUP.to_owned(),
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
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
    /// Timeout for `suricata -T -S <candidate>`; `0` is rejected, max 1 hour.
    pub check_timeout_ms: u64,
    /// Upper bound of the random delay added to the daily run, in seconds.
    pub jitter_secs: u64,
    /// Reject a candidate below this fraction of the last accepted ruleset.
    pub min_rules_ratio: f64,
    /// How long to poll `ruleset-stats` for the candidate's count after the
    /// reload command returns; clamped by the remaining total budget.
    pub reload_settle_ms: u64,
    /// Total budget for the reload command wait plus stats polling within
    /// `reload_settle_ms`; the failed-rules read shares the settle
    /// deadline's remaining time (and is truncated by this budget too).
    /// `0` is rejected, max 1 hour.
    pub reload_timeout_ms: u64,
    /// Allow plain `http://` source URLs (test mirrors only).
    pub allow_insecure_http: bool,
    /// The fixed source list (four by default: ET Open, SSLBL certificate
    /// blacklist and the two abuse.ch v2 exports that need an auth key).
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
            min_rules_ratio: DEFAULT_RULES_MIN_RULES_RATIO,
            reload_settle_ms: DEFAULT_RULES_RELOAD_SETTLE_MS,
            reload_timeout_ms: DEFAULT_RULES_RELOAD_TIMEOUT_MS,
            allow_insecure_http: DEFAULT_RULES_ALLOW_INSECURE_HTTP,
            sources: default_rule_sources(),
        }
    }
}

/// One configured rule source.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RuleSourceConfig {
    /// Stable name stored in `rule_sids.source` and `rule_sources.source`.
    pub name: String,
    /// Download URL. Must be `https://` unless `rules.allow_insecure_http`
    /// is set. A query string is stripped from status and logs. A complete
    /// `{auth_key}` path segment is expanded at request time from `auth_key`.
    pub url: String,
    /// Optional feed key. With a `{auth_key}` URL placeholder it is expanded
    /// into the path segment at request time; otherwise it is sent as the
    /// `Auth-Key` request header (legacy abuse.ch feeds). Never persisted,
    /// logged or serialised; serializing a `Config` omits it so
    /// `sentinel config check` can never echo it back.
    #[serde(default, skip_serializing)]
    pub auth_key: Option<String>,
    /// Whether the update includes this source.
    pub enabled: bool,
    /// How the downloaded bytes are interpreted.
    pub format: RuleSourceFormat,
}

impl std::fmt::Debug for RuleSourceConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RuleSourceConfig")
            .field("name", &self.name)
            .field(
                "url",
                &redact_source_url(&self.url, self.auth_key.as_deref()),
            )
            .field("auth_key", &self.auth_key.as_ref().map(|_| "***"))
            .field("enabled", &self.enabled)
            .field("format", &self.format)
            .finish()
    }
}

impl Default for RuleSourceConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            auth_key: None,
            enabled: true,
            format: RuleSourceFormat::Rules,
        }
    }
}

/// The supported payload shapes.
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
    /// Plain IPv4/CIDR list (for example IPsum levels), converted to
    /// `alert ip` rules with generated, stable SIDs. At most one source may
    /// use this format because all such rules share one SID range.
    IpList,
}

impl RuleSourceFormat {
    /// Text used in configuration and status output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RuleSourceFormat::Rules => "rules",
            RuleSourceFormat::TarGz => "tar.gz",
            RuleSourceFormat::FeodoCsv => "feodo-csv",
            RuleSourceFormat::IpList => "ip-list",
        }
    }
}

/// The built-in source list: ET Open, the SSLBL certificate blacklist without
/// a key, and the ThreatFox/URLhaus abuse.ch v2 exports. The two v2 exports
/// use a `{auth_key}` path placeholder and are skipped with `needs_auth_key`
/// until an operator configures a key (PLAN.md §6.3).
#[must_use]
pub fn default_rule_sources() -> Vec<RuleSourceConfig> {
    vec![
        RuleSourceConfig {
            name: "et/open".to_owned(),
            url: "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz"
                .to_owned(),
            auth_key: None,
            enabled: true,
            format: RuleSourceFormat::TarGz,
        },
        RuleSourceConfig {
            name: "abuse.ch/sslbl-cert".to_owned(),
            url: "https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules".to_owned(),
            auth_key: None,
            enabled: true,
            format: RuleSourceFormat::Rules,
        },
        RuleSourceConfig {
            name: "abuse.ch/threatfox".to_owned(),
            url: "https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/threatfox_suricata.rules"
                .to_owned(),
            auth_key: None,
            enabled: true,
            format: RuleSourceFormat::Rules,
        },
        RuleSourceConfig {
            name: "abuse.ch/urlhaus".to_owned(),
            url: "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules"
                .to_owned(),
            auth_key: None,
            enabled: true,
            format: RuleSourceFormat::Rules,
        },
    ]
}

/// Periodic behavior detection engine settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct BehaviorConfig {
    /// Run the periodic behavior detection engine inside `sentinel serve`.
    pub enabled: bool,
    /// Delay between detection rounds, in seconds (30..=3600).
    pub interval_secs: u64,
    /// Lookback window for each round, in seconds (300..=86400).
    pub lookback_secs: u64,
    /// Per-(sensor, model, dedup key) cooldown, in seconds (60..=604800).
    /// The scan model's effective cooldown is `max(cooldown_secs, 86_400)`.
    pub cooldown_secs: u64,
    /// Timeout for one ClickHouse query, in milliseconds (1000..=60000).
    pub query_timeout_ms: u64,
    /// Maximum alerts emitted per round (1..=200).
    pub max_alerts_per_run: u32,
    /// Enable the periodic beacon model.
    pub beacon_enabled: bool,
    /// Minimum connections for a beacon finding (4..=1000).
    pub beacon_min_connections: u32,
    /// Maximum interval jitter (stddev/mean) for a beacon (0.01..=1.0).
    pub beacon_max_jitter: f64,
    /// Enable the DNS tunnel / hidden channel model.
    pub dns_tunnel_enabled: bool,
    /// Minimum DNS queries for a DNS tunnel finding (5..=10000).
    pub dns_tunnel_min_queries: u32,
    /// Minimum Shannon entropy for a DNS tunnel finding (0.0..=8.0).
    pub dns_tunnel_min_entropy: f64,
    /// Enable the cryptocurrency mining model.
    pub mining_enabled: bool,
    /// Minimum connections for a mining finding (2..=1000).
    pub mining_min_connections: u32,
    /// Enable new-host/new-service discovery and port/host scan models.
    pub discovery_scan_enabled: bool,
    /// Minimum distinct destination ports for a scan finding (5..=65535).
    pub scan_min_ports: u32,
    /// Minimum distinct source hosts scanning one destination for a scan
    /// finding (3..=100000).
    pub scan_min_hosts: u32,
    /// Scan aggregation window in seconds (10..=3600, at most `lookback_secs`).
    pub scan_window_secs: u64,
    /// Enable the new-domain baseline model.
    pub new_domain_enabled: bool,
    /// Enable the new-ASN baseline model.
    pub new_asn_enabled: bool,
    /// Enable the new TLS fingerprint baseline model.
    pub new_fingerprint_enabled: bool,
    /// Enable the self-signed certificate model.
    pub self_signed_enabled: bool,
    /// Enable the long-lived large outbound exfiltration model.
    pub exfil_enabled: bool,
    /// Minimum flow duration for an exfiltration finding (60..=86400 seconds).
    pub exfil_min_duration_secs: u64,
    /// Minimum source-to-destination bytes for an exfiltration finding
    /// (1048576..=10737418240).
    pub exfil_min_bytes: u64,
    /// Minimum outbound byte ratio for an exfiltration finding (0.5..=1.0).
    pub exfil_min_ratio: f64,
    /// Baseline warm-up window used to seed seen keys (3600..=604800, at
    /// least `lookback_secs`).
    pub baseline_seed_window_secs: u64,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_BEHAVIOR_ENABLED,
            interval_secs: DEFAULT_BEHAVIOR_INTERVAL_SECS,
            lookback_secs: DEFAULT_BEHAVIOR_LOOKBACK_SECS,
            cooldown_secs: DEFAULT_BEHAVIOR_COOLDOWN_SECS,
            query_timeout_ms: DEFAULT_BEHAVIOR_QUERY_TIMEOUT_MS,
            max_alerts_per_run: DEFAULT_BEHAVIOR_MAX_ALERTS_PER_RUN,
            beacon_enabled: DEFAULT_BEHAVIOR_BEACON_ENABLED,
            beacon_min_connections: DEFAULT_BEHAVIOR_BEACON_MIN_CONNECTIONS,
            beacon_max_jitter: DEFAULT_BEHAVIOR_BEACON_MAX_JITTER,
            dns_tunnel_enabled: DEFAULT_BEHAVIOR_DNS_TUNNEL_ENABLED,
            dns_tunnel_min_queries: DEFAULT_BEHAVIOR_DNS_TUNNEL_MIN_QUERIES,
            dns_tunnel_min_entropy: DEFAULT_BEHAVIOR_DNS_TUNNEL_MIN_ENTROPY,
            mining_enabled: DEFAULT_BEHAVIOR_MINING_ENABLED,
            mining_min_connections: DEFAULT_BEHAVIOR_MINING_MIN_CONNECTIONS,
            discovery_scan_enabled: DEFAULT_BEHAVIOR_DISCOVERY_SCAN_ENABLED,
            scan_min_ports: DEFAULT_BEHAVIOR_SCAN_MIN_PORTS,
            scan_min_hosts: DEFAULT_BEHAVIOR_SCAN_MIN_HOSTS,
            scan_window_secs: DEFAULT_BEHAVIOR_SCAN_WINDOW_SECS,
            new_domain_enabled: DEFAULT_BEHAVIOR_NEW_DOMAIN_ENABLED,
            new_asn_enabled: DEFAULT_BEHAVIOR_NEW_ASN_ENABLED,
            new_fingerprint_enabled: DEFAULT_BEHAVIOR_NEW_FINGERPRINT_ENABLED,
            self_signed_enabled: DEFAULT_BEHAVIOR_SELF_SIGNED_ENABLED,
            exfil_enabled: DEFAULT_BEHAVIOR_EXFIL_ENABLED,
            exfil_min_duration_secs: DEFAULT_BEHAVIOR_EXFIL_MIN_DURATION_SECS,
            exfil_min_bytes: DEFAULT_BEHAVIOR_EXFIL_MIN_BYTES,
            exfil_min_ratio: DEFAULT_BEHAVIOR_EXFIL_MIN_RATIO,
            baseline_seed_window_secs: DEFAULT_BEHAVIOR_BASELINE_SEED_WINDOW_SECS,
        }
    }
}

/// Suricata protocol anomaly alert ingestion settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AnomalyConfig {
    /// Master switch for anomaly alert ingestion.
    pub enabled: bool,
    /// Accept `decode` anomaly events.
    pub decode_enabled: bool,
    /// Accept `stream` anomaly events.
    pub stream_enabled: bool,
    /// Accept `applayer` anomaly events.
    pub applayer_enabled: bool,
    /// `anomaly.event` values to ignore (trimmed, ASCII case-insensitive and
    /// dot/underscore-normalised matching is performed by the ingest side).
    pub ignore_events: Vec<String>,
    /// Deduplication window in seconds; `0` disables deduplication (0..=86400).
    pub dedupe_window_secs: u64,
    /// Maximum anomaly alerts per minute; `0` means unlimited (0..=100000).
    pub max_alerts_per_minute: u32,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_ANOMALY_ENABLED,
            decode_enabled: DEFAULT_ANOMALY_DECODE_ENABLED,
            stream_enabled: DEFAULT_ANOMALY_STREAM_ENABLED,
            applayer_enabled: DEFAULT_ANOMALY_APPLAYER_ENABLED,
            ignore_events: DEFAULT_ANOMALY_IGNORE_EVENTS
                .iter()
                .map(|event| (*event).to_owned())
                .collect(),
            dedupe_window_secs: DEFAULT_ANOMALY_DEDUPE_WINDOW_SECS,
            max_alerts_per_minute: DEFAULT_ANOMALY_MAX_ALERTS_PER_MINUTE,
        }
    }
}

/// Alert detail AI analysis (decision assistance) settings.
///
/// `api_key` is write-only: it lives in the secret store as `ai.api_key` and
/// is never written to `config.toml`. The provider must be OpenAI-compatible:
/// `base_url` is the chat-completions prefix (including `/v1`, for example
/// `https://api.example.com/v1`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct AiConfig {
    /// Whether AI analysis requests may leave the host. Off by default.
    pub enabled: bool,
    /// OpenAI-compatible chat-completions prefix (including `/v1`).
    pub base_url: String,
    /// Model name sent in the chat-completions request.
    pub model: String,
    /// Write-only provider API key; configured through the secret store.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    /// Timeout for one provider request, in seconds (5..=600).
    pub timeout_secs: u64,
    /// Maximum output tokens requested from the provider (64..=8192).
    pub max_output_tokens: u32,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_AI_ENABLED,
            base_url: String::new(),
            model: String::new(),
            api_key: String::new(),
            timeout_secs: DEFAULT_AI_TIMEOUT_SECS,
            max_output_tokens: DEFAULT_AI_MAX_OUTPUT_TOKENS,
        }
    }
}

/// The API key is redacted so a `{:?}` of the configuration never leaks it.
impl std::fmt::Debug for AiConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AiConfig")
            .field("enabled", &self.enabled)
            .field("base_url", &redact_userinfo(&self.base_url))
            .field("model", &self.model)
            .field("api_key", &"***")
            .field("timeout_secs", &self.timeout_secs)
            .field("max_output_tokens", &self.max_output_tokens)
            .finish()
    }
}

/// Host NTP configuration.
///
/// Classic NTP has no client authentication; operators should keep the
/// configured servers on trusted networks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct NtpConfig {
    /// Whether NTP management/configuration is enabled.
    pub enabled: bool,
    /// Ordered NTP server hostnames or IP addresses (1-8 when enabled).
    pub servers: Vec<String>,
}

impl Default for NtpConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_NTP_ENABLED,
            servers: DEFAULT_NTP_SERVERS
                .iter()
                .map(|server| (*server).to_owned())
                .collect(),
        }
    }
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
        if self.capture.threads > MAX_CAPTURE_THREADS {
            problems.push(format!(
                "capture.threads: must be at most {MAX_CAPTURE_THREADS}"
            ));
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
        if self.ingest.queue_capacity > MAX_INGEST_QUEUE_CAPACITY {
            problems.push(format!(
                "ingest.queue_capacity: must be at most {MAX_INGEST_QUEUE_CAPACITY}"
            ));
        }
        if self.ingest.eve_max_line_bytes > MAX_EVE_LINE_BYTES {
            problems.push(format!(
                "ingest.eve_max_line_bytes: must be at most {MAX_EVE_LINE_BYTES}"
            ));
        }
        if self.ingest.accept_uids.len() > MAX_CONFIG_LIST_ITEMS {
            problems.push(format!(
                "ingest.accept_uids: must have at most {MAX_CONFIG_LIST_ITEMS} entries"
            ));
        }
        if self.sensor.home_net.len() > MAX_CONFIG_LIST_ITEMS {
            problems.push(format!(
                "sensor.home_net: must have at most {MAX_CONFIG_LIST_ITEMS} entries"
            ));
        }

        if self
            .pcap
            .ring_dir
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            problems.push("pcap.ring_dir: must not be empty when set".to_owned());
        }
        if self.pcap.flows_dir.as_os_str().is_empty() {
            problems.push("pcap.flows_dir: must not be empty".to_owned());
        }
        if self.pcap.retention_days == 0 {
            problems.push("pcap.retention_days: must be greater than 0".to_owned());
        }
        if self.pcap.retention_days > MAX_RETENTION_DAYS {
            problems.push(format!(
                "pcap.retention_days: must be at most {MAX_RETENTION_DAYS}"
            ));
        }
        if self.pcap.extract_before_sec > MAX_PCAP_WINDOW_SECS {
            problems.push(format!(
                "pcap.extract_before_sec: must be at most {MAX_PCAP_WINDOW_SECS}"
            ));
        }
        if self.pcap.extract_after_sec > MAX_PCAP_WINDOW_SECS {
            problems.push(format!(
                "pcap.extract_after_sec: must be at most {MAX_PCAP_WINDOW_SECS}"
            ));
        }
        if self.pcap.max_bytes == 0 {
            problems.push("pcap.max_bytes: must be greater than 0".to_owned());
        }
        if self.pcap.per_flow_max_bytes == 0 || self.pcap.per_flow_max_bytes > self.pcap.max_bytes {
            problems.push(
                "pcap.per_flow_max_bytes: must be greater than 0 and no larger than pcap.max_bytes"
                    .to_owned(),
            );
        }
        if self.pcap.ring_file_bytes < MIN_PCAP_RING_FILE_BYTES {
            problems.push(format!(
                "pcap.ring_file_bytes: must be at least {MIN_PCAP_RING_FILE_BYTES} (Suricata pcap-log limit minimum)"
            ));
        }
        if self.pcap.ring_max_files == 0 {
            problems.push("pcap.ring_max_files: must be greater than 0".to_owned());
        }
        if self.pcap.ring_budget_bytes == 0 {
            problems.push("pcap.ring_budget_bytes: must be greater than 0".to_owned());
        }
        let ring_capacity =
            u128::from(self.pcap.ring_file_bytes) * u128::from(self.pcap.ring_max_files);
        if ring_capacity > u128::from(self.pcap.ring_budget_bytes) {
            problems.push(format!(
                "pcap.ring_budget_bytes: must be at least pcap.ring_file_bytes * pcap.ring_max_files ({ring_capacity})"
            ));
        }
        let resolved_ring = self.pcap.resolved_ring_dir(&self.capture);
        if resolved_ring == Path::new("/") {
            problems.push("pcap.ring_dir: must not be the filesystem root".to_owned());
        }
        if self.pcap.flows_dir.as_path() == resolved_ring {
            problems.push(
                "pcap.ring_dir: must not equal pcap.flows_dir (resolved ring directory)".to_owned(),
            );
        }
        if !(self.pcap.disk_high_watermark > 0.0 && self.pcap.disk_high_watermark <= 1.0) {
            problems.push(format!(
                "pcap.disk_high_watermark: {} must be in (0.0, 1.0]",
                self.pcap.disk_high_watermark
            ));
        }

        if self.syslog.host.trim().is_empty() {
            problems.push("syslog.host: must not be empty".to_owned());
        }
        if self.syslog.host.len() > MAX_HOST_LENGTH {
            problems.push(format!(
                "syslog.host: must be at most {MAX_HOST_LENGTH} characters"
            ));
        }
        if self.syslog.port == 0 {
            problems.push("syslog.port: must be greater than 0".to_owned());
        }
        if self.syslog.queue_capacity == 0 {
            problems.push("syslog.queue_capacity: must be greater than 0".to_owned());
        }
        if self.syslog.queue_capacity > MAX_SYSLOG_QUEUE_CAPACITY {
            problems.push(format!(
                "syslog.queue_capacity: must be at most {MAX_SYSLOG_QUEUE_CAPACITY}"
            ));
        }
        if self.syslog.timeout_ms == 0 {
            problems.push("syslog.timeout_ms: must be greater than 0".to_owned());
        }
        if self.syslog.timeout_ms > MAX_SYSLOG_TIMEOUT_MS {
            problems.push(format!(
                "syslog.timeout_ms: must be at most {MAX_SYSLOG_TIMEOUT_MS}"
            ));
        }
        if self.syslog.alert_url_template.trim().is_empty() {
            problems.push("syslog.alert_url_template: must not be empty".to_owned());
        }
        if self.syslog.alert_url_template.len() > MAX_SYSLOG_TEMPLATE_LENGTH {
            problems.push(format!(
                "syslog.alert_url_template: must be at most {MAX_SYSLOG_TEMPLATE_LENGTH} characters"
            ));
        }
        if self.syslog.retry_attempts == 0 {
            problems.push("syslog.retry_attempts: must be greater than 0".to_owned());
        }
        if self.syslog.retry_attempts > MAX_SYSLOG_RETRY_ATTEMPTS {
            problems.push(format!(
                "syslog.retry_attempts: must be at most {MAX_SYSLOG_RETRY_ATTEMPTS}"
            ));
        }
        if self.syslog.retry_backoff_ms == 0 {
            problems.push("syslog.retry_backoff_ms: must be greater than 0".to_owned());
        }
        if self.syslog.retry_backoff_ms > MAX_SYSLOG_RETRY_BACKOFF_MS {
            problems.push(format!(
                "syslog.retry_backoff_ms: must be at most {MAX_SYSLOG_RETRY_BACKOFF_MS}"
            ));
        }
        if self.syslog.tls_cert.is_some() != self.syslog.tls_key.is_some() {
            problems.push(
                "syslog.tls_cert and syslog.tls_key: must be set together or both omitted"
                    .to_owned(),
            );
        }

        if self.auth.session_ttl_minutes == 0 {
            problems.push("auth.session_ttl_minutes: must be greater than 0".to_owned());
        }
        if self.auth.session_ttl_minutes > MAX_AUTH_SESSION_TTL_MINUTES {
            problems.push(format!(
                "auth.session_ttl_minutes: must be at most {MAX_AUTH_SESSION_TTL_MINUTES}"
            ));
        }
        if self.auth.token_ttl_days == 0 {
            problems.push("auth.token_ttl_days: must be greater than 0".to_owned());
        }
        if self.auth.token_ttl_days > MAX_AUTH_TOKEN_TTL_DAYS {
            problems.push(format!(
                "auth.token_ttl_days: must be at most {MAX_AUTH_TOKEN_TTL_DAYS}"
            ));
        }
        if self.auth.login_max_attempts == 0 {
            problems.push("auth.login_max_attempts: must be greater than 0".to_owned());
        }
        if self.auth.login_window_secs == 0 {
            problems.push("auth.login_window_secs: must be greater than 0".to_owned());
        }
        if self.auth.login_lockout_secs == 0 {
            problems.push("auth.login_lockout_secs: must be greater than 0".to_owned());
        }
        if self.auth.trusted_proxies.len() > MAX_CONFIG_LIST_ITEMS {
            problems.push(format!(
                "auth.trusted_proxies: must have at most {MAX_CONFIG_LIST_ITEMS} entries"
            ));
        }
        if self.storage.clickhouse.password.len() > MAX_SECRET_LENGTH {
            problems.push(format!(
                "storage.clickhouse.password: must be at most {MAX_SECRET_LENGTH} characters"
            ));
        }
        for (index, proxy) in self.auth.trusted_proxies.iter().enumerate() {
            if parse_ip_network(proxy).is_none() {
                problems.push(format!(
                    "auth.trusted_proxies[{index}]: {proxy:?} must be an IP address or CIDR network"
                ));
            }
        }
        if self.auth.argon2_memory_kib < 8 * 1024 {
            problems.push(
                "auth.argon2_memory_kib: must be at least 8192 (8 MiB) for Argon2id".to_owned(),
            );
        }
        if self.auth.argon2_iterations == 0 {
            problems.push("auth.argon2_iterations: must be greater than 0".to_owned());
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
            problems.push("storage.clickhouse.url: must start with http:// or https://".to_owned());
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
        if self.storage.clickhouse.spool_max_bytes == 0 {
            problems.push("storage.clickhouse.spool_max_bytes: must be greater than 0".to_owned());
        }
        if self.storage.clickhouse.spool_max_files == 0 {
            problems.push("storage.clickhouse.spool_max_files: must be greater than 0".to_owned());
        }
        if self.storage.clickhouse.operation_timeout_ms == 0 {
            problems
                .push("storage.clickhouse.operation_timeout_ms: must be greater than 0".to_owned());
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
        if self.suricata.socket_group.trim().is_empty() {
            problems.push("suricata.socket_group: must not be empty".to_owned());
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
        } else if self.rules.check_timeout_ms > MAX_RULES_CHECK_TIMEOUT_MS {
            problems.push(format!(
                "rules.check_timeout_ms: must be at most {MAX_RULES_CHECK_TIMEOUT_MS}"
            ));
        }
        if !(0.0..=1.0).contains(&self.rules.min_rules_ratio) {
            problems.push("rules.min_rules_ratio: must be between 0.0 and 1.0".to_owned());
        }
        if self.rules.reload_settle_ms == 0 {
            problems.push("rules.reload_settle_ms: must be greater than 0".to_owned());
        }
        if self.rules.reload_timeout_ms == 0 {
            problems.push("rules.reload_timeout_ms: must be greater than 0".to_owned());
        } else if self.rules.reload_timeout_ms > MAX_RULES_RELOAD_TIMEOUT_MS {
            problems.push(format!(
                "rules.reload_timeout_ms: must be at most {MAX_RULES_RELOAD_TIMEOUT_MS}"
            ));
        }
        if self.rules.sources.len() > MAX_RULE_SOURCES {
            problems.push(format!(
                "rules.sources: must have at most {MAX_RULE_SOURCES} entries"
            ));
        }
        let mut seen_sources = std::collections::HashSet::new();
        let mut seen_slugs = std::collections::HashSet::new();
        let mut ip_list_sources = 0usize;
        for (index, source) in self.rules.sources.iter().enumerate() {
            if source.format == RuleSourceFormat::IpList {
                ip_list_sources += 1;
                if ip_list_sources > 1 {
                    let sid_base = crate::rules::source::IP_LIST_SID_BASE;
                    let sid_end = sid_base + crate::rules::source::IP_LIST_MAX_ENTRIES as u32 - 1;
                    problems.push(format!(
                        "rules.sources[{index}].format: at most one source may use format \"ip-list\" because generated rules share the SID range {sid_base}..={sid_end}"
                    ));
                }
            }
            if source.name.chars().any(char::is_control) {
                problems.push(format!(
                    "rules.sources[{index}].name: must not contain control characters"
                ));
            }
            if source.name.trim().is_empty() {
                problems.push(format!("rules.sources[{index}].name: must not be empty"));
            } else {
                if !seen_sources.insert(source.name.as_str()) {
                    problems.push(format!(
                        "rules.sources[{index}].name: {:?} is used by another source",
                        source.name
                    ));
                }
                if !seen_slugs.insert(rule_source_slug(&source.name)) {
                    problems.push(format!(
                        "rules.sources[{index}].name: {:?} collides with another source after file-name sanitising",
                        source.name
                    ));
                }
            }
            if let Some(key) = source.auth_key.as_deref()
                && let Err(message) = validate_rule_auth_key_value_for_url(key, &source.url)
            {
                problems.push(format!("rules.sources[{index}].auth_key: {message}"));
            }
            if source.url.len() > MAX_RULE_URL_LENGTH {
                problems.push(format!(
                    "rules.sources[{index}].url: must be at most {MAX_RULE_URL_LENGTH} characters"
                ));
            }
            if let Err(message) = rule_url_placeholder_check(&source.url) {
                problems.push(format!("rules.sources[{index}].url: {message}"));
            }
            if url_has_userinfo(&source.url) {
                problems.push(format!(
                    "rules.sources[{index}].url: must not embed credentials; use rules.sources[{index}].auth_key"
                ));
            }
            if url_has_sensitive_query(&source.url) {
                problems.push(format!(
                    "rules.sources[{index}].url: query must not carry credential/secret parameters; use rules.sources[{index}].auth_key"
                ));
            }
            let scheme_ok = source.url.starts_with("https://")
                || (self.rules.allow_insecure_http && source.url.starts_with("http://"));
            if !scheme_ok {
                problems.push(format!(
                    "rules.sources[{index}].url: must start with https:// \
                     (or http:// when rules.allow_insecure_http is true)"
                ));
            }
        }

        if !(30..=3_600).contains(&self.behavior.interval_secs) {
            problems.push(format!(
                "behavior.interval_secs: {} must be between 30 and 3600",
                self.behavior.interval_secs
            ));
        }
        if !(300..=86_400).contains(&self.behavior.lookback_secs) {
            problems.push(format!(
                "behavior.lookback_secs: {} must be between 300 and 86400",
                self.behavior.lookback_secs
            ));
        }
        if !(60..=604_800).contains(&self.behavior.cooldown_secs) {
            problems.push(format!(
                "behavior.cooldown_secs: {} must be between 60 and 604800",
                self.behavior.cooldown_secs
            ));
        }
        if !(1_000..=60_000).contains(&self.behavior.query_timeout_ms) {
            problems.push(format!(
                "behavior.query_timeout_ms: {} must be between 1000 and 60000",
                self.behavior.query_timeout_ms
            ));
        }
        if !(1..=200).contains(&self.behavior.max_alerts_per_run) {
            problems.push(format!(
                "behavior.max_alerts_per_run: {} must be between 1 and 200",
                self.behavior.max_alerts_per_run
            ));
        }
        if !(4..=1_000).contains(&self.behavior.beacon_min_connections) {
            problems.push(format!(
                "behavior.beacon_min_connections: {} must be between 4 and 1000",
                self.behavior.beacon_min_connections
            ));
        }
        if !(self.behavior.beacon_max_jitter >= 0.01 && self.behavior.beacon_max_jitter <= 1.0) {
            problems.push(format!(
                "behavior.beacon_max_jitter: {} must be between 0.01 and 1.0",
                self.behavior.beacon_max_jitter
            ));
        }
        if !(5..=10_000).contains(&self.behavior.dns_tunnel_min_queries) {
            problems.push(format!(
                "behavior.dns_tunnel_min_queries: {} must be between 5 and 10000",
                self.behavior.dns_tunnel_min_queries
            ));
        }
        if !(self.behavior.dns_tunnel_min_entropy >= 0.0
            && self.behavior.dns_tunnel_min_entropy <= 8.0)
        {
            problems.push(format!(
                "behavior.dns_tunnel_min_entropy: {} must be between 0 and 8",
                self.behavior.dns_tunnel_min_entropy
            ));
        }
        if !(2..=1_000).contains(&self.behavior.mining_min_connections) {
            problems.push(format!(
                "behavior.mining_min_connections: {} must be between 2 and 1000",
                self.behavior.mining_min_connections
            ));
        }
        if !(5..=65_535).contains(&self.behavior.scan_min_ports) {
            problems.push(format!(
                "behavior.scan_min_ports: {} must be between 5 and 65535",
                self.behavior.scan_min_ports
            ));
        }
        if !(3..=100_000).contains(&self.behavior.scan_min_hosts) {
            problems.push(format!(
                "behavior.scan_min_hosts: {} must be between 3 and 100000",
                self.behavior.scan_min_hosts
            ));
        }
        if !(10..=3_600).contains(&self.behavior.scan_window_secs) {
            problems.push(format!(
                "behavior.scan_window_secs: {} must be between 10 and 3600",
                self.behavior.scan_window_secs
            ));
        }
        if self.behavior.scan_window_secs > self.behavior.lookback_secs {
            problems.push(format!(
                "behavior.scan_window_secs: {} must be at most behavior.lookback_secs ({})",
                self.behavior.scan_window_secs, self.behavior.lookback_secs
            ));
        }
        if !(60..=86_400).contains(&self.behavior.exfil_min_duration_secs) {
            problems.push(format!(
                "behavior.exfil_min_duration_secs: {} must be between 60 and 86400",
                self.behavior.exfil_min_duration_secs
            ));
        }
        if !(1_048_576..=10_737_418_240).contains(&self.behavior.exfil_min_bytes) {
            problems.push(format!(
                "behavior.exfil_min_bytes: {} must be between 1048576 and 10737418240",
                self.behavior.exfil_min_bytes
            ));
        }
        if !(self.behavior.exfil_min_ratio >= 0.5 && self.behavior.exfil_min_ratio <= 1.0) {
            problems.push(format!(
                "behavior.exfil_min_ratio: {} must be between 0.5 and 1.0",
                self.behavior.exfil_min_ratio
            ));
        }
        if !(3_600..=604_800).contains(&self.behavior.baseline_seed_window_secs) {
            problems.push(format!(
                "behavior.baseline_seed_window_secs: {} must be between 3600 and 604800",
                self.behavior.baseline_seed_window_secs
            ));
        }
        if self.behavior.baseline_seed_window_secs < self.behavior.lookback_secs {
            problems.push(format!(
                "behavior.baseline_seed_window_secs: {} must be at least behavior.lookback_secs ({})",
                self.behavior.baseline_seed_window_secs, self.behavior.lookback_secs
            ));
        }

        if self.anomaly.dedupe_window_secs > MAX_ANOMALY_DEDUPE_WINDOW_SECS {
            problems.push(format!(
                "anomaly.dedupe_window_secs: {} must be between 0 and {}",
                self.anomaly.dedupe_window_secs, MAX_ANOMALY_DEDUPE_WINDOW_SECS
            ));
        }
        if self.anomaly.max_alerts_per_minute > MAX_ANOMALY_ALERTS_PER_MINUTE {
            problems.push(format!(
                "anomaly.max_alerts_per_minute: {} must be between 0 and {}",
                self.anomaly.max_alerts_per_minute, MAX_ANOMALY_ALERTS_PER_MINUTE
            ));
        }
        if self.anomaly.ignore_events.len() > MAX_ANOMALY_IGNORE_EVENTS {
            problems.push(format!(
                "anomaly.ignore_events: must have at most {MAX_ANOMALY_IGNORE_EVENTS} entries"
            ));
        } else {
            for (index, event) in self.anomaly.ignore_events.iter().enumerate() {
                let trimmed = event.trim();
                if trimmed.is_empty() {
                    problems.push(format!("anomaly.ignore_events[{index}]: must not be empty"));
                } else if trimmed.chars().count() > MAX_ANOMALY_IGNORE_EVENT_LENGTH {
                    problems.push(format!(
                        "anomaly.ignore_events[{index}]: must be at most {MAX_ANOMALY_IGNORE_EVENT_LENGTH} characters"
                    ));
                }
                if trimmed.chars().any(char::is_control) {
                    problems.push(format!(
                        "anomaly.ignore_events[{index}]: must not contain control characters"
                    ));
                }
            }
        }

        if self.ai.api_key.len() > MAX_SECRET_LENGTH {
            problems.push(format!(
                "ai.api_key: must be at most {MAX_SECRET_LENGTH} characters"
            ));
        }
        if !(MIN_AI_TIMEOUT_SECS..=MAX_AI_TIMEOUT_SECS).contains(&self.ai.timeout_secs) {
            problems.push(format!(
                "ai.timeout_secs: {} must be between {MIN_AI_TIMEOUT_SECS} and {MAX_AI_TIMEOUT_SECS}",
                self.ai.timeout_secs
            ));
        }
        if !(MIN_AI_MAX_OUTPUT_TOKENS..=MAX_AI_MAX_OUTPUT_TOKENS)
            .contains(&self.ai.max_output_tokens)
        {
            problems.push(format!(
                "ai.max_output_tokens: {} must be between {MIN_AI_MAX_OUTPUT_TOKENS} and {MAX_AI_MAX_OUTPUT_TOKENS}",
                self.ai.max_output_tokens
            ));
        }
        let base_url = &self.ai.base_url;
        if !base_url.trim().is_empty() {
            if let Err(message) = validate_ai_base_url_safety(base_url) {
                problems.push(format!("ai.base_url: {message}"));
            } else if self.ai.enabled
                && let Err(message) = validate_ai_base_url(base_url)
            {
                problems.push(format!("ai.base_url: {message}"));
            }
        }
        if self.ai.enabled {
            if base_url.trim().is_empty() {
                problems.push("ai.base_url: must not be empty when ai.enabled is true".to_owned());
            }
            if self.ai.model.trim().is_empty() {
                problems.push("ai.model: must not be empty when ai.enabled is true".to_owned());
            }
        }

        if self.ntp.servers.len() > MAX_NTP_SERVERS {
            problems.push(format!(
                "ntp.servers: too many servers (max {MAX_NTP_SERVERS})"
            ));
        } else {
            if self.ntp.enabled && self.ntp.servers.is_empty() {
                problems.push(
                    "ntp.servers: at least one server is required when ntp is enabled".to_owned(),
                );
            }
            let mut seen_ntp_servers = std::collections::HashSet::new();
            for server in &self.ntp.servers {
                if let Err(message) = validate_ntp_server(server) {
                    problems.push(format!("ntp.servers: {message}"));
                }
                if !seen_ntp_servers.insert(server.to_ascii_lowercase()) {
                    problems.push("ntp.servers: duplicate server".to_owned());
                }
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

    /// Ring directory shared by `capture` and `pcap`: `pcap.ring_dir` when set,
    /// otherwise `capture.ring_dir`.
    #[must_use]
    pub fn pcap_ring_dir(&self) -> &Path {
        self.pcap.resolved_ring_dir(&self.capture)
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

/// Validate one NTP server entry: a hostname, IPv4 address or IPv6 address.
///
/// Rejects option-like values (leading `-`) or `.`, whitespace, control
/// characters, shell/URL metacharacters, IPv6 zones/brackets/ports, malformed
/// dotted quads and invalid hostname labels. Values made only of digits and
/// dots must parse strictly as IPv4, so `123`, `1.2.3` and `123.` are
/// rejected instead of falling into the hostname branch. The error text is
/// fixed and safe to return to the client.
pub(crate) fn validate_ntp_server(server: &str) -> Result<(), &'static str> {
    const INVALID: &str = "is not a valid hostname or IP address";
    if server.is_empty() || server.len() > 253 {
        return Err(INVALID);
    }
    if !server
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'-'))
    {
        return Err(INVALID);
    }
    if matches!(server.as_bytes()[0], b'-' | b'.') {
        return Err(INVALID);
    }
    if server
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return server.parse::<Ipv4Addr>().map(|_| ()).map_err(|_| INVALID);
    }
    if server.contains(':') {
        return server.parse::<Ipv6Addr>().map(|_| ()).map_err(|_| INVALID);
    }
    for label in server.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(INVALID);
        }
    }
    Ok(())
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

/// URL safe for persistence, diffs, exports and Debug output: userinfo and
/// credential-looking query parameters are removed; benign query parameters
/// and the path are kept.
#[must_use]
pub fn sanitize_rule_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.split('#').next().unwrap_or(url).to_owned();
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let authority = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    let tail = &rest[authority_end..];
    let (path, query) = match tail.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (tail, None),
    };
    let mut sanitized = format!("{scheme}://{authority}{path}");
    if let Some(query) = query {
        let kept: Vec<&str> = query
            .split('&')
            .filter(|pair| !pair.is_empty() && !is_sensitive_query_pair(pair))
            .collect();
        if !kept.is_empty() {
            sanitized.push('?');
            sanitized.push_str(&kept.join("&"));
        }
    }
    sanitized
}

fn is_sensitive_query_pair(pair: &str) -> bool {
    let key = pair.split_once('=').map_or(pair, |(key, _)| key);
    let decoded = percent_decode(key).to_ascii_lowercase();
    [
        "auth",
        "key",
        "token",
        "secret",
        "password",
        "passwd",
        "sig",
        "credential",
    ]
    .iter()
    .any(|needle| decoded.contains(needle))
}

pub(crate) fn url_has_sensitive_query(url: &str) -> bool {
    let Some((_, rest)) = url.split_once('?') else {
        return false;
    };
    let query = rest.split('#').next().unwrap_or(rest);
    query
        .split('&')
        .any(|pair| !pair.is_empty() && is_sensitive_query_pair(pair))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// URL safe for Debug output: strip query/fragment and userinfo, and redact a
/// legacy literal configured auth key from the remaining URL path.
fn redact_source_url(url: &str, auth_key: Option<&str>) -> String {
    sanitize_rule_source_url(url, auth_key)
        .split('?')
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// File-name slug used for a source's cached payload. Mirrors
/// `rules::source::slug`; duplicated here so configuration validation does not
/// depend on the rules module.
pub(crate) fn rule_source_slug(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '-'
            }
        })
        .collect()
}

/// Whether `value` looks like `address/prefix` with a prefix valid for the
/// address family. This is deliberately local: the only consumer today is
/// configuration validation, and it avoids pulling in an extra crate.
fn is_cidr(value: &str) -> bool {
    value.contains('/') && parse_ip_network(value).is_some()
}

/// Parse an IP address (`10.0.0.1`, prefix `/32` or `/128` implied) or a CIDR
/// network such as `10.0.0.0/8` or `fd00::/8`.
#[must_use]
pub fn parse_ip_network(value: &str) -> Option<(IpAddr, u8)> {
    let value = value.trim();
    if let Some((address, prefix)) = value.split_once('/') {
        let prefix = prefix.parse::<u8>().ok()?;
        match address.parse::<IpAddr>().ok()? {
            IpAddr::V4(_) if prefix <= 32 => Some((address.parse().ok()?, prefix)),
            IpAddr::V6(_) if prefix <= 128 => Some((address.parse().ok()?, prefix)),
            _ => None,
        }
    } else {
        match value.parse::<IpAddr>().ok()? {
            ip @ IpAddr::V4(_) => Some((ip, 32)),
            ip @ IpAddr::V6(_) => Some((ip, 128)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example file must stay semantically equivalent to the built-in
    /// defaults; otherwise docs and code drift. The example file additionally
    /// lists the extra continuously updated rule sources, while
    /// `default_rule_sources()` keeps the documented four.
    #[test]
    fn example_file_matches_defaults() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/sentinel.example.toml");
        let config = Config::load(&path).expect("example configuration must load");
        let mut expected = Config::default();
        let default_count = expected.rules.sources.len();
        assert_eq!(config.rules.sources.len(), default_count + 5);
        assert_eq!(
            config.rules.sources[..default_count],
            expected.rules.sources[..]
        );
        let extra: Vec<(&str, &str, RuleSourceFormat, bool)> = config.rules.sources
            [default_count..]
            .iter()
            .map(|source| {
                (
                    source.name.as_str(),
                    source.url.as_str(),
                    source.format,
                    source.enabled,
                )
            })
            .collect();
        assert_eq!(
            extra,
            vec![
                (
                    "pawpatrules",
                    "https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz",
                    RuleSourceFormat::TarGz,
                    true,
                ),
                (
                    "the-hunters-ledger/open",
                    "https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules",
                    RuleSourceFormat::Rules,
                    true,
                ),
                (
                    "offseq/mirage",
                    "https://feeds.offseq.com/mirage-feed/latest/suricata/mirage.tar.gz",
                    RuleSourceFormat::TarGz,
                    true,
                ),
                (
                    "ipfire/dbl",
                    "https://dbl.ipfire.org/lists/suricata.tar.gz",
                    RuleSourceFormat::TarGz,
                    true,
                ),
                (
                    "julioliraup/antiphishing",
                    "https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz",
                    RuleSourceFormat::TarGz,
                    true,
                ),
            ]
        );
        expected.rules.sources = config.rules.sources.clone();
        assert_eq!(config, expected);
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
    fn reload_timeout_defaults_parses_and_validates_bounds() {
        assert_eq!(
            Config::default().rules.reload_timeout_ms,
            DEFAULT_RULES_RELOAD_TIMEOUT_MS
        );
        assert_eq!(DEFAULT_RULES_RELOAD_TIMEOUT_MS, 180_000);

        let parsed = Config::from_toml_str("[rules]\nreload_timeout_ms = 1800000\n").unwrap();
        assert_eq!(parsed.rules.reload_timeout_ms, 1_800_000);

        let zero = Config::from_toml_str("[rules]\nreload_timeout_ms = 0\n").unwrap_err();
        assert!(
            zero.to_string()
                .contains("rules.reload_timeout_ms: must be greater than 0"),
            "{zero}"
        );

        let too_big = Config::from_toml_str("[rules]\nreload_timeout_ms = 3600001\n").unwrap_err();
        assert!(
            too_big
                .to_string()
                .contains("rules.reload_timeout_ms: must be at most 3600000"),
            "{too_big}"
        );

        let at_max = Config::from_toml_str("[rules]\nreload_timeout_ms = 3600000\n").unwrap();
        assert_eq!(at_max.rules.reload_timeout_ms, MAX_RULES_RELOAD_TIMEOUT_MS);

        let check_zero = Config::from_toml_str("[rules]\ncheck_timeout_ms = 0\n").unwrap_err();
        assert!(
            check_zero
                .to_string()
                .contains("rules.check_timeout_ms: must be greater than 0"),
            "{check_zero}"
        );
        let check_too_big =
            Config::from_toml_str("[rules]\ncheck_timeout_ms = 3600001\n").unwrap_err();
        assert!(
            check_too_big
                .to_string()
                .contains("rules.check_timeout_ms: must be at most 3600000"),
            "{check_too_big}"
        );
        let check_at_max = Config::from_toml_str("[rules]\ncheck_timeout_ms = 3600000\n").unwrap();
        assert_eq!(
            check_at_max.rules.check_timeout_ms,
            MAX_RULES_CHECK_TIMEOUT_MS
        );
    }

    #[test]
    fn behavior_defaults_and_validation_bounds() {
        let behavior = Config::default().behavior;
        assert!(!behavior.enabled);
        assert_eq!(behavior.interval_secs, 300);
        assert_eq!(behavior.lookback_secs, 3_600);
        assert_eq!(behavior.cooldown_secs, 21_600);
        assert_eq!(behavior.query_timeout_ms, 10_000);
        assert_eq!(behavior.max_alerts_per_run, 100);
        assert!(behavior.beacon_enabled);
        assert_eq!(behavior.beacon_min_connections, 12);
        assert!((behavior.beacon_max_jitter - 0.25).abs() < f64::EPSILON);
        assert!(behavior.dns_tunnel_enabled);
        assert_eq!(behavior.dns_tunnel_min_queries, 20);
        assert!((behavior.dns_tunnel_min_entropy - 3.5).abs() < f64::EPSILON);
        assert!(behavior.mining_enabled);
        assert_eq!(behavior.mining_min_connections, 5);
        assert!(behavior.discovery_scan_enabled);
        assert_eq!(behavior.scan_min_ports, 15);
        assert_eq!(behavior.scan_min_hosts, 10);
        assert_eq!(behavior.scan_window_secs, 60);
        assert!(behavior.new_domain_enabled);
        assert!(behavior.new_asn_enabled);
        assert!(behavior.new_fingerprint_enabled);
        assert!(behavior.self_signed_enabled);
        assert!(behavior.exfil_enabled);
        assert_eq!(behavior.exfil_min_duration_secs, 1_800);
        assert_eq!(behavior.exfil_min_bytes, 104_857_600);
        assert!((behavior.exfil_min_ratio - 0.8).abs() < f64::EPSILON);
        assert_eq!(behavior.baseline_seed_window_secs, 86_400);

        let config = Config::from_toml_str(
            "[behavior]\nenabled = true\ninterval_secs = 60\nlookback_secs = 600\n\
             scan_window_secs = 120\nquery_timeout_ms = 2000\nmax_alerts_per_run = 5\n",
        )
        .unwrap();
        assert!(config.behavior.enabled);
        assert_eq!(config.behavior.interval_secs, 60);
        assert_eq!(config.behavior.scan_window_secs, 120);

        for snippet in [
            "[behavior]\ninterval_secs = 29\n",
            "[behavior]\ninterval_secs = 3601\n",
            "[behavior]\nlookback_secs = 299\n",
            "[behavior]\nlookback_secs = 86401\n",
            "[behavior]\ncooldown_secs = 59\n",
            "[behavior]\ncooldown_secs = 604801\n",
            "[behavior]\nquery_timeout_ms = 999\n",
            "[behavior]\nquery_timeout_ms = 60001\n",
            "[behavior]\nmax_alerts_per_run = 0\n",
            "[behavior]\nmax_alerts_per_run = 201\n",
            "[behavior]\nbeacon_min_connections = 3\n",
            "[behavior]\nbeacon_min_connections = 1001\n",
            "[behavior]\nbeacon_max_jitter = 0.0\n",
            "[behavior]\nbeacon_max_jitter = 1.1\n",
            "[behavior]\ndns_tunnel_min_queries = 4\n",
            "[behavior]\ndns_tunnel_min_queries = 10001\n",
            "[behavior]\ndns_tunnel_min_entropy = -0.1\n",
            "[behavior]\ndns_tunnel_min_entropy = 8.1\n",
            "[behavior]\nmining_min_connections = 1\n",
            "[behavior]\nmining_min_connections = 1001\n",
            "[behavior]\nscan_min_ports = 4\n",
            "[behavior]\nscan_min_ports = 65536\n",
            "[behavior]\nscan_min_hosts = 2\n",
            "[behavior]\nscan_min_hosts = 100001\n",
            "[behavior]\nscan_window_secs = 9\n",
            "[behavior]\nscan_window_secs = 3601\n",
            "[behavior]\nlookback_secs = 600\nscan_window_secs = 601\n",
            "[behavior]\nexfil_min_duration_secs = 59\n",
            "[behavior]\nexfil_min_duration_secs = 86401\n",
            "[behavior]\nexfil_min_bytes = 1048575\n",
            "[behavior]\nexfil_min_bytes = 10737418241\n",
            "[behavior]\nexfil_min_ratio = 0.49\n",
            "[behavior]\nexfil_min_ratio = 1.01\n",
            "[behavior]\nbaseline_seed_window_secs = 3599\n",
            "[behavior]\nbaseline_seed_window_secs = 604801\n",
            "[behavior]\nlookback_secs = 7200\nbaseline_seed_window_secs = 3600\n",
        ] {
            let err = Config::from_toml_str(snippet).unwrap_err();
            assert!(err.to_string().contains("behavior."), "{snippet}: {err}");
        }
    }

    #[test]
    fn ai_defaults_validation_and_roundtrip() {
        let ai = Config::default().ai;
        assert!(!ai.enabled);
        assert_eq!(ai.base_url, "");
        assert_eq!(ai.model, "");
        assert_eq!(ai.api_key, "");
        assert_eq!(ai.timeout_secs, DEFAULT_AI_TIMEOUT_SECS);
        assert_eq!(ai.max_output_tokens, DEFAULT_AI_MAX_OUTPUT_TOKENS);
        assert_eq!(ai, AiConfig::default());
        Config::default()
            .validate()
            .expect("AI defaults must validate");

        // Disabled: base_url/model are not required, only ranges are checked.
        let disabled = Config::from_toml_str(
            "[ai]\nenabled = false\nbase_url = \"not a url\"\nmodel = \"\"\n",
        )
        .unwrap();
        assert!(!disabled.ai.enabled);

        // Non-empty base_url always rejects credentials/query/fragment, even
        // while AI is disabled.
        for (field, snippet) in [
            (
                "ai.base_url",
                "[ai]\nenabled = false\nbase_url = \"https://user:pass@api.example.test/v1\"\n",
            ),
            (
                "ai.base_url",
                "[ai]\nenabled = false\nbase_url = \"https://api.example.test/v1?key=1\"\n",
            ),
            (
                "ai.base_url",
                "[ai]\nenabled = false\nbase_url = \"https://api.example.test/v1#frag\"\n",
            ),
        ] {
            let err = Config::from_toml_str(snippet).unwrap_err();
            assert!(err.to_string().contains(field), "{snippet}: {err}");
        }

        for (field, snippet) in [
            ("ai.timeout_secs", "[ai]\ntimeout_secs = 4\n"),
            ("ai.timeout_secs", "[ai]\ntimeout_secs = 601\n"),
            ("ai.max_output_tokens", "[ai]\nmax_output_tokens = 63\n"),
            ("ai.max_output_tokens", "[ai]\nmax_output_tokens = 8193\n"),
        ] {
            let err = Config::from_toml_str(snippet).unwrap_err();
            assert!(err.to_string().contains(field), "{snippet}: {err}");
        }

        // Enabled requires an absolute http(s) base URL without userinfo/query
        // and a non-empty model.
        let enabled = Config::from_toml_str(
            "[ai]\nenabled = true\nbase_url = \"https://api.example.test/v1\"\nmodel = \"gpt-4o-mini\"\ntimeout_secs = 5\nmax_output_tokens = 64\n",
        )
        .unwrap();
        assert!(enabled.ai.enabled);
        assert_eq!(enabled.ai.timeout_secs, 5);
        assert_eq!(enabled.ai.max_output_tokens, 64);

        let http = Config::from_toml_str(
            "[ai]\nenabled = true\nbase_url = \"http://127.0.0.1:11434/v1\"\nmodel = \"local\"\n",
        )
        .unwrap();
        assert!(http.ai.enabled);

        for (field, snippet) in [
            (
                "ai.base_url",
                "[ai]\nenabled = true\nbase_url = \"\"\nmodel = \"m\"\n",
            ),
            (
                "ai.base_url",
                "[ai]\nenabled = true\nbase_url = \"api.example.test/v1\"\nmodel = \"m\"\n",
            ),
            (
                "ai.base_url",
                "[ai]\nenabled = true\nbase_url = \"ftp://api.example.test/v1\"\nmodel = \"m\"\n",
            ),
            (
                "ai.base_url",
                "[ai]\nenabled = true\nbase_url = \"https://user:pass@api.example.test/v1\"\nmodel = \"m\"\n",
            ),
            (
                "ai.base_url",
                "[ai]\nenabled = true\nbase_url = \"https://api.example.test/v1?key=1\"\nmodel = \"m\"\n",
            ),
            (
                "ai.base_url",
                "[ai]\nenabled = true\nbase_url = \"https://\"\nmodel = \"m\"\n",
            ),
            (
                "ai.model",
                "[ai]\nenabled = true\nbase_url = \"https://api.example.test/v1\"\nmodel = \"  \"\n",
            ),
        ] {
            let err = Config::from_toml_str(snippet).unwrap_err();
            assert!(err.to_string().contains(field), "{snippet}: {err}");
        }

        // The API key is never echoed by Debug and can round-trip through TOML.
        let mut with_key = Config::default();
        with_key.ai.enabled = true;
        with_key.ai.base_url = "https://api.example.test/v1".to_owned();
        with_key.ai.model = "m".to_owned();
        with_key.ai.api_key = "sk-secret".to_owned();
        let debug = format!("{with_key:?}");
        assert!(debug.contains("api_key: \"***\""), "{debug}");
        assert!(!debug.contains("sk-secret"), "{debug}");
        let mut with_userinfo = with_key.clone();
        with_userinfo.ai.base_url = "https://user:pass@api.example.test/v1".to_owned();
        let debug = format!("{with_userinfo:?}");
        assert!(debug.contains("https://api.example.test/v1"), "{debug}");
        assert!(!debug.contains("user:pass"), "{debug}");
        let toml = with_key.to_toml_string().unwrap();
        assert!(toml.contains("[ai]"), "{toml}");
        assert_eq!(Config::from_toml_str(&toml).unwrap(), with_key);
    }

    #[test]
    fn anomaly_defaults_validation_and_roundtrip() {
        let anomaly = Config::default().anomaly;
        assert!(anomaly.enabled);
        assert!(!anomaly.decode_enabled);
        assert!(!anomaly.stream_enabled);
        assert!(anomaly.applayer_enabled);
        let expected_ignore: Vec<String> = DEFAULT_ANOMALY_IGNORE_EVENTS
            .iter()
            .map(|event| (*event).to_owned())
            .collect();
        assert_eq!(anomaly.ignore_events, expected_ignore);
        assert_eq!(anomaly.ignore_events.len(), 8);
        assert_eq!(anomaly.dedupe_window_secs, 300);
        assert_eq!(anomaly.max_alerts_per_minute, 20);
        assert_eq!(anomaly, AnomalyConfig::default());
        Config::default()
            .validate()
            .expect("defaults with the ignore list must validate");

        let config = Config::from_toml_str(
            "[anomaly]\nenabled = false\ndecode_enabled = false\n\
             stream_enabled = false\napplayer_enabled = false\n\
             ignore_events = [\"applayer\", \" stream \"]\n\
             dedupe_window_secs = 0\nmax_alerts_per_minute = 0\n",
        )
        .unwrap();
        assert!(!config.anomaly.enabled);
        assert!(!config.anomaly.decode_enabled);
        assert!(!config.anomaly.stream_enabled);
        assert!(!config.anomaly.applayer_enabled);
        assert_eq!(config.anomaly.ignore_events.len(), 2);
        assert_eq!(config.anomaly.dedupe_window_secs, 0);
        assert_eq!(config.anomaly.max_alerts_per_minute, 0);

        let upper = Config::from_toml_str(
            "[anomaly]\ndedupe_window_secs = 86400\nmax_alerts_per_minute = 100000\n",
        )
        .unwrap();
        assert_eq!(upper.anomaly.dedupe_window_secs, 86_400);
        assert_eq!(upper.anomaly.max_alerts_per_minute, 100_000);

        let max_len = "a".repeat(128);
        let config =
            Config::from_toml_str(&format!("[anomaly]\nignore_events = [\"{max_len}\"]\n"))
                .unwrap();
        assert_eq!(config.anomaly.ignore_events[0].len(), 128);

        let entries: Vec<String> = (0..256).map(|index| format!("\"evt-{index}\"")).collect();
        let config = Config::from_toml_str(&format!(
            "[anomaly]\nignore_events = [{}]\n",
            entries.join(", ")
        ))
        .unwrap();
        assert_eq!(config.anomaly.ignore_events.len(), 256);

        let too_many: Vec<String> = (0..257).map(|index| format!("\"evt-{index}\"")).collect();
        let err = Config::from_toml_str(&format!(
            "[anomaly]\nignore_events = [{}]\n",
            too_many.join(", ")
        ))
        .unwrap_err();
        assert!(err.to_string().contains("anomaly.ignore_events"), "{err}");

        let err = Config::from_toml_str(&format!(
            "[anomaly]\nignore_events = [\"{}\"]\n",
            "a".repeat(129)
        ))
        .unwrap_err();
        assert!(err.to_string().contains("anomaly.ignore_events"), "{err}");

        for (snippet, expected) in [
            (
                "[anomaly]\ndedupe_window_secs = 86401\n",
                "anomaly.dedupe_window_secs",
            ),
            (
                "[anomaly]\nmax_alerts_per_minute = 100001\n",
                "anomaly.max_alerts_per_minute",
            ),
            (
                "[anomaly]\nignore_events = [\"\"]\n",
                "anomaly.ignore_events",
            ),
            (
                "[anomaly]\nignore_events = [\"   \"]\n",
                "anomaly.ignore_events",
            ),
            (
                "[anomaly]\nignore_events = [\"bad\\nname\"]\n",
                "anomaly.ignore_events",
            ),
        ] {
            let err = Config::from_toml_str(snippet).unwrap_err();
            assert!(err.to_string().contains(expected), "{snippet}: {err}");
        }

        let mut config = Config::default();
        config.anomaly.ignore_events = vec!["applayer".to_owned()];
        config.anomaly.dedupe_window_secs = 0;
        let toml = config.to_toml_string().unwrap();
        assert!(toml.contains("[anomaly]"), "{toml}");
        assert_eq!(Config::from_toml_str(&toml).unwrap(), config);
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
    fn clickhouse_spool_and_timeout_values_come_from_the_file() {
        let defaults = Config::default();
        assert_eq!(
            defaults.storage.clickhouse.spool_max_bytes,
            DEFAULT_CLICKHOUSE_SPOOL_MAX_BYTES
        );
        assert_eq!(
            defaults.storage.clickhouse.spool_max_files,
            DEFAULT_CLICKHOUSE_SPOOL_MAX_FILES
        );
        assert_eq!(
            defaults.storage.clickhouse.operation_timeout_ms,
            DEFAULT_CLICKHOUSE_OPERATION_TIMEOUT_MS
        );

        let config = Config::from_toml_str(
            "[storage.clickhouse]\nspool_max_bytes = 4096\nspool_max_files = 2\n\
             operation_timeout_ms = 250\n",
        )
        .unwrap();
        assert_eq!(config.storage.clickhouse.spool_max_bytes, 4096);
        assert_eq!(config.storage.clickhouse.spool_max_files, 2);
        assert_eq!(config.storage.clickhouse.operation_timeout_ms, 250);

        for (key, value) in [
            ("spool_max_bytes", "0"),
            ("spool_max_files", "0"),
            ("operation_timeout_ms", "0"),
        ] {
            let err = Config::from_toml_str(&format!("[storage.clickhouse]\n{key} = {value}\n"))
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("storage.clickhouse.{key}")),
                "{err}"
            );
        }
    }

    #[test]
    fn pcap_defaults_and_validation() {
        let pcap = Config::default().pcap;
        assert_eq!(pcap.mode, None, "default omits explicit mode");
        assert_eq!(pcap.effective_mode(), PcapMode::Alerts);
        assert!(pcap.enabled);
        assert!(pcap.ring_dir.is_none(), "the ring reuses capture.ring_dir");
        assert_eq!(pcap.retention_days, 90);
        assert_eq!(pcap.max_bytes, 107_374_182_400);
        assert!((pcap.disk_high_watermark - 0.80).abs() < f64::EPSILON);
        assert_eq!(pcap.per_flow_max_bytes, 52_428_800);
        assert_eq!(pcap.extract_before_sec, 60);
        assert_eq!(pcap.extract_after_sec, 60);
        assert!(!pcap.full_capture_ring);
        assert_eq!(pcap.ring_file_bytes, 128 * 1024 * 1024);
        assert_eq!(pcap.ring_max_files, 32);
        assert_eq!(pcap.ring_budget_bytes, 8 * 1024 * 1024 * 1024);

        // The ring follows `capture.ring_dir` until `pcap.ring_dir` overrides.
        let mut config = Config::default();
        assert_eq!(config.pcap_ring_dir(), config.capture.ring_dir.as_path());
        config.pcap.ring_dir = Some(PathBuf::from("/tmp/ring"));
        assert_eq!(config.pcap_ring_dir(), Path::new("/tmp/ring"));

        // Behavior defaults also round-trip through the example file.
        assert_eq!(
            Config::default().behavior,
            BehaviorConfig::default(),
            "default must use the documented behavior defaults"
        );

        for snippet in [
            "[pcap]\nretention_days = 0\n",
            "[pcap]\nmax_bytes = 0\n",
            "[pcap]\nper_flow_max_bytes = 0\n",
            "[pcap]\nflows_dir = \"\"\n",
            "[pcap]\ndisk_high_watermark = 0.0\n",
            "[pcap]\ndisk_high_watermark = 1.5\n",
            "[pcap]\nring_file_bytes = 0\n",
            "[pcap]\nring_max_files = 0\n",
            "[pcap]\nring_budget_bytes = 0\n",
        ] {
            let err = Config::from_toml_str(snippet).unwrap_err();
            assert!(
                matches!(err, ConfigError::Validation(_)),
                "{snippet}: {err:?}"
            );
        }

        // A per-flow cap above the total budget is contradictory.
        let err = Config::from_toml_str("[pcap]\nmax_bytes = 1024\nper_flow_max_bytes = 2048\n")
            .unwrap_err();
        assert!(err.to_string().contains("per_flow_max_bytes"), "{err}");

        // Present/absent [pcap] sections deserialize to the same defaults.
        let empty = Config::from_toml_str("").unwrap();
        let empty_pcap_table = Config::from_toml_str("[pcap]\n").unwrap();
        assert_eq!(empty, Config::default());
        assert_eq!(empty_pcap_table, Config::default());
        assert_eq!(empty_pcap_table.pcap.mode, None);
        let round_tripped = Config::from_toml_str(&empty.to_toml_string().unwrap()).unwrap();
        assert_eq!(round_tripped, Config::default());

        // A partial table keeps the other defaults.
        let config = Config::from_toml_str("[pcap]\nenabled = false\n").unwrap();
        assert!(!config.pcap.enabled);
        assert_eq!(
            config.pcap.mode, None,
            "legacy configs have no explicit mode"
        );
        assert_eq!(config.pcap.effective_mode(), PcapMode::Off);
        assert_eq!(config.pcap.flows_dir, PathBuf::from(DEFAULT_PCAP_FLOWS_DIR));

        // Legacy flags map to the effective mode; explicit mode wins.
        let legacy_full = Config::from_toml_str("[pcap]\nfull_capture_ring = true\n").unwrap();
        assert_eq!(legacy_full.pcap.effective_mode(), PcapMode::All);
        let legacy_off =
            Config::from_toml_str("[pcap]\nenabled = false\nfull_capture_ring = true\n").unwrap();
        assert_eq!(legacy_off.pcap.effective_mode(), PcapMode::Off);
        let explicit = Config::from_toml_str(
            "[pcap]\nmode = \"all\"\nenabled = false\nfull_capture_ring = false\n",
        )
        .unwrap();
        assert_eq!(explicit.pcap.effective_mode(), PcapMode::All);
        for (text, expected) in [
            ("alerts", PcapMode::Alerts),
            ("all", PcapMode::All),
            ("off", PcapMode::Off),
        ] {
            let config = Config::from_toml_str(&format!("[pcap]\nmode = \"{text}\"\n")).unwrap();
            assert_eq!(config.pcap.mode, Some(expected));
            assert_eq!(expected.as_str(), text);
        }
        assert!(Config::from_toml_str("[pcap]\nmode = \"bogus\"\n").is_err());

        // The rendered ring file size x file count must fit the ring budget.
        let too_small = Config::from_toml_str("[pcap]\nring_file_bytes = 1048576\n").unwrap_err();
        assert!(
            too_small.to_string().contains("ring_file_bytes"),
            "{too_small}"
        );
        let over = Config::from_toml_str(
            "[pcap]\nring_file_bytes = 4194304\nring_max_files = 32\nring_budget_bytes = 4194304\n",
        )
        .unwrap_err();
        assert!(over.to_string().contains("ring_budget_bytes"), "{over}");
        let fits = Config::from_toml_str(
            "[pcap]\nring_file_bytes = 4194304\nring_max_files = 32\nring_budget_bytes = 134217728\n",
        )
        .unwrap();
        assert_eq!(fits.pcap.ring_budget_bytes, 134_217_728);

        // ring_dir must not be the filesystem root or equal flows_dir.
        let root = Config::from_toml_str("[pcap]\nring_dir = \"/\"\n").unwrap_err();
        assert!(root.to_string().contains("pcap.ring_dir"), "{root}");
        let overlap = Config::from_toml_str(
            "[pcap]\nflows_dir = \"/var/lib/sentinel/pcap/same\"\nring_dir = \"/var/lib/sentinel/pcap/same\"\n",
        )
        .unwrap_err();
        assert!(overlap.to_string().contains("pcap.ring_dir"), "{overlap}");
        let default_overlap =
            Config::from_toml_str("[capture]\nring_dir = \"/var/lib/sentinel/pcap/flows\"\n")
                .unwrap_err();
        assert!(
            default_overlap.to_string().contains("pcap.ring_dir"),
            "{default_overlap}"
        );
    }

    #[test]
    fn syslog_defaults_and_validation() {
        let syslog = Config::default().syslog;
        assert!(!syslog.enabled);
        assert_eq!(syslog.port, 6514);
        assert_eq!(syslog.protocol, SyslogProtocol::Tls);
        assert_eq!(syslog.facility, SyslogFacility::Local0);
        assert_eq!(syslog.facility.as_u8(), 16);
        assert_eq!(syslog.queue_capacity, 4096);
        assert_eq!(syslog.timeout_ms, 2_000);
        assert_eq!(syslog.alert_url_template, DEFAULT_SYSLOG_ALERT_URL_TEMPLATE);
        assert!(!syslog.send_test_on_start);
        assert_eq!(syslog.retry_attempts, 2);
        assert_eq!(syslog.retry_backoff_ms, 500);

        let config = Config::from_toml_str(
            "[syslog]\nprotocol = \"udp\"\nfacility = \"local3\"\nport = 514\n",
        )
        .unwrap();
        assert_eq!(config.syslog.protocol, SyslogProtocol::Udp);
        assert_eq!(config.syslog.facility, SyslogFacility::Local3);
        assert_eq!(config.syslog.port, 514);

        assert!(Config::from_toml_str("[syslog]\nprotocol = \"sctp\"\n").is_err());
        assert!(Config::from_toml_str("[syslog]\nfacility = \"local8\"\n").is_err());
        for snippet in [
            "[syslog]\nport = 0\n",
            "[syslog]\nhost = \"\"\n",
            "[syslog]\nqueue_capacity = 0\n",
            "[syslog]\ntimeout_ms = 0\n",
            "[syslog]\nalert_url_template = \"\"\n",
            "[syslog]\nretry_attempts = 0\n",
            "[syslog]\nretry_backoff_ms = 0\n",
            "[syslog]\ntls_cert = \"/etc/cert.pem\"\n",
            "[syslog]\ntls_key = \"/etc/key.pem\"\n",
        ] {
            let err = Config::from_toml_str(snippet).unwrap_err();
            assert!(err.to_string().contains("syslog."), "{snippet}: {err}");
        }
    }

    #[test]
    fn auth_defaults_and_validation() {
        let auth = Config::default().auth;
        assert_eq!(auth.session_ttl_minutes, 480);
        assert_eq!(auth.token_ttl_days, 90);
        assert_eq!(auth.argon2_memory_kib, 19_456);
        assert_eq!(auth.argon2_iterations, 2);
        assert!(auth.require_auth);
        assert_eq!(auth.login_max_attempts, 5);
        assert_eq!(auth.login_window_secs, 600);
        assert_eq!(auth.login_lockout_secs, 300);
        assert!(auth.cookie_secure);
        assert!(auth.trusted_proxies.is_empty());
        assert_eq!(auth.password_min_length, 8);

        let config = Config::from_toml_str("[auth]\nrequire_auth = false\n").unwrap();
        assert!(!config.auth.require_auth);

        let config = Config::from_toml_str(
            "[auth]\nlogin_max_attempts = 3\nlogin_window_secs = 60\n\
             login_lockout_secs = 30\ncookie_secure = false\n\
             trusted_proxies = [\"10.0.0.0/8\", \"127.0.0.1\"]\n\
             password_min_length = 12\n",
        )
        .unwrap();
        assert_eq!(config.auth.login_max_attempts, 3);
        assert!(!config.auth.cookie_secure);
        assert_eq!(config.auth.trusted_proxies.len(), 2);
        assert_eq!(config.auth.password_min_length, 12);

        // `password_min_length = 0` disables the length check.
        let unlimited = Config::from_toml_str("[auth]\npassword_min_length = 0\n").unwrap();
        assert_eq!(unlimited.auth.password_min_length, 0);

        for (key, value) in [
            ("session_ttl_minutes", "0"),
            ("session_ttl_minutes", "525601"),
            ("token_ttl_days", "0"),
            ("token_ttl_days", "3651"),
            ("argon2_memory_kib", "1024"),
            ("argon2_iterations", "0"),
            ("login_max_attempts", "0"),
            ("login_window_secs", "0"),
            ("login_lockout_secs", "0"),
        ] {
            let err = Config::from_toml_str(&format!("[auth]\n{key} = {value}\n")).unwrap_err();
            assert!(err.to_string().contains(&format!("auth.{key}")), "{err}");
        }
        let err = Config::from_toml_str("[auth]\ntrusted_proxies = [\"not-an-ip\"]\n").unwrap_err();
        assert!(err.to_string().contains("auth.trusted_proxies[0]"), "{err}");
        assert!(matches!(
            Config::from_toml_str("[auth]\ntrusted_proxies = [\"10.0.0.0/33\"]\n"),
            Err(ConfigError::Validation(_))
        ));
    }

    #[test]
    fn ingest_accept_uids_default_to_unrestricted() {
        assert!(Config::default().ingest.accept_uids.is_empty());

        let config = Config::from_toml_str("[ingest]\naccept_uids = [0, 1000]\n").unwrap();
        assert_eq!(config.ingest.accept_uids, vec![0, 1000]);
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

        let err = Config::from_toml_str(
            "[[rules.sources]]\nname = \"a/b\"\nurl = \"https://example.test/a.rules\"\n\
             [[rules.sources]]\nname = \"a-b\"\nurl = \"https://example.test/b.rules\"\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("collides"), "{err}");

        for bad_name in ["a\\nb", "a\\tb", "a\\u0007b", "a\\rb"] {
            let toml = format!(
                "[[rules.sources]]\nname = \"{bad_name}\"\nurl = \"https://example.test/a.rules\"\n"
            );
            let err = Config::from_toml_str(&toml).unwrap_err();
            let message = err.to_string();
            assert!(message.contains("rules.sources[0].name"), "{message}");
            assert!(message.contains("control"), "{message}");
        }
        let normal = Config::from_toml_str(
            "[[rules.sources]]\nname = \"abuse.ch/threatfox\"\nurl = \"https://example.test/a.rules\"\n",
        )
        .unwrap();
        assert_eq!(normal.rules.sources[0].name, "abuse.ch/threatfox");

        let err = Config::from_toml_str(
            "[[rules.sources]]\nname = \"plain\"\nurl = \"http://example.test/a.rules\"\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("https://"), "{err}");
        let config = Config::from_toml_str(
            "[rules]\nallow_insecure_http = true\n\
             [[rules.sources]]\nname = \"plain\"\nurl = \"http://example.test/a.rules\"\n",
        )
        .unwrap();
        assert!(config.rules.allow_insecure_http);

        let err = Config::from_toml_str("[rules]\nmin_rules_ratio = 2.0\n").unwrap_err();
        assert!(err.to_string().contains("min_rules_ratio"), "{err}");

        let config = Config::from_toml_str("[rules]\ndaily_at = \"03:30\"\n").unwrap();
        assert_eq!(config.rules.daily_at, "03:30");
        // A partial table keeps the four built-in sources.
        assert_eq!(config.rules.sources.len(), 4);
        assert_eq!(config.rules.sources[0].format, RuleSourceFormat::TarGz);
        assert_eq!(config.rules.sources[1].format, RuleSourceFormat::Rules);
    }

    #[test]
    fn at_most_one_ip_list_source_is_allowed() {
        let one = Config::from_toml_str(
            "[[rules.sources]]\nname = \"ipsum\"\nurl = \"https://example.test/levels/3.txt\"\n\
             format = \"ip-list\"\n",
        )
        .unwrap();
        assert_eq!(one.rules.sources[0].format, RuleSourceFormat::IpList);
        assert_eq!(RuleSourceFormat::IpList.as_str(), "ip-list");
        assert!(
            one.to_toml_string()
                .unwrap()
                .contains("format = \"ip-list\"")
        );

        let err = Config::from_toml_str(
            "[[rules.sources]]\nname = \"ipsum-a\"\nurl = \"https://example.test/a.txt\"\n\
             format = \"ip-list\"\n\
             [[rules.sources]]\nname = \"ipsum-b\"\nurl = \"https://example.test/b.txt\"\n\
             format = \"ip-list\"\n",
        )
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("rules.sources[1].format"), "{message}");
        assert!(message.contains("ip-list"), "{message}");
        assert!(message.contains("SID range"), "{message}");
    }

    #[test]
    fn default_rule_sources_are_the_documented_four() {
        let sources = default_rule_sources();
        let summary: Vec<(&str, &str, RuleSourceFormat, bool, bool)> = sources
            .iter()
            .map(|source| {
                (
                    source.name.as_str(),
                    source.url.as_str(),
                    source.format,
                    source.enabled,
                    source.auth_key.is_none(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    "et/open",
                    "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz",
                    RuleSourceFormat::TarGz,
                    true,
                    true,
                ),
                (
                    "abuse.ch/sslbl-cert",
                    "https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules",
                    RuleSourceFormat::Rules,
                    true,
                    true,
                ),
                (
                    "abuse.ch/threatfox",
                    "https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/threatfox_suricata.rules",
                    RuleSourceFormat::Rules,
                    true,
                    true,
                ),
                (
                    "abuse.ch/urlhaus",
                    "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules",
                    RuleSourceFormat::Rules,
                    true,
                    true,
                ),
            ]
        );
        assert!(
            rule_url_uses_auth_key_placeholder(&sources[2].url)
                && rule_url_uses_auth_key_placeholder(&sources[3].url)
        );
        assert!(
            !rule_url_uses_auth_key_placeholder(&sources[0].url)
                && !rule_url_uses_auth_key_placeholder(&sources[1].url)
        );
    }

    #[test]
    fn auth_keys_are_masked_in_debug_and_omitted_from_toml() {
        let mut config = Config::default();
        config.rules.sources[1].url = "https://user:pw@example.test/feed?auth-key=leak".to_owned();
        config.rules.sources[1].auth_key = Some("topsecret".to_owned());
        let debug = format!("{:?}", config.rules.sources[1]);
        assert!(!debug.contains("topsecret"), "{debug}");
        assert!(!debug.contains("leak"), "{debug}");
        assert!(!debug.contains("pw@"), "{debug}");
        assert!(debug.contains("https://example.test/feed"), "{debug}");

        let toml = config.to_toml_string().unwrap();
        assert!(!toml.contains("topsecret"), "{toml}");
        assert!(
            !toml
                .lines()
                .any(|line| line.trim_start().starts_with("auth_key")),
            "{toml}"
        );
    }

    #[test]
    fn rule_auth_key_value_validation_is_shared_and_redacted() {
        let mut config = Config::default();
        for bad in ["", "bad\nkey", "中文密钥", "bad\0key", "bad\tkey"] {
            config.rules.sources[0].auth_key = Some(bad.to_owned());
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("rules.sources[0].auth_key"), "{err}");
            if !bad.is_empty() {
                assert!(!err.contains(bad), "{err}");
            }
        }
        let long = "x".repeat(MAX_SECRET_LENGTH + 1);
        config.rules.sources[0].auth_key = Some(long.clone());
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("rules.sources[0].auth_key"), "{err}");
        assert!(!err.contains(&long), "{err}");

        config.rules.sources[0].auth_key = Some("valid-key-123".to_owned());
        config.validate().unwrap();

        let err = Config::from_toml_str(
            "[[rules.sources]]\nname = \"x\"\nurl = \"https://example.test/x.rules\"\n\
             auth_key = \"中文密钥\"\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("rules.sources[0].auth_key"), "{err}");
        assert!(!err.contains("中文密钥"), "{err}");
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
    #[test]
    fn rule_source_urls_reject_credentials_and_sanitize_them() {
        let userinfo = Config::from_toml_str(
            "[[rules.sources]]\nname = \"x\"\nurl = \"https://user:pw@example.test/a.rules\"\n",
        )
        .unwrap_err();
        assert!(
            userinfo.to_string().contains("must not embed credentials"),
            "{userinfo}"
        );
        let query = Config::from_toml_str(
            "[[rules.sources]]\nname = \"x\"\nurl = \"https://example.test/a.rules?auth_key=leak\"\n",
        )
        .unwrap_err();
        assert!(
            query.to_string().contains("credential/secret parameters"),
            "{query}"
        );
        let encoded = Config::from_toml_str(
            "[[rules.sources]]\nname = \"x\"\nurl = \"https://example.test/a.rules?%61uth=leak\"\n",
        )
        .unwrap_err();
        assert!(encoded.to_string().contains("credential/secret parameters"));

        let benign = Config::from_toml_str(
            "[[rules.sources]]\nname = \"x\"\nurl = \"https://example.test/a.rules?format=rules\"\n",
        )
        .unwrap();
        assert!(benign.rules.sources[0].url.contains("format=rules"));
        assert_eq!(
            sanitize_rule_url(
                "https://user:pw@example.test/a.rules?auth_key=leak&format=rules#frag"
            ),
            "https://example.test/a.rules?format=rules"
        );
        let colliding = Config::from_toml_str(
            "[[rules.sources]]\nname = \"et.open\"\nurl = \"https://example.test/a.rules\"\n\
             [[rules.sources]]\nname = \"et-open\"\nurl = \"https://example.test/b.rules\"\n",
        )
        .unwrap_err();
        assert!(colliding.to_string().contains("collides"), "{colliding}");
    }

    #[test]
    fn rule_source_auth_key_placeholder_is_validated() {
        let template =
            "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules";
        let mut config = Config::default();
        config.rules.sources = vec![RuleSourceConfig {
            name: "x".to_owned(),
            url: template.to_owned(),
            auth_key: None,
            enabled: true,
            format: RuleSourceFormat::Rules,
        }];
        config.validate().unwrap();
        config.rules.sources[0].auth_key = Some("abc-._~XYZ019".to_owned());
        config.validate().unwrap();
        config.rules.sources[0].auth_key = Some("a".repeat(MAX_SECRET_LENGTH));
        config.validate().unwrap();
        config.rules.sources[0].auth_key = Some("a".repeat(MAX_SECRET_LENGTH + 1));
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("rules.sources[0].auth_key"), "{err}");
        assert!(!err.contains(&"a".repeat(MAX_SECRET_LENGTH + 1)), "{err}");

        for valid in [
            "https://example.test/{auth_key}",
            "https://example.test/a/{auth_key}/b.rules",
            "https://example.test/{auth_key}/b.rules?format=rules",
        ] {
            let mut config = Config::default();
            config.rules.sources = vec![RuleSourceConfig {
                name: "x".to_owned(),
                url: valid.to_owned(),
                auth_key: None,
                enabled: true,
                format: RuleSourceFormat::Rules,
            }];
            config.validate().unwrap();
        }

        for invalid in [
            "https://{auth_key}.example.test/feed",
            "https://user:{auth_key}@example.test/feed",
            "https://example.test/feed?x={auth_key}",
            "https://example.test/feed?token={auth_key}",
            "https://example.test/feed#{auth_key}",
            "https://example.test/{auth_key}/x/{auth_key}",
            "https://example.test/prefix{auth_key}/feed",
            "https://example.test/{auth_key}suffix/feed",
            "https://example.test/a/{other}/feed",
            "https://example.test/{{auth_key}}/feed",
            "https://example.test/{auth_key}/feed?x={}",
        ] {
            let mut config = Config::default();
            config.rules.sources = vec![RuleSourceConfig {
                name: "x".to_owned(),
                url: invalid.to_owned(),
                auth_key: None,
                enabled: true,
                format: RuleSourceFormat::Rules,
            }];
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("rules.sources[0].url"), "{invalid}: {err}");
            assert!(!err.contains("https://"), "{invalid}: {err}");
        }

        for bad in [
            "bad/key",
            "bad?key",
            "bad#key",
            "bad%20key",
            "bad key",
            "bad+key",
            "中文",
            "",
        ] {
            let mut config = Config::default();
            config.rules.sources = vec![RuleSourceConfig {
                name: "x".to_owned(),
                url: template.to_owned(),
                auth_key: Some(bad.to_owned()),
                enabled: true,
                format: RuleSourceFormat::Rules,
            }];
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("rules.sources[0].auth_key"), "{bad:?}: {err}");
            if !bad.is_empty() {
                assert!(!err.contains(bad), "{bad:?}: {err}");
            }
            assert!(!err.contains(template), "{bad:?}: {err}");
        }

        // Without the placeholder, header-style keys keep the old semantics.
        let mut config = Config::default();
        config.rules.sources = vec![RuleSourceConfig {
            name: "x".to_owned(),
            url: "https://example.test/feed.rules".to_owned(),
            auth_key: Some("abc/def?x".to_owned()),
            enabled: true,
            format: RuleSourceFormat::Rules,
        }];
        config.validate().unwrap();
    }

    #[test]
    fn rule_auth_key_rejects_dot_parent_and_braces_in_both_modes() {
        let template = "https://example.test/v2/exports/{auth_key}/feed.rules";
        for bad in [".", ".."] {
            let mut config = Config::default();
            config.rules.sources = vec![RuleSourceConfig {
                name: "x".to_owned(),
                url: template.to_owned(),
                auth_key: Some(bad.to_owned()),
                enabled: true,
                format: RuleSourceFormat::Rules,
            }];
            let err = config.validate().unwrap_err().to_string();
            assert!(err.contains("rules.sources[0].auth_key"), "{bad}: {err}");
            assert!(err.contains("must not be . or .."), "{bad}: {err}");
        }
        // Braces are rejected in both the placeholder and header modes so a
        // configured secret can never collide with the {auth_key} placeholder.
        for (url, mode) in [
            (template, "placeholder"),
            ("https://example.test/feed.rules", "header"),
        ] {
            for bad in ["{auth_key}", "pre{key", "key}"] {
                let mut config = Config::default();
                config.rules.sources = vec![RuleSourceConfig {
                    name: "x".to_owned(),
                    url: url.to_owned(),
                    auth_key: Some(bad.to_owned()),
                    enabled: true,
                    format: RuleSourceFormat::Rules,
                }];
                let err = config.validate().unwrap_err().to_string();
                assert!(
                    err.contains("rules.sources[0].auth_key"),
                    "{mode} {bad}: {err}"
                );
                assert!(err.contains("must not contain"), "{mode} {bad}: {err}");
                assert!(!err.contains(bad), "{mode} {bad}: {err}");
            }
        }
        // A URL containing the `{auth_key}` placeholder is never literal-masked
        // (even when the same word appears elsewhere in the URL); legacy URLs
        // without the placeholder still mask literal occurrences in path/query.
        assert_eq!(redact_secret_from_url(template, Some("auth_key")), template);
        assert_eq!(
            redact_secret_from_url(
                "https://example.test/auth_key/feed.rules?x={auth_key}",
                Some("auth_key")
            ),
            "https://example.test/auth_key/feed.rules?x={auth_key}"
        );
        assert_eq!(
            redact_secret_from_url(
                "https://example.test/auth_key/feed.rules?x=auth_key",
                Some("auth_key")
            ),
            "https://example.test/***/feed.rules?x=***"
        );
    }

    #[test]
    fn rule_source_urls_redact_literal_auth_keys_and_keep_placeholder() {
        let template = "https://example.test/{auth_key}/feed.rules";
        assert_eq!(redact_secret_from_url(template, Some("auth_key")), template);
        assert_eq!(
            sanitize_rule_source_url(template, Some("secret-key")),
            template
        );
        assert_eq!(
            sanitize_rule_source_url(
                "https://example.test/secret-key/feed.rules?x=1",
                Some("secret-key")
            ),
            "https://example.test/***/feed.rules?x=1"
        );
        assert_eq!(
            sanitize_rule_source_url(
                "https://example.test/prefix-secret-key.rules/feed?format=secret-key",
                Some("secret-key")
            ),
            "https://example.test/prefix-***.rules/feed?format=***"
        );

        let source = RuleSourceConfig {
            name: "x".to_owned(),
            url: "https://example.test/literal-key/feed.rules".to_owned(),
            auth_key: Some("literal-key".to_owned()),
            enabled: true,
            format: RuleSourceFormat::Rules,
        };
        let debug = format!("{source:?}");
        assert!(!debug.contains("literal-key"), "{debug}");
        assert!(debug.contains("***"), "{debug}");
        assert!(
            debug.contains("https://example.test/***/feed.rules"),
            "{debug}"
        );

        let template_source = RuleSourceConfig {
            name: "x".to_owned(),
            url: template.to_owned(),
            auth_key: Some("auth_key".to_owned()),
            enabled: true,
            format: RuleSourceFormat::Rules,
        };
        let debug = format!("{template_source:?}");
        assert!(debug.contains("{auth_key}"), "{debug}");
        assert!(!debug.contains("{***}"), "{debug}");

        let text = format!("failed {template} expanded https://example.test/auth_key/feed.rules");
        let redacted = redact_secret(&text, Some("auth_key"));
        assert!(redacted.contains(template), "{redacted}");
        assert!(
            !redacted.contains("https://example.test/auth_key/feed.rules"),
            "{redacted}"
        );
        assert!(
            redacted.contains("https://example.test/***/feed.rules"),
            "{redacted}"
        );
    }

    #[test]
    fn url_redaction_masks_literal_secrets_only_in_path_and_query() {
        // Embedded substrings in the path and benign query values are masked.
        assert_eq!(
            sanitize_rule_source_url(
                "https://example.test/feed-key.rules?format=feed-key",
                Some("feed-key")
            ),
            "https://example.test/***.rules?format=***"
        );
        assert_eq!(
            sanitize_rule_source_url("https://example.test/key123/file?x=key", Some("key")),
            "https://example.test/***123/file?x=***"
        );
        assert_eq!(
            sanitize_rule_source_url(
                "https://example.test/feed.rules?format=literal-key",
                Some("literal-key")
            ),
            "https://example.test/feed.rules?format=***"
        );

        // Scheme, authority (userinfo/host/port) and fragment are never touched.
        assert_eq!(
            redact_secret_from_url(
                "https://key:key@key.example.test:8443/key/feed?x=key#key",
                Some("key")
            ),
            "https://key:key@key.example.test:8443/***/feed?x=***#key"
        );

        // Multiple secrets are tried longest first.
        assert_eq!(
            redact_url_literal_secrets(
                "https://example.test/xabc?q=ab",
                &["ab".to_owned(), "abc".to_owned()]
            ),
            "https://example.test/x***?q=***"
        );

        // Empty secrets are skipped.
        assert_eq!(
            redact_url_literal_secrets("https://example.test/a/feed?x=a", &[String::new()]),
            "https://example.test/a/feed?x=a"
        );
        assert_eq!(
            redact_secret_from_url("https://example.test/a", Some("")),
            "https://example.test/a"
        );

        // A key matching the host must not rewrite the host; only path/query
        // substrings are masked for a legacy URL.
        let et = "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz";
        assert_eq!(
            sanitize_rule_source_url(et, Some("rules")),
            "https://rules.emergingthreats.net/open/suricata-8.0/emerging.***.tar.gz"
        );
        assert_eq!(
            sanitize_rule_source_url(et, Some("open")),
            "https://rules.emergingthreats.net/***/suricata-8.0/emerging.rules.tar.gz"
        );

        // Template URLs are preserved verbatim even when the key equals a
        // fixed path segment, including benign query text.
        let template = "https://example.test/v2/files/exports/{auth_key}/feed.rules?format=open";
        for secret in ["v2", "files", "exports", "open"] {
            assert_eq!(
                sanitize_rule_source_url(template, Some(secret)),
                template,
                "{secret}"
            );
            assert_eq!(
                redact_url_literal_secrets(template, &[secret.to_owned()]),
                template,
                "{secret}"
            );
        }
        // Template URLs still get query/userinfo sanitization.
        assert_eq!(
            sanitize_rule_source_url(
                "https://user:pass@example.test/v2/{auth_key}/feed.rules?auth_token=leak&format=open",
                Some("v2")
            ),
            "https://example.test/v2/{auth_key}/feed.rules?format=open"
        );

        // Existing `***` never grows (even for short/default secrets such as
        // `rules`, `sentinel`, `a` and `*`), and redaction is idempotent.
        let masked = "https://example.test/***/x?q=***";
        for secret in ["rules", "sentinel", "a", "*"] {
            assert_eq!(
                sanitize_rule_source_url(masked, Some(secret)),
                masked,
                "{secret}"
            );
            let once = format!("https://example.test/{secret}/feed-{secret}?x={secret}");
            let redacted = sanitize_rule_source_url(&once, Some(secret));
            assert!(redacted.contains("***"), "{secret}: {redacted}");
            assert_eq!(
                sanitize_rule_source_url(&redacted, Some(secret)),
                redacted,
                "{secret} not idempotent: {redacted}"
            );
        }
        assert_eq!(
            sanitize_rule_source_url("https://example.test/***/x?q=*", Some("*")),
            "https://example.test/***/x?q=***"
        );
        assert_eq!(
            redact_url_literal_secrets(
                "https://example.test/a/b/{auth_key}/feed.rules?key=a",
                &["a".to_owned(), "b".to_owned(), "{auth_key}".to_owned()]
            ),
            "https://example.test/a/b/{auth_key}/feed.rules?key=a"
        );
    }

    #[test]
    fn oversized_values_are_rejected() {
        for (snippet, field) in [
            (
                "[syslog]\nqueue_capacity = 1000001\n",
                "syslog.queue_capacity",
            ),
            ("[syslog]\ntimeout_ms = 300001\n", "syslog.timeout_ms"),
            ("[syslog]\nretry_attempts = 65\n", "syslog.retry_attempts"),
            (
                "[syslog]\nretry_backoff_ms = 300001\n",
                "syslog.retry_backoff_ms",
            ),
            ("[capture]\nthreads = 1025\n", "capture.threads"),
            (
                "[ingest]\nqueue_capacity = 10000001\n",
                "ingest.queue_capacity",
            ),
            (
                "[ingest]\neve_max_line_bytes = 268435457\n",
                "ingest.eve_max_line_bytes",
            ),
            ("[pcap]\nretention_days = 36501\n", "pcap.retention_days"),
            (
                "[pcap]\nextract_before_sec = 86401\n",
                "pcap.extract_before_sec",
            ),
        ] {
            let err = Config::from_toml_str(snippet).unwrap_err();
            assert!(err.to_string().contains(field), "{snippet}: {err}");
        }
    }

    fn ntp_config(enabled: bool, servers: &[&str]) -> Config {
        Config {
            ntp: NtpConfig {
                enabled,
                servers: servers.iter().map(|server| (*server).to_owned()).collect(),
            },
            ..Config::default()
        }
    }

    #[test]
    fn ntp_defaults_and_missing_section_are_backward_compatible() {
        let defaults = Config::default();
        assert_eq!(defaults.ntp.enabled, DEFAULT_NTP_ENABLED);
        assert!(defaults.ntp.enabled);
        assert_eq!(
            defaults.ntp.servers,
            vec![
                "ntp.aliyun.com".to_owned(),
                "ntp.tencent.com".to_owned(),
                "cn.pool.ntp.org".to_owned(),
                "time.cloudflare.com".to_owned(),
            ]
        );
        assert_eq!(defaults.ntp.servers.len(), DEFAULT_NTP_SERVERS.len());

        // Old configurations without an `[ntp]` table fall back to defaults.
        let legacy = Config::from_toml_str("[sensor]\nid = \"edge-1\"\n").unwrap();
        assert_eq!(legacy.ntp, NtpConfig::default());
        assert_eq!(legacy.sensor.id, "edge-1");

        // A partial `[ntp]` table keeps the default server list.
        let partial = Config::from_toml_str("[ntp]\nenabled = false\n").unwrap();
        assert!(!partial.ntp.enabled);
        assert_eq!(partial.ntp.servers, NtpConfig::default().servers);
    }

    #[test]
    fn ntp_validation_accepts_hostnames_and_ip_addresses() {
        let long_hostname = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(long_hostname.len(), 253);
        let valid = [
            "ntp.aliyun.com",
            "NTP.EXAMPLE.COM",
            "time-1.example.test",
            "localhost",
            "192.0.2.10",
            "203.0.113.254",
            "2001:db8::1234",
            "2001:4860:4860::8888",
            "fe80::1",
            "::1",
            "::",
            "::ffff:192.0.2.1",
            "2001:db8::1",
            "123.example.com",
            "123abc",
            long_hostname.as_str(),
        ];
        for server in valid {
            let config = ntp_config(true, &[server]);
            config
                .validate()
                .unwrap_or_else(|err| panic!("{server}: {err}"));
        }
        assert!(validate_ntp_server("192.0.2.1").is_ok());
        assert!(validate_ntp_server("2001:db8::1").is_ok());
        assert!(validate_ntp_server("::1").is_ok());
        assert!(validate_ntp_server("::").is_ok());
        assert!(validate_ntp_server("::ffff:192.0.2.1").is_ok());
        assert!(validate_ntp_server("pool.ntp.org").is_ok());
    }

    #[test]
    fn ntp_validation_rejects_malformed_and_unsafe_servers() {
        let long_label = format!("{}.example.com", "a".repeat(64));
        let long_server = "a".repeat(254);
        let invalid = [
            "",
            " ntp.example.com",
            "ntp.example.com ",
            "ntp example.com",
            "ntp.example.com\n",
            "ntp.example.com\r",
            "ntp.example.com\t",
            "-x",
            "--config=/etc/passwd",
            ".example.com",
            ":",
            ":1",
            "-::1",
            "::1 ",
            "::1:zz",
            "ntp/example",
            "ntp;example",
            "ntp$example",
            "ntp`example",
            "ntp\"example",
            "ntp'example",
            "ntp%example",
            "123",
            "123.",
            "123.456",
            "999.1.1.1",
            "1.2.3",
            "1.2.3.4.5",
            "256.0.0.1",
            "fe80::1%eth0",
            "[2001:db8::1]",
            "ntp.example.com:123",
            "2001:db8::zz",
            "2001:db8:::1",
            "a..b.example.com",
            "ntp.example.com.",
            ".ntp.example.com",
            "-ntp.example.com",
            "ntp-.example.com",
            "ntp_example.com",
            "例子.example.com",
            long_label.as_str(),
            long_server.as_str(),
        ];
        for server in invalid {
            let err = validate_ntp_server(server).unwrap_err();
            assert_eq!(err, "is not a valid hostname or IP address", "{server:?}");
            let config = ntp_config(true, &[server]);
            let error = config.validate().unwrap_err().to_string();
            assert!(error.contains("ntp.servers:"), "{server:?}: {error}");
        }
    }

    #[test]
    fn ntp_validation_enforces_count_duplicates_and_enabled() {
        // Duplicate detection is case-insensitive.
        let error = ntp_config(true, &["ntp.example.com", "NTP.EXAMPLE.COM"])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(error.contains("ntp.servers: duplicate server"), "{error}");

        // More than 8 servers is rejected.
        let servers: Vec<String> = (0..9)
            .map(|index| format!("ntp{index}.example.com"))
            .collect();
        let config = Config {
            ntp: NtpConfig {
                servers,
                ..NtpConfig::default()
            },
            ..Config::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("ntp.servers: too many servers (max 8)"),
            "{error}"
        );

        // Enabled requires at least one server.
        let error = ntp_config(true, &[]).validate().unwrap_err().to_string();
        assert!(
            error.contains("ntp.servers: at least one server is required when ntp is enabled"),
            "{error}"
        );

        // Disabled allows an empty list and still validates non-empty lists.
        ntp_config(false, &[]).validate().unwrap();
        ntp_config(false, &["192.0.2.1", "2001:db8::1"])
            .validate()
            .unwrap();
        assert!(
            ntp_config(false, &["-oops"])
                .validate()
                .unwrap_err()
                .to_string()
                .contains("ntp.servers:")
        );
    }

    #[test]
    fn ntp_too_many_servers_short_circuits_item_checks() {
        let config = Config {
            ntp: NtpConfig {
                enabled: true,
                servers: vec!["-bad server".to_owned(); 100],
            },
            server: ServerConfig {
                bind: "not-a-socket-address".to_owned(),
                ..ServerConfig::default()
            },
            ..Config::default()
        };
        let error = config.validate().unwrap_err().to_string();
        assert!(
            error.contains("ntp.servers: too many servers (max 8)"),
            "{error}"
        );
        assert!(error.contains("server.bind:"), "{error}");
        assert_eq!(error.matches("ntp.servers:").count(), 1, "{error}");
        assert!(!error.contains("not a valid hostname"), "{error}");
        assert!(!error.contains("duplicate"), "{error}");
        assert!(error.len() < 300, "validation error too long: {error}");
    }
}
