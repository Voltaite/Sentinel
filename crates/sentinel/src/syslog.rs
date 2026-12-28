//! RFC 5424 syslog forwarding for new alerts and rule-update failures
//! (PLAN.md §6.8).
//!
//! One [`SyslogService`] owns a bounded channel (`syslog.queue_capacity`) and
//! one background task that serialises messages onto the collector. The
//! alert path never blocks on the network: [`SyslogSender::forward`] is a
//! `try_send` and a full queue only increments `syslog_dropped` in telemetry.
//! The alert itself was already committed to ClickHouse before it reaches this
//! module.
//!
//! # Wire format
//!
//! Every message is RFC 5424:
//!
//! ```text
//! <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - MSG
//! ```
//!
//! `MSG` is a single-line JSON object. TCP and TLS use RFC 6587 octet-counting
//! framing (`MSG-LEN SP`) because a stream transport needs a boundary; UDP
//! sends one datagram per message (RFC 5426).
//!
//! # Which alerts are forwarded, and exactly once
//!
//! Only alerts that the writer inserted through the live path are forwarded
//! (see [`crate::store::clickhouse_writer::Batch::AlertsLive`]). The replay
//! path is deliberately silent:
//!
//! - a spool file is replayed after ClickHouse was unreachable; those alerts
//!   may be hours old and forwarding them would push history to the collector
//!   again on every reconnect, and
//! - a live batch that was already attempted is retried as a replay too,
//!   because the server may have committed it before the response was lost.
//!
//! The consequence is at-most-once, not at-least-once: an alert whose first
//! insert failed and that only reached ClickHouse through the replay path is
//! not forwarded. That is the documented trade-off; duplicates on a collector
//! are harder to undo than one missing notification.
//!
//! Active suppression rules stored in SQLite (`suppressions.match_type` in
//! `category`, `tag`, `mitre_tactic`, `signature`, `src_ip`, `dst_ip`, `cidr`,
//! `port`, `domain`) are filtered before an alert is queued:
//! [`SuppressionFilter`] loads them at startup and refreshes every 15 seconds.
//! It matches `category`, `tags`, `mitre_tactic_id/name`, `signature_id` or
//! signature text, source/destination IP (IPv4-mapped IPv6 folded to IPv4),
//! a CIDR covering source or destination, the destination port, and an exact
//! normalized domain found in the alert's raw EVE (`dns.queries[].rrname`,
//! legacy `dns.rrname`, `tls.sni`, `http.hostname`; no domain means no match).
//!
//! Each rule also has an optional local-time window (`weekday_mask` Mon..Sun
//! plus `start_minute`/`end_minute`, cross-midnight allowed) evaluated in the
//! configured `rules.timezone` (default UTC; an invalid timezone falls back to
//! UTC with a warning). The weekday for the after-midnight tail belongs to
//! the day the window started. `expires_at` still applies. A suppressed alert
//! is not enqueued and not counted as a drop; ClickHouse ingest, the alert
//! list, the dashboard and SSE are never affected, and the alert list does
//! not mark rows as suppressed. Acknowledged/closed triage state is not
//! filtered (the alert-state hook lives outside this module).

use std::io::Cursor;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Datelike, SecondsFormat, Timelike, Utc};
use chrono_tz::Tz;
use serde::Serialize;
use sqlx::SqlitePool;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, Instant, sleep, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tracing::{debug, info, warn};

use crate::config::{Config, DEFAULT_RULES_TIMEZONE, SyslogConfig, SyslogFacility, SyslogProtocol};
use crate::enrich::asset::{canonical_cidr, canonical_ip};
use crate::ingest::AlertRow;
use crate::rules::{AlertFuture, RuleAlertSink};
use crate::telemetry::{RuleAlert, Telemetry};

/// `APP-NAME` in the RFC 5424 header.
const APP_NAME: &str = "sentinel";
/// `PROCID`; Sentinel has no per-process id worth exporting.
const PROC_ID: &str = "-";
/// Upper bound for the exponential retry backoff.
const RETRY_BACKOFF_MAX: Duration = Duration::from_secs(10);
/// How often active suppression rows are reloaded from SQLite.
pub const SUPPRESSION_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
/// Match kinds accepted by the `suppressions.match_type` CHECK constraint.
pub const SUPPRESSION_MATCH_TYPES: [&str; 9] = [
    "category",
    "tag",
    "mitre_tactic",
    "signature",
    "src_ip",
    "dst_ip",
    "cidr",
    "port",
    "domain",
];
/// Every weekday selected (bit 0 Monday .. bit 6 Sunday).
pub const SUPPRESSION_ALL_WEEKDAYS: u8 = 0b0111_1111;

/// Non-blocking delivery of one inserted alert.
///
/// The writer holds an `Arc<dyn AlertForwarder>`; the production
/// implementation is [`SyslogSender`] and tests inject a recorder so the
/// live/replay decision can be asserted without a socket.
pub trait AlertForwarder: Send + Sync {
    /// Hand one alert to the forwarder. Never blocks and never fails: a full
    /// queue is counted and the alert stays in ClickHouse.
    fn forward(&self, alert: &AlertRow);
}

/// Optional pre-forward filter (currently active SQLite suppressions).
pub trait AlertFilter: Send + Sync {
    /// Whether `alert` must not be forwarded.
    fn is_suppressed(&self, alert: &AlertRow) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SuppressionKind {
    Category(String),
    Tag(String),
    MitreTactic(String),
    SignatureId(u32),
    Signature(String),
    SrcIp(IpAddr),
    DstIp(IpAddr),
    Cidr(Cidr),
    Port(u16),
    Domain(String),
}

/// A canonical IPv4/IPv6 prefix used for `cidr` suppressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    address: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(raw: &str) -> Option<Self> {
        let canonical = canonical_cidr(raw).ok()?;
        let (address, prefix) = canonical.split_once('/')?;
        let address = canonical_ip(address.parse::<IpAddr>().ok()?);
        let prefix = prefix.parse::<u8>().ok()?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        Some(Self { address, prefix })
    }

    fn contains(&self, candidate: IpAddr) -> bool {
        match (self.address, canonical_ip(candidate)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// Validate and canonicalize a `match_value` for one suppression match kind.
///
/// The same function feeds the HTTP API and the runtime loader, so a value
/// accepted by `POST /api/v1/suppressions` is parsed identically by the
/// syslog filter. Legacy match kinds are trimmed only; `src_ip`/`dst_ip` fold
/// IPv4-mapped IPv6, `cidr` masks host bits, `port` becomes decimal and
/// `domain` is lower-cased without one trailing dot.
///
/// # Errors
///
/// Returns an English validation message for the API's `field=match_value`
/// 400 response.
pub fn normalize_suppression_value(match_type: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    match match_type {
        "category" | "tag" | "mitre_tactic" | "signature" => {
            if trimmed.is_empty() {
                return Err("match_value must not be empty".to_owned());
            }
            Ok(trimmed.to_owned())
        }
        "src_ip" | "dst_ip" => {
            let ip: IpAddr = trimmed.parse().map_err(|_| {
                format!("match_value must be a valid IPv4 or IPv6 address for {match_type}")
            })?;
            Ok(canonical_ip(ip).to_string())
        }
        "cidr" => canonical_cidr(trimmed).map_err(|_| {
            "match_value must be a valid IPv4 or IPv6 CIDR (or an IP address) for cidr".to_owned()
        }),
        "port" => {
            if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(
                    "match_value must be a port number between 0 and 65535 for port".to_owned(),
                );
            }
            let port: u16 = trimmed.parse().map_err(|_| {
                "match_value must be a port number between 0 and 65535 for port".to_owned()
            })?;
            Ok(port.to_string())
        }
        "domain" => normalize_suppression_domain(trimmed),
        _ => Err(format!("unsupported match_type {match_type:?}")),
    }
}

/// Normalize a domain for exact matching (trim, lower-case, drop one trailing
/// dot, reject wildcards/whitespace/control characters/invalid labels).
///
/// # Errors
///
/// Returns an English validation message when the value is not a plain exact
/// domain name.
pub fn normalize_suppression_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("match_value must not be an empty domain".to_owned());
    }
    if trimmed.contains('*') {
        return Err("domain wildcards are not supported; matching is exact".to_owned());
    }
    let lowered = trimmed.to_ascii_lowercase();
    let normalized = lowered.strip_suffix('.').unwrap_or(&lowered);
    if normalized.is_empty() {
        return Err("match_value must not be an empty domain".to_owned());
    }
    if normalized.len() > 253 {
        return Err("domain must be at most 253 bytes".to_owned());
    }
    if normalized
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("domain must not contain whitespace or control characters".to_owned());
    }
    for label in normalized.split('.') {
        if label.is_empty() {
            return Err("domain must not contain empty labels".to_owned());
        }
        if label.len() > 63 {
            return Err("domain labels must be at most 63 bytes".to_owned());
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(
                "domain must contain only ASCII letters, digits, hyphens and underscores (use punycode for IDN)".to_owned(),
            );
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("domain labels must not start or end with a hyphen".to_owned());
        }
    }
    Ok(normalized.to_owned())
}

fn parse_suppression_kind(match_type: &str, match_value: &str) -> Option<SuppressionKind> {
    match match_type {
        "category" => Some(SuppressionKind::Category(match_value.to_owned())),
        "tag" => Some(SuppressionKind::Tag(match_value.to_owned())),
        "mitre_tactic" => Some(SuppressionKind::MitreTactic(match_value.to_owned())),
        "signature" => Some(match match_value.parse::<u32>() {
            Ok(id) => SuppressionKind::SignatureId(id),
            Err(_) => SuppressionKind::Signature(match_value.to_owned()),
        }),
        "src_ip" => match_value
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SuppressionKind::SrcIp(canonical_ip(ip))),
        "dst_ip" => match_value
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SuppressionKind::DstIp(canonical_ip(ip))),
        "cidr" => Cidr::parse(match_value).map(SuppressionKind::Cidr),
        "port" => match_value.parse::<u16>().ok().map(SuppressionKind::Port),
        "domain" => normalize_suppression_domain(match_value)
            .ok()
            .map(SuppressionKind::Domain),
        _ => None,
    }
}

fn parse_suppression_timezone(raw: &str) -> Tz {
    match raw.parse::<Tz>() {
        Ok(timezone) => timezone,
        Err(_) => {
            warn!(
                target: "sentinel::syslog",
                "invalid suppression timezone {raw:?}; falling back to {DEFAULT_RULES_TIMEZONE}"
            );
            DEFAULT_RULES_TIMEZONE
                .parse::<Tz>()
                .expect("UTC is a valid IANA timezone")
        }
    }
}

fn alert_ip(bytes: [u8; 16]) -> IpAddr {
    let address = Ipv6Addr::from(bytes);
    match address.to_ipv4_mapped() {
        Some(mapped) => IpAddr::V4(mapped),
        None => IpAddr::V6(address),
    }
}

/// Alert fields needed by suppression matching.
///
/// Shared by the syslog forwarder (from [`AlertRow`]) and the alert AI context
/// builder (from the API alert row plus its raw EVE line) so both use exactly
/// the same `matches_kind` and time-window semantics.
#[derive(Debug, Clone)]
pub(crate) struct SuppressionTarget<'a> {
    pub(crate) ts: DateTime<Utc>,
    pub(crate) category: &'a str,
    pub(crate) signature: &'a str,
    pub(crate) signature_id: u32,
    pub(crate) tags: &'a [String],
    pub(crate) mitre_tactic_id: &'a str,
    pub(crate) mitre_tactic_name: &'a str,
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    pub(crate) dest_port: u16,
    pub(crate) raw: &'a str,
}

impl<'a> SuppressionTarget<'a> {
    fn from_alert(alert: &'a AlertRow) -> Self {
        Self {
            ts: alert.ts,
            category: &alert.category,
            signature: &alert.signature,
            signature_id: alert.signature_id,
            tags: &alert.tags,
            mitre_tactic_id: &alert.mitre_tactic_id,
            mitre_tactic_name: &alert.mitre_tactic_name,
            src_ip: alert_ip(alert.src_ip),
            dst_ip: alert_ip(alert.dest_ip),
            dest_port: alert.dest_port,
            raw: &alert.raw,
        }
    }
}

/// One active suppression that matched an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SuppressionMatch {
    pub(crate) match_type: String,
    pub(crate) match_value: String,
    pub(crate) expires_at: Option<String>,
}

/// Domains Suricata/EVE attached to an alert row, normalized for exact match.
///
/// Alert rows carry no dedicated domain column, so candidates come only from
/// the raw EVE line when it has `dns.queries[].rrname`, legacy `dns.rrname`,
/// `tls.sni` or `http.hostname`. An alert without any of those has no domain
/// and never matches a `domain` suppression.
fn alert_domains(raw: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let mut raw = Vec::new();
    if let Some(queries) = value
        .pointer("/dns/queries")
        .and_then(serde_json::Value::as_array)
    {
        for query in queries {
            if let Some(name) = query.get("rrname").and_then(serde_json::Value::as_str) {
                raw.push(name);
            }
        }
    }
    for pointer in ["/dns/rrname", "/tls/sni", "/http/hostname"] {
        if let Some(name) = value.pointer(pointer).and_then(serde_json::Value::as_str) {
            raw.push(name);
        }
    }
    raw.into_iter()
        .filter_map(|name| normalize_suppression_domain(name).ok())
        .collect()
}

#[derive(Debug, Clone)]
struct SuppressionRule {
    match_type: String,
    match_value: String,
    kind: SuppressionKind,
    expires_at: Option<DateTime<Utc>>,
    expires_at_text: Option<String>,
    weekday_mask: u8,
    start_minute: Option<u16>,
    end_minute: Option<u16>,
}

impl SuppressionRule {
    #[cfg(test)]
    fn matches(&self, alert: &AlertRow, now: DateTime<Utc>, timezone: Tz) -> bool {
        let target = SuppressionTarget::from_alert(alert);
        if !self.applicable(&target, now, timezone) {
            return false;
        }
        let mut domains = None;
        self.matches_kind(&target, &mut domains)
    }

    fn applicable(&self, target: &SuppressionTarget<'_>, now: DateTime<Utc>, timezone: Tz) -> bool {
        if self.expires_at.is_some_and(|expires| expires <= now) {
            return false;
        }
        self.matches_window(target.ts, timezone)
    }

    /// Match the rule kind. `domains` caches the alert's raw-EVE domain
    /// candidates across every domain rule in one `is_suppressed` call, so
    /// the raw JSON line is parsed at most once per alert.
    fn matches_kind(
        &self,
        target: &SuppressionTarget<'_>,
        domains: &mut Option<Vec<String>>,
    ) -> bool {
        match &self.kind {
            SuppressionKind::Category(value) => target.category == value.as_str(),
            SuppressionKind::Tag(value) => target.tags.iter().any(|tag| tag == value),
            SuppressionKind::MitreTactic(value) => {
                target.mitre_tactic_id == value.as_str()
                    || target.mitre_tactic_name == value.as_str()
            }
            SuppressionKind::SignatureId(id) => target.signature_id == *id,
            SuppressionKind::Signature(value) => target.signature == value.as_str(),
            SuppressionKind::SrcIp(ip) => target.src_ip == *ip,
            SuppressionKind::DstIp(ip) => target.dst_ip == *ip,
            SuppressionKind::Cidr(cidr) => {
                cidr.contains(target.src_ip) || cidr.contains(target.dst_ip)
            }
            SuppressionKind::Port(port) => target.dest_port == *port,
            SuppressionKind::Domain(domain) => {
                let candidates = domains.get_or_insert_with(|| alert_domains(target.raw));
                candidates.iter().any(|candidate| candidate == domain)
            }
        }
    }

    fn matches_window(&self, timestamp: DateTime<Utc>, timezone: Tz) -> bool {
        let local = timestamp.with_timezone(&timezone);
        let today = local.weekday().num_days_from_monday();
        let minute = u16::try_from(local.hour() * 60 + local.minute()).unwrap_or(1439);
        match (self.start_minute, self.end_minute) {
            (None, None) => day_enabled(self.weekday_mask, today),
            (Some(start), Some(end)) if start < end => {
                minute >= start && minute < end && day_enabled(self.weekday_mask, today)
            }
            (Some(start), Some(end)) if start > end => {
                if minute >= start {
                    day_enabled(self.weekday_mask, today)
                } else if minute < end {
                    // The after-midnight tail belongs to the day the window
                    // started on, not the current local weekday.
                    day_enabled(self.weekday_mask, (today + 6) % 7)
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

fn day_enabled(mask: u8, day_index: u32) -> bool {
    mask & (1_u8 << (day_index % 7)) != 0
}

/// Periodically refreshed view of the `suppressions` table.
pub struct SuppressionFilter {
    pool: SqlitePool,
    timezone: Tz,
    rules: RwLock<Vec<SuppressionRule>>,
}

impl SuppressionFilter {
    /// Load active suppressions once with the default UTC window timezone.
    pub async fn load(pool: SqlitePool) -> Result<Arc<Self>, sqlx::Error> {
        Self::load_with_timezone(pool, DEFAULT_RULES_TIMEZONE).await
    }

    /// Load active suppressions once using `rules.timezone` for time windows.
    /// An invalid timezone name falls back to UTC instead of failing startup.
    pub async fn load_with_timezone(
        pool: SqlitePool,
        timezone: &str,
    ) -> Result<Arc<Self>, sqlx::Error> {
        let filter = Arc::new(Self {
            pool,
            timezone: parse_suppression_timezone(timezone),
            rules: RwLock::new(Vec::new()),
        });
        filter.refresh().await?;
        Ok(filter)
    }

    /// Reload the suppression rows from SQLite.
    pub async fn refresh(&self) -> Result<(), sqlx::Error> {
        let rows = sqlx::query_as::<
            _,
            (
                String,
                String,
                String,
                Option<String>,
                i64,
                Option<i64>,
                Option<i64>,
            ),
        >(
            "SELECT id, match_type, match_value, expires_at, weekday_mask, start_minute, \
                    end_minute FROM suppressions",
        )
        .fetch_all(&self.pool)
        .await?;
        let rules = rows
            .into_iter()
            .filter_map(
                |(
                    id,
                    match_type,
                    match_value,
                    expires_at,
                    weekday_mask,
                    start_minute,
                    end_minute,
                )| {
                    let Some(kind) = parse_suppression_kind(&match_type, &match_value) else {
                        warn!(
                            target: "sentinel::syslog",
                            "skipping suppression {id}: invalid match_type/match_value for {match_type}"
                        );
                        return None;
                    };
                    let Some(weekday_mask) = u8::try_from(weekday_mask)
                        .ok()
                        .filter(|mask| (1..=SUPPRESSION_ALL_WEEKDAYS).contains(mask))
                    else {
                        warn!(
                            target: "sentinel::syslog",
                            "skipping suppression {id}: weekday_mask {weekday_mask} is out of range"
                        );
                        return None;
                    };
                    let (start_minute, end_minute) = match (start_minute, end_minute) {
                        (None, None) => (None, None),
                        (Some(start), Some(end)) => {
                            let start = u16::try_from(start).ok().filter(|minute| *minute < 1440);
                            let end = u16::try_from(end).ok().filter(|minute| *minute < 1440);
                            let (Some(start), Some(end)) = (start, end) else {
                                warn!(
                                    target: "sentinel::syslog",
                                    "skipping suppression {id}: time window is out of range"
                                );
                                return None;
                            };
                            if start == end {
                                warn!(
                                    target: "sentinel::syslog",
                                    "skipping suppression {id}: start_minute equals end_minute"
                                );
                                return None;
                            }
                            (Some(start), Some(end))
                        }
                        _ => {
                            warn!(
                                target: "sentinel::syslog",
                                "skipping suppression {id}: time window must set both start and end"
                            );
                            return None;
                        }
                    };
                    let expires_at_text = expires_at.clone();
                    let expires_at = match expires_at {
                        None => None,
                        Some(raw) => match DateTime::parse_from_rfc3339(&raw) {
                            Ok(value) => Some(value.with_timezone(&Utc)),
                            Err(_) => {
                                warn!(
                                    target: "sentinel::syslog",
                                    "skipping suppression {id}: expires_at is not a valid RFC 3339 timestamp"
                                );
                                return None;
                            }
                        },
                    };
                    Some(SuppressionRule {
                        match_type,
                        match_value,
                        kind,
                        expires_at,
                        expires_at_text,
                        weekday_mask,
                        start_minute,
                        end_minute,
                    })
                },
            )
            .collect();
        *self
            .rules
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = rules;
        Ok(())
    }

    /// All active rules matching `target` at `now`, newest-loaded order, at
    /// most `limit` entries.
    pub(crate) fn matching_rules(
        &self,
        target: &SuppressionTarget<'_>,
        now: DateTime<Utc>,
        limit: usize,
    ) -> Vec<SuppressionMatch> {
        if limit == 0 {
            return Vec::new();
        }
        let rules = self
            .rules
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut domains: Option<Vec<String>> = None;
        let mut matches = Vec::new();
        for rule in rules.iter() {
            if rule.applicable(target, now, self.timezone)
                && rule.matches_kind(target, &mut domains)
            {
                matches.push(SuppressionMatch {
                    match_type: rule.match_type.clone(),
                    match_value: rule.match_value.clone(),
                    expires_at: rule.expires_at_text.clone(),
                });
                if matches.len() >= limit {
                    break;
                }
            }
        }
        matches
    }
}

/// Load active suppressions from `pool` and return those matching `target`.
///
/// Used by the AI alert context; failure to load rows is returned so callers
/// can decide whether to degrade to an empty list.
pub(crate) async fn matching_suppressions(
    pool: SqlitePool,
    timezone: &str,
    target: &SuppressionTarget<'_>,
    limit: usize,
) -> Result<Vec<SuppressionMatch>, sqlx::Error> {
    let filter = SuppressionFilter::load_with_timezone(pool, timezone).await?;
    Ok(filter.matching_rules(target, Utc::now(), limit))
}

impl AlertFilter for SuppressionFilter {
    fn is_suppressed(&self, alert: &AlertRow) -> bool {
        let now = Utc::now();
        let target = SuppressionTarget::from_alert(alert);
        let rules = self
            .rules
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut domains: Option<Vec<String>> = None;
        rules.iter().any(|rule| {
            rule.applicable(&target, now, self.timezone) && rule.matches_kind(&target, &mut domains)
        })
    }
}

/// Spawn the 15-second suppression refresh loop; stops when `stop` flips.
pub fn spawn_suppression_refresh(
    filter: Arc<SuppressionFilter>,
    mut stop: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(SUPPRESSION_REFRESH_INTERVAL);
        interval.tick().await;
        loop {
            if *stop.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                _ = interval.tick() => {
                    if let Err(err) = filter.refresh().await {
                        warn!(target: "sentinel::syslog", "refreshing alert suppressions failed: {err}");
                    }
                }
            }
        }
    })
}

/// Handle used by the alert writer and the rule scheduler.
#[derive(Clone)]
pub struct SyslogSender {
    queue: mpsc::Sender<Outbound>,
    telemetry: Arc<Telemetry>,
    config: Arc<SyslogConfig>,
    sensor_id: Arc<str>,
    hostname: Arc<str>,
    filter: Option<Arc<dyn AlertFilter>>,
}

/// Why a message could not be queued.
enum EnqueueError {
    /// The bounded queue is full.
    QueueFull,
    /// The sender task has stopped.
    Closed,
}

impl SyslogSender {
    /// Build a stand-alone sender for `/settings/syslog/test` without starting
    /// a service task (and without `send_test_on_start`'s extra message).
    #[must_use]
    pub fn test_sender(config: &Config, telemetry: Arc<Telemetry>) -> Option<Self> {
        if !config.syslog.enabled {
            return None;
        }
        let (queue, receiver) = mpsc::channel(1);
        drop(receiver);
        Some(Self {
            queue,
            telemetry,
            config: Arc::new(config.syslog.clone()),
            sensor_id: Arc::from(config.sensor.id.as_str()),
            hostname: Arc::from(header_token(&config.sensor.id)),
            filter: None,
        })
    }

    /// Queue one alert. Returns `false` when the alert was suppressed, the
    /// queue was full (counted in `syslog_dropped`) or the sender task is gone
    /// (counted in `syslog_closed`).
    pub fn try_forward(&self, alert: &AlertRow) -> bool {
        if self
            .filter
            .as_ref()
            .is_some_and(|filter| filter.is_suppressed(alert))
        {
            debug!(
                target: "sentinel::syslog",
                "alert {} matches an active suppression; not forwarded", alert.alert_id
            );
            return false;
        }
        self.enqueue(alert_outbound(&self.config, &self.sensor_id, alert))
            .is_ok()
    }

    /// Queue a synthetic message; distinguishes a full queue from a stopped
    /// sender so logs do not misreport one as the other.
    fn enqueue(&self, out: Outbound) -> Result<(), EnqueueError> {
        match self.queue.try_send(out) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.telemetry.record_syslog_drop();
                let dropped = self.telemetry.syslog_dropped_total();
                if dropped == 1 || dropped.is_multiple_of(1000) {
                    warn!(
                        target: "sentinel::syslog",
                        "syslog queue is full ({} messages); dropped {dropped} message(s) so far",
                        self.config.queue_capacity
                    );
                } else {
                    debug!(target: "sentinel::syslog", "syslog queue full; message dropped");
                }
                Err(EnqueueError::QueueFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.telemetry.record_syslog_closed(1);
                debug!(
                    target: "sentinel::syslog",
                    "syslog sender is stopped; message dropped"
                );
                Err(EnqueueError::Closed)
            }
        }
    }

    /// Send one test message to the collector right now.
    ///
    /// This bypasses the queue so the caller (the `/settings` test button and
    /// `syslog.send_test_on_start`) gets the error when the collector is
    /// unreachable instead of a silent drop. The whole connect (across every
    /// resolved address) plus write is bounded by one `syslog.timeout_ms`
    /// deadline.
    ///
    /// # Errors
    ///
    /// Returns the connect, TLS-handshake, write or overall timeout error.
    pub async fn send_test(&self) -> Result<()> {
        let out = test_outbound(&self.sensor_id);
        let limit = Duration::from_millis(self.config.timeout_ms.max(1));
        let deadline = Instant::now() + limit;
        let result = timeout_at(deadline, async {
            let mut connection = connect(&self.config, deadline).await?;
            send_framed(&self.config, &self.hostname, &mut connection, &out).await
        })
        .await;
        match result {
            Ok(Ok(())) => {
                self.telemetry.record_syslog_sent();
                info!(
                    target: "sentinel::syslog",
                    "sent a test message to {}:{} over {}",
                    self.config.host,
                    self.config.port,
                    self.config.protocol.as_str()
                );
                Ok(())
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Err(anyhow!(
                "test message to the syslog collector timed out after {limit:?}"
            )),
        }
    }
}

impl AlertForwarder for SyslogSender {
    fn forward(&self, alert: &AlertRow) {
        let _ = self.try_forward(alert);
    }
}

impl SyslogSender {
    /// Queue one rule-failure alert. Never blocks; a full or closed queue is
    /// logged here so the scheduler's alert sink stays synchronous.
    pub fn forward_rule_alert(&self, alert: &RuleAlert) {
        let out = rule_outbound(&self.sensor_id, alert);
        if let Err(reason) = self.enqueue(out) {
            match reason {
                EnqueueError::QueueFull => warn!(
                    target: "sentinel::syslog",
                    "rule failure alert for {} was dropped (syslog queue full)",
                    alert.source
                ),
                EnqueueError::Closed => warn!(
                    target: "sentinel::syslog",
                    "rule failure alert for {} was dropped (syslog sender already stopped)",
                    alert.source
                ),
            }
        }
    }
}

/// Syslog version of [`crate::rules::RuleAlertSink`]: the third consecutive
/// rule-update failure lands on the collector as well as in `rule_updates`.
pub struct SyslogRuleAlertSink {
    sender: SyslogSender,
}

impl SyslogRuleAlertSink {
    /// Wrap a sender.
    #[must_use]
    pub fn new(sender: SyslogSender) -> Self {
        Self { sender }
    }
}

impl RuleAlertSink for SyslogRuleAlertSink {
    fn deliver<'a>(&'a self, alert: &'a RuleAlert) -> AlertFuture<'a> {
        Box::pin(async move {
            self.sender.forward_rule_alert(alert);
        })
    }
}

/// Running sender plus its handle.
pub struct SyslogService {
    sender: SyslogSender,
    task: tokio::task::JoinHandle<()>,
    stop_tx: watch::Sender<Option<Instant>>,
}

impl SyslogService {
    /// Start the background sender when `syslog.enabled` is true.
    ///
    /// A disabled section returns `None` and costs nothing: no channel, no
    /// task, no socket. A bad TLS configuration is not fatal at startup; the
    /// first connect reports it and retries, so a missed CA file cannot stop
    /// the sensor. The stop signal is private to this service: the writer
    /// stops first and only then does `shutdown` ask the sender to drain.
    #[must_use]
    pub fn start(
        config: &Config,
        telemetry: Arc<Telemetry>,
        filter: Option<Arc<dyn AlertFilter>>,
    ) -> Option<Self> {
        let syslog = &config.syslog;
        if !syslog.enabled {
            return None;
        }

        let capacity = usize::try_from(syslog.queue_capacity)
            .unwrap_or(usize::MAX)
            .max(1);
        let (queue, receiver) = mpsc::channel(capacity);
        let (stop_tx, stop_rx) = watch::channel(None);
        let sender = SyslogSender {
            queue,
            telemetry: Arc::clone(&telemetry),
            config: Arc::new(syslog.clone()),
            sensor_id: Arc::from(config.sensor.id.as_str()),
            hostname: Arc::from(header_token(&config.sensor.id)),
            filter,
        };
        info!(
            target: "sentinel::syslog",
            "forwarding alerts to {}:{} over {} (facility {}, queue {})",
            syslog.host,
            syslog.port,
            syslog.protocol.as_str(),
            facility_name(syslog.facility),
            capacity
        );

        let runner = Runner {
            config: Arc::clone(&sender.config),
            sensor_id: Arc::clone(&sender.sensor_id),
            hostname: Arc::clone(&sender.hostname),
            telemetry: Arc::clone(&telemetry),
            connection: None,
            startup_test: syslog.send_test_on_start,
        };
        let task = tokio::spawn(runner.run(receiver, stop_rx));
        Some(Self {
            sender,
            task,
            stop_tx,
        })
    }

    /// The handle handed to the alert writer and the rule scheduler.
    #[must_use]
    pub fn sender(&self) -> &SyslogSender {
        &self.sender
    }

    /// Ask the sender to drain the queue until `grace` has elapsed, then wait
    /// for it. If the task overruns the deadline it is aborted instead of
    /// detached; messages it still held are reported in the log.
    pub async fn shutdown(self, grace: Duration) {
        let SyslogService {
            sender,
            task,
            stop_tx,
        } = self;
        let telemetry = Arc::clone(&sender.telemetry);
        let deadline = Instant::now() + grace;
        let _ = stop_tx.send(Some(deadline));
        drop(stop_tx);
        // Drop our own queue handle so the runner stops as soon as the queue is
        // empty once the writer (and any other producer) has dropped its clones.
        drop(sender);
        let mut task = task;
        match timeout(grace + Duration::from_millis(500), &mut task).await {
            Ok(Ok(())) => info!(target: "sentinel::syslog", "syslog sender stopped"),
            Ok(Err(err)) => {
                warn!(target: "sentinel::syslog", "syslog sender task ended abnormally: {err}")
            }
            Err(_) => {
                warn!(
                    target: "sentinel::syslog",
                    "syslog sender did not stop within {grace:?}; aborting it (messages still queued are lost)"
                );
                task.abort();
                let _ = task.await;
            }
        }
        info!(
            target: "sentinel::syslog",
            "syslog totals: {} sent, {} dropped (queue full), {} dropped (sender closed), {} failed after retries",
            telemetry.syslog_sent_total(),
            telemetry.syslog_dropped_total(),
            telemetry.syslog_closed_total(),
            telemetry.syslog_send_failures_total()
        );
    }
}

/// One formatted message waiting in the queue.
struct Outbound {
    /// RFC 5424 `MSGID` (`alert`, `rule` or `test`).
    msgid: &'static str,
    /// RFC 5424 severity (the low three bits of `PRI`).
    severity: u8,
    /// `TIMESTAMP` field and the JSON `ts`.
    timestamp: DateTime<Utc>,
    /// The JSON object that becomes `MSG`.
    json: String,
}

/// The background task.
struct Runner {
    config: Arc<SyslogConfig>,
    sensor_id: Arc<str>,
    hostname: Arc<str>,
    telemetry: Arc<Telemetry>,
    connection: Option<Connection>,
    startup_test: bool,
}

impl Runner {
    async fn run(
        mut self,
        mut receiver: mpsc::Receiver<Outbound>,
        mut stop: watch::Receiver<Option<Instant>>,
    ) {
        let mut shutdown: Option<Instant> = *stop.borrow();
        if self.startup_test && shutdown.is_none() {
            let test = test_outbound(&self.sensor_id);
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_ok() {
                        shutdown = *stop.borrow();
                    } else {
                        shutdown = Some(Instant::now());
                    }
                }
                outcome = self.send_now(&test, None) => {
                    match outcome {
                        Ok(()) => self.telemetry.record_syslog_sent(),
                        Err(err) => warn!(
                            target: "sentinel::syslog",
                            "syslog.send_test_on_start: the test message failed: {err:#}"
                        ),
                    }
                }
            }
        }

        while shutdown.is_none() {
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    match changed {
                        Ok(()) => shutdown = *stop.borrow(),
                        Err(_) => shutdown = Some(Instant::now()),
                    }
                }
                maybe = receiver.recv() => match maybe {
                    Some(out) => self.deliver(out, None).await,
                    None => return,
                },
            }
        }

        // The writer has already stopped before `shutdown` is called, so
        // everything it forwarded is queued. Drain until the queue is empty or
        // the deadline arrives; attempts inside one message respect the same
        // deadline.
        let deadline = shutdown.unwrap_or_else(Instant::now);
        loop {
            if Instant::now() >= deadline {
                break;
            }
            match timeout_at(deadline, receiver.recv()).await {
                Ok(Some(out)) => self.deliver(out, Some(deadline)).await,
                Ok(None) => {
                    debug!(target: "sentinel::syslog", "syslog sender drained and stopped");
                    return;
                }
                Err(_) => break,
            }
        }
        let mut remaining = 0u64;
        while receiver.try_recv().is_ok() {
            remaining += 1;
        }
        if remaining > 0 {
            self.telemetry.record_syslog_closed(remaining);
            warn!(
                target: "sentinel::syslog",
                "syslog shutdown deadline reached; dropped {remaining} queued message(s)"
            );
        } else {
            debug!(target: "sentinel::syslog", "syslog sender stopped at shutdown deadline");
        }
    }

    /// Send one message with retries, bounded by the shutdown deadline when
    /// one is set, then count sent or failed.
    async fn deliver(&mut self, out: Outbound, deadline: Option<Instant>) {
        if let Err(err) = self.send_now(&out, deadline).await {
            self.telemetry.record_syslog_send_failure();
            warn!(
                target: "sentinel::syslog",
                "dropping one syslog message after {} attempt(s): {err:#}",
                self.config.retry_attempts.max(1)
            );
        } else {
            self.telemetry.record_syslog_sent();
        }
    }

    /// One attempt sequence: each attempt (connect plus write) is bounded by
    /// `timeout_ms` and by any remaining shutdown deadline; retries back off
    /// only while time remains. `Err` means every attempt failed or the
    /// deadline ran out.
    async fn send_now(&mut self, out: &Outbound, deadline: Option<Instant>) -> Result<()> {
        let attempts = self.config.retry_attempts.max(1);
        let mut backoff = Duration::from_millis(self.config.retry_backoff_ms.max(1));
        let limit = Duration::from_millis(self.config.timeout_ms.max(1));
        let mut last: Option<anyhow::Error> = None;

        for attempt in 1..=attempts {
            let attempt_start = Instant::now();
            if let Some(deadline) = deadline
                && attempt_start >= deadline
            {
                last = Some(anyhow!(
                    "shutdown deadline reached before attempt {attempt}"
                ));
                break;
            }
            let attempt_cap = match deadline {
                Some(deadline) => limit.min(deadline.saturating_duration_since(attempt_start)),
                None => limit,
            };
            if attempt_cap.is_zero() {
                last = Some(anyhow!("shutdown deadline reached"));
                break;
            }
            let attempt_deadline = attempt_start + attempt_cap;

            if self.connection.is_none() {
                match timeout_at(attempt_deadline, connect(&self.config, attempt_deadline)).await {
                    Ok(Ok(connection)) => {
                        debug!(
                            target: "sentinel::syslog",
                            "connected to {}:{} over {}",
                            self.config.host,
                            self.config.port,
                            self.config.protocol.as_str()
                        );
                        self.connection = Some(connection);
                    }
                    Ok(Err(err)) => last = Some(err.context("cannot reach the syslog collector")),
                    Err(_) => {
                        last = Some(anyhow!(
                            "connecting to the syslog collector timed out after {attempt_cap:?}"
                        ));
                    }
                }
            }

            if let Some(connection) = self.connection.as_mut() {
                match timeout_at(
                    attempt_deadline,
                    send_framed(&self.config, &self.hostname, connection, out),
                )
                .await
                {
                    Ok(Ok(())) => return Ok(()),
                    Ok(Err(err)) => {
                        // The peer may have closed the stream; force a fresh
                        // connection on the next attempt.
                        self.connection = None;
                        last = Some(err);
                    }
                    Err(_) => {
                        self.connection = None;
                        last = Some(anyhow!("sending timed out after {attempt_cap:?}"));
                    }
                }
            }

            if attempt < attempts {
                let delay = match deadline {
                    Some(deadline) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            last = Some(anyhow!("shutdown deadline reached during retry backoff"));
                            break;
                        }
                        backoff.min(remaining)
                    }
                    None => backoff,
                };
                debug!(
                    target: "sentinel::syslog",
                    "attempt {attempt}/{attempts} failed; retrying in {delay:?}"
                );
                sleep(delay).await;
                backoff = (backoff * 2).min(RETRY_BACKOFF_MAX);
            }
        }

        Err(last.unwrap_or_else(|| anyhow!("no send attempt was made")))
    }
}

/// Open transport handle. UDP keeps one datagram socket; TCP and TLS keep one
/// stream and are reconnected on any write error.
enum Connection {
    /// Connected UDP socket.
    Udp { socket: UdpSocket },
    /// TCP or TLS stream.
    Stream(Box<dyn AsyncWrite + Unpin + Send>),
}

impl Connection {
    async fn write(&mut self, frame: &[u8]) -> Result<()> {
        match self {
            Connection::Udp { socket } => {
                let sent = socket
                    .send(frame)
                    .await
                    .context("cannot send the syslog datagram")?;
                if sent != frame.len() {
                    bail!("short UDP send: {sent} of {} bytes", frame.len());
                }
                Ok(())
            }
            Connection::Stream(stream) => {
                stream
                    .write_all(frame)
                    .await
                    .context("cannot write to the syslog stream")?;
                stream
                    .flush()
                    .await
                    .context("cannot flush the syslog stream")?;
                Ok(())
            }
        }
    }
}

/// Resolve every address of the collector.
async fn resolve(config: &SyslogConfig) -> Result<Vec<SocketAddr>> {
    let addresses: Vec<SocketAddr> = lookup_host((config.host.as_str(), config.port))
        .await
        .with_context(|| {
            format!(
                "cannot resolve syslog collector {:?}:{}",
                config.host, config.port
            )
        })?
        .collect();
    if addresses.is_empty() {
        return Err(anyhow!(
            "syslog collector {:?}:{} resolved to no address",
            config.host,
            config.port
        ));
    }
    Ok(addresses)
}

/// Resolve the collector and open the transport named by `syslog.protocol`.
///
/// Tries every resolved address in order, splitting the remaining deadline so
/// one unreachable address (for example an unusable IPv6 record) does not
/// consume the whole budget.
async fn connect(config: &SyslogConfig, deadline: Instant) -> Result<Connection> {
    let addresses = resolve(config).await?;
    let count = addresses.len();
    let mut last: Option<anyhow::Error> = None;
    for (index, peer) in addresses.into_iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last = Some(anyhow!(
                "timed out before connecting to the syslog collector at {peer}"
            ));
            break;
        }
        let slots = u32::try_from(count - index).unwrap_or(u32::MAX).max(1);
        let slice = (remaining / slots).max(Duration::from_millis(1));
        debug!(
            target: "sentinel::syslog",
            "resolved {} to {peer}",
            config.host
        );
        match timeout(slice, connect_peer(config, peer)).await {
            Ok(Ok(connection)) => return Ok(connection),
            Ok(Err(err)) => last = Some(err),
            Err(_) => {
                last = Some(anyhow!(
                    "connecting to the syslog collector at {peer} timed out after {slice:?}"
                ));
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("cannot reach the syslog collector")))
}

async fn connect_peer(config: &SyslogConfig, peer: SocketAddr) -> Result<Connection> {
    match config.protocol {
        SyslogProtocol::Udp => {
            let bind = if peer.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind)
                .await
                .with_context(|| format!("cannot bind a UDP socket at {bind}"))?;
            socket
                .connect(peer)
                .await
                .with_context(|| format!("cannot connect the UDP socket to {peer}"))?;
            Ok(Connection::Udp { socket })
        }
        SyslogProtocol::Tcp => {
            let stream = TcpStream::connect(peer)
                .await
                .with_context(|| format!("cannot connect to the syslog collector at {peer}"))?;
            let _ = stream.set_nodelay(true);
            Ok(Connection::Stream(Box::new(stream)))
        }
        SyslogProtocol::Tls => {
            let tcp = TcpStream::connect(peer)
                .await
                .with_context(|| format!("cannot connect to the syslog collector at {peer}"))?;
            let _ = tcp.set_nodelay(true);
            let connector = TlsConnector::from(Arc::new(tls_client_config(config).await?));
            let name = ServerName::try_from(config.host.clone()).map_err(|err| {
                anyhow!(
                    "syslog.host {:?} is not a valid TLS name: {err}",
                    config.host
                )
            })?;
            let stream = connector
                .connect(name, tcp)
                .await
                .context("the TLS handshake with the syslog collector failed")?;
            Ok(Connection::Stream(Box::new(stream)))
        }
    }
}

/// Client TLS configuration: `tls_ca` when set, the Mozilla root store
/// otherwise, plus the optional client certificate for mutual TLS.
async fn tls_client_config(config: &SyslogConfig) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    match &config.tls_ca {
        Some(path) => {
            let certs = load_certs(path).await?;
            if certs.is_empty() {
                bail!("syslog.tls_ca {} holds no certificate", path.display());
            }
            for cert in certs {
                roots
                    .add(cert)
                    .with_context(|| format!("cannot use {} as a CA", path.display()))?;
            }
        }
        None => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }

    // rustls deprecated ring's `default_provider` in favour of an aws-lc-rs
    // provider with post-quantum key exchange. Sentinel stays on ring: it is
    // already compiled for the ClickHouse and reqwest TLS stacks and builds
    // with a plain C compiler, while aws-lc-sys needs CMake. Selecting the
    // provider explicitly also keeps this working when another dependency
    // enables a second rustls provider feature.
    #[allow(deprecated)]
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .context("cannot build the TLS client configuration")?
        .with_root_certificates(roots);

    match (&config.tls_cert, &config.tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let certs = load_certs(cert_path).await?;
            let key = load_key(key_path).await?;
            Ok(builder
                .with_client_auth_cert(certs, key)
                .context("cannot use syslog.tls_cert/tls_key as a client certificate")?)
        }
        // `validate()` rejects one half of the pair; both absent means no
        // client certificate.
        _ => Ok(builder.with_no_client_auth()),
    }
}

async fn load_certs(path: &std::path::Path) -> Result<Vec<CertificateDer<'static>>> {
    let pem = tokio::fs::read(path)
        .await
        .with_context(|| format!("cannot read {}", path.display()))?;
    let mut reader = Cursor::new(pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("cannot parse the certificates in {}", path.display()))?;
    Ok(certs)
}

async fn load_key(path: &std::path::Path) -> Result<PrivateKeyDer<'static>> {
    let pem = tokio::fs::read(path)
        .await
        .with_context(|| format!("cannot read {}", path.display()))?;
    let mut reader = Cursor::new(pem);
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("cannot parse the private key in {}", path.display()))?
        .ok_or_else(|| anyhow!("{} holds no private key", path.display()))
}

/// Frame one message for the configured transport and write it.
async fn send_framed(
    config: &SyslogConfig,
    hostname: &str,
    connection: &mut Connection,
    out: &Outbound,
) -> Result<()> {
    let frame = frame(config, hostname, out);
    connection.write(&frame).await
}

/// `MSG-LEN SP MSG` for TCP/TLS (RFC 6587), the bare message for UDP.
fn frame(config: &SyslogConfig, hostname: &str, out: &Outbound) -> Vec<u8> {
    let pri = u16::from(config.facility.as_u8()) * 8 + u16::from(out.severity);
    let timestamp = out.timestamp.to_rfc3339_opts(SecondsFormat::Micros, true);
    let message = format!(
        "<{pri}>1 {timestamp} {hostname} {APP_NAME} {PROC_ID} {} - {}",
        out.msgid, out.json
    );

    match config.protocol {
        SyslogProtocol::Udp => message.into_bytes(),
        SyslogProtocol::Tcp | SyslogProtocol::Tls => {
            let mut framed = format!("{} ", message.len()).into_bytes();
            framed.extend_from_slice(message.as_bytes());
            framed
        }
    }
}

/// RFC 5424 severity for a Suricata rule severity (PLAN.md §6.8):
/// `critical → 2`, `high → 3`, `medium → 4`, `low → 6`.
#[must_use]
pub fn severity_number(severity: u8) -> u8 {
    match severity {
        1 => 2,
        2 => 3,
        3 => 4,
        _ => 6,
    }
}

/// Human label for the severity, written into the JSON.
fn severity_label(severity: u8) -> &'static str {
    match severity {
        1 => "critical",
        2 => "high",
        3 => "medium",
        _ => "low",
    }
}

fn facility_name(facility: SyslogFacility) -> &'static str {
    match facility {
        SyslogFacility::Kern => "kern",
        SyslogFacility::User => "user",
        SyslogFacility::Mail => "mail",
        SyslogFacility::Daemon => "daemon",
        SyslogFacility::Auth => "auth",
        SyslogFacility::Syslog => "syslog",
        SyslogFacility::Lpr => "lpr",
        SyslogFacility::News => "news",
        SyslogFacility::Uucp => "uucp",
        SyslogFacility::Cron => "cron",
        SyslogFacility::AuthPriv => "authpriv",
        SyslogFacility::Ftp => "ftp",
        SyslogFacility::Local0 => "local0",
        SyslogFacility::Local1 => "local1",
        SyslogFacility::Local2 => "local2",
        SyslogFacility::Local3 => "local3",
        SyslogFacility::Local4 => "local4",
        SyslogFacility::Local5 => "local5",
        SyslogFacility::Local6 => "local6",
        SyslogFacility::Local7 => "local7",
    }
}

/// JSON `MSG` of an alert.
#[derive(Serialize)]
struct AlertMessage<'a> {
    /// Discriminator for collectors that mix Sentinel with other senders.
    kind: &'static str,
    /// `alert_id`, as a decimal string to survive JSON consumers that use
    /// doubles.
    alert_id: String,
    /// Event time, RFC 3339 with microseconds.
    ts: String,
    /// RFC 5424 severity number (same value as the PRI's low bits).
    severity: u8,
    /// `critical`, `high`, `medium` or `low`.
    severity_label: &'static str,
    /// Raw Suricata rule severity (1..4).
    suricata_severity: u8,
    /// Sensor that recorded the alert.
    sensor_id: &'a str,
    /// Signature text.
    signature: &'a str,
    /// Suricata signature id.
    signature_id: u32,
    /// Source address, IPv4 rendered without the `::ffff:` prefix.
    src_ip: String,
    /// Source port.
    src_port: u16,
    /// Destination address.
    dest_ip: String,
    /// Destination port.
    dest_port: u16,
    /// Transport protocol.
    proto: &'a str,
    /// Application protocol.
    app_proto: &'a str,
    /// Sentinel event type.
    event_type: &'a str,
    /// Suricata action.
    action: &'a str,
    /// Source asset name; empty unless an asset matched.
    src_asset: &'a str,
    /// Destination asset name.
    dst_asset: &'a str,
    /// Asset group of the matched asset.
    asset_group: &'a str,
    /// Criticality of the matched asset.
    criticality: &'a str,
    /// Rule source that produced the signature.
    rule_source: &'a str,
    /// Detail page in the WebUI, from `syslog.alert_url_template`.
    detail_url: String,
}

/// JSON `MSG` of a rule-update failure.
#[derive(Serialize)]
struct RuleFailureMessage<'a> {
    /// `rule_failure`.
    kind: &'static str,
    /// When the failure was recorded.
    ts: String,
    /// RFC 5424 severity number; failures use `err` (3).
    severity: u8,
    /// `error`.
    severity_label: &'static str,
    /// Sensor the rule scheduler runs on.
    sensor_id: &'a str,
    /// Human summary.
    message: &'static str,
    /// Source that failed, or `pipeline`.
    rule_source: &'a str,
    /// Consecutive failed updates.
    consecutive_failures: u32,
    /// Last error text.
    last_error: &'a str,
    /// Next retry, RFC 3339, `null` when none is scheduled.
    next_retry: Option<String>,
}

/// JSON `MSG` of the test message.
#[derive(Serialize)]
struct TestMessage<'a> {
    /// `test`.
    kind: &'static str,
    /// When the message was generated.
    ts: String,
    /// RFC 5424 severity number; `info` (6).
    severity: u8,
    /// `info`.
    severity_label: &'static str,
    /// Sensor the test was triggered on.
    sensor_id: &'a str,
    /// Free-form text.
    message: &'static str,
}

fn alert_outbound(config: &SyslogConfig, sensor_id: &str, alert: &AlertRow) -> Outbound {
    let severity = severity_number(alert.severity);
    let payload = AlertMessage {
        kind: "alert",
        alert_id: alert.alert_id.to_string(),
        ts: alert.ts.to_rfc3339_opts(SecondsFormat::Micros, true),
        severity,
        severity_label: severity_label(alert.severity),
        suricata_severity: alert.severity,
        sensor_id,
        signature: &alert.signature,
        signature_id: alert.signature_id,
        src_ip: ip_string(alert.src_ip),
        src_port: alert.src_port,
        dest_ip: ip_string(alert.dest_ip),
        dest_port: alert.dest_port,
        proto: &alert.proto,
        app_proto: &alert.app_proto,
        event_type: &alert.event_type,
        action: &alert.action,
        src_asset: &alert.src_asset,
        dst_asset: &alert.dst_asset,
        asset_group: &alert.asset_group,
        criticality: &alert.criticality,
        rule_source: &alert.rule_source,
        detail_url: config
            .alert_url_template
            .replace("{alert_id}", &alert.alert_id.to_string()),
    };
    Outbound {
        msgid: "alert",
        severity,
        timestamp: alert.ts,
        json: serde_json::to_string(&payload).unwrap_or_else(|_| "{\"kind\":\"alert\"}".to_owned()),
    }
}

fn rule_outbound(sensor_id: &str, alert: &RuleAlert) -> Outbound {
    let timestamp = Utc::now();
    let payload = RuleFailureMessage {
        kind: "rule_failure",
        ts: timestamp.to_rfc3339_opts(SecondsFormat::Micros, true),
        severity: 3,
        severity_label: "error",
        sensor_id,
        message: "rule update failed",
        rule_source: &alert.source,
        consecutive_failures: alert.consecutive_failures,
        last_error: &alert.last_error,
        next_retry: alert
            .next_retry
            .map(|next| next.to_rfc3339_opts(SecondsFormat::Micros, true)),
    };
    Outbound {
        msgid: "rule",
        severity: 3,
        timestamp,
        json: serde_json::to_string(&payload)
            .unwrap_or_else(|_| "{\"kind\":\"rule_failure\"}".to_owned()),
    }
}

fn test_outbound(sensor_id: &str) -> Outbound {
    let timestamp = Utc::now();
    let payload = TestMessage {
        kind: "test",
        ts: timestamp.to_rfc3339_opts(SecondsFormat::Micros, true),
        severity: 6,
        severity_label: "info",
        sensor_id,
        message: "sentinel syslog test",
    };
    Outbound {
        msgid: "test",
        severity: 6,
        timestamp,
        json: serde_json::to_string(&payload).unwrap_or_else(|_| "{\"kind\":\"test\"}".to_owned()),
    }
}

/// IPv4 is stored IPv4-mapped; print it the way an operator typed it.
fn ip_string(bytes: [u8; 16]) -> String {
    let address = Ipv6Addr::from(bytes);
    address
        .to_ipv4_mapped()
        .map_or_else(|| address.to_string(), |ipv4| ipv4.to_string())
}

/// RFC 5424 header fields must be printable US-ASCII without spaces; replace
/// everything else and cap the length at 255 bytes.
fn header_token(value: &str) -> String {
    let mut token: String = value
        .chars()
        .map(|ch| {
            if ch.is_ascii_graphic() && ch != ' ' {
                ch
            } else {
                '_'
            }
        })
        .take(255)
        .collect();
    if token.is_empty() {
        token.push('-');
    }
    token
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn alert_row(severity: u8) -> AlertRow {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let line = text.lines().find(|line| line.starts_with('{')).unwrap();
        let event = sentinel_eve::Event::parse_line(line).unwrap();
        let crate::ingest::TableRow::Alert(row) = crate::ingest::map_event(
            &event,
            "sensor-test",
            sentinel_eve::EventType::Other,
            chrono::Duration::zero(),
        )
        .unwrap() else {
            panic!("fixture must be an alert");
        };
        let mut row = *row;
        row.severity = severity;
        row
    }

    fn config(protocol: SyslogProtocol) -> SyslogConfig {
        SyslogConfig {
            protocol,
            ..SyslogConfig::default()
        }
    }

    #[test]
    fn severity_follows_the_plan_table() {
        assert_eq!(severity_number(1), 2);
        assert_eq!(severity_number(2), 3);
        assert_eq!(severity_number(3), 4);
        assert_eq!(severity_number(4), 6);
        assert_eq!(severity_number(0), 6);
    }

    #[test]
    fn pri_is_facility_times_eight_plus_severity() {
        let cfg = config(SyslogProtocol::Tcp);
        for (severity, pri) in [(1u8, 130u16), (2, 131), (3, 132), (4, 134)] {
            let out = alert_outbound(&cfg, "sensor-test", &alert_row(severity));
            let framed = frame(&cfg, "sensor-test", &out);
            let text = std::str::from_utf8(&framed).unwrap();
            let (len, message) = text.split_once(' ').unwrap();
            assert_eq!(len.parse::<usize>().unwrap(), message.len());
            assert!(
                message.starts_with(&format!("<{pri}>1 ")),
                "severity {severity} must use PRI {pri}: {message}"
            );
        }
    }

    #[test]
    fn udp_is_not_octet_counted() {
        let cfg = config(SyslogProtocol::Udp);
        let out = alert_outbound(&cfg, "sensor-test", &alert_row(1));
        let framed = frame(&cfg, "sensor-test", &out);
        assert!(framed.starts_with(b"<130>1 "));
    }

    #[test]
    fn alert_json_has_every_plan_field() {
        let cfg = config(SyslogProtocol::Tcp);
        let out = alert_outbound(&cfg, "sensor-test", &alert_row(1));
        let value: serde_json::Value = serde_json::from_str(&out.json).unwrap();
        assert_eq!(value["kind"], "alert");
        assert_eq!(value["severity"].as_u64(), Some(2));
        assert_eq!(value["severity_label"], "critical");
        assert!(value["alert_id"].is_string());
        assert_eq!(
            value["signature"],
            "ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt"
        );
        assert_eq!(value["src_ip"], "192.0.2.10");
        assert_eq!(value["src_port"].as_u64(), Some(54321));
        assert_eq!(value["dest_ip"], "198.51.100.20");
        assert_eq!(value["dest_port"].as_u64(), Some(80));
        assert_eq!(value["proto"], "TCP");
        assert!(value["event_type"].is_string());
        assert!(value.get("src_asset").is_some());
        assert!(value.get("asset_group").is_some());
        assert!(value.get("rule_source").is_some());
        assert_eq!(
            value["detail_url"],
            format!(
                "http://localhost:8080/alerts/{}",
                value["alert_id"].as_str().unwrap()
            )
        );
    }

    #[test]
    fn the_alert_url_template_is_substituted() {
        let cfg = SyslogConfig {
            alert_url_template: "https://sentinel.example/alerts/{alert_id}".to_owned(),
            ..SyslogConfig::default()
        };
        let out = alert_outbound(&cfg, "sensor-test", &alert_row(1));
        let value: serde_json::Value = serde_json::from_str(&out.json).unwrap();
        assert!(
            value["detail_url"]
                .as_str()
                .unwrap()
                .starts_with("https://sentinel.example/alerts/")
        );
    }

    #[test]
    fn rule_failure_and_test_messages_carry_a_kind() {
        let out = rule_outbound(
            "sensor-test",
            &RuleAlert {
                source: "et/open".to_owned(),
                consecutive_failures: 3,
                last_error: "upstream unavailable".to_owned(),
                next_retry: None,
            },
        );
        assert_eq!(out.msgid, "rule");
        assert_eq!(out.severity, 3);
        let value: serde_json::Value = serde_json::from_str(&out.json).unwrap();
        assert_eq!(value["kind"], "rule_failure");
        assert_eq!(value["rule_source"], "et/open");
        assert_eq!(value["consecutive_failures"].as_u64(), Some(3));

        let value: serde_json::Value = serde_json::from_str(&test_outbound("s").json).unwrap();
        assert_eq!(value["kind"], "test");
    }

    #[test]
    fn header_tokens_are_printable_and_bounded() {
        assert_eq!(header_token("sensor-local"), "sensor-local");
        assert_eq!(header_token("a b"), "a_b");
        assert_eq!(header_token(""), "-");
        assert_eq!(header_token(&"x".repeat(300)).len(), 255);
    }

    #[tokio::test]
    async fn a_full_queue_counts_a_drop_without_blocking() {
        let config = crate::config::Config::default();
        let telemetry = Arc::new(Telemetry::new(16));
        let (queue, _receiver) = mpsc::channel(1);
        let sender = SyslogSender {
            queue,
            telemetry: Arc::clone(&telemetry),
            config: Arc::new(config.syslog.clone()),
            sensor_id: Arc::from("sensor-test"),
            hostname: Arc::from("sensor-test"),
            filter: None,
        };

        assert!(sender.try_forward(&alert_row(1)), "the queue has room");
        assert!(
            !sender.try_forward(&alert_row(2)),
            "the second alert must be dropped"
        );
        assert_eq!(telemetry.syslog_dropped_total(), 1);
        assert_eq!(telemetry.syslog_sent_total(), 0);
    }

    fn suppression_rule(kind: SuppressionKind) -> SuppressionRule {
        SuppressionRule {
            match_type: String::new(),
            match_value: String::new(),
            kind,
            expires_at: None,
            expires_at_text: None,
            weekday_mask: SUPPRESSION_ALL_WEEKDAYS,
            start_minute: None,
            end_minute: None,
        }
    }

    fn utc(value: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(value)
            .unwrap()
            .with_timezone(&Utc)
    }

    fn tz(name: &str) -> Tz {
        name.parse().unwrap()
    }

    #[test]
    fn suppression_rules_match_each_supported_field_and_expire() {
        let alert = alert_row(1);
        let now = Utc::now();
        let utc_tz = tz("UTC");
        let rule = |kind: SuppressionKind, expires_at: Option<DateTime<Utc>>| SuppressionRule {
            match_type: String::new(),
            match_value: String::new(),
            kind,
            expires_at,
            expires_at_text: None,
            weekday_mask: SUPPRESSION_ALL_WEEKDAYS,
            start_minute: None,
            end_minute: None,
        };

        assert!(
            rule(SuppressionKind::Category(alert.category.clone()), None)
                .matches(&alert, now, utc_tz)
        );
        assert!(
            rule(SuppressionKind::Tag(alert.tags[0].clone()), None).matches(&alert, now, utc_tz)
        );
        assert!(
            rule(
                SuppressionKind::MitreTactic(alert.mitre_tactic_id.clone()),
                None
            )
            .matches(&alert, now, utc_tz)
        );
        assert!(
            rule(
                SuppressionKind::MitreTactic(alert.mitre_tactic_name.clone()),
                None
            )
            .matches(&alert, now, utc_tz)
        );
        assert!(
            rule(SuppressionKind::SignatureId(alert.signature_id), None)
                .matches(&alert, now, utc_tz)
        );
        assert!(
            rule(SuppressionKind::Signature(alert.signature.clone()), None)
                .matches(&alert, now, utc_tz)
        );
        assert!(
            !rule(SuppressionKind::Category("something else".to_owned()), None)
                .matches(&alert, now, utc_tz)
        );
        assert!(
            !rule(
                SuppressionKind::Category(alert.category.clone()),
                Some(now - chrono::Duration::seconds(1))
            )
            .matches(&alert, now, utc_tz),
            "an expired suppression must not match"
        );
    }

    #[test]
    fn suppression_rules_match_ips_cidrs_ports_and_domains() {
        let alert = alert_row(1);
        let now = Utc::now();
        let utc_tz = tz("UTC");

        assert!(
            suppression_rule(SuppressionKind::SrcIp("192.0.2.10".parse().unwrap()))
                .matches(&alert, now, utc_tz)
        );
        assert!(
            !suppression_rule(SuppressionKind::SrcIp("192.0.2.11".parse().unwrap()))
                .matches(&alert, now, utc_tz)
        );
        assert!(
            suppression_rule(SuppressionKind::DstIp("198.51.100.20".parse().unwrap()))
                .matches(&alert, now, utc_tz)
        );
        assert!(
            !suppression_rule(SuppressionKind::DstIp("198.51.100.21".parse().unwrap()))
                .matches(&alert, now, utc_tz)
        );

        // CIDR covers either the source or the destination address.
        assert!(
            suppression_rule(SuppressionKind::Cidr(Cidr::parse("192.0.2.0/24").unwrap()))
                .matches(&alert, now, utc_tz)
        );
        assert!(
            suppression_rule(SuppressionKind::Cidr(
                Cidr::parse("198.51.100.20/32").unwrap()
            ))
            .matches(&alert, now, utc_tz)
        );
        assert!(
            !suppression_rule(SuppressionKind::Cidr(Cidr::parse("10.0.0.0/8").unwrap()))
                .matches(&alert, now, utc_tz)
        );
        assert!(
            Cidr::parse("2001:db8::/32")
                .unwrap()
                .contains("2001:db8::1".parse().unwrap())
        );
        assert!(
            !Cidr::parse("2001:db8::/32")
                .unwrap()
                .contains("2001:db9::1".parse().unwrap())
        );
        assert!(
            Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("203.0.113.9".parse().unwrap())
        );
        assert!(
            Cidr::parse("::/0")
                .unwrap()
                .contains("2001:db8::1".parse().unwrap())
        );
        // An IPv4 rule never matches an IPv6 address and vice versa.
        assert!(
            !Cidr::parse("0.0.0.0/0")
                .unwrap()
                .contains("2001:db8::1".parse().unwrap())
        );

        // Port matches the alert destination port only.
        assert!(
            suppression_rule(SuppressionKind::Port(alert.dest_port)).matches(&alert, now, utc_tz)
        );
        assert!(
            !suppression_rule(SuppressionKind::Port(alert.dest_port.wrapping_add(1)))
                .matches(&alert, now, utc_tz)
        );

        // Domains are extracted safely from the raw EVE line.
        let mut with_domains = alert.clone();
        with_domains.raw = serde_json::json!({
            "event_type": "alert",
            "dns": { "queries": [{ "rrname": "Mail.Example.Test." }] },
            "tls": { "sni": "www.example.test" },
            "http": { "hostname": "api.example.test" }
        })
        .to_string();
        for name in ["mail.example.test", "www.example.test", "api.example.test"] {
            assert!(
                suppression_rule(SuppressionKind::Domain(name.to_owned())).matches(
                    &with_domains,
                    now,
                    utc_tz
                ),
                "domain {name} should match the raw EVE candidate"
            );
        }
        assert!(
            !suppression_rule(SuppressionKind::Domain("other.example.test".to_owned())).matches(
                &with_domains,
                now,
                utc_tz
            )
        );
        // Older EVE DNS records carry the query name at dns.rrname.
        let mut old_dns = alert.clone();
        old_dns.raw = serde_json::json!({
            "event_type": "alert",
            "dns": { "type": "query", "rrname": "Old.Shape.Example.Test" }
        })
        .to_string();
        assert!(
            suppression_rule(SuppressionKind::Domain("old.shape.example.test".to_owned()))
                .matches(&old_dns, now, utc_tz)
        );
        // Domain candidates are cached across rules for one alert: two rules
        // share the parsed list rather than re-parsing raw EVE each time.
        let alias = suppression_rule(SuppressionKind::Domain("old.shape.example.test".to_owned()));
        let mut cache = None;
        let old_target = SuppressionTarget::from_alert(&old_dns);
        assert!(
            suppression_rule(SuppressionKind::Domain("old.shape.example.test".to_owned()))
                .matches_kind(&old_target, &mut cache)
        );
        assert!(cache.is_some());
        old_dns.raw = "{}".to_owned();
        let old_target = SuppressionTarget::from_alert(&old_dns);
        assert!(
            alias.matches_kind(&old_target, &mut cache),
            "a second domain rule reuses the cached domain list"
        );
        // Exact match only: subdomains do not match their parent.
        assert!(
            !suppression_rule(SuppressionKind::Domain("example.test".to_owned())).matches(
                &with_domains,
                now,
                utc_tz
            )
        );
        // Alerts without a domain field never match a domain suppression.
        assert!(
            !suppression_rule(SuppressionKind::Domain("example.test".to_owned()))
                .matches(&alert, now, utc_tz)
        );
    }

    #[test]
    fn suppression_time_windows_respect_weekdays_boundaries_and_cross_midnight() {
        let mut alert = alert_row(1);
        let now = Utc::now();
        let utc_tz = tz("UTC");
        let friday_only = 1_u8 << 4;
        let thursday_and_friday = (1_u8 << 3) | (1_u8 << 4);
        let monday_only = 1_u8 << 0;

        let mut rule = suppression_rule(SuppressionKind::SignatureId(alert.signature_id));
        rule.weekday_mask = monday_only;

        alert.ts = utc("2026-12-14T10:00:00Z"); // Monday
        assert!(rule.matches(&alert, now, utc_tz));
        alert.ts = utc("2026-12-15T10:00:00Z"); // Tuesday
        assert!(!rule.matches(&alert, now, utc_tz));

        // 09:00 <= local minute < 17:00.
        rule.weekday_mask = SUPPRESSION_ALL_WEEKDAYS;
        rule.start_minute = Some(9 * 60);
        rule.end_minute = Some(17 * 60);
        for (ts, expected) in [
            ("2026-12-18T08:59:59Z", false),
            ("2026-12-18T09:00:00Z", true),
            ("2026-12-18T16:59:59Z", true),
            ("2026-12-18T17:00:00Z", false),
        ] {
            alert.ts = utc(ts);
            assert_eq!(rule.matches(&alert, now, utc_tz), expected, "{ts}");
        }

        // Cross-midnight 22:00-06:00: the after-midnight tail belongs to the
        // weekday on which the window started (previous local day).
        rule.weekday_mask = friday_only;
        rule.start_minute = Some(22 * 60);
        rule.end_minute = Some(6 * 60);
        for (ts, expected) in [
            ("2026-12-18T22:00:00Z", true),  // Friday evening
            ("2026-12-18T23:59:00Z", true),  // Friday late
            ("2026-12-19T02:00:00Z", true),  // Saturday tail -> Friday's rule
            ("2026-12-19T05:59:00Z", true),  // Saturday tail -> Friday's rule
            ("2026-12-19T06:00:00Z", false), // end is exclusive
            ("2026-12-19T22:00:00Z", false), // Saturday evening, not enabled
            ("2026-12-18T02:00:00Z", false), // Friday tail -> Thursday, not enabled
            ("2026-12-18T12:00:00Z", false), // outside both halves
        ] {
            alert.ts = utc(ts);
            assert_eq!(rule.matches(&alert, now, utc_tz), expected, "{ts}");
        }
        rule.weekday_mask = thursday_and_friday;
        alert.ts = utc("2026-12-18T02:00:00Z"); // Friday tail belongs to Thursday
        assert!(rule.matches(&alert, now, utc_tz));

        // The weekday mask applies to all-day rules as well.
        rule.start_minute = None;
        rule.end_minute = None;
        rule.weekday_mask = monday_only;
        alert.ts = utc("2026-12-14T23:30:00Z");
        assert!(rule.matches(&alert, now, utc_tz));
    }

    #[test]
    fn suppression_time_windows_follow_configured_timezone_and_dst() {
        let mut alert = alert_row(1);
        let now = Utc::now();
        let rule = |mask: u8, start: Option<u16>, end: Option<u16>| SuppressionRule {
            match_type: String::new(),
            match_value: String::new(),
            kind: SuppressionKind::SignatureId(alert.signature_id),
            expires_at: None,
            expires_at_text: None,
            weekday_mask: mask,
            start_minute: start,
            end_minute: end,
        };

        // 2026-12-18T23:30Z is Friday in UTC but Saturday 07:30 in Shanghai.
        alert.ts = utc("2026-12-18T23:30:00Z");
        let friday_only = 1_u8 << 4;
        assert!(rule(friday_only, None, None).matches(&alert, now, tz("UTC")));
        assert!(!rule(friday_only, None, None).matches(&alert, now, tz("Asia/Shanghai")));

        // 01:30Z is 09:30 in Asia/Shanghai: same weekday, different minute window.
        alert.ts = utc("2026-12-18T01:30:00Z");
        let window_09 = rule(SUPPRESSION_ALL_WEEKDAYS, Some(9 * 60), Some(10 * 60));
        assert!(!window_09.matches(&alert, now, tz("UTC")));
        assert!(window_09.matches(&alert, now, tz("Asia/Shanghai")));

        // America/New_York DST 2026: spring forward on 2026-03-08 (02:00 ->
        // 03:00) and fall back on 2026-11-01.
        let ny = tz("America/New_York");
        let sunday = 1_u8 << 6;
        let window_03 = rule(sunday, Some(3 * 60), Some(4 * 60));
        alert.ts = utc("2026-03-08T06:30:00Z"); // 01:30 EST (before the jump)
        assert!(!window_03.matches(&alert, now, ny));
        alert.ts = utc("2026-03-08T07:30:00Z"); // 03:30 EDT (after the jump)
        assert!(window_03.matches(&alert, now, ny));

        let window_01 = rule(sunday, Some(60), Some(2 * 60));
        alert.ts = utc("2026-11-01T05:30:00Z"); // 01:30 EDT first occurrence
        assert!(window_01.matches(&alert, now, ny));
        alert.ts = utc("2026-11-01T06:30:00Z"); // 01:30 EST second occurrence
        assert!(window_01.matches(&alert, now, ny));

        // Expiry still wins over a matching field and window.
        let mut expiring = rule(SUPPRESSION_ALL_WEEKDAYS, None, None);
        expiring.expires_at = Some(utc("2026-12-18T00:00:00Z"));
        alert.ts = utc("2026-12-18T10:00:00Z");
        assert!(!expiring.matches(&alert, utc("2026-12-18T00:00:00Z"), tz("UTC")));
        assert!(expiring.matches(&alert, utc("2026-12-17T23:59:59Z"), tz("UTC")));
    }

    #[test]
    fn suppression_value_normalization_is_strict_and_canonical() {
        assert_eq!(
            normalize_suppression_value("src_ip", " ::ffff:192.0.2.10 ").unwrap(),
            "192.0.2.10"
        );
        assert_eq!(
            normalize_suppression_value("dst_ip", "2001:0DB8::0001").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(
            normalize_suppression_value("cidr", "10.1.2.3/16").unwrap(),
            "10.1.0.0/16"
        );
        assert_eq!(
            normalize_suppression_value("cidr", "::ffff:192.0.2.0/120").unwrap(),
            "192.0.2.0/24"
        );
        assert_eq!(normalize_suppression_value("port", " 0080 ").unwrap(), "80");
        assert_eq!(normalize_suppression_value("port", "0").unwrap(), "0");
        assert_eq!(
            normalize_suppression_value("port", "65535").unwrap(),
            "65535"
        );
        assert_eq!(
            normalize_suppression_value("domain", " Example.COM. ").unwrap(),
            "example.com"
        );
        assert_eq!(
            normalize_suppression_value("category", " ET SCAN ").unwrap(),
            "ET SCAN"
        );

        for (kind, raw) in [
            ("src_ip", ""),
            ("src_ip", "999.1.1.1"),
            ("dst_ip", "not-an-ip"),
            ("cidr", "10.0.0.0/33"),
            ("cidr", "2001:db8::/129"),
            ("cidr", "nonsense"),
            ("port", "-1"),
            ("port", "+80"),
            ("port", "65536"),
            ("port", "http"),
            ("domain", ""),
            ("domain", "."),
            ("domain", "*.example.com"),
            ("domain", "a b.example.com"),
            ("domain", "a\u{0}.example.com"),
            ("domain", "a..example.com"),
            ("domain", ".example.com"),
            ("domain", "bad/example.com"),
        ] {
            assert!(
                normalize_suppression_value(kind, raw).is_err(),
                "{kind} {raw:?} must be rejected"
            );
        }
        assert!(normalize_suppression_domain(&"a".repeat(254)).is_err());
    }

    #[tokio::test]
    async fn suppression_filter_loads_extended_rows_skips_invalid_and_refreshes() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let pool = store.pool().clone();
        type Row<'a> = (&'a str, &'a str, &'a str, i64, Option<i64>, Option<i64>);
        let rows: [Row<'_>; 4] = [
            ("valid-src", "src_ip", "192.0.2.10", 127, None, None),
            ("bad-cidr", "cidr", "not-a-cidr", 127, None, None),
            ("bad-domain", "domain", "*.example.com", 127, None, None),
            ("bad-port", "port", "http", 127, None, None),
        ];
        for (id, match_type, match_value, mask, start, end) in rows {
            sqlx::query(
                "INSERT INTO suppressions
                 (id, match_type, match_value, weekday_mask, start_minute, end_minute)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(match_type)
            .bind(match_value)
            .bind(mask)
            .bind(start)
            .bind(end)
            .execute(&pool)
            .await
            .unwrap();
        }
        // A malformed expires_at must not silently mean "never expires": the
        // row is skipped like any other invalid suppression.
        sqlx::query(
            "INSERT INTO suppressions (id, match_type, match_value, expires_at) \
             VALUES ('bad-expiry', 'signature', '9001', 'not-a-timestamp')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let filter = SuppressionFilter::load_with_timezone(pool.clone(), "Asia/Shanghai")
            .await
            .unwrap();
        let alert = alert_row(1);
        assert!(filter.is_suppressed(&alert), "valid src_ip rule matches");
        let target = SuppressionTarget::from_alert(&alert);
        let matched = filter.matching_rules(&target, Utc::now(), 10);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].match_type, "src_ip");
        assert_eq!(matched[0].match_value, "192.0.2.10");
        assert_eq!(matched[0].expires_at, None);
        let mut signature_only = alert.clone();
        signature_only.src_ip = std::net::Ipv4Addr::new(203, 0, 113, 77)
            .to_ipv6_mapped()
            .octets();
        signature_only.dest_port = 81;
        signature_only.signature_id = 9001;
        assert!(
            !filter.is_suppressed(&signature_only),
            "invalid expires_at row must be skipped, not treated as never-expiring"
        );

        // A second rule added later is picked up by an explicit refresh.
        let mut second = alert_row(2);
        second.src_ip = std::net::Ipv4Addr::new(203, 0, 113, 50)
            .to_ipv6_mapped()
            .octets();
        second.dest_port = 4444;
        assert!(!filter.is_suppressed(&second));
        sqlx::query(
            "INSERT INTO suppressions (id, match_type, match_value) VALUES ('port-1', 'port', '4444')",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert!(!filter.is_suppressed(&second), "not loaded before refresh");
        filter.refresh().await.unwrap();
        assert!(filter.is_suppressed(&second), "refresh picks up new rows");

        // An invalid timezone falls back to UTC rather than failing loading.
        let fallback = SuppressionFilter::load_with_timezone(pool, "Mars/Olympus")
            .await
            .unwrap();
        assert!(fallback.is_suppressed(&alert));
    }

    #[tokio::test]
    async fn a_stopped_sender_counts_closed_drops_separately() {
        let config = Config::default();
        let telemetry = Arc::new(Telemetry::new(16));
        let (queue, receiver) = mpsc::channel(1);
        drop(receiver);
        let sender = SyslogSender {
            queue,
            telemetry: Arc::clone(&telemetry),
            config: Arc::new(config.syslog.clone()),
            sensor_id: Arc::from("sensor-test"),
            hostname: Arc::from("sensor-test"),
            filter: None,
        };
        assert!(!sender.try_forward(&alert_row(1)));
        assert_eq!(telemetry.syslog_closed_total(), 1);
        assert_eq!(telemetry.syslog_dropped_total(), 0);
        assert_eq!(telemetry.syslog_send_failures_total(), 0);
    }

    #[tokio::test]
    async fn a_dead_collector_yields_a_send_failure_not_a_panic() {
        let telemetry = Arc::new(Telemetry::new(16));
        let mut config = Config::default();
        config.syslog.protocol = SyslogProtocol::Tcp;
        // Port 1 has no listener: connect fails fast.
        config.syslog.host = "127.0.0.1".to_owned();
        config.syslog.port = 1;
        config.syslog.retry_attempts = 1;
        config.syslog.timeout_ms = 200;
        let (queue, mut receiver) = mpsc::channel(4);
        let sender = SyslogSender {
            queue,
            telemetry: Arc::clone(&telemetry),
            config: Arc::new(config.syslog.clone()),
            sensor_id: Arc::from("sensor-test"),
            hostname: Arc::from("sensor-test"),
            filter: None,
        };
        sender.try_forward(&alert_row(1));
        drop(sender);

        let mut runner = Runner {
            config: Arc::new(config.syslog.clone()),
            sensor_id: Arc::from("sensor-test"),
            hostname: Arc::from("sensor-test"),
            telemetry: Arc::clone(&telemetry),
            connection: None,
            startup_test: false,
        };
        let message = receiver.recv().await.expect("queued message");
        runner.deliver(message, None).await;
        drop(receiver);
        assert_eq!(telemetry.syslog_send_failures_total(), 1);
        assert_eq!(telemetry.syslog_sent_total(), 0);
    }
}
