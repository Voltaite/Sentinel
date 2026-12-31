//! Periodic behavior detection engine.
//!
//! `sentinel serve` starts [`supervise`] only when `[behavior].enabled` is
//! true. Each round queries bounded, sensor/time-filtered windows from
//! ClickHouse, runs the pure models in [`models`], suppresses findings in
//! cooldown or already seen, enriches endpoints through the existing
//! [`Enricher`], and sends `alerts` rows through the resident writer channel.
//!
//! The fixed contract shared with the WebUI and docs:
//!
//! - `rule_source = "behavior"`, `category = "行为检测"`, `action = "allowed"`.
//!   Existing models keep `event_type = "behavior"`; the unknown-threat
//!   models use fixed `behavior_*` event types (`behavior_new_domain`,
//!   `behavior_new_asn`, `behavior_new_fingerprint`, `behavior_self_signed`,
//!   `behavior_exfil`).
//! - Signature ids `9100001..=9100011` with the fixed Chinese signature
//!   strings in [`models::signature_text`].
//! - `raw` is a JSON object `{"event_type":<finding event type>,"behavior":{...}}`
//!   with `model`, `model_name`, `confidence`, `score`, `summary`,
//!   `window_start`, `window_end` and `evidence`.
//! - Severity follows the existing 1..=4 semantics (1 most severe); behavior
//!   alerts map score `>=85 -> 2`, `>=70 -> 3`, otherwise `4`.
//!
//! Query timeout protection is two-layered: every SQL statement carries
//! `SETTINGS max_execution_time`, and the client wraps each query with
//! `tokio::time::timeout` from `behavior.query_timeout_ms`.

pub mod models;
pub mod queries;
pub mod state;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::Result;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, MissedTickBehavior, interval};
use tracing::{debug, info, warn};

use crate::config::{BehaviorConfig, Config};
use crate::enrich::{Enricher, GeoIpStore};
use crate::ingest::{self, AlertRow, TableRow};
use crate::store::ClickHouseStore;

use self::models::{Finding, FlowTuple, rfc3339};

/// Rule source value for behavior alerts.
pub const RULE_SOURCE: &str = "behavior";
/// Event type value for the existing behavior alerts.
pub const EVENT_TYPE: &str = "behavior";
/// Event type for new-domain baseline alerts.
pub const EVENT_TYPE_NEW_DOMAIN: &str = "behavior_new_domain";
/// Event type for new-ASN baseline alerts.
pub const EVENT_TYPE_NEW_ASN: &str = "behavior_new_asn";
/// Event type for new TLS fingerprint baseline alerts.
pub const EVENT_TYPE_NEW_FINGERPRINT: &str = "behavior_new_fingerprint";
/// Event type for self-signed certificate alerts.
pub const EVENT_TYPE_SELF_SIGNED: &str = "behavior_self_signed";
/// Event type for long-lived large outbound exfiltration alerts.
pub const EVENT_TYPE_EXFIL: &str = "behavior_exfil";
/// Alert category shown by the WebUI.
pub const CATEGORY: &str = "行为检测";
/// Passive IDS alerts do not rewrite traffic.
pub const ACTION: &str = "allowed";
/// Default direction: behavior models describe traffic towards the target.
pub const RULE_DIRECTION: &str = "to_server";

/// Fixed behavior signature ids, kept in a high range away from rule SIDs.
pub const SIG_BEACON: u32 = 9_100_001;
/// DNS tunnel / hidden channel signature id.
pub const SIG_DNS_TUNNEL: u32 = 9_100_002;
/// Cryptocurrency mining signature id.
pub const SIG_MINING: u32 = 9_100_003;
/// New internal host signature id.
pub const SIG_NEW_HOST: u32 = 9_100_004;
/// New internal service signature id.
pub const SIG_NEW_SERVICE: u32 = 9_100_005;
/// Port or host scan signature id.
pub const SIG_SCAN: u32 = 9_100_006;
/// New-domain baseline signature id.
pub const SIG_NEW_DOMAIN: u32 = 9_100_007;
/// New-ASN baseline signature id.
pub const SIG_NEW_ASN: u32 = 9_100_008;
/// New TLS fingerprint baseline signature id.
pub const SIG_NEW_FINGERPRINT: u32 = 9_100_009;
/// Self-signed certificate signature id.
pub const SIG_SELF_SIGNED: u32 = 9_100_010;
/// Long-lived large outbound exfiltration signature id.
pub const SIG_EXFIL: u32 = 9_100_011;

/// Chinese model names stored in `behavior.model_name` and tags.
pub const NAME_BEACON: &str = "周期信标";
/// Chinese model name for DNS tunnels.
pub const NAME_DNS_TUNNEL: &str = "DNS 隧道";
/// Chinese model name for mining.
pub const NAME_MINING: &str = "疑似挖矿";
/// Chinese model name for new hosts.
pub const NAME_NEW_HOST: &str = "内网新主机";
/// Chinese model name for new services.
pub const NAME_NEW_SERVICE: &str = "内网新服务";
/// Chinese model name for scans.
pub const NAME_SCAN: &str = "端口扫描";
/// Chinese model name for new domains.
pub const NAME_NEW_DOMAIN: &str = "新增域名";
/// Chinese model name for new ASNs.
pub const NAME_NEW_ASN: &str = "新增 ASN";
/// Chinese model name for new TLS fingerprints.
pub const NAME_NEW_FINGERPRINT: &str = "新增指纹";
/// Chinese model name for self-signed certificates.
pub const NAME_SELF_SIGNED: &str = "自签证书";
/// Chinese model name for exfiltration.
pub const NAME_EXFIL: &str = "异常外传";
/// Maximum serialized `raw` JSON size for one behavior alert (32 KiB).
pub const MAX_BEHAVIOR_RAW_BYTES: usize = 32 * 1024;
/// Maximum length of an evidence object key (characters).
const MAX_EVIDENCE_KEY_CHARS: usize = 64;

/// Round a float to two decimal places for stable evidence JSON.
#[must_use]
pub fn round2(value: f64) -> f64 {
    if value.is_finite() {
        (value * 100.0).round() / 100.0
    } else {
        0.0
    }
}

/// Round a float to three decimal places for stable evidence JSON.
#[must_use]
pub fn round3(value: f64) -> f64 {
    if value.is_finite() {
        (value * 1_000.0).round() / 1_000.0
    } else {
        0.0
    }
}

/// Confidence in 0..=1 derived from the 0..=100 score.
#[must_use]
pub fn confidence_for_score(score: u8) -> f64 {
    round2(f64::from(score.min(100)) / 100.0)
}

/// Severity 2/3/4 derived from the score. Behavior alerts never use 1.
#[must_use]
pub fn severity_for_score(score: u8) -> u8 {
    if score >= 85 {
        2
    } else if score >= 70 {
        3
    } else {
        4
    }
}

/// Stable ordering used only as a tie-breaker between equal-score findings.
/// Existing models keep their order; unknown-threat models follow in the
/// fixed order new_domain, new_asn, new_fingerprint, self_signed, exfil.
fn model_order(model: &str) -> u8 {
    match model {
        "mining" => 0,
        "scan" => 1,
        "beacon" => 2,
        "dns_tunnel" => 3,
        "new_service" => 4,
        "new_host" => 5,
        "new_domain" => 6,
        "new_asn" => 7,
        "new_fingerprint" => 8,
        "self_signed" => 9,
        "exfil" => 10,
        _ => 11,
    }
}

/// Cooldown applied to one model's findings. Scan aggregates by scanned
/// destination and always enforces at least [`models::SCAN_COOLDOWN_SECS`]
/// (24 hours); every other model uses `config.cooldown_secs`.
fn cooldown_secs_for(model: &str, config: &BehaviorConfig) -> u64 {
    if model == "scan" {
        config.cooldown_secs.max(models::SCAN_COOLDOWN_SECS)
    } else {
        config.cooldown_secs
    }
}

/// Load the shared source scope (DNS tunnel and beacon models) from SQLite
/// for the current round.
///
/// Manual asset networks are read on every round. On a read failure (for
/// example an unavailable/missing `asset_networks` table) or when the merged
/// ranges exceed [`models::MAX_DNS_ASSET_RANGES`], log a warning and fall back
/// to internal sources only for this round instead of failing the DNS tunnel
/// or beacon model (or other models).
async fn load_dns_source_scope(sqlite: &SqlitePool) -> models::DnsSourceScope {
    match state::load_asset_network_cidrs(sqlite).await {
        Ok(cidrs) => match models::DnsSourceScope::from_asset_cidrs(&cidrs) {
            Ok(scope) => scope,
            Err(count) => {
                warn!(
                    target: "sentinel::behavior",
                    "asset networks merge into {count} ranges (limit {}); \
                     DNS tunnel and beacon check internal sources only this round",
                    models::MAX_DNS_ASSET_RANGES
                );
                models::DnsSourceScope::default()
            }
        },
        Err(err) => {
            warn!(
                target: "sentinel::behavior",
                "failed to load asset networks for DNS tunnel and beacon; \
                 checking internal sources only this round: {err:#}"
            );
            models::DnsSourceScope::default()
        }
    }
}

/// Outcome counters of one behavior detection round.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoundOutcome {
    /// Alerts handed to the writer channel.
    pub emitted: usize,
    /// Findings skipped because they are in cooldown.
    pub skipped_cooldown: usize,
    /// Findings deferred to a later round (cap reached or channel full).
    pub deferred: usize,
    /// Host baseline keys seeded this round.
    pub baseline_hosts: usize,
    /// Service baseline keys seeded this round.
    pub baseline_services: usize,
    /// Domain baseline keys seeded this round.
    pub baseline_domains: usize,
    /// ASN baseline keys seeded this round.
    pub baseline_asns: usize,
    /// TLS fingerprint baseline keys seeded this round.
    pub baseline_fingerprints: usize,
}

/// Run one behavior detection round at `now`.
///
/// The function is public so integration tests and future CLI tools can drive
/// it deterministically. It never blocks on the writer channel: alerts are
/// sent with `try_send`; a full/closed channel defers the remaining findings
/// without recording their cooldowns or seen keys.
pub async fn run_round(
    store: &ClickHouseStore,
    sqlite: &SqlitePool,
    sensor_id: &str,
    config: &BehaviorConfig,
    enricher: Option<&Enricher>,
    sender: &mpsc::Sender<TableRow>,
    now: DateTime<Utc>,
) -> Result<RoundOutcome> {
    let mut outcome = RoundOutcome::default();
    if !config.enabled {
        return Ok(outcome);
    }

    let now_secs = now.timestamp();
    let lookback = i64::try_from(config.lookback_secs).unwrap_or(i64::MAX);
    let window_end = now;
    let window_start = now - ChronoDuration::seconds(lookback);

    let mut findings: Vec<Finding> = Vec::new();
    let mut beacon_findings: Vec<Finding> = Vec::new();

    // Internal sources are always in scope; manual asset networks are loaded
    // each round so newly added public/private assets take effect without a
    // restart. Both beacon and DNS tunnel share the same source scope.
    let source_scope = if config.beacon_enabled || config.dns_tunnel_enabled {
        Some(load_dns_source_scope(sqlite).await)
    } else {
        None
    };

    if config.beacon_enabled {
        let source_scope = source_scope.clone().unwrap_or_default();
        match queries::fetch_beacon(
            store,
            sensor_id,
            window_start,
            window_end,
            config,
            &source_scope,
        )
        .await
        {
            Ok(observations) => {
                beacon_findings.extend(
                    observations
                        .iter()
                        .filter_map(|obs| models::analyze_beacon(obs, config, &source_scope)),
                );
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "beacon query failed: {err:#}"
            ),
        }
    }

    if config.dns_tunnel_enabled {
        let source_scope = source_scope.unwrap_or_default();
        match queries::fetch_dns_queries(
            store,
            sensor_id,
            window_start,
            window_end,
            config,
            &source_scope,
        )
        .await
        {
            Ok(observations) => {
                findings.extend(models::analyze_dns_tunnel(
                    &observations,
                    config,
                    &source_scope,
                ));
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "DNS tunnel query failed: {err:#}"
            ),
        }
    }

    if config.mining_enabled {
        let flow_observations =
            match queries::fetch_mining_flows(store, sensor_id, window_start, window_end, config)
                .await
            {
                Ok(observations) => observations,
                Err(err) => {
                    warn!(
                        target: "sentinel::behavior",
                        "mining flow query failed: {err:#}"
                    );
                    Vec::new()
                }
            };
        let domain_observations =
            match queries::fetch_mining_domains(store, sensor_id, window_start, window_end, config)
                .await
            {
                Ok(observations) => observations,
                Err(err) => {
                    warn!(
                        target: "sentinel::behavior",
                        "mining domain query failed: {err:#}"
                    );
                    Vec::new()
                }
            };
        let mining_findings =
            models::analyze_mining(&flow_observations, &domain_observations, config);
        let mining_tuples: HashSet<FlowTuple> = mining_findings
            .iter()
            .filter_map(|finding| finding.flow_tuple.clone())
            .collect();
        findings.extend(mining_findings);
        // If mining and beacon matched the exact same flow tuple, mining wins
        // and the beacon finding is skipped to avoid an obvious duplicate.
        findings.extend(beacon_findings.into_iter().filter(|finding| {
            finding
                .flow_tuple
                .as_ref()
                .is_none_or(|tuple| !mining_tuples.contains(tuple))
        }));
    } else {
        findings.extend(beacon_findings);
    }

    let mut pending_seen: HashMap<(String, String), (i64, i64)> = HashMap::new();
    if config.discovery_scan_enabled {
        match evaluate_hosts(
            store,
            sqlite,
            sensor_id,
            config,
            window_start,
            window_end,
            now_secs,
        )
        .await
        {
            Ok((host_findings, pending, baseline)) => {
                outcome.baseline_hosts = baseline;
                findings.extend(host_findings);
                extend_pending(&mut pending_seen, "host", pending);
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "new-host evaluation failed: {err:#}"
            ),
        }

        match evaluate_services(
            store,
            sqlite,
            sensor_id,
            config,
            window_start,
            window_end,
            now_secs,
        )
        .await
        {
            Ok((service_findings, pending, baseline)) => {
                outcome.baseline_services = baseline;
                findings.extend(service_findings);
                extend_pending(&mut pending_seen, "service", pending);
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "new-service evaluation failed: {err:#}"
            ),
        }

        let scan_end = now;
        let scan_window = i64::try_from(config.scan_window_secs).unwrap_or(i64::MAX);
        let scan_start = now - ChronoDuration::seconds(scan_window);
        // Filter active scan cooldowns before model sorting/truncation so
        // cooled high-score destinations cannot crowd out new scan
        // destinations. The sending loop still keeps its per-finding cooldown
        // check as a fallback (and covers a failed load here).
        let active_scan_cooldowns = match state::load_active_cooldown_keys(
            sqlite,
            sensor_id,
            "scan",
            now_secs,
            cooldown_secs_for("scan", config),
        )
        .await
        {
            Ok(keys) => keys,
            Err(err) => {
                warn!(
                    target: "sentinel::behavior",
                    "cannot load active scan cooldowns; falling back to per-finding checks: {err:#}"
                );
                HashSet::new()
            }
        };
        match queries::fetch_scan_observations(store, sensor_id, scan_start, scan_end, config).await
        {
            Ok(observations) => {
                let mut candidates = Vec::with_capacity(observations.len());
                for obs in observations {
                    if active_scan_cooldowns
                        .contains(&models::scan_dedup_key(obs.dest_ip, &obs.proto))
                    {
                        outcome.skipped_cooldown += 1;
                        continue;
                    }
                    candidates.push(obs);
                }
                findings.extend(models::analyze_scan(
                    &candidates,
                    config,
                    config.scan_window_secs,
                ));
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "scan query failed: {err:#}"
            ),
        }
    }

    if config.new_domain_enabled {
        match evaluate_new_domain(
            store,
            sqlite,
            sensor_id,
            config,
            window_start,
            window_end,
            now_secs,
        )
        .await
        {
            Ok((baseline_findings, pending, baseline)) => {
                outcome.baseline_domains = baseline;
                findings.extend(baseline_findings);
                extend_pending(&mut pending_seen, "domain", pending);
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "new-domain evaluation failed: {err:#}"
            ),
        }
    }

    if config.new_asn_enabled
        && let Some(enricher) = enricher
    {
        match evaluate_new_asn(
            store,
            sqlite,
            sensor_id,
            config,
            enricher,
            window_start,
            window_end,
            now_secs,
        )
        .await
        {
            Ok((baseline_findings, pending, baseline)) => {
                outcome.baseline_asns = baseline;
                findings.extend(baseline_findings);
                extend_pending(&mut pending_seen, "asn", pending);
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "new-ASN evaluation failed: {err:#}"
            ),
        }
    }

    if config.new_fingerprint_enabled {
        match evaluate_new_fingerprint(
            store,
            sqlite,
            sensor_id,
            config,
            window_start,
            window_end,
            now_secs,
        )
        .await
        {
            Ok((baseline_findings, pending, baseline)) => {
                outcome.baseline_fingerprints = baseline;
                findings.extend(baseline_findings);
                extend_pending(&mut pending_seen, "fingerprint", pending);
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "new-fingerprint evaluation failed: {err:#}"
            ),
        }
    }

    if config.self_signed_enabled {
        match queries::fetch_self_signed_observations(
            store,
            sensor_id,
            window_start,
            window_end,
            config,
        )
        .await
        {
            Ok(observations) => {
                findings.extend(models::analyze_self_signed(&observations));
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "self-signed query failed: {err:#}"
            ),
        }
    }

    if config.exfil_enabled {
        match queries::fetch_exfil_observations(store, sensor_id, window_start, window_end, config)
            .await
        {
            Ok(observations) => {
                findings.extend(models::analyze_exfil(&observations, config));
            }
            Err(err) => warn!(
                target: "sentinel::behavior",
                "exfil query failed: {err:#}"
            ),
        }
    }

    findings.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| model_order(a.model).cmp(&model_order(b.model)))
            .then_with(|| a.dedup_key.cmp(&b.dedup_key))
    });
    let mut seen: HashSet<(&'static str, String)> = HashSet::new();
    let mut findings: Vec<Finding> = findings
        .into_iter()
        .filter(|finding| seen.insert((finding.model, finding.dedup_key.clone())))
        .collect();
    for finding in &mut findings {
        finding.dedup_key = models::truncate_chars(&finding.dedup_key, models::MAX_STATE_KEY_CHARS);
    }

    let max_alerts = usize::try_from(config.max_alerts_per_run)
        .unwrap_or(usize::MAX)
        .max(1);
    let total = findings.len();
    for (index, finding) in findings.into_iter().enumerate() {
        if outcome.emitted >= max_alerts {
            outcome.deferred += total - index;
            break;
        }
        match state::in_cooldown(
            sqlite,
            sensor_id,
            finding.model,
            &finding.dedup_key,
            now_secs,
            cooldown_secs_for(finding.model, config),
        )
        .await
        {
            Ok(true) => {
                outcome.skipped_cooldown += 1;
                // If an earlier round sent the alert but failed to persist the
                // seen key, repair it now so a new-asset finding does not stay
                // "unseen" until the cooldown expires.
                if let Some(kind) = seen_kind_for_model(finding.model) {
                    repair_pending_seen(
                        sqlite,
                        sensor_id,
                        kind,
                        &finding.dedup_key,
                        &mut pending_seen,
                        now_secs,
                    )
                    .await;
                }
                continue;
            }
            Ok(false) => {}
            Err(err) => {
                warn!(
                    target: "sentinel::behavior",
                    "cannot read cooldown for {}/{}; skipping this round: {err:#}",
                    finding.model,
                    log_safe_key(&finding.dedup_key)
                );
                outcome.skipped_cooldown += 1;
                continue;
            }
        }

        let alert = build_alert_row(&finding, sensor_id, now, window_start, window_end, enricher);
        match sender.try_send(TableRow::Alert(Box::new(alert))) {
            Ok(()) => {
                outcome.emitted += 1;
                if let Err(err) = state::record_alert(
                    sqlite,
                    sensor_id,
                    finding.model,
                    &finding.dedup_key,
                    now_secs,
                    f64::from(finding.score),
                )
                .await
                {
                    warn!(
                        target: "sentinel::behavior",
                        "cannot record cooldown for {}/{}: {err:#}",
                        finding.model,
                        log_safe_key(&finding.dedup_key)
                    );
                }
                if let Some(kind) = seen_kind_for_model(finding.model) {
                    repair_pending_seen(
                        sqlite,
                        sensor_id,
                        kind,
                        &finding.dedup_key,
                        &mut pending_seen,
                        now_secs,
                    )
                    .await;
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let remaining = total - index;
                warn!(
                    target: "sentinel::behavior",
                    "writer channel is full; deferring {remaining} behavior alert(s) to the next round"
                );
                outcome.deferred += remaining;
                break;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                outcome.deferred += total - index;
                break;
            }
        }
    }

    if let Err(err) = state::cleanup(sqlite, now_secs).await {
        warn!(
            target: "sentinel::behavior",
            "behavior state cleanup failed: {err:#}"
        );
    }

    Ok(outcome)
}

/// Maximum characters kept from a key before escaping it for logs.
const LOG_KEY_MAX_CHARS: usize = 128;

/// Escape control characters and bound the length of keys written into log
/// messages so a malicious domain/fingerprint cannot inject lines or inflate
/// logs.
fn log_safe_key(key: &str) -> String {
    models::truncate_chars(key, LOG_KEY_MAX_CHARS)
        .chars()
        .flat_map(char::escape_default)
        .collect()
}

type PendingSeen = Vec<(String, i64, i64)>;

fn seen_kind_for_model(model: &str) -> Option<&'static str> {
    match model {
        "new_host" => Some("host"),
        "new_service" => Some("service"),
        "new_domain" => Some("domain"),
        "new_asn" => Some("asn"),
        "new_fingerprint" => Some("fingerprint"),
        _ => None,
    }
}

async fn repair_pending_seen(
    sqlite: &SqlitePool,
    sensor_id: &str,
    kind: &str,
    key: &str,
    pending_seen: &mut HashMap<(String, String), (i64, i64)>,
    now_secs: i64,
) {
    let Some((first_seen, observed_count)) =
        pending_seen.remove(&(kind.to_owned(), key.to_owned()))
    else {
        return;
    };
    if let Err(err) = state::upsert_seen(
        sqlite,
        sensor_id,
        kind,
        key,
        first_seen,
        now_secs,
        observed_count,
    )
    .await
    {
        warn!(
            target: "sentinel::behavior",
            "cannot record seen {kind} key {}: {err:#}",
            log_safe_key(key)
        );
        pending_seen.insert(
            (kind.to_owned(), key.to_owned()),
            (first_seen, observed_count),
        );
    }
}

fn extend_pending(
    pending_seen: &mut HashMap<(String, String), (i64, i64)>,
    kind: &str,
    entries: PendingSeen,
) {
    for (key, first_seen, observed_count) in entries {
        pending_seen.insert((kind.to_owned(), key), (first_seen, observed_count));
    }
}

fn observed_count_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_hosts(
    store: &ClickHouseStore,
    sqlite: &SqlitePool,
    sensor_id: &str,
    config: &BehaviorConfig,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    now_secs: i64,
) -> Result<(Vec<Finding>, PendingSeen, usize)> {
    let parts =
        queries::fetch_host_observations(store, sensor_id, window_start, window_end, config)
            .await?;
    let observations = models::merge_host_observations(&parts);
    if !state::has_seen_kind(sqlite, sensor_id, "host").await? {
        let mut entries: PendingSeen = observations
            .iter()
            .map(|obs| {
                (
                    obs.host.to_string(),
                    obs.first_ts.timestamp(),
                    observed_count_i64(obs.observed_flows),
                )
            })
            .collect();
        let count = entries.len();
        entries.push((state::BASELINE_MARKER_KEY.to_owned(), now_secs, 0));
        state::seed_seen_baseline(sqlite, sensor_id, "host", &entries).await?;
        return Ok((Vec::new(), Vec::new(), count));
    }
    let existing = state::load_seen_keys(sqlite, sensor_id, "host").await?;
    let findings = models::new_host_findings(&observations, &existing, window_start, window_end);
    let mut pending = Vec::new();
    for obs in &observations {
        let key = obs.host.to_string();
        let first_seen = obs.first_ts.timestamp();
        let observed = observed_count_i64(obs.observed_flows);
        if existing.contains(&key) {
            state::upsert_seen(
                sqlite, sensor_id, "host", &key, first_seen, now_secs, observed,
            )
            .await?;
        } else {
            pending.push((key, first_seen, observed));
        }
    }
    Ok((findings, pending, 0))
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_services(
    store: &ClickHouseStore,
    sqlite: &SqlitePool,
    sensor_id: &str,
    config: &BehaviorConfig,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    now_secs: i64,
) -> Result<(Vec<Finding>, PendingSeen, usize)> {
    let observations =
        queries::fetch_service_observations(store, sensor_id, window_start, window_end, config)
            .await?;
    let observations = models::merge_service_observations(&observations);
    if !state::has_seen_kind(sqlite, sensor_id, "service").await? {
        let mut entries: PendingSeen = observations
            .iter()
            .map(|obs| {
                (
                    obs.seen_key(),
                    obs.first_ts.timestamp(),
                    observed_count_i64(obs.observed_flows),
                )
            })
            .collect();
        let count = entries.len();
        entries.push((state::BASELINE_MARKER_KEY.to_owned(), now_secs, 0));
        state::seed_seen_baseline(sqlite, sensor_id, "service", &entries).await?;
        return Ok((Vec::new(), Vec::new(), count));
    }
    let existing_raw = state::load_seen_keys(sqlite, sensor_id, "service").await?;
    let existing = models::normalize_service_seen_keys(&existing_raw);
    let findings = models::new_service_findings(&observations, &existing, window_start, window_end);
    let mut pending = Vec::new();
    for obs in &observations {
        let key = obs.seen_key();
        let first_seen = obs.first_ts.timestamp();
        let observed = observed_count_i64(obs.observed_flows);
        if existing.contains(&key) {
            state::upsert_seen(
                sqlite, sensor_id, "service", &key, first_seen, now_secs, observed,
            )
            .await?;
        } else {
            pending.push((key, first_seen, observed));
        }
    }
    Ok((findings, pending, 0))
}

/// Baseline evaluators seed on the first round with a wider query timeout
/// (`queries::seed_timeout_ms`, 3x normal capped at 60s). A failed seed query
/// only logs a warning for that model and retries on the next round, which is
/// `behavior.interval_secs` later (default 300s); no extra state or migration
/// is involved.
#[allow(clippy::too_many_arguments)]
async fn evaluate_new_domain(
    store: &ClickHouseStore,
    sqlite: &SqlitePool,
    sensor_id: &str,
    config: &BehaviorConfig,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    now_secs: i64,
) -> Result<(Vec<Finding>, PendingSeen, usize)> {
    if !state::has_seen_kind(sqlite, sensor_id, "domain").await? {
        let seed_secs = i64::try_from(config.baseline_seed_window_secs).unwrap_or(i64::MAX);
        let seed_start = window_end - ChronoDuration::seconds(seed_secs);
        let rows = queries::fetch_new_domain_seed(store, sensor_id, seed_start, window_end, config)
            .await?;
        let entries = models::new_domain_seed_entries(&rows);
        let count = entries.len();
        if !entries.is_empty() {
            let pending: PendingSeen = entries
                .iter()
                .map(|entry| {
                    (
                        entry.key.clone(),
                        entry.first_ts.timestamp(),
                        observed_count_i64(entry.observed),
                    )
                })
                .collect();
            state::seed_seen_baseline(sqlite, sensor_id, "domain", &pending).await?;
        }
        return Ok((Vec::new(), Vec::new(), count));
    }
    let observations =
        queries::fetch_new_domain_detect(store, sensor_id, window_start, window_end, config)
            .await?;
    let merged = models::merge_new_domain_observations(&observations);
    let keys: Vec<String> = merged.iter().map(|obs| obs.domain.clone()).collect();
    let existing = state::load_existing_seen_keys(sqlite, sensor_id, "domain", &keys).await?;
    let findings = models::new_domain_findings(&merged, &existing, window_start, window_end);
    let mut pending = Vec::new();
    for obs in &merged {
        let first_seen = obs.first_ts.timestamp();
        let observed = observed_count_i64(obs.queries);
        if existing.contains(&obs.domain) {
            state::upsert_seen(
                sqlite,
                sensor_id,
                "domain",
                &obs.domain,
                first_seen,
                now_secs,
                observed,
            )
            .await?;
        } else {
            pending.push((obs.domain.clone(), first_seen, observed));
        }
    }
    Ok((findings, pending, 0))
}

fn enrich_asn_destinations(
    rows: &[models::AsnDestinationObservation],
    enricher: &Enricher,
) -> Vec<models::NewAsnObservation> {
    rows.iter()
        .filter_map(|row| {
            let geo = enricher.geoip().lookup(row.dest_ip);
            if geo.asn == 0 {
                return None;
            }
            Some(models::NewAsnObservation {
                asn: geo.asn,
                org: geo.org,
                country: geo.country,
                dest_ip: row.dest_ip,
                connections: row.connections,
                hosts: row.hosts,
                clients: row.clients.clone(),
                first_ts: row.first_ts,
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_new_asn(
    store: &ClickHouseStore,
    sqlite: &SqlitePool,
    sensor_id: &str,
    config: &BehaviorConfig,
    enricher: &Enricher,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    now_secs: i64,
) -> Result<(Vec<Finding>, PendingSeen, usize)> {
    if !state::has_seen_kind(sqlite, sensor_id, "asn").await? {
        let seed_secs = i64::try_from(config.baseline_seed_window_secs).unwrap_or(i64::MAX);
        let seed_start = window_end - ChronoDuration::seconds(seed_secs);
        let rows =
            queries::fetch_new_asn_seed(store, sensor_id, seed_start, window_end, config).await?;
        let enriched = enrich_asn_destinations(&rows, enricher);
        let entries = models::new_asn_seed_entries(&enriched);
        let count = entries.len();
        // Always record that the seed query ran, even when it produced no
        // entries (for example the window only held single-packet probes with
        // no response). Otherwise the next round would treat the first real
        // responsive ASN as part of the baseline and silently suppress it.
        let mut pending: PendingSeen = entries
            .iter()
            .map(|entry| {
                (
                    entry.key.clone(),
                    entry.first_ts.timestamp(),
                    observed_count_i64(entry.observed),
                )
            })
            .collect();
        pending.push((state::BASELINE_MARKER_KEY.to_owned(), now_secs, 0));
        state::seed_seen_baseline(sqlite, sensor_id, "asn", &pending).await?;
        return Ok((Vec::new(), Vec::new(), count));
    }
    let rows =
        queries::fetch_new_asn_detect(store, sensor_id, window_start, window_end, config).await?;
    let enriched = enrich_asn_destinations(&rows, enricher);
    let merged = models::merge_new_asn_observations(&enriched);
    let keys: Vec<String> = merged.iter().map(|obs| obs.key.clone()).collect();
    let existing = state::load_existing_seen_keys(sqlite, sensor_id, "asn", &keys).await?;
    let findings = models::new_asn_findings(&enriched, &existing, window_start, window_end);
    let mut pending = Vec::new();
    for obs in &merged {
        let first_seen = obs.first_ts.timestamp();
        let observed = observed_count_i64(obs.connections);
        if existing.contains(&obs.key) {
            state::upsert_seen(
                sqlite, sensor_id, "asn", &obs.key, first_seen, now_secs, observed,
            )
            .await?;
        } else {
            pending.push((obs.key.clone(), first_seen, observed));
        }
    }
    Ok((findings, pending, 0))
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_new_fingerprint(
    store: &ClickHouseStore,
    sqlite: &SqlitePool,
    sensor_id: &str,
    config: &BehaviorConfig,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    now_secs: i64,
) -> Result<(Vec<Finding>, PendingSeen, usize)> {
    if !state::has_seen_kind(sqlite, sensor_id, "fingerprint").await? {
        let seed_secs = i64::try_from(config.baseline_seed_window_secs).unwrap_or(i64::MAX);
        let seed_start = window_end - ChronoDuration::seconds(seed_secs);
        let rows =
            queries::fetch_new_fingerprint_seed(store, sensor_id, seed_start, window_end, config)
                .await?;
        let entries = models::new_fingerprint_seed_entries(&rows);
        let count = entries.len();
        if !entries.is_empty() {
            let pending: PendingSeen = entries
                .iter()
                .map(|entry| {
                    (
                        entry.key.clone(),
                        entry.first_ts.timestamp(),
                        observed_count_i64(entry.observed),
                    )
                })
                .collect();
            state::seed_seen_baseline(sqlite, sensor_id, "fingerprint", &pending).await?;
        }
        return Ok((Vec::new(), Vec::new(), count));
    }
    let observations =
        queries::fetch_new_fingerprint_detect(store, sensor_id, window_start, window_end, config)
            .await?;
    let merged = models::merge_new_fingerprint_observations(&observations);
    let keys: Vec<String> = merged
        .iter()
        .filter_map(|obs| {
            models::fingerprint_identity(&obs.ja3, &obs.ja4).map(|identity| identity.key)
        })
        .collect();
    let existing = state::load_existing_seen_keys(sqlite, sensor_id, "fingerprint", &keys).await?;
    let findings = models::new_fingerprint_findings(&merged, &existing, window_start, window_end);
    let mut pending = Vec::new();
    for obs in &merged {
        let Some(identity) = models::fingerprint_identity(&obs.ja3, &obs.ja4) else {
            continue;
        };
        let first_seen = obs.first_ts.timestamp();
        let observed = observed_count_i64(obs.connections);
        if existing.contains(&identity.key) {
            state::upsert_seen(
                sqlite,
                sensor_id,
                "fingerprint",
                &identity.key,
                first_seen,
                now_secs,
                observed,
            )
            .await?;
        } else {
            pending.push((identity.key, first_seen, observed));
        }
    }
    Ok((findings, pending, 0))
}

/// Stable per-finding hash used as `flow_id` in [`ingest::alert_id`] so two
/// findings of the same model in the same round (same timestamp) still get
/// distinct `alert_id`s. `AlertRow.flow_id` remains `0`.
fn dedup_hash(model: &str, dedup_key: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(model.as_bytes());
    hasher.update([0u8]);
    hasher.update(dedup_key.as_bytes());
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first).max(1)
}

/// Recursively bound strings and array lengths in evidence before writing
/// `raw`. Findings already produce bounded values; this is defense in depth so
/// an unforeseen long field cannot inflate alert rows or SQLite keys.
fn sanitize_evidence(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(models::truncate_chars(
            text,
            models::MAX_EVIDENCE_STRING_CHARS,
        )),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .take(models::MAX_EVIDENCE_ARRAY_ITEMS)
                .map(sanitize_evidence)
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| {
                    (
                        models::truncate_chars(key, MAX_EVIDENCE_KEY_CHARS),
                        sanitize_evidence(item),
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn build_alert_row(
    finding: &Finding,
    sensor_id: &str,
    ts: DateTime<Utc>,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    enricher: Option<&Enricher>,
) -> AlertRow {
    let mut enrichment = enricher
        .map(|enricher| enricher.enrich_pair(Some(finding.src_ip), Some(finding.dest_ip)))
        .unwrap_or_default();
    enrichment.rule_source = RULE_SOURCE.to_owned();
    enrichment.rule_direction = RULE_DIRECTION.to_owned();
    enrichment.pcap_ref.clear();

    let confidence = finding.confidence();
    let summary = models::truncate_chars(&finding.summary, models::MAX_SUMMARY_CHARS);
    let evidence = sanitize_evidence(&finding.evidence);
    let dedup_key = models::truncate_chars(&finding.dedup_key, models::MAX_STATE_KEY_CHARS);
    let mut raw_value = serde_json::json!({
        "event_type": finding.event_type,
        "behavior": {
            "model": finding.model,
            "model_name": finding.model_name,
            "confidence": confidence,
            "score": finding.score,
            "summary": &summary,
            "window_start": rfc3339(window_start),
            "window_end": rfc3339(window_end),
            "evidence": &evidence,
        },
    });
    let mut raw = serde_json::to_string(&raw_value).unwrap_or_else(|_| {
        format!(
            "{{\"event_type\":\"{}\",\"behavior\":{{}}}}",
            finding.event_type
        )
    });
    if raw.len() > MAX_BEHAVIOR_RAW_BYTES {
        raw_value = serde_json::json!({
            "event_type": finding.event_type,
            "behavior": {
                "model": finding.model,
                "model_name": finding.model_name,
                "confidence": confidence,
                "score": finding.score,
                "summary": models::truncate_chars(&summary, 256),
                "window_start": rfc3339(window_start),
                "window_end": rfc3339(window_end),
                "evidence": {"truncated": true},
            },
        });
        raw = serde_json::to_string(&raw_value).unwrap_or_else(|_| {
            format!(
                "{{\"event_type\":\"{}\",\"behavior\":{{}}}}",
                finding.event_type
            )
        });
    }
    let alert_id = ingest::alert_id(
        sensor_id,
        dedup_hash(finding.model, &dedup_key),
        finding.signature_id,
        ts,
    );

    AlertRow {
        ts,
        sensor_id: sensor_id.to_owned(),
        alert_id,
        flow_id: 0,
        community_id: String::new(),
        src_ip: ingest::ip_bytes(Some(finding.src_ip)),
        src_port: finding.src_port,
        dest_ip: ingest::ip_bytes(Some(finding.dest_ip)),
        dest_port: finding.dest_port,
        proto: models::normalize_proto(&finding.proto),
        app_proto: finding.app_proto.clone(),
        signature_id: finding.signature_id,
        signature: models::signature_text(finding.signature_id).to_owned(),
        category: CATEGORY.to_owned(),
        severity: finding.severity(),
        action: ACTION.to_owned(),
        event_type: finding.event_type.to_owned(),
        attack_target: String::new(),
        tags: vec![CATEGORY.to_owned(), finding.model_name.to_owned()],
        cve: Vec::new(),
        confidence: format!("{confidence:.2}"),
        signature_severity: String::new(),
        mitre_tactic_id: String::new(),
        mitre_tactic_name: String::new(),
        mitre_technique_id: String::new(),
        mitre_technique_name: String::new(),
        rule_source: enrichment.rule_source,
        rule_direction: enrichment.rule_direction,
        src_asset: enrichment.src_asset,
        dst_asset: enrichment.dst_asset,
        asset_group: enrichment.asset_group,
        criticality: enrichment.criticality,
        src_country: enrichment.src_country,
        src_asn: enrichment.src_asn,
        src_org: enrichment.src_org,
        dst_country: enrichment.dst_country,
        dst_asn: enrichment.dst_asn,
        dst_org: enrichment.dst_org,
        pcap_ref: enrichment.pcap_ref,
        raw,
    }
}

/// Background task started by `sentinel serve` when `behavior.enabled`.
///
/// The first wait is a full interval; later ticks use
/// [`MissedTickBehavior::Delay`]. Each round refreshes enrichment, runs
/// [`run_round`], logs errors and continues. Shutdown is cooperative through
/// `stop_rx`; `server.rs` also aborts the task if it does not stop in time.
pub async fn supervise(
    config: Arc<Config>,
    store: Arc<ClickHouseStore>,
    sqlite: SqlitePool,
    geoip: Arc<GeoIpStore>,
    sender: mpsc::Sender<TableRow>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let behavior = config.behavior.clone();
    let sensor_id = config.sensor.id.clone();
    let enricher = Enricher::load_with_geoip(&config, geoip).await;
    let interval_secs = behavior.interval_secs.max(1);
    let mut ticker = interval(Duration::from_secs(interval_secs));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Consume the immediate first tick so the first round runs after one
    // full interval.
    ticker.tick().await;

    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                enricher.refresh().await;
                let now = Utc::now();
                match run_round(
                    &store,
                    &sqlite,
                    &sensor_id,
                    &behavior,
                    Some(&enricher),
                    &sender,
                    now,
                ).await {
                    Ok(outcome) => {
                        if outcome.emitted > 0
                            || outcome.baseline_hosts > 0
                            || outcome.baseline_services > 0
                            || outcome.baseline_domains > 0
                            || outcome.baseline_asns > 0
                            || outcome.baseline_fingerprints > 0
                        {
                            info!(
                                target: "sentinel::behavior",
                                "behavior round: {} alert(s) emitted, {} skipped (cooldown), {} deferred, {} host / {} service / {} domain / {} ASN / {} fingerprint baseline key(s)",
                                outcome.emitted,
                                outcome.skipped_cooldown,
                                outcome.deferred,
                                outcome.baseline_hosts,
                                outcome.baseline_services,
                                outcome.baseline_domains,
                                outcome.baseline_asns,
                                outcome.baseline_fingerprints
                            );
                        }
                    }
                    Err(err) => warn!(
                        target: "sentinel::behavior",
                        "behavior detection round failed: {err:#}"
                    ),
                }
            }
        }
    }
    debug!(target: "sentinel::behavior", "behavior detection task stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dns_source_scope_falls_back_when_asset_table_is_missing() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        let scope = load_dns_source_scope(store.pool()).await;
        assert!(scope.asset_ranges().is_empty());
        assert!(scope.allows_source("10.0.0.5".parse().unwrap()));
        assert!(!scope.allows_source("203.0.113.50".parse().unwrap()));
    }

    #[tokio::test]
    async fn dns_source_scope_loads_asset_networks_and_caps_merged_ranges() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        sqlx::query("CREATE TABLE asset_networks (cidr TEXT NOT NULL)")
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("INSERT INTO asset_networks (cidr) VALUES ('203.0.113.0/24')")
            .execute(store.pool())
            .await
            .unwrap();
        let scope = load_dns_source_scope(store.pool()).await;
        assert_eq!(scope.asset_ranges().len(), 1);
        assert!(scope.allows_source("203.0.113.50".parse().unwrap()));
        assert!(!scope.allows_source("223.5.5.5".parse().unwrap()));

        sqlx::query("DELETE FROM asset_networks")
            .execute(store.pool())
            .await
            .unwrap();
        for index in 0..=models::MAX_DNS_ASSET_RANGES {
            let cidr = format!("2001:db8:{index:x}::1");
            sqlx::query("INSERT INTO asset_networks (cidr) VALUES (?)")
                .bind(cidr)
                .execute(store.pool())
                .await
                .unwrap();
        }
        let capped = load_dns_source_scope(store.pool()).await;
        assert!(capped.asset_ranges().is_empty());
        assert!(capped.allows_source("10.0.0.5".parse().unwrap()));
        assert!(!capped.allows_source("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn score_maps_to_allowed_severity_band() {
        assert_eq!(severity_for_score(0), 4);
        assert_eq!(severity_for_score(69), 4);
        assert_eq!(severity_for_score(70), 3);
        assert_eq!(severity_for_score(84), 3);
        assert_eq!(severity_for_score(85), 2);
        assert_eq!(severity_for_score(100), 2);
        assert_eq!(confidence_for_score(86), 0.86);
    }

    #[test]
    fn scan_cooldown_uses_24h_floor_while_other_models_follow_config() {
        let short = BehaviorConfig {
            cooldown_secs: 300,
            ..Default::default()
        };
        assert_eq!(cooldown_secs_for("scan", &short), 86_400);
        assert_eq!(cooldown_secs_for("beacon", &short), 300);
        assert_eq!(cooldown_secs_for("dns_tunnel", &short), 300);
        let long = BehaviorConfig {
            cooldown_secs: 200_000,
            ..Default::default()
        };
        assert_eq!(cooldown_secs_for("scan", &long), 200_000);
        assert_eq!(cooldown_secs_for("mining", &long), 200_000);
        assert_eq!(models::SCAN_COOLDOWN_SECS, 86_400);
    }

    #[test]
    fn dedup_hash_is_stable_and_distinct() {
        let a = dedup_hash("beacon", "10.0.0.1>10.0.0.2:443/tcp");
        let b = dedup_hash("beacon", "10.0.0.1>10.0.0.2:443/tcp");
        let c = dedup_hash("beacon", "10.0.0.1>10.0.0.2:443/udp");
        let d = dedup_hash("scan", "10.0.0.1>10.0.0.2:443/tcp");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert_ne!(a, 0);
    }

    #[test]
    fn round_helpers_sanitize_non_finite_values() {
        assert_eq!(round2(1.2345), 1.23);
        assert_eq!(round3(1.23456), 1.235);
        assert_eq!(round2(f64::NAN), 0.0);
        assert_eq!(round3(f64::INFINITY), 0.0);
    }

    fn sample_finding(summary: String, evidence: Value) -> Finding {
        Finding {
            model: "beacon",
            model_name: NAME_BEACON,
            signature_id: SIG_BEACON,
            event_type: EVENT_TYPE,
            score: 80,
            summary,
            src_ip: "10.0.0.1".parse().unwrap(),
            src_port: 0,
            dest_ip: "10.0.0.2".parse().unwrap(),
            dest_port: 443,
            proto: "  ".to_owned(),
            app_proto: String::new(),
            evidence,
            dedup_key: "k".repeat(2_000),
            flow_tuple: None,
        }
    }

    #[test]
    fn built_alert_row_bounds_strings_and_fills_safe_proto() {
        let now = Utc::now();
        let finding = sample_finding(
            "摘".repeat(2_000),
            serde_json::json!({
                "reason": "x".repeat(2_000),
                "items": (0..100).map(|index| format!("item-{index}")).collect::<Vec<_>>(),
            }),
        );
        let row = build_alert_row(&finding, "sensor-test", now, now, now, None);
        assert_eq!(row.proto, models::SAFE_PROTO_FALLBACK);
        assert!(!row.proto.trim().is_empty());
        assert!(row.proto.len() <= models::MAX_PROTO_BYTES);
        let raw: Value = serde_json::from_str(&row.raw).unwrap();
        let behavior = &raw["behavior"];
        let summary = behavior["summary"].as_str().unwrap();
        assert_eq!(summary.chars().count(), models::MAX_SUMMARY_CHARS);
        let reason = behavior["evidence"]["reason"].as_str().unwrap();
        assert_eq!(reason.chars().count(), models::MAX_EVIDENCE_STRING_CHARS);
        let items = behavior["evidence"]["items"].as_array().unwrap();
        assert_eq!(items.len(), models::MAX_EVIDENCE_ARRAY_ITEMS);
        assert!(row.raw.len() <= MAX_BEHAVIOR_RAW_BYTES);
    }

    #[tokio::test]
    async fn repair_pending_seen_writes_a_missing_key_on_cooldown_skip() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let mut pending = HashMap::new();
        pending.insert(("host".to_owned(), "10.0.0.9".to_owned()), (100, 3));
        repair_pending_seen(
            store.pool(),
            "sensor",
            "host",
            "10.0.0.9",
            &mut pending,
            200,
        )
        .await;
        assert!(pending.is_empty());
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_seen \
             WHERE sensor_id = 'sensor' AND kind = 'host' AND seen_key = '10.0.0.9'",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn repair_pending_seen_records_new_baseline_kinds() {
        let store = crate::store::SqliteStore::connect_in_memory()
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let mut pending = HashMap::new();
        pending.insert(
            ("domain".to_owned(), "new.example.com".to_owned()),
            (100, 2),
        );
        pending.insert(("asn".to_owned(), "asn:64501".to_owned()), (100, 3));
        pending.insert(
            ("fingerprint".to_owned(), "ja4:abc123".to_owned()),
            (100, 4),
        );
        for (kind, key) in [
            ("domain", "new.example.com"),
            ("asn", "asn:64501"),
            ("fingerprint", "ja4:abc123"),
        ] {
            repair_pending_seen(store.pool(), "sensor", kind, key, &mut pending, 200).await;
        }
        assert!(pending.is_empty());
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM behavior_seen WHERE sensor_id = 'sensor' \
             AND ((kind = 'domain' AND seen_key = 'new.example.com') \
               OR (kind = 'asn' AND seen_key = 'asn:64501') \
               OR (kind = 'fingerprint' AND seen_key = 'ja4:abc123'))",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(count, 3);
    }

    #[test]
    fn log_safe_key_escapes_controls_and_truncates() {
        let escaped = log_safe_key("bad\nkey\t\u{1b}[31m");
        assert!(!escaped.contains('\n'));
        assert!(!escaped.contains('\t'));
        assert!(!escaped.contains('\u{1b}'));
        assert!(escaped.contains("\\n"));
        let long = format!("k{}", "x".repeat(1_000));
        let bounded = log_safe_key(&long);
        assert_eq!(bounded.chars().count(), LOG_KEY_MAX_CHARS);
    }

    #[test]
    fn built_alert_row_uses_the_finding_event_type_in_raw_and_row() {
        let now = Utc::now();
        let mut finding = sample_finding(
            "summary".to_owned(),
            serde_json::json!({"domain": "x.example.com"}),
        );
        assert_eq!(finding.event_type, EVENT_TYPE);
        let row = build_alert_row(&finding, "sensor-test", now, now, now, None);
        assert_eq!(row.event_type, "behavior");
        let raw: Value = serde_json::from_str(&row.raw).unwrap();
        assert_eq!(raw["event_type"], "behavior");

        finding.event_type = EVENT_TYPE_EXFIL;
        finding.signature_id = SIG_EXFIL;
        let row = build_alert_row(&finding, "sensor-test", now, now, now, None);
        assert_eq!(row.event_type, "behavior_exfil");
        let raw: Value = serde_json::from_str(&row.raw).unwrap();
        assert_eq!(raw["event_type"], "behavior_exfil");
        assert_eq!(raw["behavior"]["model"], "beacon");
    }

    #[test]
    fn model_order_and_seen_kind_cover_the_new_models() {
        assert!(model_order("new_host") < model_order("new_domain"));
        assert!(model_order("new_domain") < model_order("new_asn"));
        assert!(model_order("new_asn") < model_order("new_fingerprint"));
        assert!(model_order("new_fingerprint") < model_order("self_signed"));
        assert!(model_order("self_signed") < model_order("exfil"));
        assert!(model_order("exfil") < model_order("unknown"));
        assert_eq!(seen_kind_for_model("new_domain"), Some("domain"));
        assert_eq!(seen_kind_for_model("new_asn"), Some("asn"));
        assert_eq!(seen_kind_for_model("new_fingerprint"), Some("fingerprint"));
        assert_eq!(seen_kind_for_model("self_signed"), None);
        assert_eq!(seen_kind_for_model("exfil"), None);
        assert_eq!(seen_kind_for_model("new_host"), Some("host"));
        assert_eq!(seen_kind_for_model("new_service"), Some("service"));
    }

    #[test]
    fn built_alert_row_falls_back_when_raw_would_exceed_budget() {
        let now = Utc::now();
        let mut map = serde_json::Map::new();
        for index in 0..300 {
            map.insert(format!("key-{index}"), Value::String("v".repeat(255)));
        }
        let finding = sample_finding("summary".to_owned(), Value::Object(map));
        let row = build_alert_row(&finding, "sensor-test", now, now, now, None);
        assert!(row.raw.len() <= MAX_BEHAVIOR_RAW_BYTES);
        let raw: Value = serde_json::from_str(&row.raw).unwrap();
        assert_eq!(raw["behavior"]["evidence"]["truncated"], true);
        assert_eq!(raw["behavior"]["model"], "beacon");
    }
}
