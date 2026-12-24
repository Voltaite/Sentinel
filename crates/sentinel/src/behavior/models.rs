//! Pure behavior detection models.
//!
//! Each model takes the aggregated observations fetched from ClickHouse (or
//! supplied by unit tests), applies the configured thresholds, computes an
//! explainable score and returns [`Finding`] values. No database or network
//! access happens here, which keeps every heuristic unit-testable.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};

use crate::config::BehaviorConfig;

use super::{
    CATEGORY, NAME_BEACON, NAME_DNS_TUNNEL, NAME_MINING, NAME_NEW_HOST, NAME_NEW_SERVICE,
    NAME_SCAN, RULE_SOURCE, SIG_BEACON, SIG_DNS_TUNNEL, SIG_MINING, SIG_NEW_HOST, SIG_NEW_SERVICE,
    SIG_SCAN, confidence_for_score, round2, round3, severity_for_score,
};

/// Maximum candidates returned by one model in a round.
pub const MAX_CANDIDATES_PER_MODEL: usize = 100;
/// Beacon interval lower bound, in seconds.
pub const BEACON_MIN_INTERVAL_SECS: f64 = 5.0;
/// Beacon interval upper bound, in seconds.
pub const BEACON_MAX_INTERVAL_SECS: f64 = 1_800.0;
/// Minimum beacon observation duration, in seconds.
pub const BEACON_MIN_DURATION_SECS: f64 = 60.0;
/// Cap on flows per beacon candidate; larger groups are high-volume services
/// and are skipped to keep the heuristic conservative.
pub const BEACON_MAX_CONNECTIONS: u64 = 500;

/// DNS tunnel: subdomain length that counts as unusually long.
pub const DNS_LONG_SUBDOMAIN_LEN: usize = 40;
/// DNS tunnel: label depth that counts as unusually deep.
pub const DNS_DEEP_LABEL_DEPTH: usize = 5;

/// Mining flow periodicity: maximum jitter (stddev/mean).
pub const MINING_MAX_JITTER: f64 = 0.35;
/// Mining flow: maximum median bytes per flow for fixed-share traffic.
pub const MINING_MAX_MEDIAN_BYTES: f64 = 1_024.0;
/// Mining flow: maximum coefficient of variation of per-flow bytes.
pub const MINING_MAX_BYTE_CV: f64 = 0.5;

/// Common mining pool / stratum destination ports. Generic web ports
/// (80/443/8080) are intentionally excluded.
pub const MINING_POOL_PORTS: &[u16] = &[
    3333, 3332, 3357, 4444, 5555, 7777, 8332, 8333, 9999, 14444, 45560, 45700, 45701,
];

/// Destination ports excluded from the periodic beacon/mining models because
/// they carry standard periodic infrastructure traffic. Port 0 is the
/// no-port sentinel already excluded before. Must stay in sync with
/// `queries.rs` (`periodic_dest_port_exclusion_sql`).
pub const PERIODIC_EXCLUDED_DEST_PORTS: &[u16] = &[
    0,    // invalid/no destination port (existing exclusion)
    53,   // DNS
    67,   // DHCPv4 server
    68,   // DHCPv4 client
    123,  // NTP
    137,  // NetBIOS name service
    138,  // NetBIOS datagram service
    161,  // SNMP queries
    162,  // SNMP traps
    500,  // IKE
    546,  // DHCPv6 client
    547,  // DHCPv6 server
    1900, // SSDP / UPnP discovery
    3702, // WS-Discovery
    4500, // IKE NAT-T
    5353, // mDNS
    5355, // LLMNR
];

/// Transport protocols excluded from the periodic beacon/mining models
/// (ICMP and ICMPv6/NDP variants, matched case-insensitively after trimming).
/// Must stay in sync with `queries.rs` (`periodic_proto_exclusion_sql`).
pub const PERIODIC_EXCLUDED_PROTOCOLS: &[&str] = &[
    "icmp",
    "icmpv4",
    "icmpv6",
    "icmp6",
    "ipv4-icmp",
    "ipv6-icmp",
];

/// Strong mining-related label keywords. These are enough for a domain-only
/// finding when the query/connection volume also meets the threshold.
pub const MINING_STRONG_KEYWORDS: &[&str] = &[
    "stratum",
    "minergate",
    "nicehash",
    "monero",
    "supportxmr",
    "nanopool",
    "ethermine",
    "2miners",
    "f2pool",
    "antpool",
    "viabtc",
    "hashvault",
    "miningpool",
    "coinmine",
    "cryptonight",
    "xmrig",
];

/// Weak mining keywords that only contribute when flow evidence exists.
pub const MINING_WEAK_LABELS: &[&str] = &["pool", "mining", "miner", "xmr"];

/// Maximum domain/query/hostname length accepted by the models (characters).
pub const MAX_DOMAIN_CHARS: usize = 255;
/// Maximum length of one string written into evidence (characters).
pub const MAX_EVIDENCE_STRING_CHARS: usize = 255;
/// Maximum length of a behavior summary written into `raw` (characters).
pub const MAX_SUMMARY_CHARS: usize = 512;
/// Maximum length of a dedup/cooldown/seen key persisted in SQLite.
pub const MAX_STATE_KEY_CHARS: usize = 512;
/// Maximum number of items retained in one evidence array.
pub const MAX_EVIDENCE_ARRAY_ITEMS: usize = 16;
/// Safe non-empty protocol sentinel for findings without a transport protocol.
pub const SAFE_PROTO_FALLBACK: &str = "ip";
/// Maximum UTF-8 bytes for a protocol value (matches the group API limit).
pub const MAX_PROTO_BYTES: usize = 64;

/// Multi-label public suffixes used by [`normalize_domain`].
const MULTI_PART_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.au", "net.au", "org.au", "com.hk", "com.tw", "co.jp", "co.kr", "com.br", "com.sg",
    "com.my", "com.tr", "com.mx",
];

/// One detection finding before it is turned into an `alerts` row.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    /// Stable model identifier stored in `raw.behavior.model`.
    pub model: &'static str,
    /// Chinese model name stored in `raw.behavior.model_name` and tags.
    pub model_name: &'static str,
    /// Fixed behavior signature id.
    pub signature_id: u32,
    /// 0..=100 score; also drives severity and confidence.
    pub score: u8,
    /// Chinese one-line summary including key metrics.
    pub summary: String,
    /// Source address.
    pub src_ip: IpAddr,
    /// Source port (0 when the model has none).
    pub src_port: u16,
    /// Destination address.
    pub dest_ip: IpAddr,
    /// Destination port (0 when the model has none).
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Stable snake_case evidence object.
    pub evidence: Value,
    /// Key used for cooldown and intra-round deduplication.
    pub dedup_key: String,
    /// Flow tuple for cross-model duplicate suppression.
    pub flow_tuple: Option<FlowTuple>,
}

impl Finding {
    /// Confidence in 0..=1 derived from the score.
    #[must_use]
    pub fn confidence(&self) -> f64 {
        confidence_for_score(self.score)
    }

    /// Severity 2/3/4 derived from the score.
    #[must_use]
    pub fn severity(&self) -> u8 {
        severity_for_score(self.score)
    }
}

/// `(src, dst, dst_port, proto)`.
pub type FlowTuple = (IpAddr, IpAddr, u16, String);

/// Timestamp in RFC 3339 UTC with millisecond precision.
#[must_use]
pub fn rfc3339(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Truncate `input` to at most `max_chars` Unicode scalar values on a valid
/// UTF-8 boundary.
#[must_use]
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    match input.char_indices().nth(max_chars) {
        Some((byte_index, _)) => input[..byte_index].to_owned(),
        None => input.to_owned(),
    }
}

/// Truncate `input` to at most `max_bytes` UTF-8 bytes without splitting a
/// multi-byte character.
#[must_use]
pub fn truncate_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

/// Normalize a transport protocol for alerts and group keys: trim, truncate
/// to the group API limit while preserving its original case (`TCP`, `UDP`),
/// and fall back to [`SAFE_PROTO_FALLBACK`] when empty so grouped-alert APIs
/// never see an empty `proto`.
#[must_use]
pub fn normalize_proto(proto: &str) -> String {
    let normalized = truncate_bytes(proto.trim(), MAX_PROTO_BYTES);
    if normalized.is_empty() {
        SAFE_PROTO_FALLBACK.to_owned()
    } else {
        normalized
    }
}

// --- shared stat helpers --------------------------------------------------

/// Interval statistics for periodic connections.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct IntervalStats {
    /// Median interval in seconds.
    pub median_secs: f64,
    /// Mean interval in seconds.
    pub mean_secs: f64,
    /// Population standard deviation in seconds.
    pub stddev_secs: f64,
    /// `stddev / mean` (0.0 when mean is 0).
    pub jitter: f64,
    /// Number of positive intervals used.
    pub intervals: usize,
}

/// Compute median, mean, population standard deviation and jitter
/// (`stddev / mean`) of positive intervals between sorted timestamps.
#[must_use]
pub fn interval_stats(times_millis: &[i64]) -> Option<IntervalStats> {
    let mut times = times_millis.to_vec();
    times.sort_unstable();
    times.dedup();
    if times.len() < 2 {
        return None;
    }
    let mut intervals: Vec<f64> = Vec::with_capacity(times.len() - 1);
    for pair in times.windows(2) {
        let delta_ms = pair[1] - pair[0];
        if delta_ms > 0 {
            intervals.push(delta_ms as f64 / 1_000.0);
        }
    }
    if intervals.is_empty() {
        return None;
    }
    intervals.sort_by(|a, b| a.total_cmp(b));
    let median = if intervals.len().is_multiple_of(2) {
        let mid = intervals.len() / 2;
        (intervals[mid - 1] + intervals[mid]) / 2.0
    } else {
        intervals[intervals.len() / 2]
    };
    let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
    let variance = intervals
        .iter()
        .map(|value| (value - mean).powi(2))
        .sum::<f64>()
        / intervals.len() as f64;
    let stddev = variance.sqrt();
    let jitter = if mean > 0.0 { stddev / mean } else { 0.0 };
    Some(IntervalStats {
        median_secs: median,
        mean_secs: mean,
        stddev_secs: stddev,
        jitter,
        intervals: intervals.len(),
    })
}

/// Median of `values`; `0.0` for an empty slice.
#[must_use]
pub fn median(values: &[u64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        (sorted[mid - 1] as f64 + sorted[mid] as f64) / 2.0
    } else {
        sorted[mid] as f64
    }
}

/// Coefficient of variation (`stddev / mean`) of `values`; `None` when the
/// slice is too short or its mean is zero.
#[must_use]
pub fn coefficient_of_variation(values: &[u64]) -> Option<f64> {
    if values.len() < 2 {
        return None;
    }
    let mean = values.iter().map(|value| *value as f64).sum::<f64>() / values.len() as f64;
    if mean <= 0.0 {
        return None;
    }
    let variance = values
        .iter()
        .map(|value| (*value as f64 - mean).powi(2))
        .sum::<f64>()
        / values.len() as f64;
    Some(variance.sqrt() / mean)
}

// --- internal address classification -------------------------------------

/// Whether `ip` is an internal/private address: RFC 1918 (`10/8`,
/// `172.16/12`, `192.168/16`), carrier-grade NAT `100.64/10`, IPv6 ULA
/// `fc00::/7` or IPv6 link-local `fe80::/10`. IPv4-mapped IPv6 is folded to
/// its IPv4 form first.
#[must_use]
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match crate::enrich::asset::canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let ula = octets[0] & 0xfe == 0xfc;
            let link_local = octets[0] == 0xfe && octets[1] & 0xc0 == 0x80;
            ula || link_local
        }
    }
}

/// Whether `ip` must be excluded as a source/destination of the periodic
/// beacon/mining models: unspecified (`0.0.0.0`/`::`), link-local
/// (`169.254/16`, `fe80::/10`), multicast (`224/4`, `ff00::/8`) or IPv4
/// broadcast (`255.255.255.255`). IPv4-mapped IPv6 is folded to IPv4 first.
/// [`is_internal_ip`] is intentionally unchanged: discovery still treats
/// link-local addresses as internal.
#[must_use]
pub fn is_excluded_periodic_address(ip: IpAddr) -> bool {
    match crate::enrich::asset::canonical_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let link_local = octets[0] == 0xfe && octets[1] & 0xc0 == 0x80;
            let multicast = octets[0] == 0xff;
            v6.is_unspecified() || link_local || multicast
        }
    }
}

/// Whether a destination port is excluded from periodic beacon/mining
/// analysis (standard periodic infrastructure services and the port-0
/// sentinel).
#[must_use]
pub fn is_excluded_periodic_dest_port(port: u16) -> bool {
    PERIODIC_EXCLUDED_DEST_PORTS.contains(&port)
}

/// Whether a transport protocol is an ICMP/ICMPv6 variant excluded from
/// periodic beacon/mining analysis.
#[must_use]
pub fn is_excluded_periodic_proto(proto: &str) -> bool {
    let normalized = proto.trim().to_ascii_lowercase();
    PERIODIC_EXCLUDED_PROTOCOLS.contains(&normalized.as_str())
}

/// Whether an application protocol is DNS, excluded from periodic
/// beacon/mining flow analysis.
#[must_use]
pub fn is_excluded_periodic_app_proto(app_proto: &str) -> bool {
    app_proto.trim().eq_ignore_ascii_case("dns")
}

/// Shared entry predicate for beacon/mining flow observations. The SQL
/// WHERE clauses in `queries.rs` mirror these classifications; keep both in
/// sync with the constants above.
#[must_use]
pub fn is_excluded_periodic_flow(
    src_ip: IpAddr,
    dest_ip: IpAddr,
    dest_port: u16,
    proto: &str,
    app_proto: &str,
) -> bool {
    is_excluded_periodic_address(src_ip)
        || is_excluded_periodic_address(dest_ip)
        || is_excluded_periodic_dest_port(dest_port)
        || is_excluded_periodic_proto(proto)
        || is_excluded_periodic_app_proto(app_proto)
}

// --- beacon model ---------------------------------------------------------

/// Aggregated flow observations for one `(src, dst, dst_port, proto)` group.
#[derive(Debug, Clone)]
pub struct BeaconObservation {
    /// Source address.
    pub src_ip: IpAddr,
    /// Destination address.
    pub dest_ip: IpAddr,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Flow timestamps in Unix milliseconds.
    pub times_millis: Vec<i64>,
    /// Number of flows in the group.
    pub connections: u64,
    /// Total bytes sent by the source.
    pub bytes_toserver: u64,
    /// Total bytes sent by the destination.
    pub bytes_toclient: u64,
}

/// Score a beacon finding from connection count, jitter and duration.
#[must_use]
pub fn beacon_score(
    connections: u64,
    min_connections: u64,
    jitter: f64,
    max_jitter: f64,
    duration_secs: f64,
) -> u8 {
    let ratio = if min_connections == 0 {
        1.0
    } else {
        connections as f64 / min_connections as f64
    };
    let count_component = ratio.min(2.0) * 15.0;
    let regularity = if max_jitter > 0.0 {
        (1.0 - jitter / max_jitter).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let regularity_component = regularity * 25.0;
    let duration_component = (duration_secs / 600.0).clamp(0.0, 1.0) * 15.0;
    (25.0 + count_component + regularity_component + duration_component)
        .round()
        .clamp(0.0, 100.0) as u8
}

/// Analyze one beacon candidate.
#[must_use]
pub fn analyze_beacon(obs: &BeaconObservation, config: &BehaviorConfig) -> Option<Finding> {
    if is_excluded_periodic_flow(
        obs.src_ip,
        obs.dest_ip,
        obs.dest_port,
        &obs.proto,
        &obs.app_proto,
    ) {
        return None;
    }
    let min_connections = u64::from(config.beacon_min_connections);
    if obs.connections < min_connections {
        return None;
    }
    let mut times = obs.times_millis.clone();
    times.sort_unstable();
    let duration_secs = if times.len() >= 2 {
        (times[times.len() - 1] - times[0]) as f64 / 1_000.0
    } else {
        0.0
    };
    if duration_secs < BEACON_MIN_DURATION_SECS {
        return None;
    }
    let stats = interval_stats(&obs.times_millis)?;
    if !(BEACON_MIN_INTERVAL_SECS..=BEACON_MAX_INTERVAL_SECS).contains(&stats.median_secs) {
        return None;
    }
    if !stats.jitter.is_finite() || stats.jitter > config.beacon_max_jitter {
        return None;
    }
    let score = beacon_score(
        obs.connections,
        min_connections,
        stats.jitter,
        config.beacon_max_jitter,
        duration_secs,
    );
    let summary = format!(
        "{} → {}:{} 在 {:.0} 秒内出现 {} 次周期性连接，间隔中位数 {:.1} 秒，抖动 {:.2}",
        obs.src_ip,
        obs.dest_ip,
        obs.dest_port,
        duration_secs,
        obs.connections,
        stats.median_secs,
        stats.jitter
    );
    let evidence = json!({
        "connections": obs.connections,
        "duration_secs": round3(duration_secs),
        "interval_median_secs": round3(stats.median_secs),
        "interval_stddev_secs": round3(stats.stddev_secs),
        "jitter": round3(stats.jitter),
        "bytes_toserver": obs.bytes_toserver,
        "bytes_toclient": obs.bytes_toclient,
    });
    let proto = normalize_proto(&obs.proto);
    let dedup_key = format!("{}>{}:{}/{}", obs.src_ip, obs.dest_ip, obs.dest_port, proto);
    Some(Finding {
        model: "beacon",
        model_name: NAME_BEACON,
        signature_id: SIG_BEACON,
        score,
        summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
        src_ip: obs.src_ip,
        src_port: 0,
        dest_ip: obs.dest_ip,
        dest_port: obs.dest_port,
        proto: proto.clone(),
        app_proto: String::new(),
        evidence,
        dedup_key,
        flow_tuple: Some((obs.src_ip, obs.dest_ip, obs.dest_port, proto)),
    })
}

// --- DNS tunnel model -----------------------------------------------------

/// One normalized DNS name split into base domain and subdomain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedDomain {
    /// Lower-case name without a trailing dot.
    pub full: String,
    /// All labels of `full`.
    pub labels: Vec<String>,
    /// Registered base domain (last two labels, or last three for multi-part
    /// public suffixes such as `co.uk` / `com.cn`).
    pub base: String,
    /// Subdomain prefix (empty when the name is the base domain).
    pub subdomain: String,
}

/// Normalize a DNS name: lowercase, strip trailing dots, extract base domain
/// and subdomain using the small public-suffix table.
#[must_use]
pub fn normalize_domain(query: &str) -> NormalizedDomain {
    let cleaned = query.trim().trim_end_matches('.').to_ascii_lowercase();
    let trimmed = truncate_chars(&cleaned, MAX_DOMAIN_CHARS);
    let labels: Vec<String> = trimmed
        .split('.')
        .filter(|label| !label.is_empty())
        .map(str::to_owned)
        .collect();
    let full = labels.join(".");
    if labels.is_empty() {
        return NormalizedDomain {
            full,
            labels,
            base: String::new(),
            subdomain: String::new(),
        };
    }
    let suffix_len = if labels.len() >= 3 {
        let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        if MULTI_PART_SUFFIXES.contains(&last_two.as_str()) {
            3
        } else {
            2
        }
    } else {
        labels.len()
    };
    let split = labels.len().saturating_sub(suffix_len);
    let base = labels[split..].join(".");
    let subdomain = labels[..split].join(".");
    NormalizedDomain {
        full,
        labels,
        base,
        subdomain,
    }
}

/// Shannon entropy (bits per character) of the weighted character counts.
fn entropy_from_counts(counts: &BTreeMap<char, u64>) -> (f64, u64) {
    let total: u64 = counts.values().sum();
    if total == 0 {
        return (0.0, 0);
    }
    let mut entropy = 0.0;
    for count in counts.values() {
        if *count == 0 {
            continue;
        }
        let probability = *count as f64 / total as f64;
        entropy -= probability * probability.log2();
    }
    (entropy, total)
}

/// Shannon entropy of `text` (bits per character).
#[must_use]
pub fn shannon_entropy(text: &str) -> f64 {
    let counts: BTreeMap<char, u64> = text.chars().fold(BTreeMap::new(), |mut counts, ch| {
        *counts.entry(ch).or_insert(0) += 1;
        counts
    });
    entropy_from_counts(&counts).0
}

/// One aggregated DNS query observation.
#[derive(Debug, Clone)]
pub struct DnsQueryObservation {
    /// Client address.
    pub src_ip: IpAddr,
    /// DNS server address.
    pub dest_ip: IpAddr,
    /// DNS server port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Query name as stored in ClickHouse.
    pub query: String,
    /// Record type (`A`, `AAAA`, `TXT`, ...).
    pub query_type: String,
    /// Response code strings (`NOERROR`, `NXDOMAIN`, ... or numeric).
    pub rcode: String,
    /// Number of matching DNS rows.
    pub hits: u64,
}

/// Whether a DNS response code represents a failed lookup.
#[must_use]
pub fn is_dns_failure(rcode: &str) -> bool {
    let value = rcode.trim().to_ascii_uppercase();
    !(value.is_empty() || value == "0" || value == "NOERROR" || value == "NOERROR.")
}

/// Whether a query type is a common covert-channel carrier.
#[must_use]
pub fn is_abnormal_dns_type(query_type: &str) -> bool {
    matches!(
        query_type.trim().to_ascii_uppercase().as_str(),
        "TXT" | "NULL" | "ANY"
    )
}

/// Score a DNS tunnel finding from its aggregated metrics.
#[must_use]
pub fn dns_tunnel_score(
    queries: u64,
    min_queries: u64,
    entropy: f64,
    max_subdomain_len: usize,
    max_label_depth: usize,
    txt_null_queries: u64,
    failure_ratio: f64,
) -> u8 {
    let volume_ratio = if min_queries == 0 {
        1.0
    } else {
        queries as f64 / (min_queries as f64 * 2.0)
    };
    let score = 15.0
        + (entropy / 4.5).clamp(0.0, 1.0) * 30.0
        + (max_subdomain_len as f64 / 50.0).clamp(0.0, 1.0) * 20.0
        + ((max_label_depth.saturating_sub(2)) as f64 / 4.0).clamp(0.0, 1.0) * 15.0
        + volume_ratio.clamp(0.0, 1.0) * 10.0
        + if txt_null_queries > 0 { 5.0 } else { 0.0 }
        + failure_ratio.clamp(0.0, 1.0) * 5.0;
    score.round().clamp(0.0, 100.0) as u8
}

#[derive(Default)]
struct DnsGroup {
    queries: u64,
    unique_names: BTreeSet<String>,
    char_counts: BTreeMap<char, u64>,
    subdomain_len_sum: u64,
    max_subdomain_len: usize,
    max_label_depth: usize,
    abnormal_queries: u64,
    failed_queries: u64,
    query_hits: BTreeMap<String, u64>,
    servers: BTreeMap<(String, u16, String), u64>,
}

/// Analyze all DNS query observations and return tunnel/hidden-channel
/// findings.
#[must_use]
pub fn analyze_dns_tunnel(
    observations: &[DnsQueryObservation],
    config: &BehaviorConfig,
) -> Vec<Finding> {
    let mut groups: BTreeMap<(String, String), DnsGroup> = BTreeMap::new();
    for obs in observations {
        let normalized = normalize_domain(&obs.query);
        if normalized.full.is_empty() || normalized.labels.len() < 2 {
            continue;
        }
        let group = groups
            .entry((obs.src_ip.to_string(), normalized.base.clone()))
            .or_default();
        group.queries += obs.hits;
        group.unique_names.insert(normalized.full.clone());
        for ch in normalized.full.chars() {
            *group.char_counts.entry(ch).or_insert(0) += obs.hits;
        }
        let sub_len = normalized.subdomain.len();
        group.subdomain_len_sum += sub_len as u64 * obs.hits;
        group.max_subdomain_len = group.max_subdomain_len.max(sub_len);
        group.max_label_depth = group.max_label_depth.max(normalized.labels.len());
        if is_abnormal_dns_type(&obs.query_type) {
            group.abnormal_queries += obs.hits;
        }
        if is_dns_failure(&obs.rcode) {
            group.failed_queries += obs.hits;
        }
        *group.query_hits.entry(normalized.full).or_insert(0) += obs.hits;
        *group
            .servers
            .entry((obs.dest_ip.to_string(), obs.dest_port, obs.proto.clone()))
            .or_insert(0) += obs.hits;
    }

    let min_queries = u64::from(config.dns_tunnel_min_queries);
    let mut findings = Vec::new();
    for ((src, base_domain), group) in groups {
        if group.queries < min_queries {
            continue;
        }
        let (entropy, _total_chars) = entropy_from_counts(&group.char_counts);
        let triggered = entropy >= config.dns_tunnel_min_entropy
            || group.max_subdomain_len >= DNS_LONG_SUBDOMAIN_LEN
            || group.max_label_depth >= DNS_DEEP_LABEL_DEPTH;
        if !triggered {
            continue;
        }
        let Some((src_ip, dest_ip, dest_port, proto)) =
            representative_dns_server(&src, &group.servers)
        else {
            continue;
        };
        let avg_subdomain_len = if group.queries > 0 {
            group.subdomain_len_sum as f64 / group.queries as f64
        } else {
            0.0
        };
        let failure_ratio = group.failed_queries as f64 / group.queries as f64;
        let score = dns_tunnel_score(
            group.queries,
            min_queries,
            entropy,
            group.max_subdomain_len,
            group.max_label_depth,
            group.abnormal_queries,
            failure_ratio,
        );
        let mut samples: Vec<(String, u64)> = group
            .query_hits
            .iter()
            .map(|(name, hits)| (name.clone(), *hits))
            .collect();
        samples.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let sample_queries: Vec<String> = samples
            .into_iter()
            .take(3)
            .map(|(q, _)| truncate_chars(&q, MAX_DOMAIN_CHARS))
            .collect();
        let base_domain = truncate_chars(&base_domain, MAX_DOMAIN_CHARS);
        let summary = format!(
            "{} 对 {} 发起 {} 次 DNS 查询，唯一名称 {} 个，香农熵 {:.2}，最长子域 {} 字符，标签深度 {}",
            src_ip,
            base_domain,
            group.queries,
            group.unique_names.len(),
            entropy,
            group.max_subdomain_len,
            group.max_label_depth
        );
        let evidence = json!({
            "queries": group.queries,
            "unique_queries": group.unique_names.len(),
            "base_domain": base_domain,
            "avg_subdomain_len": round2(avg_subdomain_len),
            "max_subdomain_len": group.max_subdomain_len,
            "max_label_depth": group.max_label_depth,
            "entropy": round2(entropy),
            "txt_null_queries": group.abnormal_queries,
            "failure_ratio": round3(failure_ratio),
            "sample_queries": sample_queries,
        });
        let proto = normalize_proto(&proto);
        findings.push(Finding {
            model: "dns_tunnel",
            model_name: NAME_DNS_TUNNEL,
            signature_id: SIG_DNS_TUNNEL,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip,
            src_port: 0,
            dest_ip,
            dest_port,
            proto,
            app_proto: String::new(),
            evidence,
            dedup_key: truncate_chars(&format!("{}|{}", src_ip, base_domain), MAX_STATE_KEY_CHARS),
            flow_tuple: None,
        });
    }
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.score));
    findings.truncate(MAX_CANDIDATES_PER_MODEL);
    findings
}

fn representative_dns_server(
    src: &str,
    servers: &BTreeMap<(String, u16, String), u64>,
) -> Option<(IpAddr, IpAddr, u16, String)> {
    let src_ip: IpAddr = src.parse().ok()?;
    let mut best: Option<((String, u16, String), u64)> = None;
    for (server, hits) in servers {
        match &best {
            Some((_, best_hits)) if hits <= best_hits => {}
            _ => best = Some((server.clone(), *hits)),
        }
    }
    let ((dest_ip, dest_port, proto), _) = best?;
    let dest_ip: IpAddr = dest_ip.parse().ok()?;
    Some((src_ip, dest_ip, dest_port, proto))
}

// --- mining model ---------------------------------------------------------

/// Aggregated flow observations for one flow tuple.
#[derive(Debug, Clone)]
pub struct MiningFlowObservation {
    /// Source address.
    pub src_ip: IpAddr,
    /// Destination address.
    pub dest_ip: IpAddr,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Number of flows in the group.
    pub connections: u64,
    /// Flow timestamps in Unix milliseconds.
    pub times_millis: Vec<i64>,
    /// Sampled per-flow byte counts.
    pub per_flow_bytes: Vec<u64>,
    /// Total bytes sent by the source.
    pub bytes_toserver: u64,
    /// Total bytes sent by the destination.
    pub bytes_toclient: u64,
}

/// One domain observation from DNS, TLS SNI or HTTP host.
#[derive(Debug, Clone)]
pub struct DomainObservation {
    /// Client address.
    pub src_ip: IpAddr,
    /// Destination address.
    pub dest_ip: IpAddr,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Raw domain/host name.
    pub domain: String,
    /// Number of matching rows.
    pub hits: u64,
    /// Source table: `dns`, `tls` or `http`.
    pub source: &'static str,
}

/// Strength of a mining-domain keyword match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MiningDomainMatch {
    /// Weak keyword (`pool`, `mining`, `miner`, `xmr`), only useful with
    /// flow evidence.
    Weak,
    /// Strong keyword (`stratum`, `monero`, `nicehash`, `minergate`, ...).
    Strong,
}

/// Whether a destination port is a well-known mining pool port.
#[must_use]
pub fn is_mining_pool_port(port: u16) -> bool {
    MINING_POOL_PORTS.contains(&port)
}

/// Classify a domain by mining-related keywords.
#[must_use]
pub fn mining_domain_match(domain: &str) -> Option<MiningDomainMatch> {
    let normalized = normalize_domain(domain);
    if normalized.full.is_empty() {
        return None;
    }
    let labels = &normalized.labels;
    let strong = labels.iter().any(|label| {
        MINING_STRONG_KEYWORDS
            .iter()
            .any(|keyword| label.contains(keyword))
    });
    if strong {
        return Some(MiningDomainMatch::Strong);
    }
    let weak = labels.iter().any(|label| {
        MINING_WEAK_LABELS
            .iter()
            .any(|keyword| label.contains(keyword))
    });
    weak.then_some(MiningDomainMatch::Weak)
}

/// Domain evidence targeting excluded addresses/protocols is ignored as well.
/// Destination ports are intentionally not applied here: DNS domain evidence
/// legitimately uses destination port 53 (or 0 after answer resolution).
fn is_excluded_mining_domain_observation(obs: &DomainObservation) -> bool {
    is_excluded_periodic_address(obs.src_ip)
        || is_excluded_periodic_address(obs.dest_ip)
        || is_excluded_periodic_proto(&obs.proto)
}

/// Score a mining flow finding. Callers only invoke this after a strong
/// trigger (`pool_port` or a strong domain); small-share, periodicity and a
/// weak domain only add corroborating weight. The result is clamped to
/// 0..=100.
#[must_use]
pub fn mining_flow_score(
    pool_port: bool,
    small_share: bool,
    periodic: bool,
    domain_match: Option<MiningDomainMatch>,
) -> u8 {
    let mut score: f64 = 35.0;
    if pool_port {
        score += 45.0;
    }
    if small_share {
        score += 20.0;
    }
    if periodic {
        score += 20.0;
    }
    match domain_match {
        Some(MiningDomainMatch::Strong) => score += 35.0,
        Some(MiningDomainMatch::Weak) => score += 10.0,
        None => {}
    }
    (score.round().clamp(0.0, 100.0)) as u8
}

/// Analyze mining flow and domain observations.
#[must_use]
pub fn analyze_mining(
    flow_observations: &[MiningFlowObservation],
    domain_observations: &[DomainObservation],
    config: &BehaviorConfig,
) -> Vec<Finding> {
    let mut domains_by_src: HashMap<String, Vec<&DomainObservation>> = HashMap::new();
    for obs in domain_observations {
        if mining_domain_match(&obs.domain).is_some() && !is_excluded_mining_domain_observation(obs)
        {
            domains_by_src
                .entry(obs.src_ip.to_string())
                .or_default()
                .push(obs);
        }
    }

    let min_connections = u64::from(config.mining_min_connections);
    let mut findings = Vec::new();
    let mut flow_sources: HashSet<String> = HashSet::new();

    for obs in flow_observations {
        if obs.connections < min_connections {
            continue;
        }
        if is_excluded_periodic_flow(
            obs.src_ip,
            obs.dest_ip,
            obs.dest_port,
            &obs.proto,
            &obs.app_proto,
        ) {
            continue;
        }
        let stats = interval_stats(&obs.times_millis);
        let periodic = stats.as_ref().is_some_and(|stats| {
            (BEACON_MIN_INTERVAL_SECS..=BEACON_MAX_INTERVAL_SECS).contains(&stats.median_secs)
                && stats.jitter.is_finite()
                && stats.jitter <= MINING_MAX_JITTER
        });
        let median_bytes = median(&obs.per_flow_bytes);
        let byte_cv = coefficient_of_variation(&obs.per_flow_bytes);
        let small_share = median_bytes <= MINING_MAX_MEDIAN_BYTES
            && byte_cv.is_some_and(|cv| cv <= MINING_MAX_BYTE_CV);
        let pool_port = is_mining_pool_port(obs.dest_port);
        let matched_domain = domains_by_src
            .get(&obs.src_ip.to_string())
            .and_then(|candidates| {
                candidates.iter().max_by(|a, b| {
                    mining_domain_match(&a.domain)
                        .cmp(&mining_domain_match(&b.domain))
                        .then_with(|| a.hits.cmp(&b.hits))
                        .then_with(|| b.domain.cmp(&a.domain))
                })
            });
        let domain_match = matched_domain.and_then(|obs| mining_domain_match(&obs.domain));
        let strong_domain = domain_match == Some(MiningDomainMatch::Strong);
        // Pure traffic morphology (fixed small packets plus periodicity) is
        // never enough on its own: at least one strong signal must be present.
        let trigger = match (pool_port, strong_domain) {
            (true, false) => "pool_port",
            (false, true) => "strong_domain",
            (true, true) => "pool_port+strong_domain",
            (false, false) => continue,
        };
        let domain_match_label = match domain_match {
            Some(MiningDomainMatch::Strong) => "strong",
            Some(MiningDomainMatch::Weak) => "weak",
            None => "none",
        };
        let score = mining_flow_score(pool_port, small_share, periodic, domain_match);
        let domain_text = matched_domain
            .map(|obs| truncate_chars(&normalize_domain(&obs.domain).full, MAX_DOMAIN_CHARS));
        let mut reasons = Vec::new();
        if pool_port {
            reasons.push(format!("目的端口 {} 属于常见矿池端口", obs.dest_port));
        }
        if strong_domain && let Some(domain) = &domain_text {
            reasons.push(format!("关联域名 {} 命中强矿池关键词", domain));
        }
        if small_share {
            reasons.push(format!(
                "单流字节中位数 {:.0} 且变异系数 {:.2}（固定份额流量）",
                median_bytes,
                byte_cv.unwrap_or(0.0)
            ));
        }
        if periodic && let Some(stats) = stats.as_ref() {
            reasons.push(format!(
                "连接间隔规律（中位数 {:.1} 秒，抖动 {:.2}）",
                stats.median_secs, stats.jitter
            ));
        }
        if domain_match == Some(MiningDomainMatch::Weak)
            && let Some(domain) = &domain_text
        {
            reasons.push(format!("弱矿池关键词域名 {}（仅作佐证）", domain));
        }
        let summary = format!(
            "{} → {}:{} 疑似挖矿通信（触发信号：{}）：{}",
            obs.src_ip,
            obs.dest_ip,
            obs.dest_port,
            match (pool_port, strong_domain) {
                (true, false) => "矿池端口",
                (false, true) => "强矿池域名",
                _ => "矿池端口与强矿池域名",
            },
            reasons.join("；")
        );
        let evidence = json!({
            "connections": obs.connections,
            "median_bytes": round2(median_bytes),
            "byte_cv": round2(byte_cv.unwrap_or(0.0)),
            "pool_port": pool_port,
            "reasons": reasons,
            "domain": domain_text.unwrap_or_default(),
            "trigger": trigger,
            "strong_domain": strong_domain,
            "domain_match": domain_match_label,
            "small_share": small_share,
            "periodic": periodic,
            "interval_median_secs": round3(stats.as_ref().map_or(0.0, |stat| stat.median_secs)),
            "interval_jitter": round3(stats.as_ref().map_or(0.0, |stat| stat.jitter)),
        });
        let proto = normalize_proto(&obs.proto);
        let dedup_key = format!("{}>{}:{}/{}", obs.src_ip, obs.dest_ip, obs.dest_port, proto);
        flow_sources.insert(obs.src_ip.to_string());
        findings.push(Finding {
            model: "mining",
            model_name: NAME_MINING,
            signature_id: SIG_MINING,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip: obs.src_ip,
            src_port: 0,
            dest_ip: obs.dest_ip,
            dest_port: obs.dest_port,
            proto: proto.clone(),
            app_proto: String::new(),
            evidence,
            dedup_key,
            flow_tuple: Some((obs.src_ip, obs.dest_ip, obs.dest_port, proto)),
        });
    }

    // Domain-only findings for sources that have no flow-level finding.
    let mut grouped: BTreeMap<(String, String), Vec<&DomainObservation>> = BTreeMap::new();
    for obs in domain_observations {
        if mining_domain_match(&obs.domain) != Some(MiningDomainMatch::Strong)
            || is_excluded_mining_domain_observation(obs)
        {
            continue;
        }
        let normalized = normalize_domain(&obs.domain);
        if normalized.full.is_empty() {
            continue;
        }
        grouped
            .entry((obs.src_ip.to_string(), normalized.full))
            .or_default()
            .push(obs);
    }
    for ((src, domain), observations) in grouped {
        if flow_sources.contains(&src) {
            continue;
        }
        let total_hits: u64 = observations.iter().map(|obs| obs.hits).sum();
        if total_hits < min_connections {
            continue;
        }
        let Some(best) = observations.iter().max_by(|a, b| {
            a.hits
                .cmp(&b.hits)
                .then_with(|| source_rank(b.source).cmp(&source_rank(a.source)))
        }) else {
            continue;
        };
        if is_excluded_periodic_address(best.src_ip)
            || is_excluded_periodic_address(best.dest_ip)
            || is_excluded_periodic_proto(&best.proto)
        {
            continue;
        }
        let score = (40.0
            + 30.0
            + (total_hits as f64 / (min_connections as f64 * 2.0)).clamp(0.0, 1.0) * 15.0)
            .round()
            .clamp(0.0, 100.0) as u8;
        let domain = truncate_chars(&domain, MAX_DOMAIN_CHARS);
        let reasons = vec![
            format!("域名 {} 命中强矿池关键词", domain),
            format!("窗口内观察到 {} 次相关解析或连接", total_hits),
        ];
        let summary = format!(
            "{} → {} 疑似挖矿通信（触发信号：强矿池域名）：域名 {} 命中强矿池关键词（{} 次）",
            best.src_ip, best.dest_ip, domain, total_hits
        );
        let evidence = json!({
            "connections": total_hits,
            "median_bytes": 0.0,
            "byte_cv": 0.0,
            "pool_port": false,
            "reasons": reasons,
            "domain": domain,
            "trigger": "strong_domain",
            "strong_domain": true,
            "domain_match": "strong",
            "small_share": false,
            "periodic": false,
        });
        let proto = normalize_proto(&best.proto);
        findings.push(Finding {
            model: "mining",
            model_name: NAME_MINING,
            signature_id: SIG_MINING,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip: best.src_ip,
            src_port: 0,
            dest_ip: best.dest_ip,
            dest_port: best.dest_port,
            proto,
            app_proto: String::new(),
            evidence,
            dedup_key: truncate_chars(
                &format!("domain|{}|{}", best.src_ip, domain),
                MAX_STATE_KEY_CHARS,
            ),
            flow_tuple: None,
        });
    }

    findings.sort_by_key(|finding| std::cmp::Reverse(finding.score));
    findings.truncate(MAX_CANDIDATES_PER_MODEL);
    findings
}

fn source_rank(source: &str) -> u8 {
    match source {
        "tls" | "http" => 2,
        "dns" => 1,
        _ => 0,
    }
}

// --- discovery and scan models -------------------------------------------

/// Aggregated observation of one internal host.
#[derive(Debug, Clone)]
pub struct HostObservation {
    /// Host address.
    pub host: IpAddr,
    /// Earliest flow timestamp in the window.
    pub first_ts: DateTime<Utc>,
    /// Number of flows where the host appeared as source or destination.
    pub observed_flows: u64,
}

/// Merge source-side and destination-side host observation parts.
#[must_use]
pub fn merge_host_observations(parts: &[HostObservation]) -> Vec<HostObservation> {
    let mut merged: BTreeMap<String, HostObservation> = BTreeMap::new();
    for part in parts {
        if !is_internal_ip(part.host) || part.host.is_unspecified() {
            continue;
        }
        let key = crate::enrich::asset::canonical_ip(part.host).to_string();
        let host = crate::enrich::asset::canonical_ip(part.host);
        match merged.get_mut(&key) {
            Some(existing) => {
                existing.first_ts = existing.first_ts.min(part.first_ts);
                existing.observed_flows += part.observed_flows;
            }
            None => {
                merged.insert(
                    key,
                    HostObservation {
                        host,
                        first_ts: part.first_ts,
                        observed_flows: part.observed_flows,
                    },
                );
            }
        }
    }
    let mut values: Vec<HostObservation> = merged.into_values().collect();
    values.sort_by(|a, b| {
        b.observed_flows
            .cmp(&a.observed_flows)
            .then_with(|| a.host.to_string().cmp(&b.host.to_string()))
    });
    values
}

/// Aggregated observation of one internal service.
#[derive(Debug, Clone)]
pub struct ServiceObservation {
    /// Service host address.
    pub dest_ip: IpAddr,
    /// Service port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Earliest flow timestamp in the window.
    pub first_ts: DateTime<Utc>,
    /// Number of flows to the service.
    pub observed_flows: u64,
    /// Representative client address (earliest source).
    pub client_ip: Option<IpAddr>,
}

impl ServiceObservation {
    /// Stable key `(dst_ip, dest_port, proto)` with the normalized protocol.
    #[must_use]
    pub fn seen_key(&self) -> String {
        format!(
            "{}|{}|{}",
            crate::enrich::asset::canonical_ip(self.dest_ip),
            self.dest_port,
            normalize_proto(&self.proto)
        )
    }
}

/// Score for a new-host or new-service finding.
#[must_use]
pub fn new_asset_score(observed_flows: u64) -> u8 {
    (60.0 + (observed_flows as f64 * 3.0).min(25.0))
        .round()
        .clamp(0.0, 100.0) as u8
}

/// Build new-host findings for hosts not present in `existing`.
#[must_use]
pub fn new_host_findings(
    observations: &[HostObservation],
    existing: &HashSet<String>,
    _window_start: DateTime<Utc>,
    _window_end: DateTime<Utc>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for obs in observations {
        let host = crate::enrich::asset::canonical_ip(obs.host);
        let key = host.to_string();
        if existing.contains(&key) {
            continue;
        }
        let score = new_asset_score(obs.observed_flows);
        let first_seen = rfc3339(obs.first_ts);
        let summary = format!(
            "内网主机 {} 首次出现，窗口内观察到 {} 条流",
            key, obs.observed_flows
        );
        let evidence = json!({
            "host": key,
            "first_seen": first_seen,
            "observed_flows": obs.observed_flows,
        });
        findings.push(Finding {
            model: "new_host",
            model_name: NAME_NEW_HOST,
            signature_id: SIG_NEW_HOST,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip: host,
            src_port: 0,
            dest_ip: host,
            dest_port: 0,
            proto: normalize_proto(""),
            app_proto: String::new(),
            evidence,
            dedup_key: truncate_chars(&key, MAX_STATE_KEY_CHARS),
            flow_tuple: None,
        });
    }
    findings.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.dedup_key.cmp(&b.dedup_key))
    });
    findings.truncate(MAX_CANDIDATES_PER_MODEL);
    findings
}

/// Build new-service findings for services not present in `existing`.
#[must_use]
pub fn new_service_findings(
    observations: &[ServiceObservation],
    existing: &HashSet<String>,
    _window_start: DateTime<Utc>,
    _window_end: DateTime<Utc>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for obs in observations {
        if !is_internal_ip(obs.dest_ip) || obs.dest_ip.is_unspecified() {
            continue;
        }
        let dest_ip = crate::enrich::asset::canonical_ip(obs.dest_ip);
        let key = obs.seen_key();
        if existing.contains(&key) {
            continue;
        }
        let score = new_asset_score(obs.observed_flows);
        let first_seen = rfc3339(obs.first_ts);
        let client_ip = obs
            .client_ip
            .map(crate::enrich::asset::canonical_ip)
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        let src_ip = obs
            .client_ip
            .map(crate::enrich::asset::canonical_ip)
            .unwrap_or(dest_ip);
        let proto = normalize_proto(&obs.proto);
        let summary = format!(
            "内网服务 {}:{} / {} 首次出现，窗口内观察到 {} 条流，代表性客户端 {}",
            dest_ip,
            obs.dest_port,
            proto,
            obs.observed_flows,
            if client_ip.is_empty() {
                "未知"
            } else {
                &client_ip
            }
        );
        let evidence = json!({
            "dest_ip": dest_ip.to_string(),
            "dest_port": obs.dest_port,
            "proto": proto,
            "first_seen": first_seen,
            "observed_flows": obs.observed_flows,
            "client_ip": client_ip,
        });
        findings.push(Finding {
            model: "new_service",
            model_name: NAME_NEW_SERVICE,
            signature_id: SIG_NEW_SERVICE,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip,
            src_port: 0,
            dest_ip,
            dest_port: obs.dest_port,
            proto,
            app_proto: String::new(),
            evidence,
            dedup_key: truncate_chars(&key, MAX_STATE_KEY_CHARS),
            flow_tuple: None,
        });
    }
    findings.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.dedup_key.cmp(&b.dedup_key))
    });
    findings.truncate(MAX_CANDIDATES_PER_MODEL);
    findings
}

/// Aggregated scan observation for one `(src, proto)`.
#[derive(Debug, Clone)]
pub struct ScanObservation {
    /// Scanning host.
    pub src_ip: IpAddr,
    /// Transport protocol.
    pub proto: String,
    /// Distinct destination hosts.
    pub hosts: u64,
    /// Distinct destination ports.
    pub ports: u64,
    /// Flow count in the scan window.
    pub flows: u64,
    /// Up to five sample destination hosts.
    pub sample_hosts: Vec<IpAddr>,
    /// Up to five sample destination ports.
    pub sample_ports: Vec<u16>,
    /// Representative destination address (earliest flow).
    pub representative_dest: IpAddr,
    /// Representative destination port (earliest flow).
    pub representative_port: u16,
}

/// Score a scan finding.
#[must_use]
pub fn scan_score(ports: u64, hosts: u64, flows: u64, min_ports: u64, min_hosts: u64) -> u8 {
    let port_ratio = if min_ports == 0 {
        0.0
    } else {
        ports as f64 / min_ports as f64
    };
    let host_ratio = if min_hosts == 0 {
        0.0
    } else {
        hosts as f64 / min_hosts as f64
    };
    let flow_denominator = ((ports.max(hosts) as f64) * 2.0).max(1.0);
    let flow_component = (flows as f64 / flow_denominator).clamp(0.0, 1.0) * 10.0;
    let score = 35.0 + port_ratio.min(2.0) * 20.0 + host_ratio.min(2.0) * 20.0 + flow_component;
    score.round().clamp(0.0, 100.0) as u8
}

/// Analyze scan observations.
#[must_use]
pub fn analyze_scan(
    observations: &[ScanObservation],
    config: &BehaviorConfig,
    window_secs: u64,
) -> Vec<Finding> {
    let min_ports = u64::from(config.scan_min_ports);
    let min_hosts = u64::from(config.scan_min_hosts);
    let mut findings = Vec::new();
    for obs in observations {
        if obs.src_ip.is_unspecified() || obs.representative_dest.is_unspecified() {
            continue;
        }
        if obs.ports < min_ports && obs.hosts < min_hosts {
            continue;
        }
        let dest_ip = crate::enrich::asset::canonical_ip(obs.representative_dest);
        let src_ip = crate::enrich::asset::canonical_ip(obs.src_ip);
        let port = if obs.representative_port == 0 {
            obs.sample_ports.first().copied().unwrap_or(0)
        } else {
            obs.representative_port
        };
        let score = scan_score(obs.ports, obs.hosts, obs.flows, min_ports, min_hosts);
        let sample_hosts: Vec<String> = obs
            .sample_hosts
            .iter()
            .map(|ip| crate::enrich::asset::canonical_ip(*ip).to_string())
            .collect();
        let summary = format!(
            "{} 在 {} 秒内扫描 {} 个主机 / {} 个端口（{} 条流）",
            src_ip, window_secs, obs.hosts, obs.ports, obs.flows
        );
        let evidence = json!({
            "ports": obs.ports,
            "hosts": obs.hosts,
            "flows": obs.flows,
            "window_secs": window_secs,
            "sample_ports": obs.sample_ports,
            "sample_hosts": sample_hosts,
        });
        let proto = normalize_proto(&obs.proto);
        findings.push(Finding {
            model: "scan",
            model_name: NAME_SCAN,
            signature_id: SIG_SCAN,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip,
            src_port: 0,
            dest_ip,
            dest_port: port,
            proto: proto.clone(),
            app_proto: String::new(),
            evidence,
            dedup_key: truncate_chars(&format!("{}|{}", src_ip, proto), MAX_STATE_KEY_CHARS),
            flow_tuple: None,
        });
    }
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.score));
    findings.truncate(MAX_CANDIDATES_PER_MODEL);
    findings
}

/// Fixed Chinese signature text for a behavior signature id.
#[must_use]
pub fn signature_text(signature_id: u32) -> &'static str {
    match signature_id {
        SIG_BEACON => "行为检测：周期性信标通信",
        SIG_DNS_TUNNEL => "行为检测：DNS 隧道或隐蔽信道",
        SIG_MINING => "行为检测：疑似加密货币挖矿通信",
        SIG_NEW_HOST => "行为检测：内网新主机首次发现",
        SIG_NEW_SERVICE => "行为检测：内网新服务首次发现",
        SIG_SCAN => "行为检测：端口或主机扫描",
        _ => "行为检测",
    }
}

/// Constant metadata for a finding, kept here so `mod.rs` and tests agree.
#[must_use]
pub fn fixed_metadata() -> (&'static str, &'static str, &'static str) {
    (RULE_SOURCE, CATEGORY, "behavior")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BehaviorConfig;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn severity_and_confidence_follow_the_score_mapping() {
        for (score, severity) in [(0, 4), (69, 4), (70, 3), (84, 3), (85, 2), (100, 2)] {
            assert_eq!(severity_for_score(score), severity, "score {score}");
        }
        assert!((confidence_for_score(86) - 0.86).abs() < 1e-9);
        assert_eq!(signature_text(SIG_BEACON), "行为检测：周期性信标通信");
        assert_eq!(
            signature_text(SIG_DNS_TUNNEL),
            "行为检测：DNS 隧道或隐蔽信道"
        );
        assert_eq!(signature_text(SIG_MINING), "行为检测：疑似加密货币挖矿通信");
        assert_eq!(signature_text(SIG_NEW_HOST), "行为检测：内网新主机首次发现");
        assert_eq!(
            signature_text(SIG_NEW_SERVICE),
            "行为检测：内网新服务首次发现"
        );
        assert_eq!(signature_text(SIG_SCAN), "行为检测：端口或主机扫描");
        assert_eq!(fixed_metadata(), ("behavior", "行为检测", "behavior"));
    }

    #[test]
    fn internal_ip_ranges_cover_private_and_v6_specials() {
        for internal in [
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "::ffff:10.1.2.3",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "febf::1",
        ] {
            assert!(is_internal_ip(ip(internal)), "{internal} must be internal");
        }
        for external in [
            "8.8.8.8",
            "172.15.255.255",
            "172.32.0.1",
            "192.169.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "127.0.0.1",
            "2001:db8::1",
            "fec0::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(
                !is_internal_ip(ip(external)),
                "{external} must not be internal"
            );
        }
    }

    #[test]
    fn interval_stats_compute_median_stddev_and_jitter() {
        let times = [0, 10_000, 20_000, 30_000];
        let stats = interval_stats(&times).unwrap();
        assert_eq!(stats.intervals, 3);
        assert!((stats.median_secs - 10.0).abs() < 1e-9);
        assert!((stats.mean_secs - 10.0).abs() < 1e-9);
        assert!(stats.stddev_secs.abs() < 1e-9);
        assert!(stats.jitter.abs() < 1e-9);

        let jittered = [0, 8_000, 20_000, 28_000];
        let stats = interval_stats(&jittered).unwrap();
        assert!((stats.median_secs - 8.0).abs() < 1e-9);
        assert!(stats.jitter > 0.0 && stats.jitter < 0.25);
        assert!(interval_stats(&[5, 5]).is_none());
    }

    #[test]
    fn beacon_analysis_triggers_and_rejects_noisy_or_short_groups() {
        let config = BehaviorConfig::default();
        // 12 connections every 60s -> 660s span, jitter 0.
        let times: Vec<i64> = (0..12).map(|index| index * 60_000).collect();
        let obs = BeaconObservation {
            src_ip: ip("10.0.0.10"),
            dest_ip: ip("198.51.100.20"),
            dest_port: 8443,
            proto: "TCP".to_owned(),
            app_proto: String::new(),
            times_millis: times.clone(),
            connections: 12,
            bytes_toserver: 1_000,
            bytes_toclient: 2_000,
        };
        let finding = analyze_beacon(&obs, &config).expect("beacon finding");
        assert_eq!(finding.model, "beacon");
        assert_eq!(finding.signature_id, SIG_BEACON);
        assert!(finding.score >= 70, "score {}", finding.score);
        assert_eq!(finding.severity(), 3);
        assert_eq!(finding.evidence["connections"], 12);
        assert!(finding.evidence["interval_median_secs"].as_f64().unwrap() > 59.9);

        // Too few connections.
        let mut few = obs.clone();
        few.connections = 11;
        few.times_millis.truncate(11);
        assert!(analyze_beacon(&few, &config).is_none());

        // Irregular jitter.
        let mut noisy = obs.clone();
        noisy.times_millis = vec![
            0, 5_000, 100_000, 105_000, 300_000, 305_000, 700_000, 705_000, 900_000, 905_000,
            1_200_000, 1_205_000,
        ];
        let stats = interval_stats(&noisy.times_millis).unwrap();
        assert!(stats.jitter.is_finite() && stats.jitter > config.beacon_max_jitter);
        assert!(analyze_beacon(&noisy, &config).is_none());

        // Port 53 and short duration are excluded.
        let mut dns = obs.clone();
        dns.dest_port = 53;
        assert!(analyze_beacon(&dns, &config).is_none());
        let mut short = obs;
        short.times_millis = vec![0, 5_000];
        short.connections = 12;
        assert!(analyze_beacon(&short, &config).is_none());
    }

    #[test]
    fn beacon_score_is_monotonic_in_count_and_regularity() {
        let low = beacon_score(12, 12, 0.25, 0.25, 600.0);
        let high = beacon_score(24, 12, 0.0, 0.25, 1_200.0);
        assert!(high > low, "{high} vs {low}");
        assert_eq!(low, 55);
        assert!(high >= 85);
    }

    #[test]
    fn domain_normalization_handles_public_suffixes() {
        let simple = normalize_domain("API.Example.COM.");
        assert_eq!(simple.full, "api.example.com");
        assert_eq!(simple.base, "example.com");
        assert_eq!(simple.subdomain, "api");

        let multi = normalize_domain("a.b.example.co.uk");
        assert_eq!(multi.base, "example.co.uk");
        assert_eq!(multi.subdomain, "a.b");

        let cn = normalize_domain("x1.com.cn");
        assert_eq!(cn.base, "x1.com.cn");
        assert_eq!(cn.subdomain, "");

        let deep = normalize_domain("t1.t2.t3.example.com.cn");
        assert_eq!(deep.base, "example.com.cn");
        assert_eq!(deep.subdomain, "t1.t2.t3");

        let single = normalize_domain("localhost");
        assert_eq!(single.base, "localhost");
        assert_eq!(single.subdomain, "");
        assert!(normalize_domain("").full.is_empty());
    }

    #[test]
    fn entropy_and_dns_tunnel_analysis_trigger_on_long_random_names() {
        assert!(shannon_entropy("aaaaaaaa") < 0.1);
        let random = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
        assert!(shannon_entropy(random) > 3.5);

        let config = BehaviorConfig::default();
        let random = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
        let observations: Vec<DnsQueryObservation> = (0..25)
            .map(|index| DnsQueryObservation {
                src_ip: ip("10.0.0.5"),
                dest_ip: ip("10.0.0.53"),
                dest_port: 53,
                proto: "UDP".to_owned(),
                query: format!("{random}{index:02}.tunnel.example.com"),
                query_type: if index % 5 == 0 {
                    "TXT".to_owned()
                } else {
                    "A".to_owned()
                },
                rcode: if index % 4 == 0 {
                    "NXDOMAIN".to_owned()
                } else {
                    "NOERROR".to_owned()
                },
                hits: 1,
            })
            .collect();
        let findings = analyze_dns_tunnel(&observations, &config);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.model, "dns_tunnel");
        assert_eq!(finding.signature_id, SIG_DNS_TUNNEL);
        assert_eq!(finding.src_ip, ip("10.0.0.5"));
        assert_eq!(finding.dest_ip, ip("10.0.0.53"));
        assert_eq!(finding.dest_port, 53);
        assert_eq!(finding.evidence["base_domain"], "example.com");
        assert_eq!(finding.evidence["queries"], 25);
        assert!(finding.evidence["entropy"].as_f64().unwrap() >= 3.5);
        assert!(finding.evidence["txt_null_queries"].as_u64().unwrap() >= 5);
        assert_eq!(finding.dedup_key, "10.0.0.5|example.com");
        let samples = finding.evidence["sample_queries"].as_array().unwrap();
        assert!(!samples.is_empty() && samples.len() <= 3);
    }

    #[test]
    fn dns_failure_and_type_detection_cover_string_and_numeric_codes() {
        for ok in ["", "0", "NOERROR", "noerror"] {
            assert!(!is_dns_failure(ok), "{ok}");
        }
        for failed in ["NXDOMAIN", "SERVFAIL", "REFUSED", "2", "3"] {
            assert!(is_dns_failure(failed), "{failed}");
        }
        for abnormal in ["TXT", "null", "Any"] {
            assert!(is_abnormal_dns_type(abnormal), "{abnormal}");
        }
        assert!(!is_abnormal_dns_type("A"));
        assert!(!is_abnormal_dns_type("AAAA"));
    }

    #[test]
    fn mining_flow_and_domain_analysis_trigger_with_reasons() {
        let config = BehaviorConfig::default();
        let times: Vec<i64> = (0..6).map(|index| index * 30_000).collect();
        let flow = MiningFlowObservation {
            src_ip: ip("10.0.0.7"),
            dest_ip: ip("203.0.113.9"),
            dest_port: 3333,
            proto: "TCP".to_owned(),
            app_proto: String::new(),
            connections: 6,
            times_millis: times,
            per_flow_bytes: vec![300, 305, 298, 302, 310, 300],
            bytes_toserver: 1_000,
            bytes_toclient: 815,
        };
        let domains = vec![DomainObservation {
            src_ip: ip("10.0.0.7"),
            dest_ip: ip("203.0.113.9"),
            dest_port: 3333,
            proto: "TCP".to_owned(),
            domain: "stratum.example-miner.test".to_owned(),
            hits: 8,
            source: "dns",
        }];
        let findings = analyze_mining(std::slice::from_ref(&flow), &domains, &config);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.model, "mining");
        assert_eq!(finding.signature_id, SIG_MINING);
        assert_eq!(finding.dest_port, 3333);
        assert!(finding.score >= 85);
        assert_eq!(finding.evidence["pool_port"], true);
        assert_eq!(finding.evidence["trigger"], "pool_port+strong_domain");
        assert_eq!(finding.evidence["strong_domain"], true);
        assert_eq!(finding.evidence["domain_match"], "strong");
        assert_eq!(finding.evidence["small_share"], true);
        assert_eq!(finding.evidence["periodic"], true);
        assert!(finding.evidence["interval_median_secs"].as_f64().unwrap() > 29.9);
        assert!(finding.evidence["interval_jitter"].as_f64().unwrap() < 0.01);
        assert!(
            finding.evidence["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason.as_str().unwrap().contains("矿池端口"))
        );
        assert_eq!(finding.evidence["domain"], "stratum.example-miner.test");

        // Domain-only finding when no flow candidate exists.
        let dns_only = analyze_mining(&[], &domains, &config);
        assert_eq!(dns_only.len(), 1);
        assert_eq!(dns_only[0].dest_port, 3333);
        assert!(dns_only[0].score >= 70);
        assert_eq!(dns_only[0].evidence["trigger"], "strong_domain");
        assert_eq!(dns_only[0].evidence["strong_domain"], true);
        assert_eq!(dns_only[0].evidence["domain_match"], "strong");
        assert!(dns_only[0].evidence.get("interval_median_secs").is_none());
        assert!(dns_only[0].evidence.get("interval_jitter").is_none());
        for key in [
            "connections",
            "median_bytes",
            "byte_cv",
            "pool_port",
            "reasons",
            "domain",
        ] {
            assert!(
                dns_only[0].evidence.get(key).is_some(),
                "domain-only evidence missing {key}"
            );
        }

        // Generic port with normal traffic does not trigger.
        let generic = MiningFlowObservation {
            dest_port: 443,
            per_flow_bytes: vec![10_000, 11_000, 9_800, 10_200, 10_500, 9_900],
            ..flow
        };
        assert!(analyze_mining(&[generic], &[], &config).is_empty());
    }

    #[test]
    fn mining_heuristics_classify_ports_and_domains() {
        assert!(is_mining_pool_port(3333));
        assert!(is_mining_pool_port(45700));
        assert!(!is_mining_pool_port(80));
        assert!(!is_mining_pool_port(443));
        assert_eq!(
            mining_domain_match("stratum+tcp.pool.example"),
            Some(MiningDomainMatch::Strong)
        );
        assert_eq!(
            mining_domain_match("pool.ntp.example"),
            Some(MiningDomainMatch::Weak)
        );
        assert_eq!(mining_domain_match("www.example.com"), None);
    }

    #[test]
    fn discovery_merges_hosts_and_only_emits_unseen_internal_keys() {
        let now = Utc::now();
        let parts = vec![
            HostObservation {
                host: ip("10.0.0.10"),
                first_ts: now,
                observed_flows: 3,
            },
            HostObservation {
                host: ip("10.0.0.10"),
                first_ts: now - chrono::Duration::seconds(5),
                observed_flows: 4,
            },
            HostObservation {
                host: ip("8.8.8.8"),
                first_ts: now,
                observed_flows: 1,
            },
        ];
        let merged = merge_host_observations(&parts);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].host, ip("10.0.0.10"));
        assert_eq!(merged[0].observed_flows, 7);
        assert_eq!(merged[0].first_ts, now - chrono::Duration::seconds(5));

        let mut existing = HashSet::new();
        assert_eq!(new_host_findings(&merged, &existing, now, now).len(), 1);
        existing.insert("10.0.0.10".to_owned());
        assert!(new_host_findings(&merged, &existing, now, now).is_empty());
    }

    #[test]
    fn new_service_evidence_and_keys_are_stable() {
        let now = Utc::now();
        let observations = vec![
            ServiceObservation {
                dest_ip: ip("10.0.0.20"),
                dest_port: 445,
                proto: "TCP".to_owned(),
                first_ts: now,
                observed_flows: 5,
                client_ip: Some(ip("10.0.0.7")),
            },
            ServiceObservation {
                dest_ip: ip("203.0.113.5"),
                dest_port: 443,
                proto: "TCP".to_owned(),
                first_ts: now,
                observed_flows: 9,
                client_ip: Some(ip("10.0.0.7")),
            },
        ];
        let findings = new_service_findings(&observations, &HashSet::new(), now, now);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.model, "new_service");
        assert_eq!(finding.signature_id, SIG_NEW_SERVICE);
        assert_eq!(finding.dedup_key, "10.0.0.20|445|TCP");
        assert_eq!(finding.proto, "TCP");
        assert_eq!(finding.src_ip, ip("10.0.0.7"));
        assert_eq!(finding.dest_ip, ip("10.0.0.20"));
        assert_eq!(finding.dest_port, 445);
        assert_eq!(finding.evidence["dest_ip"], "10.0.0.20");
        assert_eq!(finding.evidence["dest_port"], 445);
        assert_eq!(finding.evidence["proto"], "TCP");
        assert_eq!(finding.evidence["client_ip"], "10.0.0.7");
        assert_eq!(finding.evidence["observed_flows"], 5);
    }

    #[test]
    fn empty_or_whitespace_proto_falls_back_to_safe_sentinel() {
        let now = Utc::now();
        let hosts = new_host_findings(
            &[HostObservation {
                host: ip("10.0.0.40"),
                first_ts: now,
                observed_flows: 1,
            }],
            &HashSet::new(),
            now,
            now,
        );
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].proto, SAFE_PROTO_FALLBACK);
        assert!(!hosts[0].proto.trim().is_empty());

        let services = new_service_findings(
            &[ServiceObservation {
                dest_ip: ip("10.0.0.20"),
                dest_port: 22,
                proto: "  ".to_owned(),
                first_ts: now,
                observed_flows: 1,
                client_ip: None,
            }],
            &HashSet::new(),
            now,
            now,
        );
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].proto, SAFE_PROTO_FALLBACK);
        assert_eq!(services[0].dedup_key, "10.0.0.20|22|ip");
        assert_eq!(services[0].evidence["proto"], SAFE_PROTO_FALLBACK);
    }

    #[test]
    fn truncation_and_proto_normalization_are_utf8_safe() {
        assert_eq!(truncate_chars("中文🙂abc", 3), "中文🙂");
        assert_eq!(truncate_chars("abc", 0), "");
        assert_eq!(truncate_bytes("中文🙂", 7), "中文");
        assert_eq!(truncate_bytes("abc", 10), "abc");
        assert_eq!(normalize_proto("  TCP  "), "TCP");
        assert_eq!(normalize_proto("UDP"), "UDP");
        assert_eq!(normalize_proto("\t"), SAFE_PROTO_FALLBACK);
        let long_proto = "T".repeat(200);
        let normalized = normalize_proto(&long_proto);
        assert_eq!(normalized.len(), MAX_PROTO_BYTES);
        assert!(normalized.chars().all(|ch| ch == 'T'));

        let normalized = normalize_domain(&format!("{}.example.com", "长".repeat(300)));
        assert!(normalized.full.chars().count() <= MAX_DOMAIN_CHARS);
        assert!(normalized.full.is_char_boundary(normalized.full.len()));
    }

    #[test]
    fn scan_analysis_triggers_on_ports_or_hosts_with_samples() {
        let config = BehaviorConfig::default();
        let obs = ScanObservation {
            src_ip: ip("10.0.0.30"),
            proto: "TCP".to_owned(),
            hosts: 12,
            ports: 15,
            flows: 180,
            sample_hosts: vec![ip("10.0.1.1"), ip("10.0.1.2")],
            sample_ports: vec![22, 80, 443],
            representative_dest: ip("10.0.1.1"),
            representative_port: 22,
        };
        let findings = analyze_scan(std::slice::from_ref(&obs), &config, 60);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.model, "scan");
        assert_eq!(finding.signature_id, SIG_SCAN);
        assert_eq!(finding.dest_ip, ip("10.0.1.1"));
        assert_eq!(finding.dest_port, 22);
        assert_eq!(finding.proto, "TCP");
        assert_eq!(finding.dedup_key, "10.0.0.30|TCP");
        assert_eq!(finding.evidence["window_secs"], 60);
        assert_eq!(finding.evidence["sample_hosts"][0], "10.0.1.1");
        assert!(finding.score >= 85);

        let mut below = obs;
        below.hosts = 9;
        below.ports = 14;
        assert!(analyze_scan(&[below], &config, 60).is_empty());
    }

    #[test]
    fn scoring_is_bounded_and_orders_findings_predictably() {
        assert_eq!(scan_score(15, 1, 20, 15, 10), 64);
        assert!(scan_score(30, 20, 600, 15, 10) >= 85);
        assert_eq!(scan_score(12, 12, 180, 15, 10), 85);
        assert_eq!(mining_flow_score(false, false, false, None), 35);
        assert_eq!(mining_flow_score(true, false, false, None), 80);
        assert_eq!(
            mining_flow_score(false, false, false, Some(MiningDomainMatch::Strong)),
            70
        );
        assert_eq!(
            mining_flow_score(true, false, false, Some(MiningDomainMatch::Weak)),
            90
        );
        assert!(mining_flow_score(true, true, true, Some(MiningDomainMatch::Strong)) == 100);
        assert!(new_asset_score(0) >= 60);
        assert!(new_asset_score(100) <= 85);
    }

    fn periodic_times(count: usize, interval_ms: i64) -> Vec<i64> {
        (0..count).map(|index| index as i64 * interval_ms).collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn mining_obs(
        src: &str,
        dest: &str,
        dest_port: u16,
        proto: &str,
        app_proto: &str,
        connections: u64,
        times: Vec<i64>,
        bytes: Vec<u64>,
    ) -> MiningFlowObservation {
        MiningFlowObservation {
            src_ip: ip(src),
            dest_ip: ip(dest),
            dest_port,
            proto: proto.to_owned(),
            app_proto: app_proto.to_owned(),
            connections,
            times_millis: times,
            per_flow_bytes: bytes,
            bytes_toserver: 0,
            bytes_toclient: 0,
        }
    }

    fn beacon_obs_from(flow: &MiningFlowObservation) -> BeaconObservation {
        BeaconObservation {
            src_ip: flow.src_ip,
            dest_ip: flow.dest_ip,
            dest_port: flow.dest_port,
            proto: flow.proto.clone(),
            app_proto: flow.app_proto.clone(),
            times_millis: flow.times_millis.clone(),
            connections: flow.connections,
            bytes_toserver: flow.bytes_toserver,
            bytes_toclient: flow.bytes_toclient,
        }
    }

    #[test]
    fn periodic_exclusion_classifies_special_targets_services_and_protocols() {
        for excluded in [
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "169.254.0.1",
            "169.254.255.254",
            "::ffff:169.254.10.20",
            "fe80::1",
            "febf:ffff::1",
            "224.0.0.1",
            "239.255.255.255",
            "::ffff:224.0.0.251",
            "ff02::1",
            "ff02::1:2",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "255.255.255.255",
            "::ffff:255.255.255.255",
        ] {
            assert!(
                is_excluded_periodic_address(ip(excluded)),
                "{excluded} must be excluded"
            );
        }
        for allowed in [
            "8.8.8.8",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "198.51.100.20",
            "100.64.0.1",
            "::ffff:8.8.8.8",
            "2001:db8::1",
            "fd00::1",
        ] {
            assert!(
                !is_excluded_periodic_address(ip(allowed)),
                "{allowed} must stay eligible"
            );
        }
        for port in [
            0, 53, 67, 68, 123, 137, 138, 161, 162, 500, 546, 547, 1900, 3702, 4500, 5353, 5355,
        ] {
            assert!(
                is_excluded_periodic_dest_port(port),
                "port {port} must be excluded"
            );
        }
        for port in [22, 80, 443, 3333, 4444, 8333, 8443, 9999, 45700] {
            assert!(
                !is_excluded_periodic_dest_port(port),
                "port {port} must stay eligible"
            );
        }
        for proto in [
            "ICMP",
            "icmp",
            "ICMPv4",
            "ICMPv6",
            "icmp6",
            "IPv6-ICMP",
            " ipv4-icmp ",
        ] {
            assert!(
                is_excluded_periodic_proto(proto),
                "proto {proto:?} must be excluded"
            );
        }
        for proto in ["TCP", "UDP", "tcp", "SCTP", ""] {
            assert!(
                !is_excluded_periodic_proto(proto),
                "proto {proto:?} must stay eligible"
            );
        }
        for app in ["dns", "DNS", " dns "] {
            assert!(
                is_excluded_periodic_app_proto(app),
                "app_proto {app:?} must be excluded"
            );
        }
        for app in ["", "tls", "http", "dhcpv6"] {
            assert!(
                !is_excluded_periodic_app_proto(app),
                "app_proto {app:?} must stay eligible"
            );
        }
        assert!(!is_excluded_periodic_flow(
            ip("10.0.0.10"),
            ip("198.51.100.20"),
            8443,
            "TCP",
            "tls"
        ));
        assert!(is_excluded_periodic_flow(
            ip("fe80::1"),
            ip("ff02::1:2"),
            547,
            "UDP",
            "dhcpv6"
        ));
    }

    #[test]
    fn dhcpv6_link_local_multicast_is_not_mining_or_beacon() {
        let config = BehaviorConfig::default();
        let mut intervals = vec![78_600i64; 7];
        intervals.extend(vec![117_500i64; 15]);
        intervals.extend(vec![156_400i64; 7]);
        let mut times = vec![0i64];
        let mut cursor = 0i64;
        for interval in intervals {
            cursor += interval;
            times.push(cursor);
        }
        assert_eq!(times.len(), 30);
        let stats = interval_stats(&times).unwrap();
        assert!((stats.median_secs - 117.5).abs() < 1e-9, "{stats:?}");
        assert!((stats.jitter - 0.23).abs() < 0.01, "{stats:?}");

        let flow = mining_obs(
            "fe80::be24:11ff:fec5:8bc9",
            "ff02::1:2",
            547,
            "UDP",
            "dhcpv6",
            30,
            times,
            vec![108; 30],
        );
        assert_eq!(median(&flow.per_flow_bytes), 108.0);
        assert_eq!(coefficient_of_variation(&flow.per_flow_bytes), Some(0.0));
        assert!(
            analyze_mining(std::slice::from_ref(&flow), &[], &config).is_empty(),
            "DHCPv6 link-local/multicast traffic must not trigger mining"
        );
        assert!(
            analyze_beacon(&beacon_obs_from(&flow), &config).is_none(),
            "DHCPv6 link-local/multicast traffic must not trigger beacon"
        );
    }

    #[test]
    fn periodic_models_exclude_infrastructure_traffic_on_both_paths() {
        let config = BehaviorConfig::default();
        let times = periodic_times(12, 60_000);
        let bytes = vec![108; 12];
        let cases = [
            ("10.0.0.10", "198.51.100.20", 123, "UDP", "ntp"),
            ("10.0.0.10", "198.51.100.53", 53, "UDP", "dns"),
            ("10.0.0.10", "198.51.100.20", 8443, "TCP", "dns"),
            ("10.0.0.10", "224.0.0.251", 5353, "UDP", ""),
            ("10.0.0.10", "198.51.100.20", 5353, "UDP", ""),
            ("10.0.0.10", "239.255.255.250", 1900, "UDP", ""),
            ("10.0.0.10", "224.0.0.252", 5355, "UDP", ""),
            ("10.0.0.10", "198.51.100.67", 67, "UDP", "dhcp"),
            ("10.0.0.10", "198.51.100.68", 68, "UDP", "dhcp"),
            ("10.0.0.10", "169.254.1.2", 8080, "TCP", ""),
            ("10.0.0.10", "255.255.255.255", 8080, "UDP", ""),
            ("10.0.0.10", "224.0.0.1", 8080, "UDP", ""),
            ("10.0.0.10", "ff02::1", 8080, "UDP", ""),
            ("2001:db8::10", "fe80::1", 443, "TCP", "tls"),
            ("fe80::10", "2001:db8::20", 443, "TCP", "tls"),
            ("10.0.0.10", "198.51.100.20", 8443, "ICMPv6", ""),
            ("10.0.0.10", "198.51.100.20", 8443, "ICMP", ""),
            ("10.0.0.10", "198.51.100.20", 8443, "IPv6-ICMP", ""),
        ];
        for (src, dest, port, proto, app) in cases {
            let flow = mining_obs(
                src,
                dest,
                port,
                proto,
                app,
                12,
                times.clone(),
                bytes.clone(),
            );
            assert!(
                analyze_mining(std::slice::from_ref(&flow), &[], &config).is_empty(),
                "mining must exclude {src}->{dest}:{port}/{proto}/{app}"
            );
            assert!(
                analyze_beacon(&beacon_obs_from(&flow), &config).is_none(),
                "beacon must exclude {src}->{dest}:{port}/{proto}/{app}"
            );
        }
    }

    #[test]
    fn mining_requires_a_strong_signal_not_just_shape_or_weak_domain() {
        let config = BehaviorConfig::default();
        let times = periodic_times(12, 60_000);
        let bytes = vec![108; 12];
        let shaped = mining_obs("10.0.0.7", "203.0.113.9", 443, "TCP", "", 12, times, bytes);
        assert!(
            analyze_mining(std::slice::from_ref(&shaped), &[], &config).is_empty(),
            "fixed small packets plus periodicity alone must not trigger"
        );

        let weak_domains = vec![DomainObservation {
            src_ip: ip("10.0.0.7"),
            dest_ip: ip("203.0.113.9"),
            dest_port: 443,
            proto: "TCP".to_owned(),
            domain: "pool.example.test".to_owned(),
            hits: 12,
            source: "dns",
        }];
        assert!(analyze_mining(std::slice::from_ref(&shaped), &weak_domains, &config).is_empty());
        assert!(analyze_mining(&[], &weak_domains, &config).is_empty());

        let irregular_times = vec![0, 7_000, 80_000, 83_000, 200_000, 205_000];
        let varied_bytes = vec![4_000, 9_000, 5_500, 12_000, 6_000, 8_000];
        let pool = mining_obs(
            "10.0.0.7",
            "203.0.113.9",
            3333,
            "TCP",
            "",
            6,
            irregular_times.clone(),
            varied_bytes.clone(),
        );
        let findings = analyze_mining(std::slice::from_ref(&pool), &[], &config);
        assert_eq!(findings.len(), 1);
        let pool_finding = &findings[0];
        assert_eq!(pool_finding.evidence["trigger"], "pool_port");
        assert_eq!(pool_finding.evidence["strong_domain"], false);
        assert_eq!(pool_finding.evidence["domain_match"], "none");
        assert_eq!(pool_finding.evidence["small_share"], false);
        assert_eq!(pool_finding.evidence["periodic"], false);
        assert_eq!(pool_finding.evidence["pool_port"], true);
        assert_eq!(pool_finding.score, 80);
        assert_eq!(pool_finding.severity(), 3);
        assert!(
            pool_finding.evidence["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .all(|reason| {
                    let text = reason.as_str().unwrap();
                    !text.contains("固定份额") && !text.contains("间隔规律")
                })
        );

        let strong_domains = vec![DomainObservation {
            src_ip: ip("10.0.0.7"),
            dest_ip: ip("203.0.113.9"),
            dest_port: 443,
            proto: "TCP".to_owned(),
            domain: "stratum.example.test".to_owned(),
            hits: 6,
            source: "dns",
        }];
        let generic = mining_obs(
            "10.0.0.7",
            "203.0.113.9",
            443,
            "TCP",
            "",
            6,
            irregular_times,
            varied_bytes,
        );
        let findings = analyze_mining(std::slice::from_ref(&generic), &strong_domains, &config);
        assert_eq!(findings.len(), 1);
        let strong_finding = &findings[0];
        assert_eq!(strong_finding.evidence["trigger"], "strong_domain");
        assert_eq!(strong_finding.evidence["strong_domain"], true);
        assert_eq!(strong_finding.evidence["domain_match"], "strong");
        assert_eq!(strong_finding.evidence["domain"], "stratum.example.test");
        assert_eq!(strong_finding.score, 70);
        assert_eq!(strong_finding.severity(), 3);

        let findings = analyze_mining(std::slice::from_ref(&pool), &weak_domains, &config);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence["trigger"], "pool_port");
        assert_eq!(findings[0].evidence["strong_domain"], false);
        assert_eq!(findings[0].evidence["domain_match"], "weak");
        assert_eq!(findings[0].evidence["domain"], "pool.example.test");

        let excluded_domain_only = vec![DomainObservation {
            src_ip: ip("10.0.0.7"),
            dest_ip: ip("224.0.0.251"),
            dest_port: 5353,
            proto: "UDP".to_owned(),
            domain: "stratum.example.test".to_owned(),
            hits: 6,
            source: "dns",
        }];
        assert!(analyze_mining(&[], &excluded_domain_only, &config).is_empty());
    }
}
