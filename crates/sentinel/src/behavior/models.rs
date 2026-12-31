//! Pure behavior detection models.
//!
//! Each model takes the aggregated observations fetched from ClickHouse (or
//! supplied by unit tests), applies the configured thresholds, computes an
//! explainable score and returns [`Finding`] values. No database or network
//! access happens here, which keeps every heuristic unit-testable.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};

use crate::config::BehaviorConfig;
use crate::enrich::asset::{canonical_ip, ipv6_range};

use super::{
    CATEGORY, EVENT_TYPE, EVENT_TYPE_EXFIL, EVENT_TYPE_NEW_ASN, EVENT_TYPE_NEW_DOMAIN,
    EVENT_TYPE_NEW_FINGERPRINT, EVENT_TYPE_SELF_SIGNED, NAME_BEACON, NAME_DNS_TUNNEL, NAME_EXFIL,
    NAME_MINING, NAME_NEW_ASN, NAME_NEW_DOMAIN, NAME_NEW_FINGERPRINT, NAME_NEW_HOST,
    NAME_NEW_SERVICE, NAME_SCAN, NAME_SELF_SIGNED, RULE_SOURCE, SIG_BEACON, SIG_DNS_TUNNEL,
    SIG_EXFIL, SIG_MINING, SIG_NEW_ASN, SIG_NEW_DOMAIN, SIG_NEW_FINGERPRINT, SIG_NEW_HOST,
    SIG_NEW_SERVICE, SIG_SCAN, SIG_SELF_SIGNED, confidence_for_score, round2, round3,
    severity_for_score,
};

/// Maximum candidates returned by one model in a round.
pub const MAX_CANDIDATES_PER_MODEL: usize = 100;
/// Maximum scan candidates returned by one round. Scan has many short-window
/// candidates and cooldown destinations are filtered out after the SQL fetch,
/// so the scan-specific cap is larger than the shared per-model cap. Must stay
/// in sync with `queries.rs` (`SCAN_CANDIDATE_LIMIT`, which derives from this
/// constant).
pub const MAX_SCAN_CANDIDATES_PER_MODEL: usize = 2_000;
/// Minimum scan alert cooldown, in seconds (24 hours). Scan alerts aggregate
/// by scanned destination, so a lower config cooldown would re-alert the same
/// destination every round while an internet scanner keeps sweeping it.
pub const SCAN_COOLDOWN_SECS: u64 = 86_400;
/// Beacon interval lower bound, in seconds.
pub const BEACON_MIN_INTERVAL_SECS: f64 = 5.0;
/// Beacon interval upper bound, in seconds.
pub const BEACON_MAX_INTERVAL_SECS: f64 = 1_800.0;
/// Minimum beacon observation duration, in seconds.
pub const BEACON_MIN_DURATION_SECS: f64 = 60.0;
/// Cap on flows per beacon candidate; larger groups are high-volume services
/// and are skipped to keep the heuristic conservative.
pub const BEACON_MAX_CONNECTIONS: u64 = 500;
/// Minimum total packets (both directions summed over the group) per flow for
/// a beacon candidate. Port-scan/retry bursts in the 44.160 production capture
/// carried one packet per direction per flow (2 total) and accounted for 131
/// false positives, so groups averaging fewer than 3 packets per flow are
/// skipped. Must stay in sync with `queries.rs` (`build_beacon_sql`).
pub const BEACON_MIN_PACKETS_PER_FLOW: u64 = 3;
/// Maximum distinct destinations for the same `(src_ip, dest_port, proto)`
/// in the window. A source fanning out to more than 3 destinations on the
/// same port (13/130 targets in the 44.160 scanner false positives) is a scan
/// or retry pattern, not a beacon. Must stay in sync with `queries.rs`.
pub const BEACON_MAX_SOURCE_DESTINATIONS: u64 = 3;

/// DNS tunnel: subdomain length that counts as unusually long.
pub const DNS_LONG_SUBDOMAIN_LEN: usize = 40;
/// DNS tunnel: label depth that counts as unusually deep.
pub const DNS_DEEP_LABEL_DEPTH: usize = 5;
/// Minimum failed-query ratio needed to treat a long/random-looking DNS query
/// group as a hidden channel when it has no TXT/NULL/ANY queries at all. CDN
/// and wildcard CDN responses in the 44.160 production traffic were pure
/// A/NOERROR with zero failures and zero TXT/NULL/ANY queries (425 false
/// positives), so that shape is skipped.
pub const DNS_TUNNEL_MIN_FAILURE_RATIO: f64 = 0.25;
/// Minimum distinct query names in a `(src, base_domain)` group. Production
/// DKIM/DMARC/CDN queries hit the same handful of names (1–7 unique names)
/// with high query counts; low-frequency real tunnels may fall below 8 names.
pub const DNS_TUNNEL_MIN_UNIQUE_NAMES: usize = 8;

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
    /// Event type written to the alert row and `raw.event_type`.
    pub event_type: &'static str,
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
    match canonical_ip(ip) {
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

// --- DNS tunnel source scope ----------------------------------------------

/// Maximum merged IPv6 ranges emitted for manually configured asset networks
/// in the DNS tunnel SQL filter. When the merged set is larger, the scope
/// falls back to internal sources only (logged once per round) so the query
/// stays bounded.
pub const MAX_DNS_ASSET_RANGES: usize = 256;

/// Source addresses eligible for the DNS tunnel model: internal addresses
/// ([`is_internal_ip`]) plus the networks of manually maintained assets.
///
/// The manual asset networks are normalized through the same
/// [`ipv6_range`] helper used by asset enrichment, mapped into the ClickHouse
/// `IPv6` column representation (IPv4 as `::ffff:a.b.c.d`) and merged so
/// overlapping or adjacent CIDRs collapse into one interval. Both the SQL
/// filter and the model use this same value, keeping their semantics aligned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsSourceScope {
    asset_ranges: Vec<(u128, u128)>,
}

impl DnsSourceScope {
    /// Build a scope from `cidr` strings (`asset_networks.cidr`).
    ///
    /// Invalid entries are skipped. Overlapping and adjacent ranges are
    /// merged. Returns `Err(merged_range_count)` when the merged set would
    /// exceed [`MAX_DNS_ASSET_RANGES`].
    pub fn from_asset_cidrs<I, S>(cidrs: I) -> Result<Self, usize>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut ranges: Vec<(u128, u128)> = Vec::new();
        for cidr in cidrs {
            let Ok((start, end)) = ipv6_range(cidr.as_ref()) else {
                continue;
            };
            let (Ok(start), Ok(end)) = (start.parse::<Ipv6Addr>(), end.parse::<Ipv6Addr>()) else {
                continue;
            };
            ranges.push((u128::from(start), u128::from(end)));
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::new();
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut()
                && start <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        if merged.len() > MAX_DNS_ASSET_RANGES {
            return Err(merged.len());
        }
        Ok(Self {
            asset_ranges: merged,
        })
    }

    /// Merged inclusive IPv6 ranges of manually maintained asset networks.
    #[must_use]
    pub fn asset_ranges(&self) -> &[(u128, u128)] {
        &self.asset_ranges
    }

    /// Whether `ip` matches any manually maintained asset network.
    #[must_use]
    pub fn matches_asset_network(&self, ip: IpAddr) -> bool {
        let value = clickhouse_ipv6_value(ip);
        self.asset_ranges
            .iter()
            .any(|(start, end)| value >= *start && value <= *end)
    }

    /// Whether `ip` may be analyzed as a DNS tunnel source.
    #[must_use]
    pub fn allows_source(&self, ip: IpAddr) -> bool {
        is_internal_ip(ip) || self.matches_asset_network(ip)
    }
}

/// Map an address to the ClickHouse `IPv6` column representation:
/// IPv4-mapped IPv6 is folded to IPv4 and then stored as `::ffff:a.b.c.d`,
/// matching [`ipv6_range`] and the ingestion layer.
fn clickhouse_ipv6_value(ip: IpAddr) -> u128 {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => (0xffff_u128 << 32) | u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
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

// --- discovery exclusions -------------------------------------------------

/// Destination ports at or above this value are treated as client ephemeral
/// ports and excluded from the new-service discovery model.
pub const DISCOVERY_EPHEMERAL_PORT_MIN: u16 = 32768;
/// Minimum allowed flows observed for a new-host finding.
pub const DISCOVERY_MIN_HOST_FLOWS: u64 = 3;

/// Whether `ip` must be excluded from the discovery models: everything
/// [`is_excluded_periodic_address`] excludes (unspecified, link-local,
/// multicast, IPv4 broadcast) plus loopback (`127/8`, `::1`). IPv4-mapped
/// IPv6 is folded first. IPv6 ULA stays eligible and [`is_internal_ip`]
/// semantics are unchanged.
#[must_use]
pub fn is_discovery_excluded_address(ip: IpAddr) -> bool {
    let canonical = crate::enrich::asset::canonical_ip(ip);
    is_excluded_periodic_address(canonical) || canonical.is_loopback()
}

/// Whether `port` is eligible as a discovered service destination port: not
/// the port-0 sentinel, below the ephemeral range and not a standard periodic
/// infrastructure port.
#[must_use]
pub fn is_discovery_service_port(port: u16) -> bool {
    port != 0 && port < DISCOVERY_EPHEMERAL_PORT_MIN && !is_excluded_periodic_dest_port(port)
}

/// Shared flow predicate for discovery queries: canonical source and
/// destination differ, neither is excluded by
/// [`is_discovery_excluded_address`], the destination port is a service port
/// and neither protocol nor application protocol is excluded. Mirrors
/// `queries.rs` (`discovery_flow_exclusion_sql`); keep both in sync.
#[must_use]
pub fn is_discovery_flow_allowed(
    src_ip: IpAddr,
    dest_ip: IpAddr,
    dest_port: u16,
    proto: &str,
    app_proto: &str,
) -> bool {
    let src = crate::enrich::asset::canonical_ip(src_ip);
    let dest = crate::enrich::asset::canonical_ip(dest_ip);
    src != dest
        && !is_discovery_excluded_address(src)
        && !is_discovery_excluded_address(dest)
        && is_discovery_service_port(dest_port)
        && !is_excluded_periodic_proto(proto)
        && !is_excluded_periodic_app_proto(app_proto)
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
    /// Total packets from the destination (server/responder side) summed over
    /// all flows in the group. Used to require response evidence for TCP
    /// beacons.
    pub packets_toclient: u64,
    /// Total packets in both directions summed over all flows in the group.
    pub total_packets: u64,
    /// Distinct destinations for the same `(src_ip, dest_port, proto)` in
    /// the query window.
    pub source_destinations: u64,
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
///
/// Only sources allowed by `scope` (internal addresses plus manually
/// maintained asset networks) are candidates; external-source periodic
/// connections are handled by other models/rules. For non-UDP protocols (TCP
/// and anything else) every connection must show at least one response packet
/// so SYN-only probes with no established handshake are not beacons.
#[must_use]
pub fn analyze_beacon(
    obs: &BeaconObservation,
    config: &BehaviorConfig,
    scope: &DnsSourceScope,
) -> Option<Finding> {
    if is_excluded_periodic_flow(
        obs.src_ip,
        obs.dest_ip,
        obs.dest_port,
        &obs.proto,
        &obs.app_proto,
    ) {
        return None;
    }
    if !scope.allows_source(obs.src_ip) {
        return None;
    }
    let min_connections = u64::from(config.beacon_min_connections);
    if obs.connections < min_connections {
        return None;
    }
    // Defense in depth mirroring the SQL predicates: TCP/other protocols
    // need at least one response packet per connection (UDP keeps its
    // original semantics and does not require a reply), scanner retries with
    // a single packet per direction (2 per flow) and sources spread over many
    // destinations on one port are not beacons.
    let proto_is_udp = obs.proto.trim().eq_ignore_ascii_case("UDP");
    if !proto_is_udp && obs.packets_toclient < obs.connections {
        return None;
    }
    if obs.total_packets < obs.connections.saturating_mul(BEACON_MIN_PACKETS_PER_FLOW) {
        return None;
    }
    if obs.source_destinations > BEACON_MAX_SOURCE_DESTINATIONS {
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
        "packets_toclient": obs.packets_toclient,
        "total_packets": obs.total_packets,
        "source_destinations": obs.source_destinations,
    });
    let proto = normalize_proto(&obs.proto);
    let dedup_key = format!("{}>{}:{}/{}", obs.src_ip, obs.dest_ip, obs.dest_port, proto);
    Some(Finding {
        model: "beacon",
        model_name: NAME_BEACON,
        signature_id: SIG_BEACON,
        event_type: EVENT_TYPE,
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
    /// Weighted character counts of `normalized.subdomain` only (labels joined
    /// with `.`, no leading/trailing dot, base domain excluded).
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
/// findings. Only sources allowed by `scope` (internal addresses or manually
/// maintained asset networks) are considered; destinations are unrestricted.
#[must_use]
pub fn analyze_dns_tunnel(
    observations: &[DnsQueryObservation],
    config: &BehaviorConfig,
    scope: &DnsSourceScope,
) -> Vec<Finding> {
    let mut groups: BTreeMap<(String, String), DnsGroup> = BTreeMap::new();
    for obs in observations {
        if !scope.allows_source(obs.src_ip) {
            continue;
        }
        let normalized = normalize_domain(&obs.query);
        if normalized.full.is_empty() || normalized.labels.len() < 2 {
            continue;
        }
        let group = groups
            .entry((obs.src_ip.to_string(), normalized.base.clone()))
            .or_default();
        group.queries += obs.hits;
        group.unique_names.insert(normalized.full.clone());
        // Entropy ignores the registered base domain (and the dots around it
        // in the full name) so a shared CDN/wildcard base does not inflate
        // the score. Subdomain labels are joined with `.` and carry no
        // leading/trailing dot, so the same subdomain under different bases
        // produces identical entropy.
        for ch in normalized.subdomain.chars() {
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
        if group.queries < min_queries || group.queries == 0 {
            continue;
        }
        if group.unique_names.len() < DNS_TUNNEL_MIN_UNIQUE_NAMES {
            continue;
        }
        // Hidden-channel gate: random-looking subdomains under a CDN or
        // wildcard base are ubiquitous, so require at least one covert-channel
        // carrier query (TXT/NULL/ANY) or a high failure ratio (NXDOMAIN etc.)
        // before considering the remaining shape thresholds.
        let failure_ratio = group.failed_queries as f64 / group.queries as f64;
        if group.abnormal_queries == 0 && failure_ratio < DNS_TUNNEL_MIN_FAILURE_RATIO {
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
        let avg_subdomain_len = group.subdomain_len_sum as f64 / group.queries as f64;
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
            event_type: EVENT_TYPE,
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
            event_type: EVENT_TYPE,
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
            event_type: EVENT_TYPE,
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
        if !is_internal_ip(part.host) || is_discovery_excluded_address(part.host) {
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
    /// Application protocol.
    pub app_proto: String,
    /// Earliest flow timestamp in the window.
    pub first_ts: DateTime<Utc>,
    /// Number of flows to the service.
    pub observed_flows: u64,
    /// Representative client address (earliest source).
    pub client_ip: Option<IpAddr>,
}

impl ServiceObservation {
    /// Stable key `(dst_ip, dest_port)` with the canonical destination.
    #[must_use]
    pub fn seen_key(&self) -> String {
        format!(
            "{}|{}",
            crate::enrich::asset::canonical_ip(self.dest_ip),
            self.dest_port
        )
    }
}

/// Whether a service observation is eligible for discovery: internal,
/// non-excluded destination, bounded protocol strings and (when a client is
/// known) the shared flow predicate [`is_discovery_flow_allowed`]; without a
/// client, destination port/protocol/app-protocol rules apply but the
/// self-loop condition is not evaluated.
#[must_use]
pub fn is_discovery_service_observation(obs: &ServiceObservation) -> bool {
    if !is_internal_ip(obs.dest_ip) || is_discovery_excluded_address(obs.dest_ip) {
        return false;
    }
    if obs.proto.len() > MAX_PROTO_BYTES || obs.app_proto.len() > MAX_PROTO_BYTES {
        return false;
    }
    match obs.client_ip {
        Some(client) => is_discovery_flow_allowed(
            client,
            obs.dest_ip,
            obs.dest_port,
            &obs.proto,
            &obs.app_proto,
        ),
        None => {
            is_discovery_service_port(obs.dest_port)
                && !is_excluded_periodic_proto(&obs.proto)
                && !is_excluded_periodic_app_proto(&obs.app_proto)
        }
    }
}

/// Merge service observations by `(canonical dest_ip, dest_port)`. Invalid
/// observations are dropped. Deterministic and independent of input order:
/// flows are summed, `first_ts` takes the minimum, `client_ip` comes from the
/// earliest client-bearing `first_ts` (ties: smaller canonical address string
/// in lexicographic order), and `proto`/`app_proto` come from the observation
/// with the largest `observed_flows` (ties: `normalize_proto(proto)`, then raw
/// `proto`, then `app_proto` in lexicographic order).
#[must_use]
pub fn merge_service_observations(observations: &[ServiceObservation]) -> Vec<ServiceObservation> {
    struct Merged {
        dest_ip: IpAddr,
        dest_port: u16,
        observed_flows: u64,
        first_ts: DateTime<Utc>,
        client: Option<(DateTime<Utc>, String, IpAddr)>,
        proto: (u64, String, String, String),
    }

    let mut merged: BTreeMap<(String, u16), Merged> = BTreeMap::new();
    for obs in observations {
        if !is_discovery_service_observation(obs) {
            continue;
        }
        let dest_ip = crate::enrich::asset::canonical_ip(obs.dest_ip);
        let key = (dest_ip.to_string(), obs.dest_port);
        let normalized_proto = normalize_proto(&obs.proto);
        let client_candidate = obs.client_ip.map(|client| {
            let canonical = crate::enrich::asset::canonical_ip(client);
            (obs.first_ts, canonical.to_string(), canonical)
        });
        match merged.get_mut(&key) {
            Some(existing) => {
                existing.observed_flows =
                    existing.observed_flows.saturating_add(obs.observed_flows);
                existing.first_ts = existing.first_ts.min(obs.first_ts);
                if let Some(candidate) = client_candidate
                    && existing
                        .client
                        .as_ref()
                        .is_none_or(|current| (candidate.0, &candidate.1) < (current.0, &current.1))
                {
                    existing.client = Some(candidate);
                }
                let current = &existing.proto;
                let better = obs.observed_flows > current.0
                    || (obs.observed_flows == current.0
                        && (&normalized_proto, &obs.proto, &obs.app_proto)
                            < (&current.1, &current.2, &current.3));
                if better {
                    existing.proto = (
                        obs.observed_flows,
                        normalized_proto,
                        obs.proto.clone(),
                        obs.app_proto.clone(),
                    );
                }
            }
            None => {
                merged.insert(
                    key,
                    Merged {
                        dest_ip,
                        dest_port: obs.dest_port,
                        observed_flows: obs.observed_flows,
                        first_ts: obs.first_ts,
                        client: client_candidate,
                        proto: (
                            obs.observed_flows,
                            normalized_proto,
                            obs.proto.clone(),
                            obs.app_proto.clone(),
                        ),
                    },
                );
            }
        }
    }
    let mut values: Vec<ServiceObservation> = merged
        .into_values()
        .map(|value| ServiceObservation {
            dest_ip: value.dest_ip,
            dest_port: value.dest_port,
            proto: value.proto.2,
            app_proto: value.proto.3,
            first_ts: value.first_ts,
            observed_flows: value.observed_flows,
            client_ip: value.client.map(|(_, _, ip)| ip),
        })
        .collect();
    values.sort_by(|a, b| {
        b.observed_flows
            .cmp(&a.observed_flows)
            .then_with(|| a.dest_ip.to_string().cmp(&b.dest_ip.to_string()))
            .then_with(|| a.dest_port.cmp(&b.dest_port))
    });
    values
}

/// Normalize existing service seen keys for base-key lookups: keep every key
/// as-is and, for legacy `ip|port|proto` keys whose middle segment parses as
/// a `u16` port, also insert the `ip|port` base key. The key is split into at
/// most three segments with `splitn(3, '|')`, so a legacy `proto` containing
/// `|` still normalizes to its `ip|port` base key. Returns a new set so
/// lookups stay O(1) per observation without mistaking `10.0.0.1|80` for
/// `10.0.0.1|8080|TCP`.
#[must_use]
pub fn normalize_service_seen_keys(existing: &HashSet<String>) -> HashSet<String> {
    let mut normalized = existing.clone();
    for key in existing {
        let mut parts = key.splitn(3, '|');
        if let (Some(ip), Some(port), Some(_proto)) = (parts.next(), parts.next(), parts.next())
            && port.parse::<u16>().is_ok()
        {
            normalized.insert(format!("{ip}|{port}"));
        }
    }
    normalized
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
        if !is_internal_ip(obs.host) || is_discovery_excluded_address(obs.host) {
            continue;
        }
        if obs.observed_flows < DISCOVERY_MIN_HOST_FLOWS {
            continue;
        }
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
            event_type: EVENT_TYPE,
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
        if !is_discovery_service_observation(obs) {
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
            event_type: EVENT_TYPE,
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

/// Aggregated scan observation for one `(dest, proto)`.
#[derive(Debug, Clone)]
pub struct ScanObservation {
    /// Scanned destination host.
    pub dest_ip: IpAddr,
    /// Transport protocol.
    pub proto: String,
    /// Distinct source hosts.
    pub sources: u64,
    /// Distinct destination ports.
    pub ports: u64,
    /// Flow count in the scan window.
    pub flows: u64,
    /// Up to five sample source hosts.
    pub sample_sources: Vec<IpAddr>,
    /// Up to five sample destination ports.
    pub sample_ports: Vec<u16>,
    /// Representative source address (earliest flow).
    pub representative_src: IpAddr,
    /// Representative destination port (earliest flow).
    pub representative_port: u16,
}

/// Score a scan finding.
#[must_use]
pub fn scan_score(ports: u64, sources: u64, flows: u64, min_ports: u64, min_hosts: u64) -> u8 {
    let port_ratio = if min_ports == 0 {
        0.0
    } else {
        ports as f64 / min_ports as f64
    };
    let source_ratio = if min_hosts == 0 {
        0.0
    } else {
        sources as f64 / min_hosts as f64
    };
    let flow_denominator = ((ports.max(sources) as f64) * 2.0).max(1.0);
    let flow_component = (flows as f64 / flow_denominator).clamp(0.0, 1.0) * 10.0;
    let score = 35.0 + port_ratio.min(2.0) * 20.0 + source_ratio.min(2.0) * 20.0 + flow_component;
    score.round().clamp(0.0, 100.0) as u8
}

/// Dedup/cooldown key for one scan candidate.
///
/// Aggregates by scanned destination (`dest_ip|proto`). Matches the key
/// persisted in `behavior_cooldowns.dedup_key` and the key constructed by
/// [`analyze_scan`], so the round-level cooldown prefilter and the
/// per-finding fallback check agree exactly.
#[must_use]
pub fn scan_dedup_key(dest_ip: IpAddr, proto: &str) -> String {
    let dest_ip = canonical_ip(dest_ip);
    let proto = normalize_proto(proto);
    truncate_chars(&format!("{dest_ip}|{proto}"), MAX_STATE_KEY_CHARS)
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
        if obs.dest_ip.is_unspecified() || obs.representative_src.is_unspecified() {
            continue;
        }
        if obs.ports < min_ports && obs.sources < min_hosts {
            continue;
        }
        let dest_ip = crate::enrich::asset::canonical_ip(obs.dest_ip);
        let src_ip = crate::enrich::asset::canonical_ip(obs.representative_src);
        let port = if obs.representative_port == 0 {
            obs.sample_ports.first().copied().unwrap_or(0)
        } else {
            obs.representative_port
        };
        let score = scan_score(obs.ports, obs.sources, obs.flows, min_ports, min_hosts);
        let sample_sources: Vec<String> = obs
            .sample_sources
            .iter()
            .map(|ip| crate::enrich::asset::canonical_ip(*ip).to_string())
            .collect();
        let summary = format!(
            "{} 在 {} 秒内被 {} 个源扫描 {} 个端口（{} 条流）",
            dest_ip, window_secs, obs.sources, obs.ports, obs.flows
        );
        let evidence = json!({
            "sources": obs.sources,
            "ports": obs.ports,
            "flows": obs.flows,
            "window_secs": window_secs,
            "sample_ports": obs.sample_ports,
            "sample_sources": sample_sources,
        });
        let proto = normalize_proto(&obs.proto);
        findings.push(Finding {
            model: "scan",
            model_name: NAME_SCAN,
            signature_id: SIG_SCAN,
            event_type: EVENT_TYPE,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip,
            src_port: 0,
            dest_ip,
            dest_port: port,
            proto: proto.clone(),
            app_proto: String::new(),
            evidence,
            dedup_key: scan_dedup_key(obs.dest_ip, &obs.proto),
            flow_tuple: None,
        });
    }
    findings.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.dedup_key.cmp(&b.dedup_key))
    });
    findings.truncate(MAX_SCAN_CANDIDATES_PER_MODEL);
    findings
}

// --- unknown-threat baseline models ---------------------------------------

/// Baseline excluded domain suffixes (lower-case, without a leading dot).
const BASELINE_EXCLUDED_DOMAIN_SUFFIXES: &[&str] = &[
    "arpa",
    "local",
    "lan",
    "internal",
    "localhost",
    "invalid",
    "test",
];

/// Maximum accepted length (characters) of a DNS domain baseline key.
pub const MAX_BASELINE_DOMAIN_CHARS: usize = 253;
/// Maximum accepted length (characters) of a TLS fingerprint identity.
/// Matches the SQL `length(...) <= 128` bounds; overlong values are treated
/// as missing.
pub const MAX_FINGERPRINT_CHARS: usize = 128;

/// A baseline seed entry ready for `seed_seen_baseline`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineSeedEntry {
    /// Seen key (`domain`, `asn:<n>`, `ja4:<hash>` / `ja3:<hash>`).
    pub key: String,
    /// Earliest observation timestamp in the seed window.
    pub first_ts: DateTime<Utc>,
    /// Observed count stored as `observed_count`.
    pub observed: u64,
}

/// Normalize a DNS query name for the new-domain baseline.
///
/// Lower-cases, strips trailing dots and rejects empty names, control
/// characters, single-label names, names longer than 253 characters and
/// local/reserved suffixes. ClickHouse prefilters `length(query) <= 255`
/// in bytes while this check counts characters; for ASCII DNS names the two
/// agree, and a non-ASCII name whose UTF-8 length exceeds 255 bytes is
/// dropped by SQL before reaching the model.
#[must_use]
pub fn normalize_new_domain(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    let cleaned = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if cleaned.is_empty()
        || cleaned.chars().count() > MAX_BASELINE_DOMAIN_CHARS
        || !cleaned.contains('.')
        || cleaned.split('.').any(str::is_empty)
    {
        return None;
    }
    for suffix in BASELINE_EXCLUDED_DOMAIN_SUFFIXES {
        if cleaned == *suffix || cleaned.ends_with(&format!(".{suffix}")) {
            return None;
        }
    }
    Some(cleaned)
}

/// Raw seed row for the new-domain baseline.
#[derive(Debug, Clone)]
pub struct DomainSeedObservation {
    /// Raw query name from ClickHouse.
    pub domain: String,
    /// Matching DNS rows.
    pub queries: u64,
    /// Earliest timestamp in the seed window.
    pub first_ts: DateTime<Utc>,
}

/// Convert seed rows into normalized, merged baseline entries.
#[must_use]
pub fn new_domain_seed_entries(rows: &[DomainSeedObservation]) -> Vec<BaselineSeedEntry> {
    let mut merged: BTreeMap<String, (DateTime<Utc>, u64)> = BTreeMap::new();
    for row in rows {
        let Some(domain) = normalize_new_domain(&row.domain) else {
            continue;
        };
        merged
            .entry(domain)
            .and_modify(|(first_ts, queries)| {
                *first_ts = (*first_ts).min(row.first_ts);
                *queries = queries.saturating_add(row.queries);
            })
            .or_insert((row.first_ts, row.queries));
    }
    merged
        .into_iter()
        .map(|(key, (first_ts, observed))| BaselineSeedEntry {
            key,
            first_ts,
            observed,
        })
        .collect()
}

/// Aggregated observation of one DNS name for the new-domain baseline.
#[derive(Debug, Clone)]
pub struct NewDomainObservation {
    /// Raw query name (normalized/merged by the model helpers).
    pub domain: String,
    /// Matching DNS queries across all hosts.
    pub queries: u64,
    /// Distinct internal client hosts reported by SQL. For merged variant
    /// groups this is a lower bound because client lists are capped (`<=64`).
    pub hosts: u64,
    /// Bounded client host list used to merge tail-dot/case variants.
    pub clients: Vec<IpAddr>,
    /// Representative client host.
    pub src_ip: IpAddr,
    /// Representative DNS server.
    pub dest_ip: IpAddr,
    /// Representative DNS server port.
    pub dest_port: u16,
    /// Representative transport protocol.
    pub proto: String,
    /// Earliest timestamp in the window.
    pub first_ts: DateTime<Utc>,
}

struct DomainAccum {
    queries: u64,
    hosts: u64,
    clients: BTreeSet<IpAddr>,
    src_ip: IpAddr,
    dest_ip: IpAddr,
    dest_port: u16,
    proto: String,
    first_ts: DateTime<Utc>,
}

/// Normalize and merge new-domain observations by seen key.
#[must_use]
pub fn merge_new_domain_observations(
    observations: &[NewDomainObservation],
) -> Vec<NewDomainObservation> {
    let mut merged: BTreeMap<String, DomainAccum> = BTreeMap::new();
    for obs in observations {
        let Some(domain) = normalize_new_domain(&obs.domain) else {
            continue;
        };
        match merged.get_mut(&domain) {
            Some(acc) => {
                acc.queries = acc.queries.saturating_add(obs.queries);
                acc.hosts = acc.hosts.max(obs.hosts);
                acc.clients.extend(obs.clients.iter().copied());
                if obs.first_ts < acc.first_ts {
                    acc.first_ts = obs.first_ts;
                    acc.src_ip = obs.src_ip;
                    acc.dest_ip = obs.dest_ip;
                    acc.dest_port = obs.dest_port;
                    acc.proto = obs.proto.trim().to_owned();
                }
            }
            None => {
                merged.insert(
                    domain,
                    DomainAccum {
                        queries: obs.queries,
                        hosts: obs.hosts,
                        clients: obs.clients.iter().copied().collect(),
                        src_ip: obs.src_ip,
                        dest_ip: obs.dest_ip,
                        dest_port: obs.dest_port,
                        proto: obs.proto.trim().to_owned(),
                        first_ts: obs.first_ts,
                    },
                );
            }
        }
    }
    merged
        .into_iter()
        .map(|(domain, acc)| NewDomainObservation {
            domain,
            queries: acc.queries,
            hosts: acc.hosts.max(acc.clients.len() as u64),
            clients: acc.clients.iter().copied().collect(),
            src_ip: acc.src_ip,
            dest_ip: acc.dest_ip,
            dest_port: acc.dest_port,
            proto: acc.proto,
            first_ts: acc.first_ts,
        })
        .collect()
}

/// Score for a new-domain finding (single observation ~60, multi-host rises).
#[must_use]
pub fn new_domain_score(queries: u64, hosts: u64) -> u8 {
    let query_bonus = queries.saturating_sub(1).min(20) as f64 * 0.5;
    let host_bonus = hosts.saturating_sub(1).min(10) as f64 * 1.5;
    (60.0 + query_bonus + host_bonus).round().clamp(0.0, 100.0) as u8
}

/// Build new-domain findings for normalized domains not in `existing`.
#[must_use]
pub fn new_domain_findings(
    observations: &[NewDomainObservation],
    existing: &HashSet<String>,
    _window_start: DateTime<Utc>,
    _window_end: DateTime<Utc>,
) -> Vec<Finding> {
    let merged = merge_new_domain_observations(observations);
    let mut findings = Vec::new();
    for obs in merged {
        if existing.contains(&obs.domain) {
            continue;
        }
        let score = new_domain_score(obs.queries, obs.hosts);
        let first_seen = rfc3339(obs.first_ts);
        let sample_hosts: Vec<String> = obs
            .clients
            .iter()
            .take(3)
            .map(ToString::to_string)
            .collect();
        let summary = format!(
            "内网主机首次查询域名 {}，窗口内 {} 次查询，涉及 {} 个内网主机",
            obs.domain, obs.queries, obs.hosts
        );
        let evidence = json!({
            "domain": obs.domain,
            "queries": obs.queries,
            "hosts": obs.hosts,
            "sample_hosts": sample_hosts,
            "first_seen": first_seen,
        });
        findings.push(Finding {
            model: "new_domain",
            model_name: NAME_NEW_DOMAIN,
            signature_id: SIG_NEW_DOMAIN,
            event_type: EVENT_TYPE_NEW_DOMAIN,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip: obs.src_ip,
            src_port: 0,
            dest_ip: obs.dest_ip,
            dest_port: obs.dest_port,
            proto: normalize_proto(&obs.proto),
            app_proto: String::new(),
            evidence,
            dedup_key: truncate_chars(&obs.domain, MAX_STATE_KEY_CHARS),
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

/// Seen key for an ASN baseline entry.
#[must_use]
pub fn asn_seen_key(asn: u32) -> String {
    format!("asn:{asn}")
}

/// Raw per-destination ASN query observation.
#[derive(Debug, Clone)]
pub struct AsnDestinationObservation {
    /// External destination address.
    pub dest_ip: IpAddr,
    /// Number of flows to the destination.
    pub connections: u64,
    /// Distinct internal source hosts reported by SQL.
    pub hosts: u64,
    /// Bounded client host list.
    pub clients: Vec<IpAddr>,
    /// Earliest timestamp in the window.
    pub first_ts: DateTime<Utc>,
}

/// Enriched ASN observation (GeoIP fields attached in `mod.rs`).
#[derive(Debug, Clone)]
pub struct NewAsnObservation {
    /// Autonomous system number; 0 means unknown and is skipped.
    pub asn: u32,
    /// Organisation name.
    pub org: String,
    /// Country code.
    pub country: String,
    /// External destination address.
    pub dest_ip: IpAddr,
    /// Number of flows to the destination.
    pub connections: u64,
    /// Distinct internal source hosts reported by SQL.
    pub hosts: u64,
    /// Bounded client host list.
    pub clients: Vec<IpAddr>,
    /// Earliest timestamp in the window.
    pub first_ts: DateTime<Utc>,
}

/// Merged ASN observation, one per autonomous system.
#[derive(Debug, Clone, PartialEq)]
pub struct MergedAsnObservation {
    /// Seen/dedup key `asn:<n>`.
    pub key: String,
    /// Autonomous system number.
    pub asn: u32,
    /// Organisation name.
    pub org: String,
    /// Country code.
    pub country: String,
    /// Total connections across all destinations.
    pub connections: u64,
    /// Distinct internal client hosts; a lower bound after bounded client
    /// list merging (`<=64` clients per destination group).
    pub hosts: u64,
    /// Bounded client host list.
    pub clients: Vec<IpAddr>,
    /// Distinct destinations in this ASN.
    pub destinations: Vec<IpAddr>,
    /// Earliest timestamp in the window.
    pub first_ts: DateTime<Utc>,
}

struct AsnAccum {
    org: String,
    country: String,
    connections: u64,
    hosts: u64,
    clients: BTreeSet<IpAddr>,
    destinations: BTreeSet<IpAddr>,
    first_ts: DateTime<Utc>,
}

/// Merge enriched observations by ASN, skipping entries without an ASN.
#[must_use]
pub fn merge_new_asn_observations(observations: &[NewAsnObservation]) -> Vec<MergedAsnObservation> {
    let mut sorted: Vec<&NewAsnObservation> = observations.iter().collect();
    sorted.sort_by(|a, b| {
        a.dest_ip
            .to_string()
            .cmp(&b.dest_ip.to_string())
            .then_with(|| a.first_ts.cmp(&b.first_ts))
    });
    let mut merged: BTreeMap<u32, AsnAccum> = BTreeMap::new();
    for obs in sorted {
        if obs.asn == 0 {
            continue;
        }
        match merged.get_mut(&obs.asn) {
            Some(acc) => {
                acc.connections = acc.connections.saturating_add(obs.connections);
                acc.hosts = acc.hosts.max(obs.hosts);
                acc.clients.extend(obs.clients.iter().copied());
                acc.destinations.insert(obs.dest_ip);
                acc.first_ts = acc.first_ts.min(obs.first_ts);
                if acc.org.is_empty() && !obs.org.trim().is_empty() {
                    acc.org = truncate_chars(obs.org.trim(), MAX_EVIDENCE_STRING_CHARS);
                }
                if acc.country.is_empty() && !obs.country.trim().is_empty() {
                    acc.country = truncate_chars(obs.country.trim(), MAX_EVIDENCE_STRING_CHARS);
                }
            }
            None => {
                merged.insert(
                    obs.asn,
                    AsnAccum {
                        org: truncate_chars(obs.org.trim(), MAX_EVIDENCE_STRING_CHARS),
                        country: truncate_chars(obs.country.trim(), MAX_EVIDENCE_STRING_CHARS),
                        connections: obs.connections,
                        hosts: obs.hosts,
                        clients: obs.clients.iter().copied().collect(),
                        destinations: [obs.dest_ip].into_iter().collect(),
                        first_ts: obs.first_ts,
                    },
                );
            }
        }
    }
    merged
        .into_iter()
        .map(|(asn, acc)| MergedAsnObservation {
            key: asn_seen_key(asn),
            asn,
            org: acc.org,
            country: acc.country,
            connections: acc.connections,
            hosts: acc.hosts.max(acc.clients.len() as u64),
            clients: acc.clients.iter().copied().collect(),
            destinations: acc.destinations.iter().copied().collect(),
            first_ts: acc.first_ts,
        })
        .collect()
}

/// Convert merged ASN observations into baseline seed entries.
#[must_use]
pub fn new_asn_seed_entries(observations: &[NewAsnObservation]) -> Vec<BaselineSeedEntry> {
    merge_new_asn_observations(observations)
        .into_iter()
        .map(|obs| BaselineSeedEntry {
            key: obs.key,
            first_ts: obs.first_ts,
            observed: obs.connections,
        })
        .collect()
}

/// Score for a new-ASN finding.
#[must_use]
pub fn new_asn_score(connections: u64, hosts: u64, destinations: u64) -> u8 {
    let connection_bonus = connections.saturating_sub(1).min(20) as f64 * 0.4;
    let host_bonus = hosts.saturating_sub(1).min(10) as f64 * 1.5;
    let destination_bonus = destinations.saturating_sub(1).min(10) as f64 * 1.0;
    (65.0 + connection_bonus + host_bonus + destination_bonus)
        .round()
        .clamp(0.0, 100.0) as u8
}

/// Build new-ASN findings for ASNs not in `existing`.
#[must_use]
pub fn new_asn_findings(
    observations: &[NewAsnObservation],
    existing: &HashSet<String>,
    _window_start: DateTime<Utc>,
    _window_end: DateTime<Utc>,
) -> Vec<Finding> {
    let merged = merge_new_asn_observations(observations);
    let mut findings = Vec::new();
    for obs in merged {
        if existing.contains(&obs.key) {
            continue;
        }
        let score = new_asn_score(obs.connections, obs.hosts, obs.destinations.len() as u64);
        let src_ip = obs
            .clients
            .first()
            .copied()
            .or_else(|| obs.destinations.first().copied())
            .unwrap_or_else(|| "0.0.0.0".parse().expect("valid unspecified address"));
        let dest_ip = obs
            .destinations
            .first()
            .copied()
            .unwrap_or_else(|| "0.0.0.0".parse().expect("valid unspecified address"));
        let sample_hosts: Vec<String> = obs
            .clients
            .iter()
            .take(3)
            .map(ToString::to_string)
            .collect();
        let sample_destinations: Vec<String> = obs
            .destinations
            .iter()
            .take(3)
            .map(ToString::to_string)
            .collect();
        let first_seen = rfc3339(obs.first_ts);
        let summary = format!(
            "内网主机首次外联 ASN {}（{}），窗口内 {} 条连接，{} 个主机访问 {} 个目的地址",
            obs.asn,
            if obs.org.is_empty() {
                "未知组织"
            } else {
                obs.org.as_str()
            },
            obs.connections,
            obs.hosts,
            obs.destinations.len()
        );
        let evidence = json!({
            "asn": obs.asn,
            "org": obs.org,
            "country": obs.country,
            "connections": obs.connections,
            "hosts": obs.hosts,
            "destinations": obs.destinations.len(),
            "sample_hosts": sample_hosts,
            "sample_destinations": sample_destinations,
            "first_seen": first_seen,
        });
        findings.push(Finding {
            model: "new_asn",
            model_name: NAME_NEW_ASN,
            signature_id: SIG_NEW_ASN,
            event_type: EVENT_TYPE_NEW_ASN,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip,
            src_port: 0,
            dest_ip,
            dest_port: 0,
            proto: normalize_proto(""),
            app_proto: String::new(),
            evidence,
            dedup_key: truncate_chars(&obs.key, MAX_STATE_KEY_CHARS),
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

/// Normalized TLS fingerprint identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FingerprintIdentity {
    /// Seen/dedup key `ja4:<hash>` or `ja3:<hash>` (lower-case).
    pub key: String,
    /// `"ja4"` or `"ja3"`.
    pub kind: &'static str,
    /// Normalized hash value.
    pub fingerprint: String,
}

/// Compute the identity of a TLS record: JA4 when present, otherwise JA3.
///
/// The SQL queries bound `length(ja4)`/`length(ja3)` in bytes (`<= 128`) and
/// treat overlong values as missing; this helper uses character count. Real
/// TLS hashes are ASCII so the two limits are identical; a non-ASCII value
/// can pass this check while SQL drops it earlier.
#[must_use]
pub fn fingerprint_identity(ja3: &str, ja4: &str) -> Option<FingerprintIdentity> {
    let ja4 = ja4.trim().to_ascii_lowercase();
    let ja3 = ja3.trim().to_ascii_lowercase();
    let (kind, fingerprint) = if !ja4.is_empty() {
        ("ja4", ja4)
    } else if !ja3.is_empty() {
        ("ja3", ja3)
    } else {
        return None;
    };
    if fingerprint.chars().count() > MAX_FINGERPRINT_CHARS {
        return None;
    }
    Some(FingerprintIdentity {
        key: format!("{kind}:{fingerprint}"),
        kind,
        fingerprint,
    })
}

/// Raw seed row for the TLS fingerprint baseline.
#[derive(Debug, Clone)]
pub struct FingerprintSeedObservation {
    /// Client JA3 hash.
    pub ja3: String,
    /// JA4 fingerprint.
    pub ja4: String,
    /// Matching TLS rows.
    pub connections: u64,
    /// Earliest timestamp in the seed window.
    pub first_ts: DateTime<Utc>,
}

/// Convert seed rows into normalized, merged baseline entries.
#[must_use]
pub fn new_fingerprint_seed_entries(rows: &[FingerprintSeedObservation]) -> Vec<BaselineSeedEntry> {
    let mut merged: BTreeMap<String, (DateTime<Utc>, u64)> = BTreeMap::new();
    for row in rows {
        let Some(identity) = fingerprint_identity(&row.ja3, &row.ja4) else {
            continue;
        };
        merged
            .entry(identity.key)
            .and_modify(|(first_ts, connections)| {
                *first_ts = (*first_ts).min(row.first_ts);
                *connections = connections.saturating_add(row.connections);
            })
            .or_insert((row.first_ts, row.connections));
    }
    merged
        .into_iter()
        .map(|(key, (first_ts, observed))| BaselineSeedEntry {
            key,
            first_ts,
            observed,
        })
        .collect()
}

/// Aggregated observation of one TLS fingerprint for the baseline model.
#[derive(Debug, Clone)]
pub struct NewFingerprintObservation {
    /// Client JA3 hash.
    pub ja3: String,
    /// JA4 fingerprint.
    pub ja4: String,
    /// SNI (representative).
    pub sni: String,
    /// Matching TLS rows.
    pub connections: u64,
    /// Distinct internal client hosts reported by SQL; lower bound after
    /// bounded client list merging.
    pub hosts: u64,
    /// Total distinct destination addresses (`uniqExact`); for merged variant
    /// groups this is the maximum of the per-group totals.
    pub destinations: u64,
    /// Bounded client host list.
    pub clients: Vec<IpAddr>,
    /// Representative destination addresses (sampled, at most 3 from SQL).
    pub sample_destinations: Vec<IpAddr>,
    /// Representative client host.
    pub src_ip: IpAddr,
    /// Representative destination.
    pub dest_ip: IpAddr,
    /// Representative destination port.
    pub dest_port: u16,
    /// Representative transport protocol.
    pub proto: String,
    /// Earliest timestamp in the window.
    pub first_ts: DateTime<Utc>,
}

struct FingerprintAccum {
    ja3: String,
    ja4: String,
    sni: String,
    connections: u64,
    hosts: u64,
    destination_count: u64,
    clients: BTreeSet<IpAddr>,
    sample_destinations: BTreeSet<IpAddr>,
    src_ip: IpAddr,
    dest_ip: IpAddr,
    dest_port: u16,
    proto: String,
    first_ts: DateTime<Utc>,
}

/// Normalize and merge TLS fingerprint observations by identity key.
#[must_use]
pub fn merge_new_fingerprint_observations(
    observations: &[NewFingerprintObservation],
) -> Vec<NewFingerprintObservation> {
    let mut merged: BTreeMap<String, FingerprintAccum> = BTreeMap::new();
    for obs in observations {
        let Some(identity) = fingerprint_identity(&obs.ja3, &obs.ja4) else {
            continue;
        };
        let ja3 = obs.ja3.trim().to_ascii_lowercase();
        let ja4 = obs.ja4.trim().to_ascii_lowercase();
        let sni = truncate_chars(obs.sni.trim(), MAX_DOMAIN_CHARS);
        match merged.get_mut(&identity.key) {
            Some(acc) => {
                acc.connections = acc.connections.saturating_add(obs.connections);
                acc.hosts = acc.hosts.max(obs.hosts);
                acc.destination_count = acc.destination_count.max(obs.destinations);
                acc.clients.extend(obs.clients.iter().copied());
                acc.sample_destinations
                    .extend(obs.sample_destinations.iter().copied());
                acc.sample_destinations.insert(obs.dest_ip);
                if obs.first_ts < acc.first_ts {
                    acc.first_ts = obs.first_ts;
                    acc.src_ip = obs.src_ip;
                    acc.dest_ip = obs.dest_ip;
                    acc.dest_port = obs.dest_port;
                    acc.proto = obs.proto.trim().to_owned();
                    if !sni.is_empty() {
                        acc.sni = sni;
                    }
                } else if acc.sni.is_empty() && !sni.is_empty() {
                    acc.sni = sni.clone();
                }
                if acc.ja3.is_empty() && !ja3.is_empty() {
                    acc.ja3 = ja3;
                }
                if acc.ja4.is_empty() && !ja4.is_empty() {
                    acc.ja4 = ja4;
                }
            }
            None => {
                let mut sample_destinations: BTreeSet<IpAddr> =
                    obs.sample_destinations.iter().copied().collect();
                sample_destinations.insert(obs.dest_ip);
                merged.insert(
                    identity.key,
                    FingerprintAccum {
                        ja3,
                        ja4,
                        sni,
                        connections: obs.connections,
                        hosts: obs.hosts,
                        destination_count: obs.destinations,
                        clients: obs.clients.iter().copied().collect(),
                        sample_destinations,
                        src_ip: obs.src_ip,
                        dest_ip: obs.dest_ip,
                        dest_port: obs.dest_port,
                        proto: obs.proto.trim().to_owned(),
                        first_ts: obs.first_ts,
                    },
                );
            }
        }
    }
    merged
        .into_values()
        .map(|acc| NewFingerprintObservation {
            ja3: acc.ja3,
            ja4: acc.ja4,
            sni: acc.sni,
            connections: acc.connections,
            hosts: acc.hosts.max(acc.clients.len() as u64),
            destinations: acc
                .destination_count
                .max(acc.sample_destinations.len() as u64),
            clients: acc.clients.iter().copied().collect(),
            sample_destinations: acc.sample_destinations.iter().copied().take(3).collect(),
            src_ip: acc.src_ip,
            dest_ip: acc.dest_ip,
            dest_port: acc.dest_port,
            proto: acc.proto,
            first_ts: acc.first_ts,
        })
        .collect()
}

/// Score for a new-fingerprint finding.
#[must_use]
pub fn new_fingerprint_score(connections: u64, hosts: u64, destinations: u64) -> u8 {
    let connection_bonus = connections.saturating_sub(1).min(20) as f64 * 0.5;
    let host_bonus = hosts.saturating_sub(1).min(10) as f64 * 1.25;
    let destination_bonus = destinations.saturating_sub(1).min(10) as f64 * 0.5;
    (60.0 + connection_bonus + host_bonus + destination_bonus)
        .round()
        .clamp(0.0, 100.0) as u8
}

/// Build new-fingerprint findings for identities not in `existing`.
#[must_use]
pub fn new_fingerprint_findings(
    observations: &[NewFingerprintObservation],
    existing: &HashSet<String>,
    _window_start: DateTime<Utc>,
    _window_end: DateTime<Utc>,
) -> Vec<Finding> {
    let merged = merge_new_fingerprint_observations(observations);
    let mut findings = Vec::new();
    for obs in merged {
        let Some(identity) = fingerprint_identity(&obs.ja3, &obs.ja4) else {
            continue;
        };
        if existing.contains(&identity.key) {
            continue;
        }
        let score = new_fingerprint_score(obs.connections, obs.hosts, obs.destinations);
        let sample_hosts: Vec<String> = obs
            .clients
            .iter()
            .take(3)
            .map(ToString::to_string)
            .collect();
        let sample_destinations: Vec<String> = obs
            .sample_destinations
            .iter()
            .take(3)
            .map(ToString::to_string)
            .collect();
        let first_seen = rfc3339(obs.first_ts);
        let summary = format!(
            "内网主机首次使用 TLS 指纹 {}（{}），窗口内 {} 个连接，{} 个主机访问 {} 个目的地址",
            identity.fingerprint, identity.kind, obs.connections, obs.hosts, obs.destinations
        );
        let evidence = json!({
            "fingerprint_kind": identity.kind,
            "fingerprint": identity.fingerprint,
            "ja3": truncate_chars(&obs.ja3, MAX_EVIDENCE_STRING_CHARS),
            "ja4": truncate_chars(&obs.ja4, MAX_EVIDENCE_STRING_CHARS),
            "sni": truncate_chars(&obs.sni, MAX_DOMAIN_CHARS),
            "connections": obs.connections,
            "hosts": obs.hosts,
            "destinations": obs.destinations,
            "sample_hosts": sample_hosts,
            "sample_destinations": sample_destinations,
            "first_seen": first_seen,
        });
        findings.push(Finding {
            model: "new_fingerprint",
            model_name: NAME_NEW_FINGERPRINT,
            signature_id: SIG_NEW_FINGERPRINT,
            event_type: EVENT_TYPE_NEW_FINGERPRINT,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip: obs.src_ip,
            src_port: 0,
            dest_ip: obs.dest_ip,
            dest_port: obs.dest_port,
            proto: normalize_proto(&obs.proto),
            app_proto: String::new(),
            evidence,
            dedup_key: truncate_chars(&identity.key, MAX_STATE_KEY_CHARS),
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

/// Normalize an X.509 subject/issuer DN for self-signed comparison.
///
/// Heuristic: lower-case, split on commas, collapse internal whitespace in
/// each RDN, drop empty items, sort and join with `,`. It intentionally does
/// not parse RFC 4514 escapes or multi-valued RDNs, so a certificate with
/// escaped commas in a value can be misclassified.
#[must_use]
pub fn normalize_dn(dn: &str) -> String {
    let mut parts: Vec<String> = dn
        .to_ascii_lowercase()
        .split(',')
        .map(|part| part.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|part| !part.is_empty())
        .collect();
    parts.sort();
    parts.join(",")
}

/// Heuristic self-signed check: normalized subject equals normalized issuer.
#[must_use]
pub fn is_self_signed_dn(subject: &str, issuer: &str) -> bool {
    let subject = normalize_dn(subject);
    let issuer = normalize_dn(issuer);
    !subject.is_empty() && subject == issuer
}

/// Aggregated TLS certificate observation for the self-signed model.
#[derive(Debug, Clone)]
pub struct SelfSignedObservation {
    /// Representative client address.
    pub src_ip: IpAddr,
    /// Representative destination address.
    pub dest_ip: IpAddr,
    /// Representative destination port.
    pub dest_port: u16,
    /// Representative transport protocol.
    pub proto: String,
    /// SNI.
    pub sni: String,
    /// Certificate fingerprint.
    pub fingerprint: String,
    /// Certificate subject.
    pub subject: String,
    /// Certificate issuer.
    pub issuer: String,
    /// Negotiated TLS version.
    pub tls_version: String,
    /// Certificate validity start.
    pub not_before: DateTime<Utc>,
    /// Certificate validity end.
    pub not_after: DateTime<Utc>,
    /// Matching TLS rows.
    pub connections: u64,
    /// Distinct internal client hosts reported by SQL; a lower bound after
    /// merging same-fingerprint groups with bounded client lists.
    pub hosts: u64,
    /// Bounded client host list.
    pub clients: Vec<IpAddr>,
    /// Representative destination addresses.
    pub sample_destinations: Vec<IpAddr>,
    /// Earliest timestamp in the window.
    pub first_ts: DateTime<Utc>,
}

struct SelfSignedAccum {
    src_ip: IpAddr,
    dest_ip: IpAddr,
    dest_port: u16,
    proto: String,
    sni: String,
    fingerprint: String,
    subject: String,
    issuer: String,
    tls_version: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    connections: u64,
    hosts: u64,
    clients: BTreeSet<IpAddr>,
    destinations: BTreeSet<IpAddr>,
    first_ts: DateTime<Utc>,
}

/// Effective certificate fingerprint: empty when absent or overlong, matching
/// the SQL `<= MAX_FINGERPRINT_CHARS` bound (overlong values are treated as
/// missing so the dedup key falls back to the normalized DN).
fn self_signed_fingerprint(obs: &SelfSignedObservation) -> &str {
    let fingerprint = obs.fingerprint.trim();
    if fingerprint.chars().count() <= MAX_FINGERPRINT_CHARS {
        fingerprint
    } else {
        ""
    }
}

fn self_signed_key(obs: &SelfSignedObservation) -> Option<String> {
    if !is_self_signed_dn(&obs.subject, &obs.issuer) {
        return None;
    }
    let fingerprint = self_signed_fingerprint(obs);
    let key = if !fingerprint.is_empty() {
        format!("cert:{fingerprint}")
    } else {
        format!("cert:dn:{}", normalize_dn(&obs.subject))
    };
    Some(truncate_chars(&key, MAX_STATE_KEY_CHARS))
}

/// Score for a self-signed certificate finding (~72..=84, always severity 3).
#[must_use]
pub fn self_signed_score(connections: u64, hosts: u64) -> u8 {
    let connection_bonus = connections.saturating_sub(1).min(25) as f64 * 0.25;
    let host_bonus = hosts.saturating_sub(1).min(10) as f64 * 1.0;
    (72.0 + connection_bonus + host_bonus)
        .round()
        .clamp(72.0, 84.0) as u8
}

fn validity_days(not_before: DateTime<Utc>, not_after: DateTime<Utc>) -> i64 {
    if not_after <= not_before {
        return 0;
    }
    (not_after - not_before).num_days().max(0)
}

/// Analyze TLS certificate observations and return self-signed findings.
#[must_use]
pub fn analyze_self_signed(observations: &[SelfSignedObservation]) -> Vec<Finding> {
    let mut merged: BTreeMap<String, SelfSignedAccum> = BTreeMap::new();
    for obs in observations {
        if !is_internal_ip(obs.src_ip) || is_internal_ip(obs.dest_ip) {
            continue;
        }
        if obs.src_ip.is_unspecified() || obs.dest_ip.is_unspecified() {
            continue;
        }
        let Some(key) = self_signed_key(obs) else {
            continue;
        };
        let sni = truncate_chars(obs.sni.trim(), MAX_DOMAIN_CHARS);
        match merged.get_mut(&key) {
            Some(acc) => {
                acc.connections = acc.connections.saturating_add(obs.connections);
                acc.hosts = acc.hosts.max(obs.hosts);
                acc.clients.extend(obs.clients.iter().copied());
                acc.destinations
                    .extend(obs.sample_destinations.iter().copied());
                acc.destinations.insert(obs.dest_ip);
                acc.not_before = acc.not_before.min(obs.not_before);
                acc.not_after = acc.not_after.max(obs.not_after);
                if obs.first_ts < acc.first_ts {
                    acc.first_ts = obs.first_ts;
                    acc.src_ip = obs.src_ip;
                    acc.dest_ip = obs.dest_ip;
                    acc.dest_port = obs.dest_port;
                    acc.proto = obs.proto.trim().to_owned();
                }
                if acc.sni.is_empty() && !sni.is_empty() {
                    acc.sni = sni;
                }
            }
            None => {
                let mut destinations: BTreeSet<IpAddr> =
                    obs.sample_destinations.iter().copied().collect();
                destinations.insert(obs.dest_ip);
                merged.insert(
                    key,
                    SelfSignedAccum {
                        src_ip: obs.src_ip,
                        dest_ip: obs.dest_ip,
                        dest_port: obs.dest_port,
                        proto: obs.proto.trim().to_owned(),
                        sni,
                        fingerprint: self_signed_fingerprint(obs).to_owned(),
                        subject: truncate_chars(obs.subject.trim(), MAX_EVIDENCE_STRING_CHARS),
                        issuer: truncate_chars(obs.issuer.trim(), MAX_EVIDENCE_STRING_CHARS),
                        tls_version: truncate_chars(
                            obs.tls_version.trim(),
                            MAX_EVIDENCE_STRING_CHARS,
                        ),
                        not_before: obs.not_before,
                        not_after: obs.not_after,
                        connections: obs.connections,
                        hosts: obs.hosts,
                        clients: obs.clients.iter().copied().collect(),
                        destinations,
                        first_ts: obs.first_ts,
                    },
                );
            }
        }
    }

    let mut findings = Vec::new();
    for (key, acc) in merged {
        // Merged groups keep bounded client lists, so this is a lower bound of
        // the distinct internal client hosts.
        let hosts = acc.hosts.max(acc.clients.len() as u64);
        let score = self_signed_score(acc.connections, hosts);
        let days = validity_days(acc.not_before, acc.not_after);
        let sample_hosts: Vec<String> = acc
            .clients
            .iter()
            .take(3)
            .map(ToString::to_string)
            .collect();
        let sample_destinations: Vec<String> = acc
            .destinations
            .iter()
            .take(3)
            .map(ToString::to_string)
            .collect();
        let summary = format!(
            "内网主机连接自签证书站点 {}（指纹 {}，有效期 {} 天），窗口内 {} 个连接",
            if acc.sni.is_empty() {
                "未知"
            } else {
                &acc.sni
            },
            if acc.fingerprint.is_empty() {
                "未知"
            } else {
                &acc.fingerprint
            },
            days,
            acc.connections
        );
        let evidence = json!({
            "subject": acc.subject,
            "issuer": acc.issuer,
            "sni": acc.sni,
            "fingerprint": acc.fingerprint,
            "tls_version": acc.tls_version,
            "not_before": rfc3339(acc.not_before),
            "not_after": rfc3339(acc.not_after),
            "validity_days": days,
            "connections": acc.connections,
            "hosts": hosts,
            "sample_hosts": sample_hosts,
            "sample_destinations": sample_destinations,
            "first_seen": rfc3339(acc.first_ts),
        });
        findings.push(Finding {
            model: "self_signed",
            model_name: NAME_SELF_SIGNED,
            signature_id: SIG_SELF_SIGNED,
            event_type: EVENT_TYPE_SELF_SIGNED,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip: acc.src_ip,
            src_port: 0,
            dest_ip: acc.dest_ip,
            dest_port: acc.dest_port,
            proto: normalize_proto(&acc.proto),
            app_proto: String::new(),
            evidence,
            dedup_key: key,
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

/// Aggregated long-lived large outbound flow observation for the exfil model.
#[derive(Debug, Clone)]
pub struct ExfilObservation {
    /// Internal source address.
    pub src_ip: IpAddr,
    /// External destination address.
    pub dest_ip: IpAddr,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Flow duration in seconds (`flow_end - flow_start`).
    pub duration_secs: i64,
    /// Bytes sent by the internal source.
    pub bytes_toserver: u64,
    /// Bytes sent by the external destination.
    pub bytes_toclient: u64,
    /// Packets sent by the internal source.
    pub packets_toserver: u64,
    /// Packets sent by the external destination.
    pub packets_toclient: u64,
    /// Flow start timestamp.
    pub flow_start: DateTime<Utc>,
    /// Flow end timestamp.
    pub flow_end: DateTime<Utc>,
}

/// Deterministic exfiltration score (~70 at threshold, up to 90).
#[must_use]
pub fn exfil_score(
    duration_secs: u64,
    min_duration_secs: u64,
    bytes_toserver: u64,
    min_bytes: u64,
    outbound_ratio: f64,
    min_ratio: f64,
) -> u8 {
    let duration_ratio = if min_duration_secs == 0 {
        0.0
    } else {
        duration_secs as f64 / min_duration_secs as f64
    };
    let bytes_ratio = if min_bytes == 0 {
        0.0
    } else {
        bytes_toserver as f64 / min_bytes as f64
    };
    let ratio_bonus = if min_ratio >= 1.0 {
        if outbound_ratio >= 1.0 { 1.0 } else { 0.0 }
    } else if outbound_ratio >= min_ratio {
        ((outbound_ratio - min_ratio) / (1.0 - min_ratio)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let duration_component = duration_ratio.clamp(0.0, 2.0) * 5.0;
    let bytes_component = bytes_ratio.clamp(0.0, 2.0) * 5.0;
    let ratio_component = ratio_bonus * 10.0;
    (60.0 + duration_component + bytes_component + ratio_component)
        .round()
        .clamp(0.0, 100.0) as u8
}

/// Analyze flow observations and return long-lived large outbound findings.
#[must_use]
pub fn analyze_exfil(observations: &[ExfilObservation], config: &BehaviorConfig) -> Vec<Finding> {
    let min_duration = config.exfil_min_duration_secs;
    let min_bytes = config.exfil_min_bytes;
    let min_ratio = config.exfil_min_ratio;
    let mut findings = Vec::new();
    for obs in observations {
        if is_excluded_periodic_flow(
            obs.src_ip,
            obs.dest_ip,
            obs.dest_port,
            &obs.proto,
            &obs.app_proto,
        ) {
            continue;
        }
        if !is_internal_ip(obs.src_ip) || is_internal_ip(obs.dest_ip) {
            continue;
        }
        if obs.dest_ip.is_unspecified() {
            continue;
        }
        if obs.duration_secs <= 0 {
            continue;
        }
        let duration_secs = obs.duration_secs as u64;
        if duration_secs < min_duration || obs.bytes_toserver < min_bytes {
            continue;
        }
        let total = obs.bytes_toserver.saturating_add(obs.bytes_toclient).max(1);
        let ratio = obs.bytes_toserver as f64 / total as f64;
        if !ratio.is_finite() || ratio < min_ratio {
            continue;
        }
        let score = exfil_score(
            duration_secs,
            min_duration,
            obs.bytes_toserver,
            min_bytes,
            ratio,
            min_ratio,
        );
        let proto = normalize_proto(&obs.proto);
        let app_proto = truncate_chars(obs.app_proto.trim(), MAX_EVIDENCE_STRING_CHARS);
        let dedup_key = format!("{}>{}:{}/{}", obs.src_ip, obs.dest_ip, obs.dest_port, proto);
        let reasons = vec!["long_connection", "large_outbound"];
        let summary = format!(
            "{} → {}:{} 长连接大流量外传：持续 {} 秒，外发 {} 字节，出站占比 {:.2}",
            obs.src_ip, obs.dest_ip, obs.dest_port, duration_secs, obs.bytes_toserver, ratio
        );
        let evidence = json!({
            "duration_secs": duration_secs,
            "bytes_toserver": obs.bytes_toserver,
            "bytes_toclient": obs.bytes_toclient,
            "outbound_ratio": round3(ratio),
            "packets_toserver": obs.packets_toserver,
            "packets_toclient": obs.packets_toclient,
            "proto": proto,
            "app_proto": app_proto,
            "reasons": reasons,
            "flow_start": rfc3339(obs.flow_start),
            "flow_end": rfc3339(obs.flow_end),
        });
        findings.push(Finding {
            model: "exfil",
            model_name: NAME_EXFIL,
            signature_id: SIG_EXFIL,
            event_type: EVENT_TYPE_EXFIL,
            score,
            summary: truncate_chars(&summary, MAX_SUMMARY_CHARS),
            src_ip: obs.src_ip,
            src_port: 0,
            dest_ip: obs.dest_ip,
            dest_port: obs.dest_port,
            proto,
            app_proto: String::new(),
            evidence,
            dedup_key: truncate_chars(&dedup_key, MAX_STATE_KEY_CHARS),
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
        SIG_NEW_DOMAIN => "行为检测：新增域名",
        SIG_NEW_ASN => "行为检测：新增外联 ASN",
        SIG_NEW_FINGERPRINT => "行为检测：新增 TLS 指纹",
        SIG_SELF_SIGNED => "行为检测：自签证书",
        SIG_EXFIL => "行为检测：长连接大流量外传",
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

    fn tunnel_observations(src: &str, base_domain: &str) -> Vec<DnsQueryObservation> {
        let random = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
        (0..25)
            .map(|index| DnsQueryObservation {
                src_ip: ip(src),
                dest_ip: ip("223.5.5.5"),
                dest_port: 53,
                proto: "UDP".to_owned(),
                query: format!("{random}{index:02}.{base_domain}"),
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
            .collect()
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
        assert_eq!(signature_text(SIG_NEW_DOMAIN), "行为检测：新增域名");
        assert_eq!(signature_text(SIG_NEW_ASN), "行为检测：新增外联 ASN");
        assert_eq!(
            signature_text(SIG_NEW_FINGERPRINT),
            "行为检测：新增 TLS 指纹"
        );
        assert_eq!(signature_text(SIG_SELF_SIGNED), "行为检测：自签证书");
        assert_eq!(signature_text(SIG_EXFIL), "行为检测：长连接大流量外传");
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
            packets_toclient: 12,
            total_packets: 36,
            source_destinations: 1,
        };
        let scope = DnsSourceScope::default();
        let finding = analyze_beacon(&obs, &config, &scope).expect("beacon finding");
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
        assert!(analyze_beacon(&few, &config, &scope).is_none());

        // Irregular jitter.
        let mut noisy = obs.clone();
        noisy.times_millis = vec![
            0, 5_000, 100_000, 105_000, 300_000, 305_000, 700_000, 705_000, 900_000, 905_000,
            1_200_000, 1_205_000,
        ];
        let stats = interval_stats(&noisy.times_millis).unwrap();
        assert!(stats.jitter.is_finite() && stats.jitter > config.beacon_max_jitter);
        assert!(analyze_beacon(&noisy, &config, &scope).is_none());

        // Port 53 and short duration are excluded.
        let mut dns = obs.clone();
        dns.dest_port = 53;
        assert!(analyze_beacon(&dns, &config, &scope).is_none());
        let mut short = obs;
        short.times_millis = vec![0, 5_000];
        short.connections = 12;
        assert!(analyze_beacon(&short, &config, &scope).is_none());
    }

    #[test]
    fn beacon_rejects_single_packet_flows_and_scattered_sources() {
        let config = BehaviorConfig::default();
        let times: Vec<i64> = (0..12).map(|index| index * 60_000).collect();
        let base = BeaconObservation {
            src_ip: ip("10.0.0.10"),
            dest_ip: ip("198.51.100.20"),
            dest_port: 8443,
            proto: "TCP".to_owned(),
            app_proto: String::new(),
            times_millis: times,
            connections: 12,
            bytes_toserver: 1_000,
            bytes_toclient: 2_000,
            packets_toclient: 12,
            total_packets: 36,
            source_destinations: 1,
        };
        let scope = DnsSourceScope::default();
        // Scanner retry shape: 2 packets per flow (1 per direction) -> reject.
        let mut single_packet = base.clone();
        single_packet.total_packets = 24;
        assert!(analyze_beacon(&single_packet, &config, &scope).is_none());
        // Boundary: 35 total packets over 12 flows is below 3 per flow.
        let mut below = base.clone();
        below.total_packets = 35;
        assert!(analyze_beacon(&below, &config, &scope).is_none());
        // Exactly 3 packets per flow and one destination passes.
        assert!(analyze_beacon(&base, &config, &scope).is_some());
        // Source spreading over 4 destinations on the same port is rejected;
        // 3 destinations stay eligible.
        let mut spread = base.clone();
        spread.source_destinations = 4;
        assert!(analyze_beacon(&spread, &config, &scope).is_none());
        let mut max_spread = base.clone();
        max_spread.source_destinations = BEACON_MAX_SOURCE_DESTINATIONS;
        let finding =
            analyze_beacon(&max_spread, &config, &scope).expect("finding at destination boundary");
        assert_eq!(finding.evidence["total_packets"], 36);
        assert_eq!(finding.evidence["source_destinations"], 3);
        // 12 connections to a single destination with >=3 packets per flow
        // still passes and exposes the new evidence fields.
        let finding = analyze_beacon(&base, &config, &scope).expect("single destination beacon");
        assert_eq!(finding.evidence["connections"], 12);
        assert_eq!(finding.evidence["total_packets"], 36);
        assert_eq!(finding.evidence["source_destinations"], 1);
    }

    #[test]
    fn beacon_requires_scoped_sources_and_tcp_responses() {
        let config = BehaviorConfig::default();
        let times: Vec<i64> = (0..12).map(|index| index * 60_000).collect();
        let base = BeaconObservation {
            src_ip: ip("10.0.0.10"),
            dest_ip: ip("198.51.100.20"),
            dest_port: 8443,
            proto: "TCP".to_owned(),
            app_proto: String::new(),
            times_millis: times,
            connections: 12,
            bytes_toserver: 1_000,
            bytes_toclient: 2_000,
            packets_toclient: 12,
            total_packets: 36,
            source_destinations: 1,
        };
        let internal_scope = DnsSourceScope::default();
        assert!(analyze_beacon(&base, &config, &internal_scope).is_some());

        // External source is rejected unless covered by an asset network.
        let mut external = base.clone();
        external.src_ip = ip("2.57.122.89");
        assert!(
            analyze_beacon(&external, &config, &internal_scope).is_none(),
            "external source must not produce a beacon"
        );
        let asset_scope = DnsSourceScope::from_asset_cidrs(["2.57.122.0/24"]).unwrap();
        assert!(
            analyze_beacon(&external, &config, &asset_scope).is_some(),
            "manual asset network source must stay eligible"
        );

        // TCP requires at least one response packet per connection.
        let mut no_reply = base.clone();
        no_reply.packets_toclient = 0;
        assert!(
            analyze_beacon(&no_reply, &config, &internal_scope).is_none(),
            "TCP SYN-only probe with no reply must not be a beacon"
        );
        let mut partial_reply = base.clone();
        partial_reply.packets_toclient = 11;
        assert!(analyze_beacon(&partial_reply, &config, &internal_scope).is_none());
        let mut exact_reply = base.clone();
        exact_reply.packets_toclient = 12;
        assert!(analyze_beacon(&exact_reply, &config, &internal_scope).is_some());

        // UDP keeps its original semantics: no reply required.
        let mut udp = base.clone();
        udp.proto = "udp".to_owned();
        udp.packets_toclient = 0;
        assert!(
            analyze_beacon(&udp, &config, &internal_scope).is_some(),
            "UDP beacon without replies must remain eligible"
        );

        // Evidence exposes the response packet count.
        let finding = analyze_beacon(&base, &config, &internal_scope).unwrap();
        assert_eq!(finding.evidence["packets_toclient"], 12);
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
        let scope = DnsSourceScope::default();
        let findings = analyze_dns_tunnel(&observations, &config, &scope);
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

    fn cdn_like_observations(
        base_domain: &str,
        query_type: &str,
        rcode: &str,
        count: u32,
    ) -> Vec<DnsQueryObservation> {
        let random = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";
        (0..count)
            .map(|index| DnsQueryObservation {
                src_ip: ip("10.0.0.5"),
                dest_ip: ip("10.0.0.53"),
                dest_port: 53,
                proto: "UDP".to_owned(),
                query: format!("{random}{index:02}.{base_domain}"),
                query_type: query_type.to_owned(),
                rcode: rcode.to_owned(),
                hits: 1,
            })
            .collect()
    }

    #[test]
    fn dns_tunnel_requires_hidden_channel_signal_and_uses_subdomain_entropy() {
        let config = BehaviorConfig::default();
        let scope = DnsSourceScope::default();

        // Production CDN/wildcard false-positive shape: random-looking
        // subdomains, pure A/NOERROR, no TXT/NULL/ANY, no failures.
        let cdn = cdn_like_observations("azurefd.net", "A", "NOERROR", 25);
        assert!(
            analyze_dns_tunnel(&cdn, &config, &scope).is_empty(),
            "pure A/NOERROR CDN random subdomains must not alert"
        );

        // Same shape with even one TXT query carries a covert-channel signal.
        let mut with_txt = cdn_like_observations("azurefd.net", "A", "NOERROR", 25);
        with_txt[0].query_type = "TXT".to_owned();
        let findings = analyze_dns_tunnel(&with_txt, &config, &scope);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence["txt_null_queries"], 1);

        // Failure-ratio gate: 5/24 fails is below 0.25 and stays silent,
        // 6/24 is exactly 0.25 and triggers (no TXT needed).
        let mut below_threshold = cdn_like_observations("azurefd.net", "A", "NOERROR", 24);
        for obs in below_threshold.iter_mut().take(5) {
            obs.rcode = "NXDOMAIN".to_owned();
        }
        assert!(
            analyze_dns_tunnel(&below_threshold, &config, &scope).is_empty(),
            "failure ratio below 0.25 without TXT/NULL/ANY must not alert"
        );
        let mut at_threshold = cdn_like_observations("azurefd.net", "A", "NOERROR", 24);
        for obs in at_threshold.iter_mut().take(6) {
            obs.rcode = "NXDOMAIN".to_owned();
        }
        let findings = analyze_dns_tunnel(&at_threshold, &config, &scope);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence["failure_ratio"], 0.25);

        // Entropy is computed from the subdomain only, not the base domain,
        // so the same subdomain under different bases yields the same value.
        let left = normalize_domain("a1b2c3.azurefd.net");
        let right = normalize_domain("a1b2c3.other-example.test");
        assert_eq!(left.subdomain, right.subdomain);
        assert_eq!(
            shannon_entropy(&left.subdomain),
            shannon_entropy(&right.subdomain)
        );
        let left_obs = cdn_like_observations("azurefd.net", "TXT", "NOERROR", 25);
        let right_obs = cdn_like_observations("other-example.test", "TXT", "NOERROR", 25);
        let left_finding = analyze_dns_tunnel(&left_obs, &config, &scope);
        let right_finding = analyze_dns_tunnel(&right_obs, &config, &scope);
        assert_eq!(left_finding.len(), 1);
        assert_eq!(right_finding.len(), 1);
        assert_eq!(
            left_finding[0].evidence["entropy"], right_finding[0].evidence["entropy"],
            "base domain must not influence entropy"
        );
        // Entropy covers exactly the subdomain characters aggregated across
        // the group; base-domain characters and the separator dot before the
        // base are not counted.
        let mut counts: BTreeMap<char, u64> = BTreeMap::new();
        for obs in &left_obs {
            for ch in normalize_domain(&obs.query).subdomain.chars() {
                *counts.entry(ch).or_insert(0) += obs.hits;
            }
        }
        let expected = entropy_from_counts(&counts).0;
        assert_eq!(left_finding[0].evidence["entropy"], round2(expected));
    }

    #[test]
    fn dns_tunnel_requires_minimum_unique_query_names() {
        let config = BehaviorConfig::default();
        let scope = DnsSourceScope::default();
        let random = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0";

        let grouped = |unique_names: usize| -> Vec<DnsQueryObservation> {
            (0..unique_names)
                .flat_map(|index| {
                    (0..4).map(move |_| DnsQueryObservation {
                        src_ip: ip("10.0.0.5"),
                        dest_ip: ip("10.0.0.53"),
                        dest_port: 53,
                        proto: "UDP".to_owned(),
                        query: format!("{random}{index:02}.tunnel.example.com"),
                        query_type: "TXT".to_owned(),
                        rcode: "NXDOMAIN".to_owned(),
                        hits: 1,
                    })
                })
                .collect()
        };

        let seven = grouped(7);
        assert!(
            analyze_dns_tunnel(&seven, &config, &scope).is_empty(),
            "7 unique query names (28 queries) must not trigger dns_tunnel"
        );
        let eight = grouped(8);
        let findings = analyze_dns_tunnel(&eight, &config, &scope);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].evidence["unique_queries"], 8);
        assert_eq!(findings[0].evidence["queries"], 32);
    }

    #[test]
    fn dns_tunnel_handles_empty_and_single_label_names_without_panicking() {
        let config = BehaviorConfig::default();
        let scope = DnsSourceScope::default();

        for query in ["", ".", "..", "  .  ", "localhost", "example"] {
            let normalized = normalize_domain(query);
            assert!(
                normalized.subdomain.is_empty(),
                "single-label/empty name {query:?} has no subdomain: {normalized:?}"
            );
            assert_eq!(normalized.full, normalized.labels.join("."));
            // Must not panic; malformed/short names simply fail the shape
            // thresholds.
            assert!(shannon_entropy(&normalized.subdomain) >= 0.0);
        }
        assert!(normalize_domain("").labels.is_empty());
        assert_eq!(normalize_domain("localhost").base, "localhost");
        assert_eq!(normalize_domain("Example.").full, "example");

        let observations: Vec<DnsQueryObservation> = ["", ".", "localhost", "example"]
            .iter()
            .flat_map(|query| {
                (0..25).map(move |_| DnsQueryObservation {
                    src_ip: ip("10.0.0.5"),
                    dest_ip: ip("10.0.0.53"),
                    dest_port: 53,
                    proto: "UDP".to_owned(),
                    query: (*query).to_owned(),
                    query_type: "TXT".to_owned(),
                    rcode: "NXDOMAIN".to_owned(),
                    hits: 1,
                })
            })
            .collect();
        assert!(
            analyze_dns_tunnel(&observations, &config, &scope).is_empty(),
            "empty/single-label DNS names must not trigger dns_tunnel"
        );
    }

    #[test]
    fn dns_tunnel_source_scope_excludes_public_sources_by_default() {
        let config = BehaviorConfig::default();
        let scope = DnsSourceScope::default();
        assert!(scope.allows_source(ip("10.0.0.5")));
        assert!(scope.allows_source(ip("::ffff:10.0.0.5")));
        assert!(scope.allows_source(ip("fd00::1")));
        assert!(!scope.allows_source(ip("223.5.5.5")));
        assert!(!scope.allows_source(ip("::ffff:223.5.5.5")));
        assert!(scope.asset_ranges().is_empty());

        let public = tunnel_observations("223.5.5.5", "cdn.example.com");
        assert!(analyze_dns_tunnel(&public, &config, &scope).is_empty());

        let internal = tunnel_observations("10.0.0.5", "tunnel.example.com");
        assert_eq!(analyze_dns_tunnel(&internal, &config, &scope).len(), 1);
    }

    #[test]
    fn dns_tunnel_source_scope_allows_manual_asset_networks() {
        let config = BehaviorConfig::default();
        let scope = DnsSourceScope::from_asset_cidrs([
            "203.0.113.0/24",
            "2001:db8::/32",
            "::ffff:198.51.100.0/120",
            "2001:db9::7",
        ])
        .unwrap();
        for allowed in [
            "203.0.113.42",
            "::ffff:203.0.113.42",
            "2001:db8::1234",
            "198.51.100.9",
            "2001:db9::7",
        ] {
            assert!(scope.allows_source(ip(allowed)), "{allowed}");
            let observations = tunnel_observations(allowed, "asset.example.com");
            assert_eq!(
                analyze_dns_tunnel(&observations, &config, &scope).len(),
                1,
                "{allowed} must be analyzed"
            );
        }
        for denied in [
            "223.5.5.5",
            "::ffff:223.5.5.5",
            "203.0.114.1",
            "198.51.101.9",
            "2001:db9::8",
            "2001:dba::1",
        ] {
            assert!(!scope.allows_source(ip(denied)), "{denied}");
            let observations = tunnel_observations(denied, "other.example.com");
            assert!(
                analyze_dns_tunnel(&observations, &config, &scope).is_empty(),
                "{denied} must be excluded"
            );
        }
    }

    #[test]
    fn dns_source_scope_bare_ipv4_and_invalid_cidrs() {
        let config = BehaviorConfig::default();
        let scope = DnsSourceScope::from_asset_cidrs(["198.51.100.20"]).unwrap();
        assert_eq!(scope.asset_ranges().len(), 1);
        for allowed in ["198.51.100.20", "::ffff:198.51.100.20"] {
            assert!(scope.allows_source(ip(allowed)), "{allowed}");
            let observations = tunnel_observations(allowed, "bare-v4.test");
            assert_eq!(
                analyze_dns_tunnel(&observations, &config, &scope).len(),
                1,
                "{allowed} must be analyzed"
            );
        }
        for denied in ["198.51.100.21", "223.5.5.5", "::ffff:198.51.100.21"] {
            assert!(!scope.allows_source(ip(denied)), "{denied}");
            let observations = tunnel_observations(denied, "other-v4.test");
            assert!(
                analyze_dns_tunnel(&observations, &config, &scope).is_empty(),
                "{denied} must be excluded"
            );
        }

        let empty = DnsSourceScope::from_asset_cidrs(std::iter::empty::<&str>()).unwrap();
        assert!(empty.asset_ranges().is_empty());
        assert!(!empty.allows_source(ip("198.51.100.20")));

        let all_invalid = DnsSourceScope::from_asset_cidrs([
            "",
            "not-a-cidr",
            "10.0.0.0/33",
            "10.0.0.0/-1",
            "2001:db8::/129",
            "10.0.0.0/8/16",
        ])
        .unwrap();
        assert!(all_invalid.asset_ranges().is_empty());
        assert!(!all_invalid.matches_asset_network(ip("10.0.0.1")));
        assert!(!all_invalid.allows_source(ip("203.0.113.1")));

        let malicious = DnsSourceScope::from_asset_cidrs([
            "'; DROP TABLE asset_networks; --",
            "203.0.113.1/24 OR 1=1",
            "10.0.0.1\n, 223.5.5.5",
        ])
        .unwrap();
        assert!(malicious.asset_ranges().is_empty());
        assert!(!malicious.allows_source(ip("203.0.113.1")));
    }

    #[test]
    fn dns_source_scope_merges_ranges_caps_and_handles_zero_prefix() {
        let merged =
            DnsSourceScope::from_asset_cidrs(["10.0.0.0/25", "10.0.0.128/25", "invalid"]).unwrap();
        assert_eq!(merged.asset_ranges().len(), 1);
        assert!(merged.matches_asset_network(ip("10.0.0.200")));
        assert!(!merged.matches_asset_network(ip("10.0.1.1")));

        let overlapping =
            DnsSourceScope::from_asset_cidrs(["10.0.0.0/8", "10.1.0.0/16", "2001:db8::/32"])
                .unwrap();
        assert_eq!(overlapping.asset_ranges().len(), 2);

        let v4_all = DnsSourceScope::from_asset_cidrs(["0.0.0.0/0"]).unwrap();
        assert!(v4_all.allows_source(ip("223.5.5.5")));
        assert!(v4_all.allows_source(ip("::ffff:223.5.5.5")));
        assert!(!v4_all.allows_source(ip("2001:db8::1")));

        let v6_all = DnsSourceScope::from_asset_cidrs(["::/0"]).unwrap();
        assert!(v6_all.allows_source(ip("2001:db8::1")));
        assert!(v6_all.allows_source(ip("223.5.5.5")));

        let too_many: Vec<String> = (0..=MAX_DNS_ASSET_RANGES)
            .map(|index| format!("2001:db8:{index:x}::1"))
            .collect();
        assert_eq!(
            DnsSourceScope::from_asset_cidrs(&too_many),
            Err(MAX_DNS_ASSET_RANGES + 1)
        );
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
                app_proto: String::new(),
                first_ts: now,
                observed_flows: 5,
                client_ip: Some(ip("10.0.0.7")),
            },
            ServiceObservation {
                dest_ip: ip("203.0.113.5"),
                dest_port: 443,
                proto: "TCP".to_owned(),
                app_proto: String::new(),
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
        assert_eq!(finding.dedup_key, "10.0.0.20|445");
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
                observed_flows: DISCOVERY_MIN_HOST_FLOWS,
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
                app_proto: String::new(),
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
        assert_eq!(services[0].dedup_key, "10.0.0.20|22");
        assert_eq!(services[0].evidence["proto"], SAFE_PROTO_FALLBACK);
    }

    #[test]
    fn discovery_excludes_addresses_ports_flows_and_infrastructure_shapes() {
        for excluded in [
            "127.0.0.1",
            "127.255.255.254",
            "::ffff:127.0.0.1",
            "::1",
            "0.0.0.0",
            "::",
            "169.254.0.1",
            "fe80::1",
            "::ffff:169.254.10.20",
            "224.0.0.1",
            "239.255.255.255",
            "::ffff:224.0.0.251",
            "ff02::1",
            "::ffff:255.255.255.255",
            "255.255.255.255",
        ] {
            assert!(
                is_discovery_excluded_address(ip(excluded)),
                "{excluded} must be excluded"
            );
        }
        for allowed in [
            "10.0.0.5",
            "172.16.0.1",
            "::ffff:10.0.0.5",
            "::ffff:172.16.0.1",
            "fd00:1234:5678::1",
            "fd00:1234:5678::10",
            "2001:db8::1",
            "198.51.100.20",
        ] {
            assert!(
                !is_discovery_excluded_address(ip(allowed)),
                "{allowed} must stay eligible"
            );
        }
        assert!(is_internal_ip(ip("fd00:1234:5678::1")));

        assert!(!is_discovery_service_port(0));
        assert!(!is_discovery_service_port(53));
        assert!(!is_discovery_service_port(5353));
        assert!(!is_discovery_service_port(32768));
        assert!(!is_discovery_service_port(u16::MAX));
        for port in [22, 80, 443, 445, 8080, 8443, 32767] {
            assert!(
                is_discovery_service_port(port),
                "port {port} must be a service port"
            );
        }

        let allowed = |src, dest, port, proto, app| {
            is_discovery_flow_allowed(ip(src), ip(dest), port, proto, app)
        };
        // Production false-positive shapes must all be rejected.
        assert!(!allowed("172.16.0.99", "172.16.0.1", 40000, "TCP", ""));
        assert!(!allowed(
            "fd00:1234:5678::10",
            "fd00:1234:5678::1",
            53,
            "UDP",
            "dns"
        ));
        assert!(!allowed(
            "fd00:1234:5678::10",
            "fd00:1234:5678::10",
            8443,
            "TCP",
            ""
        ));
        assert!(!allowed(
            "fd00:1234:5678::3",
            "fd00:1234:5678::4",
            53,
            "UDP",
            "dns"
        ));
        assert!(!allowed("198.51.100.53", "172.16.0.99", 50000, "UDP", ""));
        assert!(!allowed(
            "198.51.100.53",
            "172.16.0.99",
            50001,
            "UDP",
            "dns"
        ));
        assert!(!allowed("172.16.0.99", "172.16.0.1", 40001, "TCP", ""));
        assert!(!allowed("172.16.0.99", "172.16.0.1", 40002, "TCP", ""));
        // Mapped self loop and DHCPv6/ICMP infrastructure shapes.
        assert!(!allowed("::ffff:10.0.0.5", "10.0.0.5", 8080, "TCP", ""));
        assert!(!allowed("fe80::1234", "ff02::1:2", 547, "UDP", "dhcpv6"));
        assert!(!allowed("10.0.0.5", "10.0.0.9", 8080, "ICMP", ""));
        assert!(!allowed("10.0.0.5", "10.0.0.9", 8080, "UDP", "DNS"));
        // Legitimate discovery shapes stay eligible.
        assert!(allowed("10.0.0.5", "10.0.0.9", 8080, "TCP", ""));
        assert!(allowed("10.0.0.5", "198.51.100.20", 443, "TCP", "tls"));
        assert!(allowed("198.51.100.20", "10.0.0.5", 445, "TCP", ""));
        assert!(allowed("10.0.0.5", "10.0.0.9", 22, "UDP", ""));
        assert!(allowed(
            "fd00:1234:5678::1",
            "fd00:1234:5678::2",
            8080,
            "TCP",
            ""
        ));
    }

    #[test]
    fn merge_service_observations_sums_flows_picks_representatives_and_drops_noise() {
        let now = Utc::now();
        let t0 = now - chrono::Duration::seconds(20);
        let t1 = now - chrono::Duration::seconds(10);
        let obs = |dest: &str,
                   port: u16,
                   proto: &str,
                   app: &str,
                   ts: DateTime<Utc>,
                   flows: u64,
                   client: Option<&str>| ServiceObservation {
            dest_ip: ip(dest),
            dest_port: port,
            proto: proto.to_owned(),
            app_proto: app.to_owned(),
            first_ts: ts,
            observed_flows: flows,
            client_ip: client.map(ip),
        };

        let mut observations = vec![
            // Same service over TCP and UDP: merged into one row.
            obs("10.0.0.9", 8080, "TCP", "http", t1, 3, Some("10.0.0.1")),
            obs("::ffff:10.0.0.9", 8080, "UDP", "", t0, 1, Some("10.0.0.2")),
            // Eligible but lower volume: sorts after 10.0.0.9:8080.
            obs("10.0.0.10", 22, "TCP", "", now, 2, Some("10.0.0.3")),
            // Noise that must be dropped.
            obs("10.0.0.9", 53, "UDP", "dns", now, 9, Some("10.0.0.1")),
            obs("10.0.0.9", 40000, "TCP", "", now, 9, Some("10.0.0.1")),
            obs("127.0.0.1", 80, "TCP", "", now, 9, Some("10.0.0.1")),
            obs("fe80::1", 445, "TCP", "", now, 9, Some("10.0.0.1")),
            obs("203.0.113.5", 443, "TCP", "", now, 9, Some("10.0.0.1")),
            obs("10.0.0.9", 8443, "TCP", "dns", now, 9, Some("10.0.0.1")),
            obs("10.0.0.9", 8443, "ICMP", "", now, 9, Some("10.0.0.1")),
            // Self loop (client equals destination) must be dropped.
            obs("10.0.0.9", 8081, "TCP", "", now, 9, Some("10.0.0.9")),
        ];
        let merged = merge_service_observations(&observations);
        assert_eq!(merged.len(), 2, "{merged:?}");
        let first = &merged[0];
        assert_eq!(first.dest_ip, ip("10.0.0.9"));
        assert_eq!(first.dest_port, 8080);
        assert_eq!(first.seen_key(), "10.0.0.9|8080");
        assert_eq!(first.observed_flows, 4);
        assert_eq!(first.first_ts, t0);
        assert_eq!(first.client_ip, Some(ip("10.0.0.2")));
        assert_eq!(first.proto, "TCP");
        assert_eq!(first.app_proto, "http");
        assert_eq!(merged[1].dest_ip, ip("10.0.0.10"));
        assert_eq!(merged[1].dest_port, 22);
        assert_eq!(merged[1].observed_flows, 2);

        // Result must not depend on input order.
        observations.reverse();
        let reversed = merge_service_observations(&observations);
        assert_eq!(reversed.len(), merged.len());
        for (left, right) in merged.iter().zip(&reversed) {
            assert_eq!(left.dest_ip, right.dest_ip);
            assert_eq!(left.dest_port, right.dest_port);
            assert_eq!(left.proto, right.proto);
            assert_eq!(left.app_proto, right.app_proto);
            assert_eq!(left.first_ts, right.first_ts);
            assert_eq!(left.observed_flows, right.observed_flows);
            assert_eq!(left.client_ip, right.client_ip);
        }

        // Equal flows tie on normalized proto, then app_proto; equal first_ts
        // tie on the smaller canonical client address.
        let ties = merge_service_observations(&[
            obs("10.0.0.9", 8080, "UDP", "http", t0, 2, Some("10.0.0.2")),
            obs("10.0.0.9", 8080, "TCP", "tls", t0, 2, Some("10.0.0.10")),
            obs("10.0.0.9", 8080, "TCP", "http", t0, 2, Some("10.0.0.3")),
        ]);
        assert_eq!(ties.len(), 1);
        assert_eq!(ties[0].proto, "TCP");
        assert_eq!(ties[0].app_proto, "http");
        assert_eq!(ties[0].client_ip, Some(ip("10.0.0.10")));
        assert_eq!(ties[0].observed_flows, 6);

        // Client collection skips observations without a client.
        let no_client = merge_service_observations(&[obs("10.0.0.9", 445, "TCP", "", t0, 1, None)]);
        assert_eq!(no_client.len(), 1);
        assert_eq!(no_client[0].client_ip, None);
    }

    #[test]
    fn new_host_findings_enforce_minimum_flows_and_special_address_rules() {
        let now = Utc::now();
        let host_obs = |host: &str, flows: u64| HostObservation {
            host: ip(host),
            first_ts: now,
            observed_flows: flows,
        };
        assert!(
            new_host_findings(&[host_obs("10.0.0.5", 1)], &HashSet::new(), now, now).is_empty()
        );
        assert!(
            new_host_findings(&[host_obs("10.0.0.5", 2)], &HashSet::new(), now, now).is_empty()
        );
        let findings = new_host_findings(
            &[host_obs("10.0.0.5", DISCOVERY_MIN_HOST_FLOWS)],
            &HashSet::new(),
            now,
            now,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].dedup_key, "10.0.0.5");
        assert_eq!(findings[0].evidence["observed_flows"], 3);

        for special in [
            "fe80::1",
            "169.254.1.2",
            "224.0.0.1",
            "ff02::1",
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "::",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                new_host_findings(&[host_obs(special, 10)], &HashSet::new(), now, now).is_empty(),
                "{special} must not produce a new-host finding"
            );
        }
        for external in ["198.51.100.20", "2001:db8::1"] {
            assert!(
                new_host_findings(&[host_obs(external, 10)], &HashSet::new(), now, now).is_empty(),
                "{external} must not produce a new-host finding"
            );
        }

        let mut existing = HashSet::new();
        existing.insert("10.0.0.5".to_owned());
        assert!(
            new_host_findings(&[host_obs("::ffff:10.0.0.5", 10)], &existing, now, now).is_empty()
        );
        let ula = new_host_findings(&[host_obs("fd00:1234:5678::1", 3)], &existing, now, now);
        assert_eq!(ula.len(), 1);
        assert_eq!(ula[0].dedup_key, "fd00:1234:5678::1");
    }

    #[test]
    fn new_service_findings_filter_production_shapes_and_accept_legacy_seen_keys() {
        let now = Utc::now();
        let obs =
            |dest: &str, port: u16, proto: &str, app: &str, flows: u64, client: Option<&str>| {
                ServiceObservation {
                    dest_ip: ip(dest),
                    dest_port: port,
                    proto: proto.to_owned(),
                    app_proto: app.to_owned(),
                    first_ts: now,
                    observed_flows: flows,
                    client_ip: client.map(ip),
                }
            };
        let noise = vec![
            obs("172.16.0.1", 40000, "TCP", "", 5, Some("172.16.0.99")),
            obs(
                "fd00:1234:5678::1",
                53,
                "UDP",
                "dns",
                5,
                Some("fd00:1234:5678::10"),
            ),
            obs("172.16.0.99", 50000, "UDP", "", 5, Some("198.51.100.53")),
            obs("172.16.0.99", 50001, "UDP", "dns", 5, Some("198.51.100.53")),
            obs("172.16.0.1", 40001, "TCP", "", 5, Some("172.16.0.99")),
            obs("172.16.0.1", 40002, "TCP", "", 5, Some("172.16.0.99")),
            obs("10.0.0.9", 8080, "TCP", "", 5, Some("10.0.0.9")),
            obs("127.0.0.1", 80, "TCP", "", 5, Some("10.0.0.1")),
            obs("fe80::1", 80, "TCP", "", 5, Some("10.0.0.1")),
        ];
        assert!(
            new_service_findings(&noise, &HashSet::new(), now, now).is_empty(),
            "production noise shapes must not produce new-service findings"
        );
        let long_proto = "T".repeat(65);
        let long_app = "a".repeat(65);
        for bounded_out in [
            obs("10.0.0.9", 8080, &long_proto, "", 1, Some("10.0.0.5")),
            obs("10.0.0.9", 8080, "TCP", &long_app, 1, Some("10.0.0.5")),
        ] {
            assert!(
                new_service_findings(&[bounded_out], &HashSet::new(), now, now).is_empty(),
                "overlong proto/app_proto must be rejected"
            );
        }

        let valid = obs("10.0.0.9", 8080, "TCP", "", 2, Some("10.0.0.5"));
        let findings =
            new_service_findings(std::slice::from_ref(&valid), &HashSet::new(), now, now);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].dedup_key, "10.0.0.9|8080");
        assert_eq!(findings[0].evidence["observed_flows"], 2);
        assert_eq!(findings[0].evidence["proto"], "TCP");

        let legacy_raw: HashSet<String> = ["10.0.0.9|8080|TCP".to_owned()].into_iter().collect();
        let legacy = normalize_service_seen_keys(&legacy_raw);
        assert!(legacy.contains("10.0.0.9|8080"));
        assert!(
            new_service_findings(std::slice::from_ref(&valid), &legacy, now, now).is_empty(),
            "legacy ip|port|proto seen key must suppress the base key"
        );

        // Prefix collisions must not match: `10.0.0.1|80` vs `10.0.0.1|8080|TCP`.
        let prefix_raw: HashSet<String> = ["10.0.0.1|8080|TCP".to_owned()].into_iter().collect();
        let prefix = normalize_service_seen_keys(&prefix_raw);
        assert!(!prefix.contains("10.0.0.1|80"));
        assert!(prefix.contains("10.0.0.1|8080"));
        // A legacy proto segment containing `|` still normalizes to ip|port.
        let pipe_raw: HashSet<String> = ["10.0.0.9|8080|TCP|http".to_owned()].into_iter().collect();
        let pipe = normalize_service_seen_keys(&pipe_raw);
        assert!(pipe.contains("10.0.0.9|8080"));
        assert!(pipe.contains("10.0.0.9|8080|TCP|http"));
        let port_80 = obs("10.0.0.1", 80, "TCP", "", 1, Some("10.0.0.2"));
        assert_eq!(new_service_findings(&[port_80], &prefix, now, now).len(), 1);

        // Mapped destination normalizes to the IPv4 canonical key.
        let mapped = obs(
            "::ffff:10.0.0.9",
            8080,
            "TCP",
            "",
            2,
            Some("::ffff:10.0.0.5"),
        );
        let mapped_findings = new_service_findings(&[mapped], &HashSet::new(), now, now);
        assert_eq!(mapped_findings.len(), 1);
        assert_eq!(mapped_findings[0].dedup_key, "10.0.0.9|8080");
        assert_eq!(mapped_findings[0].dest_ip, ip("10.0.0.9"));
        assert_eq!(mapped_findings[0].src_ip, ip("10.0.0.5"));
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
    fn scan_analysis_triggers_on_ports_or_sources_with_samples() {
        let config = BehaviorConfig::default();
        let obs = ScanObservation {
            dest_ip: ip("10.0.1.1"),
            proto: "TCP".to_owned(),
            sources: 12,
            ports: 15,
            flows: 180,
            sample_sources: vec![ip("10.0.0.30"), ip("10.0.0.31")],
            sample_ports: vec![22, 80, 443],
            representative_src: ip("10.0.0.30"),
            representative_port: 22,
        };
        let findings = analyze_scan(std::slice::from_ref(&obs), &config, 60);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.model, "scan");
        assert_eq!(finding.signature_id, SIG_SCAN);
        assert_eq!(finding.dest_ip, ip("10.0.1.1"));
        assert_eq!(finding.src_ip, ip("10.0.0.30"));
        assert_eq!(finding.dest_port, 22);
        assert_eq!(finding.proto, "TCP");
        assert_eq!(finding.dedup_key, "10.0.1.1|TCP");
        assert_eq!(finding.evidence["window_secs"], 60);
        assert_eq!(finding.evidence["sources"], 12);
        assert_eq!(finding.evidence["sample_sources"][0], "10.0.0.30");
        assert!(finding.evidence.get("hosts").is_none());
        assert!(finding.evidence.get("sample_hosts").is_none());
        assert!(finding.summary.contains("10.0.1.1"));
        assert!(finding.summary.contains("12 个源"));
        assert!(finding.score >= 85);

        let mut below = obs;
        below.sources = 9;
        below.ports = 14;
        assert!(analyze_scan(&[below], &config, 60).is_empty());
    }

    #[test]
    fn scan_aggregates_multiple_sources_into_one_destination_key() {
        let config = BehaviorConfig::default();
        let make = |representative_src: &str| ScanObservation {
            dest_ip: ip("10.0.2.5"),
            proto: "TCP".to_owned(),
            sources: 12,
            ports: 20,
            flows: 240,
            sample_sources: vec![ip(representative_src), ip("10.0.0.99")],
            sample_ports: vec![22, 80],
            representative_src: ip(representative_src),
            representative_port: 22,
        };
        let first = analyze_scan(&[make("10.0.0.1")], &config, 60);
        let second = analyze_scan(&[make("198.51.100.9")], &config, 60);
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert_eq!(first[0].dedup_key, "10.0.2.5|TCP");
        assert_eq!(second[0].dedup_key, "10.0.2.5|TCP");
        assert_eq!(first[0].src_ip, ip("10.0.0.1"));
        assert_eq!(second[0].src_ip, ip("198.51.100.9"));
        let merged: HashSet<&str> = first
            .iter()
            .chain(second.iter())
            .map(|finding| finding.dedup_key.as_str())
            .collect();
        assert_eq!(merged.len(), 1, "multiple sources on one dest share a key");
    }

    #[test]
    fn scan_analysis_is_not_truncated_at_shared_100_cap() {
        let config = BehaviorConfig::default();
        assert_eq!(MAX_SCAN_CANDIDATES_PER_MODEL, 2_000);
        let observations: Vec<ScanObservation> = (0..150u32)
            .map(|index| ScanObservation {
                dest_ip: IpAddr::from([10, 0, (index / 256) as u8, (index % 256) as u8]),
                proto: "TCP".to_owned(),
                sources: 12,
                ports: 20,
                flows: 180,
                sample_sources: vec![ip("10.0.0.30")],
                sample_ports: vec![22, 80],
                representative_src: ip("10.0.0.30"),
                representative_port: 22,
            })
            .collect();
        let findings = analyze_scan(&observations, &config, 60);
        assert_eq!(findings.len(), 150);
        assert!(findings.len() > MAX_CANDIDATES_PER_MODEL);
        let keys: HashSet<&str> = findings.iter().map(|f| f.dedup_key.as_str()).collect();
        assert_eq!(keys.len(), 150);
        let sorted: Vec<&str> = findings.iter().map(|f| f.dedup_key.as_str()).collect();
        let mut expected = sorted.clone();
        expected.sort_unstable();
        assert_eq!(
            sorted, expected,
            "equal scores sort deterministically by key"
        );
        assert_eq!(
            scan_dedup_key(ip("::ffff:10.0.0.5"), " TCP "),
            "10.0.0.5|TCP"
        );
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
            packets_toclient: flow.connections,
            total_packets: flow.connections.saturating_mul(BEACON_MIN_PACKETS_PER_FLOW),
            source_destinations: 1,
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
            analyze_beacon(&beacon_obs_from(&flow), &config, &DnsSourceScope::default()).is_none(),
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
                analyze_beacon(&beacon_obs_from(&flow), &config, &DnsSourceScope::default())
                    .is_none(),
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

    #[test]
    fn new_domain_normalization_filters_local_and_single_label_names() {
        assert_eq!(
            normalize_new_domain("  API.Example.COM. "),
            Some("api.example.com".to_owned())
        );
        for rejected in [
            "",
            "localhost",
            "single",
            "a.local",
            "host.lan",
            "printer.internal",
            "router.home.arpa",
            "x.invalid",
            "x.test",
            "1.0.0.127.in-addr.arpa",
            "a..b.example.com",
            "bad\n.example.com",
            "bad\t.example.com",
            "bad\u{7f}.example.com",
            "x.localhost",
        ] {
            assert!(
                normalize_new_domain(rejected).is_none(),
                "{rejected} must be rejected"
            );
        }
        let too_long = format!("{}.example.com", "a".repeat(250));
        assert!(normalize_new_domain(&too_long).is_none());
        // 253-character boundary is accepted; 254 is rejected.
        let max_domain = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_domain.chars().count(), 253);
        assert_eq!(normalize_new_domain(&max_domain), Some(max_domain.clone()));
        let over = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert_eq!(over.chars().count(), 254);
        assert!(normalize_new_domain(&over).is_none());
        // Non-ASCII names are limited by characters here; SQL prefilters by
        // bytes (255), so this 259-byte / 89-character name passes the model.
        let non_ascii = format!("{}.com", "例".repeat(85));
        assert!(non_ascii.len() > 255);
        assert!(non_ascii.chars().count() <= MAX_BASELINE_DOMAIN_CHARS);
        assert_eq!(normalize_new_domain(&non_ascii), Some(non_ascii));
    }

    #[test]
    fn new_domain_baseline_seed_merges_variants_and_findings_only_show_new_keys() {
        let now = Utc::now();
        let earlier = now - chrono::Duration::seconds(60);
        let rows = vec![
            DomainSeedObservation {
                domain: "Example.COM.".to_owned(),
                queries: 2,
                first_ts: earlier,
            },
            DomainSeedObservation {
                domain: "example.com".to_owned(),
                queries: 3,
                first_ts: now,
            },
            DomainSeedObservation {
                domain: "printer.local".to_owned(),
                queries: 5,
                first_ts: now,
            },
        ];
        let entries = new_domain_seed_entries(&rows);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "example.com");
        assert_eq!(entries[0].observed, 5);
        assert_eq!(entries[0].first_ts, earlier);

        let observations = vec![
            NewDomainObservation {
                domain: "API.Example.com".to_owned(),
                queries: 1,
                hosts: 1,
                clients: vec![ip("10.0.0.1")],
                src_ip: ip("10.0.0.1"),
                dest_ip: ip("10.0.0.53"),
                dest_port: 53,
                proto: "UDP".to_owned(),
                first_ts: earlier,
            },
            NewDomainObservation {
                domain: "api.example.com.".to_owned(),
                queries: 1,
                hosts: 1,
                clients: vec![ip("10.0.0.2")],
                src_ip: ip("10.0.0.2"),
                dest_ip: ip("10.0.0.54"),
                dest_port: 53,
                proto: "UDP".to_owned(),
                first_ts: now,
            },
        ];
        let new_findings = new_domain_findings(&observations, &HashSet::new(), now, now);
        assert_eq!(new_findings.len(), 1);
        let finding = &new_findings[0];
        assert_eq!(finding.model, "new_domain");
        assert_eq!(finding.model_name, NAME_NEW_DOMAIN);
        assert_eq!(finding.signature_id, SIG_NEW_DOMAIN);
        assert_eq!(finding.event_type, EVENT_TYPE_NEW_DOMAIN);
        assert_eq!(finding.dedup_key, "api.example.com");
        assert_eq!(finding.src_ip, ip("10.0.0.1"));
        assert_eq!(finding.evidence["domain"], "api.example.com");
        assert_eq!(finding.evidence["queries"], 2);
        assert_eq!(finding.evidence["hosts"], 2);
        let hosts = finding.evidence["sample_hosts"].as_array().unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0], "10.0.0.1");
        assert!(finding.evidence["first_seen"].as_str().is_some());
        assert_eq!(new_domain_score(1, 1), 60);
        assert_eq!(finding.severity(), 4);
        assert_eq!(new_domain_score(10, 5), 71);
        assert_eq!(severity_for_score(new_domain_score(10, 5)), 3);

        let mut existing = HashSet::new();
        existing.insert("api.example.com".to_owned());
        assert!(new_domain_findings(&observations, &existing, now, now).is_empty());
    }

    #[test]
    fn new_domain_candidate_cap_keeps_top_scored_unseen_domains() {
        let now = Utc::now();
        let observations: Vec<NewDomainObservation> = (0..120u64)
            .map(|index| NewDomainObservation {
                domain: format!("d{index:03}.example.com"),
                queries: index + 1,
                hosts: 1,
                clients: vec![ip("10.0.0.1")],
                src_ip: ip("10.0.0.1"),
                dest_ip: ip("10.0.0.53"),
                dest_port: 53,
                proto: "UDP".to_owned(),
                first_ts: now,
            })
            .collect();
        let findings = new_domain_findings(&observations, &HashSet::new(), now, now);
        assert_eq!(findings.len(), MAX_CANDIDATES_PER_MODEL);
        // Scores round to 70 for queries >= 20 (101 candidates tie), so the
        // deterministic key tie-break keeps d019..d118 and drops d000.
        assert_eq!(findings[0].dedup_key, "d019.example.com");
        assert_eq!(findings[0].score, new_domain_score(20, 1));
        assert_eq!(findings[99].dedup_key, "d118.example.com");
        let scores: Vec<u8> = findings.iter().map(|finding| finding.score).collect();
        assert!(scores.windows(2).all(|pair| pair[0] >= pair[1]));
        assert!(
            findings
                .iter()
                .all(|finding| finding.dedup_key != "d000.example.com")
        );
    }

    #[test]
    fn new_asn_merges_destinations_per_asn_and_skips_unknown_asn() {
        let now = Utc::now();
        let observations = vec![
            NewAsnObservation {
                asn: 64_500,
                org: "Evil Org".to_owned(),
                country: "NL".to_owned(),
                dest_ip: ip("203.0.113.1"),
                connections: 5,
                hosts: 2,
                clients: vec![ip("10.0.0.1"), ip("10.0.0.2")],
                first_ts: now - chrono::Duration::seconds(30),
            },
            NewAsnObservation {
                asn: 64_500,
                org: "Evil Org".to_owned(),
                country: "NL".to_owned(),
                dest_ip: ip("203.0.113.2"),
                connections: 3,
                hosts: 1,
                clients: vec![ip("10.0.0.2")],
                first_ts: now,
            },
            NewAsnObservation {
                asn: 0,
                org: String::new(),
                country: String::new(),
                dest_ip: ip("203.0.113.3"),
                connections: 9,
                hosts: 1,
                clients: vec![ip("10.0.0.9")],
                first_ts: now,
            },
        ];
        let merged = merge_new_asn_observations(&observations);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].key, "asn:64500");
        assert_eq!(merged[0].connections, 8);
        assert_eq!(merged[0].hosts, 2);
        assert_eq!(merged[0].destinations.len(), 2);

        let seed = new_asn_seed_entries(&observations);
        assert_eq!(seed.len(), 1);
        assert_eq!(seed[0].key, "asn:64500");
        assert_eq!(seed[0].observed, 8);

        let findings = new_asn_findings(&observations, &HashSet::new(), now, now);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.model, "new_asn");
        assert_eq!(finding.model_name, NAME_NEW_ASN);
        assert_eq!(finding.signature_id, SIG_NEW_ASN);
        assert_eq!(finding.event_type, EVENT_TYPE_NEW_ASN);
        assert_eq!(finding.dedup_key, "asn:64500");
        assert_eq!(finding.evidence["asn"], 64_500);
        assert_eq!(finding.evidence["org"], "Evil Org");
        assert_eq!(finding.evidence["country"], "NL");
        assert_eq!(finding.evidence["connections"], 8);
        assert_eq!(finding.evidence["hosts"], 2);
        assert_eq!(finding.evidence["destinations"], 2);
        assert_eq!(finding.evidence["sample_hosts"][0], "10.0.0.1");
        assert_eq!(finding.evidence["sample_destinations"][1], "203.0.113.2");
        assert!(finding.evidence["first_seen"].as_str().is_some());
        assert_eq!(finding.score, new_asn_score(8, 2, 2));
        assert!(finding.score >= 70);
        assert_eq!(finding.severity(), 3);

        let mut existing = HashSet::new();
        existing.insert("asn:64500".to_owned());
        assert!(new_asn_findings(&observations, &existing, now, now).is_empty());
    }

    #[test]
    fn new_fingerprint_prefers_ja4_and_merges_case_variants() {
        assert_eq!(
            fingerprint_identity("JA3HASH", " JA4HASH ").unwrap(),
            FingerprintIdentity {
                key: "ja4:ja4hash".to_owned(),
                kind: "ja4",
                fingerprint: "ja4hash".to_owned(),
            }
        );
        assert_eq!(
            fingerprint_identity(" JA3HASH ", "").unwrap(),
            FingerprintIdentity {
                key: "ja3:ja3hash".to_owned(),
                kind: "ja3",
                fingerprint: "ja3hash".to_owned(),
            }
        );
        assert!(fingerprint_identity("  ", "").is_none());
        assert!(fingerprint_identity("x".repeat(300).as_str(), "").is_none());
        let max_hash = "a".repeat(MAX_FINGERPRINT_CHARS);
        assert_eq!(
            fingerprint_identity("", &max_hash).unwrap().key,
            format!("ja4:{max_hash}")
        );
        assert!(fingerprint_identity("", &"a".repeat(MAX_FINGERPRINT_CHARS + 1)).is_none());
        // Non-ASCII hashes are counted in characters here; SQL uses byte
        // length (<= 128), so a 43-character / 129-byte value would be
        // dropped by SQL earlier but is accepted by the pure helper.
        let non_ascii_fp = "例".repeat(43);
        assert!(non_ascii_fp.len() > MAX_FINGERPRINT_CHARS);
        assert!(non_ascii_fp.chars().count() <= MAX_FINGERPRINT_CHARS);
        assert!(fingerprint_identity("", &non_ascii_fp).is_some());

        let now = Utc::now();
        let seed_rows = vec![
            FingerprintSeedObservation {
                ja3: "ja3a".to_owned(),
                ja4: "JA4AAAA".to_owned(),
                connections: 2,
                first_ts: now - chrono::Duration::seconds(10),
            },
            FingerprintSeedObservation {
                ja3: "ja3b".to_owned(),
                ja4: "ja4aaaa".to_owned(),
                connections: 3,
                first_ts: now,
            },
        ];
        let seed = new_fingerprint_seed_entries(&seed_rows);
        assert_eq!(seed.len(), 1);
        assert_eq!(seed[0].key, "ja4:ja4aaaa");
        assert_eq!(seed[0].observed, 5);

        let observations = vec![
            NewFingerprintObservation {
                ja3: "JA3A".to_owned(),
                ja4: "JA4AAAA".to_owned(),
                sni: "u.example.com".to_owned(),
                connections: 3,
                hosts: 1,
                destinations: 5,
                clients: vec![ip("10.0.0.1")],
                sample_destinations: vec![ip("203.0.113.1"), ip("203.0.113.2")],
                src_ip: ip("10.0.0.1"),
                dest_ip: ip("203.0.113.1"),
                dest_port: 443,
                proto: "TCP".to_owned(),
                first_ts: now - chrono::Duration::seconds(10),
            },
            NewFingerprintObservation {
                ja3: "ja3x".to_owned(),
                ja4: "ja4aaaa".to_owned(),
                sni: "v.example.com".to_owned(),
                connections: 1,
                hosts: 1,
                destinations: 4,
                clients: vec![ip("10.0.0.2")],
                sample_destinations: vec![ip("203.0.113.3"), ip("203.0.113.4")],
                src_ip: ip("10.0.0.2"),
                dest_ip: ip("203.0.113.2"),
                dest_port: 443,
                proto: "TCP".to_owned(),
                first_ts: now,
            },
            NewFingerprintObservation {
                ja3: String::new(),
                ja4: String::new(),
                sni: String::new(),
                connections: 99,
                hosts: 1,
                destinations: 9,
                clients: Vec::new(),
                sample_destinations: Vec::new(),
                src_ip: ip("10.0.0.9"),
                dest_ip: ip("203.0.113.9"),
                dest_port: 443,
                proto: "TCP".to_owned(),
                first_ts: now,
            },
        ];
        let merged = merge_new_fingerprint_observations(&observations);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].connections, 4);
        assert_eq!(merged[0].hosts, 2);
        assert_eq!(merged[0].destinations, 5);
        assert_eq!(merged[0].sample_destinations.len(), 3);

        let findings = new_fingerprint_findings(&observations, &HashSet::new(), now, now);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.model, "new_fingerprint");
        assert_eq!(finding.model_name, NAME_NEW_FINGERPRINT);
        assert_eq!(finding.signature_id, SIG_NEW_FINGERPRINT);
        assert_eq!(finding.event_type, EVENT_TYPE_NEW_FINGERPRINT);
        assert_eq!(finding.dedup_key, "ja4:ja4aaaa");
        assert_eq!(finding.evidence["fingerprint_kind"], "ja4");
        assert_eq!(finding.evidence["fingerprint"], "ja4aaaa");
        assert_eq!(finding.evidence["ja3"], "ja3a");
        assert_eq!(finding.evidence["ja4"], "ja4aaaa");
        assert_eq!(finding.evidence["sni"], "u.example.com");
        assert_eq!(finding.evidence["connections"], 4);
        assert_eq!(finding.evidence["hosts"], 2);
        assert_eq!(finding.evidence["destinations"], 5);
        assert_eq!(
            finding.evidence["sample_hosts"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            finding.evidence["sample_destinations"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert!(finding.evidence["first_seen"].as_str().is_some());
        // Score uses the total destination count (5), not the 3-item sample.
        assert_eq!(finding.score, new_fingerprint_score(4, 2, 5));
        assert!(finding.score > new_fingerprint_score(4, 2, 3));
        assert_eq!(new_fingerprint_score(1, 1, 1), 60);

        let mut existing = HashSet::new();
        existing.insert("ja4:ja4aaaa".to_owned());
        assert!(new_fingerprint_findings(&observations, &existing, now, now).is_empty());
    }

    #[test]
    fn self_signed_heuristic_handles_case_space_and_order_differences() {
        assert_eq!(
            normalize_dn("CN=Example,  O=Acme   Corp"),
            "cn=example,o=acme corp"
        );
        assert!(is_self_signed_dn(
            "CN=Example, O=Acme Corp",
            "o=acme corp,cn=example"
        ));
        assert!(!is_self_signed_dn("CN=Example", "CN=Other"));
        assert!(!is_self_signed_dn("", ""));

        let now = Utc::now();
        let not_after = now + chrono::Duration::days(90);
        let observations = vec![
            SelfSignedObservation {
                src_ip: ip("10.0.0.5"),
                dest_ip: ip("203.0.113.5"),
                dest_port: 443,
                proto: "TCP".to_owned(),
                sni: "evil.example.com".to_owned(),
                fingerprint: "aabb".to_owned(),
                subject: "CN=Self, O=Evil".to_owned(),
                issuer: "o=evil, cn=self".to_owned(),
                tls_version: "TLSv1.3".to_owned(),
                not_before: now,
                not_after,
                connections: 2,
                hosts: 1,
                clients: vec![ip("10.0.0.5")],
                sample_destinations: vec![ip("203.0.113.5")],
                first_ts: now,
            },
            SelfSignedObservation {
                src_ip: ip("10.0.0.6"),
                dest_ip: ip("203.0.113.6"),
                dest_port: 443,
                proto: "TCP".to_owned(),
                sni: "evil2.example.com".to_owned(),
                fingerprint: "aabb".to_owned(),
                subject: "CN=Self, O=Evil".to_owned(),
                issuer: "O=Evil, CN=Self".to_owned(),
                tls_version: "TLSv1.3".to_owned(),
                not_before: now,
                not_after,
                connections: 1,
                hosts: 1,
                clients: vec![ip("10.0.0.6")],
                sample_destinations: vec![ip("203.0.113.6")],
                first_ts: now,
            },
        ];
        let findings = analyze_self_signed(&observations);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.model, "self_signed");
        assert_eq!(finding.model_name, NAME_SELF_SIGNED);
        assert_eq!(finding.signature_id, SIG_SELF_SIGNED);
        assert_eq!(finding.event_type, EVENT_TYPE_SELF_SIGNED);
        assert_eq!(finding.dedup_key, "cert:aabb");
        assert_eq!(finding.evidence["subject"], "CN=Self, O=Evil");
        assert_eq!(finding.evidence["issuer"], "o=evil, cn=self");
        assert_eq!(finding.evidence["sni"], "evil.example.com");
        assert_eq!(finding.evidence["fingerprint"], "aabb");
        assert_eq!(finding.evidence["tls_version"], "TLSv1.3");
        assert!(finding.evidence["not_before"].as_str().is_some());
        assert!(finding.evidence["not_after"].as_str().is_some());
        assert_eq!(finding.evidence["validity_days"], 90);
        assert_eq!(finding.evidence["connections"], 3);
        assert_eq!(finding.evidence["hosts"], 2);
        assert!(finding.evidence["first_seen"].as_str().is_some());
        assert_eq!(
            finding.evidence["sample_hosts"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            finding.evidence["sample_destinations"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!((72..=84).contains(&finding.score));
        assert_eq!(finding.severity(), 3);
        assert_eq!(finding.score, self_signed_score(3, 2));

        // Normal CA-issued certificate does not trigger.
        let normal = vec![SelfSignedObservation {
            issuer: "CN=Example CA".to_owned(),
            subject: "CN=www.example.com".to_owned(),
            ..observations[0].clone()
        }];
        assert!(analyze_self_signed(&normal).is_empty());

        // Internal destination does not trigger.
        let internal = vec![SelfSignedObservation {
            dest_ip: ip("10.0.0.2"),
            ..observations[0].clone()
        }];
        assert!(analyze_self_signed(&internal).is_empty());

        // Empty fingerprint falls back to the normalized DN key and invalid
        // validity dates become 0.
        let empty_fp = vec![SelfSignedObservation {
            fingerprint: String::new(),
            subject: "CN=NoFp".to_owned(),
            issuer: "cn=nofp".to_owned(),
            not_before: not_after,
            not_after: now,
            ..observations[0].clone()
        }];
        let findings = analyze_self_signed(&empty_fp);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].dedup_key, "cert:dn:cn=nofp");
        assert_eq!(findings[0].evidence["validity_days"], 0);

        // Overlong fingerprint is treated as missing and falls back to the
        // normalized DN key, matching the SQL `<= 128` bound.
        let overlong_fp = vec![SelfSignedObservation {
            fingerprint: "f".repeat(MAX_FINGERPRINT_CHARS + 50),
            subject: "CN=LongFp".to_owned(),
            issuer: "cn=longfp".to_owned(),
            ..observations[0].clone()
        }];
        let findings = analyze_self_signed(&overlong_fp);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].dedup_key, "cert:dn:cn=longfp");
        assert_eq!(findings[0].evidence["fingerprint"], "");
    }

    #[test]
    fn exfil_requires_duration_bytes_and_ratio_and_excludes_noise() {
        let config = BehaviorConfig::default();
        assert_eq!(config.exfil_min_duration_secs, 1_800);
        assert_eq!(config.exfil_min_bytes, 104_857_600);
        assert!((config.exfil_min_ratio - 0.8).abs() < f64::EPSILON);

        let now = Utc::now();
        let start = now - chrono::Duration::seconds(1_800);
        let mut obs = ExfilObservation {
            src_ip: ip("10.0.0.1"),
            dest_ip: ip("203.0.113.9"),
            dest_port: 443,
            proto: "TCP".to_owned(),
            app_proto: "tls".to_owned(),
            duration_secs: 1_800,
            bytes_toserver: 104_857_600,
            bytes_toclient: 26_214_400,
            packets_toserver: 100,
            packets_toclient: 20,
            flow_start: start,
            flow_end: now,
        };
        let findings = analyze_exfil(std::slice::from_ref(&obs), &config);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.model, "exfil");
        assert_eq!(finding.model_name, NAME_EXFIL);
        assert_eq!(finding.signature_id, SIG_EXFIL);
        assert_eq!(finding.event_type, EVENT_TYPE_EXFIL);
        assert_eq!(finding.dedup_key, "10.0.0.1>203.0.113.9:443/TCP");
        assert_eq!(finding.evidence["duration_secs"], 1_800);
        assert_eq!(finding.evidence["bytes_toserver"], 104_857_600);
        assert_eq!(finding.evidence["bytes_toclient"], 26_214_400);
        assert_eq!(finding.evidence["outbound_ratio"], 0.8);
        assert_eq!(finding.evidence["packets_toserver"], 100);
        assert_eq!(finding.evidence["packets_toclient"], 20);
        assert_eq!(finding.evidence["proto"], "TCP");
        assert_eq!(finding.evidence["app_proto"], "tls");
        let reasons = finding.evidence["reasons"].as_array().unwrap();
        assert!(reasons.iter().any(|r| r == "long_connection"));
        assert!(reasons.iter().any(|r| r == "large_outbound"));
        assert!(finding.evidence["flow_start"].as_str().is_some());
        assert!(finding.evidence["flow_end"].as_str().is_some());
        assert_eq!(
            finding.score,
            exfil_score(1_800, 1_800, 104_857_600, 104_857_600, 0.8, 0.8)
        );
        assert_eq!(finding.score, 70);
        assert_eq!(finding.severity(), 3);
        assert_eq!(
            exfil_score(3_600, 1_800, 209_715_200, 104_857_600, 1.0, 0.8),
            90
        );

        // Threshold boundaries: duration, bytes and ratio each reject.
        let mut short = obs.clone();
        short.duration_secs = 1_799;
        assert!(analyze_exfil(&[short], &config).is_empty());
        let mut small = obs.clone();
        small.bytes_toserver = 104_857_599;
        assert!(analyze_exfil(&[small], &config).is_empty());
        let mut low_ratio = obs.clone();
        low_ratio.bytes_toclient = 26_214_401;
        assert!(analyze_exfil(&[low_ratio], &config).is_empty());
        let mut zero_duration = obs.clone();
        zero_duration.duration_secs = 0;
        assert!(analyze_exfil(&[zero_duration], &config).is_empty());

        // Internal destinations and excluded periodic traffic do not trigger.
        obs.dest_ip = ip("10.0.0.2");
        assert!(analyze_exfil(&[obs.clone()], &config).is_empty());
        obs.dest_ip = ip("203.0.113.9");
        obs.dest_port = 53;
        assert!(analyze_exfil(&[obs.clone()], &config).is_empty());
        obs.dest_port = 443;
        obs.proto = "ICMPv6".to_owned();
        assert!(analyze_exfil(&[obs.clone()], &config).is_empty());
        obs.proto = "TCP".to_owned();
        obs.app_proto = "dns".to_owned();
        assert!(analyze_exfil(&[obs.clone()], &config).is_empty());
        obs.app_proto = "tls".to_owned();
        assert_eq!(analyze_exfil(&[obs], &config).len(), 1);
    }
}
