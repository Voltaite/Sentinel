//! Bounded ClickHouse queries for behavior detection.
//!
//! Every query filters `sensor_id` (the table sorting-key prefix) and a
//! half-open `ts` window, caps its result with `LIMIT`, and carries both a
//! server-side `max_execution_time` setting and a client-side
//! `tokio::time::timeout` from `behavior.query_timeout_ms`.
//!
//! Note on units: `beacon.interval_stats` works from `groupArray(1000)` of
//! timestamps; the cap matches the maximum configurable minimum connection
//! count, so a candidate group is never silently truncated below its
//! threshold.

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Utc};
use clickhouse::Row;
use serde::Deserialize;
use tokio::time::{Duration, timeout};

use crate::config::BehaviorConfig;
use crate::enrich::asset::canonical_ip;
use crate::store::ClickHouseStore;

use super::models::{
    self, AsnDestinationObservation, BeaconObservation, DnsQueryObservation, DnsSourceScope,
    DomainObservation, DomainSeedObservation, ExfilObservation, FingerprintSeedObservation,
    HostObservation, MiningFlowObservation, NewDomainObservation, NewFingerprintObservation,
    ScanObservation, SelfSignedObservation, ServiceObservation,
};

const SETTINGS_TIMEOUT_SQL: &str = " SETTINGS max_execution_time = ";
/// Server-response evidence for discovery service/host-destination and
/// new-ASN flows. A SYN-only probe has `packets_toclient = 0`, and a TCP
/// SYN+RST (1 packet each direction) still has no successful handshake, so
/// TCP (and every non-UDP protocol) requires at least two packets from the
/// client/initiator plus at least one packet back; UDP requires one packet
/// each way (request + response). Avoids `packets_toserver + packets_toclient`
/// so per-row UInt64 addition cannot overflow. Applied in `WHERE` before
/// `GROUP BY`/`LIMIT`.
const RESPONSE_EVIDENCE_SQL: &str =
    "packets_toclient > 0 AND packets_toserver >= if(upper(trimBoth(proto)) = 'UDP', 1, 2)";
const DNS_QUERY_ROW_LIMIT: u64 = 20_000;
const DOMAIN_ROW_LIMIT: u64 = 200;
const DISCOVERY_ROW_LIMIT: u64 = 2_000;
const CANDIDATE_LIMIT: u64 = 100;
/// Scan candidates fetched per round. Larger than the shared
/// `CANDIDATE_LIMIT`: scan windows carry many destination candidates and
/// active scan cooldowns (observed up to ~1.4k) are filtered out after
/// the fetch, so 2,000 bounds the result while keeping room for new ones.
/// Derived from `models::MAX_SCAN_CANDIDATES_PER_MODEL` so the SQL limit and
/// model truncation stay in sync.
const SCAN_CANDIDATE_LIMIT: u64 = models::MAX_SCAN_CANDIDATES_PER_MODEL as u64;

// Unknown-threat model limits. Every limit is a top-N cap ordered by
// connections/queries (or bytes for exfil). When a window contains more
// candidates than the cap, low-frequency keys can be missed; when a seed
// window is truncated, old keys that were not seeded may later alert as new.
// Keep these numbers and the truncation semantics in sync with the docs.
/// Distinct DNS names returned by the bounded new-domain seed query.
const NEW_DOMAIN_SEED_LIMIT: u64 = 20_000;
/// Top N DNS names returned by the new-domain detection query.
const NEW_DOMAIN_DETECT_LIMIT: u64 = 5_000;
/// Top N external destinations returned by the new-ASN seed query.
const BASELINE_ASN_SEED_LIMIT: u64 = 5_000;
/// Top N external destinations returned by the new-ASN detection query.
const BASELINE_ASN_DETECT_LIMIT: u64 = 2_000;
/// Top N TLS fingerprint identities returned by the seed query.
const BASELINE_FINGERPRINT_SEED_LIMIT: u64 = 5_000;
/// Top N TLS fingerprint identities returned by the detection query.
const BASELINE_FINGERPRINT_DETECT_LIMIT: u64 = 2_000;
/// Top N certificate identity groups returned by the self-signed query.
const SELF_SIGNED_LIMIT: u64 = 1_000;
/// Top N qualifying flows returned by the exfil query.
const EXFIL_LIMIT: u64 = 100;

/// Render the SQL `max_execution_time` setting in whole seconds, rounding up.
/// `tokio::time::timeout` uses the exact millisecond value, so for timeouts
/// that are not a multiple of 1 second the SQL server limit is slightly
/// larger and the client times out first (the safe direction).
fn settings_clause_for_timeout(timeout_ms: u64) -> String {
    let secs = timeout_ms.max(1).div_ceil(1_000);
    format!("{SETTINGS_TIMEOUT_SQL}{secs}")
}

fn settings_clause(config: &BehaviorConfig) -> String {
    settings_clause_for_timeout(config.query_timeout_ms)
}

/// Timeout for baseline seed queries, in milliseconds: three times the normal
/// query timeout, capped at 60 seconds for timeouts `<= 60_000` ms. A public
/// `BehaviorConfig` may carry a larger `query_timeout_ms`; the formula is
/// panic-free for every `u64` and then returns `base` (monotonic, never below
/// the normal timeout). The SQL `max_execution_time` clause rounds this value
/// up to whole seconds while `tokio::time::timeout` uses the exact
/// milliseconds, so the client times out slightly earlier than ClickHouse.
/// A failed seed only logs a warning for that model and retries on the next
/// round (`behavior.interval_secs`, default 300s).
fn seed_timeout_ms(config: &BehaviorConfig) -> u64 {
    let base = config.query_timeout_ms.max(1);
    base.saturating_mul(3).min(60_000.max(base))
}

async fn timed<T>(
    timeout_ms: u64,
    label: &str,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    let duration = Duration::from_millis(timeout_ms.max(1));
    match timeout(duration, future).await {
        Ok(result) => result,
        Err(_) => Err(anyhow!(
            "behavior {label} query timed out after {} ms",
            timeout_ms
        )),
    }
}

fn parse_ip(raw: &str) -> Option<IpAddr> {
    raw.trim().parse::<IpAddr>().ok().map(canonical_ip)
}

/// SQL predicate matching [`super::models::is_internal_ip`]: RFC 1918, CGNAT
/// `100.64/10`, IPv6 ULA/link-local. Values live in an `IPv6` column where
/// IPv4 addresses are always stored as `::ffff:a.b.c.d` (verified: ClickHouse
/// `toIPv6('10.0.0.1')` returns `::ffff:10.0.0.1`), so direct IPv6 range
/// comparisons cover both native IPv4-mapped and IPv6 addresses without
/// per-row `toString`/`isIPAddressInRange` calls. The check runs inside
/// ClickHouse before `LIMIT` so a flood of external destinations cannot push
/// internal candidates out.
pub(crate) fn internal_ip_predicate_for(table: &str, column: &str) -> String {
    let value = format!("{table}.{column}");
    format!(
        "((({value} >= toIPv6('::ffff:10.0.0.0') AND {value} <= toIPv6('::ffff:10.255.255.255')) \
         OR ({value} >= toIPv6('::ffff:172.16.0.0') AND {value} <= toIPv6('::ffff:172.31.255.255')) \
         OR ({value} >= toIPv6('::ffff:192.168.0.0') AND {value} <= toIPv6('::ffff:192.168.255.255')) \
         OR ({value} >= toIPv6('::ffff:100.64.0.0') AND {value} <= toIPv6('::ffff:100.127.255.255')) \
         OR ({value} >= toIPv6('fc00::') \
             AND {value} <= toIPv6('fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')) \
         OR ({value} >= toIPv6('fe80::') \
             AND {value} <= toIPv6('febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff'))))"
    )
}

pub(crate) fn internal_ip_predicate(column: &str) -> String {
    internal_ip_predicate_for("flows", column)
}

/// SQL predicate matching [`super::models::is_excluded_periodic_address`]:
/// unspecified (`0.0.0.0`/`::`), IPv4/IPv6 link-local, multicast or IPv4
/// broadcast. Values live in `IPv6` columns where IPv4 is stored as
/// `::ffff:a.b.c.d`, so the ranges mirror the model classifier. Keep in sync
/// with `models.rs`.
fn excluded_periodic_address_predicate(column: &str) -> String {
    let value = format!("flows.{column}");
    format!(
        "(({value} = toIPv6('::')) \
         OR ({value} = toIPv6('::ffff:0.0.0.0')) \
         OR ({value} >= toIPv6('::ffff:169.254.0.0') AND {value} <= toIPv6('::ffff:169.254.255.255')) \
         OR ({value} >= toIPv6('::ffff:224.0.0.0') AND {value} <= toIPv6('::ffff:239.255.255.255')) \
         OR ({value} = toIPv6('::ffff:255.255.255.255')) \
         OR ({value} >= toIPv6('fe80::') \
             AND {value} <= toIPv6('febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff')) \
         OR ({value} >= toIPv6('ff00::') \
             AND {value} <= toIPv6('ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')))"
    )
}

/// SQL predicate for the periodic destination-port exclusion list, generated
/// from [`super::models::PERIODIC_EXCLUDED_DEST_PORTS`] so both stay in sync.
fn periodic_dest_port_exclusion_sql() -> String {
    let ports = models::PERIODIC_EXCLUDED_DEST_PORTS
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!("dest_port NOT IN ({ports})")
}

/// SQL predicate for the excluded ICMP protocol list, generated from
/// [`super::models::PERIODIC_EXCLUDED_PROTOCOLS`] so both stay in sync.
fn periodic_proto_exclusion_sql() -> String {
    let protocols = models::PERIODIC_EXCLUDED_PROTOCOLS
        .iter()
        .map(|proto| format!("'{proto}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("lower(trimBoth(proto)) NOT IN ({protocols})")
}

/// Combined WHERE fragment applied before GROUP BY/HAVING/LIMIT in beacon and
/// mining flow queries. Mirrors
/// [`super::models::is_excluded_periodic_flow`]; keep in sync with models.rs.
fn periodic_flow_exclusion_sql() -> String {
    let src = excluded_periodic_address_predicate("src_ip");
    let dest = excluded_periodic_address_predicate("dest_ip");
    format!(
        "{} AND NOT ({src}) AND NOT ({dest}) AND {} AND lower(trimBoth(flows.app_proto)) != 'dns' AND length(flows.app_proto) <= 64",
        periodic_dest_port_exclusion_sql(),
        periodic_proto_exclusion_sql(),
    )
}

/// SQL predicate matching loopback addresses (`127/8`, `::1`). IPv4 lives in
/// the `IPv6` column as `::ffff:a.b.c.d`.
fn loopback_address_predicate(column: &str) -> String {
    let value = format!("flows.{column}");
    format!(
        "((({value} >= toIPv6('::ffff:127.0.0.0') AND {value} <= toIPv6('::ffff:127.255.255.255')) \
         OR ({value} = toIPv6('::1'))))"
    )
}

/// Combined WHERE fragment applied before GROUP BY/LIMIT in discovery
/// queries. Mirrors the discovery exclusions in `models.rs`
/// (`is_discovery_flow_allowed`): periodic infrastructure exclusions plus
/// ephemeral destination ports (`>= DISCOVERY_EPHEMERAL_PORT_MIN`), self
/// loops and loopback addresses.
fn discovery_flow_exclusion_sql() -> String {
    let src_loopback = loopback_address_predicate("src_ip");
    let dest_loopback = loopback_address_predicate("dest_ip");
    format!(
        "{} AND dest_port < {} AND flows.src_ip != flows.dest_ip AND NOT ({src_loopback}) AND NOT ({dest_loopback})",
        periodic_flow_exclusion_sql(),
        models::DISCOVERY_EPHEMERAL_PORT_MIN,
    )
}

fn window_micros(start: DateTime<Utc>, end: DateTime<Utc>) -> (i64, i64) {
    (start.timestamp_micros(), end.timestamp_micros())
}

#[derive(Debug, Row, Deserialize)]
struct BeaconRow {
    src_ip: String,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    connections: u64,
    bytes_toserver: u64,
    bytes_toclient: u64,
    packets_toclient: u64,
    total_packets: u64,
    times: Vec<i64>,
    source_destinations: u64,
}

/// Build the beacon candidate SQL and its source-scope asset-range binds.
///
/// Two derived tables are joined instead of relying on window functions: `g`
/// aggregates per flow tuple, `s` counts distinct destinations for the same
/// `(src_ip, dest_port, proto)`. Both derived tables share the same `WHERE`
/// filters: source scope (internal addresses plus manual asset networks) and
/// periodic exclusions. In `HAVING`, `g` applies the min/max connection
/// bounds, packet-volume gate, destination-concentration gate and — for
/// non-UDP protocols — response evidence (`sum(packets_toclient) >=
/// connections`); `s` applies only the source destination-concentration gate.
///
/// Connections are real connections rather than raw flow records for
/// non-UDP protocols: a long-lived TCP connection split by flow timeouts into
/// multiple records shares one `src_port`, so `uniqExact(src_port)` is used
/// for TCP (and other non-UDP protocols). UDP keeps `count()` so periodic UDP
/// from one source port is not undercounted. `times` still collects every
/// flow timestamp; the interval model only sees groups above the minimum
/// connection count.
///
/// The duplicate `WHERE` clause binds sensor_id/start_us/end_us followed by
/// the scope's asset-range bounds twice; the first table adds the min/max
/// connection binds in between.
fn build_beacon_sql(scope: &DnsSourceScope, settings: &str) -> (String, Vec<String>) {
    let periodic_exclusion = periodic_flow_exclusion_sql();
    let min_packets = models::BEACON_MIN_PACKETS_PER_FLOW;
    let max_destinations = models::BEACON_MAX_SOURCE_DESTINATIONS;
    let (source_filter, range_binds) = dns_source_predicate("flows", "src_ip", scope);
    let where_clause = format!(
        "sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {source_filter} \
         AND {periodic_exclusion} \
         AND length(proto) <= 64"
    );
    let sql = format!(
        "SELECT g.src_ip AS src_ip, g.dest_ip AS dest_ip, g.dest_port AS dest_port, \
         g.proto AS proto, g.app_proto AS app_proto, g.connections AS connections, \
         g.bytes_toserver AS bytes_toserver, g.bytes_toclient AS bytes_toclient, \
         g.packets_toclient_sum AS packets_toclient, \
         g.total_packets AS total_packets, g.times AS times, \
         s.source_destinations AS source_destinations \
         FROM ( \
           SELECT toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
           dest_port, proto, any(flows.app_proto) AS app_proto, \
           count() AS flow_records, \
           if(upper(trimBoth(proto)) = 'UDP', count(), uniqExact(src_port)) AS connections, \
           sum(bytes_toserver) AS bytes_toserver, \
           sum(bytes_toclient) AS bytes_toclient, \
           sum(packets_toclient) AS packets_toclient_sum, \
           sum(packets_toserver) + sum(packets_toclient) AS total_packets, \
           groupArray(1000)(toUnixTimestamp64Milli(ts)) AS times \
           FROM flows \
           WHERE {where_clause} \
           GROUP BY src_ip, dest_ip, dest_port, proto \
           HAVING connections >= ? AND connections <= ? \
             AND total_packets >= connections * {min_packets} \
             AND (upper(trimBoth(proto)) = 'UDP' \
                  OR sum(packets_toclient) >= connections) \
         ) AS g \
         INNER JOIN ( \
           SELECT toString(src_ip) AS src_ip, dest_port, proto, \
           uniqExact(toString(dest_ip)) AS source_destinations \
           FROM flows \
           WHERE {where_clause} \
           GROUP BY src_ip, dest_port, proto \
           HAVING source_destinations <= {max_destinations} \
         ) AS s ON g.src_ip = s.src_ip AND g.dest_port = s.dest_port \
             AND g.proto = s.proto \
         ORDER BY g.connections DESC LIMIT {CANDIDATE_LIMIT}{settings}"
    );
    (sql, range_binds)
}

/// Fetch beacon candidate groups in `[start, end)`.
///
/// Only sources allowed by `scope` (internal addresses or manual asset
/// networks) are returned; the filter runs inside ClickHouse before
/// aggregation and the row limit.
pub async fn fetch_beacon(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
    scope: &DnsSourceScope,
) -> Result<Vec<BeaconObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let min_connections = u64::from(config.beacon_min_connections);
    let upper = min_connections.max(super::models::BEACON_MAX_CONNECTIONS);
    let settings = settings_clause(config);
    let (sql, range_binds) = build_beacon_sql(scope, &settings);
    let rows = timed(config.query_timeout_ms, "beacon", async {
        let mut query = store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us);
        for value in &range_binds {
            query = query.bind(value.clone());
        }
        query = query.bind(min_connections).bind(upper);
        query = query.bind(sensor_id).bind(start_us).bind(end_us);
        for value in &range_binds {
            query = query.bind(value.clone());
        }
        query
            .fetch_all::<BeaconRow>()
            .await
            .context("ClickHouse beacon query failed")
    })
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let src_ip = parse_ip(&row.src_ip)?;
            let dest_ip = parse_ip(&row.dest_ip)?;
            Some(BeaconObservation {
                src_ip,
                dest_ip,
                dest_port: row.dest_port,
                proto: models::truncate_chars(&row.proto, 64),
                app_proto: models::truncate_chars(&row.app_proto, 64),
                times_millis: row.times,
                connections: row.connections,
                bytes_toserver: row.bytes_toserver,
                bytes_toclient: row.bytes_toclient,
                packets_toclient: row.packets_toclient,
                total_packets: row.total_packets,
                source_destinations: row.source_destinations,
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct DnsQueryRow {
    src_ip: String,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    query: String,
    query_type: String,
    rcode: String,
    hits: u64,
}

/// SQL source predicate for the DNS tunnel query: internal sources plus the
/// manual asset network ranges in `scope` (inclusive IPv6 bounds, bound as
/// `toIPv6(?)` parameters). Mirrors [`DnsSourceScope::allows_source`].
fn dns_source_predicate(
    table: &str,
    column: &str,
    scope: &DnsSourceScope,
) -> (String, Vec<String>) {
    let internal = internal_ip_predicate_for(table, column);
    let ranges = scope.asset_ranges();
    if ranges.is_empty() {
        return (internal, Vec::new());
    }
    let value = format!("{table}.{column}");
    let mut clauses = Vec::with_capacity(ranges.len() + 1);
    clauses.push(internal);
    let mut binds = Vec::with_capacity(ranges.len() * 2);
    for (start, end) in ranges {
        clauses.push(format!("({value} >= toIPv6(?) AND {value} <= toIPv6(?))"));
        binds.push(Ipv6Addr::from(*start).to_string());
        binds.push(Ipv6Addr::from(*end).to_string());
    }
    (format!("({})", clauses.join(" OR ")), binds)
}

/// Build the DNS tunnel query SQL and its range bind values. The source
/// filter is applied in `WHERE` before `GROUP BY`/`LIMIT` so public-source
/// noise cannot crowd internal or asset candidates out of
/// `DNS_QUERY_ROW_LIMIT`.
fn build_dns_query_sql(scope: &DnsSourceScope, settings: &str) -> (String, Vec<String>) {
    let (source_filter, range_binds) = dns_source_predicate("dns", "src_ip", scope);
    let sql = format!(
        "SELECT toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
         dest_port, proto, query, query_type, rcode, count() AS hits \
         FROM dns \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND query != '' AND length(query) <= 255 AND src_ip != '::' \
         AND {source_filter} \
         AND length(proto) <= 64 AND length(query_type) <= 64 AND length(rcode) <= 64 \
         GROUP BY src_ip, dest_ip, dest_port, proto, query, query_type, rcode \
         ORDER BY hits DESC LIMIT {DNS_QUERY_ROW_LIMIT}{settings}"
    );
    (sql, range_binds)
}

/// Fetch aggregated DNS query observations in `[start, end)`.
///
/// Only sources allowed by `scope` (internal addresses or manual asset
/// networks) are returned; the filter runs inside ClickHouse before
/// aggregation and the row limit.
pub async fn fetch_dns_queries(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
    scope: &DnsSourceScope,
) -> Result<Vec<DnsQueryObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let settings = settings_clause(config);
    let (sql, range_binds) = build_dns_query_sql(scope, &settings);
    let rows = timed(config.query_timeout_ms, "dns tunnel", async {
        let mut query = store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us);
        for value in range_binds {
            query = query.bind(value);
        }
        query
            .fetch_all::<DnsQueryRow>()
            .await
            .context("ClickHouse DNS tunnel query failed")
    })
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let src_ip = parse_ip(&row.src_ip)?;
            let dest_ip = parse_ip(&row.dest_ip)?;
            Some(DnsQueryObservation {
                src_ip,
                dest_ip,
                dest_port: row.dest_port,
                proto: models::truncate_chars(&row.proto, 64),
                query: models::truncate_chars(&row.query, models::MAX_DOMAIN_CHARS),
                query_type: models::truncate_chars(&row.query_type, 64),
                rcode: models::truncate_chars(&row.rcode, 64),
                hits: row.hits,
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct MiningFlowRow {
    src_ip: String,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    connections: u64,
    bytes_toserver: u64,
    bytes_toclient: u64,
    times: Vec<i64>,
    per_flow_bytes: Vec<u64>,
}

/// Fetch aggregated mining flow candidates in `[start, end)`.
pub async fn fetch_mining_flows(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<MiningFlowObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let min_connections = u64::from(config.mining_min_connections);
    let upper = min_connections.max(1_000);
    let settings = settings_clause(config);
    let periodic_exclusion = periodic_flow_exclusion_sql();
    let sql = format!(
        "SELECT toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
         dest_port, proto, any(flows.app_proto) AS app_proto, count() AS connections, \
         sum(bytes_toserver) AS bytes_toserver, \
         sum(bytes_toclient) AS bytes_toclient, \
         groupArray(1000)(toUnixTimestamp64Milli(ts)) AS times, \
         groupArray(1000)(toUInt64(flows.bytes_toserver + flows.bytes_toclient)) AS per_flow_bytes \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {periodic_exclusion} \
         AND length(proto) <= 64 \
         GROUP BY src_ip, dest_ip, dest_port, proto \
         HAVING connections >= ? AND connections <= ? \
         ORDER BY connections DESC LIMIT {CANDIDATE_LIMIT}{settings}"
    );
    let rows = timed(config.query_timeout_ms, "mining flow", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .bind(min_connections)
            .bind(upper)
            .fetch_all::<MiningFlowRow>()
            .await
            .context("ClickHouse mining flow query failed")
    })
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let src_ip = parse_ip(&row.src_ip)?;
            let dest_ip = parse_ip(&row.dest_ip)?;
            Some(MiningFlowObservation {
                src_ip,
                dest_ip,
                dest_port: row.dest_port,
                proto: models::truncate_chars(&row.proto, 64),
                app_proto: models::truncate_chars(&row.app_proto, 64),
                connections: row.connections,
                times_millis: row.times,
                per_flow_bytes: row.per_flow_bytes,
                bytes_toserver: row.bytes_toserver,
                bytes_toclient: row.bytes_toclient,
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct DnsDomainRow {
    src_ip: String,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    query: String,
    answers: Vec<String>,
    hits: u64,
}

#[derive(Debug, Row, Deserialize)]
struct DomainRow {
    src_ip: String,
    dest_ip: String,
    dest_port: u16,
    proto: String,
    domain: String,
    hits: u64,
}

/// Fetch DNS/TLS/HTTP domain evidence for mining heuristics in `[start, end)`.
pub async fn fetch_mining_domains(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<DomainObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let settings = settings_clause(config);
    let timeout_ms = config.query_timeout_ms;

    let dns_sql = format!(
        "SELECT toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
         dest_port, proto, query, \
         any(arraySlice(arrayFilter(x -> length(x) <= 255, answers), 1, 8)) AS answers, \
         count() AS hits \
         FROM dns \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND query != '' AND length(query) <= 255 AND src_ip != '::' \
         AND length(proto) <= 64 \
         GROUP BY src_ip, dest_ip, dest_port, proto, query \
         ORDER BY hits DESC LIMIT {DOMAIN_ROW_LIMIT}{settings}"
    );
    let dns_rows = timed(timeout_ms, "mining DNS domain", async {
        store
            .client()
            .query(&dns_sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<DnsDomainRow>()
            .await
            .context("ClickHouse mining DNS domain query failed")
    })
    .await?;

    let tls_sql = format!(
        "SELECT toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
         dest_port, proto, sni AS domain, count() AS hits \
         FROM tls \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND sni != '' AND length(sni) <= 255 AND src_ip != '::' \
         AND length(proto) <= 64 \
         GROUP BY src_ip, dest_ip, dest_port, proto, sni \
         ORDER BY hits DESC LIMIT {DOMAIN_ROW_LIMIT}{settings}"
    );
    let tls_rows = timed(timeout_ms, "mining TLS domain", async {
        store
            .client()
            .query(&tls_sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<DomainRow>()
            .await
            .context("ClickHouse mining TLS domain query failed")
    })
    .await?;

    let http_sql = format!(
        "SELECT toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
         dest_port, proto, hostname AS domain, count() AS hits \
         FROM http \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND hostname != '' AND length(hostname) <= 255 AND src_ip != '::' \
         AND length(proto) <= 64 \
         GROUP BY src_ip, dest_ip, dest_port, proto, hostname \
         ORDER BY hits DESC LIMIT {DOMAIN_ROW_LIMIT}{settings}"
    );
    let http_rows = timed(timeout_ms, "mining HTTP domain", async {
        store
            .client()
            .query(&http_sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<DomainRow>()
            .await
            .context("ClickHouse mining HTTP domain query failed")
    })
    .await?;

    let mut observations = Vec::new();
    for row in dns_rows {
        let Some(src_ip) = parse_ip(&row.src_ip) else {
            continue;
        };
        let resolved = row
            .answers
            .iter()
            .find_map(|answer| answer.trim().parse::<IpAddr>().ok())
            .map(canonical_ip);
        let Some(dest_ip) = resolved.or_else(|| parse_ip(&row.dest_ip)) else {
            continue;
        };
        let dest_port = if resolved.is_some() { 0 } else { row.dest_port };
        observations.push(DomainObservation {
            src_ip,
            dest_ip,
            dest_port,
            proto: models::truncate_chars(&row.proto, 64),
            domain: models::truncate_chars(&row.query, models::MAX_DOMAIN_CHARS),
            hits: row.hits,
            source: "dns",
        });
    }
    for (rows, source) in [(tls_rows, "tls"), (http_rows, "http")] {
        for row in rows {
            let Some(src_ip) = parse_ip(&row.src_ip) else {
                continue;
            };
            let Some(dest_ip) = parse_ip(&row.dest_ip) else {
                continue;
            };
            observations.push(DomainObservation {
                src_ip,
                dest_ip,
                dest_port: row.dest_port,
                proto: models::truncate_chars(&row.proto, 64),
                domain: models::truncate_chars(&row.domain, models::MAX_DOMAIN_CHARS),
                hits: row.hits,
                source,
            });
        }
    }
    Ok(observations)
}

#[derive(Debug, Row, Deserialize)]
struct HostPartRow {
    ip: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
    observed: u64,
}

/// Build one side of the internal-host discovery query. The destination side
/// requires protocol-specific server response evidence (including no TCP
/// SYN+RST-only pairs) so passive probes cannot invent a host (the 44.160
/// false-positive host 192.168.0.2 was a destination-only SYN with no
/// response). The source side is intentionally left unchanged so real
/// source-side internal scans (for example 172.16.1.151 to 98 hosts on port
/// 445) are still discovered.
fn build_host_part_sql(source_side: bool, settings: &str) -> String {
    let column = if source_side { "src_ip" } else { "dest_ip" };
    let internal = internal_ip_predicate(column);
    let discovery_exclusion = discovery_flow_exclusion_sql();
    let response_filter = if source_side {
        String::new()
    } else {
        format!(" AND {RESPONSE_EVIDENCE_SQL}")
    };
    format!(
        "SELECT toString({column}) AS ip, min(ts) AS first_ts, count() AS observed \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {column} != '::' \
         AND {internal} \
         AND {discovery_exclusion}{response_filter} \
         AND length(proto) <= 64 \
         GROUP BY {column} \
         ORDER BY observed DESC LIMIT {DISCOVERY_ROW_LIMIT}{settings}"
    )
}

async fn fetch_host_part(
    store: &ClickHouseStore,
    sensor_id: &str,
    start_us: i64,
    end_us: i64,
    config: &BehaviorConfig,
    source_side: bool,
) -> Result<Vec<HostObservation>> {
    let settings = settings_clause(config);
    let sql = build_host_part_sql(source_side, &settings);
    let label = if source_side {
        "discovery host source"
    } else {
        "discovery host destination"
    };
    let rows = timed(config.query_timeout_ms, label, async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<HostPartRow>()
            .await
            .with_context(|| format!("ClickHouse {label} query failed"))
    })
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            Some(HostObservation {
                host: parse_ip(&row.ip)?,
                first_ts: row.first_ts,
                observed_flows: row.observed,
            })
        })
        .collect())
}

/// Fetch internal host candidates from both source and destination sides.
pub async fn fetch_host_observations(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<HostObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let mut parts = fetch_host_part(store, sensor_id, start_us, end_us, config, true).await?;
    parts.extend(fetch_host_part(store, sensor_id, start_us, end_us, config, false).await?);
    Ok(parts)
}

#[derive(Debug, Row, Deserialize)]
struct ServiceRow {
    dest_ip: String,
    dest_port: u16,
    proto: String,
    app_proto: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
    observed: u64,
    client_ip: String,
}

/// Build the discovery service query. Requires protocol-specific response
/// evidence in `WHERE` before `GROUP BY`/`LIMIT`: the 44.160 false positives
/// were single-packet SYN probes with `packets_toclient = 0`, and a TCP
/// SYN+RST pair (1 packet each way) is not evidence of a live service.
fn build_service_sql(settings: &str) -> String {
    let internal = internal_ip_predicate("dest_ip");
    let discovery_exclusion = discovery_flow_exclusion_sql();
    format!(
        "SELECT toString(dest_ip) AS dest_ip, dest_port, proto, \
         argMin(flows.app_proto, ts) AS app_proto, \
         min(ts) AS first_ts, count() AS observed, \
         argMin(toString(src_ip), ts) AS client_ip \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND dest_port != 0 AND dest_ip != '::' \
         AND length(proto) <= 64 \
         AND {internal} \
         AND {discovery_exclusion} \
         AND {RESPONSE_EVIDENCE_SQL} \
         GROUP BY dest_ip, dest_port, proto \
         ORDER BY observed DESC LIMIT {DISCOVERY_ROW_LIMIT}{settings}"
    )
}

/// Fetch service candidates in `[start, end)`.
pub async fn fetch_service_observations(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<ServiceObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let settings = settings_clause(config);
    let sql = build_service_sql(&settings);
    let rows = timed(config.query_timeout_ms, "discovery service", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<ServiceRow>()
            .await
            .context("ClickHouse discovery service query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            Some(ServiceObservation {
                dest_ip: parse_ip(&row.dest_ip)?,
                dest_port: row.dest_port,
                proto: models::truncate_chars(&row.proto, 64),
                app_proto: models::truncate_chars(&row.app_proto, 64),
                first_ts: row.first_ts,
                observed_flows: row.observed,
                client_ip: parse_ip(&row.client_ip),
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct ScanRow {
    dest_ip: String,
    proto: String,
    sources: u64,
    ports: u64,
    flows: u64,
    sample_sources: Vec<String>,
    sample_ports: Vec<u16>,
    representative_src: String,
    representative_port: u16,
}

/// Build the scan candidate SQL. Aggregates by destination (`dest_ip, proto`)
/// so external scanners sweeping the same asset collapse into one candidate.
/// Placeholder order is fixed:
/// `sensor_id`, `start_us`, `end_us`, `min_ports`, `min_hosts` (five binds).
/// Ordering is `(ports + sources) DESC, flows DESC` with the scan-specific
/// bounded `SCAN_CANDIDATE_LIMIT`.
fn build_scan_sql(settings: &str) -> String {
    format!(
        "SELECT toString(dest_ip) AS dest_ip, proto, \
         uniqExact(src_ip) AS sources, uniqExact(dest_port) AS ports, count() AS flows, \
         groupUniqArray(5)(toString(src_ip)) AS sample_sources, \
         groupUniqArray(5)(dest_port) AS sample_ports, \
         argMin(toString(src_ip), ts) AS representative_src, \
         argMin(dest_port, ts) AS representative_port \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND src_ip != '::' AND src_ip != toIPv6('::ffff:0.0.0.0') \
         AND dest_ip != '::' \
         AND dest_port != 0 AND length(proto) <= 64 \
         GROUP BY dest_ip, proto \
         HAVING uniqExact(dest_port) >= ? OR uniqExact(src_ip) >= ? \
         ORDER BY (ports + sources) DESC, flows DESC LIMIT {SCAN_CANDIDATE_LIMIT}{settings}"
    )
}

/// Fetch scan candidates inside the recent scan window.
pub async fn fetch_scan_observations(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<ScanObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let min_ports = u64::from(config.scan_min_ports);
    let min_hosts = u64::from(config.scan_min_hosts);
    let settings = settings_clause(config);
    let sql = build_scan_sql(&settings);
    let rows = timed(config.query_timeout_ms, "scan", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .bind(min_ports)
            .bind(min_hosts)
            .fetch_all::<ScanRow>()
            .await
            .context("ClickHouse scan query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let dest_ip = parse_ip(&row.dest_ip)?;
            let representative_src = parse_ip(&row.representative_src)?;
            Some(ScanObservation {
                dest_ip,
                proto: models::truncate_chars(&row.proto, 64),
                sources: row.sources,
                ports: row.ports,
                flows: row.flows,
                sample_sources: row
                    .sample_sources
                    .iter()
                    .filter_map(|raw| parse_ip(raw))
                    .collect(),
                sample_ports: row.sample_ports,
                representative_src,
                representative_port: row.representative_port,
            })
        })
        .collect())
}

// --- unknown-threat baseline queries -------------------------------------

#[derive(Debug, Row, Deserialize)]
struct DomainSeedRow {
    domain: String,
    queries: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
}

/// Fetch distinct normalized DNS names in the baseline seed window.
pub async fn fetch_new_domain_seed(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<DomainSeedObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let timeout_ms = seed_timeout_ms(config);
    let settings = settings_clause_for_timeout(timeout_ms);
    let internal = internal_ip_predicate_for("dns", "src_ip");
    let sql = format!(
        "SELECT lower(trimBoth(query)) AS domain, count() AS queries, min(ts) AS first_ts \
         FROM dns \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND query != '' AND length(query) <= 255 AND src_ip != '::' \
         AND length(query_type) <= 64 AND upper(trimBoth(query_type)) != 'PTR' \
         AND {internal} \
         GROUP BY domain \
         ORDER BY queries DESC LIMIT {NEW_DOMAIN_SEED_LIMIT}{settings}"
    );
    let rows = timed(timeout_ms, "new domain seed", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<DomainSeedRow>()
            .await
            .context("ClickHouse new domain seed query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| DomainSeedObservation {
            domain: row.domain,
            queries: row.queries,
            first_ts: row.first_ts,
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct NewDomainRow {
    domain: String,
    queries: u64,
    hosts: u64,
    clients: Vec<String>,
    sample_hosts: Vec<String>,
    src_ip_v: String,
    dest_ip_v: String,
    dest_port_v: u16,
    proto_v: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
}

/// Fetch aggregated DNS names for new-domain detection in `[start, end)`.
pub async fn fetch_new_domain_detect(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<NewDomainObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let settings = settings_clause(config);
    let internal = internal_ip_predicate_for("dns", "src_ip");
    let sql = format!(
        "SELECT lower(trimBoth(query)) AS domain, count() AS queries, \
         uniqExact(toString(src_ip)) AS hosts, \
         groupUniqArray(64)(toString(src_ip)) AS clients, \
         groupUniqArray(3)(toString(src_ip)) AS sample_hosts, \
         argMin(toString(dns.src_ip), ts) AS src_ip_v, \
         argMin(toString(dns.dest_ip), ts) AS dest_ip_v, \
         argMin(dns.dest_port, ts) AS dest_port_v, \
         any(dns.proto) AS proto_v, min(ts) AS first_ts \
         FROM dns \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND query != '' AND length(query) <= 255 AND src_ip != '::' \
         AND length(query_type) <= 64 AND upper(trimBoth(query_type)) != 'PTR' \
         AND length(proto) <= 64 \
         AND {internal} \
         GROUP BY domain \
         ORDER BY queries DESC LIMIT {NEW_DOMAIN_DETECT_LIMIT}{settings}"
    );
    let rows = timed(config.query_timeout_ms, "new domain", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<NewDomainRow>()
            .await
            .context("ClickHouse new domain query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let src_ip = parse_ip(&row.src_ip_v)?;
            let dest_ip = parse_ip(&row.dest_ip_v)?;
            let mut clients: Vec<IpAddr> = row
                .clients
                .iter()
                .chain(row.sample_hosts.iter())
                .filter_map(|raw| parse_ip(raw))
                .collect();
            clients.sort();
            clients.dedup();
            Some(NewDomainObservation {
                domain: row.domain,
                queries: row.queries,
                hosts: row.hosts,
                clients,
                src_ip,
                dest_ip,
                dest_port: row.dest_port_v,
                proto: models::truncate_chars(&row.proto_v, 64),
                first_ts: row.first_ts,
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct NewAsnSeedRow {
    dest_ip_v: String,
    connections: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
}

/// Build the new-ASN baseline seed query. Requires response evidence so a
/// single-packet probe (no packet back) cannot seed an ASN baseline; otherwise
/// the later responsive connection to the same ASN would be suppressed as
/// "already seen". Mirrors the 44.160 false positive from 10.2.16.2 slow SYN
/// probes (`flow_state = new`, no response).
fn build_new_asn_seed_sql(settings: &str) -> String {
    let internal_src = internal_ip_predicate("src_ip");
    let internal_dest = internal_ip_predicate("dest_ip");
    let periodic_exclusion = periodic_flow_exclusion_sql();
    format!(
        "SELECT toString(dest_ip) AS dest_ip_v, count() AS connections, min(ts) AS first_ts \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {internal_src} AND NOT {internal_dest} \
         AND {periodic_exclusion} \
         AND {RESPONSE_EVIDENCE_SQL} \
         AND length(proto) <= 64 \
         GROUP BY dest_ip \
         ORDER BY connections DESC LIMIT {BASELINE_ASN_SEED_LIMIT}{settings}"
    )
}

/// Fetch top external destinations in the ASN seed window.
pub async fn fetch_new_asn_seed(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<AsnDestinationObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let timeout_ms = seed_timeout_ms(config);
    let settings = settings_clause_for_timeout(timeout_ms);
    let sql = build_new_asn_seed_sql(&settings);
    let rows = timed(timeout_ms, "new asn seed", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<NewAsnSeedRow>()
            .await
            .context("ClickHouse new ASN seed query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let dest_ip = parse_ip(&row.dest_ip_v)?;
            if models::is_internal_ip(dest_ip) || dest_ip.is_unspecified() {
                return None;
            }
            Some(AsnDestinationObservation {
                dest_ip,
                connections: row.connections,
                hosts: 0,
                clients: Vec::new(),
                first_ts: row.first_ts,
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct NewAsnRow {
    dest_ip_v: String,
    connections: u64,
    hosts: u64,
    clients: Vec<String>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
}

/// Build the new-ASN detection query with the same response-evidence
/// predicate as the seed query.
fn build_new_asn_detect_sql(settings: &str) -> String {
    let internal_src = internal_ip_predicate("src_ip");
    let internal_dest = internal_ip_predicate("dest_ip");
    let periodic_exclusion = periodic_flow_exclusion_sql();
    format!(
        "SELECT toString(dest_ip) AS dest_ip_v, count() AS connections, \
         uniqExact(toString(src_ip)) AS hosts, \
         groupUniqArray(64)(toString(src_ip)) AS clients, min(ts) AS first_ts \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {internal_src} AND NOT {internal_dest} \
         AND {periodic_exclusion} \
         AND {RESPONSE_EVIDENCE_SQL} \
         AND length(proto) <= 64 \
         GROUP BY dest_ip \
         ORDER BY connections DESC LIMIT {BASELINE_ASN_DETECT_LIMIT}{settings}"
    )
}

/// Fetch top external destinations in the ASN detection window.
pub async fn fetch_new_asn_detect(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<AsnDestinationObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let settings = settings_clause(config);
    let sql = build_new_asn_detect_sql(&settings);
    let rows = timed(config.query_timeout_ms, "new asn", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<NewAsnRow>()
            .await
            .context("ClickHouse new ASN query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let dest_ip = parse_ip(&row.dest_ip_v)?;
            if models::is_internal_ip(dest_ip) || dest_ip.is_unspecified() {
                return None;
            }
            let mut clients: Vec<IpAddr> =
                row.clients.iter().filter_map(|raw| parse_ip(raw)).collect();
            clients.sort();
            clients.dedup();
            Some(AsnDestinationObservation {
                dest_ip,
                connections: row.connections,
                hosts: row.hosts,
                clients,
                first_ts: row.first_ts,
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct FingerprintSeedRow {
    ja3_v: String,
    ja4_v: String,
    connections: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
}

/// Bounded TLS identity expression: JA4 wins when present and within
/// `MAX_FINGERPRINT_CHARS`, otherwise a bounded JA3, otherwise empty.
fn tls_identity_expression() -> String {
    let max = models::MAX_FINGERPRINT_CHARS;
    format!(
        "if(trimBoth(ja4) != '' AND length(ja4) <= {max}, \
         concat('ja4:', lower(trimBoth(ja4))), \
         if(trimBoth(ja3) != '' AND length(ja3) <= {max}, \
            concat('ja3:', lower(trimBoth(ja3))), ''))"
    )
}

/// Fetch TLS fingerprint identities in the baseline seed window.
pub async fn fetch_new_fingerprint_seed(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<FingerprintSeedObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let timeout_ms = seed_timeout_ms(config);
    let settings = settings_clause_for_timeout(timeout_ms);
    let internal_src = internal_ip_predicate_for("tls", "src_ip");
    let internal_dest = internal_ip_predicate_for("tls", "dest_ip");
    let identity = tls_identity_expression();
    let max_fp = models::MAX_FINGERPRINT_CHARS;
    let sql = format!(
        "SELECT anyIf(ja3, trimBoth(ja3) != '' AND length(ja3) <= {max_fp}) AS ja3_v, \
         anyIf(ja4, trimBoth(ja4) != '' AND length(ja4) <= {max_fp}) AS ja4_v, \
         count() AS connections, min(ts) AS first_ts \
         FROM tls \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {internal_src} AND NOT {internal_dest} \
         AND src_ip != '::' AND dest_ip != '::' \
         AND ((trimBoth(ja4) != '' AND length(ja4) <= {max_fp}) \
              OR (trimBoth(ja3) != '' AND length(ja3) <= {max_fp})) \
         GROUP BY {identity} \
         ORDER BY connections DESC LIMIT {BASELINE_FINGERPRINT_SEED_LIMIT}{settings}"
    );
    let rows = timed(timeout_ms, "new fingerprint seed", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<FingerprintSeedRow>()
            .await
            .context("ClickHouse new fingerprint seed query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| FingerprintSeedObservation {
            ja3: row.ja3_v,
            ja4: row.ja4_v,
            connections: row.connections,
            first_ts: row.first_ts,
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct NewFingerprintRow {
    ja3_v: String,
    ja4_v: String,
    sni_v: String,
    connections: u64,
    hosts: u64,
    destinations: u64,
    clients: Vec<String>,
    sample_destinations: Vec<String>,
    src_ip_v: String,
    dest_ip_v: String,
    dest_port_v: u16,
    proto_v: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
}

/// Fetch TLS fingerprint observations for new-fingerprint detection.
pub async fn fetch_new_fingerprint_detect(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<NewFingerprintObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let settings = settings_clause(config);
    let internal_src = internal_ip_predicate_for("tls", "src_ip");
    let internal_dest = internal_ip_predicate_for("tls", "dest_ip");
    let identity = tls_identity_expression();
    let max_fp = models::MAX_FINGERPRINT_CHARS;
    let sql = format!(
        "SELECT anyIf(ja3, trimBoth(ja3) != '' AND length(ja3) <= {max_fp}) AS ja3_v, \
         anyIf(ja4, trimBoth(ja4) != '' AND length(ja4) <= {max_fp}) AS ja4_v, \
         anyIf(sni, sni != '' AND length(sni) <= 255) AS sni_v, \
         count() AS connections, uniqExact(toString(src_ip)) AS hosts, \
         uniqExact(toString(dest_ip)) AS destinations, \
         groupUniqArray(64)(toString(src_ip)) AS clients, \
         groupUniqArray(3)(toString(dest_ip)) AS sample_destinations, \
         argMin(toString(src_ip), ts) AS src_ip_v, \
         argMin(toString(dest_ip), ts) AS dest_ip_v, \
         argMin(dest_port, ts) AS dest_port_v, \
         any(proto) AS proto_v, min(ts) AS first_ts \
         FROM tls \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {internal_src} AND NOT {internal_dest} \
         AND src_ip != '::' AND dest_ip != '::' \
         AND ((trimBoth(ja4) != '' AND length(ja4) <= {max_fp}) \
              OR (trimBoth(ja3) != '' AND length(ja3) <= {max_fp})) \
         AND length(proto) <= 64 \
         GROUP BY {identity} \
         ORDER BY connections DESC LIMIT {BASELINE_FINGERPRINT_DETECT_LIMIT}{settings}"
    );
    let rows = timed(config.query_timeout_ms, "new fingerprint", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<NewFingerprintRow>()
            .await
            .context("ClickHouse new fingerprint query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let src_ip = parse_ip(&row.src_ip_v)?;
            let dest_ip = parse_ip(&row.dest_ip_v)?;
            let mut clients: Vec<IpAddr> =
                row.clients.iter().filter_map(|raw| parse_ip(raw)).collect();
            clients.sort();
            clients.dedup();
            let destinations: Vec<IpAddr> = row
                .sample_destinations
                .iter()
                .filter_map(|raw| parse_ip(raw))
                .collect();
            Some(NewFingerprintObservation {
                ja3: models::truncate_chars(&row.ja3_v, models::MAX_FINGERPRINT_CHARS),
                ja4: models::truncate_chars(&row.ja4_v, models::MAX_FINGERPRINT_CHARS),
                sni: models::truncate_chars(&row.sni_v, models::MAX_DOMAIN_CHARS),
                connections: row.connections,
                hosts: row.hosts,
                destinations: row.destinations,
                clients,
                sample_destinations: destinations,
                src_ip,
                dest_ip,
                dest_port: row.dest_port_v,
                proto: models::truncate_chars(&row.proto_v, 64),
                first_ts: row.first_ts,
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct SelfSignedRow {
    src_ip_v: String,
    dest_ip_v: String,
    dest_port_v: u16,
    proto_v: String,
    sni_v: String,
    fingerprint_v: String,
    subject_v: String,
    issuer_v: String,
    tls_version_v: String,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    not_before_v: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    not_after_v: DateTime<Utc>,
    connections: u64,
    hosts: u64,
    clients: Vec<String>,
    sample_destinations: Vec<String>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
}

/// Fetch certificate identity groups for the self-signed model.
pub async fn fetch_self_signed_observations(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<SelfSignedObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let settings = settings_clause(config);
    let internal_src = internal_ip_predicate_for("tls", "src_ip");
    let internal_dest = internal_ip_predicate_for("tls", "dest_ip");
    let max_fp = models::MAX_FINGERPRINT_CHARS;
    let max_dn = 512;
    let bounded_fp = format!(
        "if(trimBoth(fingerprint) != '' AND length(fingerprint) <= {max_fp}, fingerprint, '')"
    );
    let bounded_subject =
        format!("if(trimBoth(subject) != '' AND length(subject) <= {max_dn}, subject, '')");
    let bounded_issuer =
        format!("if(trimBoth(issuer) != '' AND length(issuer) <= {max_dn}, issuer, '')");
    // Subject/issuer longer than 512 bytes are excluded in WHERE and never
    // enter the self-signed candidates. Overlong SNI/tls_version/fingerprint
    // rows stay in the aggregation (counted in `connections`) but their
    // overlong field is treated as missing via `anyIf`.
    let sql = format!(
        "SELECT argMin(toString(src_ip), ts) AS src_ip_v, \
         argMin(toString(dest_ip), ts) AS dest_ip_v, \
         argMin(dest_port, ts) AS dest_port_v, \
         any(proto) AS proto_v, \
         anyIf(sni, sni != '' AND length(sni) <= 255) AS sni_v, \
         anyIf(fingerprint, trimBoth(fingerprint) != '' AND length(fingerprint) <= {max_fp}) AS fingerprint_v, \
         anyIf(subject, trimBoth(subject) != '' AND length(subject) <= {max_dn}) AS subject_v, \
         anyIf(issuer, trimBoth(issuer) != '' AND length(issuer) <= {max_dn}) AS issuer_v, \
         anyIf(tls_version, tls_version != '' AND length(tls_version) <= 64) AS tls_version_v, \
         min(not_before) AS not_before_v, max(not_after) AS not_after_v, \
         count() AS connections, uniqExact(toString(src_ip)) AS hosts, \
         groupUniqArray(64)(toString(src_ip)) AS clients, \
         groupUniqArray(3)(toString(dest_ip)) AS sample_destinations, \
         min(ts) AS first_ts \
         FROM tls \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {internal_src} AND NOT {internal_dest} \
         AND src_ip != '::' AND dest_ip != '::' \
         AND trimBoth(subject) != '' AND trimBoth(issuer) != '' \
         AND length(subject) <= {max_dn} AND length(issuer) <= {max_dn} \
         AND length(proto) <= 64 \
         GROUP BY {bounded_fp}, {bounded_subject}, {bounded_issuer} \
         ORDER BY connections DESC LIMIT {SELF_SIGNED_LIMIT}{settings}"
    );
    let rows = timed(config.query_timeout_ms, "self signed", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .fetch_all::<SelfSignedRow>()
            .await
            .context("ClickHouse self signed query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let src_ip = parse_ip(&row.src_ip_v)?;
            let dest_ip = parse_ip(&row.dest_ip_v)?;
            let mut clients: Vec<IpAddr> =
                row.clients.iter().filter_map(|raw| parse_ip(raw)).collect();
            clients.sort();
            clients.dedup();
            let destinations: Vec<IpAddr> = row
                .sample_destinations
                .iter()
                .filter_map(|raw| parse_ip(raw))
                .collect();
            Some(SelfSignedObservation {
                src_ip,
                dest_ip,
                dest_port: row.dest_port_v,
                proto: models::truncate_chars(&row.proto_v, 64),
                sni: models::truncate_chars(&row.sni_v, models::MAX_DOMAIN_CHARS),
                fingerprint: models::truncate_chars(
                    &row.fingerprint_v,
                    models::MAX_FINGERPRINT_CHARS,
                ),
                subject: models::truncate_chars(&row.subject_v, 512),
                issuer: models::truncate_chars(&row.issuer_v, 512),
                tls_version: models::truncate_chars(&row.tls_version_v, 64),
                not_before: row.not_before_v,
                not_after: row.not_after_v,
                connections: row.connections,
                hosts: row.hosts,
                clients,
                sample_destinations: destinations,
                first_ts: row.first_ts,
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct ExfilRow {
    src_ip_v: String,
    dest_ip_v: String,
    dest_port_v: u16,
    proto_v: String,
    app_proto_v: String,
    duration_secs: i64,
    bytes_toserver_v: u64,
    bytes_toclient_v: u64,
    packets_toserver_v: u64,
    packets_toclient_v: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    flow_start_v: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    flow_end_v: DateTime<Utc>,
}

/// Fetch long-lived large outbound flow candidates for the exfil model.
pub async fn fetch_exfil_observations(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<ExfilObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let settings = settings_clause(config);
    let internal_src = internal_ip_predicate("src_ip");
    let internal_dest = internal_ip_predicate("dest_ip");
    let periodic_exclusion = periodic_flow_exclusion_sql();
    let min_duration = i64::try_from(config.exfil_min_duration_secs).unwrap_or(i64::MAX);
    let min_bytes = config.exfil_min_bytes;
    let min_ratio = config.exfil_min_ratio;
    let sql = format!(
        "SELECT toString(src_ip) AS src_ip_v, toString(dest_ip) AS dest_ip_v, \
         dest_port AS dest_port_v, proto AS proto_v, app_proto AS app_proto_v, \
         dateDiff('second', flow_start, flow_end) AS duration_secs, \
         bytes_toserver AS bytes_toserver_v, bytes_toclient AS bytes_toclient_v, \
         packets_toserver AS packets_toserver_v, packets_toclient AS packets_toclient_v, \
         flow_start AS flow_start_v, flow_end AS flow_end_v \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {internal_src} AND NOT {internal_dest} \
         AND {periodic_exclusion} AND length(proto) <= 64 \
         AND dateDiff('second', flow_start, flow_end) > 0 \
         AND dateDiff('second', flow_start, flow_end) >= ? \
         AND bytes_toserver >= ? \
         AND toFloat64(bytes_toserver) / \
             greatest(toFloat64(bytes_toserver) + toFloat64(bytes_toclient), 1.0) >= ? \
         ORDER BY bytes_toserver DESC LIMIT {EXFIL_LIMIT}{settings}"
    );
    let rows = timed(config.query_timeout_ms, "exfil", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .bind(min_duration)
            .bind(min_bytes)
            .bind(min_ratio)
            .fetch_all::<ExfilRow>()
            .await
            .context("ClickHouse exfil query failed")
    })
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let src_ip = parse_ip(&row.src_ip_v)?;
            let dest_ip = parse_ip(&row.dest_ip_v)?;
            Some(ExfilObservation {
                src_ip,
                dest_ip,
                dest_port: row.dest_port_v,
                proto: models::truncate_chars(&row.proto_v, 64),
                app_proto: models::truncate_chars(&row.app_proto_v, 64),
                duration_secs: row.duration_secs,
                bytes_toserver: row.bytes_toserver_v,
                bytes_toclient: row.bytes_toclient_v,
                packets_toserver: row.packets_toserver_v,
                packets_toclient: row.packets_toclient_v,
                flow_start: row.flow_start_v,
                flow_end: row.flow_end_v,
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_timeout_is_triple_normal_and_capped_at_60s() {
        let with_timeout = |query_timeout_ms: u64| BehaviorConfig {
            query_timeout_ms,
            ..BehaviorConfig::default()
        };
        assert_eq!(seed_timeout_ms(&with_timeout(10_000)), 30_000);
        assert_eq!(
            settings_clause_for_timeout(30_000),
            " SETTINGS max_execution_time = 30"
        );
        assert_eq!(seed_timeout_ms(&with_timeout(25_000)), 60_000);
        assert_eq!(seed_timeout_ms(&with_timeout(60_000)), 60_000);
        // Values above 60s (reachable through the public config) must not
        // panic and stay monotonic at `base`.
        assert_eq!(seed_timeout_ms(&with_timeout(60_001)), 60_001);
        assert_eq!(seed_timeout_ms(&with_timeout(120_000)), 120_000);
        assert_eq!(seed_timeout_ms(&with_timeout(u64::MAX / 2)), u64::MAX / 2);
        assert_eq!(seed_timeout_ms(&with_timeout(u64::MAX)), u64::MAX);
        assert_eq!(seed_timeout_ms(&with_timeout(1)), 3);
        assert_eq!(
            settings_clause(&with_timeout(1)),
            " SETTINGS max_execution_time = 1"
        );
        // SQL seconds round up; the client millisecond timeout is slightly
        // earlier for non-integral-second values.
        assert_eq!(
            settings_clause_for_timeout(1_001),
            " SETTINGS max_execution_time = 2"
        );
        assert_eq!(
            settings_clause_for_timeout(60_001),
            " SETTINGS max_execution_time = 61"
        );
    }

    #[test]
    fn discovery_sql_excludes_ephemeral_self_loop_loopback_and_periodic_traffic() {
        let sql = discovery_flow_exclusion_sql();
        assert!(sql.contains("dest_port < 32768"), "{sql}");
        assert!(sql.contains("flows.src_ip != flows.dest_ip"), "{sql}");
        assert!(
            sql.contains("lower(trimBoth(flows.app_proto)) != 'dns'"),
            "{sql}"
        );
        assert!(sql.contains("length(flows.app_proto) <= 64"), "{sql}");
        assert!(sql.contains("dest_port NOT IN"), "{sql}");
        assert!(sql.contains("lower(trimBoth(proto)) NOT IN"), "{sql}");
        assert!(sql.contains("flows.src_ip"), "{sql}");
        assert!(sql.contains("flows.dest_ip"), "{sql}");
        assert!(sql.contains("toIPv6('::ffff:127.0.0.0')"), "{sql}");
        assert!(sql.contains("toIPv6('::ffff:127.255.255.255')"), "{sql}");
        assert!(sql.contains("toIPv6('::1')"), "{sql}");
        assert!(sql.contains("toIPv6('fe80::')"), "{sql}");
    }

    #[test]
    fn dns_tunnel_query_applies_source_filter_before_limit() {
        let scope = DnsSourceScope::default();
        let (sql, binds) = build_dns_query_sql(&scope, " SETTINGS max_execution_time = 10");
        assert!(binds.is_empty());
        let filter_pos = sql
            .find("toIPv6('::ffff:10.0.0.0')")
            .unwrap_or_else(|| panic!("missing internal predicate: {sql}"));
        let group_pos = sql.find("GROUP BY").unwrap();
        let limit_pos = sql.find("LIMIT 20000").unwrap();
        assert!(
            filter_pos < group_pos && group_pos < limit_pos,
            "source filter must run before GROUP BY/LIMIT: {sql}"
        );
        assert!(!sql.contains("toIPv6(?)"), "{sql}");
        assert!(sql.contains("max_execution_time = 10"), "{sql}");
    }

    #[test]
    fn dns_tunnel_query_binds_asset_ranges_before_limit() {
        let scope = DnsSourceScope::from_asset_cidrs([
            "203.0.113.0/24",
            "2001:db8::/32",
            "::ffff:192.0.2.0/120",
        ])
        .unwrap();
        assert_eq!(scope.asset_ranges().len(), 3);
        let (sql, binds) = build_dns_query_sql(&scope, "");
        assert_eq!(
            binds,
            vec![
                "::ffff:192.0.2.0".to_owned(),
                "::ffff:192.0.2.255".to_owned(),
                "::ffff:203.0.113.0".to_owned(),
                "::ffff:203.0.113.255".to_owned(),
                "2001:db8::".to_owned(),
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".to_owned(),
            ]
        );
        assert!(binds.iter().all(|value| !value.contains('/')));
        assert_eq!(sql.matches("toIPv6(?)").count(), 6);
        assert!(!sql.contains("203.0.113.0"), "{sql}");
        assert!(!sql.contains("2001:db8"), "{sql}");
        let filter_pos = sql.find("toIPv6('::ffff:10.0.0.0')").unwrap();
        let asset_pos = sql.find("OR (dns.src_ip >= toIPv6(?)").unwrap();
        let group_pos = sql.find("GROUP BY").unwrap();
        let limit_pos = sql.find("LIMIT 20000").unwrap();
        assert!(
            filter_pos < asset_pos && asset_pos < group_pos && group_pos < limit_pos,
            "asset ranges must be part of the WHERE filter: {sql}"
        );
    }

    #[test]
    fn dns_tunnel_query_binds_zero_prefix_and_bare_ip_assets() {
        let v4_all = DnsSourceScope::from_asset_cidrs(["0.0.0.0/0"]).unwrap();
        let (sql, binds) = build_dns_query_sql(&v4_all, "");
        assert_eq!(
            binds,
            vec![
                "::ffff:0.0.0.0".to_owned(),
                "::ffff:255.255.255.255".to_owned(),
            ]
        );
        assert_eq!(sql.matches("toIPv6(?)").count(), 2);
        assert!(!sql.contains("0.0.0.0/0"), "{sql}");

        let v6_all = DnsSourceScope::from_asset_cidrs(["::/0"]).unwrap();
        let (sql, binds) = build_dns_query_sql(&v6_all, "");
        assert_eq!(
            binds,
            vec![
                "::".to_owned(),
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".to_owned(),
            ]
        );
        assert_eq!(sql.matches("toIPv6(?)").count(), 2);
        assert!(!sql.contains("::/0"), "{sql}");

        let bare = DnsSourceScope::from_asset_cidrs(["198.51.100.20"]).unwrap();
        let (sql, binds) = build_dns_query_sql(&bare, "");
        assert_eq!(
            binds,
            vec![
                "::ffff:198.51.100.20".to_owned(),
                "::ffff:198.51.100.20".to_owned(),
            ]
        );
        assert_eq!(sql.matches("toIPv6(?)").count(), 2);
        assert!(!sql.contains("198.51.100.20"), "{sql}");
    }

    #[test]
    fn baseline_limits_and_tls_bounds_match_the_models() {
        assert_eq!(NEW_DOMAIN_SEED_LIMIT, 20_000);
        assert_eq!(NEW_DOMAIN_DETECT_LIMIT, 5_000);
        assert_eq!(BASELINE_ASN_SEED_LIMIT, 5_000);
        assert_eq!(BASELINE_ASN_DETECT_LIMIT, 2_000);
        assert_eq!(BASELINE_FINGERPRINT_SEED_LIMIT, 5_000);
        assert_eq!(BASELINE_FINGERPRINT_DETECT_LIMIT, 2_000);
        assert_eq!(SELF_SIGNED_LIMIT, 1_000);
        assert_eq!(EXFIL_LIMIT, 100);
        assert_eq!(models::MAX_FINGERPRINT_CHARS, 128);
        let identity = tls_identity_expression();
        assert!(identity.contains("length(ja4) <= 128"));
        assert!(identity.contains("length(ja3) <= 128"));
    }

    #[test]
    fn beacon_sql_requires_packet_volume_and_concentrated_sources() {
        let scope = DnsSourceScope::default();
        let (sql, binds) = build_beacon_sql(&scope, " SETTINGS max_execution_time = 10");
        assert!(binds.is_empty());
        assert!(
            sql.contains("sum(packets_toserver) + sum(packets_toclient) AS total_packets"),
            "{sql}"
        );
        assert!(
            !sql.contains("sum(packets_toserver + packets_toclient)"),
            "per-row packet addition could overflow UInt64: {sql}"
        );
        assert!(sql.contains("count() AS flow_records"), "{sql}");
        assert!(
            sql.contains(
                "if(upper(trimBoth(proto)) = 'UDP', count(), uniqExact(src_port)) AS connections"
            ),
            "{sql}"
        );
        assert!(
            !sql.contains("count() AS connections"),
            "TCP connection count must not be raw flow records: {sql}"
        );
        assert!(
            sql.contains("sum(packets_toclient) AS packets_toclient_sum"),
            "{sql}"
        );
        assert!(
            sql.contains("g.packets_toclient_sum AS packets_toclient"),
            "{sql}"
        );
        assert!(
            sql.contains("upper(trimBoth(proto)) = 'UDP' OR sum(packets_toclient) >= connections"),
            "{sql}"
        );
        assert!(
            sql.contains("uniqExact(toString(dest_ip)) AS source_destinations"),
            "{sql}"
        );
        assert!(
            sql.contains(&format!(
                "total_packets >= connections * {}",
                models::BEACON_MIN_PACKETS_PER_FLOW
            )),
            "{sql}"
        );
        assert!(
            sql.contains(&format!(
                "source_destinations <= {}",
                models::BEACON_MAX_SOURCE_DESTINATIONS
            )),
            "{sql}"
        );
        assert!(sql.contains("INNER JOIN"), "{sql}");
        assert!(
            sql.contains("ORDER BY g.connections DESC LIMIT 100"),
            "{sql}"
        );
        // Both derived tables carry the same time/sensor/exclusion/source
        // scope filters.
        assert_eq!(sql.matches("length(proto) <= 64").count(), 2, "{sql}");
        assert_eq!(sql.matches("dest_port NOT IN").count(), 2, "{sql}");
        assert_eq!(
            sql.matches("lower(trimBoth(proto)) NOT IN").count(),
            2,
            "{sql}"
        );
        assert_eq!(
            sql.matches("fromUnixTimestamp64Micro(?, 'UTC')").count(),
            4,
            "{sql}"
        );
        assert_eq!(
            sql.matches("toIPv6('::ffff:10.0.0.0')").count(),
            2,
            "internal source scope must be applied to both derived tables: {sql}"
        );
        assert!(sql.contains("max_execution_time = 10"), "{sql}");
        // Packet/source/response gates run inside the group HAVING before LIMIT.
        let packet_pos = sql.find("total_packets >= connections *").unwrap();
        let response_pos = sql.find("sum(packets_toclient) >= connections").unwrap();
        let join_pos = sql.find("INNER JOIN").unwrap();
        let limit_pos = sql.find("LIMIT 100").unwrap();
        assert!(
            packet_pos < join_pos && response_pos < join_pos && join_pos < limit_pos,
            "{sql}"
        );

        // Placeholder count and bind order match `fetch_beacon`: g WHERE
        // (sensor, start, end), g HAVING (min connections, max connections),
        // then s WHERE (sensor, start, end).
        let placeholders: Vec<usize> = sql.match_indices('?').map(|(pos, _)| pos).collect();
        assert_eq!(placeholders.len(), 8, "{sql}");
        assert_eq!(sql.matches("sensor_id = ?").count(), 2, "{sql}");
        let having = "HAVING connections >= ? AND connections <= ?";
        let having_pos = sql.find(having).expect("beacon HAVING placeholders");
        assert!(
            placeholders[..3].iter().all(|pos| *pos < having_pos),
            "{sql}"
        );
        assert!(
            placeholders[3] >= having_pos
                && placeholders[4] >= placeholders[3]
                && placeholders[4] < having_pos + having.len(),
            "{sql}"
        );
        assert!(
            placeholders.windows(2).all(|pair| pair[0] < pair[1]),
            "placeholders must appear in bind order: {sql}"
        );
        assert!(placeholders[5..].iter().all(|pos| *pos > join_pos), "{sql}");
    }

    #[test]
    fn beacon_sql_applies_asset_scope_ranges_to_both_tables_and_returns_binds() {
        let scope = DnsSourceScope::from_asset_cidrs(["203.0.113.0/24", "2001:db8::/32"]).unwrap();
        let (sql, binds) = build_beacon_sql(&scope, "");
        assert_eq!(
            binds,
            vec![
                "::ffff:203.0.113.0".to_owned(),
                "::ffff:203.0.113.255".to_owned(),
                "2001:db8::".to_owned(),
                "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".to_owned(),
            ]
        );
        assert!(binds.iter().all(|value| !value.contains('/')));
        assert!(!sql.contains("203.0.113.0"), "{sql}");
        assert!(!sql.contains("2001:db8"), "{sql}");
        assert_eq!(
            sql.matches("toIPv6('::ffff:10.0.0.0')").count(),
            2,
            "internal predicate must appear in both derived tables: {sql}"
        );
        assert_eq!(
            sql.matches("OR (flows.src_ip >= toIPv6(?)").count(),
            4,
            "two ranges x two derived tables: {sql}"
        );
        assert_eq!(
            sql.matches("toIPv6(?)").count(),
            8,
            "each range contributes two placeholders in each derived table: {sql}"
        );
        // Each WHERE takes 3 fixed binds + 4 range binds = 7 placeholders,
        // twice, plus the two connection bounds in g HAVING.
        let placeholders: Vec<usize> = sql.match_indices('?').map(|(pos, _)| pos).collect();
        assert_eq!(placeholders.len(), 16, "{sql}");
        assert_eq!(sql.matches("sensor_id = ?").count(), 2, "{sql}");
        let having = "HAVING connections >= ? AND connections <= ?";
        let having_pos = sql.find(having).expect("beacon HAVING placeholders");
        let join_pos = sql.find("INNER JOIN").unwrap();
        assert!(
            placeholders[..7].iter().all(|pos| *pos < having_pos),
            "{sql}"
        );
        assert!(
            placeholders[7] >= having_pos
                && placeholders[8] >= placeholders[7]
                && placeholders[8] < having_pos + having.len(),
            "{sql}"
        );
        assert!(placeholders[9..].iter().all(|pos| *pos > join_pos), "{sql}");
        assert!(
            placeholders.windows(2).all(|pair| pair[0] < pair[1]),
            "placeholders must appear in bind order: {sql}"
        );
    }

    #[test]
    fn scan_sql_keeps_five_binds_and_uses_the_scan_specific_limit() {
        assert_eq!(SCAN_CANDIDATE_LIMIT, 2_000);
        assert_eq!(
            SCAN_CANDIDATE_LIMIT as usize,
            models::MAX_SCAN_CANDIDATES_PER_MODEL
        );
        assert_eq!(CANDIDATE_LIMIT, 100);
        let sql = build_scan_sql(" SETTINGS max_execution_time = 10");
        assert_eq!(sql.matches('?').count(), 5, "{sql}");
        let sensor = sql.find("sensor_id = ?").expect("sensor bind");
        let start = sql
            .find("ts >= fromUnixTimestamp64Micro(?, 'UTC')")
            .expect("start bind");
        let end = sql
            .find("ts < fromUnixTimestamp64Micro(?, 'UTC')")
            .expect("end bind");
        let having = sql
            .find("HAVING uniqExact(dest_port) >= ? OR uniqExact(src_ip) >= ?")
            .expect("threshold binds");
        assert_eq!(sql[having..].matches('?').count(), 2, "{sql}");
        assert!(
            sensor < start && start < end && end < having,
            "bind order must stay sensor, start, end, min_ports, min_hosts: {sql}"
        );
        assert!(sql.contains("GROUP BY dest_ip, proto"), "{sql}");
        assert!(
            sql.contains(
                "src_ip != '::' AND src_ip != toIPv6('::ffff:0.0.0.0') AND dest_ip != '::'"
            ),
            "{sql}"
        );
        assert!(sql.contains("uniqExact(src_ip) AS sources"), "{sql}");
        assert!(
            sql.contains("groupUniqArray(5)(toString(src_ip)) AS sample_sources"),
            "{sql}"
        );
        assert!(
            sql.contains("argMin(toString(src_ip), ts) AS representative_src"),
            "{sql}"
        );
        assert!(sql.contains("toString(dest_ip) AS dest_ip"), "{sql}");
        assert!(
            sql.contains("ORDER BY (ports + sources) DESC, flows DESC LIMIT 2000"),
            "{sql}"
        );
        assert!(!sql.contains("LIMIT 100"), "{sql}");
        assert!(sql.contains("max_execution_time = 10"), "{sql}");
    }

    #[test]
    fn discovery_and_new_asn_sql_require_server_response_evidence() {
        let settings = "";
        let response =
            "packets_toclient > 0 AND packets_toserver >= if(upper(trimBoth(proto)) = 'UDP', 1, 2)";
        assert!(!response.contains("packets_toserver + packets_toclient"));
        let service = build_service_sql(settings);
        assert!(service.contains(response), "{service}");
        let service_filter = service.find(response).unwrap();
        assert!(
            service_filter < service.find("GROUP BY").unwrap(),
            "{service}"
        );
        assert!(
            service_filter < service.find("LIMIT 2000").unwrap(),
            "{service}"
        );
        assert_bind_order(&service);

        let host_dest = build_host_part_sql(false, settings);
        assert!(host_dest.contains(response), "{host_dest}");
        let dest_filter = host_dest.find(response).unwrap();
        assert!(
            dest_filter < host_dest.find("GROUP BY").unwrap(),
            "{host_dest}"
        );
        assert!(
            dest_filter < host_dest.find("LIMIT 2000").unwrap(),
            "{host_dest}"
        );
        let host_src = build_host_part_sql(true, settings);
        assert!(
            !host_src.contains("packets_toclient"),
            "source-side host discovery must stay unfiltered: {host_src}"
        );
        assert!(host_src.contains("toString(src_ip) AS ip"), "{host_src}");
        assert!(host_dest.contains("toString(dest_ip) AS ip"), "{host_dest}");

        for sql in [
            build_new_asn_seed_sql(settings),
            build_new_asn_detect_sql(settings),
        ] {
            assert!(sql.contains(response), "{sql}");
            let filter = sql.find(response).unwrap();
            assert!(filter < sql.find("GROUP BY").unwrap(), "{sql}");
            assert!(filter < sql.find("LIMIT").unwrap(), "{sql}");
            assert_bind_order(&sql);
        }
    }

    /// Assert one sensor/start/end query binds `?` exactly three times in
    /// sensor, start, end order (matching the `.bind` chain in its fetch fn).
    fn assert_bind_order(sql: &str) {
        assert_eq!(sql.matches('?').count(), 3, "{sql}");
        let sensor = sql.find("sensor_id = ?").expect("sensor placeholder");
        let start = sql
            .find("ts >= fromUnixTimestamp64Micro(?, 'UTC')")
            .expect("start placeholder");
        let end = sql
            .find("ts < fromUnixTimestamp64Micro(?, 'UTC')")
            .expect("end placeholder");
        assert!(sensor < start && start < end, "{sql}");
    }
}
