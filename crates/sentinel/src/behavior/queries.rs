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
use std::net::IpAddr;

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Utc};
use clickhouse::Row;
use serde::Deserialize;
use tokio::time::{Duration, timeout};

use crate::config::BehaviorConfig;
use crate::enrich::asset::canonical_ip;
use crate::store::ClickHouseStore;

use super::models::{
    self, BeaconObservation, DnsQueryObservation, DomainObservation, HostObservation,
    MiningFlowObservation, ScanObservation, ServiceObservation,
};

const SETTINGS_TIMEOUT_SQL: &str = " SETTINGS max_execution_time = ";
const DNS_QUERY_ROW_LIMIT: u64 = 20_000;
const DOMAIN_ROW_LIMIT: u64 = 200;
const DISCOVERY_ROW_LIMIT: u64 = 2_000;
const CANDIDATE_LIMIT: u64 = 100;

fn settings_clause(config: &BehaviorConfig) -> String {
    let secs = config.query_timeout_ms.max(1).div_ceil(1_000);
    format!("{SETTINGS_TIMEOUT_SQL}{secs}")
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
pub(crate) fn internal_ip_predicate(column: &str) -> String {
    let value = format!("flows.{column}");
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
    times: Vec<i64>,
}

/// Fetch beacon candidate groups in `[start, end)`.
pub async fn fetch_beacon(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<BeaconObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let min_connections = u64::from(config.beacon_min_connections);
    let upper = min_connections.max(super::models::BEACON_MAX_CONNECTIONS);
    let settings = settings_clause(config);
    let periodic_exclusion = periodic_flow_exclusion_sql();
    let sql = format!(
        "SELECT toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, dest_port, proto, \
         any(flows.app_proto) AS app_proto, \
         count() AS connections, \
         sum(bytes_toserver) AS bytes_toserver, \
         sum(bytes_toclient) AS bytes_toclient, \
         groupArray(1000)(toUnixTimestamp64Milli(ts)) AS times \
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
    let rows = timed(config.query_timeout_ms, "beacon", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
            .bind(min_connections)
            .bind(upper)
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

/// Fetch aggregated DNS query observations in `[start, end)`.
pub async fn fetch_dns_queries(
    store: &ClickHouseStore,
    sensor_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    config: &BehaviorConfig,
) -> Result<Vec<DnsQueryObservation>> {
    let (start_us, end_us) = window_micros(start, end);
    let settings = settings_clause(config);
    let sql = format!(
        "SELECT toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
         dest_port, proto, query, query_type, rcode, count() AS hits \
         FROM dns \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND query != '' AND length(query) <= 255 AND src_ip != '::' \
         AND length(proto) <= 64 AND length(query_type) <= 64 AND length(rcode) <= 64 \
         GROUP BY src_ip, dest_ip, dest_port, proto, query, query_type, rcode \
         ORDER BY hits DESC LIMIT {DNS_QUERY_ROW_LIMIT}{settings}"
    );
    let rows = timed(config.query_timeout_ms, "dns tunnel", async {
        store
            .client()
            .query(&sql)
            .bind(sensor_id)
            .bind(start_us)
            .bind(end_us)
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

async fn fetch_host_part(
    store: &ClickHouseStore,
    sensor_id: &str,
    start_us: i64,
    end_us: i64,
    config: &BehaviorConfig,
    source_side: bool,
) -> Result<Vec<HostObservation>> {
    let column = if source_side { "src_ip" } else { "dest_ip" };
    let settings = settings_clause(config);
    let internal = internal_ip_predicate(column);
    let sql = format!(
        "SELECT toString({column}) AS ip, min(ts) AS first_ts, count() AS observed \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND {column} != '::' \
         AND {internal} \
         GROUP BY {column} \
         ORDER BY observed DESC LIMIT {DISCOVERY_ROW_LIMIT}{settings}"
    );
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
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
    observed: u64,
    client_ip: String,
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
    let internal = internal_ip_predicate("dest_ip");
    let sql = format!(
        "SELECT toString(dest_ip) AS dest_ip, dest_port, proto, \
         min(ts) AS first_ts, count() AS observed, \
         argMin(toString(src_ip), ts) AS client_ip \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND dest_port != 0 AND dest_ip != '::' \
         AND length(proto) <= 64 \
         AND {internal} \
         GROUP BY dest_ip, dest_port, proto \
         ORDER BY observed DESC LIMIT {DISCOVERY_ROW_LIMIT}{settings}"
    );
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
                first_ts: row.first_ts,
                observed_flows: row.observed,
                client_ip: parse_ip(&row.client_ip),
            })
        })
        .collect())
}

#[derive(Debug, Row, Deserialize)]
struct ScanRow {
    src_ip: String,
    proto: String,
    hosts: u64,
    ports: u64,
    flows: u64,
    sample_hosts: Vec<String>,
    sample_ports: Vec<u16>,
    representative_dest: String,
    representative_port: u16,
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
    let sql = format!(
        "SELECT toString(src_ip) AS src_ip, proto, \
         uniqExact(dest_ip) AS hosts, uniqExact(dest_port) AS ports, count() AS flows, \
         groupUniqArray(5)(toString(dest_ip)) AS sample_hosts, \
         groupUniqArray(5)(dest_port) AS sample_ports, \
         argMin(toString(dest_ip), ts) AS representative_dest, \
         argMin(dest_port, ts) AS representative_port \
         FROM flows \
         WHERE sensor_id = ? \
         AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts < fromUnixTimestamp64Micro(?, 'UTC') \
         AND src_ip != '::' AND dest_ip != '::' \
         AND dest_port != 0 AND length(proto) <= 64 \
         GROUP BY src_ip, proto \
         HAVING uniqExact(dest_port) >= ? OR uniqExact(dest_ip) >= ? \
         ORDER BY (ports + hosts) DESC, flows DESC LIMIT {CANDIDATE_LIMIT}{settings}"
    );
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
            let src_ip = parse_ip(&row.src_ip)?;
            let representative_dest = parse_ip(&row.representative_dest)?;
            Some(ScanObservation {
                src_ip,
                proto: models::truncate_chars(&row.proto, 64),
                hosts: row.hosts,
                ports: row.ports,
                flows: row.flows,
                sample_hosts: row
                    .sample_hosts
                    .iter()
                    .filter_map(|raw| parse_ip(raw))
                    .collect(),
                sample_ports: row.sample_ports,
                representative_dest,
                representative_port: row.representative_port,
            })
        })
        .collect())
}
