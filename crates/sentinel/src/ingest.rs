//! EVE event to ClickHouse row mapping.
//!
//! One [`sentinel_eve::Event`] becomes one row for the table that matches its
//! kind. The replay pipeline in [`crate::replay`] owns reading, batching and
//! writing; this module only translates.
//!
//! Conventions that are easy to get wrong:
//!
//! - `DateTime64(6, 'UTC')` columns use the crate's microsecond serde module,
//!   because `chrono`'s own `Serialize` implementation is not what RowBinary
//!   expects.
//! - `IPv6` columns are written as 16 big-endian bytes. IPv4 addresses are
//!   stored in their IPv4-mapped form (`::ffff:a.b.c.d`), which is what
//!   ClickHouse's `IPv6` type does for `toIPv6` too.
//! - Columns the pipeline cannot fill (an unmatched asset, a GeoIP miss, a
//!   signature id with no `rule_sids` row, `pcap_ref`) are written as empty
//!   values rather than omitted or `NULL`, so the row shape stays stable and a
//!   query never has to distinguish "empty" from "missing".
//! - `anomaly` events map to `alerts` rows through [`crate::anomaly`];
//!   `stats` and unknown events map to `None` (stats rows are written by the
//!   live pipeline through [`map_stats`]).

use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use sentinel_eve::{
    Alert, AlertEvent, DnsEvent, Event, EventType, FlowEvent, Http, HttpEvent, StatsEvent, TlsEvent,
};
use serde::{Deserialize, Serialize};

pub use crate::enrich::Enrichment;

/// One mapped row, tagged with its destination table.
#[derive(Debug, Clone)]
pub enum TableRow {
    /// Row for `alerts`.
    Alert(Box<AlertRow>),
    /// Row for `flows`.
    Flow(Box<FlowRow>),
    /// Row for `dns`.
    Dns(Box<DnsRow>),
    /// Row for `http`.
    Http(Box<HttpRow>),
    /// Row for `tls`.
    Tls(Box<TlsRow>),
    /// Row for `sensor_stats`.
    Stats(Box<StatsRow>),
}

impl TableRow {
    /// Destination table name.
    #[must_use]
    pub fn table(&self) -> &'static str {
        match self {
            TableRow::Alert(_) => "alerts",
            TableRow::Flow(_) => "flows",
            TableRow::Dns(_) => "dns",
            TableRow::Http(_) => "http",
            TableRow::Tls(_) => "tls",
            TableRow::Stats(_) => "sensor_stats",
        }
    }

    /// The original EVE JSON line this row was mapped from. The spool keeps
    /// this line so a batch can be re-parsed and re-mapped after a restart.
    #[must_use]
    pub fn raw(&self) -> &str {
        match self {
            TableRow::Alert(row) => &row.raw,
            TableRow::Flow(row) => &row.raw,
            TableRow::Dns(row) => &row.raw,
            TableRow::Http(row) => &row.raw,
            TableRow::Tls(row) => &row.raw,
            TableRow::Stats(row) => &row.raw,
        }
    }
}

/// Map one parsed event to a row, or `None` when P1 does not store it.
///
/// `shift` moves the event timeline onto the replay start; see
/// [`crate::replay`] for why the replay does that. The original timestamp is
/// still what [`alert_id`] hashes, so replaying the same capture twice gives
/// the same alert ids.
#[must_use]
pub fn map_event(
    event: &Event,
    sensor_id: &str,
    event_type: EventType,
    shift: Duration,
) -> Option<TableRow> {
    map_event_with(event, sensor_id, event_type, shift, None)
}

/// [`map_event`] plus optional enrichment values.
///
/// The live consumer passes the [`Enrichment`] it computed with
/// [`crate::enrich::Enricher`]; replay passes `None`, so a replay writes the
/// same empty values P1 wrote.
#[must_use]
pub fn map_event_with(
    event: &Event,
    sensor_id: &str,
    event_type: EventType,
    shift: Duration,
    enrichment: Option<&Enrichment>,
) -> Option<TableRow> {
    match event {
        Event::Alert(alert) => Some(TableRow::Alert(Box::new(alert_row(
            alert, sensor_id, event_type, shift, enrichment,
        )))),
        Event::Flow(flow) => Some(TableRow::Flow(Box::new(flow_row(
            flow, sensor_id, shift, enrichment,
        )))),
        Event::Dns(dns) => Some(TableRow::Dns(Box::new(dns_row(
            dns, sensor_id, shift, enrichment,
        )))),
        Event::Http(http) => Some(TableRow::Http(Box::new(http_row(
            http, sensor_id, shift, enrichment,
        )))),
        Event::Tls(tls) => Some(TableRow::Tls(Box::new(tls_row(
            tls, sensor_id, shift, enrichment,
        )))),
        Event::Anomaly(anomaly) => Some(TableRow::Alert(Box::new(crate::anomaly::alert_row(
            anomaly, sensor_id, shift, enrichment,
        )))),
        // `sensor_stats` is written by the live pipeline only; replay keeps
        // counting stats without storing them (P1 behaviour, and the table has
        // a 7-day TTL that a replay should not fight). Unknown events have no
        // destination table.
        Event::Stats(_) | Event::Unknown(_) => None,
    }
}

/// Map a Suricata `stats` event to a `sensor_stats` row.
///
/// The counters live in Suricata's version-dependent `stats` tree, so the raw
/// EVE line is parsed into JSON and each value is read defensively: a missing
/// branch becomes `0` rather than failing the whole row.
#[must_use]
pub fn map_stats(event: &StatsEvent, sensor_id: &str, shift: Duration) -> StatsRow {
    let stats = event
        .stats
        .as_ref()
        .and_then(|value| value.as_object())
        .cloned()
        .unwrap_or_default();
    let section = |name: &str| {
        stats
            .get(name)
            .and_then(|value| value.as_object())
            .cloned()
            .unwrap_or_default()
    };
    let capture = section("capture");
    let decoder = section("decoder");

    StatsRow {
        ts: event.common.timestamp + shift,
        sensor_id: sensor_id.to_owned(),
        capture_kernel_packets: number(&capture, "kernel_packets").unwrap_or(0),
        capture_kernel_drops: number(&capture, "kernel_drops").unwrap_or(0),
        capture_kernel_ifdrops: number(&capture, "kernel_ifdrops")
            .or_else(|| number(&capture, "ifdrops"))
            .unwrap_or(0),
        decode_errors: number(&decoder, "invalid").unwrap_or(0),
        stream_errors: number(&capture, "errors").unwrap_or(0),
        eve_events: 0,
        eve_lag_ms: 0,
        insert_queue_depth: 0,
        clickhouse_parts: 0,
        raw: event.common.raw().to_owned(),
    }
}

fn number(section: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<u64> {
    section.get(key).and_then(serde_json::Value::as_u64)
}

/// A row of `alerts`.
#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct AlertRow {
    /// Event time.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub ts: DateTime<Utc>,
    /// Sensor identifier from the configuration or `--sensor-id`.
    pub sensor_id: String,
    /// Stable alert hash, see [`alert_id`].
    pub alert_id: u64,
    /// Suricata flow identifier.
    pub flow_id: u64,
    /// Community ID flow hash.
    pub community_id: String,
    /// Source address as 16 big-endian bytes.
    pub src_ip: [u8; 16],
    /// Source port.
    pub src_port: u16,
    /// Destination address as 16 big-endian bytes.
    pub dest_ip: [u8; 16],
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Suricata signature id.
    pub signature_id: u32,
    /// Suricata signature text.
    pub signature: String,
    /// Suricata category (classtype).
    pub category: String,
    /// Rule severity, 1 = high.
    pub severity: u8,
    /// Suricata action (`allowed`, `blocked`, ...).
    pub action: String,
    /// Sentinel event type (`scan_probe`, ...).
    pub event_type: String,
    /// First `attack_target` metadata value.
    pub attack_target: String,
    /// `tag` metadata values.
    pub tags: Vec<String>,
    /// `cve` metadata values.
    pub cve: Vec<String>,
    /// First `confidence` metadata value.
    pub confidence: String,
    /// First `signature_severity` metadata value.
    pub signature_severity: String,
    /// First MITRE tactic id.
    pub mitre_tactic_id: String,
    /// First MITRE tactic name.
    pub mitre_tactic_name: String,
    /// First MITRE technique id.
    pub mitre_technique_id: String,
    /// First MITRE technique name.
    pub mitre_technique_name: String,
    /// Rule source; not resolved in P1.
    pub rule_source: String,
    /// Rule direction; not resolved in P1.
    pub rule_direction: String,
    /// Source asset; not resolved in P1.
    pub src_asset: String,
    /// Destination asset; not resolved in P1.
    pub dst_asset: String,
    /// Asset group; not resolved in P1.
    pub asset_group: String,
    /// Criticality of the asset the alert is about; empty when unclassified.
    pub criticality: String,
    /// Source country; not resolved in P1.
    pub src_country: String,
    /// Source ASN; not resolved in P1.
    pub src_asn: u32,
    /// Source organisation; not resolved in P1.
    pub src_org: String,
    /// Destination country; not resolved in P1.
    pub dst_country: String,
    /// Destination ASN; not resolved in P1.
    pub dst_asn: u32,
    /// Destination organisation; not resolved in P1.
    pub dst_org: String,
    /// PCAP reference; P1 does not extract PCAP.
    pub pcap_ref: String,
    /// The original EVE JSON line.
    pub raw: String,
}

/// A row of `flows`.
#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct FlowRow {
    /// Event time.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub ts: DateTime<Utc>,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Suricata flow identifier.
    pub flow_id: u64,
    /// Community ID flow hash.
    pub community_id: String,
    /// Source address as 16 big-endian bytes.
    pub src_ip: [u8; 16],
    /// Source port.
    pub src_port: u16,
    /// Destination address as 16 big-endian bytes.
    pub dest_ip: [u8; 16],
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Flow state (`new`, `closed`, ...).
    pub flow_state: String,
    /// Bytes sent by the source.
    pub bytes_toserver: u64,
    /// Bytes sent by the destination.
    pub bytes_toclient: u64,
    /// Packets sent by the source.
    pub packets_toserver: u64,
    /// Packets sent by the destination.
    pub packets_toclient: u64,
    /// Flow start; falls back to the event time when EVE omits it.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub flow_start: DateTime<Utc>,
    /// Flow end; falls back to the event time when EVE omits it.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub flow_end: DateTime<Utc>,
    /// PCAP reference; P1 does not extract PCAP.
    pub pcap_ref: String,
    /// The original EVE JSON line.
    pub raw: String,
}

/// A row of `dns`.
#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct DnsRow {
    /// Event time.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub ts: DateTime<Utc>,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Suricata flow identifier.
    pub flow_id: u64,
    /// Community ID flow hash.
    pub community_id: String,
    /// Source address as 16 big-endian bytes.
    pub src_ip: [u8; 16],
    /// Source port.
    pub src_port: u16,
    /// Destination address as 16 big-endian bytes.
    pub dest_ip: [u8; 16],
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// DNS transaction id.
    pub tx_id: u16,
    /// First queried name.
    pub query: String,
    /// Record type of the first question (`A`, `AAAA`, ...).
    pub query_type: String,
    /// Response code (`NOERROR`, ...).
    pub rcode: String,
    /// Answer data (rdata when EVE carries it, otherwise the answer name).
    pub answers: Vec<String>,
    /// Authoritative-answer flag; EVE's model does not expose it, so 0.
    pub authoritative: u8,
    /// Round trip time; not computed in P1.
    pub rtt_ms: u32,
    /// PCAP reference; P1 does not extract PCAP.
    pub pcap_ref: String,
    /// The original EVE JSON line.
    pub raw: String,
}

/// A row of `http`.
#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct HttpRow {
    /// Event time.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub ts: DateTime<Utc>,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Suricata flow identifier.
    pub flow_id: u64,
    /// Community ID flow hash.
    pub community_id: String,
    /// Source address as 16 big-endian bytes.
    pub src_ip: [u8; 16],
    /// Source port.
    pub src_port: u16,
    /// Destination address as 16 big-endian bytes.
    pub dest_ip: [u8; 16],
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// `Host` header value.
    pub hostname: String,
    /// Request URL as seen by Suricata.
    pub url: String,
    /// Request path, without the query string.
    pub uri: String,
    /// Request method.
    pub method: String,
    /// `User-Agent` header.
    pub user_agent: String,
    /// Response status code, 0 when the record has none.
    pub status: u16,
    /// `Referer` header; EVE's model does not expose it, so empty.
    pub referrer: String,
    /// HTTP version.
    pub http_version: String,
    /// Request body length; see [`http_row`] for how `length` is assigned.
    pub request_body_len: u64,
    /// Response body length; see [`http_row`] for how `length` is assigned.
    pub response_body_len: u64,
    /// PCAP reference; P1 does not extract PCAP.
    pub pcap_ref: String,
    /// The original EVE JSON line.
    pub raw: String,
}

/// A row of `tls`.
#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct TlsRow {
    /// Event time.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub ts: DateTime<Utc>,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Suricata flow identifier.
    pub flow_id: u64,
    /// Community ID flow hash.
    pub community_id: String,
    /// Source address as 16 big-endian bytes.
    pub src_ip: [u8; 16],
    /// Source port.
    pub src_port: u16,
    /// Destination address as 16 big-endian bytes.
    pub dest_ip: [u8; 16],
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Server Name Indication.
    pub sni: String,
    /// Negotiated TLS version.
    pub tls_version: String,
    /// Client JA3 hash.
    pub ja3: String,
    /// Server JA3S hash.
    pub ja3s: String,
    /// JA4 fingerprint.
    pub ja4: String,
    /// Certificate fingerprint (SHA-256 when present, otherwise SHA-1).
    pub fingerprint: String,
    /// Certificate subject.
    pub subject: String,
    /// Certificate issuer.
    pub issuer: String,
    /// Certificate not-before; falls back to the event time.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub not_before: DateTime<Utc>,
    /// Certificate not-after; falls back to the event time.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub not_after: DateTime<Utc>,
    /// Subject alternative names from EVE `tls.subjectaltname`; empty when
    /// the event carries none.
    pub subject_alt_names: Vec<String>,
    /// PCAP reference; P1 does not extract PCAP.
    pub pcap_ref: String,
    /// The original EVE JSON line.
    pub raw: String,
}

/// A row of `sensor_stats`.
///
/// The counter columns mirror the Suricata `stats` tree; fields this pipeline
/// cannot observe (parts in ClickHouse, queue depth at capture time) stay `0`.
#[derive(Debug, Clone, clickhouse::Row, Serialize, Deserialize)]
pub struct StatsRow {
    /// Event time.
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    pub ts: DateTime<Utc>,
    /// Sensor identifier.
    pub sensor_id: String,
    /// Packets captured by the kernel.
    pub capture_kernel_packets: u64,
    /// Packets dropped by the kernel because the ring was full.
    pub capture_kernel_drops: u64,
    /// Packets dropped by the interface.
    pub capture_kernel_ifdrops: u64,
    /// Decode errors reported by Suricata.
    pub decode_errors: u64,
    /// Capture-level error counter (`capture.errors`).
    pub stream_errors: u64,
    /// EVE events seen since the previous stats record (filled by the
    /// consumer).
    pub eve_events: u64,
    /// How long the stats event sat in the queue, in milliseconds.
    pub eve_lag_ms: u32,
    /// Ingest queue depth when the stats event was handled.
    pub insert_queue_depth: u32,
    /// Active parts in ClickHouse; not observed here, so `0`.
    pub clickhouse_parts: u32,
    /// The original EVE JSON line.
    pub raw: String,
}

/// Stable alert identifier: the first 8 bytes of
/// `sha256(sensor_id | flow_id | signature_id | timestamp)` as a big-endian
/// `u64` (PLAN.md:317).
///
/// The parts are joined with a NUL byte and the timestamp is rendered with
/// fixed microsecond precision, so the hash does not depend on how an EVE line
/// spelled its offset.
#[must_use]
pub fn alert_id(sensor_id: &str, flow_id: u64, signature_id: u32, timestamp: DateTime<Utc>) -> u64 {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(sensor_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(flow_id.to_be_bytes());
    hasher.update(signature_id.to_be_bytes());
    hasher.update(
        timestamp
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
            .as_bytes(),
    );
    let digest = hasher.finalize();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first)
}

/// Encode an address for an `IPv6` column: IPv6 verbatim, IPv4 in its
/// IPv4-mapped form, `None` as the all-zero address.
#[must_use]
pub fn ip_bytes(ip: Option<IpAddr>) -> [u8; 16] {
    match ip {
        Some(IpAddr::V6(address)) => address.octets(),
        Some(IpAddr::V4(address)) => {
            let mut bytes = [0u8; 16];
            bytes[10] = 0xff;
            bytes[11] = 0xff;
            bytes[12..].copy_from_slice(&address.octets());
            bytes
        }
        None => [0u8; 16],
    }
}

/// Severity stored in `alerts.severity`.
///
/// `ET INFO ` rules are informational, so they always land in the lowest
/// bucket (4 = low / informational) even when the rule carries 2/3 or omits
/// severity. Every other rule keeps the Suricata value (0 when absent), so
/// informational rules such as `ET REMOTE_ACCESS` stay at their own severity.
fn alert_severity(alert: &Alert) -> u8 {
    if alert
        .signature
        .as_deref()
        .is_some_and(|signature| signature.starts_with("ET INFO "))
    {
        4
    } else {
        alert.severity.unwrap_or(0)
    }
}

/// Build the `alerts` row for one alert event.
fn alert_row(
    event: &AlertEvent,
    sensor_id: &str,
    event_type: EventType,
    shift: Duration,
    enrichment: Option<&Enrichment>,
) -> AlertRow {
    let common = &event.common;
    let alert = &event.alert;
    let metadata = &alert.metadata;
    let enriched = enrichment.cloned().unwrap_or_default();

    AlertRow {
        ts: common.timestamp + shift,
        sensor_id: sensor_id.to_owned(),
        alert_id: alert_id(
            sensor_id,
            common.flow_id.unwrap_or(0),
            alert.signature_id.unwrap_or(0),
            common.timestamp,
        ),
        flow_id: common.flow_id.unwrap_or(0),
        community_id: opt(&common.community_id),
        src_ip: ip_bytes(common.src_ip),
        src_port: common.src_port.unwrap_or(0),
        dest_ip: ip_bytes(common.dest_ip),
        dest_port: common.dest_port.unwrap_or(0),
        proto: opt(&common.proto),
        app_proto: opt(&common.app_proto),
        signature_id: alert.signature_id.unwrap_or(0),
        signature: opt(&alert.signature),
        category: opt(&alert.category),
        severity: alert_severity(alert),
        action: opt(&alert.action),
        event_type: event_type.as_str().to_owned(),
        attack_target: first(&metadata.attack_target),
        tags: metadata.tag.clone(),
        cve: metadata.cve.clone(),
        confidence: first(&metadata.confidence),
        signature_severity: first(&metadata.signature_severity),
        mitre_tactic_id: first(&metadata.mitre_tactic_id),
        mitre_tactic_name: first(&metadata.mitre_tactic_name),
        mitre_technique_id: first(&metadata.mitre_technique_id),
        mitre_technique_name: first(&metadata.mitre_technique_name),
        rule_source: enriched.rule_source,
        rule_direction: enriched.rule_direction,
        src_asset: enriched.src_asset,
        dst_asset: enriched.dst_asset,
        asset_group: enriched.asset_group,
        criticality: enriched.criticality,
        src_country: enriched.src_country,
        src_asn: enriched.src_asn,
        src_org: enriched.src_org,
        dst_country: enriched.dst_country,
        dst_asn: enriched.dst_asn,
        dst_org: enriched.dst_org,
        pcap_ref: enriched.pcap_ref,
        raw: event.common.raw().to_owned(),
    }
}

fn flow_row(
    event: &FlowEvent,
    sensor_id: &str,
    shift: Duration,
    enrichment: Option<&Enrichment>,
) -> FlowRow {
    let common = &event.common;
    let flow = &event.flow;

    FlowRow {
        ts: common.timestamp + shift,
        sensor_id: sensor_id.to_owned(),
        flow_id: common.flow_id.unwrap_or(0),
        community_id: opt(&common.community_id),
        src_ip: ip_bytes(common.src_ip),
        src_port: common.src_port.unwrap_or(0),
        dest_ip: ip_bytes(common.dest_ip),
        dest_port: common.dest_port.unwrap_or(0),
        proto: opt(&common.proto),
        app_proto: opt(&common.app_proto),
        flow_state: opt(&flow.state),
        bytes_toserver: flow.bytes_toserver.unwrap_or(0),
        bytes_toclient: flow.bytes_toclient.unwrap_or(0),
        packets_toserver: flow.pkts_toserver.unwrap_or(0),
        packets_toclient: flow.pkts_toclient.unwrap_or(0),
        flow_start: flow.start.unwrap_or(common.timestamp) + shift,
        flow_end: flow.end.unwrap_or(common.timestamp) + shift,
        pcap_ref: pcap_ref(enrichment),
        raw: common.raw().to_owned(),
    }
}

fn dns_row(
    event: &DnsEvent,
    sensor_id: &str,
    shift: Duration,
    enrichment: Option<&Enrichment>,
) -> DnsRow {
    let common = &event.common;
    let dns = &event.dns;
    let question = dns.queries.first();

    DnsRow {
        ts: common.timestamp + shift,
        sensor_id: sensor_id.to_owned(),
        flow_id: common.flow_id.unwrap_or(0),
        community_id: opt(&common.community_id),
        src_ip: ip_bytes(common.src_ip),
        src_port: common.src_port.unwrap_or(0),
        dest_ip: ip_bytes(common.dest_ip),
        dest_port: common.dest_port.unwrap_or(0),
        proto: opt(&common.proto),
        app_proto: opt(&common.app_proto),
        tx_id: dns.id.unwrap_or(0),
        query: question.and_then(|q| q.rrname.clone()).unwrap_or_default(),
        // EVE's `dns.type` is `query`/`answer`, not the record type; the
        // record type lives on the question.
        query_type: question
            .and_then(|q| q.rrtype.clone())
            .or_else(|| dns.query_type.clone())
            .unwrap_or_default(),
        rcode: opt(&dns.rcode),
        answers: dns_answers(event),
        authoritative: u8::from(dns.authoritative.unwrap_or(false)),
        rtt_ms: 0,
        pcap_ref: pcap_ref(enrichment),
        raw: common.raw().to_owned(),
    }
}

/// Answer strings for a DNS row.
///
/// [`sentinel_eve::DnsAnswer`] keeps the name, type and TTL but not the record
/// data, so the original JSON line is consulted for `answers[].rdata` and only
/// falls back to the answered name.
fn dns_answers(event: &DnsEvent) -> Vec<String> {
    let mut answers = Vec::new();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(event.common.raw())
        && let Some(items) = value
            .get("dns")
            .and_then(|dns| dns.get("answers"))
            .and_then(|answers| answers.as_array())
    {
        for item in items {
            if let Some(rdata) = item.get("rdata").and_then(|value| value.as_str()) {
                answers.push(rdata.to_owned());
            } else if let Some(rrname) = item.get("rrname").and_then(|value| value.as_str()) {
                answers.push(rrname.to_owned());
            }
        }
    }
    if answers.is_empty() {
        answers.extend(event.dns.answers.iter().filter_map(|a| a.rrname.clone()));
    }
    answers
}

fn http_row(
    event: &HttpEvent,
    sensor_id: &str,
    shift: Duration,
    enrichment: Option<&Enrichment>,
) -> HttpRow {
    let common = &event.common;
    let http = &event.http;

    HttpRow {
        ts: common.timestamp + shift,
        sensor_id: sensor_id.to_owned(),
        flow_id: common.flow_id.unwrap_or(0),
        community_id: opt(&common.community_id),
        src_ip: ip_bytes(common.src_ip),
        src_port: common.src_port.unwrap_or(0),
        dest_ip: ip_bytes(common.dest_ip),
        dest_port: common.dest_port.unwrap_or(0),
        proto: opt(&common.proto),
        app_proto: opt(&common.app_proto),
        hostname: opt(&http.hostname),
        url: opt(&http.url),
        uri: uri_of(&http.url),
        method: opt(&http.http_method),
        user_agent: opt(&http.user_agent),
        status: http.status.unwrap_or(0),
        referrer: opt(&http.referrer),
        http_version: opt(&http.protocol),
        // EVE carries one `length` per transaction; it is the response body
        // length once a status code is present, otherwise the request body.
        request_body_len: body_len(http, false),
        response_body_len: body_len(http, true),
        pcap_ref: pcap_ref(enrichment),
        raw: common.raw().to_owned(),
    }
}

fn tls_row(
    event: &TlsEvent,
    sensor_id: &str,
    shift: Duration,
    enrichment: Option<&Enrichment>,
) -> TlsRow {
    let common = &event.common;
    let tls = &event.tls;

    TlsRow {
        ts: common.timestamp + shift,
        sensor_id: sensor_id.to_owned(),
        flow_id: common.flow_id.unwrap_or(0),
        community_id: opt(&common.community_id),
        src_ip: ip_bytes(common.src_ip),
        src_port: common.src_port.unwrap_or(0),
        dest_ip: ip_bytes(common.dest_ip),
        dest_port: common.dest_port.unwrap_or(0),
        proto: opt(&common.proto),
        app_proto: opt(&common.app_proto),
        sni: opt(&tls.sni),
        tls_version: opt(&tls.version),
        ja3: tls
            .ja3
            .as_ref()
            .and_then(|ja3| ja3.hash.clone())
            .unwrap_or_default(),
        ja3s: tls
            .ja3s
            .as_ref()
            .and_then(|ja3s| ja3s.hash.clone())
            .unwrap_or_default(),
        ja4: tls
            .ja4
            .as_ref()
            .and_then(|ja4| ja4.hash.clone())
            .unwrap_or_default(),
        fingerprint: tls
            .fingerprint
            .as_ref()
            .and_then(|fp| fp.preferred())
            .unwrap_or_default()
            .to_owned(),
        subject: opt(&tls.subject),
        issuer: opt(&tls.issuerdn),
        // Certificate validity is metadata of the certificate, not of the
        // capture, so only a missing value falls back to the (shifted) event
        // time.
        not_before: tls.notbefore.unwrap_or(common.timestamp + shift),
        not_after: tls.notafter.unwrap_or(common.timestamp + shift),
        subject_alt_names: tls.subjectaltname.clone(),
        pcap_ref: pcap_ref(enrichment),
        raw: common.raw().to_owned(),
    }
}

fn pcap_ref(enrichment: Option<&Enrichment>) -> String {
    enrichment
        .map(|enrichment| enrichment.pcap_ref.clone())
        .unwrap_or_default()
}

/// Request path for the `uri` column: the URL without its query string.
fn uri_of(url: &Option<String>) -> String {
    url.as_deref()
        .map(|url| url.split('?').next().unwrap_or(url).to_owned())
        .unwrap_or_default()
}

fn body_len(http: &Http, response: bool) -> u64 {
    let is_response = http.status.is_some();
    if is_response == response {
        http.length.unwrap_or(0)
    } else {
        0
    }
}

fn opt(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

fn first(values: &[String]) -> String {
    values.first().cloned().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use sentinel_eve::EventTypeMap;

    use super::*;

    fn fixture(name: &str) -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/eve/");
        std::fs::read_to_string(format!("{path}{name}")).expect("fixture is readable")
    }

    fn first_event(name: &str) -> Event {
        let text = fixture(name);
        let line = text.lines().find(|line| !line.trim().is_empty()).unwrap();
        Event::parse_line(line).expect("fixture line parses")
    }

    #[test]
    fn alert_id_is_stable_and_sensor_specific() {
        let ts = DateTime::parse_from_rfc3339("2026-01-12T08:15:30.123456Z")
            .unwrap()
            .with_timezone(&Utc);
        let first = alert_id("sensor-local", 42, 2010935, ts);
        assert_eq!(first, alert_id("sensor-local", 42, 2010935, ts));
        assert_ne!(first, alert_id("sensor-other", 42, 2010935, ts));
        assert_ne!(first, alert_id("sensor-local", 43, 2010935, ts));
        assert_ne!(first, alert_id("sensor-local", 42, 2010936, ts));
    }

    #[test]
    fn ipv4_is_stored_ipv4_mapped() {
        let bytes = ip_bytes(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
        assert_eq!(&bytes[..12], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
        assert_eq!(&bytes[12..], &[192, 0, 2, 10]);
        assert_eq!(ip_bytes(None), [0u8; 16]);
    }

    #[test]
    fn ipv6_is_stored_verbatim() {
        let address: Ipv6Addr = "2001:db8::10".parse().unwrap();
        assert_eq!(ip_bytes(Some(IpAddr::V6(address))), address.octets());
    }

    #[test]
    fn alert_fixture_maps_all_columns() {
        let event = first_event("alert.jsonl");
        let map = EventTypeMap::builtin();
        let event_type = sentinel_eve::classify(&event, &map);
        assert_eq!(event_type, EventType::NetworkAttack);

        let Some(TableRow::Alert(row)) =
            map_event(&event, "sensor-test", event_type, Duration::zero())
        else {
            panic!("alert event must map to an alert row");
        };
        assert_eq!(row.sensor_id, "sensor-test");
        assert_eq!(row.signature_id, 2010935);
        assert_eq!(row.event_type, "network_attack");
        assert_eq!(row.severity, 1);
        assert_eq!(row.attack_target, "Web_Server");
        assert_eq!(row.signature_severity, "Major");
        assert_eq!(row.mitre_tactic_id, "TA0001");
        assert_eq!(row.tags, vec!["Web_Application_Attack", "scan"]);
        assert_eq!(row.cve, vec!["CVE_2021_44228"]);
        assert_eq!(row.raw, event.raw());
        assert!(row.pcap_ref.is_empty());
    }

    #[test]
    fn flow_fixture_maps_counters_and_times() {
        let text = fixture("flow.jsonl");
        let line = text.lines().find(|l| l.starts_with('{')).unwrap();
        let event = Event::parse_line(line).unwrap();
        let Some(TableRow::Flow(row)) = map_event(&event, "s", EventType::Other, Duration::zero())
        else {
            panic!("flow event must map to a flow row");
        };
        assert_eq!(row.bytes_toserver, 2400);
        assert_eq!(row.bytes_toclient, 9800);
        assert_eq!(row.packets_toserver, 12);
        assert_eq!(row.flow_state, "closed");
        assert!(row.flow_start < row.flow_end);
    }

    #[test]
    fn dns_answers_come_from_rdata() {
        let text = fixture("dns.jsonl");
        let answer_line = text
            .lines()
            .find(|line| line.contains("\"answers\""))
            .expect("fixture has an answer record");
        let event = Event::parse_line(answer_line).unwrap();
        let Some(TableRow::Dns(row)) = map_event(&event, "s", EventType::Other, Duration::zero())
        else {
            panic!("dns event must map to a dns row");
        };
        assert_eq!(row.query, "mail.example.test");
        assert_eq!(row.query_type, "A");
        assert_eq!(row.answers, vec!["198.51.100.25".to_owned()]);
        assert_eq!(row.tx_id, 4660);
        assert_eq!(row.authoritative, 1);
    }

    #[test]
    fn http_uri_drops_the_query_string() {
        let event = first_event("http.jsonl");
        let Some(TableRow::Http(row)) = map_event(&event, "s", EventType::Other, Duration::zero())
        else {
            panic!("http event must map to an http row");
        };
        assert_eq!(row.url, "/login.php?id=1");
        assert_eq!(row.uri, "/login.php");
        assert_eq!(row.hostname, "intranet.example.test");
        assert_eq!(row.referrer, "http://intranet.example.test/index.html");
        assert_eq!(row.status, 200);
        assert_eq!(row.response_body_len, 512);
        assert_eq!(row.request_body_len, 0);
    }

    #[test]
    fn tls_fingerprint_string_form_is_kept() {
        let event = first_event("tls.jsonl");
        let Some(TableRow::Tls(row)) = map_event(&event, "s", EventType::Other, Duration::zero())
        else {
            panic!("tls event must map to a tls row");
        };
        assert_eq!(
            row.fingerprint,
            "3f:78:68:50:e3:87:55:0f:da:b8:36:ed:7e:6d:c8:81:de:23:00:1b"
        );
        assert_eq!(row.ja3, "e7d705a3286e19ea42f587b344ee6865");
        assert_eq!(row.sni, "www.example.test");
    }

    #[test]
    fn tls_fingerprint_object_prefers_sha256() {
        let text = fixture("tls.jsonl");
        let line = text
            .lines()
            .find(|line| line.contains("\"fingerprint\":{"))
            .expect("fixture keeps one object-shaped fingerprint");
        let event = Event::parse_line(line).unwrap();
        let Some(TableRow::Tls(row)) = map_event(&event, "s", EventType::Other, Duration::zero())
        else {
            panic!("tls event must map to a tls row");
        };
        assert_eq!(
            row.fingerprint,
            "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"
        );
    }

    #[test]
    fn tls_row_maps_subject_alt_names() {
        let text = fixture("tls.jsonl");
        let line = text
            .lines()
            .find(|line| line.contains("\"subjectaltname\":[\"repro.example.test\""))
            .expect("fixture has an extended tls line with SAN");
        let event = Event::parse_line(line).unwrap();
        let Some(TableRow::Tls(row)) = map_event(&event, "s", EventType::Other, Duration::zero())
        else {
            panic!("tls event must map to a tls row");
        };
        assert_eq!(
            row.subject_alt_names,
            vec!["repro.example.test".to_owned(), "[1, 2, 3, 4]".to_owned()]
        );
        assert_eq!(row.ja4, "t12d270800_abc123def456_7890abcdef12");
        assert_eq!(row.sni, "repro.example.test");
        assert_eq!(
            row.fingerprint,
            "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd"
        );
    }

    #[test]
    fn tls_row_with_empty_tls_object_maps_empty_fields() {
        let text = fixture("tls.jsonl");
        let line = text
            .lines()
            .find(|line| line.contains("\"tls\":{}"))
            .expect("fixture keeps one empty tls object");
        let event = Event::parse_line(line).unwrap();
        let Some(TableRow::Tls(row)) = map_event(&event, "s", EventType::Other, Duration::zero())
        else {
            panic!("tls event must map to a tls row");
        };
        assert_eq!(row.sni, "");
        assert_eq!(row.tls_version, "");
        assert_eq!(row.ja3, "");
        assert_eq!(row.ja4, "");
        assert_eq!(row.fingerprint, "");
        assert_eq!(row.subject, "");
        assert!(row.subject_alt_names.is_empty());
        assert_eq!(row.raw.as_str(), line);
    }

    #[test]
    fn unhandled_kinds_map_to_none() {
        for name in ["stats.jsonl", "unknown.jsonl"] {
            let event = first_event(name);
            assert!(
                map_event(&event, "s", EventType::Other, Duration::zero()).is_none(),
                "{name} must not be stored by the replay mapping"
            );
        }
    }

    #[test]
    fn anomaly_events_map_to_protocol_anomaly_alerts() {
        let event = first_event("anomaly.jsonl");
        let Some(TableRow::Alert(row)) = map_event(&event, "s", EventType::Other, Duration::zero())
        else {
            panic!("anomaly event must map to an alert row");
        };
        assert_eq!(row.event_type, "protocol_anomaly");
        assert_eq!(row.rule_source, "protocol_anomaly");
        assert_eq!(row.signature_id, 9_200_081);
        assert_eq!(row.severity, 4);
        assert_eq!(row.category, "协议异常（应用层）");
        assert_eq!(row.raw, event.raw());
    }

    #[test]
    fn stats_fields_are_read_from_the_stats_tree() {
        let event = first_event("stats.jsonl");
        let Event::Stats(stats) = &event else {
            panic!("fixture is a stats event");
        };
        let row = map_stats(stats, "sensor-test", Duration::zero());
        assert_eq!(row.sensor_id, "sensor-test");
        assert_eq!(row.capture_kernel_packets, 152_340);
        assert_eq!(row.capture_kernel_drops, 0);
        assert_eq!(row.decode_errors, 0);
        assert_eq!(row.raw, event.raw());

        let text = fixture("stats.jsonl");
        let second = text.lines().nth(1).unwrap();
        let event = Event::parse_line(second).unwrap();
        let Event::Stats(stats) = &event else {
            panic!("second fixture line is a stats event");
        };
        let row = map_stats(stats, "s", Duration::zero());
        assert_eq!(row.capture_kernel_packets, 152_900);
        assert_eq!(row.capture_kernel_drops, 3);
    }

    #[test]
    fn enrichment_fills_the_placeholder_columns() {
        let event = first_event("alert.jsonl");
        let enrichment = Enrichment {
            src_asset: "asset-a".to_owned(),
            dst_asset: "asset-b".to_owned(),
            asset_group: "dmz".to_owned(),
            criticality: "critical".to_owned(),
            rule_source: "et/open".to_owned(),
            rule_direction: "to_server".to_owned(),
            src_asn: 64500,
            src_country: "US".to_owned(),
            pcap_ref: "ring/2026/01/x.pcap".to_owned(),
            ..Enrichment::default()
        };
        let Some(TableRow::Alert(row)) = map_event_with(
            &event,
            "s",
            EventType::Other,
            Duration::zero(),
            Some(&enrichment),
        ) else {
            panic!("alert event must map to an alert row");
        };
        assert_eq!(row.src_asset, "asset-a");
        assert_eq!(row.dst_asset, "asset-b");
        assert_eq!(row.asset_group, "dmz");
        assert_eq!(row.criticality, "critical");
        assert_eq!(row.rule_source, "et/open");
        assert_eq!(row.rule_direction, "to_server");
        assert_eq!(row.src_country, "US");
        assert_eq!(row.src_asn, 64500);
        assert_eq!(row.pcap_ref, "ring/2026/01/x.pcap");
    }

    #[test]
    fn stats_rows_route_to_sensor_stats() {
        let event = first_event("stats.jsonl");
        let Event::Stats(stats) = &event else {
            panic!("fixture is a stats event");
        };
        let row = TableRow::Stats(Box::new(map_stats(stats, "s", Duration::zero())));
        assert_eq!(row.table(), "sensor_stats");
    }

    #[test]
    fn table_names_match_the_schema() {
        let event = first_event("alert.jsonl");
        let row = map_event(&event, "s", EventType::Other, Duration::zero()).unwrap();
        assert_eq!(row.table(), "alerts");
    }

    #[test]
    fn et_info_severity_is_normalized_to_lowest_bucket() {
        for severity in [Some(2), Some(3), Some(0), None] {
            let alert = Alert {
                signature: Some("ET INFO HTTP traffic on port 443 (POST)".to_owned()),
                severity,
                ..Alert::default()
            };
            assert_eq!(alert_severity(&alert), 4, "severity={severity:?}");
        }
    }

    #[test]
    fn other_severities_are_kept() {
        let remote_access = Alert {
            signature: Some("ET REMOTE_ACCESS NetSupport Remote Admin Checkin".to_owned()),
            severity: Some(3),
            metadata: sentinel_eve::Metadata {
                signature_severity: vec!["Informational".to_owned()],
                ..sentinel_eve::Metadata::default()
            },
            ..Alert::default()
        };
        assert_eq!(alert_severity(&remote_access), 3);

        let high = Alert {
            signature: Some("ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt".to_owned()),
            severity: Some(1),
            ..Alert::default()
        };
        assert_eq!(alert_severity(&high), 1);

        for signature in [None, Some(String::new()), Some("ET INFO".to_owned())] {
            let missing = Alert {
                signature,
                severity: None,
                ..Alert::default()
            };
            assert_eq!(alert_severity(&missing), 0);
        }
        let empty_carried = Alert {
            signature: Some(String::new()),
            severity: Some(2),
            ..Alert::default()
        };
        assert_eq!(alert_severity(&empty_carried), 2);
    }

    #[test]
    fn mapped_alert_row_applies_classification_and_severity_rules() {
        let parse = |line: &str| Event::parse_line(line).expect("test alert parses");
        let map = EventTypeMap::builtin();

        let info = parse(
            r#"{"timestamp":"2026-01-12T08:15:30.000000+0000","event_type":"alert","flow_id":1,"src_ip":"192.0.2.10","dest_ip":"198.51.100.20","alert":{"signature":"ET INFO HTTP traffic on port 443 (POST)","category":"Misc activity","severity":3,"metadata":{}}}"#,
        );
        let event_type = sentinel_eve::classify(&info, &map);
        assert_eq!(event_type, EventType::Other);
        let Some(TableRow::Alert(row)) = map_event(&info, "s", event_type, Duration::zero()) else {
            panic!("alert event must map to an alert row");
        };
        assert_eq!(row.severity, 4);
        assert_eq!(row.event_type, "other");
        assert_eq!(row.signature, "ET INFO HTTP traffic on port 443 (POST)");

        let remote_access = parse(
            r#"{"timestamp":"2026-01-12T08:15:30.000000+0000","event_type":"alert","flow_id":2,"src_ip":"192.0.2.10","dest_ip":"198.51.100.20","alert":{"signature":"ET REMOTE_ACCESS NetSupport Remote Admin Checkin","category":"Misc activity","severity":3,"metadata":{"signature_severity":"Informational"}}}"#,
        );
        let event_type = sentinel_eve::classify(&remote_access, &map);
        assert_eq!(event_type, EventType::RemoteAccess);
        let Some(TableRow::Alert(row)) =
            map_event(&remote_access, "s", event_type, Duration::zero())
        else {
            panic!("alert event must map to an alert row");
        };
        assert_eq!(row.severity, 3);
        assert_eq!(row.event_type, "remote_access");
        assert_eq!(row.signature_severity, "Informational");
    }

    #[test]
    fn shift_moves_the_event_time_but_not_the_alert_id() {
        let event = first_event("alert.jsonl");
        let shift = Duration::days(365);

        let Some(TableRow::Alert(original)) =
            map_event(&event, "s", EventType::Other, Duration::zero())
        else {
            panic!("alert event must map to an alert row");
        };
        let Some(TableRow::Alert(shifted)) = map_event(&event, "s", EventType::Other, shift) else {
            panic!("alert event must map to an alert row");
        };

        assert_eq!(shifted.ts, original.ts + shift);
        assert_eq!(shifted.alert_id, original.alert_id);
        assert_eq!(shifted.raw, original.raw);
    }
}
