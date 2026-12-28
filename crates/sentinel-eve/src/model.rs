//! Typed EVE payloads.
//!
//! Field names mirror Suricata's EVE JSON. Where the JSON key differs from a
//! more idiomatic Rust name, the serde rename lives on the field and callers
//! see the Rust name (for example `http.http_user_agent` becomes
//! [`Http::user_agent`]).
//!
//! Real EVE records in the wild vary between Suricata versions and enabled
//! output options, so every field that may be absent is an `Option` or a
//! collection that defaults to empty.

use std::collections::BTreeMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;

use crate::time;

/// Fields shared by every EVE event, read from the top level of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Common {
    /// Event time in UTC. Required: a missing or unparseable value is a
    /// [`crate::ParseError`].
    pub timestamp: DateTime<Utc>,
    /// Suricata flow identifier.
    pub flow_id: Option<u64>,
    /// Community ID flow hash (`community-id: yes` in the EVE config).
    pub community_id: Option<String>,
    /// Source address, IPv4 or IPv6.
    pub src_ip: Option<IpAddr>,
    /// Destination address, IPv4 or IPv6.
    pub dest_ip: Option<IpAddr>,
    /// Source port.
    pub src_port: Option<u16>,
    /// Destination port.
    pub dest_port: Option<u16>,
    /// Transport protocol as Suricata spells it (`TCP`, `UDP`, `IPV4`, ...).
    pub proto: Option<String>,
    /// Application protocol when Suricata identified one (`http`, `tls`, ...).
    pub app_proto: Option<String>,
    /// Capture interface.
    pub in_iface: Option<String>,
    /// Sensor host name, when the EVE output includes it.
    pub host: Option<String>,

    /// The exact input line this event was parsed from.
    pub(crate) raw: String,
}

impl Common {
    /// The exact input line, without the line terminator that the reader
    /// stripped.
    ///
    /// [`Event::parse_line`](crate::Event::parse_line) keeps the string it was
    /// given as-is.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }
}

/// An `alert` record.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Alert {
    /// Suricata action (`allowed`, `blocked`, ...).
    pub action: Option<String>,
    /// Generator ID.
    pub gid: Option<u32>,
    /// Signature ID.
    pub signature_id: Option<u32>,
    /// Signature revision.
    pub rev: Option<u32>,
    /// Signature message.
    pub signature: Option<String>,
    /// Classification text (`Web Application Attack`, ...).
    pub category: Option<String>,
    /// Severity from the rule, 1 = high, 2 = medium, 3 = low.
    pub severity: Option<u8>,
    /// Rule metadata, normalized to string vectors.
    #[serde(default)]
    pub metadata: Metadata,
}

/// Rule metadata from an alert.
///
/// Suricata writes each metadata value as `key: value` and the EVE encoder
/// emits either a string or an array of strings depending on the number of
/// values. Both shapes are normalized to `Vec<String>` here, and unknown keys
/// are kept in [`Metadata::other`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    /// `attack_target` values, for example `Web_Server`.
    pub attack_target: Vec<String>,
    /// `tag` values.
    pub tag: Vec<String>,
    /// `cve` values.
    pub cve: Vec<String>,
    /// `mitre_tactic_id` values, for example `TA0001`.
    pub mitre_tactic_id: Vec<String>,
    /// `mitre_tactic_name` values.
    pub mitre_tactic_name: Vec<String>,
    /// `mitre_technique_id` values.
    pub mitre_technique_id: Vec<String>,
    /// `mitre_technique_name` values.
    pub mitre_technique_name: Vec<String>,
    /// `confidence` values.
    pub confidence: Vec<String>,
    /// `signature_severity` values.
    pub signature_severity: Vec<String>,
    /// `created_at` values.
    pub created_at: Vec<String>,
    /// `updated_at` values.
    pub updated_at: Vec<String>,
    /// Metadata keys this struct does not know about, preserved verbatim.
    pub other: BTreeMap<String, Vec<String>>,
}

impl<'de> Deserialize<'de> for Metadata {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let entries = BTreeMap::<String, Value>::deserialize(deserializer)?;
        let mut metadata = Metadata::default();
        for (key, value) in entries {
            let values = string_values(&value);
            match key.as_str() {
                "attack_target" => metadata.attack_target = values,
                "tag" => metadata.tag = values,
                "cve" => metadata.cve = values,
                "mitre_tactic_id" => metadata.mitre_tactic_id = values,
                "mitre_tactic_name" => metadata.mitre_tactic_name = values,
                "mitre_technique_id" => metadata.mitre_technique_id = values,
                "mitre_technique_name" => metadata.mitre_technique_name = values,
                "confidence" => metadata.confidence = values,
                "signature_severity" => metadata.signature_severity = values,
                "created_at" => metadata.created_at = values,
                "updated_at" => metadata.updated_at = values,
                _ => {
                    metadata.other.insert(key, values);
                }
            }
        }
        Ok(metadata)
    }
}

/// Normalize one metadata value (string, number, bool, or an array of those)
/// into a string vector.
fn string_values(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(items) => items.iter().flat_map(string_values).collect(),
        Value::Number(number) => vec![number.to_string()],
        Value::Bool(flag) => vec![flag.to_string()],
        Value::Null | Value::Object(_) => Vec::new(),
    }
}

/// An `alert` event: shared fields plus the rule match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertEvent {
    /// Fields shared by all EVE events.
    pub common: Common,
    /// The matched rule.
    pub alert: Alert,
    /// Flow counters and endpoints that Suricata adds to alerts when flow
    /// logging is on.
    pub flow: Option<Flow>,
    /// Base64 payload of the packet that triggered the rule, when Suricata's
    /// alert `payload` logging is enabled.
    pub payload: Option<String>,
    /// Lossy printable form of the triggering payload.
    pub payload_printable: Option<String>,
    /// Triggering payload length in bytes, capped by Suricata's payload
    /// buffer size.
    pub payload_length: Option<u64>,
    /// Alert direction relative to the flow's first packet
    /// (`to_server`/`to_client`).
    pub direction: Option<String>,
}

/// A `flow` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEvent {
    /// Fields shared by all EVE events.
    pub common: Common,
    /// Flow counters and state.
    pub flow: Flow,
}

/// Flow counters and state, as found in `flow` events and inside `alert`
/// records.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Flow {
    /// Packets sent by the source.
    pub pkts_toserver: Option<u64>,
    /// Packets sent by the destination.
    pub pkts_toclient: Option<u64>,
    /// Bytes sent by the source.
    pub bytes_toserver: Option<u64>,
    /// Bytes sent by the destination.
    pub bytes_toclient: Option<u64>,
    /// Flow start time, when it parses.
    #[serde(default, deserialize_with = "time::deserialize_optional")]
    pub start: Option<DateTime<Utc>>,
    /// Flow end time, when it parses.
    #[serde(default, deserialize_with = "time::deserialize_optional")]
    pub end: Option<DateTime<Utc>>,
    /// Flow initiator address, present in Suricata 8 alert `flow` objects.
    pub src_ip: Option<IpAddr>,
    /// Flow responder address, present in Suricata 8 alert `flow` objects.
    pub dest_ip: Option<IpAddr>,
    /// Flow initiator port, present in Suricata 8 alert `flow` objects.
    pub src_port: Option<u16>,
    /// Flow responder port, present in Suricata 8 alert `flow` objects.
    pub dest_port: Option<u16>,
    /// Flow state (`new`, `established`, `closed`, ...).
    pub state: Option<String>,
    /// Flow age in seconds.
    pub age: Option<u64>,
    /// Whether the flow produced at least one alert.
    pub alerted: Option<bool>,
    /// Why the flow record was written (`timeout`, `shutdown`, ...).
    pub reason: Option<String>,
}

/// A `dns` event.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsEvent {
    /// Fields shared by all EVE events.
    pub common: Common,
    /// DNS transaction details.
    pub dns: Dns,
}

/// DNS transaction details.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct Dns {
    /// EVE DNS record version.
    pub version: Option<u8>,
    /// Record type as written by the JSON key `type` (`query`, `answer`, ...).
    #[serde(rename = "type")]
    pub query_type: Option<String>,
    /// Response code (`NOERROR`, `NXDOMAIN`, ...).
    pub rcode: Option<String>,
    /// Raw DNS flags, for example `0100`.
    pub flags: Option<String>,
    /// Authoritative-answer flag. The JSON key is `aa`.
    #[serde(rename = "aa")]
    pub authoritative: Option<bool>,
    /// DNS transaction identifier. `None` when absent; a value outside `u16`
    /// fails the line instead of silently becoming `0`.
    pub id: Option<u16>,
    /// Questions in the transaction.
    #[serde(default)]
    pub queries: Vec<DnsQuery>,
    /// Answers in the transaction; empty for queries.
    #[serde(default)]
    pub answers: Vec<DnsAnswer>,
    /// Grouped answer detail, kept as raw JSON because its shape follows the
    /// record version.
    pub grouped: Option<Value>,
}

/// One DNS question.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct DnsQuery {
    /// Queried name.
    pub rrname: Option<String>,
    /// Record type (`A`, `AAAA`, `CNAME`, ...).
    pub rrtype: Option<String>,
    /// Record class, usually `IN`.
    pub rclass: Option<String>,
}

/// One DNS answer.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct DnsAnswer {
    /// Answered name.
    pub rrname: Option<String>,
    /// Record type (`A`, `AAAA`, `CNAME`, ...).
    pub rrtype: Option<String>,
    /// Time to live in seconds.
    pub ttl: Option<u64>,
}

/// An `http` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpEvent {
    /// Fields shared by all EVE events.
    pub common: Common,
    /// HTTP transaction details.
    pub http: Http,
}

/// HTTP transaction details.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Http {
    /// `Host` header value.
    pub hostname: Option<String>,
    /// Request URI.
    pub url: Option<String>,
    /// Request method. The JSON key is `http_method`.
    #[serde(rename = "http_method", alias = "method")]
    pub http_method: Option<String>,
    /// HTTP version, for example `HTTP/1.1`.
    pub protocol: Option<String>,
    /// Response status code.
    pub status: Option<u16>,
    /// Body length in bytes.
    pub length: Option<u64>,
    /// `User-Agent` header. The JSON key is `http_user_agent`.
    #[serde(rename = "http_user_agent", alias = "user_agent")]
    pub user_agent: Option<String>,
    /// `X-Forwarded-For` header, when Suricata parsed one.
    pub xff: Option<String>,
    /// `Referer`/`Referrer` header. The JSON key is `http_refer`.
    #[serde(rename = "http_refer", alias = "http_referrer")]
    pub referrer: Option<String>,
    /// Response `Content-Type`. The JSON key is `http_content_type`.
    #[serde(rename = "http_content_type", alias = "content_type")]
    pub content_type: Option<String>,
}

/// A `tls` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsEvent {
    /// Fields shared by all EVE events.
    pub common: Common,
    /// TLS session details.
    pub tls: Tls,
}

/// TLS session details.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Tls {
    /// Server Name Indication.
    pub sni: Option<String>,
    /// Negotiated version, for example `TLSv1.3`.
    pub version: Option<String>,
    /// Certificate subject.
    pub subject: Option<String>,
    /// Certificate issuer.
    pub issuerdn: Option<String>,
    /// Certificate fingerprint. Suricata 8 writes a single SHA-1 string;
    /// older or third-party writers use a `{sha1, sha256}` object. Both
    /// shapes are accepted.
    pub fingerprint: Option<Fingerprint>,
    /// Certificate not-before time, when it parses.
    #[serde(default, deserialize_with = "time::deserialize_optional")]
    pub notbefore: Option<DateTime<Utc>>,
    /// Certificate not-after time, when it parses.
    #[serde(default, deserialize_with = "time::deserialize_optional")]
    pub notafter: Option<DateTime<Utc>>,
    /// Certificate serial number.
    pub serial: Option<String>,
    /// Certificate Subject Alternative Names. Suricata writes an array of
    /// strings; hand-written EVE may use a single string. A missing value
    /// becomes an empty list.
    #[serde(default, deserialize_with = "deserialize_string_or_list")]
    pub subjectaltname: Vec<String>,
    /// Client JA3 fingerprint.
    pub ja3: Option<Ja3>,
    /// Server JA3S fingerprint.
    pub ja3s: Option<Ja3>,
    /// JA4 fingerprint, when the Suricata build emits one.
    pub ja4: Option<Ja4>,
}

/// Accept either a JSON array of strings or one bare string as a string list.
fn deserialize_string_or_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        List(Vec<String>),
        Text(String),
    }

    let Some(repr) = Option::<Repr>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    Ok(match repr {
        Repr::List(items) => items,
        Repr::Text(text) => vec![text],
    })
}

/// Certificate fingerprints.
///
/// Suricata 8 emits `tls.fingerprint` as a single SHA-1 string
/// (`3f:78:68:...`). Some builds and tools emit an object with `sha1` and
/// `sha256` keys instead, so both shapes are accepted: a bare string becomes
/// [`Fingerprint::sha1`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fingerprint {
    /// SHA-1 digest as Suricata emitted it (usually colon-separated hex).
    pub sha1: Option<String>,
    /// SHA-256 digest, when the writer provides one.
    pub sha256: Option<String>,
}

impl Fingerprint {
    /// The digest to store: SHA-256 when present, otherwise SHA-1.
    #[must_use]
    pub fn preferred(&self) -> Option<&str> {
        self.sha256.as_deref().or(self.sha1.as_deref())
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Object {
                sha1: Option<String>,
                sha256: Option<String>,
            },
            Text(String),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Object { sha1, sha256 } => Ok(Fingerprint { sha1, sha256 }),
            Repr::Text(sha1) => Ok(Fingerprint {
                sha1: Some(sha1),
                sha256: None,
            }),
        }
    }
}

/// A JA3/JA3S fingerprint: the MD5 hash and the raw fingerprint string.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Ja3 {
    /// MD5 hash.
    pub hash: Option<String>,
    /// Raw JA3 string.
    pub string: Option<String>,
}

/// A JA4 fingerprint.
///
/// Suricata emits JA4 as an object with a `hash` key, but some builds/tools
/// use a bare string, so both are accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ja4 {
    /// JA4 hash.
    pub hash: Option<String>,
    /// Raw JA4 string, when present.
    pub string: Option<String>,
}

impl<'de> Deserialize<'de> for Ja4 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Object {
                hash: Option<String>,
                string: Option<String>,
            },
            Text(String),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Object { hash, string } => Ok(Ja4 { hash, string }),
            Repr::Text(text) => Ok(Ja4 {
                hash: Some(text),
                string: None,
            }),
        }
    }
}

/// An `anomaly` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnomalyEvent {
    /// Fields shared by all EVE events.
    pub common: Common,
    /// Anomaly details.
    pub anomaly: Anomaly,
}

/// Anomaly details.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct Anomaly {
    /// Anomaly kind as written by the JSON key `type` (`decode`, `flow`,
    /// `applayer`, or `unknown` on Suricata 8).
    #[serde(rename = "type")]
    pub anomaly_type: Option<String>,
    /// Anomaly event name. Suricata 8 writes dotted lowercase names such as
    /// `decoder.ipv4.trunc_pkt`; older versions wrote upper-case names such as
    /// `IPV4_TRUNC_PKT`.
    pub event: Option<String>,
    /// Decoder or app-layer that raised the anomaly. Suricata 8 app-layer
    /// anomalies use `proto_detect`, `parser` or `proto_parser`; older
    /// versions used a protocol name such as `smb`.
    pub layer: Option<String>,
    /// Unknown anomaly event code (`type: "unknown"`).
    pub code: Option<u32>,
    /// Application protocol identified for app-layer anomalies (Suricata 8).
    pub app_proto: Option<String>,
    /// Optional human-readable description (accepted when present, though
    /// Suricata 8.0.8 does not emit it).
    pub description: Option<String>,
}

/// A `stats` event.
#[derive(Debug, Clone, PartialEq)]
pub struct StatsEvent {
    /// Fields shared by all EVE events.
    pub common: Common,
    /// Sensor uptime in seconds, taken from the top-level `uptime` key or from
    /// `stats.uptime` when the EVE record nests it.
    pub uptime: Option<u64>,
    /// Raw statistics tree. Kept as JSON because its shape follows the
    /// Suricata version and enabled counters.
    pub stats: Option<Value>,
}

/// An event whose `event_type` this crate does not model.
///
/// The original type string and raw line are preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownEvent {
    /// Fields shared by all EVE events.
    pub common: Common,
    /// The `event_type` string exactly as it appeared in the line.
    pub event_type: String,
}

/// One parsed EVE record.
///
/// Payloads are boxed to keep the enum small: events are queued in bulk, so a
/// few pointer-sized variants beat one 400-byte variant on every row.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// `event_type: alert`.
    Alert(Box<AlertEvent>),
    /// `event_type: flow`.
    Flow(Box<FlowEvent>),
    /// `event_type: dns`.
    Dns(Box<DnsEvent>),
    /// `event_type: http`.
    Http(Box<HttpEvent>),
    /// `event_type: tls`.
    Tls(Box<TlsEvent>),
    /// `event_type: anomaly`.
    Anomaly(Box<AnomalyEvent>),
    /// `event_type: stats`.
    Stats(Box<StatsEvent>),
    /// Any other `event_type`.
    Unknown(Box<UnknownEvent>),
}

impl Event {
    /// Fields shared by all EVE events.
    #[must_use]
    pub fn common(&self) -> &Common {
        match self {
            Event::Alert(event) => &event.common,
            Event::Flow(event) => &event.common,
            Event::Dns(event) => &event.common,
            Event::Http(event) => &event.common,
            Event::Tls(event) => &event.common,
            Event::Anomaly(event) => &event.common,
            Event::Stats(event) => &event.common,
            Event::Unknown(event) => &event.common,
        }
    }

    /// The exact input line this event was parsed from.
    #[must_use]
    pub fn raw(&self) -> &str {
        self.common().raw()
    }

    /// The `event_type` string. Known types return their canonical name;
    /// unknown types return the original string.
    #[must_use]
    pub fn event_type(&self) -> &str {
        match self {
            Event::Alert(_) => "alert",
            Event::Flow(_) => "flow",
            Event::Dns(_) => "dns",
            Event::Http(_) => "http",
            Event::Tls(_) => "tls",
            Event::Anomaly(_) => "anomaly",
            Event::Stats(_) => "stats",
            Event::Unknown(event) => &event.event_type,
        }
    }

    /// The rule match, for `alert` events only.
    #[must_use]
    pub fn alert(&self) -> Option<&Alert> {
        match self {
            Event::Alert(event) => Some(&event.alert),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Tls;

    #[test]
    fn tls_subject_alt_name_accepts_array_or_string() {
        let raw = r#"{"subjectaltname":["repro.example.test","[1, 2, 3, 4]"]}"#;
        let array: Tls = serde_json::from_str(raw).unwrap();
        assert_eq!(
            array.subjectaltname,
            vec!["repro.example.test".to_owned(), "[1, 2, 3, 4]".to_owned()]
        );

        let single: Tls = serde_json::from_str(r#"{"subjectaltname":"example.test"}"#).unwrap();
        assert_eq!(single.subjectaltname, vec!["example.test".to_owned()]);

        let missing: Tls = serde_json::from_str("{}").unwrap();
        assert!(missing.subjectaltname.is_empty());

        let null: Tls = serde_json::from_str(r#"{"subjectaltname":null}"#).unwrap();
        assert!(null.subjectaltname.is_empty());
    }

    #[test]
    fn tls_ja4_accepts_bare_string_and_object() {
        let bare: Tls = serde_json::from_str(r#"{"ja4":"t12d270800_abc_def"}"#).unwrap();
        assert_eq!(
            bare.ja4.as_ref().and_then(|ja4| ja4.hash.as_deref()),
            Some("t12d270800_abc_def")
        );

        let raw = r#"{"ja4":{"hash":"t13d1516h2_abc_def","string":"raw"}}"#;
        let object: Tls = serde_json::from_str(raw).unwrap();
        assert_eq!(
            object.ja4.as_ref().and_then(|ja4| ja4.hash.as_deref()),
            Some("t13d1516h2_abc_def")
        );
    }

    #[test]
    fn tls_subject_alt_name_rejects_non_string_array_elements() {
        let raw = r#"{"subjectaltname":["a",1]}"#;
        assert!(serde_json::from_str::<Tls>(raw).is_err());
    }
}
