//! Bounded JSON context assembly for alert detail AI analysis.
//!
//! Everything in this context is data: alert fields keep their Chinese labels,
//! related samples are capped, suppressions and signature history are bounded,
//! and raw EVE is never included. Ordinary Suricata alerts may include only the
//! sanitized, size-bounded `payload_printable` (never the raw EVE line or the
//! Base64 `payload`); alerts with a persisted response excerpt or host-compromise
//! judgement also include bounded, sanitized `response` and `compromise`
//! segments (never the raw response archive or PCAP); behavior/anomaly alerts
//! keep their bounded evidence summary. `related_alerts` adds a bounded set of
//! deduplicated related alerts (metadata plus at most 1 KiB payload/response
//! excerpts and 512 B compromise snippets) and `timeline` adds bounded recent
//! events from the alert's flow window.
//!
//! Size limits:
//! - every string segment is at most [`MAX_STRING_CHARS`] characters, except
//!   `triage.note` (at most [`MAX_TRIAGE_NOTE_CHARS`]), `payload`
//!   (at most [`MAX_PAYLOAD_BYTES`] bytes), `response.excerpt` (at most
//!   [`MAX_RESPONSE_BYTES`] bytes) and `compromise.evidence_snippet` (at most
//!   [`MAX_COMPROMISE_SNIPPET_BYTES`] bytes);
//! - related-alert evidence is capped at [`MAX_RELATED_PAYLOAD_BYTES`] /
//!   [`MAX_RELATED_RESPONSE_BYTES`] bytes and [`MAX_COMPROMISE_SNIPPET_BYTES`];
//! - at most [`MAX_RELATED_CONTEXT_ALERTS`] deduplicated related alerts (with
//!   at most [`MAX_RELATED_RELATIONS`] labels each) and
//!   [`MAX_SAMPLES_PER_GROUP`] samples per related group;
//! - timeline events are capped at [`MAX_TIMELINE_EVENTS`] newest items; the
//!   main alert's own alert event is excluded from both `counts.alerts` and
//!   `events` because it is already sent as the top-level `alert`; the counts
//!   still cover all other rows returned by the timeline query;
//! - at most [`MAX_SUPPRESSIONS`] matching suppressions;
//! - serialized JSON is at most [`MAX_CONTEXT_BYTES`] bytes. When over the
//!   limit the builder clears `timeline.events` (setting `timeline.truncated`),
//!   drops `related_alerts`, then drops `related.samples`, `evidence.summary`,
//!   `response`, `payload`, `compromise`, the tail of `suppressions`, then
//!   `alert.tags` and `alert.cve`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::warn;

use crate::api::alerts::{
    self, AlertItem, AlertRelatedResponse, AlertResponseRow, AlertRow, AlertTimelineResponse,
    TimelineEntry, fetch_alert, fetch_alert_raw, read_alert_state, sanitize_raw_eve,
    sanitize_string,
};
use crate::api::{ApiError, Bind, bind_all, rfc3339};
use crate::enrich::asset::canonical_ip;
use crate::server::AppState;
use crate::syslog::{self, SuppressionTarget};

/// Correlation window for `related`, fixed at one hour.
pub const RELATED_WINDOW_SECONDS: u32 = 3600;
/// Signature history window, fixed at seven days.
pub const SIGNATURE_HISTORY_WINDOW_HOURS: u32 = 168;
/// Maximum deduplicated related alerts carrying structured evidence context.
pub const MAX_RELATED_CONTEXT_ALERTS: usize = 12;
/// Maximum relation labels kept per related alert (`same_flow`,
/// `same_five_tuple`, `same_src`, `same_dst`).
pub const MAX_RELATED_RELATIONS: usize = 4;
/// Maximum related samples preserved per group.
pub const MAX_SAMPLES_PER_GROUP: usize = 5;
/// Maximum matching suppressions returned.
pub const MAX_SUPPRESSIONS: usize = 10;
/// Maximum characters per context string segment.
pub const MAX_STRING_CHARS: usize = 512;
/// Maximum characters for `triage.note`.
pub const MAX_TRIAGE_NOTE_CHARS: usize = 1024;
/// Maximum serialized UTF-8 bytes of the whole context JSON (64 KiB).
pub const MAX_CONTEXT_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 bytes kept from the main alert's sanitized `payload_printable`
/// (4 KiB, matching Suricata's 4 KiB payload buffer).
pub const MAX_PAYLOAD_BYTES: usize = 4 * 1024;
/// Maximum UTF-8 bytes kept from the main alert's sanitized response excerpt
/// (8 KiB, matching the persisted `alert_responses.excerpt` cap).
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024;
/// Maximum UTF-8 bytes kept from a related alert's sanitized `payload_printable`.
pub const MAX_RELATED_PAYLOAD_BYTES: usize = 1024;
/// Maximum UTF-8 bytes kept from a related alert's sanitized response excerpt.
pub const MAX_RELATED_RESPONSE_BYTES: usize = 1024;
/// Maximum UTF-8 bytes kept from the sanitized compromise evidence snippet
/// (matching the 512-byte `compromised_alerts.evidence_snippet` cap).
pub const MAX_COMPROMISE_SNIPPET_BYTES: usize = 512;
/// Maximum timeline events kept in the AI context (newest across all kinds).
pub const MAX_TIMELINE_EVENTS: usize = 20;
/// Maximum characters kept for ordinary timeline text fields.
pub const MAX_TIMELINE_TEXT_CHARS: usize = 256;
/// Maximum characters kept for timeline JA3/JA4 fingerprints.
pub const MAX_TIMELINE_JA_CHARS: usize = 128;
/// Maximum DNS answer entries kept per timeline event.
pub const MAX_TIMELINE_ANSWERS: usize = 8;
/// Maximum characters kept per DNS answer string.
pub const MAX_TIMELINE_ANSWER_CHARS: usize = 128;
/// Maximum concurrent ClickHouse evidence lookups for related alerts.
const RELATED_EVIDENCE_CONCURRENCY: usize = 6;
/// Maximum `alert.tags` entries kept in the context.
pub const MAX_ALERT_TAGS: usize = 20;
/// Maximum `alert.cve` entries kept in the context.
pub const MAX_ALERT_CVE: usize = 50;
/// Maximum recursive depth of sanitized evidence JSON.
const MAX_EVIDENCE_DEPTH: usize = 8;
/// Maximum array items kept inside one evidence value.
const MAX_EVIDENCE_ARRAY_ITEMS: usize = 32;
/// Maximum object keys kept inside one evidence value.
const MAX_EVIDENCE_OBJECT_KEYS: usize = 64;

/// The exact alert projection sent to the AI provider.
#[derive(Debug, Clone, Serialize)]
pub struct ContextAlert {
    /// Event time, RFC 3339.
    pub ts: String,
    /// Suricata signature id.
    pub signature_id: u32,
    /// Suricata signature text.
    pub signature: String,
    /// Chinese signature label, when mapped.
    pub signature_zh: Option<String>,
    /// Suricata category.
    pub category: String,
    /// Chinese category label, when mapped.
    pub category_zh: Option<String>,
    /// Rule severity, 1 = high.
    pub severity: u8,
    /// Suricata action.
    pub action: String,
    /// Sentinel event type.
    pub event_type: String,
    /// Rule source.
    pub rule_source: String,
    /// Rule direction.
    pub rule_direction: String,
    /// Source address (IPv4 without the mapped prefix).
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination address.
    pub dest_ip: String,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Source country.
    pub src_country: String,
    /// Source ASN.
    pub src_asn: u32,
    /// Destination country.
    pub dst_country: String,
    /// Destination ASN.
    pub dst_asn: u32,
    /// First MITRE tactic id.
    pub mitre_tactic_id: String,
    /// First MITRE tactic name.
    pub mitre_tactic_name: String,
    /// First MITRE technique id.
    pub mitre_technique_id: String,
    /// First MITRE technique name.
    pub mitre_technique_name: String,
    /// Rule tag metadata.
    pub tags: Vec<String>,
    /// Rule CVE metadata.
    pub cve: Vec<String>,
    /// Source asset name.
    pub src_asset: String,
    /// Destination asset name.
    pub dst_asset: String,
    /// Destination asset group.
    pub asset_group: String,
    /// Destination asset criticality.
    pub criticality: String,
}

fn context_alert(item: &AlertItem) -> ContextAlert {
    ContextAlert {
        ts: item.ts.clone(),
        signature_id: item.signature_id,
        signature: item.signature.clone(),
        signature_zh: item.signature_zh.clone(),
        category: item.category.clone(),
        category_zh: item.category_zh.clone(),
        severity: item.severity,
        action: item.action.clone(),
        event_type: item.event_type.clone(),
        rule_source: item.rule_source.clone(),
        rule_direction: item.rule_direction.clone(),
        src_ip: item.src_ip.clone(),
        src_port: item.src_port,
        dest_ip: item.dest_ip.clone(),
        dest_port: item.dest_port,
        proto: item.proto.clone(),
        app_proto: item.app_proto.clone(),
        src_country: item.src_country.clone(),
        src_asn: item.src_asn,
        dst_country: item.dst_country.clone(),
        dst_asn: item.dst_asn,
        mitre_tactic_id: item.mitre_tactic_id.clone(),
        mitre_tactic_name: item.mitre_tactic_name.clone(),
        mitre_technique_id: item.mitre_technique_id.clone(),
        mitre_technique_name: item.mitre_technique_name.clone(),
        tags: item.tags.clone(),
        cve: item.cve.clone(),
        src_asset: item.src_asset.clone(),
        dst_asset: item.dst_asset.clone(),
        asset_group: item.asset_group.clone(),
        criticality: item.criticality.clone(),
    }
}

/// Sanitized, bounded triggering payload for the AI context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContextPayload {
    /// Sanitized `payload_printable`, cut to the caller's byte limit (main
    /// alert: [`MAX_PAYLOAD_BYTES`]; related alert: [`MAX_RELATED_PAYLOAD_BYTES`]).
    pub payload_printable: String,
    /// True when the sanitized payload exceeded the configured byte limit and
    /// was cut.
    pub truncated: bool,
}

/// Sanitized, bounded reassembled response excerpt for the AI context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContextResponse {
    /// HTTP response status code; absent for non-HTTP or unparseable
    /// responses (`alert_responses.http_status = 0`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// HTTP Content-Type header value; absent when empty or non-HTTP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Total reassembled response payload bytes reported by
    /// `alert_responses.response_length` (capped at 1 MiB at capture time).
    pub response_length: u64,
    /// Sanitized printable response excerpt, cut to the caller's byte limit
    /// (main alert: [`MAX_RESPONSE_BYTES`]; related alert:
    /// [`MAX_RELATED_RESPONSE_BYTES`]).
    pub excerpt: String,
    /// True when the persisted `alert_responses.excerpt` was already
    /// truncated by the collector (8 KiB excerpt cap or the 1 MiB flow cap).
    pub db_truncated: bool,
    /// True when cutting the sanitized excerpt to the configured byte limit
    /// removed trailing bytes for this AI context.
    pub context_truncated: bool,
}

/// Sanitized, bounded host-compromise judgement for the AI context.
///
/// Reflects the raw persisted `compromised_alerts` judgement: the segment is
/// kept (with `host_compromised = true`) even when `triage.status` is
/// `false_positive`, so the model can still inspect the original evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContextCompromise {
    /// Always true when this segment is present.
    pub host_compromised: bool,
    /// Sanitized comma-separated evidence labels from
    /// `compromised_alerts.evidence` (for example `id_root,response,-`).
    pub evidence: String,
    /// Sanitized matched-content snippet from
    /// `compromised_alerts.evidence_snippet`, cut to at most
    /// [`MAX_COMPROMISE_SNIPPET_BYTES`] UTF-8 bytes.
    pub evidence_snippet: String,
    /// True when cutting the sanitized snippet to
    /// [`MAX_COMPROMISE_SNIPPET_BYTES`] removed trailing bytes.
    pub evidence_snippet_truncated: bool,
}

/// Typed context sent to the AI provider for one alert.
#[derive(Debug, Clone, Serialize)]
pub struct AlertAiContext {
    /// Current time in UTC and Beijing time.
    pub now: ContextNow,
    /// Exact alert projection with Chinese signature/category labels.
    pub alert: ContextAlert,
    /// Sanitized truncated triggering payload; absent for legacy or
    /// behavior/anomaly alerts without a payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<ContextPayload>,
    /// Sanitized bounded persisted response excerpt; absent when
    /// `alert_responses` has no row for this alert.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<ContextResponse>,
    /// Bounded host-compromise judgement; absent when `compromised_alerts`
    /// has no row for this alert.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compromise: Option<ContextCompromise>,
    /// Current triage state.
    pub triage: ContextTriage,
    /// Correlated alerts summary.
    pub related: ContextRelated,
    /// Deduplicated related alerts with compact metadata and bounded evidence
    /// (`payload`/`response`/`compromise`); absent when none were found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_alerts: Option<ContextRelatedAlerts>,
    /// Bounded recent timeline events for the alert's flow window; absent when
    /// `flow_id = 0` or the timeline query failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeline: Option<ContextTimeline>,
    /// Same sensor + signature history over the last seven days, `null` when
    /// the ClickHouse query failed.
    pub signature_history: Option<ContextSignatureHistory>,
    /// Active suppressions matching this alert (up to 10).
    pub suppressions: Vec<ContextSuppression>,
    /// Behavior/anomaly evidence summary, `null` for other alerts.
    pub evidence: Option<ContextEvidence>,
}

/// Current wall-clock timestamps.
#[derive(Debug, Clone, Serialize)]
pub struct ContextNow {
    /// UTC RFC 3339 timestamp.
    pub utc: String,
    /// Beijing time in `YYYY-MM-DD HH:MM:SS` form.
    pub beijing: String,
}

/// Current triage state from `alert_state` plus the assignee username.
#[derive(Debug, Clone, Serialize)]
pub struct ContextTriage {
    /// `open`, `acknowledged`, `closed` or `false_positive`.
    pub status: String,
    /// Operator note.
    pub note: Option<String>,
    /// Assignee username from `users`, when assigned and found.
    pub assignee: Option<String>,
    /// Last state change, RFC 3339.
    pub updated_at: Option<String>,
}

/// Related alert counts and bounded samples.
#[derive(Debug, Clone, Serialize)]
pub struct ContextRelated {
    /// Correlation window actually used (always 3600 seconds here).
    pub window_seconds: u32,
    /// Group row counts from `/related` before sample truncation. Note that
    /// `/related` itself caps each group at 200 rows, so `truncated = true`
    /// means a group count may be lower than the true total.
    pub counts: RelatedCounts,
    /// At most five compact samples per group.
    pub samples: RelatedSamples,
    /// Whether the underlying `/related` query reached its row limit.
    pub truncated: bool,
}

/// Counts for each correlation group.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RelatedCounts {
    /// Same sensor and flow id.
    pub same_flow: u64,
    /// Same sensor and five-tuple.
    pub same_five_tuple: u64,
    /// Same sensor and source address.
    pub same_src: u64,
    /// Same sensor and destination address.
    pub same_dst: u64,
}

/// Bounded compact samples for each correlation group.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RelatedSamples {
    /// Same sensor and flow id.
    pub same_flow: Vec<ContextRelatedSample>,
    /// Same sensor and five-tuple.
    pub same_five_tuple: Vec<ContextRelatedSample>,
    /// Same sensor and source address.
    pub same_src: Vec<ContextRelatedSample>,
    /// Same sensor and destination address.
    pub same_dst: Vec<ContextRelatedSample>,
}

/// Compact related-alert summary.
#[derive(Debug, Clone, Serialize)]
pub struct ContextRelatedSample {
    /// Alert id as decimal text.
    pub alert_id: String,
    /// Event time, RFC 3339.
    pub ts: String,
    /// Sensor id.
    pub sensor_id: String,
    /// Suricata signature.
    pub signature: String,
    /// Chinese signature label, when mapped.
    pub signature_zh: Option<String>,
    /// Suricata category.
    pub category: String,
    /// Chinese category label, when mapped.
    pub category_zh: Option<String>,
    /// Source address.
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination address.
    pub dest_ip: String,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Severity, 1 = high.
    pub severity: u8,
    /// Suricata action.
    pub action: String,
    /// Sentinel event type.
    pub event_type: String,
    /// Rule source.
    pub rule_source: String,
    /// Triage status, when enriched.
    pub triage_status: Option<String>,
}

/// Deduplicated related alerts with compact metadata and bounded evidence.
#[derive(Debug, Clone, Serialize)]
pub struct ContextRelatedAlerts {
    /// Number of unique related alerts found before the cap.
    pub total: usize,
    /// True when `alerts` was truncated to [`MAX_RELATED_CONTEXT_ALERTS`].
    pub truncated: bool,
    /// At most [`MAX_RELATED_CONTEXT_ALERTS`] alerts, in priority order
    /// (`same_flow` > `same_five_tuple` > `same_src` > `same_dst`) and newest
    /// first within each group.
    pub alerts: Vec<ContextRelatedAlert>,
}

/// One related alert with relations and bounded evidence excerpts.
#[derive(Debug, Clone, Serialize)]
pub struct ContextRelatedAlert {
    /// Alert id as decimal text.
    pub alert_id: String,
    /// Event time, RFC 3339.
    pub ts: String,
    /// Relation group names in priority order: `same_flow`,
    /// `same_five_tuple`, `same_src`, `same_dst`.
    pub relations: Vec<String>,
    /// Suricata signature text.
    pub signature: String,
    /// Chinese signature label, when mapped.
    pub signature_zh: Option<String>,
    /// Suricata category.
    pub category: String,
    /// Chinese category label, when mapped.
    pub category_zh: Option<String>,
    /// Rule severity, 1 = high.
    pub severity: u8,
    /// Suricata action.
    pub action: String,
    /// Sentinel event type.
    pub event_type: String,
    /// Rule source.
    pub rule_source: String,
    /// Source address.
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination address.
    pub dest_ip: String,
    /// Destination port.
    pub dest_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Application protocol.
    pub app_proto: String,
    /// Triage status, when enriched.
    pub triage_status: Option<String>,
    /// Whether the related alert has a persisted host-compromise judgement.
    pub host_compromised: bool,
    /// Sanitized payload excerpt (≤ [`MAX_RELATED_PAYLOAD_BYTES`]); absent
    /// when the related alert has no printable payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<ContextPayload>,
    /// Sanitized response excerpt (≤ [`MAX_RELATED_RESPONSE_BYTES`]); absent
    /// when `alert_responses` has no row for the related alert.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<ContextResponse>,
    /// Host-compromise evidence for the related alert; absent when no row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compromise: Option<ContextCompromise>,
}

/// Bounded summary of the alert's flow timeline.
#[derive(Debug, Clone, Serialize)]
pub struct ContextTimeline {
    /// Correlation/timeline window used (always 3600 seconds here).
    pub window_seconds: u32,
    /// Counts by kind across all rows returned by the timeline query except
    /// the main alert's own alert event (already sent as the top-level
    /// `alert`), before the [`MAX_TIMELINE_EVENTS`] event cap.
    pub counts: TimelineCounts,
    /// True when a per-table timeline limit was reached or `events` was
    /// clipped to [`MAX_TIMELINE_EVENTS`] (or events were cleared by
    /// `fit_context`).
    pub truncated: bool,
    /// Up to [`MAX_TIMELINE_EVENTS`] newest events across all kinds except
    /// the main alert's own alert event, ordered newest first.
    pub events: Vec<ContextTimelineEvent>,
}

/// Timeline event counts by kind.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TimelineCounts {
    /// Alert events.
    pub alerts: u64,
    /// Flow summary events.
    pub flows: u64,
    /// DNS events.
    pub dns: u64,
    /// TLS events.
    pub tls: u64,
    /// HTTP events.
    pub http: u64,
}

/// Compact bounded timeline event.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContextTimelineEvent {
    /// Other alert in the same flow timeline (no evidence attached; evidence
    /// lives in the main alert / `related_alerts` sections). The main alert's
    /// own row is excluded from the AI timeline context.
    Alert {
        /// Event time, RFC 3339.
        ts: String,
        /// Alert id as decimal text.
        #[serde(skip_serializing_if = "Option::is_none")]
        alert_id: Option<String>,
        /// Suricata signature.
        #[serde(skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
        /// Chinese signature label.
        #[serde(skip_serializing_if = "Option::is_none")]
        signature_zh: Option<String>,
        /// Severity, 1 = high.
        #[serde(skip_serializing_if = "Option::is_none")]
        severity: Option<u8>,
        /// Suricata action.
        #[serde(skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        /// Transport protocol.
        #[serde(skip_serializing_if = "Option::is_none")]
        proto: Option<String>,
        /// Application protocol.
        #[serde(skip_serializing_if = "Option::is_none")]
        app_proto: Option<String>,
    },
    /// Flow summary timeline row.
    Flow {
        /// Event time, RFC 3339.
        ts: String,
        /// Flow state.
        #[serde(skip_serializing_if = "Option::is_none")]
        flow_state: Option<String>,
        /// Bytes sent by the flow initiator.
        #[serde(skip_serializing_if = "Option::is_none")]
        bytes_toserver: Option<u64>,
        /// Bytes sent by the flow responder.
        #[serde(skip_serializing_if = "Option::is_none")]
        bytes_toclient: Option<u64>,
        /// Packets sent by the flow initiator.
        #[serde(skip_serializing_if = "Option::is_none")]
        packets_toserver: Option<u64>,
        /// Packets sent by the flow responder.
        #[serde(skip_serializing_if = "Option::is_none")]
        packets_toclient: Option<u64>,
        /// Flow start time, RFC 3339.
        #[serde(skip_serializing_if = "Option::is_none")]
        flow_start: Option<String>,
        /// Flow end time, RFC 3339.
        #[serde(skip_serializing_if = "Option::is_none")]
        flow_end: Option<String>,
    },
    /// DNS timeline row.
    Dns {
        /// Event time, RFC 3339.
        ts: String,
        /// DNS query name.
        #[serde(skip_serializing_if = "Option::is_none")]
        query: Option<String>,
        /// DNS query type.
        #[serde(skip_serializing_if = "Option::is_none")]
        query_type: Option<String>,
        /// DNS response code.
        #[serde(skip_serializing_if = "Option::is_none")]
        rcode: Option<String>,
        /// DNS answers (bounded).
        #[serde(skip_serializing_if = "Option::is_none")]
        answers: Option<Vec<String>>,
    },
    /// HTTP timeline row.
    Http {
        /// Event time, RFC 3339.
        ts: String,
        /// HTTP method.
        #[serde(skip_serializing_if = "Option::is_none")]
        method: Option<String>,
        /// HTTP hostname.
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        /// HTTP URI (sanitized/truncated).
        #[serde(skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
        /// HTTP status code.
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
        /// HTTP request body length.
        #[serde(skip_serializing_if = "Option::is_none")]
        request_body_len: Option<u64>,
        /// HTTP response body length.
        #[serde(skip_serializing_if = "Option::is_none")]
        response_body_len: Option<u64>,
    },
    /// TLS timeline row.
    Tls {
        /// Event time, RFC 3339.
        ts: String,
        /// TLS SNI.
        #[serde(skip_serializing_if = "Option::is_none")]
        sni: Option<String>,
        /// TLS version.
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_version: Option<String>,
        /// JA3 client fingerprint.
        #[serde(skip_serializing_if = "Option::is_none")]
        ja3: Option<String>,
        /// JA4 client fingerprint.
        #[serde(skip_serializing_if = "Option::is_none")]
        ja4: Option<String>,
    },
}

/// Same sensor + signature history over the last seven days.
#[derive(Debug, Clone, Serialize)]
pub struct ContextSignatureHistory {
    /// Window size in hours (always 168).
    pub window_hours: u32,
    /// Alert count in the window.
    pub alerts: u64,
    /// Distinct source addresses in the window.
    pub distinct_sources: u64,
}

/// One active suppression matching the alert.
#[derive(Debug, Clone, Serialize)]
pub struct ContextSuppression {
    /// Suppression match kind.
    pub match_type: String,
    /// Canonical match value.
    pub match_value: String,
    /// Expiry, RFC 3339, or `null` for never.
    pub expires_at: Option<String>,
}

/// Evidence summary for behavior/anomaly alerts.
#[derive(Debug, Clone, Serialize)]
pub struct ContextEvidence {
    /// `behavior` or `protocol_anomaly`.
    pub kind: String,
    /// Sanitized evidence object; dropped if the context is still too large.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<Value>,
}

/// Build the context for one alert.
///
/// Alert lookup parameters (`sensor_id`, `from`, `to`) mirror
/// `GET /api/v1/alerts/{alert_id}`. All strings are truncated and the final
/// serialized form is bounded to [`MAX_CONTEXT_BYTES`].
pub async fn build_context(
    state: &AppState,
    alert_id: u64,
    sensor_id: Option<&str>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<AlertAiContext, ApiError> {
    let base = fetch_alert(state, alert_id, sensor_id, from, to)
        .await?
        .ok_or_else(|| {
            ApiError::not_found(format!(
                "alert {alert_id} was not found in the requested window"
            ))
        })?;
    let raw_original = match fetch_alert_raw(state, &base).await {
        Ok(raw) => raw,
        Err(_) => {
            warn!(
                target: "sentinel::ai",
                "failed to read raw alert row for AI context; continuing without evidence"
            );
            String::new()
        }
    };

    let alert_item = base.clone().into_item(&state.labels);
    // Extract from the raw line and sanitize the printable payload exactly
    // once in `payload_context_from_printable`; `sanitize_raw_eve` below is
    // only for evidence/suppression matching and its rewritten string is not
    // fed back into the payload path.
    let extracted_payload = alerts::extract_alert_payload(&raw_original);
    let payload = extracted_payload
        .payload_printable
        .as_deref()
        .and_then(payload_context_from_printable);
    let raw = sanitize_raw_eve(&raw_original);

    let response = load_response_context(state, &base).await;
    let compromise = load_compromise_context(state, &base).await;

    let (related_result, timeline) = tokio::join!(
        alerts::build_related(state, &base, RELATED_WINDOW_SECONDS),
        load_timeline_context(state, &base),
    );
    let related_response = related_result?;
    let related_alerts = load_related_alerts(state, &related_response).await;
    let related = related_context(related_response);

    let signature_history =
        fetch_signature_history(state, &base.sensor_id, base.signature_id).await;

    let state_response = read_alert_state(state, alert_id).await?;
    let assignee = match state_response.assignee_id.as_deref() {
        Some(user_id) => sqlx::query_scalar::<_, String>("SELECT username FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(state.auth.pool())
            .await
            .map_err(|err| ApiError::internal("failed to read triage assignee", &err))?,
        None => None,
    };
    let triage = ContextTriage {
        status: state_response.status,
        note: state_response.note,
        assignee,
        updated_at: state_response.updated_at,
    };

    let suppressions = load_suppressions(state, &alert_item, &raw, base.ts).await;
    let evidence = build_evidence(&alert_item.rule_source, &raw);
    let now = Utc::now();
    let mut context = AlertAiContext {
        now: ContextNow {
            utc: rfc3339(now),
            beijing: crate::timefmt::format_datetime(now),
        },
        alert: context_alert(&alert_item),
        payload,
        response,
        compromise,
        triage,
        related,
        related_alerts,
        timeline,
        signature_history,
        suppressions,
        evidence,
    };
    let _ = fit_context(&mut context)
        .map_err(|err| ApiError::internal("failed to fit AI context", &err))?;
    Ok(context)
}

/// Build the context and return its compact JSON serialization.
pub async fn build_context_json(
    state: &AppState,
    alert_id: u64,
    sensor_id: Option<&str>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<String, ApiError> {
    let context = build_context(state, alert_id, sensor_id, from, to).await?;
    serialize_context(&context)
        .map_err(|err| ApiError::internal("failed to serialize AI context", &err))
}

/// Serialize a fitted context to compact JSON.
pub fn serialize_context(context: &AlertAiContext) -> Result<String, crate::ai::AiError> {
    serde_json::to_string(context)
        .map_err(|_| crate::ai::AiError::Internal("无法序列化 AI 上下文".to_owned()))
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct CompromiseContextRow {
    evidence: String,
    evidence_snippet: String,
}

/// Best-effort response lookup. Missing rows and query failures both produce
/// `None` (a warning is logged only for query failures), so the model sees the
/// same omitted key in either case. Uses `fetch_alert_response`'s existing
/// `sensor_id + ts ±1h + alert_id` window.
async fn load_response_context(state: &AppState, base: &AlertRow) -> Option<ContextResponse> {
    match alerts::fetch_alert_response(state, base).await {
        Ok(row) => row.as_ref().map(response_context),
        Err(err) => {
            warn!(
                target: "sentinel::ai",
                "response excerpt query failed for AI context: {err}"
            );
            None
        }
    }
}

fn response_context(row: &AlertResponseRow) -> ContextResponse {
    response_context_with_limit(row, MAX_RESPONSE_BYTES)
}

fn response_context_with_limit(row: &AlertResponseRow, max_bytes: usize) -> ContextResponse {
    let content_type = if row.content_type.trim().is_empty() {
        None
    } else {
        let sanitized = truncate_chars(&sanitize_string(&row.content_type), MAX_STRING_CHARS);
        (!sanitized.is_empty()).then_some(sanitized)
    };
    let sanitized = sanitize_string(&row.excerpt);
    let (excerpt, context_truncated) = truncate_utf8(&sanitized, max_bytes);
    ContextResponse {
        http_status: (row.http_status != 0).then_some(row.http_status),
        content_type,
        response_length: u64::from(row.response_length),
        excerpt,
        db_truncated: row.truncated != 0,
        context_truncated,
    }
}

/// Best-effort host-compromise lookup using the same `sensor_id + ts ±1h +
/// alert_id` window as `fetch_alert_response`; missing rows and query failures
/// both omit `compromise` from the model-visible context.
async fn load_compromise_context(state: &AppState, base: &AlertRow) -> Option<ContextCompromise> {
    load_compromise_context_for(state, &base.sensor_id, base.ts, base.alert_id).await
}

async fn load_compromise_context_for(
    state: &AppState,
    sensor_id: &str,
    ts: DateTime<Utc>,
    alert_id: u64,
) -> Option<ContextCompromise> {
    let from = ts - ChronoDuration::hours(1);
    let to = ts + ChronoDuration::hours(1);
    let sql = "SELECT evidence, evidence_snippet \
               FROM compromised_alerts \
               WHERE sensor_id = ? \
                 AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
                 AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
                 AND alert_id = ? \
               ORDER BY detected_at DESC LIMIT 1";
    let binds = vec![
        Bind::Text(sensor_id.to_owned()),
        Bind::Micros(from.timestamp_micros()),
        Bind::Micros(to.timestamp_micros()),
        Bind::U64(alert_id),
    ];
    let query = bind_all(state.store.client().query(sql), binds);
    match crate::api::timed(
        state,
        "failed to query host-compromise detail",
        async move { query.fetch_all::<CompromiseContextRow>().await },
    )
    .await
    {
        Ok(rows) => rows.first().map(compromise_context),
        Err(err) => {
            warn!(
                target: "sentinel::ai",
                "host-compromise query failed for AI context: {err}"
            );
            None
        }
    }
}

fn compromise_context(row: &CompromiseContextRow) -> ContextCompromise {
    let evidence = truncate_chars(&sanitize_string(&row.evidence), MAX_STRING_CHARS);
    let sanitized = sanitize_string(&row.evidence_snippet);
    let (evidence_snippet, evidence_snippet_truncated) =
        truncate_utf8(&sanitized, MAX_COMPROMISE_SNIPPET_BYTES);
    ContextCompromise {
        host_compromised: true,
        evidence,
        evidence_snippet,
        evidence_snippet_truncated,
    }
}

#[derive(Debug, Clone)]
struct RelatedAlertCandidate {
    item: AlertItem,
    relations: Vec<&'static str>,
}

#[derive(Debug, Clone, Default)]
struct RelatedAlertEvidence {
    payload: Option<ContextPayload>,
    response: Option<ContextResponse>,
    compromise: Option<ContextCompromise>,
}

/// Build the deduplicated related-alert candidate list in priority order
/// (`same_flow` > `same_five_tuple` > `same_src` > `same_dst`, newest first
/// within each group), excluding the base alert by `(sensor_id, ts, alert_id)`.
/// Returns the selected candidates and the total unique count before the cap.
fn related_alert_candidates(
    response: &AlertRelatedResponse,
) -> (Vec<RelatedAlertCandidate>, usize) {
    let base_key = (
        response.base.sensor_id.clone(),
        response.base.ts.clone(),
        response.base.alert_id,
    );
    let groups: [(&'static str, &[AlertItem]); 4] = [
        ("same_flow", response.same_flow.as_slice()),
        ("same_five_tuple", response.same_five_tuple.as_slice()),
        ("same_src", response.same_src.as_slice()),
        ("same_dst", response.same_dst.as_slice()),
    ];
    let mut seen_all: HashSet<(String, String, u64)> = HashSet::new();
    let mut selected_index: HashMap<(String, String, u64), usize> = HashMap::new();
    let mut selected: Vec<RelatedAlertCandidate> = Vec::new();
    let mut total = 0usize;
    for (relation, items) in groups {
        for item in items {
            let key = (item.sensor_id.clone(), item.ts.clone(), item.alert_id);
            if key == base_key {
                continue;
            }
            if let Some(&index) = selected_index.get(&key) {
                if !selected[index].relations.contains(&relation) {
                    selected[index].relations.push(relation);
                }
                continue;
            }
            if seen_all.insert(key.clone()) {
                total += 1;
                if selected.len() < MAX_RELATED_CONTEXT_ALERTS {
                    let index = selected.len();
                    selected.push(RelatedAlertCandidate {
                        item: item.clone(),
                        relations: vec![relation],
                    });
                    selected_index.insert(key, index);
                }
            }
        }
    }
    (selected, total)
}

async fn load_related_alerts(
    state: &AppState,
    response: &AlertRelatedResponse,
) -> Option<ContextRelatedAlerts> {
    let (candidates, total) = related_alert_candidates(response);
    if candidates.is_empty() {
        return None;
    }
    let evidence = fetch_related_evidence(state, &candidates).await;
    let alerts: Vec<ContextRelatedAlert> = candidates
        .into_iter()
        .zip(evidence)
        .map(|(candidate, evidence)| related_alert_context(&candidate, evidence))
        .collect();
    let returned = alerts.len();
    Some(ContextRelatedAlerts {
        total,
        truncated: total > returned,
        alerts,
    })
}

async fn fetch_related_evidence(
    state: &AppState,
    candidates: &[RelatedAlertCandidate],
) -> Vec<RelatedAlertEvidence> {
    let budget = crate::api::query_timeout(state);
    fetch_related_evidence_with_budget(state, candidates, budget).await
}

/// Load related-alert evidence under one shared request-level deadline. The
/// whole evidence stage (all candidates and their three lookups) is bounded
/// by `budget` (one ClickHouse operation timeout), so a slow ClickHouse cannot
/// hold the global AI concurrency slots for `12 * 3 * timeout`. Tasks still
/// running at the deadline are aborted and their evidence is omitted with a
/// warning; metadata already collected stays in the context.
async fn fetch_related_evidence_with_budget(
    state: &AppState,
    candidates: &[RelatedAlertCandidate],
    budget: std::time::Duration,
) -> Vec<RelatedAlertEvidence> {
    let deadline = tokio::time::Instant::now() + budget;
    let semaphore = Arc::new(Semaphore::new(RELATED_EVIDENCE_CONCURRENCY));
    let mut tasks: JoinSet<(usize, RelatedAlertEvidence)> = JoinSet::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let state = AppState::clone(state);
        let semaphore = Arc::clone(&semaphore);
        let item = candidate.item.clone();
        tasks.spawn(async move {
            let Ok(_permit) = semaphore.acquire_owned().await else {
                return (index, RelatedAlertEvidence::default());
            };
            let evidence = load_related_alert_evidence(&state, &item).await;
            (index, evidence)
        });
    }
    let mut results = vec![RelatedAlertEvidence::default(); candidates.len()];
    loop {
        match tokio::time::timeout_at(deadline, tasks.join_next()).await {
            Ok(Some(Ok((index, evidence)))) => results[index] = evidence,
            Ok(Some(Err(err))) => warn!(
                target: "sentinel::ai",
                "related alert evidence task failed for AI context: {err}"
            ),
            Ok(None) => break,
            Err(_) => {
                warn!(
                    target: "sentinel::ai",
                    "related alert evidence budget exhausted after {} ms; omitting unfinished evidence",
                    budget.as_millis()
                );
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                break;
            }
        }
    }
    results
}

/// Load the three bounded evidence pieces for one related alert. Each query
/// failure only omits that piece; the related alert metadata is still kept.
async fn load_related_alert_evidence(state: &AppState, item: &AlertItem) -> RelatedAlertEvidence {
    let ts = match DateTime::parse_from_rfc3339(&item.ts) {
        Ok(ts) => ts.with_timezone(&Utc),
        Err(err) => {
            warn!(
                target: "sentinel::ai",
                "invalid related alert timestamp for AI context (alert {}): {err}",
                item.alert_id
            );
            return RelatedAlertEvidence::default();
        }
    };
    let payload =
        match alerts::fetch_alert_raw_by_key(state, &item.sensor_id, ts, item.alert_id).await {
            Ok(raw) => alerts::extract_alert_payload(&raw)
                .payload_printable
                .as_deref()
                .and_then(|text| {
                    payload_context_from_printable_with_limit(text, MAX_RELATED_PAYLOAD_BYTES)
                }),
            Err(err) => {
                warn!(
                    target: "sentinel::ai",
                    "related alert raw query failed for AI context (alert {}): {err}",
                    item.alert_id
                );
                None
            }
        };
    let response = match alerts::fetch_alert_response_by_key(
        state,
        &item.sensor_id,
        ts,
        item.alert_id,
    )
    .await
    {
        Ok(row) => row
            .as_ref()
            .map(|row| response_context_with_limit(row, MAX_RELATED_RESPONSE_BYTES)),
        Err(err) => {
            warn!(
                target: "sentinel::ai",
                "related alert response query failed for AI context (alert {}): {err}",
                item.alert_id
            );
            None
        }
    };
    let compromise = load_compromise_context_for(state, &item.sensor_id, ts, item.alert_id).await;
    RelatedAlertEvidence {
        payload,
        response,
        compromise,
    }
}

fn related_alert_context(
    candidate: &RelatedAlertCandidate,
    evidence: RelatedAlertEvidence,
) -> ContextRelatedAlert {
    let item = &candidate.item;
    ContextRelatedAlert {
        alert_id: sanitize_limited_string(&item.alert_id.to_string(), MAX_STRING_CHARS),
        ts: sanitize_limited_string(&item.ts, MAX_STRING_CHARS),
        relations: candidate
            .relations
            .iter()
            .map(|relation| (*relation).to_owned())
            .collect(),
        signature: sanitize_limited_string(&item.signature, MAX_STRING_CHARS),
        signature_zh: item
            .signature_zh
            .as_deref()
            .and_then(|value| sanitize_limited(value, MAX_STRING_CHARS)),
        category: sanitize_limited_string(&item.category, MAX_STRING_CHARS),
        category_zh: item
            .category_zh
            .as_deref()
            .and_then(|value| sanitize_limited(value, MAX_STRING_CHARS)),
        severity: item.severity,
        action: sanitize_limited_string(&item.action, MAX_STRING_CHARS),
        event_type: sanitize_limited_string(&item.event_type, MAX_STRING_CHARS),
        rule_source: sanitize_limited_string(&item.rule_source, MAX_STRING_CHARS),
        src_ip: sanitize_limited_string(&item.src_ip, MAX_STRING_CHARS),
        src_port: item.src_port,
        dest_ip: sanitize_limited_string(&item.dest_ip, MAX_STRING_CHARS),
        dest_port: item.dest_port,
        proto: sanitize_limited_string(&item.proto, MAX_STRING_CHARS),
        app_proto: sanitize_limited_string(&item.app_proto, MAX_STRING_CHARS),
        triage_status: item
            .triage_status
            .as_deref()
            .and_then(|value| sanitize_limited(value, MAX_STRING_CHARS)),
        host_compromised: item.host_compromised,
        payload: evidence.payload,
        response: evidence.response,
        compromise: evidence.compromise,
    }
}

fn has_timeline(flow_id: u64) -> bool {
    flow_id != 0
}

async fn load_timeline_context(state: &AppState, base: &AlertRow) -> Option<ContextTimeline> {
    if !has_timeline(base.flow_id) {
        return None;
    }
    let base_ts = rfc3339(base.ts);
    match alerts::build_timeline(state, base, RELATED_WINDOW_SECONDS).await {
        Ok(response) => Some(timeline_context(response, &base_ts)),
        Err(err) => {
            warn!(
                target: "sentinel::ai",
                "timeline query failed for AI context: {err}"
            );
            None
        }
    }
}

/// Build the AI timeline summary, dropping the main alert's own alert row
/// (matched by `(alert_id, ts)` within the same sensor/flow response) from
/// both counts and events so the main `alert_id` never leaves the server in
/// this section and the top-level `alert` is not duplicated.
fn timeline_context(response: AlertTimelineResponse, base_ts: &str) -> ContextTimeline {
    let base_alert_id = response.alert_id;
    let entries: Vec<&TimelineEntry> = response
        .items
        .iter()
        .filter(|entry| {
            !(entry.kind == "alert" && entry.alert_id == Some(base_alert_id) && entry.ts == base_ts)
        })
        .collect();
    let mut counts = TimelineCounts::default();
    for entry in &entries {
        match entry.kind.as_str() {
            "alert" => counts.alerts += 1,
            "flow" => counts.flows += 1,
            "dns" => counts.dns += 1,
            "tls" => counts.tls += 1,
            "http" => counts.http += 1,
            _ => {}
        }
    }
    let total = entries.len();
    let mut sorted = entries;
    sorted.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| a.kind.cmp(&b.kind)));
    let events = sorted
        .into_iter()
        .filter_map(timeline_event_from_entry)
        .take(MAX_TIMELINE_EVENTS)
        .collect();
    ContextTimeline {
        window_seconds: response.window_seconds,
        counts,
        truncated: response.truncated || total > MAX_TIMELINE_EVENTS,
        events,
    }
}

fn sanitize_limited(text: &str, max_chars: usize) -> Option<String> {
    let sanitized = sanitize_string(text);
    if sanitized.is_empty() {
        return None;
    }
    Some(truncate_chars(&sanitized, max_chars))
}

fn sanitize_limited_string(text: &str, max_chars: usize) -> String {
    truncate_chars(&sanitize_string(text), max_chars)
}

fn timeline_event_from_entry(entry: &TimelineEntry) -> Option<ContextTimelineEvent> {
    let ts = sanitize_limited_string(&entry.ts, MAX_STRING_CHARS);
    let text = |value: Option<&str>, max_chars: usize| {
        value.and_then(|value| sanitize_limited(value, max_chars))
    };
    match entry.kind.as_str() {
        "alert" => Some(ContextTimelineEvent::Alert {
            ts,
            alert_id: entry.alert_id.map(|id| id.to_string()),
            signature: text(entry.signature.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            signature_zh: text(entry.signature_zh.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            severity: entry.severity,
            action: text(entry.action.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            proto: text(entry.proto.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            app_proto: text(entry.app_proto.as_deref(), MAX_TIMELINE_TEXT_CHARS),
        }),
        "flow" => Some(ContextTimelineEvent::Flow {
            ts,
            flow_state: text(entry.flow_state.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            bytes_toserver: entry.bytes_toserver,
            bytes_toclient: entry.bytes_toclient,
            packets_toserver: entry.packets_toserver,
            packets_toclient: entry.packets_toclient,
            flow_start: text(entry.flow_start.as_deref(), MAX_STRING_CHARS),
            flow_end: text(entry.flow_end.as_deref(), MAX_STRING_CHARS),
        }),
        "dns" => {
            let answers: Option<Vec<String>> = entry.answers.as_ref().and_then(|answers| {
                let bounded: Vec<String> = answers
                    .iter()
                    .filter_map(|answer| sanitize_limited(answer, MAX_TIMELINE_ANSWER_CHARS))
                    .take(MAX_TIMELINE_ANSWERS)
                    .collect();
                (!bounded.is_empty()).then_some(bounded)
            });
            Some(ContextTimelineEvent::Dns {
                ts,
                query: text(entry.query.as_deref(), MAX_TIMELINE_TEXT_CHARS),
                query_type: text(entry.query_type.as_deref(), MAX_TIMELINE_TEXT_CHARS),
                rcode: text(entry.rcode.as_deref(), MAX_TIMELINE_TEXT_CHARS),
                answers,
            })
        }
        "http" => Some(ContextTimelineEvent::Http {
            ts,
            method: text(entry.method.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            hostname: text(entry.hostname.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            uri: text(entry.uri.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            status: entry.status,
            request_body_len: entry.request_body_len,
            response_body_len: entry.response_body_len,
        }),
        "tls" => Some(ContextTimelineEvent::Tls {
            ts,
            sni: text(entry.sni.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            tls_version: text(entry.tls_version.as_deref(), MAX_TIMELINE_TEXT_CHARS),
            ja3: text(entry.ja3.as_deref(), MAX_TIMELINE_JA_CHARS),
            ja4: text(entry.ja4.as_deref(), MAX_TIMELINE_JA_CHARS),
        }),
        _ => None,
    }
}

/// Apply per-segment string limits and the 64 KiB serialized cap in place.
///
/// Returns the final serialized JSON. Trimming order when over the byte cap:
/// clear `timeline.events` (setting `timeline.truncated`), drop
/// `related_alerts`, then `related.samples`, `evidence.summary`, `response`,
/// `payload`, `compromise`, the tail of `suppressions`, `alert.tags`,
/// `alert.cve`. A final safety shrink of `alert` string fields guarantees the
/// cap for pathological input. Main alert evidence (`alert` + top-level
/// `payload`/`response`/`compromise`) is preserved as long as possible.
pub fn fit_context(context: &mut AlertAiContext) -> Result<String, crate::ai::AiError> {
    truncate_context_strings(context);
    let mut json = serialize_context(context)?;
    if json.len() <= MAX_CONTEXT_BYTES {
        return Ok(json);
    }

    // 1. Clear timeline events but keep its counts/truncated summary.
    if let Some(timeline) = &mut context.timeline
        && !timeline.events.is_empty()
    {
        timeline.events.clear();
        timeline.truncated = true;
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 2. Drop the related-alert evidence segment as a whole.
    if context.related_alerts.take().is_some() {
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 3. Drop related samples.
    if has_any_samples(context) {
        clear_samples(context);
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 4. Drop evidence.summary.
    if let Some(evidence) = &mut context.evidence
        && evidence.summary.take().is_some()
    {
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 5. Drop the response excerpt.
    if context.response.take().is_some() {
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 6. Drop the triggering payload.
    if context.payload.take().is_some() {
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 7. Drop the compromise judgement.
    if context.compromise.take().is_some() {
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 8. Drop suppress tail one at a time.
    while !context.suppressions.is_empty() {
        context.suppressions.pop();
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 9. Drop alert tag/CVE lists.
    if !context.alert.tags.is_empty() {
        context.alert.tags.clear();
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }
    if !context.alert.cve.is_empty() {
        context.alert.cve.clear();
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // Pathological input: shrink the alert fields further until it fits.
    for cap in [256usize, 128, 64, 32, 16, 8, 4, 2, 1, 0] {
        truncate_alert(&mut context.alert, cap);
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }
    Err(crate::ai::AiError::Internal(
        "AI 上下文超过大小上限".to_owned(),
    ))
}

/// Build the bounded payload context from `payload_printable`.
///
/// The string is sanitized with the same routine as raw EVE and then cut to
/// at most [`MAX_PAYLOAD_BYTES`] UTF-8 bytes on a character boundary.
pub(crate) fn payload_context_from_printable(text: &str) -> Option<ContextPayload> {
    payload_context_from_printable_with_limit(text, MAX_PAYLOAD_BYTES)
}

fn payload_context_from_printable_with_limit(
    text: &str,
    max_bytes: usize,
) -> Option<ContextPayload> {
    let sanitized = sanitize_string(text);
    if sanitized.is_empty() {
        return None;
    }
    let (payload_printable, truncated) = truncate_utf8(&sanitized, max_bytes);
    Some(ContextPayload {
        payload_printable,
        truncated,
    })
}

fn truncate_utf8(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_owned(), true)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    text.chars().take(max_chars).collect()
}

fn truncate_string(text: &mut String, max_chars: usize) {
    if text.chars().count() > max_chars {
        *text = text.chars().take(max_chars).collect();
    }
}

fn truncate_option(text: &mut Option<String>, max_chars: usize) {
    if let Some(value) = text {
        truncate_string(value, max_chars);
    }
}

fn truncate_list(items: &mut [String], max_chars: usize) {
    for item in items {
        truncate_string(item, max_chars);
    }
}

fn truncate_alert(alert: &mut ContextAlert, cap: usize) {
    truncate_string(&mut alert.ts, cap);
    truncate_string(&mut alert.src_ip, cap);
    truncate_string(&mut alert.dest_ip, cap);
    truncate_string(&mut alert.proto, cap);
    truncate_string(&mut alert.app_proto, cap);
    truncate_string(&mut alert.signature, cap);
    truncate_option(&mut alert.signature_zh, cap);
    truncate_string(&mut alert.category, cap);
    truncate_option(&mut alert.category_zh, cap);
    truncate_string(&mut alert.action, cap);
    truncate_string(&mut alert.event_type, cap);
    truncate_string(&mut alert.rule_source, cap);
    truncate_string(&mut alert.rule_direction, cap);
    truncate_string(&mut alert.src_country, cap);
    truncate_string(&mut alert.dst_country, cap);
    truncate_string(&mut alert.mitre_tactic_id, cap);
    truncate_string(&mut alert.mitre_tactic_name, cap);
    truncate_string(&mut alert.mitre_technique_id, cap);
    truncate_string(&mut alert.mitre_technique_name, cap);
    alert.tags.truncate(MAX_ALERT_TAGS);
    alert.cve.truncate(MAX_ALERT_CVE);
    truncate_list(&mut alert.tags, cap);
    truncate_list(&mut alert.cve, cap);
    truncate_string(&mut alert.src_asset, cap);
    truncate_string(&mut alert.dst_asset, cap);
    truncate_string(&mut alert.asset_group, cap);
    truncate_string(&mut alert.criticality, cap);
}

fn truncate_sample(sample: &mut ContextRelatedSample, cap: usize) {
    truncate_string(&mut sample.alert_id, cap);
    truncate_string(&mut sample.ts, cap);
    truncate_string(&mut sample.sensor_id, cap);
    truncate_string(&mut sample.signature, cap);
    truncate_option(&mut sample.signature_zh, cap);
    truncate_string(&mut sample.category, cap);
    truncate_option(&mut sample.category_zh, cap);
    truncate_string(&mut sample.src_ip, cap);
    truncate_string(&mut sample.dest_ip, cap);
    truncate_string(&mut sample.proto, cap);
    truncate_string(&mut sample.app_proto, cap);
    truncate_string(&mut sample.action, cap);
    truncate_string(&mut sample.event_type, cap);
    truncate_string(&mut sample.rule_source, cap);
    truncate_option(&mut sample.triage_status, cap);
}

fn truncate_samples(samples: &mut Vec<ContextRelatedSample>, cap: usize) {
    samples.truncate(MAX_SAMPLES_PER_GROUP);
    for sample in samples {
        truncate_sample(sample, cap);
    }
}

fn sanitize_evidence_value(value: &Value, depth: usize) -> Value {
    if depth > MAX_EVIDENCE_DEPTH {
        return Value::String("[truncated]".to_owned());
    }
    match value {
        Value::String(text) => Value::String(truncate_chars(text, MAX_STRING_CHARS)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .take(MAX_EVIDENCE_ARRAY_ITEMS)
                .map(|item| sanitize_evidence_value(item, depth + 1))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .take(MAX_EVIDENCE_OBJECT_KEYS)
                .map(|(key, item)| {
                    (
                        truncate_chars(key, MAX_STRING_CHARS),
                        sanitize_evidence_value(item, depth + 1),
                    )
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn truncate_payload(payload: &mut ContextPayload, max_bytes: usize) {
    let (text, cut) = truncate_utf8(&payload.payload_printable, max_bytes);
    payload.payload_printable = text;
    if cut {
        payload.truncated = true;
    }
}

fn truncate_response(response: &mut ContextResponse, max_bytes: usize) {
    truncate_option(&mut response.content_type, MAX_STRING_CHARS);
    let (text, cut) = truncate_utf8(&response.excerpt, max_bytes);
    response.excerpt = text;
    if cut {
        response.context_truncated = true;
    }
}

fn truncate_compromise(compromise: &mut ContextCompromise) {
    truncate_string(&mut compromise.evidence, MAX_STRING_CHARS);
    let (text, cut) = truncate_utf8(&compromise.evidence_snippet, MAX_COMPROMISE_SNIPPET_BYTES);
    compromise.evidence_snippet = text;
    if cut {
        compromise.evidence_snippet_truncated = true;
    }
}

fn truncate_related_alerts(related: &mut ContextRelatedAlerts) {
    if related.alerts.len() > MAX_RELATED_CONTEXT_ALERTS {
        related.alerts.truncate(MAX_RELATED_CONTEXT_ALERTS);
        related.truncated = true;
    }
    for alert in &mut related.alerts {
        if alert.relations.len() > MAX_RELATED_RELATIONS {
            alert.relations.truncate(MAX_RELATED_RELATIONS);
        }
        truncate_string(&mut alert.alert_id, MAX_STRING_CHARS);
        truncate_string(&mut alert.ts, MAX_STRING_CHARS);
        for relation in &mut alert.relations {
            truncate_string(relation, MAX_STRING_CHARS);
        }
        truncate_string(&mut alert.signature, MAX_STRING_CHARS);
        truncate_option(&mut alert.signature_zh, MAX_STRING_CHARS);
        truncate_string(&mut alert.category, MAX_STRING_CHARS);
        truncate_option(&mut alert.category_zh, MAX_STRING_CHARS);
        truncate_string(&mut alert.action, MAX_STRING_CHARS);
        truncate_string(&mut alert.event_type, MAX_STRING_CHARS);
        truncate_string(&mut alert.rule_source, MAX_STRING_CHARS);
        truncate_string(&mut alert.src_ip, MAX_STRING_CHARS);
        truncate_string(&mut alert.dest_ip, MAX_STRING_CHARS);
        truncate_string(&mut alert.proto, MAX_STRING_CHARS);
        truncate_string(&mut alert.app_proto, MAX_STRING_CHARS);
        truncate_option(&mut alert.triage_status, MAX_STRING_CHARS);
        if let Some(payload) = &mut alert.payload {
            truncate_payload(payload, MAX_RELATED_PAYLOAD_BYTES);
        }
        if let Some(response) = &mut alert.response {
            truncate_response(response, MAX_RELATED_RESPONSE_BYTES);
        }
        if let Some(compromise) = &mut alert.compromise {
            truncate_compromise(compromise);
        }
    }
}

fn truncate_timeline(timeline: &mut ContextTimeline) {
    if timeline.events.len() > MAX_TIMELINE_EVENTS {
        timeline.events.truncate(MAX_TIMELINE_EVENTS);
        timeline.truncated = true;
    }
    for event in &mut timeline.events {
        match event {
            ContextTimelineEvent::Alert {
                ts,
                alert_id,
                signature,
                signature_zh,
                action,
                proto,
                app_proto,
                ..
            } => {
                truncate_string(ts, MAX_STRING_CHARS);
                truncate_option(alert_id, MAX_STRING_CHARS);
                truncate_option(signature, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(signature_zh, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(action, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(proto, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(app_proto, MAX_TIMELINE_TEXT_CHARS);
            }
            ContextTimelineEvent::Flow {
                ts,
                flow_state,
                flow_start,
                flow_end,
                ..
            } => {
                truncate_string(ts, MAX_STRING_CHARS);
                truncate_option(flow_state, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(flow_start, MAX_STRING_CHARS);
                truncate_option(flow_end, MAX_STRING_CHARS);
            }
            ContextTimelineEvent::Dns {
                ts,
                query,
                query_type,
                rcode,
                answers,
            } => {
                truncate_string(ts, MAX_STRING_CHARS);
                truncate_option(query, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(query_type, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(rcode, MAX_TIMELINE_TEXT_CHARS);
                let answers_empty = if let Some(value) = answers.as_mut() {
                    value.truncate(MAX_TIMELINE_ANSWERS);
                    truncate_list(value, MAX_TIMELINE_ANSWER_CHARS);
                    value.is_empty()
                } else {
                    false
                };
                if answers_empty {
                    *answers = None;
                }
            }
            ContextTimelineEvent::Http {
                ts,
                method,
                hostname,
                uri,
                ..
            } => {
                truncate_string(ts, MAX_STRING_CHARS);
                truncate_option(method, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(hostname, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(uri, MAX_TIMELINE_TEXT_CHARS);
            }
            ContextTimelineEvent::Tls {
                ts,
                sni,
                tls_version,
                ja3,
                ja4,
            } => {
                truncate_string(ts, MAX_STRING_CHARS);
                truncate_option(sni, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(tls_version, MAX_TIMELINE_TEXT_CHARS);
                truncate_option(ja3, MAX_TIMELINE_JA_CHARS);
                truncate_option(ja4, MAX_TIMELINE_JA_CHARS);
            }
        }
    }
}

fn truncate_context_strings(context: &mut AlertAiContext) {
    truncate_string(&mut context.now.utc, MAX_STRING_CHARS);
    truncate_string(&mut context.now.beijing, MAX_STRING_CHARS);
    truncate_alert(&mut context.alert, MAX_STRING_CHARS);
    if let Some(payload) = &mut context.payload {
        truncate_payload(payload, MAX_PAYLOAD_BYTES);
    }
    if let Some(response) = &mut context.response {
        truncate_response(response, MAX_RESPONSE_BYTES);
    }
    if let Some(compromise) = &mut context.compromise {
        truncate_compromise(compromise);
    }
    if let Some(related_alerts) = &mut context.related_alerts {
        truncate_related_alerts(related_alerts);
    }
    if let Some(timeline) = &mut context.timeline {
        truncate_timeline(timeline);
    }
    truncate_string(&mut context.triage.status, MAX_STRING_CHARS);
    truncate_option(&mut context.triage.assignee, MAX_STRING_CHARS);
    truncate_option(&mut context.triage.note, MAX_TRIAGE_NOTE_CHARS);
    truncate_option(&mut context.triage.updated_at, MAX_STRING_CHARS);
    truncate_samples(&mut context.related.samples.same_flow, MAX_STRING_CHARS);
    truncate_samples(
        &mut context.related.samples.same_five_tuple,
        MAX_STRING_CHARS,
    );
    truncate_samples(&mut context.related.samples.same_src, MAX_STRING_CHARS);
    truncate_samples(&mut context.related.samples.same_dst, MAX_STRING_CHARS);
    context.suppressions.truncate(MAX_SUPPRESSIONS);
    for suppression in &mut context.suppressions {
        truncate_string(&mut suppression.match_type, MAX_STRING_CHARS);
        truncate_string(&mut suppression.match_value, MAX_STRING_CHARS);
        truncate_option(&mut suppression.expires_at, MAX_STRING_CHARS);
    }
    if let Some(evidence) = &mut context.evidence {
        truncate_string(&mut evidence.kind, MAX_STRING_CHARS);
        if let Some(summary) = &mut evidence.summary {
            *summary = sanitize_evidence_value(summary, 0);
        }
    }
}

fn has_any_samples(context: &AlertAiContext) -> bool {
    !context.related.samples.same_flow.is_empty()
        || !context.related.samples.same_five_tuple.is_empty()
        || !context.related.samples.same_src.is_empty()
        || !context.related.samples.same_dst.is_empty()
}

fn clear_samples(context: &mut AlertAiContext) {
    context.related.samples.same_flow.clear();
    context.related.samples.same_five_tuple.clear();
    context.related.samples.same_src.clear();
    context.related.samples.same_dst.clear();
}

/// Convert the `/related` response into counts plus at most five samples per
/// group; `truncated` is preserved verbatim.
#[must_use]
pub fn related_context(response: AlertRelatedResponse) -> ContextRelated {
    let counts = RelatedCounts {
        same_flow: response.same_flow.len() as u64,
        same_five_tuple: response.same_five_tuple.len() as u64,
        same_src: response.same_src.len() as u64,
        same_dst: response.same_dst.len() as u64,
    };
    let convert = |items: &[AlertItem]| -> Vec<ContextRelatedSample> {
        items
            .iter()
            .take(MAX_SAMPLES_PER_GROUP)
            .map(sample_from_item)
            .collect()
    };
    ContextRelated {
        window_seconds: response.window_seconds,
        counts,
        samples: RelatedSamples {
            same_flow: convert(&response.same_flow),
            same_five_tuple: convert(&response.same_five_tuple),
            same_src: convert(&response.same_src),
            same_dst: convert(&response.same_dst),
        },
        truncated: response.truncated,
    }
}

fn sample_from_item(item: &AlertItem) -> ContextRelatedSample {
    ContextRelatedSample {
        alert_id: item.alert_id.to_string(),
        ts: item.ts.clone(),
        sensor_id: item.sensor_id.clone(),
        signature: item.signature.clone(),
        signature_zh: item.signature_zh.clone(),
        category: item.category.clone(),
        category_zh: item.category_zh.clone(),
        src_ip: item.src_ip.clone(),
        src_port: item.src_port,
        dest_ip: item.dest_ip.clone(),
        dest_port: item.dest_port,
        proto: item.proto.clone(),
        app_proto: item.app_proto.clone(),
        severity: item.severity,
        action: item.action.clone(),
        event_type: item.event_type.clone(),
        rule_source: item.rule_source.clone(),
        triage_status: item.triage_status.clone(),
    }
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct SignatureHistoryRow {
    alerts: u64,
    distinct_sources: u64,
}

async fn fetch_signature_history(
    state: &AppState,
    sensor_id: &str,
    signature_id: u32,
) -> Option<ContextSignatureHistory> {
    let sql = "SELECT count() AS alerts, uniqExact(src_ip) AS distinct_sources \
               FROM alerts WHERE sensor_id = ? AND signature_id = ? \
               AND ts >= now() - INTERVAL 7 DAY";
    let query = bind_all(
        state.store.client().query(sql),
        vec![Bind::Text(sensor_id.to_owned()), Bind::U32(signature_id)],
    );
    match crate::api::timed(state, "failed to query AI signature history", async move {
        query.fetch_one::<SignatureHistoryRow>().await
    })
    .await
    {
        Ok(row) => Some(ContextSignatureHistory {
            window_hours: SIGNATURE_HISTORY_WINDOW_HOURS,
            alerts: row.alerts,
            distinct_sources: row.distinct_sources,
        }),
        Err(err) => {
            warn!(
                target: "sentinel::ai",
                "signature history query failed for AI context: {err}"
            );
            None
        }
    }
}

async fn load_suppressions(
    state: &AppState,
    alert: &AlertItem,
    raw: &str,
    ts: DateTime<Utc>,
) -> Vec<ContextSuppression> {
    let parse_ip = |value: &str| {
        value
            .parse::<IpAddr>()
            .map(canonical_ip)
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    };
    let target = SuppressionTarget {
        ts,
        category: &alert.category,
        signature: &alert.signature,
        signature_id: alert.signature_id,
        tags: &alert.tags,
        mitre_tactic_id: &alert.mitre_tactic_id,
        mitre_tactic_name: &alert.mitre_tactic_name,
        src_ip: parse_ip(&alert.src_ip),
        dst_ip: parse_ip(&alert.dest_ip),
        dest_port: alert.dest_port,
        raw,
    };
    let timezone = state.config.rules.timezone.clone();
    match syslog::matching_suppressions(
        state.auth.pool().clone(),
        &timezone,
        &target,
        MAX_SUPPRESSIONS,
    )
    .await
    {
        Ok(matches) => matches
            .into_iter()
            .map(|rule| ContextSuppression {
                match_type: rule.match_type,
                match_value: rule.match_value,
                expires_at: rule.expires_at,
            })
            .collect(),
        Err(err) => {
            warn!(
                target: "sentinel::ai",
                "suppression lookup failed for AI context: {err}"
            );
            Vec::new()
        }
    }
}

/// Build evidence for behavior/anomaly alerts from sanitized raw JSON.
///
/// `behavior` alerts keep the documented fields from `raw.behavior`;
/// `protocol_anomaly` alerts keep the `raw.anomaly` object; every other rule
/// source returns `None` (ordinary Suricata alerts never include raw EVE).
#[must_use]
pub fn build_evidence(rule_source: &str, raw: &str) -> Option<ContextEvidence> {
    if rule_source != "behavior" && rule_source != "protocol_anomaly" {
        return None;
    }
    let parsed: Value = serde_json::from_str(raw).ok()?;
    let object = match rule_source {
        "behavior" => {
            let source = parsed.get("behavior")?.as_object()?;
            let mut selected = Map::new();
            for key in [
                "model",
                "model_name",
                "confidence",
                "score",
                "summary",
                "window_start",
                "window_end",
                "evidence",
            ] {
                if let Some(value) = source.get(key) {
                    selected.insert(key.to_owned(), sanitize_evidence_value(value, 0));
                }
            }
            selected
        }
        "protocol_anomaly" => parsed
            .get("anomaly")?
            .as_object()?
            .iter()
            .map(|(key, value)| (key.clone(), sanitize_evidence_value(value, 0)))
            .collect(),
        _ => return None,
    };
    if object.is_empty() {
        return None;
    }
    Some(ContextEvidence {
        kind: rule_source.to_owned(),
        summary: Some(Value::Object(object)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_alert() -> AlertItem {
        AlertItem {
            alert_id: 42,
            ts: "2026-12-28T00:00:00.000000Z".to_owned(),
            sensor_id: "sensor-1".to_owned(),
            flow_id: 7,
            community_id: "cid".to_owned(),
            src_ip: "192.0.2.10".to_owned(),
            src_port: 54321,
            dest_ip: "198.51.100.20".to_owned(),
            dest_port: 80,
            proto: "TCP".to_owned(),
            app_proto: "http".to_owned(),
            signature_id: 9001,
            signature: "ET TEST sig".to_owned(),
            signature_zh: Some("测试签名".to_owned()),
            category: "Test".to_owned(),
            category_zh: Some("测试".to_owned()),
            severity: 2,
            action: "allowed".to_owned(),
            event_type: "other".to_owned(),
            rule_source: "et/open".to_owned(),
            rule_direction: "to_server".to_owned(),
            src_country: "CN".to_owned(),
            src_asn: 0,
            dst_country: "US".to_owned(),
            dst_asn: 0,
            mitre_tactic_id: String::new(),
            mitre_tactic_name: String::new(),
            mitre_technique_id: String::new(),
            mitre_technique_name: String::new(),
            tags: vec!["tag".to_owned()],
            cve: vec![],
            src_asset: String::new(),
            dst_asset: String::new(),
            asset_group: String::new(),
            criticality: "medium".to_owned(),
            pcap_ref: String::new(),
            flow_summary: None,
            host_compromised: false,
            triage_status: Some("open".to_owned()),
            assignee_id: None,
            triage_updated_at: None,
            alert_count: None,
        }
    }

    fn sample_context() -> AlertAiContext {
        AlertAiContext {
            now: ContextNow {
                utc: "2026-12-28T00:00:00.000000Z".to_owned(),
                beijing: "2026-12-28 08:00:00".to_owned(),
            },
            alert: context_alert(&sample_alert()),
            payload: None,
            response: None,
            compromise: None,
            triage: ContextTriage {
                status: "open".to_owned(),
                note: None,
                assignee: None,
                updated_at: None,
            },
            related: ContextRelated {
                window_seconds: RELATED_WINDOW_SECONDS,
                counts: RelatedCounts::default(),
                samples: RelatedSamples::default(),
                truncated: false,
            },
            related_alerts: None,
            timeline: None,
            signature_history: Some(ContextSignatureHistory {
                window_hours: SIGNATURE_HISTORY_WINDOW_HOURS,
                alerts: 10,
                distinct_sources: 3,
            }),
            suppressions: Vec::new(),
            evidence: None,
        }
    }

    fn sample_for(group_index: usize, index: usize) -> ContextRelatedSample {
        let mut alert = sample_alert();
        alert.alert_id = (group_index * 100 + index) as u64;
        sample_from_item(&alert)
    }

    #[test]
    fn payload_context_sanitizes_and_truncates_to_configured_limit() {
        let payload = payload_context_from_printable(
            "GET /login?token=secret HTTP/1.1\r\nAuthorization: Bearer abc123\r\n\r\n",
        )
        .expect("payload context");
        assert_eq!(
            payload.payload_printable,
            "GET /login?token=[REDACTED] HTTP/1.1\r\nAuthorization: [REDACTED]\r\n\r\n"
        );
        assert!(!payload.payload_printable.contains("]]"));
        assert!(!payload.payload_printable.contains("secret"));
        assert!(!payload.payload_printable.contains("abc123"));
        assert_eq!(
            sanitize_string(&payload.payload_printable),
            payload.payload_printable,
            "sanitized payload must be idempotent under a second pass"
        );
        assert!(!payload.truncated);
        assert!(payload_context_from_printable("").is_none());

        let long = "中".repeat(MAX_PAYLOAD_BYTES);
        let payload = payload_context_from_printable(&long).expect("long payload");
        assert!(payload.truncated);
        let expected_len = (MAX_PAYLOAD_BYTES / 3) * 3;
        assert_eq!(payload.payload_printable.len(), expected_len);
        assert_eq!(payload.payload_printable.chars().count() * 3, expected_len);
        assert!(!payload.payload_printable.contains("]]"));

        let mut context = sample_context();
        context.payload = payload_context_from_printable(&long);
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["payload"]["truncated"], true);
        assert!(
            value["payload"]["payload_printable"]
                .as_str()
                .unwrap()
                .len()
                <= MAX_PAYLOAD_BYTES
        );
    }

    #[test]
    fn context_without_payload_omits_the_payload_key() {
        let json = fit_context(&mut sample_context()).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(value.get("payload").is_none(), "{value}");
        assert!(value.get("response").is_none(), "{value}");
        assert!(value.get("compromise").is_none(), "{value}");
    }

    fn sample_response_row() -> AlertResponseRow {
        AlertResponseRow {
            http_status: 200,
            content_type: "text/html; charset=utf-8".to_owned(),
            response_length: 42,
            excerpt:
                "HTTP/1.1 200 OK\r\nAuthorization: Bearer resp-secret\r\n\r\nPOST /login?token=resp-token HTTP/1.1\r\npassword=topsecret uid=0(root)"
                    .to_owned(),
            truncated: 0,
        }
    }

    fn sample_compromise_row() -> CompromiseContextRow {
        CompromiseContextRow {
            evidence: "id_root,response,-".to_owned(),
            evidence_snippet:
                "uid=0(root)\nAuthorization: Bearer comp-secret\napi_key=comp-token\npassword=topsecret"
                    .to_owned(),
        }
    }

    #[test]
    fn response_and_compromise_are_sanitized_and_truncated_on_utf8_boundary() {
        let mut row = sample_response_row();
        row.truncated = 1;
        let response = response_context(&row);
        assert_eq!(response.http_status, Some(200));
        assert_eq!(
            response.content_type.as_deref(),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(response.response_length, 42);
        assert!(response.db_truncated);
        assert!(!response.context_truncated);
        assert!(!response.excerpt.contains("resp-secret"), "{response:?}");
        assert!(!response.excerpt.contains("resp-token"), "{response:?}");
        assert!(!response.excerpt.contains("topsecret"), "{response:?}");
        assert!(response.excerpt.contains("Authorization: [REDACTED]"));
        assert!(response.excerpt.contains("password=[REDACTED]"));
        assert!(!response.excerpt.contains("]]"), "{response:?}");
        assert_eq!(
            sanitize_string(&response.excerpt),
            response.excerpt,
            "sanitized response excerpt must be idempotent"
        );

        row.excerpt = "中".repeat(MAX_RESPONSE_BYTES);
        let response = response_context(&row);
        assert!(response.context_truncated);
        let expected_response_len = (MAX_RESPONSE_BYTES / 3) * 3;
        assert_eq!(response.excerpt.len(), expected_response_len);
        assert_eq!(response.excerpt.chars().count() * 3, expected_response_len);
        assert!(!response.excerpt.contains("]]"));

        let mut zero = sample_response_row();
        zero.http_status = 0;
        zero.content_type = String::new();
        let response = response_context(&zero);
        assert!(response.http_status.is_none());
        assert!(response.content_type.is_none());

        let mut snippet_row = sample_compromise_row();
        let compromise = compromise_context(&snippet_row);
        assert!(compromise.host_compromised);
        assert_eq!(compromise.evidence, "id_root,response,-");
        assert!(!compromise.evidence_snippet_truncated);
        assert!(!compromise.evidence_snippet.contains("comp-secret"));
        assert!(!compromise.evidence_snippet.contains("comp-token"));
        assert!(!compromise.evidence_snippet.contains("topsecret"));
        assert!(
            compromise
                .evidence_snippet
                .contains("Authorization: [REDACTED]")
        );
        assert!(compromise.evidence_snippet.contains("password=[REDACTED]"));
        assert!(compromise.evidence_snippet.contains("api_key=[REDACTED]"));

        snippet_row.evidence = "e".repeat(MAX_STRING_CHARS + 10);
        snippet_row.evidence_snippet = "中".repeat(MAX_COMPROMISE_SNIPPET_BYTES);
        let compromise = compromise_context(&snippet_row);
        assert_eq!(compromise.evidence.chars().count(), MAX_STRING_CHARS);
        assert!(compromise.evidence_snippet_truncated);
        let expected_snippet_len = (MAX_COMPROMISE_SNIPPET_BYTES / 3) * 3;
        assert_eq!(compromise.evidence_snippet.len(), expected_snippet_len);

        let mut empty_response_row = sample_response_row();
        empty_response_row.excerpt = String::new();
        let empty_response = response_context(&empty_response_row);
        assert_eq!(empty_response.excerpt, "");
        assert!(!empty_response.context_truncated);
        let empty_compromise = compromise_context(&CompromiseContextRow {
            evidence: String::new(),
            evidence_snippet: String::new(),
        });
        assert_eq!(empty_compromise.evidence, "");
        assert_eq!(empty_compromise.evidence_snippet, "");
        assert!(!empty_compromise.evidence_snippet_truncated);

        let mut context = sample_context();
        context.response = Some(response_context(&sample_response_row()));
        context.compromise = Some(compromise_context(&sample_compromise_row()));
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["response"]["http_status"], 200);
        assert_eq!(
            value["response"]["content_type"],
            "text/html; charset=utf-8"
        );
        assert_eq!(value["response"]["response_length"], 42);
        assert_eq!(value["response"]["db_truncated"], false);
        assert_eq!(value["response"]["context_truncated"], false);
        assert_eq!(value["compromise"]["host_compromised"], true);
        assert_eq!(value["compromise"]["evidence"], "id_root,response,-");
        let mut empty_context = sample_context();
        empty_context.response = Some(empty_response);
        empty_context.compromise = Some(empty_compromise);
        let empty_json = fit_context(&mut empty_context).unwrap();
        let empty_value: Value = serde_json::from_str(&empty_json).unwrap();
        assert_eq!(empty_value["response"]["excerpt"], "");
        assert_eq!(empty_value["compromise"]["evidence"], "");
        assert_eq!(empty_value["compromise"]["evidence_snippet"], "");
        assert!(!json.contains("resp-secret"));
        assert!(!json.contains("resp-token"));
        assert!(!json.contains("topsecret"));
        assert!(!json.contains("comp-secret"));
        assert!(!json.contains("comp-token"));
    }

    fn pad_order_fields(context: &mut AlertAiContext, mut remaining: usize) {
        while remaining > 0 && context.alert.cve.len() < MAX_ALERT_CVE {
            let take = remaining.min(MAX_STRING_CHARS);
            context.alert.cve.push("中".repeat(take));
            remaining -= take;
        }
        while remaining > 0 && context.suppressions.len() < MAX_SUPPRESSIONS {
            let t1 = remaining.min(MAX_STRING_CHARS);
            let s1 = "中".repeat(t1);
            remaining -= t1;
            let t2 = remaining.min(MAX_STRING_CHARS);
            let s2 = "中".repeat(t2);
            remaining -= t2;
            let t3 = remaining.min(MAX_STRING_CHARS);
            let s3 = "中".repeat(t3);
            remaining -= t3;
            context.suppressions.push(ContextSuppression {
                match_type: s1,
                match_value: s2,
                expires_at: (!s3.is_empty()).then_some(s3),
            });
        }
        let mut fill = |target: &mut String| {
            if remaining > 0 {
                let take = remaining.min(MAX_STRING_CHARS);
                *target = "中".repeat(take);
                remaining -= take;
            }
        };
        fill(&mut context.alert.ts);
        fill(&mut context.alert.signature);
        fill(&mut context.alert.category);
        fill(&mut context.alert.action);
        fill(&mut context.alert.event_type);
        fill(&mut context.alert.rule_source);
        fill(&mut context.alert.rule_direction);
        fill(&mut context.alert.src_ip);
        fill(&mut context.alert.dest_ip);
        fill(&mut context.alert.proto);
        fill(&mut context.alert.app_proto);
        fill(&mut context.alert.src_country);
        fill(&mut context.alert.dst_country);
        fill(&mut context.alert.mitre_tactic_id);
        fill(&mut context.alert.mitre_tactic_name);
        fill(&mut context.alert.mitre_technique_id);
        fill(&mut context.alert.mitre_technique_name);
        fill(&mut context.alert.src_asset);
        fill(&mut context.alert.dst_asset);
        fill(&mut context.alert.asset_group);
        fill(&mut context.alert.criticality);
        if let Some(value) = &mut context.alert.signature_zh {
            fill(value);
        }
        if let Some(value) = &mut context.alert.category_zh {
            fill(value);
        }
        fill(&mut context.triage.status);
        if context.triage.assignee.is_none() {
            context.triage.assignee = Some(String::new());
        }
        if let Some(value) = &mut context.triage.assignee {
            fill(value);
        }
        if context.triage.updated_at.is_none() {
            context.triage.updated_at = Some(String::new());
        }
        if let Some(value) = &mut context.triage.updated_at {
            fill(value);
        }
        if remaining > 0 {
            let take = remaining.min(MAX_TRIAGE_NOTE_CHARS);
            context.triage.note = Some("中".repeat(take));
            remaining -= take;
        }
        debug_assert_eq!(remaining, 0, "test padding capacity exhausted");
    }

    fn order_test_context(pad_chars: usize) -> AlertAiContext {
        let mut context = sample_context();
        context.response = Some(response_context(&AlertResponseRow {
            http_status: 200,
            content_type: "text/plain".to_owned(),
            response_length: 4096,
            excerpt: "r".repeat(MAX_RESPONSE_BYTES),
            truncated: 0,
        }));
        context.payload = payload_context_from_printable(&"p".repeat(MAX_PAYLOAD_BYTES));
        context.compromise = Some(compromise_context(&CompromiseContextRow {
            evidence: "id_root,response,-".to_owned(),
            evidence_snippet: "s".repeat(MAX_COMPROMISE_SNIPPET_BYTES),
        }));
        context.suppressions.push(ContextSuppression {
            match_type: "signature".to_owned(),
            match_value: "keep-suppression".to_owned(),
            expires_at: None,
        });
        context.alert.tags = vec!["keep-tag".to_owned()];
        pad_order_fields(&mut context, pad_chars);
        context
    }

    fn find_order_pad(mut predicate: impl FnMut(usize) -> bool) -> usize {
        let mut low = 0usize;
        let mut high = 40_000;
        assert!(
            predicate(high),
            "test padding capacity must exceed the 64 KiB cap"
        );
        while low < high {
            let mid = (low + high) / 2;
            if predicate(mid) {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        low
    }

    #[test]
    fn oversize_context_drops_response_then_payload_then_compromise_in_order() {
        // Stage 1: padding pushes the context over 64 KiB only when response
        // is present; dropping response must fit without touching lower
        // priority payload/compromise/suppressions.
        let pad1 = find_order_pad(|pad| {
            serialize_context(&order_test_context(pad)).unwrap().len() > MAX_CONTEXT_BYTES
        });
        let mut without_response = order_test_context(pad1);
        without_response.response = None;
        assert!(
            serialize_context(&without_response).unwrap().len() <= MAX_CONTEXT_BYTES,
            "stage 1 padding should fit once response is dropped"
        );
        let mut context = order_test_context(pad1);
        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES, "{}", json.len());
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(value.get("response").is_none(), "{value}");
        assert!(value.get("payload").is_some(), "{value}");
        assert!(value.get("compromise").is_some(), "{value}");
        assert_eq!(value["alert"]["tags"], serde_json::json!(["keep-tag"]));
        assert!(!value["suppressions"].as_array().unwrap().is_empty());

        // Stage 2: with response gone, padding pushes over only when payload
        // is present; dropping payload must fit while compromise stays.
        let pad2 = find_order_pad(|pad| {
            let mut context = order_test_context(pad);
            context.response = None;
            serialize_context(&context).unwrap().len() > MAX_CONTEXT_BYTES
        });
        let mut without_payload = order_test_context(pad2);
        without_payload.response = None;
        without_payload.payload = None;
        assert!(
            serialize_context(&without_payload).unwrap().len() <= MAX_CONTEXT_BYTES,
            "stage 2 padding should fit once payload is dropped"
        );
        let mut context = order_test_context(pad2);
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(value.get("response").is_none(), "{value}");
        assert!(value.get("payload").is_none(), "{value}");
        assert!(value.get("compromise").is_some(), "{value}");
        assert_eq!(value["alert"]["tags"], serde_json::json!(["keep-tag"]));
        assert!(!value["suppressions"].as_array().unwrap().is_empty());

        // Stage 3: with response/payload gone, padding pushes over only when
        // compromise is present; all three new segments drop together before
        // suppressions/tags.
        let pad3 = find_order_pad(|pad| {
            let mut context = order_test_context(pad);
            context.response = None;
            context.payload = None;
            serialize_context(&context).unwrap().len() > MAX_CONTEXT_BYTES
        });
        let mut without_compromise = order_test_context(pad3);
        without_compromise.response = None;
        without_compromise.payload = None;
        without_compromise.compromise = None;
        assert!(
            serialize_context(&without_compromise).unwrap().len() <= MAX_CONTEXT_BYTES,
            "stage 3 padding should fit once compromise is dropped"
        );
        let mut context = order_test_context(pad3);
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(value.get("response").is_none(), "{value}");
        assert!(value.get("payload").is_none(), "{value}");
        assert!(value.get("compromise").is_none(), "{value}");
        assert_eq!(value["alert"]["tags"], serde_json::json!(["keep-tag"]));
        assert!(!value["suppressions"].as_array().unwrap().is_empty());
    }

    #[test]
    fn oversize_context_drops_payload_before_tags_and_cve() {
        let mut context = sample_context();
        context.payload = payload_context_from_printable(&"p".repeat(MAX_PAYLOAD_BYTES));
        for _ in 0..MAX_SUPPRESSIONS {
            context.suppressions.push(ContextSuppression {
                match_type: "中".repeat(MAX_STRING_CHARS),
                match_value: "文".repeat(MAX_STRING_CHARS),
                expires_at: Some("值".repeat(MAX_STRING_CHARS)),
            });
        }
        context.suppressions[0].match_value = "head".to_owned();
        context.alert.tags = vec!["keep-tag".to_owned()];
        let base_len = serialize_context(&context).unwrap().len();
        let mut pad = 0usize;
        let mut cve_count = 0usize;
        while base_len + pad * 3 + 200 <= MAX_CONTEXT_BYTES && cve_count < MAX_ALERT_CVE {
            cve_count += 1;
            pad += MAX_STRING_CHARS;
        }
        assert!(cve_count > 0 && cve_count <= MAX_ALERT_CVE);
        for index in 0..cve_count {
            context
                .alert
                .cve
                .push(format!("C{index}{}", "中".repeat(MAX_STRING_CHARS - 4)));
        }
        assert!(serialize_context(&context).unwrap().len() > MAX_CONTEXT_BYTES);
        let mut without_payload = context.clone();
        without_payload.payload = None;
        assert!(
            serialize_context(&without_payload).unwrap().len() <= MAX_CONTEXT_BYTES,
            "test setup should fit once payload is dropped"
        );
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES);
        assert!(
            value.get("payload").is_none(),
            "payload must be dropped before suppressions/tags/cve"
        );
        assert_eq!(value["alert"]["tags"], serde_json::json!(["keep-tag"]));
        assert!(!value["alert"]["cve"].as_array().unwrap().is_empty());
        assert!(
            !value["suppressions"].as_array().unwrap().is_empty(),
            "some suppressions should survive after dropping the payload"
        );
    }

    #[test]
    fn oversize_context_drops_new_segments_before_suppressions_and_tags() {
        let mut context = sample_context();
        context.response = Some(response_context(&AlertResponseRow {
            http_status: 200,
            content_type: "text/plain".to_owned(),
            response_length: 4096,
            excerpt: "r".repeat(MAX_RESPONSE_BYTES),
            truncated: 0,
        }));
        context.payload = payload_context_from_printable(&"p".repeat(MAX_PAYLOAD_BYTES));
        context.compromise = Some(compromise_context(&CompromiseContextRow {
            evidence: "id_root,response,-".to_owned(),
            evidence_snippet: "s".repeat(MAX_COMPROMISE_SNIPPET_BYTES),
        }));
        for _ in 0..MAX_SUPPRESSIONS {
            context.suppressions.push(ContextSuppression {
                match_type: "中".repeat(MAX_STRING_CHARS),
                match_value: "文".repeat(MAX_STRING_CHARS),
                expires_at: Some("值".repeat(MAX_STRING_CHARS)),
            });
        }
        context.suppressions[0].match_value = "head".to_owned();
        context.alert.tags = vec!["keep-tag".to_owned()];
        context.alert.cve = vec!["CVE-KEEP".to_owned()];
        // Pad with cve entries until the context without the three new
        // segments would still exceed 64 KiB, so all three must drop first.
        let mut without_segments = context.clone();
        without_segments.response = None;
        without_segments.payload = None;
        without_segments.compromise = None;
        let mut cve_entries = 1usize; // CVE-KEEP already present
        while serialize_context(&without_segments).unwrap().len() <= MAX_CONTEXT_BYTES {
            assert!(
                cve_entries < MAX_ALERT_CVE,
                "unable to make test context exceed the cap"
            );
            let entry = format!("C{cve_entries}{}", "中".repeat(MAX_STRING_CHARS - 5));
            context.alert.cve.push(entry.clone());
            without_segments.alert.cve.push(entry);
            cve_entries += 1;
        }
        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES, "{}", json.len());
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(
            value.get("response").is_none(),
            "response must be dropped before suppressions/tags/cve"
        );
        assert!(
            value.get("payload").is_none(),
            "payload must be dropped before suppressions/tags/cve"
        );
        assert!(
            value.get("compromise").is_none(),
            "compromise must be dropped before suppressions/tags/cve"
        );
        assert_eq!(value["alert"]["tags"], serde_json::json!(["keep-tag"]));
        assert_eq!(
            value["alert"]["cve"][0], "CVE-KEEP",
            "cve list must survive when suppressions bring the context under the cap"
        );
        let remaining = value["suppressions"].as_array().unwrap();
        assert!(!remaining.is_empty());
        assert_eq!(remaining[0]["match_value"], "head");
    }

    #[test]
    fn fit_context_caps_new_segment_strings_when_constructed_directly() {
        let mut context = sample_context();
        context.response = Some(ContextResponse {
            http_status: Some(500),
            content_type: Some("c".repeat(MAX_STRING_CHARS + 10)),
            response_length: 1,
            excerpt: "中".repeat(MAX_RESPONSE_BYTES),
            db_truncated: false,
            context_truncated: false,
        });
        context.compromise = Some(ContextCompromise {
            host_compromised: true,
            evidence: "证".repeat(MAX_STRING_CHARS + 10),
            evidence_snippet: "据".repeat(MAX_COMPROMISE_SNIPPET_BYTES),
            evidence_snippet_truncated: false,
        });
        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES);
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value["response"]["content_type"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            MAX_STRING_CHARS
        );
        assert_eq!(
            value["response"]["excerpt"].as_str().unwrap().len(),
            (MAX_RESPONSE_BYTES / 3) * 3
        );
        assert_eq!(value["response"]["context_truncated"], true);
        assert_eq!(
            value["compromise"]["evidence"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            MAX_STRING_CHARS
        );
        assert_eq!(
            value["compromise"]["evidence_snippet"]
                .as_str()
                .unwrap()
                .len(),
            (MAX_COMPROMISE_SNIPPET_BYTES / 3) * 3
        );
        assert_eq!(value["compromise"]["evidence_snippet_truncated"], true);
    }

    #[test]
    fn evidence_uses_only_behavior_and_anomaly_fields() {
        let behavior_raw = serde_json::json!({
            "event_type": "behavior",
            "behavior": {
                "model": "beacon",
                "model_name": "周期信标",
                "confidence": 0.85,
                "score": 86,
                "summary": "周期性连接",
                "window_start": "2026-12-27T00:00:00Z",
                "window_end": "2026-12-28T00:00:00Z",
                "evidence": {"connections": 20},
                "internal": "dropped"
            },
            "raw_eve": "should not be copied"
        })
        .to_string();
        let evidence = build_evidence("behavior", &behavior_raw).unwrap();
        assert_eq!(evidence.kind, "behavior");
        let summary = evidence.summary.as_ref().unwrap().as_object().unwrap();
        assert_eq!(summary["model"], "beacon");
        assert_eq!(summary["model_name"], "周期信标");
        assert_eq!(summary["confidence"], 0.85);
        assert_eq!(summary["score"], 86);
        assert_eq!(summary["summary"], "周期性连接");
        assert_eq!(summary["window_start"], "2026-12-27T00:00:00Z");
        assert_eq!(summary["window_end"], "2026-12-28T00:00:00Z");
        assert_eq!(summary["evidence"]["connections"], 20);
        assert!(!summary.contains_key("internal"));
        assert!(!summary.contains_key("raw_eve"));

        let anomaly_raw = serde_json::json!({
            "event_type": "anomaly",
            "anomaly": {
                "type": "applayer",
                "event": "APPLAYER_HTTP_MISMATCH",
                "app_proto": "http",
                "description": "bad response"
            },
            "other": {"x": 1}
        })
        .to_string();
        let evidence = build_evidence("protocol_anomaly", &anomaly_raw).unwrap();
        assert_eq!(evidence.kind, "protocol_anomaly");
        let summary = evidence.summary.as_ref().unwrap().as_object().unwrap();
        assert_eq!(summary["type"], "applayer");
        assert_eq!(summary["event"], "APPLAYER_HTTP_MISMATCH");
        assert!(!summary.contains_key("other"));

        assert!(build_evidence("et/open", &behavior_raw).is_none());
        assert!(build_evidence("behavior", "not json").is_none());
        assert!(build_evidence("behavior", "{}").is_none());
    }

    #[test]
    fn string_caps_apply_to_alert_triage_samples_suppressions_and_evidence() {
        let long = "x".repeat(2000);
        let mut context = sample_context();
        context.alert.signature = long.clone();
        context.alert.signature_zh = Some(long.clone());
        context.alert.tags = vec![long.clone()];
        context.triage.note = Some("n".repeat(1500));
        context.triage.assignee = Some(long.clone());
        context.related.samples.same_flow = vec![sample_for(0, 0)];
        context.related.samples.same_flow[0].signature = long.clone();
        context.related.samples.same_flow[0].signature_zh = Some(long.clone());
        context.suppressions = vec![ContextSuppression {
            match_type: "signature".to_owned(),
            match_value: long.clone(),
            expires_at: Some(long.clone()),
        }];
        context.evidence = Some(ContextEvidence {
            kind: "behavior".to_owned(),
            summary: Some(serde_json::json!({"summary": long.clone()})),
        });

        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES);
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value["alert"]["signature"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            MAX_STRING_CHARS
        );
        assert_eq!(
            value["alert"]["signature_zh"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            MAX_STRING_CHARS
        );
        assert_eq!(
            value["triage"]["note"].as_str().unwrap().chars().count(),
            MAX_TRIAGE_NOTE_CHARS
        );
        assert_eq!(
            value["related"]["samples"]["same_flow"][0]["signature"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            MAX_STRING_CHARS
        );
        assert_eq!(
            value["suppressions"][0]["match_value"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            MAX_STRING_CHARS
        );
        assert_eq!(
            value["evidence"]["summary"]["summary"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            MAX_STRING_CHARS
        );
        assert_eq!(value["now"]["utc"].as_str().unwrap(), context.now.utc);
        assert_eq!(
            value["related"]["window_seconds"].as_u64(),
            Some(u64::from(RELATED_WINDOW_SECONDS))
        );
        assert_eq!(
            value["signature_history"]["window_hours"].as_u64(),
            Some(u64::from(SIGNATURE_HISTORY_WINDOW_HOURS))
        );
    }

    #[test]
    fn related_counts_samples_and_truncated_flag() {
        let alert = sample_alert();
        let items: Vec<AlertItem> = (0..8)
            .map(|index| {
                let mut item = alert.clone();
                item.alert_id = 1000 + index;
                item
            })
            .collect();
        let response = AlertRelatedResponse {
            base: alert,
            window_seconds: RELATED_WINDOW_SECONDS,
            same_flow: items.clone(),
            same_five_tuple: items[..3].to_vec(),
            same_src: Vec::new(),
            same_dst: vec![items[0].clone()],
            truncated: true,
        };
        let related = related_context(response);
        assert_eq!(related.counts.same_flow, 8);
        assert_eq!(related.counts.same_five_tuple, 3);
        assert_eq!(related.counts.same_src, 0);
        assert_eq!(related.counts.same_dst, 1);
        assert_eq!(related.samples.same_flow.len(), MAX_SAMPLES_PER_GROUP);
        assert_eq!(related.samples.same_five_tuple.len(), 3);
        assert!(related.truncated);
        assert_eq!(related.samples.same_flow[0].alert_id, "1000".to_owned());
    }

    #[test]
    fn oversize_context_drops_samples_first() {
        let mut context = sample_context();
        // 20 samples each with several max-length segments exceed 64 KiB,
        // while the rest of the context is small.
        let fill = |group_index: usize| -> Vec<ContextRelatedSample> {
            (0..5)
                .map(|index| {
                    let mut sample = sample_for(group_index, index);
                    sample.signature = "s".repeat(MAX_STRING_CHARS);
                    sample.signature_zh = Some("中".repeat(MAX_STRING_CHARS));
                    sample.category = "c".repeat(MAX_STRING_CHARS);
                    sample.category_zh = Some("类".repeat(MAX_STRING_CHARS));
                    sample.action = "a".repeat(MAX_STRING_CHARS);
                    sample.event_type = "e".repeat(MAX_STRING_CHARS);
                    sample
                })
                .collect()
        };
        context.related.samples.same_flow = fill(0);
        context.related.samples.same_five_tuple = fill(1);
        context.related.samples.same_src = fill(2);
        context.related.samples.same_dst = fill(3);
        context.evidence = Some(ContextEvidence {
            kind: "behavior".to_owned(),
            summary: Some(serde_json::json!({"summary": "keep-me"})),
        });
        context.suppressions.push(ContextSuppression {
            match_type: "signature".to_owned(),
            match_value: "9001".to_owned(),
            expires_at: None,
        });

        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES);
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(
            value["related"]["samples"]["same_flow"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            value["related"]["samples"]["same_dst"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(value["related"]["counts"]["same_flow"], 0);
        assert_eq!(value["evidence"]["summary"]["summary"], "keep-me");
        assert_eq!(value["suppressions"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn oversize_context_drops_evidence_summary_before_suppressions() {
        let mut context = sample_context();
        let mut object = Map::new();
        for index in 0..60 {
            object.insert(
                format!("key{index}"),
                Value::String("证".repeat(MAX_STRING_CHARS)),
            );
        }
        context.evidence = Some(ContextEvidence {
            kind: "behavior".to_owned(),
            summary: Some(Value::Object(object)),
        });
        context.suppressions.push(ContextSuppression {
            match_type: "signature".to_owned(),
            match_value: "9001".to_owned(),
            expires_at: None,
        });
        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES);
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(value["evidence"].get("summary").is_none(), "{value}");
        assert_eq!(value["suppressions"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn context_projection_and_triage_shape_stay_bounded() {
        let mut context = sample_context();
        context.triage.assignee = Some("alice".to_owned());
        context.alert.tags = (0..40).map(|i| format!("tag-{i}")).collect();
        context.alert.cve = (0..80).map(|i| format!("CVE-{i}")).collect();
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        let alert = value["alert"].as_object().unwrap();
        let expected_alert_signature: Vec<&str> = vec![
            "ts",
            "signature_id",
            "signature",
            "signature_zh",
            "category",
            "category_zh",
            "severity",
            "action",
            "event_type",
            "rule_source",
            "rule_direction",
            "src_ip",
            "src_port",
            "dest_ip",
            "dest_port",
            "proto",
            "app_proto",
            "src_country",
            "src_asn",
            "dst_country",
            "dst_asn",
            "mitre_tactic_id",
            "mitre_tactic_name",
            "mitre_technique_id",
            "mitre_technique_name",
            "tags",
            "cve",
            "src_asset",
            "dst_asset",
            "asset_group",
            "criticality",
        ];
        for key in expected_alert_signature {
            assert!(alert.contains_key(key), "missing alert.{key}");
        }
        for forbidden in [
            "alert_id",
            "flow_id",
            "community_id",
            "pcap_ref",
            "triage_status",
            "assignee_id",
            "triage_updated_at",
            "sensor_id",
            "alert_count",
        ] {
            assert!(
                !alert.contains_key(forbidden),
                "unexpected alert.{forbidden}"
            );
        }
        let triage = value["triage"].as_object().unwrap();
        let mut keys: Vec<&str> = triage.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["assignee", "note", "status", "updated_at"]);
        assert_eq!(triage["assignee"], "alice");
        assert_eq!(
            value["alert"]["tags"].as_array().unwrap().len(),
            MAX_ALERT_TAGS
        );
        assert_eq!(
            value["alert"]["cve"].as_array().unwrap().len(),
            MAX_ALERT_CVE
        );
        assert_eq!(value["now"]["beijing"], "2026-12-28 08:00:00");
    }

    #[test]
    fn oversize_context_drops_alert_tags_and_cve_with_multibyte_content() {
        let mut context = sample_context();
        context.alert.tags = (0..MAX_ALERT_TAGS)
            .map(|i| format!("标{i}{}", "中".repeat(MAX_STRING_CHARS)))
            .collect();
        context.alert.cve = (0..MAX_ALERT_CVE)
            .map(|i| format!("C{i}{}", "文".repeat(MAX_STRING_CHARS)))
            .collect();
        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES, "{}", json.len());
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(
            value["alert"]["tags"].as_array().unwrap().is_empty(),
            "tags should be dropped before cve when still over 64 KiB"
        );
        assert!(
            value["alert"]["cve"].as_array().unwrap().is_empty(),
            "cve should be dropped after tags when still over 64 KiB"
        );
    }

    #[test]
    fn oversize_context_drops_suppressions_from_tail() {
        let mut context = sample_context();
        for _ in 0..MAX_SUPPRESSIONS {
            context.suppressions.push(ContextSuppression {
                match_type: "中".repeat(MAX_STRING_CHARS),
                match_value: "文".repeat(MAX_STRING_CHARS),
                expires_at: Some("值".repeat(MAX_STRING_CHARS)),
            });
        }
        // Keep a marker at the head to prove a prefix survives.
        context.suppressions[0].match_value = "head".to_owned();
        // Add just enough cve padding that the context exceeds 64 KiB but
        // still fits after dropping some suppressions.
        let mut cve_count = 0usize;
        while serialize_context(&context).unwrap().len() <= MAX_CONTEXT_BYTES {
            assert!(
                cve_count < MAX_ALERT_CVE,
                "unable to make test context exceed the cap"
            );
            context
                .alert
                .cve
                .push(format!("C{cve_count}{}", "中".repeat(MAX_STRING_CHARS - 4)));
            cve_count += 1;
        }
        let mut without_suppressions = context.clone();
        without_suppressions.suppressions.clear();
        assert!(
            serialize_context(&without_suppressions).unwrap().len() <= MAX_CONTEXT_BYTES,
            "test setup should fit after dropping suppressions"
        );
        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES);
        let value: Value = serde_json::from_str(&json).unwrap();
        let remaining = value["suppressions"].as_array().unwrap();
        assert!(!remaining.is_empty());
        assert!(remaining.len() < MAX_SUPPRESSIONS);
        assert_eq!(remaining[0]["match_value"], "head");
    }

    fn timeline_entry(kind: &str, ts: &str) -> TimelineEntry {
        TimelineEntry {
            ts: ts.to_owned(),
            kind: kind.to_owned(),
            flow_id: 7,
            summary: String::new(),
            alert_id: None,
            severity: None,
            pcap_ref: None,
            signature: None,
            signature_zh: None,
            category: None,
            action: None,
            proto: None,
            app_proto: None,
            flow_state: None,
            bytes_toserver: None,
            bytes_toclient: None,
            packets_toserver: None,
            packets_toclient: None,
            flow_start: None,
            flow_end: None,
            query: None,
            query_type: None,
            rcode: None,
            answers: None,
            method: None,
            hostname: None,
            uri: None,
            status: None,
            request_body_len: None,
            response_body_len: None,
            sni: None,
            tls_version: None,
            ja3: None,
            ja4: None,
        }
    }

    fn related_item(alert_id: u64) -> AlertItem {
        let mut item = sample_alert();
        item.alert_id = alert_id;
        item
    }

    #[test]
    fn related_alert_candidates_dedupe_priority_and_cap() {
        let base = sample_alert();
        let items: Vec<AlertItem> = (2..=20).map(related_item).collect();
        // Newest-first order inside each group is represented by vector order.
        let response = AlertRelatedResponse {
            base: base.clone(),
            window_seconds: RELATED_WINDOW_SECONDS,
            same_flow: vec![base.clone(), items[0].clone(), items[1].clone()],
            same_five_tuple: vec![items[1].clone(), items[2].clone()],
            same_src: items[2..].to_vec(),
            same_dst: vec![items[0].clone(), items[3].clone()],
            truncated: false,
        };
        let (selected, total) = related_alert_candidates(&response);
        assert_eq!(total, items.len());
        assert_eq!(selected.len(), MAX_RELATED_CONTEXT_ALERTS);
        assert_eq!(selected[0].item.alert_id, 2);
        assert_eq!(selected[0].relations, vec!["same_flow", "same_dst"]);
        assert_eq!(selected[1].item.alert_id, 3);
        assert_eq!(selected[1].relations, vec!["same_flow", "same_five_tuple"]);
        assert_eq!(selected[2].item.alert_id, 4);
        assert_eq!(selected[2].relations, vec!["same_five_tuple", "same_src"]);
        assert_eq!(selected[3].item.alert_id, 5);
        assert_eq!(selected[3].relations, vec!["same_src", "same_dst"]);
        assert!(
            selected
                .iter()
                .all(|candidate| candidate.item.alert_id != base.alert_id)
        );
    }

    #[test]
    fn related_alert_context_sanitizes_bounds_and_omits_missing_evidence() {
        let mut item = related_item(99);
        item.signature =
            "ET TEST\r\nAuthorization: Bearer rel-secret\r\nX-Api-Key: rel-token".to_owned();
        item.triage_status = Some("open".to_owned());
        item.host_compromised = true;
        let candidate = RelatedAlertCandidate {
            item,
            relations: vec!["same_src", "same_dst"],
        };
        let long_payload = "中".repeat(MAX_RELATED_PAYLOAD_BYTES + 100);
        let long_response = "中".repeat(MAX_RELATED_RESPONSE_BYTES + 100);
        let long_snippet = "中".repeat(MAX_COMPROMISE_SNIPPET_BYTES + 100);
        let evidence = RelatedAlertEvidence {
            payload: payload_context_from_printable_with_limit(
                &long_payload,
                MAX_RELATED_PAYLOAD_BYTES,
            ),
            response: Some(response_context_with_limit(
                &AlertResponseRow {
                    http_status: 200,
                    content_type: "text/plain".to_owned(),
                    response_length: 2048,
                    excerpt: long_response,
                    truncated: 1,
                },
                MAX_RELATED_RESPONSE_BYTES,
            )),
            compromise: Some(compromise_context(&CompromiseContextRow {
                evidence: "id_root,response,-".to_owned(),
                evidence_snippet: long_snippet,
            })),
        };
        let alert = related_alert_context(&candidate, evidence);
        assert_eq!(alert.alert_id, "99");
        assert_eq!(
            alert.relations,
            vec!["same_src".to_owned(), "same_dst".to_owned()]
        );
        assert!(alert.signature.contains("[REDACTED]"));
        assert!(!alert.signature.contains("rel-secret"));
        assert!(!alert.signature.contains("rel-token"));
        let payload = alert.payload.as_ref().unwrap();
        assert!(payload.truncated);
        assert_eq!(
            payload.payload_printable.len(),
            (MAX_RELATED_PAYLOAD_BYTES / 3) * 3
        );
        let response = alert.response.as_ref().unwrap();
        assert!(response.context_truncated);
        assert_eq!(response.excerpt.len(), (MAX_RELATED_RESPONSE_BYTES / 3) * 3);
        let compromise = alert.compromise.as_ref().unwrap();
        assert!(compromise.evidence_snippet_truncated);
        assert_eq!(
            compromise.evidence_snippet.len(),
            (MAX_COMPROMISE_SNIPPET_BYTES / 3) * 3
        );

        let mut context = sample_context();
        context.related_alerts = Some(ContextRelatedAlerts {
            total: 2,
            truncated: true,
            alerts: vec![alert],
        });
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["related_alerts"]["total"], 2);
        assert_eq!(value["related_alerts"]["truncated"], true);
        assert!(value["related_alerts"]["alerts"][0]["payload"].is_object());
        assert!(value["related_alerts"]["alerts"][0]["response"].is_object());
        assert!(value["related_alerts"]["alerts"][0]["compromise"].is_object());
        assert!(!json.contains("rel-secret"));

        // Missing evidence keys are omitted.
        let bare_candidate = RelatedAlertCandidate {
            item: related_item(100),
            relations: vec!["same_dst"],
        };
        let bare = related_alert_context(&bare_candidate, RelatedAlertEvidence::default());
        let mut context = sample_context();
        context.related_alerts = Some(ContextRelatedAlerts {
            total: 1,
            truncated: false,
            alerts: vec![bare],
        });
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        let first = &value["related_alerts"]["alerts"][0];
        assert!(first.get("payload").is_none(), "{first}");
        assert!(first.get("response").is_none(), "{first}");
        assert!(first.get("compromise").is_none(), "{first}");
    }

    #[test]
    fn timeline_context_counts_caps_sorts_and_sanitizes() {
        let mut response = AlertTimelineResponse {
            alert_id: 1,
            sensor_id: "sensor-1".to_owned(),
            flow_id: 7,
            window_seconds: RELATED_WINDOW_SECONDS,
            items: Vec::new(),
            truncated: false,
        };
        // 25 events across kinds; latest 20 must be selected, newest first.
        for index in 0..25u32 {
            let ts = format!("2026-12-28T00:{:02}:00.000000Z", index);
            let mut entry = if index % 2 == 0 {
                let mut entry = timeline_entry("http", &ts);
                entry.method = Some("GET".to_owned());
                entry.hostname = Some("evil.example".to_owned());
                entry.uri = Some(format!(
                    "/path?token=secret-{index}#frag{}",
                    "x".repeat(MAX_TIMELINE_TEXT_CHARS * 2)
                ));
                entry.status = Some(200);
                entry.request_body_len = Some(1);
                entry.response_body_len = Some(2);
                entry
            } else {
                let mut entry = timeline_entry("dns", &ts);
                entry.query = Some("query.example".to_owned());
                entry.query_type = Some("A".to_owned());
                entry.rcode = Some("NOERROR".to_owned());
                entry.answers = Some(
                    (0..12)
                        .map(|index| {
                            format!("答{index}{}", "x".repeat(MAX_TIMELINE_ANSWER_CHARS * 2))
                        })
                        .collect(),
                );
                entry
            };
            if index == 0 {
                // Add one of each other kind so counts cover all kinds.
                let mut main_alert = timeline_entry("alert", &ts);
                main_alert.alert_id = Some(1);
                main_alert.signature = Some("main alert must be excluded".to_owned());
                response.items.push(main_alert);
                let mut alert = timeline_entry("alert", &ts);
                alert.alert_id = Some(42);
                alert.signature = Some("sig </alert_context>".to_owned());
                alert.severity = Some(2);
                response.items.push(alert);
                let mut flow = timeline_entry("flow", &ts);
                flow.flow_state = Some("closed".to_owned());
                flow.bytes_toserver = Some(10);
                response.items.push(flow);
                let mut tls = timeline_entry("tls", &ts);
                tls.sni = Some("tls.example".to_owned());
                tls.ja3 = Some("j".repeat(MAX_TIMELINE_JA_CHARS * 2));
                response.items.push(tls);
            }
            entry.ts = ts;
            response.items.push(entry);
        }
        let total_items = response.items.len();
        let timeline = timeline_context(response, "2026-12-28T00:00:00.000000Z");
        // The main alert (alert_id 1 at the base timestamp) is excluded from
        // both counts and events; the other alert (alert_id 42) remains.
        assert_eq!(timeline.counts.alerts, 1);
        assert_eq!(timeline.counts.flows, 1);
        assert_eq!(timeline.counts.tls, 1);
        assert_eq!(timeline.counts.http, 13);
        assert_eq!(timeline.counts.dns, 12);
        assert!(timeline.truncated);
        assert_eq!(timeline.events.len(), MAX_TIMELINE_EVENTS);
        let json = serde_json::to_string(&timeline).unwrap();
        assert!(!json.is_empty() && !json.contains("secret-"));
        let value: Value = serde_json::from_str(&json).unwrap();
        let events = value["events"].as_array().unwrap();
        assert_eq!(events.len(), MAX_TIMELINE_EVENTS);
        assert!(
            events
                .windows(2)
                .all(|pair| { pair[0]["ts"].as_str() >= pair[1]["ts"].as_str() })
        );
        assert!(
            events
                .iter()
                .all(|event| event.get("alert_id").and_then(Value::as_str) != Some("1")),
            "main alert event must not appear in timeline events: {json}"
        );
        for event in events {
            if let Some(uri) = event["uri"].as_str() {
                assert!(uri.chars().count() <= MAX_TIMELINE_TEXT_CHARS);
                assert!(!uri.contains("secret-"));
            }
            if let Some(answers) = event["answers"].as_array() {
                assert!(answers.len() <= MAX_TIMELINE_ANSWERS);
                assert!(
                    answers
                        .iter()
                        .all(|answer| answer.as_str().unwrap().chars().count()
                            <= MAX_TIMELINE_ANSWER_CHARS)
                );
            }
        }
        assert!(total_items > MAX_TIMELINE_EVENTS);
        assert!(!has_timeline(0));
        assert!(has_timeline(7));
    }

    #[test]
    fn fit_context_clears_timeline_events_then_drops_related_alerts_before_main_evidence() {
        let mut context = sample_context();
        context.response = Some(response_context(&sample_response_row()));
        context.payload = payload_context_from_printable("payload-evidence");
        context.compromise = Some(compromise_context(&sample_compromise_row()));
        // Large timeline: long DNS answers make events exceed 64 KiB alone.
        let mut timeline = ContextTimeline {
            window_seconds: RELATED_WINDOW_SECONDS,
            counts: TimelineCounts {
                dns: 20,
                ..TimelineCounts::default()
            },
            truncated: false,
            events: Vec::new(),
        };
        for index in 0..20u32 {
            timeline.events.push(ContextTimelineEvent::Dns {
                ts: format!("2026-12-28T00:{:02}:00.000000Z", index),
                query: Some("中".repeat(MAX_TIMELINE_TEXT_CHARS)),
                query_type: Some("中".repeat(MAX_TIMELINE_TEXT_CHARS)),
                rcode: Some("中".repeat(MAX_TIMELINE_TEXT_CHARS)),
                answers: Some(
                    (0..MAX_TIMELINE_ANSWERS)
                        .map(|_| "中".repeat(MAX_TIMELINE_ANSWER_CHARS))
                        .collect(),
                ),
            });
        }
        context.timeline = Some(timeline);
        context.related_alerts = Some(ContextRelatedAlerts {
            total: 1,
            truncated: false,
            alerts: vec![related_alert_context(
                &RelatedAlertCandidate {
                    item: related_item(99),
                    relations: vec!["same_src"],
                },
                RelatedAlertEvidence::default(),
            )],
        });
        assert!(serialize_context(&context).unwrap().len() > MAX_CONTEXT_BYTES);
        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES);
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["timeline"]["events"].as_array().unwrap().len(), 0);
        assert_eq!(value["timeline"]["truncated"], true);
        assert_eq!(value["timeline"]["counts"]["dns"], 20);
        assert!(
            value.get("related_alerts").is_some(),
            "related_alerts should survive once timeline events alone fit"
        );
        assert!(value.get("response").is_some());
        assert!(value.get("payload").is_some());
        assert!(value.get("compromise").is_some());

        // Now make related_alerts alone exceed 64 KiB; it is dropped before
        // main alert evidence.
        let mut context = sample_context();
        context.response = Some(response_context(&sample_response_row()));
        context.payload = payload_context_from_printable("payload-evidence");
        context.compromise = Some(compromise_context(&sample_compromise_row()));
        let mut big_alert = related_alert_context(
            &RelatedAlertCandidate {
                item: related_item(99),
                relations: vec!["same_src", "same_dst"],
            },
            RelatedAlertEvidence {
                payload: payload_context_from_printable_with_limit(
                    &"中".repeat(MAX_RELATED_PAYLOAD_BYTES),
                    MAX_RELATED_PAYLOAD_BYTES,
                ),
                response: Some(response_context_with_limit(
                    &AlertResponseRow {
                        http_status: 200,
                        content_type: "text/plain".to_owned(),
                        response_length: 4096,
                        excerpt: "中".repeat(MAX_RELATED_RESPONSE_BYTES),
                        truncated: 0,
                    },
                    MAX_RELATED_RESPONSE_BYTES,
                )),
                compromise: Some(compromise_context(&CompromiseContextRow {
                    evidence: "id_root,response,-".to_owned(),
                    evidence_snippet: "中".repeat(MAX_COMPROMISE_SNIPPET_BYTES),
                })),
            },
        );
        // Related evidence caps are small per alert; use max-length metadata
        // fields so the 12-alert segment exceeds 64 KiB on its own.
        big_alert.signature = "中".repeat(MAX_STRING_CHARS);
        big_alert.category = "中".repeat(MAX_STRING_CHARS);
        big_alert.action = "中".repeat(MAX_STRING_CHARS);
        big_alert.event_type = "中".repeat(MAX_STRING_CHARS);
        context.related_alerts = Some(ContextRelatedAlerts {
            total: MAX_RELATED_CONTEXT_ALERTS,
            truncated: false,
            alerts: vec![big_alert; MAX_RELATED_CONTEXT_ALERTS],
        });
        assert!(serialize_context(&context).unwrap().len() > MAX_CONTEXT_BYTES);
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(value.get("related_alerts").is_none(), "{value}");
        assert!(value.get("response").is_some());
        assert!(value.get("payload").is_some());
        assert!(value.get("compromise").is_some());
        assert!(json.len() <= MAX_CONTEXT_BYTES);
    }

    #[test]
    fn context_omits_main_alert_id_and_related_sensor_id() {
        let mut base = sample_alert();
        base.alert_id = 987_654_321;
        let mut context = sample_context();
        context.alert = context_alert(&base);

        let base_ts = "2026-12-28T00:00:00.000000Z";
        let mut main_entry = timeline_entry("alert", base_ts);
        main_entry.alert_id = Some(987_654_321);
        main_entry.signature = Some("MAIN_ALERT_SIGNATURE".to_owned());
        let mut other_entry = timeline_entry("alert", "2026-12-27T23:59:00.000000Z");
        other_entry.alert_id = Some(555_555_555);
        other_entry.signature = Some("OTHER_ALERT_SIGNATURE".to_owned());
        let response = AlertTimelineResponse {
            alert_id: 987_654_321,
            sensor_id: "sensor-hide".to_owned(),
            flow_id: 7,
            window_seconds: RELATED_WINDOW_SECONDS,
            items: vec![main_entry, other_entry],
            truncated: false,
        };
        context.timeline = Some(timeline_context(response, base_ts));

        let mut item = related_item(123_456_789);
        item.sensor_id = "sensor-hide".to_owned();
        context.related_alerts = Some(ContextRelatedAlerts {
            total: 1,
            truncated: false,
            alerts: vec![related_alert_context(
                &RelatedAlertCandidate {
                    item,
                    relations: vec!["same_src"],
                },
                RelatedAlertEvidence::default(),
            )],
        });

        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(!json.contains("987654321"), "main alert id leaked: {json}");
        assert!(!json.contains("sensor-hide"), "sensor_id leaked: {json}");
        assert!(
            json.contains("123456789"),
            "related alert id missing: {json}"
        );
        assert!(json.contains("555555555"), "other alert id missing: {json}");
        assert_eq!(value["timeline"]["counts"]["alerts"], 1);
        let related = value["related_alerts"]["alerts"][0].as_object().unwrap();
        assert!(related.get("sensor_id").is_none(), "{related:?}");
        assert!(value["alert"].get("alert_id").is_none(), "{value}");
        assert!(value["alert"].get("sensor_id").is_none(), "{value}");
    }

    #[test]
    fn fit_context_caps_related_and_timeline_cardinality() {
        let mut context = sample_context();
        let mut related_alert = related_alert_context(
            &RelatedAlertCandidate {
                item: related_item(99),
                relations: vec![
                    "same_flow",
                    "same_five_tuple",
                    "same_src",
                    "same_dst",
                    "extra_one",
                    "extra_two",
                ],
            },
            RelatedAlertEvidence::default(),
        );
        related_alert.relations = vec![
            "same_flow".to_owned(),
            "same_five_tuple".to_owned(),
            "same_src".to_owned(),
            "same_dst".to_owned(),
            "extra_one".to_owned(),
            "extra_two".to_owned(),
        ];
        context.related_alerts = Some(ContextRelatedAlerts {
            total: 20,
            truncated: false,
            alerts: vec![related_alert; 20],
        });
        let events: Vec<ContextTimelineEvent> = (0..30u32)
            .map(|index| ContextTimelineEvent::Http {
                ts: format!("2026-12-28T00:{:02}:00.000000Z", index),
                method: Some("GET".to_owned()),
                hostname: Some("example.test".to_owned()),
                uri: Some(format!("/{index}")),
                status: Some(200),
                request_body_len: Some(0),
                response_body_len: Some(0),
            })
            .collect();
        context.timeline = Some(ContextTimeline {
            window_seconds: RELATED_WINDOW_SECONDS,
            counts: TimelineCounts {
                http: 30,
                ..TimelineCounts::default()
            },
            truncated: false,
            events,
        });
        context.related.samples.same_flow = (0..20).map(|index| sample_for(1, index)).collect();
        context.suppressions = (0..20)
            .map(|index| ContextSuppression {
                match_type: "signature".to_owned(),
                match_value: index.to_string(),
                expires_at: None,
            })
            .collect();

        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        let alerts = value["related_alerts"]["alerts"].as_array().unwrap();
        assert_eq!(alerts.len(), MAX_RELATED_CONTEXT_ALERTS);
        assert_eq!(value["related_alerts"]["truncated"], true);
        assert!(
            alerts
                .iter()
                .all(|alert| alert["relations"].as_array().unwrap().len() <= MAX_RELATED_RELATIONS),
            "{alerts:?}"
        );
        let timeline = &value["timeline"];
        assert_eq!(
            timeline["events"].as_array().unwrap().len(),
            MAX_TIMELINE_EVENTS
        );
        assert_eq!(timeline["truncated"], true);
        assert_eq!(
            value["related"]["samples"]["same_flow"]
                .as_array()
                .unwrap()
                .len(),
            MAX_SAMPLES_PER_GROUP
        );
        assert_eq!(
            value["suppressions"].as_array().unwrap().len(),
            MAX_SUPPRESSIONS
        );
        assert!(json.len() <= MAX_CONTEXT_BYTES);
    }
}
