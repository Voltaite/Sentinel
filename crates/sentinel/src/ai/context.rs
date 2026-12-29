//! Bounded JSON context assembly for alert detail AI analysis.
//!
//! Everything in this context is data: alert fields keep their Chinese labels,
//! related samples are capped, suppressions and signature history are bounded,
//! and raw EVE is never included. Ordinary Suricata alerts may include only the
//! sanitized, size-bounded `payload_printable` (never the raw EVE line or the
//! Base64 `payload`); alerts with a persisted response excerpt or host-compromise
//! judgement also include bounded, sanitized `response` and `compromise`
//! segments (never the raw response archive or PCAP); behavior/anomaly alerts
//! keep their bounded evidence summary.
//!
//! Size limits:
//! - every string segment is at most [`MAX_STRING_CHARS`] characters, except
//!   `triage.note` (at most [`MAX_TRIAGE_NOTE_CHARS`]), `payload`
//!   (at most [`MAX_PAYLOAD_BYTES`] bytes), `response.excerpt` (at most
//!   [`MAX_RESPONSE_BYTES`] bytes) and `compromise.evidence_snippet` (at most
//!   [`MAX_COMPROMISE_SNIPPET_BYTES`] bytes);
//! - at most [`MAX_SAMPLES_PER_GROUP`] samples per related group;
//! - at most [`MAX_SUPPRESSIONS`] matching suppressions;
//! - serialized JSON is at most [`MAX_CONTEXT_BYTES`] bytes. When over the
//!   limit the builder drops `samples`, then `evidence.summary`, then
//!   `response`, then `payload`, then `compromise`, then the tail of
//!   `suppressions`, then `alert.tags` and `alert.cve`.

use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tracing::warn;

use crate::api::alerts::{
    self, AlertItem, AlertRelatedResponse, AlertResponseRow, AlertRow, fetch_alert,
    fetch_alert_raw, read_alert_state, sanitize_raw_eve, sanitize_string,
};
use crate::api::{ApiError, Bind, bind_all, rfc3339};
use crate::enrich::asset::canonical_ip;
use crate::server::AppState;
use crate::syslog::{self, SuppressionTarget};

/// Correlation window for `related`, fixed at one hour.
pub const RELATED_WINDOW_SECONDS: u32 = 3600;
/// Signature history window, fixed at seven days.
pub const SIGNATURE_HISTORY_WINDOW_HOURS: u32 = 168;
/// Maximum related samples preserved per group.
pub const MAX_SAMPLES_PER_GROUP: usize = 5;
/// Maximum matching suppressions returned.
pub const MAX_SUPPRESSIONS: usize = 10;
/// Maximum characters per context string segment.
pub const MAX_STRING_CHARS: usize = 512;
/// Maximum characters for `triage.note`.
pub const MAX_TRIAGE_NOTE_CHARS: usize = 1024;
/// Maximum serialized UTF-8 bytes of the whole context JSON (24 KiB).
pub const MAX_CONTEXT_BYTES: usize = 24 * 1024;
/// Maximum UTF-8 bytes kept from the sanitized `payload_printable` (2 KiB).
pub const MAX_PAYLOAD_BYTES: usize = 2 * 1024;
/// Maximum UTF-8 bytes kept from the sanitized response excerpt (4 KiB).
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024;
/// Maximum UTF-8 bytes kept from the sanitized compromise evidence snippet
/// (matching the 512-byte `compromised_alerts.evidence_snippet` cap).
pub const MAX_COMPROMISE_SNIPPET_BYTES: usize = 512;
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
    /// Sanitized `payload_printable`, cut to at most [`MAX_PAYLOAD_BYTES`]
    /// UTF-8 bytes.
    pub payload_printable: String,
    /// True when the sanitized payload exceeded the 2 KiB limit and was cut.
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
    /// Sanitized printable response excerpt, cut to at most
    /// [`MAX_RESPONSE_BYTES`] UTF-8 bytes.
    pub excerpt: String,
    /// True when the persisted `alert_responses.excerpt` was already
    /// truncated by the collector (8 KiB excerpt cap or the 1 MiB flow cap).
    pub db_truncated: bool,
    /// True when cutting the sanitized excerpt to [`MAX_RESPONSE_BYTES`]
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

    let related_response = alerts::build_related(state, &base, RELATED_WINDOW_SECONDS).await?;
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
    let content_type = if row.content_type.trim().is_empty() {
        None
    } else {
        let sanitized = truncate_chars(&sanitize_string(&row.content_type), MAX_STRING_CHARS);
        (!sanitized.is_empty()).then_some(sanitized)
    };
    let sanitized = sanitize_string(&row.excerpt);
    let (excerpt, context_truncated) = truncate_utf8(&sanitized, MAX_RESPONSE_BYTES);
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
    let from = base.ts - ChronoDuration::hours(1);
    let to = base.ts + ChronoDuration::hours(1);
    let sql = "SELECT evidence, evidence_snippet \
               FROM compromised_alerts \
               WHERE sensor_id = ? \
                 AND ts >= fromUnixTimestamp64Micro(?, 'UTC') \
                 AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
                 AND alert_id = ? \
               ORDER BY detected_at DESC LIMIT 1";
    let binds = vec![
        Bind::Text(base.sensor_id.clone()),
        Bind::Micros(from.timestamp_micros()),
        Bind::Micros(to.timestamp_micros()),
        Bind::U64(base.alert_id),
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

/// Apply per-segment string limits and the 24 KiB serialized cap in place.
///
/// Returns the final serialized JSON. Trimming order when over the byte cap:
/// `samples` -> `evidence.summary` -> `response` -> `payload` -> `compromise`
/// -> tail of `suppressions` -> `alert.tags` -> `alert.cve`. A final safety
/// shrink of `alert` string fields guarantees the cap for pathological input.
pub fn fit_context(context: &mut AlertAiContext) -> Result<String, crate::ai::AiError> {
    truncate_context_strings(context);
    let mut json = serialize_context(context)?;
    if json.len() <= MAX_CONTEXT_BYTES {
        return Ok(json);
    }

    // 1. Drop related samples.
    if has_any_samples(context) {
        clear_samples(context);
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 2. Drop evidence.summary.
    if let Some(evidence) = &mut context.evidence
        && evidence.summary.take().is_some()
    {
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 3. Drop the response excerpt.
    if context.response.take().is_some() {
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 4. Drop the triggering payload.
    if context.payload.take().is_some() {
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 5. Drop the compromise judgement.
    if context.compromise.take().is_some() {
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 6. Drop suppress tail one at a time.
    while !context.suppressions.is_empty() {
        context.suppressions.pop();
        json = serialize_context(context)?;
        if json.len() <= MAX_CONTEXT_BYTES {
            return Ok(json);
        }
    }

    // 7. Drop alert tag/CVE lists.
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
    let sanitized = sanitize_string(text);
    if sanitized.is_empty() {
        return None;
    }
    let (payload_printable, truncated) = truncate_utf8(&sanitized, MAX_PAYLOAD_BYTES);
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

fn truncate_samples(samples: &mut [ContextRelatedSample], cap: usize) {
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

fn truncate_context_strings(context: &mut AlertAiContext) {
    truncate_string(&mut context.now.utc, MAX_STRING_CHARS);
    truncate_string(&mut context.now.beijing, MAX_STRING_CHARS);
    truncate_alert(&mut context.alert, MAX_STRING_CHARS);
    if let Some(payload) = &mut context.payload {
        let (text, cut) = truncate_utf8(&payload.payload_printable, MAX_PAYLOAD_BYTES);
        payload.payload_printable = text;
        if cut {
            payload.truncated = true;
        }
    }
    if let Some(response) = &mut context.response {
        truncate_option(&mut response.content_type, MAX_STRING_CHARS);
        let (text, cut) = truncate_utf8(&response.excerpt, MAX_RESPONSE_BYTES);
        response.excerpt = text;
        if cut {
            response.context_truncated = true;
        }
    }
    if let Some(compromise) = &mut context.compromise {
        truncate_string(&mut compromise.evidence, MAX_STRING_CHARS);
        let (text, cut) = truncate_utf8(&compromise.evidence_snippet, MAX_COMPROMISE_SNIPPET_BYTES);
        compromise.evidence_snippet = text;
        if cut {
            compromise.evidence_snippet_truncated = true;
        }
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
    fn payload_context_sanitizes_and_truncates_to_two_kilobytes() {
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
        assert_eq!(payload.payload_printable.len(), 2046);
        assert_eq!(payload.payload_printable.chars().count() * 3, 2046);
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

    #[test]
    fn oversize_context_drops_payload_before_tags_and_cve() {
        let mut context = sample_context();
        context.payload = payload_context_from_printable(&"p".repeat(MAX_PAYLOAD_BYTES));
        for _ in 0..MAX_SUPPRESSIONS {
            context.suppressions.push(ContextSuppression {
                match_type: "m".repeat(MAX_STRING_CHARS),
                match_value: "v".repeat(MAX_STRING_CHARS),
                expires_at: Some("e".repeat(MAX_STRING_CHARS)),
            });
        }
        context.alert.tags = vec!["keep-tag".to_owned()];
        context.alert.cve = (0..20)
            .map(|i| format!("CVE-{i}-{}", "c".repeat(MAX_STRING_CHARS - 10)))
            .collect();
        let json = fit_context(&mut context).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES);
        assert!(
            value.get("payload").is_none(),
            "payload must be dropped before suppressions/tags/cve"
        );
        assert_eq!(value["alert"]["tags"], serde_json::json!(["keep-tag"]));
        assert_eq!(value["alert"]["cve"].as_array().unwrap().len(), 20);
        assert!(
            !value["suppressions"].as_array().unwrap().is_empty(),
            "some suppressions should survive after dropping the payload"
        );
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
        let mut remaining = pad_chars;
        while remaining > 0 {
            let take = remaining.min(MAX_STRING_CHARS);
            context.alert.cve.push("x".repeat(take));
            remaining -= take;
        }
        context
    }

    fn find_order_pad(mut predicate: impl FnMut(usize) -> bool) -> usize {
        let mut low = 0usize;
        let mut high = MAX_ALERT_CVE * MAX_STRING_CHARS;
        assert!(
            predicate(high),
            "test padding capacity must exceed the 24 KiB cap"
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
        // Stage 1: pad until adding response pushes the context over 24 KiB;
        // dropping response must bring it back under without touching the
        // lower-priority payload/compromise/suppressions/tags.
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

        // Stage 2: with response already gone, pad until payload pushes the
        // context over the cap; dropping payload must fit while compromise
        // stays.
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

        // Stage 3: with response/payload gone, pad until compromise pushes
        // the context over the cap; all three new segments are then dropped
        // before suppressions/tags.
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
        assert_eq!(value["alert"]["cve"], serde_json::json!(["CVE-KEEP"]));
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
        // 20 samples each with several max-length segments exceed 24 KiB,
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
                Value::String("e".repeat(MAX_STRING_CHARS)),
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
            "tags should be dropped before cve when still over 24 KiB"
        );
        assert!(context.alert.cve.is_empty() || json.len() <= MAX_CONTEXT_BYTES);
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
        let json = fit_context(&mut context).unwrap();
        assert!(json.len() <= MAX_CONTEXT_BYTES);
        let value: Value = serde_json::from_str(&json).unwrap();
        let remaining = value["suppressions"].as_array().unwrap();
        assert!(!remaining.is_empty());
        assert!(remaining.len() < MAX_SUPPRESSIONS);
        assert_eq!(remaining[0]["match_value"], "head");
    }
}
