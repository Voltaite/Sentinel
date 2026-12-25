//! Watchlist hit statistics and detail queries over ClickHouse.
//!
//! Matching rules (shared by list stats and the hits endpoint):
//!
//! - `ip`: `src_ip = ip OR dest_ip = ip` in `alerts` / `flows`. IPv4 addresses
//!   are stored as IPv4-mapped IPv6 (`::ffff:a.b.c.d`) and compared through
//!   `toIPv6(?)` with the canonical IPv4 text.
//! - `cidr`: `src_ip` or `dest_ip` inside the inclusive range produced by
//!   `enrich::asset::ipv6_range`; overlapping CIDRs each count a matching row
//!   independently (the list aggregation joins the target id per match).
//! - `port`: destination port only (`dest_port = p`) in `alerts` / `flows`.
//! - `domain`: `dns.query`, `tls.sni` or `http.hostname` equal to the domain or
//!   ending with `.domain` (case-insensitive). Alerts have no domain column,
//!   so domain targets report `alerts_status: "unsupported"`; traffic combines
//!   `dns` + `tls` + `http`.
//!
//! Every ClickHouse query uses the request window `[from, to]` (inclusive),
//! a fixed `LIMIT` where rows are returned, `api::timed` (client timeout from
//! `storage.clickhouse.operation_timeout_ms`) and the shared
//! `api::clickhouse_query_settings` server-side caps. Failed queries degrade
//! only the affected metric/section to `unavailable`.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use utoipa::ToSchema;

use crate::api::alerts::load_alert_states;
use crate::api::watchlist::WatchTarget;
use crate::api::{
    ApiError, Bind, bind_all, clickhouse_query_settings_with_remaining, display_ip, query_timeout,
    rfc3339, serialize_u64_as_string,
};
use crate::enrich::asset::{canonical_ip, ipv6_range};
use crate::server::AppState;

/// Metric status when the query succeeded.
pub const STATUS_OK: &str = "ok";
/// Bundle status when some metrics are unavailable.
pub const STATUS_PARTIAL: &str = "partial";
/// Metric/bundle status when a query failed or no statistics exist.
pub const STATUS_UNAVAILABLE: &str = "unavailable";
/// Alerts status for domain targets (no domain column in `alerts`).
pub const STATUS_UNSUPPORTED: &str = "unsupported";

/// Maximum targets per IP aggregation chunk.
pub const IP_CHUNK_SIZE: usize = 200;
/// Maximum targets per port aggregation chunk.
pub const PORT_CHUNK_SIZE: usize = 200;
/// Maximum targets per CIDR aggregation chunk.
pub const CIDR_CHUNK_SIZE: usize = 64;
/// Maximum targets per domain aggregation chunk.
pub const DOMAIN_CHUNK_SIZE: usize = 64;
/// Maximum alert ids sampled for the triage-status breakdown.
pub const ALERT_STATUS_SAMPLE_LIMIT: usize = 5000;
/// Rows fetched from ClickHouse to detect status sampling truncation.
const ALERT_STATUS_FETCH: usize = ALERT_STATUS_SAMPLE_LIMIT + 1;
/// Maximum recent rows returned by hits sections.
pub const HITS_RECENT_LIMIT: usize = 10;
/// Rows fetched from ClickHouse to detect recent truncation.
const HITS_RECENT_FETCH: u64 = 11;
/// Maximum in-flight ClickHouse queries per request (list stats and hits).
pub const STATS_CH_CONCURRENCY: usize = 4;
/// Maximum in-flight ClickHouse queries for one hits request.
pub const HITS_CH_CONCURRENCY: usize = STATS_CH_CONCURRENCY;
/// Maximum characters kept in one event `detail` summary.
const DETAIL_MAX_CHARS: usize = 200;

/// Request-level deadline shared by every ClickHouse query of one stats or
/// hits computation; queries never run longer than the remaining budget.
#[derive(Debug, Clone)]
pub(crate) struct QueryBudget {
    deadline: tokio::time::Instant,
    operation_timeout_ms: u64,
}

impl QueryBudget {
    pub(crate) fn new(state: &AppState) -> Self {
        let operation_timeout_ms = state.config.storage.clickhouse.operation_timeout_ms.max(1);
        Self {
            deadline: tokio::time::Instant::now() + query_timeout(state),
            operation_timeout_ms,
        }
    }

    /// Time left before the request deadline; zero when exhausted.
    pub(crate) fn remaining(&self) -> Duration {
        self.deadline
            .saturating_duration_since(tokio::time::Instant::now())
    }

    /// Whether the request deadline has passed.
    pub(crate) fn exhausted(&self) -> bool {
        self.remaining().is_zero()
    }

    /// Server-side query limits using the remaining request budget, capped by
    /// the configured operation timeout.
    pub(crate) fn settings_for_remaining(&self, remaining: Duration) -> String {
        let remaining_ms = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
        clickhouse_query_settings_with_remaining(self.operation_timeout_ms, remaining_ms)
    }

    #[cfg(test)]
    fn with_deadline(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            operation_timeout_ms: 60_000,
        }
    }
}

/// Shared query budget and concurrency semaphore for one request.
#[derive(Clone)]
pub(crate) struct StatsContext {
    pub(crate) budget: QueryBudget,
    pub(crate) semaphore: Arc<Semaphore>,
}

impl StatsContext {
    pub(crate) fn new(state: &AppState) -> Self {
        Self {
            budget: QueryBudget::new(state),
            semaphore: Arc::new(Semaphore::new(STATS_CH_CONCURRENCY)),
        }
    }
}

/// Which metric groups a `match` filter needs to query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MetricNeeds {
    pub(crate) alerts: bool,
    pub(crate) traffic: bool,
}

impl MetricNeeds {
    pub(crate) const BOTH: Self = Self {
        alerts: true,
        traffic: true,
    };

    /// Only the metric groups required by the match filter are queried.
    pub(crate) fn for_match(match_filter: &str) -> Self {
        match match_filter {
            "alerts" => Self {
                alerts: true,
                traffic: false,
            },
            "traffic" | "no_traffic" => Self {
                alerts: false,
                traffic: true,
            },
            _ => Self::BOTH,
        }
    }
}

/// Whether the metrics required by `match_filter` succeeded. Domain alerts
/// are `unsupported`, which counts as satisfied (they simply never match an
/// `alerts` filter).
pub(crate) fn required_metrics_available(stats: &WatchTargetStats, match_filter: &str) -> bool {
    let alerts_ok = matches!(stats.alerts_status.as_str(), STATUS_OK | STATUS_UNSUPPORTED);
    match match_filter {
        "alerts" => alerts_ok,
        "traffic" | "no_traffic" => stats.traffic_status == STATUS_OK,
        "hit" | "no_hit" => alerts_ok && stats.traffic_status == STATUS_OK,
        _ => true,
    }
}

/// Whether a target's statistics satisfy the `match` filter.
pub(crate) fn stats_match(match_filter: &str, stats: &WatchTargetStats) -> bool {
    match match_filter {
        "hit" => stats.hit == Some(true),
        "alerts" => {
            stats.alerts_status == STATUS_OK
                && stats.alerts.as_ref().is_some_and(|metric| metric.count > 0)
        }
        "traffic" => {
            stats.traffic_status == STATUS_OK
                && stats
                    .traffic
                    .as_ref()
                    .is_some_and(|metric| metric.count > 0)
        }
        "no_hit" => stats.hit == Some(false),
        "no_traffic" => {
            stats.traffic_status == STATUS_OK
                && stats
                    .traffic
                    .as_ref()
                    .is_some_and(|metric| metric.count == 0)
        }
        _ => false,
    }
}

/// Effective `[from, to]` window for `days`, both UTC inclusive.
pub(crate) fn stats_window(now: DateTime<Utc>, days: u32) -> (DateTime<Utc>, DateTime<Utc>) {
    (now - ChronoDuration::days(i64::from(days)), now)
}

// --- response types -------------------------------------------------------

/// Counts and time bounds for one hit source (alerts or traffic).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchStatsMetric {
    /// Number of matching records in the window.
    pub count: u64,
    /// Earliest matching record, RFC 3339 UTC; `null` when none matched.
    pub first_at: Option<String>,
    /// Latest matching record, RFC 3339 UTC; `null` when none matched.
    pub last_at: Option<String>,
}

impl WatchStatsMetric {
    fn empty() -> Self {
        Self {
            count: 0,
            first_at: None,
            last_at: None,
        }
    }
}

/// Per-target hit statistics over the requested window.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchTargetStats {
    /// Window length in days.
    pub window_days: u32,
    /// When these statistics were computed, RFC 3339 UTC.
    pub computed_at: String,
    /// `ok`, `unavailable` or `unsupported` for the alerts source.
    pub alerts_status: String,
    /// Alert hits; `null` when the source is unavailable or unsupported.
    pub alerts: Option<WatchStatsMetric>,
    /// `ok` or `unavailable` for the traffic source.
    pub traffic_status: String,
    /// Traffic hits; `null` when the source is unavailable.
    pub traffic: Option<WatchStatsMetric>,
    /// True/false when at least one metric was available; `null` when none was.
    pub hit: Option<bool>,
    /// Latest hit timestamp across available sources, RFC 3339 UTC.
    pub last_hit_at: Option<String>,
}

impl WatchTargetStats {
    fn initial(
        target: &WatchTarget,
        window_days: u32,
        computed_at: &str,
        needs: MetricNeeds,
    ) -> Self {
        let domain = target.target_type == "domain";
        let alerts_status = if domain {
            STATUS_UNSUPPORTED
        } else if needs.alerts {
            STATUS_OK
        } else {
            STATUS_UNAVAILABLE
        };
        let traffic_status = if needs.traffic {
            STATUS_OK
        } else {
            STATUS_UNAVAILABLE
        };
        Self {
            window_days,
            computed_at: computed_at.to_owned(),
            alerts_status: alerts_status.to_owned(),
            alerts: (!domain && needs.alerts).then(WatchStatsMetric::empty),
            traffic_status: traffic_status.to_owned(),
            traffic: needs.traffic.then(WatchStatsMetric::empty),
            hit: None,
            last_hit_at: None,
        }
    }

    fn finalize(&mut self) {
        let alerts_ok = self.alerts_status == STATUS_OK;
        let traffic_ok = self.traffic_status == STATUS_OK;
        if !alerts_ok && !traffic_ok {
            self.hit = None;
            self.last_hit_at = None;
            return;
        }
        let alerts_count = if alerts_ok {
            self.alerts.as_ref().map_or(0, |metric| metric.count)
        } else {
            0
        };
        let traffic_count = if traffic_ok {
            self.traffic.as_ref().map_or(0, |metric| metric.count)
        } else {
            0
        };
        self.hit = Some(alerts_count > 0 || traffic_count > 0);
        let mut last: Option<String> = None;
        for metric in [
            if alerts_ok {
                self.alerts.as_ref()
            } else {
                None
            },
            if traffic_ok {
                self.traffic.as_ref()
            } else {
                None
            },
        ]
        .into_iter()
        .flatten()
        {
            if let Some(at) = &metric.last_at
                && last.as_ref().is_none_or(|current| at > current)
            {
                last = Some(at.clone());
            }
        }
        self.last_hit_at = last;
    }
}

/// Statistics for one page of targets plus the aggregate status metadata.
#[derive(Debug, Clone)]
pub struct StatsBundle {
    /// Per-target stats aligned with the input slice.
    pub items: Vec<WatchTargetStats>,
    /// `ok`, `partial` or `unavailable`.
    pub status: String,
    /// Computation time, RFC 3339 UTC.
    pub at: String,
}

/// One severity bucket of watchlist alerts.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchSeverityCount {
    /// `critical`, `high`, `medium` or `low` (severity 1 = critical).
    pub severity: String,
    /// Matching alerts with this severity.
    pub count: u64,
}

/// One triage-status bucket of watchlist alerts.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchStatusCount {
    /// `open`, `acknowledged`, `closed` or `false_positive`.
    pub status: String,
    /// Matching alerts with this status.
    pub count: u64,
}

/// One recent alert sample in a hits response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchAlertSample {
    /// Alert id as a decimal string.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
    pub alert_id: u64,
    /// Event time, RFC 3339 UTC.
    pub ts: String,
    /// `critical`, `high`, `medium` or `low`.
    pub severity: String,
    /// Sentinel event type.
    pub event_type: String,
    /// Signature text.
    pub signature: String,
    /// Source address (IPv4 without the `::ffff:` prefix).
    pub src_ip: String,
    /// Destination address (IPv4 without the `::ffff:` prefix).
    pub dst_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Triage status from SQLite (`open` when untriaged).
    pub triage_status: Option<String>,
}

/// One recent flow/event sample in a hits response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchTrafficSample {
    /// `flows`, `dns`, `tls` or `http`.
    pub source: String,
    /// Event time, RFC 3339 UTC.
    pub ts: String,
    /// Source address (IPv4 without the `::ffff:` prefix).
    pub src_ip: String,
    /// Destination address (IPv4 without the `::ffff:` prefix).
    pub dst_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Transport protocol, when present.
    pub proto: Option<String>,
    /// Application protocol, when present.
    pub app_proto: Option<String>,
    /// Bytes (both flow directions summed); `null` for events.
    pub bytes: Option<u64>,
    /// Packets (both flow directions summed); `null` for events.
    pub packets: Option<u64>,
    /// Flow id as a decimal string, when present.
    pub flow_id: Option<String>,
    /// DNS query / TLS SNI / HTTP hostname; `null` for flows.
    pub domain: Option<String>,
    /// Event summary (DNS type/rcode/answers, TLS version/JA3, HTTP
    /// method/uri/status); `null` for flows.
    pub detail: Option<String>,
}

/// Alerts section of a hits response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchHitsAlerts {
    /// `ok`, `unavailable` or `unsupported`.
    pub status: String,
    /// Matching alerts in the window.
    pub count: u64,
    /// Earliest matching alert, RFC 3339 UTC; `null` when none or unavailable.
    pub first_at: Option<String>,
    /// Latest matching alert, RFC 3339 UTC; `null` when none or unavailable.
    pub last_at: Option<String>,
    /// Severity counts, highest severity first (observed only).
    pub by_severity: Vec<WatchSeverityCount>,
    /// Triage-status counts from the newest sampled alert ids (observed only,
    /// untriaged alerts counted as `open`).
    pub by_status: Vec<WatchStatusCount>,
    /// True when `by_status` only sampled the newest 5000 alerts.
    pub status_truncated: bool,
    /// Newest alerts (up to 10).
    pub recent: Vec<WatchAlertSample>,
    /// True when more than 10 matching alerts exist.
    pub recent_truncated: bool,
}

impl WatchHitsAlerts {
    fn empty(status: &str) -> Self {
        Self {
            status: status.to_owned(),
            count: 0,
            first_at: None,
            last_at: None,
            by_severity: Vec::new(),
            by_status: Vec::new(),
            status_truncated: false,
            recent: Vec::new(),
            recent_truncated: false,
        }
    }
}

/// Traffic section of a hits response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct WatchHitsTraffic {
    /// `ok` or `unavailable`.
    pub status: String,
    /// `flows` for ip/cidr/port targets, `events` for domain targets.
    pub kind: String,
    /// Matching flows or events in the window.
    pub count: u64,
    /// Earliest record, RFC 3339 UTC; `null` when none or unavailable.
    pub first_at: Option<String>,
    /// Latest record, RFC 3339 UTC; `null` when none or unavailable.
    pub last_at: Option<String>,
    /// Total bytes both directions for flow targets; `null` for events or unavailable.
    pub bytes: Option<u64>,
    /// Total packets both directions for flow targets; `null` for events or unavailable.
    pub packets: Option<u64>,
    /// Newest records (up to 10).
    pub recent: Vec<WatchTrafficSample>,
    /// True when more than 10 matching records exist.
    pub recent_truncated: bool,
}

impl WatchHitsTraffic {
    fn empty(status: &str, kind: &str) -> Self {
        Self {
            status: status.to_owned(),
            kind: kind.to_owned(),
            count: 0,
            first_at: None,
            last_at: None,
            bytes: None,
            packets: None,
            recent: Vec::new(),
            recent_truncated: false,
        }
    }
}

// --- row types ------------------------------------------------------------

#[derive(Debug, clickhouse::Row, Deserialize)]
struct IpStatRow {
    ip: String,
    count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_ts: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct PortStatRow {
    dest_port: u16,
    count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_ts: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct CidrStatRow {
    target_key: String,
    count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_ts: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct DomainStatRow {
    matched: String,
    count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    first_ts: DateTime<Utc>,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_ts: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct SeverityRow {
    severity: u8,
    count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertIdRow {
    alert_id: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct AlertSampleRow {
    alert_id: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    severity: u8,
    event_type: String,
    signature: String,
    src_ip: String,
    dest_ip: String,
    src_port: u16,
    dest_port: u16,
    proto: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct FlowSummaryRow {
    bytes: u64,
    packets: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct FlowSampleRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    src_ip: String,
    dest_ip: String,
    src_port: u16,
    dest_port: u16,
    proto: String,
    app_proto: String,
    bytes_toserver: u64,
    bytes_toclient: u64,
    packets_toserver: u64,
    packets_toclient: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct DnsSampleRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    src_ip: String,
    dest_ip: String,
    src_port: u16,
    dest_port: u16,
    proto: String,
    app_proto: String,
    query: String,
    query_type: String,
    rcode: String,
    answers: Vec<String>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TlsSampleRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    src_ip: String,
    dest_ip: String,
    src_port: u16,
    dest_port: u16,
    proto: String,
    app_proto: String,
    sni: String,
    tls_version: String,
    ja3: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct HttpSampleRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    ts: DateTime<Utc>,
    flow_id: u64,
    src_ip: String,
    dest_ip: String,
    src_port: u16,
    dest_port: u16,
    proto: String,
    app_proto: String,
    hostname: String,
    method: String,
    uri: String,
    status: u16,
}

// --- batch statistics -----------------------------------------------------

/// Compute hit statistics for one page of targets over `[now - days, now]`.
pub async fn compute_stats(
    state: &AppState,
    targets: &[WatchTarget],
    window_days: u32,
) -> StatsBundle {
    let ctx = StatsContext::new(state);
    let now = Utc::now();
    let (from, to) = stats_window(now, window_days);
    compute_stats_window_with(
        state,
        &ctx,
        MetricNeeds::BOTH,
        targets,
        window_days,
        from,
        to,
        now,
    )
    .await
}

/// Compute hit statistics over an explicit window using a caller-owned request
/// budget/concurrency context. Only the metric groups in `needs` are queried.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn compute_stats_window_with(
    state: &AppState,
    ctx: &StatsContext,
    needs: MetricNeeds,
    targets: &[WatchTarget],
    window_days: u32,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    computed_at: DateTime<Utc>,
) -> StatsBundle {
    let computed_text = rfc3339(computed_at);
    let mut items: Vec<WatchTargetStats> = targets
        .iter()
        .map(|target| WatchTargetStats::initial(target, window_days, &computed_text, needs))
        .collect();
    let mut ip_indices = Vec::new();
    let mut port_indices = Vec::new();
    let mut cidr_indices = Vec::new();
    let mut domain_indices = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        match target.target_type.as_str() {
            "ip" => ip_indices.push(index),
            "port" => port_indices.push(index),
            "cidr" => cidr_indices.push(index),
            "domain" => domain_indices.push(index),
            _ => {}
        }
    }
    if !ip_indices.is_empty() && (needs.alerts || needs.traffic) {
        fill_ip_stats(
            state,
            ctx,
            needs,
            targets,
            &mut items,
            &ip_indices,
            from,
            to,
        )
        .await;
    }
    if !port_indices.is_empty() && (needs.alerts || needs.traffic) {
        fill_port_stats(
            state,
            ctx,
            needs,
            targets,
            &mut items,
            &port_indices,
            from,
            to,
        )
        .await;
    }
    if !cidr_indices.is_empty() && (needs.alerts || needs.traffic) {
        fill_cidr_stats(
            state,
            ctx,
            needs,
            targets,
            &mut items,
            &cidr_indices,
            from,
            to,
        )
        .await;
    }
    if !domain_indices.is_empty() && needs.traffic {
        fill_domain_stats(state, ctx, targets, &mut items, &domain_indices, from, to).await;
    }
    for item in &mut items {
        item.finalize();
    }
    let status = bundle_status(&items).to_owned();
    StatsBundle {
        items,
        status,
        at: computed_text,
    }
}

/// Aggregate status: unsupported alerts do not count as a queried metric; a
/// page with no queried metrics (empty targets) is `unavailable`.
fn bundle_status(items: &[WatchTargetStats]) -> &'static str {
    if items.is_empty() {
        return STATUS_UNAVAILABLE;
    }
    let mut ok = 0_usize;
    let mut unavailable = 0_usize;
    for item in items {
        match item.alerts_status.as_str() {
            STATUS_OK => ok += 1,
            STATUS_UNAVAILABLE => unavailable += 1,
            _ => {}
        }
        match item.traffic_status.as_str() {
            STATUS_OK => ok += 1,
            STATUS_UNAVAILABLE => unavailable += 1,
            _ => {}
        }
    }
    if unavailable == 0 {
        STATUS_OK
    } else if ok == 0 {
        STATUS_UNAVAILABLE
    } else {
        STATUS_PARTIAL
    }
}

fn mark_alerts_unavailable(items: &mut [WatchTargetStats], indices: &[usize]) {
    for &index in indices {
        items[index].alerts_status = STATUS_UNAVAILABLE.to_owned();
        items[index].alerts = None;
    }
}

fn mark_traffic_unavailable(items: &mut [WatchTargetStats], indices: &[usize]) {
    for &index in indices {
        items[index].traffic_status = STATUS_UNAVAILABLE.to_owned();
        items[index].traffic = None;
    }
}

fn metric_from_times(count: u64, first: DateTime<Utc>, last: DateTime<Utc>) -> WatchStatsMetric {
    WatchStatsMetric {
        count,
        first_at: (count > 0).then(|| rfc3339(first)),
        last_at: (count > 0).then(|| rfc3339(last)),
    }
}

fn canonical_result_ip(raw: &str) -> String {
    raw.parse::<std::net::IpAddr>()
        .map(|address| canonical_ip(address).to_string())
        .unwrap_or_else(|_| display_ip(raw))
}

fn warn_unavailable(what: &str, err: &ApiError) {
    tracing::warn!(
        target: "sentinel::watchlist",
        "watchlist {what} query failed; marking that source unavailable: {err}"
    );
}

fn warn_invalid_target(kind: &str, id: &str, detail: &str) {
    tracing::warn!(
        target: "sentinel::watchlist",
        "stored watchlist {kind} target {id} is invalid ({detail}); marking that source unavailable"
    );
}

/// Acquire a query slot under the shared request deadline and return the
/// remaining budget for building settings and timing the query.
async fn acquire_budget_slot<'a>(
    ctx: &'a StatsContext,
    what: &str,
) -> Result<(tokio::sync::SemaphorePermit<'a>, Duration), ApiError> {
    let remaining = ctx.budget.remaining();
    if remaining.is_zero() {
        return Err(ApiError::unavailable(format!(
            "{what}: request deadline exhausted"
        )));
    }
    let permit = match tokio::time::timeout(remaining, ctx.semaphore.acquire()).await {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            return Err(ApiError::internal(
                "watchlist query semaphore is closed",
                &"closed",
            ));
        }
        Err(_) => {
            return Err(ApiError::unavailable(format!(
                "{what}: request deadline exhausted while waiting for a query slot"
            )));
        }
    };
    let remaining = ctx.budget.remaining();
    if remaining.is_zero() {
        return Err(ApiError::unavailable(format!(
            "{what}: request deadline exhausted"
        )));
    }
    Ok((permit, remaining))
}

/// Run one ClickHouse `fetch_all` query under the shared request deadline and
/// concurrency limit. The SQL builder receives settings derived from the
/// remaining budget after the slot is acquired; the client timeout is the same
/// remaining budget.
async fn query_with_budget<T, F>(
    state: &AppState,
    ctx: &StatsContext,
    what: &str,
    build: F,
) -> Result<Vec<T>, ApiError>
where
    T: clickhouse::RowOwned + clickhouse::RowRead,
    F: FnOnce(&str) -> (String, Vec<Bind>),
{
    let (_permit, remaining) = acquire_budget_slot(ctx, what).await?;
    let settings = ctx.budget.settings_for_remaining(remaining);
    let (sql, binds) = build(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    crate::api::timed_with(remaining, what, async move { query.fetch_all::<T>().await }).await
}

/// `fetch_one` variant of [`query_with_budget`].
async fn query_one_with_budget<T, F>(
    state: &AppState,
    ctx: &StatsContext,
    what: &str,
    build: F,
) -> Result<T, ApiError>
where
    T: clickhouse::RowOwned + clickhouse::RowRead,
    F: FnOnce(&str) -> (String, Vec<Bind>),
{
    let (_permit, remaining) = acquire_budget_slot(ctx, what).await?;
    let settings = ctx.budget.settings_for_remaining(remaining);
    let (sql, binds) = build(&settings);
    let query = bind_all(state.store.client().query(&sql), binds);
    crate::api::timed_with(remaining, what, async move { query.fetch_one::<T>().await }).await
}

fn mark_requested_unavailable(
    items: &mut [WatchTargetStats],
    indices: &[usize],
    needs: MetricNeeds,
) {
    if needs.alerts {
        mark_alerts_unavailable(items, indices);
    }
    if needs.traffic {
        mark_traffic_unavailable(items, indices);
    }
}

#[allow(clippy::too_many_arguments)]
async fn fill_ip_stats(
    state: &AppState,
    ctx: &StatsContext,
    needs: MetricNeeds,
    targets: &[WatchTarget],
    items: &mut [WatchTargetStats],
    indices: &[usize],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) {
    let mut alerts_failed = !needs.alerts;
    let mut traffic_failed = !needs.traffic;
    for (chunk_pos, chunk) in indices.chunks(IP_CHUNK_SIZE).enumerate() {
        let chunk_start = chunk_pos * IP_CHUNK_SIZE;
        if ctx.budget.exhausted() {
            mark_requested_unavailable(items, &indices[chunk_start..], needs);
            break;
        }
        if (!needs.alerts || alerts_failed) && (!needs.traffic || traffic_failed) {
            mark_requested_unavailable(items, &indices[chunk_start..], needs);
            break;
        }
        if needs.alerts && alerts_failed {
            mark_alerts_unavailable(items, chunk);
        }
        if needs.traffic && traffic_failed {
            mark_traffic_unavailable(items, chunk);
        }
        let values: Vec<String> = chunk
            .iter()
            .map(|&index| targets[index].value.clone())
            .collect();
        let lookup: HashMap<String, usize> = chunk
            .iter()
            .map(|&index| (targets[index].value.clone(), index))
            .collect();
        if needs.alerts && !alerts_failed {
            match query_ip_table(state, ctx, "alerts", &values, from, to).await {
                Ok(rows) => {
                    for row in rows {
                        let key = canonical_result_ip(&row.ip);
                        if let Some(&index) = lookup.get(&key) {
                            items[index].alerts_status = STATUS_OK.to_owned();
                            items[index].alerts =
                                Some(metric_from_times(row.count, row.first_ts, row.last_ts));
                        }
                    }
                }
                Err(err) => {
                    warn_unavailable("ip alerts", &err);
                    mark_alerts_unavailable(items, chunk);
                    alerts_failed = true;
                }
            }
            if ctx.budget.exhausted() {
                if needs.traffic && !traffic_failed {
                    mark_traffic_unavailable(items, chunk);
                }
                mark_requested_unavailable(items, &indices[chunk_start + chunk.len()..], needs);
                break;
            }
        }
        if needs.traffic && !traffic_failed {
            match query_ip_table(state, ctx, "flows", &values, from, to).await {
                Ok(rows) => {
                    for row in rows {
                        let key = canonical_result_ip(&row.ip);
                        if let Some(&index) = lookup.get(&key) {
                            items[index].traffic_status = STATUS_OK.to_owned();
                            items[index].traffic =
                                Some(metric_from_times(row.count, row.first_ts, row.last_ts));
                        }
                    }
                }
                Err(err) => {
                    warn_unavailable("ip traffic", &err);
                    mark_traffic_unavailable(items, chunk);
                    traffic_failed = true;
                }
            }
        }
    }
}

fn build_ip_query(
    table: &'static str,
    ips: &[String],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    settings: &str,
) -> (String, Vec<Bind>) {
    let placeholders = vec!["toIPv6(?)"; ips.len()].join(", ");
    let mut sql = format!(
        "SELECT toString(matched_ip) AS ip, count() AS count, min(ts) AS first_ts, \
         max(ts) AS last_ts FROM ( \
           SELECT ts, arrayJoin(arrayDistinct([src_ip, dest_ip])) AS matched_ip \
           FROM {table} \
           WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
             AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
             AND (src_ip IN ({placeholders}) OR dest_ip IN ({placeholders})) \
         ) WHERE matched_ip IN ({placeholders}) GROUP BY matched_ip LIMIT {IP_CHUNK_SIZE}"
    );
    sql.push_str(settings);
    let mut binds = vec![
        Bind::Micros(from.timestamp_micros()),
        Bind::Micros(to.timestamp_micros()),
    ];
    for _ in 0..3 {
        binds.extend(ips.iter().cloned().map(Bind::Text));
    }
    (sql, binds)
}

async fn query_ip_table(
    state: &AppState,
    ctx: &StatsContext,
    table: &'static str,
    ips: &[String],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<IpStatRow>, ApiError> {
    query_with_budget(
        state,
        ctx,
        "failed to query watchlist ip stats",
        move |settings| build_ip_query(table, ips, from, to, settings),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn fill_port_stats(
    state: &AppState,
    ctx: &StatsContext,
    needs: MetricNeeds,
    targets: &[WatchTarget],
    items: &mut [WatchTargetStats],
    indices: &[usize],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) {
    let mut alerts_failed = !needs.alerts;
    let mut traffic_failed = !needs.traffic;
    for (chunk_pos, chunk) in indices.chunks(PORT_CHUNK_SIZE).enumerate() {
        let chunk_start = chunk_pos * PORT_CHUNK_SIZE;
        if ctx.budget.exhausted() {
            mark_requested_unavailable(items, &indices[chunk_start..], needs);
            break;
        }
        if (!needs.alerts || alerts_failed) && (!needs.traffic || traffic_failed) {
            mark_requested_unavailable(items, &indices[chunk_start..], needs);
            break;
        }
        if needs.alerts && alerts_failed {
            mark_alerts_unavailable(items, chunk);
        }
        if needs.traffic && traffic_failed {
            mark_traffic_unavailable(items, chunk);
        }
        let mut ports = Vec::new();
        let mut lookup: HashMap<u16, usize> = HashMap::new();
        for &index in chunk {
            match targets[index].value.parse::<u16>() {
                Ok(port) if port > 0 => {
                    ports.push(port);
                    lookup.insert(port, index);
                }
                _ => {
                    warn_invalid_target("port", &targets[index].id, "value is not 1-65535");
                    mark_requested_unavailable(items, &[index], needs);
                }
            }
        }
        if ports.is_empty() {
            continue;
        }
        if needs.alerts && !alerts_failed {
            match query_port_table(state, ctx, "alerts", &ports, from, to).await {
                Ok(rows) => {
                    for row in rows {
                        if let Some(&index) = lookup.get(&row.dest_port) {
                            items[index].alerts_status = STATUS_OK.to_owned();
                            items[index].alerts =
                                Some(metric_from_times(row.count, row.first_ts, row.last_ts));
                        }
                    }
                }
                Err(err) => {
                    warn_unavailable("port alerts", &err);
                    mark_alerts_unavailable(items, chunk);
                    alerts_failed = true;
                }
            }
            if ctx.budget.exhausted() {
                if needs.traffic && !traffic_failed {
                    mark_traffic_unavailable(items, chunk);
                }
                mark_requested_unavailable(items, &indices[chunk_start + chunk.len()..], needs);
                break;
            }
        }
        if needs.traffic && !traffic_failed {
            match query_port_table(state, ctx, "flows", &ports, from, to).await {
                Ok(rows) => {
                    for row in rows {
                        if let Some(&index) = lookup.get(&row.dest_port) {
                            items[index].traffic_status = STATUS_OK.to_owned();
                            items[index].traffic =
                                Some(metric_from_times(row.count, row.first_ts, row.last_ts));
                        }
                    }
                }
                Err(err) => {
                    warn_unavailable("port traffic", &err);
                    mark_traffic_unavailable(items, chunk);
                    traffic_failed = true;
                }
            }
        }
    }
}

fn build_port_query(
    table: &'static str,
    ports: &[u16],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    settings: &str,
) -> (String, Vec<Bind>) {
    let placeholders = vec!["?"; ports.len()].join(", ");
    let mut sql = format!(
        "SELECT dest_port, count() AS count, min(ts) AS first_ts, max(ts) AS last_ts \
         FROM {table} WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
         AND ts <= fromUnixTimestamp64Micro(?, 'UTC') AND dest_port IN ({placeholders}) \
         GROUP BY dest_port LIMIT {PORT_CHUNK_SIZE}"
    );
    sql.push_str(settings);
    let mut binds = vec![
        Bind::Micros(from.timestamp_micros()),
        Bind::Micros(to.timestamp_micros()),
    ];
    binds.extend(ports.iter().copied().map(Bind::U16));
    (sql, binds)
}

async fn query_port_table(
    state: &AppState,
    ctx: &StatsContext,
    table: &'static str,
    ports: &[u16],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<PortStatRow>, ApiError> {
    query_with_budget(
        state,
        ctx,
        "failed to query watchlist port stats",
        move |settings| build_port_query(table, ports, from, to, settings),
    )
    .await
}

#[derive(Debug, Clone)]
struct CidrEntry {
    index: usize,
    id: String,
    start: String,
    end: String,
}

fn ipv6_numeric(text: &str) -> Option<u128> {
    match text.trim().parse::<IpAddr>() {
        Ok(IpAddr::V6(address)) => Some(u128::from(address)),
        Ok(IpAddr::V4(address)) => Some(u128::from(address.to_ipv6_mapped())),
        Err(_) => None,
    }
}

/// Numeric min start / max end of a CIDR chunk for the pre-filter predicate.
/// IPv4-mapped ranges compare in their `::ffff:` IPv6 numeric form; string
/// ordering is not used because it does not match IPv6 numeric order.
pub(crate) fn cidr_range_bounds(ranges: &[(String, String)]) -> Option<(String, String)> {
    let mut min_start: Option<u128> = None;
    let mut max_end: Option<u128> = None;
    for (start, end) in ranges {
        let start = ipv6_numeric(start)?;
        let end = ipv6_numeric(end)?;
        min_start = Some(min_start.map_or(start, |current| current.min(start)));
        max_end = Some(max_end.map_or(end, |current| current.max(end)));
    }
    Some((
        Ipv6Addr::from(min_start?).to_string(),
        Ipv6Addr::from(max_end?).to_string(),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn fill_cidr_stats(
    state: &AppState,
    ctx: &StatsContext,
    needs: MetricNeeds,
    targets: &[WatchTarget],
    items: &mut [WatchTargetStats],
    indices: &[usize],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) {
    let mut alerts_failed = !needs.alerts;
    let mut traffic_failed = !needs.traffic;
    for (chunk_pos, chunk) in indices.chunks(CIDR_CHUNK_SIZE).enumerate() {
        let chunk_start = chunk_pos * CIDR_CHUNK_SIZE;
        if ctx.budget.exhausted() {
            mark_requested_unavailable(items, &indices[chunk_start..], needs);
            break;
        }
        if (!needs.alerts || alerts_failed) && (!needs.traffic || traffic_failed) {
            mark_requested_unavailable(items, &indices[chunk_start..], needs);
            break;
        }
        if needs.alerts && alerts_failed {
            mark_alerts_unavailable(items, chunk);
        }
        if needs.traffic && traffic_failed {
            mark_traffic_unavailable(items, chunk);
        }
        let mut entries = Vec::new();
        let mut lookup: HashMap<String, usize> = HashMap::new();
        for &index in chunk {
            let target = &targets[index];
            match ipv6_range(&target.value) {
                Ok((start, end)) => {
                    entries.push(CidrEntry {
                        index,
                        id: target.id.clone(),
                        start,
                        end,
                    });
                    lookup.insert(target.id.clone(), index);
                }
                Err(_) => {
                    warn_invalid_target("cidr", &target.id, "value is not a valid CIDR");
                    mark_requested_unavailable(items, &[index], needs);
                }
            }
        }
        if entries.is_empty() {
            continue;
        }
        if needs.alerts && !alerts_failed {
            match query_cidr_table(state, ctx, "alerts", &entries, from, to).await {
                Ok(rows) => {
                    for row in rows {
                        if let Some(&index) = lookup.get(&row.target_key) {
                            items[index].alerts_status = STATUS_OK.to_owned();
                            items[index].alerts =
                                Some(metric_from_times(row.count, row.first_ts, row.last_ts));
                        }
                    }
                }
                Err(err) => {
                    warn_unavailable("cidr alerts", &err);
                    let touched: Vec<usize> = entries.iter().map(|entry| entry.index).collect();
                    mark_alerts_unavailable(items, &touched);
                    alerts_failed = true;
                }
            }
            if ctx.budget.exhausted() {
                if needs.traffic && !traffic_failed {
                    let touched: Vec<usize> = entries.iter().map(|entry| entry.index).collect();
                    mark_traffic_unavailable(items, &touched);
                }
                mark_requested_unavailable(items, &indices[chunk_start + chunk.len()..], needs);
                break;
            }
        }
        if needs.traffic && !traffic_failed {
            match query_cidr_table(state, ctx, "flows", &entries, from, to).await {
                Ok(rows) => {
                    for row in rows {
                        if let Some(&index) = lookup.get(&row.target_key) {
                            items[index].traffic_status = STATUS_OK.to_owned();
                            items[index].traffic =
                                Some(metric_from_times(row.count, row.first_ts, row.last_ts));
                        }
                    }
                }
                Err(err) => {
                    warn_unavailable("cidr traffic", &err);
                    let touched: Vec<usize> = entries.iter().map(|entry| entry.index).collect();
                    mark_traffic_unavailable(items, &touched);
                    traffic_failed = true;
                }
            }
        }
    }
}

fn build_cidr_query(
    table: &'static str,
    entries: &[CidrEntry],
    bounds: &(String, String),
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    settings: &str,
) -> (String, Vec<Bind>) {
    let tuples = vec!["(?, ?, ?)"; entries.len()].join(", ");
    let mut sql = format!(
        "SELECT tupleElement(matched, 1) AS target_key, count() AS count, \
         min(ts) AS first_ts, max(ts) AS last_ts FROM ( \
           SELECT ts, arrayJoin(arrayFilter( \
             r -> ((src_ip >= toIPv6(tupleElement(r, 2)) \
                    AND src_ip <= toIPv6(tupleElement(r, 3))) \
               OR (dest_ip >= toIPv6(tupleElement(r, 2)) \
                   AND dest_ip <= toIPv6(tupleElement(r, 3)))), \
             [{tuples}] \
           )) AS matched \
           FROM {table} \
           WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
             AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
             AND ((src_ip BETWEEN toIPv6(?) AND toIPv6(?)) \
               OR (dest_ip BETWEEN toIPv6(?) AND toIPv6(?))) \
         ) GROUP BY target_key LIMIT {CIDR_CHUNK_SIZE}"
    );
    sql.push_str(settings);
    let mut binds = Vec::with_capacity(entries.len() * 3 + 6);
    for entry in entries {
        binds.push(Bind::Text(entry.id.clone()));
        binds.push(Bind::Text(entry.start.clone()));
        binds.push(Bind::Text(entry.end.clone()));
    }
    binds.push(Bind::Micros(from.timestamp_micros()));
    binds.push(Bind::Micros(to.timestamp_micros()));
    binds.push(Bind::Text(bounds.0.clone()));
    binds.push(Bind::Text(bounds.1.clone()));
    binds.push(Bind::Text(bounds.0.clone()));
    binds.push(Bind::Text(bounds.1.clone()));
    (sql, binds)
}

async fn query_cidr_table(
    state: &AppState,
    ctx: &StatsContext,
    table: &'static str,
    entries: &[CidrEntry],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<CidrStatRow>, ApiError> {
    let ranges: Vec<(String, String)> = entries
        .iter()
        .map(|entry| (entry.start.clone(), entry.end.clone()))
        .collect();
    let Some(bounds) = cidr_range_bounds(&ranges) else {
        return Err(ApiError::internal(
            "watchlist CIDR chunk has no valid numeric bounds",
            &"invalid bounds",
        ));
    };
    query_with_budget(
        state,
        ctx,
        "failed to query watchlist cidr stats",
        move |settings| build_cidr_query(table, entries, &bounds, from, to, settings),
    )
    .await
}

#[derive(Debug, Clone)]
struct DomainAggregate {
    count: u64,
    first_ts: DateTime<Utc>,
    last_ts: DateTime<Utc>,
}

async fn fill_domain_stats(
    state: &AppState,
    ctx: &StatsContext,
    targets: &[WatchTarget],
    items: &mut [WatchTargetStats],
    indices: &[usize],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) {
    let mut failed = false;
    for (chunk_pos, chunk) in indices.chunks(DOMAIN_CHUNK_SIZE).enumerate() {
        let chunk_start = chunk_pos * DOMAIN_CHUNK_SIZE;
        if failed || ctx.budget.exhausted() {
            mark_traffic_unavailable(items, &indices[chunk_start..]);
            break;
        }
        let values: Vec<String> = chunk
            .iter()
            .map(|&index| targets[index].value.to_ascii_lowercase())
            .collect();
        let lookup: HashMap<String, usize> = chunk
            .iter()
            .map(|&index| (targets[index].value.to_ascii_lowercase(), index))
            .collect();
        let dns = query_domain_table(state, ctx, "dns", "query", &values, from, to);
        let tls = query_domain_table(state, ctx, "tls", "sni", &values, from, to);
        let http = query_domain_table(state, ctx, "http", "hostname", &values, from, to);
        let (dns, tls, http) = tokio::join!(dns, tls, http);
        let tables = [dns, tls, http];
        if let Some(err) = tables.iter().find_map(|result| result.as_ref().err()) {
            warn_unavailable("domain traffic", err);
            let touched: Vec<usize> = chunk.to_vec();
            mark_traffic_unavailable(items, &touched);
            failed = true;
            continue;
        }
        let mut combined: HashMap<String, DomainAggregate> = HashMap::new();
        for rows in tables.into_iter().flatten() {
            for row in rows {
                let key = row.matched.to_ascii_lowercase();
                combined
                    .entry(key)
                    .and_modify(|aggregate| {
                        aggregate.count = aggregate.count.saturating_add(row.count);
                        if row.first_ts < aggregate.first_ts {
                            aggregate.first_ts = row.first_ts;
                        }
                        if row.last_ts > aggregate.last_ts {
                            aggregate.last_ts = row.last_ts;
                        }
                    })
                    .or_insert(DomainAggregate {
                        count: row.count,
                        first_ts: row.first_ts,
                        last_ts: row.last_ts,
                    });
            }
        }
        for (key, aggregate) in combined {
            if let Some(&index) = lookup.get(&key) {
                items[index].traffic_status = STATUS_OK.to_owned();
                items[index].traffic = Some(metric_from_times(
                    aggregate.count,
                    aggregate.first_ts,
                    aggregate.last_ts,
                ));
            }
        }
    }
}

fn build_domain_query(
    table: &'static str,
    column: &'static str,
    domains: &[String],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    settings: &str,
) -> (String, Vec<Bind>) {
    let placeholders = vec!["?"; domains.len()].join(", ");
    // `toDate(ts)` is the partition key, so the inclusive time window limits
    // partitions scanned; `col != ''` trims the arrayJoin input and the
    // request deadline/timeout plus the 64-target chunk cap bound the cost.
    let mut sql = format!(
        "SELECT matched, count() AS count, min(ts) AS first_ts, max(ts) AS last_ts \
         FROM ( \
           SELECT ts, arrayJoin(arrayFilter( \
             d -> lowerUTF8({column}) = d \
               OR endsWith(lowerUTF8({column}), concat('.', d)), \
             [{placeholders}] \
           )) AS matched \
           FROM {table} \
           WHERE ts >= fromUnixTimestamp64Micro(?, 'UTC') \
             AND ts <= fromUnixTimestamp64Micro(?, 'UTC') \
             AND {column} != '' \
         ) GROUP BY matched LIMIT {DOMAIN_CHUNK_SIZE}"
    );
    sql.push_str(settings);
    let mut binds: Vec<Bind> = domains.iter().cloned().map(Bind::Text).collect();
    binds.push(Bind::Micros(from.timestamp_micros()));
    binds.push(Bind::Micros(to.timestamp_micros()));
    (sql, binds)
}

async fn query_domain_table(
    state: &AppState,
    ctx: &StatsContext,
    table: &'static str,
    column: &'static str,
    domains: &[String],
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<DomainStatRow>, ApiError> {
    query_with_budget(
        state,
        ctx,
        "failed to query watchlist domain stats",
        move |settings| build_domain_query(table, column, domains, from, to, settings),
    )
    .await
}

// --- hits details ---------------------------------------------------------

#[derive(Debug, Clone)]
enum HitScope {
    Ip(String),
    Cidr { start: String, end: String },
    Port(u16),
    Domain(String),
}

fn target_scope(target: &WatchTarget) -> Result<HitScope, ApiError> {
    match target.target_type.as_str() {
        "ip" => Ok(HitScope::Ip(target.value.clone())),
        "cidr" => {
            let (start, end) = ipv6_range(&target.value).map_err(|_| {
                ApiError::internal("stored watchlist CIDR is invalid", &target.value)
            })?;
            Ok(HitScope::Cidr { start, end })
        }
        "port" => {
            let port = target.value.parse::<u16>().map_err(|_| {
                ApiError::internal("stored watchlist port is invalid", &target.value)
            })?;
            Ok(HitScope::Port(port))
        }
        "domain" => Ok(HitScope::Domain(target.value.to_ascii_lowercase())),
        other => Err(ApiError::internal(
            "stored watchlist target_type is invalid",
            &other,
        )),
    }
}

/// Push the target predicate shared by all hits detail queries.
fn push_scope(
    table: &str,
    scope: &HitScope,
    domain_column: &str,
    conditions: &mut Vec<String>,
    binds: &mut Vec<Bind>,
) {
    match scope {
        HitScope::Ip(ip) => {
            conditions.push(format!(
                "({table}.src_ip = toIPv6(?) OR {table}.dest_ip = toIPv6(?))"
            ));
            binds.push(Bind::Text(ip.clone()));
            binds.push(Bind::Text(ip.clone()));
        }
        HitScope::Cidr { start, end } => {
            conditions.push(format!(
                "(({table}.src_ip >= toIPv6(?) AND {table}.src_ip <= toIPv6(?)) \
                 OR ({table}.dest_ip >= toIPv6(?) AND {table}.dest_ip <= toIPv6(?)))"
            ));
            binds.push(Bind::Text(start.clone()));
            binds.push(Bind::Text(end.clone()));
            binds.push(Bind::Text(start.clone()));
            binds.push(Bind::Text(end.clone()));
        }
        HitScope::Port(port) => {
            conditions.push(format!("{table}.dest_port = ?"));
            binds.push(Bind::U16(*port));
        }
        HitScope::Domain(domain) => {
            conditions.push(format!(
                "(lowerUTF8({table}.{domain_column}) = ? \
                 OR endsWith(lowerUTF8({table}.{domain_column}), concat('.', ?)))"
            ));
            binds.push(Bind::Text(domain.clone()));
            binds.push(Bind::Text(domain.clone()));
        }
    }
}

fn push_window(
    table: &str,
    conditions: &mut Vec<String>,
    binds: &mut Vec<Bind>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) {
    conditions.push(format!("{table}.ts >= fromUnixTimestamp64Micro(?, 'UTC')"));
    binds.push(Bind::Micros(from.timestamp_micros()));
    conditions.push(format!("{table}.ts <= fromUnixTimestamp64Micro(?, 'UTC')"));
    binds.push(Bind::Micros(to.timestamp_micros()));
}

struct AlertDetail {
    severities: Vec<SeverityRow>,
    status_ids: Vec<u64>,
    recent: Vec<AlertSampleRow>,
}

struct TrafficDetail {
    bytes: Option<u64>,
    packets: Option<u64>,
    recent: Vec<WatchTrafficSample>,
    recent_truncated: bool,
}

async fn fetch_alerts_detail(
    state: &AppState,
    ctx: &StatsContext,
    scope: &HitScope,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<AlertDetail, ApiError> {
    let severities = fetch_alert_severities(state, ctx, scope, from, to);
    let status_ids = fetch_alert_status_ids(state, ctx, scope, from, to);
    let recent = fetch_alert_recent(state, ctx, scope, from, to);
    let (severities, status_ids, recent) = tokio::join!(severities, status_ids, recent);
    Ok(AlertDetail {
        severities: severities?,
        status_ids: status_ids?,
        recent: recent?,
    })
}

async fn fetch_alert_severities(
    state: &AppState,
    ctx: &StatsContext,
    scope: &HitScope,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<SeverityRow>, ApiError> {
    let mut conditions = Vec::new();
    let mut binds = Vec::new();
    push_scope("alerts", scope, "query", &mut conditions, &mut binds);
    push_window("alerts", &mut conditions, &mut binds, from, to);
    let where_sql = conditions.join(" AND ");
    query_with_budget(
        state,
        ctx,
        "failed to query watchlist alert severities",
        move |settings| {
            let mut sql = format!(
                "SELECT severity, count() AS count FROM alerts WHERE {where_sql} \
                 GROUP BY severity ORDER BY severity ASC LIMIT 256"
            );
            sql.push_str(settings);
            (sql, binds)
        },
    )
    .await
}

async fn fetch_alert_status_ids(
    state: &AppState,
    ctx: &StatsContext,
    scope: &HitScope,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<u64>, ApiError> {
    let mut conditions = Vec::new();
    let mut binds = Vec::new();
    push_scope("alerts", scope, "query", &mut conditions, &mut binds);
    push_window("alerts", &mut conditions, &mut binds, from, to);
    let where_sql = conditions.join(" AND ");
    let rows: Vec<AlertIdRow> = query_with_budget(
        state,
        ctx,
        "failed to query watchlist alert status ids",
        move |settings| {
            let mut sql = format!(
                "SELECT alert_id FROM alerts WHERE {where_sql} \
                 ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT {ALERT_STATUS_FETCH}"
            );
            sql.push_str(settings);
            (sql, binds)
        },
    )
    .await?;
    Ok(rows.into_iter().map(|row| row.alert_id).collect())
}

async fn fetch_alert_recent(
    state: &AppState,
    ctx: &StatsContext,
    scope: &HitScope,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<AlertSampleRow>, ApiError> {
    let mut conditions = Vec::new();
    let mut binds = Vec::new();
    push_scope("alerts", scope, "query", &mut conditions, &mut binds);
    push_window("alerts", &mut conditions, &mut binds, from, to);
    let where_sql = conditions.join(" AND ");
    query_with_budget(
        state,
        ctx,
        "failed to query watchlist recent alerts",
        move |settings| {
            let mut sql = format!(
                "SELECT alert_id, ts, severity, event_type, signature, \
                 toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
                 src_port, dest_port, proto FROM alerts WHERE {where_sql} \
                 ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT {HITS_RECENT_FETCH}"
            );
            sql.push_str(settings);
            (sql, binds)
        },
    )
    .await
}

async fn fetch_flow_summary(
    state: &AppState,
    ctx: &StatsContext,
    scope: &HitScope,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<FlowSummaryRow, ApiError> {
    let mut conditions = Vec::new();
    let mut binds = Vec::new();
    push_scope("flows", scope, "query", &mut conditions, &mut binds);
    push_window("flows", &mut conditions, &mut binds, from, to);
    let where_sql = conditions.join(" AND ");
    query_one_with_budget(
        state,
        ctx,
        "failed to query watchlist flow totals",
        move |settings| {
            let mut sql = format!(
                "SELECT sum(bytes_toserver + bytes_toclient) AS bytes, \
                 sum(packets_toserver + packets_toclient) AS packets \
                 FROM flows WHERE {where_sql} LIMIT 1"
            );
            sql.push_str(settings);
            (sql, binds)
        },
    )
    .await
}

async fn fetch_flow_recent(
    state: &AppState,
    ctx: &StatsContext,
    scope: &HitScope,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<FlowSampleRow>, ApiError> {
    let mut conditions = Vec::new();
    let mut binds = Vec::new();
    push_scope("flows", scope, "query", &mut conditions, &mut binds);
    push_window("flows", &mut conditions, &mut binds, from, to);
    let where_sql = conditions.join(" AND ");
    query_with_budget(
        state,
        ctx,
        "failed to query watchlist recent flows",
        move |settings| {
            let mut sql = format!(
                "SELECT ts, flow_id, toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
                 src_port, dest_port, proto, app_proto, bytes_toserver, bytes_toclient, \
                 packets_toserver, packets_toclient FROM flows WHERE {where_sql} \
                 ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT {HITS_RECENT_FETCH}"
            );
            sql.push_str(settings);
            (sql, binds)
        },
    )
    .await
}

async fn fetch_dns_recent(
    state: &AppState,
    ctx: &StatsContext,
    domain: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<DnsSampleRow>, ApiError> {
    let scope = HitScope::Domain(domain.to_owned());
    let mut conditions = Vec::new();
    let mut binds = Vec::new();
    push_scope("dns", &scope, "query", &mut conditions, &mut binds);
    push_window("dns", &mut conditions, &mut binds, from, to);
    let where_sql = conditions.join(" AND ");
    query_with_budget(state, ctx, "failed to query watchlist recent dns events", move |settings| {
        let mut sql = format!(
            "SELECT ts, flow_id, toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
         src_port, dest_port, proto, app_proto, query, query_type, rcode, answers \
         FROM dns WHERE {where_sql} ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT {HITS_RECENT_FETCH}"
        );
        sql.push_str(settings);
        (sql, binds)
    })
    .await
}

async fn fetch_tls_recent(
    state: &AppState,
    ctx: &StatsContext,
    domain: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<TlsSampleRow>, ApiError> {
    let scope = HitScope::Domain(domain.to_owned());
    let mut conditions = Vec::new();
    let mut binds = Vec::new();
    push_scope("tls", &scope, "sni", &mut conditions, &mut binds);
    push_window("tls", &mut conditions, &mut binds, from, to);
    let where_sql = conditions.join(" AND ");
    query_with_budget(state, ctx, "failed to query watchlist recent tls events", move |settings| {
        let mut sql = format!(
            "SELECT ts, flow_id, toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
         src_port, dest_port, proto, app_proto, sni, tls_version, ja3 \
         FROM tls WHERE {where_sql} ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT {HITS_RECENT_FETCH}"
        );
        sql.push_str(settings);
        (sql, binds)
    })
    .await
}

async fn fetch_http_recent(
    state: &AppState,
    ctx: &StatsContext,
    domain: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<HttpSampleRow>, ApiError> {
    let scope = HitScope::Domain(domain.to_owned());
    let mut conditions = Vec::new();
    let mut binds = Vec::new();
    push_scope("http", &scope, "hostname", &mut conditions, &mut binds);
    push_window("http", &mut conditions, &mut binds, from, to);
    let where_sql = conditions.join(" AND ");
    query_with_budget(state, ctx, "failed to query watchlist recent http events", move |settings| {
        let mut sql = format!(
            "SELECT ts, flow_id, toString(src_ip) AS src_ip, toString(dest_ip) AS dest_ip, \
         src_port, dest_port, proto, app_proto, hostname, method, uri, status \
         FROM http WHERE {where_sql} ORDER BY ts DESC, flow_id DESC, sensor_id DESC LIMIT {HITS_RECENT_FETCH}"
        );
        sql.push_str(settings);
        (sql, binds)
    })
    .await
}

fn nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn truncate_detail(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let truncated: String = trimmed.chars().take(DETAIL_MAX_CHARS).collect();
    Some(truncated)
}

fn severity_label(severity: u8) -> &'static str {
    match severity {
        1 => "critical",
        2 => "high",
        3 => "medium",
        _ => "low",
    }
}

fn severity_rank(severity: u8) -> u8 {
    match severity {
        1 => 0,
        2 => 1,
        3 => 2,
        _ => 3,
    }
}

async fn fetch_traffic_detail(
    state: &AppState,
    ctx: &StatsContext,
    target: &WatchTarget,
    scope: &HitScope,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<TrafficDetail, ApiError> {
    if target.target_type == "domain" {
        let domain = match scope {
            HitScope::Domain(domain) => domain.as_str(),
            _ => "",
        };
        let dns = fetch_dns_recent(state, ctx, domain, from, to);
        let tls = fetch_tls_recent(state, ctx, domain, from, to);
        let http = fetch_http_recent(state, ctx, domain, from, to);
        let (dns, tls, http) = tokio::join!(dns, tls, http);
        let mut samples: Vec<WatchTrafficSample> = Vec::new();
        for row in dns? {
            samples.push(WatchTrafficSample {
                source: "dns".to_owned(),
                ts: rfc3339(row.ts),
                src_ip: display_ip(&row.src_ip),
                dst_ip: display_ip(&row.dest_ip),
                src_port: row.src_port,
                dst_port: row.dest_port,
                proto: nonempty(row.proto),
                app_proto: nonempty(row.app_proto),
                bytes: None,
                packets: None,
                flow_id: Some(row.flow_id.to_string()),
                domain: nonempty(row.query),
                detail: truncate_detail(format!(
                    "{} {} {}",
                    row.query_type,
                    row.rcode,
                    row.answers.join(",")
                )),
            });
        }
        for row in tls? {
            samples.push(WatchTrafficSample {
                source: "tls".to_owned(),
                ts: rfc3339(row.ts),
                src_ip: display_ip(&row.src_ip),
                dst_ip: display_ip(&row.dest_ip),
                src_port: row.src_port,
                dst_port: row.dest_port,
                proto: nonempty(row.proto),
                app_proto: nonempty(row.app_proto),
                bytes: None,
                packets: None,
                flow_id: Some(row.flow_id.to_string()),
                domain: nonempty(row.sni),
                detail: truncate_detail(format!("{} {}", row.tls_version, row.ja3)),
            });
        }
        for row in http? {
            samples.push(WatchTrafficSample {
                source: "http".to_owned(),
                ts: rfc3339(row.ts),
                src_ip: display_ip(&row.src_ip),
                dst_ip: display_ip(&row.dest_ip),
                src_port: row.src_port,
                dst_port: row.dest_port,
                proto: nonempty(row.proto),
                app_proto: nonempty(row.app_proto),
                bytes: None,
                packets: None,
                flow_id: Some(row.flow_id.to_string()),
                domain: nonempty(row.hostname),
                detail: truncate_detail(format!("{} {} {}", row.method, row.uri, row.status)),
            });
        }
        samples.sort_by(|left, right| {
            right
                .ts
                .cmp(&left.ts)
                .then_with(|| left.source.cmp(&right.source))
        });
        let recent_truncated = samples.len() > HITS_RECENT_LIMIT;
        samples.truncate(HITS_RECENT_LIMIT);
        return Ok(TrafficDetail {
            bytes: None,
            packets: None,
            recent: samples,
            recent_truncated,
        });
    }
    let summary = fetch_flow_summary(state, ctx, scope, from, to);
    let recent = fetch_flow_recent(state, ctx, scope, from, to);
    let (summary, recent) = tokio::join!(summary, recent);
    let summary = summary?;
    let rows = recent?;
    let recent_truncated = rows.len() > HITS_RECENT_LIMIT;
    let recent = rows
        .into_iter()
        .take(HITS_RECENT_LIMIT)
        .map(|row| WatchTrafficSample {
            source: "flows".to_owned(),
            ts: rfc3339(row.ts),
            src_ip: display_ip(&row.src_ip),
            dst_ip: display_ip(&row.dest_ip),
            src_port: row.src_port,
            dst_port: row.dest_port,
            proto: nonempty(row.proto),
            app_proto: nonempty(row.app_proto),
            bytes: Some(row.bytes_toserver.saturating_add(row.bytes_toclient)),
            packets: Some(row.packets_toserver.saturating_add(row.packets_toclient)),
            flow_id: Some(row.flow_id.to_string()),
            domain: None,
            detail: None,
        })
        .collect();
    Ok(TrafficDetail {
        bytes: Some(summary.bytes),
        packets: Some(summary.packets),
        recent,
        recent_truncated,
    })
}

/// Compute the hits response body parts (stats + alerts + traffic) for one
/// target. ClickHouse failures degrade only the affected section.
pub async fn compute_hits_for_target(
    state: &AppState,
    target: &WatchTarget,
    window_days: u32,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<(WatchTargetStats, WatchHitsAlerts, WatchHitsTraffic), ApiError> {
    let ctx = StatsContext::new(state);
    let bundle = compute_stats_window_with(
        state,
        &ctx,
        MetricNeeds::BOTH,
        std::slice::from_ref(target),
        window_days,
        from,
        to,
        now,
    )
    .await;
    let mut stats = bundle.items.into_iter().next().unwrap_or_else(|| {
        WatchTargetStats::initial(target, window_days, &rfc3339(now), MetricNeeds::BOTH)
    });
    let kind = if target.target_type == "domain" {
        "events"
    } else {
        "flows"
    };
    let scope = match target_scope(target) {
        Ok(scope) => Some(scope),
        Err(err) => {
            warn_invalid_target(&target.target_type, &target.id, &err.to_string());
            None
        }
    };
    let alerts_count = stats.alerts.as_ref().map_or(0, |metric| metric.count);
    let traffic_count = stats.traffic.as_ref().map_or(0, |metric| metric.count);
    let need_alert_queries = stats.alerts_status == STATUS_OK && alerts_count > 0;
    let need_traffic_queries = stats.traffic_status == STATUS_OK && traffic_count > 0;

    let alerts_future = async {
        if !need_alert_queries {
            return None;
        }
        let Some(scope) = scope.as_ref() else {
            return Some(Err(ApiError::unavailable(
                "watchlist target value is invalid",
            )));
        };
        Some(fetch_alerts_detail(state, &ctx, scope, from, to).await)
    };
    let traffic_future = async {
        if !need_traffic_queries {
            return None;
        }
        let Some(scope) = scope.as_ref() else {
            return Some(Err(ApiError::unavailable(
                "watchlist target value is invalid",
            )));
        };
        Some(fetch_traffic_detail(state, &ctx, target, scope, from, to).await)
    };
    let (alerts_result, traffic_result) = tokio::join!(alerts_future, traffic_future);

    let mut alerts_section = if stats.alerts_status == STATUS_OK && alerts_count == 0 {
        WatchHitsAlerts::empty(STATUS_OK)
    } else {
        WatchHitsAlerts::empty(&stats.alerts_status)
    };
    match alerts_result {
        Some(Ok(detail)) => {
            let status_truncated = detail.status_ids.len() > ALERT_STATUS_SAMPLE_LIMIT;
            let sampled_ids: Vec<u64> = detail
                .status_ids
                .iter()
                .take(ALERT_STATUS_SAMPLE_LIMIT)
                .copied()
                .collect();
            let mut all_ids = sampled_ids.clone();
            all_ids.extend(detail.recent.iter().map(|row| row.alert_id));
            let states = load_alert_states(state.auth.pool(), &all_ids).await?;
            let mut by_status_counts: BTreeMap<u8, u64> = BTreeMap::new();
            for id in &sampled_ids {
                let status = states.get(id).map(String::as_str).unwrap_or("open");
                let rank = match status {
                    "open" => 0,
                    "acknowledged" => 1,
                    "closed" => 2,
                    "false_positive" => 3,
                    _ => 0,
                };
                *by_status_counts.entry(rank).or_insert(0) += 1;
            }
            let by_status = by_status_counts
                .into_iter()
                .filter_map(|(rank, count)| {
                    let status = match rank {
                        0 => "open",
                        1 => "acknowledged",
                        2 => "closed",
                        _ => "false_positive",
                    };
                    (count > 0).then_some(WatchStatusCount {
                        status: status.to_owned(),
                        count,
                    })
                })
                .collect();
            let mut severity_counts: BTreeMap<u8, (u64, &'static str)> = BTreeMap::new();
            for row in detail.severities {
                let rank = severity_rank(row.severity);
                let label = severity_label(row.severity);
                severity_counts
                    .entry(rank)
                    .and_modify(|entry| entry.0 = entry.0.saturating_add(row.count))
                    .or_insert((row.count, label));
            }
            let by_severity = severity_counts
                .into_values()
                .map(|(count, severity)| WatchSeverityCount {
                    severity: severity.to_owned(),
                    count,
                })
                .collect();
            let recent_truncated = detail.recent.len() > HITS_RECENT_LIMIT;
            let recent = detail
                .recent
                .into_iter()
                .take(HITS_RECENT_LIMIT)
                .map(|row| WatchAlertSample {
                    alert_id: row.alert_id,
                    ts: rfc3339(row.ts),
                    severity: severity_label(row.severity).to_owned(),
                    event_type: row.event_type,
                    signature: row.signature,
                    src_ip: display_ip(&row.src_ip),
                    dst_ip: display_ip(&row.dest_ip),
                    src_port: row.src_port,
                    dst_port: row.dest_port,
                    proto: row.proto,
                    triage_status: Some(
                        states
                            .get(&row.alert_id)
                            .cloned()
                            .unwrap_or_else(|| "open".to_owned()),
                    ),
                })
                .collect();
            let alerts_metric = stats.alerts.as_ref();
            alerts_section = WatchHitsAlerts {
                status: STATUS_OK.to_owned(),
                count: alerts_metric.map_or(0, |metric| metric.count),
                first_at: alerts_metric.and_then(|metric| metric.first_at.clone()),
                last_at: alerts_metric.and_then(|metric| metric.last_at.clone()),
                by_severity,
                by_status,
                status_truncated,
                recent,
                recent_truncated,
            };
        }
        Some(Err(err)) => {
            warn_unavailable("alert details", &err);
            stats.alerts_status = STATUS_UNAVAILABLE.to_owned();
            stats.alerts = None;
            alerts_section = WatchHitsAlerts::empty(STATUS_UNAVAILABLE);
        }
        None => {}
    }

    let mut traffic_section = WatchHitsTraffic::empty(&stats.traffic_status, kind);
    match traffic_result {
        Some(Ok(detail)) => {
            let traffic_metric = stats.traffic.as_ref();
            traffic_section = WatchHitsTraffic {
                status: STATUS_OK.to_owned(),
                kind: kind.to_owned(),
                count: traffic_metric.map_or(0, |metric| metric.count),
                first_at: traffic_metric.and_then(|metric| metric.first_at.clone()),
                last_at: traffic_metric.and_then(|metric| metric.last_at.clone()),
                bytes: detail.bytes,
                packets: detail.packets,
                recent: detail.recent,
                recent_truncated: detail.recent_truncated,
            };
        }
        Some(Err(err)) => {
            warn_unavailable("traffic details", &err);
            stats.traffic_status = STATUS_UNAVAILABLE.to_owned();
            stats.traffic = None;
            traffic_section = WatchHitsTraffic::empty(STATUS_UNAVAILABLE, kind);
        }
        None => {
            if stats.traffic_status == STATUS_OK {
                // count == 0: no recent rows; flow totals are zero.
                traffic_section.bytes = (kind == "flows").then_some(0);
                traffic_section.packets = (kind == "flows").then_some(0);
            }
        }
    }

    stats.finalize();
    Ok((stats, alerts_section, traffic_section))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metric(count: u64, last: Option<&str>) -> Option<WatchStatsMetric> {
        Some(WatchStatsMetric {
            count,
            first_at: last.map(str::to_owned),
            last_at: last.map(str::to_owned),
        })
    }

    fn item(
        alerts_status: &str,
        alerts: Option<WatchStatsMetric>,
        traffic_status: &str,
        traffic: Option<WatchStatsMetric>,
    ) -> WatchTargetStats {
        let mut stats = WatchTargetStats {
            window_days: 7,
            computed_at: "2026-12-24T00:00:00.000000Z".to_owned(),
            alerts_status: alerts_status.to_owned(),
            alerts,
            traffic_status: traffic_status.to_owned(),
            traffic,
            hit: None,
            last_hit_at: None,
        };
        stats.finalize();
        stats
    }

    #[test]
    fn bundle_status_treats_domain_unsupported_alerts_as_not_queried() {
        let all_ok = vec![
            item(STATUS_OK, metric(1, None), STATUS_OK, metric(0, None)),
            item(STATUS_UNSUPPORTED, None, STATUS_OK, metric(2, None)),
        ];
        assert_eq!(bundle_status(&all_ok), STATUS_OK);

        let partial = vec![item(
            STATUS_OK,
            metric(1, Some("2026-12-24T01:00:00.000000Z")),
            STATUS_UNAVAILABLE,
            None,
        )];
        assert_eq!(bundle_status(&partial), STATUS_PARTIAL);

        let all_unavailable = vec![item(STATUS_UNAVAILABLE, None, STATUS_UNAVAILABLE, None)];
        assert_eq!(bundle_status(&all_unavailable), STATUS_UNAVAILABLE);

        // Domain alerts unsupported does not rescue an unavailable traffic
        // metric into "partial": the only queried metric failed.
        let domain_traffic_down = vec![item(STATUS_UNSUPPORTED, None, STATUS_UNAVAILABLE, None)];
        assert_eq!(bundle_status(&domain_traffic_down), STATUS_UNAVAILABLE);

        assert_eq!(bundle_status(&[]), STATUS_UNAVAILABLE);
    }

    #[test]
    fn finalize_derives_hit_and_latest_timestamp_from_available_sources() {
        let none_hit = item(STATUS_OK, metric(0, None), STATUS_OK, metric(0, None));
        assert_eq!(none_hit.hit, Some(false));
        assert!(none_hit.last_hit_at.is_none());

        let traffic_hit = item(
            STATUS_UNSUPPORTED,
            None,
            STATUS_OK,
            metric(2, Some("2026-12-24T05:00:00.000000Z")),
        );
        assert_eq!(traffic_hit.hit, Some(true));
        assert_eq!(
            traffic_hit.last_hit_at.as_deref(),
            Some("2026-12-24T05:00:00.000000Z")
        );

        let both_hit = item(
            STATUS_OK,
            metric(1, Some("2026-12-24T01:00:00.000000Z")),
            STATUS_OK,
            metric(3, Some("2026-12-24T03:00:00.000000Z")),
        );
        assert_eq!(both_hit.hit, Some(true));
        assert_eq!(
            both_hit.last_hit_at.as_deref(),
            Some("2026-12-24T03:00:00.000000Z")
        );

        let alerts_only = item(
            STATUS_OK,
            metric(1, Some("2026-12-24T03:00:00.000000Z")),
            STATUS_UNAVAILABLE,
            None,
        );
        assert_eq!(alerts_only.hit, Some(true));
        assert_eq!(
            alerts_only.last_hit_at.as_deref(),
            Some("2026-12-24T03:00:00.000000Z")
        );

        let unknown = item(STATUS_UNAVAILABLE, None, STATUS_UNAVAILABLE, None);
        assert_eq!(unknown.hit, None);
        assert!(unknown.last_hit_at.is_none());
    }

    #[test]
    fn severity_labels_follow_the_existing_alert_convention() {
        assert_eq!(severity_label(1), "critical");
        assert_eq!(severity_label(2), "high");
        assert_eq!(severity_label(3), "medium");
        assert_eq!(severity_label(4), "low");
        assert_eq!(severity_label(9), "low");
        assert!(severity_rank(1) < severity_rank(2));
        assert!(severity_rank(2) < severity_rank(3));
        assert!(severity_rank(3) < severity_rank(4));
    }

    #[test]
    fn match_needs_and_required_metrics_follow_the_filter() {
        assert_eq!(
            MetricNeeds::for_match("alerts"),
            MetricNeeds {
                alerts: true,
                traffic: false
            }
        );
        assert_eq!(
            MetricNeeds::for_match("traffic"),
            MetricNeeds {
                alerts: false,
                traffic: true
            }
        );
        assert_eq!(
            MetricNeeds::for_match("no_traffic"),
            MetricNeeds {
                alerts: false,
                traffic: true
            }
        );
        for filter in ["hit", "no_hit", "any", "unknown"] {
            assert_eq!(
                MetricNeeds::for_match(filter),
                MetricNeeds::BOTH,
                "{filter}"
            );
        }

        let domain_hit = item(
            STATUS_UNSUPPORTED,
            None,
            STATUS_OK,
            metric(2, Some("2026-12-24T05:00:00.000000Z")),
        );
        assert!(required_metrics_available(&domain_hit, "alerts"));
        assert!(required_metrics_available(&domain_hit, "traffic"));
        assert!(required_metrics_available(&domain_hit, "hit"));
        assert!(required_metrics_available(&domain_hit, "no_hit"));
        assert!(stats_match("hit", &domain_hit));
        assert!(!stats_match("no_hit", &domain_hit));
        assert!(!stats_match("alerts", &domain_hit));
        assert!(stats_match("traffic", &domain_hit));
        assert!(!stats_match("no_traffic", &domain_hit));

        let domain_down = item(STATUS_UNSUPPORTED, None, STATUS_UNAVAILABLE, None);
        assert!(required_metrics_available(&domain_down, "alerts"));
        assert!(!required_metrics_available(&domain_down, "traffic"));
        assert!(!required_metrics_available(&domain_down, "hit"));

        let alerts_only_ok = item(
            STATUS_OK,
            metric(1, Some("2026-12-24T01:00:00.000000Z")),
            STATUS_UNAVAILABLE,
            None,
        );
        assert!(required_metrics_available(&alerts_only_ok, "alerts"));
        assert!(!required_metrics_available(&alerts_only_ok, "traffic"));
        assert!(!required_metrics_available(&alerts_only_ok, "hit"));
        // Unavailable metrics do not break a match filter that only needs the
        // other metric.
        assert!(!required_metrics_available(&alerts_only_ok, "no_traffic"));
        assert!(stats_match("alerts", &alerts_only_ok));
        // `hit` uses available metrics, but the request-level decision rejects
        // this target because `hit` requires both alerts and traffic.
        assert!(stats_match("hit", &alerts_only_ok));
    }

    #[test]
    fn chunk_sizes_and_query_bind_counts_stay_aligned() {
        let from = DateTime::parse_from_rfc3339("2026-12-24T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let to = DateTime::parse_from_rfc3339("2026-12-24T01:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let settings = " SETTINGS max_execution_time = 8, max_threads = 2, max_result_rows = 10000";
        assert_eq!(IP_CHUNK_SIZE, 200);
        assert_eq!(PORT_CHUNK_SIZE, 200);
        assert_eq!(CIDR_CHUNK_SIZE, 64);
        assert_eq!(DOMAIN_CHUNK_SIZE, 64);
        assert_eq!(
            (0..401_usize)
                .collect::<Vec<_>>()
                .chunks(IP_CHUNK_SIZE)
                .count(),
            3
        );
        assert_eq!(
            (0..401_usize)
                .collect::<Vec<_>>()
                .chunks(PORT_CHUNK_SIZE)
                .count(),
            3
        );
        assert_eq!(
            (0..129_usize)
                .collect::<Vec<_>>()
                .chunks(CIDR_CHUNK_SIZE)
                .count(),
            3
        );
        assert_eq!(
            (0..129_usize)
                .collect::<Vec<_>>()
                .chunks(DOMAIN_CHUNK_SIZE)
                .count(),
            3
        );

        let ips: Vec<String> = (0..IP_CHUNK_SIZE).map(|i| format!("10.0.0.{i}")).collect();
        let (sql, binds) = build_ip_query("alerts", &ips, from, to, settings);
        assert!(sql.contains("LIMIT 200"));
        assert!(sql.ends_with(settings));
        assert_eq!(binds.len(), 2 + 3 * IP_CHUNK_SIZE);
        assert!(matches!(binds[0], Bind::Micros(_)));
        assert!(matches!(binds[1], Bind::Micros(_)));
        for (offset, expected) in ips.iter().enumerate() {
            assert!(matches!(&binds[2 + offset], Bind::Text(value) if value == expected));
            assert!(
                matches!(&binds[2 + IP_CHUNK_SIZE + offset], Bind::Text(value) if value == expected)
            );
            assert!(
                matches!(&binds[2 + 2 * IP_CHUNK_SIZE + offset], Bind::Text(value) if value == expected)
            );
        }

        let ports: Vec<u16> = (1..=u16::try_from(PORT_CHUNK_SIZE).unwrap()).collect();
        let (sql, binds) = build_port_query("flows", &ports, from, to, settings);
        assert!(sql.contains("LIMIT 200"));
        assert_eq!(binds.len(), 2 + PORT_CHUNK_SIZE);
        assert!(matches!(binds[0], Bind::Micros(_)));
        assert!(matches!(binds[1], Bind::Micros(_)));
        assert!(matches!(binds[2], Bind::U16(1)));
        assert!(matches!(binds[2 + PORT_CHUNK_SIZE - 1], Bind::U16(200)));

        let entries: Vec<CidrEntry> = (0..CIDR_CHUNK_SIZE)
            .map(|i| {
                let value = format!("10.0.{i}.0/24");
                let (start, end) = ipv6_range(&value).unwrap();
                CidrEntry {
                    index: i,
                    id: format!("id-{i}"),
                    start,
                    end,
                }
            })
            .collect();
        let ranges: Vec<(String, String)> = entries
            .iter()
            .map(|entry| (entry.start.clone(), entry.end.clone()))
            .collect();
        let bounds = cidr_range_bounds(&ranges).unwrap();
        let (sql, binds) = build_cidr_query("alerts", &entries, &bounds, from, to, settings);
        assert!(sql.contains("BETWEEN toIPv6(?) AND toIPv6(?)"));
        assert!(sql.contains("LIMIT 64"));
        assert_eq!(binds.len(), 3 * CIDR_CHUNK_SIZE + 2 + 4);
        assert!(matches!(&binds[0], Bind::Text(value) if value == "id-0"));
        assert!(matches!(&binds[1], Bind::Text(_)));
        assert!(matches!(&binds[3 * CIDR_CHUNK_SIZE], Bind::Micros(_)));
        assert!(matches!(&binds[3 * CIDR_CHUNK_SIZE + 1], Bind::Micros(_)));
        assert!(matches!(&binds[3 * CIDR_CHUNK_SIZE + 2], Bind::Text(value) if value == &bounds.0));
        assert!(matches!(&binds[3 * CIDR_CHUNK_SIZE + 3], Bind::Text(value) if value == &bounds.1));
        assert!(matches!(&binds[3 * CIDR_CHUNK_SIZE + 4], Bind::Text(value) if value == &bounds.0));
        assert!(matches!(&binds[3 * CIDR_CHUNK_SIZE + 5], Bind::Text(value) if value == &bounds.1));

        let domains: Vec<String> = (0..DOMAIN_CHUNK_SIZE)
            .map(|i| format!("d{i}.example"))
            .collect();
        let (sql, binds) = build_domain_query("dns", "query", &domains, from, to, settings);
        assert!(sql.contains("query != ''"));
        assert!(sql.contains("LIMIT 64"));
        assert_eq!(binds.len(), DOMAIN_CHUNK_SIZE + 2);
        assert!(matches!(&binds[0], Bind::Text(value) if value == "d0.example"));
        assert!(matches!(&binds[DOMAIN_CHUNK_SIZE], Bind::Micros(_)));
        assert!(matches!(&binds[DOMAIN_CHUNK_SIZE + 1], Bind::Micros(_)));
    }

    #[test]
    fn cidr_bounds_use_numeric_order_and_handle_ipv4_mapped_and_ipv6() {
        let (a_start, a_end) = ipv6_range("10.0.0.0/8").unwrap();
        let (b_start, b_end) = ipv6_range("10.1.0.0/16").unwrap();
        // Deliberately out of lexical/numeric order; the wider /8 bounds win.
        let bounds = cidr_range_bounds(&[
            (b_start.clone(), b_end.clone()),
            (a_start.clone(), a_end.clone()),
        ])
        .unwrap();
        assert_eq!(bounds.0, a_start);
        assert_eq!(bounds.1, a_end);

        // Lexical order says "::ffff:10:0" < "::ffff:2:0", numeric order is
        // the opposite; the bounds must follow numeric order.
        let bounds = cidr_range_bounds(&[
            ("::ffff:2:0".to_owned(), "::ffff:2:ffff".to_owned()),
            ("::ffff:10:0".to_owned(), "::ffff:10:ffff".to_owned()),
        ])
        .unwrap();
        assert_eq!(
            bounds.0.parse::<Ipv6Addr>().unwrap(),
            "::ffff:2:0".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            bounds.1.parse::<Ipv6Addr>().unwrap(),
            "::ffff:10:ffff".parse::<Ipv6Addr>().unwrap()
        );

        // Cross-byte boundary: 0x00ff < 0x0100 despite lexical order.
        let bounds = cidr_range_bounds(&[
            ("::ffff:100:0".to_owned(), "::ffff:100:ffff".to_owned()),
            ("::ffff:ff:0".to_owned(), "::ffff:ff:ffff".to_owned()),
        ])
        .unwrap();
        assert_eq!(
            bounds.0.parse::<Ipv6Addr>().unwrap(),
            "::ffff:ff:0".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            bounds.1.parse::<Ipv6Addr>().unwrap(),
            "::ffff:100:ffff".parse::<Ipv6Addr>().unwrap()
        );

        let (v6_start, v6_end) = ipv6_range("2001:db8::/32").unwrap();
        let bounds = cidr_range_bounds(&[
            (
                "2001:db9::".to_owned(),
                "2001:db9:ffff:ffff:ffff:ffff:ffff:ffff".to_owned(),
            ),
            (v6_start.clone(), v6_end.clone()),
        ])
        .unwrap();
        assert_eq!(bounds.0, v6_start);
        assert_eq!(bounds.1, "2001:db9:ffff:ffff:ffff:ffff:ffff:ffff");
        assert_eq!(ipv6_numeric("10.0.0.1"), ipv6_numeric("::ffff:10.0.0.1"));
        assert_eq!(cidr_range_bounds(&[]), None);
    }

    #[test]
    fn stats_window_uses_utc_micros() {
        let now = DateTime::parse_from_rfc3339("2026-12-24T12:00:00.123456Z")
            .unwrap()
            .with_timezone(&Utc);
        let (from, to) = stats_window(now, 7);
        assert_eq!(to, now);
        assert_eq!(
            from.timestamp_micros(),
            now.timestamp_micros() - 7 * 86_400 * 1_000_000
        );
        let (from1, to1) = stats_window(now, 1);
        assert_eq!(
            to1.timestamp_micros() - from1.timestamp_micros(),
            86_400 * 1_000_000
        );
        let (from30, _) = stats_window(now, 30);
        assert_eq!(
            now.timestamp_micros() - from30.timestamp_micros(),
            30 * 86_400 * 1_000_000
        );
    }

    #[test]
    fn ip_result_keys_fold_ipv4_mapped_addresses() {
        assert_eq!(canonical_result_ip("::ffff:10.0.0.1"), "10.0.0.1");
        assert_eq!(canonical_result_ip("::ffff:c000:201"), "192.0.2.1");
        assert_eq!(canonical_result_ip("10.0.0.1"), "10.0.0.1");
        assert_eq!(canonical_result_ip("2001:db8::1"), "2001:db8::1");
        assert_eq!(canonical_result_ip("::ffff:1:2:3:4"), "::ffff:1:2:3:4");
    }

    #[test]
    fn expired_budget_reports_zero_remaining() {
        let expired = QueryBudget::with_deadline(tokio::time::Instant::now());
        assert!(expired.exhausted());
        assert!(expired.remaining().is_zero());
        let future =
            QueryBudget::with_deadline(tokio::time::Instant::now() + Duration::from_millis(500));
        assert!(!future.exhausted());
        assert!(future.remaining() <= Duration::from_millis(500));
        assert!(
            future
                .settings_for_remaining(Duration::from_millis(500))
                .contains("max_execution_time = 1")
        );
    }

    fn test_target(target_type: &str, value: &str) -> WatchTarget {
        WatchTarget {
            id: "00000000-0000-7000-8000-000000000001".to_owned(),
            target_type: target_type.to_owned(),
            value: value.to_owned(),
            name: "name".to_owned(),
            note: String::new(),
            group_id: None,
            group_name: None,
            tags: Vec::new(),
            priority: "normal".to_owned(),
            enabled: true,
            created_by: None,
            created_by_name: None,
            created_at: "2026-12-24T00:00:00.000000Z".to_owned(),
            updated_at: "2026-12-24T00:00:00.000000Z".to_owned(),
            stats: None,
        }
    }

    #[test]
    fn match_alerts_domain_stats_shape_keeps_unqueried_traffic_unavailable() {
        let domain = test_target("domain", "example.com");
        let mut stats = WatchTargetStats::initial(
            &domain,
            7,
            "2026-12-24T00:00:00.000000Z",
            MetricNeeds::for_match("alerts"),
        );
        stats.finalize();
        assert_eq!(stats.alerts_status, STATUS_UNSUPPORTED);
        assert!(stats.alerts.is_none());
        assert_eq!(stats.traffic_status, STATUS_UNAVAILABLE);
        assert!(stats.traffic.is_none());
        assert_eq!(stats.hit, None);
        assert!(stats.last_hit_at.is_none());

        let ip = test_target("ip", "10.0.0.1");
        let mut traffic_stats = WatchTargetStats::initial(
            &ip,
            7,
            "2026-12-24T00:00:00.000000Z",
            MetricNeeds::for_match("traffic"),
        );
        traffic_stats.finalize();
        assert_eq!(traffic_stats.alerts_status, STATUS_UNAVAILABLE);
        assert!(traffic_stats.alerts.is_none());
        assert_eq!(traffic_stats.traffic_status, STATUS_OK);
        assert!(traffic_stats.traffic.is_some());
        assert_eq!(traffic_stats.hit, Some(false));
    }

    #[test]
    fn remaining_budget_shrinks_server_execution_limit() {
        let budget =
            QueryBudget::with_deadline(tokio::time::Instant::now() + Duration::from_millis(3_500));
        let settings = budget.settings_for_remaining(Duration::from_millis(3_500));
        assert!(settings.contains("max_execution_time = 4"), "{settings}");
        let short = budget.settings_for_remaining(Duration::from_millis(500));
        assert!(short.contains("max_execution_time = 1"), "{short}");
        let full = budget.settings_for_remaining(Duration::from_millis(10_000));
        assert!(full.contains("max_execution_time = 8"), "{full}");
    }

    #[tokio::test]
    async fn budget_short_circuits_expired_or_queued_slot_acquisition() {
        let expired = StatsContext {
            budget: QueryBudget::with_deadline(tokio::time::Instant::now()),
            semaphore: Arc::new(Semaphore::new(1)),
        };
        let err = acquire_budget_slot(&expired, "expired").await.unwrap_err();
        assert_eq!(err.status().as_u16(), 503);

        let semaphore = Arc::new(Semaphore::new(1));
        let held = semaphore.clone().try_acquire_owned().unwrap();
        let queued = StatsContext {
            budget: QueryBudget::with_deadline(
                tokio::time::Instant::now() + Duration::from_millis(50),
            ),
            semaphore,
        };
        let err = acquire_budget_slot(&queued, "queued").await.unwrap_err();
        assert_eq!(err.status().as_u16(), 503);
        drop(held);
    }
}
