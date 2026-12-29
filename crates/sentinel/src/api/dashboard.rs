//! Dashboard aggregates (`GET /api/v1/dashboard`, PLAN.md §6.9 and §7.4).
//!
//! The endpoint reuses [`AlertFilters`] from `/api/v1/alerts`, so every module
//! on the cockpit refreshes with exactly the same filter semantics. Alert
//! events and all row aggregations stay in ClickHouse; SQLite is read only for
//! triage state (`alert_state`) and the asset inventory (`assets`).
//!
//! Two cross-store joins are unavoidable because triage state and asset
//! groups live in SQLite while alert rows live in ClickHouse:
//!
//! - status counts and per-type handled counts query ClickHouse only for the
//!   `alert_id`s that have a non-`open` row in `alert_state`;
//! - target asset groups and Sankey group nodes resolve the current asset
//!   table from SQLite (longest-prefix match on the destination address, then
//!   the row's `dst_asset` name). An unmatched address gets the empty group.
//!
//! The effective time window is always bounded and always filtered in every
//! ClickHouse query (`ts >= from AND ts < to`). When `from`/`to` are omitted
//! the window is the last 24 hours (`to = now`, `from = to - 24h`); omitted
//! bounds use that same default relative to the supplied bound. The range may
//! not exceed 366 days and produces at most 366 trend buckets; the trend
//! chooses its bucket size from the window so the series stays under roughly
//! 60 points (1m, 5m, 15m, 1h, 6h, 1d or 1w). Trend buckets are aligned to the
//! epoch-based bucket grid, and the first partial bucket is labelled with
//! `window.from` so no bucket label precedes the window. The comparison window
//! (环比) is the immediately preceding window of the same length.
//!
//! Cross-store triage joins are capped: at most the 5000 most recently updated
//! non-`open` `alert_state` rows are joined into ClickHouse (in at most 5
//! chunks of 1000). When more rows exist, `workbench.triage_truncated` is true
//! and older non-open states are counted as `open`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;

use crate::enrich::asset::{Asset, AssetService};
use crate::server::AppState;

use super::alerts::{ALERT_COLUMNS, AlertFilters, AlertRow};
use super::{
    ApiError, Bind, bind_all, display_ip, query_timeout, rfc3339, serialize_u64_as_string,
};

/// Number of newest alerts returned in the event table.
const RECENT_LIMIT: u32 = 20;
/// Maximum number of `(source, event_type, target)` relations put into the
/// Sankey graph. Links are aggregated from these rows, keeping the payload
/// bounded even on a busy window.
const SANKEY_RELATION_LIMIT: usize = 500;
/// One extra row detects whether the Sankey relation query was truncated.
const SANKEY_QUERY_LIMIT: usize = SANKEY_RELATION_LIMIT + 1;
/// Maximum number of real nodes kept per Sankey column; the rest of a column
/// is merged into one synthetic `:__other__` node.
const SANKEY_COLUMN_TOP_N: usize = 8;
/// Suffix of the synthetic node that merges a column's tail nodes.
const SANKEY_OTHER_SUFFIX: &str = ":__other__";
/// Label of the synthetic node merging a column's tail nodes. Distinct from
/// the real `other` event type label「其他」.
const SANKEY_OTHER_LABEL: &str = "其他（合并）";
/// Sankey columns in output order, as `(kind, id prefix)`.
const SANKEY_COLUMNS: [(&str, &str); 4] = [
    ("source", "src"),
    ("event_type", "type"),
    ("target", "target"),
    ("asset_group", "group"),
];
/// Non-`open` triage state ids sent in one ClickHouse `IN` list.
const STATE_CHUNK_SIZE: usize = 1000;
/// Hard cap on ClickHouse state-join chunks per request.
const MAX_STATE_CHUNKS: usize = 5;
/// Hard cap on non-`open` triage state rows joined into ClickHouse.
pub(crate) const MAX_STATE_IDS: usize = STATE_CHUNK_SIZE * MAX_STATE_CHUNKS;
/// Default dashboard window when `from`/`to` are omitted.
const DEFAULT_WINDOW_HOURS: i64 = 24;
/// Maximum accepted dashboard window span.
const MAX_WINDOW_DAYS: i64 = 366;
/// Hard cap on trend points returned in one response.
const MAX_TREND_BUCKETS: usize = 366;
/// Candidate trend bucket sizes, in seconds, ascending.
const BUCKET_STEPS: [u32; 7] = [60, 300, 900, 3600, 21_600, 86_400, 604_800];
/// Aim for at most this many trend buckets.
const TARGET_BUCKETS: i64 = 60;
/// Triage states in the order the workbench reports them.
const STATUSES: [&str; 4] = ["open", "acknowledged", "closed", "false_positive"];
/// `severity` value that means high in Suricata (1 = high).
pub(crate) const HIGH_SEVERITY: u8 = 1;

// --- response schemas -----------------------------------------------------

/// `GET /api/v1/dashboard` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DashboardResponse {
    /// Effective time window, trend bucket size and comparison window.
    pub window: DashboardWindow,
    /// Workbench: totals, pending count and triage progress.
    pub workbench: Workbench,
    /// Top 10 threat sources.
    pub top_sources: Vec<SourceRankItem>,
    /// Top 10 victim targets.
    pub top_targets: Vec<TargetRankItem>,
    /// Event type distribution and statistics (one row per type, total in
    /// [`DashboardResponse::event_type_total`]).
    pub event_types: Vec<EventTypeStats>,
    /// Total alerts across all event types, for pie/donut percentages.
    pub event_type_total: u64,
    /// Alert count time series, oldest bucket first.
    pub trend: Vec<TrendPoint>,
    /// Newest alerts for the event table.
    pub recent_events: Vec<RecentEvent>,
    /// Top attack relations for the Sankey diagram.
    pub sankey: SankeyData,
}

/// Effective dashboard time window (all timestamps UTC RFC 3339). These are
/// exactly the bounds used in every ClickHouse query.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DashboardWindow {
    /// Inclusive lower bound. Defaults to `to - 24h` when omitted.
    #[schema(example = "2026-12-14T00:00:00.000000Z")]
    pub from: String,
    /// Exclusive upper bound. Defaults to the current time when omitted.
    #[schema(example = "2026-12-15T00:00:00.000000Z")]
    pub to: String,
    /// Trend bucket width in seconds (60, 300, 900, 3600, 21600, 86400 or 604800).
    pub bucket_seconds: u32,
    /// Inclusive lower bound of the comparison window.
    pub previous_from: String,
    /// Exclusive upper bound of the comparison window.
    pub previous_to: String,
}

/// Workbench summary.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Workbench {
    /// Alerts matching the filters.
    pub total_alerts: u64,
    /// Matching alerts with `severity = 1`.
    pub high_alerts: u64,
    /// Unique assets (hosts) with a host-compromise judgement among alerts
    /// matching the current filters and window; `false_positive` alerts are
    /// excluded (same 5000-row capped state map as the triage counts).
    pub compromised_hosts: u64,
    /// Alerts still `open` (no triage row or an explicit `open` row).
    pub pending_alerts: u64,
    /// Counts for every triage status, including zeros.
    pub status_counts: Vec<StatusCount>,
    /// True when more than 5000 non-`open` triage rows exist; only the 5000
    /// most recently updated are joined, and older non-open states count as
    /// `open` in this response.
    pub triage_truncated: bool,
}

/// One triage status count.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct StatusCount {
    /// `open`, `acknowledged`, `closed` or `false_positive`.
    pub status: String,
    /// Number of alerts in that state.
    pub count: u64,
}

/// One row of the threat source ranking.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SourceRankItem {
    /// Source address (IPv4 without the `::ffff:` prefix).
    pub src_ip: String,
    /// Alert count from this source.
    pub alert_count: u64,
    /// Alerts with `severity = 1`.
    pub high_count: u64,
    /// Time of the newest alert from this source.
    pub last_seen: String,
}

/// One row of the victim target ranking.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TargetRankItem {
    /// Destination address.
    pub dst_ip: String,
    /// Destination port.
    pub dst_port: u16,
    /// Asset group resolved from the asset table; empty when unmatched.
    pub asset_group: String,
    /// Alert count on this destination.
    pub alert_count: u64,
}

/// Event type distribution and comparison statistics.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EventTypeStats {
    /// Sentinel event type (`scan_probe`, ...).
    pub event_type: String,
    /// Alert count in the current window.
    pub alert_count: u64,
    /// Share of all matching alerts, 0.0..=1.0.
    pub share: f64,
    /// Alerts with `severity = 1`.
    pub high_count: u64,
    /// Alerts with any non-`open` triage status.
    pub handled_count: u64,
    /// `handled_count / alert_count`, 0.0..=1.0.
    pub handled_rate: f64,
    /// Alert count for this type in the preceding window of equal length.
    pub previous_count: u64,
    /// `(alert_count - previous_count) / previous_count`; `null` when the
    /// preceding window has no alerts of this type.
    pub change_rate: Option<f64>,
}

/// One point of the time trend.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrendPoint {
    /// Bucket start, UTC RFC 3339. Buckets are aligned to the epoch-based
    /// bucket grid; the first partial bucket is labelled with `window.from`.
    pub bucket: String,
    /// Alerts in the bucket.
    pub alert_count: u64,
    /// Alerts in the bucket with `severity = 1`.
    pub high_count: u64,
}

/// One row of the recent event table.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RecentEvent {
    /// Suricata alert id as a decimal string.
    #[serde(serialize_with = "serialize_u64_as_string")]
    #[schema(value_type = String, example = "1234567890123456789")]
    pub alert_id: u64,
    /// Event time, UTC, microsecond precision.
    pub ts: String,
    /// Rule description (`signature`).
    pub signature: String,
    /// 规则签名的中文标签；精确映射未命中且内置签名模板未匹配，或签名为空时为 `null`，前端回退英文原值。
    #[schema(example = "ET Web 应用 Apache Log4j 远程代码执行尝试")]
    pub signature_zh: Option<String>,
    /// Source address.
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination address.
    pub dst_ip: String,
    /// Destination port.
    pub dst_port: u16,
    /// Transport protocol.
    pub proto: String,
    /// Sentinel event type.
    pub event_type: String,
    /// Rule severity, 1 = high.
    pub severity: u8,
    /// `open`, `acknowledged`, `closed` or `false_positive`.
    pub status: String,
}

/// Sankey graph for top attack relations:
/// source -> event type -> target -> asset group.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SankeyData {
    /// Deduplicated nodes.
    pub nodes: Vec<SankeyNode>,
    /// Aggregated directed links.
    pub links: Vec<SankeyLink>,
    /// True when more than 500 `(source, event_type, target)` relations
    /// matched and only the top 500 are aggregated.
    pub truncated: bool,
}

/// One Sankey node.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SankeyNode {
    /// Stable node id (`src:...`, `type:...`, `target:...`, `group:...`).
    /// Each column keeps at most its top 8 nodes by flow; the rest are merged
    /// into one node whose id ends with `:__other__`.
    pub id: String,
    /// Display label. The asset group label is the group name, or `未分组`
    /// when the destination matched no asset group. The merged node label is
    /// `其他（合并）`.
    pub label: String,
    /// `source`, `event_type`, `target` or `asset_group`.
    pub kind: String,
}

/// One Sankey directed link.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SankeyLink {
    /// Source node id.
    pub source: String,
    /// Target node id.
    pub target: String,
    /// Aggregated alert count.
    pub value: u64,
}

// --- ClickHouse rows ------------------------------------------------------

#[derive(Debug, clickhouse::Row, Deserialize)]
struct SummaryRow {
    total: u64,
    high_count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
pub(crate) struct SourceRow {
    src_ip: String,
    alert_count: u64,
    high_count: u64,
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    last_seen: DateTime<Utc>,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
pub(crate) struct TargetRow {
    dst_ip: String,
    dst_port: u16,
    alert_count: u64,
    dst_asset_name: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct EventTypeRow {
    event_type: String,
    alert_count: u64,
    high_count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct PreviousTypeRow {
    event_type: String,
    alert_count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TrendRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    bucket: DateTime<Utc>,
    alert_count: u64,
    high_count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
pub(crate) struct SankeyRelationRow {
    src_ip: String,
    event_type: String,
    dst_ip: String,
    dest_port: u16,
    alert_count: u64,
    dst_asset_name: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct StateTypeRow {
    alert_id_text: String,
    event_type: String,
    alert_count: u64,
}

// --- handlers -------------------------------------------------------------

/// Dashboard aggregates for every cockpit module.
///
/// Accepts the same filter parameters as `GET /api/v1/alerts` (`from`, `to`,
/// `sensor_id`, `signature_id`, `severity`, `event_type`, `asset`,
/// `asset_name`, `src_ip`, `dst_ip`, `dst_port`, `proto`, `asset_group`, and
/// the ignored compatibility parameter `q`) and reuses its parser and
/// validator.
#[utoipa::path(
    get,
    path = "/api/v1/dashboard",
    tag = "dashboard",
    params(
        ("from" = Option<String>, Query, description = "Inclusive lower bound, RFC 3339; defaults to to - 24h. The window must not exceed 366 days"),
        ("to" = Option<String>, Query, description = "Exclusive upper bound, RFC 3339; defaults to now"),
        ("sensor_id" = Option<String>, Query, description = "Sensor that recorded the alert; at most 256 UTF-8 bytes"),
        ("signature_id" = Option<String>, Query, description = "One integer or a comma separated list"),
        ("severity" = Option<String>, Query, description = "One severity or a comma separated list (1 = high)"),
        ("event_type" = Option<String>, Query, description = "One event type or a comma separated list; each value at most 128 UTF-8 bytes"),
        ("asset" = Option<String>, Query, description = "One asset name or a comma separated list (max 100; each value at most 1024 UTF-8 bytes); matches src_asset or dst_asset"),
        ("asset_name" = Option<String>, Query, description = "Single exact asset name (commas are part of the name, never split; at most 1024 bytes); matches src_asset or dst_asset equal to this value"),
        ("src_ip" = Option<String>, Query, description = "Exact source IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_ip" = Option<String>, Query, description = "Exact destination IP address (IPv4 or IPv6; IPv4-mapped IPv6 is normalized to IPv4)"),
        ("dst_port" = Option<u16>, Query, description = "Exact destination port, 0-65535 (0 is the unset/missing port value)", minimum = 0, maximum = 65535),
        ("proto" = Option<String>, Query, description = "Exact, case-sensitive transport protocol, e.g. TCP or UDP; at most 64 UTF-8 bytes"),
        ("asset_group" = Option<String>, Query, description = "Target asset group (non-empty, at most 256 bytes); matches alerts whose destination asset belongs to the group (current assets networks/names, with stored dst_asset group fallback)"),
        ("host_compromised" = Option<bool>, Query, description = "仅看失陷主机：true 时只统计存在主机失陷判定且当前处置状态不为 false_positive 的告警；false 或缺省不加过滤；取值忽略首尾空白与大小写，非法值返回 400（field=host_compromised）"),
        ("q" = Option<String>, Query, description = "Not implemented: accepted and ignored for client compatibility")
    ),
    responses(
        (status = 200, description = "Dashboard aggregates", body = DashboardResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_dashboard(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<DashboardResponse>, ApiError> {
    let filters = AlertFilters::from_params(&params)?;
    let window = resolve_window(filters.from, filters.to, utc_now_micros())?;
    let budget = query_timeout(&state);
    match tokio::time::timeout(budget, run_dashboard(&state, filters, window)).await {
        Ok(result) => result.map(Json),
        Err(_) => {
            tracing::warn!(
                target: "sentinel::api",
                "dashboard timed out after {} ms",
                budget.as_millis()
            );
            Err(ApiError::unavailable("clickhouse is unavailable"))
        }
    }
}

async fn run_dashboard(
    state: &AppState,
    filters: AlertFilters,
    window: WindowRange,
) -> Result<DashboardResponse, ApiError> {
    let mut effective_filters = filters;
    effective_filters.from = Some(window.from);
    effective_filters.to = Some(window.to);
    // Asset groups are loaded first so `asset_group` resolves through the same
    // current asset table that labels the target and Sankey modules.
    let assets = AssetGroups::load(state).await?;
    if effective_filters.asset_group.is_some() {
        effective_filters.resolve_asset_group(&assets.assets);
    }
    effective_filters.resolve_host_compromised(state).await?;
    let mut conditions: Vec<String> = Vec::new();
    let mut binds: Vec<Bind> = Vec::new();
    effective_filters.push(&mut conditions, &mut binds);
    let base_where = where_clause(&conditions);

    // 1. Base totals within the effective window. Every query below uses the
    //    same conditions, so `ts >= from AND ts < to` is always present.
    let summary_sql = format!(
        "SELECT count() AS total, countIf(severity = {HIGH_SEVERITY}) AS high_count \
         FROM alerts{base_where}"
    );
    let summary_query = bind_all(state.store.client().query(&summary_sql), binds.clone());
    let summary = dashboard_ch("failed to query dashboard summary", async move {
        summary_query.fetch_one::<SummaryRow>().await
    })
    .await?;

    // 2. Capped triage state map (SQLite).
    let (status_by_alert, triage_truncated) =
        load_non_open_states(state.auth.pool(), MAX_STATE_IDS).await?;

    // 2b. Compromised hosts under the current filters and window (false
    //     positives excluded through the same capped state map).
    let false_positive_ids = super::compromise::false_positive_ids(&status_by_alert);
    let compromised_hosts = super::compromise::count_compromised_hosts_filtered(
        state,
        &conditions,
        &binds,
        window.from,
        window.to,
        &false_positive_ids,
    )
    .await?;

    // 3. Top threat sources.
    let top_sources = query_top_sources(state, &conditions, &binds).await?;

    // 4. Top victim targets, with the asset group resolved from assets.
    let top_targets = query_top_targets(state, &conditions, &binds, &assets).await?;

    // 5. Event type distribution for the current window.
    let event_type_sql = format!(
        "SELECT event_type, count() AS alert_count, \
         countIf(severity = {HIGH_SEVERITY}) AS high_count \
         FROM alerts{base_where} GROUP BY event_type \
         ORDER BY alert_count DESC, event_type ASC"
    );
    let event_type_query = bind_all(state.store.client().query(&event_type_sql), binds.clone());
    let event_type_rows = dashboard_ch("failed to query dashboard event types", async move {
        event_type_query.fetch_all::<EventTypeRow>().await
    })
    .await?;

    // 6. Same aggregation for the preceding equal-length window.
    let mut previous_filters = effective_filters.clone();
    previous_filters.from = Some(window.previous_from);
    previous_filters.to = Some(window.previous_to);
    let mut previous_conditions = Vec::new();
    let mut previous_binds = Vec::new();
    previous_filters.push(&mut previous_conditions, &mut previous_binds);
    let previous_where = where_clause(&previous_conditions);
    let previous_sql = format!(
        "SELECT event_type, count() AS alert_count FROM alerts{previous_where} \
         GROUP BY event_type"
    );
    let previous_query = bind_all(state.store.client().query(&previous_sql), previous_binds);
    let previous_rows = dashboard_ch(
        "failed to query dashboard previous event types",
        async move { previous_query.fetch_all::<PreviousTypeRow>().await },
    )
    .await?;
    let previous_by_type: HashMap<String, u64> = previous_rows
        .into_iter()
        .map(|row| (row.event_type, row.alert_count))
        .collect();

    // 7. Cross-store triage join: ClickHouse only looks up the capped set of
    //    non-open alert ids, in at most `MAX_STATE_CHUNKS` chunks.
    let TriageCounts {
        non_open: non_open_counts,
        handled_by_type,
    } = count_triage_rows(state, &conditions, &binds, &status_by_alert).await?;

    // 8. Trend: one ClickHouse group by the chosen bucket size.
    let trend_sql = format!(
        "SELECT toDateTime64(toStartOfInterval(ts, INTERVAL {bucket} SECOND), 6, 'UTC') AS bucket, \
         count() AS alert_count, countIf(severity = {HIGH_SEVERITY}) AS high_count \
         FROM alerts{base_where} GROUP BY bucket ORDER BY bucket ASC",
        bucket = window.bucket_seconds
    );
    let trend_query = bind_all(state.store.client().query(&trend_sql), binds.clone());
    let trend_rows = dashboard_ch("failed to query dashboard trend", async move {
        trend_query.fetch_all::<TrendRow>().await
    })
    .await?;
    let trend = build_trend(
        trend_rows,
        summary.total,
        window.from,
        window.to,
        window.bucket_seconds,
    );

    // 9. Recent events for the table.
    let recent_sql = format!(
        "SELECT {ALERT_COLUMNS} FROM alerts{base_where} \
         ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT ?"
    );
    let mut recent_binds = binds.clone();
    recent_binds.push(Bind::U64(u64::from(RECENT_LIMIT)));
    let recent_query = bind_all(state.store.client().query(&recent_sql), recent_binds);
    let recent_rows = dashboard_ch("failed to query dashboard recent alerts", async move {
        recent_query.fetch_all::<AlertRow>().await
    })
    .await?;
    let recent_events = recent_rows
        .into_iter()
        .map(|row| build_recent_event(row, &status_by_alert, &state.labels))
        .collect();

    // 10. Sankey top relations (one extra row detects truncation).
    let sankey = query_sankey(state, &conditions, &binds, &assets).await?;

    // 11. Assemble response.
    let (status_counts, open) = build_status_counts(summary.total, &non_open_counts);

    let event_types = event_type_rows
        .into_iter()
        .map(|row| {
            let handled = handled_by_type.get(&row.event_type).copied().unwrap_or(0);
            let previous = previous_by_type.get(&row.event_type).copied().unwrap_or(0);
            let share = if summary.total > 0 {
                row.alert_count as f64 / summary.total as f64
            } else {
                0.0
            };
            let handled_rate = if row.alert_count > 0 {
                handled as f64 / row.alert_count as f64
            } else {
                0.0
            };
            let change_rate = if previous > 0 {
                Some((row.alert_count as f64 - previous as f64) / previous as f64)
            } else {
                None
            };
            EventTypeStats {
                event_type: row.event_type,
                alert_count: row.alert_count,
                share,
                high_count: row.high_count,
                handled_count: handled,
                handled_rate,
                previous_count: previous,
                change_rate,
            }
        })
        .collect();

    Ok(DashboardResponse {
        window: DashboardWindow {
            from: rfc3339(window.from),
            to: rfc3339(window.to),
            bucket_seconds: window.bucket_seconds,
            previous_from: rfc3339(window.previous_from),
            previous_to: rfc3339(window.previous_to),
        },
        workbench: Workbench {
            total_alerts: summary.total,
            high_alerts: summary.high_count,
            compromised_hosts,
            pending_alerts: open,
            status_counts,
            triage_truncated,
        },
        top_sources,
        top_targets,
        event_types,
        event_type_total: summary.total,
        trend,
        recent_events,
        sankey,
    })
}

// --- helpers --------------------------------------------------------------

/// Map a ClickHouse error to the API envelope. The whole request runs under
/// one `operation_timeout_ms` budget, so transport failures and the outer
/// timeout both become the fixed 503 message.
pub(crate) async fn dashboard_ch<T>(
    what: &str,
    work: impl Future<Output = Result<T, clickhouse::error::Error>>,
) -> Result<T, ApiError> {
    match work.await {
        Ok(value) => Ok(value),
        Err(clickhouse::error::Error::Network(err)) => {
            tracing::warn!(
                target: "sentinel::api",
                "{what}: ClickHouse is unreachable: {err}"
            );
            Err(ApiError::unavailable("clickhouse is unavailable"))
        }
        Err(clickhouse::error::Error::TimedOut) => {
            Err(ApiError::unavailable("clickhouse is unavailable"))
        }
        Err(err) => Err(ApiError::internal(what, &err)),
    }
}

pub(crate) fn where_clause(conditions: &[String]) -> String {
    if conditions.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conditions.join(" AND "))
    }
}

/// Cross-store triage counts for the current conditions.
pub(crate) struct TriageCounts {
    /// Alert rows per non-`open` triage status (ClickHouse row counts).
    pub(crate) non_open: HashMap<String, u64>,
    /// Alert rows per `event_type` that have any non-`open` triage status.
    pub(crate) handled_by_type: HashMap<String, u64>,
}

/// Cross-store triage join: ClickHouse only looks up the capped set of
/// non-open alert ids, in at most `MAX_STATE_CHUNKS` chunks.
pub(crate) async fn count_triage_rows(
    state: &AppState,
    conditions: &[String],
    binds: &[Bind],
    status_by_alert: &HashMap<String, String>,
) -> Result<TriageCounts, ApiError> {
    let mut non_open_counts: HashMap<String, u64> = HashMap::new();
    let mut handled_by_type: HashMap<String, u64> = HashMap::new();
    let mut state_ids: Vec<String> = status_by_alert.keys().cloned().collect();
    state_ids.sort();
    for chunk in state_ids.chunks(STATE_CHUNK_SIZE).take(MAX_STATE_CHUNKS) {
        let mut chunk_conditions = conditions.to_vec();
        let placeholders = vec!["?"; chunk.len()].join(", ");
        chunk_conditions.push(format!("toString(alert_id) IN ({placeholders})"));
        let mut chunk_binds = binds.to_vec();
        for alert_id in chunk {
            chunk_binds.push(Bind::Text(alert_id.clone()));
        }
        let sql = format!(
            "SELECT toString(alert_id) AS alert_id_text, event_type, \
             count() AS alert_count FROM alerts{} GROUP BY alert_id, event_type",
            where_clause(&chunk_conditions)
        );
        let query = bind_all(state.store.client().query(&sql), chunk_binds);
        let rows = dashboard_ch("failed to query dashboard triage counts", async move {
            query.fetch_all::<StateTypeRow>().await
        })
        .await?;
        for row in rows {
            let Some(status) = status_by_alert.get(&row.alert_id_text) else {
                continue;
            };
            *non_open_counts.entry(status.clone()).or_insert(0) += row.alert_count;
            *handled_by_type.entry(row.event_type).or_insert(0) += row.alert_count;
        }
    }
    Ok(TriageCounts {
        non_open: non_open_counts,
        handled_by_type,
    })
}

/// Four triage status rows (`open`, `acknowledged`, `closed`,
/// `false_positive`) plus the open count.
pub(crate) fn build_status_counts(
    total: u64,
    non_open_counts: &HashMap<String, u64>,
) -> (Vec<StatusCount>, u64) {
    let status_value = |status: &str| non_open_counts.get(status).copied().unwrap_or(0);
    let acknowledged = status_value("acknowledged");
    let closed = status_value("closed");
    let false_positive = status_value("false_positive");
    let non_open = acknowledged
        .saturating_add(closed)
        .saturating_add(false_positive);
    let open = total.saturating_sub(non_open);
    let status_counts = vec![
        StatusCount {
            status: STATUSES[0].to_owned(),
            count: open,
        },
        StatusCount {
            status: STATUSES[1].to_owned(),
            count: acknowledged,
        },
        StatusCount {
            status: STATUSES[2].to_owned(),
            count: closed,
        },
        StatusCount {
            status: STATUSES[3].to_owned(),
            count: false_positive,
        },
    ];
    (status_counts, open)
}

/// Map one alert row to the recent-event shape, merging its triage status.
pub(crate) fn build_recent_event(
    row: AlertRow,
    status_by_alert: &HashMap<String, String>,
    labels: &crate::labels::SignatureLabels,
) -> RecentEvent {
    let item = row.into_item(labels);
    let status = status_by_alert
        .get(&item.alert_id.to_string())
        .cloned()
        .unwrap_or_else(|| "open".to_owned());
    RecentEvent {
        alert_id: item.alert_id,
        ts: item.ts,
        signature: item.signature,
        signature_zh: item.signature_zh,
        src_ip: item.src_ip,
        src_port: item.src_port,
        dst_ip: item.dest_ip,
        dst_port: item.dest_port,
        proto: item.proto,
        event_type: item.event_type,
        severity: item.severity,
        status,
    }
}

/// Top 10 threat sources for the given conditions.
pub(crate) async fn query_top_sources(
    state: &AppState,
    conditions: &[String],
    binds: &[Bind],
) -> Result<Vec<SourceRankItem>, ApiError> {
    let source_sql = format!(
        "SELECT toString(src_ip) AS src_ip, count() AS alert_count, \
         countIf(severity = {HIGH_SEVERITY}) AS high_count, max(ts) AS last_seen \
         FROM alerts{} GROUP BY src_ip \
         ORDER BY alert_count DESC, src_ip ASC LIMIT 10",
        where_clause(conditions)
    );
    let source_query = bind_all(state.store.client().query(&source_sql), binds.to_vec());
    let source_rows = dashboard_ch("failed to query dashboard top sources", async move {
        source_query.fetch_all::<SourceRow>().await
    })
    .await?;
    Ok(source_rows
        .into_iter()
        .map(|row| SourceRankItem {
            src_ip: display_ip(&row.src_ip),
            alert_count: row.alert_count,
            high_count: row.high_count,
            last_seen: rfc3339(row.last_seen),
        })
        .collect())
}

/// Top 10 victim targets with the asset group resolved from the asset table.
pub(crate) async fn query_top_targets(
    state: &AppState,
    conditions: &[String],
    binds: &[Bind],
    assets: &AssetGroups,
) -> Result<Vec<TargetRankItem>, ApiError> {
    let target_sql = format!(
        "SELECT toString(dest_ip) AS dst_ip, dest_port AS dst_port, \
         count() AS alert_count, any(dst_asset) AS dst_asset_name \
         FROM alerts{} GROUP BY dest_ip, dest_port \
         ORDER BY alert_count DESC, dst_ip ASC, dst_port ASC LIMIT 10",
        where_clause(conditions)
    );
    let target_query = bind_all(state.store.client().query(&target_sql), binds.to_vec());
    let target_rows = dashboard_ch("failed to query dashboard top targets", async move {
        target_query.fetch_all::<TargetRow>().await
    })
    .await?;
    Ok(target_rows
        .into_iter()
        .map(|row| {
            let dst_ip = display_ip(&row.dst_ip);
            let asset_group = assets.lookup(&dst_ip, &row.dst_asset_name);
            TargetRankItem {
                dst_ip,
                dst_port: row.dst_port,
                asset_group,
                alert_count: row.alert_count,
            }
        })
        .collect())
}

/// Sankey top relations (one extra row detects truncation).
pub(crate) async fn query_sankey(
    state: &AppState,
    conditions: &[String],
    binds: &[Bind],
    assets: &AssetGroups,
) -> Result<SankeyData, ApiError> {
    let sankey_sql = format!(
        "SELECT toString(src_ip) AS src_ip, event_type, toString(dest_ip) AS dst_ip, \
         dest_port, count() AS alert_count, any(dst_asset) AS dst_asset_name \
         FROM alerts{} GROUP BY src_ip, event_type, dest_ip, dest_port \
         ORDER BY alert_count DESC, src_ip ASC, event_type ASC, dst_ip ASC, dest_port ASC \
         LIMIT {SANKEY_QUERY_LIMIT}",
        where_clause(conditions)
    );
    let sankey_query = bind_all(state.store.client().query(&sankey_sql), binds.to_vec());
    let sankey_rows = dashboard_ch("failed to query dashboard sankey", async move {
        sankey_query.fetch_all::<SankeyRelationRow>().await
    })
    .await?;
    Ok(build_sankey(sankey_rows, assets))
}

/// Effective dashboard window and its comparison window.
#[derive(Debug, Clone, Copy)]
struct WindowRange {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    previous_from: DateTime<Utc>,
    previous_to: DateTime<Utc>,
    bucket_seconds: u32,
}

pub(crate) fn utc_now_micros() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap_or_else(Utc::now)
}

/// The window depends only on `from`/`to`, never on other filters or on the
/// data. `to` defaults to `now`, `from` defaults to `to - 24h`. Ranges over
/// 366 days and windows that would need more than 366 trend buckets are
/// rejected with 400 on field `from`.
fn resolve_window(
    from_param: Option<DateTime<Utc>>,
    to_param: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<WindowRange, ApiError> {
    let to = to_param.unwrap_or(now);
    let from = from_param.unwrap_or_else(|| to - ChronoDuration::hours(DEFAULT_WINDOW_HOURS));
    if from >= to {
        return Err(ApiError::invalid_argument("from", "from must be before to"));
    }
    let span = to.signed_duration_since(from);
    if span > ChronoDuration::days(MAX_WINDOW_DAYS) {
        return Err(ApiError::invalid_argument(
            "from",
            format!("time range must not exceed {MAX_WINDOW_DAYS} days"),
        ));
    }
    let bucket_seconds = choose_bucket_seconds(span.num_seconds().max(1));
    let buckets = trend_bucket_count(from, to, bucket_seconds);
    if buckets > MAX_TREND_BUCKETS {
        return Err(ApiError::invalid_argument(
            "from",
            format!("time range produces more than {MAX_TREND_BUCKETS} trend buckets"),
        ));
    }
    let previous_from = from
        .checked_sub_signed(span)
        .ok_or_else(|| ApiError::invalid_argument("from", "time range is too early"))?;
    Ok(WindowRange {
        from,
        to,
        previous_from,
        previous_to: from,
        bucket_seconds,
    })
}

/// Number of epoch-aligned trend buckets touched by `[from, to)`.
pub(crate) fn trend_bucket_count(
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    bucket_seconds: u32,
) -> usize {
    let bucket_micros = i128::from(bucket_seconds) * 1_000_000;
    if bucket_micros <= 0 {
        return 0;
    }
    let from_micros = i128::from(from.timestamp_micros());
    let to_micros = i128::from(to.timestamp_micros());
    if to_micros <= from_micros {
        return 0;
    }
    let start = from_micros.div_euclid(bucket_micros) * bucket_micros;
    let span = to_micros - start;
    let count = (span + bucket_micros - 1) / bucket_micros;
    usize::try_from(count).unwrap_or(usize::MAX)
}

/// Current asset table lookup for destination groups and `asset_group`
/// filter resolution.
pub(crate) struct AssetGroups {
    service: Arc<AssetService>,
    by_name: HashMap<String, String>,
    assets: Vec<Asset>,
}

impl AssetGroups {
    pub(crate) async fn load(state: &AppState) -> Result<Self, ApiError> {
        let service = AssetService::load(state.auth.pool().clone())
            .await
            .map_err(|err| ApiError::internal("failed to load assets", &err))?;
        let assets = service
            .list_assets()
            .await
            .map_err(|err| ApiError::internal("failed to load assets", &err))?;
        let by_name = assets
            .iter()
            .map(|asset| (asset.name.clone(), asset.group.clone().unwrap_or_default()))
            .collect();
        Ok(Self {
            service,
            by_name,
            assets,
        })
    }

    /// Longest-prefix lookup on the destination address, then the enriched
    /// `dst_asset` name. Both come from the asset table; no match is empty.
    pub(crate) fn lookup(&self, ip: &str, asset_name: &str) -> String {
        if let Ok(address) = ip.parse::<IpAddr>()
            && let Some(hit) = self.service.lookup(address)
        {
            return hit.asset.group.clone();
        }
        if !asset_name.is_empty()
            && let Some(group) = self.by_name.get(asset_name)
        {
            return group.clone();
        }
        String::new()
    }
}

/// Read at most `limit` non-`open` triage states, newest `updated_at` first.
/// Returns `truncated = true` when an additional row exists.
pub(crate) async fn load_non_open_states(
    pool: &sqlx::SqlitePool,
    limit: usize,
) -> Result<(HashMap<String, String>, bool), ApiError> {
    let query_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
    let rows = sqlx::query(
        "SELECT alert_id, status FROM alert_state WHERE status != 'open' \
         ORDER BY updated_at DESC, alert_id ASC LIMIT ?",
    )
    .bind(query_limit)
    .fetch_all(pool)
    .await
    .map_err(|err| ApiError::internal("failed to read alert_state", &err))?;
    let truncated = rows.len() > limit;
    let mut states = HashMap::with_capacity(rows.len().min(limit));
    for row in rows.into_iter().take(limit) {
        let alert_id: String = row
            .try_get("alert_id")
            .map_err(|err| ApiError::internal("failed to read alert_state.alert_id", &err))?;
        let status: String = row
            .try_get("status")
            .map_err(|err| ApiError::internal("failed to read alert_state.status", &err))?;
        states.insert(alert_id, status);
    }
    Ok((states, truncated))
}

/// Pick a bucket width from the fixed whitelist so the series stays within
/// about [`TARGET_BUCKETS`] points.
fn choose_bucket_seconds(span_seconds: i64) -> u32 {
    for step in BUCKET_STEPS {
        if span_seconds <= i64::from(step) * TARGET_BUCKETS {
            return step;
        }
    }
    BUCKET_STEPS[BUCKET_STEPS.len() - 1]
}

fn build_trend(
    rows: Vec<TrendRow>,
    total: u64,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    bucket_seconds: u32,
) -> Vec<TrendPoint> {
    if total == 0 {
        return Vec::new();
    }
    let points: HashMap<i64, (u64, u64)> = rows
        .into_iter()
        .map(|row| {
            (
                row.bucket.timestamp_micros(),
                (row.alert_count, row.high_count),
            )
        })
        .collect();
    let bucket_micros = i64::from(bucket_seconds) * 1_000_000;
    if bucket_micros <= 0 {
        return Vec::new();
    }
    let start = from.timestamp_micros().div_euclid(bucket_micros) * bucket_micros;
    let end = to.timestamp_micros();
    let from_micros = from.timestamp_micros();
    let count = trend_bucket_count(from, to, bucket_seconds).min(MAX_TREND_BUCKETS);
    let mut current = start;
    let mut trend = Vec::with_capacity(count);
    for _ in 0..count {
        if current >= end {
            break;
        }
        let (alert_count, high_count) = points.get(&current).copied().unwrap_or((0, 0));
        let label_micros = current.max(from_micros);
        let bucket =
            DateTime::<Utc>::from_timestamp_micros(label_micros).map_or_else(String::new, rfc3339);
        trend.push(TrendPoint {
            bucket,
            alert_count,
            high_count,
        });
        let Some(next) = current.checked_add(bucket_micros) else {
            break;
        };
        current = next;
    }
    trend
}

pub(crate) fn build_sankey(rows: Vec<SankeyRelationRow>, assets: &AssetGroups) -> SankeyData {
    build_sankey_with(rows, |ip, asset_name| assets.lookup(ip, asset_name))
}

pub(crate) fn build_sankey_with<F>(mut rows: Vec<SankeyRelationRow>, resolve_group: F) -> SankeyData
where
    F: Fn(&str, &str) -> String,
{
    let truncated = rows.len() > SANKEY_RELATION_LIMIT;
    rows.truncate(SANKEY_RELATION_LIMIT);
    let mut nodes: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut links: BTreeMap<(String, String), u64> = BTreeMap::new();
    for row in rows {
        let src_ip = display_ip(&row.src_ip);
        let dst_ip = display_ip(&row.dst_ip);
        let group = resolve_group(&dst_ip, &row.dst_asset_name);
        let (group_id, group_label) = if group.is_empty() {
            ("group:__ungrouped__".to_owned(), "未分组".to_owned())
        } else {
            (format!("group:{group}"), group.clone())
        };

        let src_id = format!("src:{src_ip}");
        let type_id = format!("type:{}", row.event_type);
        let target_id = format!("target:{dst_ip}:{}", row.dest_port);
        let target_label = format!("{dst_ip}:{}", row.dest_port);

        nodes
            .entry(src_id.clone())
            .or_insert_with(|| (src_ip.clone(), "source".to_owned()));
        nodes
            .entry(type_id.clone())
            .or_insert_with(|| (row.event_type.clone(), "event_type".to_owned()));
        nodes
            .entry(target_id.clone())
            .or_insert_with(|| (target_label, "target".to_owned()));
        nodes
            .entry(group_id.clone())
            .or_insert_with(|| (group_label, "asset_group".to_owned()));

        *links.entry((src_id.clone(), type_id.clone())).or_insert(0) += row.alert_count;
        *links.entry((type_id, target_id.clone())).or_insert(0) += row.alert_count;
        *links.entry((target_id, group_id)).or_insert(0) += row.alert_count;
    }

    collapse_sankey_columns(&mut nodes, &mut links);

    SankeyData {
        nodes: sankey_nodes_in_column_order(&nodes),
        links: links
            .into_iter()
            .map(|((source, target), value)| SankeyLink {
                source,
                target,
                value,
            })
            .collect(),
        truncated,
    }
}

/// Keep at most [`SANKEY_COLUMN_TOP_N`] nodes per kind (by link flow, ties by
/// id) and merge the rest of each column into one synthetic `:__other__` node.
fn collapse_sankey_columns(
    nodes: &mut BTreeMap<String, (String, String)>,
    links: &mut BTreeMap<(String, String), u64>,
) {
    let mut incoming: HashMap<String, u64> = HashMap::new();
    let mut outgoing: HashMap<String, u64> = HashMap::new();
    for ((source, target), value) in links.iter() {
        *outgoing.entry(source.clone()).or_insert(0) += *value;
        *incoming.entry(target.clone()).or_insert(0) += *value;
    }

    let mut replacements: HashMap<String, String> = HashMap::new();
    let mut synthetic_ids: HashSet<String> = HashSet::new();
    for (kind, prefix) in SANKEY_COLUMNS {
        let mut column: Vec<(String, u64)> = nodes
            .iter()
            .filter(|(_, (_, node_kind))| node_kind == kind)
            .map(|(id, _)| {
                let value = incoming
                    .get(id)
                    .copied()
                    .unwrap_or(0)
                    .max(outgoing.get(id).copied().unwrap_or(0));
                (id.clone(), value)
            })
            .collect();
        if column.len() <= SANKEY_COLUMN_TOP_N {
            continue;
        }
        column.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let other_id = format!("{prefix}{SANKEY_OTHER_SUFFIX}");
        for (id, _) in column.into_iter().skip(SANKEY_COLUMN_TOP_N) {
            replacements.insert(id, other_id.clone());
        }
        nodes.insert(
            other_id.clone(),
            (SANKEY_OTHER_LABEL.to_owned(), kind.to_owned()),
        );
        synthetic_ids.insert(other_id);
    }

    let mut merged_links: BTreeMap<(String, String), u64> = BTreeMap::new();
    for ((source, target), value) in std::mem::take(links) {
        if value == 0 {
            continue;
        }
        let source = replacements.get(&source).cloned().unwrap_or(source);
        let target = replacements.get(&target).cloned().unwrap_or(target);
        *merged_links.entry((source, target)).or_insert(0) += value;
    }
    *links = merged_links;
    for id in replacements.into_keys() {
        if synthetic_ids.contains(&id) {
            continue;
        }
        nodes.remove(&id);
    }
}

/// Deterministic node order: columns in [`SANKEY_COLUMNS`] order, BTreeMap id
/// order within each column, and the synthetic `:__other__` node last in its
/// column.
fn sankey_nodes_in_column_order(nodes: &BTreeMap<String, (String, String)>) -> Vec<SankeyNode> {
    let mut ordered = Vec::with_capacity(nodes.len());
    for (kind, prefix) in SANKEY_COLUMNS {
        let other_id = format!("{prefix}{SANKEY_OTHER_SUFFIX}");
        for (id, (label, node_kind)) in nodes.iter() {
            if node_kind == kind && id != &other_id {
                ordered.push(SankeyNode {
                    id: id.clone(),
                    label: label.clone(),
                    kind: kind.to_owned(),
                });
            }
        }
        if let Some((label, _)) = nodes.get(&other_id) {
            ordered.push(SankeyNode {
                id: other_id,
                label: label.clone(),
                kind: kind.to_owned(),
            });
        }
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SqliteStore;
    use axum::http::StatusCode;

    fn sankey_row(index: usize) -> SankeyRelationRow {
        SankeyRelationRow {
            src_ip: format!("::ffff:10.0.{}.{}", index / 250 + 1, index % 250 + 1),
            event_type: "scan_probe".to_owned(),
            dst_ip: "::ffff:10.1.0.1".to_owned(),
            dest_port: 443,
            alert_count: 1,
            dst_asset_name: String::new(),
        }
    }

    #[test]
    fn bucket_sizes_keep_the_series_bounded() {
        assert_eq!(choose_bucket_seconds(30), 60);
        assert_eq!(choose_bucket_seconds(3600), 60);
        assert_eq!(choose_bucket_seconds(86_400), 3600);
        assert_eq!(choose_bucket_seconds(7 * 86_400), 21_600);
        assert_eq!(choose_bucket_seconds(180 * 86_400), 604_800);
    }

    #[test]
    fn default_window_is_fixed_24_hours_and_bounded() {
        let now = DateTime::from_timestamp(1_766_000_000, 123_456).unwrap();
        let window = resolve_window(None, None, now).unwrap();
        assert_eq!(window.to, now);
        assert_eq!(window.from, now - ChronoDuration::hours(24));
        assert_eq!(window.bucket_seconds, 3600);
        assert_eq!(window.previous_to, window.from);
        assert_eq!(
            window.previous_from,
            window.from - ChronoDuration::hours(24)
        );
        assert!(trend_bucket_count(window.from, window.to, window.bucket_seconds) <= 60);
    }

    #[test]
    fn single_bounds_use_the_default_window_relative_to_the_given_bound() {
        let now = DateTime::from_timestamp(1_766_000_000, 0).unwrap();
        let to_only = resolve_window(None, Some(now), now).unwrap();
        assert_eq!(to_only.from, now - ChronoDuration::hours(24));
        assert_eq!(to_only.to, now);

        let from_only = resolve_window(Some(now - ChronoDuration::hours(2)), None, now).unwrap();
        assert_eq!(from_only.from, now - ChronoDuration::hours(2));
        assert_eq!(from_only.to, now);
    }

    #[test]
    fn oversized_windows_and_too_many_buckets_are_rejected() {
        let now = DateTime::from_timestamp(1_766_000_000, 0).unwrap();
        let max = resolve_window(
            Some(now - ChronoDuration::days(MAX_WINDOW_DAYS)),
            Some(now),
            now,
        )
        .unwrap();
        assert!(trend_bucket_count(max.from, max.to, max.bucket_seconds) <= MAX_TREND_BUCKETS);

        let too_old = now - ChronoDuration::days(MAX_WINDOW_DAYS) - ChronoDuration::microseconds(1);
        let error = resolve_window(Some(too_old), Some(now), now).unwrap_err();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);

        let future = resolve_window(Some(now + ChronoDuration::seconds(1)), None, now).unwrap_err();
        assert_eq!(future.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn empty_trend_is_empty() {
        let from = DateTime::from_timestamp(1_766_000_000, 0).unwrap();
        let to = from + ChronoDuration::hours(1);
        assert!(build_trend(Vec::new(), 0, from, to, 3600).is_empty());
    }

    #[test]
    fn trend_fills_zero_buckets() {
        let from = DateTime::from_timestamp((1_766_000_000 / 3600) * 3600, 0).unwrap();
        let to = from + ChronoDuration::hours(2);
        let rows = vec![TrendRow {
            bucket: from + ChronoDuration::hours(1),
            alert_count: 3,
            high_count: 1,
        }];
        let trend = build_trend(rows, 3, from, to, 3600);
        assert_eq!(trend.len(), 2);
        assert_eq!(trend[0].alert_count, 0);
        assert_eq!(trend[1].alert_count, 3);
        assert_eq!(trend[1].high_count, 1);
    }

    #[test]
    fn first_partial_trend_bucket_starts_at_the_window_bound() {
        let aligned = DateTime::from_timestamp((1_766_000_000 / 3600) * 3600, 0).unwrap();
        let from = aligned + ChronoDuration::seconds(120);
        let to = aligned + ChronoDuration::hours(2);
        let rows = vec![TrendRow {
            bucket: aligned,
            alert_count: 4,
            high_count: 2,
        }];
        let trend = build_trend(rows, 4, from, to, 3600);
        assert_eq!(trend.len(), 2);
        assert_eq!(trend[0].bucket, rfc3339(from));
        assert_eq!(trend[0].alert_count, 4);
        assert_eq!(trend[1].bucket, rfc3339(aligned + ChronoDuration::hours(1)));
    }

    #[test]
    fn sankey_truncation_uses_limit_plus_one() {
        let at_limit: Vec<_> = (0..SANKEY_RELATION_LIMIT).map(sankey_row).collect();
        let data = build_sankey_with(at_limit, |_, _| "dmz".to_owned());
        assert!(!data.truncated);
        assert_eq!(
            data.nodes
                .iter()
                .filter(|node| node.kind == "asset_group")
                .count(),
            1
        );
        assert_eq!(
            data.nodes
                .iter()
                .filter(|node| node.kind == "source")
                .count(),
            SANKEY_COLUMN_TOP_N + 1
        );

        let mut over: Vec<_> = (0..SANKEY_RELATION_LIMIT).map(sankey_row).collect();
        let mut dropped = sankey_row(SANKEY_RELATION_LIMIT);
        dropped.src_ip = "::ffff:10.99.0.1".to_owned();
        dropped.alert_count = 10_000;
        over.push(dropped);
        let data = build_sankey_with(over, |_, _| "dmz".to_owned());
        assert!(data.truncated);
        assert!(!data.nodes.iter().any(|node| node.id == "src:10.99.0.1"));
        assert_eq!(
            data.links
                .iter()
                .filter(|link| link.source.starts_with("src:"))
                .map(|link| link.value)
                .sum::<u64>(),
            SANKEY_RELATION_LIMIT as u64
        );
    }

    #[test]
    fn sankey_merges_sources_beyond_top_n_into_other() {
        let rows: Vec<_> = (0..10)
            .map(|index| {
                let mut row = sankey_row(index);
                row.alert_count = index as u64 + 1;
                row
            })
            .collect();
        let data = build_sankey_with(rows, |_, _| "dmz".to_owned());
        let source_nodes: Vec<_> = data
            .nodes
            .iter()
            .filter(|node| node.kind == "source")
            .collect();
        assert_eq!(source_nodes.len(), SANKEY_COLUMN_TOP_N + 1);
        let other = source_nodes
            .iter()
            .find(|node| node.id == "src:__other__")
            .expect("other source node");
        assert_eq!(other.label, SANKEY_OTHER_LABEL);
        assert_eq!(other.kind, "source");
        assert_eq!(
            source_nodes.last().map(|node| node.id.as_str()),
            Some("src:__other__")
        );

        let link_value = |source: &str, target: &str| -> u64 {
            data.links
                .iter()
                .find(|link| link.source == source && link.target == target)
                .map_or(0, |link| link.value)
        };
        // Rows 1 and 2 (alert counts 1 and 2) fall below the top 8.
        assert_eq!(link_value("src:__other__", "type:scan_probe"), 3);
        // The smallest kept source has value 3 (row 3).
        assert_eq!(link_value("src:10.0.1.3", "type:scan_probe"), 3);
        let mut kept: Vec<u64> = source_nodes
            .iter()
            .filter(|node| node.id != "src:__other__")
            .map(|node| {
                data.links
                    .iter()
                    .filter(|link| link.source == node.id)
                    .map(|link| link.value)
                    .sum()
            })
            .collect();
        kept.sort_unstable();
        assert_eq!(kept, vec![3, 4, 5, 6, 7, 8, 9, 10]);
        let total_source: u64 = data
            .links
            .iter()
            .filter(|link| link.source.starts_with("src:"))
            .map(|link| link.value)
            .sum();
        assert_eq!(total_source, 55);
        assert!(data.nodes.iter().all(|node| {
            !node.id.starts_with("type:__other__")
                && !node.id.starts_with("target:__other__")
                && !node.id.starts_with("group:__other__")
        }));
    }

    #[test]
    fn sankey_columns_at_top_n_do_not_create_other() {
        let rows: Vec<_> = (0..SANKEY_COLUMN_TOP_N).map(sankey_row).collect();
        let data = build_sankey_with(rows, |_, _| "dmz".to_owned());
        assert_eq!(
            data.nodes
                .iter()
                .filter(|node| node.kind == "source")
                .count(),
            SANKEY_COLUMN_TOP_N
        );
        assert!(
            !data
                .nodes
                .iter()
                .any(|node| node.id.ends_with(SANKEY_OTHER_SUFFIX))
        );
    }

    #[test]
    fn sankey_collapses_every_column_and_merges_duplicate_links() {
        let rows: Vec<_> = (0..10)
            .map(|index| SankeyRelationRow {
                src_ip: format!("::ffff:10.0.0.{}", index + 1),
                event_type: format!("type_{index}"),
                dst_ip: format!("::ffff:10.1.0.{}", index + 1),
                dest_port: 1000 + index as u16,
                alert_count: index as u64 + 1,
                dst_asset_name: String::new(),
            })
            .collect();
        let data = build_sankey_with(rows, |ip, _| format!("group-{ip}"));
        let kinds: Vec<&str> = data.nodes.iter().map(|node| node.kind.as_str()).collect();
        let ranks: Vec<usize> = kinds
            .iter()
            .map(|kind| {
                SANKEY_COLUMNS
                    .iter()
                    .position(|(column, _)| column == kind)
                    .unwrap()
            })
            .collect();
        assert!(ranks.windows(2).all(|pair| pair[0] <= pair[1]));
        for (kind, prefix) in SANKEY_COLUMNS {
            let column: Vec<_> = data.nodes.iter().filter(|node| node.kind == kind).collect();
            assert_eq!(column.len(), SANKEY_COLUMN_TOP_N + 1, "{kind}");
            let other_id = format!("{prefix}{SANKEY_OTHER_SUFFIX}");
            let other = column
                .iter()
                .find(|node| node.id == other_id)
                .unwrap_or_else(|| panic!("missing {other_id}"));
            assert_eq!(other.label, SANKEY_OTHER_LABEL);
            assert_eq!(other.kind, kind);
            assert_eq!(
                column.last().map(|node| node.id.as_str()),
                Some(other_id.as_str())
            );
        }
        // Rows 0 and 1 (counts 1 and 2) merge at every hop, so these links
        // collapse into a single link with the summed value.
        let other_link = |source: &str, target: &str| -> u64 {
            data.links
                .iter()
                .find(|link| link.source == source && link.target == target)
                .map_or(0, |link| link.value)
        };
        assert_eq!(other_link("src:__other__", "type:__other__"), 3);
        assert_eq!(other_link("type:__other__", "target:__other__"), 3);
        assert_eq!(other_link("target:__other__", "group:__other__"), 3);
        let total: u64 = data.links.iter().map(|link| link.value).sum();
        assert_eq!(total, 3 * 55);
    }

    #[test]
    fn sankey_drops_zero_value_links_below_top_n() {
        let mut row = sankey_row(0);
        row.alert_count = 0;
        let data = build_sankey_with(vec![row], |_, _| "dmz".to_owned());
        assert_eq!(data.nodes.len(), 4);
        assert!(data.links.is_empty());
    }

    #[test]
    fn sankey_exactly_top_n_plus_one_keeps_top_n_and_merges_one() {
        let rows: Vec<_> = (0..=SANKEY_COLUMN_TOP_N)
            .map(|index| {
                let mut row = sankey_row(index);
                row.alert_count = index as u64 + 1;
                row
            })
            .collect();
        let data = build_sankey_with(rows, |_, _| "dmz".to_owned());
        let sources: Vec<_> = data
            .nodes
            .iter()
            .filter(|node| node.kind == "source")
            .collect();
        assert_eq!(sources.len(), SANKEY_COLUMN_TOP_N + 1);
        let other = sources
            .iter()
            .find(|node| node.id == "src:__other__")
            .expect("other source node");
        assert_eq!(other.label, SANKEY_OTHER_LABEL);
        assert_eq!(
            data.links
                .iter()
                .filter(|link| link.source == "src:__other__")
                .map(|link| link.value)
                .sum::<u64>(),
            1
        );
        let mut kept_values: Vec<u64> = sources
            .iter()
            .filter(|node| node.id != "src:__other__")
            .map(|node| {
                data.links
                    .iter()
                    .filter(|link| link.source == node.id)
                    .map(|link| link.value)
                    .sum()
            })
            .collect();
        kept_values.sort_unstable();
        assert_eq!(kept_values, vec![2, 3, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn sankey_tie_break_is_deterministic_by_id() {
        let rows = || -> Vec<SankeyRelationRow> { (0..10).map(sankey_row).collect() };
        let data = build_sankey_with(rows(), |_, _| "dmz".to_owned());
        let source_ids: Vec<&str> = data
            .nodes
            .iter()
            .filter(|node| node.kind == "source")
            .map(|node| node.id.as_str())
            .collect();
        assert_eq!(
            source_ids,
            vec![
                "src:10.0.1.1",
                "src:10.0.1.10",
                "src:10.0.1.2",
                "src:10.0.1.3",
                "src:10.0.1.4",
                "src:10.0.1.5",
                "src:10.0.1.6",
                "src:10.0.1.7",
                "src:__other__",
            ]
        );
        assert_eq!(
            data.links
                .iter()
                .filter(|link| link.source == "src:__other__")
                .map(|link| link.value)
                .sum::<u64>(),
            2
        );

        let mut reversed = rows();
        reversed.reverse();
        let again = build_sankey_with(reversed, |_, _| "dmz".to_owned());
        assert_eq!(
            data.nodes
                .iter()
                .map(|node| (&node.id, &node.kind, &node.label))
                .collect::<Vec<_>>(),
            again
                .nodes
                .iter()
                .map(|node| (&node.id, &node.kind, &node.label))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            data.links
                .iter()
                .map(|link| (&link.source, &link.target, link.value))
                .collect::<Vec<_>>(),
            again
                .links
                .iter()
                .map(|link| (&link.source, &link.target, link.value))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn sankey_synthetic_other_survives_real_other_group_collision() {
        let rows: Vec<_> = (0..10)
            .map(|index| SankeyRelationRow {
                src_ip: format!("::ffff:10.0.1.{}", index + 1),
                event_type: "scan_probe".to_owned(),
                dst_ip: format!("::ffff:10.1.0.{}", index + 1),
                dest_port: 443,
                alert_count: index as u64 + 1,
                dst_asset_name: String::new(),
            })
            .collect();
        let data = build_sankey_with(rows, |ip, _| {
            if ip.ends_with(".1") {
                "__other__".to_owned()
            } else {
                format!("g-{ip}")
            }
        });
        let group_nodes: Vec<_> = data
            .nodes
            .iter()
            .filter(|node| node.kind == "asset_group")
            .collect();
        assert_eq!(group_nodes.len(), SANKEY_COLUMN_TOP_N + 1);
        let other = group_nodes
            .iter()
            .find(|node| node.id == "group:__other__")
            .expect("synthetic other group node");
        assert_eq!(other.label, SANKEY_OTHER_LABEL);
        assert_eq!(other.kind, "asset_group");
        assert_eq!(
            data.links
                .iter()
                .filter(|link| link.target == "group:__other__")
                .map(|link| link.value)
                .sum::<u64>(),
            3
        );
    }

    #[test]
    fn sankey_truncation_combines_with_column_merging() {
        let rows: Vec<_> = (0..=SANKEY_RELATION_LIMIT)
            .map(|index| SankeyRelationRow {
                src_ip: format!("::ffff:10.0.{}.{}", index / 250 + 1, index % 250 + 1),
                event_type: format!("type_{index}"),
                dst_ip: format!("::ffff:10.1.{}.{}", index / 250 + 1, index % 250 + 1),
                dest_port: 1000 + index as u16,
                alert_count: 1,
                dst_asset_name: String::new(),
            })
            .collect();
        let data = build_sankey_with(rows, |ip, _| format!("g-{ip}"));
        assert!(data.truncated);
        for (kind, prefix) in SANKEY_COLUMNS {
            let column: Vec<_> = data.nodes.iter().filter(|node| node.kind == kind).collect();
            assert_eq!(column.len(), SANKEY_COLUMN_TOP_N + 1, "{kind}");
            let other_id = format!("{prefix}{SANKEY_OTHER_SUFFIX}");
            assert!(column.iter().any(|node| node.id == other_id));
        }
        let node_ids: HashSet<&str> = data.nodes.iter().map(|node| node.id.as_str()).collect();
        assert!(
            data.links
                .iter()
                .all(|link| node_ids.contains(link.source.as_str())
                    && node_ids.contains(link.target.as_str()))
        );
        assert_eq!(
            data.links.iter().map(|link| link.value).sum::<u64>(),
            3 * SANKEY_RELATION_LIMIT as u64
        );
    }

    #[test]
    fn ungrouped_sankey_node_has_an_explicit_label() {
        let data = build_sankey_with(vec![sankey_row(0)], |_, _| String::new());
        let group = data
            .nodes
            .iter()
            .find(|node| node.kind == "asset_group")
            .unwrap();
        assert_eq!(group.id, "group:__ungrouped__");
        assert_eq!(group.label, "未分组");
    }

    #[test]
    fn state_join_chunks_are_bounded() {
        assert_eq!(MAX_STATE_IDS, STATE_CHUNK_SIZE * MAX_STATE_CHUNKS);
        assert_eq!(MAX_STATE_IDS.div_ceil(STATE_CHUNK_SIZE), MAX_STATE_CHUNKS);
    }

    #[tokio::test]
    async fn non_open_states_are_capped_to_most_recent() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        for (id, alert_id, status, updated_at) in [
            ("s1", "1", "acknowledged", "2026-01-01T00:00:01.000Z"),
            ("s2", "2", "closed", "2026-01-01T00:00:03.000Z"),
            ("s3", "3", "false_positive", "2026-01-01T00:00:02.000Z"),
            ("s4", "4", "open", "2026-01-01T00:00:04.000Z"),
        ] {
            sqlx::query(
                "INSERT INTO alert_state (id, alert_id, status, updated_at) VALUES (?, ?, ?, ?)",
            )
            .bind(id)
            .bind(alert_id)
            .bind(status)
            .bind(updated_at)
            .execute(store.pool())
            .await
            .unwrap();
        }

        let (states, truncated) = load_non_open_states(store.pool(), 2).await.unwrap();
        assert!(truncated);
        assert_eq!(states.len(), 2);
        assert_eq!(states.get("2").map(String::as_str), Some("closed"));
        assert_eq!(states.get("3").map(String::as_str), Some("false_positive"));
        assert!(!states.contains_key("1"));
        assert!(!states.contains_key("4"));

        let (all, truncated) = load_non_open_states(store.pool(), 10).await.unwrap();
        assert!(!truncated);
        assert_eq!(all.len(), 3);
    }
}
