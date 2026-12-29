//! Read-only overview aggregates (`GET /api/v1/overview`).
//!
//! The overview is the first screen after login: one request returns the
//! aggregates of a fixed time window (`1h`, `24h` or `7d`; default `24h`).
//! Unlike `/api/v1/dashboard` it accepts no alert filters and no arbitrary
//! `from`/`to` bounds, so every query reads a bounded window that maps to a
//! small number of ClickHouse day partitions.
//!
//! Successful, non-empty responses are cached in-process for
//! [`OVERVIEW_CACHE_TTL`] seconds in three independent per-preset slots
//! (alternating windows never evict each other). Concurrent misses on the
//! same preset share one in-flight load: every waiter receives that load's
//! outcome (success, error or empty result) once, after which the in-flight
//! entry is cleared for a later retry. Only non-empty successes are persisted
//! in the cache, with the TTL starting when the load completes. Every request
//! wraps the wait and the load in its own `query_timeout`; cancelling the
//! leading request wakes waiters with the fixed unavailable error. The cache
//! only depends on the preset: the response has no per-user data and every
//! read role may see it.
//!
//! All ClickHouse work runs under the configured
//! `storage.clickhouse.operation_timeout_ms` budget; the alerts, traffic and
//! application-layer event groups run concurrently (at most three branches).

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use axum::Json;
use axum::extract::{Query, State};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::server::AppState;

use super::alerts::{ALERT_COLUMNS, AlertRow, AlertSeverityCount};
use super::dashboard::{
    self, AssetGroups, HIGH_SEVERITY, MAX_STATE_IDS, RecentEvent, SankeyData, SourceRankItem,
    StatusCount, TargetRankItem, count_triage_rows, dashboard_ch, load_non_open_states,
    query_sankey, query_top_sources, query_top_targets, trend_bucket_count, utc_now_micros,
    where_clause,
};
use super::{ApiError, Bind, bind_all, query_timeout, rfc3339};

/// Default window preset when `window` is omitted.
const DEFAULT_WINDOW: WindowPreset = WindowPreset::H24;
/// Number of rows in the recent alert event list.
const RECENT_HIGH_LIMIT: u32 = 10;
/// Number of signatures in the top-signature ranking.
const TOP_SIGNATURE_LIMIT: u32 = 10;
/// Number of event types in the top-event-type ranking.
const TOP_EVENT_TYPE_LIMIT: u32 = 10;
/// Number of ports in the top-port ranking.
const TOP_PORT_LIMIT: u32 = 10;
/// Number of protocol pairs in the traffic breakdown.
const PROTOCOL_LIMIT: u32 = 12;
/// Number of values in each application-layer event ranking.
const EVENT_TOP_LIMIT: u32 = 10;
/// Hard cap on trend points. The nominal bucket counts are 12 (1h), 24 (24h)
/// and 7 (7d); because buckets are epoch-aligned (same grid as `/dashboard`)
/// and `to = now` usually falls inside a bucket, the zero-filled series can
/// include one extra partial bucket (13, 25 or 8 points).
const MAX_TREND_BUCKETS: usize = 366;
/// In-process cache lifetime for successful, non-empty responses.
const OVERVIEW_CACHE_TTL: Duration = Duration::from_secs(30);

// --- response schemas -----------------------------------------------------

/// `GET /api/v1/overview` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OverviewResponse {
    /// Effective time window and trend bucket width.
    pub window: OverviewWindow,
    /// Alert aggregates for the window.
    pub alerts: AlertOverview,
    /// Flow traffic aggregates for the window.
    pub traffic: TrafficOverview,
    /// Application-layer event aggregates for the window.
    pub events: EventsOverview,
}

/// Effective overview time window (UTC RFC 3339).
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OverviewWindow {
    #[schema(inline)]
    pub preset: WindowPreset,
    /// Inclusive lower bound (`to - window`).
    #[schema(example = "2026-12-14T00:00:00.000000Z")]
    pub from: String,
    /// Exclusive upper bound (request time).
    #[schema(example = "2026-12-15T00:00:00.000000Z")]
    pub to: String,
    /// Trend bucket width in seconds: 300 (1h), 3600 (24h) or 86400 (7d).
    pub bucket_seconds: u32,
}

/// Alert aggregates for one overview window.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertOverview {
    /// Alerts in the window.
    pub total: u64,
    /// Alerts with `severity = 1`.
    pub high: u64,
    /// Unique assets (hosts) with a host-compromise judgement in this window;
    /// `false_positive` alerts are excluded (same 5000-row capped state map as
    /// the triage counts).
    pub compromised_hosts: u64,
    /// Alerts still `open` (no triage row or an explicit `open` row).
    pub pending: u64,
    /// Counts for every triage status, including zeros.
    pub status_counts: Vec<StatusCount>,
    /// True when more than 5000 non-`open` triage rows exist; only the 5000
    /// most recently updated are joined and older non-open states count as
    /// `open`.
    pub triage_truncated: bool,
    /// Alert count per severity present in the window, ordered by severity.
    pub severity_distribution: Vec<AlertSeverityCount>,
    /// Alert count time series, oldest bucket first, zero-filled. Each
    /// `severity_counts` entry is `[severity 1, 2, 3, 4]` counts.
    pub trend: Vec<OverviewTrendPoint>,
    /// Top 10 signatures by alert count.
    pub top_signatures: Vec<SignatureRankItem>,
    /// Top 10 event types by alert count.
    pub top_event_types: Vec<OverviewEventTypeItem>,
    /// Top 10 threat sources.
    pub top_sources: Vec<SourceRankItem>,
    /// Top 10 victim targets.
    pub top_targets: Vec<TargetRankItem>,
    /// Top 10 destination ports.
    pub top_ports: Vec<PortCountItem>,
    /// Newest alerts in the window (any severity), up to 10.
    pub recent_high: Vec<RecentEvent>,
    /// Top attack relations for the Sankey diagram.
    pub sankey: SankeyData,
}

/// One point of the overview alert trend.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OverviewTrendPoint {
    /// Bucket start, UTC RFC 3339. Buckets are aligned to the epoch-based
    /// bucket grid; the first partial bucket is labelled with `window.from`.
    pub bucket: String,
    /// Alerts in the bucket.
    pub count: u64,
    /// Alerts in the bucket with `severity = 1`.
    pub high_count: u64,
    /// Counts indexed by severity 1..4 (four elements, always present).
    #[schema(min_items = 4, max_items = 4)]
    pub severity_counts: Vec<u64>,
}

/// One point of the overview traffic trend.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficTrendPoint {
    /// Bucket label in UTC RFC 3339: the epoch-aligned bucket start shared
    /// with `alerts.trend`, except the first incomplete bucket uses
    /// `window.from` as its label.
    pub bucket: String,
    /// Flow records in the bucket.
    pub flows: u64,
    /// Total bytes in both directions in the bucket.
    pub bytes: u64,
}

/// One row of the top signature ranking.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SignatureRankItem {
    /// Suricata signature id.
    pub signature_id: u32,
    /// Signature text (the newest text observed for this id in the window).
    pub signature: String,
    /// 规则签名的中文标签；精确映射未命中且内置签名模板未匹配，或签名为空时为 `null`，前端回退英文原值。
    #[schema(example = "ET Web 应用 Apache Log4j 远程代码执行尝试")]
    pub signature_zh: Option<String>,
    /// Most severe (minimum) severity value seen for this signature.
    pub severity: u8,
    /// Alerts with this signature.
    pub count: u64,
}

/// One row of the overview event type ranking.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OverviewEventTypeItem {
    /// Sentinel event type (`scan_probe`, ...).
    pub event_type: String,
    /// Alert count for this type.
    pub count: u64,
    /// Alerts with `severity = 1`.
    pub high_count: u64,
    /// Share of all alerts in the window, 0.0..=1.0.
    pub share: f64,
}

/// One row of the destination port ranking.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PortCountItem {
    /// Destination port.
    pub dest_port: u16,
    /// Alerts on this port.
    pub count: u64,
}

/// Flow traffic aggregates for the window.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct TrafficOverview {
    /// Number of flow records in the window.
    pub flows: u64,
    /// Total bytes in both directions.
    pub bytes: u64,
    /// Total packets in both directions.
    pub packets: u64,
    /// Top 12 `(proto, app_proto)` groups by flow count.
    pub protocols: Vec<ProtocolTrafficItem>,
    /// Flow count and byte time series, oldest bucket first, zero-filled.
    /// Uses the same bucket grid and labels as `alerts.trend`.
    pub trend: Vec<TrafficTrendPoint>,
}

/// One row of the traffic protocol breakdown.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ProtocolTrafficItem {
    /// Transport protocol.
    pub proto: String,
    /// Application protocol; empty when unknown.
    pub app_proto: String,
    /// Number of flow records.
    pub flows: u64,
    /// Total bytes in both directions.
    pub bytes: u64,
    /// Total packets in both directions.
    pub packets: u64,
}

/// Application-layer event aggregates for the window.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EventsOverview {
    /// DNS queries.
    pub dns: EventTypeOverview,
    /// TLS server names.
    pub tls: EventTypeOverview,
    /// HTTP host names.
    pub http: EventTypeOverview,
}

/// Count and top values for one application-layer event table.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EventTypeOverview {
    /// Event records in the window.
    pub count: u64,
    /// Top 10 non-empty values by count.
    pub top: Vec<EventValueCount>,
}

/// One value of an application-layer event ranking.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct EventValueCount {
    /// `query`, `sni` or `hostname` value.
    pub value: String,
    /// Number of records with this value.
    pub count: u64,
}

// --- ClickHouse rows ------------------------------------------------------

#[derive(Debug, clickhouse::Row, Deserialize)]
struct SeverityRow {
    severity: u8,
    cnt: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct SeverityTrendRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    bucket: DateTime<Utc>,
    cnt: u64,
    high_count: u64,
    severity_2: u64,
    severity_3: u64,
    severity_4: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct SignatureRow {
    signature_id: u32,
    signature: String,
    severity: u8,
    cnt: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct EventTypeRow {
    event_type: String,
    cnt: u64,
    high_count: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct PortRow {
    dest_port: u16,
    cnt: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct TrafficTrendRow {
    #[serde(with = "clickhouse::serde::chrono::datetime64::micros")]
    bucket: DateTime<Utc>,
    flows: u64,
    bytes: u64,
    packets: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TrafficTotals {
    flows: u64,
    bytes: u64,
    packets: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ProtocolRow {
    proto: String,
    app_proto: String,
    flows: u64,
    bytes: u64,
    packets: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct CountRow {
    cnt: u64,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct EventValueRow {
    value: String,
    cnt: u64,
}

// --- window presets -------------------------------------------------------

/// Fixed overview window presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub enum WindowPreset {
    /// Last hour, 5-minute buckets.
    #[serde(rename = "1h")]
    H1,
    /// Last 24 hours, 1-hour buckets.
    #[serde(rename = "24h")]
    H24,
    /// Last 7 days, 1-day buckets.
    #[serde(rename = "7d")]
    D7,
}

impl WindowPreset {
    /// Allowed `window` values, for error messages and the contract.
    pub(crate) const ALLOWED: &'static str = "1h, 24h, 7d";

    /// Parse the `window` query parameter; omitted means [`DEFAULT_WINDOW`].
    ///
    /// Matching is exact: no trimming or case folding. Repeating `window`
    /// (`?window=1h&window=7d`) is rejected; unknown query parameters are
    /// ignored for compatibility with the other read endpoints.
    pub(crate) fn from_params(params: &[(String, String)]) -> Result<Self, ApiError> {
        let mut requested: Option<&str> = None;
        for (key, value) in params {
            if key != "window" {
                continue;
            }
            if requested.is_some() {
                return Err(ApiError::invalid_argument(
                    "window",
                    format!(
                        "window must be given at most once; allowed values: {}",
                        Self::ALLOWED
                    ),
                ));
            }
            requested = Some(value.as_str());
        }
        match requested {
            None => Ok(DEFAULT_WINDOW),
            Some(raw) => Self::parse(raw),
        }
    }

    /// Parse one `window` value (exact match, no trimming).
    pub(crate) fn parse(raw: &str) -> Result<Self, ApiError> {
        match raw {
            "1h" => Ok(Self::H1),
            "24h" => Ok(Self::H24),
            "7d" => Ok(Self::D7),
            _ => Err(ApiError::invalid_argument(
                "window",
                format!("window must be one of {}", Self::ALLOWED),
            )),
        }
    }

    /// Fixed cache slot index; keeps the three presets independent.
    const fn slot_index(self) -> usize {
        match self {
            Self::H1 => 0,
            Self::H24 => 1,
            Self::D7 => 2,
        }
    }

    /// Window length.
    fn span(self) -> ChronoDuration {
        match self {
            Self::H1 => ChronoDuration::hours(1),
            Self::H24 => ChronoDuration::hours(24),
            Self::D7 => ChronoDuration::days(7),
        }
    }

    /// Trend bucket width in seconds.
    fn bucket_seconds(self) -> u32 {
        match self {
            Self::H1 => 300,
            Self::H24 => 3600,
            Self::D7 => 86_400,
        }
    }
}

/// Effective overview window bounds and bucket width.
#[derive(Debug, Clone, Copy)]
struct OverviewWindowRange {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    bucket_seconds: u32,
}

/// `to = now`, `from = to - window`; bucket width is fixed per preset.
fn resolve_overview_window(preset: WindowPreset, now: DateTime<Utc>) -> OverviewWindowRange {
    OverviewWindowRange {
        from: now - preset.span(),
        to: now,
        bucket_seconds: preset.bucket_seconds(),
    }
}

// --- cache ----------------------------------------------------------------

#[derive(Debug, Clone)]
struct CachedOverview {
    stored_at: Instant,
    response: OverviewResponse,
}

/// Cloneable projection of the errors an overview load can return, so one
/// in-flight failure can be shared with every waiting request while keeping
/// the HTTP semantics (503 fixed message / 500 generic internal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SharedError {
    Unavailable,
    Internal,
}

impl SharedError {
    fn from_api(error: ApiError) -> Self {
        if error.status() == axum::http::StatusCode::SERVICE_UNAVAILABLE {
            Self::Unavailable
        } else {
            Self::Internal
        }
    }

    fn to_api(self) -> ApiError {
        match self {
            Self::Unavailable => ApiError::unavailable("clickhouse is unavailable"),
            Self::Internal => ApiError::internal("overview load failed", &self),
        }
    }
}

impl std::fmt::Display for SharedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => formatter.write_str("clickhouse is unavailable"),
            Self::Internal => formatter.write_str("internal overview load failure"),
        }
    }
}

#[derive(Debug)]
struct FlightOutcome {
    result: Result<OverviewResponse, SharedError>,
}

struct InFlight {
    id: u64,
    receiver: watch::Receiver<Option<Arc<FlightOutcome>>>,
}

#[derive(Default)]
struct SlotState {
    cached: Option<CachedOverview>,
    in_flight: Option<InFlight>,
}

#[derive(Default)]
struct PresetSlot {
    state: Mutex<SlotState>,
}

fn lock_state(slot: &PresetSlot) -> std::sync::MutexGuard<'_, SlotState> {
    slot.state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

static NEXT_FLIGHT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Keeps an in-flight marker alive while the leading request runs the loader.
///
/// Normal completion takes the sender out before broadcasting the real
/// outcome. Dropping the guard while armed means the leading future was
/// cancelled (client disconnect or request timeout): the in-flight entry is
/// cleared and waiters are woken immediately with the fixed unavailable error.
struct FlightGuard<'a> {
    slot: &'a PresetSlot,
    flight_id: u64,
    sender: Option<watch::Sender<Option<Arc<FlightOutcome>>>>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        let Some(sender) = self.sender.take() else {
            return;
        };
        {
            let mut state = lock_state(self.slot);
            if state
                .in_flight
                .as_ref()
                .is_some_and(|flight| flight.id == self.flight_id)
            {
                state.in_flight = None;
            }
        }
        let outcome = Arc::new(FlightOutcome {
            result: Err(SharedError::Unavailable),
        });
        let _ = sender.send(Some(outcome));
    }
}

/// Process-wide short cache for successful overview responses: one fixed slot
/// per window preset, so alternating presets never evict each other's
/// unexpired entry. Concurrent misses on the same preset share one in-flight
/// load (success, error or empty result) with every waiter; the in-flight
/// entry is cleared when the load finishes and only non-empty successes are
/// cached, with the TTL starting at load completion.
#[derive(Default)]
struct OverviewCache {
    slots: [PresetSlot; 3],
}

impl OverviewCache {
    async fn get_or_load<C, F, Fut>(
        &self,
        preset: WindowPreset,
        clock: C,
        loader: F,
    ) -> Result<OverviewResponse, ApiError>
    where
        C: Fn() -> Instant,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<OverviewResponse, ApiError>>,
    {
        enum Action {
            Wait(watch::Receiver<Option<Arc<FlightOutcome>>>),
            Lead {
                flight_id: u64,
                sender: watch::Sender<Option<Arc<FlightOutcome>>>,
            },
        }

        let slot = &self.slots[preset.slot_index()];
        let action = {
            let mut state = lock_state(slot);
            let now = clock();
            if let Some(entry) = state.cached.as_ref() {
                if now.saturating_duration_since(entry.stored_at) < OVERVIEW_CACHE_TTL {
                    return Ok(entry.response.clone());
                }
                state.cached = None;
            }
            match state.in_flight.as_ref() {
                Some(flight) => Action::Wait(flight.receiver.clone()),
                None => {
                    let flight_id =
                        NEXT_FLIGHT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let (sender, receiver) = watch::channel::<Option<Arc<FlightOutcome>>>(None);
                    state.in_flight = Some(InFlight {
                        id: flight_id,
                        receiver,
                    });
                    Action::Lead { flight_id, sender }
                }
            }
        };

        match action {
            Action::Wait(mut receiver) => {
                let outcome = loop {
                    {
                        let current = receiver.borrow();
                        if let Some(outcome) = current.as_ref() {
                            break Arc::clone(outcome);
                        }
                    }
                    if receiver.changed().await.is_err() {
                        break Arc::new(FlightOutcome {
                            result: Err(SharedError::Unavailable),
                        });
                    }
                };
                match &outcome.result {
                    Ok(response) => Ok(response.clone()),
                    Err(error) => Err(error.to_api()),
                }
            }
            Action::Lead { flight_id, sender } => {
                let mut guard = FlightGuard {
                    slot,
                    flight_id,
                    sender: Some(sender),
                };
                let result = match loader().await {
                    Ok(response) => Ok(response),
                    Err(error) => Err(SharedError::from_api(error)),
                };
                let outcome = Arc::new(FlightOutcome { result });
                let completed_at = clock();
                {
                    let mut state = lock_state(slot);
                    if let Ok(response) = &outcome.result
                        && !response.is_empty()
                    {
                        state.cached = Some(CachedOverview {
                            stored_at: completed_at,
                            response: response.clone(),
                        });
                    }
                    if state
                        .in_flight
                        .as_ref()
                        .is_some_and(|flight| flight.id == flight_id)
                    {
                        state.in_flight = None;
                    }
                }
                if let Some(sender) = guard.sender.take() {
                    let _ = sender.send(Some(Arc::clone(&outcome)));
                }
                match &outcome.result {
                    Ok(response) => Ok(response.clone()),
                    Err(error) => Err(error.to_api()),
                }
            }
        }
    }
}

static OVERVIEW_CACHE: LazyLock<OverviewCache> = LazyLock::new(OverviewCache::default);

// --- handler --------------------------------------------------------------

/// Read-only overview aggregates for a fixed time window.
///
/// `window` selects the preset (`1h`, `24h` or `7d`; default `24h`). No
/// arbitrary `from`/`to` or alert filter parameters are accepted.
#[utoipa::path(
    get,
    path = "/api/v1/overview",
    tag = "overview",
    params(
        ("window" = inline(Option<WindowPreset>), Query, description = "Time window preset: 1h, 24h or 7d; defaults to 24h; exact match, at most once")
    ),
    responses(
        (status = 200, description = "Overview aggregates", body = OverviewResponse),
        (status = 400, description = "Invalid parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this resource", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "ClickHouse or SQLite query failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_overview(
    State(state): State<AppState>,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<Json<OverviewResponse>, ApiError> {
    let preset = WindowPreset::from_params(&params)?;
    let state_ref = &state;
    let budget = query_timeout(&state);
    let loader = move || {
        let state = state_ref;
        async move {
            let window = resolve_overview_window(preset, utc_now_micros());
            run_overview(state, preset, window).await
        }
    };
    let result = tokio::time::timeout(
        budget,
        OVERVIEW_CACHE.get_or_load(preset, Instant::now, loader),
    )
    .await;
    let response = match result {
        Ok(result) => result?,
        Err(_) => {
            tracing::warn!(
                target: "sentinel::api",
                "overview timed out after {} ms",
                budget.as_millis()
            );
            return Err(ApiError::unavailable("clickhouse is unavailable"));
        }
    };
    Ok(Json(response))
}

impl OverviewResponse {
    /// True when no alerts, flows or application-layer events exist in the
    /// window; such responses skip the cache.
    fn is_empty(&self) -> bool {
        self.alerts.total == 0
            && self.traffic.flows == 0
            && self.events.dns.count == 0
            && self.events.tls.count == 0
            && self.events.http.count == 0
    }
}

async fn run_overview(
    state: &AppState,
    preset: WindowPreset,
    window: OverviewWindowRange,
) -> Result<OverviewResponse, ApiError> {
    let (alerts, traffic, events) = tokio::join!(
        load_alert_overview(state, window),
        load_traffic_overview(state, window),
        load_events_overview(state, window),
    );
    Ok(OverviewResponse {
        window: OverviewWindow {
            preset,
            from: rfc3339(window.from),
            to: rfc3339(window.to),
            bucket_seconds: window.bucket_seconds,
        },
        alerts: alerts?,
        traffic: traffic?,
        events: events?,
    })
}

/// Time bounds shared by every overview query (`ts >= from AND ts < to`).
fn time_conditions(window: &OverviewWindowRange) -> (Vec<String>, Vec<Bind>) {
    (
        vec![
            "ts >= fromUnixTimestamp64Micro(?, 'UTC')".to_owned(),
            "ts < fromUnixTimestamp64Micro(?, 'UTC')".to_owned(),
        ],
        vec![
            Bind::Micros(window.from.timestamp_micros()),
            Bind::Micros(window.to.timestamp_micros()),
        ],
    )
}

async fn load_alert_overview(
    state: &AppState,
    window: OverviewWindowRange,
) -> Result<AlertOverview, ApiError> {
    let (conditions, binds) = time_conditions(&window);
    let where_sql = where_clause(&conditions);
    let assets = AssetGroups::load(state).await?;

    // 1. Severity distribution; totals and high count are derived from it.
    let severity_sql = format!(
        "SELECT severity, count() AS cnt FROM alerts{where_sql} \
         GROUP BY severity ORDER BY severity ASC"
    );
    let severity_query = bind_all(state.store.client().query(&severity_sql), binds.clone());
    let severity_rows = dashboard_ch(
        "failed to query overview severity distribution",
        async move { severity_query.fetch_all::<SeverityRow>().await },
    )
    .await?;
    let total: u64 = severity_rows.iter().map(|row| row.cnt).sum();
    let high: u64 = severity_rows
        .iter()
        .filter(|row| row.severity == HIGH_SEVERITY)
        .map(|row| row.cnt)
        .sum();
    let severity_distribution = severity_rows
        .into_iter()
        .map(|row| AlertSeverityCount {
            severity: row.severity,
            count: row.cnt,
        })
        .collect();

    // 2. Capped triage state map (SQLite).
    let (status_by_alert, triage_truncated) =
        load_non_open_states(state.auth.pool(), MAX_STATE_IDS).await?;

    // 2b. Compromised hosts in the window (persisted judgements, false
    //     positives excluded through the same capped state map).
    let false_positive_ids = super::compromise::false_positive_ids(&status_by_alert);
    let compromised_hosts = super::compromise::count_compromised_hosts(
        state,
        window.from,
        window.to,
        &false_positive_ids,
    )
    .await?;

    // 3. Severity trend, zero-filled from the bucket grid.
    let trend_sql = format!(
        "SELECT toDateTime64(toStartOfInterval(ts, INTERVAL {bucket} SECOND), 6, 'UTC') AS bucket, \
         count() AS cnt, countIf(severity = {HIGH_SEVERITY}) AS high_count, \
         countIf(severity = 2) AS severity_2, countIf(severity = 3) AS severity_3, \
         countIf(severity = 4) AS severity_4 \
         FROM alerts{where_sql} GROUP BY bucket ORDER BY bucket ASC",
        bucket = window.bucket_seconds
    );
    let trend_query = bind_all(state.store.client().query(&trend_sql), binds.clone());
    let trend_rows = dashboard_ch("failed to query overview trend", async move {
        trend_query.fetch_all::<SeverityTrendRow>().await
    })
    .await?;
    let trend = build_trend(trend_rows, window.from, window.to, window.bucket_seconds);

    // 4. Top signatures.
    let signature_sql = format!(
        "SELECT signature_id, argMax(signature, ts) AS signature, \
         min(severity) AS severity, count() AS cnt FROM alerts{where_sql} \
         GROUP BY signature_id ORDER BY cnt DESC, signature_id ASC \
         LIMIT {TOP_SIGNATURE_LIMIT}"
    );
    let signature_query = bind_all(state.store.client().query(&signature_sql), binds.clone());
    let signature_rows = dashboard_ch("failed to query overview top signatures", async move {
        signature_query.fetch_all::<SignatureRow>().await
    })
    .await?;
    let top_signatures = signature_rows
        .into_iter()
        .map(|row| SignatureRankItem {
            signature_zh: state.labels.signature_zh(row.signature_id, &row.signature),
            signature_id: row.signature_id,
            signature: row.signature,
            severity: row.severity,
            count: row.cnt,
        })
        .collect();

    // 5. Top event types.
    let event_type_sql = format!(
        "SELECT event_type, count() AS cnt, \
         countIf(severity = {HIGH_SEVERITY}) AS high_count \
         FROM alerts{where_sql} GROUP BY event_type \
         ORDER BY cnt DESC, event_type ASC LIMIT {TOP_EVENT_TYPE_LIMIT}"
    );
    let event_type_query = bind_all(state.store.client().query(&event_type_sql), binds.clone());
    let event_type_rows = dashboard_ch("failed to query overview event types", async move {
        event_type_query.fetch_all::<EventTypeRow>().await
    })
    .await?;
    let top_event_types = event_type_rows
        .into_iter()
        .map(|row| OverviewEventTypeItem {
            event_type: row.event_type,
            count: row.cnt,
            high_count: row.high_count,
            share: if total > 0 {
                row.cnt as f64 / total as f64
            } else {
                0.0
            },
        })
        .collect();

    // 6. Top sources and targets (same semantics as `/dashboard`).
    let top_sources = query_top_sources(state, &conditions, &binds).await?;
    let top_targets = query_top_targets(state, &conditions, &binds, &assets).await?;

    // 7. Top destination ports.
    let port_sql = format!(
        "SELECT dest_port, count() AS cnt FROM alerts{where_sql} \
         GROUP BY dest_port ORDER BY cnt DESC, dest_port ASC LIMIT {TOP_PORT_LIMIT}"
    );
    let port_query = bind_all(state.store.client().query(&port_sql), binds.clone());
    let port_rows = dashboard_ch("failed to query overview top ports", async move {
        port_query.fetch_all::<PortRow>().await
    })
    .await?;
    let top_ports = port_rows
        .into_iter()
        .map(|row| PortCountItem {
            dest_port: row.dest_port,
            count: row.cnt,
        })
        .collect();

    // 8. Recent alerts of any severity.
    let recent_sql = format!(
        "SELECT {ALERT_COLUMNS} FROM alerts{} \
         ORDER BY ts DESC, alert_id DESC, sensor_id DESC LIMIT ?",
        where_clause(&conditions)
    );
    let mut recent_binds = binds.clone();
    recent_binds.push(Bind::U64(u64::from(RECENT_HIGH_LIMIT)));
    let recent_query = bind_all(state.store.client().query(&recent_sql), recent_binds);
    let recent_rows = dashboard_ch("failed to query overview recent alerts", async move {
        recent_query.fetch_all::<AlertRow>().await
    })
    .await?;
    let recent_high = recent_rows
        .into_iter()
        .map(|row| dashboard::build_recent_event(row, &status_by_alert, &state.labels))
        .collect();

    // 9. Cross-store triage join (same capped logic as `/dashboard`).
    let triage = count_triage_rows(state, &conditions, &binds, &status_by_alert).await?;
    let (status_counts, pending) = dashboard::build_status_counts(total, &triage.non_open);

    // 10. Sankey top relations.
    let sankey = query_sankey(state, &conditions, &binds, &assets).await?;

    Ok(AlertOverview {
        total,
        high,
        compromised_hosts,
        pending,
        status_counts,
        triage_truncated,
        severity_distribution,
        trend,
        top_signatures,
        top_event_types,
        top_sources,
        top_targets,
        top_ports,
        recent_high,
        sankey,
    })
}

/// Epoch-aligned bucket starts (microseconds) touched by `[from, to)`, oldest
/// first, capped at [`MAX_TREND_BUCKETS`]. Shared by alert and traffic trends
/// so both use the same grid, order and length.
fn trend_bucket_starts(from: DateTime<Utc>, to: DateTime<Utc>, bucket_seconds: u32) -> Vec<i64> {
    let bucket_micros = i64::from(bucket_seconds) * 1_000_000;
    if bucket_micros <= 0 {
        return Vec::new();
    }
    let start = from.timestamp_micros().div_euclid(bucket_micros) * bucket_micros;
    let end = to.timestamp_micros();
    let count = trend_bucket_count(from, to, bucket_seconds).min(MAX_TREND_BUCKETS);
    let mut starts = Vec::with_capacity(count);
    let mut current = start;
    for _ in 0..count {
        if current >= end {
            break;
        }
        starts.push(current);
        let Some(next) = current.checked_add(bucket_micros) else {
            break;
        };
        current = next;
    }
    starts
}

/// Label for one bucket: the aligned start, except a first partial bucket is
/// labelled with `window.from`.
fn trend_bucket_label(bucket_micros: i64, from_micros: i64) -> String {
    let label_micros = bucket_micros.max(from_micros);
    DateTime::<Utc>::from_timestamp_micros(label_micros).map_or_else(String::new, rfc3339)
}

fn build_trend(
    rows: Vec<SeverityTrendRow>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    bucket_seconds: u32,
) -> Vec<OverviewTrendPoint> {
    let points: HashMap<i64, (u64, u64, u64, u64, u64)> = rows
        .into_iter()
        .map(|row| {
            (
                row.bucket.timestamp_micros(),
                (
                    row.cnt,
                    row.high_count,
                    row.severity_2,
                    row.severity_3,
                    row.severity_4,
                ),
            )
        })
        .collect();
    let from_micros = from.timestamp_micros();
    let starts = trend_bucket_starts(from, to, bucket_seconds);
    let mut trend = Vec::with_capacity(starts.len());
    for current in starts {
        let (bucket_count, high_count, s2, s3, s4) =
            points.get(&current).copied().unwrap_or((0, 0, 0, 0, 0));
        trend.push(OverviewTrendPoint {
            bucket: trend_bucket_label(current, from_micros),
            count: bucket_count,
            high_count,
            severity_counts: vec![high_count, s2, s3, s4],
        });
    }
    trend
}

/// Sums raw bucket rows into window totals and zero-fills them onto the same
/// bucket grid/labels as the alert trend. `packets` contributes to totals only.
fn build_traffic_trend(
    rows: Vec<TrafficTrendRow>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    bucket_seconds: u32,
) -> (TrafficTotals, Vec<TrafficTrendPoint>) {
    let mut totals = TrafficTotals::default();
    let mut points: HashMap<i64, (u64, u64)> = HashMap::new();
    for row in rows {
        totals.flows = totals.flows.saturating_add(row.flows);
        totals.bytes = totals.bytes.saturating_add(row.bytes);
        totals.packets = totals.packets.saturating_add(row.packets);
        let entry = points.entry(row.bucket.timestamp_micros()).or_default();
        entry.0 = entry.0.saturating_add(row.flows);
        entry.1 = entry.1.saturating_add(row.bytes);
    }
    let from_micros = from.timestamp_micros();
    let starts = trend_bucket_starts(from, to, bucket_seconds);
    let mut trend = Vec::with_capacity(starts.len());
    for current in starts {
        let (flows, bytes) = points.get(&current).copied().unwrap_or((0, 0));
        trend.push(TrafficTrendPoint {
            bucket: trend_bucket_label(current, from_micros),
            flows,
            bytes,
        });
    }
    (totals, trend)
}

/// Traffic aggregates for an explicit window.
///
/// Exposed for the ClickHouse half-open boundary integration test; not part
/// of the supported API.
#[doc(hidden)]
pub async fn load_traffic_overview_window(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    bucket_seconds: u32,
) -> Result<TrafficOverview, ApiError> {
    load_traffic_overview(
        state,
        OverviewWindowRange {
            from,
            to,
            bucket_seconds,
        },
    )
    .await
}

async fn load_traffic_overview(
    state: &AppState,
    window: OverviewWindowRange,
) -> Result<TrafficOverview, ApiError> {
    let (conditions, binds) = time_conditions(&window);
    let where_sql = where_clause(&conditions);
    // Totals are summed from these bucket rows, so the LIMIT must never
    // truncate a preset window. Epoch-aligned buckets with both partial ends
    // need at most 13 (1h), 25 (24h) or 8 (7d) rows, well below 366.
    let trend_sql = format!(
        "SELECT toDateTime64(toStartOfInterval(ts, INTERVAL {bucket} SECOND), 6, 'UTC') AS bucket, \
         count() AS flows, \
         sum(bytes_toserver + bytes_toclient) AS bytes, \
         sum(packets_toserver + packets_toclient) AS packets \
         FROM flows{where_sql} GROUP BY bucket ORDER BY bucket ASC \
         LIMIT {MAX_TREND_BUCKETS}",
        bucket = window.bucket_seconds
    );
    let trend_query = bind_all(state.store.client().query(&trend_sql), binds.clone());
    let trend_rows = dashboard_ch("failed to query overview traffic trend", async move {
        trend_query.fetch_all::<TrafficTrendRow>().await
    })
    .await?;
    let (totals, trend) =
        build_traffic_trend(trend_rows, window.from, window.to, window.bucket_seconds);
    let protocols_sql = format!(
        "SELECT proto, app_proto, count() AS flows, \
         sum(bytes_toserver + bytes_toclient) AS bytes, \
         sum(packets_toserver + packets_toclient) AS packets \
         FROM flows{where_sql} GROUP BY proto, app_proto \
         ORDER BY flows DESC, proto ASC, app_proto ASC LIMIT {PROTOCOL_LIMIT}"
    );
    let protocols_query = bind_all(state.store.client().query(&protocols_sql), binds);
    let protocol_rows = dashboard_ch("failed to query overview traffic protocols", async move {
        protocols_query.fetch_all::<ProtocolRow>().await
    })
    .await?;
    let protocols = protocol_rows
        .into_iter()
        .map(|row| ProtocolTrafficItem {
            proto: row.proto,
            app_proto: row.app_proto,
            flows: row.flows,
            bytes: row.bytes,
            packets: row.packets,
        })
        .collect();
    Ok(TrafficOverview {
        flows: totals.flows,
        bytes: totals.bytes,
        packets: totals.packets,
        protocols,
        trend,
    })
}

async fn load_events_overview(
    state: &AppState,
    window: OverviewWindowRange,
) -> Result<EventsOverview, ApiError> {
    let (conditions, binds) = time_conditions(&window);
    let where_sql = where_clause(&conditions);
    let dns = load_event_overview(state, "dns", "query", &where_sql, &binds).await?;
    let tls = load_event_overview(state, "tls", "sni", &where_sql, &binds).await?;
    let http = load_event_overview(state, "http", "hostname", &where_sql, &binds).await?;
    Ok(EventsOverview { dns, tls, http })
}

/// `table` and `column` are compile-time constants, never request input.
async fn load_event_overview(
    state: &AppState,
    table: &str,
    column: &str,
    where_sql: &str,
    binds: &[Bind],
) -> Result<EventTypeOverview, ApiError> {
    let count_sql = format!("SELECT count() AS cnt FROM {table}{where_sql}");
    let count_query = bind_all(state.store.client().query(&count_sql), binds.to_vec());
    let count = dashboard_ch(
        &format!("failed to query overview {table} count"),
        async move { count_query.fetch_one::<CountRow>().await },
    )
    .await?
    .cnt;
    let top_sql = format!(
        "SELECT {column} AS value, count() AS cnt FROM {table}{where_sql} \
         AND {column} != '' GROUP BY {column} ORDER BY cnt DESC, {column} ASC \
         LIMIT {EVENT_TOP_LIMIT}"
    );
    let top_query = bind_all(state.store.client().query(&top_sql), binds.to_vec());
    let top_rows = dashboard_ch(
        &format!("failed to query overview {table} top"),
        async move { top_query.fetch_all::<EventValueRow>().await },
    )
    .await?;
    let top = top_rows
        .into_iter()
        .map(|row| EventValueCount {
            value: row.value,
            count: row.cnt,
        })
        .collect();
    Ok(EventTypeOverview { count, top })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn aligned(seconds: i64) -> DateTime<Utc> {
        DateTime::from_timestamp((seconds / 86_400) * 86_400, 0).unwrap()
    }

    fn ok_loader(
        calls: Arc<AtomicUsize>,
        response: OverviewResponse,
    ) -> impl FnOnce() -> std::future::Ready<Result<OverviewResponse, ApiError>> {
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(response))
        }
    }

    #[test]
    fn window_param_defaults_accepts_only_exact_presets_and_rejects_duplicates() {
        assert_eq!(WindowPreset::from_params(&[]).unwrap(), WindowPreset::H24);
        for (raw, expected) in [
            ("1h", WindowPreset::H1),
            ("24h", WindowPreset::H24),
            ("7d", WindowPreset::D7),
        ] {
            let params = vec![("window".to_owned(), raw.to_owned())];
            assert_eq!(WindowPreset::from_params(&params).unwrap(), expected);
        }
        for bad in [
            "2h", "30d", "", "  ", " 1h", " 1h ", "1h ", "1H", "24H", "24", "7days",
        ] {
            let params = vec![("window".to_owned(), bad.to_owned())];
            let error = WindowPreset::from_params(&params).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{bad:?}");
            let rendered = format!("{error:?}");
            assert!(rendered.contains("window"), "{bad:?}: {rendered}");
            for allowed in ["1h", "24h", "7d"] {
                assert!(rendered.contains(allowed), "{bad:?}: {rendered}");
            }
        }
        for pairs in [
            [("window", "1h"), ("window", "7d")],
            [("window", "24h"), ("window", "24h")],
        ] {
            let params: Vec<(String, String)> = pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect();
            let error = WindowPreset::from_params(&params).unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
            let rendered = format!("{error:?}");
            assert!(rendered.contains("window"), "{rendered}");
            for allowed in ["1h", "24h", "7d"] {
                assert!(rendered.contains(allowed), "{rendered}");
            }
        }
        // Unknown parameters stay ignored and never count as duplicate windows.
        let params = vec![
            ("sensor_id".to_owned(), "s1".to_owned()),
            ("from".to_owned(), "2026-12-14T00:00:00Z".to_owned()),
        ];
        assert_eq!(
            WindowPreset::from_params(&params).unwrap(),
            WindowPreset::H24
        );
        let params = vec![
            ("window".to_owned(), "7d".to_owned()),
            ("from".to_owned(), "2026-12-14T00:00:00Z".to_owned()),
        ];
        assert_eq!(
            WindowPreset::from_params(&params).unwrap(),
            WindowPreset::D7
        );
    }

    #[test]
    fn window_preset_serializes_to_the_contract_values() {
        for (preset, expected) in [
            (WindowPreset::H1, "1h"),
            (WindowPreset::H24, "24h"),
            (WindowPreset::D7, "7d"),
        ] {
            assert_eq!(
                serde_json::to_value(preset).unwrap(),
                serde_json::json!(expected)
            );
        }
    }

    #[test]
    fn preset_windows_have_fixed_span_and_bucket_width() {
        let now = DateTime::from_timestamp(1_766_000_000, 123_456).unwrap();
        for (preset, name, span, bucket) in [
            (WindowPreset::H1, "1h", ChronoDuration::hours(1), 300),
            (WindowPreset::H24, "24h", ChronoDuration::hours(24), 3600),
            (WindowPreset::D7, "7d", ChronoDuration::days(7), 86_400),
        ] {
            let window = resolve_overview_window(preset, now);
            assert_eq!(window.to, now);
            assert_eq!(window.from, now - span);
            assert_eq!(window.bucket_seconds, bucket);
            assert_eq!(
                serde_json::to_value(preset).unwrap(),
                serde_json::json!(name)
            );
        }
    }

    #[test]
    fn aligned_windows_produce_twelve_24_and_seven_buckets() {
        let end = aligned(1_766_000_000 + 86_400);
        for (preset, expected_buckets) in [
            (WindowPreset::H1, 12),
            (WindowPreset::H24, 24),
            (WindowPreset::D7, 7),
        ] {
            let window = resolve_overview_window(preset, end);
            let trend = build_trend(Vec::new(), window.from, window.to, window.bucket_seconds);
            assert_eq!(trend.len(), expected_buckets, "{preset:?}");
            assert_eq!(trend[0].bucket, rfc3339(window.from));
            assert!(trend.iter().all(|point| point.count == 0));
            assert!(
                trend
                    .iter()
                    .all(|point| point.severity_counts == vec![0, 0, 0, 0])
            );
        }
    }

    #[test]
    fn trend_is_zero_filled_and_keeps_the_first_partial_bucket_label() {
        let grid = DateTime::from_timestamp((1_766_000_000 / 3600) * 3600, 0).unwrap();
        let from = grid + ChronoDuration::seconds(120);
        let to = grid + ChronoDuration::hours(2);
        let rows = vec![SeverityTrendRow {
            bucket: grid + ChronoDuration::hours(1),
            cnt: 5,
            high_count: 2,
            severity_2: 1,
            severity_3: 1,
            severity_4: 1,
        }];
        let trend = build_trend(rows, from, to, 3600);
        assert_eq!(trend.len(), 2);
        assert_eq!(trend[0].bucket, rfc3339(from));
        assert_eq!(trend[0].count, 0);
        assert_eq!(trend[1].bucket, rfc3339(grid + ChronoDuration::hours(1)));
        assert_eq!(trend[1].count, 5);
        assert_eq!(trend[1].high_count, 2);
        assert_eq!(trend[1].severity_counts, vec![2, 1, 1, 1]);
    }

    fn traffic_row(bucket: DateTime<Utc>, flows: u64, bytes: u64, packets: u64) -> TrafficTrendRow {
        TrafficTrendRow {
            bucket,
            flows,
            bytes,
            packets,
        }
    }

    #[test]
    fn aligned_windows_produce_twelve_24_and_seven_traffic_buckets_like_alerts() {
        let end = aligned(1_766_000_000 + 86_400);
        for (preset, expected_buckets) in [
            (WindowPreset::H1, 12),
            (WindowPreset::H24, 24),
            (WindowPreset::D7, 7),
        ] {
            let window = resolve_overview_window(preset, end);
            let alert_trend =
                build_trend(Vec::new(), window.from, window.to, window.bucket_seconds);
            let (totals, traffic_trend) =
                build_traffic_trend(Vec::new(), window.from, window.to, window.bucket_seconds);
            assert_eq!(totals, TrafficTotals::default(), "{preset:?}");
            assert_eq!(traffic_trend.len(), expected_buckets, "{preset:?}");
            let alert_buckets: Vec<&str> = alert_trend
                .iter()
                .map(|point| point.bucket.as_str())
                .collect();
            let traffic_buckets: Vec<&str> = traffic_trend
                .iter()
                .map(|point| point.bucket.as_str())
                .collect();
            assert_eq!(traffic_buckets, alert_buckets, "{preset:?}");
            assert_eq!(traffic_trend[0].bucket, rfc3339(window.from));
            assert!(
                traffic_trend
                    .iter()
                    .all(|point| point.flows == 0 && point.bytes == 0),
                "{preset:?}"
            );
        }
    }

    #[test]
    fn fixed_presets_never_reach_the_trend_bucket_limit() {
        // Totals are summed from the traffic trend query's bucket rows, so
        // completeness relies on `LIMIT {MAX_TREND_BUCKETS}` never truncating
        // a preset window. Including both leading and trailing partial buckets,
        // 1h/24h/7d need at most 13/25/8 rows, strictly below 366.
        let aligned_end = aligned(1_766_000_000 + 86_400);
        for (preset, max_buckets) in [
            (WindowPreset::H1, 13),
            (WindowPreset::H24, 25),
            (WindowPreset::D7, 8),
        ] {
            for end in [
                aligned_end,
                aligned_end + ChronoDuration::microseconds(1),
                aligned_end - ChronoDuration::microseconds(1),
            ] {
                let window = resolve_overview_window(preset, end);
                let count = trend_bucket_count(window.from, window.to, window.bucket_seconds);
                assert!(count <= max_buckets, "{preset:?}: {count} buckets");
                assert!(count < MAX_TREND_BUCKETS, "{preset:?}: {count} buckets");
                let alert_trend =
                    build_trend(Vec::new(), window.from, window.to, window.bucket_seconds);
                let (_, traffic_trend) =
                    build_traffic_trend(Vec::new(), window.from, window.to, window.bucket_seconds);
                assert!(alert_trend.len() < MAX_TREND_BUCKETS, "{preset:?}");
                assert_eq!(traffic_trend.len(), alert_trend.len(), "{preset:?}");
                assert!(traffic_trend.len() <= max_buckets, "{preset:?}");
            }
        }
    }

    #[test]
    fn traffic_trend_adds_a_tail_bucket_for_nonaligned_windows() {
        let grid = DateTime::from_timestamp((1_766_000_000 / 300) * 300, 0).unwrap();
        let from = grid + ChronoDuration::seconds(120);
        let to = from + ChronoDuration::hours(1);
        let alert_trend = build_trend(Vec::new(), from, to, 300);
        let (_, traffic_trend) = build_traffic_trend(Vec::new(), from, to, 300);
        assert_eq!(alert_trend.len(), 13);
        assert_eq!(traffic_trend.len(), 13);
        let alert_buckets: Vec<&str> = alert_trend
            .iter()
            .map(|point| point.bucket.as_str())
            .collect();
        let traffic_buckets: Vec<&str> = traffic_trend
            .iter()
            .map(|point| point.bucket.as_str())
            .collect();
        assert_eq!(traffic_buckets, alert_buckets);
        assert_eq!(traffic_trend[0].bucket, rfc3339(from));
        assert_eq!(
            traffic_trend[1].bucket,
            rfc3339(grid + ChronoDuration::seconds(300))
        );
        assert_eq!(
            traffic_trend[12].bucket,
            rfc3339(grid + ChronoDuration::seconds(3600))
        );
    }

    #[test]
    fn traffic_trend_zero_fills_missing_buckets_and_sums_totals_from_rows() {
        let grid = DateTime::from_timestamp((1_766_000_000 / 3600) * 3600, 0).unwrap();
        let from = grid + ChronoDuration::seconds(120);
        let to = grid + ChronoDuration::hours(3);
        // Out of order, with the middle bucket missing.
        let rows = vec![
            traffic_row(grid + ChronoDuration::hours(2), 3, 300, 7),
            traffic_row(grid, 1, 10, 2),
        ];
        let alert_trend = build_trend(Vec::new(), from, to, 3600);
        let (totals, traffic_trend) = build_traffic_trend(rows, from, to, 3600);
        assert_eq!(
            totals,
            TrafficTotals {
                flows: 4,
                bytes: 310,
                packets: 9,
            }
        );
        assert_eq!(traffic_trend.len(), 3);
        let alert_buckets: Vec<&str> = alert_trend
            .iter()
            .map(|point| point.bucket.as_str())
            .collect();
        let traffic_buckets: Vec<&str> = traffic_trend
            .iter()
            .map(|point| point.bucket.as_str())
            .collect();
        assert_eq!(traffic_buckets, alert_buckets);
        assert_eq!(traffic_trend[0].bucket, rfc3339(from));
        assert_eq!((traffic_trend[0].flows, traffic_trend[0].bytes), (1, 10));
        assert_eq!(
            traffic_trend[1].bucket,
            rfc3339(grid + ChronoDuration::hours(1))
        );
        assert_eq!((traffic_trend[1].flows, traffic_trend[1].bytes), (0, 0));
        assert_eq!(
            traffic_trend[2].bucket,
            rfc3339(grid + ChronoDuration::hours(2))
        );
        assert_eq!((traffic_trend[2].flows, traffic_trend[2].bytes), (3, 300));
    }

    #[derive(Clone)]
    struct TestClock {
        now: Arc<std::sync::Mutex<Instant>>,
    }

    impl TestClock {
        fn new(start: Instant) -> Self {
            Self {
                now: Arc::new(std::sync::Mutex::new(start)),
            }
        }

        fn set(&self, at: Instant) {
            *self
                .now
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = at;
        }

        fn get(&self) -> Instant {
            *self
                .now
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        }

        fn advance(&self, by: Duration) {
            let mut now = self
                .now
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *now += by;
        }

        fn reader(&self) -> impl Fn() -> Instant {
            let clock = self.clone();
            move || clock.get()
        }
    }

    fn empty_response(preset: WindowPreset) -> OverviewResponse {
        let mut response = sample_response(preset);
        response.alerts.total = 0;
        response.alerts.high = 0;
        response.alerts.pending = 0;
        response.traffic.flows = 0;
        response.events.dns.count = 0;
        response.events.tls.count = 0;
        response.events.http.count = 0;
        assert!(response.is_empty());
        response
    }

    #[tokio::test]
    async fn cache_keeps_presets_independent_and_expires_each_slot() {
        let cache = OverviewCache::default();
        let t0 = Instant::now();
        let clock = TestClock::new(t0);
        let calls = Arc::new(AtomicUsize::new(0));

        let h1 = cache
            .get_or_load(
                WindowPreset::H1,
                clock.reader(),
                ok_loader(calls.clone(), sample_response(WindowPreset::H1)),
            )
            .await
            .unwrap();
        assert_eq!(h1.window.preset, WindowPreset::H1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        clock.set(t0 + Duration::from_secs(5));
        let d7 = cache
            .get_or_load(
                WindowPreset::D7,
                clock.reader(),
                ok_loader(calls.clone(), sample_response(WindowPreset::D7)),
            )
            .await
            .unwrap();
        assert_eq!(d7.window.preset, WindowPreset::D7);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Alternating 1h / 7d hits must not evict the other preset.
        clock.set(t0 + Duration::from_secs(10));
        let h1_hit = cache
            .get_or_load(
                WindowPreset::H1,
                clock.reader(),
                ok_loader(calls.clone(), sample_response(WindowPreset::H1)),
            )
            .await
            .unwrap();
        assert_eq!(h1_hit.window.preset, WindowPreset::H1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let d7_hit = cache
            .get_or_load(
                WindowPreset::D7,
                clock.reader(),
                ok_loader(calls.clone(), sample_response(WindowPreset::D7)),
            )
            .await
            .unwrap();
        assert_eq!(d7_hit.window.preset, WindowPreset::D7);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // 1h stored at t0 expires exactly at t0 + TTL; reloading it leaves the
        // 7d entry (stored at t0 + 5s) intact.
        clock.set(t0 + OVERVIEW_CACHE_TTL);
        let h1_reloaded = cache
            .get_or_load(
                WindowPreset::H1,
                clock.reader(),
                ok_loader(calls.clone(), sample_response(WindowPreset::H1)),
            )
            .await
            .unwrap();
        assert_eq!(h1_reloaded.window.preset, WindowPreset::H1);
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        let d7_still_cached = cache
            .get_or_load(
                WindowPreset::D7,
                clock.reader(),
                ok_loader(calls.clone(), sample_response(WindowPreset::D7)),
            )
            .await
            .unwrap();
        assert_eq!(d7_still_cached.window.preset, WindowPreset::D7);
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // The 7d slot expires on its own timestamp.
        clock.set(t0 + Duration::from_secs(5) + OVERVIEW_CACHE_TTL);
        let d7_reloaded = cache
            .get_or_load(
                WindowPreset::D7,
                clock.reader(),
                ok_loader(calls.clone(), sample_response(WindowPreset::D7)),
            )
            .await
            .unwrap();
        assert_eq!(d7_reloaded.window.preset, WindowPreset::D7);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn slow_load_starts_ttl_when_the_load_completes() {
        let cache = OverviewCache::default();
        let start = Instant::now();
        let clock = TestClock::new(start);
        let calls = Arc::new(AtomicUsize::new(0));

        let loaded = {
            let clock = clock.clone();
            let calls = Arc::clone(&calls);
            cache
                .get_or_load(WindowPreset::H24, clock.clone().reader(), move || {
                    let clock = clock.clone();
                    let calls = Arc::clone(&calls);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        clock.advance(Duration::from_secs(9));
                        Ok(sample_response(WindowPreset::H24))
                    }
                })
                .await
                .unwrap()
        };
        assert_eq!(loaded.window.preset, WindowPreset::H24);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // TTL runs from completion (start + 9s), not from request start.
        clock.set(start + Duration::from_secs(38));
        let hit = cache
            .get_or_load(
                WindowPreset::H24,
                clock.reader(),
                ok_loader(calls.clone(), sample_response(WindowPreset::H24)),
            )
            .await
            .unwrap();
        assert_eq!(hit.window.preset, WindowPreset::H24);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        clock.set(start + Duration::from_secs(39));
        let reloaded = cache
            .get_or_load(
                WindowPreset::H24,
                clock.reader(),
                ok_loader(calls.clone(), sample_response(WindowPreset::H24)),
            )
            .await
            .unwrap();
        assert_eq!(reloaded.window.preset, WindowPreset::H24);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_same_preset_misses_coalesce_into_one_load() {
        let cache = Arc::new(OverviewCache::default());
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));
        let release = Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let started_tx = Arc::clone(&started_tx);
            let release = Arc::clone(&release);
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_load(
                        WindowPreset::H24,
                        move || now,
                        move || {
                            let calls = Arc::clone(&calls);
                            let started_tx = Arc::clone(&started_tx);
                            let release = Arc::clone(&release);
                            async move {
                                let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
                                if first {
                                    let sender = started_tx
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                                        .take();
                                    if let Some(tx) = sender {
                                        let _ = tx.send(());
                                    }
                                    release.notified().await;
                                }
                                Ok(sample_response(WindowPreset::H24))
                            }
                        },
                    )
                    .await
            }));
        }

        started_rx.await.expect("first loader started");
        // Let the other tasks reach the in-flight receiver.
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "waiting tasks must not run the loader"
        );
        release.notify_one();
        for handle in handles {
            let response = handle.await.unwrap().expect("coalesced result");
            assert_eq!(response.window.preset, WindowPreset::H24);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_same_preset_errors_are_shared_once() {
        let cache = Arc::new(OverviewCache::default());
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));
        let release = Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let started_tx = Arc::clone(&started_tx);
            let release = Arc::clone(&release);
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_load(
                        WindowPreset::H24,
                        move || now,
                        move || {
                            let calls = Arc::clone(&calls);
                            let started_tx = Arc::clone(&started_tx);
                            let release = Arc::clone(&release);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                let sender = started_tx
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                                    .take();
                                if let Some(tx) = sender {
                                    let _ = tx.send(());
                                }
                                release.notified().await;
                                Err(ApiError::unavailable("clickhouse is unavailable"))
                            }
                        },
                    )
                    .await
            }));
        }

        started_rx.await.expect("loader started");
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        release.notify_one();
        for handle in handles {
            let error = handle.await.unwrap().unwrap_err();
            assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(format!("{error:?}").contains("clickhouse is unavailable"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // The failed flight was cleared, so the next request loads again.
        let retry = cache
            .get_or_load(WindowPreset::H24, move || now, {
                let calls = Arc::clone(&calls);
                move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Ok(sample_response(WindowPreset::H24)))
                }
            })
            .await
            .unwrap();
        assert_eq!(retry.window.preset, WindowPreset::H24);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_same_preset_empty_results_are_shared_once() {
        let cache = Arc::new(OverviewCache::default());
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));
        let release = Arc::new(tokio::sync::Notify::new());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let started_tx = Arc::clone(&started_tx);
            let release = Arc::clone(&release);
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_load(
                        WindowPreset::H24,
                        move || now,
                        move || {
                            let calls = Arc::clone(&calls);
                            let started_tx = Arc::clone(&started_tx);
                            let release = Arc::clone(&release);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                let sender = started_tx
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                                    .take();
                                if let Some(tx) = sender {
                                    let _ = tx.send(());
                                }
                                release.notified().await;
                                Ok(empty_response(WindowPreset::H24))
                            }
                        },
                    )
                    .await
            }));
        }

        started_rx.await.expect("loader started");
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        release.notify_one();
        for handle in handles {
            let response = handle.await.unwrap().expect("shared empty result");
            assert_eq!(response.alerts.total, 0);
            assert!(response.is_empty());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Empty results are not cached: the next request loads again.
        let retry = cache
            .get_or_load(WindowPreset::H24, move || now, {
                let calls = Arc::clone(&calls);
                move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Ok(empty_response(WindowPreset::H24)))
                }
            })
            .await
            .unwrap();
        assert!(retry.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_waiters_are_bounded_by_their_own_timeout() {
        let cache = Arc::new(OverviewCache::default());
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));
        let budget = Duration::from_millis(200);
        let barrier = Arc::new(tokio::sync::Barrier::new(10));

        let mut handles = Vec::new();
        for _ in 0..10 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let barrier = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let result = tokio::time::timeout(
                    budget,
                    cache.get_or_load(
                        WindowPreset::H24,
                        move || now,
                        move || {
                            let calls = Arc::clone(&calls);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                std::future::pending::<Result<OverviewResponse, ApiError>>().await
                            }
                        },
                    ),
                )
                .await;
                match result {
                    Ok(Ok(_)) => panic!("pending loader must not succeed"),
                    Ok(Err(error)) => {
                        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
                    }
                    Err(_) => {}
                }
            }));
        }

        tokio::time::timeout(Duration::from_millis(1200), async move {
            for handle in handles {
                handle.await.unwrap();
            }
        })
        .await
        .expect("each waiter must be bounded by its own timeout");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancelled_leader_wakes_waiters_without_caching() {
        let cache = Arc::new(OverviewCache::default());
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));

        let leader = {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let started_tx = Arc::clone(&started_tx);
            tokio::spawn(async move {
                cache
                    .get_or_load(
                        WindowPreset::H1,
                        move || now,
                        move || {
                            let calls = Arc::clone(&calls);
                            let started_tx = Arc::clone(&started_tx);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                let sender = started_tx
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                                    .take();
                                if let Some(tx) = sender {
                                    let _ = tx.send(());
                                }
                                std::future::pending::<Result<OverviewResponse, ApiError>>().await
                            }
                        },
                    )
                    .await
            })
        };
        started_rx.await.expect("leader loader started");

        let (waiter_started_tx, waiter_started_rx) = tokio::sync::oneshot::channel::<()>();
        let waiter = {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move {
                let _ = waiter_started_tx.send(());
                cache
                    .get_or_load(
                        WindowPreset::H1,
                        move || now,
                        move || {
                            let calls = Arc::clone(&calls);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                Ok(sample_response(WindowPreset::H1))
                            }
                        },
                    )
                    .await
            })
        };
        waiter_started_rx.await.unwrap();
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "waiter joined in-flight load"
        );

        leader.abort();
        let _ = leader.await;
        let waiter_result = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("waiter must not hang after the leader is dropped")
            .unwrap();
        let error = waiter_result.unwrap_err();
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Cancellation cached nothing, so a new request loads again.
        let retry = cache
            .get_or_load(WindowPreset::H1, move || now, {
                let calls = Arc::clone(&calls);
                move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Ok(sample_response(WindowPreset::H1)))
                }
            })
            .await
            .unwrap();
        assert_eq!(retry.window.preset, WindowPreset::H1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn different_presets_do_not_block_each_other() {
        let cache = Arc::new(OverviewCache::default());
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));
        let release = Arc::new(tokio::sync::Notify::new());

        let h1_task = {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            let started_tx = Arc::clone(&started_tx);
            let release = Arc::clone(&release);
            tokio::spawn(async move {
                cache
                    .get_or_load(
                        WindowPreset::H1,
                        move || now,
                        move || {
                            let calls = Arc::clone(&calls);
                            let started_tx = Arc::clone(&started_tx);
                            let release = Arc::clone(&release);
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                let sender = started_tx
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                                    .take();
                                if let Some(tx) = sender {
                                    let _ = tx.send(());
                                }
                                release.notified().await;
                                Ok(sample_response(WindowPreset::H1))
                            }
                        },
                    )
                    .await
            })
        };

        started_rx.await.expect("1h loader started");
        let d7 = tokio::time::timeout(
            Duration::from_secs(1),
            cache.get_or_load(
                WindowPreset::D7,
                move || now,
                ok_loader(calls.clone(), sample_response(WindowPreset::D7)),
            ),
        )
        .await
        .expect("7d must not wait for the blocked 1h load")
        .unwrap();
        assert_eq!(d7.window.preset, WindowPreset::D7);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        release.notify_one();
        let h1 = h1_task.await.unwrap().unwrap();
        assert_eq!(h1.window.preset, WindowPreset::H1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn loader_errors_are_not_cached() {
        let cache = OverviewCache::default();
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));

        let error = cache
            .get_or_load(WindowPreset::H1, move || now, {
                let calls = Arc::clone(&calls);
                move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err::<OverviewResponse, ApiError>(ApiError::unavailable(
                        "clickhouse is unavailable",
                    )))
                }
            })
            .await
            .unwrap_err();
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let ok = cache
            .get_or_load(
                WindowPreset::H1,
                move || now,
                ok_loader(calls.clone(), sample_response(WindowPreset::H1)),
            )
            .await
            .unwrap();
        assert_eq!(ok.window.preset, WindowPreset::H1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let hit = cache
            .get_or_load(
                WindowPreset::H1,
                move || now,
                ok_loader(calls.clone(), sample_response(WindowPreset::H1)),
            )
            .await
            .unwrap();
        assert_eq!(hit.alerts.total, ok.alerts.total);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn shared_errors_keep_the_503_and_500_mapping() {
        let cache = OverviewCache::default();
        let now = Instant::now();

        let unavailable = cache
            .get_or_load(
                WindowPreset::H1,
                move || now,
                || {
                    std::future::ready(Err::<OverviewResponse, ApiError>(ApiError::unavailable(
                        "clickhouse is unavailable",
                    )))
                },
            )
            .await
            .unwrap_err();
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(format!("{unavailable:?}").contains("clickhouse is unavailable"));

        let internal = cache
            .get_or_load(
                WindowPreset::H24,
                move || now,
                || {
                    std::future::ready(Err::<OverviewResponse, ApiError>(ApiError::apply_failed(
                        "boom",
                    )))
                },
            )
            .await
            .unwrap_err();
        assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let rendered = format!("{internal:?}");
        assert!(rendered.contains("\"internal\""), "{rendered}");
        assert!(rendered.contains("internal server error"), "{rendered}");
    }

    #[tokio::test]
    async fn empty_responses_are_not_cached_but_populated_ones_are() {
        let cache = OverviewCache::default();
        let now = Instant::now();
        let calls = Arc::new(AtomicUsize::new(0));

        let empty = empty_response(WindowPreset::H24);
        let first = cache
            .get_or_load(
                WindowPreset::H24,
                move || now,
                ok_loader(calls.clone(), empty.clone()),
            )
            .await
            .unwrap();
        assert_eq!(first.alerts.total, 0);
        let second = cache
            .get_or_load(
                WindowPreset::H24,
                move || now,
                ok_loader(calls.clone(), empty),
            )
            .await
            .unwrap();
        assert_eq!(second.alerts.total, 0);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "an empty response must not populate the cache"
        );

        let full = sample_response(WindowPreset::H24);
        let third = cache
            .get_or_load(
                WindowPreset::H24,
                move || now,
                ok_loader(calls.clone(), full.clone()),
            )
            .await
            .unwrap();
        assert_eq!(third.alerts.total, full.alerts.total);
        let fourth = cache
            .get_or_load(
                WindowPreset::H24,
                move || now,
                ok_loader(calls.clone(), full),
            )
            .await
            .unwrap();
        assert_eq!(fourth.alerts.total, third.alerts.total);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    fn sample_response(preset: WindowPreset) -> OverviewResponse {
        OverviewResponse {
            window: OverviewWindow {
                preset,
                from: "2026-12-14T00:00:00.000000Z".to_owned(),
                to: "2026-12-15T00:00:00.000000Z".to_owned(),
                bucket_seconds: preset.bucket_seconds(),
            },
            alerts: AlertOverview {
                total: 1,
                high: 0,
                compromised_hosts: 0,
                pending: 1,
                status_counts: Vec::new(),
                triage_truncated: false,
                severity_distribution: Vec::new(),
                trend: Vec::new(),
                top_signatures: Vec::new(),
                top_event_types: Vec::new(),
                top_sources: Vec::new(),
                top_targets: Vec::new(),
                top_ports: Vec::new(),
                recent_high: Vec::new(),
                sankey: SankeyData {
                    nodes: Vec::new(),
                    links: Vec::new(),
                    truncated: false,
                },
            },
            traffic: TrafficOverview {
                flows: 0,
                bytes: 0,
                packets: 0,
                protocols: Vec::new(),
                trend: Vec::new(),
            },
            events: EventsOverview {
                dns: EventTypeOverview {
                    count: 0,
                    top: Vec::new(),
                },
                tls: EventTypeOverview {
                    count: 0,
                    top: Vec::new(),
                },
                http: EventTypeOverview {
                    count: 0,
                    top: Vec::new(),
                },
            },
        }
    }
}
