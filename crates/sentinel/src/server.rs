//! HTTP server: `/api/v1` JSON API plus the embedded WebUI.
//!
//! [`serve`] binds `server.bind`, builds the ClickHouse store once and hands
//! requests to [`api`], which owns the routes and the OpenAPI document.
//! Everything else is static WebUI serving:
//!
//! - `server.web_root` is used when it names an existing directory (useful in
//!   development, where `pnpm dev` rebuilds the files).
//! - Otherwise the assets staged by `build.rs` are embedded in the binary, so
//!   the process runs from any working directory without extra files.
//!
//! When the binary was built without a frontend build, the embedded folder
//! only holds a marker; static requests then answer 503 with instructions
//! instead of failing at compile time.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rust_embed::RustEmbed;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, sleep, timeout};
use tracing::{debug, error, info, warn};

use crate::api;
use crate::auth::{self, AuthState};
use crate::config::Config;
use crate::consumer;
use crate::rules;
use crate::service_control::ServiceControl;
use crate::settings::{HotAlertForwarder, SettingsRuntime};
use crate::store::ClickHouseStore;
use crate::store::SqliteStore;
use crate::store::clickhouse_writer::{ClickHouseSink, Writer};
use crate::telemetry::Telemetry;

/// How long the HTTP server may wait for active connections to finish after
/// SIGINT/SIGTERM before shutdown stops waiting and the pipeline shutdown
/// proceeds. Long-lived SSE streams are notified separately and should end
/// immediately; on timeout the outer `axum::serve` task is aborted, but
/// connection tasks already spawned by axum are not force-cancelled and end
/// with the process.
const HTTP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the writer gets to spool its tail after SIGTERM/SIGINT.
const WRITER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the syslog sender may take to drain its queue at shutdown.
///
/// Must cover one message's worst-case retry budget
/// (`retry_attempts * timeout_ms + backoff` = 2 * 2000 + 500 = 4.5s with the
/// defaults), with margin for queue bookkeeping; the runner stops at the
/// deadline regardless of how many messages remain.
const SYSLOG_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);
/// Upper bound for one rule-failure alert sink delivery (`ClickHouse` or
/// syslog); sinks run in parallel so a slow ClickHouse cannot hold up syslog.
const RULE_ALERT_SINK_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound for the behavior detection task to stop at shutdown before it
/// is aborted; a running ClickHouse query must not delay shutdown.
const BEHAVIOR_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// First delay before retrying the ClickHouse schema migration.
const SCHEMA_RETRY_INITIAL: Duration = Duration::from_secs(5);
/// Upper bound for the schema migration retry.
const SCHEMA_RETRY_MAX: Duration = Duration::from_secs(30);
/// How long one migration attempt may take before it is abandoned and retried.
const SCHEMA_OPERATION_TIMEOUT: Duration = Duration::from_secs(10);

/// Content-Security-Policy applied to every HTTP response.
///
/// The API is JSON-only and the static WebUI is a SvelteKit build:
/// SvelteKit's bootstrap script and the small amount of inline styling used
/// by components/ECharts need `'unsafe-inline'` for scripts and styles. All
/// network access stays same-origin (`connect-src 'self'` also covers the
/// SSE stream) and images allow `data:` for embedded icons.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
script-src 'self' 'unsafe-inline'; \
style-src 'self' 'unsafe-inline'; \
img-src 'self' data:; \
font-src 'self'; \
connect-src 'self'; \
media-src 'none'; \
object-src 'none'; \
frame-src 'none'; \
frame-ancestors 'none'; \
base-uri 'self'; \
form-action 'self'";

/// The WebUI staged by `build.rs` in `$OUT_DIR/web`.
#[derive(RustEmbed)]
#[folder = "$OUT_DIR/web"]
struct WebAssets;

/// Process-wide shutdown notification.
///
/// Cloned into [`AppState`] and triggered when SIGINT/SIGTERM arrives, before
/// axum starts waiting for connections to drain. Long-lived SSE handlers and
/// the alert stream poller wait on it and end promptly so graceful shutdown
/// does not hang on open streams.
#[derive(Clone)]
pub struct Shutdown {
    signal: Arc<watch::Sender<bool>>,
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

impl Shutdown {
    /// Create a fresh, untriggered shutdown signal.
    #[must_use]
    pub fn new() -> Self {
        let (signal, _receiver) = watch::channel(false);
        Self {
            signal: Arc::new(signal),
        }
    }

    /// Notify every waiter that the process is shutting down.
    pub fn trigger(&self) {
        self.signal.send_replace(true);
    }

    /// Whether shutdown has already been triggered.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        *self.signal.borrow()
    }

    /// Resolve once shutdown is triggered (immediately if already so).
    pub async fn wait(&self) {
        let mut receiver = self.signal.subscribe();
        if *receiver.borrow() {
            return;
        }
        while receiver.changed().await.is_ok() {
            if *receiver.borrow() {
                return;
            }
        }
        std::future::pending::<()>().await;
    }
}

/// State shared by every request.
#[derive(Clone)]
pub struct AppState {
    /// Configuration the process was started with.
    pub config: Arc<Config>,
    /// ClickHouse client. The connection is lazy; a down server is reported as
    /// `degraded` by `/api/v1/health` and as an error by `/api/v1/alerts`.
    pub store: Arc<ClickHouseStore>,
    /// Process start, used for `uptime_seconds`.
    pub started: Instant,
    /// Where static files come from.
    pub web: WebSource,
    /// Counters and the latest Suricata stats record.
    pub telemetry: Arc<Telemetry>,
    /// Users, sessions, API tokens and the audit log.
    pub auth: AuthState,
    /// Configuration desired state, apply/rollback and hot runtime handles.
    pub settings: Arc<SettingsRuntime>,
    /// Chinese signature labels, reloaded from SQLite every 15 seconds.
    pub labels: Arc<crate::labels::SignatureLabels>,
    /// Administrative service restart/reload operations and helper client.
    pub control: ServiceControl,
    /// GeoIP databases shared with the consumer and passive asset API.
    pub geoip: Option<Arc<crate::enrich::GeoIpStore>>,
    /// Notified when SIGINT/SIGTERM starts shutdown, so long-lived streams end.
    pub shutdown: Shutdown,
}

/// Static file origin, decided once at startup.
#[derive(Clone, Debug)]
pub enum WebSource {
    /// Read files from this directory (`server.web_root`).
    Disk(PathBuf),
    /// Use the assets embedded in the binary.
    Embedded,
}

/// Fan-out [`rules::RuleAlertSink`]: a third rule-update failure goes to every
/// sink, so ClickHouse and syslog both record it.
struct FanoutAlertSink {
    sinks: Vec<Arc<dyn rules::RuleAlertSink>>,
}

impl rules::RuleAlertSink for FanoutAlertSink {
    fn deliver<'a>(&'a self, alert: &'a rules::RuleAlert) -> rules::AlertFuture<'a> {
        Box::pin(async move {
            let mut set = tokio::task::JoinSet::new();
            for (index, sink) in self.sinks.iter().enumerate() {
                let sink = Arc::clone(sink);
                let alert = alert.clone();
                set.spawn(async move {
                    match timeout(RULE_ALERT_SINK_TIMEOUT, sink.deliver(&alert)).await {
                        Ok(()) => {}
                        Err(_) => warn!(
                            target: "sentinel::server",
                            "rule failure alert sink {index} timed out after {}s",
                            RULE_ALERT_SINK_TIMEOUT.as_secs()
                        ),
                    }
                });
            }
            while let Some(result) = set.join_next().await {
                if let Err(err) = result {
                    warn!(target: "sentinel::server", "rule alert sink task failed: {err}");
                }
            }
        })
    }
}

/// Rule-failure sink that always follows the current hot-swappable sender.
struct HotRuleAlertSink {
    forwarder: Arc<HotAlertForwarder>,
}

impl rules::RuleAlertSink for HotRuleAlertSink {
    fn deliver<'a>(&'a self, alert: &'a rules::RuleAlert) -> rules::AlertFuture<'a> {
        let forwarder = Arc::clone(&self.forwarder);
        let alert = alert.clone();
        Box::pin(async move {
            if let Some(sender) = forwarder.current() {
                sender.forward_rule_alert(&alert);
            }
        })
    }
}

/// Build the router for `state`.
pub fn router(state: AppState) -> Router {
    let auth = state.auth.clone();
    Router::new()
        .nest("/api/v1", api::router(auth))
        .route("/", get(static_handler))
        .fallback(static_handler)
        .with_state(state)
        // One response-processing point for every route: API success/error
        // envelopes, auth rejections (401/403), fallbacks (404) and static
        // files/downloads all get the same browser hardening headers.
        .layer(middleware::map_response(apply_security_headers))
}

/// Add the fixed security response headers to every response.
async fn apply_security_headers(mut response: Response) -> Response {
    const HEADERS: [(&str, &str); 5] = [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
        ("content-security-policy", CONTENT_SECURITY_POLICY),
    ];
    for (name, value) in HEADERS {
        response.headers_mut().insert(
            axum::http::HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    response
}

/// Bring the ClickHouse schema up to date.
///
/// `serve` no longer calls this before binding: ClickHouse may be down when
/// the sensor boots, and the writer spools until it recovers. A background
/// task retries with backoff and marks the sink ready once the migration
/// succeeded. The failure is still returned to the caller so a test (and
/// `doctor`/`replay`, which keep their strict contract) can assert it.
async fn ensure_schema(store: &ClickHouseStore) -> Result<()> {
    match store.migrate().await {
        Ok(applied) if applied.is_empty() => {
            debug!(target: "sentinel::server", "ClickHouse schema is up to date");
        }
        Ok(applied) => {
            info!(
                target: "sentinel::server",
                "applied ClickHouse migrations: {}",
                applied.join(", ")
            );
        }
        Err(err) => {
            error!(
                target: "sentinel::server",
                "failed to migrate the ClickHouse schema: {err:#}"
            );
            return Err(err).context("failed to migrate the ClickHouse schema");
        }
    }
    Ok(())
}

/// Retry [`ensure_schema`] until it succeeds or the process shuts down.
async fn schema_retry_loop(
    store: Arc<ClickHouseStore>,
    sink: Arc<ClickHouseSink>,
    telemetry: Arc<Telemetry>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut delay = SCHEMA_RETRY_INITIAL;
    loop {
        if *shutdown.borrow() {
            return;
        }
        let attempt = timeout(SCHEMA_OPERATION_TIMEOUT, ensure_schema(&store)).await;
        match attempt {
            Ok(Ok(())) => {
                sink.set_ready(true);
                telemetry.set_clickhouse_healthy(true);
                info!(target: "sentinel::server", "ClickHouse schema is ready");
                return;
            }
            Ok(Err(err)) => {
                sink.set_ready(false);
                telemetry.set_clickhouse_healthy(false);
                warn!(
                    target: "sentinel::server",
                    "ClickHouse schema is not ready ({err:#}); retrying in {}s",
                    delay.as_secs()
                );
            }
            Err(_) => {
                sink.set_ready(false);
                telemetry.set_clickhouse_healthy(false);
                warn!(
                    target: "sentinel::server",
                    "ClickHouse migration timed out after {}s; retrying in {}s",
                    SCHEMA_OPERATION_TIMEOUT.as_secs(),
                    delay.as_secs()
                );
            }
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            () = sleep(delay) => {}
        }
        delay = (delay * 2).min(SCHEMA_RETRY_MAX);
    }
}

/// Bind `config.server.bind` and serve until the future is cancelled.
///
/// A failure to bind is returned as an error; individual request errors are
/// handled per route.
pub async fn serve(config: Config) -> Result<()> {
    crate::logging::init_tracing();

    // Local authentication state and the persisted configuration live in
    // SQLite. Open and migrate it first so the effective configuration (which
    // may have been changed through the API) is known before ClickHouse, the
    // WebUI source and the listener are constructed. The SQLite path itself is
    // bootstrap-only and never writable through settings.
    let sqlite_path = &config.storage.sqlite.path;
    let sqlite = SqliteStore::connect(sqlite_path)
        .await
        .with_context(|| format!("failed to open SQLite database {}", sqlite_path.display()))?;
    sqlite
        .migrate()
        .await
        .context("failed to migrate the SQLite schema")?;
    match auth::cleanup_expired(sqlite.pool(), chrono::Utc::now()).await {
        Ok((sessions, tokens)) if sessions + tokens > 0 => {
            info!(
                target: "sentinel::server",
                "removed {sessions} expired session(s) and {tokens} expired API token(s)"
            );
        }
        Ok(_) => {}
        Err(err) => warn!(
            target: "sentinel::server",
            "failed to clean up expired credentials at startup: {err}"
        ),
    }
    let effective_config = crate::settings::initialize_for_serve(sqlite.pool(), &config)
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))
        .context("failed to load the stored configuration")?;
    let auth = AuthState::new(sqlite, effective_config.auth.clone());

    // Signature label cache: first load happens before the listener starts; the
    // refresh task below keeps it in step with SQLite edits, imports and clears.
    let labels = match crate::labels::SignatureLabels::load(auth.pool()).await {
        Ok(labels) => Arc::new(labels),
        Err(err) => {
            warn!(
                target: "sentinel::server",
                "failed to load signature labels; Chinese labels unavailable until the next refresh: {err:#}"
            );
            crate::labels::SignatureLabels::empty_shared()
        }
    };
    let config = Arc::new(effective_config);
    let geoip = crate::enrich::GeoIpStore::load(Some(auth.pool().clone()), &config.geoip).await;
    let store = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .context("failed to build the ClickHouse client")?,
    );
    let sink = Arc::new(ClickHouseSink::new(Arc::clone(&store)));
    let web = resolve_web_source(&config);
    match &web {
        WebSource::Disk(path) => {
            info!(target: "sentinel::server", "serving the WebUI from {}", path.display());
        }
        WebSource::Embedded => {
            if WebAssets::get("index.html").is_none() {
                warn!(
                    target: "sentinel::server",
                    "no WebUI embedded in this binary; static routes will answer 503"
                );
            } else {
                info!(target: "sentinel::server", "serving the embedded WebUI");
            }
        }
    }

    let bind = config.server.bind.clone();
    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("failed to bind {bind}"))?;

    let settings_runtime = Arc::new(SettingsRuntime::new((*config).clone()));
    let control = ServiceControl::default();
    settings_runtime.attach_control_backend(control.backend());
    settings_runtime.attach_ntp_gate(control.ntp_gate());
    let telemetry = Arc::new(Telemetry::new(config.ingest.queue_capacity));
    let queue_capacity = usize::try_from(config.ingest.queue_capacity)
        .unwrap_or(usize::MAX)
        .max(1);
    let (sender, receiver) = mpsc::channel(queue_capacity);
    let (stop_tx, stop_rx) = watch::channel(false);
    let shutdown = Shutdown::new();
    let labels_task = crate::labels::spawn_refresh_loop(
        Arc::clone(&labels),
        auth.pool().clone(),
        stop_rx.clone(),
    );

    // PCAP extraction/ring retention: off entirely when the effective
    // `pcap.mode` is `off` (`pcap.enabled`/`full_capture_ring` map through
    // `effective_mode`). The queue is handed to the writer below; extraction and retention
    // tasks shut down with `stop_rx`.
    let pcap = crate::pcap::PcapService::start(&config, Arc::clone(&store), stop_rx.clone());
    settings_runtime.attach_pcap_settings(
        pcap.as_ref()
            .map(crate::pcap::PcapService::runtime_settings),
    );
    let extract_queue = pcap.as_ref().map(crate::pcap::PcapService::queue);
    if let Some(metrics) = pcap.as_ref().map(crate::pcap::PcapService::metrics) {
        api::system::install_pcap_metrics(metrics);
    }

    // Active suppression rules are loaded once and refreshed every 15s; the
    // syslog sender filters alerts against the cached rules synchronously.
    let suppression_filter = match crate::syslog::SuppressionFilter::load_with_timezone(
        auth.pool().clone(),
        &config.rules.timezone,
    )
    .await
    {
        Ok(filter) => {
            info!(target: "sentinel::server", "loaded alert suppression rules");
            Some(filter)
        }
        Err(err) => {
            warn!(
                target: "sentinel::server",
                "failed to load alert suppression rules; forwarding without suppression filter: {err}"
            );
            None
        }
    };
    let suppression_task = suppression_filter.as_ref().map(|filter| {
        crate::syslog::spawn_suppression_refresh(Arc::clone(filter), stop_rx.clone())
    });
    let alert_filter: Option<Arc<dyn crate::syslog::AlertFilter>> =
        suppression_filter.map(|filter| filter as Arc<dyn crate::syslog::AlertFilter>);

    // Syslog forwarding: off unless `syslog.enabled`. The service lives behind
    // `SettingsRuntime` so `settings/apply` can retarget it without a restart;
    // the writer holds the stable `HotAlertForwarder` handle. Shutdown still
    // drains the sender after the writer has stopped.
    settings_runtime.enable_hot_runtime(Arc::clone(&telemetry), alert_filter);
    settings_runtime.start_initial_syslog(&config).await;
    let alert_forwarder: Arc<dyn crate::syslog::AlertForwarder> = settings_runtime.forwarder();

    let mut schema = tokio::spawn(schema_retry_loop(
        Arc::clone(&store),
        Arc::clone(&sink),
        Arc::clone(&telemetry),
        stop_rx.clone(),
    ));
    let behavior_sender = sender.clone();
    let consumer = tokio::spawn(consumer::run(
        Arc::clone(&config),
        sender,
        Arc::clone(&telemetry),
        Arc::clone(&geoip),
        stop_rx.clone(),
    ));
    let mut writer = tokio::spawn(
        Writer::new(&config, sink, Arc::clone(&telemetry))
            .with_extract_queue(extract_queue)
            .with_alert_forwarder(Some(alert_forwarder))
            .run(receiver, stop_rx.clone()),
    );
    let mut behavior_task = if config.behavior.enabled {
        info!(
            target: "sentinel::server",
            "behavior detection is enabled; running every {}s over a {}s lookback",
            config.behavior.interval_secs,
            config.behavior.lookback_secs
        );
        Some(tokio::spawn(crate::behavior::supervise(
            Arc::clone(&config),
            Arc::clone(&store),
            auth.pool().clone(),
            Arc::clone(&geoip),
            behavior_sender,
            stop_rx.clone(),
        )))
    } else {
        None
    };
    let mut compromise_task = Some(tokio::spawn(crate::compromise::supervise(
        Arc::clone(&store),
        config.sensor.id.clone(),
        config.pcap_ring_dir().to_path_buf(),
        stop_rx.clone(),
    )));
    let mut rules_task = if config.rules.enabled {
        info!(
            target: "sentinel::server",
            "rule updates are enabled; scheduling the daily run"
        );
        let sinks: Vec<Arc<dyn rules::RuleAlertSink>> = vec![
            Arc::new(rules::ClickHouseAlertSink::new(
                Arc::clone(&store),
                config.sensor.id.clone(),
            )),
            Arc::new(HotRuleAlertSink {
                forwarder: settings_runtime.forwarder(),
            }),
        ];
        let alert_sink: Arc<dyn rules::RuleAlertSink> = Arc::new(FanoutAlertSink { sinks });
        Some(tokio::spawn(rules::schedule::supervise(
            Arc::clone(&config),
            Arc::clone(&store),
            Arc::clone(&telemetry),
            alert_sink,
            stop_rx.clone(),
        )))
    } else {
        None
    };

    let state = AppState {
        config: Arc::clone(&config),
        store,
        started: Instant::now(),
        web,
        telemetry,
        auth,
        settings: Arc::clone(&settings_runtime),
        labels,
        control,
        geoip: Some(geoip),
        shutdown: shutdown.clone(),
    };

    if config.auth.require_auth {
        info!(
            target: "sentinel::server",
            "auth.require_auth is enabled: /api/v1 requires a session cookie or bearer token"
        );
    } else {
        warn!(
            target: "sentinel::server",
            "auth.require_auth is false: /api/v1 is unauthenticated and every caller is treated as admin"
        );
    }

    info!(target: "sentinel::server", "listening on http://{bind}");
    let served = serve_http(
        listener,
        router(state),
        shutdown,
        shutdown_signal(),
        HTTP_SHUTDOWN_TIMEOUT,
    )
    .await;

    // Stop reading EVE first: the consumer drops its sender. The writer then
    // spools its tail; ClickHouse is not contacted on the shutdown path, so a
    // hung or down server cannot make shutdown lose rows.
    let _ = stop_tx.send(true);
    if let Err(err) = consumer.await {
        warn!(target: "sentinel::server", "EVE consumer task ended abnormally: {err}");
    }
    if let Some(task) = &mut behavior_task {
        match timeout(BEHAVIOR_SHUTDOWN_TIMEOUT, &mut *task).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(
                target: "sentinel::server",
                "behavior detection task ended abnormally: {err}"
            ),
            Err(_) => {
                warn!(
                    target: "sentinel::server",
                    "behavior detection did not stop in time; aborting it"
                );
                task.abort();
                let _ = task.await;
            }
        }
    }
    match timeout(WRITER_SHUTDOWN_TIMEOUT, &mut writer).await {
        Ok(Ok(())) => info!(target: "sentinel::server", "writer stopped"),
        Ok(Err(err)) => {
            warn!(target: "sentinel::server", "ClickHouse writer task ended abnormally: {err}")
        }
        Err(_) => {
            warn!(
                target: "sentinel::server",
                "writer did not stop within {}s; aborting it (rows it still holds are lost)",
                WRITER_SHUTDOWN_TIMEOUT.as_secs()
            );
            writer.abort();
            let _ = writer.await;
        }
    }
    match timeout(
        SCHEMA_OPERATION_TIMEOUT + Duration::from_secs(2),
        &mut schema,
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => warn!(target: "sentinel::server", "schema task ended abnormally: {err}"),
        Err(_) => {
            warn!(target: "sentinel::server", "schema task did not stop in time; aborting it");
            schema.abort();
            let _ = schema.await;
        }
    }
    if let Some(pcap) = pcap {
        pcap.shutdown(crate::pcap::SHUTDOWN_TIMEOUT).await;
    }
    if let Some(task) = &mut compromise_task {
        match timeout(BEHAVIOR_SHUTDOWN_TIMEOUT, &mut *task).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(
                target: "sentinel::server",
                "host-compromise task ended abnormally: {err}"
            ),
            Err(_) => {
                warn!(
                    target: "sentinel::server",
                    "host-compromise task did not stop in time; aborting it"
                );
                task.abort();
                let _ = task.await;
            }
        }
    }
    if let Some(mut task) = suppression_task {
        match timeout(Duration::from_secs(1), &mut task).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(
                target: "sentinel::server",
                "suppression refresh task ended abnormally: {err}"
            ),
            Err(_) => {
                task.abort();
                let _ = task.await;
            }
        }
    }
    if let Some(task) = &mut rules_task {
        match timeout(Duration::from_secs(5), &mut *task).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!(target: "sentinel::server", "rule scheduler task ended abnormally: {err}")
            }
            Err(_) => {
                warn!(target: "sentinel::server", "rule scheduler did not stop in time; aborting it");
                task.abort();
                let _ = task.await;
            }
        }
    }
    // The writer and rule scheduler have stopped, so every alert forwarded is
    // already in the syslog queue; the sender drains it before exiting (or
    // aborts at the deadline and logs the leftover count).
    settings_runtime
        .shutdown_syslog(SYSLOG_SHUTDOWN_TIMEOUT)
        .await;
    crate::labels::shutdown_refresh_loop(labels_task).await;
    info!(target: "sentinel::server", "ingest tasks stopped");

    served
}

/// Serve `router` until `signal` resolves, then wait at most
/// `graceful_timeout` for active connections before giving up on graceful
/// shutdown.
///
/// `shutdown` is triggered as soon as `signal` resolves, before axum waits for
/// connections, so SSE/AI streams can end their responses. A timeout logs a
/// warning, aborts the outer axum serve task and returns `Ok(())` so pipeline
/// shutdown continues. Aborting that task does not cancel connection tasks
/// axum already spawned; lingering connections end with the process.
async fn serve_http(
    listener: TcpListener,
    router: Router,
    shutdown: Shutdown,
    signal: impl Future<Output = ()> + Send + 'static,
    graceful_timeout: Duration,
) -> Result<()> {
    let (begin_tx, begin_rx) = tokio::sync::oneshot::channel::<()>();
    let trigger = shutdown.clone();
    let mut server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            signal.await;
            trigger.trigger();
            let _ = begin_tx.send(());
        })
        .await
        .context("HTTP server stopped with an error")
    });

    tokio::select! {
        result = &mut server => {
            return match result {
                Ok(result) => result,
                Err(err) => Err(err).context("HTTP server task failed"),
            };
        }
        started = begin_rx => {
            if started.is_err() {
                return match server.await {
                    Ok(result) => result,
                    Err(err) => Err(err).context("HTTP server task failed"),
                };
            }
        }
    }

    match timeout(graceful_timeout, &mut server).await {
        Ok(Ok(result)) => result,
        Ok(Err(err)) => Err(err).context("HTTP server task failed"),
        Err(_) => {
            warn!(
                target: "sentinel::server",
                "HTTP server did not finish graceful shutdown within {}s; aborting the serve task and continuing pipeline shutdown (lingering connections end with the process)",
                graceful_timeout.as_secs()
            );
            server.abort();
            let _ = server.await;
            Ok(())
        }
    }
}

/// Resolve when the process receives SIGINT or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                warn!(target: "sentinel::server", "cannot listen for SIGTERM: {err}");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => info!(target: "sentinel::server", "received SIGINT, shutting down"),
        () = terminate => info!(target: "sentinel::server", "received SIGTERM, shutting down"),
    }
}

/// Pick disk or embedded assets. A configured directory that does not exist
/// falls back to the embedded copy rather than failing startup.
fn resolve_web_source(config: &Config) -> WebSource {
    match &config.server.web_root {
        Some(root) if root.is_dir() => match root.canonicalize() {
            Ok(canonical) => WebSource::Disk(canonical),
            Err(err) => {
                warn!(
                    target: "sentinel::server",
                    "cannot resolve server.web_root {}: {err}; using embedded assets",
                    root.display()
                );
                WebSource::Embedded
            }
        },
        Some(root) => {
            warn!(
                target: "sentinel::server",
                "server.web_root {} is not a directory; using embedded assets",
                root.display()
            );
            WebSource::Embedded
        }
        None => WebSource::Embedded,
    }
}

/// `GET /` and every non-API path: serve a static file or the SPA fallback.
async fn static_handler(State(state): State<AppState>, uri: Uri) -> Response {
    let path = uri.path();
    if path == "/api" || path.starts_with("/api/") {
        return api::not_found_response(path);
    }

    let rel = path.trim_start_matches('/');
    if has_forbidden_segments(rel) {
        return api::not_found_response(path);
    }

    for candidate in candidates(rel) {
        if let Some(body) = read_asset(&state.web, &candidate).await {
            return asset_response(&candidate, body);
        }
    }

    // Client-side routing: an unknown path renders the SPA shell.
    if let Some(body) = read_asset(&state.web, "200.html").await {
        return asset_response("200.html", body);
    }

    if read_asset(&state.web, "index.html").await.is_none() {
        return missing_web_build();
    }

    api::not_found_response(path)
}

/// File names to try for a request path, most specific first.
fn candidates(rel: &str) -> Vec<String> {
    if rel.is_empty() {
        return vec!["index.html".to_owned()];
    }

    // A path whose last segment carries an extension is a file request; do
    // not append `.html` to `_app/immutable/entry/app.abc123.js`.
    let last = rel.rsplit('/').next().unwrap_or(rel);
    if last.contains('.') {
        return vec![rel.to_owned()];
    }

    vec![
        format!("{rel}.html"),
        format!("{rel}/index.html"),
        "200.html".to_owned(),
    ]
}

/// Any segment starting with `.` is refused: it covers `..` traversal, `.` and
/// dot-files such as `.env`. Backslashes are refused too so a Windows-style
/// separator cannot slip past the check.
fn has_forbidden_segments(rel: &str) -> bool {
    rel.split('/')
        .any(|segment| segment.starts_with('.') || segment.contains('\\'))
}

async fn read_asset(web: &WebSource, name: &str) -> Option<Vec<u8>> {
    match web {
        WebSource::Disk(root) => {
            // `root` is canonical (set by `resolve_web_source`); canonicalise
            // the joined path so symlinks and `..` cannot escape it.
            let canonical = tokio::fs::canonicalize(root.join(name)).await.ok()?;
            if !canonical.starts_with(root) {
                warn!(
                    target: "sentinel::server",
                    "refusing {} outside server.web_root {}", canonical.display(), root.display()
                );
                return None;
            }
            tokio::fs::read(canonical).await.ok()
        }
        WebSource::Embedded => WebAssets::get(name).map(|file| file.data.into_owned()),
    }
}

fn asset_response(name: &str, body: Vec<u8>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(name)),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control(name)),
    );
    (StatusCode::OK, headers, Body::from(body)).into_response()
}

/// The binary has no embedded frontend; say how to fix it.
fn missing_web_build() -> Response {
    let body = "\
503 Service Unavailable: no WebUI is embedded in this binary.

The binary was built before `web/build` existed. Build the frontend and the
Rust binary again:

    pnpm -C web build
    cargo build -p sentinel

For development, point `server.web_root` in the configuration at a built
web/build directory and the files are served from disk.
";
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body,
    )
        .into_response()
}

/// Content type by extension. The set covers what SvelteKit + Tailwind emit.
fn content_type(name: &str) -> &'static str {
    let ext = Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "txt" => "text/plain; charset=utf-8",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Cache policy: HTML is revalidated on every request, hashed build assets
/// under `_app/` are immutable, and everything else gets a short cache.
fn cache_control(name: &str) -> &'static str {
    if name.ends_with(".html") {
        "no-cache"
    } else if name.starts_with("_app/") {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClickHouseConfig;

    #[test]
    fn root_maps_to_index_html() {
        assert_eq!(candidates(""), vec!["index.html"]);
    }

    #[tokio::test]
    async fn the_rule_alert_fanout_delivers_to_every_sink() {
        use std::sync::atomic::{AtomicU64, Ordering};

        #[derive(Default)]
        struct Counter(AtomicU64);

        impl rules::RuleAlertSink for Counter {
            fn deliver<'a>(&'a self, _alert: &'a rules::RuleAlert) -> rules::AlertFuture<'a> {
                Box::pin(async move {
                    self.0.fetch_add(1, Ordering::Relaxed);
                })
            }
        }

        let first = Arc::new(Counter::default());
        let second = Arc::new(Counter::default());
        let sink = FanoutAlertSink {
            sinks: vec![first.clone(), second.clone()],
        };
        rules::RuleAlertSink::deliver(
            &sink,
            &rules::RuleAlert {
                source: "et/open".to_owned(),
                consecutive_failures: 3,
                last_error: "upstream unavailable".to_owned(),
                next_retry: None,
            },
        )
        .await;
        assert_eq!(first.0.load(Ordering::Relaxed), 1);
        assert_eq!(second.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn route_maps_to_its_prerendered_page() {
        assert_eq!(candidates("alerts")[0], "alerts.html");
    }

    #[test]
    fn asset_with_extension_is_requested_verbatim() {
        assert_eq!(
            candidates("_app/immutable/entry/start.abc123.js"),
            vec!["_app/immutable/entry/start.abc123.js"]
        );
    }

    #[test]
    fn hashed_assets_are_immutable_and_html_is_not_cached() {
        assert_eq!(
            cache_control("_app/immutable/entry/start.abc123.js"),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(cache_control("index.html"), "no-cache");
        assert_eq!(cache_control("alerts.html"), "no-cache");
        assert_eq!(cache_control("favicon.png"), "public, max-age=3600");
    }

    #[test]
    fn content_types_cover_the_build_output() {
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(
            content_type("_app/immutable/chunks/x.js"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(content_type("app.css"), "text/css; charset=utf-8");
        assert_eq!(content_type("icon.svg"), "image/svg+xml");
        assert_eq!(content_type("no-extension"), "application/octet-stream");
    }

    #[test]
    fn dot_segments_and_backslashes_are_rejected() {
        assert!(has_forbidden_segments(".env"));
        assert!(has_forbidden_segments("a/../secret"));
        assert!(has_forbidden_segments("./index.html"));
        assert!(has_forbidden_segments("a\\b"));
        assert!(!has_forbidden_segments("alerts"));
        assert!(!has_forbidden_segments("_app/immutable/x.js"));
        assert!(!has_forbidden_segments(""));
    }

    #[tokio::test]
    async fn disk_assets_cannot_escape_the_web_root() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let base = std::env::temp_dir().join(format!(
            "sentinel-web-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        ));
        let root = base.join("root");
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::write(root.join("index.html"), "ok")
            .await
            .unwrap();
        tokio::fs::write(base.join("secret.txt"), "secret")
            .await
            .unwrap();

        let web = WebSource::Disk(root.canonicalize().unwrap());
        assert_eq!(
            read_asset(&web, "index.html").await.as_deref(),
            Some(b"ok".as_slice())
        );
        assert!(
            read_asset(&web, "../secret.txt").await.is_none(),
            "a path that leaves the root must not be served"
        );

        tokio::fs::remove_dir_all(&base).await.unwrap();
    }

    #[test]
    fn embedded_assets_include_index_html_when_a_web_build_exists() {
        // `build.rs` stages `web/build`; without it only a marker file is
        // embedded. Skip rather than fail so a Rust-only checkout stays green.
        if WebAssets::get("index.html").is_none() {
            eprintln!("skip: web/build was absent when this binary was compiled");
            return;
        }
        let file = WebAssets::get("index.html").expect("index.html is embedded");
        assert!(!file.data.is_empty(), "embedded index.html is empty");
    }

    #[tokio::test]
    async fn http_shutdown_timeout_returns_and_pipeline_continues() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let handler_entered = Arc::clone(&entered);
        let app = Router::new().route(
            "/hang",
            get(move || {
                let entered = Arc::clone(&handler_entered);
                async move {
                    entered.notify_one();
                    std::future::pending::<()>().await;
                    "never"
                }
            }),
        );
        let shutdown = Shutdown::new();
        let (signal_tx, signal_rx) = tokio::sync::oneshot::channel::<()>();
        let server_shutdown = shutdown.clone();
        // The stuck connection is intentionally detached, not force-cancelled:
        // the guarantee under test is that serve_http stops waiting and lets
        // the shutdown pipeline continue.
        let pipeline_continued = Arc::new(AtomicBool::new(false));
        let continued = Arc::clone(&pipeline_continued);
        let server = tokio::spawn(async move {
            let result = serve_http(
                listener,
                app,
                server_shutdown,
                async move {
                    let _ = signal_rx.await;
                },
                Duration::from_millis(50),
            )
            .await;
            continued.store(true, Ordering::SeqCst);
            result
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /hang HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        timeout(Duration::from_secs(1), entered.notified())
            .await
            .expect("request handler was not reached");

        signal_tx.send(()).unwrap();
        let result = timeout(Duration::from_secs(1), server)
            .await
            .expect("serve_http did not return after the graceful timeout")
            .unwrap();
        assert!(result.is_ok(), "serve_http failed: {result:?}");
        assert!(shutdown.is_triggered());
        assert!(
            pipeline_continued.load(Ordering::SeqCst),
            "shutdown pipeline must continue after the HTTP timeout"
        );
        drop(stream);
    }

    #[tokio::test]
    async fn http_shutdown_finishes_gracefully_without_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = Router::new().route("/ok", get(|| async { "ok" }));
        let shutdown = Shutdown::new();
        let (signal_tx, signal_rx) = tokio::sync::oneshot::channel::<()>();
        let server_shutdown = shutdown.clone();
        let server = tokio::spawn(async move {
            serve_http(
                listener,
                app,
                server_shutdown,
                async move {
                    let _ = signal_rx.await;
                },
                Duration::from_secs(5),
            )
            .await
        });

        signal_tx.send(()).unwrap();
        let result = timeout(Duration::from_secs(1), server)
            .await
            .expect("serve_http waited for the graceful timeout with no stuck connections")
            .unwrap();
        assert!(result.is_ok(), "serve_http failed: {result:?}");
        assert!(shutdown.is_triggered());
    }

    #[tokio::test]
    async fn shutdown_trigger_wakes_waiters_and_is_idempotent() {
        let shutdown = Shutdown::new();
        assert!(!shutdown.is_triggered());
        let waiter = shutdown.clone();
        let handle = tokio::spawn(async move {
            waiter.wait().await;
        });
        tokio::task::yield_now().await;
        assert!(!handle.is_finished(), "wait must block before trigger");

        shutdown.trigger();
        shutdown.trigger();
        assert!(shutdown.is_triggered());
        timeout(Duration::from_secs(1), handle)
            .await
            .expect("trigger did not wake a pending waiter")
            .unwrap();
        timeout(Duration::from_secs(1), shutdown.wait())
            .await
            .expect("wait after trigger must return immediately");
    }

    #[tokio::test]
    async fn a_migration_failure_is_returned_not_panicked() {
        let cfg = ClickHouseConfig {
            // Port 1 has no listener; the migration HTTP call fails fast.
            url: "http://127.0.0.1:1".to_owned(),
            ..ClickHouseConfig::default()
        };
        // `serve` retries the migration in the background instead of exiting;
        // `ensure_schema` is the fallible step whose error is logged and
        // returned, and it must not panic.
        let store = ClickHouseStore::connect(&cfg).await.unwrap();
        let error = match ensure_schema(&store).await {
            Ok(()) => panic!("migration must fail"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("migrate"),
            "unexpected error: {error:#}"
        );
    }
}
