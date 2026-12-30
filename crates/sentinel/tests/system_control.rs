//! Administrative service control endpoints over the real `/api/v1` router.
//!
//! Every test uses a fake [`ControlBackend`], temporary directories, an
//! in-memory/temp SQLite database and (when needed) a fake Suricata command
//! socket. Nothing starts, stops or reloads a real system service.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::Config;
use sentinel::rules::RulesLock;
use sentinel::server::{AppState, WebSource, router};
use sentinel::service_control::{
    ControlBackend, ControlError, ControlFuture, ControlGuard, ControlResult, ControlTimings,
    NtpStatusReport, RestartTicket, ServiceControl,
};
use sentinel::settings::SettingsRuntime;
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

#[derive(Debug, Clone)]
enum Reply {
    Ok,
    Busy,
    Unavailable(&'static str),
    Failed(&'static str),
}

impl Reply {
    fn into_result<T>(self, value: T) -> ControlResult<T> {
        match self {
            Self::Ok => Ok(value),
            Self::Busy => Err(ControlError::Busy),
            Self::Unavailable(message) => Err(ControlError::Unavailable(message.to_owned())),
            Self::Failed(message) => Err(ControlError::Failed(message.to_owned())),
        }
    }
}

struct FakeBackend {
    guard_reply: Mutex<Reply>,
    guard_release_reply: Mutex<Reply>,
    restart_reply: Mutex<Reply>,
    commit_reply: Mutex<Reply>,
    reload_reply: Mutex<Reply>,
    calls: Arc<Mutex<Vec<&'static str>>>,
    guard_released: Arc<AtomicBool>,
    reload_saw_guard_released: AtomicBool,
    guard_delay: Mutex<Duration>,
    restart_delay: Mutex<Duration>,
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self {
            guard_reply: Mutex::new(Reply::Ok),
            guard_release_reply: Mutex::new(Reply::Ok),
            restart_reply: Mutex::new(Reply::Ok),
            commit_reply: Mutex::new(Reply::Ok),
            reload_reply: Mutex::new(Reply::Ok),
            calls: Arc::new(Mutex::new(Vec::new())),
            guard_released: Arc::new(AtomicBool::new(true)),
            reload_saw_guard_released: AtomicBool::new(false),
            guard_delay: Mutex::new(Duration::ZERO),
            restart_delay: Mutex::new(Duration::ZERO),
        }
    }
}

impl FakeBackend {
    fn set_guard(&self, reply: Reply) {
        *self.guard_reply.lock().unwrap() = reply;
    }

    fn set_guard_release(&self, reply: Reply) {
        *self.guard_release_reply.lock().unwrap() = reply;
    }

    fn set_restart(&self, reply: Reply) {
        *self.restart_reply.lock().unwrap() = reply;
    }

    fn set_reload(&self, reply: Reply) {
        *self.reload_reply.lock().unwrap() = reply;
    }

    fn set_guard_delay(&self, delay: Duration) {
        *self.guard_delay.lock().unwrap() = delay;
    }

    fn set_restart_delay(&self, delay: Duration) {
        *self.restart_delay.lock().unwrap() = delay;
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn reload_saw_guard_released(&self) -> bool {
        self.reload_saw_guard_released.load(Ordering::SeqCst)
    }

    fn guard_released(&self) -> bool {
        self.guard_released.load(Ordering::SeqCst)
    }

    fn record(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }
}

struct FakeGuard {
    released: Arc<AtomicBool>,
    release_reply: Reply,
}

impl ControlGuard for FakeGuard {
    fn release(self: Box<Self>) -> ControlFuture<'static, ControlResult<()>> {
        Box::pin(async move {
            self.release_reply.clone().into_result(())?;
            self.released.store(true, Ordering::SeqCst);
            Ok(())
        })
    }
}

struct FakeRestartTicket {
    calls: Arc<Mutex<Vec<&'static str>>>,
    commit_reply: Reply,
}

impl RestartTicket for FakeRestartTicket {
    fn commit(self: Box<Self>) -> ControlFuture<'static, ControlResult<()>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push("restart-commit");
            self.commit_reply.clone().into_result(())
        })
    }
}

impl ControlBackend for FakeBackend {
    fn guard_upgrade(&self) -> ControlFuture<'_, ControlResult<Box<dyn ControlGuard>>> {
        Box::pin(async move {
            let delay = *self.guard_delay.lock().unwrap();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.record("guard-upgrade");
            let reply = self.guard_reply.lock().unwrap().clone();
            reply.into_result(())?;
            self.guard_released.store(false, Ordering::SeqCst);
            Ok(Box::new(FakeGuard {
                released: Arc::clone(&self.guard_released),
                release_reply: self.guard_release_reply.lock().unwrap().clone(),
            }) as Box<dyn ControlGuard>)
        })
    }

    fn begin_restart(&self) -> ControlFuture<'_, ControlResult<Box<dyn RestartTicket>>> {
        Box::pin(async move {
            let delay = *self.restart_delay.lock().unwrap();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.record("restart-sentinel");
            let reply = self.restart_reply.lock().unwrap().clone();
            reply.into_result(())?;
            Ok(Box::new(FakeRestartTicket {
                calls: Arc::clone(&self.calls),
                commit_reply: self.commit_reply.lock().unwrap().clone(),
            }) as Box<dyn RestartTicket>)
        })
    }

    fn reload_suricata(&self) -> ControlFuture<'_, ControlResult<()>> {
        Box::pin(async move {
            self.record("reload-suricata");
            self.reload_saw_guard_released
                .store(self.guard_released.load(Ordering::SeqCst), Ordering::SeqCst);
            let reply = self.reload_reply.lock().unwrap().clone();
            reply.into_result(())
        })
    }

    fn ntp_status(&self) -> ControlFuture<'_, ControlResult<NtpStatusReport>> {
        Box::pin(async { Ok(NtpStatusReport::default()) })
    }

    fn apply_ntp<'a>(
        &'a self,
        _enabled: bool,
        _servers: &'a [String],
    ) -> ControlFuture<'a, ControlResult<()>> {
        Box::pin(async { Ok(()) })
    }

    fn resync_ntp(&self) -> ControlFuture<'_, ControlResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "sentinel-system-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct TestApp {
    app: Router,
    _root: TempRoot,
    config: Config,
    store: SqliteStore,
    backend: Arc<FakeBackend>,
}

fn timings(
    reload_cooldown: Duration,
    restart_cooldown: Duration,
    restart_watchdog: Duration,
) -> ControlTimings {
    ControlTimings {
        reload_cooldown,
        restart_cooldown,
        restart_watchdog,
        ntp_cooldown: Duration::from_secs(5),
    }
}

fn base_config(root: &TempRoot) -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.paths.data_dir = root.path.join("data");
    config.paths.log_dir = root.path.join("log");
    config.paths.run_dir = root.path.join("run");
    config.paths.pcap_dir = root.path.join("pcap");
    config.storage.sqlite.path = root.path.join("data").join("sentinel.db");
    config.storage.clickhouse.url = "http://127.0.0.1:1".to_owned();
    config.pcap.flows_dir = root.path.join("pcap").join("flows");
    config.pcap.ring_dir = None;
    config.rules.rules_dir = root.path.join("rules");
    config.suricata.command_socket = root.path.join("suricata.sock");
    config.syslog.host = "127.0.0.1".to_owned();
    config
}

async fn build_test_app(
    root: TempRoot,
    config: Config,
    applied_config: Config,
    control_timings: ControlTimings,
) -> TestApp {
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    for (name, role) in [
        ("admin1", Role::Admin),
        ("analyst1", Role::Analyst),
        ("viewer1", Role::Viewer),
    ] {
        auth::create_user(
            store.pool(),
            name,
            PASSWORD,
            role,
            auth::PasswordConfig {
                memory_kib: 8,
                iterations: 1,
            },
        )
        .await
        .unwrap();
    }
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .expect("lazy ClickHouse client"),
    );
    let settings = Arc::new(SettingsRuntime::new(applied_config));
    let backend = Arc::new(FakeBackend::default());
    let backend_dyn: Arc<dyn ControlBackend> = Arc::clone(&backend) as Arc<dyn ControlBackend>;
    let control = ServiceControl::with_timings(backend_dyn, control_timings);
    let app = router(AppState {
        auth: AuthState::new(store.clone(), config.auth.clone()),
        config: Arc::new(config.clone()),
        store: clickhouse,
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control,
        geoip: None,
        shutdown: Default::default(),
    });
    TestApp {
        app,
        _root: root,
        config,
        store,
        backend,
    }
}

async fn test_app(
    tag: &str,
    control_timings: ControlTimings,
    configure: impl FnOnce(&mut Config),
) -> TestApp {
    let root = TempRoot::new(tag);
    let mut config = base_config(&root);
    configure(&mut config);
    let applied_config = config.clone();
    build_test_app(root, config, applied_config, control_timings).await
}

async fn test_app_with_applied_diff(tag: &str, control_timings: ControlTimings) -> TestApp {
    let root = TempRoot::new(tag);
    let config = base_config(&root);
    let mut applied_config = config.clone();
    // Non-hot settings that must not redirect runtime service control.
    applied_config.rules.rules_dir = root.path.join("applied-rules");
    applied_config.suricata.command_socket = root.path.join("applied-suricata.sock");
    build_test_app(root, config, applied_config, control_timings).await
}

fn json_request(method: &str, uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn empty_request(method: &str, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    empty_request("GET", uri)
}

fn post(uri: &str) -> Request<Body> {
    empty_request("POST", uri)
}

fn with_cookie(mut request: Request<Body>, cookie: &str, csrf: Option<&str>) -> Request<Body> {
    if let Some(csrf) = csrf {
        request.headers_mut().insert(
            "x-csrf-token".parse::<header::HeaderName>().unwrap(),
            csrf.parse().unwrap(),
        );
    }
    request
        .headers_mut()
        .insert(header::COOKIE, cookie.parse().unwrap());
    request
}

async fn login(app: &Router, user: &str) -> (String, String) {
    let request = json_request(
        "POST",
        "/api/v1/auth/login",
        serde_json::json!({ "username": user, "password": PASSWORD }),
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "login for {user}");
    let raw = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    let cookie = raw.split(';').next().unwrap().to_owned();
    let secret = cookie.split_once('=').unwrap().1.to_owned();
    let csrf = auth::csrf_token_for_session(&secret);
    (cookie, csrf)
}

async fn body_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

async fn admin_post(
    test: &TestApp,
    cookie: &str,
    csrf: &str,
    uri: &str,
) -> axum::http::Response<Body> {
    test.app
        .clone()
        .oneshot(with_cookie(post(uri), cookie, Some(csrf)))
        .await
        .unwrap()
}

async fn admin_get(test: &TestApp, cookie: &str, uri: &str) -> axum::http::Response<Body> {
    test.app
        .clone()
        .oneshot(with_cookie(get(uri), cookie, None))
        .await
        .unwrap()
}

async fn wait_until_done(test: &TestApp, cookie: &str, id: &str) -> serde_json::Value {
    let uri = format!("/api/v1/system/operations/{id}");
    for _ in 0..200 {
        let response = admin_get(test, cookie, &uri).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        if body["status"] != "running" {
            return body;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("operation {id} never finished");
}

async fn wait_rules_lock_free(test: &TestApp) {
    for _ in 0..100 {
        if RulesLock::acquire(&test.config.rules.rules_dir).is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("rules lock was not released");
}

type AuditRow = (String, Option<String>, Option<String>, Option<String>);

async fn audit_rows(store: &SqliteStore, action: &str) -> Vec<serde_json::Value> {
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT result, details, actor_id, object_id FROM audit_log \
         WHERE action = ? ORDER BY rowid",
    )
    .bind(action)
    .fetch_all(store.pool())
    .await
    .unwrap();
    rows.into_iter()
        .map(|(result, details, actor_id, object_id)| {
            let details: serde_json::Value = details
                .as_deref()
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or(serde_json::Value::Null);
            serde_json::json!({
                "result": result,
                "details": details,
                "actor_id": actor_id,
                "object_id": object_id,
            })
        })
        .collect()
}

async fn spawn_fake_suricata(path: PathBuf, reply: serde_json::Value) {
    spawn_delayed_fake_suricata(path, reply, Duration::ZERO).await;
}

async fn spawn_delayed_fake_suricata(path: PathBuf, reply: serde_json::Value, delay: Duration) {
    let listener = UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let reply = reply.clone();
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut reader = BufReader::new(read);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if write.write_all(b"{\"return\":\"OK\"}\n").await.is_err() {
                    return;
                }
                line.clear();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let mut out = serde_json::to_vec(&reply).unwrap();
                out.push(b'\n');
                let _ = write.write_all(&out).await;
            });
        }
    });
}

#[tokio::test]
async fn restart_accepts_polls_running_and_keeps_rules_lock() {
    let test = test_app(
        "restart-running",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "2");
    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let body = body_json(response).await;
    let id = body["id"].as_str().unwrap().to_owned();
    assert_eq!(location, format!("/api/v1/system/operations/{id}"));
    assert_eq!(body["action"], "restart_sentinel");
    assert_eq!(body["status"], "running");
    assert!(body["message"].is_null());
    assert!(body["finished_at"].is_null());
    assert!(body.get("previous_uptime_seconds").unwrap().is_u64());
    assert!(!body["started_at"].as_str().unwrap().is_empty());
    assert_eq!(
        test.backend.calls(),
        vec!["restart-sentinel", "restart-commit"]
    );

    // The running operation advertises Retry-After on GET as well.
    let response = admin_get(&test, &cookie, &location).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "2");
    let polled = body_json(response).await;
    assert_eq!(polled["status"], "running");
    assert!(polled.get("previous_uptime_seconds").is_none());

    // The rules lock is held until the watchdog releases it.
    assert!(RulesLock::acquire(&test.config.rules.rules_dir).is_err());

    // Accepted restart is audited with the actor and operation id.
    let rows = audit_rows(&test.store, "system.restart_sentinel").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["result"], "success");
    assert!(rows[0]["actor_id"].is_string());
    assert_eq!(rows[0]["object_id"], id.as_str());
    assert_eq!(rows[0]["details"]["operation_id"], id.as_str());
    assert_eq!(rows[0]["details"]["outcome"], "accepted");
}

#[tokio::test]
async fn restart_watchdog_marks_failed_and_starts_cooldown() {
    let test = test_app(
        "restart-watchdog",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_millis(60),
        ),
        |_| {},
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body = body_json(response).await;
    let id = body["id"].as_str().unwrap().to_owned();

    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "failed");
    assert!(
        finished["message"]
            .as_str()
            .unwrap()
            .contains("did not restart")
    );
    assert!(finished["finished_at"].is_string());
    // After the watchdog releases it, the rules lock can be taken again.
    wait_rules_lock_free(&test).await;

    let rows = audit_rows(&test.store, "system.restart_sentinel").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["result"], "success");
    assert_eq!(rows[0]["details"]["outcome"], "accepted");
    assert_eq!(rows[1]["result"], "failure");
    assert_eq!(rows[1]["details"]["outcome"], "failed");
    assert_eq!(rows[1]["details"]["reason"], "watchdog_timeout");

    // A second restart during the cooldown is 429 with Retry-After.
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = response
        .headers()
        .get(header::RETRY_AFTER)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after >= 1);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "rate_limited");
    let rows = audit_rows(&test.store, "system.restart_sentinel").await;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2]["result"], "rate_limited");
    assert_eq!(rows[2]["details"]["outcome"], "rate_limited");
}

#[tokio::test]
async fn restart_helper_busy_unavailable_and_failed_are_mapped() {
    let test = test_app(
        "restart-helper-errors",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    test.backend.set_restart(Reply::Busy);
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(response).await["error"]["code"], "conflict");

    test.backend.set_restart(Reply::Unavailable(
        "service control channel is not installed",
    ));
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(response).await["error"]["code"], "unavailable");

    test.backend
        .set_restart(Reply::Failed("helper exploded\nwith lines"));
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "unavailable");
    assert!(!body["error"]["message"].as_str().unwrap().contains('\n'));

    // A failed restart that never happened starts the restart cooldown.
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

    let rows = audit_rows(&test.store, "system.restart_sentinel").await;
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["result"], "failure");
    assert_eq!(rows[0]["details"]["outcome"], "busy");
    assert_eq!(rows[0]["details"]["reason"], "helper_busy");
    assert_eq!(rows[1]["details"]["outcome"], "unavailable");
    assert_eq!(rows[2]["result"], "failure");
    assert_eq!(rows[2]["details"]["outcome"], "failed");
    assert_eq!(rows[3]["result"], "rate_limited");
}

#[tokio::test]
async fn second_service_operation_and_rules_lock_conflict() {
    let test = test_app(
        "conflicts",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    // An external rule update holding RulesLock makes the action a 409.
    let held = RulesLock::acquire(&test.config.rules.rules_dir).unwrap();
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(response).await["error"]["code"], "conflict");
    drop(held);

    // Once accepted, a second operation of any action is a 409.
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    body_json(response).await;
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(response).await["error"]["code"], "conflict");
    assert!(!test.backend.calls().contains(&"guard-upgrade"));

    // Reverse coordination: rule updates/rollbacks refuse while a service
    // operation holds the slot, including check-only requests.
    for uri in [
        "/api/v1/rules/update",
        "/api/v1/rules/update?check=true",
        "/api/v1/rules/rollback",
    ] {
        let response = admin_post(&test, &cookie, &csrf, uri).await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "POST {uri}");
        assert_eq!(body_json(response).await["error"]["code"], "conflict");
    }

    let rows = audit_rows(&test.store, "system.restart_sentinel").await;
    assert_eq!(rows[0]["details"]["reason"], "rules_locked");
    let reload_rows = audit_rows(&test.store, "system.reload_suricata").await;
    assert_eq!(reload_rows.len(), 1);
    assert_eq!(reload_rows[0]["result"], "failure");
    assert_eq!(reload_rows[0]["details"]["outcome"], "busy");
    assert_eq!(reload_rows[0]["details"]["reason"], "operation_in_progress");
}

#[tokio::test]
async fn reload_prefers_command_socket_and_cools_down_after_finish() {
    let test = test_app(
        "reload-socket",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    let socket = test.config.suricata.command_socket.clone();
    spawn_fake_suricata(
        socket,
        serde_json::json!({"return": "ok", "message": "ruleset reloaded"}),
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "2");
    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let body = body_json(response).await;
    let id = body["id"].as_str().unwrap().to_owned();
    assert_eq!(location, format!("/api/v1/system/operations/{id}"));
    assert_eq!(body["action"], "reload_suricata");
    assert_eq!(body["status"], "running");
    assert!(body.get("previous_uptime_seconds").is_none());

    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "succeeded");
    assert!(finished["message"].is_null());
    assert!(finished["finished_at"].is_string());
    assert_eq!(test.backend.calls(), vec!["guard-upgrade"]);
    assert!(test.backend.guard_released());
    wait_rules_lock_free(&test).await;

    let rows = audit_rows(&test.store, "system.reload_suricata").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["result"], "success");
    assert_eq!(rows[0]["object_id"], id.as_str());
    assert_eq!(rows[0]["details"]["outcome"], "accepted");
    assert_eq!(rows[1]["result"], "success");
    assert_eq!(rows[1]["details"]["outcome"], "succeeded");
    assert_eq!(rows[1]["details"]["route"], "command_socket");

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = response
        .headers()
        .get(header::RETRY_AFTER)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(retry_after >= 1);
    let rows = audit_rows(&test.store, "system.reload_suricata").await;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2]["result"], "rate_limited");
    assert_eq!(rows[2]["details"]["outcome"], "rate_limited");
}

#[tokio::test]
async fn reload_falls_back_to_helper_when_command_socket_is_missing() {
    let test = test_app(
        "reload-fallback",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |config| {
            config.suricata.command_socket =
                PathBuf::from("/nonexistent/sentinel-suricata-command.sock");
        },
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "succeeded");
    assert_eq!(
        test.backend.calls(),
        vec!["guard-upgrade", "reload-suricata"]
    );
    // The guard must be released before the helper takes the same lock.
    assert!(test.backend.reload_saw_guard_released());
    assert!(test.backend.guard_released());

    let rows = audit_rows(&test.store, "system.reload_suricata").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["result"], "success");
    assert_eq!(rows[1]["details"]["outcome"], "succeeded");
    assert_eq!(rows[1]["details"]["route"], "helper");
}

#[tokio::test]
async fn reload_command_socket_rejection_fails_without_fallback() {
    let test = test_app(
        "reload-rejected",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    let socket = test.config.suricata.command_socket.clone();
    spawn_fake_suricata(
        socket,
        serde_json::json!({"return": "nok", "message": "bad rule set"}),
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "failed");
    let message = finished["message"].as_str().unwrap();
    assert!(message.contains("ruleset-reload-rules"), "{message}");
    assert!(message.contains("bad rule set"), "{message}");
    assert_eq!(test.backend.calls(), vec!["guard-upgrade"]);
    assert!(test.backend.guard_released());

    let rows = audit_rows(&test.store, "system.reload_suricata").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["result"], "failure");
    assert_eq!(rows[1]["details"]["outcome"], "failed");
}

#[tokio::test]
async fn reload_helper_fallback_failure_is_readable() {
    let test = test_app(
        "reload-helper-fail",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |config| {
            config.suricata.command_socket =
                PathBuf::from("/nonexistent/sentinel-suricata-command.sock");
        },
    )
    .await;
    test.backend
        .set_reload(Reply::Failed("systemctl reload suricata.service failed"));
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "failed");
    assert!(
        finished["message"]
            .as_str()
            .unwrap()
            .contains("systemctl reload suricata.service failed")
    );
    assert_eq!(
        test.backend.calls(),
        vec!["guard-upgrade", "reload-suricata"]
    );
    assert!(test.backend.reload_saw_guard_released());
}

#[tokio::test]
async fn reload_guard_busy_and_helper_errors_map_to_http_errors() {
    let test = test_app(
        "reload-guard-errors",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    test.backend.set_guard(Reply::Busy);
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(response).await["error"]["code"], "conflict");

    test.backend.set_guard(Reply::Unavailable(
        "service control channel is not installed",
    ));
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(response).await["error"]["code"], "unavailable");

    test.backend.set_guard(Reply::Failed("flock failed"));
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "unavailable");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("flock failed")
    );

    let rows = audit_rows(&test.store, "system.reload_suricata").await;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["details"]["outcome"], "busy");
    assert_eq!(rows[1]["details"]["outcome"], "unavailable");
    assert_eq!(rows[2]["details"]["outcome"], "failed");

    // The failed starts released the action slot, so a later reload starts.
    test.backend.set_guard(Reply::Ok);
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "succeeded");
}

#[tokio::test]
async fn rbac_csrf_and_unknown_operation() {
    let test = test_app(
        "rbac",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    let (admin_cookie, admin_csrf) = login(&test.app, "admin1").await;
    let (analyst_cookie, analyst_csrf) = login(&test.app, "analyst1").await;
    let (viewer_cookie, viewer_csrf) = login(&test.app, "viewer1").await;

    // Unauthenticated requests are 401.
    for request in [
        get("/api/v1/system/operations/whatever"),
        post("/api/v1/system/restart"),
        post("/api/v1/system/suricata/reload"),
    ] {
        let response = test.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    // Viewer and analyst may not read operations or trigger actions.
    for (cookie, csrf) in [
        (&viewer_cookie, &viewer_csrf),
        (&analyst_cookie, &analyst_csrf),
    ] {
        for uri in ["/api/v1/system/restart", "/api/v1/system/suricata/reload"] {
            let response = admin_post(&test, cookie, csrf, uri).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "POST {uri}");
        }
        let response = admin_get(&test, cookie, "/api/v1/system/operations/whatever").await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    // Admin cookie writes still require CSRF.
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(
            post("/api/v1/system/restart"),
            &admin_cookie,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");
    assert!(test.backend.calls().is_empty());

    // Unknown operation ids are 404 for admins.
    let response = admin_get(&test, &admin_cookie, "/api/v1/system/operations/nope").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(response).await["error"]["code"], "not_found");

    // Admin can still trigger an accepted restart.
    let response = admin_post(&test, &admin_cookie, &admin_csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
}

async fn spawn_hanging_suricata(path: PathBuf) {
    let listener = UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(stream);
            });
        }
    });
}

#[tokio::test]
async fn cancelled_requests_release_the_activity_slot() {
    let test = test_app(
        "cancel-requests",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    // Cancel while the helper restart call is awaiting.
    test.backend.set_restart_delay(Duration::from_millis(500));
    let request = with_cookie(post("/api/v1/system/restart"), &cookie, Some(csrf.as_str()));
    let timed_out =
        tokio::time::timeout(Duration::from_millis(30), test.app.clone().oneshot(request)).await;
    assert!(timed_out.is_err());
    test.backend.set_restart_delay(Duration::ZERO);
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    // Use a separate app for the reload guard await so the accepted restart
    // above does not hold the single action slot.
    let reload_test = test_app(
        "cancel-reload",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    let (cookie, csrf) = login(&reload_test.app, "admin1").await;
    reload_test
        .backend
        .set_guard_delay(Duration::from_millis(500));
    let request = with_cookie(
        post("/api/v1/system/suricata/reload"),
        &cookie,
        Some(csrf.as_str()),
    );
    let timed_out = tokio::time::timeout(
        Duration::from_millis(30),
        reload_test.app.clone().oneshot(request),
    )
    .await;
    assert!(timed_out.is_err());
    reload_test.backend.set_guard_delay(Duration::ZERO);
    let response = admin_post(
        &reload_test,
        &cookie,
        &csrf,
        "/api/v1/system/suricata/reload",
    )
    .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let finished = wait_until_done(&reload_test, &cookie, &id).await;
    assert_eq!(finished["status"], "succeeded");
}

#[tokio::test]
async fn service_control_uses_startup_rules_dir_and_command_socket() {
    let test = test_app_with_applied_diff(
        "startup-config",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    // Holding the startup rules directory lock conflicts even though the
    // differently applied rules_dir is free.
    let held = RulesLock::acquire(&test.config.rules.rules_dir).unwrap();
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/restart").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(response).await["error"]["code"], "conflict");
    drop(held);

    // The startup Suricata command socket reloads successfully; the applied
    // socket path does not exist and would have caused helper fallback.
    spawn_fake_suricata(
        test.config.suricata.command_socket.clone(),
        serde_json::json!({"return": "ok", "message": "reloaded"}),
    )
    .await;
    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "succeeded");
    assert_eq!(test.backend.calls(), vec!["guard-upgrade"]);
    let rows = audit_rows(&test.store, "system.reload_suricata").await;
    assert_eq!(rows.last().unwrap()["details"]["route"], "command_socket");
}

#[tokio::test]
async fn rule_updates_reject_while_reload_is_running() {
    let test = test_app(
        "reload-running-rules",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    spawn_hanging_suricata(test.config.suricata.command_socket.clone()).await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let response = admin_get(&test, &cookie, &format!("/api/v1/system/operations/{id}")).await;
    assert_eq!(body_json(response).await["status"], "running");

    for uri in [
        "/api/v1/rules/update",
        "/api/v1/rules/update?check=true",
        "/api/v1/rules/rollback",
    ] {
        let response = admin_post(&test, &cookie, &csrf, uri).await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "POST {uri}");
        assert_eq!(body_json(response).await["error"]["code"], "conflict");
    }
}

#[tokio::test]
async fn reload_command_socket_uses_configured_reload_timeout() {
    let test = test_app(
        "reload-timeout",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |config| {
            config.rules.reload_timeout_ms = 100;
        },
    )
    .await;
    spawn_delayed_fake_suricata(
        test.config.suricata.command_socket.clone(),
        serde_json::json!({"return": "ok", "message": "reloaded"}),
        Duration::from_millis(300),
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "failed");
    assert!(
        finished["message"].as_str().unwrap().contains("timed out"),
        "{finished}"
    );
    assert_eq!(test.backend.calls(), vec!["guard-upgrade"]);
    assert!(test.backend.guard_released());
}

#[tokio::test]
async fn reload_command_socket_protocol_error_fails_without_fallback() {
    let test = test_app(
        "reload-protocol",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |_| {},
    )
    .await;
    spawn_fake_suricata(
        test.config.suricata.command_socket.clone(),
        serde_json::json!({"message": "no return field"}),
    )
    .await;
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "failed");
    assert!(
        finished["message"]
            .as_str()
            .unwrap()
            .contains("no `return` field")
    );
    assert_eq!(test.backend.calls(), vec!["guard-upgrade"]);
    assert!(test.backend.guard_released());
}

#[tokio::test]
async fn reload_fallback_waits_for_guard_release_and_fails_if_release_errors() {
    let test = test_app(
        "reload-release-fail",
        timings(
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(5),
        ),
        |config| {
            config.suricata.command_socket =
                PathBuf::from("/nonexistent/sentinel-suricata-command.sock");
        },
    )
    .await;
    test.backend
        .set_guard_release(Reply::Failed("lock release failed"));
    let (cookie, csrf) = login(&test.app, "admin1").await;

    let response = admin_post(&test, &cookie, &csrf, "/api/v1/system/suricata/reload").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();
    let finished = wait_until_done(&test, &cookie, &id).await;
    assert_eq!(finished["status"], "failed");
    assert!(
        finished["message"]
            .as_str()
            .unwrap()
            .contains("failed to release the upgrade guard")
    );
    let calls = test.backend.calls();
    assert_eq!(calls, vec!["guard-upgrade"]);
    assert!(!calls.contains(&"reload-suricata"));
}
