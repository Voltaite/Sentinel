//! Configuration management: desired state, apply, drift, write-only secrets,
//! RBAC and CSRF over the real `/api/v1` router.
//!
//! Every test uses a temporary data/run/log tree and a temporary SQLite file
//! under `std::env::temp_dir()`; nothing touches the host's `/var/lib` or
//! `/run` paths.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{Config, RuleSourceConfig, RuleSourceFormat};
use sentinel::server::{AppState, WebSource, router};
use sentinel::service_control::{
    ControlBackend, ControlError, ControlFuture, ControlGuard, ControlResult, ControlTimings,
    NtpStatusReport, RestartTicket, ServiceControl,
};
use sentinel::settings::{
    SECRET_AI_API_KEY, SECRET_CLICKHOUSE_PASSWORD, SecretStore, SettingsRuntime,
};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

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
            "sentinel-settings-{tag}-{}-{nanos}",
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
    root: TempRoot,
    config: Config,
    store: SqliteStore,
    runtime: Arc<SettingsRuntime>,
    backend: Arc<FakeControl>,
}

struct FakeControl {
    status_reply: Mutex<Option<ControlResult<NtpStatusReport>>>,
    apply_reply: Mutex<Option<ControlResult<()>>>,
    apply_sequence: Mutex<VecDeque<ControlResult<()>>>,
    resync_reply: Mutex<Option<ControlResult<()>>>,
    calls: Mutex<Vec<&'static str>>,
    apply_calls: Mutex<Vec<(bool, Vec<String>)>>,
    status_calls: Mutex<usize>,
    resync_calls: Mutex<usize>,
    block_apply: AtomicBool,
    apply_started: tokio::sync::Semaphore,
    apply_release: tokio::sync::Semaphore,
}

impl Default for FakeControl {
    fn default() -> Self {
        Self {
            status_reply: Mutex::new(None),
            apply_reply: Mutex::new(None),
            apply_sequence: Mutex::new(VecDeque::new()),
            resync_reply: Mutex::new(None),
            calls: Mutex::new(Vec::new()),
            apply_calls: Mutex::new(Vec::new()),
            status_calls: Mutex::new(0),
            resync_calls: Mutex::new(0),
            block_apply: AtomicBool::new(false),
            apply_started: tokio::sync::Semaphore::new(0),
            apply_release: tokio::sync::Semaphore::new(0),
        }
    }
}

impl FakeControl {
    fn set_status_report(&self, report: NtpStatusReport) {
        *self.status_reply.lock().unwrap() = Some(Ok(report));
    }

    fn set_status_error(&self, error: ControlError) {
        *self.status_reply.lock().unwrap() = Some(Err(error));
    }

    fn set_apply_error(&self, error: ControlError) {
        *self.apply_reply.lock().unwrap() = Some(Err(error));
    }

    fn set_resync_error(&self, error: ControlError) {
        *self.resync_reply.lock().unwrap() = Some(Err(error));
    }

    fn queue_apply_results(&self, results: Vec<ControlResult<()>>) {
        *self.apply_sequence.lock().unwrap() = results.into();
    }

    fn block_next_apply(&self) {
        self.block_apply.store(true, Ordering::SeqCst);
    }

    async fn wait_for_apply_started(&self) {
        let permit = self.apply_started.acquire().await.unwrap();
        permit.forget();
    }

    fn release_blocked_apply(&self) {
        self.apply_release.add_permits(1);
    }

    fn clear_replies(&self) {
        *self.status_reply.lock().unwrap() = None;
        *self.apply_reply.lock().unwrap() = None;
        *self.apply_sequence.lock().unwrap() = VecDeque::new();
        *self.resync_reply.lock().unwrap() = None;
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn apply_calls(&self) -> Vec<(bool, Vec<String>)> {
        self.apply_calls.lock().unwrap().clone()
    }

    fn status_calls(&self) -> usize {
        *self.status_calls.lock().unwrap()
    }

    fn resync_calls(&self) -> usize {
        *self.resync_calls.lock().unwrap()
    }
}

impl ControlBackend for FakeControl {
    fn guard_upgrade(&self) -> ControlFuture<'_, ControlResult<Box<dyn ControlGuard>>> {
        Box::pin(async { Err(ControlError::Failed("unused".to_owned())) })
    }

    fn begin_restart(&self) -> ControlFuture<'_, ControlResult<Box<dyn RestartTicket>>> {
        Box::pin(async { Err(ControlError::Failed("unused".to_owned())) })
    }

    fn reload_suricata(&self) -> ControlFuture<'_, ControlResult<()>> {
        Box::pin(async { Err(ControlError::Failed("unused".to_owned())) })
    }

    fn ntp_status(&self) -> ControlFuture<'_, ControlResult<NtpStatusReport>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push("ntp-status");
            *self.status_calls.lock().unwrap() += 1;
            self.status_reply
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| Ok(NtpStatusReport::default()))
        })
    }

    fn apply_ntp<'a>(
        &'a self,
        enabled: bool,
        servers: &'a [String],
    ) -> ControlFuture<'a, ControlResult<()>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push("apply-ntp");
            self.apply_calls
                .lock()
                .unwrap()
                .push((enabled, servers.to_vec()));
            if self.block_apply.swap(false, Ordering::SeqCst) {
                self.apply_started.add_permits(1);
                let permit = self.apply_release.acquire().await.unwrap();
                permit.forget();
            }
            if let Some(result) = self.apply_sequence.lock().unwrap().pop_front() {
                return result;
            }
            self.apply_reply.lock().unwrap().clone().unwrap_or(Ok(()))
        })
    }

    fn resync_ntp(&self) -> ControlFuture<'_, ControlResult<()>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push("ntp-resync");
            *self.resync_calls.lock().unwrap() += 1;
            self.resync_reply.lock().unwrap().clone().unwrap_or(Ok(()))
        })
    }
}

fn test_config(root: &TempRoot) -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.paths.data_dir = root.path.join("data");
    config.paths.log_dir = root.path.join("log");
    config.paths.run_dir = root.path.join("run");
    config.paths.pcap_dir = root.path.join("pcap");
    config.storage.sqlite.path = root.path.join("data").join("sentinel.db");
    config.pcap.flows_dir = root.path.join("pcap").join("flows");
    config.pcap.ring_dir = None;
    config.capture.ring_dir = root.path.join("pcap").join("ring");
    config.rules.rules_dir = root.path.join("rules");
    config.syslog.host = "127.0.0.1".to_owned();
    config.syslog.port = 6514;
    config
}

async fn test_app(tag: &str, _hot: bool) -> TestApp {
    test_app_mode(tag, true).await
}

async fn test_app_mode(tag: &str, require_auth: bool) -> TestApp {
    test_app_with_clickhouse(tag, require_auth, None).await
}

async fn test_app_with_clickhouse(
    tag: &str,
    require_auth: bool,
    clickhouse_url: Option<String>,
) -> TestApp {
    let root = TempRoot::new(tag);
    let mut config = test_config(&root);
    config.auth.require_auth = require_auth;
    if let Some(url) = clickhouse_url {
        config.storage.clickhouse.url = url;
    }
    test_app_with_config(root, config).await
}

async fn test_app_with_config(root: TempRoot, config: Config) -> TestApp {
    test_app_with_config_timings(root, config, ControlTimings::default()).await
}

async fn test_app_with_config_timings(
    root: TempRoot,
    config: Config,
    timings: ControlTimings,
) -> TestApp {
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    for (name, role) in [("admin1", Role::Admin), ("viewer1", Role::Viewer)] {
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
    let runtime = Arc::new(SettingsRuntime::new(config.clone()));
    let backend = Arc::new(FakeControl::default());
    let backend_dyn: Arc<dyn ControlBackend> = Arc::clone(&backend) as Arc<dyn ControlBackend>;
    runtime.attach_control_backend(Arc::clone(&backend_dyn));
    let ntp_gate = Arc::new(tokio::sync::Mutex::new(()));
    runtime.attach_ntp_gate(Arc::clone(&ntp_gate));
    let control = ServiceControl::with_timings_and_gate(backend_dyn, timings, ntp_gate);
    let telemetry = Arc::new(Telemetry::new(16));
    runtime.enable_hot_runtime(Arc::clone(&telemetry), None);
    runtime.attach_pcap_settings(Some(sentinel::pcap::PcapRuntimeSettings::from_config(
        &config,
    )));
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .expect("lazy client"),
    );
    let app = router(AppState {
        auth: AuthState::new(store.clone(), config.auth.clone()),
        config: Arc::new(config.clone()),
        store: clickhouse,
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry,
        settings: Arc::clone(&runtime),
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control,
        geoip: None,
        shutdown: Default::default(),
    });
    TestApp {
        app,
        root,
        config,
        store,
        runtime,
        backend,
    }
}

fn json_request(method: &str, uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

fn post(uri: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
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

async fn body_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

async fn response_text(response: axum::http::Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn rule_source_configured(body: &serde_json::Value, name: &str) -> bool {
    body["rule_sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["name"] == name)
        .unwrap()["auth_key_configured"]
        .as_bool()
        .unwrap()
}

const RULE_AUTH_KEY: &str = "rules.sources.et/open.auth_key";

#[derive(Default)]
struct NoopPcapIndex;

impl sentinel::pcap::PcapIndex for NoopPcapIndex {
    fn record(
        &self,
        _row: sentinel::pcap::PcapRow,
    ) -> sentinel::pcap::store::BoxFuture<'_, anyhow::Result<sentinel::pcap::RecordOutcome>> {
        Box::pin(async { Ok(sentinel::pcap::RecordOutcome::Inserted) })
    }

    fn latest_for_path(
        &self,
        _path: String,
    ) -> sentinel::pcap::store::BoxFuture<'_, anyhow::Result<Option<sentinel::pcap::PcapRow>>> {
        Box::pin(async { Ok(None) })
    }

    fn delete_path(
        &self,
        _path: String,
    ) -> sentinel::pcap::store::BoxFuture<'_, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

async fn sensor_json(test: &TestApp, admin: &str, csrf: &str) -> serde_json::Value {
    let response = admin_call(test, admin, csrf, "GET", "/api/v1/sensor", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    body_json(response).await
}

async fn admin_call(
    app: &TestApp,
    cookie: &str,
    csrf: &str,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> axum::http::Response<Body> {
    let request = match body {
        Some(body) => json_request(method, uri, body),
        None => Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap(),
    };
    app.app
        .clone()
        .oneshot(with_cookie(request, cookie, Some(csrf)))
        .await
        .unwrap()
}

const SETTINGS_NOTE: &str = "PATCH / PUT /api/v1/settings 保存配置更改，POST /api/v1/settings/apply 使更改生效；标为 needs_restart 的项需重启 serve。";

fn assert_settings_contract(body: &serde_json::Value) {
    assert_eq!(body["note"], SETTINGS_NOTE);
    for field in ["draft_pending", "diff", "last_applied_at"] {
        assert!(
            body.get(field).is_none(),
            "SettingsResponse must not contain {field}: {body}"
        );
    }
}

fn assert_apply_contract(body: &serde_json::Value) {
    for field in [
        "version",
        "status",
        "diff",
        "draft_pending",
        "source_version",
    ] {
        assert!(
            body.get(field).is_none(),
            "SettingsApplyResponse must not contain {field}: {body}"
        );
    }
    assert_eq!(body["message"], "configuration applied");
}

#[tokio::test]
async fn rbac_and_csrf_protect_every_settings_route() {
    let test = test_app("rbac", false).await;

    for request in [
        get("/api/v1/settings"),
        json_request("PATCH", "/api/v1/settings", serde_json::json!({})),
        post("/api/v1/settings/apply"),
        get("/api/v1/settings/export"),
        post("/api/v1/settings/import"),
    ] {
        let response = test.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "unauthorized");
    }

    let (viewer, viewer_csrf) = login(&test.app, "viewer1").await;
    for (method, uri) in [
        ("GET", "/api/v1/settings"),
        ("GET", "/api/v1/settings/export"),
        ("PATCH", "/api/v1/settings"),
        ("PUT", "/api/v1/settings"),
        ("POST", "/api/v1/settings/apply"),
        ("POST", "/api/v1/settings/import"),
        ("POST", "/api/v1/settings/syslog/test"),
    ] {
        let request = json_request(method, uri, serde_json::json!({}));
        let response = test
            .app
            .clone()
            .oneshot(with_cookie(request, &viewer, Some(&viewer_csrf)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
    }

    let (admin, csrf) = login(&test.app, "admin1").await;
    // Cookie write without the CSRF header is rejected.
    let request = json_request(
        "PATCH",
        "/api/v1/settings",
        serde_json::json!({ "syslog_host": "127.0.0.2" }),
    );
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(request, &admin, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "csrf_failed");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "syslog_host": "127.0.0.2" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn patch_validates_persists_and_masks_secrets() {
    let test = test_app("patch", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "syslog_host": "127.0.0.9",
            "pcap_retention_days": 30,
            "capture_mode": "af-packet",
            "capture_interface": "eth9",
            "geoip_warning_days": 20,
            "storage_clickhouse_password": "s3cret-pass"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let raw = String::from_utf8(raw.to_vec()).unwrap();
    assert!(!raw.contains("s3cret-pass"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["editable"], true);
    assert_eq!(body["syslog_host"], "127.0.0.9");
    assert_eq!(body["pcap_retention_days"], 30);
    assert_eq!(body["capture_mode"], "af-packet");
    assert_eq!(body["storage_clickhouse_password"], "***");
    assert_eq!(body["storage_clickhouse_password_configured"], true);
    assert_settings_contract(&body);
    assert!(body["applied_version"].is_null());
    assert!(body["last_apply"].is_null());

    // The SQLite desired state never contains the plaintext secret.
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_toml.contains("s3cret-pass"));
    assert!(desired_toml.contains("127.0.0.9"));

    // GET does not leak the secret either.
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let raw = String::from_utf8(raw.to_vec()).unwrap();
    assert!(!raw.contains("s3cret-pass"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["storage_clickhouse_password"], "***");

    // Sending the mask keeps the stored secret.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "storage_clickhouse_password": "***" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["storage_clickhouse_password_configured"], true);

    // Empty string clears it.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "storage_clickhouse_password": "" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["storage_clickhouse_password"], "");
    assert_eq!(body["storage_clickhouse_password_configured"], false);

    // Invalid values return the standard envelope with a field.
    for (payload, field) in [
        (serde_json::json!({ "syslog_port": 0 }), "syslog.port"),
        (
            serde_json::json!({ "pcap_retention_days": 0 }),
            "pcap.retention_days",
        ),
        (serde_json::json!({ "capture_mode": "xdp" }), "capture_mode"),
        (
            serde_json::json!({ "syslog_facility": "nope" }),
            "syslog_facility",
        ),
        (serde_json::json!({ "not_a_key": true }), "body"),
    ] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "PATCH",
            "/api/v1/settings",
            Some(payload),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "field {field}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "invalid_argument");
        assert_eq!(body["error"]["field"], field);
    }

    // PUT is an alias for the same partial merge.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PUT",
        "/api/v1/settings",
        Some(serde_json::json!({ "syslog_host": "127.0.0.10" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["syslog_host"], "127.0.0.10");
    assert_eq!(body["pcap_retention_days"], 30);

    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'settings.update' AND result = 'success'",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    assert!(audit >= 4);
}

#[tokio::test]
async fn settings_rule_sources_expose_readonly_format() {
    let root = TempRoot::new("ruleformat");
    let mut config = test_config(&root);
    config.rules.sources = vec![
        RuleSourceConfig {
            name: "ipsum".to_owned(),
            url: "https://example.test/levels/3.txt".to_owned(),
            auth_key: None,
            enabled: true,
            format: RuleSourceFormat::IpList,
        },
        RuleSourceConfig {
            name: "legacy".to_owned(),
            url: "https://example.test/et.tar.gz".to_owned(),
            auth_key: None,
            enabled: true,
            format: RuleSourceFormat::TarGz,
        },
    ];
    let test = test_app_with_config(root, config).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let sources = body["rule_sources"].as_array().unwrap();
    let find = |name: &str| {
        sources
            .iter()
            .find(|source| source["name"] == name)
            .unwrap_or_else(|| panic!("{name} missing in {body}"))
    };
    assert_eq!(find("ipsum")["format"], "ip-list", "{body}");
    assert_eq!(find("legacy")["format"], "tar.gz", "{body}");

    // The format is a read-only response field: PATCH still saves and returns
    // it, and the desired TOML keeps the ip-list format instead of treating
    // it as an input field.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "rules_enabled": true })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["rule_sources"][0]["format"], "ip-list", "{body}");
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(
        desired_toml.contains("format = \"ip-list\""),
        "{desired_toml}"
    );
}

#[tokio::test]
async fn patch_rule_source_auth_keys_is_write_only_and_manages_masks() {
    let test = test_app("rulekeypatch", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert!(!rule_source_configured(&body, "et/open"));

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": "rule-key-one" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains("rule-key-one"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(rule_source_configured(&body, "et/open"));
    assert_settings_contract(&body);
    assert!(!raw.contains("rule-key-one"), "{raw}");

    let (desired_toml, desired_keys): (String, String) =
        sqlx::query_as("SELECT config_toml, secret_keys FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_toml.contains("rule-key-one"), "{desired_toml}");
    assert!(desired_keys.contains(RULE_AUTH_KEY), "{desired_keys}");

    let store = SecretStore::for_config(&test.config);
    let pending_value = store
        .pending_dir()
        .join(SecretStore::file_name(RULE_AUTH_KEY));
    let pending_clear = store
        .pending_dir()
        .join(format!("{}.clear", SecretStore::file_name(RULE_AUTH_KEY)));
    assert_eq!(
        std::fs::read_to_string(&pending_value).unwrap(),
        "rule-key-one"
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains("rule-key-one"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(rule_source_configured(&body, "et/open"));

    // `***`, an omitted field or an empty map all leave the value untouched.
    for payload in [
        serde_json::json!({ "rule_source_auth_keys": { "et/open": "***" } }),
        serde_json::json!({}),
        serde_json::json!({ "rule_source_auth_keys": {} }),
        serde_json::json!({ "rules_enabled": true }),
    ] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "PATCH",
            "/api/v1/settings",
            Some(payload),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let raw = response_text(response).await;
        assert!(!raw.contains("rule-key-one"), "{raw}");
        let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert!(rule_source_configured(&body, "et/open"), "{raw}");
        assert_eq!(
            std::fs::read_to_string(&pending_value).unwrap(),
            "rule-key-one"
        );
    }

    // An empty string clears the key and removes it from the secret inventory.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": "" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains("rule-key-one"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(!rule_source_configured(&body, "et/open"));
    let desired_keys: String =
        sqlx::query_scalar("SELECT secret_keys FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_keys.contains(RULE_AUTH_KEY), "{desired_keys}");
    assert!(!pending_value.exists());
    assert!(pending_clear.exists());

    // `***` for an unconfigured source keeps it unconfigured.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": "***" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert!(!rule_source_configured(&body, "et/open"));
    let desired_keys: String =
        sqlx::query_scalar("SELECT secret_keys FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_keys.contains(RULE_AUTH_KEY), "{desired_keys}");

    // PUT shares the same partial-merge semantics as PATCH.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PUT",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": "rule-key-put" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains("rule-key-put"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(rule_source_configured(&body, "et/open"));
    assert_eq!(
        std::fs::read_to_string(&pending_value).unwrap(),
        "rule-key-put"
    );
}

#[tokio::test]
async fn apply_rule_source_auth_key_hides_value_everywhere() {
    use std::os::unix::fs::PermissionsExt;

    let test = test_app("rulekeyapply", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let secret = "rule-secret-alpha";
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": secret }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");

    // Drafts stay hidden and do not change the applied runtime before apply.
    assert!(
        test.runtime
            .applied_config()
            .rules
            .sources
            .iter()
            .find(|source| source.name == "et/open")
            .unwrap()
            .auth_key
            .is_none()
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(rule_source_configured(&body, "et/open"));
    assert_settings_contract(&body);
    assert!(body["last_apply"].is_null());
    let secrets = SecretStore::for_config(&test.config);
    let active = secrets.active_dir().to_path_buf();
    let secret_file = active.join(SecretStore::file_name(RULE_AUTH_KEY));
    assert!(!secret_file.exists());

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_apply_contract(&body);
    let needs_restart = body["needs_restart"].as_array().unwrap();
    assert!(
        needs_restart.iter().any(|key| key == "rules.sources"),
        "{needs_restart:?}"
    );
    let applied_runtime = body["applied_runtime"].as_array().unwrap();
    assert!(
        !applied_runtime.iter().any(|key| key == "rules.sources"),
        "{applied_runtime:?}"
    );

    let applied_row_diff: Option<String> =
        sqlx::query_scalar("SELECT diff FROM config_versions WHERE version = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    let applied_row_diff = applied_row_diff.unwrap_or_default();
    assert!(
        applied_row_diff.contains("# secret rules.sources.et/open.auth_key: configured"),
        "{applied_row_diff}"
    );
    assert!(!applied_row_diff.contains(secret), "{applied_row_diff}");

    let applied = test.runtime.applied_config();
    let source = applied
        .rules
        .sources
        .iter()
        .find(|source| source.name == "et/open")
        .unwrap();
    assert_eq!(source.auth_key.as_deref(), Some(secret));

    assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), secret);
    assert_eq!(
        std::fs::metadata(&secret_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&active).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let pending_dir = secrets.pending_dir().to_path_buf();
    assert!(
        !std::fs::read_dir(&pending_dir)
            .unwrap()
            .flatten()
            .any(|entry| entry.path().is_file()),
        "pending secrets leaked after apply"
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(rule_source_configured(&body, "et/open"));
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    let last = &body["last_apply"];
    assert_eq!(last["version"], 1);
    assert_eq!(last["status"], "applied");
    assert_eq!(last["message"], "applied");
    assert!(last["at"].as_str().is_some_and(|at| !at.is_empty()));
    let last_files = last["files"].as_array().unwrap();
    assert!(!last_files.is_empty());
    assert!(
        last_files
            .iter()
            .all(|file| file["path"].is_string() && file["sha256"].is_string()),
        "{last}"
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let export: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(export.get("version").is_none(), "{export}");
    let export_toml = export["config_toml"].as_str().unwrap();
    assert!(!export_toml.contains(secret), "{export_toml}");
    assert!(
        !export_toml
            .lines()
            .any(|line| line.trim_start().starts_with("auth_key")),
        "{export_toml}"
    );
    assert!(
        export["secrets_configured"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == RULE_AUTH_KEY)
    );

    let generated =
        std::fs::read_to_string(test.root.path.join("data/generated/sentinel.toml")).unwrap();
    assert!(!generated.contains(secret), "{generated}");
    assert!(
        !generated
            .lines()
            .any(|line| line.trim_start().starts_with("auth_key")),
        "{generated}"
    );

    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_toml.contains(secret), "{desired_toml}");
    let version_toml: Option<String> =
        sqlx::query_scalar("SELECT config_toml FROM config_versions WHERE version = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(
        !version_toml.unwrap_or_default().contains(secret),
        "version snapshot leaked the secret"
    );
}

#[tokio::test]
async fn rule_source_auth_key_overwrites_and_validates_without_leaking() {
    let test = test_app("rulekeyoverwrite", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let old_secret = "rule-secret-old";
    let new_secret = "rule-secret-new";

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": old_secret }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let secrets = SecretStore::for_config(&test.config);
    let active_file = secrets
        .active_dir()
        .join(SecretStore::file_name(RULE_AUTH_KEY));
    assert_eq!(std::fs::read_to_string(&active_file).unwrap(), old_secret);

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": new_secret }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(
        !raw.contains(old_secret) && !raw.contains(new_secret),
        "{raw}"
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(
        !raw.contains(old_secret) && !raw.contains(new_secret),
        "{raw}"
    );

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(
        !raw.contains(old_secret) && !raw.contains(new_secret),
        "{raw}"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_apply_contract(&body);
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let settings = body_json(response).await;
    assert_settings_contract(&settings);
    assert_eq!(settings["applied_version"], 2);
    assert_eq!(settings["last_apply"]["version"], 2);
    assert_eq!(settings["last_apply"]["status"], "applied");
    assert_eq!(std::fs::read_to_string(&active_file).unwrap(), new_secret);
    let applied = test.runtime.applied_config();
    assert_eq!(
        applied
            .rules
            .sources
            .iter()
            .find(|source| source.name == "et/open")
            .unwrap()
            .auth_key
            .as_deref(),
        Some(new_secret)
    );

    for uri in ["/api/v1/settings", "/api/v1/settings/export"] {
        let response = admin_call(&test, &admin, &csrf, "GET", uri, None).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let raw = response_text(response).await;
        assert!(
            !raw.contains(old_secret) && !raw.contains(new_secret),
            "{uri}: {raw}"
        );
    }
    let generated =
        std::fs::read_to_string(test.root.path.join("data/generated/sentinel.toml")).unwrap();
    assert!(
        !generated.contains(old_secret) && !generated.contains(new_secret),
        "{generated}"
    );

    // Unknown source names are rejected with a field-specific error and the
    // supplied value is not echoed back.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "no/such-source": "leaked-unknown-value" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let raw = response_text(response).await;
    assert!(!raw.contains("leaked-unknown-value"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(
        body["error"]["field"],
        "rule_source_auth_keys.no/such-source"
    );

    // Header-invalid and over-long values return 400 without echoing them.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": "bad\nheader-leak-value" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let raw = response_text(response).await;
    assert!(!raw.contains("header-leak-value"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["error"]["field"], "rule_source_auth_keys.et/open");

    let too_long = format!("prefix-{}", "x".repeat(5000));
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": too_long }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let raw = response_text(response).await;
    assert!(!raw.contains(&too_long), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["error"]["field"], "rule_source_auth_keys.et/open");

    assert_eq!(std::fs::read_to_string(&active_file).unwrap(), new_secret);
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(
        !desired_toml.contains(old_secret) && !desired_toml.contains(new_secret),
        "{desired_toml}"
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert!(rule_source_configured(&body, "et/open"));
}

#[tokio::test]
async fn rule_source_auth_key_failed_updates_restore_previous_state() {
    use std::os::unix::fs::PermissionsExt;

    let test = test_app("rulekeyfail", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let old_secret = "rollback-old-key";
    let new_secret = "rollback-new-key";

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "storage_clickhouse_password": "rollback-old-pass",
            "rule_source_auth_keys": { "et/open": old_secret }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);

    let secrets = SecretStore::for_config(&test.config);
    let active = secrets.active_dir().to_path_buf();
    let rule_file = active.join(SecretStore::file_name(RULE_AUTH_KEY));
    let pass_file = active.join(SecretStore::file_name(SECRET_CLICKHOUSE_PASSWORD));
    assert_eq!(std::fs::read_to_string(&rule_file).unwrap(), old_secret);
    assert_eq!(
        std::fs::read_to_string(&pass_file).unwrap(),
        "rollback-old-pass"
    );

    // A pending secret write failure leaves no orphan files or desired change.
    let pending_dir = secrets.pending_dir().to_path_buf();
    let pending_rule = pending_dir.join(SecretStore::file_name(RULE_AUTH_KEY));
    std::fs::create_dir_all(&pending_rule).unwrap();
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": "patch-orphan-key" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !std::fs::read_dir(&pending_dir)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().starts_with('.'))
    );
    assert_eq!(std::fs::read_to_string(&rule_file).unwrap(), old_secret);
    let desired_keys: String =
        sqlx::query_scalar("SELECT secret_keys FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(desired_keys.contains(RULE_AUTH_KEY), "{desired_keys}");
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_toml.contains("patch-orphan-key"), "{desired_toml}");
    std::fs::remove_dir_all(&pending_rule).unwrap();

    // A patch drafts a new value; sabotage the ClickHouse active secret path
    // so the next apply fails during secret commit.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": new_secret }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let pending_value = pending_dir.join(SecretStore::file_name(RULE_AUTH_KEY));
    assert_eq!(std::fs::read_to_string(&pending_value).unwrap(), new_secret);
    std::fs::remove_file(&pass_file).unwrap();
    std::fs::create_dir(&pass_file).unwrap();

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let raw = response_text(response).await;
    assert!(
        !raw.contains(old_secret) && !raw.contains(new_secret),
        "{raw}"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["error"]["code"], "apply_failed");

    assert_eq!(std::fs::read_to_string(&rule_file).unwrap(), old_secret);
    assert_eq!(
        std::fs::metadata(&rule_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&active).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(
        !std::fs::read_dir(&pending_dir)
            .unwrap()
            .flatten()
            .any(|entry| entry.path().is_file()),
        "pending secrets leaked after failed apply"
    );
    let versions: Vec<(i64, String)> =
        sqlx::query_as("SELECT version, status FROM config_versions ORDER BY version")
            .fetch_all(test.store.pool())
            .await
            .unwrap();
    assert_eq!(
        versions,
        vec![(1, "applied".to_owned()), (2, "rejected".to_owned())]
    );
    let applied = test.runtime.applied_config();
    assert_eq!(
        applied
            .rules
            .sources
            .iter()
            .find(|source| source.name == "et/open")
            .unwrap()
            .auth_key
            .as_deref(),
        Some(old_secret)
    );
    assert_eq!(applied.storage.clickhouse.password, "rollback-old-pass");

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(
        !raw.contains(old_secret) && !raw.contains(new_secret),
        "{raw}"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(rule_source_configured(&body, "et/open"));
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "rejected");
    assert!(
        body["last_apply"]["message"]
            .as_str()
            .is_some_and(|message| !message.is_empty())
    );

    let rejected_diff: Option<String> =
        sqlx::query_scalar("SELECT diff FROM config_versions WHERE version = 2")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(
        !rejected_diff
            .unwrap_or_default()
            .contains("rollback-new-key")
    );
}

#[tokio::test]
async fn rule_source_auth_keys_require_admin_role() {
    let test = test_app("rulekeyrbac", false).await;
    let (viewer, viewer_csrf) = login(&test.app, "viewer1").await;
    let payload = serde_json::json!({
        "rule_source_auth_keys": { "et/open": "rbac-secret-value" }
    });
    let response = admin_call(
        &test,
        &viewer,
        &viewer_csrf,
        "PATCH",
        "/api/v1/settings",
        Some(payload.clone()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let raw = response_text(response).await;
    assert!(!raw.contains("rbac-secret-value"), "{raw}");
    let response = admin_call(
        &test,
        &viewer,
        &viewer_csrf,
        "PUT",
        "/api/v1/settings",
        Some(payload.clone()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let raw = response_text(response).await;
    assert!(!raw.contains("rbac-secret-value"), "{raw}");

    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert!(!rule_source_configured(&body, "et/open"));
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(payload),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains("rbac-secret-value"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(rule_source_configured(&body, "et/open"));
}

#[tokio::test]
async fn import_rejects_invalid_rule_source_auth_key_values() {
    let test = test_app("rulekeyimportbad", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let base_toml = body_json(response).await["config_toml"]
        .as_str()
        .unwrap()
        .to_owned();
    let secrets = SecretStore::for_config(&test.config);

    for bad in ["bad\nheader-key", "中文密钥"] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "POST",
            "/api/v1/settings/import",
            Some(serde_json::json!({
                "config_toml": base_toml,
                "secrets": { RULE_AUTH_KEY: bad }
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let raw = response_text(response).await;
        assert!(!raw.contains("header-key"), "{raw}");
        assert!(!raw.contains("中文密钥"), "{raw}");
        let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(body["error"]["code"], "invalid_argument");
        assert_eq!(body["error"]["field"], "secrets");
    }
    assert!(
        !secrets
            .pending_dir()
            .join(SecretStore::file_name(RULE_AUTH_KEY))
            .exists()
    );
    assert!(
        !secrets
            .pending_dir()
            .join(format!("{}.clear", SecretStore::file_name(RULE_AUTH_KEY)))
            .exists()
    );

    // Orphan keys are validated before planning too, so an invalid value for
    // a source missing from the config cannot enter the pending store.
    let orphan_key = "rules.sources.missing/source.auth_key";
    for bad in ["bad\norphan-key", "孤儿中文键"] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "POST",
            "/api/v1/settings/import",
            Some(serde_json::json!({
                "config_toml": base_toml,
                "secrets": { orphan_key: bad }
            })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let raw = response_text(response).await;
        assert!(!raw.contains("orphan-key"), "{raw}");
        assert!(!raw.contains("孤儿中文键"), "{raw}");
        let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(body["error"]["code"], "invalid_argument");
        assert_eq!(body["error"]["field"], "secrets");
    }
    assert!(
        !secrets
            .pending_dir()
            .join(SecretStore::file_name(orphan_key))
            .exists()
    );

    for inline in [
        base_toml.replace(
            "name = \"et/open\"",
            "name = \"et/open\"\nauth_key = \"bad\\nheader-key\"",
        ),
        base_toml.replace(
            "name = \"et/open\"",
            "name = \"et/open\"\nauth_key = \"中文密钥\"",
        ),
    ] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "POST",
            "/api/v1/settings/import",
            Some(serde_json::json!({ "config_toml": inline })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let raw = response_text(response).await;
        assert!(!raw.contains("header-key"), "{raw}");
        assert!(!raw.contains("中文密钥"), "{raw}");
        let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(body["error"]["code"], "invalid_argument");
        assert_eq!(body["error"]["field"], "rules.sources");
    }

    let version_count: i64 = sqlx::query_scalar("SELECT count(*) FROM config_versions")
        .fetch_one(test.store.pool())
        .await
        .unwrap();
    assert_eq!(version_count, 0);
}

#[tokio::test]
async fn patch_rule_source_auth_keys_mixed_batch_is_atomic() {
    let test = test_app("rulekeymixed", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let source_a = "et/open";
    let source_b = "abuse.ch/urlhaus";
    let key_a = "rules.sources.et/open.auth_key";
    let key_b = "rules.sources.abuse.ch/urlhaus.auth_key";
    let secrets = SecretStore::for_config(&test.config);
    let active = secrets.active_dir().to_path_buf();
    let pending = secrets.pending_dir().to_path_buf();
    let file_a = active.join(SecretStore::file_name(key_a));
    let file_b = active.join(SecretStore::file_name(key_b));

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": {
                source_a: "mixed-a-old",
                source_b: "mixed-b-old"
            }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(std::fs::read_to_string(&file_a).unwrap(), "mixed-a-old");
    assert_eq!(std::fs::read_to_string(&file_b).unwrap(), "mixed-b-old");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": {
                source_a: "mixed-a-new",
                source_b: ""
            }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains("mixed-a-new"), "{raw}");
    assert!(!raw.contains("mixed-a-old"), "{raw}");
    assert!(!raw.contains("mixed-b-old"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(rule_source_configured(&body, source_a));
    assert!(!rule_source_configured(&body, source_b));
    assert_settings_contract(&body);

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(
        !raw.contains("mixed-a-new")
            && !raw.contains("mixed-a-old")
            && !raw.contains("mixed-b-old"),
        "{raw}"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(rule_source_configured(&body, source_a));
    assert!(!rule_source_configured(&body, source_b));
    assert_settings_contract(&body);

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains("mixed-a-new"), "{raw}");
    assert!(!raw.contains("mixed-a-old"), "{raw}");
    assert!(!raw.contains("mixed-b-old"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_apply_contract(&body);
    let diff: Option<String> =
        sqlx::query_scalar("SELECT diff FROM config_versions WHERE version = 2")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    let diff = diff.unwrap_or_default();
    assert!(
        diff.contains("# secret rules.sources.et/open.auth_key: updated (***)"),
        "{diff}"
    );
    assert!(
        diff.contains("# secret rules.sources.abuse.ch/urlhaus.auth_key: cleared"),
        "{diff}"
    );
    assert_eq!(std::fs::read_to_string(&file_a).unwrap(), "mixed-a-new");
    assert!(!file_b.exists());
    let applied = test.runtime.applied_config();
    let applied_sources = &applied.rules.sources;
    assert_eq!(
        applied_sources
            .iter()
            .find(|source| source.name == source_a)
            .unwrap()
            .auth_key
            .as_deref(),
        Some("mixed-a-new")
    );
    assert!(
        applied_sources
            .iter()
            .find(|source| source.name == source_b)
            .unwrap()
            .auth_key
            .is_none()
    );
    assert!(
        !std::fs::read_dir(&pending)
            .unwrap()
            .flatten()
            .any(|entry| entry.path().is_file())
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(
        !raw.contains("mixed-a-new")
            && !raw.contains("mixed-a-old")
            && !raw.contains("mixed-b-old"),
        "{raw}"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 2);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "applied");

    // A batch containing one valid and one invalid source is rejected as a
    // whole: desired state, pending secrets and active files stay unchanged.
    let desired_before: (String, String) =
        sqlx::query_as("SELECT config_toml, secret_keys FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": {
                source_a: "mixed-a-fail",
                source_b: "mixed-b-fail",
                "no/such-source": "mixed-c-fail"
            }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let raw = response_text(response).await;
    assert!(!raw.contains("mixed-a-fail"), "{raw}");
    assert!(!raw.contains("mixed-b-fail"), "{raw}");
    assert!(!raw.contains("mixed-c-fail"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        body["error"]["field"],
        "rule_source_auth_keys.no/such-source"
    );
    let desired_after: (String, String) =
        sqlx::query_as("SELECT config_toml, secret_keys FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert_eq!(desired_after, desired_before);
    assert!(
        !std::fs::read_dir(&pending)
            .unwrap()
            .flatten()
            .any(|entry| entry.path().is_file())
    );
    assert_eq!(std::fs::read_to_string(&file_a).unwrap(), "mixed-a-new");
    assert!(!file_b.exists());
}

#[tokio::test]
async fn rule_source_auth_key_clear_applies_and_removes_active_secret() {
    let test = test_app("rulekeyclear", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let secret = "clear-me-key";
    let secrets = SecretStore::for_config(&test.config);
    let active_file = secrets
        .active_dir()
        .join(SecretStore::file_name(RULE_AUTH_KEY));
    let pending_dir = secrets.pending_dir().to_path_buf();

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": secret }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(std::fs::read_to_string(&active_file).unwrap(), secret);
    assert_eq!(
        test.runtime
            .applied_config()
            .rules
            .sources
            .iter()
            .find(|source| source.name == "et/open")
            .unwrap()
            .auth_key
            .as_deref(),
        Some(secret)
    );

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "rule_source_auth_keys": { "et/open": "" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(!rule_source_configured(&body, "et/open"));
    assert_settings_contract(&body);

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(!rule_source_configured(&body, "et/open"));
    assert_settings_contract(&body);
    assert_eq!(std::fs::read_to_string(&active_file).unwrap(), secret);
    assert_eq!(
        test.runtime
            .applied_config()
            .rules
            .sources
            .iter()
            .find(|source| source.name == "et/open")
            .unwrap()
            .auth_key
            .as_deref(),
        Some(secret)
    );

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_apply_contract(&body);
    let diff: Option<String> =
        sqlx::query_scalar("SELECT diff FROM config_versions WHERE version = 2")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(
        diff.unwrap_or_default()
            .contains("# secret rules.sources.et/open.auth_key: cleared")
    );
    assert!(!active_file.exists());
    assert!(
        test.runtime
            .applied_config()
            .rules
            .sources
            .iter()
            .find(|source| source.name == "et/open")
            .unwrap()
            .auth_key
            .is_none()
    );
    assert!(
        !std::fs::read_dir(&pending_dir)
            .unwrap()
            .flatten()
            .any(|entry| entry.path().is_file())
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(!rule_source_configured(&body, "et/open"));

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 2);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "applied");
}

#[tokio::test]
async fn pcap_mode_and_ring_budget_validate_render_and_map_legacy_flags() {
    let test = test_app("pcap-mode", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    for (payload, field) in [
        (serde_json::json!({ "pcap_mode": "bogus" }), "pcap_mode"),
        (
            serde_json::json!({ "pcap_ring_file_bytes": 0 }),
            "pcap.ring_file_bytes",
        ),
        (
            serde_json::json!({ "pcap_ring_max_files": 0 }),
            "pcap.ring_max_files",
        ),
        (
            serde_json::json!({ "pcap_ring_budget_bytes": 0 }),
            "pcap.ring_budget_bytes",
        ),
        (
            serde_json::json!({
                "pcap_ring_file_bytes": 4194304,
                "pcap_ring_max_files": 32,
                "pcap_ring_budget_bytes": 4194304
            }),
            "pcap.ring_budget_bytes",
        ),
        (
            serde_json::json!({ "pcap_ring_file_bytes": 500000000_u64 }),
            "pcap.ring_file_bytes",
        ),
        (
            serde_json::json!({ "pcap_ring_max_files": 100 }),
            "pcap.ring_max_files",
        ),
        (
            serde_json::json!({ "pcap_ring_budget_bytes": 4194304_u64 }),
            "pcap.ring_budget_bytes",
        ),
        (
            serde_json::json!({ "pcap_mode": "all", "pcap_full_capture_ring": false }),
            "pcap_mode",
        ),
        (
            serde_json::json!({ "pcap_mode": "off", "pcap_enabled": true }),
            "pcap_mode",
        ),
        (
            serde_json::json!({ "pcap_mode": "alerts", "pcap_full_capture_ring": true }),
            "pcap_mode",
        ),
    ] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "PATCH",
            "/api/v1/settings",
            Some(payload),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "field {field}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "invalid_argument");
        assert_eq!(body["error"]["field"], field);
    }

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "pcap_mode": "all",
            "pcap_ring_file_bytes": 67108864,
            "pcap_ring_max_files": 8,
            "pcap_ring_budget_bytes": 1073741824
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["pcap_mode"], "all");
    assert_eq!(body["pcap_enabled"], true);
    assert_eq!(body["pcap_full_capture_ring"], true);
    assert_eq!(body["pcap_ring_file_bytes"], 67108864_u64);
    assert_eq!(body["pcap_ring_max_files"], 8);
    assert_eq!(body["pcap_ring_budget_bytes"], 1073741824_u64);

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let needs_restart = body["needs_restart"].as_array().unwrap();
    assert!(needs_restart.iter().any(|key| key == "pcap.mode"));
    assert!(
        needs_restart
            .iter()
            .any(|key| key == "pcap.ring_file_bytes")
    );
    let suricata =
        std::fs::read_to_string(test.root.path.join("run").join("suricata.yaml")).unwrap();
    assert!(suricata.contains("  - pcap-log:\n"), "{suricata}");
    assert!(!suricata.contains("conditional: alerts"), "{suricata}");
    assert!(suricata.contains("limit: 67108864"), "{suricata}");
    assert!(suricata.contains("max-files: 8"), "{suricata}");
    assert!(
        suricata.contains("        - tls:\n            extended: yes"),
        "{suricata}"
    );
    assert!(
        suricata.contains(
            "app-layer:\n  protocols:\n    tls:\n      enabled: yes\n      ja3-fingerprints: yes\n      ja4-fingerprints: yes"
        ),
        "{suricata}"
    );
    assert!(
        suricata.contains("              flow: true\n"),
        "applied Suricata config must enable alert flow metadata: {suricata}"
    );
    assert!(
        suricata.contains(
            "            payload: yes\n            payload-printable: yes\n            payload-length: yes\n            payload-buffer-size: 4kb\n"
        ),
        "applied Suricata config must enable alert payload options: {suricata}"
    );
    let policy = std::fs::read_to_string(
        test.root
            .path
            .join("data")
            .join("generated")
            .join("retention-policy.json"),
    )
    .unwrap();
    assert!(policy.contains("\"mode\": \"all\""), "{policy}");
    assert!(
        policy.contains("\"ring_cleanup_enabled\": true"),
        "{policy}"
    );

    // Legacy flag PATCH still maps to the effective mode.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "pcap_enabled": false })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["pcap_mode"], "off");
    assert_eq!(body["pcap_enabled"], false);
    assert_eq!(body["pcap_full_capture_ring"], false);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let suricata =
        std::fs::read_to_string(test.root.path.join("run").join("suricata.yaml")).unwrap();
    assert!(!suricata.contains("pcap-log"), "{suricata}");
    let policy = std::fs::read_to_string(
        test.root
            .path
            .join("data")
            .join("generated")
            .join("retention-policy.json"),
    )
    .unwrap();
    assert!(policy.contains("\"mode\": \"off\""), "{policy}");
    assert!(policy.contains("\"enabled\": false"), "{policy}");
    assert!(
        policy.contains("\"ring_cleanup_enabled\": false"),
        "{policy}"
    );

    // Conflicting explicit mode + legacy flag is rejected, not ignored.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "pcap_mode": "alerts",
            "pcap_full_capture_ring": true,
            "pcap_enabled": false
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "pcap_mode");

    // A consistent explicit mode + legacy combo is accepted.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "pcap_mode": "alerts",
            "pcap_full_capture_ring": false,
            "pcap_enabled": true
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["pcap_mode"], "alerts");
    assert_eq!(body["pcap_enabled"], true);
    assert_eq!(body["pcap_full_capture_ring"], false);

    // Legacy precedence: enabled=false wins over full_capture_ring=true.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "pcap_enabled": false,
            "pcap_full_capture_ring": true
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["pcap_mode"], "off");
    assert_eq!(body["pcap_enabled"], false);
    assert_eq!(body["pcap_full_capture_ring"], false);
}

#[tokio::test]
async fn legacy_pcap_noop_patch_does_not_set_mode_or_require_restart() {
    let test = test_app("pcap-noop", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    assert_eq!(test.config.pcap.mode, None);

    for payload in [
        serde_json::json!({ "pcap_enabled": true }),
        serde_json::json!({ "pcap_full_capture_ring": false }),
    ] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "PATCH",
            "/api/v1/settings",
            Some(payload),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["pcap_mode"], "alerts");
    }
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let needs_restart = body["needs_restart"].as_array().unwrap();
    assert!(
        !needs_restart.iter().any(|key| key == "pcap.mode"),
        "no-op legacy patch must not set mode or force a restart: {needs_restart:?}"
    );
    assert_eq!(test.runtime.applied_config().pcap.mode, None);
    assert_eq!(
        test.runtime.applied_config().pcap.effective_mode(),
        sentinel::config::PcapMode::Alerts
    );
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    let desired = Config::from_toml_str(&desired_toml).unwrap();
    assert_eq!(desired.pcap.mode, None, "{desired_toml}");
}

#[tokio::test]
async fn running_pcap_policy_tracks_startup_until_restart() {
    use std::time::{Duration, SystemTime};

    let test = test_app("pcap-running", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let startup_flows = test.config.pcap.flows_dir.clone();
    let startup_ring = test.config.capture.ring_dir.clone();
    let new_flows = test.root.path.join("pcap").join("flows2");
    let new_ring = test.root.path.join("pcap").join("ring2");
    std::fs::create_dir_all(startup_flows.join("2026/12/18")).unwrap();
    std::fs::write(
        startup_flows.join("2026/12/18/start.pcap.zst"),
        vec![1u8; 11],
    )
    .unwrap();
    std::fs::create_dir_all(&startup_ring).unwrap();
    std::fs::write(
        startup_ring.join("sentinel-alert-1-1700000000.pcap"),
        vec![2u8; 17],
    )
    .unwrap();
    std::fs::create_dir_all(new_flows.join("2026/12/18")).unwrap();
    std::fs::write(new_flows.join("2026/12/18/new.pcap.zst"), vec![3u8; 99]).unwrap();
    std::fs::create_dir_all(&new_ring).unwrap();
    let old_ring = new_ring.join("sentinel-alert-1-100.pcap");
    std::fs::write(&old_ring, vec![4u8; 23]).unwrap();
    let active_ring = new_ring.join("sentinel-alert-1-200.pcap");
    std::fs::write(&active_ring, vec![5u8; 29]).unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&old_ring)
        .unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(40 * 86_400))
        .unwrap();
    drop(file);

    // Startup alerts; apply all without restart.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "pcap_mode": "all",
            "pcap_flows_dir": new_flows.display().to_string(),
            "pcap_ring_dir": new_ring.display().to_string()
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let needs_restart = body["needs_restart"].as_array().unwrap();
    for key in ["pcap.mode", "pcap.flows_dir", "pcap.ring_dir"] {
        assert!(
            needs_restart.iter().any(|item| item == key),
            "{key}: {needs_restart:?}"
        );
    }

    let json = sensor_json(&test, &admin, &csrf).await;
    let policy = &json["pcap_policy"];
    assert_eq!(policy["mode"], "alerts");
    assert_eq!(policy["configured_mode"], "all");
    assert_eq!(policy["restart_required"], true);
    assert_eq!(policy["ring_cleanup_enabled"], false);
    assert_eq!(policy["flows_dir"], startup_flows.display().to_string());
    assert_eq!(policy["flows_files"], 1);
    assert_eq!(policy["flows_bytes"], 11);
    assert_eq!(policy["ring_dir"], startup_ring.display().to_string());
    assert_eq!(policy["ring_files"], 1);
    assert_eq!(policy["ring_bytes"], 17);

    // Running retention still uses startup mode (alerts): ring2 is untouched.
    let retention = test.runtime.running_pcap_policy();
    assert_eq!(retention.mode, sentinel::config::PcapMode::Alerts);
    let pcap_runtime = sentinel::pcap::PcapRuntimeSettings::from_config(&test.config);
    let index = NoopPcapIndex;
    let metrics = sentinel::pcap::PcapMetrics::default();
    let mut retention_settings = pcap_runtime.retention.read().unwrap().clone();
    retention_settings.retention_days = 30;
    let summary = sentinel::pcap::retention::run_once(&retention_settings, &index, &metrics)
        .await
        .unwrap();
    assert_eq!(summary.ring.deleted_files, 0);
    assert!(old_ring.exists());

    // Simulated restart: attach a fresh runtime built from the applied config.
    let restarted =
        sentinel::pcap::PcapRuntimeSettings::from_config(test.runtime.applied_config().as_ref());
    test.runtime.attach_pcap_settings(Some(restarted.clone()));
    let json = sensor_json(&test, &admin, &csrf).await;
    let policy = &json["pcap_policy"];
    assert_eq!(policy["mode"], "all");
    assert_eq!(policy["configured_mode"], "all");
    assert_eq!(policy["restart_required"], false);
    assert_eq!(policy["ring_cleanup_enabled"], true);
    assert_eq!(policy["flows_dir"], new_flows.display().to_string());
    assert_eq!(policy["flows_files"], 1);
    assert_eq!(policy["flows_bytes"], 99);
    assert_eq!(policy["ring_dir"], new_ring.display().to_string());
    assert_eq!(policy["ring_files"], 2);
    assert_eq!(policy["ring_bytes"], 52);

    // After restart the retention task uses mode=all and cleans old ring2 files.
    let mut restarted_retention = restarted.retention.read().unwrap().clone();
    restarted_retention.retention_days = 30;
    let summary = sentinel::pcap::retention::run_once(&restarted_retention, &index, &metrics)
        .await
        .unwrap();
    assert_eq!(summary.ring.deleted_files, 1);
    assert!(!old_ring.exists());
    assert!(active_ring.exists());

    // Apply off without restart: running policy stays all, restart required.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "pcap_mode": "off" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let json = sensor_json(&test, &admin, &csrf).await;
    let policy = &json["pcap_policy"];
    assert_eq!(policy["mode"], "all");
    assert_eq!(policy["configured_mode"], "off");
    assert_eq!(policy["restart_required"], true);
    assert_eq!(policy["ring_cleanup_enabled"], true);

    // Restart with off: policy reports off and retention skips everything.
    let restarted_off =
        sentinel::pcap::PcapRuntimeSettings::from_config(test.runtime.applied_config().as_ref());
    test.runtime
        .attach_pcap_settings(Some(restarted_off.clone()));
    let json = sensor_json(&test, &admin, &csrf).await;
    let policy = &json["pcap_policy"];
    assert_eq!(policy["mode"], "off");
    assert_eq!(policy["configured_mode"], "off");
    assert_eq!(policy["restart_required"], false);
    assert_eq!(policy["ring_cleanup_enabled"], false);
    let mut off_retention = restarted_off.retention.read().unwrap().clone();
    off_retention.retention_days = 1;
    let summary = sentinel::pcap::retention::run_once(&off_retention, &index, &metrics)
        .await
        .unwrap();
    assert_eq!(summary.deleted_files, 0);
    assert_eq!(summary.ring.deleted_files, 0);
}

#[tokio::test]
async fn apply_generates_files_versions_and_detects_drift() {
    let test = test_app("apply", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "capture_interface": "eth9",
            "syslog_host": "10.0.0.8",
            "pcap_retention_days": 45
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_apply_contract(&body);
    assert_eq!(body["drift"], false);
    let applied_runtime = body["applied_runtime"].as_array().unwrap();
    assert!(applied_runtime.iter().any(|key| key == "syslog.host"));
    assert!(
        applied_runtime
            .iter()
            .any(|key| key == "pcap.retention_days")
    );
    let needs_restart = body["needs_restart"].as_array().unwrap();
    assert!(needs_restart.iter().any(|key| key == "capture.interface"));

    let suricata = test.root.path.join("run").join("suricata.yaml");
    let generated = test.root.path.join("data").join("generated");
    for path in [
        suricata.clone(),
        generated.join("rules-include.yaml"),
        generated.join("retention-policy.json"),
        generated.join("syslog.json"),
        generated.join("sentinel.toml"),
    ] {
        assert!(path.is_file(), "missing generated file {}", path.display());
    }
    let suricata_text = std::fs::read_to_string(&suricata).unwrap();
    assert!(suricata_text.contains("eth9"), "{suricata_text}");
    let retention = std::fs::read_to_string(generated.join("retention-policy.json")).unwrap();
    assert!(retention.contains("\"retention_days\": 45"), "{retention}");
    let syslog = std::fs::read_to_string(generated.join("syslog.json")).unwrap();
    assert!(syslog.contains("10.0.0.8"), "{syslog}");

    // Version row records actor, time, result and generated file hashes.
    let (status, actor, created, files): (String, Option<String>, String, Option<String>) =
        sqlx::query_as(
            "SELECT status, actor_id, created_at, files FROM config_versions WHERE version = 1",
        )
        .fetch_one(test.store.pool())
        .await
        .unwrap();
    assert_eq!(status, "applied");
    assert!(actor.is_some());
    assert!(!created.is_empty());
    let files: Vec<serde_json::Value> = serde_json::from_str(files.as_deref().unwrap()).unwrap();
    assert!(files.len() >= 5);

    // Runtime applied snapshot reflects the applied values.
    assert_eq!(test.runtime.applied_config().capture_interface(), "eth9");
    assert_eq!(test.runtime.applied_config().pcap.retention_days, 45);

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["drift"], false);
    assert_eq!(body["last_apply"]["version"], 1);
    assert_eq!(body["last_apply"]["status"], "applied");
    assert_eq!(
        body["last_apply"]["files"].as_array().unwrap().len(),
        files.len()
    );
    assert_eq!(body["last_apply"]["files"][0]["path"], files[0]["path"]);
    assert_eq!(body["last_apply"]["files"][0]["sha256"], files[0]["sha256"]);
    assert!(body["last_apply"]["at"].is_string());

    // Hand-edit a generated file: drift becomes visible.
    std::fs::write(&suricata, format!("{suricata_text}\n# manual edit\n")).unwrap();
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_eq!(body["drift"], true);
    let drift_files = body["drift_files"].as_array().unwrap();
    assert!(
        drift_files
            .iter()
            .any(|file| file["path"] == suricata.display().to_string() && file["drift"] == true)
    );

    // Re-apply regenerates the files and creates a new version.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/apply?regenerate=true",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_apply_contract(&body);
    assert_eq!(body["drift"], false);
    let restored = std::fs::read_to_string(&suricata).unwrap();
    assert!(!restored.contains("# manual edit"));
    assert_eq!(restored, suricata_text);

    // Version 1 is now superseded; internal rows keep status/actor metadata.
    let rows: Vec<(i64, String, Option<String>)> = sqlx::query_as(
        "SELECT v.version, v.status, v.actor_id FROM config_versions v ORDER BY v.version DESC",
    )
    .fetch_all(test.store.pool())
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, 2);
    assert_eq!(rows[0].1, "applied");
    assert!(rows[0].2.is_some());
    assert_eq!(rows[1].0, 1);
    assert_eq!(rows[1].1, "superseded");

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 2);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "applied");

    // The internal export keeps the applied version for CLI/backup callers,
    // while the HTTP export response does not expose it.
    let internal_export = sentinel::settings::export_current(test.store.pool(), &test.config)
        .await
        .unwrap();
    assert_eq!(internal_export.version, Some(2));
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let export = body_json(response).await;
    assert!(export.get("version").is_none(), "{export}");
    let export_toml = export["config_toml"].as_str().unwrap();
    let parsed: toml::Table = toml::from_str(export_toml).unwrap();
    assert_eq!(parsed["pcap"]["retention_days"].as_integer(), Some(45));
}

#[tokio::test]
async fn failed_apply_keeps_the_previous_version_and_records_rejection() {
    let test = test_app("failure", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "syslog_host": "127.0.0.2" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_apply_contract(&body_json(response).await);
    let syslog_file = test
        .root
        .path
        .join("data")
        .join("generated")
        .join("syslog.json");
    let syslog_before = std::fs::read_to_string(&syslog_file).unwrap();
    assert!(syslog_before.contains("127.0.0.2"));

    // Prepare a draft change, then sabotage one generated target so the
    // commit phase fails after files were prepared.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "syslog_host": "127.0.0.3" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let suricata = test.root.path.join("run").join("suricata.yaml");
    std::fs::remove_file(&suricata).unwrap();
    std::fs::create_dir(&suricata).unwrap();

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "apply_failed");

    // A rejected version is recorded and version 1 is still the active one.
    let versions: Vec<(i64, String)> =
        sqlx::query_as("SELECT version, status FROM config_versions ORDER BY version")
            .fetch_all(test.store.pool())
            .await
            .unwrap();
    assert_eq!(
        versions,
        vec![(1, "applied".to_owned()), (2, "rejected".to_owned())]
    );
    let message: Option<String> =
        sqlx::query_scalar("SELECT status_message FROM config_versions WHERE version = 2")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(message.unwrap().contains("configuration files"));

    // Runtime and the other generated files still hold version 1.
    assert_eq!(test.runtime.applied_config().syslog.host, "127.0.0.2");
    assert_eq!(
        std::fs::read_to_string(&syslog_file).unwrap(),
        syslog_before
    );

    // Desired state is restored to the last applied version, not left broken.
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["syslog_host"], "127.0.0.2");
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "rejected");
    assert!(
        body["last_apply"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("configuration files")),
        "{body}"
    );

    let failure_audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'settings.apply' AND result = 'failure'",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    assert_eq!(failure_audit, 1);

    // Remove the obstacle so TempRoot cleanup is straightforward.
    let _ = std::fs::remove_dir(&suricata);
}

#[tokio::test]
async fn removed_version_and_rollback_routes_return_not_found() {
    let test = test_app("removed-routes", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    for host in ["127.0.0.2", "127.0.0.3"] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "PATCH",
            "/api/v1/settings",
            Some(serde_json::json!({ "syslog_host": host })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response =
            admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_apply_contract(&body_json(response).await);
    }
    assert_eq!(test.runtime.applied_config().syslog.host, "127.0.0.3");

    let (status, last): (String, serde_json::Value) = {
        let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_settings_contract(&body);
        assert_eq!(body["syslog_host"], "127.0.0.3");
        assert_eq!(body["applied_version"], 2);
        assert_eq!(body["last_apply"]["version"], 2);
        (
            body["last_apply"]["status"].as_str().unwrap().to_owned(),
            body["last_apply"].clone(),
        )
    };
    assert_eq!(status, "applied");
    assert_eq!(last["version"], 2);

    for (method, uri, body) in [
        ("GET", "/api/v1/settings/versions", None),
        ("GET", "/api/v1/settings/versions/1", None),
        (
            "POST",
            "/api/v1/settings/rollback",
            Some(serde_json::json!({ "version": 1 })),
        ),
    ] {
        let response = admin_call(&test, &admin, &csrf, method, uri, body).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {uri}");
        let payload = body_json(response).await;
        assert_eq!(payload["error"]["code"], "not_found", "{method} {uri}");
    }

    let rollback_audit: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'settings.rollback'")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert_eq!(rollback_audit, 0);

    // Applied rows still record their internal version number, but audit rows
    // no longer use the version as object_id.
    let rows: Vec<(i64, String, Option<String>)> = sqlx::query_as(
        "SELECT version, status, source_version FROM config_versions ORDER BY version",
    )
    .fetch_all(test.store.pool())
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (1, "superseded".to_owned(), None),
            (2, "applied".to_owned(), None),
        ]
    );
    let apply_audits: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT result, object_id FROM audit_log WHERE action = 'settings.apply'")
            .fetch_all(test.store.pool())
            .await
            .unwrap();
    assert_eq!(apply_audits.len(), 2);
    assert!(
        apply_audits
            .iter()
            .all(|(result, object_id)| result == "success" && object_id.is_none()),
        "{apply_audits:?}"
    );
}

#[tokio::test]
async fn ai_settings_patch_apply_export_import_masks_and_clears_secret() {
    let test = test_app("ai", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let secret = "sk-ai-settings-secret";

    // Validation interaction: enabling AI needs a valid base URL and model;
    // ranges are enforced even when disabled.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "ai_enabled": true,
            "ai_base_url": "ftp://api.example.test/v1",
            "ai_model": "gpt-4o-mini"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "ai.base_url");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ai_timeout_secs": 4 })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "ai.timeout_secs");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "ai_enabled": true,
            "ai_base_url": "https://api.example.test/v1",
            "ai_model": "gpt-4o-mini",
            "ai_timeout_secs": 30,
            "ai_max_output_tokens": 2048,
            "ai_api_key": secret
        })),
    )
    .await;
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["ai_enabled"], true);
    assert_eq!(body["ai_base_url"], "https://api.example.test/v1");
    assert_eq!(body["ai_model"], "gpt-4o-mini");
    assert_eq!(body["ai_timeout_secs"], 30);
    assert_eq!(body["ai_max_output_tokens"], 2048);
    assert_eq!(body["ai_api_key"], "***");
    assert_eq!(body["ai_api_key_configured"], true);
    assert_settings_contract(&body);

    // Neither GET nor SQLite desired state contains the key plaintext.
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["ai_api_key"], "***");
    assert_eq!(body["ai_api_key_configured"], true);
    assert_eq!(body["ai_base_url"], "https://api.example.test/v1");
    assert_eq!(body["ai_model"], "gpt-4o-mini");
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_toml.contains(secret), "{desired_toml}");
    assert!(desired_toml.contains("[ai]"), "{desired_toml}");
    assert!(
        desired_toml.contains("base_url = \"https://api.example.test/v1\""),
        "{desired_toml}"
    );
    assert!(
        !desired_toml
            .lines()
            .any(|line| line.trim_start().starts_with("api_key")),
        "{desired_toml}"
    );

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let apply_body = body_json(response).await;
    let applied_runtime: Vec<&str> = apply_body["applied_runtime"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    for key in [
        "ai.enabled",
        "ai.base_url",
        "ai.model",
        "ai.api_key",
        "ai.timeout_secs",
        "ai.max_output_tokens",
    ] {
        assert!(
            applied_runtime.contains(&key),
            "expected {key} in applied_runtime: {apply_body}"
        );
    }
    let needs_restart: Vec<&str> = apply_body["needs_restart"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert!(
        needs_restart.iter().all(|key| !key.starts_with("ai.")),
        "ai keys must be hot-applied, not needs_restart: {apply_body}"
    );
    let applied = test.runtime.applied_config();
    assert!(applied.ai.enabled);
    assert_eq!(applied.ai.base_url, "https://api.example.test/v1");
    assert_eq!(applied.ai.model, "gpt-4o-mini");
    assert_eq!(applied.ai.timeout_secs, 30);
    assert_eq!(applied.ai.max_output_tokens, 2048);
    assert_eq!(applied.ai.api_key, secret);
    let active = test.root.path.join("data/secrets/active");
    let ai_file = active.join(SecretStore::file_name(SECRET_AI_API_KEY));
    assert_eq!(std::fs::read_to_string(&ai_file).unwrap(), secret);
    let generated =
        std::fs::read_to_string(test.root.path.join("data/generated/sentinel.toml")).unwrap();
    assert!(!generated.contains(secret), "{generated}");
    assert!(
        !generated
            .lines()
            .any(|line| line.trim_start().starts_with("api_key")),
        "{generated}"
    );

    // Export masks the key and reports the logical secret key name.
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains(secret), "{raw}");
    let export: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(
        export["secrets_configured"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == SECRET_AI_API_KEY),
        "{export}"
    );
    let export_toml = export["config_toml"].as_str().unwrap().to_owned();
    assert!(!export_toml.contains(secret), "{export_toml}");
    assert!(export_toml.contains("api_key = \"***\""), "{export_toml}");

    // Re-importing the export keeps the stored key via the inline mask.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": export_toml })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(std::fs::read_to_string(&ai_file).unwrap(), secret);
    assert_eq!(test.runtime.applied_config().ai.api_key, secret);

    // The secrets map accepts `ai.api_key` for set and keep semantics.
    let changed_toml = export_toml.replace("model = \"gpt-4o-mini\"", "model = \"gpt-4o\"");
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": changed_toml,
            "secrets": { SECRET_AI_API_KEY: "sk-ai-new-secret" }
        })),
    )
    .await;
    let raw = response_text(response).await;
    assert!(!raw.contains("sk-ai-new-secret"), "{raw}");
    assert_eq!(test.runtime.applied_config().ai.model, "gpt-4o");
    assert_eq!(test.runtime.applied_config().ai.api_key, "sk-ai-new-secret");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ai_api_key": "***" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["ai_api_key"], "***");
    assert_eq!(body["ai_api_key_configured"], true);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(test.runtime.applied_config().ai.api_key, "sk-ai-new-secret");

    // An explicit empty value clears the key and removes the secret file.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ai_api_key": "" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["ai_api_key"], "");
    assert_eq!(body["ai_api_key_configured"], false);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!ai_file.exists());
    assert_eq!(test.runtime.applied_config().ai.api_key, "");
}

#[tokio::test]
async fn sqlite_migration_creates_alert_ai_messages() {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    let table: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master \
         WHERE type = 'table' AND name = 'alert_ai_messages'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(table, 1);
    let index: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master \
         WHERE type = 'index' AND name = 'idx_alert_ai_messages_seq' \
         AND tbl_name = 'alert_ai_messages'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(index, 1);
    let columns: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('alert_ai_messages') ORDER BY cid")
            .fetch_all(store.pool())
            .await
            .unwrap();
    assert_eq!(
        columns,
        vec![
            "id",
            "alert_id",
            "seq",
            "kind",
            "content",
            "context_json",
            "model",
            "actor_id",
            "complete",
            "created_at",
        ]
    );
    let applied: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(applied, 10);
}

#[tokio::test]
async fn export_and_import_round_trip_without_leaking_secrets() {
    let test = test_app("import", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "syslog_host": "10.0.0.5",
            "storage_clickhouse_password": "topsecret-old"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);

    // Secret moved from pending to active with mode 0600.
    let secret_file = test
        .root
        .path
        .join("data")
        .join("secrets")
        .join("active")
        .join("storage-clickhouse-password");
    assert!(secret_file.is_file());
    assert_eq!(
        std::fs::read_to_string(&secret_file).unwrap(),
        "topsecret-old"
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&secret_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let raw = String::from_utf8(raw.to_vec()).unwrap();
    assert!(!raw.contains("topsecret-old"), "{raw}");
    let export: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(export.get("version").is_none(), "{export}");
    assert_eq!(export["format"], "sentinel-settings/v1");
    assert!(
        export["secrets_configured"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == SECRET_CLICKHOUSE_PASSWORD)
    );
    let toml = export["config_toml"].as_str().unwrap().to_owned();
    assert!(toml.contains("10.0.0.5"));
    let modified = toml.replace("host = \"10.0.0.5\"", "host = \"10.0.0.6\"");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": modified,
            "secrets": { "storage.clickhouse.password": "topsecret-new" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let raw = String::from_utf8(raw.to_vec()).unwrap();
    assert!(!raw.contains("topsecret-new"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_apply_contract(&body);
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let settings = body_json(response).await;
    assert_settings_contract(&settings);
    assert_eq!(settings["applied_version"], 2);
    assert_eq!(settings["last_apply"]["version"], 2);
    assert_eq!(settings["last_apply"]["status"], "applied");
    assert_eq!(test.runtime.applied_config().syslog.host, "10.0.0.6");
    assert_eq!(
        test.runtime.applied_config().storage.clickhouse.password,
        "topsecret-new"
    );

    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_toml.contains("topsecret"));

    // An invalid import leaves desired/runtime/version count unchanged.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": "[syslog]\nport = 0\n"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "invalid_argument");
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": modified,
            "secrets": { "auth.password": "x" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "secrets");
    let version_count: i64 = sqlx::query_scalar("SELECT count(*) FROM config_versions")
        .fetch_one(test.store.pool())
        .await
        .unwrap();
    assert_eq!(version_count, 2);

    // A password embedded in imported TOML is moved into the secret store and
    // never persisted in settings_desired.
    let with_inline_secret = modified.replace("password = \"***\"", "password = \"inline-secret\"");
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": with_inline_secret })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        test.runtime.applied_config().storage.clickhouse.password,
        "inline-secret"
    );
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_toml.contains("inline-secret"));

    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('settings.export', 'settings.import')",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    assert!(audit >= 4);
    let import_audits: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT result, object_id FROM audit_log WHERE action = 'settings.import' AND result = 'success'",
    )
    .fetch_all(test.store.pool())
    .await
    .unwrap();
    assert!(!import_audits.is_empty());
    assert!(
        import_audits
            .iter()
            .all(|(result, object_id)| result == "success" && object_id.is_none()),
        "{import_audits:?}"
    );
}

#[tokio::test]
async fn hot_apply_updates_syslog_sender_and_pcap_settings() {
    let test = test_app("hot", true).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    // Attach PCAP runtime settings to exercise the retention hot path.
    let pcap = sentinel::pcap::PcapRuntimeSettings::from_config(&test.config);
    test.runtime.attach_pcap_settings(Some(pcap.clone()));

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "syslog_enabled": true,
            "syslog_host": "127.0.0.1",
            "syslog_port": 9,
            "syslog_protocol": "udp",
            "pcap_retention_days": 12,
            "pcap_ring_budget_bytes": 17179869184_u64,
            "pcap_flows_dir": test.root.path.join("pcap").join("flows2").display().to_string()
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let applied = body["applied_runtime"].as_array().unwrap();
    assert!(applied.iter().any(|key| key == "syslog.enabled"));
    assert!(applied.iter().any(|key| key == "pcap.retention_days"));
    assert!(applied.iter().any(|key| key == "pcap.ring_budget_bytes"));
    let needs_restart = body["needs_restart"].as_array().unwrap();
    assert!(needs_restart.iter().any(|key| key == "pcap.flows_dir"));
    assert!(test.runtime.current_syslog_sender().is_some());
    let retention = pcap.retention.read().unwrap().clone();
    assert_eq!(retention.retention_days, 12);
    assert_eq!(retention.ring_budget_bytes, 17_179_869_184);
    assert_eq!(
        retention.flows_dir,
        test.root.path.join("pcap").join("flows")
    );

    // Disabling syslog on apply stops the sender without a restart.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "syslog_enabled": false })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(test.runtime.current_syslog_sender().is_none());

    test.runtime
        .shutdown_syslog(std::time::Duration::from_secs(1))
        .await;
}

#[tokio::test]
async fn open_mode_allows_anonymous_settings_writes() {
    let test = test_app_mode("open", false).await;
    let request = json_request(
        "PATCH",
        "/api/v1/settings",
        serde_json::json!({ "syslog_host": "127.0.0.7" }),
    );
    let response = test.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = test
        .app
        .clone()
        .oneshot(post("/api/v1/settings/apply"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_apply_contract(&body_json(response).await);
    let actors: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT actor_id FROM audit_log WHERE action IN ('settings.update', 'settings.apply')",
    )
    .fetch_all(test.store.pool())
    .await
    .unwrap();
    assert!(!actors.is_empty());
    assert!(actors.iter().all(Option::is_none));
}

#[tokio::test]
async fn audit_failures_cover_syslog_409_and_bad_bodies() {
    let test = test_app("auditfail", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/syslog/test",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    for (method, uri) in [
        ("PATCH", "/api/v1/settings"),
        ("POST", "/api/v1/settings/import"),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{not json"))
            .unwrap();
        let response = test
            .app
            .clone()
            .oneshot(with_cookie(request, &admin, Some(&csrf)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method} {uri}");
    }
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/apply?regenerate=maybe",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    for action in [
        "settings.syslog_test",
        "settings.update",
        "settings.import",
        "settings.apply",
    ] {
        let failures: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log WHERE action = ? AND result = 'failure'",
        )
        .bind(action)
        .fetch_one(test.store.pool())
        .await
        .unwrap();
        assert!(failures >= 1, "missing failure audit for {action}");
    }
}

#[tokio::test]
async fn pending_secret_value_updates_are_not_exposed_and_apply_clears_them() {
    let test = test_app("draftsecret", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "storage_clickhouse_password": "secret-old" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_apply_contract(&body_json(response).await);
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 1);
    assert_eq!(body["last_apply"]["status"], "applied");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "storage_clickhouse_password": "secret-new" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let raw = String::from_utf8(raw.to_vec()).unwrap();
    assert!(!raw.contains("secret-new"));
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_settings_contract(&body);
    // Pending changes are internal; the last apply record is unchanged and
    // no diff/draft fields are exposed.
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 1);
    assert_eq!(body["last_apply"]["status"], "applied");
    let secret_file = test
        .root
        .path
        .join("data/secrets/active/storage-clickhouse-password");
    assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "secret-old");

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_apply_contract(&body_json(response).await);
    assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "secret-new");
    let diff: Option<String> =
        sqlx::query_scalar("SELECT diff FROM config_versions WHERE version = 2")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(
        diff.unwrap_or_default()
            .contains("# secret storage.clickhouse.password: updated (***)")
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains("secret-new"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 2);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "applied");
}

#[tokio::test]
async fn partial_secret_commit_failure_preserves_previous_state() {
    let test = test_app("partial", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let export = body_json(response).await;
    let base_toml = export["config_toml"].as_str().unwrap().to_owned();
    let rule_key = "rules.sources.et/open.auth_key";
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": base_toml,
            "secrets": {
                "storage.clickhouse.password": "old-pass",
                "rules.sources.et/open.auth_key": "old-key"
            }
        })),
    )
    .await;
    let status = response.status();
    let body_text = body_json(response).await.to_string();
    assert_eq!(status, StatusCode::OK, "{body_text}");
    let active = test.root.path.join("data/secrets/active");
    let pass_file = active.join(SecretStore::file_name(SECRET_CLICKHOUSE_PASSWORD));
    let rule_file = active.join(SecretStore::file_name(rule_key));
    assert_eq!(std::fs::read_to_string(&pass_file).unwrap(), "old-pass");
    assert_eq!(std::fs::read_to_string(&rule_file).unwrap(), "old-key");

    // Replace the second active secret with a directory so preflight/compat
    // backup for that file fails during the next import.
    std::fs::remove_file(&rule_file).unwrap();
    std::fs::create_dir(&rule_file).unwrap();
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": base_toml,
            "secrets": {
                "storage.clickhouse.password": "new-pass",
                "rules.sources.et/open.auth_key": "new-key"
            }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "apply_failed");
    assert_eq!(
        body["error"]["message"],
        "configuration apply failed; previous version preserved"
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let view = body_json(response).await;
    assert_settings_contract(&view);
    assert_eq!(view["applied_version"], 1);
    assert_eq!(view["last_apply"]["version"], 2);
    assert_eq!(view["last_apply"]["status"], "rejected");
    assert!(!view.to_string().contains("new-pass"));
    assert_eq!(std::fs::read_to_string(&pass_file).unwrap(), "old-pass");
    assert_eq!(
        test.runtime.applied_config().storage.clickhouse.password,
        "old-pass"
    );
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired_toml.contains("new-pass"));
    let pending_files: Vec<_> = std::fs::read_dir(test.root.path.join("data/secrets/pending"))
        .unwrap()
        .flatten()
        .filter(|entry| entry.path().is_file())
        .collect();
    assert!(
        pending_files.is_empty(),
        "pending secrets leaked: {pending_files:?}"
    );
    let versions: Vec<(i64, String)> =
        sqlx::query_as("SELECT version, status FROM config_versions ORDER BY version")
            .fetch_all(test.store.pool())
            .await
            .unwrap();
    assert_eq!(
        versions,
        vec![(1, "applied".to_owned()), (2, "rejected".to_owned())]
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&pass_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&active).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[tokio::test]
async fn db_failure_restores_files_secrets_and_desired_state() {
    let test = test_app("dbfail", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "syslog_host": "127.0.0.2",
            "storage_clickhouse_password": "db-old-pass"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let syslog_file = test.root.path.join("data/generated/syslog.json");
    let syslog_before = std::fs::read_to_string(&syslog_file).unwrap();
    let suricata_file = test.root.path.join("run/suricata.yaml");
    let suricata_before = std::fs::read_to_string(&suricata_file).unwrap();
    let secret_file = test
        .root
        .path
        .join("data/secrets/active/storage-clickhouse-password");

    sqlx::query(
        "CREATE TRIGGER block_applied BEFORE INSERT ON config_versions \
         WHEN NEW.status = 'applied' AND NEW.version = 2 \
         BEGIN SELECT RAISE(ABORT, 'simulated db failure'); END",
    )
    .execute(test.store.pool())
    .await
    .unwrap();
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "syslog_host": "127.0.0.3",
            "storage_clickhouse_password": "db-new-pass"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "apply_failed");
    assert_eq!(
        body["error"]["message"],
        "configuration apply failed; previous version preserved"
    );

    assert_eq!(
        std::fs::read_to_string(&secret_file).unwrap(),
        "db-old-pass"
    );
    assert_eq!(
        std::fs::read_to_string(&syslog_file).unwrap(),
        syslog_before
    );
    assert_eq!(
        std::fs::read_to_string(&suricata_file).unwrap(),
        suricata_before
    );
    {
        use std::os::unix::fs::PermissionsExt;
        for file in [&secret_file, &syslog_file, &suricata_file] {
            assert_eq!(
                std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600,
                "{}",
                file.display()
            );
        }
        for dir in [
            test.root.path.join("data/generated"),
            test.root.path.join("run"),
        ] {
            assert!(
                !std::fs::read_dir(&dir)
                    .unwrap()
                    .flatten()
                    .any(|entry| { entry.file_name().to_string_lossy().starts_with('.') })
            );
        }
    }
    assert_eq!(test.runtime.applied_config().syslog.host, "127.0.0.2");
    assert_eq!(
        test.runtime.applied_config().storage.clickhouse.password,
        "db-old-pass"
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["syslog_host"], "127.0.0.2");
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "rejected");
    assert_eq!(
        body["last_apply"]["message"],
        "cannot record configuration version"
    );
    assert_eq!(body["storage_clickhouse_password"], "***");
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(desired_toml.contains("127.0.0.2"));
    assert!(!desired_toml.contains("127.0.0.3"));
    let versions: Vec<(i64, String, Option<String>)> = sqlx::query_as(
        "SELECT version, status, status_message FROM config_versions ORDER BY version",
    )
    .fetch_all(test.store.pool())
    .await
    .unwrap();
    assert_eq!(versions[0].0, 1);
    assert_eq!(versions[0].1, "applied");
    assert_eq!(versions[1].0, 2);
    assert_eq!(versions[1].1, "rejected");
    assert_eq!(
        versions[1].2.as_deref(),
        Some("cannot record configuration version")
    );
    let pending: Vec<_> = std::fs::read_dir(test.root.path.join("data/secrets/pending"))
        .unwrap()
        .flatten()
        .filter(|entry| entry.path().is_file())
        .collect();
    assert!(pending.is_empty());
}

#[tokio::test]
async fn legacy_config_versions_rows_feed_last_apply_without_exposing_history() {
    let test = test_app("legacy", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    sqlx::query(
        "INSERT INTO config_versions \
         (id, version, diff, status, actor_id, created_at, updated_at) \
         VALUES ('legacy-row', 1, ?, 'applied', NULL, \
                 '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')",
    )
    .bind(
        "--- applied\n+++ desired\n-url = \"https://legacy-user:legacy-pass@example.test/feed.rules?auth_key=legacy-key&format=rules\"\n+url = \"https://example.test/feed.rules\"\n",
    )
    .execute(test.store.pool())
    .await
    .unwrap();

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains("legacy-user"), "{raw}");
    assert!(!raw.contains("legacy-pass"), "{raw}");
    assert!(!raw.contains("legacy-key"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    let last = &body["last_apply"];
    assert_eq!(last["version"], 1);
    assert_eq!(last["status"], "applied");
    assert!(last["message"].is_null());
    assert_eq!(last["files"], serde_json::json!([]));
    assert_eq!(last["at"], "2026-01-01T00:00:00.000Z");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "GET",
        "/api/v1/settings/versions",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/rollback",
        Some(serde_json::json!({ "version": 1 })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let export = body_json(response).await;
    assert!(export.get("version").is_none(), "{export}");
    assert!(
        export["config_toml"].as_str().unwrap().contains("sensor")
            || export["config_toml"].as_str().is_some(),
        "{export}"
    );
}

#[tokio::test]
async fn get_and_export_are_read_only_before_first_mutation() {
    let test = test_app("readonly", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM settings_desired")
        .fetch_one(test.store.pool())
        .await
        .unwrap();
    assert_eq!(count, 0, "GET/export must not initialise settings_desired");
    assert!(!test.root.path.join("data/secrets").exists());
}

#[tokio::test]
async fn import_rejects_bootstrap_keys_and_symlink_targets() {
    let test = test_app("bootstrap", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let base_toml = body_json(response).await["config_toml"]
        .as_str()
        .unwrap()
        .to_owned();

    for (from, to, field) in [
        (
            "bind = \"127.0.0.1:8080\"".to_owned(),
            "bind = \"0.0.0.0:18080\"".to_owned(),
            "server.bind",
        ),
        (
            format!("run_dir = \"{}\"", test.root.path.join("run").display()),
            format!("run_dir = \"{}\"", test.root.path.join("evil").display()),
            "paths.run_dir",
        ),
        (
            "binary = \"/usr/bin/suricata\"".to_owned(),
            "binary = \"/bin/true\"".to_owned(),
            "suricata.binary",
        ),
    ] {
        assert!(base_toml.contains(&from), "missing {from}");
        let toml = base_toml.replace(&from, &to);
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "POST",
            "/api/v1/settings/import",
            Some(serde_json::json!({ "config_toml": toml })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], field);
    }

    // A symlink at a generated target is refused without following or
    // overwriting the outside file.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "syslog_host": "127.0.0.2" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let suricata = test.root.path.join("run/suricata.yaml");
    let outside = test.root.path.join("outside.txt");
    std::fs::write(&outside, "outside-content").unwrap();
    std::fs::remove_file(&suricata).unwrap();
    std::os::unix::fs::symlink(&outside, &suricata).unwrap();
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "syslog_host": "127.0.0.3" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "apply_failed");
    let message = body["error"]["message"].as_str().unwrap().to_owned();
    assert!(!message.contains("outside"), "{message}");
    assert_eq!(
        std::fs::read_to_string(&outside).unwrap(),
        "outside-content"
    );
    assert!(
        std::fs::symlink_metadata(&suricata)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(body_json(response).await["syslog_host"], "127.0.0.2");
}

#[tokio::test]
async fn import_masks_preserve_clear_and_never_store_asterisks() {
    let test = test_app("masks", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let base_toml = body_json(response).await["config_toml"]
        .as_str()
        .unwrap()
        .to_owned();
    let rule_key = "rules.sources.et/open.auth_key";
    let pass_key = SECRET_CLICKHOUSE_PASSWORD;
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": base_toml,
            "secrets": { pass_key: "mask-pass", rule_key: "mask-key" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let active = test.root.path.join("data/secrets/active");
    let pass_file = active.join(SecretStore::file_name(pass_key));
    let rule_file = active.join(SecretStore::file_name(rule_key));
    assert_eq!(std::fs::read_to_string(&pass_file).unwrap(), "mask-pass");
    assert_eq!(std::fs::read_to_string(&rule_file).unwrap(), "mask-key");

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let export = body_json(response).await;
    let export_toml = export["config_toml"].as_str().unwrap().to_owned();
    assert!(export_toml.contains("password = \"***\""), "{export_toml}");
    assert!(!export_toml.contains("mask-pass"));

    // Inline "***" plus omitted secrets keeps both values.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": export_toml })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(std::fs::read_to_string(&pass_file).unwrap(), "mask-pass");
    assert_eq!(
        test.runtime.applied_config().storage.clickhouse.password,
        "mask-pass"
    );
    let with_auth_mask = export_toml.replace(
        "name = \"et/open\"",
        "name = \"et/open\"\nauth_key = \"***\"",
    );
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": with_auth_mask })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(std::fs::read_to_string(&rule_file).unwrap(), "mask-key");
    assert!(
        test.runtime
            .applied_config()
            .rules
            .sources
            .iter()
            .find(|source| source.name == "et/open")
            .unwrap()
            .auth_key
            .as_deref()
            == Some("mask-key")
    );

    // request.secrets "***" keeps the values as well.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": base_toml,
            "secrets": { pass_key: "***", rule_key: "***" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(std::fs::read_to_string(&pass_file).unwrap(), "mask-pass");
    assert_eq!(std::fs::read_to_string(&rule_file).unwrap(), "mask-key");
    assert!(!std::fs::read_to_string(&pass_file).unwrap().contains("***"));
    assert!(!std::fs::read_to_string(&rule_file).unwrap().contains("***"));

    // Explicit empty strings clear the configured values and remove files.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": export_toml,
            "secrets": { pass_key: "", rule_key: "" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!pass_file.exists());
    assert!(!rule_file.exists());
    assert_eq!(
        test.runtime.applied_config().storage.clickhouse.password,
        ""
    );
    assert!(
        test.runtime
            .applied_config()
            .rules
            .sources
            .iter()
            .find(|source| source.name == "et/open")
            .unwrap()
            .auth_key
            .is_none()
    );

    // Inline empty strings in TOML also clear configured values.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": base_toml,
            "secrets": { pass_key: "inline-clear-pass", rule_key: "inline-clear-key" }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        std::fs::read_to_string(&pass_file).unwrap(),
        "inline-clear-pass"
    );
    let inline_clear =
        export_toml.replace("name = \"et/open\"", "name = \"et/open\"\nauth_key = \"\"");
    let inline_clear = inline_clear.replace("password = \"***\"", "password = \"\"");
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": inline_clear })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!pass_file.exists());
    assert!(!rule_file.exists());
    assert_eq!(
        test.runtime.applied_config().storage.clickhouse.password,
        ""
    );
}

#[tokio::test]
async fn import_rejects_url_credentials_and_source_collisions() {
    let test = test_app("urls", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let base_toml = body_json(response).await["config_toml"]
        .as_str()
        .unwrap()
        .to_owned();
    let original_url = "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz";
    assert!(base_toml.contains(original_url));
    let bad_url = base_toml.replace(
        original_url,
        "https://user:secretpw@example.test/feed.rules?auth_key=leak",
    );
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": bad_url })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let raw = body_json(response).await.to_string();
    assert!(!raw.contains("secretpw"), "{raw}");
    assert!(!raw.contains("leak"), "{raw}");

    let colliding_names = base_toml
        .replace("name = \"et/open\"", "name = \"et.open\"")
        .replace("name = \"abuse.ch/sslbl-cert\"", "name = \"et-open\"");
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": colliding_names })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "rules.sources");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": base_toml,
            "secrets": {
                "rules.sources.et.open.auth_key": "a",
                "rules.sources.et-open.auth_key": "b"
            }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "secrets");

    // Benign query parameters are preserved; legacy stored snapshots with
    // credential URLs are sanitized on read, diff, version and export.
    let benign_url =
        base_toml.replace(original_url, "https://example.test/feed.rules?format=rules");
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": benign_url })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(desired_toml.contains("https://example.test/feed.rules?format=rules"));

    let raw_legacy = desired_toml.replace(
        "https://example.test/feed.rules?format=rules",
        "https://user:legacypw@example.test/feed.rules?auth_key=legacy-leak",
    );
    sqlx::query("UPDATE settings_desired SET config_toml = ? WHERE id = 1")
        .bind(&raw_legacy)
        .execute(test.store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE config_versions SET config_toml = ? WHERE version = 1")
        .bind(&raw_legacy)
        .execute(test.store.pool())
        .await
        .unwrap();
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = body_json(response).await.to_string();
    assert!(
        !raw.contains("legacypw") && !raw.contains("legacy-leak"),
        "{raw}"
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = body_json(response).await.to_string();
    assert!(
        !raw.contains("legacypw") && !raw.contains("legacy-leak"),
        "{raw}"
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let raw = body_json(response).await.to_string();
    assert!(
        !raw.contains("legacypw") && !raw.contains("legacy-leak"),
        "{raw}"
    );
}

#[tokio::test]
async fn input_bounds_and_parse_errors_are_summarized() {
    let test = test_app("bounds", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    for (payload, field) in [
        (
            serde_json::json!({ "syslog_queue_capacity": 1_000_001u64 }),
            "syslog.queue_capacity",
        ),
        (
            serde_json::json!({ "syslog_timeout_ms": 300_001u64 }),
            "syslog.timeout_ms",
        ),
        (
            serde_json::json!({ "ingest_accept_uids": vec![0u32; 1025] }),
            "ingest.accept_uids",
        ),
    ] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "PATCH",
            "/api/v1/settings",
            Some(payload),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], field);
    }

    let huge = "x".repeat(300 * 1024);
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": huge })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"]["field"], "config_toml");

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let base_toml = body_json(response).await["config_toml"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": base_toml,
            "secrets": { SECRET_CLICKHOUSE_PASSWORD: "x".repeat(5000) }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"]["field"], "secrets");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": "[storage.clickhouse]\npassword = \"leaky-secret\"\nport = \"\n"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "config_toml");
    let raw = body.to_string();
    assert!(!raw.contains("leaky-secret"), "{raw}");
    assert!(raw.contains("config_toml is not valid TOML"), "{raw}");
}

#[tokio::test]
async fn later_apply_keeps_stored_secret_values() {
    let test = test_app("secret-keep", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    for (host, with_secret) in [("127.0.0.2", true), ("127.0.0.3", false)] {
        let mut payload = serde_json::json!({ "syslog_host": host });
        if with_secret {
            payload["storage_clickhouse_password"] = serde_json::json!("keep-secret");
        }
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "PATCH",
            "/api/v1/settings",
            Some(payload),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response =
            admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_apply_contract(&body_json(response).await);
    }
    assert_eq!(
        test.runtime.applied_config().storage.clickhouse.password,
        "keep-secret"
    );
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains("keep-secret"), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 2);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "applied");
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let raw = response_text(response).await;
    assert!(!raw.contains("keep-secret"), "{raw}");
    let export: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(export.get("version").is_none(), "{export}");
    let export_toml: toml::Table = toml::from_str(export["config_toml"].as_str().unwrap()).unwrap();
    assert_eq!(
        export_toml["storage"]["clickhouse"]["password"].as_str(),
        Some("***")
    );
}

#[tokio::test]
async fn pending_secret_write_failure_leaves_no_orphan_files() {
    let test = test_app("pendingfail", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let pending_key = SecretStore::file_name(SECRET_CLICKHOUSE_PASSWORD);
    let pending_dir = test.root.path.join("data/secrets/pending");
    std::fs::create_dir_all(pending_dir.join(&pending_key)).unwrap();
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "storage_clickhouse_password": "orphan-candidate" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !pending_dir
            .join(format!("{pending_key}.tmp-placeholder"))
            .exists()
    );
    assert!(
        !std::fs::read_dir(&pending_dir)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().starts_with('.'))
    );
    let desired_keys: String =
        sqlx::query_scalar("SELECT secret_keys FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert_eq!(desired_keys, "[]");
    assert!(!test.root.path.join("data/secrets/active").exists());

    // Same failure during import (two actions: first writes a pending file,
    // second hits a directory and rolls the first one back).
    std::fs::remove_dir_all(pending_dir.join(&pending_key)).unwrap();
    let rule_key = "rules.sources.et/open.auth_key";
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    let base_toml = body_json(response).await["config_toml"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::remove_dir_all(&pending_dir).unwrap();
    std::fs::create_dir_all(pending_dir.join(&pending_key)).unwrap();
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({
            "config_toml": base_toml,
            "secrets": {
                "storage.clickhouse.password": "orphan-import",
                rule_key: "orphan-rule"
            }
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let regular: Vec<_> = std::fs::read_dir(&pending_dir)
        .unwrap()
        .flatten()
        .filter(|entry| entry.path().is_file())
        .collect();
    assert!(regular.is_empty(), "orphan pending files: {regular:?}");
}

#[tokio::test]
async fn initialize_for_serve_uses_applied_config_and_active_secrets() {
    let test = test_app("restart", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "syslog_host": "10.9.8.7",
            "storage_clickhouse_url": "http://127.0.0.1:18123",
            "storage_clickhouse_password": "restart-secret"
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);

    // A draft made after apply must not be used on restart (only the applied
    // version and active secrets are loaded).
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "syslog_host": "10.9.8.99" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let effective = sentinel::settings::initialize_for_serve(test.store.pool(), &test.config)
        .await
        .unwrap();
    assert_eq!(effective.syslog.host, "10.9.8.7");
    assert_eq!(effective.storage.clickhouse.url, "http://127.0.0.1:18123");
    assert_eq!(effective.storage.clickhouse.password, "restart-secret");
}

fn encode_varint(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn write_rowbinary_string(value: &str, out: &mut Vec<u8>) {
    encode_varint(value.len(), out);
    out.extend_from_slice(value.as_bytes());
}

fn pcap_row_binary(path: &str) -> Vec<u8> {
    let micros = 1_700_000_000_000_000i64;
    let mut out = Vec::new();
    let names = [
        "ts",
        "sensor_id",
        "flow_id",
        "signature_id",
        "path",
        "size",
        "sha256",
        "first_pkt_ts",
        "last_pkt_ts",
        "packets",
        "truncated",
    ];
    let types = [
        "DateTime64(6)",
        "String",
        "UInt64",
        "UInt32",
        "String",
        "UInt64",
        "String",
        "DateTime64(6)",
        "DateTime64(6)",
        "UInt32",
        "UInt8",
    ];
    encode_varint(names.len(), &mut out);
    for name in names {
        write_rowbinary_string(name, &mut out);
    }
    for kind in types {
        write_rowbinary_string(kind, &mut out);
    }
    out.extend_from_slice(&micros.to_le_bytes());
    write_rowbinary_string("sensor-test", &mut out);
    out.extend_from_slice(&7u64.to_le_bytes());
    out.extend_from_slice(&9001u32.to_le_bytes());
    write_rowbinary_string(path, &mut out);
    out.extend_from_slice(&4u64.to_le_bytes());
    write_rowbinary_string(&"a".repeat(64), &mut out);
    out.extend_from_slice(&micros.to_le_bytes());
    out.extend_from_slice(&micros.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.push(0);
    out
}

async fn fake_clickhouse() -> (
    String,
    Arc<std::sync::RwLock<String>>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let row_path = Arc::new(std::sync::RwLock::new(String::new()));
    let shared = Arc::clone(&row_path);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let row_path = Arc::clone(&shared);
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let read = match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => read,
                    };
                    buffer.extend_from_slice(&chunk[..read]);
                    if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&buffer[..pos]).to_ascii_lowercase();
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                line.strip_prefix("content-length:")
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if buffer.len() >= pos + 4 + length {
                            break;
                        }
                    }
                }
                let path = row_path.read().unwrap().clone();
                let body = pcap_row_binary(&path);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), row_path, handle)
}

#[tokio::test]
async fn pcap_api_keeps_runtime_flows_dir_until_restart() {
    let (clickhouse_url, row_path, server) = fake_clickhouse().await;
    let test = test_app_with_clickhouse("pcapflows", false, Some(clickhouse_url)).await;
    let old_flows = test.root.path.join("pcap").join("flows");
    let stored = old_flows.join("2026/01/01/7.pcap.zst");
    std::fs::create_dir_all(stored.parent().unwrap()).unwrap();
    std::fs::write(&stored, b"pcap-data").unwrap();
    *row_path.write().unwrap() = stored.display().to_string();

    let (admin, csrf) = login(&test.app, "admin1").await;
    let new_flows = test.root.path.join("pcap").join("flows2");
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "pcap_flows_dir": new_flows.display().to_string()
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert!(
        body["needs_restart"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == "pcap.flows_dir")
    );
    assert_eq!(test.runtime.applied_config().pcap.flows_dir, new_flows);
    assert_eq!(test.runtime.pcap_flows_dir(), old_flows);

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/pcap", None).await;
    let status = response.status();
    let body = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"][0]["path"], "2026/01/01/7.pcap.zst");
    assert_eq!(body["items"][0]["flow_id"], "7");

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/pcap/7", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 64)
        .await
        .unwrap();
    assert_eq!(&bytes[..], b"pcap-data");
    server.abort();
}

#[tokio::test]
async fn legacy_literal_auth_key_in_versions_diff_and_export_is_redacted_when_active() {
    let test = test_app("legacy-redact", true).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let legacy_key = "legacy-literal-feed-key";
    let unmatched_key = "unmatched-literal-key";
    let version1_toml = format!(
        "[[rules.sources]]\n\
         name = \"legacy-feed\"\n\
         url = \"https://example.test/{legacy_key}/feed.rules\"\n\
         enabled = true\n\
         format = \"rules\"\n\n\
         [[rules.sources]]\n\
         name = \"template-feed\"\n\
         url = \"https://example.test/{{auth_key}}/feed.rules\"\n\
         enabled = true\n\
         format = \"rules\"\n"
    );
    let version1_diff = format!(
        "--- applied\n+++ desired\n\
         -rules.sources[0].url = \"https://example.test/{legacy_key}/feed.rules\"\n\
         +rules.sources[0].url = \"https://example.test/{{auth_key}}/feed.rules\"\n"
    );
    let version2_toml = format!(
        "[[rules.sources]]\n\
         name = \"unmatched-feed\"\n\
         url = \"https://example.test/{unmatched_key}/feed.rules\"\n\
         enabled = true\n\
         format = \"rules\"\n"
    );
    let version2_diff = format!(
        "--- applied\n+++ desired\n\
         -rules.sources[0].url = \"https://example.test/{unmatched_key}/feed.rules\"\n"
    );
    for (id, version, status, toml, diff, keys) in [
        (
            "cfg-legacy",
            1,
            "applied",
            version1_toml.as_str(),
            version1_diff.as_str(),
            serde_json::json!(["rules.sources.legacy-feed.auth_key"]).to_string(),
        ),
        (
            "cfg-unmatched",
            2,
            "rejected",
            version2_toml.as_str(),
            version2_diff.as_str(),
            "[]".to_owned(),
        ),
    ] {
        sqlx::query(
            "INSERT INTO config_versions \
             (id, version, diff, status, created_at, updated_at, config_toml, \
              secret_keys, status_message, files, source_version) \
             VALUES (?, ?, ?, ?, '2026-12-16T00:00:00.000Z', '2026-12-16T00:00:00.000Z', \
                     ?, ?, 'legacy test row', '[]', NULL)",
        )
        .bind(id)
        .bind(version)
        .bind(diff)
        .bind(status)
        .bind(toml)
        .bind(keys)
        .execute(test.store.pool())
        .await
        .unwrap();
    }
    let secret_key = "rules.sources.legacy-feed.auth_key";
    let secrets = SecretStore::for_config(&test.config);
    secrets.set_pending(secret_key, Some(legacy_key)).unwrap();
    let commit = secrets.commit(&[], &[secret_key.to_owned()]).unwrap();
    commit.disarm();
    secrets.discard_pending();

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains(legacy_key), "{raw}");
    assert!(!raw.contains(unmatched_key), "{raw}");
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    // The latest row is the rejected version 2, but no hidden diff/snapshot
    // fields leak through the settings summary.
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "rejected");
    assert_eq!(body["last_apply"]["message"], "legacy test row");
    assert_eq!(body["last_apply"]["files"], serde_json::json!([]));

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let raw = response_text(response).await;
    assert!(!raw.contains(legacy_key), "{raw}");
    let export: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(export.get("version").is_none(), "{export}");
    let export_toml = export["config_toml"].as_str().unwrap();
    assert!(
        export_toml.contains("https://example.test/***/feed.rules"),
        "{export_toml}"
    );
    assert!(
        export_toml.contains("https://example.test/{auth_key}/feed.rules"),
        "{export_toml}"
    );

    // Internal version history still stores the rows, but the removed
    // version/rollback endpoints refuse to expose them.
    for (method, uri) in [
        ("GET", "/api/v1/settings/versions"),
        ("GET", "/api/v1/settings/versions/1"),
        ("GET", "/api/v1/settings/versions/2"),
    ] {
        let response = admin_call(&test, &admin, &csrf, method, uri, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {uri}");
    }
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM config_versions")
        .fetch_one(test.store.pool())
        .await
        .unwrap();
    assert_eq!(stored, 2);
}

#[tokio::test]
async fn short_or_common_secrets_keep_settings_toml_valid_and_only_mask_source_url_path_query() {
    let et_url = "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz";
    let template_url = "https://example.test/v2/files/exports/{auth_key}/feed.rules";
    for secret in ["rules", "sentinel", "a", "*"] {
        let masked_legacy = match secret {
            "rules" => "https://example.test/***/feed.***?format=***",
            "sentinel" => "https://example.test/***/feed.rules?format=rules",
            "a" => "https://example.test/***/feed.rules?form***t=rules",
            "*" => "https://example.test/***/feed.rules?format=rules",
            other => panic!("unexpected secret {other}"),
        };
        for kind in ["clickhouse", "auth_key"] {
            let tag = format!("short-redact-{kind}-{}", secret.replace('*', "star"));
            let root = TempRoot::new(&tag);
            let mut config = test_config(&root);
            config.auth.require_auth = true;
            config.rules.sources = vec![
                RuleSourceConfig {
                    name: "et/open".to_owned(),
                    url: et_url.to_owned(),
                    auth_key: None,
                    enabled: true,
                    format: RuleSourceFormat::TarGz,
                },
                RuleSourceConfig {
                    name: "legacy-feed".to_owned(),
                    url: format!("https://example.test/{secret}/feed.rules?format=rules"),
                    auth_key: (kind == "auth_key").then(|| secret.to_owned()),
                    enabled: true,
                    format: RuleSourceFormat::Rules,
                },
                RuleSourceConfig {
                    name: "template-feed".to_owned(),
                    url: template_url.to_owned(),
                    auth_key: Some("v2".to_owned()),
                    enabled: true,
                    format: RuleSourceFormat::Rules,
                },
            ];
            if kind == "clickhouse" {
                config.storage.clickhouse.password = secret.to_owned();
            }
            let test = test_app_with_config(root, config).await;
            let (admin, csrf) = login(&test.app, "admin1").await;
            let response =
                admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
            assert_eq!(response.status(), StatusCode::OK, "{kind}/{secret}");
            let raw = response_text(response).await;
            let unmasked = format!("https://example.test/{secret}/feed.rules?format=rules");
            assert!(!raw.contains(&unmasked), "{kind}/{secret}: {raw}");
            let expected_legacy = if kind == "auth_key" {
                masked_legacy
            } else {
                unmasked.as_str()
            };

            let check_toml = |label: &str, toml: &str| {
                let parsed: toml::Table = toml::from_str(toml).unwrap_or_else(|err| {
                    panic!("{kind}/{secret} {label} is invalid TOML: {err}\n{toml}")
                });
                toml::from_str::<Config>(toml).unwrap_or_else(|err| {
                    panic!("{kind}/{secret} {label} is not a valid Config: {err}\n{toml}")
                });
                assert!(
                    parsed.contains_key("rules"),
                    "{kind}/{secret} {label}: {toml}"
                );
                assert!(
                    toml.contains("[[rules.sources]]"),
                    "{kind}/{secret} {label}: {toml}"
                );
                assert!(
                    toml.contains(et_url),
                    "{kind}/{secret} {label}: et-open URL changed: {toml}"
                );
                assert!(
                    toml.contains("/var/lib/sentinel"),
                    "{kind}/{secret} {label}: paths changed: {toml}"
                );
                assert!(
                    toml.contains(expected_legacy),
                    "{kind}/{secret} {label}: legacy URL not as expected ({expected_legacy}): {toml}"
                );
                assert!(
                    toml.contains(template_url),
                    "{kind}/{secret} {label}: template changed: {toml}"
                );
                if kind == "auth_key" {
                    assert!(
                        !toml.contains(&unmasked),
                        "{kind}/{secret} {label}: unmasked literal remains: {toml}"
                    );
                } else {
                    assert!(
                        toml.contains(&unmasked),
                        "{kind}/{secret} {label}: clickhouse password must not mask source URL: {toml}"
                    );
                }
            };

            let desired_toml: String =
                sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
                    .fetch_one(test.store.pool())
                    .await
                    .unwrap();
            check_toml("settings_desired", &desired_toml);

            let (snapshot_toml, diff): (Option<String>, String) =
                sqlx::query_as("SELECT config_toml, diff FROM config_versions WHERE version = 1")
                    .fetch_one(test.store.pool())
                    .await
                    .unwrap();
            check_toml(
                "version snapshot",
                snapshot_toml.as_deref().unwrap_or_default(),
            );
            assert!(
                !diff.contains(&unmasked),
                "{kind}/{secret} diff leaked: {diff}"
            );
            assert!(
                !diff.contains("[***]") && !diff.contains("https://***."),
                "{kind}/{secret} diff corrupted: {diff}"
            );

            let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
            assert_eq!(response.status(), StatusCode::OK, "{kind}/{secret}");
            let raw = response_text(response).await;
            assert!(!raw.contains(&unmasked), "{kind}/{secret}: {raw}");
            let raw_settings: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_settings_contract(&raw_settings);
            assert_eq!(raw_settings["last_apply"]["version"], 1);
            assert_eq!(raw_settings["last_apply"]["status"], "applied");

            let response =
                admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
            assert_eq!(response.status(), StatusCode::OK, "{kind}/{secret}");
            let export = body_json(response).await;
            let export_toml = export["config_toml"].as_str().unwrap();
            check_toml("export", export_toml);
            if kind == "clickhouse" {
                let parsed: toml::Table = toml::from_str(export_toml).unwrap();
                assert_eq!(
                    parsed["storage"]["clickhouse"]["password"].as_str(),
                    Some("***"),
                    "{secret}"
                );
            }
        }
    }
}

#[tokio::test]
async fn initialize_for_serve_seeds_desired_without_a_literal_path_key() {
    let root = TempRoot::new("init-redact");
    let mut config = test_config(&root);
    let secret = "legacy-init-secret-key";
    config.rules.sources = vec![RuleSourceConfig {
        name: "legacy".to_owned(),
        url: format!("https://example.test/{secret}/feed.rules"),
        auth_key: None,
        enabled: true,
        format: RuleSourceFormat::Rules,
    }];
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let secret_key = "rules.sources.legacy.auth_key";
    let secrets = SecretStore::for_config(&config);
    secrets.set_pending(secret_key, Some(secret)).unwrap();
    let commit = secrets.commit(&[], &[secret_key.to_owned()]).unwrap();
    commit.disarm();
    secrets.discard_pending();

    let _effective = sentinel::settings::initialize_for_serve(store.pool(), &config)
        .await
        .unwrap();
    let desired: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert!(!desired.contains(secret), "{desired}");
    assert!(
        desired.contains("https://example.test/***/feed.rules"),
        "{desired}"
    );
}

fn default_ntp_servers() -> Vec<String> {
    sentinel::config::DEFAULT_NTP_SERVERS
        .iter()
        .map(|server| (*server).to_owned())
        .collect()
}

async fn settings_audit_rows(
    store: &SqliteStore,
    action: &str,
) -> Vec<(String, serde_json::Value)> {
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT result, details FROM audit_log WHERE action = ? ORDER BY rowid")
            .bind(action)
            .fetch_all(store.pool())
            .await
            .unwrap();
    rows.into_iter()
        .map(|(result, details)| {
            let details = details
                .as_deref()
                .and_then(|raw| serde_json::from_str(raw).ok())
                .unwrap_or(serde_json::Value::Null);
            (result, details)
        })
        .collect()
}

#[tokio::test]
async fn ntp_settings_defaults_and_patch_validation() {
    let test = test_app("ntp-defaults", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["ntp_enabled"], true);
    assert_eq!(
        body["ntp_servers"],
        serde_json::json!(default_ntp_servers())
    );
    assert_settings_contract(&body);
    assert!(body["last_apply"].is_null());

    for (payload, field, needle) in [
        (
            serde_json::json!({ "ntp_servers": ["999.1.1.1"] }),
            "ntp_servers",
            "ntp.servers:",
        ),
        (
            serde_json::json!({ "ntp_servers": ["ntp.example.com", "NTP.EXAMPLE.COM"] }),
            "ntp_servers",
            "duplicate",
        ),
        (
            serde_json::json!({ "ntp_servers": [] }),
            "ntp_servers",
            "at least one server",
        ),
        (
            serde_json::json!({ "ntp_servers": [
                "a.example.com", "b.example.com", "c.example.com", "d.example.com",
                "e.example.com", "f.example.com", "g.example.com", "h.example.com",
                "i.example.com"
            ] }),
            "ntp_servers",
            "too many servers",
        ),
        (
            serde_json::json!({ "ntp_servers": ["-option"] }),
            "ntp_servers",
            "not a valid hostname or IP address",
        ),
    ] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "PATCH",
            "/api/v1/settings",
            Some(payload),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "field {field}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "invalid_argument");
        assert_eq!(body["error"]["field"], field);
        assert!(
            body["error"]["message"].as_str().unwrap().contains(needle),
            "{body}"
        );
    }

    // A large list reports only the count error, not one error per entry.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ntp_servers": vec!["-bad server"; 100] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(body["error"]["field"], "ntp_servers");
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.contains("too many servers"), "{message}");
    assert_eq!(message.matches("ntp.servers:").count(), 1, "{message}");
    assert!(!message.contains("not a valid hostname"), "{message}");
    assert!(!message.contains("duplicate"), "{message}");
    assert!(message.len() < 300, "{message}");

    // Rejected PATCHes did not create a pending change or config version.
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert!(body["last_apply"].is_null());
    assert_eq!(body["ntp_enabled"], true);
    assert_eq!(
        body["ntp_servers"],
        serde_json::json!(default_ntp_servers())
    );
    let versions: i64 = sqlx::query_scalar("SELECT count(*) FROM config_versions")
        .fetch_one(test.store.pool())
        .await
        .unwrap();
    assert_eq!(versions, 0);
    let succeeded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'settings.update' AND result = 'success'",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    assert_eq!(succeeded, 0);
    let failed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'settings.update' AND result = 'failure'",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    assert!(failed >= 1);

    // Disabling allows an empty server list; enabling again is rejected
    // against the `ntp_servers` field even when only the flag changed.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ntp_enabled": false, "ntp_servers": [] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["ntp_enabled"], false);
    assert_eq!(body["ntp_servers"], serde_json::json!([]));
    assert_settings_contract(&body);
    assert!(body["last_apply"].is_null());

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ntp_enabled": true })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "ntp_servers");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("at least one server")
    );
}

#[tokio::test]
async fn ntp_settings_patch_apply_pushes_and_records_versions_export() {
    let root = TempRoot::new("ntp-push");
    let mut config = test_config(&root);
    config.ntp.enabled = false;
    let test = test_app_with_config(root, config).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_eq!(body["ntp_enabled"], false);
    assert_eq!(
        body["ntp_servers"],
        serde_json::json!(default_ntp_servers())
    );

    let servers = vec![
        "192.0.2.10".to_owned(),
        "2001:db8::53".to_owned(),
        "ntp.example.test".to_owned(),
    ];
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "ntp_enabled": true,
            "ntp_servers": servers,
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["ntp_enabled"], true);
    assert_eq!(body["ntp_servers"], serde_json::json!(servers));
    assert_settings_contract(&body);
    assert!(body["last_apply"].is_null());
    assert!(test.backend.calls().is_empty());

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_apply_contract(&body);
    let applied_runtime = body["applied_runtime"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    assert!(applied_runtime.contains(&"ntp.enabled"), "{body}");
    assert!(applied_runtime.contains(&"ntp.servers"), "{body}");
    let needs_restart = body["needs_restart"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    assert!(
        !needs_restart.iter().any(|key| key.starts_with("ntp.")),
        "{body}"
    );
    assert_eq!(test.backend.apply_calls(), vec![(true, servers.clone())]);
    assert_eq!(test.backend.calls(), vec!["apply-ntp"]);

    // The exported TOML and internal applied snapshot carry `[ntp]`.
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let export = body_json(response).await;
    assert!(export.get("version").is_none(), "{export}");
    let export_toml = export["config_toml"].as_str().unwrap();
    assert!(export_toml.contains("[ntp]"), "{export_toml}");
    assert!(export_toml.contains("192.0.2.10"), "{export_toml}");
    assert!(export_toml.contains("2001:db8::53"), "{export_toml}");

    let snapshot: Option<String> =
        sqlx::query_scalar("SELECT config_toml FROM config_versions WHERE version = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    let snapshot = snapshot.unwrap_or_default();
    assert!(snapshot.contains("[ntp]"), "{snapshot}");
    assert!(snapshot.contains("192.0.2.10"), "{snapshot}");

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 1);
    assert_eq!(body["last_apply"]["status"], "applied");
    assert_eq!(body["ntp_servers"], serde_json::json!(servers));
}

#[tokio::test]
async fn ntp_first_apply_without_change_does_not_call_host() {
    let test = test_app("ntp-noop", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let applied_runtime = body["applied_runtime"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    assert!(!applied_runtime.iter().any(|key| key.starts_with("ntp.")));
    assert!(
        test.backend.calls().is_empty(),
        "{:?}",
        test.backend.calls()
    );
    assert!(test.backend.apply_calls().is_empty());

    // A later unrelated apply still does not touch the host NTP config.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "syslog_host": "127.0.0.2" })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        test.backend.calls().is_empty(),
        "{:?}",
        test.backend.calls()
    );
}

#[tokio::test]
async fn ntp_apply_helper_failure_rejects_version_and_restores_desired() {
    let test = test_app("ntp-failure", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ntp_servers": ["192.0.2.50"] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let view = body_json(response).await;
    assert_settings_contract(&view);
    assert!(view["last_apply"].is_null());

    test.backend.set_apply_error(ControlError::Failed(
        "ntp_no_service: systemd-timesyncd is not installed\nretry later".to_owned(),
    ));
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "host_control_failed");
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.contains("ntp_no_service"), "{message}");
    assert!(!message.contains('\n'), "{message}");
    assert_eq!(test.backend.apply_calls().len(), 1);

    let failed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'settings.apply' AND result = 'failure'",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    assert_eq!(failed, 1);

    // fail_apply restored desired state to the previous applied baseline.
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], serde_json::Value::Null);
    assert_eq!(body["last_apply"]["version"], 1);
    assert_eq!(body["last_apply"]["status"], "rejected");
    assert!(
        body["last_apply"]["message"]
            .as_str()
            .unwrap()
            .contains("ntp_no_service")
    );
    assert_eq!(
        body["ntp_servers"],
        serde_json::json!(default_ntp_servers())
    );

    // Once the host is healthy a retry with unchanged NTP does not call it.
    test.backend.clear_replies();
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_apply_contract(&body_json(response).await);
    assert_eq!(test.backend.apply_calls().len(), 1);
    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 2);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "applied");
}

#[tokio::test]
async fn ntp_import_without_section_uses_defaults() {
    let test = test_app("ntp-import", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let export = body_json(response).await;
    let exported = export["config_toml"].as_str().unwrap();
    assert!(exported.contains("[ntp]"), "{exported}");

    // Drop the entire `[ntp]` section to emulate an older exported config.
    let mut stripped = String::new();
    let mut skipping = false;
    for line in exported.lines() {
        if line.trim_start().starts_with('[') {
            skipping = line.trim() == "[ntp]";
        }
        if !skipping {
            stripped.push_str(line);
            stripped.push('\n');
        }
    }
    assert!(!stripped.contains("[ntp]"), "{stripped}");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": stripped })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_apply_contract(&body);
    // Missing NTP falls back to defaults, equal to the startup baseline, so
    // the host is not touched.
    assert!(
        test.backend.calls().is_empty(),
        "{:?}",
        test.backend.calls()
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 1);
    assert_eq!(body["last_apply"]["status"], "applied");
    assert_eq!(body["ntp_enabled"], true);
    assert_eq!(
        body["ntp_servers"],
        serde_json::json!(default_ntp_servers())
    );
    let snapshot: Option<String> =
        sqlx::query_scalar("SELECT config_toml FROM config_versions WHERE version = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(
        snapshot.unwrap_or_default().contains("[ntp]"),
        "snapshot missing [ntp]"
    );
}

#[tokio::test]
async fn system_ntp_status_reports_state_and_degrades_on_helper_error() {
    let test = test_app("sys-ntp-status", false).await;
    let (admin, _csrf) = login(&test.app, "admin1").await;
    let (viewer, viewer_csrf) = login(&test.app, "viewer1").await;

    // GET does not need CSRF.
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/system/ntp/status"), &admin, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["available"], false);
    assert_eq!(body["active"], false);
    assert_eq!(body["managed"], false);
    assert!(body["service"].is_null());

    test.backend.set_status_report(NtpStatusReport {
        service: Some("systemd-timesyncd".to_owned()),
        available: true,
        active: true,
        synchronized: Some(true),
        server: Some("ntp.aliyun.com".to_owned()),
        server_address: Some("203.0.113.1".to_owned()),
        offset_ms: Some(1.25),
        last_sync: Some("2026-12-20T00:00:00Z".to_owned()),
        managed: true,
        message: Some("synchronised".to_owned()),
    });
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/system/ntp/status"), &admin, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["service"], "systemd-timesyncd");
    assert_eq!(body["available"], true);
    assert_eq!(body["active"], true);
    assert_eq!(body["synchronized"], true);
    assert_eq!(body["server"], "ntp.aliyun.com");
    assert_eq!(body["server_address"], "203.0.113.1");
    assert_eq!(body["offset_ms"].as_f64(), Some(1.25));
    assert_eq!(body["last_sync"], "2026-12-20T00:00:00Z");
    assert_eq!(body["managed"], true);
    assert_eq!(body["message"], "synchronised");

    // A helper command failure degrades to HTTP 200 with available=false.
    test.backend.set_status_error(ControlError::Failed(
        "ntp_status_failed: boom\nline".to_owned(),
    ));
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/system/ntp/status"), &admin, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["available"], false);
    assert_eq!(body["active"], false);
    assert!(body["service"].is_null());
    assert!(body["synchronized"].is_null());
    assert!(body["server"].is_null());
    assert!(body["server_address"].is_null());
    assert!(body["offset_ms"].is_null());
    assert!(body["last_sync"].is_null());
    assert_eq!(body["managed"], false);
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("ntp_status_failed: boom"), "{message}");
    assert!(!message.contains('\n'), "{message}");

    // Unavailable also degrades to HTTP 200.
    test.backend.set_status_error(ControlError::Unavailable(
        "service control channel is not installed".to_owned(),
    ));
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/system/ntp/status"), &admin, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["available"], false);
    assert!(body["message"].as_str().unwrap().contains("not installed"));

    // Viewer and unauthenticated callers are rejected; status is not audited.
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/system/ntp/status"),
            &viewer,
            Some(&viewer_csrf),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = test
        .app
        .clone()
        .oneshot(get("/api/v1/system/ntp/status"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(test.backend.status_calls(), 4);
    assert!(
        settings_audit_rows(&test.store, "system.ntp_status")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn system_ntp_apply_pushes_current_config_and_cools_down() {
    let test = test_app("sys-ntp-apply", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let (viewer, viewer_csrf) = login(&test.app, "viewer1").await;

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/apply",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["applied"], true);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["servers"], serde_json::json!(default_ntp_servers()));
    assert_eq!(
        test.backend.apply_calls(),
        vec![(true, default_ntp_servers())]
    );
    let rows = settings_audit_rows(&test.store, "system.ntp_apply").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "success");
    assert_eq!(rows[0].1["outcome"], "applied");

    // The process-wide cooldown rejects an immediate second call.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/apply",
        None,
    )
    .await;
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
    assert_eq!(body_json(response).await["error"]["code"], "rate_limited");
    let rows = settings_audit_rows(&test.store, "system.ntp_apply").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].0, "rate_limited");
    assert_eq!(rows[1].1["outcome"], "rate_limited");
    assert_eq!(test.backend.apply_calls().len(), 1);

    // Viewer is forbidden; a cookie write without CSRF is rejected.
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(
            post("/api/v1/system/ntp/apply"),
            &viewer,
            Some(&viewer_csrf),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(post("/api/v1/system/ntp/apply"), &admin, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");

    let rows = settings_audit_rows(&test.store, "system.ntp_apply").await;
    assert_eq!(rows.len(), 2);
}

#[tokio::test]
async fn system_ntp_apply_refuses_pending_changes() {
    let test = test_app("sys-ntp-draft", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ntp_servers": ["192.0.2.70"] })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert!(body["last_apply"].is_null());

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/apply",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "conflict");
    assert_eq!(
        body["error"]["message"],
        "pending settings changes must be applied before pushing NTP configuration to the host"
    );
    assert!(test.backend.calls().is_empty());
    let rows = settings_audit_rows(&test.store, "system.ntp_apply").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "failure");
    assert_eq!(rows[0].1["outcome"], "conflict");
    assert_eq!(rows[0].1["reason"], "pending_changes");

    // The 409 did not consume the NTP cooldown: apply the changes and push.
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/apply",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["applied"], true);
    assert_eq!(body["servers"], serde_json::json!(["192.0.2.70"]));
    let rows = settings_audit_rows(&test.store, "system.ntp_apply").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].0, "success");
    assert_eq!(rows[1].1["outcome"], "applied");
}

#[tokio::test]
async fn system_ntp_apply_maps_helper_errors() {
    let root = TempRoot::new("sys-ntp-apply-errors");
    let config = test_config(&root);
    let timings = ControlTimings {
        ntp_cooldown: Duration::ZERO,
        ..ControlTimings::default()
    };
    let test = test_app_with_config_timings(root, config, timings).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    test.backend.set_apply_error(ControlError::Failed(
        "ntp_no_service: systemd-timesyncd is not installed\nretry later".to_owned(),
    ));
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/apply",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "host_control_failed");
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.contains("ntp_no_service"), "{message}");
    assert!(!message.contains('\n'), "{message}");

    test.backend.set_apply_error(ControlError::Unavailable(
        "service control channel is not installed".to_owned(),
    ));
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/apply",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(response).await["error"]["code"], "unavailable");

    test.backend.set_apply_error(ControlError::Busy);
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/apply",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(response).await["error"]["code"], "conflict");

    let rows = settings_audit_rows(&test.store, "system.ntp_apply").await;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].0, "failure");
    assert_eq!(rows[0].1["outcome"], "failed");
    assert_eq!(rows[1].1["outcome"], "unavailable");
    assert_eq!(rows[2].1["outcome"], "busy");
}

#[tokio::test]
async fn system_ntp_resync_succeeds_cools_down_and_maps_errors() {
    let test = test_app("sys-ntp-resync", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;
    let (viewer, viewer_csrf) = login(&test.app, "viewer1").await;

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/resync",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_json(response).await["resynced"], true);
    assert_eq!(test.backend.resync_calls(), 1);
    let rows = settings_audit_rows(&test.store, "system.ntp_resync").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "success");
    assert_eq!(rows[0].1["outcome"], "resynced");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/resync",
        None,
    )
    .await;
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
    assert_eq!(body_json(response).await["error"]["code"], "rate_limited");
    let rows = settings_audit_rows(&test.store, "system.ntp_resync").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].0, "rate_limited");

    let response = test
        .app
        .clone()
        .oneshot(with_cookie(
            post("/api/v1/system/ntp/resync"),
            &viewer,
            Some(&viewer_csrf),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(post("/api/v1/system/ntp/resync"), &admin, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");

    // Error mapping with a zero cooldown so each attempt reaches the helper.
    let root = TempRoot::new("sys-ntp-resync-errors");
    let config = test_config(&root);
    let timings = ControlTimings {
        ntp_cooldown: Duration::ZERO,
        ..ControlTimings::default()
    };
    let errors_app = test_app_with_config_timings(root, config, timings).await;
    let (error_admin, error_csrf) = login(&errors_app.app, "admin1").await;

    errors_app.backend.set_resync_error(ControlError::Failed(
        "ntp_resync_failed: timed out\nwaiting".to_owned(),
    ));
    let response = admin_call(
        &errors_app,
        &error_admin,
        &error_csrf,
        "POST",
        "/api/v1/system/ntp/resync",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "host_control_failed");
    let message = body["error"]["message"].as_str().unwrap();
    assert!(message.contains("ntp_resync_failed"), "{message}");
    assert!(!message.contains('\n'), "{message}");

    errors_app
        .backend
        .set_resync_error(ControlError::Unavailable(
            "service control channel is not installed".to_owned(),
        ));
    let response = admin_call(
        &errors_app,
        &error_admin,
        &error_csrf,
        "POST",
        "/api/v1/system/ntp/resync",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(response).await["error"]["code"], "unavailable");

    errors_app.backend.set_resync_error(ControlError::Busy);
    let response = admin_call(
        &errors_app,
        &error_admin,
        &error_csrf,
        "POST",
        "/api/v1/system/ntp/resync",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(response).await["error"]["code"], "conflict");

    let rows = settings_audit_rows(&errors_app.store, "system.ntp_resync").await;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].1["outcome"], "failed");
    assert_eq!(rows[1].1["outcome"], "unavailable");
    assert_eq!(rows[2].1["outcome"], "busy");
}

#[tokio::test]
async fn ntp_import_with_changed_servers_pushes_to_host() {
    let test = test_app("ntp-import-push", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let export = body_json(response).await;
    let mut table: toml::Table = toml::from_str(export["config_toml"].as_str().unwrap()).unwrap();
    let ntp = table["ntp"].as_table_mut().expect("ntp table in export");
    ntp.insert(
        "servers".to_owned(),
        toml::Value::Array(vec![toml::Value::String("192.0.2.99".to_owned())]),
    );

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": table.to_string() })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_apply_contract(&body);
    let applied_runtime = body["applied_runtime"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    assert!(applied_runtime.contains(&"ntp.servers"), "{body}");
    assert_eq!(
        test.backend.apply_calls(),
        vec![(true, vec!["192.0.2.99".to_owned()])]
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 1);
    assert_eq!(body["last_apply"]["status"], "applied");
    assert_eq!(body["ntp_servers"], serde_json::json!(["192.0.2.99"]));
}

#[tokio::test]
async fn ntp_apply_existing_applied_helper_failure_keeps_previous_version() {
    let test = test_app("ntp-host-fail-applied", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_apply_contract(&body_json(response).await);
    assert!(test.backend.apply_calls().is_empty());

    let new_servers = vec!["192.0.2.51".to_owned()];
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ntp_servers": new_servers })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    test.backend.set_apply_error(ControlError::Failed(
        "ntp_apply_failed: systemctl failed\nretry".to_owned(),
    ));
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "host_control_failed");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ntp_apply_failed")
    );
    assert_eq!(
        test.backend.apply_calls(),
        vec![(true, new_servers.clone())]
    );

    let versions: Vec<(i64, String, Option<String>)> = sqlx::query_as(
        "SELECT version, status, status_message FROM config_versions ORDER BY version",
    )
    .fetch_all(test.store.pool())
    .await
    .unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].0, 1);
    assert_eq!(versions[0].1, "applied");
    assert_eq!(versions[1].0, 2);
    assert_eq!(versions[1].1, "rejected");
    assert!(
        versions[1]
            .2
            .as_deref()
            .unwrap()
            .contains("ntp_apply_failed")
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "rejected");
    assert!(
        body["last_apply"]["message"]
            .as_str()
            .unwrap()
            .contains("ntp_apply_failed")
    );
    assert_eq!(
        body["ntp_servers"],
        serde_json::json!(default_ntp_servers())
    );
    assert_eq!(
        test.runtime.applied_config().ntp.servers,
        default_ntp_servers()
    );
    let failed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'settings.apply' AND result = 'failure'",
    )
    .fetch_one(test.store.pool())
    .await
    .unwrap();
    assert_eq!(failed, 1);
}

#[tokio::test]
async fn ntp_db_commit_failure_rolls_back_host_configuration() {
    let test = test_app("ntp-db-rollback", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(test.backend.apply_calls().is_empty());

    sqlx::query(
        "CREATE TRIGGER block_applied BEFORE INSERT ON config_versions \
         WHEN NEW.status = 'applied' AND NEW.version = 2 \
         BEGIN SELECT RAISE(ABORT, 'simulated db failure'); END",
    )
    .execute(test.store.pool())
    .await
    .unwrap();

    let new_servers = vec!["192.0.2.90".to_owned()];
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ntp_servers": new_servers })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "apply_failed");
    assert_eq!(
        body["error"]["message"],
        "configuration apply failed; previous version preserved"
    );

    let calls = test.backend.apply_calls();
    assert_eq!(
        calls,
        vec![(true, new_servers.clone()), (true, default_ntp_servers())],
        "{calls:?}"
    );

    let versions: Vec<(i64, String, Option<String>)> = sqlx::query_as(
        "SELECT version, status, status_message FROM config_versions ORDER BY version",
    )
    .fetch_all(test.store.pool())
    .await
    .unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].0, 1);
    assert_eq!(versions[0].1, "applied");
    assert_eq!(versions[1].0, 2);
    assert_eq!(versions[1].1, "rejected");
    assert_eq!(
        versions[1].2.as_deref(),
        Some("cannot record configuration version (host NTP rolled back)")
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "rejected");
    assert_eq!(
        body["last_apply"]["message"],
        "cannot record configuration version (host NTP rolled back)"
    );
    assert_eq!(
        body["ntp_servers"],
        serde_json::json!(default_ntp_servers())
    );
    assert_eq!(
        test.runtime.applied_config().ntp.servers,
        default_ntp_servers()
    );
    let desired_toml: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(desired_toml.contains("ntp.aliyun.com"), "{desired_toml}");
    assert!(!desired_toml.contains("192.0.2.90"), "{desired_toml}");
}

#[tokio::test]
async fn ntp_db_commit_failure_reports_host_rollback_failure() {
    let test = test_app("ntp-db-rollback-fail", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);

    sqlx::query(
        "CREATE TRIGGER block_applied BEFORE INSERT ON config_versions \
         WHEN NEW.status = 'applied' AND NEW.version = 2 \
         BEGIN SELECT RAISE(ABORT, 'simulated db failure'); END",
    )
    .execute(test.store.pool())
    .await
    .unwrap();

    let new_servers = vec!["192.0.2.91".to_owned()];
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ntp_servers": new_servers })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    test.backend.queue_apply_results(vec![
        Ok(()),
        Err(ControlError::Failed(
            "ntp_host_failed: cannot restore\nline".to_owned(),
        )),
    ]);
    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "apply_failed");
    assert_eq!(
        body["error"]["message"],
        "configuration apply failed; previous version preserved"
    );

    let calls = test.backend.apply_calls();
    assert_eq!(
        calls,
        vec![(true, new_servers), (true, default_ntp_servers())],
        "{calls:?}"
    );
    let versions: Vec<(i64, String, Option<String>)> = sqlx::query_as(
        "SELECT version, status, status_message FROM config_versions ORDER BY version",
    )
    .fetch_all(test.store.pool())
    .await
    .unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[1].1, "rejected");
    assert_eq!(
        versions[1].2.as_deref(),
        Some("cannot record configuration version (host NTP rollback failed)")
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    let body = body_json(response).await;
    assert_settings_contract(&body);
    assert_eq!(body["applied_version"], 1);
    assert_eq!(body["last_apply"]["version"], 2);
    assert_eq!(body["last_apply"]["status"], "rejected");
    assert_eq!(
        body["last_apply"]["message"],
        "cannot record configuration version (host NTP rollback failed)"
    );
    assert_eq!(
        body["ntp_servers"],
        serde_json::json!(default_ntp_servers())
    );
}

#[tokio::test]
async fn ntp_gate_serialises_settings_apply_and_system_apply() {
    let test = test_app("ntp-gate", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let new_servers = vec!["192.0.2.77".to_owned()];
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "ntp_servers": new_servers })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    test.backend.block_next_apply();
    let app = test.app.clone();
    let cookie = admin.clone();
    let csrf_token = csrf.clone();
    let apply_task = tokio::spawn(async move {
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/settings/apply")
            .body(Body::empty())
            .unwrap();
        app.oneshot(with_cookie(request, &cookie, Some(&csrf_token)))
            .await
            .unwrap()
    });
    tokio::time::timeout(
        Duration::from_secs(5),
        test.backend.wait_for_apply_started(),
    )
    .await
    .expect("settings apply did not reach the host NTP call");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/system/ntp/apply",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "conflict");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("another NTP operation")
    );
    let rows = settings_audit_rows(&test.store, "system.ntp_apply").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "failure");
    assert_eq!(rows[0].1["outcome"], "busy");
    assert_eq!(rows[0].1["reason"], "ntp_busy");

    test.backend.release_blocked_apply();
    let response = tokio::time::timeout(Duration::from_secs(5), apply_task)
        .await
        .expect("settings apply task hung")
        .expect("settings apply join");
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_apply_contract(&body);
    assert_eq!(test.backend.apply_calls(), vec![(true, new_servers)]);
}

#[tokio::test]
async fn behavior_settings_patch_validate_apply_and_need_restart() {
    let test = test_app("behavior-settings", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["behavior_enabled"], false);
    assert_eq!(body["behavior_interval_secs"], 300);
    assert_eq!(body["behavior_lookback_secs"], 3600);
    assert_eq!(body["behavior_cooldown_secs"], 21600);
    assert_eq!(body["behavior_query_timeout_ms"], 10000);
    assert_eq!(body["behavior_max_alerts_per_run"], 100);
    assert_eq!(body["behavior_beacon_enabled"], true);
    assert_eq!(body["behavior_beacon_min_connections"], 12);
    assert_eq!(body["behavior_beacon_max_jitter"], 0.25);
    assert_eq!(body["behavior_dns_tunnel_enabled"], true);
    assert_eq!(body["behavior_dns_tunnel_min_queries"], 20);
    assert_eq!(body["behavior_dns_tunnel_min_entropy"], 3.5);
    assert_eq!(body["behavior_mining_enabled"], true);
    assert_eq!(body["behavior_mining_min_connections"], 5);
    assert_eq!(body["behavior_discovery_scan_enabled"], true);
    assert_eq!(body["behavior_scan_min_ports"], 15);
    assert_eq!(body["behavior_scan_min_hosts"], 10);
    assert_eq!(body["behavior_scan_window_secs"], 60);
    assert_eq!(body["behavior_new_domain_enabled"], true);
    assert_eq!(body["behavior_new_asn_enabled"], true);
    assert_eq!(body["behavior_new_fingerprint_enabled"], true);
    assert_eq!(body["behavior_self_signed_enabled"], true);
    assert_eq!(body["behavior_exfil_enabled"], true);
    assert_eq!(body["behavior_exfil_min_duration_secs"], 1800);
    assert_eq!(body["behavior_exfil_min_bytes"], 104857600);
    assert_eq!(body["behavior_exfil_min_ratio"], 0.8);
    assert_eq!(body["behavior_baseline_seed_window_secs"], 86400);

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "behavior_enabled": true,
            "behavior_interval_secs": 60,
            "behavior_lookback_secs": 600,
            "behavior_cooldown_secs": 120,
            "behavior_query_timeout_ms": 2000,
            "behavior_max_alerts_per_run": 3,
            "behavior_beacon_enabled": false,
            "behavior_beacon_min_connections": 6,
            "behavior_beacon_max_jitter": 0.2,
            "behavior_dns_tunnel_enabled": false,
            "behavior_dns_tunnel_min_queries": 10,
            "behavior_dns_tunnel_min_entropy": 3.0,
            "behavior_mining_enabled": false,
            "behavior_mining_min_connections": 3,
            "behavior_discovery_scan_enabled": false,
            "behavior_scan_min_ports": 20,
            "behavior_scan_min_hosts": 5,
            "behavior_scan_window_secs": 120,
            "behavior_new_domain_enabled": false,
            "behavior_new_asn_enabled": false,
            "behavior_new_fingerprint_enabled": false,
            "behavior_self_signed_enabled": false,
            "behavior_exfil_enabled": false,
            "behavior_exfil_min_duration_secs": 900,
            "behavior_exfil_min_bytes": 2097152,
            "behavior_exfil_min_ratio": 0.7,
            "behavior_baseline_seed_window_secs": 7200
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["behavior_enabled"], true);
    assert_eq!(body["behavior_interval_secs"], 60);
    assert_eq!(body["behavior_lookback_secs"], 600);
    assert_eq!(body["behavior_scan_window_secs"], 120);
    assert_eq!(body["behavior_max_alerts_per_run"], 3);
    assert_eq!(body["behavior_beacon_max_jitter"], 0.2);
    assert_eq!(body["behavior_dns_tunnel_min_entropy"], 3.0);
    assert_eq!(body["behavior_new_domain_enabled"], false);
    assert_eq!(body["behavior_exfil_min_duration_secs"], 900);
    assert_eq!(body["behavior_exfil_min_bytes"], 2097152);
    assert_eq!(body["behavior_exfil_min_ratio"], 0.7);
    assert_eq!(body["behavior_baseline_seed_window_secs"], 7200);

    // Relationship validation carries the config field name.
    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({ "behavior_scan_window_secs": 3600 })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(body["error"]["field"], "behavior.scan_window_secs");

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "behavior_lookback_secs": 7200,
            "behavior_baseline_seed_window_secs": 3600
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(body["error"]["field"], "behavior.baseline_seed_window_secs");

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let needs_restart = body["needs_restart"].as_array().unwrap();
    assert!(
        needs_restart
            .iter()
            .any(|key| key.as_str() == Some("behavior.enabled")),
        "{needs_restart:?}"
    );
    assert!(
        needs_restart
            .iter()
            .any(|key| key.as_str() == Some("behavior.interval_secs")),
        "{needs_restart:?}"
    );
    assert!(
        !body["applied_runtime"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key.as_str().is_some_and(|key| key.starts_with("behavior."))),
        "{body}"
    );
}

#[tokio::test]
async fn anomaly_settings_patch_validate_apply_and_need_restart() {
    let test = test_app("anomaly-settings", false).await;
    let (admin, csrf) = login(&test.app, "admin1").await;

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["anomaly_enabled"], true);
    assert_eq!(body["anomaly_decode_enabled"], false);
    assert_eq!(body["anomaly_stream_enabled"], false);
    assert_eq!(body["anomaly_applayer_enabled"], true);
    assert_eq!(
        body["anomaly_ignore_events"],
        serde_json::json!([
            "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
            "DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
            "RESPONSE_HEADER_REPETITION",
            "APPLAYER_RESPONSE_HEADER_REPETITION",
            "WRONG_DIRECTION_FIRST_DATA",
            "APPLAYER_WRONG_DIRECTION_FIRST_DATA",
            "UNABLE_TO_MATCH_RESPONSE_TO_REQUEST",
            "APPLAYER_UNABLE_TO_MATCH_RESPONSE_TO_REQUEST"
        ])
    );
    assert_eq!(body["anomaly_dedupe_window_secs"], 300);
    assert_eq!(body["anomaly_max_alerts_per_minute"], 20);

    let too_many: Vec<String> = (0..257).map(|index| format!("evt-{index}")).collect();
    let too_long = "a".repeat(129);
    for (payload, expected_field) in [
        (
            serde_json::json!({ "anomaly_dedupe_window_secs": 86401 }),
            "anomaly_dedupe_window_secs",
        ),
        (
            serde_json::json!({ "anomaly_max_alerts_per_minute": 100001 }),
            "anomaly_max_alerts_per_minute",
        ),
        (
            serde_json::json!({ "anomaly_ignore_events": [""] }),
            "anomaly_ignore_events",
        ),
        (
            serde_json::json!({ "anomaly_ignore_events": [too_long] }),
            "anomaly_ignore_events",
        ),
        (
            serde_json::json!({ "anomaly_ignore_events": ["bad\nname"] }),
            "anomaly_ignore_events",
        ),
        (
            serde_json::json!({ "anomaly_ignore_events": too_many }),
            "anomaly_ignore_events",
        ),
    ] {
        let response = admin_call(
            &test,
            &admin,
            &csrf,
            "PATCH",
            "/api/v1/settings",
            Some(payload),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "invalid_argument");
        assert_eq!(body["error"]["field"], expected_field, "{body}");
    }

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "PATCH",
        "/api/v1/settings",
        Some(serde_json::json!({
            "anomaly_enabled": false,
            "anomaly_decode_enabled": true,
            "anomaly_stream_enabled": true,
            "anomaly_applayer_enabled": false,
            "anomaly_ignore_events": [" stream ", "applayer"],
            "anomaly_dedupe_window_secs": 0,
            "anomaly_max_alerts_per_minute": 5
        })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["anomaly_enabled"], false);
    assert_eq!(body["anomaly_decode_enabled"], true);
    assert_eq!(body["anomaly_stream_enabled"], true);
    assert_eq!(body["anomaly_applayer_enabled"], false);
    assert_eq!(
        body["anomaly_ignore_events"],
        serde_json::json!([" stream ", "applayer"])
    );
    assert_eq!(body["anomaly_dedupe_window_secs"], 0);
    assert_eq!(body["anomaly_max_alerts_per_minute"], 5);

    let response = admin_call(&test, &admin, &csrf, "POST", "/api/v1/settings/apply", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let needs_restart = body["needs_restart"].as_array().unwrap();
    for key in [
        "anomaly.enabled",
        "anomaly.decode_enabled",
        "anomaly.stream_enabled",
        "anomaly.applayer_enabled",
        "anomaly.ignore_events",
        "anomaly.dedupe_window_secs",
        "anomaly.max_alerts_per_minute",
    ] {
        assert!(
            needs_restart
                .iter()
                .any(|entry| entry.as_str() == Some(key)),
            "{key} missing from {needs_restart:?}"
        );
    }
    assert!(
        !body["applied_runtime"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key.as_str().is_some_and(|key| key.starts_with("anomaly."))),
        "{body}"
    );

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings/export", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let export_toml = body_json(response).await["config_toml"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(export_toml.contains("[anomaly]"), "{export_toml}");
    assert!(
        export_toml.contains("dedupe_window_secs = 0"),
        "{export_toml}"
    );
    assert!(
        export_toml.contains("max_alerts_per_minute = 5"),
        "{export_toml}"
    );

    let response = admin_call(
        &test,
        &admin,
        &csrf,
        "POST",
        "/api/v1/settings/import",
        Some(serde_json::json!({ "config_toml": export_toml })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let response = admin_call(&test, &admin, &csrf, "GET", "/api/v1/settings", None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["anomaly_enabled"], false);
    assert_eq!(body["anomaly_decode_enabled"], true);
    assert_eq!(body["anomaly_stream_enabled"], true);
    assert_eq!(body["anomaly_applayer_enabled"], false);
    assert_eq!(
        body["anomaly_ignore_events"],
        serde_json::json!([" stream ", "applayer"])
    );
    assert_eq!(body["anomaly_dedupe_window_secs"], 0);
    assert_eq!(body["anomaly_max_alerts_per_minute"], 5);
}
