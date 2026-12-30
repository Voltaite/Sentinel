//! Security regression tests for the HTTP surface, auth boundaries, PCAP path
//! handling and password policy (PLAN.md §9, §10 security row).
//!
//! Every test drives the real router with an isolated temporary tree and an
//! in-memory/temp SQLite database. The ClickHouse client is lazy and points
//! at a closed port; the tests only exercise non-ClickHouse paths, so they do
//! not require a database server.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::Config;
use sentinel::server::{AppState, CONTENT_SECURITY_POLICY, WebSource, router};
use sentinel::settings::{SECRET_CLICKHOUSE_PASSWORD, SettingsRuntime};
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
            "sentinel-security-{tag}-{}-{nanos}",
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

fn run_cli(binary: &str, config_path: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(binary)
        .arg("--config")
        .arg(config_path)
        .args(args)
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = stdin {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

struct SecurityApp {
    app: Router,
    root: TempRoot,
    store: SqliteStore,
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
    config.rules.rules_dir = root.path.join("rules");
    // Closed port: any accidental ClickHouse query fails fast instead of
    // connecting to a host service.
    config.storage.clickhouse.url = "http://127.0.0.1:1".to_owned();
    config.syslog.host = "127.0.0.1".to_owned();
    config
}

async fn security_app(tag: &str) -> SecurityApp {
    let root = TempRoot::new(tag);
    let config = test_config(&root);
    let web_root = root.path.join("web");
    std::fs::create_dir_all(web_root.join("_app/immutable")).unwrap();
    std::fs::write(
        web_root.join("index.html"),
        "<!doctype html><title>sentinel</title><div id=\"app\"></div>",
    )
    .unwrap();
    std::fs::write(
        web_root.join("200.html"),
        "<!doctype html><title>sentinel fallback</title><div id=\"app\"></div>",
    )
    .unwrap();
    std::fs::write(web_root.join("_app/immutable/app.js"), "console.log('ok');").unwrap();

    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    for (name, role) in [
        ("admin1", Role::Admin),
        ("viewer1", Role::Viewer),
        ("analyst1", Role::Analyst),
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
            .expect("the client is lazy"),
    );
    let runtime = Arc::new(SettingsRuntime::new(config.clone()));
    let telemetry = Arc::new(Telemetry::new(16));
    runtime.enable_hot_runtime(Arc::clone(&telemetry), None);
    runtime.attach_pcap_settings(Some(sentinel::pcap::PcapRuntimeSettings::from_config(
        &config,
    )));
    let app = router(AppState {
        auth: AuthState::new(store.clone(), config.auth.clone()),
        config: Arc::new(config.clone()),
        store: clickhouse,
        started: Instant::now(),
        web: WebSource::Disk(web_root.canonicalize().unwrap()),
        telemetry,
        settings: runtime,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    SecurityApp { app, root, store }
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

fn with_cookie(mut request: Request<Body>, cookie: &str) -> Request<Body> {
    request.headers_mut().insert(
        header::COOKIE,
        cookie.parse::<header::HeaderValue>().unwrap(),
    );
    request
}

fn with_csrf(mut request: Request<Body>, csrf: &str) -> Request<Body> {
    request.headers_mut().insert(
        "x-csrf-token".parse::<header::HeaderName>().unwrap(),
        csrf.parse::<header::HeaderValue>().unwrap(),
    );
    request
}

fn with_bearer(mut request: Request<Body>, token: &str) -> Request<Body> {
    request.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse::<header::HeaderValue>()
            .unwrap(),
    );
    request
}

/// Log in and return `(sentinel_session=<secret>, csrf_token, response)`.
async fn login(app: &Router, username: &str) -> (String, String, axum::http::Response<Body>) {
    let response = app
        .clone()
        .oneshot(json_request(
            "POST",
            "/api/v1/auth/login",
            serde_json::json!({ "username": username, "password": PASSWORD }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "login for {username}");
    let session_cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .find(|value| value.starts_with(&format!("{}=", auth::SESSION_COOKIE)))
        .expect("session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let secret = session_cookie.split_once('=').unwrap().1.to_owned();
    let csrf = auth::csrf_token_for_session(&secret);
    (session_cookie, csrf, response)
}

async fn body_bytes(response: axum::http::Response<Body>) -> Vec<u8> {
    axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec()
}

async fn body_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let bytes = body_bytes(response).await;
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

fn header_str<'a>(response: &'a axum::http::Response<Body>, name: &str) -> &'a str {
    response
        .headers()
        .get(name)
        .unwrap_or_else(|| panic!("missing header {name} on {}", response.status()))
        .to_str()
        .unwrap()
}

fn assert_security_headers(response: &axum::http::Response<Body>) {
    assert_eq!(header_str(response, "x-content-type-options"), "nosniff");
    assert_eq!(header_str(response, "x-frame-options"), "DENY");
    assert_eq!(header_str(response, "referrer-policy"), "no-referrer");
    assert_eq!(
        header_str(response, "permissions-policy"),
        "camera=(), microphone=(), geolocation=()"
    );
    assert_eq!(
        header_str(response, "content-security-policy"),
        CONTENT_SECURITY_POLICY
    );
    let csp = header_str(response, "content-security-policy").to_ascii_lowercase();
    for directive in [
        "default-src 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "connect-src 'self'",
        "img-src 'self' data:",
        "script-src",
        "style-src",
    ] {
        assert!(csp.contains(directive), "CSP lacks {directive}: {csp}");
    }
}

async fn create_token(app: &Router, cookie: &str, csrf: &str, name: &str, scope: &str) -> String {
    let response = app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "POST",
                    "/api/v1/auth/tokens",
                    serde_json::json!({ "name": name, "scope": scope }),
                ),
                cookie,
            ),
            csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "token {name}");
    body_json(response).await["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn security_headers_cover_api_success_errors_and_static_webui() {
    let test = security_app("headers").await;

    // Public API success (health always answers, even if ClickHouse is down).
    let response = test
        .app
        .clone()
        .oneshot(get("/api/v1/health"))
        .await
        .unwrap();
    assert!(matches!(
        response.status(),
        StatusCode::OK | StatusCode::SERVICE_UNAVAILABLE
    ));
    assert_security_headers(&response);

    // Login response and authenticated API success.
    let (cookie, csrf, login_response) = login(&test.app, "admin1").await;
    assert_eq!(login_response.status(), StatusCode::OK);
    assert_security_headers(&login_response);
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/sensor"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_security_headers(&response);

    // 401 unauthenticated.
    let response = test
        .app
        .clone()
        .oneshot(get("/api/v1/alerts"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_security_headers(&response);
    assert!(header_str(&response, "content-type").starts_with("application/json"));

    // 403 from RBAC and 403 from a missing CSRF token.
    let (viewer_cookie, viewer_csrf, _) = login(&test.app, "viewer1").await;
    let response = test
        .app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "POST",
                    "/api/v1/auth/tokens",
                    serde_json::json!({ "name": "nope" }),
                ),
                &viewer_cookie,
            ),
            &viewer_csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_security_headers(&response);

    let response = test
        .app
        .clone()
        .oneshot(with_cookie(
            json_request(
                "POST",
                "/api/v1/auth/tokens",
                serde_json::json!({ "name": "no-csrf" }),
            ),
            &cookie,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_security_headers(&response);

    // 404 API fallback and static 404 are JSON/error responses too.
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/not-a-route"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_security_headers(&response);

    // A forbidden static segment is refused (the SPA fallback is tested below).
    let response = test.app.clone().oneshot(get("/.env")).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_security_headers(&response);

    // Static WebUI HTML and hashed assets.
    let response = test.app.clone().oneshot(get("/")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(header_str(&response, "content-type").starts_with("text/html"));
    assert_security_headers(&response);

    let response = test
        .app
        .clone()
        .oneshot(get("/_app/immutable/app.js"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(header_str(&response, "content-type").starts_with("text/javascript"));
    assert_security_headers(&response);

    // SPA fallback through 200.html.
    let response = test
        .app
        .clone()
        .oneshot(get("/deep/link/route"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(header_str(&response, "content-type").starts_with("text/html"));
    assert_security_headers(&response);

    // 405 from an existing route with an unsupported method.
    let response = test
        .app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sensor")
                    .body(Body::empty())
                    .unwrap(),
                &cookie,
            ),
            &csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_security_headers(&response);

    // 503 from a ClickHouse-backed endpoint when the database is down.
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/alerts"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_security_headers(&response);
}

#[tokio::test]
async fn csrf_bearer_roles_and_authentication_boundaries_hold() {
    let test = security_app("authz").await;
    let (admin_cookie, admin_csrf, login_response) = login(&test.app, "admin1").await;

    // Session cookie flags and hashed storage.
    let session_raw = login_response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(session_raw.len(), 2, "session and csrf cookies");
    let session_cookie = session_raw
        .iter()
        .find(|value| value.starts_with("sentinel_session="))
        .unwrap();
    assert!(session_cookie.contains("HttpOnly"));
    assert!(session_cookie.contains("SameSite=Lax"));
    assert!(session_cookie.contains("Secure"));
    assert!(session_cookie.contains("Path=/"));
    let session_secret = admin_cookie.split_once('=').unwrap().1;
    let session_hash: String =
        sqlx::query_scalar("SELECT token_hash FROM sessions ORDER BY rowid DESC LIMIT 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert_eq!(session_hash, auth::token::hash_secret(session_secret));
    assert_ne!(session_hash, session_secret);

    // Unauthenticated protected APIs are 401 (never 404 route disclosure).
    for uri in [
        "/api/v1/alerts",
        "/api/v1/settings",
        "/api/v1/audit",
        "/api/v1/system/ntp/status",
        "/api/v1/does-not-exist",
    ] {
        let response = test.app.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(body_json(response).await["error"]["code"], "unauthorized");
    }
    for uri in ["/api/v1/system/ntp/apply", "/api/v1/system/ntp/resync"] {
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let response = test.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(body_json(response).await["error"]["code"], "unauthorized");
    }

    // Cookie write with no token or a wrong token is 403 csrf_failed.
    for token in [None, Some("wrong-token")] {
        let mut request = with_cookie(
            json_request(
                "POST",
                "/api/v1/auth/tokens",
                serde_json::json!({ "name": "forbidden-csrf" }),
            ),
            &admin_cookie,
        );
        if let Some(token) = token {
            request = with_csrf(request, token);
        }
        let response = test.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_json(response).await["error"]["code"], "csrf_failed");
    }

    // Correct cookie + CSRF creates a write token.
    let write_token = create_token(&test.app, &admin_cookie, &admin_csrf, "writer", "write").await;
    let write_hash: String =
        sqlx::query_scalar("SELECT token_hash FROM api_tokens WHERE name = 'writer'")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert_eq!(write_hash, auth::token::hash_secret(&write_token));
    assert_ne!(write_hash, write_token);

    // Bearer writes do not need CSRF.
    let response = test
        .app
        .clone()
        .oneshot(with_bearer(
            json_request(
                "POST",
                "/api/v1/auth/tokens",
                serde_json::json!({ "name": "bearer-write", "scope": "write" }),
            ),
            &write_token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // A read-scoped token is capped at viewer even when created by an admin.
    let read_token = create_token(&test.app, &admin_cookie, &admin_csrf, "reader", "read").await;
    let response = test
        .app
        .clone()
        .oneshot(with_bearer(
            json_request(
                "PATCH",
                "/api/v1/alerts/42/state",
                serde_json::json!({ "status": "acknowledged" }),
            ),
            &read_token,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(response).await["error"]["code"], "forbidden");

    // Viewer may read alert state but may not write it or read admin areas.
    let (viewer_cookie, viewer_csrf, _) = login(&test.app, "viewer1").await;
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/alerts/42/state"), &viewer_cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = test
        .app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "PATCH",
                    "/api/v1/alerts/42/state",
                    serde_json::json!({ "status": "acknowledged" }),
                ),
                &viewer_cookie,
            ),
            &viewer_csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/audit"), &viewer_cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn pcap_download_rejects_path_traversal_variants() {
    let test = security_app("pcap").await;
    let (cookie, _csrf, _) = login(&test.app, "admin1").await;

    // The ClickHouse client points at a closed port, so these HTTP requests
    // are rejected while parsing the path/parameters, before any filesystem
    // lookup. This test covers only the route and `flow_id` parsing stages;
    // the canonical-path prefix guard for stored `pcap.path` values is
    // unit-tested in `api::pcap::tests` (`open_capture`).
    let uris = [
        "/api/v1/pcap/..%2F..%2Fsecret.txt",
        "/api/v1/pcap/%2e%2e%2f%2e%2e%2fsecret.txt",
        "/api/v1/pcap/..%5c..%5csecret.txt",
        "/api/v1/pcap/..%252f..%252fsecret.txt",
        "/api/v1/pcap/..",
        "/api/v1/pcap/../../secret.txt",
        "/api/v1/pcap/1/../../secret.txt",
    ];
    for uri in uris {
        let response = test
            .app
            .clone()
            .oneshot(with_cookie(get(uri), &cookie))
            .await
            .unwrap();
        let status = response.status();
        assert_ne!(status, StatusCode::OK, "{uri} must not succeed");
        assert!(
            matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ),
            "{uri} returned {status}"
        );
        assert_security_headers(&response);
    }
}

#[tokio::test]
async fn json_responses_keep_json_content_type_and_csp_for_html_payloads() {
    let test = security_app("xss").await;
    let (cookie, csrf, _) = login(&test.app, "admin1").await;
    let payload = "<script>alert('xss')</script><img src=x onerror=alert(1)>";

    let response = test
        .app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "PATCH",
                    "/api/v1/alerts/42/state",
                    serde_json::json!({ "status": "acknowledged", "note": payload }),
                ),
                &cookie,
            ),
            &csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = header_str(&response, "content-type").to_owned();
    assert!(
        content_type.starts_with("application/json"),
        "unexpected content type: {content_type}"
    );
    assert!(!content_type.contains("text/html"));
    assert_security_headers(&response);
    let body = body_json(response).await;
    assert_eq!(body["note"], payload);
    assert_eq!(body["status"], "acknowledged");

    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/alerts/42/state"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = header_str(&response, "content-type").to_owned();
    assert!(content_type.starts_with("application/json"));
    assert!(!content_type.contains("text/html"));
    assert_security_headers(&response);
    let body = body_json(response).await;
    assert_eq!(body["note"], payload);
}

#[tokio::test]
async fn settings_export_and_audit_never_contain_plaintext_secrets() {
    let test = security_app("secrets").await;
    let (cookie, csrf, _) = login(&test.app, "admin1").await;
    let secret = "TopSecret-Passw0rd-42";

    let response = test
        .app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                json_request(
                    "PATCH",
                    "/api/v1/settings",
                    serde_json::json!({ "storage_clickhouse_password": secret }),
                ),
                &cookie,
            ),
            &csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = String::from_utf8_lossy(&body_bytes(response).await).into_owned();
    assert!(!raw.contains(secret));

    // Pending secret directory/file permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pending = test.root.path.join("data/secrets/pending");
        let mode = std::fs::metadata(&pending).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "pending secret directory must be 0700");
        let pending_files: Vec<PathBuf> = std::fs::read_dir(&pending)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file()))
            .collect();
        assert!(
            !pending_files.is_empty(),
            "PATCH must stage at least one pending secret file"
        );
        for path in pending_files {
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "pending secret file {} must be 0600",
                path.display()
            );
        }
    }

    let response = test
        .app
        .clone()
        .oneshot(with_csrf(
            with_cookie(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/settings/apply")
                    .body(Body::empty())
                    .unwrap(),
                &cookie,
            ),
            &csrf,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let active = test.root.path.join("data/secrets/active");
        assert_eq!(
            std::fs::metadata(&active).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let secret_file = active.join("storage-clickhouse-password");
        assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), secret);
        assert_eq!(
            std::fs::metadata(&secret_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // Settings summary masks the secret; export and audit omit it.
    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/settings"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = String::from_utf8_lossy(&body_bytes(response).await).into_owned();
    assert!(!raw.contains(secret), "settings response leaked secret");
    assert!(raw.contains("***"));

    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/settings/export"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = String::from_utf8_lossy(&body_bytes(response).await).into_owned();
    assert!(!raw.contains(secret), "export leaked secret: {raw}");
    let export: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert!(
        export["secrets_configured"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == SECRET_CLICKHOUSE_PASSWORD)
    );

    let response = test
        .app
        .clone()
        .oneshot(with_cookie(get("/api/v1/audit?limit=500"), &cookie))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let raw = String::from_utf8_lossy(&body_bytes(response).await).into_owned();
    assert!(!raw.contains(secret), "audit API leaked secret: {raw}");

    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT coalesce(actor_id, '') || '|' || action || '|' || object_type || '|' || \
         coalesce(object_id, '') || '|' || coalesce(result, '') || '|' || \
         coalesce(source_ip, '') FROM audit_log",
    )
    .fetch_all(test.store.pool())
    .await
    .unwrap();
    for row in rows {
        assert!(!row.contains(secret), "audit_log leaked secret: {row}");
    }
    let desired: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(test.store.pool())
            .await
            .unwrap();
    assert!(!desired.contains(secret));
}

#[tokio::test]
async fn weak_passwords_are_rejected_by_policy_and_cli() {
    use sentinel::auth::check_password_policy;

    for weak in [
        "password",
        "PASSWORD",
        "password1!",
        "12345678",
        "12345678!",
        "87654321!",
        "qwertyuiop",
        "sentinel",
        "Sentinel2026",
        "aaaaaaaa",
        "aaaaaaaa!",
        "11111111",
        "abababab",
        "abcdefgh",
    ] {
        assert!(
            check_password_policy(weak, 8).is_err(),
            "{weak:?} must be rejected"
        );
    }
    for strong in [
        "correct horse battery staple",
        "Tz9#vK2mQp7!long",
        "correct-horse-battery-staple",
    ] {
        assert!(check_password_policy(strong, 8).is_ok(), "{strong:?}");
    }
    // `password_min_length = 0` keeps its documented "no policy" meaning.
    assert!(check_password_policy("x", 0).is_ok());

    // Same policy through the CLI entry point.
    let root = TempRoot::new("cli-policy");
    let config_path = root.path.join("sentinel.toml");
    let db_path = root.path.join("sentinel.db");
    std::fs::write(
        &config_path,
        format!(
            "[storage.sqlite]\npath = {:?}\n[auth]\npassword_min_length = 8\n",
            db_path.to_str().unwrap()
        ),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_sentinel");

    for (password, expect_ok, needle) in [
        ("        \n", false, "empty"),
        ("password\n", false, "weak"),
        ("P@ssw0rd\n", false, "weak"),
        ("Tz9#vK2mQp7!long\n", true, ""),
    ] {
        let username = if expect_ok { "stronguser" } else { "weakuser" };
        let output = run_cli(
            binary,
            &config_path,
            &[
                "user",
                "add",
                username,
                "--role",
                "admin",
                "--password-stdin",
            ],
            Some(password),
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        if expect_ok {
            assert!(
                output.status.success(),
                "strong CLI password must pass: stderr={stderr}"
            );
        } else {
            assert!(!output.status.success(), "{password:?} must fail");
            assert!(
                stderr.contains(needle) || stdout.contains(needle),
                "{password:?} error should mention {needle:?}: stderr={stderr} stdout={stdout}"
            );
        }
    }

    let store = SqliteStore::connect(&db_path).await.unwrap();
    let users: Vec<String> = sqlx::query_scalar("SELECT username FROM users ORDER BY username")
        .fetch_all(store.pool())
        .await
        .unwrap();
    assert_eq!(users, vec!["stronguser".to_owned()]);
}

#[tokio::test]
async fn user_reset_prints_a_policy_password_and_revokes_credentials() {
    let root = TempRoot::new("cli-reset");
    let config_path = root.path.join("sentinel.toml");
    let db_path = root.path.join("sentinel.db");
    std::fs::write(
        &config_path,
        format!(
            "[storage.sqlite]\npath = {:?}\n\
             [auth]\npassword_min_length = 8\nargon2_memory_kib = 8192\nargon2_iterations = 1\n",
            db_path.to_str().unwrap()
        ),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_sentinel");
    let old_password = "Tz9#vK2mQp7!long";

    let output = run_cli(
        binary,
        &config_path,
        &[
            "user",
            "add",
            "resetuser",
            "--role",
            "admin",
            "--password-stdin",
        ],
        Some(&format!("{old_password}\n")),
    );
    assert!(
        output.status.success(),
        "user add failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Existing session and API token must be revoked by reset.
    let store = SqliteStore::connect(&db_path).await.unwrap();
    store.migrate().await.unwrap();
    let user = sentinel::auth::find_user(store.pool(), "resetuser")
        .await
        .unwrap()
        .expect("user exists");
    let session =
        sentinel::auth::session::create_session(store.pool(), &user.id, 60, chrono::Utc::now())
            .await
            .unwrap();
    let token = sentinel::auth::token::create_api_token(
        store.pool(),
        &user.id,
        "pre-reset",
        sentinel::auth::Scope::Write,
        1,
        chrono::Utc::now(),
    )
    .await
    .unwrap();

    let output = run_cli(binary, &config_path, &["user", "reset", "resetuser"], None);
    assert!(
        output.status.success(),
        "user reset failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let temporary = stdout.trim().to_owned();
    assert!(
        !temporary.is_empty(),
        "temporary password missing on stdout"
    );
    assert!(
        sentinel::auth::check_password_policy(&temporary, 8).is_ok(),
        "temporary password must satisfy the policy: {temporary:?}"
    );
    assert!(
        temporary.chars().count() >= 16,
        "temporary password should be at least 16 chars: {temporary:?}"
    );
    assert!(
        stderr.contains("reset password for resetuser"),
        "stderr should explain the reset: {stderr}"
    );
    assert!(
        !stderr.contains(&temporary),
        "temporary password leaked to stderr"
    );

    // Old credentials are gone; the new temporary password works and the old
    // password no longer does.
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = ?")
        .bind(&user.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE user_id = ?")
        .bind(&user.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(sessions, 0, "old session must be revoked");
    assert_eq!(tokens, 0, "old API token must be revoked");
    assert!(
        sentinel::auth::session::load_session(store.pool(), &session.secret, chrono::Utc::now())
            .await
            .unwrap()
            .is_none()
    );
    let token_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE id = ?")
        .bind(&token.summary.id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(token_rows, 0);

    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE username = ?")
        .bind("resetuser")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert!(hash.starts_with("$argon2id$"));
    assert!(
        !hash.contains(&temporary),
        "users table leaked temporary password"
    );
    assert!(sentinel::auth::password::verify_password(&hash, &temporary).unwrap());
    assert!(!sentinel::auth::password::verify_password(&hash, old_password).unwrap());

    // Audit rows exist without the plaintext secret.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE object_id = 'resetuser' ORDER BY created_at",
    )
    .fetch_all(store.pool())
    .await
    .unwrap();
    assert!(
        actions.iter().any(|action| action == "user.reset"),
        "missing user.reset audit row: {actions:?}"
    );
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT coalesce(actor_id, '') || '|' || action || '|' || object_type || '|' || \
         coalesce(object_id, '') || '|' || coalesce(before_value, '') || '|' || \
         coalesce(after_value, '') || '|' || coalesce(result, '') || '|' || \
         coalesce(source_ip, '') FROM audit_log",
    )
    .fetch_all(store.pool())
    .await
    .unwrap();
    for row in rows {
        assert!(
            !row.contains(&temporary),
            "audit_log leaked temporary password: {row}"
        );
    }
    let user_columns: String = sqlx::query_scalar(
        "SELECT id || '|' || username || '|' || password_hash || '|' || role || '|' || \
         created_at || '|' || updated_at FROM users WHERE username = 'resetuser'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert!(!user_columns.contains(&temporary));
}

#[test]
fn hardened_defaults_are_local_and_secure() {
    let config = Config::default();
    assert_eq!(config.server.bind, "127.0.0.1:8080");
    assert!(config.auth.require_auth);
    assert!(config.auth.cookie_secure);
    assert!(config.auth.trusted_proxies.is_empty());
    assert_eq!(config.auth.login_max_attempts, 5);
    assert_eq!(config.auth.password_min_length, 8);
    assert!(config.server.web_root.is_none());
}
