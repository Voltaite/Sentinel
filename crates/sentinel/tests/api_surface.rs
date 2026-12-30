//! RBAC and SQLite-only behaviour of the API surface added by the HTTP slice.
//!
//! Every test drives the real router, so the RBAC middleware classifies the
//! new paths exactly as `serve` does. No ClickHouse is needed: the endpoints
//! covered here keep their state in SQLite (`alert_state`, `suppressions`,
//! `assets`, `audit_log`), and the ClickHouse-backed ones are exercised by the
//! curl acceptance run instead.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::Config;
use sentinel::ingest::AlertRow;
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

fn config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    // Keep rule status/source reads independent from any host rules directory.
    let rules_root =
        std::env::temp_dir().join(format!("sentinel-api-surface-rules-{}", std::process::id()));
    config.rules.rules_dir = rules_root.join("versions");
    config.rules.sources_dir = rules_root.join("sources");
    config.rules.staging_dir = rules_root.join("staging");
    config.rules.overrides_dir = rules_root.join("overrides");
    config
}

async fn state(store: SqliteStore) -> AppState {
    let config = config();
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .expect("the client is lazy and does not connect eagerly"),
    );
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    AppState {
        auth: AuthState::new(store, config.auth.clone()),
        config: Arc::new(config),
        store: clickhouse,
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    }
}

/// Router over a fresh in-memory database with one user per role.
async fn app() -> Router {
    let store = SqliteStore::connect_in_memory().await.unwrap();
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
    router(state(store).await)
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

async fn login(app: &Router, user: &str) -> String {
    let request = json_request(
        "POST",
        "/api/v1/auth/login",
        serde_json::json!({ "username": user, "password": PASSWORD }),
    );
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "login for {user}");
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .expect("session cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert!(cookie.starts_with(auth::SESSION_COOKIE));
    cookie
}

fn with_cookie(mut request: Request<Body>, cookie: &str) -> Request<Body> {
    // Cookie-authenticated writes need the CSRF token derived from the
    // session secret; attach it automatically so each test states intent.
    if !matches!(request.method().as_str(), "GET" | "HEAD" | "OPTIONS") {
        let secret = cookie.split_once('=').map_or(cookie, |(_, value)| value);
        request.headers_mut().insert(
            "x-csrf-token".parse::<header::HeaderName>().unwrap(),
            auth::csrf_token_for_session(secret).parse().unwrap(),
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

#[tokio::test]
async fn triage_state_is_readable_by_every_role_and_writable_by_analysts() {
    let app = app().await;
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/alerts/42/state"), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["status"], "open");
    assert_eq!(body["found"], false);

    let request = json_request(
        "PATCH",
        "/api/v1/alerts/42/state",
        serde_json::json!({ "status": "acknowledged", "note": "taking it" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let request = json_request(
        "PATCH",
        "/api/v1/alerts/42/state",
        serde_json::json!({ "status": "acknowledged", "note": "taking it" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["status"], "acknowledged");
    assert_eq!(body["found"], true);
    assert!(body["assignee_id"].is_string());

    // A bogus status never reaches SQLite.
    let request = json_request(
        "POST",
        "/api/v1/alerts/42/state",
        serde_json::json!({ "status": "resolved" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "status");
}

#[tokio::test]
async fn suppressions_are_writable_by_analysts_only() {
    let app = app().await;
    let viewer = login(&app, "viewer1").await;
    let analyst = login(&app, "analyst1").await;

    let body = serde_json::json!({ "match_type": "category", "match_value": "ET SCAN" });
    let request = json_request("POST", "/api/v1/suppressions", body.clone());
    let response = app
        .clone()
        .oneshot(with_cookie(request, &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let request = json_request("POST", "/api/v1/suppressions", body.clone());
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = body_json(response).await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["match_type"], "category");

    // The UNIQUE (match_type, match_value) index turns a repeat into a 409.
    let request = json_request("POST", "/api/v1/suppressions", body);
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/suppressions"), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["items"].as_array().unwrap().len(), 1);

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/suppressions/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/suppressions/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // An unknown match kind is rejected before SQLite sees it.
    let request = json_request(
        "POST",
        "/api/v1/suppressions",
        serde_json::json!({ "match_type": "ip", "match_value": "10.0.0.1" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn assets_are_admin_only_and_record_an_audit_row() {
    let app = app().await;
    let admin = login(&app, "admin1").await;
    let analyst = login(&app, "analyst1").await;

    let body = serde_json::json!({ "name": "db-1", "asset_type": "host" });
    let request = json_request("POST", "/api/v1/assets", body.clone());
    let response = app
        .clone()
        .oneshot(with_cookie(request, &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let request = json_request("POST", "/api/v1/assets", body);
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let created = body_json(response).await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["name"], "db-1");
    assert_eq!(created["criticality"], "medium");

    let request = json_request(
        "POST",
        &format!("/api/v1/assets/{id}/networks"),
        serde_json::json!({ "cidr": "10.1.0.0/16" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // The same CIDR twice is a conflict from the service, not a 500.
    let request = json_request(
        "POST",
        &format!("/api/v1/assets/{id}/networks"),
        serde_json::json!({ "cidr": "10.1.2.3/16" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/assets"), &analyst))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["items"][0]["networks"][0]["cidr"], "10.1.0.0/16");

    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/audit?action=asset.create"),
            &admin,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["object_type"], "asset");
    assert_eq!(body["items"][0]["result"], "success");

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/assets/{id}"))
        .body(Body::empty())
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn reads_are_open_to_every_role_and_settings_are_admin_only() {
    let app = app().await;
    let viewer = login(&app, "viewer1").await;

    // `viewer` is read-only, not partly blind: ordinary reads are allowed.
    for path in ["/api/v1/rules", "/api/v1/rules/sources"] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(path), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
    // New read-only rule endpoints validate parameters before touching
    // ClickHouse/rules_dir, so viewer gets 400 (never 403) on bad input.
    for path in [
        "/api/v1/rules/effectiveness?days=0",
        "/api/v1/rules/versions?limit=0",
        "/api/v1/rules/versions/a.b",
        "/api/v1/rules/versions/a.b/diff?change=bad",
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(path), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
    }

    // `/audit*` and `/settings*` are admin-only for reads as well as writes.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/settings"), &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let request = json_request("PATCH", "/api/v1/settings", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(with_cookie(request, &viewer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let admin = login(&app, "admin1").await;
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/settings"), &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let request = json_request("PATCH", "/api/v1/settings", serde_json::json!({}));
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["editable"], true);
}

#[tokio::test]
async fn unknown_paths_stay_hidden_from_unauthenticated_callers() {
    let app = app().await;
    let response = app
        .clone()
        .oneshot(get("/api/v1/stream/alerts"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "unauthorized");

    let admin = login(&app, "admin1").await;
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/nope"), &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn path_traversal_cannot_reach_a_file() {
    let app = app().await;
    let admin = login(&app, "admin1").await;

    // Percent-encoded separators decode to `../..`, which is not a flow id.
    for path in [
        "/api/v1/pcap/..%2F..%2Fetc%2Fpasswd",
        "/api/v1/pcap/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "/api/v1/pcap/not-a-number",
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(path), &admin))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["field"], "flow_id");
    }
}

/// Router table mirrored for the contract test. `axum::Router` does not expose
/// its route table, so this static list is compared with the generated
/// OpenAPI document; keeping it next to the assertions makes drift obvious.
/// HEAD is not listed because OpenAPI only documents explicit operations.
const ROUTES: &[(&str, &[&str])] = &[
    ("/api/v1/health", &["get"]),
    ("/api/v1/sensor", &["get"]),
    ("/api/v1/system/restart", &["post"]),
    ("/api/v1/system/suricata/reload", &["post"]),
    ("/api/v1/system/operations/{id}", &["get"]),
    ("/api/v1/system/ntp/status", &["get"]),
    ("/api/v1/system/ntp/apply", &["post"]),
    ("/api/v1/system/ntp/resync", &["post"]),
    ("/api/v1/alerts", &["get"]),
    ("/api/v1/alerts/timeseries", &["get"]),
    ("/api/v1/alerts/groups", &["get"]),
    ("/api/v1/alerts/groups/events", &["get"]),
    ("/api/v1/alerts/groups/state", &["post"]),
    ("/api/v1/alerts/batch-state", &["post"]),
    ("/api/v1/dashboard", &["get"]),
    ("/api/v1/overview", &["get"]),
    ("/api/v1/alerts/{alert_id}", &["get"]),
    ("/api/v1/alerts/{alert_id}/related", &["get"]),
    ("/api/v1/alerts/{alert_id}/timeline", &["get"]),
    ("/api/v1/alerts/{alert_id}/export", &["get"]),
    ("/api/v1/alerts/{alert_id}/raw", &["get"]),
    ("/api/v1/alerts/{alert_id}/payload", &["get"]),
    ("/api/v1/alerts/{alert_id}/ai", &["get", "delete"]),
    ("/api/v1/alerts/{alert_id}/ai/analyze", &["post"]),
    ("/api/v1/alerts/{alert_id}/ai/messages", &["post"]),
    ("/api/v1/alerts/{alert_id}/state", &["get", "patch", "post"]),
    ("/api/v1/pcap", &["get"]),
    ("/api/v1/pcap/{flow_id}", &["get"]),
    ("/api/v1/rules", &["get"]),
    ("/api/v1/rules/sources", &["get"]),
    ("/api/v1/rules/effectiveness", &["get"]),
    ("/api/v1/rules/versions", &["get"]),
    ("/api/v1/rules/versions/{version}", &["get"]),
    ("/api/v1/rules/versions/{version}/diff", &["get"]),
    ("/api/v1/rules/update", &["post"]),
    ("/api/v1/rules/rollback", &["post"]),
    ("/api/v1/stream/alerts", &["get"]),
    ("/api/v1/flows", &["get"]),
    ("/api/v1/events/{event_type}", &["get"]),
    ("/api/v1/suppressions", &["get", "post"]),
    ("/api/v1/suppressions/{id}", &["delete"]),
    ("/api/v1/assets", &["get", "post"]),
    ("/api/v1/assets/{id}", &["get", "patch", "put", "delete"]),
    ("/api/v1/assets/{id}/profile", &["get"]),
    ("/api/v1/assets/{id}/networks", &["post"]),
    ("/api/v1/assets/{id}/networks/{network_id}", &["delete"]),
    ("/api/v1/passive/hosts", &["get"]),
    ("/api/v1/passive/hosts/{ip}/profile", &["get"]),
    ("/api/v1/passive/domains", &["get"]),
    ("/api/v1/passive/urls", &["get"]),
    ("/api/v1/passive/certificates", &["get"]),
    ("/api/v1/passive/services", &["get"]),
    ("/api/v1/audit", &["get"]),
    ("/api/v1/watchlist/targets", &["get", "post"]),
    ("/api/v1/watchlist/targets/{id}", &["put", "delete"]),
    ("/api/v1/watchlist/targets/{id}/hits", &["get"]),
    ("/api/v1/watchlist/groups", &["get", "post"]),
    ("/api/v1/watchlist/groups/{id}", &["put", "delete"]),
    ("/api/v1/watchlist/export", &["get"]),
    ("/api/v1/watchlist/import", &["post"]),
    ("/api/v1/settings", &["get", "patch", "put"]),
    ("/api/v1/settings/apply", &["post"]),
    ("/api/v1/settings/export", &["get"]),
    ("/api/v1/settings/import", &["post"]),
    ("/api/v1/settings/syslog/test", &["post"]),
    ("/api/v1/auth/login", &["post"]),
    ("/api/v1/auth/logout", &["post"]),
    ("/api/v1/auth/me", &["get"]),
    ("/api/v1/auth/tokens", &["get", "post"]),
    ("/api/v1/auth/tokens/{id}", &["delete"]),
    ("/api/v1/users", &["get", "post"]),
    ("/api/v1/users/{id}", &["patch"]),
    ("/api/v1/users/{id}/reset-password", &["post"]),
    ("/api/v1/openapi.json", &["get"]),
];

#[test]
fn openapi_methods_match_the_router_table() {
    const METHODS: [&str; 8] = [
        "get", "put", "post", "delete", "options", "head", "patch", "trace",
    ];
    let doc = serde_json::to_value(sentinel::api::openapi_document()).unwrap();
    let paths = doc["paths"].as_object().expect("paths object");
    let documented: BTreeMap<String, BTreeSet<String>> = paths
        .iter()
        .map(|(path, item)| {
            let methods = item
                .as_object()
                .expect("path item")
                .keys()
                .filter(|key| METHODS.contains(&key.as_str()))
                .cloned()
                .collect::<BTreeSet<_>>();
            (path.clone(), methods)
        })
        .collect();
    let expected: BTreeMap<String, BTreeSet<String>> = ROUTES
        .iter()
        .map(|(path, methods)| {
            (
                (*path).to_owned(),
                methods.iter().map(|method| (*method).to_owned()).collect(),
            )
        })
        .collect();
    assert_eq!(documented, expected);
    // The two methods that used to be missing from the contract.
    assert!(documented["/api/v1/alerts/{alert_id}/state"].contains("post"));
    assert!(documented["/api/v1/assets/{id}"].contains("patch"));
}

#[test]
fn openapi_watchlist_export_declares_csv_and_json_media_types() {
    let doc = serde_json::to_value(sentinel::api::openapi_document()).unwrap();
    let export = &doc["paths"]["/api/v1/watchlist/export"]["get"]["responses"]["200"];
    let content = export["content"].as_object().expect("response content");
    assert!(content.contains_key("text/csv"), "{export}");
    assert!(content.contains_key("application/json"), "{export}");
    assert!(
        !content.contains_key("text/plain"),
        "export must not advertise text/plain: {export}"
    );
    let description = export["description"].as_str().unwrap_or_default();
    assert!(description.contains("text/csv"), "{description}");
    assert!(description.contains("application/json"), "{description}");
}

#[test]
fn openapi_settings_contract_drops_versions_drafts_and_rollback() {
    let doc = serde_json::to_value(sentinel::api::openapi_document()).unwrap();
    let paths = doc["paths"].as_object().expect("paths object");
    for removed in [
        "/api/v1/settings/versions",
        "/api/v1/settings/versions/{version}",
        "/api/v1/settings/rollback",
    ] {
        assert!(!paths.contains_key(removed), "{removed} still documented");
    }

    let schemas = doc["components"]["schemas"]
        .as_object()
        .expect("schemas object");
    for removed in [
        "SettingsVersionItem",
        "SettingsVersionListResponse",
        "SettingsVersionDetail",
        "SettingsRollbackRequest",
    ] {
        assert!(!schemas.contains_key(removed), "{removed} still documented");
    }

    let settings = schemas["SettingsResponse"]["properties"]
        .as_object()
        .expect("SettingsResponse properties");
    for removed in ["draft_pending", "diff", "last_applied_at"] {
        assert!(!settings.contains_key(removed), "{removed} still exposed");
    }
    for kept in [
        "applied_version",
        "drift",
        "drift_files",
        "needs_restart",
        "last_apply",
    ] {
        assert!(
            settings.contains_key(kept),
            "SettingsResponse missing {kept}"
        );
    }
    for field in [
        "behavior_enabled",
        "behavior_interval_secs",
        "behavior_lookback_secs",
        "behavior_cooldown_secs",
        "behavior_query_timeout_ms",
        "behavior_max_alerts_per_run",
        "behavior_beacon_enabled",
        "behavior_beacon_min_connections",
        "behavior_beacon_max_jitter",
        "behavior_dns_tunnel_enabled",
        "behavior_dns_tunnel_min_queries",
        "behavior_dns_tunnel_min_entropy",
        "behavior_mining_enabled",
        "behavior_mining_min_connections",
        "behavior_discovery_scan_enabled",
        "behavior_scan_min_ports",
        "behavior_scan_min_hosts",
        "behavior_scan_window_secs",
        "behavior_new_domain_enabled",
        "behavior_new_asn_enabled",
        "behavior_new_fingerprint_enabled",
        "behavior_self_signed_enabled",
        "behavior_exfil_enabled",
        "behavior_exfil_min_duration_secs",
        "behavior_exfil_min_bytes",
        "behavior_exfil_min_ratio",
        "behavior_baseline_seed_window_secs",
        "anomaly_enabled",
        "anomaly_decode_enabled",
        "anomaly_stream_enabled",
        "anomaly_applayer_enabled",
        "anomaly_ignore_events",
        "anomaly_dedupe_window_secs",
        "anomaly_max_alerts_per_minute",
    ] {
        assert!(
            settings.contains_key(field),
            "SettingsResponse missing {field}"
        );
    }
    let patch = schemas["SettingsPatch"]["properties"]
        .as_object()
        .expect("SettingsPatch properties");
    for field in [
        "behavior_enabled",
        "behavior_interval_secs",
        "behavior_lookback_secs",
        "behavior_cooldown_secs",
        "behavior_query_timeout_ms",
        "behavior_max_alerts_per_run",
        "behavior_beacon_enabled",
        "behavior_beacon_min_connections",
        "behavior_beacon_max_jitter",
        "behavior_dns_tunnel_enabled",
        "behavior_dns_tunnel_min_queries",
        "behavior_dns_tunnel_min_entropy",
        "behavior_mining_enabled",
        "behavior_mining_min_connections",
        "behavior_discovery_scan_enabled",
        "behavior_scan_min_ports",
        "behavior_scan_min_hosts",
        "behavior_scan_window_secs",
        "behavior_new_domain_enabled",
        "behavior_new_asn_enabled",
        "behavior_new_fingerprint_enabled",
        "behavior_self_signed_enabled",
        "behavior_exfil_enabled",
        "behavior_exfil_min_duration_secs",
        "behavior_exfil_min_bytes",
        "behavior_exfil_min_ratio",
        "behavior_baseline_seed_window_secs",
        "anomaly_enabled",
        "anomaly_decode_enabled",
        "anomaly_stream_enabled",
        "anomaly_applayer_enabled",
        "anomaly_ignore_events",
        "anomaly_dedupe_window_secs",
        "anomaly_max_alerts_per_minute",
    ] {
        assert!(patch.contains_key(field), "SettingsPatch missing {field}");
    }
    let last_apply = schemas["SettingsLastApply"]["properties"]
        .as_object()
        .expect("SettingsLastApply properties");
    for field in ["version", "status", "message", "files", "at"] {
        assert!(
            last_apply.contains_key(field),
            "SettingsLastApply missing {field}"
        );
    }

    let apply = schemas["SettingsApplyResponse"]["properties"]
        .as_object()
        .expect("SettingsApplyResponse properties");
    for removed in [
        "version",
        "status",
        "diff",
        "draft_pending",
        "source_version",
    ] {
        assert!(!apply.contains_key(removed), "{removed} still exposed");
    }
    for kept in [
        "applied_runtime",
        "needs_restart",
        "files",
        "drift",
        "drift_files",
        "message",
    ] {
        assert!(
            apply.contains_key(kept),
            "SettingsApplyResponse missing {kept}"
        );
    }

    let export = schemas["SettingsExportResponse"]["properties"]
        .as_object()
        .expect("SettingsExportResponse properties");
    assert!(
        !export.contains_key("version"),
        "export version still exposed"
    );
}

#[tokio::test]
async fn extractor_rejections_use_the_json_envelope() {
    let app = app().await;
    let admin = login(&app, "admin1").await;

    // Path parse failure on a numeric capture.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/alerts/abc"), &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(body["error"]["field"], "alert_id");

    // Malformed JSON body.
    let request = Request::builder()
        .method("PATCH")
        .uri("/api/v1/alerts/1/state")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(body["error"]["field"], "body");

    // Unsupported method on an existing path.
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/health")
        .body(Body::empty())
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "method_not_allowed");

    // Reversed time ranges are rejected before ClickHouse is queried.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/flows?from=2026-12-14T02:00:00Z&to=2026-12-14T01:00:00Z"),
            &admin,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "from");
}

#[tokio::test]
async fn flow_and_event_filters_reject_bad_values_before_clickhouse() {
    let app = app().await;
    let viewer = login(&app, "viewer1").await;

    let cases = [
        ("/api/v1/flows?ip=not-an-ip", "ip"),
        ("/api/v1/flows?src_ip=10.0.0.0%2F24", "src_ip"),
        ("/api/v1/flows?dst_ip=", "dst_ip"),
        ("/api/v1/flows?src_port=65536", "src_port"),
        ("/api/v1/flows?dst_port=abc", "dst_port"),
        ("/api/v1/flows?port=65536", "port"),
        ("/api/v1/flows?proto=", "proto"),
        ("/api/v1/flows?app_proto=%20", "app_proto"),
        ("/api/v1/flows?cursor=1%3A2", "cursor"),
        ("/api/v1/events/dns?domain=", "domain"),
        ("/api/v1/events/tls?ip=not-an-ip", "ip"),
        ("/api/v1/events/http?port=x", "port"),
        ("/api/v1/events/http?src_port=-1", "src_port"),
        ("/api/v1/events/ssh", "event_type"),
    ];
    for (uri, field) in cases {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "invalid_argument", "{uri}");
        assert_eq!(body["error"]["field"], field, "{uri}");
    }

    // Text filters have explicit UTF-8 byte limits; over-long raw values are
    // rejected before any query runs.
    let long_proto = format!("/api/v1/flows?proto={}", "a".repeat(65));
    let long_app = format!("/api/v1/flows?app_proto={}", "a".repeat(65));
    let long_domain = format!("/api/v1/events/dns?domain={}", "a".repeat(254));
    for (uri, field) in [
        (long_proto.as_str(), "proto"),
        (long_app.as_str(), "app_proto"),
        (long_domain.as_str(), "domain"),
    ] {
        let response = app
            .clone()
            .oneshot(with_cookie(get(uri), &viewer))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = body_json(response).await;
        assert_eq!(body["error"]["code"], "invalid_argument", "{uri}");
        assert_eq!(body["error"]["field"], field, "{uri}");
    }
}

#[tokio::test]
async fn asset_patch_alias_and_bad_body_envelope() {
    let app = app().await;
    let admin = login(&app, "admin1").await;

    let request = json_request(
        "POST",
        "/api/v1/assets",
        serde_json::json!({ "name": "patch-me", "asset_type": "host" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let id = body_json(response).await["id"].as_str().unwrap().to_owned();

    let request = json_request(
        "PATCH",
        &format!("/api/v1/assets/{id}"),
        serde_json::json!({ "name": "patched", "asset_type": "host" }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_json(response).await["name"], "patched");

    let request = Request::builder()
        .method("PATCH")
        .uri(format!("/api/v1/assets/{id}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("<xml/>"))
        .unwrap();
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["field"], "body");

    // `group` is trimmed and bounded to the same 256 UTF-8 bytes as the
    // `asset_group` alert filter; blank groups normalize to null.
    let request = json_request(
        "POST",
        "/api/v1/assets",
        serde_json::json!({ "name": "trimmed-group", "asset_type": "host", "group": " 核心 " }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body = body_json(response).await;
    assert_eq!(body["group"], "核心");

    let request = json_request(
        "POST",
        "/api/v1/assets",
        serde_json::json!({ "name": "blank-group", "asset_type": "host", "group": "   " }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert!(body_json(response).await["group"].is_null());

    let long_group = "组".repeat(86); // 258 UTF-8 bytes
    let request = json_request(
        "POST",
        "/api/v1/assets",
        serde_json::json!({ "name": "long-group", "asset_type": "host", "group": long_group }),
    );
    let response = app
        .clone()
        .oneshot(with_cookie(request, &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], "invalid_argument");
    assert_eq!(body["error"]["field"], "group");
}

const ALERT_API_DATABASE: &str = "sentinel_p2_api_test";

fn clickhouse_test_config() -> Config {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.storage.clickhouse.url = std::env::var("SENTINEL_TEST_CLICKHOUSE_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8123".to_owned());
    config.storage.clickhouse.database = ALERT_API_DATABASE.to_owned();
    config.storage.clickhouse.user =
        std::env::var("SENTINEL_TEST_CLICKHOUSE_USER").unwrap_or_else(|_| "default".to_owned());
    config.storage.clickhouse.password =
        std::env::var("SENTINEL_TEST_CLICKHOUSE_PASSWORD").unwrap_or_default();
    config
}

fn test_alert_row(
    ts: chrono::DateTime<chrono::Utc>,
    sensor: &str,
    alert_id: u64,
    flow_id: u64,
) -> AlertRow {
    let src_ip = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1];
    let dest_ip = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 2];
    AlertRow {
        ts,
        sensor_id: sensor.to_owned(),
        alert_id,
        flow_id,
        community_id: "1:test".to_owned(),
        src_ip,
        src_port: 12345,
        dest_ip,
        dest_port: 80,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        signature_id: 9001,
        signature: "test sig".to_owned(),
        category: "test".to_owned(),
        severity: 2,
        action: "allowed".to_owned(),
        event_type: "other".to_owned(),
        attack_target: String::new(),
        tags: Vec::new(),
        cve: Vec::new(),
        confidence: String::new(),
        signature_severity: String::new(),
        mitre_tactic_id: String::new(),
        mitre_tactic_name: String::new(),
        mitre_technique_id: String::new(),
        mitre_technique_name: String::new(),
        rule_source: "local".to_owned(),
        rule_direction: "to_server".to_owned(),
        src_asset: String::new(),
        dst_asset: String::new(),
        asset_group: String::new(),
        criticality: String::new(),
        src_country: String::new(),
        src_asn: 0,
        src_org: String::new(),
        dst_country: String::new(),
        dst_asn: 0,
        dst_org: String::new(),
        pcap_ref: String::new(),
        raw: String::new(),
    }
}

async fn insert_test_alerts(store: &ClickHouseStore, rows: &[AlertRow]) {
    let mut insert = store
        .client()
        .insert::<AlertRow>("alerts")
        .await
        .expect("start alert insert");
    for row in rows {
        insert.write(row).await.expect("write alert row");
    }
    insert.end().await.expect("finish alert insert");
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn old_alert_window_cursor_and_timeline_truncation() {
    let config = clickhouse_test_config();
    let store = ClickHouseStore::connect(&config.storage.clickhouse)
        .await
        .unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {ALERT_API_DATABASE}"))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let old_ts = chrono::Utc::now() - chrono::Duration::days(10);
    let mut rows = vec![test_alert_row(old_ts, "sensor-old", 424_242, 777)];
    for index in 0..201_u64 {
        rows.push(test_alert_row(
            old_ts + chrono::Duration::seconds(index as i64 + 1),
            "sensor-old",
            500_000 + index,
            777,
        ));
    }
    // Same timestamp and alert_id on two sensors, to exercise the cursor
    // tiebreaker across sensors.
    let tie_ts = chrono::Utc::now() - chrono::Duration::minutes(5);
    rows.push(test_alert_row(tie_ts, "sensor-a", 555, 1000));
    rows.push(test_alert_row(tie_ts, "sensor-b", 555, 1000));
    insert_test_alerts(&store, &rows).await;

    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    auth::create_user(
        sqlite.pool(),
        "admin1",
        PASSWORD,
        Role::Admin,
        auth::PasswordConfig {
            memory_kib: 8,
            iterations: 1,
        },
    )
    .await
    .unwrap();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let app = router(AppState {
        auth: AuthState::new(sqlite, config.auth.clone()),
        config: Arc::new(config),
        store: Arc::new(
            ClickHouseStore::connect(&clickhouse_store_config())
                .await
                .unwrap(),
        ),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    let admin = login(&app, "admin1").await;

    // 1. The default 7-day window: no sensor -> 404; sensor -> 200; from -> 200.
    let response = app
        .clone()
        .oneshot(with_cookie(get("/api/v1/alerts/424242"), &admin))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/424242?sensor_id=sensor-old"),
            &admin,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let from =
        (old_ts - chrono::Duration::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let response = app
        .clone()
        .oneshot(with_cookie(
            get(&format!("/api/v1/alerts/424242?from={from}")),
            &admin,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["rule_source"], "local");
    assert_eq!(body["rule_direction"], "to_server");
    assert!(body.get("signature_zh").is_some(), "{body}");
    assert!(body["signature_zh"].is_null(), "{body}");
    assert!(body.get("category_zh").is_some(), "{body}");
    assert!(body["category_zh"].is_null(), "{body}");

    // 2. Pagination across sensors does not skip the same (ts, id) on the
    //    other sensor.
    let from =
        (tie_ts - chrono::Duration::seconds(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let to =
        (tie_ts + chrono::Duration::seconds(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let response = app
        .clone()
        .oneshot(with_cookie(
            get(&format!("/api/v1/alerts?limit=1&from={from}&to={to}")),
            &admin,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let page1 = body_json(response).await;
    let cursor = page1["next_cursor"]
        .as_str()
        .expect("next cursor")
        .to_owned();
    let response = app
        .clone()
        .oneshot(with_cookie(
            get(&format!(
                "/api/v1/alerts?limit=1&from={from}&to={to}&cursor={cursor}"
            )),
            &admin,
        ))
        .await
        .unwrap();
    let page2 = body_json(response).await;
    let mut sensors = vec![
        page1["items"][0]["sensor_id"].as_str().unwrap().to_owned(),
        page2["items"][0]["sensor_id"].as_str().unwrap().to_owned(),
    ];
    sensors.sort();
    assert_eq!(sensors, vec!["sensor-a".to_owned(), "sensor-b".to_owned()]);

    // 3. Timeline per-table limit keeps the newest 200 rows and sets
    //    `truncated`; the base alert is the oldest row and is dropped.
    let response = app
        .clone()
        .oneshot(with_cookie(
            get("/api/v1/alerts/424242/timeline?sensor_id=sensor-old&window_seconds=86400"),
            &admin,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let timeline = body_json(response).await;
    assert_eq!(timeline["truncated"], true);
    let items = timeline["items"].as_array().unwrap();
    assert_eq!(items.len(), 200);
    let first = &items[0];
    assert_eq!(first["kind"], "alert");
    assert_eq!(first["alert_id"], "500001", "{first}");
    assert_eq!(first["signature"], "test sig", "{first}");
    assert_eq!(first["category"], "test", "{first}");
    assert_eq!(first["action"], "allowed", "{first}");
    assert_eq!(first["proto"], "TCP", "{first}");
    assert_eq!(first["app_proto"], "http", "{first}");
    assert!(
        first["summary"]
            .as_str()
            .is_some_and(|summary| summary.starts_with("告警：")),
        "{first}"
    );
    assert_eq!(items.last().unwrap()["alert_id"], "500200", "{timeline}");

    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {ALERT_API_DATABASE}"))
        .execute()
        .await
        .unwrap();
}

fn clickhouse_store_config() -> sentinel::config::ClickHouseConfig {
    let config = clickhouse_test_config();
    config.storage.clickhouse
}
