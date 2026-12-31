//! Read-only rule effectiveness/version/diff API contract tests.
//!
//! These tests use a temporary `rules_dir` and an in-memory SQLite database,
//! so they need neither ClickHouse nor the production rules directory. The
//! effectiveness endpoint is only called with invalid parameters (400 before
//! any ClickHouse query) and once against an unreachable ClickHouse port to
//! verify the 503 mapping.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::{DateTime, Utc};
use sentinel::auth::{self, AuthState, Role};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::rules::parse::OverrideReport;
use sentinel::rules::versions::{self, SourceManifestEntry, StoredRule, VersionManifest};
use sentinel::server::{AppState, WebSource, router};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::Telemetry;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn manifest(version: &str, created_at: &str, rules_total: u64, verified: bool) -> VersionManifest {
    VersionManifest {
        version: version.to_owned(),
        created_at: DateTime::parse_from_rfc3339(created_at)
            .unwrap()
            .with_timezone(&Utc),
        sensor_id: "sensor-a".to_owned(),
        rules_total,
        max_failed_rules: 1,
        sources: vec![SourceManifestEntry {
            name: "et/open".to_owned(),
            url: "https://example.test/et.tar.gz?auth-key=topsecret".to_owned(),
            sha256: "abc123".to_owned(),
            rules: rules_total,
            status: "success".to_owned(),
            message: Some(format!("ok from {}", "/very/long/server/path")),
        }],
        overrides: OverrideReport {
            disabled: 2,
            enabled: 1,
            modified: 3,
            local: 4,
        },
        accepted: true,
        verified,
    }
}

fn stored(sid: u32, rev: i64, signature: &str) -> StoredRule {
    StoredRule {
        signature_id: sid,
        rev: Some(rev),
        source: "et/open".to_owned(),
        direction: "to_server".to_owned(),
        signature: Some(signature.to_owned()),
    }
}

fn setup_versions(rules_dir: &Path) {
    let v1 = "20260101T000000Z";
    let v2 = "20260102T000000Z";
    let v1_rules = vec![
        stored(
            1,
            1,
            "alert tcp any any -> any any (msg:\"one\"; sid:1; rev:1;)",
        ),
        stored(
            2,
            1,
            "alert tcp any any -> any any (msg:\"two\"; sid:2; rev:1;)",
        ),
    ];
    versions::write_version(
        rules_dir,
        &manifest(v1, "2026-01-01T00:00:00Z", 2, true),
        "alert tcp any any -> any any (msg:\"one\"; sid:1; rev:1;)\n\
         alert tcp any any -> any any (msg:\"two\"; sid:2; rev:1;)\n",
        &v1_rules,
        &[],
    )
    .unwrap();
    let v2_rules = vec![
        stored(
            2,
            2,
            "alert tcp any any -> any any (msg:\"two\"; sid:2; rev:2;)",
        ),
        stored(
            3,
            1,
            "alert tcp any any -> any any (msg:\"three\"; sid:3; rev:1;)",
        ),
    ];
    versions::write_version(
        rules_dir,
        &manifest(v2, "2026-01-02T00:00:00Z", 2, false),
        "alert tcp any any -> any any (msg:\"two\"; sid:2; rev:2;)\n\
         alert tcp any any -> any any (msg:\"three\"; sid:3; rev:1;)\n",
        &v2_rules,
        &[],
    )
    .unwrap();
    versions::switch_current(rules_dir, v2).unwrap();

    // A real version-shaped symlink outside the versions directory must never
    // be listed or readable through the API.
    let outside_target = rules_dir.parent().unwrap().join("outside-target");
    let outside_rules = vec![stored(
        99,
        1,
        "alert tcp any any -> any any (msg:\"outside\"; sid:99; rev:1;)",
    )];
    versions::write_version(
        &outside_target,
        &manifest("20260103T000000Z", "2026-01-03T00:00:00Z", 1, true),
        "alert tcp any any -> any any (msg:\"outside\"; sid:99; rev:1;)\n",
        &outside_rules,
        &[],
    )
    .unwrap();
    std::os::unix::fs::symlink(
        outside_target.join("versions/20260103T000000Z"),
        rules_dir.join("versions/20260103T000000Z"),
    )
    .unwrap();
}

async fn test_app(rules_dir: PathBuf) -> Router {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.rules.rules_dir = rules_dir;
    config.rules.enabled = false;
    config.storage.clickhouse = ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel_rules_readonly_unused".to_owned(),
        ..ClickHouseConfig::default()
    };
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    for (name, role) in [("viewer1", Role::Viewer)] {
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
    let clickhouse = config.storage.clickhouse.clone();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    router(AppState {
        auth: AuthState::new(store, config.auth.clone()),
        config: Arc::new(config),
        store: Arc::new(
            ClickHouseStore::connect(&clickhouse)
                .await
                .expect("the client is lazy and does not connect eagerly"),
        ),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    })
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

async fn login(app: &Router) -> String {
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": "viewer1", "password": PASSWORD }).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response
        .headers()
        .get(header::SET_COOKIE)
        .expect("session cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn get_json(app: &Router, cookie: &str, uri: &str) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn versions_and_diff_are_read_only_and_reject_traversal() {
    let temp = TempDir(
        std::env::temp_dir().join(format!("sentinel-rules-readonly-{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&temp.0);
    let rules_dir = temp.0.join("rules");
    setup_versions(&rules_dir);
    let app = test_app(rules_dir.clone()).await;
    let viewer = login(&app).await;

    let (status, body) = get_json(&app, &viewer, "/api/v1/rules/versions").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 2);
    assert_eq!(body["current_version"], "20260102T000000Z");
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["version"], "20260102T000000Z");
    assert_eq!(items[0]["current"], true);
    assert_eq!(items[0]["accepted"], true);
    assert_eq!(items[0]["verified"], false);
    assert_eq!(items[0]["rules_total"], 2);
    assert_eq!(items[0]["sensor_id"], "sensor-a");
    assert_eq!(items[0]["max_failed_rules"], 1);
    assert_eq!(items[0]["overrides"]["disabled"], 2);
    assert_eq!(items[0]["overrides"]["local"], 4);
    assert_eq!(
        items[0]["sources"][0]["url"], "https://example.test/et.tar.gz",
        "URL query credentials must be stripped"
    );
    let v1_item = items
        .iter()
        .find(|item| item["version"] == "20260101T000000Z")
        .unwrap();
    assert_eq!(v1_item["current"], false);
    assert_eq!(v1_item["verified"], true);
    let text = body.to_string();
    assert!(!text.contains("topsecret"), "{text}");
    assert!(!text.contains("/very/long/server/path"), "{text}");
    assert!(!text.contains(temp.0.to_str().unwrap()), "{text}");

    let (status, body) = get_json(&app, &viewer, "/api/v1/rules/versions?limit=1&offset=1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 2);
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["version"], "20260101T000000Z");

    for uri in [
        "/api/v1/rules/versions?limit=0",
        "/api/v1/rules/versions?offset=1000001",
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
    }

    let (status, body) = get_json(&app, &viewer, "/api/v1/rules/versions/20260102T000000Z").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["version"], "20260102T000000Z");
    assert_eq!(body["previous_version"], "20260101T000000Z");
    assert_eq!(body["rules_total"], 2);
    assert!(!body.to_string().contains(temp.0.to_str().unwrap()));

    let (status, body) = get_json(&app, &viewer, "/api/v1/rules/versions/20260101T000000Z").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["previous_version"].is_null());

    // Symlinked version-shaped directory is not listed and not readable.
    let listed = get_json(&app, &viewer, "/api/v1/rules/versions").await.1;
    assert!(!listed.to_string().contains("20260103T000000Z"), "{listed}");
    let (status, body) = get_json(&app, &viewer, "/api/v1/rules/versions/20260103T000000Z").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(!body.to_string().contains("outside"));

    // Traversal / unusual version names are rejected without exposing files.
    for uri in [
        "/api/v1/rules/versions/%2e%2e%2foutside",
        "/api/v1/rules/versions/a.b",
        "/api/v1/rules/versions/%2e%2e",
        "/api/v1/rules/versions/previous",
        "/api/v1/rules/versions/current",
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::NOT_FOUND,
            "{uri}: {status} {body}"
        );
        assert!(!body.to_string().contains("outside"), "{uri}: {body}");
    }
    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/versions/20260102T000000Z/diff",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["version"], "20260102T000000Z");
    assert_eq!(body["against"], "previous");
    assert_eq!(body["from_version"], "20260101T000000Z");
    assert_eq!(body["to_version"], "20260102T000000Z");
    assert_eq!(body["counts"]["added"], 1);
    assert_eq!(body["counts"]["removed"], 1);
    assert_eq!(body["counts"]["changed"], 1);
    assert_eq!(body["counts"]["total"], 3);
    assert_eq!(body["total"], 3);
    assert_eq!(body["has_more"], false);
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["signature_id"], 1);
    assert_eq!(items[0]["change"], "removed");
    assert!(items[0]["before"].is_object());
    assert!(items[0]["after"].is_null());
    assert_eq!(items[1]["signature_id"], 2);
    assert_eq!(items[1]["change"], "changed");
    assert_eq!(items[1]["before"]["rev"], 1);
    assert_eq!(items[1]["after"]["rev"], 2);
    assert_eq!(items[2]["signature_id"], 3);
    assert_eq!(items[2]["change"], "added");
    assert!(items[2]["before"].is_null());
    assert!(
        items[2]["after"]["signature"]
            .as_str()
            .unwrap()
            .contains("sid:3")
    );
    assert!(!body.to_string().contains(temp.0.to_str().unwrap()));

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/versions/20260102T000000Z/diff?limit=1&offset=1",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 3);
    assert_eq!(body["has_more"], true);
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["signature_id"], 2);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/versions/20260102T000000Z/diff?change=added",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["counts"]["total"], 3);
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["signature_id"], 3);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/versions/20260102T000000Z/diff?change=added,changed",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 2);
    let ids: Vec<u64> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["signature_id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![2, 3]);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/versions/20260102T000000Z/diff?against=current",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["from_version"], "20260102T000000Z");
    assert_eq!(body["counts"]["total"], 0);
    assert_eq!(body["total"], 0);
    assert!(body["items"].as_array().unwrap().is_empty());

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/versions/20260102T000000Z/diff?against=20260101T000000Z",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["from_version"], "20260101T000000Z");
    assert_eq!(body["total"], 3);

    let (status, body) = get_json(
        &app,
        &viewer,
        "/api/v1/rules/versions/20260101T000000Z/diff",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["from_version"].is_null());
    assert_eq!(body["counts"]["added"], 2);
    assert_eq!(body["total"], 2);

    for uri in [
        "/api/v1/rules/versions/20260102T000000Z/diff?change=foo",
        "/api/v1/rules/versions/20260102T000000Z/diff?change=",
        "/api/v1/rules/versions/20260102T000000Z/diff?limit=0",
        "/api/v1/rules/versions/20260102T000000Z/diff?offset=1000001",
        "/api/v1/rules/versions/20260102T000000Z/diff?against=a.b",
        "/api/v1/rules/versions/20260102T000000Z/diff?against=%2e%2e%2foutside",
        "/api/v1/rules/versions/bad.version/diff",
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
    }

    for uri in [
        "/api/v1/rules/versions/20260102T000000Z/diff?against=20990101T000000Z",
        "/api/v1/rules/versions/20990101T000000Z/diff",
        "/api/v1/rules/versions/20260102T000000Z/diff?against=20260103T000000Z",
    ] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
    }
}

#[tokio::test]
async fn missing_corrupt_and_symlinked_version_files_map_to_404_not_500() {
    let temp = TempDir(
        std::env::temp_dir().join(format!("sentinel-rules-degraded-{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(&temp.0);
    let rules_dir = temp.0.join("rules");
    setup_versions(&rules_dir);

    let degraded = [
        ("20260201T000000Z", "missing"),
        ("20260202T000000Z", "bad-json"),
        ("20260203T000000Z", "bad-utf8"),
        ("20260204T000000Z", "symlink"),
        ("20260205T000000Z", "long-line"),
        ("previous", "reserved"),
    ];
    for (name, kind) in degraded {
        let mut value = manifest("reserved-placeholder", "2025-12-31T00:00:00Z", 1, true);
        value.version = name.to_owned();
        versions::write_version(
            &rules_dir,
            &value,
            "alert tcp any any -> any any (msg:\"degraded\"; sid:88; rev:1;)\n",
            &[stored(
                88,
                1,
                "alert tcp any any -> any any (msg:\"degraded\"; sid:88; rev:1;)",
            )],
            &[],
        )
        .unwrap();
        let directory = versions::version_dir(&rules_dir, name);
        match kind {
            "missing" => std::fs::remove_file(directory.join("rules.jsonl")).unwrap(),
            "bad-json" => std::fs::write(directory.join("rules.jsonl"), b"{bad}\n").unwrap(),
            "bad-utf8" => {
                std::fs::write(directory.join("rules.jsonl"), [0xff_u8, 0xfe, b'\n']).unwrap()
            }
            "long-line" => std::fs::write(
                directory.join("rules.jsonl"),
                vec![b'x'; sentinel::rules::versions::MAX_RULE_LINE_BYTES + 1],
            )
            .unwrap(),
            "symlink" => {
                let target = rules_dir.parent().unwrap().join("rules-outside.jsonl");
                std::fs::write(
                    &target,
                    "{\"signature_id\":77,\"rev\":1,\"source\":\"s\",\"direction\":\"->\",\"signature\":null}\n",
                )
                .unwrap();
                std::fs::remove_file(directory.join("rules.jsonl")).unwrap();
                std::os::unix::fs::symlink(&target, directory.join("rules.jsonl")).unwrap();
            }
            _ => {}
        }
    }

    let app = test_app(rules_dir).await;
    let viewer = login(&app).await;
    let (status, listed) = get_json(&app, &viewer, "/api/v1/rules/versions").await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["total"], 5, "{listed}");
    let names: Vec<&str> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["version"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "20260102T000000Z",
            "20260101T000000Z",
            "20260205T000000Z",
            "20260203T000000Z",
            "20260202T000000Z"
        ]
    );
    assert!(!listed.to_string().contains("previous"), "{listed}");

    for name in ["20260201T000000Z", "20260204T000000Z"] {
        let (status, body) =
            get_json(&app, &viewer, &format!("/api/v1/rules/versions/{name}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name}: {body}");
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/rules/versions/{name}/diff"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name} diff: {body}");
    }
    for name in ["20260202T000000Z", "20260203T000000Z", "20260205T000000Z"] {
        let (status, body) =
            get_json(&app, &viewer, &format!("/api/v1/rules/versions/{name}")).await;
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
        let (status, body) = get_json(
            &app,
            &viewer,
            &format!("/api/v1/rules/versions/{name}/diff"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name} diff: {body}");
    }
    let (status, body) = get_json(&app, &viewer, "/api/v1/rules/versions/previous").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn rule_source_views_include_configured_format() {
    use sentinel::config::{RuleSourceConfig, RuleSourceFormat};

    let temp = TempDir(std::env::temp_dir().join(format!(
        "sentinel-rules-source-format-{}",
        std::process::id()
    )));
    let _ = std::fs::remove_dir_all(&temp.0);
    let app = test_app_with_sources(
        temp.0.join("rules"),
        vec![
            RuleSourceConfig {
                name: "ipsum".to_owned(),
                url: "https://example.test/levels/3.txt".to_owned(),
                auth_key: None,
                enabled: true,
                format: RuleSourceFormat::IpList,
            },
            RuleSourceConfig {
                name: "et/open".to_owned(),
                url: "https://example.test/et.tar.gz".to_owned(),
                auth_key: None,
                enabled: false,
                format: RuleSourceFormat::TarGz,
            },
            RuleSourceConfig {
                name: "custom".to_owned(),
                url: "https://example.test/custom.rules".to_owned(),
                auth_key: None,
                enabled: true,
                format: RuleSourceFormat::Rules,
            },
        ],
    )
    .await;
    let viewer = login(&app).await;

    for uri in ["/api/v1/rules/sources", "/api/v1/rules"] {
        let (status, body) = get_json(&app, &viewer, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        let items = body["items"]
            .as_array()
            .or_else(|| body["sources"].as_array())
            .unwrap_or_else(|| panic!("{uri}: missing source array in {body}"));
        let format_of = |name: &str| {
            items
                .iter()
                .find(|source| source["name"] == name)
                .unwrap_or_else(|| panic!("{uri}: {name} missing in {body}"))["format"]
                .as_str()
                .unwrap_or_else(|| panic!("{uri}: format missing in {body}"))
                .to_owned()
        };
        assert_eq!(format_of("ipsum"), "ip-list", "{uri}: {body}");
        assert_eq!(format_of("et/open"), "tar.gz", "{uri}: {body}");
        assert_eq!(format_of("custom"), "rules", "{uri}: {body}");
    }
}

#[tokio::test]
async fn effectiveness_validates_parameters_and_maps_unavailable_clickhouse() {
    let temp = TempDir(std::env::temp_dir().join(format!(
        "sentinel-rules-effectiveness-{}",
        std::process::id()
    )));
    let _ = std::fs::remove_dir_all(&temp.0);
    let rules_dir = temp.0.join("rules");
    setup_versions(&rules_dir);
    let app = test_app(rules_dir).await;

    // Unauthenticated reads stay hidden behind the RBAC middleware.
    let response = app
        .clone()
        .oneshot(get("/api/v1/rules/effectiveness?days=7"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let viewer = login(&app).await;
    let cases: [(&str, &str); 10] = [
        ("days=0", "days"),
        ("days=91", "days"),
        ("days=week", "days"),
        ("sort=name", "sort"),
        ("order=up", "order"),
        ("status=weird", "status"),
        ("enabled=maybe", "enabled"),
        ("limit=0", "limit"),
        ("offset=1000001", "offset"),
        ("q=", "q"),
    ];
    for (query, field) in cases {
        let uri = format!("/api/v1/rules/effectiveness?{query}");
        let (status, body) = get_json(&app, &viewer, &uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert_eq!(body["error"]["field"], field, "{uri}: {body}");
    }
    let long_q = "x".repeat(257);
    let uri = format!("/api/v1/rules/effectiveness?q={long_q}");
    let (status, body) = get_json(&app, &viewer, &uri).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["field"], "q");

    // Valid request reaches the catalog + ClickHouse path; the unreachable
    // port maps to 503 unavailable instead of hanging or returning 500.
    let (status, body) = get_json(&app, &viewer, "/api/v1/rules/effectiveness?days=7").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "unavailable");
}

async fn test_app_with_sources(
    rules_dir: PathBuf,
    sources: Vec<sentinel::config::RuleSourceConfig>,
) -> Router {
    let mut config = Config::default();
    config.auth.require_auth = true;
    config.rules.rules_dir = rules_dir;
    config.rules.sources = sources;
    config.storage.clickhouse = ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel_rules_manifest_unused".to_owned(),
        ..ClickHouseConfig::default()
    };
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    auth::create_user(
        store.pool(),
        "viewer1",
        PASSWORD,
        Role::Viewer,
        auth::PasswordConfig {
            memory_kib: 8,
            iterations: 1,
        },
    )
    .await
    .unwrap();
    let clickhouse = config.storage.clickhouse.clone();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    router(AppState {
        auth: AuthState::new(store, config.auth.clone()),
        config: Arc::new(config),
        store: Arc::new(ClickHouseStore::connect(&clickhouse).await.unwrap()),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    })
}

#[tokio::test]
async fn version_manifest_urls_mask_configured_literal_keys_and_keep_templates() {
    use sentinel::config::{RuleSourceConfig, RuleSourceFormat};

    let temp = TempDir(std::env::temp_dir().join(format!(
        "sentinel-rules-manifest-redact-{}",
        std::process::id()
    )));
    let _ = std::fs::remove_dir_all(&temp.0);
    let rules_dir = temp.0.join("rules");
    let version = "20260105T000000Z";
    let mut version_manifest = manifest(version, "2026-01-05T00:00:00Z", 1, true);
    version_manifest.sources = vec![
        SourceManifestEntry {
            name: "legacy".to_owned(),
            url: "https://example.test/literal-key/feed.rules".to_owned(),
            sha256: "abc".to_owned(),
            rules: 1,
            status: "success".to_owned(),
            message: None,
        },
        SourceManifestEntry {
            name: "template".to_owned(),
            url: "https://example.test/{auth_key}/feed.rules".to_owned(),
            sha256: "def".to_owned(),
            rules: 1,
            status: "success".to_owned(),
            message: None,
        },
        SourceManifestEntry {
            name: "unmatched".to_owned(),
            url: "https://example.test/unmatched-key/feed.rules".to_owned(),
            sha256: "ghi".to_owned(),
            rules: 1,
            status: "success".to_owned(),
            message: None,
        },
    ];
    let rules_rows = vec![stored(
        1,
        1,
        "alert tcp any any -> any any (msg:\"one\"; sid:1; rev:1;)",
    )];
    versions::write_version(
        &rules_dir,
        &version_manifest,
        "alert tcp any any -> any any (msg:\"one\"; sid:1; rev:1;)\n",
        &rules_rows,
        &[],
    )
    .unwrap();
    let app = test_app_with_sources(
        rules_dir,
        vec![
            RuleSourceConfig {
                name: "legacy".to_owned(),
                url: "https://example.test/literal-key/feed.rules".to_owned(),
                auth_key: Some("literal-key".to_owned()),
                enabled: true,
                format: RuleSourceFormat::Rules,
            },
            RuleSourceConfig {
                name: "template".to_owned(),
                url: "https://example.test/{auth_key}/feed.rules".to_owned(),
                auth_key: Some("literal-key".to_owned()),
                enabled: true,
                format: RuleSourceFormat::Rules,
            },
        ],
    )
    .await;
    let viewer = login(&app).await;
    let (status, detail) =
        get_json(&app, &viewer, &format!("/api/v1/rules/versions/{version}")).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let sources = detail["sources"].as_array().unwrap();
    let by_name = |name: &str| {
        sources
            .iter()
            .find(|source| source["name"] == name)
            .unwrap()
    };
    assert_eq!(
        by_name("legacy")["url"],
        "https://example.test/***/feed.rules"
    );
    assert_eq!(
        by_name("template")["url"],
        "https://example.test/{auth_key}/feed.rules"
    );
    assert_eq!(
        by_name("unmatched")["url"],
        "https://example.test/unmatched-key/feed.rules"
    );
    let raw = serde_json::to_string(&detail).unwrap();
    assert!(!raw.contains("literal-key"), "{raw}");

    let (status, listed) = get_json(&app, &viewer, "/api/v1/rules/versions").await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let raw = serde_json::to_string(&listed).unwrap();
    assert!(!raw.contains("literal-key"), "{raw}");
    assert!(raw.contains("https://example.test/***/feed.rules"), "{raw}");
    assert!(
        raw.contains("https://example.test/{auth_key}/feed.rules"),
        "{raw}"
    );
    assert!(
        raw.contains("https://example.test/unmatched-key/feed.rules"),
        "{raw}"
    );
}

#[tokio::test]
async fn version_manifest_urls_mask_active_secret_for_removed_source() {
    use sentinel::config::{RuleSourceConfig, RuleSourceFormat};
    use sentinel::settings::SecretStore;

    let temp = TempDir(std::env::temp_dir().join(format!(
        "sentinel-rules-manifest-removed-{}",
        std::process::id()
    )));
    let _ = std::fs::remove_dir_all(&temp.0);
    let rules_dir = temp.0.join("rules");
    let data_dir = temp.0.join("data");
    let version = "20260106T000000Z";
    let mut version_manifest = manifest(version, "2026-01-06T00:00:00Z", 1, true);
    version_manifest.sources = vec![
        SourceManifestEntry {
            name: "removed-source".to_owned(),
            url: "https://example.test/removed-key/feed.rules".to_owned(),
            sha256: "abc".to_owned(),
            rules: 1,
            status: "success".to_owned(),
            message: None,
        },
        SourceManifestEntry {
            name: "template".to_owned(),
            url: "https://example.test/{auth_key}/feed.rules".to_owned(),
            sha256: "def".to_owned(),
            rules: 1,
            status: "success".to_owned(),
            message: None,
        },
    ];
    let rules_rows = vec![stored(
        1,
        1,
        "alert tcp any any -> any any (msg:\"one\"; sid:1; rev:1;)",
    )];
    versions::write_version(
        &rules_dir,
        &version_manifest,
        "alert tcp any any -> any any (msg:\"one\"; sid:1; rev:1;)\n",
        &rules_rows,
        &[],
    )
    .unwrap();

    let mut config = Config::default();
    config.auth.require_auth = true;
    config.paths.data_dir = data_dir;
    config.rules.rules_dir = rules_dir;
    config.rules.sources = vec![RuleSourceConfig {
        name: "template".to_owned(),
        url: "https://example.test/{auth_key}/feed.rules".to_owned(),
        auth_key: Some("configured-key".to_owned()),
        enabled: true,
        format: RuleSourceFormat::Rules,
    }];
    config.storage.clickhouse = ClickHouseConfig {
        url: "http://127.0.0.1:1".to_owned(),
        database: "sentinel_rules_manifest_removed_unused".to_owned(),
        ..ClickHouseConfig::default()
    };
    let store = SecretStore::for_config(&config);
    let active = store.active_dir().join(SecretStore::file_name(
        "rules.sources.removed-source.auth_key",
    ));
    std::fs::create_dir_all(active.parent().unwrap()).unwrap();
    std::fs::write(&active, "removed-key").unwrap();

    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    auth::create_user(
        sqlite.pool(),
        "viewer1",
        PASSWORD,
        Role::Viewer,
        auth::PasswordConfig {
            memory_kib: 8,
            iterations: 1,
        },
    )
    .await
    .unwrap();
    let clickhouse = config.storage.clickhouse.clone();
    let settings = Arc::new(sentinel::settings::SettingsRuntime::new(config.clone()));
    let app = router(AppState {
        auth: AuthState::new(sqlite, config.auth.clone()),
        config: Arc::new(config),
        store: Arc::new(ClickHouseStore::connect(&clickhouse).await.unwrap()),
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    let viewer = login(&app).await;
    let (status, detail) =
        get_json(&app, &viewer, &format!("/api/v1/rules/versions/{version}")).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let sources = detail["sources"].as_array().unwrap();
    let by_name = |name: &str| {
        sources
            .iter()
            .find(|source| source["name"] == name)
            .unwrap()
    };
    assert_eq!(
        by_name("removed-source")["url"],
        "https://example.test/***/feed.rules"
    );
    assert_eq!(
        by_name("template")["url"],
        "https://example.test/{auth_key}/feed.rules"
    );
    let raw = serde_json::to_string(&detail).unwrap();
    assert!(!raw.contains("removed-key"), "{raw}");

    let (status, listed) = get_json(&app, &viewer, "/api/v1/rules/versions").await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let raw = serde_json::to_string(&listed).unwrap();
    assert!(!raw.contains("removed-key"), "{raw}");
    assert!(raw.contains("https://example.test/***/feed.rules"), "{raw}");
    assert!(
        raw.contains("https://example.test/{auth_key}/feed.rules"),
        "{raw}"
    );
}
