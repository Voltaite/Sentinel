//! `sentinel sensor status` tests (PLAN.md §6.12).
//!
//! Default tests point ClickHouse at a closed localhost port: the command
//! must still exit 0, report `clickhouse.available = false`, render `degraded`
//! and raise the `clickhouse_unavailable` alert. The ignored live-ClickHouse
//! test covers the real schema/query path.

mod support;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use sentinel::auth::AuthState;
use sentinel::config::Config;
use sentinel::observe::collect_sensor_status;
use sentinel::server::{AppState, WebSource, router};
use sentinel::settings::{
    SECRET_CLICKHOUSE_PASSWORD, SecretStore, SettingsPatch, SettingsRuntime,
    applied_config_read_only, apply_current, initialize_for_serve, patch_desired,
};
use sentinel::store::{ClickHouseStore, SqliteStore};
use sentinel::telemetry::{CaptureCounters, Telemetry};
use tower::ServiceExt;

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
            "sentinel-sensor-status-{tag}-{}-{nanos}",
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

fn unused_localhost_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("http://127.0.0.1:{port}")
}

fn test_config(root: &Path) -> Config {
    let mut config = Config::default();
    config.sensor.id = "sensor-status-test".to_owned();
    config.sensor.interface = "lo".to_owned();
    config.capture.interface = None;
    config.paths.data_dir = root.join("data");
    config.paths.log_dir = root.join("log");
    config.paths.run_dir = root.join("run");
    config.paths.pcap_dir = root.join("pcap");
    config.storage.sqlite.path = root.join("data").join("sentinel.db");
    config.storage.clickhouse.url = unused_localhost_url();
    config.storage.clickhouse.database = "sentinel_status_test".to_owned();
    config.storage.clickhouse.spool_dir = root.join("spool");
    config.geoip.dir = root.join("geoip");
    config.geoip.enabled = false;
    config.rules.rules_dir = root.join("rules");
    config.rules.sources_dir = root.join("rules/sources");
    config.rules.staging_dir = root.join("rules/staging");
    config.rules.overrides_dir = root.join("rules/overrides");
    config.pcap.flows_dir = root.join("pcap/flows");
    config.capture.ring_dir = root.join("pcap/ring");
    config.suricata.eve_socket = root.join("run/eve.sock");
    config.suricata.command_socket = root.join("run/command.sock");
    config
}

fn config_toml(config: &Config) -> String {
    format!(
        "[sensor]\nid = {:?}\ninterface = \"lo\"\n\n\
         [capture]\nring_dir = {:?}\n\n\
         [pcap]\nflows_dir = {:?}\n\n\
         [storage.sqlite]\npath = {:?}\n\n\
         [storage.clickhouse]\nurl = {:?}\ndatabase = {:?}\nspool_dir = {:?}\n\n\
         [paths]\ndata_dir = {:?}\nlog_dir = {:?}\nrun_dir = {:?}\npcap_dir = {:?}\n\n\
         [suricata]\neve_socket = {:?}\ncommand_socket = {:?}\n\n\
         [geoip]\ndir = {:?}\nenabled = false\n\n\
         [rules]\nrules_dir = {:?}\nsources_dir = {:?}\nstaging_dir = {:?}\noverrides_dir = {:?}\n",
        config.sensor.id,
        config.capture.ring_dir,
        config.pcap.flows_dir,
        config.storage.sqlite.path,
        config.storage.clickhouse.url,
        config.storage.clickhouse.database,
        config.storage.clickhouse.spool_dir,
        config.paths.data_dir,
        config.paths.log_dir,
        config.paths.run_dir,
        config.paths.pcap_dir,
        config.suricata.eve_socket,
        config.suricata.command_socket,
        config.geoip.dir,
        config.rules.rules_dir,
        config.rules.sources_dir,
        config.rules.staging_dir,
        config.rules.overrides_dir,
    )
}

fn cli_command(binary: &str, config_path: &Path, extra: &[&str]) -> Command {
    let mut command = Command::new(binary);
    command
        .arg("--config")
        .arg(config_path)
        .args(extra)
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY");
    command
}

fn alert_codes(report: &sentinel::observe::SensorStatusReport) -> Vec<&str> {
    report
        .alerts
        .iter()
        .map(|alert| alert.code.as_str())
        .collect()
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

struct RestoreMode {
    path: PathBuf,
    mode: u32,
}

impl RestoreMode {
    fn readonly_dir(path: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let old = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o500)).unwrap();
        Self {
            path: path.to_path_buf(),
            mode: old,
        }
    }
}

impl Drop for RestoreMode {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
    }
}

#[tokio::test]
async fn library_report_degrades_when_clickhouse_is_unreachable() {
    let root = TempRoot::new("library");
    let config = test_config(&root.path);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    drop(store);
    std::fs::create_dir_all(&config.storage.clickhouse.spool_dir).unwrap();
    std::fs::write(
        config.storage.clickhouse.spool_dir.join("spool-1.jsonl"),
        b"12345",
    )
    .unwrap();

    // A failed rule reload in the status file raises its own alert.
    std::fs::create_dir_all(&config.rules.rules_dir).unwrap();
    std::fs::write(
        config.rules.rules_dir.join("status.json"),
        r#"{
            "current_version": "v1",
            "consecutive_failures": 1,
            "last_error": "reload failed: timeout",
            "last_update": {
                "at": "2026-01-01T00:00:00Z",
                "status": "failed",
                "message": "reload failed: timeout",
                "rules": 0,
                "added": 0,
                "removed": 0,
                "changed": 0
            }
        }"#,
    )
    .unwrap();

    let report = collect_sensor_status(&config, chrono::Utc::now()).await;
    assert_eq!(report.sensor_id, "sensor-status-test");
    assert_eq!(report.interface, "lo");
    assert!(!report.clickhouse.available);
    assert!(report.clickhouse.error.is_some());
    assert_eq!(report.memcap.status, "not_collected");
    assert!(report.memcap.flow.is_none());
    assert!(report.bandwidth_bps.is_none());
    assert_eq!(report.spool.files, 1);
    assert_eq!(report.spool.bytes, 5);
    assert_eq!(report.rules.last_update_status.as_deref(), Some("failed"));
    let codes = alert_codes(&report);
    assert!(
        codes.contains(&"clickhouse_unavailable"),
        "alerts: {codes:?}"
    );
    assert!(codes.contains(&"rule_reload_failed"), "alerts: {codes:?}");
    // The explicitly migrated SQLite database lets the read-only GeoIP query
    // succeed without creating or writing anything.
    assert!(report.geoip.available, "geoip: {:?}", report.geoip);
    assert!(report.geoip.error.is_none());
}

#[tokio::test]
async fn missing_sqlite_is_not_created_and_geoip_is_unavailable() {
    let root = TempRoot::new("no-db");
    let config = test_config(&root.path);
    let report = collect_sensor_status(&config, chrono::Utc::now()).await;
    assert!(
        !config.storage.sqlite.path.exists(),
        "sensor status must not create SQLite"
    );
    assert!(
        !config.paths.data_dir.exists(),
        "sensor status must not create the data directory"
    );
    assert!(!report.geoip.available);
    assert!(report.geoip.error.is_some());
    assert!(!report.clickhouse.available);
    assert!(alert_codes(&report).contains(&"clickhouse_unavailable"));
}

#[tokio::test]
async fn api_sensor_exposes_alerts_and_new_telemetry_fields() {
    let root = TempRoot::new("api");
    let mut config = test_config(&root.path);
    config.auth.require_auth = false;
    config.storage.clickhouse.password = "api-secret-should-not-leak".to_owned();
    config.pcap.mode = Some(sentinel::config::PcapMode::All);
    config.pcap.ring_file_bytes = 8 * 1024 * 1024;
    config.pcap.ring_max_files = 4;
    config.pcap.ring_budget_bytes = 64 * 1024 * 1024;
    config.pcap.retention_days = 17;
    std::fs::create_dir_all(config.pcap.flows_dir.join("2026/12/18")).unwrap();
    std::fs::write(
        config.pcap.flows_dir.join("2026/12/18/1.pcap.zst"),
        vec![1u8; 13],
    )
    .unwrap();
    std::fs::create_dir_all(&config.capture.ring_dir).unwrap();
    std::fs::write(
        config
            .capture
            .ring_dir
            .join("sentinel-alert-1-1700000000.pcap"),
        vec![2u8; 29],
    )
    .unwrap();
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .unwrap(),
    );
    let settings = Arc::new(SettingsRuntime::new(config.clone()));
    settings.attach_pcap_settings(Some(sentinel::pcap::PcapRuntimeSettings::from_config(
        &config,
    )));
    let telemetry = Arc::new(Telemetry::new(16));

    let now = chrono::Utc::now();
    telemetry.record_event();
    for (offset, packets) in [(2, 1000), (0, 3000)] {
        telemetry
            .record_capture(CaptureCounters {
                observed_at: now - chrono::Duration::seconds(offset),
                uptime_seconds: 100,
                kernel_packets: packets,
                kernel_drops: 4,
                kernel_ifdrops: 0,
                decode_errors: 1,
                capture_errors: 0,
                eve_events: 7,
                eve_lag_ms: 30,
                insert_queue_depth: 2,
                clickhouse_parts: 0,
            })
            .await;
    }

    let app = router(AppState {
        auth: AuthState::new(store, config.auth.clone()),
        config: Arc::new(config.clone()),
        store: clickhouse,
        started: Instant::now() - Duration::from_secs(5),
        web: WebSource::Embedded,
        telemetry,
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/sensor")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let raw = String::from_utf8_lossy(&bytes);
    assert!(
        !raw.contains("api-secret-should-not-leak"),
        "API response leaked the ClickHouse password: {raw}"
    );
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["clickhouse_storage"]["status"], "not_collected");
    assert_eq!(json["clickhouse_storage"]["error"], "unavailable");

    assert!(json["last_event_at"].is_string(), "{json}");
    assert_eq!(json["eve_lag_ms"], 30);
    assert_eq!(json["capture"]["bandwidth_bps"], serde_json::Value::Null);
    let pps = json["capture_pps"].as_f64().expect("capture_pps");
    assert!((pps - 1000.0).abs() < 1e-6, "pps={pps}");
    assert_eq!(json["capture"]["kernel_drops"], 4);
    assert!(json["disk"].is_object(), "{json}");
    assert!(json["disk"]["used_percent"].is_number());
    assert!(json["disk"]["free_bytes"].is_number());
    let disks = json["disks"].as_array().expect("disks");
    assert!(!disks.is_empty());
    let ring_path = config.capture.ring_dir.display().to_string();
    assert!(
        disks.iter().any(|disk| disk["paths"]
            .as_array()
            .is_some_and(|paths| paths.iter().any(|path| path == &ring_path))),
        "ring directory must be sampled in disks: {disks:?}"
    );
    assert_eq!(json["memcap"]["status"], "not_collected");
    assert!(json["clickhouse_storage"].is_object());
    assert_eq!(json["capture"]["eve_events"], 7);
    assert_eq!(json["capture"]["insert_queue_depth"], 2);
    assert!(json["rules"].is_object(), "{json}");
    assert!(json["interface_up"].is_boolean(), "{json}");
    let policy = &json["pcap_policy"];
    assert_eq!(policy["mode"], "all");
    assert_eq!(policy["configured_mode"], "all");
    assert_eq!(policy["restart_required"], false);
    assert_eq!(policy["retention_days"], 17);
    assert_eq!(policy["flows_files"], 1);
    assert_eq!(policy["flows_bytes"], 13);
    assert_eq!(policy["flows_max_bytes"], config.pcap.max_bytes);
    assert_eq!(policy["ring_files"], 1);
    assert_eq!(policy["ring_bytes"], 29);
    assert_eq!(policy["ring_budget_bytes"], 64 * 1024 * 1024);
    assert_eq!(policy["ring_file_bytes"], 8 * 1024 * 1024);
    assert_eq!(policy["ring_max_files"], 4);
    assert_eq!(policy["ring_cleanup_enabled"], true);
    assert_eq!(
        policy["disk_high_watermark"],
        config.pcap.disk_high_watermark
    );
    assert_eq!(policy["per_flow_max_bytes"], config.pcap.per_flow_max_bytes);
    assert_eq!(policy["extract_before_sec"], config.pcap.extract_before_sec);
    assert_eq!(policy["extract_after_sec"], config.pcap.extract_after_sec);
    assert_eq!(
        policy["flows_dir"],
        config.pcap.flows_dir.display().to_string()
    );
    assert_eq!(
        policy["ring_dir"],
        config.capture.ring_dir.display().to_string()
    );
    let alerts = json["alerts"].as_array().expect("alerts array");
    for code in ["kernel_drops", "clickhouse_unavailable"] {
        assert!(
            alerts.iter().any(|alert| alert["code"] == code),
            "missing {code}: {alerts:?}"
        );
    }
}

#[tokio::test]
async fn api_sensor_reports_off_mode_without_pcap_runtime() {
    let root = TempRoot::new("api-off");
    let mut config = test_config(&root.path);
    config.auth.require_auth = false;
    config.pcap.mode = Some(sentinel::config::PcapMode::Off);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .unwrap(),
    );
    let settings = Arc::new(SettingsRuntime::new(config.clone()));
    let app = router(AppState {
        auth: AuthState::new(store, config.auth.clone()),
        config: Arc::new(config.clone()),
        store: clickhouse,
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/sensor")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        json["pcap"].is_null(),
        "mode=off must not report pcap counters"
    );
    let policy = &json["pcap_policy"];
    assert_eq!(policy["mode"], "off");
    assert_eq!(policy["configured_mode"], "off");
    assert_eq!(policy["restart_required"], false);
    assert_eq!(policy["ring_cleanup_enabled"], false);
}

#[tokio::test]
async fn collect_sensor_status_uses_applied_config_and_secrets_read_only() {
    let root = TempRoot::new("applied");
    let file_config = test_config(&root.path);
    let store = SqliteStore::connect(&file_config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let runtime = SettingsRuntime::new(file_config.clone());
    let patch = SettingsPatch {
        sensor_id: Some("sensor-applied".to_owned()),
        storage_database: Some("applied_db".to_owned()),
        pcap_disk_high_watermark: Some(0.55),
        storage_clickhouse_password: Some("applied-ch-secret".to_owned()),
        ..SettingsPatch::default()
    };
    patch_desired(store.pool(), &file_config, &patch, None)
        .await
        .unwrap();
    apply_current(store.pool(), &file_config, &runtime, None, false)
        .await
        .unwrap();

    // A rule-source auth_key stored in the active secret store and listed in
    // the applied version's secret_keys must reach the effective config.
    let auth_key = "rules.sources.et/open.auth_key";
    let secrets = SecretStore::for_config(&file_config);
    secrets
        .set_pending(auth_key, Some("rule-auth-secret"))
        .unwrap();
    let commit = secrets.commit(&[], &[auth_key.to_owned()]).unwrap();
    commit.disarm();
    secrets.discard_pending();
    let keys_json: String = sqlx::query_scalar(
        "SELECT secret_keys FROM config_versions WHERE status = 'applied' \
         ORDER BY version DESC LIMIT 1",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    let mut keys: Vec<String> = serde_json::from_str(&keys_json).unwrap();
    keys.push(auth_key.to_owned());
    sqlx::query("UPDATE config_versions SET secret_keys = ? WHERE status = 'applied'")
        .bind(serde_json::to_string(&keys).unwrap())
        .execute(store.pool())
        .await
        .unwrap();

    // A pending (unapplied) secret must not override the active applied one.
    secrets
        .set_pending(SECRET_CLICKHOUSE_PASSWORD, Some("pending-ch-secret"))
        .unwrap();
    let pending_path = file_config
        .paths
        .data_dir
        .join("secrets/pending")
        .join(SecretStore::file_name(SECRET_CLICKHOUSE_PASSWORD));
    let pending_bytes_before = std::fs::read(&pending_path).unwrap();

    let effective = applied_config_read_only(store.pool(), &file_config)
        .await
        .expect("applied config");
    assert_eq!(effective.sensor.id, "sensor-applied");
    assert_eq!(effective.storage.clickhouse.database, "applied_db");
    assert!((effective.pcap.disk_high_watermark - 0.55).abs() < 1e-9);
    assert_eq!(effective.storage.clickhouse.password, "applied-ch-secret");
    assert_ne!(effective.storage.clickhouse.password, "pending-ch-secret");
    assert_eq!(
        effective
            .rules
            .sources
            .iter()
            .find(|source| source.name == "et/open")
            .unwrap()
            .auth_key
            .as_deref(),
        Some("rule-auth-secret")
    );

    let desired_before: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(store.pool())
            .await
            .unwrap();
    let versions_before: i64 = sqlx::query_scalar("SELECT count(*) FROM config_versions")
        .fetch_one(store.pool())
        .await
        .unwrap();
    // Close the setup pool completely so no background WAL checkpoint can
    // make the baseline byte image change after the read-only run.
    store.pool().close().await;
    drop(store);
    let db_bytes_before = std::fs::read(&file_config.storage.sqlite.path).unwrap();

    let report = collect_sensor_status(&file_config, chrono::Utc::now()).await;
    assert_eq!(report.sensor_id, "sensor-applied");
    assert_eq!(report.clickhouse_database, "applied_db");
    assert!((report.disk.threshold_ratio - 0.55).abs() < 1e-9);
    assert!(
        report
            .disks
            .iter()
            .all(|target| (target.threshold_ratio - 0.55).abs() < 1e-9)
    );
    assert!(
        report
            .clickhouse
            .error
            .as_deref()
            .is_some_and(|error| !error.contains("applied-ch-secret")),
        "secret leaked in clickhouse error: {:?}",
        report.clickhouse.error
    );
    assert_eq!(
        std::fs::read(&file_config.storage.sqlite.path).unwrap(),
        db_bytes_before,
        "collect_sensor_status must not write SQLite"
    );
    assert_eq!(
        std::fs::read(&pending_path).unwrap(),
        pending_bytes_before,
        "read-only status must not touch pending secrets"
    );
    let store_after = SqliteStore::connect(&file_config.storage.sqlite.path)
        .await
        .unwrap();
    let desired_after: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(store_after.pool())
            .await
            .unwrap();
    let versions_after: i64 = sqlx::query_scalar("SELECT count(*) FROM config_versions")
        .fetch_one(store_after.pool())
        .await
        .unwrap();
    assert_eq!(desired_after, desired_before);
    assert_eq!(versions_after, versions_before);
    drop(store_after);

    // Same applied configuration through the real CLI binary.
    let config_path = root.path.join("sentinel.toml");
    std::fs::write(&config_path, config_toml(&file_config)).unwrap();
    let binary = env!("CARGO_BIN_EXE_sentinel");
    let output = cli_command(binary, &config_path, &["sensor", "status", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "sensor status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("applied-ch-secret")
            && !stdout.contains("pending-ch-secret")
            && !stdout.contains("rule-auth-secret"),
        "CLI output leaked a secret"
    );
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["sensor_id"], "sensor-applied");
    assert_eq!(json["clickhouse_database"], "applied_db");
    assert!((json["disk"]["threshold_ratio"].as_f64().unwrap() - 0.55).abs() < 1e-9);
    assert_eq!(
        std::fs::read(&file_config.storage.sqlite.path).unwrap(),
        db_bytes_before,
        "CLI sensor status must not write SQLite"
    );
}

#[tokio::test]
async fn corrupted_applied_snapshot_falls_back_to_file_config() {
    let root = TempRoot::new("corrupt-applied");
    let file_config = test_config(&root.path);
    let store = SqliteStore::connect(&file_config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let runtime = SettingsRuntime::new(file_config.clone());
    let patch = SettingsPatch {
        sensor_id: Some("corrupt-should-not-win".to_owned()),
        storage_database: Some("corrupt_db".to_owned()),
        ..SettingsPatch::default()
    };
    patch_desired(store.pool(), &file_config, &patch, None)
        .await
        .unwrap();
    apply_current(store.pool(), &file_config, &runtime, None, false)
        .await
        .unwrap();
    sqlx::query("UPDATE config_versions SET config_toml = ? WHERE status = 'applied'")
        .bind("not = [ valid toml")
        .execute(store.pool())
        .await
        .unwrap();
    assert!(
        applied_config_read_only(store.pool(), &file_config)
            .await
            .is_none()
    );
    store.pool().close().await;
    drop(store);

    let report = collect_sensor_status(&file_config, chrono::Utc::now()).await;
    assert_eq!(report.sensor_id, "sensor-status-test");
    assert_eq!(report.clickhouse_database, "sentinel_status_test");
    assert!(report.geoip.available, "geoip: {:?}", report.geoip);
}

#[tokio::test]
async fn empty_or_comment_only_applied_snapshots_fall_back_to_file_config() {
    let root = TempRoot::new("empty-snapshots");
    let file_config = test_config(&root.path);
    let store = SqliteStore::connect(&file_config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let runtime = SettingsRuntime::new(file_config.clone());
    let patch = SettingsPatch {
        sensor_id: Some("empty-snapshot-should-not-win".to_owned()),
        storage_database: Some("empty_snapshot_db".to_owned()),
        ..SettingsPatch::default()
    };
    patch_desired(store.pool(), &file_config, &patch, None)
        .await
        .unwrap();
    apply_current(store.pool(), &file_config, &runtime, None, false)
        .await
        .unwrap();

    for raw in ["", "   ", "# empty", "[auth]"] {
        sqlx::query("UPDATE config_versions SET config_toml = ? WHERE status = 'applied'")
            .bind(raw)
            .execute(store.pool())
            .await
            .unwrap();

        assert!(
            applied_config_read_only(store.pool(), &file_config)
                .await
                .is_none(),
            "raw snapshot {raw:?} must fall back"
        );
        let effective = initialize_for_serve(store.pool(), &file_config)
            .await
            .unwrap();
        assert_eq!(
            effective.sensor.id, "sensor-status-test",
            "initialize_for_serve raw snapshot {raw:?}"
        );
        assert_eq!(
            effective.storage.clickhouse.database,
            "sentinel_status_test"
        );

        let versions_before: i64 = sqlx::query_scalar("SELECT count(*) FROM config_versions")
            .fetch_one(store.pool())
            .await
            .unwrap();
        let desired_before: String =
            sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
                .fetch_one(store.pool())
                .await
                .unwrap();

        let report = collect_sensor_status(&file_config, chrono::Utc::now()).await;
        assert_eq!(report.sensor_id, "sensor-status-test", "{raw:?}");
        assert_eq!(
            report.clickhouse_database, "sentinel_status_test",
            "{raw:?}"
        );
        assert!(report.geoip.available, "{raw:?}: {:?}", report.geoip);

        let versions_after: i64 = sqlx::query_scalar("SELECT count(*) FROM config_versions")
            .fetch_one(store.pool())
            .await
            .unwrap();
        let desired_after: String =
            sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
                .fetch_one(store.pool())
                .await
                .unwrap();
        let stored_after: String = sqlx::query_scalar(
            "SELECT config_toml FROM config_versions WHERE status = 'applied' \
             ORDER BY version DESC LIMIT 1",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(versions_after, versions_before);
        assert_eq!(desired_after, desired_before);
        assert_eq!(stored_after, raw, "collect must not rewrite snapshots");
    }
    store.pool().close().await;
    drop(store);
}

#[tokio::test]
async fn shm_without_wal_degrades_without_creating_files() {
    let root = TempRoot::new("ro-shm-only");
    let config = test_config(&root.path);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let runtime = SettingsRuntime::new(config.clone());
    let patch = SettingsPatch {
        sensor_id: Some("should-not-be-read".to_owned()),
        ..SettingsPatch::default()
    };
    patch_desired(store.pool(), &config, &patch, None)
        .await
        .unwrap();
    apply_current(store.pool(), &config, &runtime, None, false)
        .await
        .unwrap();
    store.pool().close().await;
    drop(store);

    let db = &config.storage.sqlite.path;
    let wal = sidecar(db, "-wal");
    let shm = sidecar(db, "-shm");
    assert!(!wal.exists() && !shm.exists());
    std::fs::write(&shm, b"shm-placeholder").unwrap();
    let entries_before = entry_names(&config.paths.data_dir);
    let db_bytes_before = std::fs::read(db).unwrap();
    let shm_bytes_before = std::fs::read(&shm).unwrap();

    let _guard = RestoreMode::readonly_dir(&config.paths.data_dir);
    let report = collect_sensor_status(&config, chrono::Utc::now()).await;
    assert_eq!(report.sensor_id, "sensor-status-test");
    assert!(!report.geoip.available);
    assert!(
        report
            .geoip
            .error
            .as_deref()
            .is_some_and(|error| error.contains("shm") || error.contains("-wal")),
        "geoip error: {:?}",
        report.geoip.error
    );
    assert_eq!(entry_names(&config.paths.data_dir), entries_before);
    assert!(!wal.exists(), "read-only status must not create -wal");
    assert_eq!(std::fs::read(db).unwrap(), db_bytes_before);
    assert_eq!(std::fs::read(&shm).unwrap(), shm_bytes_before);
}

#[tokio::test]
async fn readonly_clean_sqlite_works_in_readonly_directory_without_sidecars() {
    let root = TempRoot::new("ro-clean");
    let config = test_config(&root.path);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let runtime = SettingsRuntime::new(config.clone());
    let patch = SettingsPatch {
        sensor_id: Some("readonly-applied".to_owned()),
        ..SettingsPatch::default()
    };
    patch_desired(store.pool(), &config, &patch, None)
        .await
        .unwrap();
    apply_current(store.pool(), &config, &runtime, None, false)
        .await
        .unwrap();
    store.pool().close().await;
    drop(store);

    let db = &config.storage.sqlite.path;
    let wal = sidecar(db, "-wal");
    let shm = sidecar(db, "-shm");
    assert!(!wal.exists() && !shm.exists(), "clean close left sidecars");
    let data_dir = &config.paths.data_dir;
    let entries_before = entry_names(data_dir);
    let db_bytes_before = std::fs::read(db).unwrap();

    let _guard = RestoreMode::readonly_dir(data_dir);
    let report = collect_sensor_status(&config, chrono::Utc::now()).await;
    assert_eq!(report.sensor_id, "readonly-applied");
    assert!(report.geoip.available, "geoip: {:?}", report.geoip);
    assert_eq!(entry_names(data_dir), entries_before);
    assert!(
        !wal.exists() && !shm.exists(),
        "immutable read created sidecars"
    );
    assert_eq!(std::fs::read(db).unwrap(), db_bytes_before);
}

#[tokio::test]
async fn readonly_wal_reader_sees_committed_config_without_creating_files() {
    let root = TempRoot::new("ro-wal");
    let config = test_config(&root.path);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let runtime = SettingsRuntime::new(config.clone());
    for sensor_id in ["wal-first", "wal-applied"] {
        let patch = SettingsPatch {
            sensor_id: Some(sensor_id.to_owned()),
            ..SettingsPatch::default()
        };
        patch_desired(store.pool(), &config, &patch, None)
            .await
            .unwrap();
        apply_current(store.pool(), &config, &runtime, None, false)
            .await
            .unwrap();
    }
    // Keep a serve-style writer connection open with its WAL/SHM present.
    let writer = store.pool().acquire().await.unwrap();
    let db = &config.storage.sqlite.path;
    let wal = sidecar(db, "-wal");
    let shm = sidecar(db, "-shm");
    assert!(
        wal.exists(),
        "WAL missing: {:?}",
        entry_names(&config.paths.data_dir)
    );
    assert!(
        shm.exists(),
        "SHM missing: {:?}",
        entry_names(&config.paths.data_dir)
    );
    let entries_before = entry_names(&config.paths.data_dir);
    let db_bytes_before = std::fs::read(db).unwrap();
    let wal_bytes_before = std::fs::read(&wal).unwrap();
    assert!(
        !wal_bytes_before.is_empty(),
        "WAL should hold committed pages"
    );

    let report = collect_sensor_status(&config, chrono::Utc::now()).await;
    assert_eq!(report.sensor_id, "wal-applied");
    assert!(report.geoip.available, "geoip: {:?}", report.geoip);
    assert_eq!(entry_names(&config.paths.data_dir), entries_before);
    assert_eq!(
        std::fs::read(db).unwrap(),
        db_bytes_before,
        "read-only WAL reader must not modify the main DB"
    );
    assert_eq!(
        std::fs::read(&wal).unwrap(),
        wal_bytes_before,
        "read-only WAL reader must not modify -wal"
    );

    drop(writer);
    store.pool().close().await;
    drop(store);
}

#[tokio::test]
async fn wal_without_shm_in_readonly_directory_degrades_without_creating_files() {
    let root = TempRoot::new("ro-wal-noshm");
    let config = test_config(&root.path);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let runtime = SettingsRuntime::new(config.clone());
    let patch = SettingsPatch {
        sensor_id: Some("should-not-be-read".to_owned()),
        ..SettingsPatch::default()
    };
    patch_desired(store.pool(), &config, &patch, None)
        .await
        .unwrap();
    apply_current(store.pool(), &config, &runtime, None, false)
        .await
        .unwrap();
    store.pool().close().await;
    drop(store);

    let db = &config.storage.sqlite.path;
    let wal = sidecar(db, "-wal");
    let shm = sidecar(db, "-shm");
    assert!(!wal.exists() && !shm.exists());
    std::fs::write(&wal, b"wal-placeholder").unwrap();
    assert!(!shm.exists());
    let entries_before = entry_names(&config.paths.data_dir);
    let db_bytes_before = std::fs::read(db).unwrap();
    let wal_bytes_before = std::fs::read(&wal).unwrap();

    let _guard = RestoreMode::readonly_dir(&config.paths.data_dir);
    let report = collect_sensor_status(&config, chrono::Utc::now()).await;
    // Degraded: file config is used and GeoIP is unavailable.
    assert_eq!(report.sensor_id, "sensor-status-test");
    assert!(!report.geoip.available);
    assert!(
        report
            .geoip
            .error
            .as_deref()
            .is_some_and(|error| error.contains("shm") || error.contains("-wal")),
        "geoip error: {:?}",
        report.geoip.error
    );
    assert_eq!(entry_names(&config.paths.data_dir), entries_before);
    assert!(!shm.exists(), "read-only status must not create -shm");
    assert_eq!(std::fs::read(db).unwrap(), db_bytes_before);
    assert_eq!(std::fs::read(&wal).unwrap(), wal_bytes_before);
}

#[tokio::test]
async fn api_sensor_uses_applied_config_watermark() {
    let root = TempRoot::new("api-applied");
    let mut config = test_config(&root.path);
    config.auth.require_auth = false;
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let settings = Arc::new(SettingsRuntime::new(config.clone()));
    let patch = SettingsPatch {
        sensor_id: Some("sensor-api-applied".to_owned()),
        pcap_disk_high_watermark: Some(0.55),
        ..SettingsPatch::default()
    };
    patch_desired(store.pool(), &config, &patch, None)
        .await
        .unwrap();
    apply_current(store.pool(), &config, &settings, None, false)
        .await
        .unwrap();

    let clickhouse = Arc::new(
        ClickHouseStore::connect(&config.storage.clickhouse)
            .await
            .unwrap(),
    );
    let app = router(AppState {
        auth: AuthState::new(store, config.auth.clone()),
        config: Arc::new(config.clone()),
        store: clickhouse,
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings,
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/sensor")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["id"], "sensor-api-applied");
    assert!(
        (json["disk"]["alert_threshold_percent"].as_f64().unwrap() - 55.0).abs() < 1e-9,
        "{json}"
    );
    assert!(
        json["disks"][0]["threshold_ratio"]
            .as_f64()
            .is_some_and(|value| (value - 0.55).abs() < 1e-9),
        "{json}"
    );
    assert_eq!(json["memcap"]["status"], "not_collected");
}

#[tokio::test]
async fn cli_sensor_status_outputs_json_and_text_without_clickhouse() {
    let root = TempRoot::new("cli");
    let config = test_config(&root.path);
    let config_path = root.path.join("sentinel.toml");
    std::fs::write(&config_path, config_toml(&config)).unwrap();
    let binary = env!("CARGO_BIN_EXE_sentinel");

    let output = cli_command(binary, &config_path, &["sensor", "status", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "sensor status --json must exit 0: status={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "stdout is not JSON ({err}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(report["sensor_id"], "sensor-status-test");
    assert_eq!(report["clickhouse"]["available"], false);
    assert_eq!(report["memcap"]["status"], "not_collected");
    assert!(report["bandwidth_bps"].is_null());
    assert!(report["rules"].is_object());
    assert!(report["disk"].is_object());
    let alerts = report["alerts"].as_array().expect("alerts array");
    assert!(
        alerts
            .iter()
            .any(|alert| alert["code"] == "clickhouse_unavailable"),
        "alerts: {alerts:?}"
    );

    let output = cli_command(binary, &config_path, &["sensor", "status"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "sensor status must exit 0: status={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("sensor: id=sensor-status-test"), "{text}");
    assert!(text.contains("clickhouse: degraded"), "{text}");
    assert!(text.contains("alerts:"), "{text}");
    assert!(
        text.contains("clickhouse_unavailable"),
        "degraded alert missing: {text}"
    );
}

fn live_clickhouse_config(database: &str) -> sentinel::config::ClickHouseConfig {
    sentinel::config::ClickHouseConfig {
        url: std::env::var("SENTINEL_TEST_CLICKHOUSE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8123".to_owned()),
        database: database.to_owned(),
        user: std::env::var("SENTINEL_TEST_CLICKHOUSE_USER")
            .unwrap_or_else(|_| "default".to_owned()),
        password: std::env::var("SENTINEL_TEST_CLICKHOUSE_PASSWORD").unwrap_or_default(),
        ..sentinel::config::ClickHouseConfig::default()
    }
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn clickhouse_status_queries_against_real_database() {
    const DATABASE: &str = "sentinel_p4_sensor_status";
    let clickhouse = live_clickhouse_config(DATABASE);
    let _guard = support::TestDatabaseGuard::new(clickhouse.clone(), DATABASE);
    let store = ClickHouseStore::connect(&clickhouse).await.unwrap();
    store
        .bootstrap_client()
        .query(&format!("DROP DATABASE IF EXISTS {DATABASE}"))
        .execute()
        .await
        .unwrap();

    let root = TempRoot::new("live-clickhouse");
    let mut config = test_config(&root.path);
    config.storage.clickhouse = clickhouse.clone();
    let sqlite = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    sqlite.migrate().await.unwrap();
    drop(sqlite);

    // Missing database/schema degrades instead of reporting healthy.
    let before = collect_sensor_status(&config, chrono::Utc::now()).await;
    assert!(!before.clickhouse.available, "{:?}", before.clickhouse);
    assert!(
        before
            .alerts
            .iter()
            .any(|alert| alert.code == "clickhouse_unavailable")
    );

    store.migrate().await.unwrap();
    store
        .client()
        .query(
            "INSERT INTO sensor_stats \
             (ts, sensor_id, capture_kernel_packets, capture_kernel_drops, \
              capture_kernel_ifdrops, decode_errors, stream_errors, eve_events, \
              eve_lag_ms, insert_queue_depth, clickhouse_parts, raw) \
             VALUES \
             (now64(6) - INTERVAL 10 SECOND, 'sensor-status-test', 1000, 1, 0, 0, 0, 4, 50, 2, 0, ''), \
             (now64(6), 'sensor-status-test', 3000, 2, 0, 0, 0, 6, 12, 3, 0, '')",
        )
        .execute()
        .await
        .unwrap();

    let report = collect_sensor_status(&config, chrono::Utc::now()).await;
    assert!(report.clickhouse.available, "{:?}", report.clickhouse);
    assert_eq!(report.clickhouse.kernel_packets, Some(3000));
    assert_eq!(report.clickhouse.kernel_drops, Some(2));
    assert_eq!(report.clickhouse.eve_lag_ms, Some(12));
    assert_eq!(report.clickhouse.eve_events, Some(6));
    assert_eq!(report.clickhouse.insert_queue_depth, Some(3));
    assert_eq!(report.clickhouse.clickhouse_parts, Some(0));
    assert!(
        report
            .clickhouse
            .capture_pps
            .is_some_and(|pps| (pps - 200.0).abs() < 30.0),
        "pps={:?}",
        report.clickhouse.capture_pps
    );
    assert!(report.clickhouse.last_event_at.is_some());
    assert!(
        matches!(report.clickhouse.storage.status.as_str(), "ok" | "partial"),
        "{:?}",
        report.clickhouse.storage
    );

    // API path: schema check and system.parts/system.disks queries.
    let api_config = {
        let mut config = config.clone();
        config.auth.require_auth = false;
        config
    };
    let api_store = Arc::new(ClickHouseStore::connect(&clickhouse).await.unwrap());
    let api_storage = sentinel::observe::collect_clickhouse_storage(
        &api_store,
        Duration::from_secs(5),
        &api_config,
    )
    .await;
    assert!(api_storage.parts_active.is_some(), "{api_storage:?}");
    assert!(api_storage.disks.is_some(), "{api_storage:?}");
    let sqlite = SqliteStore::connect_in_memory().await.unwrap();
    sqlite.migrate().await.unwrap();
    let app = router(AppState {
        auth: AuthState::new(sqlite, api_config.auth.clone()),
        config: Arc::new(api_config.clone()),
        store: api_store,
        started: Instant::now(),
        web: WebSource::Embedded,
        telemetry: Arc::new(Telemetry::new(16)),
        settings: Arc::new(SettingsRuntime::new(api_config)),
        labels: sentinel::labels::SignatureLabels::empty_shared(),
        control: sentinel::service_control::ServiceControl::default(),
        geoip: None,
        shutdown: Default::default(),
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/sensor")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["storage"]["clickhouse"], "ok");
    assert_eq!(json["storage"]["schema_ready"], true);
    assert!(json["clickhouse_storage"]["parts_active"].is_number());

    // Database exists and is migrated, but one required table is missing:
    // CLI and API both treat it as schema-not-ready and do not query storage
    // metrics (CLI storage / API clickhouse_storage are `not_collected`).
    store
        .client()
        .query("DROP TABLE sensor_stats")
        .execute()
        .await
        .unwrap();
    let missing_table = collect_sensor_status(&config, chrono::Utc::now()).await;
    assert!(!missing_table.clickhouse.available);
    assert!(
        missing_table
            .clickhouse
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("schema not ready"),
        "{:?}",
        missing_table.clickhouse.error
    );
    assert_eq!(missing_table.clickhouse.storage.status, "not_collected");
    assert!(
        missing_table
            .alerts
            .iter()
            .any(|alert| alert.code == "clickhouse_unavailable")
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/sensor")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["storage"]["schema_ready"], false);
    assert_eq!(json["clickhouse_storage"]["status"], "not_collected");
    assert!(
        json["clickhouse_storage"]["error"]
            .as_str()
            .unwrap_or_default()
            .starts_with("schema error (required tables: "),
        "{json}"
    );
}
