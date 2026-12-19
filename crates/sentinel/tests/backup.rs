//! Backup/verify/restore tests (PLAN.md §11.3).
//!
//! The non-ignored tests use temporary directories and never touch ClickHouse
//! (`--skip-clickhouse` / a closed port). The live ClickHouse restore test is
//! `#[ignore]`d and requires a server configured with
//! `backups.allowed_path`; see the test doc comment for the environment.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sentinel::backup::{self, ConsistencyMode, CreateOptions, RestoreOptions};
use sentinel::config::{ClickHouseConfig, Config};
use sentinel::settings::{self, SECRET_CLICKHOUSE_PASSWORD};
use sentinel::store::SqliteStore;
use sha2::Digest;

mod support;

const SECRET_VALUE: &str = "restored-secret-value-123";
const FILE_PLAINTEXT_SECRET: &str = "file-plaintext-secret-456";
const PENDING_SECRET: &str = "pending-secret-must-not-be-backed-up";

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
            "sentinel-backup-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

fn test_config(root: &Path, tag: &str) -> Config {
    let mut config = Config::default();
    config.sensor.id = format!("sensor-{tag}");
    config.sensor.interface = "lo".to_owned();
    config.paths.data_dir = root.join("data");
    config.paths.log_dir = root.join("log");
    config.paths.run_dir = root.join("run");
    config.paths.pcap_dir = root.join("pcap");
    config.storage.sqlite.path = root.join("data").join("sentinel.db");
    config.storage.clickhouse.url = "http://127.0.0.1:1".to_owned();
    config.storage.clickhouse.database = format!("sentinel_p4_backup_{}", tag.replace('-', "_"));
    config.storage.clickhouse.user = "default".to_owned();
    config.storage.clickhouse.password = String::new();
    config.storage.clickhouse.spool_dir = root.join("data/spool");
    config.pcap.flows_dir = root.join("pcap/flows");
    config.pcap.ring_dir = None;
    config.capture.ring_dir = root.join("pcap/ring");
    config.rules.rules_dir = root.join("rules");
    config.rules.sources_dir = root.join("rules/sources");
    config.rules.staging_dir = root.join("rules/staging");
    config.rules.overrides_dir = root.join("rules/overrides");
    config.geoip.dir = root.join("geoip");
    config.geoip.enabled = false;
    config.syslog.host = "127.0.0.1".to_owned();
    config.server.bind = "127.0.0.1:18080".to_owned();
    config
}

fn write_config_file(root: &Path, config: &Config) -> PathBuf {
    let path = root.join("sentinel.toml");
    fs::write(&path, config.to_toml_string().unwrap()).unwrap();
    path
}

fn write_private(path: &Path, content: &[u8], file_mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(file_mode)).unwrap();
}

/// Create a source SQLite database with rows in 14 of the 16 business tables
/// (the labels tables stay empty), one applied
/// config version and matching `settings_desired`.
async fn seed_source_sqlite(config: &Config) {
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let pool = store.pool();
    for statement in [
        "INSERT INTO users (id, username, password_hash, role) \
         VALUES ('00000000-0000-7000-8000-000000000001', 'alice', '$argon2id$hash', 'admin')",
        "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES \
         ('00000000-0000-7000-8000-000000000002', \
          '00000000-0000-7000-8000-000000000001', 'session-hash', '2030-01-01T00:00:00.000Z')",
        "INSERT INTO api_tokens (id, user_id, name, token_hash, scope) VALUES \
         ('00000000-0000-7000-8000-000000000003', \
          '00000000-0000-7000-8000-000000000001', 'ci', 'token-hash', 'read')",
        "INSERT INTO assets (id, name, asset_type, criticality, tags) \
         VALUES ('00000000-0000-7000-8000-000000000004', 'web-1', 'host', 'high', '[\"pci\"]')",
        "INSERT INTO asset_networks (id, asset_id, cidr, note) VALUES \
         ('00000000-0000-7000-8000-000000000005', \
          '00000000-0000-7000-8000-000000000004', '10.0.0.0/8', 'corp')",
        "INSERT INTO alert_state (id, alert_id, status, note) \
         VALUES ('00000000-0000-7000-8000-000000000006', '123456789', 'acknowledged', 'triage note')",
        "INSERT INTO suppressions (id, match_type, match_value, reason) \
         VALUES ('00000000-0000-7000-8000-000000000007', 'signature', '9001', 'known scan')",
        "INSERT INTO event_type_map (id, match_type, match_value, event_type, priority, enabled) \
         VALUES ('00000000-0000-7000-8000-000000000008', 'category', 'ET SCAN', 'scan', 10, 1)",
        "INSERT INTO rule_sids (signature_id, rev, source, direction, signature, updated_at) \
         VALUES (9001, 2, 'test', 'to_server', 'test rule', '2026-12-16T00:00:00.000Z')",
        "INSERT INTO geoip_files (id, path, source, version, sha256) VALUES \
         ('00000000-0000-7000-8000-000000000009', '/tmp/city.mmdb', 'test', '2026.12', \
          'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff')",
        "INSERT INTO audit_log (id, action, object_type, result, source_ip) \
         VALUES ('00000000-0000-7000-8000-00000000000a', 'user.create', 'user', 'success', '127.0.0.1')",
    ] {
        sqlx::query(statement).execute(pool).await.unwrap();
    }
    let snapshot = settings::sanitized_toml(config).unwrap();
    let secret_keys = serde_json::to_string(&vec![SECRET_CLICKHOUSE_PASSWORD]).unwrap();
    sqlx::query(
        "INSERT INTO config_versions \
         (id, version, diff, status, actor_id, created_at, updated_at, config_toml, \
          secret_keys, status_message, files, source_version) \
         VALUES ('cfg-1', 1, 'initial', 'applied', NULL, \
                 '2026-12-16T00:00:00.000Z', '2026-12-16T00:00:00.000Z', ?, ?, \
                 'applied in test', '[]', NULL)",
    )
    .bind(&snapshot)
    .bind(&secret_keys)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO settings_desired (id, config_toml, secret_keys, updated_at) \
         VALUES (1, ?, ?, '2026-12-16T00:00:00.000Z')",
    )
    .bind(&snapshot)
    .bind(&secret_keys)
    .execute(pool)
    .await
    .unwrap();
    drop(store);
}

fn seed_secrets(config: &Config) {
    seed_secrets_value(config, SECRET_VALUE);
}

fn seed_secrets_value(config: &Config, value: &str) {
    let secrets = config.paths.data_dir.join("secrets");
    write_private(
        &secrets.join("active/storage-clickhouse-password"),
        value.as_bytes(),
        0o600,
    );
    write_private(
        &secrets.join("pending/storage-clickhouse-password"),
        PENDING_SECRET.as_bytes(),
        0o600,
    );
}

fn add_many_pcap_files(config: &Config, count: usize) {
    for index in 0..count {
        let rel = format!("2026/12/18/{index}.pcap.zst");
        write_private(
            &config.pcap.flows_dir.join(rel),
            format!("pcap-many-{index}").as_bytes(),
            0o600,
        );
    }
}

fn find_file_named(dir: &Path, name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).ok()?;
        if meta.is_dir() {
            if let Some(found) = find_file_named(&path, name) {
                return Some(found);
            }
        } else if entry.file_name() == name {
            return Some(path);
        }
    }
    None
}

fn seed_pcap(config: &Config) -> Vec<(String, Vec<u8>)> {
    let files = vec![
        (
            "2026/12/16/42.pcap.zst".to_owned(),
            b"pcap-one-data".to_vec(),
        ),
        (
            "2026/12/17/43.pcap.zst".to_owned(),
            b"pcap-two-data".to_vec(),
        ),
    ];
    for (rel, bytes) in &files {
        write_private(&config.pcap.flows_dir.join(rel), bytes, 0o600);
    }
    files
}

async fn seeded_source(tag: &str) -> (TempRoot, Config, PathBuf) {
    let root = TempRoot::new(tag);
    let mut config = test_config(&root.path, tag);
    config.sensor.id = "sensor-source".to_owned();
    config.syslog.host = "10.9.9.9".to_owned();
    config.storage.clickhouse.password = FILE_PLAINTEXT_SECRET.to_owned();
    seed_source_sqlite(&config).await;
    seed_secrets(&config);
    seed_pcap(&config);
    let config_path = write_config_file(&root.path, &config);
    (root, config, config_path)
}

fn create_options(out: PathBuf) -> CreateOptions {
    CreateOptions {
        out_dir: out,
        include_pcap: true,
        skip_clickhouse: true,
        clickhouse_server_dir: None,
        clickhouse_local_dir: None,
        config_path: None,
        allow_concurrent_writes: false,
    }
}

fn run_cli(config_path: &Path, args: &[&str], envs: &[(&str, &Path)]) -> Output {
    let binary = env!("CARGO_BIN_EXE_sentinel");
    let mut command = Command::new(binary);
    command
        .arg("--config")
        .arg(config_path)
        .args(args)
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().unwrap()
}

fn cli_verify(binary: &str, bundle: &Path) -> Output {
    Command::new(binary)
        .args(["backup", "verify"])
        .arg(bundle)
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap()
}

#[tokio::test]
async fn create_verify_and_clean_restore_round_trip() {
    let (_source_root, source_config, _config_path) = seeded_source("roundtrip").await;
    let bundle_root = TempRoot::new("roundtrip-bundle");
    let bundle = bundle_root.path.join("bundle");
    let created = backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    assert_eq!(created.manifest.format, "sentinel-backup/v1");
    assert_eq!(mode(&bundle), 0o700);
    assert_eq!(mode(&bundle.join("manifest.json")), 0o600);
    assert_eq!(mode(&bundle.join("secrets/active")), 0o700);
    assert_eq!(
        mode(&bundle.join("secrets/active/storage-clickhouse-password")),
        0o600
    );
    assert_eq!(
        fs::read_to_string(bundle.join("secrets/active/storage-clickhouse-password")).unwrap(),
        SECRET_VALUE
    );
    assert_eq!(mode(&bundle.join("config")), 0o700);
    assert_eq!(mode(&bundle.join("config/sentinel.toml")), 0o600);
    assert_eq!(mode(&bundle.join("sqlite/sentinel.db")), 0o600);
    assert_eq!(mode(&bundle.join("pcap/flows")), 0o700);
    assert_eq!(
        mode(&bundle.join("pcap/flows/2026/12/17/43.pcap.zst")),
        0o600
    );
    assert!(created.manifest.clickhouse.skipped);
    assert!(!created.manifest.pcap.skipped);
    assert_eq!(created.manifest.pcap.files.len(), 2);
    assert_eq!(created.manifest.config.secrets.files.len(), 1);
    assert!(created.manifest.config.secrets.pending_present);
    assert!(created.manifest.config.secrets.pending_excluded);
    assert_eq!(created.manifest.config.applied_version, Some(1));
    assert_eq!(created.manifest.consistency, ConsistencyMode::Strict);
    assert_eq!(
        created.manifest.pcap.source_flows_dir_configured,
        source_config.pcap.flows_dir.to_string_lossy().into_owned()
    );
    assert_eq!(
        created.manifest.sqlite.tables.get("users"),
        Some(&1),
        "all seeded rows captured in snapshot"
    );
    assert_eq!(
        created.manifest.sqlite.tables.get("config_versions"),
        Some(&1)
    );

    // No secret values leak into config/manifest files.
    for rel in [
        "manifest.json",
        "config/settings-export.json",
        "config/sentinel.toml",
    ] {
        let text = fs::read_to_string(bundle.join(rel)).unwrap();
        assert!(!text.contains(SECRET_VALUE), "{rel} leaked active secret");
        assert!(
            !text.contains(FILE_PLAINTEXT_SECRET),
            "{rel} leaked file secret"
        );
        assert!(
            !text.contains(PENDING_SECRET),
            "{rel} leaked pending secret"
        );
    }
    let export: serde_json::Value =
        serde_json::from_slice(&fs::read(bundle.join("config/settings-export.json")).unwrap())
            .unwrap();
    assert_eq!(export["version"], 1);
    assert!(export["config_toml"].as_str().unwrap().contains("***"));
    let mut all_bundle_text = String::new();
    for entry in &created.manifest.files {
        if entry.path.starts_with("secrets/") {
            continue;
        }
        if let Ok(text) = fs::read_to_string(bundle.join(&entry.path)) {
            all_bundle_text.push_str(&text);
        }
    }
    assert!(!all_bundle_text.contains(PENDING_SECRET));
    assert!(!all_bundle_text.contains(FILE_PLAINTEXT_SECRET));

    let verified = backup::verify(&bundle).await.unwrap();
    assert!(verified.ok, "{}", verified.render());

    // Restore into a clean, differently located environment.
    let target_root = TempRoot::new("roundtrip-target");
    let mut target_config = test_config(&target_root.path, "target");
    target_config.sensor.id = "sensor-target".to_owned();
    target_config.syslog.host = "10.0.0.99".to_owned();
    target_config.storage.clickhouse.database = "sentinel_p4_restore_db".to_owned();
    let restored = backup::restore(&bundle, &target_config, &RestoreOptions::default())
        .await
        .unwrap();
    assert!(restored.report.ok, "{}", restored.report.render());
    assert_eq!(
        restored.target_clickhouse_database,
        "sentinel_p4_restore_db"
    );
    assert!(target_config.storage.sqlite.path.is_file());
    assert_eq!(mode(&target_config.storage.sqlite.path), 0o600);
    let secret_path = target_config
        .paths
        .data_dir
        .join("secrets/active/storage-clickhouse-password");
    assert_eq!(mode(&secret_path), 0o600);
    assert_eq!(fs::read_to_string(&secret_path).unwrap(), SECRET_VALUE);
    assert_eq!(
        mode(&target_config.paths.data_dir.join("secrets/active")),
        0o700
    );
    assert_eq!(
        fs::read(target_config.pcap.flows_dir.join("2026/12/16/42.pcap.zst")).unwrap(),
        b"pcap-one-data"
    );
    assert_eq!(
        fs::read(target_config.pcap.flows_dir.join("2026/12/17/43.pcap.zst")).unwrap(),
        b"pcap-two-data"
    );
    assert_eq!(mode(&target_config.pcap.flows_dir), 0o700);
    assert!(
        !target_config
            .paths
            .data_dir
            .join("secrets/pending")
            .exists()
    );

    // `serve` initialisation must use the restored applied snapshot with target
    // environment paths and the restored active secret.
    let store = SqliteStore::connect(&target_config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let effective = settings::initialize_for_serve(store.pool(), &target_config)
        .await
        .unwrap();
    assert_eq!(effective.sensor.id, "sensor-source");
    assert_eq!(effective.syslog.host, "10.9.9.9");
    assert_eq!(effective.paths.data_dir, target_config.paths.data_dir);
    assert_eq!(
        effective.storage.sqlite.path,
        target_config.storage.sqlite.path
    );
    assert_eq!(effective.pcap.flows_dir, target_config.pcap.flows_dir);
    assert_eq!(
        effective.storage.clickhouse.database,
        "sentinel_p4_restore_db"
    );
    assert_eq!(effective.storage.clickhouse.password, SECRET_VALUE);
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(users, 1);
    drop(store);

    // Non-empty target is refused without --force and allowed with it.
    let second = backup::restore(&bundle, &target_config, &RestoreOptions::default())
        .await
        .unwrap_err();
    assert!(format!("{second:#}").contains("not empty"), "{second:#}");
    let forced = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: true,
            ..RestoreOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(forced.report.ok, "{}", forced.report.render());
}

#[tokio::test]
async fn tampering_is_detected_and_blocks_restore() {
    let (_source_root, source_config, _config_path) = seeded_source("tamper").await;

    // 1. Tampered data file.
    let root = TempRoot::new("tamper-file");
    let bundle = root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    let mut bytes = fs::read(bundle.join("pcap/flows/2026/12/16/42.pcap.zst")).unwrap();
    bytes.push(b'!');
    fs::write(bundle.join("pcap/flows/2026/12/16/42.pcap.zst"), bytes).unwrap();
    let report = backup::verify(&bundle).await.unwrap();
    assert!(!report.ok);
    assert!(report.render().contains("sha256"), "{}", report.render());
    let target_root = TempRoot::new("tamper-target");
    let target_config = test_config(&target_root.path, "tampered-target");
    let outcome = backup::restore(&bundle, &target_config, &RestoreOptions::default())
        .await
        .unwrap();
    assert!(!outcome.report.ok);
    assert!(!target_config.storage.sqlite.path.exists());

    // 2. Missing file.
    let root = TempRoot::new("tamper-missing");
    let bundle = root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    fs::remove_file(bundle.join("config/sentinel.toml")).unwrap();
    let report = backup::verify(&bundle).await.unwrap();
    assert!(!report.ok, "missing file must fail verification");

    // 3. Extra file.
    let root = TempRoot::new("tamper-extra");
    let bundle = root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    fs::write(bundle.join("unexpected.txt"), b"extra").unwrap();
    let report = backup::verify(&bundle).await.unwrap();
    assert!(!report.ok);
    assert!(
        report.render().contains("unexpected file"),
        "{}",
        report.render()
    );

    // 4. Manifest row-count tamper.
    let root = TempRoot::new("tamper-manifest");
    let bundle = root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    let manifest_path = bundle.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    manifest["sqlite"]["tables"]["users"] = serde_json::json!(999);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let report = backup::verify(&bundle).await.unwrap();
    assert!(!report.ok);
    assert!(
        report.render().contains("row counts differ"),
        "{}",
        report.render()
    );
}

#[tokio::test]
async fn sqlite_snapshot_works_while_a_wal_writer_is_active() {
    let root = TempRoot::new("wal");
    let mut config = test_config(&root.path, "wal");
    config.storage.clickhouse.password = SECRET_VALUE.to_owned();
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role) \
         VALUES ('00000000-0000-7000-8000-000000000001', 'waluser', '$argon2id$hash', 'admin')",
    )
    .execute(store.pool())
    .await
    .unwrap();
    assert!(
        root.path.join("data/sentinel.db-wal").exists(),
        "writer should leave an active WAL"
    );
    let bundle = root.path.join("bundle");
    let created = backup::create(&config, &create_options(bundle.clone()))
        .await
        .unwrap();
    assert_eq!(created.manifest.sqlite.tables.get("users"), Some(&1));
    let verified = backup::verify(&bundle).await.unwrap();
    assert!(verified.ok, "{}", verified.render());
    drop(store);
}

#[tokio::test]
async fn cli_config_export_masks_secrets_and_supports_formats() {
    let (_root, config, config_path) = seeded_source("export-cli").await;
    let binary = env!("CARGO_BIN_EXE_sentinel");
    let json_out = Command::new(binary)
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "config",
            "export",
        ])
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0), "{json_out:?}");
    let text = String::from_utf8(json_out.stdout).unwrap();
    assert!(!text.contains(FILE_PLAINTEXT_SECRET), "{text}");
    assert!(!text.contains(SECRET_VALUE), "{text}");
    let export: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(export["format"], "sentinel-settings/v1");
    assert_eq!(export["version"], 1);
    assert!(export["config_toml"].as_str().unwrap().contains("***"));
    assert!(
        export["secrets_configured"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == SECRET_CLICKHOUSE_PASSWORD)
    );

    let toml_out_path = config.paths.run_dir.join("exported.toml");
    let toml_out = Command::new(binary)
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "config",
            "export",
            "--format",
            "toml",
            "--output",
            toml_out_path.to_str().unwrap(),
        ])
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert_eq!(toml_out.status.code(), Some(0), "{toml_out:?}");
    let toml_text = fs::read_to_string(&toml_out_path).unwrap();
    assert!(toml_text.contains("***"));
    assert!(!toml_text.contains(FILE_PLAINTEXT_SECRET));
    assert!(!toml_text.contains(SECRET_VALUE));
    assert_eq!(mode(&toml_out_path), 0o600);

    // Without a SQLite database the export falls back to the sanitized file.
    let fallback_root = TempRoot::new("export-fallback");
    let fallback_config = {
        let mut config = test_config(&fallback_root.path, "export-fallback");
        config.storage.sqlite.path = fallback_root.path.join("data/missing.db");
        config.storage.clickhouse.password = FILE_PLAINTEXT_SECRET.to_owned();
        config
    };
    let fallback_path = write_config_file(&fallback_root.path, &fallback_config);
    let fallback = Command::new(binary)
        .args([
            "--config",
            fallback_path.to_str().unwrap(),
            "config",
            "export",
        ])
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert_eq!(fallback.status.code(), Some(0), "{fallback:?}");
    let fallback_text = String::from_utf8(fallback.stdout).unwrap();
    let fallback_export: serde_json::Value = serde_json::from_str(&fallback_text).unwrap();
    assert!(fallback_export["version"].is_null());
    assert!(
        fallback_export["config_toml"]
            .as_str()
            .unwrap()
            .contains("***")
    );
    assert!(!fallback_text.contains(FILE_PLAINTEXT_SECRET));
    assert!(!fallback_config.storage.sqlite.path.exists());
}

#[tokio::test]
async fn cli_backup_verify_restore_exit_codes_and_secrets_env() {
    let (_root, _config, config_path) = seeded_source("cli-exit").await;
    let binary = env!("CARGO_BIN_EXE_sentinel");
    let bundle_root = TempRoot::new("cli-bundle");
    let bundle = bundle_root.path.join("bundle");
    let created = run_cli(
        &config_path,
        &[
            "backup",
            "create",
            "--out",
            bundle.to_str().unwrap(),
            "--include-pcap",
            "--skip-clickhouse",
        ],
        &[],
    );
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let created_text = format!(
        "{}{}",
        String::from_utf8_lossy(&created.stdout),
        String::from_utf8_lossy(&created.stderr)
    );
    assert!(!created_text.contains(SECRET_VALUE));
    assert!(!created_text.contains(FILE_PLAINTEXT_SECRET));

    // The manifest keeps UTC RFC 3339 while `backup verify` prints Beijing time.
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(bundle.join("manifest.json")).unwrap()).unwrap();
    let manifest_created_at = manifest["created_at"].as_str().unwrap();
    assert!(
        manifest_created_at.contains('T') && manifest_created_at.ends_with('Z'),
        "manifest created_at must stay UTC RFC 3339: {manifest_created_at}"
    );
    let expected_created = sentinel::timefmt::format_rfc3339_or_original(manifest_created_at);
    assert!(
        !expected_created.contains('T') && !expected_created.ends_with('Z'),
        "expected Beijing time: {expected_created}"
    );

    let verified = cli_verify(binary, &bundle);
    assert_eq!(verified.status.code(), Some(0), "{verified:?}");
    let verified_text = String::from_utf8_lossy(&verified.stdout);
    assert!(
        verified_text.contains("backup verify: OK"),
        "{verified_text}"
    );
    assert!(
        verified_text.contains(&format!("created={expected_created}")),
        "{verified_text}"
    );
    assert!(
        !verified_text.contains(manifest_created_at),
        "{verified_text}"
    );

    // Tamper -> verify exits 1.
    fs::write(bundle.join("config/sentinel.toml"), b"corrupted").unwrap();
    let tampered = cli_verify(binary, &bundle);
    assert_eq!(tampered.status.code(), Some(1), "{tampered:?}");

    // Missing arguments -> clap exit code 2.
    let bad_args = Command::new(binary)
        .args(["backup", "create"])
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert_eq!(bad_args.status.code(), Some(2), "{bad_args:?}");

    // Fresh bundle for restore CLI tests.
    let bundle = TempRoot::new("cli-restore-bundle");
    let bundle_path = bundle.path.join("bundle");
    let created = run_cli(
        &config_path,
        &[
            "backup",
            "create",
            "--out",
            bundle_path.to_str().unwrap(),
            "--include-pcap",
            "--skip-clickhouse",
        ],
        &[],
    );
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let target_root = TempRoot::new("cli-restore-target");
    let mut target_config = test_config(&target_root.path, "cli-target");
    target_config.storage.clickhouse.database = "sentinel_p4_cli_target".to_owned();
    let target_config_path = write_config_file(&target_root.path, &target_config);
    let restored = run_cli(
        &target_config_path,
        &["backup", "restore", bundle_path.to_str().unwrap()],
        &[],
    );
    assert_eq!(restored.status.code(), Some(0), "{restored:?}");
    let restored_text = String::from_utf8_lossy(&restored.stdout);
    assert!(
        restored_text.contains("backup restore: OK"),
        "{restored_text}"
    );
    assert!(!restored_text.contains(SECRET_VALUE));

    // Non-empty target without --force exits 1.
    let again = run_cli(
        &target_config_path,
        &["backup", "restore", bundle_path.to_str().unwrap()],
        &[],
    );
    assert_eq!(again.status.code(), Some(1), "{again:?}");
    assert!(String::from_utf8_lossy(&again.stderr).contains("not empty"));

    // SENTINEL_SECRET_DIR relocation is honored and CREDENTIALS_DIRECTORY is
    // recorded but not read into the bundle.
    let env_root = TempRoot::new("cli-secret-env");
    let custom_active = env_root.path.join("custom-active");
    let credentials = env_root.path.join("credentials");
    write_private(
        &custom_active.join("storage-clickhouse-password"),
        b"custom-secret-dir-value",
        0o600,
    );
    write_private(
        &credentials.join("storage-clickhouse-password"),
        b"credential-fallback-value",
        0o600,
    );
    let env_source_root = TempRoot::new("cli-secret-source");
    let mut env_config = test_config(&env_source_root.path, "secret-env");
    env_config.storage.clickhouse.password = "should-be-sanitized".to_owned();
    seed_source_sqlite(&env_config).await;
    let env_config_path = write_config_file(&env_source_root.path, &env_config);
    let env_bundle = env_root.path.join("bundle");
    let env_created = run_cli(
        &env_config_path,
        &[
            "backup",
            "create",
            "--out",
            env_bundle.to_str().unwrap(),
            "--skip-clickhouse",
        ],
        &[
            ("SENTINEL_SECRET_DIR", custom_active.as_path()),
            ("CREDENTIALS_DIRECTORY", credentials.as_path()),
        ],
    );
    assert_eq!(env_created.status.code(), Some(0), "{env_created:?}");
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(env_bundle.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(
        manifest["config"]["secrets"]["credentials_dir_present"],
        true
    );
    assert_eq!(
        manifest["config"]["secrets"]["files"][0]["name"],
        "storage-clickhouse-password"
    );
    let copied =
        fs::read_to_string(env_bundle.join("secrets/active/storage-clickhouse-password")).unwrap();
    assert_eq!(copied, "custom-secret-dir-value");
    assert_ne!(copied, "credential-fallback-value");
}

#[tokio::test]
async fn strict_backup_fails_on_concurrent_sqlite_writes_and_concurrent_mode_marks_manifest() {
    let (_root, config, _config_path) = seeded_source("concurrent").await;
    add_many_pcap_files(&config, 120);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let sqlite_path = config.storage.sqlite.path.clone();
    let writer = tokio::spawn(async move {
        let store = SqliteStore::connect(&sqlite_path).await.unwrap();
        let mut tick = 0u64;
        while !stop_flag.load(Ordering::Relaxed) {
            let _ = sqlx::query("UPDATE assets SET description = ? WHERE name = 'web-1'")
                .bind(format!("tick-{tick}"))
                .execute(store.pool())
                .await;
            tick = tick.wrapping_add(1);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let bundle_root = TempRoot::new("concurrent-bundle");
    let strict_out = bundle_root.path.join("strict");
    let err = backup::create(&config, &create_options(strict_out.clone()))
        .await
        .unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("consistency check failed after 3 attempt(s)"),
        "{text}"
    );
    assert!(text.contains("allow-concurrent-writes"), "{text}");
    assert!(!strict_out.exists(), "failed strict bundle must be removed");

    let concurrent_out = bundle_root.path.join("concurrent");
    let mut options = create_options(concurrent_out.clone());
    options.allow_concurrent_writes = true;
    let created = backup::create(&config, &options).await.unwrap();
    assert_eq!(created.manifest.consistency, ConsistencyMode::Concurrent);
    assert!(
        created
            .manifest
            .consistency_note
            .as_deref()
            .unwrap_or_default()
            .contains("allow-concurrent-writes")
    );
    let verified = backup::verify(&concurrent_out).await.unwrap();
    assert!(verified.ok, "{}", verified.render());
    assert!(
        verified.render().contains("[N/A ]"),
        "{}",
        verified.render()
    );

    stop.store(true, Ordering::Relaxed);
    writer.await.unwrap();

    let target_root = TempRoot::new("concurrent-target");
    let target_config = test_config(&target_root.path, "concurrent-target");
    let restored = backup::restore(&concurrent_out, &target_config, &RestoreOptions::default())
        .await
        .unwrap();
    assert!(restored.report.ok, "{}", restored.report.render());
    let rendered = restored.report.render();
    assert!(rendered.contains("[N/A ]"), "{rendered}");
    assert!(rendered.contains("concurrent"), "{rendered}");
}

#[tokio::test]
async fn pcap_backslash_filename_cannot_escape_the_bundle() {
    let (_root, config, _config_path) = seeded_source("pcap-backslash").await;
    let malicious_name = "..\\..\\..\\pwned.pcap.zst";
    let malicious = config.pcap.flows_dir.join(malicious_name);
    fs::write(&malicious, b"evil").unwrap();
    let base = TempRoot::new("pcap-backslash-out");
    let bundle = base.path.join("nested").join("bundle");
    let err = backup::create(&config, &create_options(bundle.clone()))
        .await
        .unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("invalid relative path") || text.contains("backslash"),
        "{text}"
    );
    assert!(
        !bundle.exists(),
        "failed backup must clean its bundle directory"
    );
    assert!(
        find_file_named(&base.path, "pwned.pcap.zst").is_none(),
        "malicious PCAP name escaped the bundle"
    );
}

#[tokio::test]
async fn failed_restore_preserves_existing_target_and_cleans_temp_files() {
    let (_root, source_config, _config_path) = seeded_source("restore-keep-target").await;
    let bundle_root = TempRoot::new("restore-keep-bundle");
    let bundle = bundle_root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    let manifest_path = bundle.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    manifest["sqlite"]["tables"]["users"] = serde_json::json!(777);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let target_root = TempRoot::new("restore-keep-target-dir");
    let target_config = test_config(&target_root.path, "restore-keep-target");
    let target_sqlite = &target_config.storage.sqlite.path;
    fs::create_dir_all(target_sqlite.parent().unwrap()).unwrap();
    fs::write(target_sqlite, b"ORIGINAL-DB-CONTENT").unwrap();
    let outcome = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: true,
            ..RestoreOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(!outcome.report.ok);
    assert_eq!(fs::read(target_sqlite).unwrap(), b"ORIGINAL-DB-CONTENT");
    let leftovers: Vec<String> = fs::read_dir(target_sqlite.parent().unwrap())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".restore-"))
        .collect();
    assert!(leftovers.is_empty(), "temp leftovers: {leftovers:?}");
    assert!(
        fs::read_dir(target_config.paths.data_dir.join("secrets/active"))
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(true),
        "failed restore must not restore secrets before SQLite validation"
    );
}

#[tokio::test]
async fn verify_rejects_manifest_traversal_duplicates_and_symlinks() {
    let (_root, source_config, _config_path) = seeded_source("manifest-checks").await;

    // Duplicate manifest path.
    let duplicate_root = TempRoot::new("manifest-duplicate");
    let duplicate_bundle = duplicate_root.path.join("bundle");
    backup::create(&source_config, &create_options(duplicate_bundle.clone()))
        .await
        .unwrap();
    let manifest_path = duplicate_bundle.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    let first = manifest["files"][0].clone();
    manifest["files"].as_array_mut().unwrap().push(first);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let report = backup::verify(&duplicate_bundle).await.unwrap();
    assert!(!report.ok);
    assert!(
        report.render().contains("duplicate path"),
        "{}",
        report.render()
    );

    // Path traversal in manifest.
    let traversal_root = TempRoot::new("manifest-traversal");
    let traversal_bundle = traversal_root.path.join("bundle");
    backup::create(&source_config, &create_options(traversal_bundle.clone()))
        .await
        .unwrap();
    let manifest_path = traversal_bundle.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    manifest["files"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "path": "../escaped.txt",
            "size": 0,
            "sha256": "00".repeat(32)
        }));
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let report = backup::verify(&traversal_bundle).await.unwrap();
    assert!(!report.ok);
    assert!(
        report.render().contains("invalid or duplicate path"),
        "{}",
        report.render()
    );

    // Symlink inside the bundle.
    let symlink_root = TempRoot::new("manifest-symlink");
    let symlink_bundle = symlink_root.path.join("bundle");
    backup::create(&source_config, &create_options(symlink_bundle.clone()))
        .await
        .unwrap();
    std::os::unix::fs::symlink("/etc/passwd", symlink_bundle.join("evil-symlink")).unwrap();
    let report = backup::verify(&symlink_bundle).await.unwrap();
    assert!(!report.ok, "{}", report.render());
    assert!(report.render().contains("symlink"), "{}", report.render());
}

#[tokio::test]
async fn force_restore_refuses_dangerous_flows_dir() {
    let (_root, source_config, _config_path) = seeded_source("guard-flows").await;
    let bundle_root = TempRoot::new("guard-bundle");
    let bundle = bundle_root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    let target_root = TempRoot::new("guard-target");
    let mut target_config = test_config(&target_root.path, "guard-target");
    target_config.pcap.flows_dir = target_root.path.clone();
    let keep = target_root.path.join("keep.txt");
    fs::write(&keep, b"must-survive").unwrap();
    let err = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: true,
            ..RestoreOptions::default()
        },
    )
    .await
    .unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("refusing --force cleanup"), "{text}");
    assert_eq!(fs::read(&keep).unwrap(), b"must-survive");
    assert!(!target_config.storage.sqlite.path.exists());
}

#[tokio::test]
async fn cli_config_export_output_is_symlink_safe_and_leaves_no_temp_files() {
    let (_root, _config, config_path) = seeded_source("export-safe").await;
    let binary = env!("CARGO_BIN_EXE_sentinel");
    let dir = TempRoot::new("export-safe-dir");
    let victim = dir.path.join("victim.txt");
    fs::write(&victim, b"victim-content").unwrap();

    let run_export = |output: &Path| {
        Command::new(binary)
            .args([
                "--config",
                config_path.to_str().unwrap(),
                "config",
                "export",
                "--format",
                "toml",
                "--output",
                output.to_str().unwrap(),
            ])
            .env_remove("SENTINEL_SECRET_DIR")
            .env_remove("CREDENTIALS_DIRECTORY")
            .output()
            .unwrap()
    };

    // Symlink target is refused and never followed.
    let link_target = dir.path.join("linked.toml");
    std::os::unix::fs::symlink(&victim, &link_target).unwrap();
    let out = run_export(&link_target);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(fs::read(&victim).unwrap(), b"victim-content");
    assert!(
        fs::symlink_metadata(&link_target)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Existing regular file is not overwritten.
    let existing_target = dir.path.join("existing.toml");
    fs::write(&existing_target, b"existing-content").unwrap();
    let out = run_export(&existing_target);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(fs::read(&existing_target).unwrap(), b"existing-content");

    // A pre-created predictable temp symlink is never followed/overwritten.
    let fresh_target = dir.path.join("fresh.toml");
    let old_tmp = dir
        .path
        .join(format!(".fresh.toml.tmp-{}", std::process::id()));
    std::os::unix::fs::symlink(&victim, &old_tmp).unwrap();
    let out = run_export(&fresh_target);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(mode(&fresh_target), 0o600);
    assert!(fs::read_to_string(&fresh_target).unwrap().contains("***"));
    assert_eq!(fs::read(&victim).unwrap(), b"victim-content");
    assert!(
        fs::symlink_metadata(&old_tmp)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Symlink parent component is refused.
    let real_parent = dir.path.join("real-parent");
    fs::create_dir_all(&real_parent).unwrap();
    let link_parent = dir.path.join("link-parent");
    std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
    let nested_target = link_parent.join("out.toml");
    let out = run_export(&nested_target);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!real_parent.join("out.toml").exists());

    // Failure in a read-only parent leaves no temp file behind (root bypasses
    // directory permission checks, so skip only this sub-case as root).
    if nix::unistd::geteuid().is_root() {
        eprintln!("skipping read-only parent subcase as root");
    } else {
        let readonly_dir = dir.path.join("readonly");
        fs::create_dir_all(&readonly_dir).unwrap();
        fs::set_permissions(&readonly_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let out = run_export(&readonly_dir.join("failed.toml"));
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let entries: Vec<String> = fs::read_dir(&readonly_dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(entries.is_empty(), "temp files left: {entries:?}");
        fs::set_permissions(&readonly_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let temp_names: Vec<String> = fs::read_dir(&dir.path)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| {
            name.starts_with(".fresh.toml.tmp-")
                && *name != format!(".fresh.toml.tmp-{}", std::process::id())
        })
        .collect();
    assert!(temp_names.is_empty(), "new temp files left: {temp_names:?}");
}

#[tokio::test]
async fn force_restore_refuses_dangerous_custom_secret_dir() {
    let (_root, source_config, _config_path) = seeded_source("guard-secrets").await;
    let bundle_root = TempRoot::new("guard-sec-bundle");
    let bundle = bundle_root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    let target_root = TempRoot::new("guard-sec-target");
    let target_config = test_config(&target_root.path, "guard-secrets-target");
    let target_config_path = write_config_file(&target_root.path, &target_config);
    let keep = target_root.path.join("keep.txt");
    fs::write(&keep, b"secret-root-keep").unwrap();
    let output = run_cli(
        &target_config_path,
        &["backup", "restore", bundle.to_str().unwrap(), "--force"],
        &[("SENTINEL_SECRET_DIR", target_root.path.as_path())],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("refusing --force cleanup"), "{text}");
    assert_eq!(fs::read(&keep).unwrap(), b"secret-root-keep");
    assert!(!target_config.storage.sqlite.path.exists());
}

#[tokio::test]
async fn verify_rejects_unmasked_secret_in_config_export() {
    let (_root, source_config, _config_path) = seeded_source("export-tamper").await;
    let bundle_root = TempRoot::new("export-tamper-bundle");
    let bundle = bundle_root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    let export_path = bundle.join("config/settings-export.json");
    let mut export: serde_json::Value =
        serde_json::from_slice(&fs::read(&export_path).unwrap()).unwrap();
    let toml = export["config_toml"].as_str().unwrap().to_owned();
    assert!(toml.contains("\"***\""), "{toml}");
    export["config_toml"] = serde_json::json!(toml.replace("\"***\"", "\"leaky-plaintext\""));
    let bytes = serde_json::to_vec_pretty(&export).unwrap();
    fs::write(&export_path, &bytes).unwrap();
    let manifest_path = bundle.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    let mut hasher = sha2::Sha256::new();
    hasher.update(&bytes);
    let sha = hex::encode(hasher.finalize());
    for entry in manifest["files"].as_array_mut().unwrap() {
        if entry["path"] == "config/settings-export.json" {
            entry["size"] = serde_json::json!(bytes.len());
            entry["sha256"] = serde_json::json!(sha);
        }
    }
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let report = backup::verify(&bundle).await.unwrap();
    assert!(!report.ok);
    assert!(
        report.render().contains("password must be"),
        "{}",
        report.render()
    );
}

#[tokio::test]
async fn force_restore_removes_flows_symlink_and_tightens_pcap_permissions() {
    let (_root, source_config, _config_path) = seeded_source("flows-perms").await;
    let bundle_root = TempRoot::new("flows-perms-bundle");
    let bundle = bundle_root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();

    // Pre-existing 0755 date directories and tmp must be tightened to 0700 and
    // managed files removed.
    let target_root = TempRoot::new("flows-perms-target");
    let target_config = test_config(&target_root.path, "flows-perms");
    let flows = target_config.pcap.flows_dir.clone();
    for dir in [
        flows.clone(),
        flows.join("2026"),
        flows.join("2026/12"),
        flows.join("2026/12/16"),
        flows.join("tmp"),
    ] {
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(flows.join("2026/12/16/old.pcap.zst"), b"old").unwrap();
    fs::write(flows.join("tmp/old.tmp"), b"old").unwrap();
    let restored = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: true,
            ..RestoreOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(restored.report.ok, "{}", restored.report.render());
    for dir in [
        flows.clone(),
        flows.join("2026"),
        flows.join("2026/12"),
        flows.join("2026/12/16"),
        flows.join("2026/12/17"),
        flows.join("tmp"),
    ] {
        assert_eq!(
            mode(&dir),
            0o700,
            "directory {} must be 0700",
            dir.display()
        );
    }
    assert_eq!(mode(&flows.join("2026/12/16/42.pcap.zst")), 0o600);
    assert_eq!(mode(&flows.join("2026/12/17/43.pcap.zst")), 0o600);
    assert!(!flows.join("2026/12/16/old.pcap.zst").exists());
    assert!(
        fs::read_dir(flows.join("tmp"))
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false),
        "tmp directory should be recreated empty"
    );

    // Symlink `2026 -> outside` must be removed (not followed); outside stays untouched.
    let symlink_target_root = TempRoot::new("flows-symlink-target");
    let symlink_target_config = test_config(&symlink_target_root.path, "flows-symlink");
    let symlink_flows = symlink_target_config.pcap.flows_dir.clone();
    fs::create_dir_all(&symlink_flows).unwrap();
    let outside = symlink_target_root.path.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("marker.txt"), b"outside").unwrap();
    let before: BTreeSet<String> = fs::read_dir(&outside)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    std::os::unix::fs::symlink(&outside, symlink_flows.join("2026")).unwrap();
    let restored = backup::restore(
        &bundle,
        &symlink_target_config,
        &RestoreOptions {
            force: true,
            ..RestoreOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(restored.report.ok, "{}", restored.report.render());
    let meta = fs::symlink_metadata(symlink_flows.join("2026")).unwrap();
    assert!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "2026 must be a real directory after restore"
    );
    assert_eq!(mode(&symlink_flows.join("2026")), 0o700);
    let after: BTreeSet<String> = fs::read_dir(&outside)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(before, after, "outside directory must not change");
    assert_eq!(fs::read(outside.join("marker.txt")).unwrap(), b"outside");
    assert_eq!(
        fs::read(symlink_flows.join("2026/12/16/42.pcap.zst")).unwrap(),
        b"pcap-one-data"
    );
}

#[tokio::test]
async fn force_restore_refuses_symlinked_secret_dir() {
    let (_root, source_config, _config_path) = seeded_source("secret-symlink").await;
    let bundle_root = TempRoot::new("secret-symlink-bundle");
    let bundle = bundle_root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();
    let target_root = TempRoot::new("secret-symlink-target");
    let target_config = test_config(&target_root.path, "secret-symlink-target");
    let target_config_path = write_config_file(&target_root.path, &target_config);
    fs::create_dir_all(&target_config.paths.data_dir).unwrap();
    let protected_file = target_config.paths.data_dir.join("keep.txt");
    fs::write(&protected_file, b"protected-data").unwrap();
    let link = target_root.path.join("secret-link");
    std::os::unix::fs::symlink(&target_config.paths.data_dir, &link).unwrap();
    let output = run_cli(
        &target_config_path,
        &["backup", "restore", bundle.to_str().unwrap(), "--force"],
        &[("SENTINEL_SECRET_DIR", link.as_path())],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        text.contains("refusing --force cleanup") && text.contains("symlink"),
        "{text}"
    );
    assert_eq!(fs::read(&protected_file).unwrap(), b"protected-data");
    assert!(!target_config.storage.sqlite.path.exists());
}

#[tokio::test]
async fn restore_rejects_non_regular_sqlite_targets_before_removal() {
    let (_root, source_config, _config_path) = seeded_source("sqlite-slot").await;
    let bundle_root = TempRoot::new("sqlite-slot-bundle");
    let bundle = bundle_root.path.join("bundle");
    backup::create(&source_config, &create_options(bundle.clone()))
        .await
        .unwrap();

    // Target SQLite path is a directory: refuse before any substitution.
    let target_root = TempRoot::new("sqlite-slot-target");
    let target_config = test_config(&target_root.path, "sqlite-slot-target");
    fs::create_dir_all(&target_config.storage.sqlite.path).unwrap();
    let keep = target_config.storage.sqlite.path.join("keep.txt");
    fs::write(&keep, b"dir-content").unwrap();
    let err = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: true,
            ..RestoreOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("not a regular file"), "{err:#}");
    assert_eq!(fs::read(&keep).unwrap(), b"dir-content");

    // Target SQLite regular but -wal sidecar is a directory: refuse and keep
    // the original database content.
    let second_root = TempRoot::new("sqlite-slot-second");
    let second_config = test_config(&second_root.path, "sqlite-slot-second");
    fs::create_dir_all(second_config.storage.sqlite.path.parent().unwrap()).unwrap();
    fs::write(&second_config.storage.sqlite.path, b"OLD-DB").unwrap();
    fs::create_dir_all(second_config.paths.data_dir.join("sentinel.db-wal")).unwrap();
    let err = backup::restore(
        &bundle,
        &second_config,
        &RestoreOptions {
            force: true,
            ..RestoreOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("not a regular file"), "{err:#}");
    assert_eq!(
        fs::read(&second_config.storage.sqlite.path).unwrap(),
        b"OLD-DB"
    );
    assert!(
        second_config
            .paths
            .data_dir
            .join("sentinel.db-wal")
            .is_dir()
    );
}

#[tokio::test]
async fn empty_applied_config_snapshot_falls_back_to_file_config() {
    let root = TempRoot::new("empty-snapshot");
    let config = test_config(&root.path, "empty-snapshot");
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    sqlx::query(
        "INSERT INTO config_versions \
         (id, version, diff, status, actor_id, created_at, updated_at, config_toml, \
          secret_keys, status_message, files, source_version) \
         VALUES ('cfg-empty', 1, '', 'applied', NULL, \
                 '2026-12-16T00:00:00.000Z', '2026-12-16T00:00:00.000Z', '', '[]', \
                 'empty snapshot', '[]', NULL)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    let export = settings::export_current(store.pool(), &config)
        .await
        .unwrap();
    assert_eq!(export.version, None);
    assert!(
        export.config_toml.contains("sensor-empty-snapshot"),
        "{}",
        export.config_toml
    );
}

fn env_staging() -> (Option<PathBuf>, Option<PathBuf>) {
    let server = std::env::var("SENTINEL_TEST_CLICKHOUSE_BACKUP_SERVER_DIR")
        .ok()
        .map(PathBuf::from);
    let local = std::env::var("SENTINEL_TEST_CLICKHOUSE_BACKUP_LOCAL_DIR")
        .ok()
        .map(PathBuf::from);
    (server, local)
}

fn clickhouse_config(database: &str) -> ClickHouseConfig {
    ClickHouseConfig {
        url: std::env::var("SENTINEL_TEST_CLICKHOUSE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8123".to_owned()),
        database: database.to_owned(),
        user: std::env::var("SENTINEL_TEST_CLICKHOUSE_USER")
            .unwrap_or_else(|_| "default".to_owned()),
        password: std::env::var("SENTINEL_TEST_CLICKHOUSE_PASSWORD").unwrap_or_default(),
        ..ClickHouseConfig::default()
    }
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/eve")
        .join(name)
}

async fn drop_database(config: &ClickHouseConfig, database: &str) {
    let store = sentinel::store::ClickHouseStore::connect(config)
        .await
        .unwrap();
    store
        .bootstrap_client()
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(database))
        .execute()
        .await
        .unwrap();
}

/// Live ClickHouse backup -> restore into a new database test.
///
/// ```text
/// SENTINEL_TEST_CLICKHOUSE=1 \
/// SENTINEL_TEST_CLICKHOUSE_PASSWORD=... \
/// SENTINEL_TEST_CLICKHOUSE_BACKUP_SERVER_DIR=/var/backups/clickhouse \
/// SENTINEL_TEST_CLICKHOUSE_BACKUP_LOCAL_DIR=/path/on/host \
/// cargo test -p sentinel --test backup -- --ignored clickhouse
/// ```
///
/// The server must have `<backups><allowed_path>` covering the staging
/// directory, and that directory must be readable by the Sentinel process.
#[tokio::test]
#[ignore = "requires live ClickHouse with backups.allowed_path; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn clickhouse_backup_restores_into_new_database() {
    if std::env::var("SENTINEL_TEST_CLICKHOUSE").as_deref() != Ok("1") {
        eprintln!(
            "skipping: set SENTINEL_TEST_CLICKHOUSE=1 to run the live ClickHouse backup test"
        );
        return;
    }
    let source_db = "sentinel_p4_backup_src";
    let target_db = "sentinel_p4_backup_dst";
    let ch_source_cfg = clickhouse_config(source_db);
    let ch_target_cfg = clickhouse_config(target_db);
    let ch_password = ch_source_cfg.password.clone();
    let _source_guard = support::TestDatabaseGuard::new(ch_source_cfg.clone(), source_db);
    let _target_guard = support::TestDatabaseGuard::new(ch_target_cfg.clone(), target_db);
    drop_database(&ch_source_cfg, source_db).await;
    drop_database(&ch_target_cfg, target_db).await;

    let source_root = TempRoot::new("ch-source");
    let mut source_config = test_config(&source_root.path, "ch-source");
    source_config.storage.clickhouse = ch_source_cfg.clone();
    source_config.storage.clickhouse.password = ch_password.clone();
    source_config.sensor.id = "sensor-ch-source".to_owned();
    seed_source_sqlite(&source_config).await;
    seed_secrets_value(&source_config, &ch_password);
    let pcap_files = seed_pcap(&source_config);

    // Migrate ClickHouse and replay fixtures into alerts/flows/dns/tls/http/sensor_stats.
    let source_store = sentinel::store::ClickHouseStore::connect(&source_config.storage.clickhouse)
        .await
        .unwrap();
    source_store.migrate().await.unwrap();
    for fixture in [
        "alert.jsonl",
        "flow.jsonl",
        "dns.jsonl",
        "tls.jsonl",
        "http.jsonl",
        "stats.jsonl",
    ] {
        sentinel::replay::run(
            &source_config,
            &sentinel::replay::ReplayOptions {
                input: fixture_path(fixture),
                mode: Some(sentinel::replay::ReplayMode::Eve),
                dry_run: false,
                preserve_timestamps: false,
                sensor_id: None,
            },
        )
        .await
        .unwrap();
    }
    // pcap rows: one absolute file row, one historical relative file row, and
    // two source orphan rows (relative + absolute under flows_dir without file).
    let pcap_rel = &pcap_files[0].0;
    let pcap_abs = source_config.pcap.flows_dir.join(pcap_rel);
    let pcap_bytes = fs::read(&pcap_abs).unwrap();
    let pcap_rel_2 = &pcap_files[1].0;
    let pcap_second_abs = source_config.pcap.flows_dir.join(pcap_rel_2);
    let pcap_second_bytes = fs::read(&pcap_second_abs).unwrap();
    let orphan_abs = source_config
        .pcap
        .flows_dir
        .join("2002/02/02/888.pcap.zst")
        .to_string_lossy()
        .into_owned();
    use sentinel::pcap::{ClickHousePcapIndex, PcapIndex, PcapRow};
    let pcap_store = std::sync::Arc::new(
        sentinel::store::ClickHouseStore::connect(&source_config.storage.clickhouse)
            .await
            .unwrap(),
    );
    let pcap_index = ClickHousePcapIndex::new(pcap_store);
    let now = chrono::Utc::now();
    let mut pcap_rows = vec![
        (
            4242u64,
            pcap_abs.to_string_lossy().into_owned(),
            pcap_bytes.len() as u64,
            hex::encode(sha2::Sha256::digest(&pcap_bytes)),
        ),
        (
            4243,
            pcap_rel_2.clone(),
            pcap_second_bytes.len() as u64,
            hex::encode(sha2::Sha256::digest(&pcap_second_bytes)),
        ),
        (
            4244,
            "old/2001/01/01/999.pcap.zst".to_owned(),
            0,
            "00".repeat(32),
        ),
        (4245, orphan_abs, 0, "00".repeat(32)),
    ];
    pcap_rows.sort_by_key(|row| row.0);
    for (flow_id, path, size, sha256) in pcap_rows {
        pcap_index
            .record(PcapRow {
                ts: now,
                sensor_id: "sensor-ch-source".to_owned(),
                flow_id,
                signature_id: 9001,
                path,
                size,
                sha256,
                first_pkt_ts: now,
                last_pkt_ts: now,
                packets: 1,
                truncated: 0,
            })
            .await
            .unwrap();
    }
    let db = source_config.storage.clickhouse.database.clone();
    source_store
        .bootstrap_client()
        .query(&format!(
            "INSERT INTO {db}.flows_1m SELECT now64(6), 'sensor-ch-source', toIPv6('::1'), \
             toIPv6('::2'), 80, 'TCP', 'http', countState(), sumState(toUInt64(10)), \
             sumState(toUInt64(10))"
        ))
        .execute()
        .await
        .unwrap();
    source_store
        .bootstrap_client()
        .query(&format!(
            "INSERT INTO {db}.rule_sources VALUES (now64(6), 'sensor-ch-source', 'test', \
             'https://example.test/rules', 'MIT', 1, 24, 'v1', now64(6), '{{}}')"
        ))
        .execute()
        .await
        .unwrap();
    source_store
        .bootstrap_client()
        .query(&format!(
            "INSERT INTO {db}.rule_updates VALUES (now64(6), 'sensor-ch-source', 'test', \
             'v1', 'update', 'ok', 10, 'fine', '{{}}')"
        ))
        .execute()
        .await
        .unwrap();
    source_store
        .bootstrap_client()
        .query(&format!(
            "INSERT INTO {db}.sensor_stats VALUES (now64(6), 'sensor-ch-source', 1000, 0, \
             0, 0, 0, 10, 5, 0, 0, '{{}}')"
        ))
        .execute()
        .await
        .unwrap();

    let bundle_root = TempRoot::new("ch-bundle");
    let bundle = bundle_root.path.join("bundle");
    let (server_dir, local_dir) = env_staging();
    assert!(
        server_dir.is_some(),
        "set SENTINEL_TEST_CLICKHOUSE_BACKUP_SERVER_DIR to the server-side staging dir"
    );
    let create_options = CreateOptions {
        out_dir: bundle.clone(),
        include_pcap: true,
        skip_clickhouse: false,
        clickhouse_server_dir: server_dir.clone(),
        clickhouse_local_dir: local_dir.clone(),
        config_path: None,
        allow_concurrent_writes: false,
    };
    let created = backup::create(&source_config, &create_options)
        .await
        .unwrap();
    assert_eq!(created.manifest.consistency, ConsistencyMode::Strict);
    assert!(!created.manifest.clickhouse.skipped);
    assert_eq!(created.manifest.pcap.files.len(), 2);
    assert_eq!(created.manifest.pcap.pcap_table_rows, Some(4));
    assert_eq!(created.manifest.pcap.pcap_table_distinct_paths, Some(4));
    assert_eq!(created.manifest.pcap.orphan_distinct_paths, Some(2));
    assert!(created.manifest.pcap.orphan_paths_digest.is_some());
    assert!(created.manifest.pcap.pcap_table_checksum.is_some());
    let source_meta = &created.manifest.clickhouse;
    for table in &source_meta.tables {
        if table.name == "pcap" {
            assert_eq!(table.rows, 4);
        }
    }
    assert_eq!(source_meta.schema_versions.len(), 3);

    let verified = backup::verify(&bundle).await.unwrap();
    assert!(verified.ok, "{}", verified.render());

    // Pre-create an empty target database so restoring into an existing empty
    // ClickHouse database is covered.
    let target_bootstrap = sentinel::store::ClickHouseStore::connect(&ch_target_cfg)
        .await
        .unwrap();
    target_bootstrap
        .bootstrap_client()
        .query("CREATE DATABASE IF NOT EXISTS ?")
        .bind(clickhouse::sql::Identifier(target_db))
        .execute()
        .await
        .unwrap();

    // Restore into a clean target directory and a new/empty ClickHouse database.
    let local_dir_check = local_dir.clone();
    let target_root = TempRoot::new("ch-target");
    let mut target_config = test_config(&target_root.path, "ch-target");
    target_config.storage.clickhouse = ch_target_cfg.clone();
    target_config.storage.clickhouse.password = ch_password.clone();
    target_config.storage.clickhouse.database = target_db.to_owned();
    let restored = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: false,
            target_clickhouse_database: Some(target_db.to_owned()),
            clickhouse_server_dir: server_dir.clone(),
            clickhouse_local_dir: local_dir.clone(),
        },
    )
    .await
    .unwrap();
    assert!(restored.report.ok, "{}", restored.report.render());
    let report_text = restored.report.render();
    assert!(report_text.contains("rebased 3 row"), "{report_text}");
    assert!(report_text.contains("orphan"), "{report_text}");
    assert!(report_text.contains("checksum"), "{report_text}");

    let restored_file = target_config.pcap.flows_dir.join("2026/12/16/42.pcap.zst");
    assert!(restored_file.is_file());
    let target_store = sentinel::store::ClickHouseStore::connect(&target_config.storage.clickhouse)
        .await
        .unwrap();
    #[derive(clickhouse::Row, serde::Deserialize)]
    struct PathRow {
        path: String,
    }
    let rows = target_store
        .client()
        .query("SELECT path FROM pcap ORDER BY path")
        .fetch_all::<PathRow>()
        .await
        .unwrap();
    let restored_file_2 = target_config.pcap.flows_dir.join("2026/12/17/43.pcap.zst");
    let mut paths: Vec<String> = rows.into_iter().map(|row| row.path).collect();
    paths.sort();
    let mut expected_paths = vec![
        "old/2001/01/01/999.pcap.zst".to_owned(),
        restored_file.to_string_lossy().into_owned(),
        restored_file_2.to_string_lossy().into_owned(),
        target_config
            .pcap
            .flows_dir
            .join("2002/02/02/888.pcap.zst")
            .to_string_lossy()
            .into_owned(),
    ];
    expected_paths.sort();
    assert_eq!(paths, expected_paths);

    // Non-empty target is refused; --force drops/restores and removes extra tables.
    let again = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: false,
            target_clickhouse_database: Some(target_db.to_owned()),
            clickhouse_server_dir: server_dir.clone(),
            clickhouse_local_dir: local_dir.clone(),
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{again:#}").contains("not empty"), "{again:#}");
    target_store
        .bootstrap_client()
        .query(&format!(
            "CREATE TABLE {target_db}.unexpected (x UInt8) ENGINE=MergeTree ORDER BY x"
        ))
        .execute()
        .await
        .unwrap();
    let forced = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: true,
            target_clickhouse_database: Some(target_db.to_owned()),
            clickhouse_server_dir: server_dir.clone(),
            clickhouse_local_dir: local_dir.clone(),
        },
    )
    .await
    .unwrap();
    assert!(forced.report.ok, "{}", forced.report.render());
    #[derive(clickhouse::Row, serde::Deserialize)]
    struct NameRow {
        name: String,
    }
    let table_names: Vec<String> = target_store
        .bootstrap_client()
        .query("SELECT name FROM system.tables WHERE database = ? ORDER BY name")
        .bind(target_db)
        .fetch_all::<NameRow>()
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.name)
        .collect();
    assert!(!table_names.contains(&"unexpected".to_owned()));

    // A manifest whose orphan metadata no longer matches the restored rows
    // must fail restoration verification (row pointing at missing target file
    // without a recorded source orphan identity).
    let manifest_path = bundle.join("manifest.json");
    let original_manifest = fs::read(&manifest_path).unwrap();
    let mut manifest: serde_json::Value = serde_json::from_slice(&original_manifest).unwrap();
    manifest["pcap"]["orphan_distinct_paths"] = serde_json::json!(0);
    manifest["pcap"]["orphan_paths_digest"] = serde_json::json!("0000000000000000");
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let bad_rows = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: true,
            target_clickhouse_database: Some(target_db.to_owned()),
            clickhouse_server_dir: server_dir.clone(),
            clickhouse_local_dir: local_dir.clone(),
        },
    )
    .await
    .unwrap();
    assert!(!bad_rows.report.ok);
    let bad_render = bad_rows.report.render();
    assert!(bad_render.contains("orphan paths=2"), "{bad_render}");
    fs::write(&manifest_path, original_manifest).unwrap();

    // Concurrent-mode bundle records consistency=concurrent and restore marks
    // exact ClickHouse table comparison as N/A while still verifying structure.
    let concurrent_bundle_root = TempRoot::new("ch-bundle-concurrent");
    let concurrent_bundle = concurrent_bundle_root.path.join("bundle");
    let concurrent_options = CreateOptions {
        out_dir: concurrent_bundle.clone(),
        include_pcap: true,
        skip_clickhouse: false,
        clickhouse_server_dir: server_dir.clone(),
        clickhouse_local_dir: local_dir.clone(),
        config_path: None,
        allow_concurrent_writes: true,
    };
    let concurrent_created = backup::create(&source_config, &concurrent_options)
        .await
        .unwrap();
    assert_eq!(
        concurrent_created.manifest.consistency,
        ConsistencyMode::Concurrent
    );
    assert!(
        concurrent_created
            .manifest
            .consistency_note
            .as_deref()
            .unwrap_or_default()
            .contains("allow-concurrent-writes")
    );
    let concurrent_verified = backup::verify(&concurrent_bundle).await.unwrap();
    assert!(concurrent_verified.ok, "{}", concurrent_verified.render());
    assert!(concurrent_verified.render().contains("[N/A ]"));
    let concurrent_restore = backup::restore(
        &concurrent_bundle,
        &target_config,
        &RestoreOptions {
            force: true,
            target_clickhouse_database: Some(target_db.to_owned()),
            clickhouse_server_dir: server_dir,
            clickhouse_local_dir: local_dir,
        },
    )
    .await
    .unwrap();
    assert!(
        concurrent_restore.report.ok,
        "{}",
        concurrent_restore.report.render()
    );
    let concurrent_render = concurrent_restore.report.render();
    assert!(concurrent_render.contains("[N/A ]"), "{concurrent_render}");
    assert!(
        concurrent_render.contains("clickhouse table rows/checksums"),
        "{concurrent_render}"
    );
    if let Some(dir) = &local_dir_check {
        for entry in fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with("sentinel-backup-") && !name.starts_with("sentinel-restore-"),
                "staging leftover: {name}"
            );
        }
    }
}

struct RemoveDirGuard(PathBuf);

impl Drop for RemoveDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Relative configured `pcap.flows_dir` (including `./`-prefixed historical
/// rows and bare relative rows matching bundle files) must be rebased onto the
/// target absolute flows directory.
#[tokio::test]
#[ignore = "requires live ClickHouse with backups.allowed_path; set SENTINEL_TEST_CLICKHOUSE=1"]
async fn clickhouse_relative_pcap_config_prefix_rebase() {
    if std::env::var("SENTINEL_TEST_CLICKHOUSE").as_deref() != Ok("1") {
        eprintln!(
            "skipping: set SENTINEL_TEST_CLICKHOUSE=1 to run the live ClickHouse relative prefix test"
        );
        return;
    }
    let source_db = "sentinel_p4_backup_rel_src";
    let target_db = "sentinel_p4_backup_rel_dst";
    let ch_source_cfg = clickhouse_config(source_db);
    let ch_target_cfg = clickhouse_config(target_db);
    let ch_password = ch_source_cfg.password.clone();
    let _source_guard = support::TestDatabaseGuard::new(ch_source_cfg.clone(), source_db);
    let _target_guard = support::TestDatabaseGuard::new(ch_target_cfg.clone(), target_db);
    drop_database(&ch_source_cfg, source_db).await;
    drop_database(&ch_target_cfg, target_db).await;

    let source_root = TempRoot::new("ch-rel-src");
    let mut source_config = test_config(&source_root.path, "ch-rel-source");
    source_config.storage.clickhouse = ch_source_cfg;
    source_config.storage.clickhouse.password = ch_password.clone();
    source_config.sensor.id = "sensor-ch-rel".to_owned();
    let unique = format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let rel_flows = format!("target/sentinel-p4-rel-flows-{unique}");
    source_config.pcap.flows_dir = PathBuf::from(&rel_flows);
    let abs_flows = std::env::current_dir().unwrap().join(&rel_flows);
    let _cleanup = RemoveDirGuard(abs_flows.clone());
    let file_paths = [
        "2026/12/16/42.pcap.zst",
        "2026/12/17/43.pcap.zst",
        "2026/12/18/44.pcap.zst",
    ];
    for rel in file_paths {
        write_private(&abs_flows.join(rel), rel.as_bytes(), 0o600);
    }
    seed_source_sqlite(&source_config).await;
    seed_secrets_value(&source_config, &ch_password);

    let source_store = sentinel::store::ClickHouseStore::connect(&source_config.storage.clickhouse)
        .await
        .unwrap();
    source_store.migrate().await.unwrap();
    use sentinel::pcap::{ClickHousePcapIndex, PcapIndex, PcapRow};
    let pcap_store = Arc::new(
        sentinel::store::ClickHouseStore::connect(&source_config.storage.clickhouse)
            .await
            .unwrap(),
    );
    let pcap_index = ClickHousePcapIndex::new(pcap_store);
    let now = chrono::Utc::now();
    let rows = [
        (
            101u64,
            format!("{rel_flows}/{}", file_paths[0]),
            file_paths[0],
        ),
        (
            102,
            format!("./{rel_flows}/{}", file_paths[1]),
            file_paths[1],
        ),
        (103, file_paths[2].to_owned(), file_paths[2]),
    ];
    for (flow_id, path, rel) in rows {
        let bytes = rel.as_bytes();
        pcap_index
            .record(PcapRow {
                ts: now,
                sensor_id: "sensor-ch-rel".to_owned(),
                flow_id,
                signature_id: 9002,
                path,
                size: bytes.len() as u64,
                sha256: hex::encode(sha2::Sha256::digest(bytes)),
                first_pkt_ts: now,
                last_pkt_ts: now,
                packets: 1,
                truncated: 0,
            })
            .await
            .unwrap();
    }

    let (server_dir, local_dir) = env_staging();
    assert!(
        server_dir.is_some(),
        "set SENTINEL_TEST_CLICKHOUSE_BACKUP_SERVER_DIR to the server-side staging dir"
    );
    let local_dir_check = local_dir.clone();
    let bundle_root = TempRoot::new("ch-rel-bundle");
    let bundle = bundle_root.path.join("bundle");
    let created = backup::create(
        &source_config,
        &CreateOptions {
            out_dir: bundle.clone(),
            include_pcap: true,
            skip_clickhouse: false,
            clickhouse_server_dir: server_dir.clone(),
            clickhouse_local_dir: local_dir.clone(),
            config_path: None,
            allow_concurrent_writes: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(created.manifest.pcap.source_flows_dir_configured, rel_flows);
    assert_eq!(created.manifest.pcap.pcap_table_rows, Some(3));
    assert_eq!(created.manifest.pcap.orphan_distinct_paths, Some(0));
    let verified = backup::verify(&bundle).await.unwrap();
    assert!(verified.ok, "{}", verified.render());

    let target_root = TempRoot::new("ch-rel-target");
    let mut target_config = test_config(&target_root.path, "ch-rel-target");
    target_config.storage.clickhouse = clickhouse_config(target_db);
    target_config.storage.clickhouse.password = ch_password;
    target_config.storage.clickhouse.database = target_db.to_owned();
    let restored = backup::restore(
        &bundle,
        &target_config,
        &RestoreOptions {
            force: false,
            target_clickhouse_database: Some(target_db.to_owned()),
            clickhouse_server_dir: server_dir,
            clickhouse_local_dir: local_dir,
        },
    )
    .await
    .unwrap();
    assert!(restored.report.ok, "{}", restored.report.render());
    let report_text = restored.report.render();
    assert!(report_text.contains("rebased 3 row"), "{report_text}");
    assert!(
        report_text.contains("manifest-file relative 1"),
        "{report_text}"
    );

    let target_store = sentinel::store::ClickHouseStore::connect(&target_config.storage.clickhouse)
        .await
        .unwrap();
    #[derive(clickhouse::Row, serde::Deserialize)]
    struct PathRow {
        path: String,
    }
    let mut paths: Vec<String> = target_store
        .client()
        .query("SELECT path FROM pcap ORDER BY path")
        .fetch_all::<PathRow>()
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.path)
        .collect();
    paths.sort();
    let mut expected: Vec<String> = file_paths
        .iter()
        .map(|rel| {
            target_config
                .pcap
                .flows_dir
                .join(rel)
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    expected.sort();
    assert_eq!(paths, expected);
    for rel in file_paths {
        let path = target_config.pcap.flows_dir.join(rel);
        assert!(path.is_file());
        assert_eq!(mode(&path), 0o600);
    }
    if let Some(dir) = &local_dir_check {
        for entry in fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with("sentinel-backup-") && !name.starts_with("sentinel-restore-"),
                "staging leftover: {name}"
            );
        }
    }
}

#[tokio::test]
async fn backup_config_exports_redact_legacy_literal_auth_keys() {
    let root = TempRoot::new("legacy-redact");
    let mut config = test_config(&root.path, "legacy-redact");
    let literal_key = "legacy-backup-feed-key";
    config.rules.sources = vec![sentinel::config::RuleSourceConfig {
        name: "legacy".to_owned(),
        url: format!("https://example.test/{literal_key}/feed.rules"),
        auth_key: None,
        enabled: true,
        format: sentinel::config::RuleSourceFormat::Rules,
    }];
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let legacy_toml = format!(
        "[[rules.sources]]\nname = \"legacy\"\n\
         url = \"https://example.test/{literal_key}/feed.rules\"\n\
         enabled = true\nformat = \"rules\"\n"
    );
    sqlx::query(
        "INSERT INTO config_versions \
         (id, version, diff, status, created_at, updated_at, config_toml, \
          secret_keys, status_message, files, source_version) \
         VALUES ('cfg-legacy', 1, 'initial', 'applied', \
                 '2026-12-16T00:00:00.000Z', '2026-12-16T00:00:00.000Z', ?, \
                 '[\"rules.sources.legacy.auth_key\"]', 'legacy backup row', '[]', NULL)",
    )
    .bind(&legacy_toml)
    .execute(store.pool())
    .await
    .unwrap();
    drop(store);
    let active =
        config
            .paths
            .data_dir
            .join("secrets/active")
            .join(settings::SecretStore::file_name(
                "rules.sources.legacy.auth_key",
            ));
    write_private(&active, literal_key.as_bytes(), 0o600);

    let bundle_root = TempRoot::new("legacy-redact-bundle");
    let bundle = bundle_root.path.join("bundle");
    let mut options = create_options(bundle.clone());
    options.include_pcap = false;
    let _created = backup::create(&config, &options).await.unwrap();
    for rel in [
        "manifest.json",
        "config/settings-export.json",
        "config/sentinel.toml",
    ] {
        let text = fs::read_to_string(bundle.join(rel)).unwrap();
        assert!(
            !text.contains(literal_key),
            "{rel} leaked literal key: {text}"
        );
    }
    let export: serde_json::Value =
        serde_json::from_slice(&fs::read(bundle.join("config/settings-export.json")).unwrap())
            .unwrap();
    let export_toml = export["config_toml"].as_str().unwrap();
    assert!(
        export_toml.contains("https://example.test/***/feed.rules"),
        "{export_toml}"
    );
    let copy = fs::read_to_string(bundle.join("config/sentinel.toml")).unwrap();
    assert!(
        copy.contains("https://example.test/***/feed.rules"),
        "{copy}"
    );
    // The active secret itself is still backed up (as designed) and the
    // bundle verifies; only operator-facing config text is redacted.
    assert_eq!(
        fs::read_to_string(
            bundle
                .join("secrets/active")
                .join(settings::SecretStore::file_name(
                    "rules.sources.legacy.auth_key"
                ))
        )
        .unwrap(),
        literal_key
    );
    let report = backup::verify(&bundle).await.unwrap();
    assert!(report.ok, "{}", report.render());
}

#[tokio::test]
async fn backup_config_exports_stay_parseable_with_short_common_secrets() {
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
            let mut config = test_config(&root.path, &tag);
            config.rules.sources = vec![
                sentinel::config::RuleSourceConfig {
                    name: "et/open".to_owned(),
                    url: et_url.to_owned(),
                    auth_key: None,
                    enabled: true,
                    format: sentinel::config::RuleSourceFormat::TarGz,
                },
                sentinel::config::RuleSourceConfig {
                    name: "legacy".to_owned(),
                    url: format!("https://example.test/{secret}/feed.rules?format=rules"),
                    auth_key: None,
                    enabled: true,
                    format: sentinel::config::RuleSourceFormat::Rules,
                },
                sentinel::config::RuleSourceConfig {
                    name: "template".to_owned(),
                    url: template_url.to_owned(),
                    auth_key: Some("v2".to_owned()),
                    enabled: true,
                    format: sentinel::config::RuleSourceFormat::Rules,
                },
            ];
            let store = SqliteStore::connect(&config.storage.sqlite.path)
                .await
                .unwrap();
            store.migrate().await.unwrap();
            let secret_key = if kind == "clickhouse" {
                SECRET_CLICKHOUSE_PASSWORD
            } else {
                "rules.sources.legacy.auth_key"
            };
            let legacy_toml = format!(
                "[[rules.sources]]\n\
                 name = \"et/open\"\n\
                 url = \"{et_url}\"\n\
                 enabled = true\nformat = \"tar.gz\"\n\n\
                 [[rules.sources]]\n\
                 name = \"legacy\"\n\
                 url = \"https://example.test/{secret}/feed.rules?format=rules\"\n\
                 enabled = true\nformat = \"rules\"\n\n\
                 [[rules.sources]]\n\
                 name = \"template\"\n\
                 url = \"{template_url}\"\n\
                 enabled = true\nformat = \"rules\"\n"
            );
            sqlx::query(
                "INSERT INTO config_versions \
                 (id, version, diff, status, created_at, updated_at, config_toml, \
                  secret_keys, status_message, files, source_version) \
                 VALUES ('cfg-short', 1, 'initial', 'applied', \
                         '2026-12-16T00:00:00.000Z', '2026-12-16T00:00:00.000Z', ?, ?, \
                         'short redaction row', '[]', NULL)",
            )
            .bind(&legacy_toml)
            .bind(serde_json::to_string(&vec![secret_key.to_owned()]).unwrap())
            .execute(store.pool())
            .await
            .unwrap();
            drop(store);
            let active = config
                .paths
                .data_dir
                .join("secrets/active")
                .join(settings::SecretStore::file_name(secret_key));
            write_private(&active, secret.as_bytes(), 0o600);

            let bundle_root = TempRoot::new(&format!("{tag}-bundle"));
            let bundle = bundle_root.path.join("bundle");
            let mut options = create_options(bundle.clone());
            options.include_pcap = false;
            let _created = backup::create(&config, &options).await.unwrap();
            let export: serde_json::Value = serde_json::from_slice(
                &fs::read(bundle.join("config/settings-export.json")).unwrap(),
            )
            .unwrap();
            let export_toml = export["config_toml"].as_str().unwrap();
            let copy = fs::read_to_string(bundle.join("config/sentinel.toml")).unwrap();
            let unmasked = format!("https://example.test/{secret}/feed.rules?format=rules");
            let expected_legacy = if kind == "auth_key" {
                masked_legacy
            } else {
                unmasked.as_str()
            };
            for (label, toml) in [("export", export_toml), ("config copy", &copy)] {
                let parsed: toml::Table = toml::from_str(toml).unwrap_or_else(|err| {
                    panic!("{kind}/{secret} backup {label} is invalid TOML: {err}\n{toml}")
                });
                toml::from_str::<Config>(toml).unwrap_or_else(|err| {
                    panic!("{kind}/{secret} backup {label} is not a valid Config: {err}\n{toml}")
                });
                assert!(parsed.contains_key("rules"), "{kind}/{secret} {label}");
                assert!(
                    toml.contains("[[rules.sources]]"),
                    "{kind}/{secret} {label}: {toml}"
                );
                assert!(
                    toml.contains(et_url),
                    "{kind}/{secret} {label}: et-open URL changed: {toml}"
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
                assert!(
                    !toml.contains("[***]") && !toml.contains("https://***."),
                    "{kind}/{secret} {label}: TOML corrupted: {toml}"
                );
            }
            assert!(
                export_toml.contains("/var/lib/sentinel"),
                "{kind}/{secret} export lost default paths: {export_toml}"
            );
            let report = backup::verify(&bundle).await.unwrap();
            assert!(report.ok, "{}", report.render());
        }
    }
}
