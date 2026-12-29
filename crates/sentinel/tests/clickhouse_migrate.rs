//! ClickHouse migration integration test.
//!
//! Ignored by default because it needs a live ClickHouse server. Each test
//! uses its own dedicated database (`sentinel_p1_test`, `sentinel_p1_e2e`) so
//! it never touches the production `sentinel` database, and drops that
//! database first so `migrate` is always observed on an empty server. Separate
//! databases also let the tests run concurrently.
//!
//! ```text
//! SENTINEL_TEST_CLICKHOUSE_PASSWORD=... cargo test -p sentinel -- --ignored --nocapture
//! ```
//!
//! Environment:
//! - `SENTINEL_TEST_CLICKHOUSE_URL`    (default `http://127.0.0.1:8123`)
//! - `SENTINEL_TEST_CLICKHOUSE_USER`   (default `default`)
//! - `SENTINEL_TEST_CLICKHOUSE_PASSWORD` (default empty)

use chrono::{DateTime, Duration, Utc};
use sentinel::config::{ClickHouseConfig, Config, SqliteConfig, StorageConfig};
use sentinel::ingest::AlertRow;
use sentinel::replay::{ReplayOptions, run};
use sentinel::store::ClickHouseStore;
use serde_json::Value;

mod support;

const TEST_DATABASE: &str = "sentinel_p1_test";
/// Separate database so the two ignored tests can run concurrently: they both
/// drop and recreate their schema.
const E2E_DATABASE: &str = "sentinel_p1_e2e";
/// Dedicated database for the concurrent migration test.
const CONCURRENT_DATABASE: &str = "sentinel_p2_concurrent";
/// Dedicated database for the lock ownership test.
const LOCK_DATABASE: &str = "sentinel_p2_lock";
/// Dedicated database for the drop-then-recreate lock test.
const DROP_LOCK_DATABASE: &str = "sentinel_p2_drop_lock";
/// Dedicated database for the cancelled-migration test.
const CANCEL_DATABASE: &str = "sentinel_p2_cancel";

const EXPECTED_TABLES: [&str; 12] = [
    "alert_responses",
    "alerts",
    "compromised_alerts",
    "dns",
    "flows",
    "flows_1m",
    "http",
    "pcap",
    "rule_sources",
    "rule_updates",
    "sensor_stats",
    "tls",
];

fn test_config() -> ClickHouseConfig {
    test_config_for(TEST_DATABASE)
}

fn test_config_for(database: &str) -> ClickHouseConfig {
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

async fn describe(store: &ClickHouseStore, table: &str) -> Vec<Value> {
    let mut cursor = store
        .client()
        .query(&format!("DESCRIBE TABLE {table}"))
        .fetch_bytes("JSONEachRow")
        .unwrap_or_else(|err| panic!("DESCRIBE {table} failed: {err}"));
    let bytes = cursor
        .collect()
        .await
        .unwrap_or_else(|err| panic!("DESCRIBE {table} body failed: {err}"));

    // `JSONEachRow` is newline-delimited, not a JSON array.
    let body = String::from_utf8(bytes.to_vec());
    let body = body.unwrap_or_else(|err| panic!("DESCRIBE {table} returned non-UTF-8: {err}"));
    body.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|err| panic!("DESCRIBE {table} line {line:?}: {err}"))
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn migrate_creates_schema_and_is_idempotent() {
    let store = ClickHouseStore::connect(&test_config()).await.unwrap();

    // Start from a clean database so the first `migrate` is guaranteed to have
    // work to do even when the test runs repeatedly.
    store
        .bootstrap_client()
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(TEST_DATABASE))
        .execute()
        .await
        .unwrap();

    store.ping().await.unwrap();

    let first_run = store.migrate().await.unwrap();
    assert_eq!(
        first_run,
        vec![
            "0001_schema.sql".to_owned(),
            "0002_alert_criticality.sql".to_owned(),
            "0003_rule_sources_snapshot.sql".to_owned(),
            "0004_compromised_alerts.sql".to_owned(),
            "0005_alert_responses.sql".to_owned()
        ]
    );

    let tables = store.list_tables().await.unwrap();
    for table in EXPECTED_TABLES {
        assert!(
            tables.iter().any(|name| name == table),
            "missing table {table}"
        );
    }
    assert!(
        tables.iter().any(|name| name == "schema_migrations"),
        "migration bookkeeping table is missing"
    );

    let second_run = store.migrate().await.unwrap();
    assert!(
        second_run.is_empty(),
        "second migrate must be a no-op, got {second_run:?}"
    );

    let alerts = describe(&store, "alerts").await;
    let src_ip = alerts
        .iter()
        .find(|column| column["name"] == "src_ip")
        .expect("alerts.src_ip is missing");
    assert_eq!(src_ip["type"], "IPv6");

    let raw = alerts
        .iter()
        .find(|column| column["name"] == "raw")
        .expect("alerts.raw is missing");
    let codec = raw["codec_expression"].as_str().unwrap_or_default();
    assert!(
        codec.contains("ZSTD(3)"),
        "alerts.raw codec is {codec:?}, expected ZSTD(3)"
    );

    let compromised = describe(&store, "compromised_alerts").await;
    for column in ["evidence", "evidence_snippet"] {
        assert!(
            compromised.iter().any(|item| item["name"] == column),
            "compromised_alerts.{column} is missing"
        );
    }
    let alert_responses = describe(&store, "alert_responses").await;
    for column in [
        "ts",
        "sensor_id",
        "alert_id",
        "flow_id",
        "http_status",
        "content_type",
        "response_length",
        "excerpt",
        "truncated",
        "detected_at",
    ] {
        assert!(
            alert_responses.iter().any(|item| item["name"] == column),
            "alert_responses.{column} is missing"
        );
    }

    println!("applied: {first_run:?}");
    println!("tables: {tables:?}");
}

/// Two independent clients migrating the same empty database must not both
/// apply the schema: one applies it, the other waits on the ClickHouse lock
/// and sees a no-op. The lock row is owned by a token and removed on release.
#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn concurrent_migrations_apply_once() {
    let ch = test_config_for(CONCURRENT_DATABASE);
    let first = ClickHouseStore::connect(&ch).await.unwrap();
    first
        .bootstrap_client()
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(CONCURRENT_DATABASE))
        .execute()
        .await
        .unwrap();
    let second = ClickHouseStore::connect(&ch).await.unwrap();

    let left_task = tokio::spawn(async move { first.migrate().await });
    let right_task = tokio::spawn(async move { second.migrate().await });
    let left = left_task.await.unwrap().unwrap();
    let right = right_task.await.unwrap().unwrap();

    // Each migration file may have been applied by only one caller.
    assert_eq!(
        left.len() + right.len(),
        5,
        "every migration must be applied exactly once, got {left:?} and {right:?}"
    );
    let mut union: Vec<&str> = left
        .iter()
        .chain(right.iter())
        .map(String::as_str)
        .collect();
    union.sort_unstable();
    assert_eq!(
        union,
        [
            "0001_schema.sql",
            "0002_alert_criticality.sql",
            "0003_rule_sources_snapshot.sql",
            "0004_compromised_alerts.sql",
            "0005_alert_responses.sql"
        ]
    );
    assert!(
        left.is_empty() || right.is_empty(),
        "one caller must wait and apply nothing"
    );

    let probe = ClickHouseStore::connect(&ch).await.unwrap();
    let rows: u64 = probe
        .bootstrap_client()
        .query("SELECT count(DISTINCT version) FROM ?.schema_migrations")
        .bind(clickhouse::sql::Identifier(CONCURRENT_DATABASE))
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(rows, 5, "schema_migrations must record each file once");
    assert_eq!(
        probe.migration_lock_owner().await.unwrap(),
        None,
        "the lock row must be released"
    );
}

/// A live lock is respected; an expired lock (updated_at older than the TTL)
/// is taken over and its stale owner row is purged.
#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn a_live_lock_blocks_and_a_stale_lock_is_taken_over() {
    let ch = test_config_for(LOCK_DATABASE);
    let store = ClickHouseStore::connect(&ch).await.unwrap();
    store
        .bootstrap_client()
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(LOCK_DATABASE))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let client = store.bootstrap_client();
    let query = |sql: &'static str| {
        client
            .query(sql)
            .bind(clickhouse::sql::Identifier(LOCK_DATABASE))
    };

    // A live owner: migrate must wait (and we cancel it) without stealing.
    query(
        "INSERT INTO ?.schema_migrations_lock (name, owner, updated_at) \
         VALUES ('migration', 'live-owner', now64(3, 'UTC'))",
    )
    .execute()
    .await
    .unwrap();
    assert_eq!(
        store.migration_lock_owner().await.unwrap().as_deref(),
        Some("live-owner")
    );
    // The age is measured by ClickHouse (`now64()`), so a skewed Sentinel
    // clock cannot make a fresh lock look expired.
    let age = store.migration_lock_age_ms().await.unwrap().unwrap();
    assert!(
        age.abs() < 5_000,
        "lock age must come from the ClickHouse clock, got {age}ms"
    );
    let waited = tokio::time::timeout(std::time::Duration::from_secs(2), store.migrate()).await;
    assert!(waited.is_err(), "migrate must wait for a live lock");
    assert_eq!(
        store.migration_lock_owner().await.unwrap().as_deref(),
        Some("live-owner"),
        "a live lock must not be stolen"
    );
    query("DELETE FROM ?.schema_migrations_lock WHERE name = 'migration'")
        .execute()
        .await
        .unwrap();

    // An expired owner: migrate takes over, applies nothing (already
    // migrated), and clears the stale row on release.
    query(
        "INSERT INTO ?.schema_migrations_lock (name, owner, updated_at) \
         VALUES ('migration', 'stale-owner', now64(3, 'UTC') - INTERVAL 10 MINUTE)",
    )
    .execute()
    .await
    .unwrap();
    assert_eq!(
        store.migration_lock_owner().await.unwrap().as_deref(),
        Some("stale-owner")
    );
    let applied = store.migrate().await.unwrap();
    assert!(applied.is_empty(), "schema was already migrated");
    assert_eq!(
        store.migration_lock_owner().await.unwrap(),
        None,
        "the stale row must be purged and the new claim released"
    );
}

/// A migration future cancelled by an upper-level timeout must not leave the
/// owner row behind; the guard releases it after a short grace period.
#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn a_cancelled_migration_releases_the_lock() {
    let ch = test_config_for(CANCEL_DATABASE);
    let store = ClickHouseStore::connect(&ch).await.unwrap();
    store
        .bootstrap_client()
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(CANCEL_DATABASE))
        .execute()
        .await
        .unwrap();

    // May finish normally or be cancelled mid-flight.
    let _ = tokio::time::timeout(std::time::Duration::from_millis(1), store.migrate()).await;

    // A normal migration afterwards must not be blocked by a leaked lock (and
    // also creates the database if the cancelled attempt never got that far).
    // The release guard waits a 2s grace period plus up to 10s of retries, so
    // allow enough headroom for a slow ClickHouse under parallel test load.
    let retried = tokio::time::timeout(std::time::Duration::from_secs(30), store.migrate()).await;
    assert!(
        matches!(retried, Ok(Ok(_))),
        "a cancelled migration left the lock stuck: {retried:?}"
    );
    assert_eq!(
        store.migration_lock_owner().await.unwrap(),
        None,
        "a cancelled migration must release its lock"
    );
}

/// One row of the alert check query.
#[derive(clickhouse::Row, serde::Deserialize, Debug)]
struct AlertProbe {
    src_ip: String,
    event_type: String,
    alert_id: u64,
}

/// End-to-end write: the alert fixture goes through the public replay entry
/// point into the test database, and the stored columns are read back.
#[derive(clickhouse::Row, serde::Deserialize, Debug)]
struct OldCompromisedRow {
    evidence: String,
    evidence_snippet: String,
}

#[derive(clickhouse::Row, serde::Deserialize, Debug)]
struct EngineFullRow {
    engine_full: String,
}

/// Upgrade a database that already has 0001–0004 data (including an old
/// `compromised_alerts` row) to 0005: new columns default to empty, the new
/// table exists, old rows are preserved, and `alert_responses` TTL is anchored
/// to write time (`detected_at`) so old-alert rows are not born expired.
#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn upgrade_from_0004_to_0005_keeps_old_rows_and_sets_defaults() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let database = format!(
        "sentinel_p5_upgrade_{}_{}",
        std::process::id(),
        nanos % 1_000_000
    );
    let ch = test_config_for(&database);
    let _guard = support::TestDatabaseGuard::new(ch.clone(), &database);
    let store = ClickHouseStore::connect(&ch).await.unwrap();
    let bootstrap = store.bootstrap_client();
    bootstrap
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(&database))
        .execute()
        .await
        .unwrap();
    bootstrap
        .query("CREATE DATABASE IF NOT EXISTS ?")
        .bind(clickhouse::sql::Identifier(&database))
        .execute()
        .await
        .unwrap();
    bootstrap
        .query(
            "CREATE TABLE IF NOT EXISTS ?.schema_migrations \
             (version String, applied_at DateTime DEFAULT now(), checksum String) \
             ENGINE = ReplacingMergeTree(applied_at) ORDER BY version",
        )
        .bind(clickhouse::sql::Identifier(&database))
        .execute()
        .await
        .unwrap();

    let migrations_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations/clickhouse");
    for file in [
        "0001_schema.sql",
        "0002_alert_criticality.sql",
        "0003_rule_sources_snapshot.sql",
        "0004_compromised_alerts.sql",
    ] {
        let sql = std::fs::read_to_string(migrations_dir.join(file)).unwrap();
        for statement in sql.split(';').map(str::trim).filter(|statement| {
            statement.lines().any(|line| {
                let line = line.trim_start();
                !line.is_empty() && !line.starts_with("--")
            })
        }) {
            let statement = statement.replace("{{database}}", &database);
            bootstrap
                .query(&statement)
                .execute()
                .await
                .unwrap_or_else(|err| panic!("{file} statement failed: {err}\n{statement}"));
        }
        bootstrap
            .query("INSERT INTO ?.schema_migrations (version, checksum) VALUES (?, ?)")
            .bind(clickhouse::sql::Identifier(&database))
            .bind(file)
            .bind("legacy")
            .execute()
            .await
            .unwrap();
    }

    let old_ts = Utc::now() - Duration::days(20);
    bootstrap
        .query(
            "INSERT INTO ?.compromised_alerts \
             (ts, sensor_id, alert_id, flow_id, flow_state, src_asset, dst_asset) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-old', 42, 7, 'closed', \
                     'src-old', 'dst-old')",
        )
        .bind(clickhouse::sql::Identifier(&database))
        .bind(old_ts.timestamp_micros())
        .execute()
        .await
        .unwrap();

    let applied = store.migrate().await.unwrap();
    assert_eq!(applied, vec!["0005_alert_responses.sql".to_owned()]);

    let tables = store.list_tables().await.unwrap();
    assert!(
        tables.iter().any(|table| table == "alert_responses"),
        "alert_responses must exist after 0005: {tables:?}"
    );

    let columns = describe(&store, "compromised_alerts").await;
    for column in ["evidence", "evidence_snippet"] {
        let item = columns
            .iter()
            .find(|item| item["name"] == column)
            .unwrap_or_else(|| panic!("compromised_alerts.{column} is missing"));
        assert_eq!(item["default_expression"], "''", "{column}: {item:?}");
    }

    let old_row: OldCompromisedRow = store
        .client()
        .query(
            "SELECT evidence, evidence_snippet FROM compromised_alerts \
             WHERE sensor_id = ? AND alert_id = ?",
        )
        .bind("sensor-old")
        .bind(42_u64)
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(old_row.evidence, "");
    assert_eq!(old_row.evidence_snippet, "");

    let table: EngineFullRow = store
        .client()
        .query("SELECT engine_full FROM system.tables WHERE database = ? AND name = ?")
        .bind(&database)
        .bind("alert_responses")
        .fetch_one()
        .await
        .unwrap();
    assert!(
        table.engine_full.contains("toDateTime(detected_at)"),
        "TTL must use detected_at: {}",
        table.engine_full
    );
    assert!(
        table.engine_full.contains("toIntervalDay(14)"),
        "TTL must be 14 days: {}",
        table.engine_full
    );

    store
        .client()
        .query(
            "INSERT INTO alert_responses (ts, sensor_id, alert_id, flow_id) \
             VALUES (fromUnixTimestamp64Micro(?, 'UTC'), 'sensor-old', 42, 7)",
        )
        .bind(old_ts.timestamp_micros())
        .execute()
        .await
        .unwrap();
    store
        .client()
        .query("OPTIMIZE TABLE alert_responses FINAL")
        .execute()
        .await
        .unwrap();
    let count: u64 = store
        .client()
        .query("SELECT count() FROM alert_responses")
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(
        count, 1,
        "a 20-day-old alert ts with a fresh detected_at must survive the TTL"
    );
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn replay_writes_the_alert_fixture() {
    let ch = test_config_for(E2E_DATABASE);
    let store = ClickHouseStore::connect(&ch).await.unwrap();
    store
        .bootstrap_client()
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(E2E_DATABASE))
        .execute()
        .await
        .unwrap();

    let scratch = std::env::temp_dir().join(format!(
        "sentinel-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let config = Config {
        storage: StorageConfig {
            sqlite: SqliteConfig {
                path: scratch.join("sentinel.db"),
            },
            clickhouse: ch,
        },
        ..Config::default()
    };
    let options = ReplayOptions {
        input: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/eve/alert.jsonl"),
        mode: None,
        dry_run: false,
        // Keep the default timeline shift: the fixture is older than the
        // alerts table TTL, so writing its recorded timestamps would make the
        // rows unreadable. `alert_id` still hashes the original timestamp.
        preserve_timestamps: false,
        sensor_id: Some("e2e-sensor".to_owned()),
    };

    let outcome = run(&config, &options).await.unwrap();
    assert_eq!(outcome.summary.errors, 0);
    assert_eq!(outcome.summary.parsed, 4);

    let count: u64 = store
        .client()
        .query("SELECT count() FROM alerts WHERE sensor_id = ?")
        .bind("e2e-sensor")
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(count, 4, "four alert fixture rows must be stored");

    let row: AlertProbe = store
        .client()
        .query(
            "SELECT toString(src_ip) AS src_ip, event_type, alert_id FROM alerts \
             WHERE sensor_id = ? ORDER BY ts ASC LIMIT 1",
        )
        .bind("e2e-sensor")
        .fetch_one()
        .await
        .unwrap();
    assert_eq!(row.src_ip, "::ffff:192.0.2.10");
    assert_eq!(row.event_type, "network_attack");

    let timestamp: chrono::DateTime<chrono::Utc> = "2026-01-12T08:15:30.123456Z".parse().unwrap();
    assert_eq!(
        row.alert_id,
        sentinel::ingest::alert_id("e2e-sensor", 1_029_384_756, 2_010_935, timestamp)
    );

    println!("alerts rows: {count}, first: {row:?}");

    if scratch.exists() {
        std::fs::remove_dir_all(&scratch).unwrap();
    }
}

#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn drop_and_immediate_recreate_acquires_the_lock_without_a_sleep() {
    let store = ClickHouseStore::connect(&test_config_for(DROP_LOCK_DATABASE))
        .await
        .unwrap();
    for _ in 0..3 {
        store
            .bootstrap_client()
            .query("DROP DATABASE IF EXISTS ?")
            .bind(clickhouse::sql::Identifier(DROP_LOCK_DATABASE))
            .execute()
            .await
            .unwrap();
        // No sleep here: the lock claim must become visible through FINAL.
        let applied = store.migrate().await.unwrap();
        assert_eq!(
            applied.len(),
            5,
            "first migrate after drop must apply all files"
        );
    }
}

fn backfill_test_row(
    alert_id: u64,
    ts: DateTime<Utc>,
    signature: &str,
    event_type: &str,
    severity: u8,
    tags: &[&str],
) -> AlertRow {
    AlertRow {
        ts,
        sensor_id: "sensor-backfill".to_owned(),
        alert_id,
        flow_id: alert_id,
        community_id: String::new(),
        src_ip: sentinel::ingest::ip_bytes(Some("192.0.2.10".parse().unwrap())),
        src_port: 40000,
        dest_ip: sentinel::ingest::ip_bytes(Some("198.51.100.20".parse().unwrap())),
        dest_port: 443,
        proto: "TCP".to_owned(),
        app_proto: "http".to_owned(),
        signature_id: alert_id as u32,
        signature: signature.to_owned(),
        category: "Misc activity".to_owned(),
        severity,
        action: "allowed".to_owned(),
        event_type: event_type.to_owned(),
        attack_target: String::new(),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        cve: Vec::new(),
        confidence: String::new(),
        signature_severity: String::new(),
        mitre_tactic_id: String::new(),
        mitre_tactic_name: String::new(),
        mitre_technique_id: String::new(),
        mitre_technique_name: String::new(),
        rule_source: "et/open".to_owned(),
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
        raw: "{}".to_owned(),
    }
}

/// Run `deploy/clickhouse/backfill-et-classification.sql` against seeded old
/// rows and verify that only the intended `other`/ET INFO rows change, while
/// existing non-`other` classification (category/custom mapping) is preserved,
/// and that a second run is a no-op.
#[tokio::test]
#[ignore = "requires a live ClickHouse server"]
async fn backfill_et_classification_sql_updates_only_other_and_et_info_rows() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let database = format!(
        "sentinel_backfill_et_{}_{}",
        std::process::id(),
        nanos % 1_000_000
    );
    let ch = test_config_for(&database);
    let _guard = support::TestDatabaseGuard::new(ch.clone(), &database);
    let store = ClickHouseStore::connect(&ch).await.unwrap();
    store
        .bootstrap_client()
        .query("DROP DATABASE IF EXISTS ?")
        .bind(clickhouse::sql::Identifier(&database))
        .execute()
        .await
        .unwrap();
    store.migrate().await.unwrap();

    let now = Utc::now();
    let rows = vec![
        backfill_test_row(
            1,
            now - Duration::seconds(7),
            "ET INFO HTTP traffic on port 443 (POST)",
            "other",
            2,
            &[],
        ),
        backfill_test_row(
            2,
            now - Duration::seconds(6),
            "ET INFO HTTP traffic on port 443 (POST)",
            "other",
            3,
            &[],
        ),
        backfill_test_row(
            3,
            now - Duration::seconds(5),
            "ET REMOTE_ACCESS NetSupport Remote Admin Checkin",
            "other",
            3,
            &["RemoteAccessTool"],
        ),
        backfill_test_row(
            4,
            now - Duration::seconds(4),
            "Vendor Remote Admin Agent",
            "other",
            3,
            &["remoteaccesstool"],
        ),
        backfill_test_row(
            5,
            now - Duration::seconds(3),
            "ET SCAN Potential SSH Scan",
            "other",
            2,
            &["scan"],
        ),
        backfill_test_row(
            6,
            now - Duration::seconds(2),
            "ET REMOTE_ACCESS NetSupport Remote Admin Response",
            "network_attack",
            3,
            &["RemoteAccessTool"],
        ),
        // Pure `ET REMOTE_ACCESS ` signature branch without a tag.
        backfill_test_row(
            7,
            now - Duration::seconds(1),
            "ET REMOTE_ACCESS NetSupport Remote Admin Checkin",
            "other",
            3,
            &[],
        ),
        // Already normalized ET INFO severity 4 row must remain untouched.
        backfill_test_row(
            8,
            now,
            "ET INFO HTTP traffic on port 443 (POST)",
            "other",
            4,
            &[],
        ),
    ];
    let mut insert = store.client().insert::<AlertRow>("alerts").await.unwrap();
    for row in &rows {
        insert.write(row).await.unwrap();
    }
    insert.end().await.unwrap();

    let sql_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/clickhouse/backfill-et-classification.sql");
    let sql = std::fs::read_to_string(&sql_path).expect("backfill SQL is readable");
    let body = sql
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !trimmed.is_empty() && !trimmed.starts_with("--")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let statements: Vec<&str> = body
        .split(';')
        .map(str::trim)
        .filter(|statement| !statement.is_empty())
        .collect();
    assert_eq!(
        statements.len(),
        2,
        "expected two ALTER statements: {statements:?}"
    );

    #[derive(clickhouse::Row, serde::Deserialize)]
    struct ProbeRow {
        alert_id: u64,
        event_type: String,
        severity: u8,
    }

    for pass in 1..=2 {
        for statement in &statements {
            store
                .client()
                .query(statement)
                .execute()
                .await
                .unwrap_or_else(|err| panic!("backfill pass {pass} failed: {err}"));
        }
        let probes: Vec<ProbeRow> = store
            .client()
            .query("SELECT alert_id, event_type, severity FROM alerts ORDER BY alert_id")
            .fetch_all()
            .await
            .unwrap();
        let by_id: std::collections::HashMap<u64, (String, u8)> = probes
            .into_iter()
            .map(|row| (row.alert_id, (row.event_type, row.severity)))
            .collect();
        assert_eq!(by_id.get(&1), Some(&("other".to_owned(), 4)), "pass {pass}");
        assert_eq!(by_id.get(&2), Some(&("other".to_owned(), 4)), "pass {pass}");
        assert_eq!(
            by_id.get(&3),
            Some(&("remote_access".to_owned(), 3)),
            "pass {pass}"
        );
        assert_eq!(
            by_id.get(&4),
            Some(&("remote_access".to_owned(), 3)),
            "pass {pass}"
        );
        assert_eq!(by_id.get(&5), Some(&("other".to_owned(), 2)), "pass {pass}");
        // Existing non-`other` classification is respected and not overwritten
        // by the backfill (category/custom event_type_map precedence).
        assert_eq!(
            by_id.get(&6),
            Some(&("network_attack".to_owned(), 3)),
            "pass {pass}"
        );
        assert_eq!(
            by_id.get(&7),
            Some(&("remote_access".to_owned(), 3)),
            "pass {pass}"
        );
        assert_eq!(by_id.get(&8), Some(&("other".to_owned(), 4)), "pass {pass}");
    }
}
