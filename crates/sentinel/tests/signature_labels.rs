//! B-layer signature label mapping: seed import, CLI, cache refresh, key
//! semantics and injection safety. All tests use temporary or in-memory
//! SQLite and never touch the ClickHouse stores.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use sentinel::labels::{
    LabelEntry, LabelSource, MAX_IMPORT_BYTES, MAX_IMPORT_LINES, SEED_TSV, SEED_VERSION,
    SignatureLabels, clear_rows, ensure_seed_imported, import_entries, list_rows, parse_tsv,
    translate_signature,
};
use sentinel::store::SqliteStore;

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
            "sentinel-labels-{tag}-{}-{nanos}",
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

async fn migrated_memory() -> SqliteStore {
    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    store
}

fn run_cli(binary: &str, config_path: &Path, args: &[&str]) -> Output {
    Command::new(binary)
        .arg("--config")
        .arg(config_path)
        .args(args)
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap()
}

#[tokio::test]
async fn seed_import_covers_required_signatures_and_writes_marker() {
    let store = migrated_memory().await;
    let pool = store.pool();

    let marker: Option<String> =
        sqlx::query_scalar("SELECT value FROM signature_label_meta WHERE key = 'seed_imported'")
            .fetch_optional(pool)
            .await
            .unwrap();
    assert_eq!(marker.as_deref(), Some(SEED_VERSION));

    let rows = list_rows(pool).await.unwrap();
    assert!(rows.len() >= 60, "seed rows: {}", rows.len());
    assert!(rows.iter().all(|row| row.source == "seed"));
    let et_rows = rows
        .iter()
        .filter(|row| row.signature.starts_with("ET "))
        .count();
    assert!(et_rows >= 30, "ET signature labels: {et_rows}");

    let labels = SignatureLabels::load(pool).await.unwrap();
    for (sid, signature, expected) in [
        (
            2010935,
            "ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt",
            Some("ET Web 应用 Apache Log4j 远程代码执行尝试"),
        ),
        (
            2027865,
            "ET POLICY XMRig Mining Pool DNS Lookup",
            Some("ET 策略 XMRig 矿池 DNS 查询"),
        ),
        (
            2001219,
            "ET SCAN Potential SSH Scan",
            Some("ET 扫描 潜在 SSH 扫描"),
        ),
        (
            2035555,
            "ET MALWARE Possible Cobalt Strike Beacon",
            Some("ET 恶意软件 疑似 Cobalt Strike 信标"),
        ),
        (
            9000101,
            "SENTINEL P2 smoke tcp payload",
            Some("Sentinel P2 冒烟测试 TCP 载荷"),
        ),
        (
            9000001,
            "SENTINEL P1 test tcp syn",
            Some("Sentinel P1 测试 TCP SYN"),
        ),
        (
            9000002,
            "SENTINEL P1 test http host example.test",
            Some("Sentinel P1 测试 HTTP 主机 example.test"),
        ),
        (
            2013926,
            "ET INFO HTTP traffic on port 443 (POST)",
            Some("ET 信息 443 端口上的 HTTP 通信（POST）"),
        ),
        (
            2035892,
            "ET REMOTE_ACCESS NetSupport Remote Admin Checkin",
            Some("ET 远程访问 NetSupport 远程管理签入"),
        ),
        (
            2035895,
            "ET REMOTE_ACCESS NetSupport Remote Admin Response",
            Some("ET 远程访问 NetSupport 远程管理响应"),
        ),
        (
            2031071,
            "ET INFO Microsoft Connection Test",
            Some("ET 信息 Microsoft 连接测试"),
        ),
        (
            2033355,
            "ET INFO Windows Powershell User-Agent Usage",
            Some("ET 信息 Windows PowerShell User-Agent 使用"),
        ),
        (
            2071744,
            "ET INFO Observed WindowsPowerShell/5.1 User Agent Usage",
            Some("ET 信息 检测到 WindowsPowerShell/5.1 User-Agent 使用"),
        ),
        (
            9000001,
            "E2E High Severity Exploit",
            Some("E2E 高危漏洞利用"),
        ),
        (9000002, "E2E Related Flow Alert", Some("E2E 关联流告警")),
        (9000003, "E2E DNS Tunnel Query", Some("E2E DNS 隧道查询")),
        (9000004, "E2E Port Scan Probe", Some("E2E 端口扫描探测")),
        (9000005, "E2E Live Stream Alert", Some("E2E 实时流告警")),
    ] {
        assert_eq!(
            labels.signature_zh(sid, signature).as_deref(),
            expected,
            "seed lookup for {sid} {signature:?}"
        );
    }
    // The two E2E/local rows sharing SID 9000001 coexist because the key
    // includes the signature text.
    assert_eq!(
        labels
            .signature_zh(9000001, "SENTINEL P1 test tcp syn")
            .as_deref(),
        Some("Sentinel P1 测试 TCP SYN")
    );
    assert_eq!(
        labels
            .signature_zh(9000001, "E2E High Severity Exploit")
            .as_deref(),
        Some("E2E 高危漏洞利用")
    );
    assert_eq!(labels.signature_zh(9000001, "not a seeded signature"), None);
}

#[tokio::test]
async fn seed_is_not_restored_after_an_operator_clears_the_table() {
    let store = migrated_memory().await;
    let pool = store.pool();
    assert!(!list_rows(pool).await.unwrap().is_empty());

    let deleted = clear_rows(pool, None).await.unwrap();
    assert!(deleted > 0);
    assert!(list_rows(pool).await.unwrap().is_empty());

    // A restart re-runs migrate; the marker keeps the seed from coming back.
    store.migrate().await.unwrap();
    assert!(!ensure_seed_imported(pool).await.unwrap());
    assert!(list_rows(pool).await.unwrap().is_empty());

    // Clearing only one source keeps the other rows.
    import_entries(
        pool,
        &[
            LabelEntry {
                signature_id: 1,
                signature: "manual".to_owned(),
                label_zh: "手工".to_owned(),
            },
            LabelEntry {
                signature_id: 2,
                signature: "imported".to_owned(),
                label_zh: "导入".to_owned(),
            },
        ],
        false,
        LabelSource::Manual,
    )
    .await
    .unwrap();
    // Force a source change for the second row through overwrite.
    import_entries(
        pool,
        &[LabelEntry {
            signature_id: 2,
            signature: "imported".to_owned(),
            label_zh: "导入".to_owned(),
        }],
        true,
        LabelSource::Import,
    )
    .await
    .unwrap();
    assert_eq!(
        clear_rows(pool, Some(LabelSource::Manual)).await.unwrap(),
        1
    );
    let rows = list_rows(pool).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].source, "import");
}

#[tokio::test]
async fn legacy_rows_without_marker_are_kept_and_marked() {
    let store = migrated_memory().await;
    let pool = store.pool();
    // Simulate an upgraded database that already had labels but no marker.
    clear_rows(pool, None).await.unwrap();
    sqlx::query("DELETE FROM signature_label_meta")
        .execute(pool)
        .await
        .unwrap();
    import_entries(
        pool,
        &[LabelEntry {
            signature_id: 77,
            signature: "legacy".to_owned(),
            label_zh: "旧数据".to_owned(),
        }],
        false,
        LabelSource::Manual,
    )
    .await
    .unwrap();

    assert!(ensure_seed_imported(pool).await.unwrap());
    let rows = list_rows(pool).await.unwrap();
    assert_eq!(
        rows.len(),
        parse_tsv(SEED_TSV).unwrap().len() + 1,
        "the seed must be added without overwriting legacy rows"
    );
    let legacy = rows
        .iter()
        .find(|row| row.signature_id == 77)
        .expect("legacy row kept");
    assert_eq!(legacy.signature, "legacy");
    assert_eq!(legacy.label_zh, "旧数据");
    assert_eq!(legacy.source, "manual");
    let marker: Option<String> =
        sqlx::query_scalar("SELECT value FROM signature_label_meta WHERE key = 'seed_imported'")
            .fetch_optional(pool)
            .await
            .unwrap();
    assert_eq!(marker.as_deref(), Some(SEED_VERSION));
}

#[tokio::test]
async fn current_seed_marker_skips_reimport_and_leaves_rows_untouched() {
    let store = migrated_memory().await;
    let pool = store.pool();
    let rows_before = list_rows(pool).await.unwrap();
    let marker_before: String =
        sqlx::query_scalar("SELECT value FROM signature_label_meta WHERE key = 'seed_imported'")
            .fetch_one(pool)
            .await
            .unwrap();
    let marker_updated_before: String =
        sqlx::query_scalar("SELECT updated_at FROM signature_label_meta WHERE key='seed_imported'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(marker_before, SEED_VERSION);
    assert!(!rows_before.is_empty());

    assert!(!ensure_seed_imported(pool).await.unwrap());

    let rows_after = list_rows(pool).await.unwrap();
    let marker_after: String =
        sqlx::query_scalar("SELECT value FROM signature_label_meta WHERE key = 'seed_imported'")
            .fetch_one(pool)
            .await
            .unwrap();
    let marker_updated_after: String =
        sqlx::query_scalar("SELECT updated_at FROM signature_label_meta WHERE key='seed_imported'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        rows_after, rows_before,
        "current marker must not touch seed rows"
    );
    assert_eq!(
        marker_after, SEED_VERSION,
        "current marker stays on SEED_VERSION"
    );
    assert_eq!(
        marker_updated_after, marker_updated_before,
        "marker updated_at unchanged"
    );
}

#[tokio::test]
async fn old_seed_marker_upgrade_imports_new_seed_and_keeps_operator_rows() {
    let store = migrated_memory().await;
    let pool = store.pool();

    // Simulate an older installation: marker "1", one stale seed row, one
    // manual row sharing a seeded key, and one imported row.
    sqlx::query("UPDATE signature_label_meta SET value = '1' WHERE key = 'seed_imported'")
        .execute(pool)
        .await
        .unwrap();
    clear_rows(pool, Some(LabelSource::Seed)).await.unwrap();
    sqlx::query(
        "INSERT INTO signature_labels (signature_id, signature, label_zh, source) \
         VALUES (2010935, 'ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt', ?, 'manual')",
    )
    .bind("人工译文")
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO signature_labels (signature_id, signature, label_zh, source) \
         VALUES (555, 'imported signature', '导入译文', 'import')",
    )
    .execute(pool)
    .await
    .unwrap();
    // An existing seed row whose stored label is stale must be refreshed.
    sqlx::query(
        "INSERT INTO signature_labels (signature_id, signature, label_zh, source) \
         VALUES (2013926, 'ET INFO HTTP traffic on port 443 (POST)', '旧译文', 'seed')",
    )
    .execute(pool)
    .await
    .unwrap();

    assert!(ensure_seed_imported(pool).await.unwrap());
    let rows = list_rows(pool).await.unwrap();
    let seed_count = parse_tsv(SEED_TSV).unwrap().len();
    assert_eq!(rows.len(), seed_count + 1);
    let labels = SignatureLabels::load(pool).await.unwrap();
    assert_eq!(
        labels
            .signature_zh(2013926, "ET INFO HTTP traffic on port 443 (POST)")
            .as_deref(),
        Some("ET 信息 443 端口上的 HTTP 通信（POST）")
    );
    assert_eq!(
        labels
            .signature_zh(
                2071744,
                "ET INFO Observed WindowsPowerShell/5.1 User Agent Usage"
            )
            .as_deref(),
        Some("ET 信息 检测到 WindowsPowerShell/5.1 User-Agent 使用")
    );
    assert_eq!(
        labels
            .signature_zh(2010935, "ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt")
            .as_deref(),
        Some("人工译文")
    );
    let manual = rows
        .iter()
        .find(|row| row.signature_id == 2010935)
        .expect("manual row");
    assert_eq!(manual.source, "manual");
    let imported = rows
        .iter()
        .find(|row| row.signature_id == 555)
        .expect("import row");
    assert_eq!(imported.label_zh, "导入译文");
    assert_eq!(imported.source, "import");
    let marker: Option<String> =
        sqlx::query_scalar("SELECT value FROM signature_label_meta WHERE key = 'seed_imported'")
            .fetch_optional(pool)
            .await
            .unwrap();
    assert_eq!(marker.as_deref(), Some(SEED_VERSION));

    // Current marker: a second run neither re-imports nor overwrites edits.
    sqlx::query("DELETE FROM signature_labels WHERE signature_id = 2071744")
        .execute(pool)
        .await
        .unwrap();
    assert!(!ensure_seed_imported(pool).await.unwrap());
    assert!(
        list_rows(pool)
            .await
            .unwrap()
            .iter()
            .all(|row| row.signature_id != 2071744)
    );
}

#[tokio::test]
async fn template_signatures_translate_without_upstream_brand_names() {
    let store = migrated_memory().await;
    let labels = SignatureLabels::load(store.pool()).await.unwrap();
    let cases = [
        (
            2013926,
            "ET INFO HTTP traffic on port 443 (POST)",
            "ET 信息 443 端口上的 HTTP 通信（POST）",
        ),
        (
            2035892,
            "ET REMOTE_ACCESS NetSupport Remote Admin Checkin",
            "ET 远程访问 NetSupport 远程管理签入",
        ),
        (
            2035895,
            "ET REMOTE_ACCESS NetSupport Remote Admin Response",
            "ET 远程访问 NetSupport 远程管理响应",
        ),
        (
            2031071,
            "ET INFO Microsoft Connection Test",
            "ET 信息 Microsoft 连接测试",
        ),
        (
            2033355,
            "ET INFO Windows Powershell User-Agent Usage",
            "ET 信息 Windows PowerShell User-Agent 使用",
        ),
        (
            2071744,
            "ET INFO Observed WindowsPowerShell/5.1 User Agent Usage",
            "ET 信息 检测到 WindowsPowerShell/5.1 User-Agent 使用",
        ),
        (
            92024574,
            "ThreatFox NetSupportManager RAT botnet C2 traffic \
             (ip:port - confidence level: 99%)",
            "恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 99%）",
        ),
    ];
    let forbidden = [
        "ThreatFox",
        "SSLBL",
        "abuse.ch",
        "ET Open",
        "Emerging Threats",
        "URLhaus",
        "Feodo",
        "IPsum",
        "Suricata",
        "ClickHouse",
        "MaxMind",
    ];
    for (sid, signature, expected) in cases {
        let label = labels
            .signature_zh(sid, signature)
            .unwrap_or_else(|| panic!("no Chinese label for {sid} {signature:?}"));
        assert_eq!(label, expected, "{sid}");
        let lower = label.to_ascii_lowercase();
        for name in forbidden {
            let needle = name.to_ascii_lowercase();
            assert!(
                !lower.contains(needle.as_str()),
                "{sid} label {label:?} leaks {name}"
            );
        }
    }
    // Exact table rows win over template translations.
    import_entries(
        store.pool(),
        &[LabelEntry {
            signature_id: 92024574,
            signature: "ThreatFox NetSupportManager RAT botnet C2 traffic \
                       (ip:port - confidence level: 99%)"
                .to_owned(),
            label_zh: "人工覆盖".to_owned(),
        }],
        true,
        LabelSource::Manual,
    )
    .await
    .unwrap();
    let labels = SignatureLabels::load(store.pool()).await.unwrap();
    assert_eq!(
        labels
            .signature_zh(
                92024574,
                "ThreatFox NetSupportManager RAT botnet C2 traffic \
                 (ip:port - confidence level: 99%)"
            )
            .as_deref(),
        Some("人工覆盖")
    );
    assert_eq!(
        translate_signature(
            "ThreatFox NetSupportManager RAT botnet C2 traffic \
             (ip:port - confidence level: 99%)"
        )
        .as_deref(),
        Some("恶意软件情报：NetSupportManager RAT 僵尸网络 C2 通信（IP:端口，置信度 99%）")
    );
}

#[tokio::test]
async fn import_is_idempotent_does_not_overwrite_and_overwrite_updates() {
    let store = migrated_memory().await;
    let pool = store.pool();
    let entry = |label: &str| LabelEntry {
        signature_id: 555,
        signature: "custom signature".to_owned(),
        label_zh: label.to_owned(),
    };

    let first = import_entries(pool, &[entry("旧标签")], false, LabelSource::Import)
        .await
        .unwrap();
    assert_eq!(first.total, 1);
    assert_eq!(first.changed, 1);
    // Re-import without --overwrite keeps the existing row.
    let second = import_entries(pool, &[entry("新标签")], false, LabelSource::Import)
        .await
        .unwrap();
    assert_eq!(second.changed, 0);
    let labels = SignatureLabels::load(pool).await.unwrap();
    assert_eq!(
        labels.signature_zh(555, "custom signature").as_deref(),
        Some("旧标签")
    );
    // --overwrite updates label and source.
    let third = import_entries(pool, &[entry("新标签")], true, LabelSource::Manual)
        .await
        .unwrap();
    assert_eq!(third.changed, 1);
    let rows = list_rows(pool).await.unwrap();
    let row = rows.iter().find(|row| row.signature_id == 555).unwrap();
    assert_eq!(row.label_zh, "新标签");
    assert_eq!(row.source, "manual");
}

#[tokio::test]
async fn parse_tsv_rejects_invalid_lines_and_ignores_comments() {
    let parsed =
        parse_tsv("# header\n\n9000001\tSENTINEL P1 test tcp syn\t中文\n\n# trailing\n").unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].signature_id, 9000001);

    for (text, needle) in [
        ("1\ttoo few\n", "line 1"),
        ("1\ta\tb\textra\n", "line 1"),
        ("x\tsig\tlabel\n", "line 1"),
        ("-1\tsig\tlabel\n", "line 1"),
        ("1\t  \tlabel\n", "line 1"),
        ("1\tsig\t  \n", "line 1"),
        ("# ok\n2\tsig\tlabel\nbad line\n", "line 3"),
    ] {
        let error = parse_tsv(text).unwrap_err();
        assert!(error.contains(needle), "{text:?} -> {error}");
    }
}

#[test]
fn parse_tsv_enforces_u32_sid_and_rejects_control_characters() {
    // u32::MAX is the largest alert signature id the API can carry.
    let parsed = parse_tsv("4294967295\tsig\t\u{6807}\u{7b7e}\n").unwrap();
    assert_eq!(parsed[0].signature_id, i64::from(u32::MAX));

    for (text, needle) in [
        ("4294967296\tsig\tlabel\n", "u32::MAX"),
        ("99999999999999999999\tsig\tlabel\n", "not an integer"),
        ("1\tsig\u{0}tail\tlabel\n", "control characters"),
        ("1\tsig\tlabel\u{0}\n", "control characters"),
        ("1\tsig\tla\u{1b}bel\n", "control characters"),
        ("1\tsig\rx\tlabel\n", "control characters"),
        ("# comment\n1\tsig\tlabel\r\n", ""),
    ] {
        if needle.is_empty() {
            // CRLF line endings are handled by `str::lines` and stay valid.
            let parsed = parse_tsv(text).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].label_zh, "label");
        } else {
            let error = parse_tsv(text).unwrap_err();
            assert!(error.contains(needle), "{text:?} -> {error}");
        }
    }
}

#[test]
fn parse_tsv_rejects_oversized_and_too_many_lines_inputs() {
    let mut huge = String::with_capacity(MAX_IMPORT_BYTES + 32);
    huge.push_str("1\tsig\tlabel\n");
    while huge.len() <= MAX_IMPORT_BYTES {
        huge.push_str("1\tsig\tlabel\n");
    }
    let error = parse_tsv(&huge).unwrap_err();
    assert!(error.contains("too large"), "{error}");
    assert!(error.contains(&MAX_IMPORT_BYTES.to_string()), "{error}");

    let many = "1\tsig\tlabel\n".repeat(MAX_IMPORT_LINES + 1);
    assert!(many.len() <= MAX_IMPORT_BYTES);
    let error = parse_tsv(&many).unwrap_err();
    assert!(error.contains("too many lines"), "{error}");
    assert!(error.contains(&MAX_IMPORT_LINES.to_string()), "{error}");
}

#[tokio::test]
async fn labels_with_sql_metacharacters_are_stored_as_plain_text() {
    let store = migrated_memory().await;
    let pool = store.pool();
    let payload = "x'); DROP TABLE signature_labels; --";
    import_entries(
        pool,
        &[LabelEntry {
            signature_id: 12345,
            signature: "ET TEST 'quote' ; --".to_owned(),
            label_zh: payload.to_owned(),
        }],
        false,
        LabelSource::Import,
    )
    .await
    .unwrap();

    let labels = SignatureLabels::load(pool).await.unwrap();
    assert_eq!(
        labels
            .signature_zh(12345, "ET TEST 'quote' ; --")
            .as_deref(),
        Some(payload)
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM signature_labels")
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(count > 0, "table must still exist after importing SQL text");
}

#[tokio::test]
async fn lookup_requires_both_signature_id_and_exact_signature_text() {
    let store = migrated_memory().await;
    let pool = store.pool();
    import_entries(
        pool,
        &[
            LabelEntry {
                signature_id: 500,
                signature: "sig a".to_owned(),
                label_zh: "甲".to_owned(),
            },
            LabelEntry {
                signature_id: 500,
                signature: "sig b".to_owned(),
                label_zh: "乙".to_owned(),
            },
            LabelEntry {
                signature_id: 501,
                signature: "sig a".to_owned(),
                label_zh: "丙".to_owned(),
            },
        ],
        false,
        LabelSource::Manual,
    )
    .await
    .unwrap();

    let labels = SignatureLabels::load(pool).await.unwrap();
    assert_eq!(labels.signature_zh(500, "sig a").as_deref(), Some("甲"));
    assert_eq!(labels.signature_zh(500, "sig b").as_deref(), Some("乙"));
    assert_eq!(labels.signature_zh(501, "sig a").as_deref(), Some("丙"));
    // Same SID, different signature text: miss.
    assert_eq!(labels.signature_zh(500, "sig c"), None);
    assert_eq!(labels.signature_zh(501, "sig b"), None);
    // Same signature text, different SID: miss.
    assert_eq!(labels.signature_zh(502, "sig a"), None);
    // Empty signature always misses even if an empty key were somehow present.
    assert_eq!(labels.signature_zh(500, ""), None);
}

#[tokio::test]
async fn refresh_swaps_in_edits_and_deletes() {
    let store = migrated_memory().await;
    let pool = store.pool();
    import_entries(
        pool,
        &[LabelEntry {
            signature_id: 888,
            signature: "refresh sig".to_owned(),
            label_zh: "旧".to_owned(),
        }],
        false,
        LabelSource::Manual,
    )
    .await
    .unwrap();
    let labels = Arc::new(SignatureLabels::load(pool).await.unwrap());
    assert_eq!(
        labels.signature_zh(888, "refresh sig").as_deref(),
        Some("旧")
    );
    assert!(!labels.refresh(pool).await.unwrap());

    sqlx::query(
        "UPDATE signature_labels SET label_zh = '新' \
         WHERE signature_id = 888 AND signature = 'refresh sig'",
    )
    .execute(pool)
    .await
    .unwrap();
    assert!(labels.refresh(pool).await.unwrap());
    assert_eq!(
        labels.signature_zh(888, "refresh sig").as_deref(),
        Some("新")
    );
    assert!(!labels.refresh(pool).await.unwrap());

    sqlx::query(
        "DELETE FROM signature_labels WHERE signature_id = 888 AND signature = 'refresh sig'",
    )
    .execute(pool)
    .await
    .unwrap();
    assert!(labels.refresh(pool).await.unwrap());
    assert_eq!(labels.signature_zh(888, "refresh sig"), None);
}

#[tokio::test]
async fn migration_0005_upgrades_a_populated_0004_database_and_is_idempotent() {
    let root = TempRoot::new("upgrade");
    let db_path = root.path.join("sentinel.db");
    let migrations = root.path.join("migrations");
    std::fs::create_dir_all(&migrations).unwrap();
    let source_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations/sqlite");
    for name in [
        "0001_init.sql",
        "0002_rule_sids.sql",
        "0003_audit_context.sql",
        "0004_config_management.sql",
    ] {
        std::fs::copy(source_dir.join(name), migrations.join(name)).unwrap();
    }

    // Build a database at schema version 4 with existing data.
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&db_path)
        .create_if_missing(true)
        .foreign_keys(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    let migrator = sqlx::migrate::Migrator::new(migrations.as_path())
        .await
        .unwrap();
    migrator.run(&pool).await.unwrap();
    let applied: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(applied, 4);
    sqlx::query(
        "INSERT INTO event_type_map (id, match_type, match_value, event_type) \
         VALUES ('legacy-map', 'category', 'Legacy Category', 'other')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO settings_desired (id, config_toml, secret_keys) \
         VALUES (1, '# applied before upgrade', '[]')",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    // Starting with the real migrator upgrades to 10 and imports the seed.
    let store = SqliteStore::connect(&db_path).await.unwrap();
    store.migrate().await.unwrap();
    let applied: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(applied, 10);
    let legacy: String =
        sqlx::query_scalar("SELECT event_type FROM event_type_map WHERE id = 'legacy-map'")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(legacy, "other");
    let config: String =
        sqlx::query_scalar("SELECT config_toml FROM settings_desired WHERE id = 1")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(config, "# applied before upgrade");
    let count_after_first = list_rows(store.pool()).await.unwrap().len();
    assert!(count_after_first >= 60);

    // A second start applies nothing and does not duplicate or overwrite rows.
    store.migrate().await.unwrap();
    let rows = list_rows(store.pool()).await.unwrap();
    assert_eq!(rows.len(), count_after_first);
    assert_eq!(rows.len(), parse_tsv(SEED_TSV).unwrap().len());
    assert!(ensure_seed_imported(store.pool()).await.is_ok());
}

#[tokio::test]
async fn seed_tsv_has_no_duplicate_keys_and_every_entry_parses() {
    let entries = parse_tsv(SEED_TSV).unwrap();
    let mut keys: Vec<(i64, &str)> = entries
        .iter()
        .map(|entry| (entry.signature_id, entry.signature.as_str()))
        .collect();
    keys.sort_unstable();
    let before = keys.len();
    keys.dedup();
    assert_eq!(
        before,
        keys.len(),
        "duplicate (signature_id, signature) seed key"
    );
}

#[test]
fn cli_labels_import_list_and_clear_round_trip() {
    let root = TempRoot::new("cli");
    let db_path = root.path.join("sentinel.db");
    let config_path = root.path.join("sentinel.toml");
    std::fs::write(
        &config_path,
        format!("[storage.sqlite]\npath = {:?}\n", db_path.to_str().unwrap()),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_sentinel");

    // The first CLI start migrates and imports the embedded seed.
    let output = run_cli(binary, &config_path, &["labels", "list", "--json"]);
    assert!(
        output.status.success(),
        "labels list failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rows = listed.as_array().unwrap();
    assert!(rows.len() >= 60, "rows: {}", rows.len());
    assert!(rows.iter().any(|row| {
        row["signature_id"] == 2010935
            && row["signature"] == "ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt"
            && row["label_zh"] == "ET Web 应用 Apache Log4j 远程代码执行尝试"
    }));

    // Importing a file: default keeps existing rows, --overwrite updates.
    let file = root.path.join("labels.tsv");
    std::fs::write(
        &file,
        "# test\n2010935\tET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt\t自定义标签\n",
    )
    .unwrap();
    let output = run_cli(
        binary,
        &config_path,
        &["labels", "import", "--file", file.to_str().unwrap()],
    );
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("(0 rows written)"));
    let output = run_cli(
        binary,
        &config_path,
        &[
            "labels",
            "import",
            "--file",
            file.to_str().unwrap(),
            "--overwrite",
        ],
    );
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("(1 rows written)"));
    let output = run_cli(binary, &config_path, &["labels", "list", "--json"]);
    let listed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(listed.as_array().unwrap().iter().any(|row| {
        row["signature_id"] == 2010935
            && row["label_zh"] == "自定义标签"
            && row["source"] == "import"
    }));

    // Invalid line: non-zero exit with the line number in stderr.
    let bad = root.path.join("bad.tsv");
    std::fs::write(&bad, "not-a-number\tsig\tlabel\n").unwrap();
    let output = run_cli(
        binary,
        &config_path,
        &["labels", "import", "--file", bad.to_str().unwrap()],
    );
    assert!(!output.status.success(), "invalid line must exit non-zero");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("line 1"), "stderr: {stderr}");

    // Clearing all rows leaves the table empty on the next CLI run too.
    let output = run_cli(binary, &config_path, &["labels", "clear"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("deleted"));
    let output = run_cli(binary, &config_path, &["labels", "list", "--json"]);
    assert!(output.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(listed.as_array().unwrap().is_empty());
}

#[test]
fn cli_labels_import_rejects_oversized_and_non_regular_files() {
    let root = TempRoot::new("cli-bounds");
    let db_path = root.path.join("sentinel.db");
    let config_path = root.path.join("sentinel.toml");
    std::fs::write(
        &config_path,
        format!("[storage.sqlite]\npath = {:?}\n", db_path.to_str().unwrap()),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_sentinel");

    // One byte past the limit must be rejected without reading more than
    // MAX_IMPORT_BYTES + 1 bytes into memory.
    let huge = root.path.join("huge.tsv");
    let mut content = vec![b'#'; MAX_IMPORT_BYTES + 1];
    content.push(b'\n');
    std::fs::write(&huge, &content).unwrap();
    let output = run_cli(
        binary,
        &config_path,
        &["labels", "import", "--file", huge.to_str().unwrap()],
    );
    assert!(
        !output.status.success(),
        "oversized file must exit non-zero"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("too large"), "stderr: {stderr}");
    assert!(
        stderr.contains(&MAX_IMPORT_BYTES.to_string()),
        "stderr: {stderr}"
    );

    // Invalid UTF-8 is rejected with a clear error instead of being lossily decoded.
    let non_utf8 = root.path.join("non-utf8.tsv");
    std::fs::write(&non_utf8, [0xff_u8, 0xfe, b'\n']).unwrap();
    let output = run_cli(
        binary,
        &config_path,
        &["labels", "import", "--file", non_utf8.to_str().unwrap()],
    );
    assert!(!output.status.success(), "invalid UTF-8 must exit non-zero");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("UTF-8"), "stderr: {stderr}");

    // Devices and directories are rejected before reading.
    for path in [Path::new("/dev/null"), root.path.as_path()] {
        let output = run_cli(
            binary,
            &config_path,
            &["labels", "import", "--file", path.to_str().unwrap()],
        );
        assert!(
            !output.status.success(),
            "non-regular file {} must exit non-zero",
            path.display()
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("not a regular file"),
            "{} stderr: {stderr}",
            path.display()
        );
    }
}

#[tokio::test]
async fn auto_import_and_cache_feed_the_alerts_api_fields() {
    // Exercise the AlertItem mapping through the public API types is covered
    // by the router tests; here the cache lookup after seed migration is
    // checked from the library side.
    let store = migrated_memory().await;
    let labels = SignatureLabels::load(store.pool()).await.unwrap();
    assert_eq!(
        labels
            .signature_zh(2010935, "ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt")
            .as_deref(),
        Some("ET Web 应用 Apache Log4j 远程代码执行尝试")
    );
    assert!(
        [
            (
                "Attempted Administrator Privilege Gain",
                Some("尝试获取管理员权限")
            ),
            ("Web Application Attack", Some("Web 应用攻击")),
            ("Unknown Traffic", Some("未知流量")),
            ("Attempted Information Leak", Some("尝试信息泄露")),
            ("web-application-attack", Some("Web 应用攻击")),
            ("attempted-recon", Some("尝试侦察")),
            ("Nonexistent Category", None),
        ]
        .into_iter()
        .all(|(category, expected)| { sentinel_eve::category_label_zh(category) == expected })
    );
}
