//! End-to-end test of the rule update pipeline with a fake HTTP source, a
//! fake `suricata` binary and a fake command socket.
//!
//! No network, ClickHouse or running Suricata is needed. The test drives the
//! same `run_update` / `run_rollback` the CLI and the scheduler call:
//!
//! 1. a successful update writes a version, switches `current`, fills
//!    `rule_sids` and applies `disable.conf` / `modify.conf` / local rules;
//! 2. `--check` reports the SID diff without touching `current`;
//! 3. a candidate rejected by `suricata -T` leaves `current` and `rule_sids`
//!    unchanged and records the failure;
//! 4. a later successful update followed by `rollback` restores the previous
//!    version and its `rule_sids` rows.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sentinel::config::{
    Config, RuleSourceConfig, RuleSourceFormat, RulesConfig, SqliteConfig, StorageConfig,
    SuricataConfig,
};
use sentinel::rules::reload::{CommandFuture, CommandSender, ReloadError};
use sentinel::rules::source::{FetchFuture, FetchResponse, Fetcher, IP_LIST_SID_BASE};
use sentinel::rules::{
    RulesLock, UpdateOptions, read_status, run_rollback, run_update, run_update_with_budget,
    verify_current, versions,
};
use sentinel::store::SqliteStore;

struct FakeFetcher {
    payloads: Mutex<HashMap<String, Vec<u8>>>,
    not_modified: Mutex<HashSet<String>>,
    seen_conditional: Mutex<HashMap<String, sentinel::rules::source::ConditionalHeaders>>,
    seen_sources: Mutex<Vec<String>>,
}

impl FakeFetcher {
    fn new(payloads: HashMap<String, Vec<u8>>) -> Self {
        Self {
            payloads: Mutex::new(payloads),
            not_modified: Mutex::new(HashSet::new()),
            seen_conditional: Mutex::new(HashMap::new()),
            seen_sources: Mutex::new(Vec::new()),
        }
    }

    fn fetch_count(&self, name: &str) -> usize {
        self.seen_sources
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.as_str() == name)
            .count()
    }

    fn mark_not_modified(&self, name: &str) {
        self.not_modified.lock().unwrap().insert(name.to_owned());
    }

    fn allow_modified(&self, name: &str) {
        self.not_modified.lock().unwrap().remove(name);
    }

    fn conditional(&self, name: &str) -> Option<sentinel::rules::source::ConditionalHeaders> {
        self.seen_conditional.lock().unwrap().get(name).cloned()
    }

    fn set(&self, name: &str, payload: Vec<u8>) {
        self.payloads
            .lock()
            .unwrap()
            .insert(name.to_owned(), payload);
    }
}

impl Fetcher for FakeFetcher {
    fn fetch<'a>(
        &'a self,
        source: &'a RuleSourceConfig,
        conditional: &'a sentinel::rules::source::ConditionalHeaders,
    ) -> FetchFuture<'a> {
        Box::pin(async move {
            self.seen_sources.lock().unwrap().push(source.name.clone());
            self.seen_conditional
                .lock()
                .unwrap()
                .insert(source.name.clone(), conditional.clone());
            let payload = self
                .payloads
                .lock()
                .unwrap()
                .get(&source.name)
                .cloned()
                .unwrap_or_default();
            let not_modified = self.not_modified.lock().unwrap().contains(&source.name);
            Ok(FetchResponse {
                status: if not_modified { 304 } else { 200 },
                etag: if not_modified {
                    None
                } else {
                    Some(format!("\"{}\"", source.name.len()))
                },
                last_modified: None,
                body: if not_modified { Vec::new() } else { payload },
            })
        })
    }
}

struct FakeSender {
    rules_loaded: AtomicU64,
    failed: u64,
    reloads: Mutex<u32>,
    stats_reads: Mutex<u32>,
    fail_reload: AtomicBool,
    fail_reload_once: AtomicBool,
    unavailable: AtomicBool,
    reload_delay_ms: AtomicU64,
}

impl FakeSender {
    fn new(rules_loaded: u64, failed: u64) -> Self {
        Self {
            rules_loaded: AtomicU64::new(rules_loaded),
            failed,
            reloads: Mutex::new(0),
            stats_reads: Mutex::new(0),
            fail_reload: AtomicBool::new(false),
            fail_reload_once: AtomicBool::new(false),
            unavailable: AtomicBool::new(false),
            reload_delay_ms: AtomicU64::new(0),
        }
    }

    fn set_reload_delay(&self, delay: Duration) {
        self.reload_delay_ms.store(
            u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn reloads(&self) -> u32 {
        *self.reloads.lock().unwrap()
    }

    fn stats_reads(&self) -> u32 {
        *self.stats_reads.lock().unwrap()
    }

    fn set_rules_loaded(&self, rules_loaded: u64) {
        self.rules_loaded.store(rules_loaded, Ordering::Relaxed);
    }

    fn fail_reload(&self, fail: bool) {
        self.fail_reload.store(fail, Ordering::Relaxed);
    }

    fn fail_next_reload(&self) {
        self.fail_reload_once.store(true, Ordering::Relaxed);
    }

    fn set_available(&self, available: bool) {
        self.unavailable.store(!available, Ordering::Relaxed);
    }
}

impl CommandSender for FakeSender {
    fn available(&self) -> Result<bool, ReloadError> {
        Ok(!self.unavailable.load(Ordering::Relaxed))
    }

    fn send<'a>(&'a self, command: &'a str) -> CommandFuture<'a> {
        Box::pin(async move {
            let response = match command {
                "ruleset-reload-rules" => {
                    if self.fail_reload.load(Ordering::Relaxed)
                        || self.fail_reload_once.swap(false, Ordering::Relaxed)
                    {
                        return Err(ReloadError::Protocol("fake reload failure".to_owned()));
                    }
                    let delay = self.reload_delay_ms.load(Ordering::Relaxed);
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    *self.reloads.lock().unwrap() += 1;
                    serde_json::json!({"return": "ok", "message": "done"})
                }
                "ruleset-stats" => {
                    *self.stats_reads.lock().unwrap() += 1;
                    serde_json::json!({
                        "return": "ok",
                        "message": {
                            "rules_loaded": self.rules_loaded.load(Ordering::Relaxed),
                            "rules_failed": self.failed
                        }
                    })
                }
                "ruleset-failed-rules" => {
                    serde_json::json!({"return": "ok", "message": []})
                }
                other => {
                    serde_json::json!({"return": "nok", "message": format!("unknown {other}")})
                }
            };
            Ok(response)
        })
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sentinel-rules-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn script(path: &std::path::Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn config(dir: &std::path::Path, binary: std::path::PathBuf) -> Config {
    Config {
        storage: StorageConfig {
            sqlite: SqliteConfig {
                path: dir.join("sentinel.db"),
            },
            ..StorageConfig::default()
        },
        suricata: SuricataConfig {
            binary,
            ..SuricataConfig::default()
        },
        rules: RulesConfig {
            enabled: false,
            sources_dir: dir.join("rules/sources"),
            rules_dir: dir.join("rules"),
            staging_dir: dir.join("rules/staging"),
            overrides_dir: dir.join("overrides"),
            max_versions: 5,
            max_failed_rules: 0,
            check_timeout_ms: 10_000,
            sources: vec![
                RuleSourceConfig {
                    name: "et/open".to_owned(),
                    url: "https://example.test/et.tar.gz".to_owned(),
                    auth_key: None,
                    enabled: true,
                    format: RuleSourceFormat::Rules,
                },
                RuleSourceConfig {
                    name: "local-feed".to_owned(),
                    url: "https://example.test/local.rules".to_owned(),
                    auth_key: None,
                    enabled: true,
                    format: RuleSourceFormat::Rules,
                },
            ],
            ..RulesConfig::default()
        },
        ..Config::default()
    }
}

fn feed(rev: i64) -> Vec<u8> {
    format!(
        "alert http any any -> any any (msg:\"one\"; flow:established,to_server; sid:2010935; rev:{rev};)\n\
         alert ip any any -> any any (msg:\"two\"; sid:2010936; rev:1;)\n"
    )
    .into_bytes()
}

fn single_feed(rev: i64) -> Vec<u8> {
    format!("alert http any any -> any any (msg:\"one\"; flow:established,to_server; sid:2010935; rev:{rev};)\n")
        .into_bytes()
}

fn local_feed() -> Vec<u8> {
    b"alert tcp any any -> any 4444 (msg:\"from feed\"; sid:907000001; rev:1;)\n".to_vec()
}

fn write_overrides(dir: &std::path::Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("disable.conf"), "2010936\n").unwrap();
    std::fs::write(dir.join("modify.conf"), "2010935 msg=\"modified one\"\n").unwrap();
    std::fs::write(
        dir.join("local.rules"),
        "alert tcp any any -> any 7777 (msg:\"local smoke\"; sid:9000101; rev:1;)\n",
    )
    .unwrap();
}

async fn rule_rows(store: &SqliteStore) -> Vec<(i64, String, String)> {
    sqlx::query_as("SELECT signature_id, source, direction FROM rule_sids ORDER BY signature_id")
        .fetch_all(store.pool())
        .await
        .unwrap()
}

async fn label_rows(store: &SqliteStore) -> Vec<(i64, String, String, String)> {
    sqlx::query_as(
        "SELECT signature_id, signature, label_zh, source FROM signature_labels \
         ORDER BY signature_id, signature",
    )
    .fetch_all(store.pool())
    .await
    .unwrap()
}

fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut builder = tar::Builder::new(Vec::new());
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, *path, *data).unwrap();
    }
    let tar = builder.into_inner().unwrap();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&tar).unwrap();
    encoder.finish().unwrap()
}

fn write_override_files(dir: &std::path::Path, modify_conf: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("disable.conf"), "").unwrap();
    std::fs::write(dir.join("enable.conf"), "").unwrap();
    std::fs::write(dir.join("modify.conf"), modify_conf).unwrap();
    std::fs::write(dir.join("local.rules"), "").unwrap();
}

fn auxiliary_tar_source(name: &str, file: &str) -> RuleSourceConfig {
    RuleSourceConfig {
        name: name.to_owned(),
        url: format!("https://example.test/{file}"),
        auth_key: None,
        enabled: true,
        format: RuleSourceFormat::TarGz,
    }
}

#[tokio::test]
async fn auxiliary_data_files_are_staged_installed_aggregated_and_rolled_back() {
    let dir = temp_dir("aux-pipeline");
    let binary = dir.join("suricata-aux");
    // The fake `suricata -T` verifies the data files sit next to the candidate
    // rules file (Suricata resolves relative dataset paths against the rules
    // file directory first).
    script(
        &binary,
        r#"candidate=""
while [ $# -gt 0 ]; do
  case "$1" in
    -S) shift; candidate="$1" ;;
  esac
  shift
done
dir=$(dirname "$candidate")
test -f "$dir/datasets/uas.lst" || { echo "missing datasets/uas.lst" >&2; exit 1; }
test -f "$dir/paw_ips.lst" || { echo "missing paw_ips.lst" >&2; exit 1; }
test -f "$dir/datasets/ipfire.txt" || { echo "missing datasets/ipfire.txt" >&2; exit 1; }
exit 0"#,
    );
    let mut config = config(&dir, binary);
    config.rules.sources = vec![
        auxiliary_tar_source("paw", "paw.tar.gz"),
        auxiliary_tar_source("ipfire", "ipfire.tar.gz"),
    ];
    write_override_files(&config.rules.overrides_dir, "");
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(2, 0);
    let paw_v1 = tar_gz(&[
        (
            "rules/paw.rules",
            b"alert ip any any -> any any (msg:\"paw\"; sid:2010935; rev:1;)\n",
        ),
        ("rules/datasets/uas.lst", b"UA/1.0\n"),
        ("rules/paw_ips.lst", b"203.0.113.1\n"),
    ]);
    let ipfire_v1 = tar_gz(&[
        (
            "ipfire.rules",
            b"alert ip any any -> any any (msg:\"ipfire\"; sid:2010936; rev:1;)\n",
        ),
        ("datasets/uas.lst", b"UA/1.0\n"),
        ("datasets/ipfire.txt", b"198.51.100.0/24\n"),
    ]);
    let fetcher = FakeFetcher::new(HashMap::from([
        ("paw".to_owned(), paw_v1.clone()),
        ("ipfire".to_owned(), ipfire_v1.clone()),
    ]));

    let first = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let first_version = first.version.clone().unwrap();
    assert_eq!(first.rules, 2);
    let current = config.rules.rules_dir.join("current");
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/1.0\n"
    );
    assert_eq!(
        std::fs::read(current.join("paw_ips.lst")).unwrap(),
        b"203.0.113.1\n"
    );
    assert_eq!(
        std::fs::read(current.join("datasets/ipfire.txt")).unwrap(),
        b"198.51.100.0/24\n"
    );
    assert!(
        std::fs::read_dir(&config.rules.staging_dir)
            .unwrap()
            .next()
            .is_none(),
        "staging run directory must be cleaned up"
    );

    // --check writes nothing (no version, no staging dir, no source cache).
    let status_before = std::fs::read(config.rules.rules_dir.join("status.json")).unwrap();
    let state_before = std::fs::read(config.rules.sources_dir.join("paw.json")).unwrap();
    let versions_before = versions::list_versions(&config.rules.rules_dir)
        .unwrap()
        .len();
    fetcher.set(
        "paw",
        tar_gz(&[
            (
                "rules/paw.rules",
                b"alert ip any any -> any any (msg:\"paw\"; sid:2010935; rev:2;)\n",
            ),
            ("rules/datasets/uas.lst", b"UA/2.0\n"),
            ("rules/paw_ips.lst", b"203.0.113.1\n"),
        ]),
    );
    let check = run_update(
        &config,
        None,
        None,
        &fetcher,
        &sender,
        UpdateOptions {
            check_only: true,
            ..UpdateOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(check.changed, 1);
    assert_eq!(
        versions::list_versions(&config.rules.rules_dir)
            .unwrap()
            .len(),
        versions_before
    );
    assert_eq!(
        std::fs::read(config.rules.rules_dir.join("status.json")).unwrap(),
        status_before
    );
    assert_eq!(
        std::fs::read(config.rules.sources_dir.join("paw.json")).unwrap(),
        state_before
    );
    assert!(
        std::fs::read_dir(&config.rules.staging_dir)
            .unwrap()
            .next()
            .is_none()
    );
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/1.0\n"
    );

    // Second update replaces the data files; rollback restores the old ones.
    let second = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let second_version = second.version.clone().unwrap();
    assert_ne!(first_version, second_version);
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/2.0\n"
    );
    let rolled = run_rollback(&config, store.pool(), None, &sender)
        .await
        .unwrap();
    assert_eq!(rolled.version.as_deref(), Some(first_version.as_str()));
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/1.0\n"
    );
    assert_eq!(
        std::fs::read(current.join("paw_ips.lst")).unwrap(),
        b"203.0.113.1\n"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn auxiliary_data_files_survive_304_and_cached_fallbacks() {
    let dir = temp_dir("aux-cache");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources = vec![auxiliary_tar_source("paw", "paw.tar.gz")];
    write_override_files(&config.rules.overrides_dir, "2010935 msg=\"one\"\n");
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(1, 0);
    let archive = tar_gz(&[
        (
            "rules/paw.rules",
            b"alert ip any any -> any any (msg:\"paw\"; sid:2010935; rev:1;)\n",
        ),
        ("rules/datasets/uas.lst", b"UA/1.0\n"),
    ]);
    let fetcher = FakeFetcher::new(HashMap::from([("paw".to_owned(), archive)]));

    let first = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let current = config.rules.rules_dir.join("current");
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/1.0\n"
    );

    // 304 Not Modified: the cached archive is re-parsed for its data files.
    write_override_files(&config.rules.overrides_dir, "2010935 msg=\"two\"\n");
    fetcher.mark_not_modified("paw");
    let second = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_ne!(second.version, first.version);
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/1.0\n"
    );
    assert!(
        second
            .sources
            .iter()
            .any(|source| source.name == "paw" && source.status == "not-modified")
    );

    // A broken download falls back to last_good; its archive still carries
    // the data files into the new version.
    write_override_files(&config.rules.overrides_dir, "2010935 msg=\"three\"\n");
    fetcher.allow_modified("paw");
    fetcher.set("paw", Vec::new());
    let third = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_ne!(third.version, second.version);
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/1.0\n"
    );
    assert!(
        third
            .sources
            .iter()
            .any(|source| source.name == "paw" && source.status == "cached")
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn auxiliary_only_changes_create_a_version_reload_and_rollback() {
    let dir = temp_dir("aux-only");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources = vec![auxiliary_tar_source("paw", "paw.tar.gz")];
    write_override_files(&config.rules.overrides_dir, "");
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(1, 0);
    let rule = b"alert ip any any -> any any (msg:\"paw\"; sid:2010935; rev:1;)\n";
    let fetcher = FakeFetcher::new(HashMap::from([(
        "paw".to_owned(),
        tar_gz(&[
            ("rules/paw.rules", rule),
            ("rules/datasets/uas.lst", b"UA/1.0\n"),
            ("rules/extra.lst", b"extra\n"),
        ]),
    )]));
    let first = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let v1 = first.version.clone().unwrap();
    let current = config.rules.rules_dir.join("current");
    assert_eq!(sender.reloads(), 1);
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/1.0\n"
    );
    assert_eq!(
        std::fs::read(current.join("extra.lst")).unwrap(),
        b"extra\n"
    );

    // Same rule text, only aux bytes change plus one file added and one removed.
    fetcher.set(
        "paw",
        tar_gz(&[
            ("rules/paw.rules", rule),
            ("rules/datasets/uas.lst", b"UA/2.0\n"),
            ("rules/new.txt", b"new\n"),
        ]),
    );
    let status_before = std::fs::read(config.rules.rules_dir.join("status.json")).unwrap();
    let versions_before = versions::list_versions(&config.rules.rules_dir)
        .unwrap()
        .len();
    let check = run_update(
        &config,
        None,
        None,
        &fetcher,
        &sender,
        UpdateOptions {
            check_only: true,
            ..UpdateOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!((check.added, check.removed, check.changed), (0, 0, 0));
    assert!(
        check.message.contains("data files +1 -1 ~1"),
        "{}",
        check.message
    );
    assert_eq!(
        versions::list_versions(&config.rules.rules_dir)
            .unwrap()
            .len(),
        versions_before
    );
    assert_eq!(
        std::fs::read(config.rules.rules_dir.join("status.json")).unwrap(),
        status_before
    );
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/1.0\n"
    );

    let second = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let v2 = second.version.clone().unwrap();
    assert_ne!(v1, v2);
    assert_eq!((second.added, second.removed, second.changed), (0, 0, 0));
    assert_eq!(sender.reloads(), 2, "aux-only change must reload");
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/2.0\n"
    );
    assert_eq!(std::fs::read(current.join("new.txt")).unwrap(), b"new\n");
    assert!(!current.join("extra.lst").exists());
    assert!(
        second.message.contains("data files +1 -1 ~1"),
        "{}",
        second.message
    );

    let rolled = run_rollback(&config, store.pool(), None, &sender)
        .await
        .unwrap();
    assert_eq!(rolled.version.as_deref(), Some(v1.as_str()));
    assert_eq!(sender.reloads(), 3);
    assert_eq!(
        std::fs::read(current.join("datasets/uas.lst")).unwrap(),
        b"UA/1.0\n"
    );
    assert_eq!(
        std::fs::read(current.join("extra.lst")).unwrap(),
        b"extra\n"
    );
    assert!(!current.join("new.txt").exists());

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn cross_source_auxiliary_conflicts_keep_the_first_source_in_pipeline() {
    let dir = temp_dir("aux-conflict");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources = vec![
        auxiliary_tar_source("first", "first.tar.gz"),
        auxiliary_tar_source("second", "second.tar.gz"),
    ];
    write_override_files(&config.rules.overrides_dir, "");
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(2, 0);
    let fetcher = FakeFetcher::new(HashMap::from([
        (
            "first".to_owned(),
            tar_gz(&[
                (
                    "rules/first.rules",
                    b"alert ip any any -> any any (msg:\"first\"; sid:2010935; rev:1;)\n",
                ),
                ("rules/datasets/shared.lst", b"first-source\n"),
            ]),
        ),
        (
            "second".to_owned(),
            tar_gz(&[
                (
                    "second.rules",
                    b"alert ip any any -> any any (msg:\"second\"; sid:2010936; rev:1;)\n",
                ),
                ("datasets/shared.lst", b"second-source\n"),
            ]),
        ),
    ]));

    #[derive(Clone)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Buffer(Arc::clone(&buffer));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert!(outcome.version.is_some());
    assert_eq!(outcome.rules, 2);
    assert!(
        outcome
            .sources
            .iter()
            .all(|source| source.status == "success")
    );
    let current = config.rules.rules_dir.join("current");
    assert_eq!(
        std::fs::read(current.join("datasets/shared.lst")).unwrap(),
        b"first-source\n"
    );
    let log = String::from_utf8_lossy(&buffer.lock().unwrap()).into_owned();
    assert!(
        log.contains("auxiliary data file datasets/shared.lst"),
        "{log}"
    );
    assert!(log.contains("source second"), "{log}");
    assert!(log.contains("first"), "{log}");
    let status = read_status(&config.rules).unwrap();
    assert_eq!(status.consecutive_failures, 0);
    assert!(status.last_error.is_none());
    assert!(
        status
            .sources
            .iter()
            .all(|source| source.status == "success")
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_pipeline_switches_checks_fails_and_rolls_back() {
    let dir = temp_dir("pipeline");
    let good_binary = dir.join("suricata-ok");
    let bad_binary = dir.join("suricata-bad");
    script(&good_binary, "exit 0");
    script(&bad_binary, "echo 'bad rule at line 2' >&2\nexit 1");

    let mut config = config(&dir, good_binary.clone());
    write_overrides(&config.rules.overrides_dir);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    // Rule updates must never clear or overwrite signature_labels.
    sqlx::query(
        "INSERT INTO signature_labels (signature_id, signature, label_zh, source) \
         VALUES (424242, 'manual keep', '保留', 'manual')",
    )
    .execute(store.pool())
    .await
    .unwrap();
    let labels_before = label_rows(&store).await;
    assert!(labels_before.iter().any(|(sid, signature, label, source)| {
        *sid == 424242 && signature == "manual keep" && label == "保留" && source == "manual"
    }));
    let sender = FakeSender::new(3, 0);

    let payloads = HashMap::from([
        ("et/open".to_owned(), feed(1)),
        ("local-feed".to_owned(), local_feed()),
    ]);
    let fetcher = FakeFetcher::new(payloads);

    // 1. First accepted update.
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert!(!outcome.rolled_back);
    assert!(outcome.reloaded);
    assert_eq!(outcome.rules, 3, "two feed rules + one local rule");
    assert_eq!(outcome.added, 3);
    assert_eq!(sender.reloads(), 1);
    let first_version = outcome.version.clone().unwrap();
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    let rows = rule_rows(&store).await;
    assert_eq!(rows.len(), 3, "rule_sids rows: {rows:?}");
    assert!(rows.iter().any(|(sid, source, direction)| {
        *sid == 2010935 && source == "et/open" && direction == "to_server"
    }));
    assert!(rows.iter().any(|(sid, source, direction)| {
        *sid == 9000101 && source == "local" && direction == "->"
    }));
    // disable.conf removed 2010936 and modify.conf changed the msg.
    let rules_text = std::fs::read_to_string(
        versions::version_dir(&config.rules.rules_dir, &first_version).join("sentinel.rules"),
    )
    .unwrap();
    assert!(!rules_text.contains("sid:2010936;"), "{rules_text}");
    assert!(rules_text.contains("modified one"), "{rules_text}");

    // 2. --check sees a revision change without touching current.
    fetcher.set("et/open", feed(2));
    let check = run_update(
        &config,
        None,
        None,
        &fetcher,
        &sender,
        UpdateOptions {
            check_only: true,
            ..UpdateOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(check.check_only);
    assert_eq!(check.changed, 1, "rev 1 -> 2");
    assert_eq!(check.added, 0);
    assert_eq!(check.removed, 0);
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    assert_eq!(sender.reloads(), 1, "--check must not reload");

    // 3. A candidate rejected by suricata -T changes nothing.
    config.suricata.binary = bad_binary;
    // A parsable candidate that the validator rejects; an unparsable payload
    // would fail earlier, which is a different path.
    fetcher.set(
        "et/open",
        b"alert ip any any -> any any (msg:\"new\"; sid:2010937; rev:1;)\n".to_vec(),
    );
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("suricata -T"), "{error}");
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    let status = read_status(&config.rules).unwrap();
    assert_eq!(status.consecutive_failures, 1);
    assert!(status.last_update.as_ref().unwrap().status == "failed");
    assert_eq!(rule_rows(&store).await.len(), 3, "rule_sids stays at v1");

    // 4. A good update, then a rollback.
    config.suricata.binary = good_binary.clone();
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let second_version = outcome.version.clone().unwrap();
    assert_ne!(first_version, second_version);
    assert!(
        rule_rows(&store)
            .await
            .iter()
            .any(|(sid, ..)| *sid == 2010937)
    );

    let rolled = run_rollback(&config, store.pool(), None, &sender)
        .await
        .unwrap();
    assert_eq!(rolled.version.as_deref(), Some(first_version.as_str()));
    assert!(rolled.reloaded);
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    let rows = rule_rows(&store).await;
    assert!(
        !rows.iter().any(|(sid, ..)| *sid == 2010937),
        "v2 SID is gone"
    );
    assert_eq!(
        label_rows(&store).await,
        labels_before,
        "rule update and rollback must not touch signature_labels"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn pipeline_dedupes_same_sid_and_content_before_and_after_overrides() {
    let dir = temp_dir("dedupe");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let config = config(&dir, binary);
    std::fs::create_dir_all(&config.rules.overrides_dir).unwrap();
    std::fs::write(
        config.rules.overrides_dir.join("local.rules"),
        "alert tcp any any -> any any (msg:\"local duplicate\"; content:\"l\"; sid:2010935; rev:1;)\n\
         alert tcp any any -> any any (msg:\"local unique\"; content:\"m\"; sid:9000101; rev:1;)\n",
    )
    .unwrap();
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(4, 0);
    let et = b"alert tcp any any -> any any (msg:\"remote first\"; content:\"x\"; sid:2010935; rev:1;)\n\
             alert tcp any any -> any any (msg:\"remote same sid\"; content:\"y\"; sid:2010935; rev:1;)\n\
             alert tcp any any -> any any (msg:\"remote first\"; content:\"x\"; sid:2010936; rev:9;)\n\
             alert tcp any any -> any any (msg:\"remote unique\"; content:\"z\"; sid:2010937; rev:1;)\n";
    let feed = b"alert tcp any any -> any any (msg:\"feed second\"; content:\"w\"; sid:2010935; rev:1;)\n\
                 alert tcp any any -> any any (msg:\"feed unique\"; content:\"k\"; sid:2010938; rev:1;)\n";
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), et.to_vec()),
        ("local-feed".to_owned(), feed.to_vec()),
    ]));

    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.rules, 4,
        "remote first + two unique feed/local rules"
    );
    let rows = rule_rows(&store).await;
    let by_sid: HashMap<i64, String> = rows
        .iter()
        .map(|(sid, source, _)| (*sid, source.clone()))
        .collect();
    assert_eq!(by_sid.get(&2010935).map(String::as_str), Some("et/open"));
    assert_eq!(by_sid.get(&2010937).map(String::as_str), Some("et/open"));
    assert_eq!(by_sid.get(&2010938).map(String::as_str), Some("local-feed"));
    assert_eq!(by_sid.get(&9000101).map(String::as_str), Some("local"));
    assert!(!by_sid.contains_key(&2010936), "identical content dropped");

    let version = outcome.version.as_deref().unwrap();
    let manifest = versions::read_manifest(&config.rules.rules_dir, version).unwrap();
    assert_eq!(manifest.rules_total, 4);
    assert_eq!(manifest.overrides.local, 2, "local count is pre-dedupe");
    let source_counts: HashMap<&str, u64> = manifest
        .sources
        .iter()
        .map(|entry| (entry.name.as_str(), entry.rules))
        .collect();
    assert_eq!(source_counts.get("et/open"), Some(&4));
    assert_eq!(source_counts.get("local-feed"), Some(&2));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn check_is_read_only_and_last_good_survives_rejections() {
    let dir = temp_dir("last-good");
    let good_binary = dir.join("suricata-ok");
    let bad_binary = dir.join("suricata-bad");
    let partial_binary = dir.join("suricata-partial");
    script(&good_binary, "exit 0");
    script(&bad_binary, "echo 'bad rule' >&2\nexit 1");
    script(&partial_binary, "echo '3 rules failed' >&2\nexit 0");

    let mut config = config(&dir, good_binary.clone());
    write_overrides(&config.rules.overrides_dir);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(3, 0);
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), feed(1)),
        ("local-feed".to_owned(), local_feed()),
    ]));

    let first = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let first_version = first.version.clone().unwrap();

    // A failing --check writes nothing.
    let status_path = config.rules.rules_dir.join("status.json");
    let state_path = config.rules.sources_dir.join("et-open.json");
    let status_before = std::fs::read(&status_path).unwrap();
    let state_before = std::fs::read(&state_path).unwrap();
    let versions_before = versions::list_versions(&config.rules.rules_dir)
        .unwrap()
        .len();
    let modify_path = config.rules.overrides_dir.join("modify.conf");
    let modify_original = std::fs::read(&modify_path).unwrap();
    std::fs::write(&modify_path, "9000101 unsupported_option=1\n").unwrap();
    let error = run_update(
        &config,
        None,
        None,
        &fetcher,
        &sender,
        UpdateOptions {
            check_only: true,
            ..UpdateOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("unsupported_option"), "{error}");
    assert_eq!(std::fs::read(&status_path).unwrap(), status_before);
    assert_eq!(std::fs::read(&state_path).unwrap(), state_before);
    assert_eq!(
        versions::list_versions(&config.rules.rules_dir)
            .unwrap()
            .len(),
        versions_before
    );
    std::fs::write(&modify_path, modify_original).unwrap();

    // A parsable download rejected by suricata -T becomes last_download
    // only; last_good stays on the accepted version.
    config.suricata.binary = bad_binary;
    fetcher.set("et/open", single_feed(2));
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("suricata -T"), "{error}");
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );

    // The next request gets a 304 and must reuse last_good, not the rejected
    // last_download.
    config.suricata.binary = good_binary.clone();
    fetcher.mark_not_modified("et/open");
    let unchanged = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(unchanged.version.as_deref(), Some(first_version.as_str()));
    assert_eq!(
        (unchanged.added, unchanged.removed, unchanged.changed),
        (0, 0, 0)
    );
    assert_eq!(sender.reloads(), 1, "no reload for an unchanged ruleset");
    assert_eq!(
        fetcher.conditional("et/open").unwrap().etag.as_deref(),
        Some("\"7\""),
        "the 304 was conditional on last_good, not the rejected download"
    );
    fetcher.allow_modified("et/open");

    // A candidate below min_rules_ratio is rejected before a version exists.
    config.rules.sources[1].enabled = false;
    config.rules.min_rules_ratio = 0.9;
    fetcher.set("et/open", single_feed(2));
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("below"), "{error}");
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    // `--force` is the documented escape hatch for a legitimate shrink.
    let forced = run_update(
        &config,
        None,
        None,
        &fetcher,
        &sender,
        UpdateOptions {
            check_only: true,
            force: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(forced.rules, 2, "force ignores min_rules_ratio");

    // Failed rules reported by -T are rejected before the switch.
    config.suricata.binary = partial_binary;
    config.rules.sources[1].enabled = true;
    config.rules.min_rules_ratio = 0.5;
    fetcher.set("et/open", feed(4));
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("max_failed_rules"), "{error}");
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    config.suricata.binary = good_binary.clone();

    // A reload failure deletes the candidate and keeps only accepted versions.
    config.rules.sources[1].enabled = true;
    config.rules.min_rules_ratio = 0.5;
    fetcher.set("et/open", feed(3));
    sender.fail_reload(true);
    let before = versions::list_versions(&config.rules.rules_dir)
        .unwrap()
        .len();
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("reload failed"), "{error}");
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    assert_eq!(
        versions::list_versions(&config.rules.rules_dir)
            .unwrap()
            .len(),
        before,
        "the rejected version directory is removed"
    );
    assert!(
        versions::previous_version(&config.rules.rules_dir)
            .unwrap()
            .is_none()
    );

    // Recovery, then a real rollback target exists.
    sender.fail_reload(false);
    let second = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let second_version = second.version.clone().unwrap();
    assert_ne!(first_version, second_version);
    let rolled = run_rollback(&config, store.pool(), None, &sender)
        .await
        .unwrap();
    assert_eq!(rolled.version.as_deref(), Some(first_version.as_str()));

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn an_unverified_current_is_verified_later() {
    let dir = temp_dir("unverified");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let config = config(&dir, binary);
    write_overrides(&config.rules.overrides_dir);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(3, 0);
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), feed(1)),
        ("local-feed".to_owned(), local_feed()),
    ]));

    // Suricata is not running: the version is installed but not accepted.
    sender.set_available(false);
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let version = outcome.version.clone().unwrap();
    let manifest = versions::read_manifest(&config.rules.rules_dir, &version).unwrap();
    assert!(!manifest.accepted);
    assert!(!manifest.verified);

    // A later pass with Suricata up verifies the same version in place. If
    // another update holds the rules lock, verification is skipped instead of
    // racing it.
    sender.set_available(true);
    let held = RulesLock::acquire(&config.rules.rules_dir).unwrap();
    assert_eq!(verify_current(&config, &sender).await.unwrap(), None);
    drop(held);
    let manifest = versions::read_manifest(&config.rules.rules_dir, &version).unwrap();
    assert!(!manifest.accepted, "a skipped verification must not accept");
    let verified = verify_current(&config, &sender).await.unwrap();
    assert_eq!(verified.as_deref(), Some(version.as_str()));
    let manifest = versions::read_manifest(&config.rules.rules_dir, &version).unwrap();
    assert!(manifest.accepted);
    assert!(manifest.verified);
    std::fs::remove_dir_all(&dir).unwrap();
}

fn three_rule_feed(rev: i64) -> Vec<u8> {
    format!(
        "alert http any any -> any any (msg:\"one\"; flow:established,to_server; sid:2010935; rev:{rev};)\n\
         alert ip any any -> any any (msg:\"two\"; sid:2010936; rev:1;)\n\
         alert ip any any -> any any (msg:\"three\"; sid:2010937; rev:1;)\n"
    )
    .into_bytes()
}

#[tokio::test]
async fn a_stuck_update_times_out_records_failure_and_releases_the_lock() {
    struct HangingFetcher;

    impl Fetcher for HangingFetcher {
        fn fetch<'a>(
            &'a self,
            _source: &'a RuleSourceConfig,
            _conditional: &'a sentinel::rules::source::ConditionalHeaders,
        ) -> FetchFuture<'a> {
            Box::pin(async move { std::future::pending().await })
        }
    }

    let dir = temp_dir("timeout");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let config = config(&dir, binary);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(0, 0);

    let started = std::time::Instant::now();
    let error = run_update_with_budget(
        &config,
        Some(store.pool()),
        None,
        &HangingFetcher,
        &sender,
        UpdateOptions::default(),
        Duration::from_millis(150),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(2));

    // The lock was released even though the fetch future was cancelled.
    let lock = RulesLock::acquire(&config.rules.rules_dir).unwrap();
    drop(lock);
    let status = read_status(&config.rules).unwrap();
    assert_eq!(status.consecutive_failures, 1);
    assert!(
        status
            .last_error
            .as_deref()
            .is_some_and(|message| message.contains("timed out")),
        "{status:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn rollback_restores_the_previous_current_expecting_its_rule_count() {
    let dir = temp_dir("rollback-restore");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.reload_settle_ms = 300;
    write_overrides(&config.rules.overrides_dir);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(3, 0);
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), feed(1)),
        ("local-feed".to_owned(), local_feed()),
    ]));

    // v1: 3 rules.
    let first = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let first_version = first.version.clone().unwrap();
    assert_eq!(first.rules, 3);

    // v2: 4 rules (one more feed SID).
    fetcher.set("et/open", three_rule_feed(2));
    sender.set_rules_loaded(4);
    let second = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let second_version = second.version.clone().unwrap();
    assert_eq!(second.rules, 4);
    assert_ne!(first_version, second_version);

    // The rollback target (v1) reload fails; restoring v2 must poll for v2's
    // 4 rules, not v1's 3, so it settles on the first stats read.
    let before = sender.stats_reads();
    sender.fail_next_reload();
    let error = run_rollback(&config, store.pool(), None, &sender)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("reload failed"), "{error}");
    assert_eq!(sender.stats_reads() - before, 1);
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(second_version.as_str())
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn reload_timeout_governs_update_and_rollback_reloads() {
    let dir = temp_dir("reload-timeout-budget");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.reload_settle_ms = 300;
    write_overrides(&config.rules.overrides_dir);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(3, 0);
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), feed(1)),
        ("local-feed".to_owned(), local_feed()),
    ]));

    // A reload slower than the configured budget fails the update.
    config.rules.reload_timeout_ms = 100;
    sender.set_reload_delay(Duration::from_millis(300));
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("reload failed"), "{error}");
    assert!(error.to_string().contains("timed out"), "{error}");
    assert!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .is_none()
    );
    let status = read_status(&config.rules).unwrap();
    assert_eq!(status.consecutive_failures, 1);

    // The same slow reload succeeds once the budget is large enough.
    config.rules.reload_timeout_ms = 1_000;
    let first = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert!(!first.rolled_back);
    assert!(first.reloaded);
    let first_version = first.version.clone().unwrap();

    // A second accepted version with a normal reload is the rollback target.
    fetcher.set("et/open", feed(2));
    sender.set_reload_delay(Duration::ZERO);
    let second = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let second_version = second.version.clone().unwrap();
    assert_ne!(first_version, second_version);

    // Rollback uses the same reload budget: too small fails and records it.
    config.rules.reload_timeout_ms = 100;
    sender.set_reload_delay(Duration::from_millis(300));
    let error = run_rollback(&config, store.pool(), None, &sender)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("reload failed"), "{error}");
    assert!(error.to_string().contains("timed out"), "{error}");
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(second_version.as_str())
    );
    let status = read_status(&config.rules).unwrap();
    assert_eq!(status.consecutive_failures, 1);

    // With a larger budget the rollback reload succeeds.
    config.rules.reload_timeout_ms = 1_000;
    let rolled = run_rollback(&config, store.pool(), None, &sender)
        .await
        .unwrap();
    assert_eq!(rolled.version.as_deref(), Some(first_version.as_str()));
    assert!(rolled.reloaded);
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn rollback_to_uses_the_configured_reload_timeout() {
    for (tag, reload_timeout_ms, expect_success) in [
        ("rollback-to-timeout-ok", 1_000_u64, true),
        ("rollback-to-timeout-fail", 100_u64, false),
    ] {
        let dir = temp_dir(tag);
        let binary = dir.join("suricata-ok");
        script(&binary, "exit 0");
        let mut config = config(&dir, binary);
        config.rules.reload_settle_ms = 300;
        write_overrides(&config.rules.overrides_dir);
        let store = SqliteStore::connect(&config.storage.sqlite.path)
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let sender = FakeSender::new(3, 0);
        let fetcher = FakeFetcher::new(HashMap::from([
            ("et/open".to_owned(), feed(1)),
            ("local-feed".to_owned(), local_feed()),
        ]));
        let first = run_update(
            &config,
            Some(store.pool()),
            None,
            &fetcher,
            &sender,
            UpdateOptions::default(),
        )
        .await
        .unwrap();
        let first_version = first.version.clone().unwrap();

        // The candidate reload fails immediately, then rollback_to reloads the
        // previous version with a 300 ms delay under the configured budget.
        config.rules.reload_timeout_ms = reload_timeout_ms;
        sender.set_reload_delay(Duration::from_millis(300));
        sender.fail_next_reload();
        fetcher.set("et/open", feed(2));
        let error = run_update(
            &config,
            Some(store.pool()),
            None,
            &fetcher,
            &sender,
            UpdateOptions::default(),
        )
        .await
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("rolled back to"), "{message}");
        if expect_success {
            assert!(message.contains("3 rules loaded"), "{message}");
        } else {
            assert!(message.contains("reload failed"), "{message}");
            assert!(message.contains("timed out"), "{message}");
        }
        assert_eq!(
            versions::current_version(&config.rules.rules_dir)
                .unwrap()
                .as_deref(),
            Some(first_version.as_str())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[tokio::test]
async fn placeholder_source_without_key_is_skipped_and_reported_as_needs_auth_key() {
    let dir = temp_dir("needs-auth-key");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    let template = "https://example.test/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules";
    let placeholder = RuleSourceConfig {
        name: "urlhaus".to_owned(),
        url: template.to_owned(),
        auth_key: None,
        enabled: true,
        format: RuleSourceFormat::Rules,
    };
    config.rules.sources.push(placeholder);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();

    // A cached last_good for the placeholder source must not be used.
    std::fs::create_dir_all(&config.rules.sources_dir).unwrap();
    std::fs::write(
        config.rules.sources_dir.join("urlhaus.good.rules"),
        "alert ip any any -> any any (sid:909999; rev:1;)\n",
    )
    .unwrap();
    let cached_payload = sentinel::rules::source::PayloadState {
        sha256: "cached".to_owned(),
        etag: None,
        last_modified: None,
        fetched_at: chrono::Utc::now(),
        rules: 1,
        raw_file: "urlhaus.good.rules".to_owned(),
    };
    sentinel::rules::source::save_state(
        &config.rules.sources_dir,
        &sentinel::rules::source::SourceState {
            name: "urlhaus".to_owned(),
            url: template.to_owned(),
            format: None,
            last_good: Some(cached_payload.clone()),
            last_download: Some(cached_payload),
        },
    )
    .unwrap();

    let sender = FakeSender::new(3, 0);
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), feed(1)),
        ("local-feed".to_owned(), local_feed()),
    ]));
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        outcome.rules, 3,
        "cached placeholder rules are not candidates"
    );
    assert_eq!(fetcher.fetch_count("urlhaus"), 0, "no HTTP request is made");
    assert_eq!(fetcher.fetch_count("et/open"), 1);
    let placeholder_outcome = outcome
        .sources
        .iter()
        .find(|source| source.name == "urlhaus")
        .unwrap();
    assert_eq!(placeholder_outcome.status, "needs_auth_key");
    assert!(
        placeholder_outcome
            .message
            .as_deref()
            .is_some_and(|message| {
                message.contains("Auth-Key") && message.contains("设置 → 规则调度")
            }),
        "{placeholder_outcome:?}"
    );

    let status = read_status(&config.rules).unwrap();
    let placeholder_status = status
        .sources
        .iter()
        .find(|source| source.name == "urlhaus")
        .unwrap();
    assert_eq!(placeholder_status.status, "needs_auth_key");
    assert_eq!(placeholder_status.url, template);
    assert_eq!(placeholder_status.consecutive_failures, 0);
    assert!(placeholder_status.next_retry.is_none());
    assert!(
        !status
            .sources
            .iter()
            .find(|source| source.name == "urlhaus")
            .unwrap()
            .last_good_version
            .is_some(),
        "the skipped source is not attributed to the version"
    );
    let status_text = std::fs::read_to_string(config.rules.rules_dir.join("status.json")).unwrap();
    assert!(status_text.contains(template), "{status_text}");
    assert!(status_text.contains("needs_auth_key"), "{status_text}");

    let listed = sentinel::rules::list_sources(&config).unwrap();
    let listed_placeholder = listed
        .iter()
        .find(|source| source.name == "urlhaus")
        .unwrap();
    assert_eq!(listed_placeholder.status, "needs_auth_key");
    assert_eq!(listed_placeholder.url, template);
    assert!(
        listed_placeholder
            .message
            .as_deref()
            .is_some_and(|message| message.contains("规则调度")),
        "{listed_placeholder:?}"
    );

    let version = outcome.version.clone().unwrap();
    let manifest = versions::read_manifest(&config.rules.rules_dir, &version).unwrap();
    let manifest_placeholder = manifest
        .sources
        .iter()
        .find(|source| source.name == "urlhaus")
        .unwrap();
    assert_eq!(manifest_placeholder.url, template);
    assert_eq!(manifest_placeholder.status, "needs_auth_key");
    let rules_text = std::fs::read_to_string(
        versions::version_dir(&config.rules.rules_dir, &version).join("sentinel.rules"),
    )
    .unwrap();
    assert!(!rules_text.contains("sid:909999;"), "{rules_text}");

    // Never-run status from configuration also reports needs_auth_key; a
    // disabled source keeps the disabled semantics.
    let never_run = sentinel::rules::RuleStatus::default().sources_for(&config.rules);
    let never_run_placeholder = never_run
        .iter()
        .find(|source| source.name == "urlhaus")
        .unwrap();
    assert_eq!(never_run_placeholder.status, "needs_auth_key");
    assert_eq!(never_run_placeholder.url, template);
    let mut disabled_config = config.clone();
    disabled_config
        .rules
        .sources
        .iter_mut()
        .find(|source| source.name == "urlhaus")
        .unwrap()
        .enabled = false;
    let disabled = sentinel::rules::RuleStatus::default()
        .sources_for(&disabled_config.rules)
        .into_iter()
        .find(|source| source.name == "urlhaus")
        .unwrap();
    assert_eq!(disabled.status, "disabled");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn literal_auth_key_in_a_legacy_url_is_redacted_from_status_and_manifest() {
    let dir = temp_dir("literal-key");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources.push(RuleSourceConfig {
        name: "legacy".to_owned(),
        url: "https://example.test/literal-key/feed.rules".to_owned(),
        auth_key: Some("literal-key".to_owned()),
        enabled: true,
        format: RuleSourceFormat::Rules,
    });
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(4, 0);
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), feed(1)),
        ("local-feed".to_owned(), local_feed()),
        (
            "legacy".to_owned(),
            b"alert ip any any -> any any (sid:907000122; rev:1;)\n".to_vec(),
        ),
    ]));
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    let status_text = std::fs::read_to_string(config.rules.rules_dir.join("status.json")).unwrap();
    assert!(!status_text.contains("literal-key"), "{status_text}");
    assert!(
        status_text.contains("https://example.test/***/feed.rules"),
        "{status_text}"
    );
    let version = outcome.version.clone().unwrap();
    let manifest_path =
        versions::version_dir(&config.rules.rules_dir, &version).join("manifest.json");
    let manifest_text = std::fs::read_to_string(&manifest_path).unwrap();
    assert!(!manifest_text.contains("literal-key"), "{manifest_text}");
    assert!(
        manifest_text.contains("https://example.test/***/feed.rules"),
        "{manifest_text}"
    );
    let listed = sentinel::rules::list_sources(&config).unwrap();
    let legacy = listed
        .iter()
        .find(|source| source.name == "legacy")
        .unwrap();
    assert_eq!(legacy.url, "https://example.test/***/feed.rules");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn malformed_lines_are_skipped_but_no_valid_rules_still_fails() {
    let dir = temp_dir("malformed");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources[1].enabled = false;
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(2, 0);
    let mixed = b"alert ip any any -> any any (msg:\"good one\"; sid:2010935; rev:1;)\n\
                  alert ip any any -> any any (msg:\"missing sid\";)\n\
                  alert http any any -> \xe4\xbe\x8b\xe5\xad\x90.\xe6\xb5\x8b\xe8\xaf\x95 any (sid:2010938; rev:1;)\n\
                  alert ip any any -> any any (msg:\"good two\"; sid:2010937; rev:1;)\n"
        .to_vec();
    let fetcher = FakeFetcher::new(HashMap::from([("et/open".to_owned(), mixed)]));
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.rules, 2, "two valid rules kept");
    let version = outcome.version.clone().unwrap();
    let rules_text = std::fs::read_to_string(
        versions::version_dir(&config.rules.rules_dir, &version).join("sentinel.rules"),
    )
    .unwrap();
    assert!(rules_text.contains("sid:2010935;"), "{rules_text}");
    assert!(rules_text.contains("sid:2010937;"), "{rules_text}");
    assert!(!rules_text.contains("sid:2010938;"), "{rules_text}");

    // With no cached last_good, a payload with only malformed lines fails
    // without replacing current.
    let _ = std::fs::remove_dir_all(&config.rules.sources_dir);
    fetcher.set(
        "et/open",
        b"alert ip any any -> any any (msg:\"missing sid\";)\nnot a rule\n".to_vec(),
    );
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("no source produced rules"),
        "{error}"
    );
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(version.as_str())
    );

    // An empty payload is still a failure too.
    let _ = std::fs::remove_dir_all(&config.rules.sources_dir);
    fetcher.set("et/open", Vec::new());
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("no source produced rules"),
        "{error}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn only_placeholder_sources_without_a_key_fails_with_a_clear_message() {
    let dir = temp_dir("only-placeholder");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    let template = "https://example.test/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules";
    config.rules.sources = vec![RuleSourceConfig {
        name: "urlhaus".to_owned(),
        url: template.to_owned(),
        auth_key: None,
        enabled: true,
        format: RuleSourceFormat::Rules,
    }];
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(1, 0);
    let fetcher = FakeFetcher::new(HashMap::new());
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("no source produced rules") && message.contains("require an Auth-Key"),
        "{message}"
    );
    assert_eq!(fetcher.fetch_count("urlhaus"), 0, "no network request");
    let status = read_status(&config.rules).unwrap();
    assert!(
        status
            .last_update
            .as_ref()
            .is_some_and(|update| update.status == "failed" && update.message.contains("Auth-Key")),
        "{status:?}"
    );
    assert!(
        status.next_retry.is_some(),
        "global failure backoff applied"
    );
    assert!(
        versions::list_versions(&config.rules.rules_dir)
            .map(|versions| versions.is_empty())
            .unwrap_or(true),
        "no version was written"
    );

    // With ET/SSLBL enabled alongside the placeholder source the update is
    // still successful and the placeholder is reported as needs_auth_key.
    config.rules.sources.push(RuleSourceConfig {
        name: "et/open".to_owned(),
        url: "https://example.test/et.rules".to_owned(),
        auth_key: None,
        enabled: true,
        format: RuleSourceFormat::Rules,
    });
    config.rules.sources.push(RuleSourceConfig {
        name: "abuse.ch/sslbl-cert".to_owned(),
        url: "https://example.test/sslbl.rules".to_owned(),
        auth_key: None,
        enabled: true,
        format: RuleSourceFormat::Rules,
    });
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), feed(1)),
        (
            "abuse.ch/sslbl-cert".to_owned(),
            b"alert ip any any -> any any (sid:909000001; rev:1;)\n".to_vec(),
        ),
    ]));
    sender.set_rules_loaded(3);
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.rules, 3);
    assert_eq!(fetcher.fetch_count("urlhaus"), 0);
    assert_eq!(fetcher.fetch_count("et/open"), 1);
    assert_eq!(fetcher.fetch_count("abuse.ch/sslbl-cert"), 1);
    assert!(
        outcome
            .sources
            .iter()
            .any(|source| source.name == "urlhaus" && source.status == "needs_auth_key")
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn disabled_source_status_clears_stale_messages_and_failure_counters() {
    let dir = temp_dir("disabled-clean");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    let template = "https://example.test/v2/files/exports/{auth_key}/feed.rules";
    config.rules.sources.push(RuleSourceConfig {
        name: "urlhaus".to_owned(),
        url: template.to_owned(),
        auth_key: None,
        enabled: false,
        format: RuleSourceFormat::Rules,
    });
    std::fs::create_dir_all(&config.rules.rules_dir).unwrap();
    let stale = sentinel::rules::RuleStatus {
        sources: vec![sentinel::rules::SourceStatus {
            name: "urlhaus".to_owned(),
            url: template.to_owned(),
            enabled: true,
            status: sentinel::rules::source::NEEDS_AUTH_KEY_STATUS.to_owned(),
            last_success: None,
            sha256: String::new(),
            rules: 0,
            message: Some("stale failure message".to_owned()),
            not_modified: true,
            last_good_version: Some("v1".to_owned()),
            consecutive_failures: 4,
            next_retry: Some(chrono::Utc::now()),
        }],
        ..sentinel::rules::RuleStatus::default()
    };
    sentinel::rules::write_status(&config.rules, &stale).unwrap();

    let from_status = stale
        .sources_for(&config.rules)
        .into_iter()
        .find(|source| source.name == "urlhaus")
        .unwrap();
    assert_eq!(from_status.status, "disabled");
    assert!(from_status.message.is_none(), "{from_status:?}");
    assert_eq!(from_status.consecutive_failures, 0);
    assert!(from_status.next_retry.is_none());
    assert!(!from_status.not_modified);
    assert_eq!(from_status.last_good_version.as_deref(), Some("v1"));

    let listed = sentinel::rules::list_sources(&config)
        .unwrap()
        .into_iter()
        .find(|source| source.name == "urlhaus")
        .unwrap();
    assert_eq!(listed.status, "disabled");
    assert!(listed.message.is_none(), "{listed:?}");
    assert_eq!(listed.consecutive_failures, 0);
    assert!(listed.next_retry.is_none());

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn cli_rules_uses_applied_config_and_active_secret_without_restart() {
    let dir = temp_dir("cli-applied-rules");
    let mut config = Config::default();
    config.paths.data_dir = dir.join("data");
    config.paths.log_dir = dir.join("log");
    config.paths.run_dir = dir.join("run");
    config.paths.pcap_dir = dir.join("pcap");
    config.storage.sqlite.path = dir.join("data/sentinel.db");
    config.rules.enabled = true;
    config.rules.rules_dir = dir.join("rules");
    config.rules.sources_dir = dir.join("rules/sources");
    config.rules.staging_dir = dir.join("rules/staging");
    config.rules.overrides_dir = dir.join("overrides");
    let template = "https://example.test/v2/files/exports/{auth_key}/feed.rules";
    config.rules.sources = vec![RuleSourceConfig {
        name: "urlhaus".to_owned(),
        url: template.to_owned(),
        auth_key: None,
        enabled: true,
        format: RuleSourceFormat::Rules,
    }];

    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let toml = sentinel::settings::sanitized_toml(&config).unwrap();
    let secret_key = "rules.sources.urlhaus.auth_key";
    sqlx::query(
        "INSERT INTO config_versions (id, version, diff, status, config_toml, secret_keys) \
         VALUES ('cfg-1', 1, '', 'applied', ?, ?)",
    )
    .bind(&toml)
    .bind(format!("[\"{secret_key}\"]"))
    .execute(store.pool())
    .await
    .unwrap();
    let secrets = sentinel::settings::SecretStore::for_config(&config);
    secrets
        .set_pending(secret_key, Some("active-key-123"))
        .unwrap();
    let commit = secrets.commit(&[], &[secret_key.to_owned()]).unwrap();
    commit.disarm();
    secrets.discard_pending();
    store.pool().close().await;
    drop(store);

    // The file configuration itself has no key, so without the applied
    // configuration and active secret the source would need an Auth-Key.
    let from_file = sentinel::rules::list_sources(&config).unwrap();
    assert_eq!(from_file[0].status, "needs_auth_key");
    assert!(from_file[0].message.is_some());

    let config_path = dir.join("sentinel.toml");
    std::fs::write(&config_path, config.to_toml_string().unwrap()).unwrap();
    let binary = env!("CARGO_BIN_EXE_sentinel");
    let output = std::process::Command::new(binary)
        .arg("--config")
        .arg(&config_path)
        .args(["rules", "list-sources", "--json"])
        .env_remove("SENTINEL_SECRET_DIR")
        .env_remove("CREDENTIALS_DIRECTORY")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "rules list-sources failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("active-key-123"),
        "CLI leaked key: {stdout}"
    );
    let json: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json.len(), 1);
    assert_eq!(json[0]["name"], "urlhaus");
    assert_ne!(json[0]["status"], "needs_auth_key");
    assert!(json[0]["message"].is_null(), "{}", json[0]);
    assert_eq!(json[0]["url"], template);

    // The read-only CLI path did not seed desired state or touch versions.
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    let desired: i64 = sqlx::query_scalar("SELECT count(*) FROM settings_desired")
        .fetch_one(store.pool())
        .await
        .unwrap();
    let versions: i64 = sqlx::query_scalar("SELECT count(*) FROM config_versions")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(desired, 0);
    assert_eq!(versions, 1);
    store.pool().close().await;
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_stuck_reload_times_out_and_releases_the_lock() {
    struct HangingSender;

    impl CommandSender for HangingSender {
        fn send<'a>(&'a self, _command: &'a str) -> CommandFuture<'a> {
            Box::pin(async move { std::future::pending().await })
        }
    }

    let dir = temp_dir("reload-timeout");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let config = config(&dir, binary);
    write_overrides(&config.rules.overrides_dir);
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), feed(1)),
        ("local-feed".to_owned(), local_feed()),
    ]));

    let started = std::time::Instant::now();
    let error = run_update_with_budget(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &HangingSender,
        UpdateOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(2));
    let lock = RulesLock::acquire(&config.rules.rules_dir).unwrap();
    drop(lock);
    let status = read_status(&config.rules).unwrap();
    assert_eq!(status.consecutive_failures, 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

fn ip_list_source(name: &str) -> RuleSourceConfig {
    RuleSourceConfig {
        name: name.to_owned(),
        url: "https://example.test/ipsum/levels/3.txt".to_owned(),
        auth_key: None,
        enabled: true,
        format: RuleSourceFormat::IpList,
    }
}

#[tokio::test]
async fn ip_list_source_generates_expected_rules_and_sids() {
    let dir = temp_dir("ip-list");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources = vec![ip_list_source("ipsum")];
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(4, 0);
    let fetcher = FakeFetcher::new(HashMap::from([(
        "ipsum".to_owned(),
        b"# levels/3 sample\n\
          203.0.113.9\n\
          198.51.100.0/24\n\
          203.0.113.9\n\
          198.51.100.7/32\n\
          203.0.113.5\t4\n"
            .to_vec(),
    )]));
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.rules, 4);
    assert!(!outcome.rolled_back);

    let rows = rule_rows(&store).await;
    let ipsum_rows: Vec<(i64, String, String)> = rows
        .into_iter()
        .filter(|(_, source, _)| source == "ipsum")
        .collect();
    assert_eq!(ipsum_rows.len(), 4, "{ipsum_rows:?}");
    assert_eq!(
        ipsum_rows
            .iter()
            .map(|(sid, _, _)| *sid)
            .collect::<Vec<_>>(),
        vec![
            i64::from(IP_LIST_SID_BASE),
            i64::from(IP_LIST_SID_BASE + 1),
            i64::from(IP_LIST_SID_BASE + 2),
            i64::from(IP_LIST_SID_BASE + 3),
        ]
    );

    let version = outcome.version.clone().unwrap();
    let rules_text = std::fs::read_to_string(
        versions::version_dir(&config.rules.rules_dir, &version).join("sentinel.rules"),
    )
    .unwrap();
    assert!(
        rules_text.contains(
            "alert ip any any -> 198.51.100.0/24 any (msg:\"IPsum listed scanner or abusive host\";"
        ),
        "{rules_text}"
    );
    assert!(
        rules_text.contains(&format!("sid:{};", IP_LIST_SID_BASE)),
        "{rules_text}"
    );
    assert!(
        rules_text.contains("metadata: source ipsum;"),
        "{rules_text}"
    );
    let listed = sentinel::rules::list_sources(&config).unwrap();
    let ipsum = listed.iter().find(|source| source.name == "ipsum").unwrap();
    assert_eq!(ipsum.format, "ip-list");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn ip_list_empty_or_malformed_payload_falls_back_to_last_good() {
    let dir = temp_dir("ip-list-fallback");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources = vec![ip_list_source("ipsum")];
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(2, 0);
    let fetcher = FakeFetcher::new(HashMap::from([(
        "ipsum".to_owned(),
        b"198.51.100.10\n203.0.113.20\n".to_vec(),
    )]));
    let first = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(first.rules, 2);
    let first_version = first.version.clone().unwrap();

    // Empty payload: the source fails, falls back to last_good and the
    // current version stays in place.
    fetcher.set("ipsum", Vec::new());
    let cached = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(cached.rules, 2);
    let cached_source = cached
        .sources
        .iter()
        .find(|source| source.name == "ipsum")
        .unwrap();
    assert_eq!(cached_source.status, "cached");
    assert!(
        cached_source
            .message
            .as_deref()
            .is_some_and(|message| message.contains("no rules")),
        "{cached_source:?}"
    );
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );

    // All-malformed payload with no cache left fails outright and keeps the
    // current version.
    let _ = std::fs::remove_dir_all(&config.rules.sources_dir);
    fetcher.set("ipsum", b"not-an-ip\n2001:db8::1\n1.2.3.4/33\n".to_vec());
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("no source produced rules"),
        "{error}"
    );
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn ip_list_source_coexists_with_a_rules_source_without_sid_conflict() {
    let dir = temp_dir("ip-list-coexist");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources = vec![
        RuleSourceConfig {
            name: "et/open".to_owned(),
            url: "https://example.test/et.rules".to_owned(),
            auth_key: None,
            enabled: true,
            format: RuleSourceFormat::Rules,
        },
        ip_list_source("ipsum"),
    ];
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(4, 0);
    let fetcher = FakeFetcher::new(HashMap::from([
        ("et/open".to_owned(), feed(1)),
        (
            "ipsum".to_owned(),
            b"203.0.113.9\n198.51.100.0/24\n".to_vec(),
        ),
    ]));
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.rules, 4);
    let rows = rule_rows(&store).await;
    let unique_sids: HashSet<i64> = rows.iter().map(|(sid, _, _)| *sid).collect();
    assert_eq!(unique_sids.len(), 4, "{rows:?}");
    assert!(
        rows.iter()
            .any(|(sid, source, _)| { *sid == 2010935 && source == "et/open" })
    );
    let ipsum_sids: HashSet<i64> = rows
        .iter()
        .filter(|(_, source, _)| source == "ipsum")
        .map(|(sid, _, _)| *sid)
        .collect();
    assert_eq!(
        ipsum_sids,
        HashSet::from([i64::from(IP_LIST_SID_BASE), i64::from(IP_LIST_SID_BASE + 1)])
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn ip_list_pipeline_keeps_valid_rules_when_some_lines_are_malformed() {
    let dir = temp_dir("ip-list-malformed");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources = vec![ip_list_source("ipsum")];
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(2, 0);
    let fetcher = FakeFetcher::new(HashMap::from([(
        "ipsum".to_owned(),
        b"not-an-ip\n\
          2001:db8::1\n\
          192.0.2.1/024\n\
          203.0.113.9\n\
          198.51.100.0/24\n\
          203.0.113.9\n"
            .to_vec(),
    )]));
    let outcome = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.rules, 2);
    let rows = rule_rows(&store).await;
    let ipsum_rows: Vec<(i64, String)> = rows
        .into_iter()
        .filter(|(_, source, _)| source == "ipsum")
        .map(|(sid, _, _)| (sid, "ipsum".to_owned()))
        .collect();
    assert_eq!(ipsum_rows.len(), 2, "{ipsum_rows:?}");
    assert!(
        ipsum_rows
            .iter()
            .any(|(sid, _)| *sid == i64::from(IP_LIST_SID_BASE))
    );
    assert!(
        ipsum_rows
            .iter()
            .any(|(sid, _)| *sid == i64::from(IP_LIST_SID_BASE + 1))
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn switching_format_with_same_name_and_url_ignores_stale_cache_on_304() {
    let dir = temp_dir("format-switch");
    let binary = dir.join("suricata-ok");
    script(&binary, "exit 0");
    let mut config = config(&dir, binary);
    config.rules.sources = vec![RuleSourceConfig {
        name: "feed".to_owned(),
        url: "https://example.test/feed".to_owned(),
        auth_key: None,
        enabled: true,
        format: RuleSourceFormat::Rules,
    }];
    let store = SqliteStore::connect(&config.storage.sqlite.path)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let sender = FakeSender::new(1, 0);
    let fetcher = FakeFetcher::new(HashMap::from([(
        "feed".to_owned(),
        b"alert ip any any -> any any (sid:2010935; rev:1;)\n".to_vec(),
    )]));
    let first = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(first.rules, 1);
    let first_version = first.version.clone().unwrap();
    let state_text = std::fs::read_to_string(config.rules.sources_dir.join("feed.json")).unwrap();
    assert!(state_text.contains("\"format\": \"rules\""), "{state_text}");

    // Format unchanged: a 304 still reuses the cached payload.
    fetcher.mark_not_modified("feed");
    let unchanged = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(unchanged.version.as_deref(), Some(first_version.as_str()));
    let unchanged_source = unchanged
        .sources
        .iter()
        .find(|source| source.name == "feed")
        .unwrap();
    assert_eq!(unchanged_source.status, "not-modified");
    assert_eq!(
        fetcher.conditional("feed").unwrap().etag.as_deref(),
        Some("\"4\""),
        "the 304 was conditional on last_good"
    );

    // Same name and URL with a new format: the stale cache and ETag must not
    // be used. A 304 with no conditional header is an explicit failure, not a
    // stale rules payload parsed as an ip-list.
    config.rules.sources[0].format = RuleSourceFormat::IpList;
    let error = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("no source produced rules"),
        "{error}"
    );
    let conditional = fetcher.conditional("feed").unwrap();
    assert_eq!(
        conditional.etag, None,
        "old ETag must not be sent: {conditional:?}"
    );
    assert_eq!(conditional.last_modified, None);
    assert_eq!(
        versions::current_version(&config.rules.rules_dir)
            .unwrap()
            .as_deref(),
        Some(first_version.as_str())
    );
    assert!(
        !config.rules.sources_dir.join("feed.json").exists(),
        "the stale cache state was cleared"
    );

    // Once the server answers 200, the source recovers as ip-list instead of
    // staying in a 304/failure loop.
    fetcher.allow_modified("feed");
    fetcher.set("feed", b"203.0.113.9\n198.51.100.0/24\n".to_vec());
    sender.set_rules_loaded(2);
    let recovered = run_update(
        &config,
        Some(store.pool()),
        None,
        &fetcher,
        &sender,
        UpdateOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(recovered.rules, 2);
    let rows = rule_rows(&store).await;
    assert!(
        rows.iter()
            .any(|(sid, source, _)| { *sid == i64::from(IP_LIST_SID_BASE) && source == "feed" })
    );
    assert!(
        rows.iter().any(|(sid, source, _)| {
            *sid == i64::from(IP_LIST_SID_BASE + 1) && source == "feed"
        })
    );
    assert!(
        !rows.iter().any(|(sid, ..)| *sid == 2010935),
        "the old rules-format SID is gone"
    );
    let state_text = std::fs::read_to_string(config.rules.sources_dir.join("feed.json")).unwrap();
    assert!(
        state_text.contains("\"format\": \"ip-list\""),
        "{state_text}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
