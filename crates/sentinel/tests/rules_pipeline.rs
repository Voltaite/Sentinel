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
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use sentinel::config::{
    Config, RuleSourceConfig, RuleSourceFormat, RulesConfig, SqliteConfig, StorageConfig,
    SuricataConfig,
};
use sentinel::rules::reload::{CommandFuture, CommandSender, ReloadError};
use sentinel::rules::source::{FetchFuture, FetchResponse, Fetcher};
use sentinel::rules::{
    RulesLock, UpdateOptions, read_status, run_rollback, run_update, run_update_with_budget,
    verify_current, versions,
};
use sentinel::store::SqliteStore;

struct FakeFetcher {
    payloads: Mutex<HashMap<String, Vec<u8>>>,
    not_modified: Mutex<HashSet<String>>,
    seen_conditional: Mutex<HashMap<String, sentinel::rules::source::ConditionalHeaders>>,
}

impl FakeFetcher {
    fn new(payloads: HashMap<String, Vec<u8>>) -> Self {
        Self {
            payloads: Mutex::new(payloads),
            not_modified: Mutex::new(HashSet::new()),
            seen_conditional: Mutex::new(HashMap::new()),
        }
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
        }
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
