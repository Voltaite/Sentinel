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

use std::collections::HashMap;
use std::sync::Mutex;

use sentinel::config::{
    Config, RuleSourceConfig, RuleSourceFormat, RulesConfig, SqliteConfig, StorageConfig,
    SuricataConfig,
};
use sentinel::rules::reload::{CommandFuture, CommandSender};
use sentinel::rules::source::{FetchFuture, FetchResponse, Fetcher};
use sentinel::rules::{UpdateOptions, read_status, run_rollback, run_update, versions};
use sentinel::store::SqliteStore;

struct FakeFetcher {
    payloads: Mutex<HashMap<String, Vec<u8>>>,
}

impl FakeFetcher {
    fn new(payloads: HashMap<String, Vec<u8>>) -> Self {
        Self {
            payloads: Mutex::new(payloads),
        }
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
        _conditional: &'a sentinel::rules::source::ConditionalHeaders,
    ) -> FetchFuture<'a> {
        Box::pin(async move {
            let payload = self
                .payloads
                .lock()
                .unwrap()
                .get(&source.name)
                .cloned()
                .unwrap_or_default();
            Ok(FetchResponse {
                status: 200,
                etag: Some(format!("\"{}\"", source.name.len())),
                last_modified: None,
                body: payload,
            })
        })
    }
}

struct FakeSender {
    rules_loaded: u64,
    failed: u64,
    reloads: Mutex<u32>,
}

impl FakeSender {
    fn new(rules_loaded: u64, failed: u64) -> Self {
        Self {
            rules_loaded,
            failed,
            reloads: Mutex::new(0),
        }
    }

    fn reloads(&self) -> u32 {
        *self.reloads.lock().unwrap()
    }
}

impl CommandSender for FakeSender {
    fn send<'a>(&'a self, command: &'a str) -> CommandFuture<'a> {
        Box::pin(async move {
            let response = match command {
                "ruleset-reload-rules" => {
                    *self.reloads.lock().unwrap() += 1;
                    serde_json::json!({"return": "ok", "message": "done"})
                }
                "ruleset-stats" => serde_json::json!({
                    "return": "ok",
                    "message": {
                        "rules_loaded": self.rules_loaded,
                        "rules_failed": self.failed
                    }
                }),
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
                    enabled: true,
                    format: RuleSourceFormat::Rules,
                },
                RuleSourceConfig {
                    name: "local-feed".to_owned(),
                    url: "https://example.test/local.rules".to_owned(),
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
    let sender = FakeSender::new(3, 0);

    let payloads = HashMap::from([
        ("et/open".to_owned(), feed(1)),
        ("local-feed".to_owned(), local_feed()),
    ]);
    let fetcher = FakeFetcher::new(payloads);

    // 1. First accepted update.
    let outcome = run_update(
        &config,
        store.pool(),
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
        store.pool(),
        None,
        &fetcher,
        &sender,
        UpdateOptions { check_only: true },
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
        store.pool(),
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
    config.suricata.binary = good_binary;
    let outcome = run_update(
        &config,
        store.pool(),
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

    std::fs::remove_dir_all(&dir).unwrap();
}
