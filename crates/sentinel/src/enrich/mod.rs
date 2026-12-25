//! Enrichment of EVE events before they are written to ClickHouse.
//!
//! PLAN.md §6.2 computes, for every alert: `rule_source`, `rule_direction`,
//! `src_asset`/`dst_asset`/`asset_group`/`criticality` and the GeoIP columns.
//! This module owns the lookups and [`Enrichment`], the value bundle
//! `ingest::map_event_with` writes into the row.
//!
//! The three sources are independent and degrade separately:
//!
//! - [`asset`]: SQLite assets behind an in-memory longest-prefix index.
//! - [`geoip`]: offline `.mmdb` databases behind an `ArcSwap`.
//! - [`rule_meta`]: `rule_sids` rows cached by signature id.
//!
//! All three are lock-free on the read path and can be swapped while events
//! keep arriving. Only alert events are enriched: `stats` is handled before the
//! enricher is called, and every other kind returns an empty [`Enrichment`].
//! A missing or broken source never drops an event; the column keeps its empty
//! value. GeoIP lookups that had no database, or whose record failed to decode,
//! are counted in [`EnrichStats`]; a failed asset or rule load is logged and
//! retried by the refresh loop, which can bring a source back from `None`.
//!
//! `event_type` is classified with the SQLite `event_type_map` overrides on top
//! of the built-in table. The map is reloaded by the consumer's refresh loop,
//! so a mapping added while the sensor runs takes effect without a restart.

pub mod asset;
pub mod geoip;
pub mod rule_meta;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use anyhow::{Context, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use sentinel_eve::{Event, EventType, EventTypeMap};
use sqlx::SqlitePool;
use tokio::sync::watch;
use tokio::time::{Duration, sleep};
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::store::SqliteStore;

pub use asset::{Asset, AssetError, AssetMatch, AssetService, AssetType, Criticality};
pub use geoip::{GeoInfo, GeoIp, GeoIpError, GeoIpFile, GeoIpStatus, GeoIpStore};
pub use rule_meta::{RuleMeta, RuleMetaCache, RuleSid};

/// How often the consumer re-reads the enrichment sources.
///
/// SQLite reads are cheap; the GeoIP directory is only reloaded when its files
/// changed, and rules/assets only when their row signature changed.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// Values the enrichment stage fills in for one row.
///
/// Every field defaults to its empty value, which is what `ingest` already
/// writes for columns it cannot fill (PLAN.md: empty string / `0`, never
/// `NULL`). An unmatched asset therefore shows up as *unclassified* in the
/// WebUI rather than as a missing column.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Enrichment {
    /// Rule source name.
    pub rule_source: String,
    /// Rule direction (`to_server`, `->`, ...).
    pub rule_direction: String,
    /// Source asset name.
    pub src_asset: String,
    /// Destination asset name.
    pub dst_asset: String,
    /// Asset group; destination group when known, otherwise the source's.
    pub asset_group: String,
    /// Criticality of the asset the alert is about (destination first).
    pub criticality: String,
    /// Source country (ISO 3166 alpha-2).
    pub src_country: String,
    /// Source ASN; `0` when unknown.
    pub src_asn: u32,
    /// Source organisation.
    pub src_org: String,
    /// Destination country.
    pub dst_country: String,
    /// Destination ASN; `0` when unknown.
    pub dst_asn: u32,
    /// Destination organisation.
    pub dst_org: String,
    /// PCAP reference into the ring directory; empty until extraction lands.
    pub pcap_ref: String,
}

/// Enrichment counters, logged by the consumer when it stops.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnrichStats {
    /// Alerts that went through the enricher.
    pub alerts: u64,
    /// GeoIP lookups answered with empty values because no database is loaded.
    pub geoip_degraded: u64,
    /// GeoIP lookups whose database record could not be decoded.
    pub geoip_errors: u64,
}

/// Lookups for one event, built once when the consumer starts.
#[derive(Debug)]
pub struct Enricher {
    /// Path of the SQLite database, so a source that failed to open at startup
    /// can be retried by the refresh loop.
    sqlite_path: Option<PathBuf>,
    /// SQLite pool shared by the three SQLite-backed sources; `None` when the
    /// database could not be opened.
    pool: ArcSwapOption<SqlitePool>,
    /// `None` until the index loads; retried on every refresh while absent.
    assets: ArcSwapOption<AssetService>,
    /// `None` until the cache loads; retried on every refresh while absent.
    rules: ArcSwapOption<RuleMetaCache>,
    geoip: Arc<GeoIpStore>,
    event_types: ArcSwap<EventTypeMap>,
    /// A bad `event_type_map` row was already reported at `warn`.
    event_map_warned: AtomicBool,
    alerts: AtomicU64,
}

impl Enricher {
    /// Build the enricher from the configuration.
    ///
    /// SQLite is opened (and created) here so assets, rules and
    /// `event_type_map` share one pool. A failure to open it, or to load one of
    /// the sources, is logged and retried by [`Enricher::refresh`]; the sensor
    /// keeps ingesting in the meantime.
    pub async fn load(config: &Config) -> Arc<Self> {
        let path = config.storage.sqlite.path.clone();
        let pool = open_pool_at(&path, true).await;
        let (assets, rules, event_types) = load_sqlite_sources(&pool).await;
        let geoip = GeoIpStore::load(pool.clone(), &config.geoip).await;
        Self::assemble(path, pool, assets, rules, geoip, event_types)
    }

    /// Build the enricher around an already-loaded GeoIP store.
    ///
    /// The HTTP server loads the store once and shares it with the consumer,
    /// the behavior engine and the read-only passive asset API, so all of them
    /// use the same databases and reload state instead of opening and scanning
    /// them again.
    pub async fn load_with_geoip(config: &Config, geoip: Arc<GeoIpStore>) -> Arc<Self> {
        let path = config.storage.sqlite.path.clone();
        let pool = open_pool_at(&path, true).await;
        let (assets, rules, event_types) = load_sqlite_sources(&pool).await;
        Self::assemble(path, pool, assets, rules, geoip, event_types)
    }

    fn assemble(
        path: PathBuf,
        pool: Option<SqlitePool>,
        assets: Option<Arc<AssetService>>,
        rules: Option<Arc<RuleMetaCache>>,
        geoip: Arc<GeoIpStore>,
        event_types: EventTypeMap,
    ) -> Arc<Self> {
        Arc::new(Self {
            sqlite_path: Some(path),
            pool: ArcSwapOption::from(pool.map(Arc::new)),
            assets: ArcSwapOption::from(assets),
            rules: ArcSwapOption::from(rules),
            geoip,
            event_types: ArcSwap::from_pointee(event_types),
            event_map_warned: AtomicBool::new(false),
            alerts: AtomicU64::new(0),
        })
    }

    /// Build an enricher from ready-made parts. Used by tests and by callers
    /// that already hold the stores.
    #[must_use]
    pub fn from_parts(
        pool: Option<SqlitePool>,
        assets: Option<Arc<AssetService>>,
        rules: Option<Arc<RuleMetaCache>>,
        geoip: Arc<GeoIpStore>,
        event_types: EventTypeMap,
    ) -> Arc<Self> {
        Arc::new(Self {
            sqlite_path: None,
            pool: ArcSwapOption::from(pool.map(Arc::new)),
            assets: ArcSwapOption::from(assets),
            rules: ArcSwapOption::from(rules),
            geoip,
            event_types: ArcSwap::from_pointee(event_types),
            event_map_warned: AtomicBool::new(false),
            alerts: AtomicU64::new(0),
        })
    }

    /// The GeoIP store, so a later upload API can reload it in place.
    #[must_use]
    pub fn geoip(&self) -> &Arc<GeoIpStore> {
        &self.geoip
    }

    /// Classify one event with the current `event_type_map`.
    #[must_use]
    pub fn event_type(&self, event: &Event) -> EventType {
        sentinel_eve::classify(event, &self.event_types.load())
    }

    /// Compute the enrichment values for one event.
    ///
    /// Only `alert` events carry enriched columns, so every other kind returns
    /// [`Enrichment::default`] without doing any lookup.
    #[must_use]
    pub fn enrich(&self, event: &Event) -> Enrichment {
        let Some(alert) = event.alert() else {
            return Enrichment::default();
        };
        self.alerts.fetch_add(1, Ordering::Relaxed);

        let common = event.common();
        let mut enrichment = self.enrich_endpoints(common.src_ip, common.dest_ip);

        if let Some(signature_id) = alert.signature_id
            && let Some(rules) = self.rules.load().as_ref()
            && let Some(meta) = rules.get(signature_id)
        {
            enrichment.rule_source = meta.source.to_string();
            enrichment.rule_direction = meta.direction.to_string();
        }

        enrichment
    }

    /// Compute asset and GeoIP enrichment for a source/destination address
    /// pair without requiring an EVE event. The behavior detection engine
    /// uses this so its alerts participate in asset details, GeoIP columns
    /// and related-alert grouping like EVE alerts.
    ///
    /// Rule source and rule direction are left empty; callers set them.
    #[must_use]
    pub fn enrich_pair(&self, src_ip: Option<IpAddr>, dest_ip: Option<IpAddr>) -> Enrichment {
        self.enrich_endpoints(src_ip, dest_ip)
    }

    fn enrich_endpoints(&self, src_ip: Option<IpAddr>, dest_ip: Option<IpAddr>) -> Enrichment {
        let mut enrichment = Enrichment::default();
        let assets = self.assets.load();
        let src = src_ip.and_then(|ip| assets.as_ref().and_then(|assets| assets.lookup(ip)));
        let dst = dest_ip.and_then(|ip| assets.as_ref().and_then(|assets| assets.lookup(ip)));

        if let Some(hit) = &src {
            enrichment.src_asset = hit.asset.name.clone();
        }
        if let Some(hit) = &dst {
            enrichment.dst_asset = hit.asset.name.clone();
        }
        // The alert is about the destination (Suricata rules match traffic
        // towards the protected network), so its asset group and criticality
        // win. If the destination matched but left one of them empty, the
        // source's value fills that field; per field, not per asset.
        if let Some(hit) = &dst {
            enrichment.asset_group = hit.asset.group.clone();
            enrichment.criticality = hit.asset.criticality.as_str().to_owned();
        }
        if let Some(hit) = &src {
            if enrichment.asset_group.is_empty() {
                enrichment.asset_group = hit.asset.group.clone();
            }
            if enrichment.criticality.is_empty() {
                enrichment.criticality = hit.asset.criticality.as_str().to_owned();
            }
        }

        if let Some(ip) = src_ip {
            let info = self.geoip.lookup(ip);
            enrichment.src_country = info.country;
            enrichment.src_asn = info.asn;
            enrichment.src_org = info.org;
        }
        if let Some(ip) = dest_ip {
            let info = self.geoip.lookup(ip);
            enrichment.dst_country = info.country;
            enrichment.dst_asn = info.asn;
            enrichment.dst_org = info.org;
        }

        enrichment
    }

    /// Reload every source that changed since the last call, and retry the
    /// sources that failed to load at startup.
    ///
    /// `event_type_map` is re-read unconditionally: a mapping change is the one
    /// edit operators make while watching a live sensor, and the table is tiny.
    pub async fn refresh(&self) {
        self.refresh_pool().await;

        if let Some(pool) = self.pool.load_full() {
            self.refresh_event_types(&pool).await;
        }
        self.refresh_assets().await;
        self.refresh_rules().await;
        self.geoip.refresh_if_changed().await;
    }

    /// Open SQLite again if it was unavailable at startup.
    async fn refresh_pool(&self) {
        if self.pool.load().is_some() {
            return;
        }
        let Some(path) = &self.sqlite_path else {
            return;
        };
        if let Some(pool) = open_pool_at(path, false).await {
            info!(
                target: "sentinel::enrich",
                "SQLite at {} is available again; reloading enrichment sources",
                path.display()
            );
            self.pool.store(Some(Arc::new(pool)));
        }
    }

    async fn refresh_event_types(&self, pool: &SqlitePool) {
        match load_event_type_map_detailed(pool).await {
            Ok((map, problems)) => {
                if !problems.is_empty() {
                    let repeat = self.event_map_warned.swap(true, Ordering::Relaxed);
                    for problem in &problems {
                        if repeat {
                            debug!(target: "sentinel::enrich", "{problem}");
                        } else {
                            warn!(target: "sentinel::enrich", "{problem}");
                        }
                    }
                }
                if self.event_types.load().as_ref() != &map {
                    info!(
                        target: "sentinel::enrich",
                        "event_type_map changed; using the new mapping"
                    );
                    self.event_types.store(Arc::new(map));
                }
            }
            Err(err) => debug!(
                target: "sentinel::enrich",
                "cannot reload event_type_map: {err:#}"
            ),
        }
    }

    async fn refresh_assets(&self) {
        if let Some(assets) = self.assets.load_full() {
            assets.refresh_if_changed().await;
            return;
        }
        let Some(pool) = self.pool.load_full() else {
            return;
        };
        match load_assets(&pool).await {
            Some(assets) => {
                info!(
                    target: "sentinel::enrich",
                    "asset index recovered ({} assets, {} networks)",
                    assets.index().asset_count(),
                    assets.index().network_count()
                );
                self.assets.store(Some(assets));
            }
            None => debug!(
                target: "sentinel::enrich",
                "asset index still unavailable; will retry"
            ),
        }
    }

    async fn refresh_rules(&self) {
        if let Some(rules) = self.rules.load_full() {
            rules.refresh_if_changed().await;
            return;
        }
        let Some(pool) = self.pool.load_full() else {
            return;
        };
        match load_rules(&pool).await {
            Some(rules) => {
                info!(
                    target: "sentinel::enrich",
                    "rule cache recovered ({} rules)",
                    rules.len()
                );
                self.rules.store(Some(rules));
            }
            None => debug!(
                target: "sentinel::enrich",
                "rule cache still unavailable; will retry"
            ),
        }
    }

    /// Current counters.
    #[must_use]
    pub fn stats(&self) -> EnrichStats {
        let geoip = self.geoip.counters();
        EnrichStats {
            alerts: self.alerts.load(Ordering::Relaxed),
            geoip_degraded: geoip.degraded,
            geoip_errors: geoip.errors,
        }
    }
}

/// Load the SQLite-backed sources in their startup order: assets, rules and
/// then `event_type_map`. GeoIP is loaded separately after these by
/// [`Enricher::load`] so the original startup order is preserved.
async fn load_sqlite_sources(
    pool: &Option<SqlitePool>,
) -> (
    Option<Arc<AssetService>>,
    Option<Arc<RuleMetaCache>>,
    EventTypeMap,
) {
    let assets = match pool {
        Some(pool) => load_assets(pool).await,
        None => None,
    };
    let rules = match pool {
        Some(pool) => load_rules(pool).await,
        None => None,
    };
    let event_types = match pool {
        Some(pool) => match load_event_type_map(pool).await {
            Ok(map) => map,
            Err(err) => {
                warn!(
                    target: "sentinel::enrich",
                    "cannot load event_type_map ({err:#}); using the built-in table"
                );
                EventTypeMap::builtin()
            }
        },
        None => EventTypeMap::builtin(),
    };
    (assets, rules, event_types)
}

/// Load the asset service, logging and returning `None` on failure.
async fn load_assets(pool: &SqlitePool) -> Option<Arc<AssetService>> {
    match AssetService::load(pool.clone()).await {
        Ok(service) => {
            info!(
                target: "sentinel::enrich",
                "asset index loaded ({} assets, {} networks)",
                service.index().asset_count(),
                service.index().network_count()
            );
            Some(service)
        }
        Err(err) => {
            warn!(
                target: "sentinel::enrich",
                "cannot build the asset index ({err}); asset columns stay empty until the next retry"
            );
            None
        }
    }
}

/// Load the rule cache, logging and returning `None` on failure.
async fn load_rules(pool: &SqlitePool) -> Option<Arc<RuleMetaCache>> {
    match RuleMetaCache::load(pool.clone()).await {
        Ok(cache) => Some(Arc::new(cache)),
        Err(err) => {
            warn!(
                target: "sentinel::enrich",
                "cannot load rule_sids ({err}); rule columns stay empty until the next retry"
            );
            None
        }
    }
}

/// Refresh loop spawned by the consumer; stops when `shutdown` flips.
pub async fn refresh_loop(enricher: Arc<Enricher>, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            () = sleep(REFRESH_INTERVAL) => enricher.refresh().await,
        }
    }
    debug!(target: "sentinel::enrich", "refresh loop stopped");
}

/// Open and migrate the SQLite database at `path`, returning `None` instead of
/// failing startup.
///
/// `warn` selects the log level: the startup attempt warns, the refresh loop's
/// retries stay at `debug` so a missing database does not fill the journal.
async fn open_pool_at(path: &std::path::Path, warn: bool) -> Option<SqlitePool> {
    let store = match SqliteStore::connect(path).await {
        Ok(store) => store,
        Err(err) => {
            if warn {
                warn!(
                    target: "sentinel::enrich",
                    "cannot open SQLite at {} ({err:#}); assets, rules and GeoIP bookkeeping are disabled",
                    path.display()
                );
            } else {
                debug!(
                    target: "sentinel::enrich",
                    "retry to open SQLite at {} failed: {err:#}",
                    path.display()
                );
            }
            return None;
        }
    };
    match store.migrate().await {
        Ok(()) => Some(store.pool().clone()),
        Err(err) => {
            if warn {
                warn!(
                    target: "sentinel::enrich",
                    "cannot migrate SQLite at {} ({err:#}); assets, rules and GeoIP bookkeeping are disabled",
                    path.display()
                );
            } else {
                debug!(
                    target: "sentinel::enrich",
                    "retry to migrate SQLite at {} failed: {err:#}",
                    path.display()
                );
            }
            None
        }
    }
}

/// Load `event_type_map` overrides from SQLite on top of the built-in table.
///
/// Rows with an unknown `event_type` or `match_type` are skipped and reported
/// at `warn`. The resident consumer uses
/// [`load_event_type_map_detailed`] instead, so it can report them once.
///
/// `priority` is part of the ORDER BY so the lowest priority value is applied
/// last and wins if two rows ever cover the same key. Today
/// `event_type_map (match_type, match_value)` is unique, so in practice each
/// key has exactly one row.
///
/// # Errors
///
/// [`anyhow::Error`] when the table cannot be read.
pub async fn load_event_type_map(pool: &SqlitePool) -> Result<EventTypeMap> {
    let (map, problems) = load_event_type_map_detailed(pool).await?;
    for problem in &problems {
        warn!(target: "sentinel::enrich", "{problem}");
    }
    Ok(map)
}

/// [`load_event_type_map`] that returns the skipped rows instead of logging the
/// first time and at `debug` afterwards.
async fn load_event_type_map_detailed(pool: &SqlitePool) -> Result<(EventTypeMap, Vec<String>)> {
    let mut map = EventTypeMap::builtin();
    let mut problems = Vec::new();

    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT match_type, match_value, event_type FROM event_type_map \
         WHERE enabled = 1 ORDER BY priority DESC, match_type ASC, match_value ASC",
    )
    .fetch_all(pool)
    .await
    .context("failed to read event_type_map")?;

    for (match_type, match_value, event_type) in rows {
        let Some(event_type) = parse_event_type(&event_type) else {
            problems.push(format!(
                "ignoring event_type_map row with unknown event type {event_type:?}"
            ));
            continue;
        };
        match match_type.as_str() {
            "category" => map.insert_category(match_value, event_type),
            "tag" => map.insert_tag(match_value, event_type),
            "mitre_tactic" => map.insert_mitre_tactic(match_value, event_type),
            other => problems.push(format!(
                "ignoring event_type_map row with unknown match_type {other:?}"
            )),
        }
    }

    Ok((map, problems))
}

/// Parse the `event_type` enum from its API value.
#[must_use]
pub fn parse_event_type(value: &str) -> Option<EventType> {
    Some(match value {
        "scan_probe" => EventType::ScanProbe,
        "network_attack" => EventType::NetworkAttack,
        "brute_force" => EventType::BruteForce,
        "malware_c2" => EventType::MalwareC2,
        "anomalous_service" => EventType::AnomalousService,
        "anomalous_traffic" => EventType::AnomalousTraffic,
        "dns_event" => EventType::DnsEvent,
        "mining" => EventType::Mining,
        "exfiltration" => EventType::Exfiltration,
        "remote_access" => EventType::RemoteAccess,
        "protocol_anomaly" => EventType::ProtocolAnomaly,
        "other" => EventType::Other,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::config::GeoIpConfig;
    use crate::enrich::asset::NewAsset;

    fn alert_event() -> Event {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/eve/alert.jsonl"
        );
        let text = std::fs::read_to_string(path).expect("fixture is readable");
        let line = text.lines().find(|line| !line.trim().is_empty()).unwrap();
        Event::parse_line(line).expect("fixture line parses")
    }

    async fn disabled_geoip(store: &SqliteStore) -> Arc<GeoIpStore> {
        GeoIpStore::load(
            Some(store.pool().clone()),
            &GeoIpConfig {
                dir: "/nonexistent/sentinel/geoip".into(),
                enabled: false,
                warning_days: 45,
            },
        )
        .await
    }

    async fn fixtures() -> (Arc<AssetService>, Arc<SqliteStore>, Arc<GeoIpStore>) {
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        store.migrate().await.unwrap();
        let assets = AssetService::load(store.pool().clone()).await.unwrap();
        let geoip = disabled_geoip(&store).await;
        (assets, store, geoip)
    }

    #[tokio::test]
    async fn alert_enrichment_uses_assets_and_rule_metadata() {
        let (assets, store, geoip) = fixtures().await;
        assets
            .create_asset(&NewAsset {
                name: "edge-router".to_owned(),
                group: Some("edge".to_owned()),
                criticality: Criticality::High,
                ..NewAsset::default()
            })
            .await
            .unwrap();
        assets
            .add_network("edge-router", "192.0.2.0/24", None)
            .await
            .unwrap();
        assets
            .create_asset(&NewAsset {
                name: "web-front".to_owned(),
                group: Some("dmz".to_owned()),
                criticality: Criticality::Critical,
                ..NewAsset::default()
            })
            .await
            .unwrap();
        assets
            .add_network("web-front", "198.51.100.20", None)
            .await
            .unwrap();
        rule_meta::upsert_many(
            store.pool(),
            &[RuleSid {
                signature_id: 2010935,
                rev: Some(4),
                source: "et/open".to_owned(),
                direction: "to_server".to_owned(),
                signature: None,
            }],
        )
        .await
        .unwrap();

        let rules = Arc::new(RuleMetaCache::load(store.pool().clone()).await.unwrap());
        let enricher = Enricher::from_parts(
            Some(store.pool().clone()),
            Some(assets),
            Some(rules),
            geoip,
            EventTypeMap::builtin(),
        );
        let event = alert_event();
        let enrichment = enricher.enrich(&event);

        assert_eq!(enrichment.rule_source, "et/open");
        assert_eq!(enrichment.rule_direction, "to_server");
        assert_eq!(enrichment.src_asset, "edge-router");
        assert_eq!(enrichment.dst_asset, "web-front");
        // Destination first for the alert-level columns.
        assert_eq!(enrichment.asset_group, "dmz");
        assert_eq!(enrichment.criticality, "critical");
        // No GeoIP database: empty values, not an error.
        assert!(enrichment.src_country.is_empty());
        assert_eq!(enrichment.src_asn, 0);
        assert_eq!(enricher.stats().alerts, 1);
    }

    #[tokio::test]
    async fn a_destination_without_a_group_falls_back_to_the_source_group() {
        let (assets, store, geoip) = fixtures().await;
        assets
            .create_asset(&NewAsset {
                name: "edge-router".to_owned(),
                group: Some("edge".to_owned()),
                criticality: Criticality::High,
                ..NewAsset::default()
            })
            .await
            .unwrap();
        assets
            .add_network("edge-router", "192.0.2.10", None)
            .await
            .unwrap();
        // Destination matched, but it has no group.
        assets
            .create_asset(&NewAsset {
                name: "web-front".to_owned(),
                group: None,
                criticality: Criticality::Low,
                ..NewAsset::default()
            })
            .await
            .unwrap();
        assets
            .add_network("web-front", "198.51.100.20", None)
            .await
            .unwrap();

        let enricher = Enricher::from_parts(
            Some(store.pool().clone()),
            Some(assets),
            None,
            geoip,
            EventTypeMap::builtin(),
        );
        let enrichment = enricher.enrich(&alert_event());

        assert_eq!(enrichment.dst_asset, "web-front");
        assert_eq!(
            enrichment.asset_group, "edge",
            "an empty destination group falls back to the source's group"
        );
        assert_eq!(
            enrichment.criticality, "low",
            "criticality still comes from the destination"
        );
    }

    #[tokio::test]
    async fn unknown_assets_and_rules_stay_empty() {
        let (assets, store, geoip) = fixtures().await;
        let enricher = Enricher::from_parts(
            Some(store.pool().clone()),
            Some(assets),
            None,
            geoip,
            EventTypeMap::builtin(),
        );
        let enrichment = enricher.enrich(&alert_event());
        assert_eq!(enrichment, Enrichment::default());
    }

    #[tokio::test]
    async fn non_alert_events_are_not_counted() {
        let (assets, store, geoip) = fixtures().await;
        let enricher = Enricher::from_parts(
            Some(store.pool().clone()),
            Some(assets),
            None,
            geoip,
            EventTypeMap::builtin(),
        );
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/eve/flow.jsonl"
        ))
        .unwrap();
        let line = text.lines().find(|line| line.starts_with('{')).unwrap();
        let event = Event::parse_line(line).unwrap();
        assert_eq!(enricher.enrich(&event), Enrichment::default());
        assert_eq!(enricher.stats().alerts, 0);
    }

    #[tokio::test]
    async fn event_type_map_overrides_the_builtin_table() {
        let (assets, store, geoip) = fixtures().await;
        let enricher = Enricher::from_parts(
            Some(store.pool().clone()),
            Some(assets),
            None,
            geoip,
            EventTypeMap::builtin(),
        );
        let event = alert_event();
        assert_eq!(enricher.event_type(&event), EventType::NetworkAttack);

        sqlx::query(
            "INSERT INTO event_type_map (id, match_type, match_value, event_type, priority) \
             VALUES ('m1', 'category', 'Web Application Attack', 'exfiltration', 10)",
        )
        .execute(store.pool())
        .await
        .unwrap();
        enricher.refresh().await;
        assert_eq!(enricher.event_type(&event), EventType::Exfiltration);
    }

    #[tokio::test]
    async fn a_source_that_failed_to_load_is_retried_by_refresh() {
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        store.migrate().await.unwrap();
        let assets = AssetService::load(store.pool().clone()).await.unwrap();
        assets
            .create_asset(&NewAsset {
                name: "edge".to_owned(),
                ..NewAsset::default()
            })
            .await
            .unwrap();
        assets
            .add_network("edge", "192.0.2.0/24", None)
            .await
            .unwrap();
        rule_meta::upsert_many(
            store.pool(),
            &[RuleSid {
                signature_id: 2010935,
                rev: None,
                source: "et/open".to_owned(),
                direction: "->".to_owned(),
                signature: None,
            }],
        )
        .await
        .unwrap();
        let geoip = disabled_geoip(&store).await;

        // Start as if both loads had failed at startup.
        let enricher = Enricher::from_parts(
            Some(store.pool().clone()),
            None,
            None,
            geoip,
            EventTypeMap::builtin(),
        );
        assert_eq!(enricher.enrich(&alert_event()), Enrichment::default());

        enricher.refresh().await;

        let enrichment = enricher.enrich(&alert_event());
        assert_eq!(enrichment.src_asset, "edge");
        assert_eq!(enrichment.rule_source, "et/open");
    }

    #[test]
    fn every_event_type_name_parses() {
        for name in [
            "scan_probe",
            "network_attack",
            "brute_force",
            "malware_c2",
            "anomalous_service",
            "anomalous_traffic",
            "dns_event",
            "mining",
            "exfiltration",
            "remote_access",
            "protocol_anomaly",
            "other",
        ] {
            let parsed = parse_event_type(name).expect("known name");
            assert_eq!(parsed.as_str(), name);
        }
        assert!(parse_event_type("bogus").is_none());
    }

    #[tokio::test]
    async fn geoip_lookup_never_panics_on_any_address() {
        let (_assets, _store, geoip) = fixtures().await;
        for ip in ["127.0.0.1", "192.0.2.1", "::1", "2001:db8::1"] {
            let address: IpAddr = ip.parse().unwrap();
            assert_eq!(geoip.lookup(address), GeoInfo::default());
        }
    }
}
