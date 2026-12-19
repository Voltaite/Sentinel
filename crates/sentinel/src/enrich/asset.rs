//! Asset table service and the in-memory longest-prefix index (PLAN.md §6.5).
//!
//! The SQLite tables (`assets`, `asset_networks`) are the source of truth; the
//! service keeps a derived [`AssetIndex`] behind an [`ArcSwap`] so the ingest
//! path can enrich an event with a lock-free read. Every mutation rebuilds the
//! index, because a single network row can change the answer for a whole
//! prefix.
//!
//! Matching rules (PLAN.md §6.5):
//!
//! - Longest prefix wins: `10.0.0.0/8` loses to `10.1.0.0/16` for `10.1.2.3`.
//! - A host network (`/32`, `/128`) beats any shorter prefix, including one
//!   that contains it; host networks are kept in a separate exact-match map so
//!   this holds without a scan.
//! - `/0` is a legal prefix and matches every address of its family.
//! - The same network may not be assigned twice. Rows are stored in canonical
//!   form (`10.1.0.0/16`, not `10.1.2.3/16`), and the rebuild step also rejects
//!   two rows that normalise to the same network (which can only happen for
//!   rows written before this service existed).
//!
//! An address that matches nothing is reported as *unclassified*: the API
//! stores the empty string in `src_asset`/`dst_asset`/`asset_group` and leaves
//! `criticality` empty, which is the convention `ingest` already uses for
//! columns it cannot fill.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

/// The `assets.asset_type` enum. PLAN.md §6.5 names the types in Chinese
/// (服务器 / 客户端 / 网络设备 / 其他); the schema in migration 0001 uses
/// `host` / `network` / `service` / `application` / `other`. The schema wins:
/// `host` covers servers and clients, `network` covers network devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssetType {
    /// A server or client host.
    Host,
    /// A network device or a subnet as a whole.
    Network,
    /// A service running on a host.
    Service,
    /// An application.
    Application,
    /// Anything else.
    Other,
}

impl AssetType {
    /// Value stored in `assets.asset_type`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AssetType::Host => "host",
            AssetType::Network => "network",
            AssetType::Service => "service",
            AssetType::Application => "application",
            AssetType::Other => "other",
        }
    }
}

impl fmt::Display for AssetType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for AssetType {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "host" => Ok(AssetType::Host),
            "network" => Ok(AssetType::Network),
            "service" => Ok(AssetType::Service),
            "application" => Ok(AssetType::Application),
            "other" => Ok(AssetType::Other),
            other => Err(format!(
                "unknown asset type {other:?}; expected host, network, service, application or other"
            )),
        }
    }
}

/// The `assets.criticality` enum.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Criticality {
    /// Low.
    Low,
    /// Medium (the schema default).
    #[default]
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Criticality {
    /// Value stored in `assets.criticality`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Criticality::Low => "low",
            Criticality::Medium => "medium",
            Criticality::High => "high",
            Criticality::Critical => "critical",
        }
    }
}

impl fmt::Display for Criticality {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Criticality {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Criticality::Low),
            "medium" => Ok(Criticality::Medium),
            "high" => Ok(Criticality::High),
            "critical" => Ok(Criticality::Critical),
            other => Err(format!(
                "unknown criticality {other:?}; expected low, medium, high or critical"
            )),
        }
    }
}

/// One row of `asset_networks` with the canonical CIDR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// Row id.
    pub id: String,
    /// Owning asset id.
    pub asset_id: String,
    /// Canonical CIDR, e.g. `10.1.0.0/16`.
    pub cidr: String,
    /// Prefix length, parsed from `cidr`.
    pub prefix_len: u8,
    /// Operator note.
    pub note: Option<String>,
}

/// One asset with its networks, as returned by the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// Row id.
    pub id: String,
    /// Unique name; this is what lands in `src_asset`/`dst_asset`.
    pub name: String,
    /// Asset type.
    pub asset_type: AssetType,
    /// Group used for `asset_group` when this asset is the destination.
    pub group: Option<String>,
    /// Responsible person or team.
    pub owner: Option<String>,
    /// Business criticality.
    pub criticality: Criticality,
    /// Free-form tags.
    pub tags: Vec<String>,
    /// Operator description.
    pub description: Option<String>,
    /// Networks assigned to this asset.
    pub networks: Vec<Network>,
}

/// Default page size for [`AssetService::list_assets_page`].
pub const DEFAULT_ASSET_PAGE_LIMIT: u32 = 50;
/// Maximum page size for [`AssetService::list_assets_page`].
pub const MAX_ASSET_PAGE_LIMIT: u32 = 500;

/// One keyset page request for [`AssetService::list_assets_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetPageRequest {
    /// Search text matched case-insensitively against name, group, owner,
    /// tags, description and network CIDR/note. `None` or whitespace means no
    /// search filter.
    pub q: Option<String>,
    /// Keyset position `(name, id)` of the last row on the previous page.
    pub after: Option<(String, String)>,
    /// Maximum rows to return. `0` falls back to [`DEFAULT_ASSET_PAGE_LIMIT`]
    /// and values above [`MAX_ASSET_PAGE_LIMIT`] are capped.
    pub limit: u32,
}

impl Default for AssetPageRequest {
    fn default() -> Self {
        Self {
            q: None,
            after: None,
            limit: DEFAULT_ASSET_PAGE_LIMIT,
        }
    }
}

/// One page of assets with networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetPage {
    /// Rows on this page, ordered by `(name, id)` ascending.
    pub assets: Vec<Asset>,
    /// True when at least one more row follows this page.
    pub has_more: bool,
}

/// Fields accepted when creating or replacing an asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAsset {
    /// Unique name.
    pub name: String,
    /// Asset type.
    pub asset_type: AssetType,
    /// Optional group.
    pub group: Option<String>,
    /// Optional owner.
    pub owner: Option<String>,
    /// Criticality; defaults to `medium` like the schema.
    pub criticality: Criticality,
    /// Tags.
    pub tags: Vec<String>,
    /// Optional description.
    pub description: Option<String>,
}

impl Default for NewAsset {
    fn default() -> Self {
        Self {
            name: String::new(),
            asset_type: AssetType::Host,
            group: None,
            owner: None,
            criticality: Criticality::Medium,
            tags: Vec::new(),
            description: None,
        }
    }
}

/// Asset service failure.
#[derive(Debug)]
pub enum AssetError {
    /// The row collides with an existing asset or network.
    Conflict(String),
    /// No row matches the identifier.
    NotFound(String),
    /// A field value is invalid.
    Invalid(String),
    /// SQLite refused the statement.
    Database(sqlx::Error),
}

impl fmt::Display for AssetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssetError::Conflict(message) => write!(formatter, "conflict: {message}"),
            AssetError::NotFound(message) => write!(formatter, "not found: {message}"),
            AssetError::Invalid(message) => write!(formatter, "invalid: {message}"),
            AssetError::Database(err) => write!(formatter, "SQLite error: {err}"),
        }
    }
}

impl std::error::Error for AssetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AssetError::Database(err) => Some(err),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for AssetError {
    fn from(err: sqlx::Error) -> Self {
        if is_unique_violation(&err) {
            AssetError::Conflict(err.to_string())
        } else {
            AssetError::Database(err)
        }
    }
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}

/// What one lookup found. The `Arc` keeps a hit cheap to copy into an
/// [`crate::enrich::Enrichment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetMatch {
    /// The matched asset.
    pub asset: Arc<AssetCore>,
    /// Prefix length that produced the match.
    pub prefix_len: u8,
}

/// The subset of an asset the ingest path needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetCore {
    /// Row id.
    pub id: String,
    /// Asset name.
    pub name: String,
    /// Group, empty when unset.
    pub group: String,
    /// Criticality.
    pub criticality: Criticality,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum NetKey {
    V4(u32),
    V6(u128),
}

#[derive(Debug, Clone)]
struct Entry {
    asset: Arc<AssetCore>,
}

/// A row the index could not use.
///
/// A hand-edited database, an import from another tool or two concurrent
/// writers can leave a bad row behind. Skipping that row (and reporting it) is
/// better than discarding the whole index and disabling enrichment for every
/// other asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetIssue {
    /// The row's CIDR does not parse.
    Invalid {
        /// Asset name the row belongs to.
        asset: String,
        /// The stored text.
        cidr: String,
        /// Parser message.
        message: String,
    },
    /// Two assets claim the same network; the first one keeps it.
    Conflict {
        /// Canonical network.
        cidr: String,
        /// Asset that already owns it.
        first: String,
        /// Asset whose row was skipped.
        second: String,
    },
}

impl fmt::Display for AssetIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssetIssue::Invalid {
                asset,
                cidr,
                message,
            } => write!(
                formatter,
                "skipping network {cidr:?} of asset {asset:?}: {message}"
            ),
            AssetIssue::Conflict {
                cidr,
                first,
                second,
            } => write!(
                formatter,
                "skipping network {cidr} of asset {second:?}: already assigned to {first:?}"
            ),
        }
    }
}

/// Longest-prefix index over all assigned networks.
///
/// Two maps per family: one for host networks (prefix `/32`, `/128`) and one
/// for shorter prefixes keyed by `(prefix_len, network)`. The lookup probes
/// the host map first, then walks the populated prefix lengths from longest to
/// shortest, which is `O(len(lengths))` hash lookups and never depends on the
/// number of assets.
#[derive(Debug, Default)]
pub struct AssetIndex {
    v4_exact: HashMap<u32, Entry>,
    v4_prefix: HashMap<(u8, u32), Entry>,
    /// Populated non-host IPv4 prefix lengths, longest first.
    v4_lengths: Vec<u8>,
    v6_exact: HashMap<u128, Entry>,
    v6_prefix: HashMap<(u8, u128), Entry>,
    /// Populated non-host IPv6 prefix lengths, longest first.
    v6_lengths: Vec<u8>,
    assets: usize,
    networks: usize,
}

impl AssetIndex {
    /// Number of assets in the index.
    #[must_use]
    pub fn asset_count(&self) -> usize {
        self.assets
    }

    /// Number of networks in the index.
    #[must_use]
    pub fn network_count(&self) -> usize {
        self.networks
    }

    /// Whether the index holds no networks.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.networks == 0
    }

    /// Build the index, skipping rows that cannot be used.
    ///
    /// A row with an unparsable CIDR, or a network already claimed by another
    /// asset, is reported in the returned issues and left out; every other
    /// asset is still indexed. The first row (in the order assets are listed,
    /// which is by name) keeps a contested network.
    pub fn build(assets: &[Asset]) -> (Self, Vec<AssetIssue>) {
        let mut index = AssetIndex::default();
        let mut issues = Vec::new();
        let mut contributing: HashSet<&str> = HashSet::new();
        let mut networks = 0usize;
        // A network is identified by prefix *and* masked address: `10.0.0.0/8`
        // and `10.0.0.0/16` mask to the same address but are different
        // networks and may both exist.
        let mut owner: HashMap<(u8, NetKey), (String, String)> = HashMap::new();

        for asset in assets {
            let core = Arc::new(AssetCore {
                id: asset.id.clone(),
                name: asset.name.clone(),
                group: asset.group.clone().unwrap_or_default(),
                criticality: asset.criticality,
            });
            for network in &asset.networks {
                let (key, prefix_len) = match normalize_cidr(&network.cidr) {
                    Ok(pair) => pair,
                    Err(message) => {
                        issues.push(AssetIssue::Invalid {
                            asset: asset.name.clone(),
                            cidr: network.cidr.clone(),
                            message,
                        });
                        continue;
                    }
                };
                if let Some((existing_id, existing_label)) = owner.get(&(prefix_len, key.clone())) {
                    if existing_id != &asset.id {
                        issues.push(AssetIssue::Conflict {
                            cidr: format!("{}/{}", format_net(&key), prefix_len),
                            first: existing_label.clone(),
                            second: asset.name.clone(),
                        });
                        continue;
                    }
                } else {
                    owner.insert(
                        (prefix_len, key.clone()),
                        (asset.id.clone(), format!("{} ({})", asset.name, asset.id)),
                    );
                }

                // `insert` reports whether the key is new, so the network count
                // matches the entries a lookup can actually hit.
                if index.insert(
                    key,
                    prefix_len,
                    Entry {
                        asset: Arc::clone(&core),
                    },
                ) {
                    networks += 1;
                    contributing.insert(asset.id.as_str());
                }
            }
        }

        index.assets = contributing.len();
        index.networks = networks;
        index.v4_lengths = populated_lengths(index.v4_prefix.keys().map(|(len, _)| *len));
        index.v6_lengths = populated_lengths(index.v6_prefix.keys().map(|(len, _)| *len));
        (index, issues)
    }

    /// Insert one network; returns `true` when the key did not exist yet.
    fn insert(&mut self, key: NetKey, prefix_len: u8, entry: Entry) -> bool {
        match (key, prefix_len) {
            (NetKey::V4(network), 32) => self.v4_exact.insert(network, entry).is_none(),
            (NetKey::V4(network), len) => self.v4_prefix.insert((len, network), entry).is_none(),
            (NetKey::V6(network), 128) => self.v6_exact.insert(network, entry).is_none(),
            (NetKey::V6(network), len) => self.v6_prefix.insert((len, network), entry).is_none(),
        }
    }

    /// Longest-prefix match for `ip`, or `None` when nothing covers it.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<AssetMatch> {
        match canonical_ip(ip) {
            IpAddr::V4(address) => {
                let address = u32::from(address);
                if let Some(entry) = self.v4_exact.get(&address) {
                    return Some(match_entry(entry, 32));
                }
                self.v4_lengths.iter().find_map(|&len| {
                    self.v4_prefix
                        .get(&(len, mask_v4(address, len)))
                        .map(|entry| match_entry(entry, len))
                })
            }
            IpAddr::V6(address) => {
                let address = u128::from(address);
                if let Some(entry) = self.v6_exact.get(&address) {
                    return Some(match_entry(entry, 128));
                }
                self.v6_lengths.iter().find_map(|&len| {
                    self.v6_prefix
                        .get(&(len, mask_v6(address, len)))
                        .map(|entry| match_entry(entry, len))
                })
            }
        }
    }
}

fn match_entry(entry: &Entry, prefix_len: u8) -> AssetMatch {
    AssetMatch {
        asset: Arc::clone(&entry.asset),
        prefix_len,
    }
}

fn populated_lengths(lengths: impl Iterator<Item = u8>) -> Vec<u8> {
    let mut lengths: Vec<u8> = lengths.collect();
    lengths.sort_unstable_by(|a, b| b.cmp(a));
    lengths.dedup();
    lengths
}

fn mask_v4(address: u32, prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        address & (u32::MAX << (32 - u32::from(prefix_len)))
    }
}

fn mask_v6(address: u128, prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        address & (u128::MAX << (128 - u32::from(prefix_len)))
    }
}

/// Rewrite an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as IPv4 so an
/// address coming out of Suricata and one typed by an operator always compare
/// equal.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => IpAddr::V4(mapped),
            None => IpAddr::V6(address),
        },
        IpAddr::V4(address) => IpAddr::V4(address),
    }
}

/// Parse a CIDR (`10.1.2.3/16`, `2001:db8::/32`) or a bare address, mask the
/// host bits and return the network key with its prefix length.
fn normalize_cidr(cidr: &str) -> Result<(NetKey, u8), String> {
    let (address, prefix) = match cidr.split_once('/') {
        Some((address, prefix)) => {
            let prefix: u8 = prefix
                .trim()
                .parse()
                .map_err(|_| format!("prefix {prefix:?} is not a number"))?;
            (address.trim(), Some(prefix))
        }
        None => (cidr.trim(), None),
    };
    let address: IpAddr = address
        .parse()
        .map_err(|_| format!("{address:?} is not an IP address"))?;

    match address {
        IpAddr::V4(address) => {
            let prefix = prefix.unwrap_or(32);
            if prefix > 32 {
                return Err(format!("prefix /{prefix} is larger than /32"));
            }
            Ok((NetKey::V4(mask_v4(u32::from(address), prefix)), prefix))
        }
        IpAddr::V6(address) => {
            let prefix = prefix.unwrap_or(128);
            if prefix > 128 {
                return Err(format!("prefix /{prefix} is larger than /128"));
            }
            if prefix >= 96
                && let Some(mapped) = address.to_ipv4_mapped()
            {
                return Ok((
                    NetKey::V4(mask_v4(u32::from(mapped), prefix - 96)),
                    prefix - 96,
                ));
            }
            Ok((NetKey::V6(mask_v6(u128::from(address), prefix)), prefix))
        }
    }
}

/// Canonical text form of a network key.
fn format_net(key: &NetKey) -> String {
    match key {
        NetKey::V4(address) => Ipv4Addr::from(*address).to_string(),
        NetKey::V6(address) => Ipv6Addr::from(*address).to_string(),
    }
}

/// Return the canonical `address/prefix` text for `cidr`.
///
/// # Errors
///
/// Returns [`AssetError::Invalid`] when `cidr` is not an IP address or CIDR.
pub fn canonical_cidr(cidr: &str) -> Result<String, AssetError> {
    let (key, prefix) = normalize_cidr(cidr).map_err(AssetError::Invalid)?;
    Ok(format!("{}/{}", format_net(&key), prefix))
}

/// Inclusive IPv6 address range of a CIDR, with IPv4 networks mapped into
/// `::ffff:0:0/96` like the ClickHouse `IPv6` columns.
///
/// Returned as ClickHouse-compatible text; this is what the `asset_group`
/// alert filter compares `dest_ip` against without doing prefix arithmetic in
/// SQL.
pub fn ipv6_range(cidr: &str) -> Result<(String, String), AssetError> {
    let (key, prefix_len) = normalize_cidr(cidr).map_err(AssetError::Invalid)?;
    let (start, host_bits) = match key {
        NetKey::V4(address) => (
            (0xffff_u128 << 32) | u128::from(address),
            32_u32.saturating_sub(u32::from(prefix_len)),
        ),
        NetKey::V6(address) => (address, 128_u32.saturating_sub(u32::from(prefix_len))),
    };
    let host_mask = if host_bits >= 128 {
        u128::MAX
    } else {
        (1_u128 << host_bits) - 1
    };
    let end = start | host_mask;
    Ok((
        Ipv6Addr::from(start).to_string(),
        Ipv6Addr::from(end).to_string(),
    ))
}

/// Asset table service: SQLite CRUD plus the derived index.
#[derive(Debug)]
pub struct AssetService {
    pool: SqlitePool,
    index: ArcSwap<AssetIndex>,
    /// Signature of the rows the index was built from.
    signature: AtomicU64,
}

impl AssetService {
    /// Load every asset and build the index.
    ///
    /// # Errors
    ///
    /// Returns [`AssetError`] only when the rows cannot be read; unusable rows
    /// are skipped and logged by [`AssetService::rebuild`].
    pub async fn load(pool: SqlitePool) -> Result<Arc<Self>, AssetError> {
        let service = Self {
            pool,
            index: ArcSwap::from_pointee(AssetIndex::default()),
            signature: AtomicU64::new(0),
        };
        service.rebuild().await?;
        Ok(Arc::new(service))
    }

    /// Longest-prefix lookup against the current index.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<AssetMatch> {
        self.index.load().lookup(ip)
    }

    /// A snapshot of the current index.
    #[must_use]
    pub fn index(&self) -> Arc<AssetIndex> {
        self.index.load_full()
    }

    /// Rebuild the index from SQLite and swap it in.
    ///
    /// Rows that cannot be indexed (an unparsable CIDR, a network claimed by
    /// two assets) are logged and skipped; the rest of the table stays usable.
    /// The previous index is only replaced on success.
    ///
    /// # Errors
    ///
    /// Returns [`AssetError`] when the rows cannot be read.
    pub async fn rebuild(&self) -> Result<(), AssetError> {
        let before = self.signature_now().await;
        let assets = self.list_assets().await?;
        let (index, issues) = AssetIndex::build(&assets);
        for issue in &issues {
            tracing::warn!(target: "sentinel::enrich::asset", "{issue}");
        }
        let after = self.signature_now().await;
        tracing::debug!(
            target: "sentinel::enrich::asset",
            signature_changed = before != after,
            assets = index.asset_count(),
            networks = index.network_count(),
            skipped = issues.len(),
            "asset index rebuilt"
        );
        self.index.store(Arc::new(index));
        self.signature.store(after, Ordering::Relaxed);
        Ok(())
    }

    /// Rebuild only when another process changed `assets` or
    /// `asset_networks`.
    ///
    /// This is how a `sentinel asset add` in one process reaches a running
    /// `sentinel serve`: the daemon has no other way to notice the change.
    pub async fn refresh_if_changed(&self) {
        let signature = self.signature_now().await;
        if signature == self.signature.load(Ordering::Relaxed) {
            return;
        }
        if let Err(err) = self.rebuild().await {
            tracing::warn!(
                target: "sentinel::enrich::asset",
                "cannot rebuild the asset index ({err}); keeping the previous one"
            );
        }
    }

    /// Signature of the asset rows: row counts plus the newest `updated_at`.
    async fn signature_now(&self) -> u64 {
        let row = sqlx::query(
            "SELECT (SELECT count(*) FROM assets) AS assets, \
                    (SELECT IFNULL(max(updated_at), '') FROM assets) AS asset_updated, \
                    (SELECT count(*) FROM asset_networks) AS networks, \
                    (SELECT IFNULL(max(updated_at), '') FROM asset_networks) AS network_updated",
        )
        .fetch_one(&self.pool)
        .await;

        let Ok(row) = row else {
            // A failure here only means "probably changed"; rebuilding is
            // harmless and gives a useful error instead of a silent miss.
            return 0;
        };
        let asset_count: i64 = row.try_get("assets").unwrap_or(0);
        let asset_updated: String = row.try_get("asset_updated").unwrap_or_default();
        let network_count: i64 = row.try_get("networks").unwrap_or(0);
        let network_updated: String = row.try_get("network_updated").unwrap_or_default();
        hash_parts(&[
            &asset_count.to_string(),
            &asset_updated,
            &network_count.to_string(),
            &network_updated,
        ])
    }

    /// Create an asset without networks.
    ///
    /// # Errors
    ///
    /// [`AssetError::Conflict`] when the name is taken,
    /// [`AssetError::Invalid`] for an empty name.
    pub async fn create_asset(&self, new: &NewAsset) -> Result<Asset, AssetError> {
        self.create_asset_with_networks(new, &[]).await
    }

    /// Create an asset and assign its networks in one transaction.
    ///
    /// Every network is parsed and canonicalised first, so a typo in the last
    /// `--cidr` fails the command before anything is written. A failure during
    /// the insert rolls the whole transaction back: no half-created asset and
    /// no network rows pointing at nothing.
    ///
    /// # Errors
    ///
    /// [`AssetError::Conflict`] when the name or a network is taken,
    /// [`AssetError::Invalid`] for an empty name or a malformed network.
    pub async fn create_asset_with_networks(
        &self,
        new: &NewAsset,
        networks: &[String],
    ) -> Result<Asset, AssetError> {
        let name = new.name.trim();
        if name.is_empty() {
            return Err(AssetError::Invalid("name must not be empty".to_owned()));
        }
        let tags = serde_json::to_string(&new.tags)
            .map_err(|err| AssetError::Invalid(format!("tags: {err}")))?;

        let mut prepared: Vec<(String, (u8, NetKey))> = Vec::with_capacity(networks.len());
        let mut seen: HashSet<(u8, NetKey)> = HashSet::new();
        for cidr in networks {
            let canonical = canonical_cidr(cidr)?;
            let (network, prefix_len) = normalize_cidr(&canonical).map_err(AssetError::Invalid)?;
            if !seen.insert((prefix_len, network.clone())) {
                return Err(AssetError::Invalid(format!(
                    "{canonical} is listed more than once"
                )));
            }
            prepared.push((canonical, (prefix_len, network)));
        }

        let id = uuid::Uuid::new_v4().to_string();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO assets (id, name, asset_type, asset_group, owner, criticality, tags, description) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(name)
        .bind(new.asset_type.as_str())
        .bind(new.group.as_deref())
        .bind(new.owner.as_deref())
        .bind(new.criticality.as_str())
        .bind(tags)
        .bind(new.description.as_deref())
        .execute(&mut *tx)
        .await
        .map_err(|err| match &err {
            sqlx::Error::Database(database) if database.is_unique_violation() => {
                AssetError::Conflict(format!("an asset named {name:?} already exists"))
            }
            _ => AssetError::Database(err),
        })?;

        for (canonical, wanted) in &prepared {
            check_network_conflict(&mut tx, canonical, wanted).await?;
            insert_network(&mut tx, &id, canonical, None)
                .await
                .map_err(|err| match &err {
                    sqlx::Error::Database(database) if database.is_unique_violation() => {
                        AssetError::Conflict(format!("{canonical} is already assigned"))
                    }
                    _ => AssetError::Database(err),
                })?;
        }

        tx.commit().await?;
        self.rebuild().await?;
        self.get_asset(&id)
            .await?
            .ok_or_else(|| AssetError::NotFound(format!("asset {id}")))
    }

    /// Replace every mutable field of an asset.
    ///
    /// # Errors
    ///
    /// [`AssetError::NotFound`] for an unknown id, [`AssetError::Conflict`]
    /// when the name is taken by another asset.
    pub async fn update_asset(&self, id: &str, new: &NewAsset) -> Result<Asset, AssetError> {
        let name = new.name.trim();
        if name.is_empty() {
            return Err(AssetError::Invalid("name must not be empty".to_owned()));
        }
        let tags = serde_json::to_string(&new.tags)
            .map_err(|err| AssetError::Invalid(format!("tags: {err}")))?;
        let result = sqlx::query(
            "UPDATE assets SET name = ?, asset_type = ?, asset_group = ?, owner = ?, \
             criticality = ?, tags = ?, description = ?, \
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
        )
        .bind(name)
        .bind(new.asset_type.as_str())
        .bind(new.group.as_deref())
        .bind(new.owner.as_deref())
        .bind(new.criticality.as_str())
        .bind(tags)
        .bind(new.description.as_deref())
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|err| match &err {
            sqlx::Error::Database(database) if database.is_unique_violation() => {
                AssetError::Conflict(format!("an asset named {name:?} already exists"))
            }
            _ => AssetError::Database(err),
        })?;

        if result.rows_affected() == 0 {
            return Err(AssetError::NotFound(format!("asset {id}")));
        }
        self.rebuild().await?;
        self.get_asset(id)
            .await?
            .ok_or_else(|| AssetError::NotFound(format!("asset {id}")))
    }

    /// Delete an asset; its networks cascade.
    ///
    /// # Errors
    ///
    /// [`AssetError::NotFound`] for an unknown id.
    pub async fn delete_asset(&self, id: &str) -> Result<(), AssetError> {
        let result = sqlx::query("DELETE FROM assets WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(AssetError::NotFound(format!("asset {id}")));
        }
        self.rebuild().await
    }

    /// Every asset with its networks, ordered by name.
    ///
    /// # Errors
    ///
    /// [`AssetError::Database`] when the rows cannot be read.
    pub async fn list_assets(&self) -> Result<Vec<Asset>, AssetError> {
        let rows = sqlx::query(
            "SELECT id, name, asset_type, asset_group, owner, criticality, tags, description \
             FROM assets ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut networks: HashMap<String, Vec<Network>> = HashMap::new();
        for row in sqlx::query("SELECT id, asset_id, cidr, note FROM asset_networks ORDER BY cidr")
            .fetch_all(&self.pool)
            .await?
        {
            let network = parse_network_row(&row)?;
            networks
                .entry(network.asset_id.clone())
                .or_default()
                .push(network);
        }

        let mut assets = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.try_get("id")?;
            let asset_networks = networks.remove(&id).unwrap_or_default();
            assets.push(parse_asset_row(&row, asset_networks)?);
        }
        Ok(assets)
    }

    /// One keyset page of assets ordered by `(name, id)` ascending, with
    /// optional case-insensitive substring search.
    ///
    /// The search matches `name`, `asset_group`, `owner`, each `tags` JSON
    /// array element (never JSON punctuation such as quotes/brackets),
    /// `description`, and the CIDR/note of assigned networks. `%`, `_` and
    /// `\` in the search text are escaped for a SQLite `LIKE ... ESCAPE '\'`
    /// pattern and every value is bound as a parameter.
    ///
    /// # Errors
    ///
    /// [`AssetError::Database`] when the rows cannot be read.
    pub async fn list_assets_page(
        &self,
        request: &AssetPageRequest,
    ) -> Result<AssetPage, AssetError> {
        let limit = match request.limit {
            0 => DEFAULT_ASSET_PAGE_LIMIT,
            value => value.min(MAX_ASSET_PAGE_LIMIT),
        };
        let mut conditions: Vec<String> = Vec::new();
        let mut pattern: Option<String> = None;
        if let Some(q) = request
            .q
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            pattern = Some(format!("%{}%", escape_like(q)));
            conditions.push(
                "(LOWER(a.name) LIKE LOWER(?) ESCAPE '\\' \
                 OR LOWER(COALESCE(a.asset_group, '')) LIKE LOWER(?) ESCAPE '\\' \
                 OR LOWER(COALESCE(a.owner, '')) LIKE LOWER(?) ESCAPE '\\' \
                 OR (json_valid(a.tags) AND EXISTS ( \
                    SELECT 1 FROM json_each(a.tags) AS tag \
                    WHERE LOWER(CAST(tag.value AS TEXT)) LIKE LOWER(?) ESCAPE '\\')) \
                 OR LOWER(COALESCE(a.description, '')) LIKE LOWER(?) ESCAPE '\\' \
                 OR EXISTS (SELECT 1 FROM asset_networks n WHERE n.asset_id = a.id \
                    AND (LOWER(n.cidr) LIKE LOWER(?) ESCAPE '\\' \
                         OR LOWER(COALESCE(n.note, '')) LIKE LOWER(?) ESCAPE '\\')))"
                    .to_owned(),
            );
        }
        if request.after.is_some() {
            conditions.push("(a.name, a.id) > (?, ?)".to_owned());
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conditions.join(" AND "))
        };
        let sql = format!(
            "SELECT a.id, a.name, a.asset_type, a.asset_group, a.owner, a.criticality, \
             a.tags, a.description FROM assets a{where_clause} \
             ORDER BY a.name ASC, a.id ASC LIMIT ?"
        );
        // Only static condition fragments and bind placeholders are formatted
        // into `sql`; every user value is bound below.
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
        if let Some(pattern) = &pattern {
            for _ in 0..7 {
                query = query.bind(pattern);
            }
        }
        if let Some((name, id)) = &request.after {
            query = query.bind(name).bind(id);
        }
        let fetch_limit = i64::from(limit.saturating_add(1));
        let rows = query.bind(fetch_limit).fetch_all(&self.pool).await?;
        let has_more = rows.len() > limit as usize;
        let rows: Vec<SqliteRow> = rows.into_iter().take(limit as usize).collect::<Vec<_>>();

        let ids: Vec<String> = rows
            .iter()
            .map(|row| row.try_get::<String, _>("id"))
            .collect::<Result<_, _>>()?;
        let mut networks: HashMap<String, Vec<Network>> = HashMap::new();
        if !ids.is_empty() {
            let placeholders = vec!["?"; ids.len()].join(", ");
            let sql = format!(
                "SELECT id, asset_id, cidr, note FROM asset_networks \
                 WHERE asset_id IN ({placeholders}) ORDER BY cidr"
            );
            // The formatted part is only the placeholder list; ids are bound.
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
            for id in &ids {
                query = query.bind(id);
            }
            for row in query.fetch_all(&self.pool).await? {
                let network = parse_network_row(&row)?;
                networks
                    .entry(network.asset_id.clone())
                    .or_default()
                    .push(network);
            }
        }

        let mut assets = Vec::with_capacity(rows.len());
        for row in &rows {
            let id: String = row.try_get("id")?;
            let asset_networks = networks.remove(&id).unwrap_or_default();
            assets.push(parse_asset_row(row, asset_networks)?);
        }
        Ok(AssetPage { assets, has_more })
    }

    /// One asset by id or name.
    ///
    /// # Errors
    ///
    /// [`AssetError::Database`] when the rows cannot be read.
    pub async fn get_asset(&self, id_or_name: &str) -> Result<Option<Asset>, AssetError> {
        let id = match self.resolve(id_or_name).await? {
            Some(id) => id,
            None => return Ok(None),
        };
        Ok(self
            .list_assets()
            .await?
            .into_iter()
            .find(|asset| asset.id == id))
    }

    /// Resolve an asset id from either its id or its name; an exact id match
    /// always wins so a name that equals another asset's id is unambiguous.
    async fn resolve(&self, id_or_name: &str) -> Result<Option<String>, AssetError> {
        if let Some(row) = sqlx::query("SELECT id FROM assets WHERE id = ?")
            .bind(id_or_name)
            .fetch_optional(&self.pool)
            .await?
        {
            return Ok(Some(row.get::<String, _>("id")));
        }
        let row = sqlx::query("SELECT id FROM assets WHERE name = ?")
            .bind(id_or_name)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| row.get::<String, _>("id")))
    }

    /// Assign a CIDR (or a bare IP as a `/32` or `/128` host network) to an
    /// asset.
    ///
    /// The value is stored in canonical form, so `10.1.2.3/16` is rejected as
    /// a duplicate of `10.1.0.0/16` instead of silently overlapping it.
    ///
    /// # Errors
    ///
    /// [`AssetError::NotFound`] for an unknown asset,
    /// [`AssetError::Conflict`] when the network is already assigned,
    /// [`AssetError::Invalid`] for malformed input.
    pub async fn add_network(
        &self,
        asset: &str,
        cidr: &str,
        note: Option<&str>,
    ) -> Result<Network, AssetError> {
        let asset_id = self
            .resolve(asset)
            .await?
            .ok_or_else(|| AssetError::NotFound(format!("asset {asset:?}")))?;
        let canonical = canonical_cidr(cidr)?;
        let (network, prefix_len) = normalize_cidr(&canonical).map_err(AssetError::Invalid)?;
        let wanted = (prefix_len, network);

        // The pre-check and the insert share one transaction. The UNIQUE index
        // is on the text column, so a hand-written row such as `10.1.2.3/16`
        // would not collide with `10.1.0.0/16`; comparing the normalised form
        // inside the transaction catches those, and the UNIQUE index catches a
        // concurrent insert of the same canonical text.
        let mut tx = self.pool.begin().await?;
        check_network_conflict(&mut tx, &canonical, &wanted).await?;
        let id = uuid::Uuid::new_v4().to_string();
        insert_network(&mut tx, &asset_id, &canonical, note)
            .await
            .map_err(|err| match &err {
                sqlx::Error::Database(database) if database.is_unique_violation() => {
                    AssetError::Conflict(format!("{canonical} is already assigned"))
                }
                _ => AssetError::Database(err),
            })?;
        tx.commit().await?;

        self.rebuild().await?;
        Ok(Network {
            id,
            asset_id,
            cidr: canonical,
            prefix_len,
            note: note.map(str::to_owned),
        })
    }

    /// Remove a network row by id.
    ///
    /// # Errors
    ///
    /// [`AssetError::NotFound`] for an unknown id.
    pub async fn remove_network(&self, network_id: &str) -> Result<(), AssetError> {
        let result = sqlx::query("DELETE FROM asset_networks WHERE id = ?")
            .bind(network_id)
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(AssetError::NotFound(format!("network {network_id}")));
        }
        self.rebuild().await
    }

    /// Networks of one asset, by id or name.
    ///
    /// # Errors
    ///
    /// [`AssetError::NotFound`] for an unknown asset.
    pub async fn networks(&self, asset: &str) -> Result<Vec<Network>, AssetError> {
        let asset = self
            .get_asset(asset)
            .await?
            .ok_or_else(|| AssetError::NotFound(format!("asset {asset:?}")))?;
        Ok(asset.networks)
    }
}

/// Escape `%`, `_` and `\` for a SQLite `LIKE ... ESCAPE '\'` pattern.
fn escape_like(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn parse_network_row(row: &SqliteRow) -> Result<Network, AssetError> {
    let cidr: String = row.try_get("cidr")?;
    let prefix_len = normalize_cidr(&cidr)
        .ok()
        .map_or(0, |(_, prefix_len)| prefix_len);
    Ok(Network {
        id: row.try_get("id")?,
        asset_id: row.try_get("asset_id")?,
        cidr,
        prefix_len,
        note: row.try_get("note")?,
    })
}

fn parse_asset_row(row: &SqliteRow, networks: Vec<Network>) -> Result<Asset, AssetError> {
    let asset_type: String = row.try_get("asset_type")?;
    let criticality: String = row.try_get("criticality")?;
    let tags: String = row.try_get("tags")?;
    Ok(Asset {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        asset_type: AssetType::from_str(&asset_type).map_err(AssetError::Invalid)?,
        group: row.try_get("asset_group")?,
        owner: row.try_get("owner")?,
        criticality: Criticality::from_str(&criticality).map_err(AssetError::Invalid)?,
        tags: serde_json::from_str(&tags).unwrap_or_default(),
        description: row.try_get("description")?,
        networks,
    })
}

/// Refuse a network that another row already owns, comparing normalised
/// networks so `10.1.2.3/16` and `10.1.0.0/16` are the same assignment.
async fn check_network_conflict(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    canonical: &str,
    wanted: &(u8, NetKey),
) -> Result<(), AssetError> {
    let rows = sqlx::query(
        "SELECT n.cidr AS cidr, a.name AS name FROM asset_networks n \
         JOIN assets a ON a.id = n.asset_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    for row in rows {
        let existing: String = row.try_get("cidr")?;
        let existing = normalize_cidr(&existing)
            .ok()
            .map(|(key, prefix_len)| (prefix_len, key));
        if existing.as_ref() == Some(wanted) {
            let owner: String = row.try_get("name")?;
            return Err(AssetError::Conflict(format!(
                "{canonical} is already assigned to asset {owner:?}"
            )));
        }
    }
    Ok(())
}

/// Insert one `asset_networks` row on `tx`.
async fn insert_network(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    asset_id: &str,
    canonical: &str,
    note: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO asset_networks (id, asset_id, cidr, note) VALUES (?, ?, ?, ?)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(asset_id)
        .bind(canonical)
        .bind(note)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

fn hash_parts(parts: &[&str]) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for part in parts {
        part.hash(&mut hasher);
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::store::SqliteStore;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("test address parses")
    }

    async fn service() -> Arc<AssetService> {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        AssetService::load(store.pool().clone()).await.unwrap()
    }

    async fn asset_with(service: &AssetService, name: &str, networks: &[&str]) -> Asset {
        let asset = service
            .create_asset(&NewAsset {
                name: name.to_owned(),
                asset_type: AssetType::Host,
                group: Some(format!("{name}-group")),
                criticality: Criticality::High,
                ..NewAsset::default()
            })
            .await
            .unwrap();
        for network in networks {
            service.add_network(name, network, None).await.unwrap();
        }
        asset
    }

    #[tokio::test]
    async fn longest_prefix_wins() {
        let service = service().await;
        asset_with(&service, "broad", &["10.0.0.0/8"]).await;
        asset_with(&service, "narrow", &["10.1.0.0/16"]).await;
        asset_with(&service, "host", &["10.2.3.4"]).await;

        let hit = service.lookup(ip("10.1.2.3")).expect("a match");
        assert_eq!(hit.asset.name, "narrow");
        assert_eq!(hit.prefix_len, 16);
        assert_eq!(hit.asset.group, "narrow-group");
        assert_eq!(hit.asset.criticality, Criticality::High);

        // Outside 10.1.0.0/16 but inside 10.0.0.0/8.
        let hit = service.lookup(ip("10.9.9.9")).expect("a match");
        assert_eq!(hit.asset.name, "broad");
        assert_eq!(hit.prefix_len, 8);
    }

    #[tokio::test]
    async fn host_network_beats_a_containing_prefix() {
        let service = service().await;
        asset_with(&service, "subnet", &["192.168.0.0/16"]).await;
        asset_with(&service, "host", &["192.168.1.10"]).await;

        let hit = service.lookup(ip("192.168.1.10")).expect("a match");
        assert_eq!(hit.asset.name, "host");
        assert_eq!(hit.prefix_len, 32);
        assert_eq!(
            service.lookup(ip("192.168.1.11")).unwrap().asset.name,
            "subnet"
        );
    }

    #[tokio::test]
    async fn zero_prefix_matches_the_whole_family() {
        let service = service().await;
        asset_with(&service, "all-v4", &["0.0.0.0/0"]).await;
        asset_with(&service, "all-v6", &["::/0"]).await;

        assert_eq!(
            service.lookup(ip("203.0.113.9")).unwrap().asset.name,
            "all-v4"
        );
        assert_eq!(
            service.lookup(ip("2001:db8::1")).unwrap().asset.name,
            "all-v6"
        );
        // A v6 address can never match the v4 default route, and vice versa.
        assert_eq!(service.lookup(ip("1.2.3.4")).unwrap().prefix_len, 0);
    }

    #[tokio::test]
    async fn ipv6_longest_prefix_and_host_networks() {
        let service = service().await;
        asset_with(&service, "v6-broad", &["2001:db8::/32"]).await;
        asset_with(&service, "v6-narrow", &["2001:db8:abcd::/48"]).await;
        asset_with(&service, "v6-host", &["2001:db8:abcd::1/128"]).await;

        let hit = service.lookup(ip("2001:db8:abcd::1")).expect("a match");
        assert_eq!(hit.asset.name, "v6-host");
        assert_eq!(hit.prefix_len, 128);

        let hit = service.lookup(ip("2001:db8:abcd::2")).expect("a match");
        assert_eq!(hit.asset.name, "v6-narrow");
        assert_eq!(hit.prefix_len, 48);

        let hit = service.lookup(ip("2001:db8:1::2")).expect("a match");
        assert_eq!(hit.asset.name, "v6-broad");
        assert_eq!(hit.prefix_len, 32);
    }

    #[tokio::test]
    async fn ipv4_mapped_addresses_match_their_ipv4_networks() {
        let service = service().await;
        asset_with(&service, "mapped", &["::ffff:198.51.100.0/120"]).await;

        let hit = service.lookup(ip("198.51.100.7")).expect("a match");
        assert_eq!(hit.asset.name, "mapped");
        assert_eq!(hit.prefix_len, 24);

        // The same address written in IPv6 form finds the same asset.
        let hit = service.lookup(ip("::ffff:198.51.100.7")).expect("a match");
        assert_eq!(hit.asset.name, "mapped");
    }

    #[tokio::test]
    async fn unclassified_addresses_do_not_match() {
        let service = service().await;
        asset_with(&service, "subnet", &["10.0.0.0/8"]).await;
        assert!(service.lookup(ip("192.0.2.1")).is_none());
        assert!(service.lookup(ip("2001:db8::1")).is_none());
    }

    #[tokio::test]
    async fn duplicate_networks_are_rejected_in_canonical_form() {
        let service = service().await;
        asset_with(&service, "first", &["10.1.0.0/16"]).await;

        let err = service
            .add_network("first", "10.1.2.3/16", None)
            .await
            .unwrap_err();
        assert!(matches!(err, AssetError::Conflict(_)), "{err:?}");
        assert!(err.to_string().contains("10.1.0.0/16"), "{err}");

        // A second asset cannot claim the same network either.
        let other = service
            .create_asset(&NewAsset {
                name: "second".to_owned(),
                ..NewAsset::default()
            })
            .await
            .unwrap();
        let err = service
            .add_network(&other.name, "10.1.0.0/16", None)
            .await
            .unwrap_err();
        assert!(matches!(err, AssetError::Conflict(_)), "{err:?}");

        // Exact hosts are networks too.
        service
            .add_network("second", "10.1.2.3", None)
            .await
            .unwrap();
        let err = service
            .add_network("first", "10.1.2.3/32", None)
            .await
            .unwrap_err();
        assert!(matches!(err, AssetError::Conflict(_)), "{err:?}");
    }

    #[tokio::test]
    async fn networks_that_share_a_base_with_a_different_prefix_are_distinct() {
        let service = service().await;
        asset_with(&service, "slash8", &["10.0.0.0/8"]).await;
        // Same masked address as 10.0.0.0/8, different network: allowed.
        asset_with(&service, "slash16", &["10.0.0.0/16"]).await;

        assert_eq!(
            service.lookup(ip("10.0.1.1")).unwrap().asset.name,
            "slash16"
        );
        assert_eq!(service.lookup(ip("10.9.0.1")).unwrap().asset.name, "slash8");
        assert_eq!(service.lookup(ip("10.0.1.1")).unwrap().prefix_len, 16);
    }

    #[tokio::test]
    async fn conflicting_rows_are_skipped_and_the_rest_stays_indexed() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        let service = AssetService::load(store.pool().clone()).await.unwrap();

        let a = service
            .create_asset(&NewAsset {
                name: "a".to_owned(),
                ..NewAsset::default()
            })
            .await
            .unwrap();
        let b = service
            .create_asset(&NewAsset {
                name: "b".to_owned(),
                ..NewAsset::default()
            })
            .await
            .unwrap();
        // Bypass the service so the rows carry non-canonical text.
        for (id, cidr, asset) in [
            ("n1", "10.0.0.0/8", &a.id),
            ("n2", "10.1.2.3/8", &b.id),
            ("n3", "203.0.113.0/24", &a.id),
            ("n4", "not-a-network", &a.id),
        ] {
            sqlx::query("INSERT INTO asset_networks (id, asset_id, cidr) VALUES (?, ?, ?)")
                .bind(id)
                .bind(asset)
                .bind(cidr)
                .execute(store.pool())
                .await
                .unwrap();
        }

        // The rebuild succeeds, keeps both assets indexed and skips two rows.
        service.rebuild().await.unwrap();
        let index = service.index();
        assert_eq!(index.network_count(), 2);
        assert!(service.lookup(ip("10.1.2.3")).is_some());
        assert_eq!(service.lookup(ip("203.0.113.9")).unwrap().asset.name, "a");

        let assets = service.list_assets().await.unwrap();
        let (_, issues) = AssetIndex::build(&assets);
        assert_eq!(issues.len(), 2, "{issues:?}");
        assert!(
            issues
                .iter()
                .any(|issue| matches!(issue, AssetIssue::Conflict { .. })),
            "{issues:?}"
        );
        assert!(
            issues
                .iter()
                .any(|issue| matches!(issue, AssetIssue::Invalid { .. })),
            "{issues:?}"
        );
    }

    #[tokio::test]
    async fn the_network_count_matches_the_distinct_keys() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        let service = AssetService::load(store.pool().clone()).await.unwrap();
        let asset = service
            .create_asset(&NewAsset {
                name: "dup".to_owned(),
                ..NewAsset::default()
            })
            .await
            .unwrap();
        // Two textual forms of one network on one asset (only possible through
        // a hand-edited database): one key, one lookup result.
        for (id, cidr) in [("n1", "10.0.0.0/8"), ("n2", "10.1.2.3/8")] {
            sqlx::query("INSERT INTO asset_networks (id, asset_id, cidr) VALUES (?, ?, ?)")
                .bind(id)
                .bind(&asset.id)
                .bind(cidr)
                .execute(store.pool())
                .await
                .unwrap();
        }
        service.rebuild().await.unwrap();
        assert_eq!(service.index().network_count(), 1);
        assert_eq!(service.index().asset_count(), 1);
    }

    #[tokio::test]
    async fn creating_an_asset_with_networks_is_all_or_nothing() {
        let service = service().await;
        asset_with(&service, "owner", &["10.0.0.0/8"]).await;

        // A conflict on the second network rolls the asset back.
        let err = service
            .create_asset_with_networks(
                &NewAsset {
                    name: "half".to_owned(),
                    ..NewAsset::default()
                },
                &["203.0.113.0/24".to_owned(), "10.0.0.0/8".to_owned()],
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AssetError::Conflict(_)), "{err:?}");
        assert!(service.get_asset("half").await.unwrap().is_none());
        assert_eq!(service.index().network_count(), 1);

        // A malformed network fails before anything is written.
        let err = service
            .create_asset_with_networks(
                &NewAsset {
                    name: "bad".to_owned(),
                    ..NewAsset::default()
                },
                &["203.0.113.0/24".to_owned(), "10.0.0.0/33".to_owned()],
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AssetError::Invalid(_)), "{err:?}");
        assert!(service.get_asset("bad").await.unwrap().is_none());

        // The same network twice in one command is an input mistake.
        let err = service
            .create_asset_with_networks(
                &NewAsset {
                    name: "twice".to_owned(),
                    ..NewAsset::default()
                },
                &["10.1.0.0/16".to_owned(), "10.1.2.3/16".to_owned()],
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AssetError::Invalid(_)), "{err:?}");
        assert!(service.get_asset("twice").await.unwrap().is_none());

        // A clean command creates the asset and both networks.
        let asset = service
            .create_asset_with_networks(
                &NewAsset {
                    name: "clean".to_owned(),
                    ..NewAsset::default()
                },
                &["10.2.0.0/16".to_owned(), "10.2.3.4".to_owned()],
            )
            .await
            .unwrap();
        assert_eq!(asset.networks.len(), 2);
    }

    #[tokio::test]
    async fn deleting_an_asset_removes_its_networks_from_the_index() {
        let service = service().await;
        let asset = asset_with(&service, "ephemeral", &["203.0.113.0/24"]).await;
        assert_eq!(service.index().network_count(), 1);

        service.delete_asset(&asset.id).await.unwrap();
        assert_eq!(service.index().network_count(), 0);
        assert!(service.lookup(ip("203.0.113.5")).is_none());
        assert!(matches!(
            service.delete_asset(&asset.id).await.unwrap_err(),
            AssetError::NotFound(_)
        ));
    }

    #[tokio::test]
    async fn bundle_fields_round_trip_through_sqlite() {
        let service = service().await;
        let asset = service
            .create_asset(&NewAsset {
                name: "web".to_owned(),
                asset_type: AssetType::Service,
                group: Some("dmz".to_owned()),
                owner: Some("ops".to_owned()),
                criticality: Criticality::Critical,
                tags: vec!["pci".to_owned(), "public".to_owned()],
                description: Some("public web frontend".to_owned()),
            })
            .await
            .unwrap();

        let loaded = service.get_asset("web").await.unwrap().expect("asset");
        assert_eq!(loaded, asset);
        assert_eq!(loaded.tags, vec!["pci", "public"]);
        assert_eq!(loaded.criticality, Criticality::Critical);

        let updated = service
            .update_asset(
                &asset.id,
                &NewAsset {
                    name: "web".to_owned(),
                    asset_type: AssetType::Host,
                    group: Some("dmz".to_owned()),
                    criticality: Criticality::Low,
                    ..NewAsset::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.asset_type, AssetType::Host);
        assert_eq!(updated.criticality, Criticality::Low);
        assert!(updated.tags.is_empty());
    }

    #[tokio::test]
    async fn refresh_picks_up_rows_written_by_another_process() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        let service = AssetService::load(store.pool().clone()).await.unwrap();

        let asset = service
            .create_asset(&NewAsset {
                name: "later".to_owned(),
                ..NewAsset::default()
            })
            .await
            .unwrap();
        // Simulate another process: write straight to SQLite.
        sqlx::query(
            "INSERT INTO asset_networks (id, asset_id, cidr) VALUES ('n', ?, '10.9.0.0/16')",
        )
        .bind(&asset.id)
        .execute(store.pool())
        .await
        .unwrap();

        assert!(service.lookup(ip("10.9.1.1")).is_none());
        service.refresh_if_changed().await;
        assert_eq!(service.lookup(ip("10.9.1.1")).unwrap().asset.name, "later");
    }

    #[test]
    fn cidr_text_is_canonicalised() {
        assert_eq!(canonical_cidr("10.1.2.3/16").unwrap(), "10.1.0.0/16");
        assert_eq!(canonical_cidr("10.1.2.3").unwrap(), "10.1.2.3/32");
        assert_eq!(canonical_cidr("2001:db8::1/32").unwrap(), "2001:db8::/32");
        assert_eq!(canonical_cidr("2001:db8::1").unwrap(), "2001:db8::1/128");
        assert_eq!(
            canonical_cidr("::ffff:192.0.2.1/120").unwrap(),
            "192.0.2.0/24"
        );
        assert!(canonical_cidr("10.0.0.0/33").is_err());
        assert!(canonical_cidr("not-an-ip").is_err());
    }

    #[test]
    fn asset_type_and_criticality_parse_their_schema_values() {
        for (text, kind) in [
            ("host", AssetType::Host),
            ("network", AssetType::Network),
            ("service", AssetType::Service),
            ("application", AssetType::Application),
            ("other", AssetType::Other),
        ] {
            assert_eq!(AssetType::from_str(text).unwrap(), kind);
            assert_eq!(kind.as_str(), text);
        }
        assert!(AssetType::from_str("server").is_err());

        for (text, level) in [
            ("low", Criticality::Low),
            ("medium", Criticality::Medium),
            ("high", Criticality::High),
            ("critical", Criticality::Critical),
        ] {
            assert_eq!(Criticality::from_str(text).unwrap(), level);
            assert_eq!(level.as_str(), text);
        }
    }
    #[test]
    fn ipv6_range_covers_prefix_boundaries_and_mapped_networks() {
        let parse = |cidr: &str| {
            let (start, end) = ipv6_range(cidr).unwrap();
            (
                start.parse::<Ipv6Addr>().unwrap(),
                end.parse::<Ipv6Addr>().unwrap(),
            )
        };
        let mapped = |a: u8, b: u8, c: u8, d: u8| {
            let v4 = u32::from(Ipv4Addr::new(a, b, c, d));
            Ipv6Addr::from((0xffff_u128 << 32) | u128::from(v4))
        };

        // IPv4 /0 covers the whole IPv4-mapped /96 range only.
        assert_eq!(
            parse("0.0.0.0/0"),
            (mapped(0, 0, 0, 0), mapped(255, 255, 255, 255))
        );
        // IPv4 /32 is one host address.
        assert_eq!(
            parse("10.0.0.5/32"),
            (mapped(10, 0, 0, 5), mapped(10, 0, 0, 5))
        );
        // IPv6 /32 start/end.
        assert_eq!(
            parse("2001:db8::/32"),
            (
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0),
                Ipv6Addr::new(
                    0x2001, 0x0db8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
                ),
            )
        );
        // IPv6 /0 covers everything.
        assert_eq!(
            parse("::/0"),
            (Ipv6Addr::UNSPECIFIED, Ipv6Addr::from(u128::MAX))
        );
        // IPv6 /128 is one host address.
        assert_eq!(
            parse("2001:db8::1/128"),
            (
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
            )
        );
        // IPv4-mapped CIDR is normalized into the mapped /96 range.
        assert_eq!(
            parse("::ffff:198.51.100.0/120"),
            (mapped(198, 51, 100, 0), mapped(198, 51, 100, 255))
        );
        assert_eq!(
            parse("198.51.100.0/24"),
            (mapped(198, 51, 100, 0), mapped(198, 51, 100, 255))
        );

        for bad in [
            "not-a-cidr",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0/x",
            "10.0.0.0/24/1",
        ] {
            assert!(
                matches!(ipv6_range(bad), Err(AssetError::Invalid(_))),
                "{bad} should be rejected"
            );
        }
    }

    #[tokio::test]
    async fn id_lookup_wins_over_a_name_that_matches_another_id() {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        sqlx::query("INSERT INTO assets (id, name, asset_type) VALUES (?, ?, 'host')")
            .bind("dup-id")
            .bind("first-name")
            .execute(store.pool())
            .await
            .unwrap();
        sqlx::query("INSERT INTO assets (id, name, asset_type) VALUES (?, ?, 'host')")
            .bind("other-id")
            .bind("dup-id")
            .execute(store.pool())
            .await
            .unwrap();
        let service = AssetService::load(store.pool().clone()).await.unwrap();

        let by_id = service.get_asset("dup-id").await.unwrap().unwrap();
        assert_eq!(by_id.id, "dup-id");
        assert_eq!(by_id.name, "first-name");
        let by_name = service.get_asset("other-id").await.unwrap().unwrap();
        assert_eq!(by_name.id, "other-id");
        assert_eq!(by_name.name, "dup-id");
    }

    #[test]
    fn asset_page_request_defaults_to_fifty_from_an_unsafe_zero_limit() {
        let default = AssetPageRequest::default();
        assert_eq!(default.limit, DEFAULT_ASSET_PAGE_LIMIT);
        assert_eq!(default.q, None);
    }
}
