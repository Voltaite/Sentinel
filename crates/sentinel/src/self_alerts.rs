//! Built-in, non-configurable filtering of alerts caused by the local host.
//!
//! Suricata runs on the same host as `sentinel serve` and can capture the
//! server's own response packets (for example an API response containing a
//! historical alert payload that matches a content rule, or a protocol
//! anomaly produced by the local HTTP/SSH stack). Those alerts are not
//! external attacks and must not be stored, forwarded, or counted in alert
//! metrics (`alerts_total`/`anomaly_alerts_total`); parsed-event counters still
//! count them.
//!
//! The filter is intentionally not configurable. It derives the set of local
//! interface addresses at runtime, then drops any alert whose source address
//! is local unless the EVE `direction` is explicitly `to_server` (a local
//! host initiating outbound traffic). External-source alerts, including
//! inbound attacks against the local host, are always kept. Alerts whose
//! source is local but whose raw event has no `direction` (synthesized
//! protocol-anomaly/behavior rows) are treated as self-generated and dropped.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::Deserialize;
use tracing::warn;

use crate::config::Config;
use crate::enrich::asset::canonical_ip;
use crate::ingest::AlertRow;

/// Direction value that marks a local-source packet as an outbound flow
/// initiated by this host; only this explicit value is kept for local sources.
const TO_SERVER_DIRECTION: &str = "to_server";

/// The resolved local-address set used by the built-in self-alert filter.
#[derive(Debug, Clone, Default)]
pub(crate) struct SelfAlertFilter {
    local_ips: BTreeSet<IpAddr>,
}

impl SelfAlertFilter {
    /// Build the filter from the live host interfaces plus an explicit bind IP.
    ///
    /// Enumeration failure is logged and falls back to loopback addresses plus
    /// the configured bind address (if it is a concrete unicast IP).
    #[must_use]
    pub(crate) fn from_config(config: &Config) -> Self {
        let mut interface_ips = Vec::new();
        match nix::ifaddrs::getifaddrs() {
            Ok(ifaddrs) => {
                for ifaddr in ifaddrs {
                    let Some(address) = ifaddr.address else {
                        continue;
                    };
                    if let Some(inet) = address.as_sockaddr_in() {
                        interface_ips.push(IpAddr::V4(inet.ip()));
                    } else if let Some(inet6) = address.as_sockaddr_in6() {
                        interface_ips.push(IpAddr::V6(inet6.ip()));
                    }
                }
            }
            Err(err) => {
                warn!(
                    target: "sentinel::self_alerts",
                    "cannot enumerate local interface addresses: {err}; using loopback and configured bind address only"
                );
            }
        }
        Self {
            local_ips: build_local_ips(interface_ips, &config.server.bind),
        }
    }

    /// Build a deterministic filter for tests or internal callers.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_ips<I>(ips: I) -> Self
    where
        I: IntoIterator<Item = IpAddr>,
    {
        Self {
            local_ips: ips.into_iter().map(canonical_ip).collect(),
        }
    }

    /// Whether an EVE source address is local (explicit interface/bind set or
    /// loopback ranges such as `127.0.0.0/8` and `::1`).
    #[must_use]
    pub(crate) fn is_local_source(&self, src_ip: Option<IpAddr>) -> bool {
        src_ip.is_some_and(|ip| is_local_source(&self.local_ips, ip))
    }

    /// Apply the built-in predicate to an EVE source address and direction.
    #[must_use]
    pub(crate) fn is_self_generated(
        &self,
        src_ip: Option<IpAddr>,
        direction: Option<&str>,
    ) -> bool {
        is_self_generated(&self.local_ips, src_ip, direction)
    }

    /// Apply the built-in predicate to an already mapped alert row.
    #[must_use]
    pub(crate) fn is_self_generated_row(&self, row: &AlertRow) -> bool {
        alert_row_is_self_generated(&self.local_ips, row)
    }

    /// Drop self-generated alerts from a batch in place.
    pub(crate) fn retain_external_and_outbound(&self, alerts: &mut Vec<AlertRow>) {
        alerts.retain(|alert| !self.is_self_generated_row(alert));
    }
}

/// Built-in predicate: a local source is self-generated unless its direction
/// is explicitly `to_server` (case-insensitive, surrounding whitespace
/// ignored). Unknown source addresses are never treated as local.
#[must_use]
pub(crate) fn is_self_generated(
    local_ips: &BTreeSet<IpAddr>,
    src_ip: Option<IpAddr>,
    direction: Option<&str>,
) -> bool {
    let Some(src_ip) = src_ip.map(canonical_ip) else {
        return false;
    };
    is_local_source(local_ips, src_ip) && !direction_is_to_server(direction)
}

/// Whether `src_ip` belongs to this host: explicit interface/bind addresses
/// plus all loopback addresses (`127.0.0.0/8`, `::1`).
#[must_use]
pub(crate) fn is_local_source(local_ips: &BTreeSet<IpAddr>, src_ip: IpAddr) -> bool {
    let src_ip = canonical_ip(src_ip);
    src_ip.is_loopback() || local_ips.contains(&src_ip)
}

/// `AlertRow` version of [`is_self_generated`]: canonicalize the 16-byte source
/// address and read the EVE `direction` from `raw` JSON. Missing, non-string,
/// or unparseable raw values yield no direction (which drops a local source).
#[must_use]
pub(crate) fn alert_row_is_self_generated(local_ips: &BTreeSet<IpAddr>, row: &AlertRow) -> bool {
    let src_ip = canonical_ip(IpAddr::V6(Ipv6Addr::from(row.src_ip)));
    // Performance/DoS: external sources (the vast majority) are rejected
    // without parsing their potentially large raw JSON line.
    if !is_local_source(local_ips, src_ip) {
        return false;
    }
    !direction_is_to_server(raw_direction(&row.raw).as_deref())
}

fn direction_is_to_server(direction: Option<&str>) -> bool {
    direction.is_some_and(|value| value.trim().eq_ignore_ascii_case(TO_SERVER_DIRECTION))
}

pub(crate) fn raw_direction(raw: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct DirectionProbe {
        #[serde(default)]
        direction: Option<String>,
    }
    serde_json::from_str::<DirectionProbe>(raw)
        .ok()
        .and_then(|probe| probe.direction)
}

/// Extract an explicit unicast bind IP from `server.bind`; unspecified
/// addresses (`0.0.0.0`, `::`) and invalid values are ignored.
fn bind_ip(bind: &str) -> Option<IpAddr> {
    let address: SocketAddr = bind.trim().parse().ok()?;
    let ip = address.ip();
    let broadcast = match ip {
        IpAddr::V4(v4) => v4.is_broadcast(),
        IpAddr::V6(_) => false,
    };
    if ip.is_unspecified() || ip.is_multicast() || broadcast {
        None
    } else {
        Some(canonical_ip(ip))
    }
}

/// Construct the local address set from an injectable interface-address list
/// plus `server.bind`. Loopback is always included, so an enumeration failure
/// degrades to loopback + explicit unicast bind IP.
fn build_local_ips<I>(interface_ips: I, bind: &str) -> BTreeSet<IpAddr>
where
    I: IntoIterator<Item = IpAddr>,
{
    let mut local_ips = BTreeSet::new();
    local_ips.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    local_ips.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));
    for ip in interface_ips {
        local_ips.insert(canonical_ip(ip));
    }
    if let Some(ip) = bind_ip(bind) {
        local_ips.insert(ip);
    }
    local_ips
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{TableRow, ip_bytes};
    use sentinel_eve::{Event, EventTypeMap};

    fn local_filter() -> SelfAlertFilter {
        SelfAlertFilter::from_ips([
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ])
    }

    fn fixture_alert() -> TableRow {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/eve/alert.jsonl");
        let text = std::fs::read_to_string(path).unwrap();
        let line = text.lines().find(|line| line.starts_with('{')).unwrap();
        let event = Event::parse_line(line).unwrap();
        crate::ingest::map_event(
            &event,
            "s",
            sentinel_eve::classify(&event, &EventTypeMap::builtin()),
            chrono::Duration::zero(),
        )
        .unwrap()
    }

    fn alert_with(src: IpAddr, direction: Option<&str>, raw: Option<&str>) -> AlertRow {
        let TableRow::Alert(row) = fixture_alert() else {
            panic!("fixture alert maps to AlertRow");
        };
        let mut row = *row;
        row.src_ip = ip_bytes(Some(src));
        if let Some(raw) = raw {
            row.raw = raw.to_owned();
        } else if let Some(direction) = direction {
            let mut value: serde_json::Value = serde_json::from_str(&row.raw).unwrap();
            value["direction"] = serde_json::Value::String(direction.to_owned());
            row.raw = value.to_string();
        }
        row
    }

    #[test]
    fn local_source_with_to_client_or_missing_direction_is_dropped() {
        let filter = local_filter();
        let local_v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let local_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(filter.is_self_generated(Some(local_v4), Some("to_client")));
        assert!(filter.is_self_generated(Some(local_v4), None));
        assert!(filter.is_self_generated(Some(local_v4), Some("")));
        assert!(filter.is_self_generated(Some(local_v6), Some("to_client")));
        assert!(filter.is_self_generated(Some(local_v6), None));
        // Whitespace/case-folded explicit to_server is still an outbound keep.
        assert!(!filter.is_self_generated(Some(local_v4), Some(" to_SERVER ")));
    }

    #[test]
    fn local_source_with_to_server_is_kept() {
        let filter = local_filter();
        let local_v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let local_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(!filter.is_self_generated(Some(local_v4), Some("to_server")));
        assert!(!filter.is_self_generated(Some(local_v6), Some("to_server")));
    }

    #[test]
    fn external_sources_are_always_kept_even_if_direction_is_to_client() {
        let filter = local_filter();
        let external = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        // A local destination does not matter: only the source participates.
        assert!(!filter.is_self_generated(Some(external), Some("to_client")));
        assert!(!filter.is_self_generated(Some(external), None));
        assert!(!filter.is_self_generated(None, Some("to_client")));
        assert!(!filter.is_self_generated(None, None));
    }

    #[test]
    fn mapped_ipv6_and_raw_direction_are_handled_for_alert_rows() {
        let filter = local_filter();
        let local_v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        // ip_bytes stores IPv4 as IPv4-mapped IPv6.
        let mapped_row = alert_with(local_v4, Some("to_client"), None);
        assert!(filter.is_self_generated_row(&mapped_row));
        let outbound_row = alert_with(local_v4, Some("to_server"), None);
        assert!(!filter.is_self_generated_row(&outbound_row));

        // Raw JSON without direction, non-JSON raw, and explicit null all drop
        // a local source.
        let missing = alert_with(
            local_v4,
            None,
            Some(r#"{"event_type":"behavior","behavior":{}}"#),
        );
        assert!(filter.is_self_generated_row(&missing));
        let invalid = alert_with(local_v4, None, Some("not-json"));
        assert!(filter.is_self_generated_row(&invalid));
        let null_direction = alert_with(local_v4, None, Some(r#"{"direction":null}"#));
        assert!(filter.is_self_generated_row(&null_direction));
        let non_string = alert_with(local_v4, None, Some(r#"{"direction":42}"#));
        assert!(filter.is_self_generated_row(&non_string));

        let external = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        let external_row = alert_with(external, Some("to_client"), None);
        assert!(!filter.is_self_generated_row(&external_row));
        let external_missing = alert_with(external, None, Some("not-json"));
        assert!(!filter.is_self_generated_row(&external_missing));
    }

    #[test]
    fn external_source_raw_is_rejected_before_parsing() {
        let filter = local_filter();
        let external = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        // The pre-check rejects external sources without touching raw.
        assert!(!filter.is_local_source(Some(external)));
        let huge_invalid = "not-json-".repeat(131_072); // >1 MiB invalid raw
        let external_row = alert_with(external, None, Some(&huge_invalid));
        assert!(
            !filter.is_self_generated_row(&external_row),
            "external source with huge invalid raw must be kept without parsing"
        );
        let external_row = alert_with(external, None, Some("not-json"));
        assert!(!filter.is_self_generated_row(&external_row));
        // Local sources still parse raw: a valid to_server is kept.
        let local_row = alert_with(IpAddr::V4(Ipv4Addr::LOCALHOST), Some("to_server"), None);
        assert!(!filter.is_self_generated_row(&local_row));
    }

    #[test]
    fn loopback_range_is_always_local_even_if_not_in_the_address_set() {
        let filter = SelfAlertFilter::from_ips(std::iter::empty::<IpAddr>());
        // 127.0.0.0/8 addresses beyond 127.0.0.1 are local too.
        let loopback_alias = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        assert!(filter.is_local_source(Some(loopback_alias)));
        assert!(filter.is_self_generated(Some(loopback_alias), Some("to_client")));
        assert!(!filter.is_self_generated(Some(loopback_alias), Some("to_server")));
        let loopback_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(filter.is_local_source(Some(loopback_v6)));
        assert!(filter.is_self_generated(Some(loopback_v6), None));
        let external = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        assert!(!filter.is_local_source(Some(external)));
        assert!(!filter.is_self_generated(Some(external), Some("to_client")));
    }

    #[test]
    fn canonicalizes_mixed_ipv4_ipv6_and_loopback_entries() {
        let filter = SelfAlertFilter::from_ips([
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ]);
        // IPv4-mapped loopback in the set matches a plain IPv4 source and a
        // mapped 16-byte alert row.
        let local_v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(filter.is_self_generated(Some(local_v4), Some("to_client")));
        let mapped = alert_with(local_v4, Some("to_client"), None);
        assert!(filter.is_self_generated_row(&mapped));
        // IPv6 global interface address is local too.
        let local_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        assert!(filter.is_self_generated(Some(local_v6), None));
        assert!(filter.is_self_generated(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))), None));
        assert!(!filter.is_self_generated(
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2))),
            None
        ));
    }

    #[test]
    fn bind_ip_only_adds_explicit_unicast_addresses() {
        assert_eq!(
            bind_ip("0.0.0.0:8080"),
            None,
            "unspecified IPv4 bind is not a self address"
        );
        assert_eq!(
            bind_ip("[::]:8080"),
            None,
            "unspecified IPv6 bind is not a self address"
        );
        assert_eq!(
            bind_ip("127.0.0.1:8080"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            bind_ip("[::ffff:127.0.0.1]:8080"),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            bind_ip("192.0.2.10:8080"),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        );
        assert_eq!(bind_ip("255.255.255.255:8080"), None, "broadcast ignored");
        assert_eq!(bind_ip("224.0.0.1:8080"), None, "multicast ignored");
        assert_eq!(bind_ip("not-an-address"), None);

        // Enumeration failure fallback: loopback + explicit unicast bind only.
        let ips = build_local_ips(std::iter::empty::<IpAddr>(), "192.0.2.10:8080");
        assert!(ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(ips.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
        assert_eq!(ips.len(), 3);
        let ips = build_local_ips([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))], "0.0.0.0:8080");
        assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))));
        assert!(!ips.contains(&IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert_eq!(ips.len(), 3);
    }

    #[test]
    fn runtime_filter_always_contains_loopback_and_configured_bind() {
        let mut config = Config::default();
        config.server.bind = "127.0.0.1:8080".to_owned();
        let filter = SelfAlertFilter::from_config(&config);
        assert!(filter.is_self_generated(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), Some("to_client")));
        assert!(filter.is_self_generated(Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), None));

        // An explicit unicast bind IP is always added and matches the filter.
        config.server.bind = "192.0.2.10:8080".to_owned();
        let filter = SelfAlertFilter::from_config(&config);
        let bind_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        assert!(filter.local_ips.contains(&bind_ip));
        assert!(filter.is_self_generated(Some(bind_ip), Some("to_client")));
        assert!(filter.is_self_generated(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), Some("to_client")));
        assert!(filter.is_self_generated(Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), None));

        config.server.bind = "0.0.0.0:8080".to_owned();
        let filter = SelfAlertFilter::from_config(&config);
        assert!(
            !filter
                .local_ips
                .contains(&IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert!(filter.is_self_generated(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), Some("to_client")));
        assert!(filter.is_self_generated(Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), None));
    }
}
