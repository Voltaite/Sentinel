//! Suricata EVE JSON parsing layer for Sentinel.
//!
//! This crate turns one EVE JSON line into a typed [`Event`]. It is a pure
//! parsing layer: it does not open sockets, read spool or pcap paths, enrich
//! events (assets, GeoIP, rule sources), or write ClickHouse rows. Callers
//! hand it a line or a [`std::io::BufRead`] and decide what to do next.
//!
//! Two rules follow from that split:
//!
//! - Every event keeps the exact JSON line it came from ([`Event::raw`]) so
//!   the ClickHouse `raw` column can store the original text.
//! - Unknown `event_type` values and unknown fields are tolerated; only broken
//!   JSON and a missing or invalid `timestamp` fail a line (see
//!   [`ParseError`]).
//!
//! There is no length cap on a line. EVE records are bounded by the Suricata
//! configuration in practice, and a limit here would silently reject records
//! that the caller may still want to store raw.
//!
//! ```no_run
//! use std::io::BufReader;
//! use sentinel_eve::{Event, ParseError};
//!
//! # fn main() -> Result<(), ParseError> {
//! let reader = Event::iter_reader(BufReader::new(std::io::empty()));
//! for event in reader {
//!     let event = event?;
//!     println!("{} {}", event.event_type(), event.raw());
//! }
//! # Ok(())
//! # }
//! ```

mod classify;
mod error;
mod model;
mod parse;
mod time;

pub use classify::{
    CATEGORY_ZH, DEFAULT_CATEGORY_MAP, DEFAULT_MITRE_TACTIC_MAP, DEFAULT_TAG_MAP, EventType,
    EventTypeMap, category_label_zh, classify,
};
pub use error::ParseError;
pub use model::{
    Alert, AlertEvent, Anomaly, AnomalyEvent, Common, Dns, DnsAnswer, DnsEvent, DnsQuery, Event,
    Fingerprint, Flow, FlowEvent, Http, HttpEvent, Ja3, Ja4, Metadata, StatsEvent, Tls, TlsEvent,
    UnknownEvent,
};
pub use parse::EventReader;

/// Version of this crate, taken from the workspace metadata.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    #[test]
    fn crate_version_matches_manifest() {
        // `env!` keeps this in step with the manifest instead of a literal.
        assert_eq!(super::CRATE_VERSION, env!("CARGO_PKG_VERSION"));
    }
}
