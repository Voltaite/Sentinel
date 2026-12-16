//! Storage backends.
//!
//! [`sqlite`] holds the local state (users, sessions, assets, alert state, ...)
//! and [`clickhouse`] holds telemetry (alerts, flows, DNS, TLS, HTTP, ...).
//! Both own their schema and expose a `migrate` entry point so `sentinel
//! doctor` and the CLI can bring an install up to date.

pub mod clickhouse;
pub mod clickhouse_writer;
pub mod sqlite;

pub use clickhouse::ClickHouseStore;
pub use sqlite::SqliteStore;
