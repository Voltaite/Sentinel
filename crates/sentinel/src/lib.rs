//! Sentinel control plane library.
//!
//! The binary in `src/main.rs` is a thin wrapper around [`cli::run`]. The
//! modules below hold everything the early slices build on:
//!
//! - [`config`]: typed TOML configuration plus its JSON Schema.
//! - [`store`]: SQLite and ClickHouse stores with their migration runners,
//!   plus the resident ClickHouse writer.
//! - [`cli`]: the clap command surface (`doctor`, `pcap replay`, `serve`,
//!   `openapi`).
//! - [`doctor`]: preflight checks against the local host.
//! - [`ingest`]: EVE event to ClickHouse row mapping.
//! - [`self_alerts`]: built-in non-configurable filter for local-host alerts.
//! - [`anomaly`]: Suricata protocol anomaly alerts, filtering and rate limits.
//! - [`enrich`]: asset, GeoIP and rule-metadata lookups for alert rows.
//! - [`labels`]: SQLite-backed Chinese signature labels with a hot-refresh cache.
//! - [`consumer`]: the resident EVE socket consumer.
//! - [`compromise`]: periodic host-compromise judgement over ring pcap flow content.
//! - [`spool`]: on-disk batches waiting for a ClickHouse retry.
//! - [`telemetry`]: counters shared between the ingest tasks and the API.
//! - [`replay`]: the EVE/PCAP replay pipeline.
//! - [`rules`]: rule source downloads, validation, version switching and reload.
//! - [`pcap`]: alert-triggered PCAP extraction and its retention job.
//! - [`server`]: the HTTP API and the embedded WebUI.
//! - [`service_control`]: root-side helper client and operation registry for
//!   administrative service restarts and Suricata rule reloads.
//! - [`ai`]: alert detail AI analysis (concurrency gate, provider client,
//!   context assembly, prompts, verdict parsing and thread storage).
//! - [`api`]: `/api/v1` routes, schemas and the OpenAPI document.
//! - [`auth`]: local users, Argon2id passwords, sessions, API tokens, RBAC
//!   and the audit trail.
//! - [`syslog`]: RFC 5424 forwarding of new alerts to a remote collector.
//! - [`settings`]: configuration desired state, apply/rollback and drift.
//! - [`backup`]: bundle backup, verification and restore (PLAN.md §11.3).
//! - [`timefmt`]: human-readable CLI timestamps in Beijing time (UTC+8).

pub mod ai;
pub mod anomaly;
pub mod api;
pub mod auth;
pub mod backup;
pub mod behavior;
pub mod cli;
pub mod compromise;
pub mod config;
pub mod consumer;
pub mod doctor;
pub mod enrich;
pub mod ingest;
pub mod labels;
pub mod logging;
pub mod observe;
pub mod pcap;
pub mod py;
pub mod replay;
pub mod rules;
mod self_alerts;
pub mod server;
pub mod service_control;
pub mod settings;
pub mod spool;
pub mod store;
pub mod syslog;
pub mod telemetry;
pub mod timefmt;
pub mod watchlist;
