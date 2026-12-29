//! Command-line surface: `sentinel doctor`, `sentinel pcap replay`, `sentinel
//! serve`, `sentinel config check`, `sentinel openapi`, `sentinel asset ...`,
//! `sentinel geoip ...`, `sentinel labels ...`, `sentinel rules ...`, `sentinel backup ...`,
//! `sentinel migrate` and `sentinel schema status`.
//!
//! [`run`] is the only entry point the binary calls. It parses arguments,
//! loads the configuration, starts a Tokio runtime (only the ClickHouse paths
//! are async) and maps the result to a process exit code.
//!
//! `sentinel openapi` is the exception: it needs neither a configuration file
//! nor a runtime, so it is handled before either is set up. `sentinel config
//! check` needs the file but no runtime.
//!
//! Exit codes:
//!
//! - `0`: command succeeded; `doctor` found no failing check, `replay` parsed
//!   every line, `serve` exited cleanly, `openapi` wrote the document,
//!   `config check` found the file valid, `migrate` applied every requested
//!   schema, `schema status` could read every requested store.
//! - `1`: `doctor` found a failing check, `replay` could not run (missing
//!   Suricata, unreachable ClickHouse, unreadable input), `serve` could not
//!   bind or stopped with an error, `openapi` could not write its output,
//!   `config check` rejected the file, a requested migration failed, or
//!   `schema status` could not reach SQLite/ClickHouse.
//! - `2`: usage or configuration error, including clap's own errors and an
//!   explicitly named `--config` file that does not exist. `replay` also uses
//!   `2` when some lines failed to parse, so a script can tell "ran, some
//!   input was bad" from "could not run at all".

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;

use crate::auth::{self, Role, Scope, audit};
use crate::config::{CaptureMode, Config, ConfigError};
use crate::enrich::asset::{Asset, AssetService, NewAsset};
use crate::enrich::geoip::{GeoIpStatus, GeoIpStore, read_status};
use crate::enrich::{AssetType, Criticality};
use crate::replay::{self, ReplayMode, ReplayOptions};
use crate::rules::{self, UpdateOptions};
use crate::store::{ClickHouseStore, SqliteStore};
use crate::timefmt::{format_datetime, format_rfc3339_or_original};

/// Configuration file used when `--config` is not given.
pub const DEFAULT_CONFIG_PATH: &str = "config/sentinel.toml";

/// The Sentinel command line.
#[derive(Debug, Parser)]
#[command(
    name = "sentinel",
    version,
    about = "Sentinel passive IDS control plane",
    max_term_width = 100
)]
pub struct Cli {
    /// Configuration file. Without this flag `config/sentinel.toml` is used
    /// and a missing file falls back to the built-in defaults; a path given
    /// explicitly must exist.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check this host against the PLAN.md preflight list.
    Doctor(DoctorArgs),
    /// Work with packet captures.
    Pcap(PcapArgs),
    /// Render the Suricata capture configuration from this file.
    Capture(CaptureArgs),
    /// Serve the API and the WebUI.
    Serve(ServeArgs),
    /// Inspect or validate configuration files.
    Config(ConfigArgs),
    /// Print or write the OpenAPI document.
    Openapi(OpenapiArgs),
    /// Manage the asset table used for alert enrichment.
    Asset(AssetArgs),
    /// Inspect and reload the offline GeoIP databases.
    Geoip(GeoipArgs),
    /// Manage the Chinese signature label mapping table.
    Labels(LabelsArgs),
    /// Download, validate, switch and roll back Suricata rulesets.
    Rules(RulesArgs),
    /// Inspect sensor health, counters and active alerts.
    Sensor(SensorArgs),
    /// Create, verify and restore backup bundles.
    Backup(BackupArgs),
    /// Apply pending SQLite and ClickHouse schema migrations explicitly.
    Migrate(MigrateArgs),
    /// Inspect applied schema versions and row counts without migrating.
    Schema(SchemaArgs),
    /// Manage local users, passwords and API tokens.
    User(UserArgs),
}

/// Arguments of `sentinel sensor`.
#[derive(Debug, Args)]
pub struct SensorArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: SensorCommand,
}

/// Subcommands of `sentinel sensor`.
#[derive(Debug, Subcommand)]
pub enum SensorCommand {
    /// Read configuration, interface, disk, ClickHouse, rules, GeoIP and spool
    /// state and evaluate the PLAN.md §6.12 alerts.
    Status(SensorStatusArgs),
}

/// Arguments of `sentinel sensor status`.
#[derive(Debug, Args)]
pub struct SensorStatusArgs {
    /// Print the report as JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel config`.
#[derive(Debug, Args)]
pub struct ConfigArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: ConfigCommand,
}

/// Subcommands of `sentinel config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Load a configuration file, run all validation and report the result.
    Check(ConfigCheckArgs),
    /// Export the sanitized applied configuration (secrets masked).
    Export(ConfigExportArgs),
}

/// Output format of `sentinel config export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    /// Sanitized TOML configuration with `***` for configured secrets.
    Toml,
    /// JSON document matching `GET /api/v1/settings/export`.
    Json,
}

/// Arguments of `sentinel config export`.
#[derive(Debug, Args)]
pub struct ConfigExportArgs {
    /// Output format (default: json, matching the HTTP export route).
    #[arg(long, value_enum, default_value_t = ExportFormat::Json)]
    pub format: ExportFormat,
    /// Write the export to this file (mode 0600) instead of stdout.
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

/// Arguments of `sentinel backup`.
#[derive(Debug, Args)]
pub struct BackupArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: BackupCommand,
}

/// Subcommands of `sentinel backup`.
#[derive(Debug, Subcommand)]
pub enum BackupCommand {
    /// Create a backup bundle directory.
    Create(BackupCreateArgs),
    /// Verify manifest, file hashes and SQLite consistency.
    Verify(BackupVerifyArgs),
    /// Restore a backup bundle into a clean environment.
    Restore(BackupRestoreArgs),
}

/// Arguments of `sentinel backup create`.
#[derive(Debug, Args)]
pub struct BackupCreateArgs {
    /// Fresh output bundle directory (mode 0700; created if missing).
    #[arg(long, value_name = "DIR")]
    pub out: PathBuf,
    /// Include extracted `*.pcap.zst` files under `pcap.flows_dir`.
    #[arg(long)]
    pub include_pcap: bool,
    /// Skip the ClickHouse component (explicit partial backup).
    #[arg(long)]
    pub skip_clickhouse: bool,
    /// Allow concurrent writes (online backup). The manifest is marked
    /// `consistency: concurrent`; restore verifies ClickHouse archive
    /// integrity and table structure but skips exact per-table comparison.
    #[arg(long)]
    pub allow_concurrent_writes: bool,
    /// Staging directory as seen by the ClickHouse server (inside
    /// `backups.allowed_path`). Defaults to `<paths.data_dir>/backups/clickhouse`.
    #[arg(long, value_name = "PATH")]
    pub clickhouse_server_dir: Option<PathBuf>,
    /// Host path mapped to `--clickhouse-server-dir` when they differ
    /// (container deployments). Defaults to `--clickhouse-server-dir`.
    #[arg(long, value_name = "PATH")]
    pub clickhouse_local_dir: Option<PathBuf>,
}

/// Arguments of `sentinel backup verify`.
#[derive(Debug, Args)]
pub struct BackupVerifyArgs {
    /// Backup bundle directory.
    pub bundle: PathBuf,
}

/// Arguments of `sentinel backup restore`.
#[derive(Debug, Args)]
pub struct BackupRestoreArgs {
    /// Backup bundle directory.
    pub bundle: PathBuf,
    /// Overwrite a non-empty target environment (SQLite, secrets, PCAP and
    /// the target ClickHouse database).
    #[arg(long)]
    pub force: bool,
    /// Restore ClickHouse into this database instead of the target config's
    /// `storage.clickhouse.database`.
    #[arg(long, value_name = "NAME")]
    pub target_clickhouse_database: Option<String>,
    /// Staging directory as seen by the ClickHouse server (inside
    /// `backups.allowed_path`).
    #[arg(long, value_name = "PATH")]
    pub clickhouse_server_dir: Option<PathBuf>,
    /// Host path mapped to `--clickhouse-server-dir` when they differ.
    #[arg(long, value_name = "PATH")]
    pub clickhouse_local_dir: Option<PathBuf>,
}

/// Arguments of `sentinel migrate`.
#[derive(Debug, Args)]
pub struct MigrateArgs {
    /// Migrate only the SQLite schema; do not contact ClickHouse.
    #[arg(long, conflicts_with = "clickhouse_only")]
    pub sqlite_only: bool,
    /// Migrate only the ClickHouse schema; do not apply SQLite migrations.
    #[arg(long, conflicts_with = "sqlite_only")]
    pub clickhouse_only: bool,
    /// Print the result as JSON instead of key=value lines.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel schema`.
#[derive(Debug, Args)]
pub struct SchemaArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: SchemaCommand,
}

/// Subcommands of `sentinel schema`.
#[derive(Debug, Subcommand)]
pub enum SchemaCommand {
    /// Report applied schema versions and table row counts without migrating.
    Status(SchemaStatusArgs),
}

/// Arguments of `sentinel schema status`.
#[derive(Debug, Args)]
pub struct SchemaStatusArgs {
    /// Print the report as JSON instead of human-readable lines.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel config check`.
#[derive(Debug, Args)]
pub struct ConfigCheckArgs {
    /// Print the result as JSON on stdout instead of a one-line verdict.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Print the report as JSON on stdout instead of a table on stderr.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {}

/// Arguments of `sentinel openapi`.
#[derive(Debug, Args)]
pub struct OpenapiArgs {
    /// Write the document here instead of printing it on stdout.
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

/// Arguments of `sentinel pcap`.
#[derive(Debug, Args)]
pub struct PcapArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: PcapCommand,
}

/// Subcommands of `sentinel pcap`.
#[derive(Debug, Subcommand)]
pub enum PcapCommand {
    /// Replay EVE JSON or a pcap and write the events to ClickHouse.
    Replay(ReplayArgs),
}

/// Arguments of `sentinel pcap replay`.
#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// EVE JSONL file, a directory of `.jsonl` files, or a pcap/pcapng.
    pub input: PathBuf,
    /// Force the input mode instead of inferring it from the extension.
    #[arg(long, value_enum, value_name = "eve|suricata")]
    pub mode: Option<ReplayMode>,
    /// Parse and count only; do not connect to ClickHouse and do not write.
    /// In suricata mode the pcap is still run through Suricata, because its
    /// eve.json is the input being counted.
    #[arg(long)]
    pub dry_run: bool,
    /// Write the recorded EVE timestamps instead of rebasing the timeline onto
    /// the replay moment. The default shift keeps the rows inside the
    /// ClickHouse TTL window: table TTLs are applied on read, so replaying a
    /// capture older than the retention window would store rows no query ever
    /// returns. The original timestamp is always kept in the `raw` column.
    #[arg(long)]
    pub preserve_timestamps: bool,
    /// Override `sensor.id` for the rows that are written.
    #[arg(long, value_name = "ID")]
    pub sensor_id: Option<String>,
}

/// Arguments of `sentinel capture`.
#[derive(Debug, Args)]
pub struct CaptureArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: CaptureCommand,
}

/// Subcommands of `sentinel capture`.
#[derive(Debug, Subcommand)]
pub enum CaptureCommand {
    /// Render `deploy/suricata/suricata-<engine>.yaml.tmpl` from this config.
    Render(CaptureRenderArgs),
}

/// Template engine selected by `sentinel capture render`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RenderEngine {
    /// `capture.mode`: AF_XDP when forced, otherwise AF_PACKET.
    Auto,
    /// AF_XDP template.
    AfXdp,
    /// AF_PACKET template.
    AfPacket,
}

/// Arguments of `sentinel capture render`.
#[derive(Debug, Args)]
pub struct CaptureRenderArgs {
    /// Output path. Defaults to `<paths.run_dir>/suricata.yaml`.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Template engine; `auto` follows `capture.mode`.
    #[arg(long, value_enum, value_name = "auto|af-xdp|af-packet")]
    pub engine: Option<RenderEngine>,
    /// Override `capture.interface` (else `sensor.interface`).
    #[arg(long, value_name = "IFACE")]
    pub interface: Option<String>,
    /// Override `capture.threads`.
    #[arg(long, value_name = "N")]
    pub threads: Option<u32>,
    /// Override `capture.promisc`.
    #[arg(
        long,
        value_parser = clap::builder::BoolishValueParser::new(),
        value_name = "yes|no"
    )]
    pub promisc: Option<bool>,
    /// Override `sensor.home_net`, comma separated.
    #[arg(long, value_name = "CIDRS")]
    pub home_net: Option<String>,
    /// Override `suricata.eve_socket`.
    #[arg(long, value_name = "PATH")]
    pub eve_socket: Option<PathBuf>,
    /// Override `suricata.command_socket`.
    #[arg(long, value_name = "PATH")]
    pub command_socket: Option<PathBuf>,
    /// Override the pcap-log ring directory (default `pcap.ring_dir`, else
    /// `capture.ring_dir`).
    #[arg(long, value_name = "DIR")]
    pub ring_dir: Option<PathBuf>,
    /// Override the rule directory (default `<rules.rules_dir>/current`).
    #[arg(long, value_name = "DIR")]
    pub rule_dir: Option<PathBuf>,
    /// Override the EVE `stats` interval, in seconds.
    #[arg(long, value_name = "SECONDS")]
    pub stats_interval: Option<u32>,
}

/// Arguments of `sentinel asset`.
#[derive(Debug, Args)]
pub struct AssetArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: AssetCommand,
}

/// Subcommands of `sentinel asset`.
#[derive(Debug, Subcommand)]
pub enum AssetCommand {
    /// List assets and their networks.
    List(AssetListArgs),
    /// Create an asset, optionally with its networks.
    Add(AssetAddArgs),
    /// Delete an asset by id or name.
    Remove(AssetRemoveArgs),
    /// Assign a CIDR or a single IP to an existing asset.
    NetAdd(AssetNetAddArgs),
    /// Remove a network assignment by its id.
    NetRemove(AssetNetRemoveArgs),
}

/// Arguments of `sentinel asset list`.
#[derive(Debug, Args)]
pub struct AssetListArgs {
    /// Print JSON instead of one line per asset.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel asset add`.
#[derive(Debug, Args)]
pub struct AssetAddArgs {
    /// Unique asset name; this is what alert rows show as `src_asset`.
    #[arg(long)]
    pub name: String,
    /// Asset type.
    #[arg(long = "type", value_name = "TYPE", value_parser = parse_asset_type)]
    pub asset_type: AssetType,
    /// Group reported as `asset_group`.
    #[arg(long)]
    pub group: Option<String>,
    /// Responsible person or team.
    #[arg(long)]
    pub owner: Option<String>,
    /// Business criticality.
    #[arg(long, value_name = "LEVEL", value_parser = parse_criticality, default_value = "medium")]
    pub criticality: Criticality,
    /// Tag; repeat the flag for several tags.
    #[arg(long = "tag", value_name = "TAG")]
    pub tags: Vec<String>,
    /// Free-form description.
    #[arg(long)]
    pub description: Option<String>,
    /// Network to assign: a CIDR (`10.0.0.0/8`) or a single address
    /// (`10.1.2.3`, stored as a `/32` or `/128` host network). Repeat the flag
    /// for several networks.
    #[arg(long = "cidr", value_name = "CIDR")]
    pub networks: Vec<String>,
}

/// Arguments of `sentinel asset remove`.
#[derive(Debug, Args)]
pub struct AssetRemoveArgs {
    /// Asset id or name.
    pub asset: String,
}

/// Arguments of `sentinel asset net-add`.
#[derive(Debug, Args)]
pub struct AssetNetAddArgs {
    /// Asset id or name.
    pub asset: String,
    /// CIDR or single address.
    pub cidr: String,
    /// Optional note stored with the assignment.
    #[arg(long)]
    pub note: Option<String>,
}

/// Arguments of `sentinel asset net-remove`.
#[derive(Debug, Args)]
pub struct AssetNetRemoveArgs {
    /// `asset_networks` row id, as printed by `sentinel asset list`.
    pub network_id: String,
}

/// Arguments of `sentinel geoip`.
#[derive(Debug, Args)]
pub struct GeoipArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: GeoipCommand,
}

/// Subcommands of `sentinel geoip`.
#[derive(Debug, Subcommand)]
pub enum GeoipCommand {
    /// Show the recorded databases and whether they are stale.
    Show(GeoipShowArgs),
    /// Load the directory now and record its files.
    Reload,
}

/// Arguments of `sentinel geoip show`.
#[derive(Debug, Args)]
pub struct GeoipShowArgs {
    /// Print JSON instead of a human-readable report.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel labels`.
#[derive(Debug, Args)]
pub struct LabelsArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: LabelsCommand,
}

/// Subcommands of `sentinel labels`.
#[derive(Debug, Subcommand)]
pub enum LabelsCommand {
    /// Import the embedded seed or a TSV file into `signature_labels`.
    Import(LabelsImportArgs),
    /// List signature label rows.
    List(LabelsListArgs),
    /// Delete all signature labels or only one source.
    Clear(LabelsClearArgs),
}

/// Arguments of `sentinel labels import`.
#[derive(Debug, Args)]
pub struct LabelsImportArgs {
    /// TSV file (`signature_id`, `signature`, `label_zh`); omitted uses the embedded seed.
    #[arg(long, value_name = "PATH")]
    pub file: Option<PathBuf>,
    /// Update rows whose `(signature_id, signature)` already exists.
    #[arg(long)]
    pub overwrite: bool,
}

/// Arguments of `sentinel labels list`.
#[derive(Debug, Args)]
pub struct LabelsListArgs {
    /// Print JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

/// Source filter accepted by `sentinel labels clear`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LabelSourceArg {
    /// Rows imported from the embedded seed.
    Seed,
    /// Rows added manually.
    Manual,
    /// Rows imported from a file.
    Import,
}

impl From<LabelSourceArg> for crate::labels::LabelSource {
    fn from(value: LabelSourceArg) -> Self {
        match value {
            LabelSourceArg::Seed => crate::labels::LabelSource::Seed,
            LabelSourceArg::Manual => crate::labels::LabelSource::Manual,
            LabelSourceArg::Import => crate::labels::LabelSource::Import,
        }
    }
}

/// Arguments of `sentinel labels clear`.
#[derive(Debug, Args)]
pub struct LabelsClearArgs {
    /// Only delete rows from this source; omitted clears every row.
    #[arg(long, value_enum)]
    pub source: Option<LabelSourceArg>,
}

/// Arguments of `sentinel rules`.
#[derive(Debug, Args)]
pub struct RulesArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: RulesCommand,
}

/// Subcommands of `sentinel rules`.
#[derive(Debug, Subcommand)]
pub enum RulesCommand {
    /// Download sources and, unless `--check`, validate and switch `current`.
    Update(RulesUpdateArgs),
    /// Show the active version, the last attempt and per-source state.
    Status(RulesStatusArgs),
    /// Switch `current` back to the previous version and reload Suricata.
    Rollback,
    /// List the configured sources with their last known state.
    ListSources(RulesListSourcesArgs),
}

/// Arguments of `sentinel rules update`.
#[derive(Debug, Args)]
pub struct RulesUpdateArgs {
    /// Download, parse and print the SID diff, but do not validate, switch,
    /// reload or write anything.
    #[arg(long)]
    pub check: bool,
    /// Ignore `rules.min_rules_ratio` for this run (escape hatch for a
    /// legitimate large shrink of the upstream feed).
    #[arg(long)]
    pub force: bool,
}

/// Arguments of `sentinel rules status`.
#[derive(Debug, Args)]
pub struct RulesStatusArgs {
    /// Print the status document as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel rules list-sources`.
#[derive(Debug, Args)]
pub struct RulesListSourcesArgs {
    /// Print the source list as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel user`.
#[derive(Debug, Args)]
pub struct UserArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: UserCommand,
}

/// Subcommands of `sentinel user`.
#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// Create a user.
    Add(UserAddArgs),
    /// List users.
    List(UserListArgs),
    /// Replace a user's password (revokes sessions and API tokens).
    Passwd(UserPasswdArgs),
    /// Reset a forgotten password: prints a one-time temporary password and
    /// revokes the user's sessions and API tokens.
    Reset(UserResetArgs),
    /// Disable a user and drop its sessions.
    Disable(UserDisableArgs),
    /// Manage API tokens.
    Token(UserTokenArgs),
}

/// Arguments of `sentinel user add`.
#[derive(Debug, Args)]
pub struct UserAddArgs {
    /// Login name.
    pub username: String,
    /// Role: admin, analyst or viewer.
    #[arg(long, value_parser = parse_role)]
    pub role: Role,
    /// Read the password from the first stdin line instead of prompting.
    #[arg(long)]
    pub password_stdin: bool,
}

/// Arguments of `sentinel user list`.
#[derive(Debug, Args)]
pub struct UserListArgs {
    /// Print JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel user passwd`.
#[derive(Debug, Args)]
pub struct UserPasswdArgs {
    /// Login name.
    pub username: String,
    /// Read the password from the first stdin line instead of prompting.
    #[arg(long)]
    pub password_stdin: bool,
}

/// Arguments of `sentinel user reset`.
#[derive(Debug, Args)]
pub struct UserResetArgs {
    /// Login name.
    pub username: String,
}

/// Arguments of `sentinel user disable`.
#[derive(Debug, Args)]
pub struct UserDisableArgs {
    /// Login name.
    pub username: String,
}

/// Arguments of `sentinel user token`.
#[derive(Debug, Args)]
pub struct UserTokenArgs {
    /// Subcommand to run.
    #[command(subcommand)]
    pub command: UserTokenCommand,
}

/// Subcommands of `sentinel user token`.
#[derive(Debug, Subcommand)]
pub enum UserTokenCommand {
    /// Create a token and print its plaintext secret once.
    Create(UserTokenCreateArgs),
    /// List a user's unexpired tokens.
    List(UserTokenListArgs),
    /// Delete a token by id; it stops working immediately.
    Delete(UserTokenDeleteArgs),
}

/// Arguments of `sentinel user token create`.
#[derive(Debug, Args)]
pub struct UserTokenCreateArgs {
    /// User the token belongs to.
    pub username: String,
    /// Token scope: read or write.
    #[arg(long, value_parser = parse_scope, default_value = "read")]
    pub scope: Scope,
    /// Lifetime in days, 1..=3650 (default: `auth.token_ttl_days`).
    #[arg(long, value_name = "N")]
    pub ttl_days: Option<u64>,
    /// Label shown in `GET /api/v1/auth/tokens`.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
}

/// Arguments of `sentinel user token list`.
#[derive(Debug, Args)]
pub struct UserTokenListArgs {
    /// User whose tokens are listed.
    pub username: String,
    /// Print JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `sentinel user token delete`.
#[derive(Debug, Args)]
pub struct UserTokenDeleteArgs {
    /// Token id from `sentinel user token list` or `GET /api/v1/auth/tokens`.
    pub id: String,
}

fn parse_role(value: &str) -> Result<Role, String> {
    value.parse()
}

fn parse_scope(value: &str) -> Result<Scope, String> {
    value.parse()
}

fn parse_asset_type(value: &str) -> Result<AssetType, String> {
    value.parse()
}

fn parse_criticality(value: &str) -> Result<Criticality, String> {
    value.parse()
}

/// Parse arguments, run the selected command and return the process exit code.
pub fn run() -> ExitCode {
    crate::logging::init_tracing();
    let cli = Cli::parse();
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
    let explicit_config = cli.config.is_some();

    // `openapi` writes a document and touches neither the configuration file
    // nor the async runtime, so it runs first and stays independent of both.
    if let Command::Openapi(args) = &cli.command {
        return run_openapi(args);
    }
    if let Command::Config(args) = &cli.command
        && matches!(args.command, ConfigCommand::Check(_))
    {
        return run_config_check(args, &config_path);
    }
    // `backup verify` only reads the bundle; it must work even when no
    // configuration file exists on this host.
    if let Command::Backup(BackupArgs {
        command: BackupCommand::Verify(verify),
    }) = &cli.command
    {
        let runtime = match build_runtime() {
            Ok(runtime) => runtime,
            Err(err) => {
                tracing::error!("failed to start the async runtime: {err}");
                return ExitCode::from(2);
            }
        };
        return match runtime.block_on(run_backup_verify(&verify.bundle)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        };
    }

    let config = match load_config(&config_path, explicit_config) {
        Ok(config) => config,
        Err(err) => {
            log_error(&err);
            return ExitCode::from(2);
        }
    };

    let runtime = match build_runtime() {
        Ok(runtime) => runtime,
        Err(err) => {
            tracing::error!("failed to start the async runtime: {err}");
            return ExitCode::from(2);
        }
    };

    match cli.command {
        Command::Doctor(args) => {
            ExitCode::from(runtime.block_on(crate::doctor::run(&config, args.json)))
        }
        Command::Pcap(PcapArgs {
            command: PcapCommand::Replay(args),
        }) => {
            let options = ReplayOptions {
                input: args.input,
                mode: args.mode,
                dry_run: args.dry_run,
                preserve_timestamps: args.preserve_timestamps,
                sensor_id: args.sensor_id,
            };
            match runtime.block_on(replay::run(&config, &options)) {
                Ok(outcome) => ExitCode::from(outcome.exit_code),
                Err(err) => {
                    log_error(&err);
                    ExitCode::from(1)
                }
            }
        }
        Command::Capture(CaptureArgs {
            command: CaptureCommand::Render(args),
        }) => run_capture_render(&args, &config),
        Command::Serve(_) => match runtime.block_on(crate::server::serve(config)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Asset(args) => match runtime.block_on(run_asset(args, &config)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Geoip(args) => match runtime.block_on(run_geoip(args, &config)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Labels(args) => match runtime.block_on(run_labels(args, &config)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Rules(args) => match runtime.block_on(run_rules(args, &config)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Sensor(args) => match runtime.block_on(run_sensor(args, &config)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::User(args) => match runtime.block_on(run_user(args, &config)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Backup(args) => match runtime.block_on(run_backup(args, &config, &config_path)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Migrate(args) => match runtime.block_on(run_migrate(&args, &config)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Schema(args) => match runtime.block_on(run_schema(&args, &config)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Config(args) => match runtime.block_on(run_config_export(&args, &config)) {
            Ok(code) => code,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Openapi(_) => unreachable!("openapi is handled before config loading"),
    }
}

fn build_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

/// Verify a bundle and print the report; exits `1` on any failed check.
async fn run_backup_verify(bundle: &Path) -> Result<ExitCode> {
    let report = crate::backup::verify(bundle).await?;
    print!("{}", report.render());
    println!("backup verify: {}", if report.ok { "OK" } else { "FAILED" });
    if report.ok {
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("backup verification failed for {}", bundle.display());
        Ok(ExitCode::from(1))
    }
}

/// Safe `config check` error text: keep path/line/column and parser message
/// without the raw offending config line, which may contain a literal secret
/// such as `ai.api_key` or a password value.
fn config_check_error_message(path: &Path, err: &ConfigError) -> String {
    match err {
        ConfigError::Parse { origin, source } => {
            let location = source.span().and_then(|span| {
                let text = std::fs::read_to_string(path).ok()?;
                let prefix = text.get(..span.start.min(text.len()))?;
                let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
                let column = prefix
                    .rsplit('\n')
                    .next()
                    .map_or(0, |line| line.chars().count())
                    + 1;
                Some(format!(" at line {line}, column {column}"))
            });
            format!(
                "failed to parse TOML from {origin}{}: {}",
                location.unwrap_or_default(),
                source.message()
            )
        }
        other => other.to_string(),
    }
}

/// Load and validate `args`'s file, printing a verdict. Exit `0` when valid,
/// `1` when the file is missing or invalid.
fn run_config_check(args: &ConfigArgs, path: &Path) -> ExitCode {
    let ConfigCommand::Check(check) = &args.command else {
        unreachable!("run_config_check is only called for `config check`");
    };
    let outcome = Config::load(path).and_then(|config| {
        // `Config::load` validates already; call it again so the contract of
        // `config check` ("load then validate") holds if `load` ever stops
        // doing both.
        config.validate().map(|()| config)
    });
    let safe_error = outcome
        .as_ref()
        .err()
        .map(|err| config_check_error_message(path, err));

    if check.json {
        let payload = match &outcome {
            Ok(_) => serde_json::json!({
                "valid": true,
                "path": path.display().to_string(),
            }),
            Err(_) => serde_json::json!({
                "valid": false,
                "path": path.display().to_string(),
                "error": safe_error.as_deref().unwrap_or_default(),
            }),
        };
        println!("{payload}");
    } else {
        match &outcome {
            Ok(_) => println!("configuration {} is valid", path.display()),
            Err(_) => eprintln!(
                "configuration {} is invalid: {}",
                path.display(),
                safe_error.as_deref().unwrap_or_default()
            ),
        }
    }

    if outcome.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Export the sanitized applied configuration as JSON or TOML.
async fn run_config_export(args: &ConfigArgs, config: &Config) -> Result<ExitCode> {
    let ConfigCommand::Export(export_args) = &args.command else {
        anyhow::bail!("internal error: not a `config export` command");
    };
    let export = crate::backup::export_settings_for_cli(config).await?;
    let text = match export_args.format {
        ExportFormat::Json => serde_json::to_string_pretty(&export)?,
        ExportFormat::Toml => export.config_toml.clone(),
    };
    let text = if text.ends_with('\n') {
        text
    } else {
        format!("{text}\n")
    };
    if let Some(output) = &export_args.output {
        crate::backup::write_private_output_file(output, text.as_bytes())?;
        println!(
            "exported settings version={} format={} to {}",
            export
                .version
                .map_or_else(|| "-".to_owned(), |version| version.to_string()),
            export.format,
            output.display()
        );
    } else {
        print!("{text}");
    }
    Ok(ExitCode::SUCCESS)
}

/// Run `sentinel backup create/verify/restore`.
async fn run_backup(args: BackupArgs, config: &Config, config_path: &Path) -> Result<ExitCode> {
    match args.command {
        BackupCommand::Create(create) => {
            let options = crate::backup::CreateOptions {
                out_dir: create.out,
                include_pcap: create.include_pcap,
                skip_clickhouse: create.skip_clickhouse,
                clickhouse_server_dir: create.clickhouse_server_dir,
                clickhouse_local_dir: create.clickhouse_local_dir,
                config_path: Some(config_path.to_path_buf()),
                allow_concurrent_writes: create.allow_concurrent_writes,
            };
            let report = crate::backup::create(config, &options).await?;
            println!("backup created: {}", report.out_dir.display());
            println!(
                "format: {} ({} files hashed)",
                report.manifest.format, report.file_count
            );
            println!(
                "consistency: {}",
                match report.manifest.consistency {
                    crate::backup::ConsistencyMode::Strict => "strict",
                    crate::backup::ConsistencyMode::Concurrent => "concurrent",
                }
            );
            println!(
                "config: version={} secrets_configured={} active_secrets={}",
                report
                    .manifest
                    .config
                    .applied_version
                    .map_or_else(|| "-".to_owned(), |version| version.to_string()),
                report.manifest.config.secrets_configured.len(),
                report.manifest.config.secrets.files.len()
            );
            println!(
                "sqlite: schema=[{}] tables={} rows={} integrity=ok",
                report
                    .manifest
                    .sqlite
                    .migrations
                    .iter()
                    .map(|migration| migration.version.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                report.manifest.sqlite.tables.len(),
                report.manifest.sqlite.tables.values().sum::<u64>()
            );
            if let Some(reason) = &report.manifest.clickhouse.skip_reason {
                println!("clickhouse: skipped ({reason})");
            } else {
                println!(
                    "clickhouse: database={} schema=[{}] tables={} rows={} archive=sha256",
                    report
                        .manifest
                        .clickhouse
                        .database
                        .as_deref()
                        .unwrap_or("-"),
                    report.manifest.clickhouse.schema_versions.join(","),
                    report.manifest.clickhouse.tables.len(),
                    report
                        .manifest
                        .clickhouse
                        .tables
                        .iter()
                        .map(|table| table.rows)
                        .sum::<u64>()
                );
            }
            if let Some(reason) = &report.manifest.pcap.skip_reason {
                println!("pcap: skipped ({reason})");
            } else {
                println!(
                    "pcap: {} file(s), {} bytes",
                    report.manifest.pcap.files.len(),
                    report.manifest.pcap.total_bytes
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        BackupCommand::Verify(verify) => run_backup_verify(&verify.bundle).await,
        BackupCommand::Restore(restore) => {
            let options = crate::backup::RestoreOptions {
                force: restore.force,
                target_clickhouse_database: restore.target_clickhouse_database,
                clickhouse_server_dir: restore.clickhouse_server_dir,
                clickhouse_local_dir: restore.clickhouse_local_dir,
            };
            let outcome = crate::backup::restore(&restore.bundle, config, &options).await?;
            print!("{}", outcome.report.render());
            println!(
                "target: sqlite={} secrets={} flows={} clickhouse_database={}",
                outcome.target_sqlite.display(),
                outcome.target_secrets_dir.display(),
                outcome.target_flows_dir.display(),
                outcome.target_clickhouse_database
            );
            println!(
                "backup restore: {}",
                if outcome.report.ok { "OK" } else { "FAILED" }
            );
            if outcome.report.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!(
                    "backup restore verification failed for target environment ({} sqlite)",
                    outcome.target_sqlite.display()
                );
                Ok(ExitCode::from(1))
            }
        }
    }
}

// --- migrate / schema status ---------------------------------------------

/// One applied SQLite migration row, matching the backup manifest shape.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SqliteMigrationInfo {
    version: i64,
    description: String,
    success: bool,
}

/// SQLite part of `sentinel migrate` output.
#[derive(Debug, Serialize)]
struct MigrateSqliteReport {
    path: String,
    applied_before: Vec<i64>,
    applied_after: Vec<i64>,
    newly_applied: Vec<i64>,
    migrations: Vec<SqliteMigrationInfo>,
}

/// ClickHouse part of `sentinel migrate` output.
#[derive(Debug, Serialize)]
struct MigrateClickHouseReport {
    database: String,
    url: String,
    applied_before: Vec<String>,
    applied_after: Vec<String>,
    newly_applied: Vec<String>,
}

#[derive(Debug, Serialize)]
struct MigrateReport {
    sqlite: Option<MigrateSqliteReport>,
    clickhouse: Option<MigrateClickHouseReport>,
}

#[derive(Debug, Serialize)]
struct SchemaSqliteStatus {
    path: String,
    migrations: Vec<SqliteMigrationInfo>,
    applied_config_version: Option<i64>,
    tables: BTreeMap<String, u64>,
}

#[derive(Debug, Serialize)]
struct SchemaClickHouseStatus {
    database: String,
    reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    schema_versions: Vec<String>,
    tables: BTreeMap<String, u64>,
}

#[derive(Debug, Serialize)]
struct SchemaStatusReport {
    sqlite: SchemaSqliteStatus,
    clickhouse: SchemaClickHouseStatus,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ChSchemaVersionRow {
    version: String,
}

#[derive(Debug, clickhouse::Row, Deserialize)]
struct ChCountRow {
    n: u64,
}

/// Resolve the configuration `serve` would use without writing anything.
async fn effective_config_for_cli(config: &Config) -> Config {
    match crate::observe::open_existing_sqlite_read_only(&config.storage.sqlite.path).await {
        Ok(Some(pool)) => crate::settings::applied_config_read_only(&pool, config)
            .await
            .unwrap_or_else(|| config.clone()),
        _ => config.clone(),
    }
}

/// Replace configured secret values and URL userinfo in an error string.
fn redact_config_secrets(text: &str, config: &Config) -> String {
    let mut out = text.to_owned();
    let password = &config.storage.clickhouse.password;
    if !password.is_empty() {
        out = out.replace(password, "***");
    }
    for source in &config.rules.sources {
        if let Some(key) = source.auth_key.as_deref()
            && !key.is_empty()
        {
            out = out.replace(key, "***");
        }
    }
    if let Some(userinfo) = clickhouse_url_userinfo(&config.storage.clickhouse.url) {
        out = out.replace(userinfo, "***");
    }
    out
}

/// `user:pass` portion of a ClickHouse URL, when one is present.
fn clickhouse_url_userinfo(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let (userinfo, _) = authority.rsplit_once('@')?;
    Some(userinfo)
}

fn sanitized_clickhouse_url(url: &str) -> String {
    match (url.split_once("://"), clickhouse_url_userinfo(url)) {
        (Some((scheme, rest)), Some(userinfo)) => {
            let without = rest.replacen(&format!("{userinfo}@"), "", 1);
            format!("{scheme}://{without}")
        }
        _ => url.to_owned(),
    }
}

async fn read_sqlite_migrations(pool: &sqlx::SqlitePool) -> Result<Vec<SqliteMigrationInfo>> {
    let exists: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_optional(pool)
    .await
    .context("cannot inspect _sqlx_migrations")?;
    if exists.is_none() {
        return Ok(Vec::new());
    }
    let rows =
        sqlx::query("SELECT version, description, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await
            .context("cannot read _sqlx_migrations")?;
    let mut migrations = Vec::with_capacity(rows.len());
    for row in rows {
        migrations.push(SqliteMigrationInfo {
            version: row.try_get("version").context("decode migration version")?,
            description: row
                .try_get("description")
                .context("decode migration description")?,
            success: row
                .try_get::<i64, _>("success")
                .context("decode migration success")?
                != 0,
        });
    }
    Ok(migrations)
}

async fn migrate_sqlite_component(config: &Config) -> Result<MigrateSqliteReport> {
    let path = &config.storage.sqlite.path;
    let store = SqliteStore::connect(path)
        .await
        .with_context(|| format!("failed to open SQLite database {}", path.display()))?;
    let before = read_sqlite_migrations(store.pool())
        .await
        .with_context(|| format!("failed to read SQLite migrations from {}", path.display()))?;
    store
        .migrate()
        .await
        .with_context(|| format!("failed to migrate SQLite database {}", path.display()))?;
    let after = read_sqlite_migrations(store.pool())
        .await
        .with_context(|| format!("failed to read SQLite migrations from {}", path.display()))?;
    let before_versions: BTreeSet<i64> = before.iter().map(|migration| migration.version).collect();
    let newly_applied = after
        .iter()
        .filter(|migration| !before_versions.contains(&migration.version))
        .map(|migration| migration.version)
        .collect();
    Ok(MigrateSqliteReport {
        path: path.display().to_string(),
        applied_before: before.iter().map(|migration| migration.version).collect(),
        applied_after: after.iter().map(|migration| migration.version).collect(),
        newly_applied,
        migrations: after,
    })
}

async fn read_clickhouse_schema_versions(store: &ClickHouseStore) -> Result<Vec<String>> {
    let tables = store
        .list_tables()
        .await
        .context("failed to list ClickHouse tables")?;
    if !tables.iter().any(|table| table == "schema_migrations") {
        return Ok(Vec::new());
    }
    let timeout = store.operation_timeout();
    let rows = tokio::time::timeout(timeout, async {
        store
            .bootstrap_client()
            .query("SELECT DISTINCT version FROM ?.schema_migrations ORDER BY version")
            .bind(clickhouse::sql::Identifier(store.database()))
            .fetch_all::<ChSchemaVersionRow>()
            .await
    })
    .await
    .map_err(|_| anyhow!("timed out after {} ms", timeout.as_millis()))?
    .context("failed to read ClickHouse schema_migrations")?;
    Ok(rows.into_iter().map(|row| row.version).collect())
}

async fn migrate_clickhouse_component(
    effective_config: &Config,
) -> Result<MigrateClickHouseReport> {
    let ch_config = &effective_config.storage.clickhouse;
    let store = ClickHouseStore::connect(ch_config)
        .await
        .context("cannot build the ClickHouse client")?;
    let before = read_clickhouse_schema_versions(&store).await?;
    let newly_applied = store
        .migrate()
        .await
        .context("failed to apply ClickHouse migrations")?;
    let after = read_clickhouse_schema_versions(&store).await?;
    Ok(MigrateClickHouseReport {
        database: ch_config.database.clone(),
        url: sanitized_clickhouse_url(&ch_config.url),
        applied_before: before,
        applied_after: after,
        newly_applied,
    })
}

async fn run_migrate(args: &MigrateArgs, config: &Config) -> Result<ExitCode> {
    let mut report = MigrateReport {
        sqlite: None,
        clickhouse: None,
    };
    if !args.clickhouse_only {
        let sqlite = migrate_sqlite_component(config).await?;
        if !args.json {
            println!(
                "sqlite: path={} applied_before=[{}] applied_after=[{}] new=[{}]",
                sqlite.path,
                sqlite
                    .applied_before
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                sqlite
                    .applied_after
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                sqlite
                    .newly_applied
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
        report.sqlite = Some(sqlite);
    }
    if !args.sqlite_only {
        let effective = effective_config_for_cli(config).await;
        let clickhouse = match migrate_clickhouse_component(&effective).await {
            Ok(report) => report,
            Err(err) => {
                let detail = redact_config_secrets(&format!("{err:#}"), &effective);
                return Err(anyhow!(
                    "ClickHouse migration failed for database '{}' at {}: {detail}",
                    effective.storage.clickhouse.database,
                    sanitized_clickhouse_url(&effective.storage.clickhouse.url)
                ));
            }
        };
        if !args.json {
            println!(
                "clickhouse: database={} applied_before=[{}] applied_after=[{}] new=[{}]",
                clickhouse.database,
                clickhouse.applied_before.join(","),
                clickhouse.applied_after.join(","),
                clickhouse.newly_applied.join(",")
            );
        }
        report.clickhouse = Some(clickhouse);
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("migrate: OK");
    }
    Ok(ExitCode::SUCCESS)
}

fn ensure_simple_identifier(kind: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return Err(anyhow!(
            "unsupported {kind} {value:?}: only ASCII letters, digits and '_' are allowed"
        ));
    }
    Ok(())
}

async fn collect_sqlite_status(config: &Config) -> Result<SchemaSqliteStatus> {
    let path = &config.storage.sqlite.path;
    let pool = crate::observe::open_existing_sqlite_read_only(path)
        .await
        .map_err(|err| anyhow!("{err}"))?;
    let Some(pool) = pool else {
        return Err(anyhow!("SQLite database {} does not exist", path.display()));
    };
    let migrations = read_sqlite_migrations(&pool).await?;
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master \
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .context("cannot list SQLite tables")?;
    let mut tables = BTreeMap::new();
    for name in &names {
        let sql = format!("SELECT count(*) FROM {}", quote_sqlite_ident(name));
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&pool)
            .await
            .with_context(|| format!("cannot count SQLite table {name}"))?;
        tables.insert(name.clone(), u64::try_from(count).unwrap_or(0));
    }
    let applied_config_version = if names.iter().any(|name| name == "config_versions") {
        sqlx::query_scalar::<_, i64>(
            "SELECT version FROM config_versions WHERE status = 'applied' \
             ORDER BY version DESC LIMIT 1",
        )
        .fetch_optional(&pool)
        .await
        .context("cannot read the applied configuration version")?
    } else {
        None
    };
    drop(pool);
    Ok(SchemaSqliteStatus {
        path: path.display().to_string(),
        migrations,
        applied_config_version,
        tables,
    })
}

fn quote_sqlite_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

async fn read_clickhouse_table_counts(store: &ClickHouseStore) -> Result<BTreeMap<String, u64>> {
    ensure_simple_identifier("ClickHouse database", store.database())?;
    let tables = store
        .list_tables()
        .await
        .context("failed to list ClickHouse tables")?;
    let timeout = store.operation_timeout();
    let mut counts = BTreeMap::new();
    for table in tables {
        ensure_simple_identifier("ClickHouse table", &table)?;
        let sql = format!(
            "SELECT count() AS n FROM `{}`.`{}`",
            store.database(),
            table
        );
        let row = tokio::time::timeout(timeout, async {
            store
                .bootstrap_client()
                .query(sql.as_str())
                .fetch_one::<ChCountRow>()
                .await
        })
        .await
        .map_err(|_| {
            anyhow!(
                "ClickHouse count for {table} timed out after {} ms",
                timeout.as_millis()
            )
        })?
        .with_context(|| format!("failed to count ClickHouse table {table}"))?;
        counts.insert(table, row.n);
    }
    Ok(counts)
}

async fn collect_clickhouse_status(effective_config: &Config) -> SchemaClickHouseStatus {
    let ch_config = &effective_config.storage.clickhouse;
    let database = ch_config.database.clone();
    let failure = |detail: String| SchemaClickHouseStatus {
        database: database.clone(),
        reachable: false,
        error: Some(redact_config_secrets(&detail, effective_config)),
        schema_versions: Vec::new(),
        tables: BTreeMap::new(),
    };
    let store = match ClickHouseStore::connect(ch_config).await {
        Ok(store) => store,
        Err(err) => return failure(format!("{err:#}")),
    };
    let result = async {
        store.ping().await.context("ping failed")?;
        let schema_versions = read_clickhouse_schema_versions(&store).await?;
        let tables = read_clickhouse_table_counts(&store).await?;
        Ok::<_, anyhow::Error>((schema_versions, tables))
    }
    .await;
    match result {
        Ok((schema_versions, tables)) => SchemaClickHouseStatus {
            database,
            reachable: true,
            error: None,
            schema_versions,
            tables,
        },
        Err(err) => failure(format!("{err:#}")),
    }
}

async fn run_schema(args: &SchemaArgs, config: &Config) -> Result<ExitCode> {
    match &args.command {
        SchemaCommand::Status(status) => {
            let sqlite = collect_sqlite_status(config).await?;
            let effective = effective_config_for_cli(config).await;
            let clickhouse = collect_clickhouse_status(&effective).await;
            let clickhouse_ok = clickhouse.reachable;
            let report = SchemaStatusReport { sqlite, clickhouse };
            if status.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "sqlite: path={} migrations=[{}] applied_config_version={} tables={}",
                    report.sqlite.path,
                    report
                        .sqlite
                        .migrations
                        .iter()
                        .map(|migration| migration.version.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    report
                        .sqlite
                        .applied_config_version
                        .map_or_else(|| "-".to_owned(), |version| version.to_string()),
                    report
                        .sqlite
                        .tables
                        .iter()
                        .map(|(name, rows)| format!("{name}={rows}"))
                        .collect::<Vec<_>>()
                        .join(",")
                );
                println!(
                    "clickhouse: database={} reachable={} schema=[{}] tables={}{}",
                    report.clickhouse.database,
                    report.clickhouse.reachable,
                    report.clickhouse.schema_versions.join(","),
                    report
                        .clickhouse
                        .tables
                        .iter()
                        .map(|(name, rows)| format!("{name}={rows}"))
                        .collect::<Vec<_>>()
                        .join(","),
                    report
                        .clickhouse
                        .error
                        .as_deref()
                        .map(|err| format!(" error={err}"))
                        .unwrap_or_default()
                );
            }
            if clickhouse_ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
    }
}
/// The AF_PACKET Suricata template, embedded so the installed binary does not
/// depend on the source tree. `deploy/suricata/README.md` documents the
/// placeholders.
const SURICATA_TEMPLATE_AF_PACKET: &str =
    include_str!("../../../deploy/suricata/suricata-af-packet.yaml.tmpl");
/// The AF_XDP Suricata template, embedded for the same reason.
const SURICATA_TEMPLATE_AF_XDP: &str =
    include_str!("../../../deploy/suricata/suricata-af-xdp.yaml.tmpl");
/// EVE `stats` interval used when `--stats-interval` is not given.
const DEFAULT_STATS_INTERVAL: u32 = 10;

/// Effective paths of a rendered configuration, echoed to the caller so
/// scripts do not have to parse YAML.
struct RenderedCapture {
    /// Where the file was written.
    out: PathBuf,
    /// EVE socket the template points at.
    eve_socket: PathBuf,
    /// Suricata command socket the template points at.
    command_socket: PathBuf,
    /// Alert-triggered ring directory.
    ring_dir: PathBuf,
}

/// Render the Suricata configuration and install it at the output path.
fn run_capture_render(args: &CaptureRenderArgs, config: &Config) -> ExitCode {
    match render_capture_config(args, config) {
        Ok(rendered) => {
            println!("rendered {}", rendered.out.display());
            // `scripts/suricata-dev.sh` reads these back; keep the `key=value`
            // shape stable.
            println!("eve_socket={}", rendered.eve_socket.display());
            println!("command_socket={}", rendered.command_socket.display());
            println!("ring_dir={}", rendered.ring_dir.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            log_error(&err);
            ExitCode::from(1)
        }
    }
}

/// Render the default Suricata YAML from `config` without writing it.
///
/// Used by settings apply so the template substitution has one implementation.
pub(crate) fn render_suricata_yaml(config: &Config) -> Result<String> {
    let args = CaptureRenderArgs {
        out: None,
        engine: None,
        interface: None,
        threads: None,
        promisc: None,
        home_net: None,
        eve_socket: None,
        command_socket: None,
        ring_dir: None,
        rule_dir: None,
        stats_interval: None,
    };
    let (rendered, _, _) = build_capture_config(&args, config)?;
    Ok(rendered)
}

/// Build the rendered YAML and write it atomically.
///
/// The template is written to a sibling temporary file and renamed into place,
/// so a Suricata that re-reads the file never sees a half-written document.
fn render_capture_config(args: &CaptureRenderArgs, config: &Config) -> Result<RenderedCapture> {
    let (rendered, rendered_capture, log_dir) = build_capture_config(args, config)?;
    // Suricata refuses to start when its default-log-dir does not exist, so
    // `capture render` creates it alongside the configuration parent.
    std::fs::create_dir_all(&log_dir)
        .with_context(|| format!("cannot create {}", log_dir.display()))?;
    write_atomically(&rendered_capture.out, &rendered)?;
    Ok(rendered_capture)
}

/// Build the rendered YAML plus its effective paths and log directory.
fn build_capture_config(
    args: &CaptureRenderArgs,
    config: &Config,
) -> Result<(String, RenderedCapture, PathBuf)> {
    let engine = resolve_engine(args.engine.unwrap_or(RenderEngine::Auto), config);
    let template = match engine {
        "af-xdp" => SURICATA_TEMPLATE_AF_XDP,
        "af-packet" => SURICATA_TEMPLATE_AF_PACKET,
        other => anyhow::bail!("unsupported capture engine {other}"),
    };

    let interface = args
        .interface
        .as_deref()
        .unwrap_or_else(|| config.capture_interface());
    if interface.trim().is_empty() {
        anyhow::bail!("capture interface must not be empty");
    }
    let threads = args.threads.unwrap_or(config.capture.threads);
    if threads == 0 {
        anyhow::bail!("capture.threads must be greater than 0");
    }
    let promisc = args.promisc.unwrap_or(config.capture.promisc);
    let home_net = args
        .home_net
        .clone()
        .unwrap_or_else(|| config.sensor.home_net.join(","));
    if home_net.trim().is_empty() {
        anyhow::bail!("sensor.home_net must not be empty");
    }
    let eve_socket = args
        .eve_socket
        .clone()
        .unwrap_or_else(|| config.suricata.eve_socket.clone());
    let command_socket = args
        .command_socket
        .clone()
        .unwrap_or_else(|| config.suricata.command_socket.clone());
    let ring_dir = args
        .ring_dir
        .clone()
        .unwrap_or_else(|| config.pcap_ring_dir().to_path_buf());
    let rule_dir = args
        .rule_dir
        .clone()
        .unwrap_or_else(|| config.rules.rules_dir.join("current"));
    let log_dir = config.paths.log_dir.join("suricata-log");
    let stats_interval = args.stats_interval.unwrap_or(DEFAULT_STATS_INTERVAL);
    if stats_interval == 0 {
        anyhow::bail!("--stats-interval must be greater than 0");
    }

    if !rule_dir.join("sentinel.rules").is_file() {
        tracing::warn!(
            target: "sentinel::cli",
            "{} has no sentinel.rules; `suricata -T` will fail until `sentinel rules update` runs",
            rule_dir.display()
        );
    }

    let pcap_log = pcap_log_block(config, &ring_dir);
    let values: Vec<(&str, String)> = vec![
        ("interface", yaml_string(interface)),
        ("threads", threads.to_string()),
        (
            "disable_promisc",
            if promisc { "no" } else { "yes" }.to_owned(),
        ),
        ("home_net", yaml_escape(&home_net)),
        ("eve_socket", yaml_string(&eve_socket.to_string_lossy())),
        (
            "command_socket",
            yaml_string(&command_socket.to_string_lossy()),
        ),
        ("ring_dir", yaml_string(&ring_dir.to_string_lossy())),
        ("rule_dir", yaml_string(&rule_dir.to_string_lossy())),
        ("log_dir", yaml_string(&log_dir.to_string_lossy())),
        ("stats_interval", stats_interval.to_string()),
        ("pcap_log_block", pcap_log),
    ];
    let rendered = substitute_placeholders(template, &values)?;
    let out = args
        .out
        .clone()
        .unwrap_or_else(|| config.paths.run_dir.join("suricata.yaml"));
    Ok((
        rendered,
        RenderedCapture {
            out,
            eve_socket,
            command_socket,
            ring_dir,
        },
        log_dir,
    ))
}

/// Render the `pcap-log` output block for the effective `[pcap]` mode.
///
/// `alerts` keeps `conditional: alerts`; `all` writes the whole ring without
/// it; `off` returns an empty string so the template emits no `pcap-log`
/// output at all. The file limit is rendered as raw bytes (Suricata accepts an
/// integer size) and `max-files` from `pcap.ring_max_files`.
fn pcap_log_block(config: &Config, ring_dir: &std::path::Path) -> String {
    let mode = config.pcap.effective_mode();
    if mode == crate::config::PcapMode::Off {
        return String::new();
    }
    let mut block = format!(
        "  - pcap-log:\n      enabled: yes\n      filename: sentinel-alert-%n-%t.pcap\n      dir: {}\n      limit: {}\n      max-files: {}\n      mode: multi",
        yaml_string(&ring_dir.to_string_lossy()),
        config.pcap.ring_file_bytes,
        config.pcap.ring_max_files
    );
    if mode == crate::config::PcapMode::Alerts {
        block.push_str("\n      conditional: alerts");
    }
    block
}

/// Effective template engine. `auto` follows `capture.mode`, and an `auto`
/// capture mode renders AF_PACKET because that is where its fallback ends.
fn resolve_engine(engine: RenderEngine, config: &Config) -> &'static str {
    match engine {
        RenderEngine::AfPacket => "af-packet",
        RenderEngine::AfXdp => "af-xdp",
        RenderEngine::Auto => match config.capture.mode {
            CaptureMode::AfXdp => "af-xdp",
            CaptureMode::Auto | CaptureMode::AfPacket => "af-packet",
        },
    }
}

/// Replace every `{{name}}` and reject a template with leftovers, so a renamed
/// placeholder cannot silently produce broken YAML. Comment lines are ignored:
/// the template headers mention `{{placeholders}}` as prose.
fn substitute_placeholders(template: &str, values: &[(&str, String)]) -> Result<String> {
    let mut text = template.to_owned();
    for (name, value) in values {
        text = text.replace(&format!("{{{{{name}}}}}"), value);
    }
    if let Some(placeholder) = first_unrendered_placeholder(&text) {
        anyhow::bail!("template placeholder {placeholder} has no value");
    }
    Ok(text)
}

/// First `{{...}}` that survives on a non-comment line.
fn first_unrendered_placeholder(text: &str) -> Option<&str> {
    for line in text.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let Some(start) = line.find("{{") else {
            continue;
        };
        let end = line[start..]
            .find("}}")
            .map_or(line.len(), |offset| start + offset + 2);
        return Some(&line[start..end]);
    }
    None
}

/// Double-quote a YAML scalar.
pub(crate) fn yaml_string(value: &str) -> String {
    format!("\"{}\"", yaml_escape(value))
}

/// Escape the characters that matter inside a double-quoted YAML scalar.
pub(crate) fn yaml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", u32::from(ch));
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Write `contents` to `path` through a temporary sibling and a rename.
fn write_atomically(path: &Path, contents: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", path.display()))?
        .to_string_lossy()
        .into_owned();
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    std::fs::write(&tmp, contents).with_context(|| format!("cannot write {}", tmp.display()))?;
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("cannot move {} into place", path.display()));
    }
    Ok(())
}

/// Write the OpenAPI document to `args.output` or stdout.
///
/// The output is `serde_json::to_string_pretty` plus a trailing newline so the
/// checked-in `docs/openapi.json` matches byte for byte on every run.
fn run_openapi(args: &OpenapiArgs) -> ExitCode {
    let document = crate::api::openapi_document();
    let mut text = match serde_json::to_string_pretty(&document) {
        Ok(text) => text,
        Err(err) => {
            tracing::error!("failed to serialize the OpenAPI document: {err}");
            return ExitCode::from(2);
        }
    };
    text.push('\n');

    match &args.output {
        Some(path) => {
            if let Err(err) = std::fs::write(path, text) {
                tracing::error!("failed to write {}: {err}", path.display());
                return ExitCode::from(1);
            }
            tracing::info!(target: "sentinel::cli", "wrote {}", path.display());
        }
        None => print!("{text}"),
    }

    ExitCode::SUCCESS
}

/// Load `path`, or fall back to [`Config::default`] when the default path does
/// not exist.
///
/// A missing default file is logged as a warning rather than an error: the
/// binary must run on a fresh host before `sentinel.toml` exists. A path the
/// operator named explicitly with `--config` must exist; silently using the
/// defaults there hides a typo.
pub fn load_config(path: &Path, explicit: bool) -> Result<Config> {
    if path.is_file() {
        Ok(Config::load(path)?)
    } else if explicit {
        anyhow::bail!("configuration file {} does not exist", path.display())
    } else {
        tracing::warn!(
            target: "sentinel::cli",
            "configuration file {} not found; using built-in defaults",
            path.display()
        );
        Ok(Config::default())
    }
}

fn log_error(err: &anyhow::Error) {
    tracing::error!("{err:#}");
}

/// Open and migrate the SQLite database every `asset`/`geoip` command needs.
async fn open_sqlite(config: &Config) -> Result<SqliteStore> {
    let path = &config.storage.sqlite.path;
    let store = SqliteStore::connect(path)
        .await
        .with_context(|| format!("failed to open SQLite database {}", path.display()))?;
    store
        .migrate()
        .await
        .context("failed to migrate the SQLite schema")?;
    Ok(store)
}

/// Run `sentinel asset ...`.
///
/// These commands write the same SQLite tables the resident consumer reads, so
/// an asset added here is picked up by a running `sentinel serve` at its next
/// refresh (every `enrich::REFRESH_INTERVAL`).
async fn run_asset(args: AssetArgs, config: &Config) -> Result<ExitCode> {
    let store = open_sqlite(config).await?;
    let service = AssetService::load(store.pool().clone()).await?;

    match args.command {
        AssetCommand::List(list) => {
            let assets = service.list_assets().await?;
            if list.json {
                let payload: Vec<serde_json::Value> = assets.iter().map(asset_json).collect();
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if assets.is_empty() {
                println!("no assets defined");
            } else {
                print_assets(&assets);
            }
        }
        AssetCommand::Add(add) => {
            // One transaction: a bad `--cidr` or a network taken by another
            // asset leaves no half-created asset behind.
            let asset = service
                .create_asset_with_networks(
                    &NewAsset {
                        name: add.name,
                        asset_type: add.asset_type,
                        group: add.group,
                        owner: add.owner,
                        criticality: add.criticality,
                        tags: add.tags,
                        description: add.description,
                    },
                    &add.networks,
                )
                .await?;
            println!("created asset {} ({})", asset.name, asset.id);
            for network in &asset.networks {
                println!("assigned {} (network {})", network.cidr, network.id);
            }
        }
        AssetCommand::Remove(remove) => {
            let asset = service
                .get_asset(&remove.asset)
                .await?
                .ok_or_else(|| anyhow::anyhow!("no asset named or id {0:?}", remove.asset))?;
            service.delete_asset(&asset.id).await?;
            println!("deleted asset {} ({})", asset.name, asset.id);
        }
        AssetCommand::NetAdd(add) => {
            let network = service
                .add_network(&add.asset, &add.cidr, add.note.as_deref())
                .await?;
            println!(
                "assigned {} to {} (network {})",
                network.cidr, add.asset, network.id
            );
        }
        AssetCommand::NetRemove(remove) => {
            service.remove_network(&remove.network_id).await?;
            println!("removed network {}", remove.network_id);
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn print_assets(assets: &[Asset]) {
    println!(
        "{:<36} {:<12} {:<10} {:<16} NETWORKS (network id)",
        "ID", "NAME", "CRITICALITY", "GROUP"
    );
    for asset in assets {
        // The network id is printed next to the CIDR because that is what
        // `sentinel asset net-remove` takes.
        let networks: Vec<String> = asset
            .networks
            .iter()
            .map(|network| format!("{} ({})", network.cidr, network.id))
            .collect();
        println!(
            "{:<36} {:<12} {:<10} {:<16} {}",
            asset.id,
            asset.name,
            asset.criticality.as_str(),
            asset.group.as_deref().unwrap_or("-"),
            if networks.is_empty() {
                "-".to_owned()
            } else {
                networks.join(", ")
            }
        );
    }
}

fn asset_json(asset: &Asset) -> serde_json::Value {
    serde_json::json!({
        "id": asset.id,
        "name": asset.name,
        "type": asset.asset_type.as_str(),
        "group": asset.group,
        "owner": asset.owner,
        "criticality": asset.criticality.as_str(),
        "tags": asset.tags,
        "description": asset.description,
        "networks": asset
            .networks
            .iter()
            .map(|network| serde_json::json!({
                "id": network.id,
                "cidr": network.cidr,
                "note": network.note,
            }))
            .collect::<Vec<_>>(),
    })
}

/// JSON payload of `sentinel user list --json`; timestamps stay UTC RFC 3339.
fn user_list_json(users: &[auth::UserRecord]) -> Vec<serde_json::Value> {
    users
        .iter()
        .map(|user| {
            serde_json::json!({
                "id": user.id,
                "username": user.username,
                "role": user.role.as_str(),
                "disabled": user.disabled,
                "created_at": user.created_at,
                "updated_at": user.updated_at,
            })
        })
        .collect()
}

/// Human-readable table of `sentinel user list`; `CREATED` is Beijing time.
fn render_user_list_text(users: &[auth::UserRecord]) -> String {
    let mut out = format!(
        "{:<36} {:<24} {:<8} {:<8} CREATED\n",
        "ID", "USERNAME", "ROLE", "DISABLED"
    );
    for user in users {
        out.push_str(&format!(
            "{:<36} {:<24} {:<8} {:<8} {}\n",
            user.id,
            user.username,
            user.role.as_str(),
            if user.disabled { "yes" } else { "no" },
            format_rfc3339_or_original(&user.created_at)
        ));
    }
    out
}

/// Run `sentinel user ...`.
///
/// These commands write the same SQLite tables `sentinel serve` reads, so a
/// user or token created here is usable on the next request without a restart.
async fn run_user(args: UserArgs, config: &Config) -> Result<ExitCode> {
    let store = open_sqlite(config).await?;
    let password_config = crate::auth::PasswordConfig {
        memory_kib: config.auth.argon2_memory_kib,
        iterations: config.auth.argon2_iterations,
    };

    match args.command {
        UserCommand::Add(add) => {
            let password = read_password(add.password_stdin, "Password: ")?;
            auth::check_password_policy(&password, config.auth.password_min_length)?;
            let record = auth::create_user(
                store.pool(),
                &add.username,
                &password,
                add.role,
                password_config,
            )
            .await?;
            audit::record(
                store.pool(),
                None,
                "user.create",
                "user",
                Some(&record.id),
                audit::SUCCESS,
                Some("cli"),
            )
            .await?;
            println!(
                "created user {} ({}) with role {}",
                record.username, record.id, record.role
            );
        }
        UserCommand::List(list) => {
            let users = auth::list_users(store.pool()).await?;
            if list.json {
                let payload = user_list_json(&users);
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if users.is_empty() {
                println!("no users defined");
            } else {
                print!("{}", render_user_list_text(&users));
            }
        }
        UserCommand::Passwd(passwd) => {
            let password = read_password(passwd.password_stdin, "New password: ")?;
            auth::check_password_policy(&password, config.auth.password_min_length)?;
            let change =
                auth::set_password(store.pool(), &passwd.username, &password, password_config)
                    .await?;
            audit::record(
                store.pool(),
                None,
                "user.password",
                "user",
                Some(&passwd.username),
                audit::SUCCESS,
                Some("cli"),
            )
            .await?;
            println!(
                "updated password for {} (revoked {} session(s) and {} API token(s))",
                passwd.username, change.sessions_removed, change.tokens_removed
            );
        }
        UserCommand::Reset(reset) => {
            if auth::find_user(store.pool(), &reset.username)
                .await?
                .is_none()
            {
                anyhow::bail!("no user {:?}", reset.username);
            }
            let temporary =
                auth::generate_policy_temporary_password(config.auth.password_min_length)?;
            let change =
                auth::set_password(store.pool(), &reset.username, &temporary, password_config)
                    .await?;
            audit::record(
                store.pool(),
                None,
                "user.reset",
                "user",
                Some(&reset.username),
                audit::SUCCESS,
                Some("cli"),
            )
            .await?;
            eprintln!(
                "reset password for {} (revoked {} session(s) and {} API token(s)); \
                 this temporary password is shown once, store it now",
                reset.username, change.sessions_removed, change.tokens_removed
            );
            println!("{temporary}");
        }
        UserCommand::Disable(disable) => {
            auth::disable_user(store.pool(), &disable.username).await?;
            audit::record(
                store.pool(),
                None,
                "user.disable",
                "user",
                Some(&disable.username),
                audit::SUCCESS,
                Some("cli"),
            )
            .await?;
            println!("disabled {} and removed its sessions", disable.username);
        }
        UserCommand::Token(token_args) => match token_args.command {
            UserTokenCommand::Create(create) => {
                let user = auth::find_user(store.pool(), &create.username)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("no user {:?}", create.username))?;
                let name = create
                    .name
                    .or_else(|| {
                        Some(format!(
                            "cli-{}",
                            chrono::Utc::now().format("%Y%m%dT%H%M%SZ")
                        ))
                    })
                    .expect("a name is always produced");
                let ttl_days = create.ttl_days.unwrap_or(config.auth.token_ttl_days);
                let created = auth::token::create_api_token(
                    store.pool(),
                    &user.id,
                    &name,
                    create.scope,
                    ttl_days,
                    chrono::Utc::now(),
                )
                .await?;
                audit::record(
                    store.pool(),
                    None,
                    "token.create",
                    "api_token",
                    Some(&created.summary.id),
                    audit::SUCCESS,
                    Some("cli"),
                )
                .await?;
                // Only the plaintext secret goes to stdout, so a script can
                // capture it with `$(...)`; the explanation goes to stderr.
                eprintln!(
                    "token {} for {} (scope {}, expires {}) — shown once, store it now",
                    created.summary.id,
                    user.username,
                    created.summary.scope.as_str(),
                    created
                        .summary
                        .expires_at
                        .as_deref()
                        .map(format_rfc3339_or_original)
                        .unwrap_or_else(|| "never".to_owned())
                );
                println!("{}", created.secret);
            }
            UserTokenCommand::List(list) => {
                let user = auth::find_user(store.pool(), &list.username)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("no user {:?}", list.username))?;
                let items =
                    auth::token::list_tokens(store.pool(), &user.id, chrono::Utc::now()).await?;
                if list.json {
                    let payload: Vec<serde_json::Value> = items
                        .iter()
                        .map(|token| {
                            serde_json::json!({
                                "id": token.id,
                                "name": token.name,
                                "scope": token.scope.as_str(),
                                "expires_at": token.expires_at,
                                "last_used_at": token.last_used_at,
                                "created_at": token.created_at,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else if items.is_empty() {
                    println!("no active tokens for {}", user.username);
                } else {
                    println!(
                        "{:<36} {:<24} {:<6} {:<26} LAST USED",
                        "ID", "NAME", "SCOPE", "EXPIRES"
                    );
                    for token in items {
                        println!(
                            "{:<36} {:<24} {:<6} {:<26} {}",
                            token.id,
                            token.name,
                            token.scope.as_str(),
                            token
                                .expires_at
                                .as_deref()
                                .map(format_rfc3339_or_original)
                                .unwrap_or_else(|| "never".to_owned()),
                            token
                                .last_used_at
                                .as_deref()
                                .map(format_rfc3339_or_original)
                                .unwrap_or_else(|| "-".to_owned())
                        );
                    }
                }
            }
            UserTokenCommand::Delete(delete) => {
                let removed = auth::token::delete_token_any(store.pool(), &delete.id).await?;
                audit::record(
                    store.pool(),
                    None,
                    "token.delete",
                    "api_token",
                    Some(&delete.id),
                    if removed {
                        audit::SUCCESS
                    } else {
                        audit::FAILURE
                    },
                    Some("cli"),
                )
                .await?;
                if !removed {
                    anyhow::bail!("no token {}", delete.id);
                }
                println!("deleted token {} (it stops working immediately)", delete.id);
            }
        },
    }

    Ok(ExitCode::SUCCESS)
}

/// Read a password from stdin. `--password-stdin` consumes the first line
/// without a prompt, which keeps credentials out of argv in scripts; otherwise
/// the terminal prompt hides the input.
fn read_password(from_stdin: bool, prompt: &str) -> Result<String> {
    if from_stdin {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("failed to read the password from stdin")?;
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    } else {
        Ok(rpassword::prompt_password(prompt).context("failed to read the password")?)
    }
}

/// Run `sentinel geoip ...`.
async fn run_geoip(args: GeoipArgs, config: &Config) -> Result<ExitCode> {
    let store = open_sqlite(config).await?;

    match args.command {
        GeoipCommand::Show(show) => {
            let status = read_status(Some(store.pool()), &config.geoip, chrono::Utc::now()).await?;
            if show.json {
                println!("{}", serde_json::to_string_pretty(&status_json(&status))?);
            } else {
                print_status(&status);
            }
            Ok(ExitCode::SUCCESS)
        }
        GeoipCommand::Reload => {
            let geoip = GeoIpStore::load(Some(store.pool().clone()), &config.geoip).await;
            let status = geoip.status(chrono::Utc::now()).await?;
            print_status(&status);
            if config.geoip.enabled && status.files.is_empty() {
                tracing::error!(
                    target: "sentinel::cli",
                    "no .mmdb database loaded from {}",
                    config.geoip.dir.display()
                );
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_status(status: &GeoIpStatus) {
    println!(
        "geoip enabled={} dir={} warning_days={}",
        status.enabled,
        status.dir.display(),
        status.warning_days
    );
    if status.files.is_empty() {
        println!("no database recorded; run `sentinel geoip reload` after copying a .mmdb file");
    }
    for file in &status.files {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            file.kind,
            file.path,
            file.version.as_deref().unwrap_or("-"),
            file.source.as_deref().unwrap_or("-"),
            file.build_date
                .map_or_else(|| "-".to_owned(), format_datetime),
            file.sha256
        );
    }
    for (kind, state) in [("city", &status.city), ("asn", &status.asn)] {
        match (state.newest_build_date, state.age_days) {
            (Some(newest), Some(days)) => println!(
                "{kind}: newest build {} ({} days old){}",
                format_datetime(newest),
                days,
                if state.expired {
                    " — EXPIRED, update the database"
                } else {
                    ""
                }
            ),
            _ => println!("{kind}: no database recorded"),
        }
    }
}

fn status_json(status: &GeoIpStatus) -> serde_json::Value {
    serde_json::json!({
        "enabled": status.enabled,
        "dir": status.dir.display().to_string(),
        "warning_days": status.warning_days,
        "expired": status.expired,
        "city": kind_json(&status.city),
        "asn": kind_json(&status.asn),
        "files": status
            .files
            .iter()
            .map(|file| serde_json::json!({
                "kind": file.kind.as_str(),
                "path": file.path,
                "source": file.source,
                "version": file.version,
                "build_date": file.build_date.map(|date| {
                    date.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                }),
                "sha256": file.sha256,
            }))
            .collect::<Vec<_>>(),
    })
}

fn kind_json(status: &crate::enrich::geoip::GeoIpKindStatus) -> serde_json::Value {
    serde_json::json!({
        "files": status.files,
        "expired": status.expired,
        "age_days": status.age_days,
        "newest_build_date": status
            .newest_build_date
            .map(|date| date.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
    })
}

/// Read a labels TSV from a regular file without loading oversized input.
///
/// Rejects devices, FIFOs and other non-regular files before opening them
/// (opening a FIFO could block). Reads at most `MAX_IMPORT_BYTES + 1` bytes so
/// an oversized file or `/dev/zero`-style source cannot grow memory without
/// bound; `parse_tsv` still enforces the same limit as a library-level guard.
fn read_labels_file(path: &Path) -> Result<String> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if !meta.is_file() {
        return Err(anyhow!(
            "cannot read {}: not a regular file",
            path.display()
        ));
    }
    let file =
        std::fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("cannot read {}", path.display()))?;
    if !meta.is_file() {
        return Err(anyhow!(
            "cannot read {}: not a regular file",
            path.display()
        ));
    }
    let limit = crate::labels::MAX_IMPORT_BYTES;
    let take = u64::try_from(limit).map_or(u64::MAX, |value| value.saturating_add(1));
    let mut bytes = Vec::new();
    file.take(take)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", path.display()))?;
    if bytes.len() > limit {
        return Err(anyhow!(
            "labels file {} is too large (limit {limit} bytes)",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map_err(|err| anyhow!("labels file {} is not valid UTF-8: {err}", path.display()))
}

/// Run `sentinel labels ...`.
///
/// These commands write the same SQLite table the resident API reads, so
/// changes take effect in a running `sentinel serve` within its 15 second
/// refresh interval without a restart.
async fn run_labels(args: LabelsArgs, config: &Config) -> Result<ExitCode> {
    let store = open_sqlite(config).await?;

    match args.command {
        LabelsCommand::Import(import) => {
            let (text, source) = match &import.file {
                Some(path) => (read_labels_file(path)?, crate::labels::LabelSource::Import),
                None => (
                    crate::labels::SEED_TSV.to_owned(),
                    crate::labels::LabelSource::Seed,
                ),
            };
            let entries = crate::labels::parse_tsv(&text)
                .map_err(|message| anyhow!("invalid labels file: {message}"))?;
            let stats =
                crate::labels::import_entries(store.pool(), &entries, import.overwrite, source)
                    .await?;
            println!(
                "imported {} signature labels ({} rows written)",
                stats.total, stats.changed
            );
        }
        LabelsCommand::List(list) => {
            let rows = crate::labels::list_rows(store.pool()).await?;
            if list.json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else if rows.is_empty() {
                println!("no signature labels");
            } else {
                println!(
                    "{:<8} {:<12} {:<8} {:<12} {:<28} LABEL_ZH",
                    "ID", "SIGNATURE_ID", "SOURCE", "UPDATED_AT", "SIGNATURE"
                );
                for row in rows {
                    println!(
                        "{:<8} {:<12} {:<8} {:<12} {:<28} {}",
                        row.id,
                        row.signature_id,
                        row.source,
                        row.updated_at,
                        row.signature,
                        row.label_zh
                    );
                }
            }
        }
        LabelsCommand::Clear(clear) => {
            let deleted =
                crate::labels::clear_rows(store.pool(), clear.source.map(Into::into)).await?;
            println!("deleted {deleted} signature label row(s)");
        }
    }

    Ok(ExitCode::SUCCESS)
}

/// Run `sentinel rules ...`.
///
/// Resolves the same effective configuration and active secrets `serve`
/// would use (read-only: an existing SQLite applied snapshot wins over the
/// config file, pending secrets never apply, and a missing/unreadable
/// database falls back to the file configuration). Opening SQLite and
/// ClickHouse for writes is lazy per subcommand: `--check`, `status` and
/// `list-sources` only read existing state and never create or migrate a
/// database.
async fn run_rules(args: RulesArgs, config: &Config) -> Result<ExitCode> {
    let effective = effective_config_for_cli(config).await;
    let config = &effective;
    match args.command {
        RulesCommand::Update(update) => {
            if update.check {
                let outcome = rules::check_with_options(config, update.force).await?;
                print_update(&outcome);
                println!("check only; current was not changed");
                return Ok(ExitCode::SUCCESS);
            }
            let sqlite = open_sqlite(config).await?;
            let clickhouse = rule_clickhouse(config).await;
            let outcome = rules::update_with_config(
                config,
                sqlite.pool(),
                clickhouse.as_ref(),
                UpdateOptions {
                    check_only: false,
                    force: update.force,
                },
            )
            .await?;
            print_update(&outcome);
            Ok(ExitCode::SUCCESS)
        }
        RulesCommand::Status(status) => {
            let report = rules::status(config)?;
            if status.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_rules_status(config, &report);
            }
            Ok(ExitCode::SUCCESS)
        }
        RulesCommand::Rollback => {
            let sqlite = open_sqlite(config).await?;
            let clickhouse = rule_clickhouse(config).await;
            let outcome =
                rules::rollback_with_config(config, sqlite.pool(), clickhouse.as_ref()).await?;
            print_update(&outcome);
            Ok(ExitCode::SUCCESS)
        }
        RulesCommand::ListSources(list) => {
            let sources = rules::list_sources(config)?;
            if list.json {
                println!("{}", serde_json::to_string_pretty(&sources)?);
            } else {
                for source in &sources {
                    println!(
                        "{:<24} {:<8} {:<10} rules={:<6} fail={} retry={} {}",
                        source.name,
                        if source.enabled {
                            "enabled"
                        } else {
                            "disabled"
                        },
                        source.status,
                        source.rules,
                        source.consecutive_failures,
                        source
                            .next_retry
                            .map(format_datetime)
                            .unwrap_or_else(|| "-".to_owned()),
                        source.message.as_deref().unwrap_or("")
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Run `sentinel sensor ...`.
async fn run_sensor(args: SensorArgs, config: &Config) -> Result<ExitCode> {
    match args.command {
        SensorCommand::Status(status) => {
            let report = crate::observe::collect_sensor_status(config, chrono::Utc::now()).await;
            if status.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", crate::observe::render_sensor_status(&report));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Best-effort ClickHouse client for the rules history; a down server only
/// drops the history rows.
async fn rule_clickhouse(config: &Config) -> Option<ClickHouseStore> {
    match ClickHouseStore::connect(&config.storage.clickhouse).await {
        Ok(store) => match store.migrate().await {
            Ok(_) => Some(store),
            Err(err) => {
                tracing::warn!(
                    target: "sentinel::cli",
                    "ClickHouse is not ready ({err:#}); rule_updates will not be written"
                );
                Some(store)
            }
        },
        Err(err) => {
            tracing::warn!(target: "sentinel::cli", "cannot build the ClickHouse client: {err:#}");
            None
        }
    }
}

fn print_update(outcome: &rules::UpdateOutcome) {
    println!(
        "{}: version={} rules={} +{} -{} ~{}{}",
        if outcome.check_only {
            "check"
        } else if outcome.rolled_back {
            "rolled-back"
        } else {
            "update"
        },
        outcome.version.as_deref().unwrap_or("-"),
        outcome.rules,
        outcome.added,
        outcome.removed,
        outcome.changed,
        if outcome.reloaded { ", reloaded" } else { "" }
    );
    if let Some(stats) = &outcome.reload_stats {
        println!(
            "suricata: rules_loaded={} rules_failed={}",
            stats
                .rules_loaded
                .map_or_else(|| "?".to_owned(), |value| value.to_string()),
            stats
                .rules_failed
                .map_or_else(|| "?".to_owned(), |value| value.to_string())
        );
    }
    for source in &outcome.sources {
        println!(
            "  {:<24} {:<12} rules={:<6}{}",
            source.name,
            source.status,
            source.rules,
            source
                .message
                .as_deref()
                .map(|message| format!("  {message}"))
                .unwrap_or_default()
        );
    }
}

fn print_rules_status(config: &Config, status: &rules::RuleStatus) {
    println!(
        "rules enabled={} current={} failures={}{}",
        config.rules.enabled,
        status.current_version.as_deref().unwrap_or("-"),
        status.consecutive_failures,
        status
            .next_retry
            .map(|retry| format!(" next_retry={}", format_datetime(retry)))
            .unwrap_or_default()
    );
    if let Some(update) = &status.last_update {
        println!(
            "last {} at {} version={} rules={} +{} -{} ~{}: {}",
            update.status,
            format_datetime(update.at),
            update.version.as_deref().unwrap_or("-"),
            update.rules,
            update.added,
            update.removed,
            update.changed,
            update.message
        );
    }
    if let Some(error) = &status.last_error {
        println!("last error: {error}");
    }
    for source in status.sources_for(&config.rules) {
        println!(
            "{:<24} {:<8} {:<12} rules={:<6} fail={} retry={} sha={}{}",
            source.name,
            if source.enabled {
                "enabled"
            } else {
                "disabled"
            },
            source.status,
            source.rules,
            source.consecutive_failures,
            source
                .next_retry
                .map(format_datetime)
                .unwrap_or_else(|| "-".to_owned()),
            if source.sha256.is_empty() {
                "-"
            } else {
                &source.sha256[..source.sha256.len().min(12)]
            },
            source
                .message
                .as_deref()
                .map(|message| format!("  {message}"))
                .unwrap_or_default()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_definition_is_sane() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn doctor_accepts_global_config_before_the_subcommand() {
        let cli = Cli::try_parse_from(["sentinel", "--config", "/tmp/x.toml", "doctor"]).unwrap();
        assert_eq!(cli.config.as_deref(), Some(Path::new("/tmp/x.toml")));
        assert!(matches!(
            cli.command,
            Command::Doctor(DoctorArgs { json: false })
        ));
    }

    #[test]
    fn doctor_accepts_config_after_the_subcommand() {
        let cli = Cli::try_parse_from(["sentinel", "doctor", "--config", "/tmp/y.toml", "--json"])
            .unwrap();
        assert_eq!(cli.config.as_deref(), Some(Path::new("/tmp/y.toml")));
        assert!(matches!(
            cli.command,
            Command::Doctor(DoctorArgs { json: true })
        ));
    }

    #[test]
    fn sensor_status_parses_with_and_without_json() {
        let cli = Cli::try_parse_from(["sentinel", "sensor", "status"]).unwrap();
        let Command::Sensor(args) = cli.command else {
            panic!("expected `sensor`");
        };
        let SensorCommand::Status(status) = args.command;
        assert!(!status.json);

        let cli = Cli::try_parse_from(["sentinel", "sensor", "status", "--json"]).unwrap();
        let Command::Sensor(args) = cli.command else {
            panic!("expected `sensor`");
        };
        let SensorCommand::Status(status) = args.command;
        assert!(status.json);
    }

    #[test]
    fn labels_subcommands_parse() {
        let cli = Cli::try_parse_from([
            "sentinel",
            "labels",
            "import",
            "--file",
            "/tmp/l.tsv",
            "--overwrite",
        ])
        .unwrap();
        let Command::Labels(args) = cli.command else {
            panic!("expected `labels`");
        };
        let LabelsCommand::Import(import) = args.command else {
            panic!("expected `labels import`");
        };
        assert_eq!(import.file.as_deref(), Some(Path::new("/tmp/l.tsv")));
        assert!(import.overwrite);

        let cli = Cli::try_parse_from(["sentinel", "labels", "list", "--json"]).unwrap();
        let Command::Labels(args) = cli.command else {
            panic!("expected `labels`");
        };
        let LabelsCommand::List(list) = args.command else {
            panic!("expected `labels list`");
        };
        assert!(list.json);

        let cli =
            Cli::try_parse_from(["sentinel", "labels", "clear", "--source", "manual"]).unwrap();
        let Command::Labels(args) = cli.command else {
            panic!("expected `labels`");
        };
        let LabelsCommand::Clear(clear) = args.command else {
            panic!("expected `labels clear`");
        };
        assert_eq!(clear.source, Some(LabelSourceArg::Manual));
    }

    #[test]
    fn config_is_absent_without_the_flag() {
        let cli = Cli::try_parse_from(["sentinel", "doctor"]).unwrap();
        assert_eq!(cli.config, None);
    }

    #[test]
    fn user_list_text_uses_beijing_time_and_json_keeps_utc() {
        let users = vec![
            auth::UserRecord {
                id: "00000000-0000-7000-8000-000000000001".to_owned(),
                username: "alice".to_owned(),
                role: Role::Admin,
                disabled: false,
                created_at: "2026-12-16T17:30:00.000Z".to_owned(),
                updated_at: "2026-12-16T17:30:00.000Z".to_owned(),
            },
            auth::UserRecord {
                id: "00000000-0000-7000-8000-000000000002".to_owned(),
                username: "legacy".to_owned(),
                role: Role::Viewer,
                disabled: true,
                created_at: "not-a-timestamp".to_owned(),
                updated_at: "not-a-timestamp".to_owned(),
            },
        ];

        let text = render_user_list_text(&users);
        assert!(text.contains("CREATED\n"), "{text}");
        assert!(text.contains("2026-12-17 01:30:00"), "{text}");
        assert!(!text.contains("2026-12-16T17:30:00.000Z"), "{text}");
        assert!(text.contains("not-a-timestamp"), "{text}");

        let json = user_list_json(&users);
        assert_eq!(json[0]["created_at"], "2026-12-16T17:30:00.000Z");
        assert_eq!(json[0]["username"], "alice");
        assert_eq!(json[1]["created_at"], "not-a-timestamp");
    }

    #[test]
    fn serve_parses_with_and_without_a_config_path() {
        let cli = Cli::try_parse_from(["sentinel", "serve"]).unwrap();
        assert!(matches!(cli.command, Command::Serve(_)));
        assert_eq!(cli.config, None);

        let cli = Cli::try_parse_from([
            "sentinel",
            "serve",
            "--config",
            "/etc/sentinel/sentinel.toml",
        ])
        .unwrap();
        assert_eq!(
            cli.config.as_deref(),
            Some(Path::new("/etc/sentinel/sentinel.toml"))
        );
    }

    #[test]
    fn config_check_parses_the_flag_and_the_path() {
        let cli = Cli::try_parse_from([
            "sentinel", "config", "check", "--json", "--config", "x.toml",
        ])
        .unwrap();
        assert_eq!(cli.config.as_deref(), Some(Path::new("x.toml")));
        let Command::Config(args) = cli.command else {
            panic!("expected `config`");
        };
        let ConfigCommand::Check(check) = args.command else {
            panic!("expected `config check`");
        };
        assert!(check.json);
    }

    #[test]
    fn config_check_error_does_not_echo_secret_values() {
        let root = temp_root("config-check-secret");
        let path = root.join("sentinel.toml");
        // Malformed TOML: the parser's full Display would include this line
        // (and the secret) in the error snippet.
        std::fs::write(
            &path,
            "[ai]\nenabled = true\nbase_url = \"https://api.example.test/v1\"\nmodel = \"m\"\napi_key = \"super-secret-ai-key\n",
        )
        .unwrap();
        let err = Config::load(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }), "{err:?}");
        assert!(
            err.to_string().contains("super-secret-ai-key"),
            "the raw TOML error snippet is expected to contain the line: {err}"
        );
        let safe = config_check_error_message(&path, &err);
        assert!(safe.contains("failed to parse TOML"), "{safe}");
        assert!(safe.contains("line"), "{safe}");
        assert!(safe.contains("column"), "{safe}");
        assert!(!safe.contains("super-secret-ai-key"), "{safe}");

        // Validation errors keep their normal field-oriented message.
        let validation = Config::from_toml_str("[ai]\ntimeout_secs = 4\n").unwrap_err();
        let safe = config_check_error_message(&path, &validation);
        assert!(safe.contains("ai.timeout_secs"), "{safe}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn config_export_parses_format_and_output() {
        let cli = Cli::try_parse_from([
            "sentinel",
            "config",
            "export",
            "--format",
            "toml",
            "--output",
            "/tmp/sentinel.toml",
        ])
        .unwrap();
        let Command::Config(args) = cli.command else {
            panic!("expected `config`");
        };
        let ConfigCommand::Export(export) = args.command else {
            panic!("expected `config export`");
        };
        assert_eq!(export.format, ExportFormat::Toml);
        assert_eq!(export.output, Some(PathBuf::from("/tmp/sentinel.toml")));

        let cli = Cli::try_parse_from(["sentinel", "config", "export"]).unwrap();
        let Command::Config(args) = cli.command else {
            panic!("expected `config`");
        };
        let ConfigCommand::Export(export) = args.command else {
            panic!("expected `config export`");
        };
        assert_eq!(export.format, ExportFormat::Json);
        assert_eq!(export.output, None);
    }

    #[test]
    fn backup_subcommands_parse() {
        let cli = Cli::try_parse_from([
            "sentinel",
            "backup",
            "create",
            "--out",
            "/tmp/backup",
            "--include-pcap",
            "--skip-clickhouse",
            "--allow-concurrent-writes",
            "--clickhouse-server-dir",
            "/var/backups/clickhouse",
            "--clickhouse-local-dir",
            "/tmp/ch",
        ])
        .unwrap();
        let Command::Backup(args) = cli.command else {
            panic!("expected `backup`");
        };
        let BackupCommand::Create(create) = args.command else {
            panic!("expected `backup create`");
        };
        assert_eq!(create.out, PathBuf::from("/tmp/backup"));
        assert!(create.include_pcap);
        assert!(create.skip_clickhouse);
        assert!(create.allow_concurrent_writes);
        assert_eq!(
            create.clickhouse_server_dir,
            Some(PathBuf::from("/var/backups/clickhouse"))
        );
        assert_eq!(create.clickhouse_local_dir, Some(PathBuf::from("/tmp/ch")));

        let cli = Cli::try_parse_from(["sentinel", "backup", "verify", "/tmp/backup"]).unwrap();
        let Command::Backup(args) = cli.command else {
            panic!("expected `backup`");
        };
        let BackupCommand::Verify(verify) = args.command else {
            panic!("expected `backup verify`");
        };
        assert_eq!(verify.bundle, PathBuf::from("/tmp/backup"));

        let cli = Cli::try_parse_from([
            "sentinel",
            "backup",
            "restore",
            "/tmp/backup",
            "--force",
            "--target-clickhouse-database",
            "sentinel_restore",
        ])
        .unwrap();
        let Command::Backup(args) = cli.command else {
            panic!("expected `backup`");
        };
        let BackupCommand::Restore(restore) = args.command else {
            panic!("expected `backup restore`");
        };
        assert_eq!(restore.bundle, PathBuf::from("/tmp/backup"));
        assert!(restore.force);
        assert_eq!(
            restore.target_clickhouse_database.as_deref(),
            Some("sentinel_restore")
        );
    }

    #[test]
    fn openapi_parses_with_and_without_an_output_path() {
        let cli = Cli::try_parse_from(["sentinel", "openapi"]).unwrap();
        let Command::Openapi(args) = cli.command else {
            panic!("expected `openapi`");
        };
        assert_eq!(args.output, None);

        let cli =
            Cli::try_parse_from(["sentinel", "openapi", "--output", "docs/openapi.json"]).unwrap();
        let Command::Openapi(args) = cli.command else {
            panic!("expected `openapi`");
        };
        assert_eq!(args.output, Some(PathBuf::from("docs/openapi.json")));
    }

    #[test]
    fn replay_defaults_match_the_specification() {
        let cli = Cli::try_parse_from(["sentinel", "pcap", "replay", "fixtures/eve/alert.jsonl"])
            .unwrap();
        let Command::Pcap(PcapArgs {
            command: PcapCommand::Replay(args),
        }) = cli.command
        else {
            panic!("expected `pcap replay`");
        };
        assert_eq!(args.input, PathBuf::from("fixtures/eve/alert.jsonl"));
        assert_eq!(args.mode, None);
        assert!(!args.dry_run);
        assert!(!args.preserve_timestamps);
        assert_eq!(args.sensor_id, None);
    }

    #[test]
    fn replay_accepts_every_flag() {
        let cli = Cli::try_parse_from([
            "sentinel",
            "pcap",
            "replay",
            "scan.pcap",
            "--mode",
            "suricata",
            "--dry-run",
            "--preserve-timestamps",
            "--sensor-id",
            "edge-1",
        ])
        .unwrap();
        let Command::Pcap(PcapArgs {
            command: PcapCommand::Replay(args),
        }) = cli.command
        else {
            panic!("expected `pcap replay`");
        };
        assert_eq!(args.mode, Some(ReplayMode::Suricata));
        assert!(args.dry_run);
        assert!(args.preserve_timestamps);
        assert_eq!(args.sensor_id.as_deref(), Some("edge-1"));
    }

    #[test]
    fn unknown_mode_is_a_usage_error() {
        let err = Cli::try_parse_from(["sentinel", "pcap", "replay", "x.jsonl", "--mode", "bogus"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn missing_subcommand_is_a_usage_error() {
        let err = Cli::try_parse_from(["sentinel"]).unwrap_err();
        assert_ne!(err.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn load_config_falls_back_to_defaults_for_a_missing_default_file() {
        let config = load_config(Path::new("/nonexistent/sentinel/config.toml"), false).unwrap();
        assert_eq!(config, Config::default());
    }

    #[test]
    fn asset_add_parses_networks_and_tags() {
        let cli = Cli::try_parse_from([
            "sentinel",
            "asset",
            "add",
            "--name",
            "web",
            "--type",
            "host",
            "--criticality",
            "critical",
            "--group",
            "dmz",
            "--tag",
            "pci",
            "--tag",
            "public",
            "--cidr",
            "10.0.0.0/8",
            "--cidr",
            "10.1.2.3",
        ])
        .unwrap();
        let Command::Asset(args) = cli.command else {
            panic!("expected `asset`");
        };
        let AssetCommand::Add(add) = args.command else {
            panic!("expected `asset add`");
        };
        assert_eq!(add.name, "web");
        assert_eq!(add.asset_type, AssetType::Host);
        assert_eq!(add.criticality, Criticality::Critical);
        assert_eq!(add.group.as_deref(), Some("dmz"));
        assert_eq!(add.tags, vec!["pci", "public"]);
        assert_eq!(add.networks, vec!["10.0.0.0/8", "10.1.2.3"]);
    }

    #[test]
    fn asset_commands_reject_unknown_types() {
        let err = Cli::try_parse_from([
            "sentinel", "asset", "add", "--name", "x", "--type", "server",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn asset_and_geoip_subcommands_parse() {
        for args in [
            vec!["sentinel", "asset", "list", "--json"],
            vec!["sentinel", "asset", "remove", "web"],
            vec!["sentinel", "asset", "net-add", "web", "10.0.0.0/8"],
            vec!["sentinel", "asset", "net-remove", "n1"],
            vec!["sentinel", "geoip", "show"],
            vec!["sentinel", "geoip", "reload"],
        ] {
            Cli::try_parse_from(&args).unwrap_or_else(|err| panic!("{args:?}: {err}"));
        }
    }

    #[test]
    fn rules_subcommands_parse() {
        for args in [
            vec!["sentinel", "rules", "update", "--check"],
            vec!["sentinel", "rules", "update", "--force"],
            vec!["sentinel", "rules", "status", "--json"],
            vec!["sentinel", "rules", "rollback"],
            vec!["sentinel", "rules", "list-sources"],
        ] {
            Cli::try_parse_from(&args).unwrap_or_else(|err| panic!("{args:?}: {err}"));
        }
        let cli = Cli::try_parse_from(["sentinel", "rules", "update"]).unwrap();
        let Command::Rules(args) = cli.command else {
            panic!("expected `rules`");
        };
        assert!(matches!(
            args.command,
            RulesCommand::Update(RulesUpdateArgs {
                check: false,
                force: false
            })
        ));
    }

    #[test]
    fn load_config_rejects_a_missing_explicit_file() {
        let err = load_config(Path::new("/nonexistent/sentinel/config.toml"), true).unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");
    }

    #[test]
    fn capture_render_parses_every_flag() {
        let cli = Cli::try_parse_from([
            "sentinel",
            "capture",
            "render",
            "--out",
            "/tmp/x.yaml",
            "--engine",
            "af-packet",
            "--threads",
            "3",
            "--promisc",
            "no",
        ])
        .unwrap();
        let Command::Capture(CaptureArgs {
            command: CaptureCommand::Render(args),
        }) = cli.command
        else {
            panic!("expected `capture render`");
        };
        assert_eq!(args.out, Some(PathBuf::from("/tmp/x.yaml")));
        assert_eq!(args.engine, Some(RenderEngine::AfPacket));
        assert_eq!(args.threads, Some(3));
        assert_eq!(args.promisc, Some(false));
        assert_eq!(args.interface, None);
        assert_eq!(args.stats_interval, None);
    }

    #[test]
    fn render_engine_follows_capture_mode_for_auto() {
        let mut config = Config::default();
        assert_eq!(resolve_engine(RenderEngine::Auto, &config), "af-packet");
        config.capture.mode = CaptureMode::AfXdp;
        assert_eq!(resolve_engine(RenderEngine::Auto, &config), "af-xdp");
        config.capture.mode = CaptureMode::AfPacket;
        assert_eq!(resolve_engine(RenderEngine::Auto, &config), "af-packet");
        assert_eq!(resolve_engine(RenderEngine::AfXdp, &config), "af-xdp");
        assert_eq!(resolve_engine(RenderEngine::AfPacket, &config), "af-packet");
    }

    #[test]
    fn rendering_uses_the_capture_settings() {
        let mut config = Config::default();
        config.capture.threads = 3;
        config.capture.promisc = false;
        config.sensor.interface = "eth0".to_owned();
        config.suricata.eve_socket = PathBuf::from("/run/sentinel/custom.sock");
        config.capture.ring_dir = PathBuf::from("/var/lib/sentinel/pcap/custom-ring");
        config.paths.log_dir = PathBuf::from("/var/log/custom");

        let rendered = substitute_placeholders(
            SURICATA_TEMPLATE_AF_PACKET,
            &[
                ("interface", yaml_string(config.capture_interface())),
                ("threads", config.capture.threads.to_string()),
                ("disable_promisc", "yes".to_owned()),
                ("home_net", yaml_escape(&config.sensor.home_net.join(","))),
                (
                    "eve_socket",
                    yaml_string(&config.suricata.eve_socket.to_string_lossy()),
                ),
                (
                    "command_socket",
                    yaml_string(&config.suricata.command_socket.to_string_lossy()),
                ),
                (
                    "ring_dir",
                    yaml_string(&config.capture.ring_dir.to_string_lossy()),
                ),
                (
                    "rule_dir",
                    yaml_string(&config.rules.rules_dir.join("current").to_string_lossy()),
                ),
                (
                    "log_dir",
                    yaml_string(&config.paths.log_dir.join("suricata-log").to_string_lossy()),
                ),
                ("stats_interval", "10".to_owned()),
                (
                    "pcap_log_block",
                    pcap_log_block(&config, &config.capture.ring_dir),
                ),
            ],
        )
        .unwrap();

        assert!(rendered.contains("threads: 3"), "{rendered}");
        assert!(
            rendered.contains("cluster-type: cluster_flow"),
            "{rendered}"
        );
        assert!(
            rendered.contains(
                "    buffer-size: 33554432\n    ring-size: 16384\n    block-size: 1048576"
            ),
            "{rendered}"
        );
        assert!(rendered.contains("disable-promisc: yes"), "{rendered}");
        assert!(rendered.contains("interface: \"eth0\""), "{rendered}");
        assert!(
            rendered.contains("filename: \"/run/sentinel/custom.sock\""),
            "{rendered}"
        );
        assert!(
            rendered.contains("HOME_NET: \"10.0.0.0/8,172.16.0.0/12,192.168.0.0/16\""),
            "{rendered}"
        );
        assert!(
            rendered.contains("default-log-dir: \"/var/log/custom/suricata-log\""),
            "{rendered}"
        );
        assert!(
            first_unrendered_placeholder(&rendered).is_none(),
            "{rendered}"
        );
    }

    #[test]
    fn both_templates_enable_alert_payload_and_flow_metadata() {
        let mut config = Config::default();
        let expected = "        - alert:\n            # Rule metadata (attack_target/tag/cve/mitre_*/confidence) is only\n            # emitted when this is nested under the alert type.\n            metadata:\n              rule:\n                metadata: yes\n              flow: true\n            # Payload of the packet that triggered the rule. `payload` is\n            # Base64, `payload-printable` is the lossy text view, and\n            # `payload-length` reports the emitted length (capped by the\n            # buffer size below). Suricata 8 writes all three at the top\n            # level of the alert record.\n            payload: yes\n            payload-printable: yes\n            payload-length: yes\n            payload-buffer-size: 4kb\n";
        for mode in [
            crate::config::CaptureMode::AfPacket,
            crate::config::CaptureMode::AfXdp,
        ] {
            config.capture.mode = mode;
            let rendered = render_suricata_yaml(&config).unwrap();
            assert!(
                rendered.contains(expected),
                "{mode:?} template is missing the alert payload/metadata block:\n{rendered}"
            );
            assert!(first_unrendered_placeholder(&rendered).is_none());
        }
    }

    #[test]
    fn rendering_pcap_modes_changes_the_pcap_log_block() {
        let mut config = Config::default();
        config.pcap.ring_dir = Some(PathBuf::from("/var/lib/sentinel/pcap/custom-ring"));
        config.pcap.ring_file_bytes = 64 * 1024 * 1024;
        config.pcap.ring_max_files = 8;

        config.pcap.mode = Some(crate::config::PcapMode::Alerts);
        let alerts = render_suricata_yaml(&config).unwrap();
        assert!(alerts.contains("  - pcap-log:\n"), "{alerts}");
        assert!(
            alerts.contains("dir: \"/var/lib/sentinel/pcap/custom-ring\""),
            "{alerts}"
        );
        assert!(alerts.contains("limit: 67108864"), "{alerts}");
        assert!(alerts.contains("max-files: 8"), "{alerts}");
        assert!(alerts.contains("mode: multi"), "{alerts}");
        assert!(alerts.contains("conditional: alerts"), "{alerts}");
        assert!(alerts.contains("cluster-type: cluster_flow"), "{alerts}");
        assert!(alerts.contains("ring-size: 16384"), "{alerts}");
        assert!(first_unrendered_placeholder(&alerts).is_none());

        config.pcap.mode = Some(crate::config::PcapMode::All);
        let all = render_suricata_yaml(&config).unwrap();
        assert!(all.contains("  - pcap-log:\n"), "{all}");
        assert!(!all.contains("conditional: alerts"), "{all}");
        assert!(all.contains("limit: 67108864"), "{all}");
        assert!(all.contains("max-files: 8"), "{all}");
        assert!(first_unrendered_placeholder(&all).is_none());

        config.pcap.mode = Some(crate::config::PcapMode::Off);
        let off = render_suricata_yaml(&config).unwrap();
        assert!(!off.contains("pcap-log"), "{off}");
        assert!(first_unrendered_placeholder(&off).is_none());

        // The AF_XDP template uses the same block in every mode.
        config.capture.mode = crate::config::CaptureMode::AfXdp;
        for (mode, conditional) in [
            (crate::config::PcapMode::Alerts, true),
            (crate::config::PcapMode::All, false),
            (crate::config::PcapMode::Off, false),
        ] {
            config.pcap.mode = Some(mode);
            let rendered = render_suricata_yaml(&config).unwrap();
            assert_eq!(
                rendered.contains("conditional: alerts"),
                conditional,
                "{rendered}"
            );
            assert_eq!(
                rendered.contains("- pcap-log:"),
                mode != crate::config::PcapMode::Off,
                "{rendered}"
            );
            assert!(
                rendered.contains("        - tls:\n            extended: yes"),
                "{rendered}"
            );
            assert!(
                rendered.contains("      ja3-fingerprints: yes"),
                "{rendered}"
            );
            assert!(
                rendered.contains("      ja4-fingerprints: yes"),
                "{rendered}"
            );
            // AF_XDP has no af-packet block and no ring-size option.
            assert!(!rendered.contains("ring-size"), "{rendered}");
            assert!(first_unrendered_placeholder(&rendered).is_none());
        }
    }

    #[test]
    fn legacy_flags_select_the_rendered_pcap_mode() {
        let mut config = Config::default();
        config.pcap.mode = None;
        config.pcap.enabled = false;
        let off = render_suricata_yaml(&config).unwrap();
        assert!(!off.contains("pcap-log"), "{off}");

        config.pcap.enabled = true;
        config.pcap.full_capture_ring = true;
        let all = render_suricata_yaml(&config).unwrap();
        assert!(all.contains("- pcap-log:"), "{all}");
        assert!(!all.contains("conditional: alerts"), "{all}");
    }

    #[test]
    fn a_template_placeholder_without_a_value_is_an_error() {
        let err = substitute_placeholders(
            "a: {{interface}}\nb: {{unknown}}\n",
            &[("interface", "\"lo\"".to_owned())],
        )
        .unwrap_err();
        assert!(err.to_string().contains("{{unknown}}"), "{err}");

        // Placeholders in the header comment are prose, not substitutions.
        let rendered = substitute_placeholders("{{a}}", &[("a", "1".to_owned())]).unwrap();
        assert_eq!(rendered, "1");
        assert_eq!(
            substitute_placeholders("# explains {{placeholders}}\na: 1\n", &[]).unwrap(),
            "# explains {{placeholders}}\na: 1\n"
        );
    }

    #[test]
    fn yaml_values_are_escaped() {
        assert_eq!(yaml_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(
            yaml_escape("10.0.0.0/8,10.1.0.0/16"),
            "10.0.0.0/8,10.1.0.0/16"
        );
    }

    #[test]
    fn migrate_subcommand_parses_component_flags() {
        let cli = Cli::try_parse_from(["sentinel", "migrate"]).unwrap();
        let Command::Migrate(args) = cli.command else {
            panic!("expected `migrate`");
        };
        assert!(!args.sqlite_only);
        assert!(!args.clickhouse_only);
        assert!(!args.json);

        let cli = Cli::try_parse_from(["sentinel", "migrate", "--sqlite-only", "--json"]).unwrap();
        let Command::Migrate(args) = cli.command else {
            panic!("expected `migrate`");
        };
        assert!(args.sqlite_only);
        assert!(!args.clickhouse_only);
        assert!(args.json);

        let cli = Cli::try_parse_from([
            "sentinel",
            "--config",
            "/tmp/x.toml",
            "migrate",
            "--clickhouse-only",
        ])
        .unwrap();
        assert_eq!(cli.config.as_deref(), Some(Path::new("/tmp/x.toml")));
        let Command::Migrate(args) = cli.command else {
            panic!("expected `migrate`");
        };
        assert!(args.clickhouse_only);
        assert!(!args.sqlite_only);
    }

    #[test]
    fn migrate_rejects_conflicting_component_flags() {
        let err =
            Cli::try_parse_from(["sentinel", "migrate", "--sqlite-only", "--clickhouse-only"])
                .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn schema_status_parses_with_and_without_config() {
        let cli = Cli::try_parse_from([
            "sentinel", "schema", "status", "--json", "--config", "x.toml",
        ])
        .unwrap();
        assert_eq!(cli.config.as_deref(), Some(Path::new("x.toml")));
        let Command::Schema(args) = cli.command else {
            panic!("expected `schema`");
        };
        let SchemaCommand::Status(status) = args.command;
        assert!(status.json);
    }

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("sentinel-cli-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn migrate_sqlite_component_creates_and_reapplies_schema() {
        let root = temp_root("migrate");
        let mut config = Config::default();
        config.storage.sqlite.path = root.join("data").join("sentinel.db");
        config.storage.clickhouse.url = "http://127.0.0.1:1".to_owned();
        config.storage.clickhouse.database = "sentinel_p4_cli_migrate".to_owned();

        let first = migrate_sqlite_component(&config).await.unwrap();
        assert_eq!(first.applied_before, Vec::<i64>::new());
        assert_eq!(first.applied_after, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(first.newly_applied, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(first.migrations.len(), 10);
        assert!(first.migrations.iter().all(|migration| migration.success));

        let second = migrate_sqlite_component(&config).await.unwrap();
        assert_eq!(second.applied_before, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(second.applied_after, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert!(second.newly_applied.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn migrate_clickhouse_failure_reports_without_leaking_password() {
        let root = temp_root("migrate-ch");
        let mut config = Config::default();
        config.storage.sqlite.path = root.join("data").join("sentinel.db");
        config.storage.clickhouse.url = "http://127.0.0.1:1".to_owned();
        config.storage.clickhouse.database = "sentinel_p4_cli_ch".to_owned();
        config.storage.clickhouse.user = "default".to_owned();
        config.storage.clickhouse.password = "super-secret-clickhouse-password".to_owned();
        config.storage.clickhouse.operation_timeout_ms = 500;

        let args = MigrateArgs {
            sqlite_only: false,
            clickhouse_only: true,
            json: false,
        };
        let err = run_migrate(&args, &config).await.unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("ClickHouse migration failed"), "{message}");
        assert!(
            !message.contains("super-secret-clickhouse-password"),
            "password leaked in error: {message}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn migrate_sqlite_only_does_not_contact_clickhouse() {
        let root = temp_root("migrate-sqlite-only");
        let mut config = Config::default();
        config.storage.sqlite.path = root.join("data").join("sentinel.db");
        config.storage.clickhouse.url = "http://127.0.0.1:1".to_owned();
        config.storage.clickhouse.database = "sentinel_p4_sqlite_only".to_owned();
        config.storage.clickhouse.password = "unused-secret".to_owned();
        config.storage.clickhouse.operation_timeout_ms = 300;

        let args = MigrateArgs {
            sqlite_only: true,
            clickhouse_only: false,
            json: true,
        };
        let code = run_migrate(&args, &config).await.unwrap();
        let _ = code;
        let store = SqliteStore::connect(&config.storage.sqlite.path)
            .await
            .unwrap();
        let migrations: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(migrations, 10);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn migrate_clickhouse_only_does_not_create_sqlite_database() {
        let root = temp_root("migrate-ch-only");
        let mut config = Config::default();
        config.storage.sqlite.path = root.join("data").join("sentinel.db");
        config.storage.clickhouse.url = "http://127.0.0.1:1".to_owned();
        config.storage.clickhouse.database = "sentinel_p4_ch_only".to_owned();
        config.storage.clickhouse.password = "unused-secret".to_owned();
        config.storage.clickhouse.operation_timeout_ms = 300;

        let args = MigrateArgs {
            sqlite_only: false,
            clickhouse_only: true,
            json: false,
        };
        let err = run_migrate(&args, &config).await.unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("ClickHouse migration failed"), "{message}");
        assert!(
            !config.storage.sqlite.path.exists(),
            "clickhouse-only migrate must not create or migrate SQLite"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn migrate_clickhouse_error_redacts_all_configured_secrets() {
        let root = temp_root("migrate-redact");
        let mut config = Config::default();
        config.storage.sqlite.path = root.join("data").join("sentinel.db");
        config.storage.clickhouse.url = "http://urluser:urlpass@127.0.0.1:1".to_owned();
        config.storage.clickhouse.database = "sentinel_p4_redact".to_owned();
        config.storage.clickhouse.password = "secret-clickhouse-password".to_owned();
        config.storage.clickhouse.operation_timeout_ms = 300;
        if let Some(source) = config.rules.sources.first_mut() {
            source.auth_key = Some("secret-rule-auth-key".to_owned());
        }
        let redacted = redact_config_secrets(
            "password=secret-clickhouse-password key=secret-rule-auth-key url=http://urluser:urlpass@127.0.0.1:1",
            &config,
        );
        assert!(
            !redacted.contains("secret-clickhouse-password"),
            "{redacted}"
        );
        assert!(!redacted.contains("secret-rule-auth-key"), "{redacted}");
        assert!(!redacted.contains("urlpass"), "{redacted}");
        assert!(!redacted.contains("urluser"), "{redacted}");

        let args = MigrateArgs {
            sqlite_only: false,
            clickhouse_only: true,
            json: false,
        };
        let err = run_migrate(&args, &config).await.unwrap_err();
        let message = format!("{err:#}");
        for secret in [
            "secret-clickhouse-password",
            "secret-rule-auth-key",
            "urluser",
            "urlpass",
        ] {
            assert!(!message.contains(secret), "leaked {secret}: {message}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn schema_clickhouse_status_reports_redacted_error_when_unreachable() {
        let mut config = Config::default();
        config.storage.clickhouse.url = "http://urluser:urlpass@127.0.0.1:1".to_owned();
        config.storage.clickhouse.database = "sentinel_p4_schema_redact".to_owned();
        config.storage.clickhouse.password = "schema-secret-password".to_owned();
        config.storage.clickhouse.operation_timeout_ms = 300;
        if let Some(source) = config.rules.sources.first_mut() {
            source.auth_key = Some("schema-secret-auth-key".to_owned());
        }
        let status = collect_clickhouse_status(&config).await;
        assert!(!status.reachable);
        let error = status.error.clone().expect("error detail");
        for secret in [
            "schema-secret-password",
            "schema-secret-auth-key",
            "urluser",
            "urlpass",
        ] {
            assert!(!error.contains(secret), "leaked {secret}: {error}");
        }
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["reachable"], serde_json::json!(false));
        assert!(
            json["error"]
                .as_str()
                .is_some_and(|value| !value.is_empty())
        );
    }

    #[tokio::test]
    async fn schema_sqlite_status_reports_migrations_version_and_counts() {
        let root = temp_root("schema");
        let mut config = Config::default();
        config.storage.sqlite.path = root.join("data").join("sentinel.db");

        let store = SqliteStore::connect(&config.storage.sqlite.path)
            .await
            .unwrap();
        store.migrate().await.unwrap();
        sqlx::query(
            "INSERT INTO config_versions (id, version, diff, status) \
             VALUES ('cfg-1', 1, 'initial', 'applied')",
        )
        .execute(store.pool())
        .await
        .unwrap();
        drop(store);

        let status = collect_sqlite_status(&config).await.unwrap();
        assert_eq!(
            status
                .migrations
                .iter()
                .map(|migration| migration.version)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        );
        assert_eq!(status.applied_config_version, Some(1));
        assert_eq!(status.tables.get("config_versions"), Some(&1));
        assert_eq!(status.tables.get("_sqlx_migrations"), Some(&10));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn schema_sqlite_status_rejects_a_missing_database_without_creating_it() {
        let root = temp_root("schema-missing");
        let mut config = Config::default();
        config.storage.sqlite.path = root.join("data").join("sentinel.db");
        let err = collect_sqlite_status(&config).await.unwrap_err();
        assert!(format!("{err:#}").contains("does not exist"), "{err:#}");
        assert!(!config.storage.sqlite.path.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn writing_the_rendered_config_is_atomic_and_creates_parents() {
        let dir = std::env::temp_dir().join(format!("sentinel-render-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("nested").join("suricata.yaml");
        write_atomically(&out, "engine: af-packet\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "engine: af-packet\n"
        );
        let leftovers: Vec<_> = std::fs::read_dir(out.parent().unwrap())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary file left behind: {leftovers:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
