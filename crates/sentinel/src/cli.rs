//! Command-line surface: `sentinel doctor`, `sentinel pcap replay`, `sentinel
//! serve`, `sentinel config check` and `sentinel openapi`.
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
//!   `config check` found the file valid.
//! - `1`: `doctor` found a failing check, `replay` could not run (missing
//!   Suricata, unreachable ClickHouse, unreadable input), `serve` could not
//!   bind or stopped with an error, `openapi` could not write its output, or
//!   `config check` rejected the file.
//! - `2`: usage or configuration error, including clap's own errors and an
//!   explicitly named `--config` file that does not exist. `replay` also uses
//!   `2` when some lines failed to parse, so a script can tell "ran, some
//!   input was bad" from "could not run at all".

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

use crate::config::Config;
use crate::replay::{self, ReplayMode, ReplayOptions};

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
    /// Serve the API and the WebUI.
    Serve(ServeArgs),
    /// Inspect or validate configuration files.
    Config(ConfigArgs),
    /// Print or write the OpenAPI document.
    Openapi(OpenapiArgs),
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
    if let Command::Config(args) = &cli.command {
        return run_config_check(args, &config_path);
    }

    let config = match load_config(&config_path, explicit_config) {
        Ok(config) => config,
        Err(err) => {
            log_error(&err);
            return ExitCode::from(2);
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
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
        Command::Serve(_) => match runtime.block_on(crate::server::serve(config)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                log_error(&err);
                ExitCode::from(1)
            }
        },
        Command::Config(_) => unreachable!("config check is handled before config loading"),
        Command::Openapi(_) => unreachable!("openapi is handled before config loading"),
    }
}

/// Load and validate `args`'s file, printing a verdict. Exit `0` when valid,
/// `1` when the file is missing or invalid.
fn run_config_check(args: &ConfigArgs, path: &Path) -> ExitCode {
    let ConfigCommand::Check(check) = &args.command;
    let outcome = Config::load(path).and_then(|config| {
        // `Config::load` validates already; call it again so the contract of
        // `config check` ("load then validate") holds if `load` ever stops
        // doing both.
        config.validate().map(|()| config)
    });

    if check.json {
        let payload = match &outcome {
            Ok(_) => serde_json::json!({
                "valid": true,
                "path": path.display().to_string(),
            }),
            Err(err) => serde_json::json!({
                "valid": false,
                "path": path.display().to_string(),
                "error": err.to_string(),
            }),
        };
        println!("{payload}");
    } else {
        match &outcome {
            Ok(_) => println!("configuration {} is valid", path.display()),
            Err(err) => eprintln!("configuration {} is invalid: {err}", path.display()),
        }
    }

    if outcome.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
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
    fn config_is_absent_without_the_flag() {
        let cli = Cli::try_parse_from(["sentinel", "doctor"]).unwrap();
        assert_eq!(cli.config, None);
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
        let ConfigCommand::Check(check) = args.command;
        assert!(check.json);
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
    fn load_config_rejects_a_missing_explicit_file() {
        let err = load_config(Path::new("/nonexistent/sentinel/config.toml"), true).unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");
    }
}
