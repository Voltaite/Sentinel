//! Shared tracing initialisation.
//!
//! Both the CLI entry point and [`crate::server::serve`] call
//! [`init_tracing`]. `try_init` is used so that the second call is a no-op
//! instead of a panic when `serve` runs inside a process whose subscriber is
//! already installed.

use std::io::IsTerminal;

use tracing_subscriber::EnvFilter;

/// Install the global subscriber once; later calls are ignored.
///
/// `SENTINEL_LOG` selects the filter; when it is unset, `RUST_LOG` is used and
/// then `info`. Logs go to stderr so stdout stays clean for command output.
pub fn init_tracing() {
    let filter = EnvFilter::try_from_env("SENTINEL_LOG")
        .or_else(|_| EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let ansi = std::io::stderr().is_terminal();
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(ansi)
        .try_init();
}
