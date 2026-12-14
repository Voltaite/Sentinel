//! Sentinel control plane binary.
//!
//! Everything is implemented in the library; `main` only forwards the process
//! exit code so the CLI stays testable without spawning a process.

use std::process::ExitCode;

fn main() -> ExitCode {
    sentinel::cli::run()
}
