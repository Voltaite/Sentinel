//! `suricata -T -S <candidate>` validation (PLAN.md §6.3 step 4).
//!
//! The candidate file is checked before `rules/current` is switched. A
//! non-zero exit code, a timeout or a spawn failure aborts the update; the
//! live ruleset is never touched. Suricata may still report individual failed
//! rules with a zero exit code; the count is kept in the outcome so the caller
//! can log it (the hard threshold is applied after the reload, because that is
//! where `ruleset-stats` reports it).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::process::Command;

/// Largest output snippet kept for logs and `rule_updates.message`.
const MESSAGE_LIMIT: usize = 4000;

/// Result of one validation run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationOutcome {
    /// Whether Suricata exited successfully.
    pub ok: bool,
    /// Exit code when the process exited normally.
    pub exit_code: Option<i32>,
    /// Combined stdout/stderr excerpt.
    pub message: String,
    /// Failed rules parsed from Suricata's summary line, when present.
    pub failed_rules: Option<u32>,
}

/// Directory for `suricata -T`'s logs.
///
/// Suricata writes its log under the default log directory (`/var/log/suricata`
/// with the packaged config), which the unprivileged `sentinel` user cannot
/// write. The directory is a sibling of the candidate under the run's staging
/// directory, so it inherits the same ownership and is removed with the run.
fn validate_log_dir(candidate: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = candidate
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(std::env::temp_dir, Path::to_path_buf);
    base.join(format!(
        "validate-log-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Run `binary -T -S candidate` with an optional `-c config`.
///
/// `-l` points Suricata at a writable temporary log directory so validation
/// works for a non-root user; the directory is removed afterwards.
///
/// # Errors
///
/// [`ValidateError`] when the process cannot be spawned or exceeds `timeout`.
pub async fn check(
    binary: &Path,
    config_path: Option<&Path>,
    candidate: &Path,
    timeout: Duration,
) -> Result<ValidationOutcome, ValidateError> {
    let log_dir = validate_log_dir(candidate);
    std::fs::create_dir_all(&log_dir).map_err(|err| ValidateError::LogDir {
        path: log_dir.display().to_string(),
        message: err.to_string(),
    })?;

    let mut command = Command::new(binary);
    command
        .arg("-T")
        .arg("-S")
        .arg(candidate)
        .arg("-l")
        .arg(&log_dir)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    if let Some(config) = config_path {
        command.arg("-c").arg(config);
    }

    let result = tokio::time::timeout(timeout, command.output()).await;
    let _ = std::fs::remove_dir_all(&log_dir);
    let output = result
        .map_err(|_| ValidateError::Timeout(timeout))?
        .map_err(|err| ValidateError::Spawn {
            binary: binary.display().to_string(),
            message: err.to_string(),
        })?;

    let mut message = String::new();
    message.push_str(&String::from_utf8_lossy(&output.stderr));
    if !output.stdout.is_empty() {
        if !message.is_empty() && !message.ends_with('\n') {
            message.push('\n');
        }
        message.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    let message = truncate(message.trim().to_owned());

    Ok(ValidationOutcome {
        ok: output.status.success(),
        exit_code: output.status.code(),
        failed_rules: failed_rules_in(&message),
        message,
    })
}

/// Extract `N rules failed` (or `N rules invalid`) from a Suricata summary.
#[must_use]
pub fn failed_rules_in(text: &str) -> Option<u32> {
    use std::sync::OnceLock;
    static PATTERN: OnceLock<regex::Regex> = OnceLock::new();
    let pattern = PATTERN.get_or_init(|| {
        regex::Regex::new(r"(?i)(\d+)\s+rules?\s+(?:failed|invalid)")
            .expect("the failed-rule pattern is valid")
    });
    pattern
        .captures(text)
        .and_then(|captures| captures.get(1))
        .and_then(|count| count.as_str().parse().ok())
}

fn truncate(mut message: String) -> String {
    if message.len() > MESSAGE_LIMIT {
        // `truncate` panics when the index is not a UTF-8 boundary; Suricata
        // error text can contain non-ASCII paths or rule text.
        let boundary = message.floor_char_boundary(MESSAGE_LIMIT);
        message.truncate(boundary);
        message.push('…');
    }
    message
}

/// Validation could not run.
#[derive(Debug, thiserror::Error)]
pub enum ValidateError {
    /// The process did not finish in time.
    #[error("suricata -T did not finish within {0:?}")]
    Timeout(Duration),
    /// The binary could not be started.
    #[error("cannot run {binary}: {message}")]
    Spawn {
        /// Binary path.
        binary: String,
        /// Spawn error.
        message: String,
    },
    /// The temporary log directory for `-l` could not be created.
    #[error("cannot create log directory {path}: {message}")]
    LogDir {
        /// Log directory path.
        path: String,
        /// I/O error.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(body: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "sentinel-fake-suricata-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[tokio::test]
    async fn a_zero_exit_is_ok_and_reports_failed_rules() {
        let binary = script("echo '100 rules successfully loaded, 2 rules failed' >&2\nexit 0");
        let outcome = check(
            &binary,
            None,
            Path::new("/tmp/candidate.rules"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(outcome.ok);
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(outcome.failed_rules, Some(2));
        std::fs::remove_file(binary).unwrap();
    }

    #[tokio::test]
    async fn a_nonzero_exit_is_a_failure_with_its_message() {
        let binary = script("echo 'bad rule at line 3' >&2\nexit 1");
        let outcome = check(
            &binary,
            None,
            Path::new("/tmp/candidate.rules"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!outcome.ok);
        assert_eq!(outcome.exit_code, Some(1));
        assert!(outcome.message.contains("bad rule"), "{}", outcome.message);
        std::fs::remove_file(binary).unwrap();
    }

    #[tokio::test]
    async fn a_hung_binary_times_out() {
        let binary = script("sleep 5");
        let error = check(
            &binary,
            None,
            Path::new("/tmp/candidate.rules"),
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, ValidateError::Timeout(_)), "{error}");
        std::fs::remove_file(binary).unwrap();
    }

    #[tokio::test]
    async fn validation_passes_a_writable_temporary_log_dir() {
        let binary = script(
            r#"log=""; prev=""
for a in "$@"; do
  if [ "$prev" = "-l" ]; then log="$a"; fi
  prev="$a"
done
[ -n "$log" ] || { echo "missing -l" >&2; exit 2; }
[ -d "$log" ] || { echo "log dir missing: $log" >&2; exit 3; }
touch "$log/probe" || { echo "log dir not writable: $log" >&2; exit 4; }
echo "$log" >&2
exit 0"#,
        );
        let outcome = check(
            &binary,
            None,
            Path::new("/tmp/candidate.rules"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(outcome.ok, "{}", outcome.message);
        let log_dir = PathBuf::from(outcome.message.trim());
        assert!(
            log_dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("validate-log-"),
            "{}",
            log_dir.display()
        );
        assert!(
            !log_dir.exists(),
            "{} was not cleaned up",
            log_dir.display()
        );
        std::fs::remove_file(binary).unwrap();
    }

    #[tokio::test]
    async fn a_missing_binary_is_a_spawn_error() {
        let error = check(
            Path::new("/nonexistent/suricata"),
            None,
            Path::new("/tmp/candidate.rules"),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, ValidateError::Spawn { .. }), "{error}");
    }

    #[test]
    fn failed_rule_summary_forms_are_parsed() {
        assert_eq!(failed_rules_in("2 rules failed"), Some(2));
        assert_eq!(failed_rules_in("100 rules loaded, 0 rules failed"), Some(0));
        assert_eq!(failed_rules_in("no summary here"), None);
    }
}
