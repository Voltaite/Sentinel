//! Suricata's unix command socket (PLAN.md §6.3 steps 6 and 7).
//!
//! Suricata speaks a line-delimited JSON protocol on its `unix-command`
//! socket: send `{"version":"0.1","id":0,"command":"..."}\n` and read one
//! response line `{"return":"ok","message":...}`. This is the same protocol
//! `suricatasc` uses, implemented directly so Sentinel needs no extra binary at
//! runtime.
//!
//! The pipeline sends `ruleset-reload-rules`, then reads `ruleset-stats` and
//! `ruleset-failed-rules`. A `return` other than `ok` is a failure; a socket
//! that does not exist means Suricata is not running and the caller decides
//! whether that is fatal (see [`CommandSocket::exists`]).

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Upper bound of one response line; a command reply is normally a few KiB.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Default timeout for command-socket commands such as `ruleset-stats`,
/// `ruleset-failed-rules` and `verify_current`, plus the helper fallback
/// default. The reload command itself is bounded by
/// `[rules].reload_timeout_ms`.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(180);

/// Boxed response future, so [`CommandSender`] is object-safe.
pub type CommandFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, ReloadError>> + Send + 'a>>;

/// Minimal command transport; tests inject a fake that answers synchronously.
pub trait CommandSender: Send + Sync {
    /// Send one command and return its full JSON response.
    fn send<'a>(&'a self, command: &'a str) -> CommandFuture<'a>;

    /// Send one command bounded by `timeout` instead of the transport's
    /// default. Fakes get an outer timeout; [`CommandSocket`] overrides this
    /// so the socket reads themselves use the larger budget.
    fn send_with_timeout<'a>(&'a self, command: &'a str, timeout: Duration) -> CommandFuture<'a> {
        Box::pin(async move {
            match tokio::time::timeout(timeout, self.send(command)).await {
                Ok(result) => result,
                Err(_) => Err(ReloadError::Timeout {
                    command: command.to_owned(),
                    path: "command socket".to_owned(),
                }),
            }
        })
    }

    /// Probe the transport. `Ok(false)` means the socket/file is absent and
    /// the caller may treat Suricata as not running; an error is a real
    /// failure (permissions, stale socket, timeout).
    fn available(&self) -> Result<bool, ReloadError> {
        Ok(true)
    }
}

/// A client for Suricata's `unix-command` socket.
#[derive(Debug, Clone)]
pub struct CommandSocket {
    path: PathBuf,
    timeout: Duration,
}

impl CommandSocket {
    /// Client for `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            timeout: COMMAND_TIMEOUT,
        }
    }

    /// Override the per-command timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Try to connect instead of only checking the path, so a permission
    /// problem or a stale socket is reported as an error rather than "not
    /// running".
    ///
    /// # Errors
    ///
    /// [`ReloadError::Connect`] for any error other than `NotFound`, or
    /// [`ReloadError::Timeout`] when the connect blocks.
    pub fn available(&self) -> Result<bool, ReloadError> {
        match std::os::unix::net::UnixStream::connect(&self.path) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(ReloadError::Connect {
                path: self.path.display().to_string(),
                message: format!(
                    "{err}; check that the sentinel user can access the Suricata command socket"
                ),
            }),
        }
    }
}

impl CommandSender for CommandSocket {
    fn available(&self) -> Result<bool, ReloadError> {
        CommandSocket::available(self)
    }

    fn send_with_timeout<'a>(&'a self, command: &'a str, timeout: Duration) -> CommandFuture<'a> {
        let socket = self.clone().with_timeout(timeout);
        Box::pin(async move { CommandSender::send(&socket, command).await })
    }

    fn send<'a>(&'a self, command: &'a str) -> CommandFuture<'a> {
        Box::pin(async move {
            let mut stream = tokio::time::timeout(self.timeout, UnixStream::connect(&self.path))
                .await
                .map_err(|_| ReloadError::Timeout {
                    command: command.to_owned(),
                    path: self.path.display().to_string(),
                })?
                .map_err(|err| ReloadError::Connect {
                    path: self.path.display().to_string(),
                    message: err.to_string(),
                })?;

            // Same handshake as `suricatasc`: send the protocol version and
            // consume its `{"return":"OK"}`, then send the command. Suricata
            // does not greet an idle connection.
            write_json(&mut stream, &serde_json::json!({"version": "0.2"})).await?;
            read_json(&mut stream, self.timeout, command).await?;

            write_json(&mut stream, &serde_json::json!({"command": command})).await?;
            read_json(&mut stream, self.timeout, command).await
        })
    }
}

async fn write_json(stream: &mut UnixStream, value: &Value) -> Result<(), ReloadError> {
    let mut request =
        serde_json::to_vec(value).map_err(|err| ReloadError::Protocol(err.to_string()))?;
    request.push(b'\n');
    stream
        .write_all(&request)
        .await
        .map_err(|err| ReloadError::Protocol(err.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|err| ReloadError::Protocol(err.to_string()))
}

/// Read one complete JSON value. Suricata does not terminate responses with a
/// newline, so the value is parsed as soon as the accumulated bytes form valid
/// JSON.
async fn read_json(
    stream: &mut UnixStream,
    timeout: Duration,
    command: &str,
) -> Result<Value, ReloadError> {
    let mut buffer = Vec::new();
    loop {
        let mut chunk = [0u8; 8192];
        let read = tokio::time::timeout(timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| ReloadError::Timeout {
                command: command.to_owned(),
                path: "command socket".to_owned(),
            })?;
        let read = read.map_err(|err| ReloadError::Protocol(err.to_string()))?;
        if read == 0 {
            return Err(ReloadError::Protocol(format!(
                "{command}: Suricata closed the socket before a complete response"
            )));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_RESPONSE_BYTES {
            return Err(ReloadError::Protocol(format!(
                "{command}: response exceeds {MAX_RESPONSE_BYTES} bytes"
            )));
        }
        if let Ok(value) = serde_json::from_slice(&buffer) {
            return Ok(value);
        }
    }
}

/// Response parsed into its status and message.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandReply {
    /// `return` field.
    pub status: String,
    /// `message` field, decoded when it is a JSON string.
    pub message: Value,
}

impl CommandReply {
    /// Whether Suricata answered `return: ok`.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.status.eq_ignore_ascii_case("ok")
    }
}

/// Send `command` and normalise its reply.
///
/// # Errors
///
/// [`ReloadError`] for transport/protocol failures, or
/// [`ReloadError::Rejected`] when `return` is not `ok`.
pub async fn command(sender: &dyn CommandSender, name: &str) -> Result<CommandReply, ReloadError> {
    command_with_timeout(sender, name, None).await
}

async fn command_with_timeout(
    sender: &dyn CommandSender,
    name: &str,
    timeout: Option<Duration>,
) -> Result<CommandReply, ReloadError> {
    let response = match timeout {
        Some(timeout) => sender.send_with_timeout(name, timeout).await?,
        None => sender.send(name).await?,
    };
    let Some(status) = response.get("return").and_then(Value::as_str) else {
        return Err(ReloadError::Protocol(format!(
            "{name}: response has no `return` field: {response}"
        )));
    };
    let mut message = response.get("message").cloned().unwrap_or(Value::Null);
    if let Some(text) = message.as_str() {
        let trimmed = text.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(parsed) = serde_json::from_str(trimmed)
        {
            message = parsed;
        }
    }
    let reply = CommandReply {
        status: status.to_owned(),
        message,
    };
    if reply.ok() {
        Ok(reply)
    } else {
        Err(ReloadError::Rejected {
            command: name.to_owned(),
            message: reply.message.to_string(),
        })
    }
}

/// Ask Suricata to reload the rules from `current`.
///
/// # Errors
///
/// [`ReloadError`] when the command fails or Suricata rejects it.
pub async fn reload_rules(sender: &dyn CommandSender) -> Result<(), ReloadError> {
    command(sender, "ruleset-reload-rules").await.map(|_| ())
}

/// Ask Suricata to reload the rules, allowing up to `timeout` overall.
///
/// The outer timeout bounds the whole exchange even when a sender (or the
/// socket handshake/read stages) would otherwise consume its own per-phase
/// budget.
///
/// # Errors
///
/// [`ReloadError`] when the command fails, times out or Suricata rejects it.
pub async fn reload_rules_with_timeout(
    sender: &dyn CommandSender,
    timeout: Duration,
) -> Result<(), ReloadError> {
    tokio::time::timeout(
        timeout,
        command_with_timeout(sender, "ruleset-reload-rules", Some(timeout)),
    )
    .await
    .map_err(|_| ReloadError::Timeout {
        command: "ruleset-reload-rules".to_owned(),
        path: "command socket".to_owned(),
    })?
    .map(|_| ())
}

/// `ruleset-stats` summary.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RulesetStats {
    /// Rules Suricata reports as loaded.
    pub rules_loaded: Option<u64>,
    /// Rules Suricata reports as failed.
    pub rules_failed: Option<u64>,
    /// Raw message, for logs and tests.
    pub raw: Value,
}

impl RulesetStats {
    /// Read the counters from a `message` value, accepting the flat and the
    /// `{"rules": {...}}` shapes.
    #[must_use]
    pub fn from_message(message: Value) -> Self {
        // Suricata 8 answers with one object per capture thread:
        // `[{"id":0,"rules_loaded":...,"rules_failed":...}, ...]`. Older
        // builds and `suricatasc` print a flat object. Take the largest count
        // so a per-thread list is not summed into a fake total.
        if let Some(threads) = message.as_array() {
            let rules_loaded = threads
                .iter()
                .filter_map(|thread| number(thread, "rules_loaded"))
                .max();
            let rules_failed = threads
                .iter()
                .filter_map(|thread| number(thread, "rules_failed"))
                .max();
            return Self {
                rules_loaded,
                rules_failed,
                raw: message,
            };
        }
        let rules = message
            .get("rules")
            .filter(|value| value.is_object())
            .unwrap_or(&message);
        let rules_loaded = number(rules, "rules_loaded");
        let rules_failed = number(rules, "rules_failed");
        Self {
            rules_loaded,
            rules_failed,
            raw: message,
        }
    }
}

fn number(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(|number| {
        number
            .as_u64()
            .or_else(|| number.as_i64().and_then(|n| u64::try_from(n).ok()))
            .or_else(|| number.as_str().and_then(|text| text.parse().ok()))
    })
}

/// Read `ruleset-stats`.
///
/// # Errors
///
/// [`ReloadError`] when the command fails.
pub async fn ruleset_stats(sender: &dyn CommandSender) -> Result<RulesetStats, ReloadError> {
    let reply = command(sender, "ruleset-stats").await?;
    Ok(RulesetStats::from_message(reply.message))
}

/// Failed rules reported by `ruleset-failed-rules`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FailedRules {
    /// One human-readable entry per failed rule.
    pub rules: Vec<String>,
}

impl FailedRules {
    /// Count of failed rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether no rule failed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Parse the command message: a list of strings or of
    /// `{"rule": ..., "error": ...}` objects.
    #[must_use]
    pub fn from_message(message: &Value) -> Self {
        let list = message
            .as_array()
            .cloned()
            .unwrap_or_else(|| match message {
                Value::Object(map) => map
                    .get("rules")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
                _ => Vec::new(),
            });
        let rules = list
            .into_iter()
            .map(|entry| match entry {
                Value::String(text) => text,
                other => {
                    let rule = other
                        .get("rule")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let error = other
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    format!("{rule}: {error}")
                }
            })
            .collect();
        Self { rules }
    }
}

/// Read `ruleset-failed-rules`.
///
/// # Errors
///
/// [`ReloadError`] when the command fails.
pub async fn failed_rules(sender: &dyn CommandSender) -> Result<FailedRules, ReloadError> {
    let reply = command(sender, "ruleset-failed-rules").await?;
    Ok(FailedRules::from_message(&reply.message))
}

/// Reload outcome after the socket exchange.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReloadOutcome {
    /// `ruleset-stats`.
    pub stats: RulesetStats,
    /// `ruleset-failed-rules`.
    pub failed: FailedRules,
}

impl ReloadOutcome {
    /// Failed rule count: the explicit list wins, then the stats counter.
    #[must_use]
    pub fn failed_count(&self) -> u64 {
        if self.failed.is_empty() {
            self.stats.rules_failed.unwrap_or(0)
        } else {
            self.failed.len() as u64
        }
    }
}

/// Reload and poll `ruleset-stats` until Suricata reports `expected` loaded
/// rules, then read `ruleset-failed-rules`.
///
/// `reload_timeout` is the total budget for the reload command wait plus
/// `ruleset-stats` polling within `settle_timeout`; `settle_timeout` is
/// clamped by the remaining total budget. After stats reaches `expected`,
/// reading `ruleset-failed-rules` shares the settle deadline's remaining
/// time (and is therefore also truncated by the total budget).
///
/// The reload command returns before every capture thread has finished
/// loading, so a single immediate stats read can show the previous count.
///
/// # Errors
///
/// [`ReloadError`] when a command fails, or [`ReloadError::StatsMismatch`]
/// when the count never reaches `expected` within the settle budget.
pub async fn reload_and_inspect(
    sender: &dyn CommandSender,
    reload_timeout: Duration,
    settle_timeout: Duration,
    expected: u64,
) -> Result<ReloadOutcome, ReloadError> {
    let total_deadline = Instant::now() + reload_timeout;
    let reload_budget = total_deadline.saturating_duration_since(Instant::now());
    reload_rules_with_timeout(sender, reload_budget).await?;
    let deadline = (Instant::now() + settle_timeout).min(total_deadline);
    let mut last_loaded = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ReloadError::StatsMismatch {
                expected,
                actual: last_loaded,
            });
        }
        // Every inspection command shares the settle budget (clamped by the
        // total reload budget) instead of each one getting its own 180 s
        // `COMMAND_TIMEOUT`.
        let stats = tokio::time::timeout(remaining, ruleset_stats(sender))
            .await
            .map_err(|_| ReloadError::Timeout {
                command: "ruleset-stats".to_owned(),
                path: "command socket".to_owned(),
            })??;
        last_loaded = stats.rules_loaded;
        if stats.rules_loaded == Some(expected) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ReloadError::Timeout {
                    command: "ruleset-failed-rules".to_owned(),
                    path: "command socket".to_owned(),
                });
            }
            let failed = tokio::time::timeout(remaining, failed_rules(sender))
                .await
                .map_err(|_| ReloadError::Timeout {
                    command: "ruleset-failed-rules".to_owned(),
                    path: "command socket".to_owned(),
                })??;
            return Ok(ReloadOutcome { stats, failed });
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ReloadError::StatsMismatch {
                expected,
                actual: last_loaded,
            });
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(200))).await;
    }
}

/// Command socket failure.
#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    /// The socket could not be reached.
    #[error("{path}: cannot connect to Suricata's command socket: {message}")]
    Connect {
        /// Socket path.
        path: String,
        /// Connect error.
        message: String,
    },
    /// No reply within the timeout.
    #[error("{path}: {command} timed out")]
    Timeout {
        /// Command name.
        command: String,
        /// Socket path.
        path: String,
    },
    /// Malformed request or response.
    #[error("Suricata command protocol: {0}")]
    Protocol(String),
    /// Suricata did not report the candidate's rule count in time.
    #[error("ruleset-stats never reached {expected} loaded rules (last: {actual:?})")]
    StatsMismatch {
        /// Candidate rule count.
        expected: u64,
        /// Last count reported by Suricata.
        actual: Option<u64>,
    },
    /// Suricata answered with a non-ok status.
    #[error("{command}: {message}")]
    Rejected {
        /// Command name.
        command: String,
        /// Message from Suricata.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::UnixListener;

    fn socket_path(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "sentinel-command-{tag}-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// Serve `responses` requests; the listener is already bound so the
    /// client cannot race the server startup.
    async fn fake_suricata(listener: UnixListener, path: PathBuf, responses: Vec<Value>) {
        let responses = responses
            .into_iter()
            .map(|response| (response, Duration::ZERO))
            .collect();
        fake_suricata_delayed(listener, path, responses).await;
    }

    async fn fake_suricata_delayed(
        listener: UnixListener,
        path: PathBuf,
        responses: Vec<(Value, Duration)>,
    ) {
        for (response, delay) in responses {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let handshake: Value = serde_json::from_str(line.trim()).unwrap();
            assert!(handshake.get("version").is_some());
            reader
                .get_mut()
                .write_all(b"{\"return\":\"OK\"}\n")
                .await
                .unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let request: Value = serde_json::from_str(line.trim()).unwrap();
            assert!(request.get("command").is_some());
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let mut out = serde_json::to_vec(&response).unwrap();
            out.push(b'\n');
            reader.get_mut().write_all(&out).await.unwrap();
        }
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn reload_stats_and_failed_rules_are_read_back() {
        let path = socket_path("ok");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(fake_suricata(
            listener,
            path.clone(),
            vec![
                serde_json::json!({"return": "ok", "message": "done"}),
                serde_json::json!({
                    "return": "ok",
                    "message": {"rules_loaded": 42, "rules_failed": 1}
                }),
                serde_json::json!({
                    "return": "ok",
                    "message": [{"rule": "sid:7", "error": "bad keyword"}]
                }),
            ],
        ));
        let sender = CommandSocket::new(&path);
        let outcome =
            reload_and_inspect(&sender, Duration::from_secs(1), Duration::from_secs(1), 42)
                .await
                .unwrap();
        assert_eq!(outcome.stats.rules_loaded, Some(42));
        assert_eq!(outcome.failed_count(), 1);
        assert!(outcome.failed.rules[0].contains("bad keyword"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_json_string_message_is_decoded() {
        let path = socket_path("string");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(fake_suricata(
            listener,
            path.clone(),
            vec![serde_json::json!({
                "return": "ok",
                "message": "{\"rules_loaded\": 5, \"rules_failed\": 0}"
            })],
        ));
        let sender = CommandSocket::new(&path);
        let stats = ruleset_stats(&sender).await.unwrap();
        assert_eq!(stats.rules_loaded, Some(5));
        assert_eq!(stats.rules_failed, Some(0));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_rejected_command_is_an_error() {
        let path = socket_path("rejected");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(fake_suricata(
            listener,
            path.clone(),
            vec![serde_json::json!({"return": "nok", "message": "no rules loaded"})],
        ));
        let sender = CommandSocket::new(&path);
        let error = reload_rules(&sender).await.unwrap_err();
        assert!(matches!(error, ReloadError::Rejected { .. }), "{error}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_stats_timeout_is_reported_as_a_mismatch() {
        let path = socket_path("mismatch");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(fake_suricata(
            listener,
            path.clone(),
            vec![
                serde_json::json!({"return": "ok", "message": "done"}),
                serde_json::json!({
                    "return": "ok",
                    "message": {"rules_loaded": 41, "rules_failed": 0}
                }),
                serde_json::json!({
                    "return": "ok",
                    "message": {"rules_loaded": 41, "rules_failed": 0}
                }),
                serde_json::json!({
                    "return": "ok",
                    "message": {"rules_loaded": 41, "rules_failed": 0}
                }),
                serde_json::json!({
                    "return": "ok",
                    "message": {"rules_loaded": 41, "rules_failed": 0}
                }),
            ],
        ));
        let sender = CommandSocket::new(&path);
        let error = reload_and_inspect(
            &sender,
            Duration::from_secs(1),
            Duration::from_millis(100),
            42,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, ReloadError::StatsMismatch { expected: 42, .. }),
            "{error}"
        );
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn probe_distinguishes_a_missing_socket_from_a_permission_error() {
        let sender = CommandSocket::new(socket_path("probe-missing"));
        assert!(!sender.available().unwrap());
    }

    #[tokio::test]
    async fn a_missing_socket_is_a_connect_error() {
        let sender = CommandSocket::new(socket_path("missing"));
        let error = reload_rules(&sender).await.unwrap_err();
        assert!(matches!(error, ReloadError::Connect { .. }), "{error}");
    }

    struct SlowStatsSender;

    impl CommandSender for SlowStatsSender {
        fn send<'a>(&'a self, command: &'a str) -> CommandFuture<'a> {
            Box::pin(async move {
                if command == "ruleset-stats" {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                Ok(serde_json::json!({"return": "ok", "message": "done"}))
            })
        }
    }

    #[tokio::test]
    async fn reload_inspection_bounds_stats_commands_by_the_settle_budget() {
        let started = Instant::now();
        let error = reload_and_inspect(
            &SlowStatsSender,
            Duration::from_secs(1),
            Duration::from_millis(100),
            1,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, ReloadError::Timeout { .. }), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stats command ignored the settle budget: {:?}",
            started.elapsed()
        );
    }

    struct DelayedSender {
        reload_delay: Duration,
        stats_loaded: u64,
    }

    impl CommandSender for DelayedSender {
        fn send<'a>(&'a self, command: &'a str) -> CommandFuture<'a> {
            Box::pin(async move {
                match command {
                    "ruleset-reload-rules" => {
                        tokio::time::sleep(self.reload_delay).await;
                        Ok(serde_json::json!({"return": "ok", "message": "done"}))
                    }
                    "ruleset-stats" => Ok(serde_json::json!({
                        "return": "ok",
                        "message": {"rules_loaded": self.stats_loaded, "rules_failed": 0}
                    })),
                    "ruleset-failed-rules" => {
                        Ok(serde_json::json!({"return": "ok", "message": []}))
                    }
                    other => Ok(serde_json::json!({
                        "return": "nok",
                        "message": format!("unknown {other}")
                    })),
                }
            })
        }
    }

    #[tokio::test]
    async fn a_blocked_reload_is_bounded_by_the_reload_budget() {
        let sender = DelayedSender {
            reload_delay: Duration::from_secs(30),
            stats_loaded: 42,
        };
        let started = Instant::now();
        let error = reload_and_inspect(
            &sender,
            Duration::from_millis(100),
            Duration::from_secs(5),
            42,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &error,
                ReloadError::Timeout { command, .. } if command == "ruleset-reload-rules"
            ),
            "{error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "reload command ignored the reload budget: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_slow_reload_within_the_budget_succeeds() {
        let sender = DelayedSender {
            reload_delay: Duration::from_millis(150),
            stats_loaded: 42,
        };
        let started = Instant::now();
        let outcome =
            reload_and_inspect(&sender, Duration::from_secs(1), Duration::from_secs(1), 42)
                .await
                .unwrap();
        assert_eq!(outcome.stats.rules_loaded, Some(42));
        assert!(started.elapsed() >= Duration::from_millis(140));
    }

    #[tokio::test]
    async fn a_slow_reload_clamps_the_settle_budget_to_the_total_deadline() {
        let sender = DelayedSender {
            reload_delay: Duration::from_millis(150),
            stats_loaded: 41,
        };
        let started = Instant::now();
        let error = reload_and_inspect(
            &sender,
            Duration::from_millis(600),
            Duration::from_secs(5),
            42,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, ReloadError::StatsMismatch { expected: 42, .. }),
            "{error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "settle budget was not clamped to the total deadline: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn command_socket_send_with_timeout_uses_the_reload_budget() {
        let path = socket_path("slow-socket-ok");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(fake_suricata_delayed(
            listener,
            path.clone(),
            vec![
                (
                    serde_json::json!({"return": "ok", "message": "done"}),
                    Duration::from_millis(150),
                ),
                (
                    serde_json::json!({
                        "return": "ok",
                        "message": {"rules_loaded": 42, "rules_failed": 0}
                    }),
                    Duration::ZERO,
                ),
                (
                    serde_json::json!({"return": "ok", "message": []}),
                    Duration::ZERO,
                ),
            ],
        ));
        let sender = CommandSocket::new(&path).with_timeout(Duration::from_millis(50));
        let outcome =
            reload_and_inspect(&sender, Duration::from_secs(1), Duration::from_secs(1), 42)
                .await
                .unwrap();
        assert_eq!(outcome.stats.rules_loaded, Some(42));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn command_socket_reload_times_out_at_the_total_budget() {
        let path = socket_path("slow-socket-timeout");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(fake_suricata_delayed(
            listener,
            path.clone(),
            vec![
                (
                    serde_json::json!({"return": "ok", "message": "done"}),
                    Duration::from_millis(150),
                ),
                (
                    serde_json::json!({
                        "return": "ok",
                        "message": {"rules_loaded": 42, "rules_failed": 0}
                    }),
                    Duration::ZERO,
                ),
            ],
        ));
        let sender = CommandSocket::new(&path);
        let started = Instant::now();
        let error = reload_and_inspect(
            &sender,
            Duration::from_millis(50),
            Duration::from_secs(1),
            42,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &error,
                ReloadError::Timeout { command, .. } if command == "ruleset-reload-rules"
            ),
            "{error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "socket reload ignored the total budget: {:?}",
            started.elapsed()
        );
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn a_short_settle_budget_reports_a_stats_mismatch() {
        let sender = DelayedSender {
            reload_delay: Duration::ZERO,
            stats_loaded: 41,
        };
        let started = Instant::now();
        let error = reload_and_inspect(
            &sender,
            Duration::from_secs(5),
            Duration::from_millis(200),
            42,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, ReloadError::StatsMismatch { expected: 42, .. }),
            "{error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stats polling ignored the settle budget: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn per_thread_stats_and_uppercase_ok_are_accepted() {
        let stats = RulesetStats::from_message(serde_json::json!([
            {"id": 0, "rules_loaded": 53323, "rules_failed": 0},
            {"id": 1, "rules_loaded": 53323, "rules_failed": 0}
        ]));
        assert_eq!(stats.rules_loaded, Some(53323));
        assert_eq!(stats.rules_failed, Some(0));
        assert!(
            CommandReply {
                status: "OK".to_owned(),
                message: Value::Null
            }
            .ok()
        );
    }

    #[test]
    fn failed_rule_shapes_are_normalised() {
        let list = FailedRules::from_message(&serde_json::json!([
            "rule one",
            {"rule": "rule two", "error": "bad"}
        ]));
        assert_eq!(list.len(), 2);
        assert_eq!(list.rules[0], "rule one");
        assert!(list.rules[1].contains("bad"));
        assert!(FailedRules::from_message(&Value::Null).is_empty());
    }
}
