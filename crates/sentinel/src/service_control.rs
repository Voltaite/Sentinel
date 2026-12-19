//! Administrative service control: restart `sentinel.service`, reload
//! Suricata rules, and the in-process operation registry behind
//! `/api/v1/system/*`.
//!
//! `sentinel.service` runs with `NoNewPrivileges=yes` and an empty capability
//! bounding set, so it cannot call `systemctl` itself. The privileged actions
//! go through a root-side socket-activated helper on
//! [`DEFAULT_CONTROL_SOCKET`] (overridable with [`CONTROL_SOCKET_ENV`] for
//! tests and unusual installs). The protocol is line-delimited:
//! `guard-upgrade` answers `ok` and then accepts a `release` line (or client
//! EOF) to drop the lock; `restart-sentinel` answers `ok` and waits for a
//! `commit` line (or EOF) before its fixed restart delay; `reload-suricata`
//! answers `ok`, `busy` or `error <reason>`.
//!
//! [`ControlBackend`] abstracts that socket so integration tests can inject a
//! fake without ever touching a real systemd unit or service command.

use std::collections::VecDeque;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use utoipa::ToSchema;

use crate::rules::reload::{COMMAND_TIMEOUT, CommandSocket, ReloadError, reload_rules};

/// Default Unix socket of the root-side control helper.
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/sentinel-control/control.sock";
/// Environment variable overriding [`DEFAULT_CONTROL_SOCKET`].
pub const CONTROL_SOCKET_ENV: &str = "SENTINEL_CONTROL_SOCKET";
/// Default connect/read/write timeout for `guard-upgrade` and
/// `restart-sentinel`, which answer promptly.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound of one helper response line.
const MAX_RESPONSE_LINE: usize = 4096;
/// Upper bound of a sanitised error message kept in memory, API responses or
/// audit details.
pub const MAX_MESSAGE_BYTES: usize = 256;
/// Number of recent operations kept in the in-process registry.
const MAX_OPERATIONS: usize = 64;
/// `Retry-After` advertised while an accepted operation is still running.
pub const OPERATION_RETRY_AFTER_SECS: u64 = 2;

/// Administrative action tracked as an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    /// Restart `sentinel.service`.
    RestartSentinel,
    /// Reload Suricata's rule set.
    ReloadSuricata,
}

impl ServiceAction {
    /// API and audit identifier.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RestartSentinel => "restart_sentinel",
            Self::ReloadSuricata => "reload_suricata",
        }
    }

    /// Audit action name (`system.<action>`).
    #[must_use]
    pub fn audit_action(self) -> &'static str {
        match self {
            Self::RestartSentinel => "system.restart_sentinel",
            Self::ReloadSuricata => "system.reload_suricata",
        }
    }

    fn slot(self) -> usize {
        match self {
            Self::RestartSentinel => 0,
            Self::ReloadSuricata => 1,
        }
    }
}

/// Lifecycle state of one service operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceOperationStatus {
    /// Accepted and still in progress.
    Running,
    /// Completed successfully.
    Succeeded,
    /// Failed; `message` carries the readable reason.
    Failed,
}

/// In-memory record of one accepted operation.
#[derive(Debug, Clone)]
pub(crate) struct ServiceOperation {
    pub id: String,
    pub action: ServiceAction,
    pub status: ServiceOperationStatus,
    pub message: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
}

/// Why a service action was refused before it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartError {
    /// 409: another operation or rule task holds the action slot.
    Conflict {
        /// Short machine-readable reason for audit details.
        reason: &'static str,
        /// Human readable message for the error envelope.
        message: String,
    },
    /// 429: the action's cooldown is still active.
    RateLimited {
        /// Short machine-readable reason for audit details.
        reason: &'static str,
        /// Seconds advertised in `Retry-After`.
        retry_after: u64,
        /// Human readable message for the error envelope.
        message: String,
    },
}

impl StartError {
    pub(crate) fn outcome(&self) -> &'static str {
        match self {
            Self::Conflict { .. } => "busy",
            Self::RateLimited { .. } => "rate_limited",
        }
    }

    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::Conflict { reason, .. } | Self::RateLimited { reason, .. } => reason,
        }
    }
}

/// Failure of the root-side control helper or its transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlError {
    /// The helper or upgrade lock is busy (an upgrade/rollback or another
    /// service operation holds it).
    Busy,
    /// The helper socket is missing/unreachable or timed out.
    Unavailable(String),
    /// The helper spoke to us but the action failed or the reply was invalid.
    Failed(String),
}

/// Result type of [`ControlBackend`] calls.
pub type ControlResult<T> = Result<T, ControlError>;
/// Boxed future, so [`ControlBackend`] is object-safe.
pub type ControlFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Guard returned by `guard-upgrade`; holds the helper's upgrade lock.
///
/// [`ControlGuard::release`] sends the protocol `release` line and waits for
/// the helper to close the lock fd and answer `ok`. Dropping the guard without
/// releasing closes the connection; the helper then releases the lock on EOF.
pub trait ControlGuard: Send + 'static {
    /// Explicitly release the helper lock and wait for its confirmation.
    fn release(self: Box<Self>) -> ControlFuture<'static, ControlResult<()>>;
}

/// Pending restart acknowledged by the helper.
///
/// [`RestartTicket::commit`] sends the protocol `commit` line so the helper
/// starts its fixed restart delay. Dropping the ticket without committing
/// closes the connection; the helper still executes the restart on EOF.
pub trait RestartTicket: Send + 'static {
    /// Commit the restart and wait for the helper's `ok`.
    fn commit(self: Box<Self>) -> ControlFuture<'static, ControlResult<()>>;
}

/// Injectable client of the privileged control helper.
pub trait ControlBackend: Send + Sync {
    /// Acquire the upgrade/rollback lock for the lifetime of the returned
    /// guard (non-blocking; `Busy` when another process holds it).
    fn guard_upgrade(&self) -> ControlFuture<'_, ControlResult<Box<dyn ControlGuard>>>;

    /// Ask the helper to prepare a restart of `sentinel.service`. On `Ok` the
    /// helper holds the upgrade lock and waits for the returned ticket to be
    /// committed (after the accepted audit is written).
    fn begin_restart(&self) -> ControlFuture<'_, ControlResult<Box<dyn RestartTicket>>>;

    /// Ask the helper to reload `suricata.service` (fallback when the
    /// Suricata command socket is unreachable).
    fn reload_suricata(&self) -> ControlFuture<'_, ControlResult<()>>;
}

/// Timing knobs for [`ServiceControl`]; tests shorten these.
#[derive(Debug, Clone, Copy)]
pub struct ControlTimings {
    /// Cooldown after a reload operation finishes.
    pub reload_cooldown: Duration,
    /// Cooldown after a restart did not happen/failed.
    pub restart_cooldown: Duration,
    /// How long a restart may stay `running` before the watchdog marks it
    /// failed. Covers the helper's 2-second delay, `TimeoutStopSec=90s` for
    /// stopping the unit and startup margin after the service is restarted.
    pub restart_watchdog: Duration,
}

impl Default for ControlTimings {
    fn default() -> Self {
        Self {
            reload_cooldown: Duration::from_secs(5),
            restart_cooldown: Duration::from_secs(10),
            restart_watchdog: Duration::from_secs(120),
        }
    }
}

/// Reservation of the single service-action slot.
///
/// Dropping an armed reservation releases the slot; if the operation was
/// already published it is marked failed instead of staying `running`.
pub(crate) struct OperationReservation {
    control: ServiceControl,
    id: String,
    action: ServiceAction,
    published: bool,
    armed: bool,
}

impl OperationReservation {
    /// Operation id allocated by [`ServiceControl::begin`].
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// Publish the running operation record once the helper accepted it.
    pub(crate) fn publish(&mut self) -> ServiceOperation {
        debug_assert!(!self.published);
        let operation = self.control.publish(&self.id, self.action);
        self.published = true;
        operation
    }

    /// Hand cleanup over to the explicit finish path; disables the Drop guard.
    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for OperationReservation {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if self.published {
            self.control.finish(
                &self.id,
                ServiceOperationStatus::Failed,
                Some("service operation was cancelled or its task ended unexpectedly".to_owned()),
            );
        } else {
            self.control.abort(&self.id);
        }
    }
}

/// Process-wide service control state: backend, active slot, cooldowns and
/// recent operations. Memory state is intentionally lost on restart.
#[derive(Clone)]
pub struct ServiceControl {
    inner: Arc<Inner>,
}

struct Inner {
    backend: Arc<dyn ControlBackend>,
    timings: ControlTimings,
    registry: Mutex<Registry>,
}

struct ActiveOperation {
    id: String,
    action: ServiceAction,
}

struct Registry {
    active: Option<ActiveOperation>,
    cooldowns: [Option<Instant>; 2],
    operations: VecDeque<ServiceOperation>,
}

impl Default for ServiceControl {
    fn default() -> Self {
        Self::with_timings(
            Arc::new(RealControlBackend::from_env()),
            ControlTimings::default(),
        )
    }
}

impl ServiceControl {
    /// Build a control registry over `backend` with the production timings.
    #[must_use]
    pub fn new(backend: Arc<dyn ControlBackend>) -> Self {
        Self::with_timings(backend, ControlTimings::default())
    }

    /// Build a control registry with injected timings.
    #[must_use]
    pub fn with_timings(backend: Arc<dyn ControlBackend>, timings: ControlTimings) -> Self {
        Self {
            inner: Arc::new(Inner {
                backend,
                timings,
                registry: Mutex::new(Registry {
                    active: None,
                    cooldowns: [None; 2],
                    operations: VecDeque::new(),
                }),
            }),
        }
    }

    /// Backend handle used by the API handlers.
    pub(crate) fn backend(&self) -> Arc<dyn ControlBackend> {
        Arc::clone(&self.inner.backend)
    }

    /// Current timings.
    pub(crate) fn timings(&self) -> ControlTimings {
        self.inner.timings
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.inner
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Reserve the single action slot and return a RAII reservation guard.
    /// Dropping the guard before [`OperationReservation::disarm`] releases the
    /// active slot (and marks a published operation failed), so a cancelled
    /// request future cannot leak `active`.
    pub(crate) fn begin(&self, action: ServiceAction) -> Result<OperationReservation, StartError> {
        let mut registry = self.lock();
        if let Some(active) = &registry.active {
            return Err(StartError::Conflict {
                reason: "operation_in_progress",
                message: format!(
                    "a {} operation is already running (operation {})",
                    active.action.as_str(),
                    active.id
                ),
            });
        }
        let now = Instant::now();
        if let Some(until) = registry.cooldowns[action.slot()]
            && until > now
        {
            let remaining = until.saturating_duration_since(now);
            let retry_after = u64::try_from(remaining.as_millis())
                .unwrap_or(u64::MAX)
                .div_ceil(1000)
                .max(1);
            return Err(StartError::RateLimited {
                reason: "cooldown",
                retry_after,
                message: format!(
                    "{} was requested recently; retry in {retry_after}s",
                    action.as_str()
                ),
            });
        }
        registry.cooldowns[action.slot()] = None;
        let id = uuid::Uuid::new_v4().to_string();
        registry.active = Some(ActiveOperation {
            id: id.clone(),
            action,
        });
        drop(registry);
        Ok(OperationReservation {
            control: self.clone(),
            id,
            action,
            published: false,
            armed: true,
        })
    }

    /// Release a reservation that never became an operation.
    fn abort(&self, id: &str) {
        let mut registry = self.lock();
        if registry
            .active
            .as_ref()
            .is_some_and(|active| active.id == id)
        {
            registry.active = None;
        }
    }

    /// Record a failed restart attempt that never produced an operation, and
    /// start the restart cooldown.
    pub(crate) fn record_restart_failure(&self) {
        let mut registry = self.lock();
        registry.cooldowns[ServiceAction::RestartSentinel.slot()] =
            Some(Instant::now() + self.inner.timings.restart_cooldown);
    }

    /// Insert the running operation record after the helper accepted it.
    fn publish(&self, id: &str, action: ServiceAction) -> ServiceOperation {
        let operation = ServiceOperation {
            id: id.to_owned(),
            action,
            status: ServiceOperationStatus::Running,
            message: None,
            started_at: crate::api::rfc3339_secs(chrono::Utc::now()),
            finished_at: None,
        };
        let mut registry = self.lock();
        registry.operations.push_back(operation.clone());
        while registry.operations.len() > MAX_OPERATIONS {
            registry.operations.pop_front();
        }
        operation
    }

    /// Finish a running operation, clear the active slot and start any
    /// cooldown required by the outcome. Finishing an already finished
    /// operation is a no-op.
    pub(crate) fn finish(&self, id: &str, status: ServiceOperationStatus, message: Option<String>) {
        let mut registry = self.lock();
        let mut finished_action = None;
        if let Some(operation) = registry.operations.iter_mut().find(|op| op.id == id)
            && operation.status == ServiceOperationStatus::Running
        {
            operation.status = status;
            operation.message = message;
            operation.finished_at = Some(crate::api::rfc3339_secs(chrono::Utc::now()));
            finished_action = Some(operation.action);
        }
        if registry
            .active
            .as_ref()
            .is_some_and(|active| active.id == id)
        {
            registry.active = None;
        }
        if let Some(action) = finished_action {
            let now = Instant::now();
            match action {
                ServiceAction::ReloadSuricata => {
                    registry.cooldowns[action.slot()] =
                        Some(now + self.inner.timings.reload_cooldown);
                }
                ServiceAction::RestartSentinel if status == ServiceOperationStatus::Failed => {
                    registry.cooldowns[action.slot()] =
                        Some(now + self.inner.timings.restart_cooldown);
                }
                ServiceAction::RestartSentinel => {}
            }
        }
    }

    /// Look one operation up by id.
    pub(crate) fn get(&self, id: &str) -> Option<ServiceOperation> {
        let registry = self.lock();
        registry
            .operations
            .iter()
            .find(|operation| operation.id == id)
            .cloned()
    }

    /// Whether `id` is still running.
    pub(crate) fn is_running(&self, id: &str) -> bool {
        self.get(id)
            .is_some_and(|operation| operation.status == ServiceOperationStatus::Running)
    }

    /// Running service operation as `(action, id)`, if one holds the slot.
    /// Rule update/rollback entry points use this for reverse coordination so
    /// they refuse with 409 before accepting a background task.
    pub(crate) fn running_operation(&self) -> Option<(ServiceAction, String)> {
        let registry = self.lock();
        registry
            .active
            .as_ref()
            .map(|active| (active.action, active.id.clone()))
    }
}

/// Client for the real root-side Unix socket helper.
#[derive(Debug, Clone)]
pub struct RealControlBackend {
    path: PathBuf,
    timeout: Duration,
    reload_timeout: Duration,
}

impl RealControlBackend {
    /// Client for the helper at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            timeout: CONTROL_TIMEOUT,
            reload_timeout: COMMAND_TIMEOUT,
        }
    }

    /// Client for [`CONTROL_SOCKET_ENV`] or [`DEFAULT_CONTROL_SOCKET`].
    #[must_use]
    pub fn from_env() -> Self {
        let path = std::env::var_os(CONTROL_SOCKET_ENV)
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCKET), PathBuf::from);
        Self::new(path)
    }

    /// Override the connect/write/read timeout of `guard-upgrade` and
    /// `restart-sentinel`.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override the read timeout of `reload-suricata`. The helper waits for
    /// `systemctl reload suricata.service` to finish before replying, which
    /// can take well over five seconds.
    #[must_use]
    pub fn with_reload_timeout(mut self, timeout: Duration) -> Self {
        self.reload_timeout = timeout;
        self
    }

    /// Helper socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    async fn exchange(
        &self,
        command: &str,
        timeout: Duration,
    ) -> ControlResult<(UnixStream, String)> {
        let mut stream = tokio::time::timeout(timeout, UnixStream::connect(&self.path))
            .await
            .map_err(|_| {
                ControlError::Unavailable(
                    "service control channel timed out while connecting".to_owned(),
                )
            })?
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::NotFound => {
                    ControlError::Unavailable("service control channel is not installed".to_owned())
                }
                _ => ControlError::Unavailable(format!(
                    "service control channel is unavailable: {}",
                    sanitize_message(&err.to_string())
                )),
            })?;

        write_control_line(&mut stream, command, timeout).await?;
        let line = read_response_line(&mut stream, timeout).await?;
        Ok((stream, line))
    }
}

async fn write_control_line(
    stream: &mut UnixStream,
    line: &str,
    timeout: Duration,
) -> ControlResult<()> {
    let mut request = Vec::with_capacity(line.len() + 1);
    request.extend_from_slice(line.as_bytes());
    request.push(b'\n');
    let write = tokio::time::timeout(timeout, async {
        stream.write_all(&request).await.map_err(|err| {
            ControlError::Unavailable(format!(
                "service control channel write failed: {}",
                sanitize_message(&err.to_string())
            ))
        })?;
        stream.flush().await.map_err(|err| {
            ControlError::Unavailable(format!(
                "service control channel write failed: {}",
                sanitize_message(&err.to_string())
            ))
        })
    })
    .await;
    match write {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(ControlError::Unavailable(
            "service control channel timed out while writing".to_owned(),
        )),
    }
}

async fn read_response_line(stream: &mut UnixStream, timeout: Duration) -> ControlResult<String> {
    let read = tokio::time::timeout(timeout, async {
        let mut buffer = Vec::new();
        loop {
            let mut chunk = [0u8; 256];
            let count = stream.read(&mut chunk).await.map_err(|err| {
                ControlError::Unavailable(format!(
                    "service control channel read failed: {}",
                    sanitize_message(&err.to_string())
                ))
            })?;
            if count == 0 {
                if buffer.is_empty() {
                    return Err(ControlError::Unavailable(
                        "service control closed the connection without a response".to_owned(),
                    ));
                }
                break;
            }
            if let Some(newline) = chunk[..count].iter().position(|byte| *byte == b'\n') {
                buffer.extend_from_slice(&chunk[..newline]);
                break;
            }
            buffer.extend_from_slice(&chunk[..count]);
            if buffer.len() > MAX_RESPONSE_LINE {
                return Err(ControlError::Failed(
                    "service control response line is too long".to_owned(),
                ));
            }
        }
        String::from_utf8(buffer)
            .map_err(|_| ControlError::Failed("service control response is not UTF-8".to_owned()))
    })
    .await;
    match read {
        Ok(result) => result,
        Err(_) => Err(ControlError::Unavailable(
            "service control channel timed out while reading the response".to_owned(),
        )),
    }
}

fn map_response_line(line: &str) -> ControlResult<()> {
    let trimmed = line.trim();
    if trimmed == "ok" {
        return Ok(());
    }
    if trimmed == "busy" {
        return Err(ControlError::Busy);
    }
    if trimmed == "error" {
        return Err(ControlError::Failed("service control failed".to_owned()));
    }
    if let Some(rest) = trimmed.strip_prefix("error ") {
        let reason = sanitize_message(rest);
        let reason = if reason.is_empty() {
            "service control failed".to_owned()
        } else {
            reason
        };
        return Err(ControlError::Failed(reason));
    }
    Err(ControlError::Failed(format!(
        "unexpected response from service control: {}",
        sanitize_message(trimmed)
    )))
}

struct RealControlGuard {
    stream: Option<UnixStream>,
    timeout: Duration,
}

impl ControlGuard for RealControlGuard {
    fn release(mut self: Box<Self>) -> ControlFuture<'static, ControlResult<()>> {
        Box::pin(async move {
            let Some(mut stream) = self.stream.take() else {
                return Ok(());
            };
            write_control_line(&mut stream, "release", self.timeout).await?;
            let line = read_response_line(&mut stream, self.timeout).await?;
            map_response_line(&line)
        })
    }
}

struct RealRestartTicket {
    stream: Option<UnixStream>,
    timeout: Duration,
}

impl RestartTicket for RealRestartTicket {
    fn commit(mut self: Box<Self>) -> ControlFuture<'static, ControlResult<()>> {
        Box::pin(async move {
            let Some(mut stream) = self.stream.take() else {
                return Ok(());
            };
            write_control_line(&mut stream, "commit", self.timeout).await?;
            let line = read_response_line(&mut stream, self.timeout).await?;
            map_response_line(&line)
        })
    }
}

impl ControlBackend for RealControlBackend {
    fn guard_upgrade(&self) -> ControlFuture<'_, ControlResult<Box<dyn ControlGuard>>> {
        Box::pin(async move {
            let (stream, line) = self.exchange("guard-upgrade", self.timeout).await?;
            map_response_line(&line)?;
            Ok(Box::new(RealControlGuard {
                stream: Some(stream),
                timeout: self.timeout,
            }) as Box<dyn ControlGuard>)
        })
    }

    fn begin_restart(&self) -> ControlFuture<'_, ControlResult<Box<dyn RestartTicket>>> {
        Box::pin(async move {
            let (stream, line) = self.exchange("restart-sentinel", self.timeout).await?;
            map_response_line(&line)?;
            Ok(Box::new(RealRestartTicket {
                stream: Some(stream),
                timeout: self.timeout,
            }) as Box<dyn RestartTicket>)
        })
    }

    fn reload_suricata(&self) -> ControlFuture<'_, ControlResult<()>> {
        Box::pin(async move {
            let (_stream, line) = self
                .exchange("reload-suricata", self.reload_timeout)
                .await?;
            map_response_line(&line)
        })
    }
}

/// Which path reloaded Suricata, for audit details and operation messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReloadRoute {
    /// `ruleset-reload-rules` over Suricata's command socket.
    CommandSocket,
    /// Helper fallback `systemctl reload suricata.service`.
    Helper,
}

impl ReloadRoute {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::CommandSocket => "command_socket",
            Self::Helper => "helper",
        }
    }
}

/// Upper bound for the asynchronous probe of Suricata's command socket.
const COMMAND_SOCKET_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

async fn probe_command_socket(path: &Path) -> bool {
    match tokio::time::timeout(COMMAND_SOCKET_PROBE_TIMEOUT, UnixStream::connect(path)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            true
        }
        Ok(Err(_)) | Err(_) => false,
    }
}

fn control_error_message(error: ControlError) -> String {
    match error {
        ControlError::Busy => "service control is busy".to_owned(),
        ControlError::Unavailable(message) | ControlError::Failed(message) => {
            sanitize_message(&message)
        }
    }
}

/// Ask the helper to release the upgrade lock and wait for its `ok`.
///
/// A failed release consumes the guard and closes its connection (the helper
/// releases on EOF too), so callers get an error instead of racing the lock.
pub(crate) async fn release_guard(guard: &mut Option<Box<dyn ControlGuard>>) -> Result<(), String> {
    if let Some(guard) = guard.take() {
        guard.release().await.map_err(|error| {
            format!(
                "failed to release the upgrade guard: {}",
                control_error_message(error)
            )
        })?;
    }
    Ok(())
}

/// Reload Suricata, preferring the command socket and falling back to the
/// helper only when the probe or the connect phase shows it is unreachable.
/// Once connected, `Timeout`, `Rejected` and `Protocol` fail directly so the
/// real reason reaches the operation.
pub(crate) async fn reload_suricata_with_fallback(
    backend: &dyn ControlBackend,
    command_socket: &Path,
    command_timeout: Duration,
    guard: &mut Option<Box<dyn ControlGuard>>,
) -> Result<ReloadRoute, String> {
    if !probe_command_socket(command_socket).await {
        return fallback_reload(backend, guard).await;
    }
    let sender = CommandSocket::new(command_socket).with_timeout(command_timeout);
    match reload_rules(&sender).await {
        Ok(()) => Ok(ReloadRoute::CommandSocket),
        Err(ReloadError::Connect { .. }) => fallback_reload(backend, guard).await,
        Err(err) => Err(sanitize_message(&err.to_string())),
    }
}

async fn fallback_reload(
    backend: &dyn ControlBackend,
    guard: &mut Option<Box<dyn ControlGuard>>,
) -> Result<ReloadRoute, String> {
    // The helper takes the same upgrade lock for `reload-suricata`; release
    // the guard and wait for `ok` so the helper's lock is truly free before
    // asking for the fallback reload.
    release_guard(guard).await?;
    match backend.reload_suricata().await {
        Ok(()) => Ok(ReloadRoute::Helper),
        Err(ControlError::Busy) => {
            Err("service control is busy: the upgrade lock is held".to_owned())
        }
        Err(ControlError::Unavailable(message)) | Err(ControlError::Failed(message)) => {
            Err(sanitize_message(&message))
        }
    }
}

/// Replace control characters with spaces and cap `input` at
/// [`MAX_MESSAGE_BYTES`] UTF-8 bytes so helper/socket errors cannot inject
/// log lines or bloat responses/audit rows.
#[must_use]
pub fn sanitize_message(input: &str) -> String {
    let mut cleaned = String::with_capacity(input.len().min(MAX_MESSAGE_BYTES + 1));
    for ch in input.chars() {
        if ch.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    let cleaned = cleaned.trim();
    if cleaned.len() <= MAX_MESSAGE_BYTES {
        return cleaned.to_owned();
    }
    let mut cutoff = MAX_MESSAGE_BYTES.saturating_sub(3);
    while cutoff > 0 && !cleaned.is_char_boundary(cutoff) {
        cutoff -= 1;
    }
    format!("{}...", &cleaned[..cutoff])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_lines_map_to_control_errors() {
        assert_eq!(map_response_line("ok\n"), Ok(()));
        assert_eq!(map_response_line("busy\r\n"), Err(ControlError::Busy));
        assert_eq!(
            map_response_line("error systemctl failed\n"),
            Err(ControlError::Failed("systemctl failed".to_owned()))
        );
        assert!(matches!(
            map_response_line("weird"),
            Err(ControlError::Failed(message)) if message.contains("unexpected response")
        ));
    }

    #[test]
    fn messages_are_single_line_and_bounded() {
        let sanitized = sanitize_message("first line\nsecond\tline");
        assert_eq!(sanitized, "first line second line");
        let long = "x".repeat(MAX_MESSAGE_BYTES * 2);
        let capped = sanitize_message(&long);
        assert!(capped.len() <= MAX_MESSAGE_BYTES);
        assert!(capped.ends_with("..."));
    }

    #[test]
    fn reload_uses_the_long_command_timeout() {
        let backend = RealControlBackend::new("/tmp/control.sock");
        assert_eq!(backend.timeout, CONTROL_TIMEOUT);
        assert_eq!(backend.reload_timeout, COMMAND_TIMEOUT);
        let custom = backend.with_timeout(Duration::from_secs(1));
        assert_eq!(custom.timeout, Duration::from_secs(1));
        assert_eq!(custom.reload_timeout, COMMAND_TIMEOUT);
        let custom = custom.with_reload_timeout(Duration::from_secs(42));
        assert_eq!(custom.reload_timeout, Duration::from_secs(42));
    }

    #[tokio::test]
    async fn real_backend_guard_releases_explicitly_and_on_drop() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "sentinel-control-guard-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            // First guard: explicit release line, reply ok, then EOF.
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "guard-upgrade\n");
            write.write_all(b"ok\n").await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "release\n");
            write.write_all(b"ok\n").await.unwrap();
            line.clear();
            assert_eq!(reader.read_line(&mut line).await.unwrap(), 0);

            // Second guard: dropped without release -> EOF on stdin.
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "guard-upgrade\n");
            write.write_all(b"ok\n").await.unwrap();
            line.clear();
            assert_eq!(reader.read_line(&mut line).await.unwrap(), 0);
        });
        let backend = RealControlBackend::new(&path).with_timeout(Duration::from_secs(1));
        let guard = backend.guard_upgrade().await.unwrap();
        guard.release().await.unwrap();
        let second = backend.guard_upgrade().await.unwrap();
        drop(second);
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn real_backend_maps_busy_and_error_lines_and_sanitises_messages() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "sentinel-control-lines-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            for (expected, reply) in [
                ("restart-sentinel\n", "busy\n"),
                ("reload-suricata\n", "error failing\u{7} hard\n"),
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let (read, mut write) = stream.into_split();
                let mut reader = BufReader::new(read);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line, expected);
                write.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let backend = RealControlBackend::new(&path).with_timeout(Duration::from_secs(1));
        assert!(matches!(
            backend.begin_restart().await,
            Err(ControlError::Busy)
        ));
        assert_eq!(
            backend.reload_suricata().await,
            Err(ControlError::Failed("failing  hard".to_owned()))
        );
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn real_backend_applies_per_command_timeouts() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "sentinel-control-timeout-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            for expected in ["reload-suricata\n", "restart-sentinel\n"] {
                let (stream, _) = listener.accept().await.unwrap();
                let (read, mut write) = stream.into_split();
                let mut reader = BufReader::new(read);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line, expected);
                tokio::time::sleep(Duration::from_millis(120)).await;
                let _ = write.write_all(b"ok\n").await;
            }
        });
        let backend = RealControlBackend::new(&path)
            .with_timeout(Duration::from_millis(50))
            .with_reload_timeout(Duration::from_secs(1));
        // The reload reply outlives the short timeout but not the long one.
        assert_eq!(backend.reload_suricata().await, Ok(()));
        // `restart-sentinel` is still bounded by the short timeout.
        assert!(matches!(
            backend.begin_restart().await,
            Err(ControlError::Unavailable(_))
        ));
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn real_backend_restart_waits_for_commit() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "sentinel-control-commit-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "restart-sentinel\n");
            write.write_all(b"ok\n").await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "commit\n");
            write.write_all(b"ok\n").await.unwrap();
        });
        let backend = RealControlBackend::new(&path).with_timeout(Duration::from_secs(1));
        let ticket = backend.begin_restart().await.unwrap();
        assert!(!server.is_finished());
        ticket.commit().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_watchdog_covers_stop_timeout_and_restart_margin() {
        assert_eq!(
            ControlTimings::default().restart_watchdog,
            Duration::from_secs(120)
        );
    }

    #[test]
    fn dropping_a_reservation_releases_the_slot_and_fails_a_published_op() {
        let control = ServiceControl::new(Arc::new(RealControlBackend::new(
            "/tmp/sentinel-unused.sock",
        )));
        let reservation = control.begin(ServiceAction::RestartSentinel).unwrap();
        let reserved_id = reservation.id().to_owned();
        assert!(control.running_operation().is_some());
        drop(reservation);
        assert!(control.running_operation().is_none());
        let mut second = control.begin(ServiceAction::ReloadSuricata).unwrap();
        let operation = second.publish();
        assert!(control.running_operation().is_some());
        drop(second);
        assert!(control.running_operation().is_none());
        assert_eq!(
            control.get(&operation.id).unwrap().status,
            ServiceOperationStatus::Failed
        );
        assert!(!control.is_running(&reserved_id));
    }

    struct ProbeBackend {
        reload_calls: std::sync::atomic::AtomicUsize,
    }

    impl ProbeBackend {
        fn new() -> Self {
            Self {
                reload_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn reload_calls(&self) -> usize {
            self.reload_calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl ControlBackend for ProbeBackend {
        fn guard_upgrade(&self) -> ControlFuture<'_, ControlResult<Box<dyn ControlGuard>>> {
            Box::pin(async { Err(ControlError::Failed("unused".to_owned())) })
        }

        fn begin_restart(&self) -> ControlFuture<'_, ControlResult<Box<dyn RestartTicket>>> {
            Box::pin(async { Err(ControlError::Failed("unused".to_owned())) })
        }

        fn reload_suricata(&self) -> ControlFuture<'_, ControlResult<()>> {
            Box::pin(async move {
                self.reload_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn command_socket_timeout_fails_without_helper_fallback() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "sentinel-control-cmd-timeout-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("suricata.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            // Probe connection closes immediately.
            let (probe, _) = listener.accept().await.unwrap();
            drop(probe);
            // Command connection completes the handshake then stalls.
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let _ = write.write_all(b"{\"return\":\"OK\"}\n").await;
            line.clear();
            let _ = reader.read_line(&mut line).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let backend = ProbeBackend::new();
        let mut guard = None;
        let result =
            reload_suricata_with_fallback(&backend, &path, Duration::from_millis(100), &mut guard)
                .await;
        let message = result.unwrap_err();
        assert!(message.contains("timed out"), "{message}");
        assert_eq!(backend.reload_calls(), 0);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn command_socket_protocol_error_fails_without_helper_fallback() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "sentinel-control-cmd-protocol-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("suricata.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (probe, _) = listener.accept().await.unwrap();
            drop(probe);
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            write.write_all(b"{\"return\":\"OK\"}\n").await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            write
                .write_all(b"{\"message\":\"no return field\"}\n")
                .await
                .unwrap();
        });
        let backend = ProbeBackend::new();
        let mut guard = None;
        let result =
            reload_suricata_with_fallback(&backend, &path, Duration::from_secs(1), &mut guard)
                .await;
        let message = result.unwrap_err();
        assert!(message.contains("no `return` field"), "{message}");
        assert_eq!(backend.reload_calls(), 0);
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn real_backend_maps_missing_socket_to_unavailable() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-control-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("missing.sock");
        let backend = RealControlBackend::new(&path).with_timeout(Duration::from_millis(200));
        assert!(matches!(
            backend.begin_restart().await,
            Err(ControlError::Unavailable(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
