//! Alert detail AI analysis (decision assistance).
//!
//! The module is split by responsibility:
//!
//! - [`runtime`] (in this file): the per-process concurrency gate. It allows
//!   two requests in flight globally and serialises requests for the same
//!   alert id.
//! - [`client`]: OpenAI-compatible chat-completions HTTP client (non-streaming
//!   verdict and SSE streaming follow-up).
//! - [`context`]: bounded, data-only alert context JSON assembly.
//! - [`prompt`]: built-in, non-customizable prompts and history trimming.
//! - [`verdict`]: robust extraction and validation of the verdict JSON.
//! - [`store`]: SQLite thread storage (`alert_ai_messages`).
//!
//! All provider-facing text is fixed Chinese; provider keys and raw upstream
//! response bodies never appear in error messages or logs.

pub mod client;
pub mod context;
pub mod prompt;
pub mod store;
pub mod verdict;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub use client::ChatMessage;

/// Default global concurrency limit for AI provider requests.
pub const MAX_CONCURRENT_AI_REQUESTS: usize = 2;

/// Classification used by the HTTP handlers to map provider failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiError {
    /// `ai.enabled` is false.
    Disabled,
    /// `ai.base_url` or `ai.model` is missing/empty.
    NotConfigured,
    /// A concurrency slot was not available within `ai.timeout_secs`.
    Busy,
    /// The same alert already has an AI request in flight.
    Conflict,
    /// The alert was not found in the requested window.
    NotFound,
    /// Provider rejected the API key (HTTP 401/403); carries the status.
    Auth(u16),
    /// Rate limited / 5xx (with status) or network failure (`None`).
    Unavailable(Option<u16>),
    /// The total request time exceeded `ai.timeout_secs`.
    Timeout,
    /// Malformed/non-conforming response from the provider.
    Protocol,
    /// Local storage or other internal failure.
    Internal(String),
}

impl std::fmt::Display for AiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AiError::Disabled => formatter.write_str("AI 研判未启用"),
            AiError::NotConfigured => formatter.write_str("AI 服务未配置"),
            AiError::Busy => formatter.write_str("AI 服务繁忙，请稍后重试"),
            AiError::Conflict => formatter.write_str("该告警已有 AI 研判正在进行"),
            AiError::NotFound => formatter.write_str("告警不存在或不在查询窗口内"),
            AiError::Auth(status) => write!(formatter, "AI 服务认证失败（上游 {status}）"),
            AiError::Unavailable(Some(status)) => {
                write!(formatter, "AI 服务暂时不可用（上游 {status}）")
            }
            AiError::Unavailable(None) => formatter.write_str("AI 服务暂时不可用（网络错误）"),
            AiError::Timeout => formatter.write_str("AI 服务响应超时"),
            AiError::Protocol => formatter.write_str("AI 服务响应格式错误，无法解析上游返回内容"),
            AiError::Internal(message) => write!(formatter, "AI 内部错误：{message}"),
        }
    }
}

impl std::error::Error for AiError {}

/// Per-process concurrency gate for AI requests.
///
/// The gate is shared through `Arc` from `SettingsRuntime`. Dropping the
/// future returned by [`Runtime::acquire`] (for example when the HTTP client
/// disconnects) releases both the alert-id reservation and the semaphore
/// permit through RAII guards.
pub struct Runtime {
    semaphore: Arc<Semaphore>,
    active_alerts: Arc<Mutex<HashSet<String>>>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self::new()
    }
}

impl Runtime {
    /// Build a gate allowing [`MAX_CONCURRENT_AI_REQUESTS`] concurrent
    /// requests globally, one per alert id.
    #[must_use]
    pub fn new() -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_AI_REQUESTS)),
            active_alerts: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Reserve the alert id and wait for a global slot for at most
    /// `wait_timeout`.
    ///
    /// Duplicate requests for the same alert fail immediately with
    /// [`AiError::Conflict`]; waiting for a full gate past `wait_timeout`
    /// fails with [`AiError::Busy`].
    pub async fn acquire(
        &self,
        alert_id: &str,
        wait_timeout: Duration,
    ) -> Result<AiPermit, AiError> {
        let slot = AlertSlot::reserve(Arc::clone(&self.active_alerts), alert_id)?;
        let semaphore = Arc::clone(&self.semaphore);
        match tokio::time::timeout(wait_timeout, semaphore.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(AiPermit {
                _permit: permit,
                _slot: slot,
            }),
            Ok(Err(_)) => Err(AiError::Internal("AI 并发闸门已关闭".to_owned())),
            Err(_) => Err(AiError::Busy),
        }
    }

    #[cfg(test)]
    fn active_alert_count(&self) -> usize {
        self.active_alerts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

/// RAII slot proving this alert id is the only in-flight request for it.
#[derive(Debug)]
struct AlertSlot {
    active_alerts: Arc<Mutex<HashSet<String>>>,
    alert_id: String,
}

impl AlertSlot {
    fn reserve(
        active_alerts: Arc<Mutex<HashSet<String>>>,
        alert_id: &str,
    ) -> Result<Self, AiError> {
        let inserted = active_alerts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(alert_id.to_owned());
        if !inserted {
            return Err(AiError::Conflict);
        }
        Ok(Self {
            active_alerts,
            alert_id: alert_id.to_owned(),
        })
    }
}

impl Drop for AlertSlot {
    fn drop(&mut self) {
        self.active_alerts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.alert_id);
    }
}

/// Held for the lifetime of one AI request. Dropping it releases both the
/// global concurrency slot and the alert-id reservation.
#[derive(Debug)]
pub struct AiPermit {
    _permit: OwnedSemaphorePermit,
    _slot: AlertSlot,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn busy_message_is_the_documented_text() {
        assert_eq!(AiError::Busy.to_string(), "AI 服务繁忙，请稍后重试");
    }

    #[tokio::test]
    async fn runtime_limits_global_concurrency_to_two() {
        let runtime = Runtime::new();
        let first = runtime
            .acquire("alert-1", Duration::from_millis(50))
            .await
            .unwrap();
        let second = runtime
            .acquire("alert-2", Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(runtime.active_alert_count(), 2);

        // Both slots are busy: a third distinct alert times out as Busy.
        let busy = runtime
            .acquire("alert-3", Duration::from_millis(20))
            .await
            .unwrap_err();
        assert_eq!(busy, AiError::Busy);
        // The timed-out waiter must not leave a reserved alert id behind.
        assert_eq!(runtime.active_alert_count(), 2);

        drop(first);
        let third = runtime
            .acquire("alert-3", Duration::from_millis(50))
            .await
            .unwrap();
        assert_eq!(runtime.active_alert_count(), 2);
        drop(second);
        drop(third);
        assert_eq!(runtime.active_alert_count(), 0);
    }

    #[tokio::test]
    async fn runtime_rejects_duplicate_alert_and_releases_on_drop_and_cancel() {
        let runtime = Arc::new(Runtime::new());
        let permit = runtime
            .acquire("alert-a", Duration::from_millis(50))
            .await
            .unwrap();
        let conflict = runtime
            .acquire("alert-a", Duration::from_millis(50))
            .await
            .err()
            .unwrap();
        assert_eq!(conflict, AiError::Conflict);
        drop(permit);
        assert_eq!(runtime.active_alert_count(), 0);
        let again = runtime
            .acquire("alert-a", Duration::from_millis(50))
            .await
            .unwrap();
        drop(again);

        // A waiter cancelled while queued releases its alert reservation.
        let held1 = runtime
            .acquire("alert-b", Duration::from_millis(50))
            .await
            .unwrap();
        let held2 = runtime
            .acquire("alert-c", Duration::from_millis(50))
            .await
            .unwrap();
        let waiting = tokio::time::timeout(
            Duration::from_millis(20),
            runtime.acquire("alert-d", Duration::from_secs(5)),
        )
        .await;
        assert!(waiting.is_err(), "third waiter must still be queued");
        assert_eq!(runtime.active_alert_count(), 2);
        drop(held1);
        drop(held2);
        let reusable = runtime
            .acquire("alert-d", Duration::from_millis(50))
            .await
            .unwrap();
        drop(reusable);
        assert_eq!(runtime.active_alert_count(), 0);
    }
}
