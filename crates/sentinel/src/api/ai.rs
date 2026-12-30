//! Alert detail AI analysis endpoints (decision assistance).
//!
//! Routes under `/api/v1/alerts/{alert_id}/ai*` inherit the existing RBAC
//! classification: GET is Read (viewer+), POST/DELETE are AlertWrite
//! (analyst/admin). The provider configuration comes from
//! `state.settings.applied_config().ai` so settings apply takes effect without
//! a restart.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Extension;
use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tracing::warn;
use utoipa::ToSchema;

use crate::ai::store::{self, AiMessage, AiMessageKind, AiStoreError, NewAiMessage};
use crate::ai::{AiError, ChatMessage, client, context, prompt, verdict};
use crate::auth::{self, ClientIp, Principal};
use crate::config::AiConfig;
use crate::server::{AppState, Shutdown};

use super::alerts::{body_error, fetch_alert, path_error, validate_range};
use super::{ApiError, db_error, parse_text, parse_time};

/// One AI conversation message returned by the API.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertAiMessage {
    /// Row UUID.
    pub id: String,
    /// Alert id as decimal text.
    pub alert_id: String,
    /// Sequence number within the alert thread.
    pub seq: i64,
    /// `verdict`, `question` or `answer`.
    pub kind: String,
    /// Message text.
    pub content: String,
    /// Stored context JSON snapshot, when present.
    pub context_json: Option<Value>,
    /// Model name, when known.
    pub model: Option<String>,
    /// Actor user id, when known.
    pub actor_id: Option<String>,
    /// Actor username joined from `users`, when known.
    pub actor_name: Option<String>,
    /// Whether generation finished.
    pub complete: bool,
    /// Creation time, RFC 3339.
    pub created_at: String,
}

/// The latest stored verdict entry: raw model text plus its parsed verdict.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertAiVerdictEntry {
    /// Stored verdict message row id.
    pub message_id: String,
    /// Parsed verdict, `null` when the raw text could not be parsed.
    pub parsed: Option<crate::ai::verdict::AlertAiVerdict>,
    /// Raw model output text.
    pub raw: String,
    /// Model name, when known.
    pub model: Option<String>,
    /// Creation time, RFC 3339.
    pub created_at: String,
}

/// `GET /api/v1/alerts/{alert_id}/ai` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertAiThreadResponse {
    /// Alert id as decimal text.
    pub alert_id: String,
    /// Whether AI analysis is enabled and `base_url`/`model` are configured.
    pub available: bool,
    /// Latest verdict entry, when one exists.
    pub verdict: Option<AlertAiVerdictEntry>,
    /// All messages for the alert (`verdict`, `question`, `answer`) in
    /// ascending `seq` order.
    pub messages: Vec<AlertAiMessage>,
}

/// `POST /api/v1/alerts/{alert_id}/ai/analyze` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertAiAnalyzeResponse {
    /// Parsed verdict, `null` when the raw output could not be parsed.
    pub verdict: Option<crate::ai::verdict::AlertAiVerdict>,
    /// Raw model output text.
    pub raw: String,
    /// Stored verdict message row.
    pub message: AlertAiMessage,
    /// Exact context JSON sent to the provider.
    pub context: Value,
}

/// `POST /api/v1/alerts/{alert_id}/ai/messages` body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct AlertAiAskRequest {
    /// Follow-up question (1..=4000 characters after trimming).
    pub question: String,
}

/// `DELETE /api/v1/alerts/{alert_id}/ai` response.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AlertAiClearResponse {
    /// Number of stored rows removed.
    pub deleted: u32,
}

fn parse_context_json(raw: Option<String>) -> Option<Value> {
    raw.filter(|text| !text.trim().is_empty())
        .and_then(|text| serde_json::from_str(&text).ok())
}

fn message_dto(message: AiMessage) -> AlertAiMessage {
    AlertAiMessage {
        id: message.id,
        alert_id: message.alert_id,
        seq: message.seq,
        kind: message.kind.as_str().to_owned(),
        content: message.content,
        context_json: parse_context_json(message.context_json),
        model: message.model,
        actor_id: message.actor_id,
        actor_name: message.actor_name,
        complete: message.complete,
        created_at: message.created_at,
    }
}

fn verdict_entry_dto(message: AiMessage) -> AlertAiVerdictEntry {
    let parsed = verdict::parse_verdict(&message.content);
    AlertAiVerdictEntry {
        message_id: message.id,
        parsed,
        raw: message.content,
        model: message.model,
        created_at: message.created_at,
    }
}

type AiQueryParams = (Option<String>, Option<DateTime<Utc>>, Option<DateTime<Utc>>);

fn parse_ai_query(params: &HashMap<String, String>) -> Result<AiQueryParams, ApiError> {
    let sensor_id = parse_text(params, "sensor_id")?;
    let from = parse_time(params, "from")?;
    let to = parse_time(params, "to")?;
    validate_range(from, to)?;
    Ok((sensor_id, from, to))
}

fn ai_available(config: &AiConfig) -> bool {
    config.enabled && !config.base_url.trim().is_empty() && !config.model.trim().is_empty()
}

fn require_ai_config(config: &AiConfig) -> Result<(), ApiError> {
    if !config.enabled {
        return Err(ApiError::unavailable("AI 研判尚未启用"));
    }
    if config.base_url.trim().is_empty() {
        return Err(ApiError::unavailable("AI 研判配置不完整：缺少 base_url"));
    }
    if config.model.trim().is_empty() {
        return Err(ApiError::unavailable("AI 研判配置不完整：缺少 model"));
    }
    Ok(())
}

fn map_ai_error(err: AiError) -> ApiError {
    match err {
        AiError::Disabled => ApiError::unavailable("AI 研判尚未启用"),
        AiError::NotConfigured => ApiError::unavailable("AI 研判配置不完整"),
        AiError::Busy => ApiError::unavailable("AI 服务繁忙，请稍后重试"),
        AiError::Conflict => ApiError::conflict("该告警正在研判中，请稍后重试"),
        AiError::NotFound => ApiError::not_found("告警不在查询窗口内"),
        AiError::Auth(status) => ApiError::unavailable(format!(
            "AI 服务认证失败（上游 {status}），请管理员检查 AI 配置"
        )),
        AiError::Unavailable(Some(status)) => {
            ApiError::unavailable(format!("AI 服务暂时不可用（上游 {status}）"))
        }
        AiError::Unavailable(None) => ApiError::unavailable("AI 服务暂时不可用（网络错误）"),
        AiError::Timeout => ApiError::unavailable("AI 服务响应超时"),
        AiError::Protocol => ApiError::unavailable("AI 服务响应格式错误，无法解析上游返回内容"),
        AiError::Internal(message) => ApiError::internal("AI 请求处理失败", &message),
    }
}

fn map_store_error(context: &str, err: AiStoreError) -> ApiError {
    match err {
        AiStoreError::Database(err) => db_error(context, &err),
        other => ApiError::internal(context, &other),
    }
}

fn actor_for(principal: &Principal) -> Option<String> {
    (!principal.user_id.is_empty()).then(|| principal.user_id.clone())
}

async fn record_ai_audit(
    pool: &sqlx::SqlitePool,
    actor: Option<&str>,
    source_ip: &str,
    action: &str,
    alert_id: Option<&str>,
    result: &str,
    details: Value,
) {
    auth::audit::record_best_effort_with_details(
        pool,
        actor,
        action,
        "alert",
        alert_id,
        result,
        Some(source_ip),
        Some(&details),
    )
    .await;
}

enum AiAuditDetails {
    Analyze {
        started: Instant,
        model: String,
        verdict: Option<String>,
    },
    Ask {
        question_chars: usize,
    },
    Clear {
        deleted: u32,
    },
}

impl AiAuditDetails {
    fn to_json(&self) -> Value {
        match self {
            AiAuditDetails::Analyze {
                started,
                model,
                verdict,
            } => json!({
                "model": model,
                "verdict": verdict,
                "duration_ms": started.elapsed().as_millis() as u64,
            }),
            AiAuditDetails::Ask { question_chars } => json!({
                "question_chars": question_chars,
            }),
            AiAuditDetails::Clear { deleted } => json!({
                "deleted": deleted,
            }),
        }
    }
}

/// RAII fallback: if an AI handler future is cancelled before it records its
/// explicit audit row, Drop spawns one best-effort failure audit with the
/// current safe details. Explicit recording disarms it to avoid duplicates.
struct AiAuditGuard {
    pool: sqlx::SqlitePool,
    actor: Option<String>,
    source_ip: String,
    action: &'static str,
    alert_id: Arc<Mutex<Option<String>>>,
    details: Arc<Mutex<AiAuditDetails>>,
    fired: bool,
}

impl AiAuditGuard {
    fn new(
        pool: sqlx::SqlitePool,
        actor: Option<String>,
        source_ip: String,
        action: &'static str,
        details: AiAuditDetails,
    ) -> Self {
        Self {
            pool,
            actor,
            source_ip,
            action,
            alert_id: Arc::new(Mutex::new(None)),
            details: Arc::new(Mutex::new(details)),
            fired: false,
        }
    }

    fn set_alert_id(&self, alert_id: String) {
        if let Ok(mut slot) = self.alert_id.lock() {
            *slot = Some(alert_id);
        }
    }

    fn set_model(&self, model: &str) {
        if let Ok(mut details) = self.details.lock()
            && let AiAuditDetails::Analyze { model: slot, .. } = &mut *details
        {
            *slot = model.to_owned();
        }
    }

    fn set_verdict(&self, verdict: Option<String>) {
        if let Ok(mut details) = self.details.lock()
            && let AiAuditDetails::Analyze { verdict: slot, .. } = &mut *details
        {
            *slot = verdict;
        }
    }

    fn set_question_chars(&self, question_chars: usize) {
        if let Ok(mut details) = self.details.lock()
            && let AiAuditDetails::Ask {
                question_chars: slot,
            } = &mut *details
        {
            *slot = question_chars;
        }
    }

    fn set_deleted(&self, deleted: u32) {
        if let Ok(mut details) = self.details.lock()
            && let AiAuditDetails::Clear { deleted: slot } = &mut *details
        {
            *slot = deleted;
        }
    }

    fn snapshot(&self) -> (Option<String>, Value) {
        let alert_id = self.alert_id.lock().ok().and_then(|slot| slot.clone());
        let details = self
            .details
            .lock()
            .map_or_else(|_| json!({}), |details| details.to_json());
        (alert_id, details)
    }

    async fn record(mut self, result: &str) {
        self.fired = true;
        let (alert_id, details) = self.snapshot();
        record_ai_audit(
            &self.pool,
            self.actor.as_deref(),
            &self.source_ip,
            self.action,
            alert_id.as_deref(),
            result,
            details,
        )
        .await;
    }

    fn disarm(&mut self) {
        self.fired = true;
    }
}

impl Drop for AiAuditGuard {
    fn drop(&mut self) {
        if self.fired {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let (alert_id, details) = self.snapshot();
        let pool = self.pool.clone();
        let actor = self.actor.clone();
        let source_ip = self.source_ip.clone();
        let action = self.action;
        handle.spawn(async move {
            record_ai_audit(
                &pool,
                actor.as_deref(),
                &source_ip,
                action,
                alert_id.as_deref(),
                auth::audit::FAILURE,
                details,
            )
            .await;
        });
    }
}

/// Current AI thread for one alert (viewer+ readable; validates the alert window, then reads the SQLite thread).
#[utoipa::path(
    get,
    path = "/api/v1/alerts/{alert_id}/ai",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Optional alert lookup scope (consistent with GET /alerts/{alert_id})"),
        ("from" = Option<String>, Query, description = "Optional alert lookup lower bound, RFC 3339"),
        ("to" = Option<String>, Query, description = "Optional alert lookup upper bound, RFC 3339")
    ),
    responses(
        (status = 200, description = "Stored AI verdict and conversation thread", body = AlertAiThreadResponse),
        (status = 400, description = "Invalid alert id or query parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Role may not read this alert", body = super::ErrorResponse),
        (status = 404, description = "Alert not found in the query window", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse is unavailable or too slow", body = super::ErrorResponse),
        (status = 500, description = "SQLite/ClickHouse read failed", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn get_ai_thread(
    State(state): State<AppState>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertAiThreadResponse>, ApiError> {
    let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
    let (sensor_id, from, to) = parse_ai_query(&params)?;
    let found = fetch_alert(&state, alert_id, sensor_id.as_deref(), from, to).await?;
    if found.is_none() {
        return Err(ApiError::not_found(format!(
            "alert {alert_id} was not found in the requested window"
        )));
    }
    let config = state.settings.applied_config().ai.clone();
    let available = ai_available(&config);
    let alert_id_text = alert_id.to_string();
    let thread = store::load_thread(state.auth.pool(), &alert_id_text)
        .await
        .map_err(|err| map_store_error("failed to load AI thread", err))?;
    Ok(Json(AlertAiThreadResponse {
        alert_id: alert_id_text,
        available,
        verdict: thread.verdict.map(verdict_entry_dto),
        messages: thread.messages.into_iter().map(message_dto).collect(),
    }))
}

/// Run the non-streaming first AI verdict for one alert (analyst+).
#[utoipa::path(
    post,
    path = "/api/v1/alerts/{alert_id}/ai/analyze",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow the alert lookup to one sensor"),
        ("from" = Option<String>, Query, description = "Lower bound on the alert ts, RFC 3339"),
        ("to" = Option<String>, Query, description = "Upper bound on the alert ts, RFC 3339")
    ),
    responses(
        (status = 200, description = "First verdict stored and returned", body = AlertAiAnalyzeResponse),
        (status = 400, description = "Invalid alert id or query parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an analyst or admin may run AI analysis", body = super::ErrorResponse),
        (status = 404, description = "Alert not found in the query window", body = super::ErrorResponse),
        (status = 409, description = "The alert already has an AI request in flight", body = super::ErrorResponse),
        (status = 503, description = "AI disabled/unconfigured, busy, upstream unavailable, model output truncated (finish_reason length) or content filtered (finish_reason content_filter)", body = super::ErrorResponse),
        (status = 500, description = "Internal failure", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn analyze_alert_ai(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertAiAnalyzeResponse>, ApiError> {
    let actor = actor_for(&principal);
    let audit_guard = AiAuditGuard::new(
        state.auth.pool().clone(),
        actor.clone(),
        ip.0.clone(),
        "alert.ai.analyze",
        AiAuditDetails::Analyze {
            started: Instant::now(),
            model: String::new(),
            verdict: None,
        },
    );

    let result: Result<Json<AlertAiAnalyzeResponse>, ApiError> = async {
        let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
        let alert_id_text = alert_id.to_string();
        audit_guard.set_alert_id(alert_id_text.clone());
        let (sensor_id, from, to) = parse_ai_query(&params)?;
        let found = fetch_alert(&state, alert_id, sensor_id.as_deref(), from, to).await?;
        if found.is_none() {
            return Err(ApiError::not_found(format!(
                "alert {alert_id} was not found in the requested window"
            )));
        }
        let config = state.settings.applied_config().ai.clone();
        audit_guard.set_model(config.model.trim());
        require_ai_config(&config)?;
        let _permit = state
            .settings
            .acquire_ai(&alert_id_text)
            .await
            .map_err(map_ai_error)?;

        let context_json =
            context::build_context_json(&state, alert_id, sensor_id.as_deref(), from, to).await?;
        let context_value: Value = serde_json::from_str(&context_json)
            .map_err(|err| ApiError::internal("failed to parse AI context", &err))?;
        let messages = prompt::verdict_messages(&context_json);
        let completion = client::complete(&config, &messages)
            .await
            .map_err(map_ai_error)?;
        let raw = completion.content;
        let parsed = verdict::parse_verdict(&raw);
        audit_guard.set_verdict(parsed.as_ref().map(|entry| entry.verdict.clone()));
        if parsed.is_none() {
            match completion.finish_reason.as_deref() {
                Some("length") => {
                    return Err(ApiError::unavailable(
                        "模型输出达到上限被截断，请管理员调高 ai.max_output_tokens 后重试",
                    ));
                }
                Some("content_filter") => {
                    return Err(ApiError::unavailable(
                        "AI 服务因内容安全策略拦截了模型输出，请检查告警内容后重试",
                    ));
                }
                _ => {}
            }
        }

        let new_message =
            NewAiMessage::new(alert_id_text.clone(), AiMessageKind::Verdict, raw.clone())
                .with_context_json(context_json)
                .with_model(config.model.trim());
        let stored = store::insert_message(state.auth.pool(), &new_message)
            .await
            .map_err(|err| map_store_error("failed to store AI verdict", err))?;
        Ok(Json(AlertAiAnalyzeResponse {
            verdict: parsed,
            raw,
            message: message_dto(stored),
            context: context_value,
        }))
    }
    .await;

    let audit_result = if result.is_ok() {
        auth::audit::SUCCESS
    } else {
        auth::audit::FAILURE
    };
    audit_guard.record(audit_result).await;
    result
}

/// Ask a streaming follow-up question about an existing AI verdict (analyst+).
#[utoipa::path(
    post,
    path = "/api/v1/alerts/{alert_id}/ai/messages",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Narrow the alert lookup to one sensor"),
        ("from" = Option<String>, Query, description = "Lower bound on the alert ts, RFC 3339"),
        ("to" = Option<String>, Query, description = "Upper bound on the alert ts, RFC 3339")
    ),
    request_body = AlertAiAskRequest,
    responses(
        (status = 200, description = "SSE stream: `delta` {\"text\"}, then one `done` {\"message\"} or `error` {\"error\"} event", content_type = "text/event-stream"),
        (status = 400, description = "Invalid alert id, query parameter or question", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an analyst or admin may ask AI questions", body = super::ErrorResponse),
        (status = 404, description = "Alert not found in the query window", body = super::ErrorResponse),
        (status = 409, description = "The alert already has an AI request in flight, or no verdict exists yet", body = super::ErrorResponse),
        (status = 503, description = "AI disabled/unconfigured, busy or upstream unavailable", body = super::ErrorResponse),
        (status = 500, description = "Internal failure", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn ask_alert_ai(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
    payload: Result<Json<AlertAiAskRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let actor = actor_for(&principal);
    let mut audit_guard = AiAuditGuard::new(
        state.auth.pool().clone(),
        actor.clone(),
        ip.0.clone(),
        "alert.ai.ask",
        AiAuditDetails::Ask { question_chars: 0 },
    );
    let mut question_chars = 0usize;
    let mut stream_started = false;

    let result: Result<Response, ApiError> = async {
        let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
        let alert_id_text = alert_id.to_string();
        audit_guard.set_alert_id(alert_id_text.clone());
        let (sensor_id, from, to) = parse_ai_query(&params)?;
        let Json(request) = payload.map_err(body_error)?;
        let question = request.question.trim().to_owned();
        question_chars = question.chars().count();
        audit_guard.set_question_chars(question_chars);
        if question.is_empty() || question_chars > 4000 {
            return Err(ApiError::invalid_argument(
                "question",
                "question must be 1 to 4000 characters after trimming",
            ));
        }
        let base = fetch_alert(&state, alert_id, sensor_id.as_deref(), from, to).await?;
        if base.is_none() {
            return Err(ApiError::not_found(format!(
                "alert {alert_id} was not found in the requested window"
            )));
        }
        let config = state.settings.applied_config().ai.clone();
        require_ai_config(&config)?;
        let permit = state
            .settings
            .acquire_ai(&alert_id_text)
            .await
            .map_err(map_ai_error)?;

        let thread = store::load_thread(state.auth.pool(), &alert_id_text)
            .await
            .map_err(|err| map_store_error("failed to load AI thread", err))?;
        let Some(verdict_message) = thread.verdict else {
            return Err(ApiError::conflict(
                "该告警尚未完成首次 AI 研判，请先执行研判",
            ));
        };

        let context_json = match verdict_message.context_json.clone() {
            Some(context_json) if !context_json.trim().is_empty() => context_json,
            _ => {
                context::build_context_json(&state, alert_id, sensor_id.as_deref(), from, to)
                    .await?
            }
        };
        let history: Vec<ChatMessage> = thread
            .entries
            .iter()
            .filter(|entry| !entry.content.is_empty())
            .map(|entry| ChatMessage {
                role: entry.kind.chat_role().to_owned(),
                content: entry.content.clone(),
            })
            .collect();
        let messages = prompt::answer_messages(
            &context_json,
            Some(&verdict_message.content),
            &history,
            &question,
        );

        let mut question_message = NewAiMessage::new(
            alert_id_text.clone(),
            AiMessageKind::Question,
            question.clone(),
        );
        if let Some(actor) = actor.as_deref() {
            question_message = question_message.with_actor(actor);
        }
        let question_stored = store::insert_message(state.auth.pool(), &question_message)
            .await
            .map_err(|err| map_store_error("failed to store AI question", err))?;
        let answer_message = NewAiMessage::new(alert_id_text.clone(), AiMessageKind::Answer, "")
            .with_model(config.model.trim())
            .incomplete();
        let answer_stored = match store::insert_message(state.auth.pool(), &answer_message).await {
            Ok(message) => message,
            Err(err) => {
                if let Err(cleanup_err) =
                    store::delete_message(state.auth.pool(), &question_stored.id).await
                {
                    warn!(
                        target: "sentinel::ai",
                        "failed to clean up AI question row {}: {cleanup_err}",
                        question_stored.id
                    );
                }
                return Err(map_store_error("failed to store AI answer", err));
            }
        };

        let (tx, rx) = mpsc::unbounded_channel::<Result<Event, Infallible>>();
        let pool = state.auth.pool().clone();
        let actor_audit = actor.clone();
        let source_ip = ip.0.clone();
        let alert_id_for_task = alert_id_text.clone();
        let shutdown = state.shutdown.clone();
        tokio::spawn(async move {
            run_ask_stream(
                pool,
                config,
                messages,
                permit,
                answer_stored,
                alert_id_for_task,
                question_chars,
                actor_audit,
                source_ip,
                tx,
                shutdown,
            )
            .await;
        });
        stream_started = true;
        audit_guard.disarm();
        Ok(sse_stream_response(rx))
    }
    .await;

    if stream_started {
        audit_guard.disarm();
    } else {
        audit_guard.record(auth::audit::FAILURE).await;
    }
    result
}

fn sse_event(event: &'static str, data: &Value) -> Event {
    Event::default().event(event).data(data.to_string())
}

fn sse_stream_response(rx: mpsc::UnboundedReceiver<Result<Event, Infallible>>) -> Response {
    let mut response = Sse::new(UnboundedReceiverStream::new(rx))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response();
    let headers = response.headers_mut();
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    response
}

#[allow(clippy::too_many_arguments)]
async fn run_ask_stream(
    pool: sqlx::SqlitePool,
    config: AiConfig,
    messages: Vec<ChatMessage>,
    _permit: crate::ai::AiPermit,
    answer_stored: AiMessage,
    alert_id: String,
    question_chars: usize,
    actor: Option<String>,
    source_ip: String,
    tx: mpsc::UnboundedSender<Result<Event, Infallible>>,
    shutdown: Shutdown,
) {
    let partial = Arc::new(Mutex::new(String::new()));
    let partial_cb = Arc::clone(&partial);
    let delta_tx = tx.clone();
    let outcome = {
        let stream_future = client::stream(&config, &messages, move |delta| {
            if let Ok(mut buffer) = partial_cb.lock() {
                buffer.push_str(delta);
            }
            let _ = delta_tx.send(Ok(sse_event("delta", &json!({ "text": delta }))));
        });
        tokio::pin!(stream_future);
        let closed = tx.closed();
        tokio::pin!(closed);
        let shutdown_wait = shutdown.wait();
        tokio::pin!(shutdown_wait);
        tokio::select! {
            biased;
            () = &mut shutdown_wait => None,
            result = &mut stream_future => Some(result),
            _ = &mut closed => None,
        }
    };

    let details = json!({ "question_chars": question_chars });
    match outcome {
        None => {
            // Client disconnected or shutdown: cancel upstream (stream future
            // dropped above), end the HTTP response promptly, then remove the
            // incomplete answer and keep the question row.
            drop(tx);
            if let Err(err) = store::delete_message(&pool, &answer_stored.id).await {
                warn!(
                    target: "sentinel::ai",
                    "failed to delete disconnected AI answer row {}: {err}",
                    answer_stored.id
                );
            }
            record_ai_audit(
                &pool,
                actor.as_deref(),
                &source_ip,
                "alert.ai.ask",
                Some(&alert_id),
                auth::audit::FAILURE,
                details,
            )
            .await;
        }
        Some(Ok(text)) => {
            let updated = store::update_message(&pool, &answer_stored.id, &text, true).await;
            match updated {
                Ok(true) => {
                    let mut message = answer_stored;
                    message.content = text;
                    message.complete = true;
                    record_ai_audit(
                        &pool,
                        actor.as_deref(),
                        &source_ip,
                        "alert.ai.ask",
                        Some(&alert_id),
                        auth::audit::SUCCESS,
                        details,
                    )
                    .await;
                    let _ = tx.send(Ok(sse_event(
                        "done",
                        &json!({ "message": message_dto(message) }),
                    )));
                }
                Ok(false) => {
                    warn!(
                        target: "sentinel::ai",
                        "AI answer row {} disappeared before completion update",
                        answer_stored.id
                    );
                    record_ai_audit(
                        &pool,
                        actor.as_deref(),
                        &source_ip,
                        "alert.ai.ask",
                        Some(&alert_id),
                        auth::audit::FAILURE,
                        details,
                    )
                    .await;
                    let error = ApiError::internal("AI answer row disappeared", &"row missing");
                    let _ = tx.send(Ok(sse_event("error", &error.envelope_json())));
                }
                Err(err) => {
                    warn!(
                        target: "sentinel::ai",
                        "failed to update AI answer row {}: {err}",
                        answer_stored.id
                    );
                    let error = map_store_error("failed to update AI answer", err);
                    record_ai_audit(
                        &pool,
                        actor.as_deref(),
                        &source_ip,
                        "alert.ai.ask",
                        Some(&alert_id),
                        auth::audit::FAILURE,
                        details,
                    )
                    .await;
                    let _ = tx.send(Ok(sse_event("error", &error.envelope_json())));
                }
            }
        }
        Some(Err(err)) => {
            let content = partial
                .lock()
                .map(|buffer| buffer.clone())
                .unwrap_or_default();
            if content.is_empty() {
                if let Err(cleanup_err) = store::delete_message(&pool, &answer_stored.id).await {
                    warn!(
                        target: "sentinel::ai",
                        "failed to delete empty failed AI answer row {}: {cleanup_err}",
                        answer_stored.id
                    );
                }
            } else if let Err(store_err) =
                store::update_message(&pool, &answer_stored.id, &content, false).await
            {
                warn!(
                    target: "sentinel::ai",
                    "failed to save partial AI answer row {}: {store_err}",
                    answer_stored.id
                );
            }
            let error = map_ai_error(err);
            record_ai_audit(
                &pool,
                actor.as_deref(),
                &source_ip,
                "alert.ai.ask",
                Some(&alert_id),
                auth::audit::FAILURE,
                details,
            )
            .await;
            let _ = tx.send(Ok(sse_event("error", &error.envelope_json())));
        }
    }
}

/// Delete the stored AI thread for one alert (analyst+).
#[utoipa::path(
    delete,
    path = "/api/v1/alerts/{alert_id}/ai",
    tag = "alerts",
    params(
        ("alert_id" = String, Path, description = "Suricata alert id as a decimal string (full u64)"),
        ("sensor_id" = Option<String>, Query, description = "Optional alert lookup scope (consistent with GET /alerts/{alert_id})"),
        ("from" = Option<String>, Query, description = "Optional alert lookup lower bound, RFC 3339"),
        ("to" = Option<String>, Query, description = "Optional alert lookup upper bound, RFC 3339")
    ),
    responses(
        (status = 200, description = "Stored AI thread cleared", body = AlertAiClearResponse),
        (status = 400, description = "Invalid alert id or query parameter", body = super::ErrorResponse),
        (status = 401, description = "Authentication required", body = super::ErrorResponse),
        (status = 403, description = "Only an analyst or admin may clear AI analysis", body = super::ErrorResponse),
        (status = 404, description = "Alert not found in the query window", body = super::ErrorResponse),
        (status = 409, description = "The alert already has an AI request in flight", body = super::ErrorResponse),
        (status = 500, description = "SQLite write failed", body = super::ErrorResponse),
        (status = 503, description = "ClickHouse unavailable or SQLite busy; retry", body = super::ErrorResponse)
    ),
    security(("session_cookie" = []), ("bearer_token" = []))
)]
pub async fn delete_ai_thread(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(ip): Extension<ClientIp>,
    path: Result<Path<u64>, PathRejection>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<AlertAiClearResponse>, ApiError> {
    let actor = actor_for(&principal);
    let audit_guard = AiAuditGuard::new(
        state.auth.pool().clone(),
        actor,
        ip.0.clone(),
        "alert.ai.clear",
        AiAuditDetails::Clear { deleted: 0 },
    );
    let result: Result<Json<AlertAiClearResponse>, ApiError> = async {
        let Path(alert_id) = path.map_err(|rejection| path_error("alert_id", rejection))?;
        let alert_id_text = alert_id.to_string();
        audit_guard.set_alert_id(alert_id_text.clone());
        let (sensor_id, from, to) = parse_ai_query(&params)?;
        let found = fetch_alert(&state, alert_id, sensor_id.as_deref(), from, to).await?;
        if found.is_none() {
            return Err(ApiError::not_found(format!(
                "alert {alert_id} was not found in the requested window"
            )));
        }
        let _permit = state
            .settings
            .acquire_ai(&alert_id_text)
            .await
            .map_err(map_ai_error)?;
        let deleted = store::delete_thread(state.auth.pool(), &alert_id_text)
            .await
            .map_err(|err| map_store_error("failed to delete AI thread", err))?;
        let deleted = u32::try_from(deleted).unwrap_or(u32::MAX);
        audit_guard.set_deleted(deleted);
        Ok(Json(AlertAiClearResponse { deleted }))
    }
    .await;
    let audit_result = if result.is_ok() {
        auth::audit::SUCCESS
    } else {
        auth::audit::FAILURE
    };
    audit_guard.record(audit_result).await;
    result
}
