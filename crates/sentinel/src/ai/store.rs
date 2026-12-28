//! SQLite storage for alert AI conversation threads (`alert_ai_messages`).
//!
//! A thread is append-only and ordered by `seq`; insert allocates the next
//! sequence number inside the same transaction as the insert. Streamed
//! answers can insert a row with `complete = false` and update its content and
//! `complete` flag when generation finishes (or fails). There is no automatic
//! cleanup in this slice.

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

/// Failure from AI thread storage.
#[derive(Debug)]
pub enum AiStoreError {
    /// SQLite operation failed.
    Database(sqlx::Error),
    /// The stored `kind` value is outside the schema CHECK set.
    InvalidKind(String),
}

impl std::fmt::Display for AiStoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AiStoreError::Database(err) => write!(formatter, "SQLite error: {err}"),
            AiStoreError::InvalidKind(kind) => {
                write!(formatter, "invalid AI message kind: {kind:?}")
            }
        }
    }
}

impl std::error::Error for AiStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AiStoreError::Database(err) => Some(err),
            AiStoreError::InvalidKind(_) => None,
        }
    }
}

impl From<sqlx::Error> for AiStoreError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err)
    }
}

/// Result alias for AI thread storage.
pub type AiStoreResult<T> = Result<T, AiStoreError>;

/// Message kind stored in `alert_ai_messages.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiMessageKind {
    /// First AI verdict (non-streaming).
    Verdict,
    /// Operator follow-up question.
    Question,
    /// Streaming assistant answer to a question.
    Answer,
}

impl AiMessageKind {
    /// Database / prompt role mapping text.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AiMessageKind::Verdict => "verdict",
            AiMessageKind::Question => "question",
            AiMessageKind::Answer => "answer",
        }
    }

    /// Parse a stored `kind` value.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "verdict" => Some(AiMessageKind::Verdict),
            "question" => Some(AiMessageKind::Question),
            "answer" => Some(AiMessageKind::Answer),
            _ => None,
        }
    }

    /// Chat role when this message is fed back into a follow-up prompt.
    #[must_use]
    pub fn chat_role(self) -> &'static str {
        match self {
            AiMessageKind::Question => "user",
            AiMessageKind::Verdict | AiMessageKind::Answer => "assistant",
        }
    }
}

/// One stored thread message with joined actor username.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiMessage {
    /// Row UUID.
    pub id: String,
    /// Alert id as decimal text.
    pub alert_id: String,
    /// Sequence number within the alert thread (1-based, ascending).
    pub seq: i64,
    /// Message kind.
    pub kind: AiMessageKind,
    /// Message text (verdict JSON/raw, question or answer).
    pub content: String,
    /// Context JSON snapshot sent with the request, when stored.
    pub context_json: Option<String>,
    /// Model name used for this message, when stored.
    pub model: Option<String>,
    /// Actor user id, when known.
    pub actor_id: Option<String>,
    /// Actor username joined from `users`, when known.
    pub actor_name: Option<String>,
    /// Whether generation finished (`false` for interrupted/partial output).
    pub complete: bool,
    /// Creation time, RFC 3339.
    pub created_at: String,
}

/// Assembled thread for one alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiThread {
    /// Alert id as decimal text.
    pub alert_id: String,
    /// Latest verdict message (`kind = verdict`), when one exists.
    pub verdict: Option<AiMessage>,
    /// Question/answer entries in ascending `seq` order (verdict excluded).
    pub entries: Vec<AiMessage>,
    /// Every stored message for the alert in ascending `seq` order, including
    /// all verdict rows.
    pub messages: Vec<AiMessage>,
}

/// Input for [`insert_message`].
#[derive(Debug, Clone)]
pub struct NewAiMessage {
    /// Alert id as decimal text.
    pub alert_id: String,
    /// Message kind.
    pub kind: AiMessageKind,
    /// Message text.
    pub content: String,
    /// Context JSON snapshot, when storing one.
    pub context_json: Option<String>,
    /// Model name, when known.
    pub model: Option<String>,
    /// Actor user id, when known.
    pub actor_id: Option<String>,
    /// Whether generation is already complete.
    pub complete: bool,
}

impl NewAiMessage {
    /// Start a complete message with only the required fields.
    #[must_use]
    pub fn new(
        alert_id: impl Into<String>,
        kind: AiMessageKind,
        content: impl Into<String>,
    ) -> Self {
        Self {
            alert_id: alert_id.into(),
            kind,
            content: content.into(),
            context_json: None,
            model: None,
            actor_id: None,
            complete: true,
        }
    }

    /// Attach the context JSON snapshot.
    #[must_use]
    pub fn with_context_json(mut self, context_json: impl Into<String>) -> Self {
        self.context_json = Some(context_json.into());
        self
    }

    /// Attach the model name.
    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Attach the actor user id.
    #[must_use]
    pub fn with_actor(mut self, actor_id: impl Into<String>) -> Self {
        self.actor_id = Some(actor_id.into());
        self
    }

    /// Mark the message as partial/in-progress.
    #[must_use]
    pub fn incomplete(mut self) -> Self {
        self.complete = false;
        self
    }
}

fn timestamp() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn message_from_row(row: &sqlx::sqlite::SqliteRow) -> AiStoreResult<AiMessage> {
    let kind_raw: String = row.try_get("kind")?;
    let kind =
        AiMessageKind::parse(&kind_raw).ok_or_else(|| AiStoreError::InvalidKind(kind_raw))?;
    let complete: i64 = row.try_get("complete")?;
    Ok(AiMessage {
        id: row.try_get("id")?,
        alert_id: row.try_get("alert_id")?,
        seq: row.try_get("seq")?,
        kind,
        content: row.try_get("content")?,
        context_json: row.try_get("context_json")?,
        model: row.try_get("model")?,
        actor_id: row.try_get("actor_id")?,
        actor_name: row.try_get("actor_name")?,
        complete: complete != 0,
        created_at: row.try_get("created_at")?,
    })
}

/// Load one thread ordered by `seq` ascending and split into the latest
/// verdict plus question/answer entries. `actor_name` is joined from `users`.
pub async fn load_thread(pool: &SqlitePool, alert_id: &str) -> AiStoreResult<AiThread> {
    let rows = sqlx::query(
        "SELECT m.id, m.alert_id, m.seq, m.kind, m.content, m.context_json, m.model, \
                m.actor_id, u.username AS actor_name, m.complete, m.created_at \
         FROM alert_ai_messages m \
         LEFT JOIN users u ON u.id = m.actor_id \
         WHERE m.alert_id = ? \
         ORDER BY m.seq ASC",
    )
    .bind(alert_id)
    .fetch_all(pool)
    .await?;
    let mut verdict = None;
    let mut entries = Vec::new();
    let mut messages = Vec::with_capacity(rows.len());
    for row in rows {
        let message = message_from_row(&row)?;
        messages.push(message.clone());
        if message.kind == AiMessageKind::Verdict {
            verdict = Some(message);
        } else {
            entries.push(message);
        }
    }
    Ok(AiThread {
        alert_id: alert_id.to_owned(),
        verdict,
        entries,
        messages,
    })
}

/// Insert one message, allocating `SELECT COALESCE(MAX(seq),0)+1` for its
/// alert in the same SQLite transaction. Returns the stored message including
/// the joined actor username.
pub async fn insert_message(pool: &SqlitePool, message: &NewAiMessage) -> AiStoreResult<AiMessage> {
    let mut tx = pool.begin().await?;
    let seq: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM alert_ai_messages WHERE alert_id = ?",
    )
    .bind(&message.alert_id)
    .fetch_one(&mut *tx)
    .await?;
    let id = Uuid::new_v4().to_string();
    let created_at = timestamp();
    // Only a question row records the asking operator; verdict and answer
    // rows always keep actor_id NULL.
    let actor_id = (message.kind == AiMessageKind::Question)
        .then_some(message.actor_id.as_deref())
        .flatten();
    sqlx::query(
        "INSERT INTO alert_ai_messages \
         (id, alert_id, seq, kind, content, context_json, model, actor_id, complete, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&message.alert_id)
    .bind(seq)
    .bind(message.kind.as_str())
    .bind(&message.content)
    .bind(message.context_json.as_deref())
    .bind(message.model.as_deref())
    .bind(actor_id)
    .bind(i64::from(message.complete))
    .bind(&created_at)
    .execute(&mut *tx)
    .await?;
    let actor_name: Option<String> = match actor_id {
        Some(actor_id) => {
            sqlx::query_scalar::<_, String>("SELECT username FROM users WHERE id = ?")
                .bind(actor_id)
                .fetch_optional(&mut *tx)
                .await?
        }
        None => None,
    };
    tx.commit().await?;
    Ok(AiMessage {
        id,
        alert_id: message.alert_id.clone(),
        seq,
        kind: message.kind,
        content: message.content.clone(),
        context_json: message.context_json.clone(),
        model: message.model.clone(),
        actor_id: actor_id.map(str::to_owned),
        actor_name,
        complete: message.complete,
        created_at,
    })
}

/// Update a message's content and `complete` flag (for streamed answers).
/// Returns `false` when no row has `id`.
pub async fn update_message(
    pool: &SqlitePool,
    id: &str,
    content: &str,
    complete: bool,
) -> AiStoreResult<bool> {
    let result = sqlx::query("UPDATE alert_ai_messages SET content = ?, complete = ? WHERE id = ?")
        .bind(content)
        .bind(i64::from(complete))
        .bind(id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Delete one message row by id. Returns `false` when the row does not exist.
///
/// Used to clean up an incomplete streamed answer when the HTTP client
/// disconnects mid-stream.
pub async fn delete_message(pool: &SqlitePool, id: &str) -> AiStoreResult<bool> {
    let result = sqlx::query("DELETE FROM alert_ai_messages WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Delete every message in one alert's thread. Returns the number of removed
/// rows.
pub async fn delete_thread(pool: &SqlitePool, alert_id: &str) -> AiStoreResult<u64> {
    let result = sqlx::query("DELETE FROM alert_ai_messages WHERE alert_id = ?")
        .bind(alert_id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SqliteStore;

    async fn test_store() -> SqliteStore {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        store.migrate().await.unwrap();
        store
    }

    async fn insert_user(pool: &SqlitePool) -> String {
        let id = "0193a5b0-0000-7000-8000-000000000201".to_owned();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role) \
             VALUES (?, 'admin-ai', '$argon2id$hash', 'admin')",
        )
        .bind(&id)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    #[tokio::test]
    async fn insert_assigns_seq_and_loads_verdict_and_entries_with_actor_name() {
        let store = test_store().await;
        let pool = store.pool();
        let user_id = insert_user(pool).await;

        let verdict = insert_message(
            pool,
            &NewAiMessage::new("42", AiMessageKind::Verdict, r#"{"verdict":"uncertain"}"#)
                .with_context_json(r#"{"alert":{}}"#)
                .with_model("gpt-test")
                .with_actor(&user_id),
        )
        .await
        .unwrap();
        assert_eq!(verdict.seq, 1);
        assert_eq!(verdict.kind, AiMessageKind::Verdict);
        assert_eq!(verdict.actor_id, None, "verdict actor_id must be NULL");
        assert_eq!(verdict.actor_name, None);
        assert_eq!(verdict.context_json.as_deref(), Some(r#"{"alert":{}}"#));
        assert_eq!(verdict.model.as_deref(), Some("gpt-test"));
        assert!(verdict.complete);
        assert!(!verdict.id.is_empty());

        let question = insert_message(
            pool,
            &NewAiMessage::new("42", AiMessageKind::Question, "为什么？").with_actor(&user_id),
        )
        .await
        .unwrap();
        assert_eq!(question.seq, 2);
        assert_eq!(question.actor_id.as_deref(), Some(user_id.as_str()));
        assert_eq!(question.actor_name.as_deref(), Some("admin-ai"));

        let answer = insert_message(
            pool,
            &NewAiMessage::new("42", AiMessageKind::Answer, "部分回答")
                .incomplete()
                .with_actor(&user_id),
        )
        .await
        .unwrap();
        assert_eq!(answer.seq, 3);
        assert!(!answer.complete);
        assert_eq!(answer.actor_id, None, "answer actor_id must be NULL");
        assert_eq!(answer.actor_name, None);

        // Sequence numbers are scoped per alert.
        let other = insert_message(
            pool,
            &NewAiMessage::new("43", AiMessageKind::Question, "另一个告警"),
        )
        .await
        .unwrap();
        assert_eq!(other.seq, 1);

        let thread = load_thread(pool, "42").await.unwrap();
        assert_eq!(thread.alert_id, "42");
        assert_eq!(thread.verdict.as_ref().unwrap().seq, 1);
        assert_eq!(thread.entries.len(), 2);
        assert_eq!(thread.entries[0].seq, 2);
        assert_eq!(thread.entries[1].seq, 3);
        assert_eq!(thread.entries[0].kind, AiMessageKind::Question);
        assert_eq!(thread.entries[1].kind, AiMessageKind::Answer);
        assert!(!thread.entries[1].complete);
        assert_eq!(thread.messages.len(), 3);
        assert_eq!(
            thread.messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(thread.messages[0].kind, AiMessageKind::Verdict);

        assert!(
            update_message(pool, &answer.id, "完整回答", true)
                .await
                .unwrap()
        );
        assert!(!update_message(pool, "missing-id", "x", true).await.unwrap());
        let thread = load_thread(pool, "42").await.unwrap();
        assert_eq!(thread.entries[1].content, "完整回答");
        assert!(thread.entries[1].complete);
    }

    #[tokio::test]
    async fn delete_thread_removes_only_the_requested_alert() {
        let store = test_store().await;
        let pool = store.pool();
        insert_message(
            pool,
            &NewAiMessage::new("42", AiMessageKind::Question, "q1"),
        )
        .await
        .unwrap();
        insert_message(pool, &NewAiMessage::new("42", AiMessageKind::Answer, "a1"))
            .await
            .unwrap();
        insert_message(
            pool,
            &NewAiMessage::new("43", AiMessageKind::Question, "q2"),
        )
        .await
        .unwrap();

        assert_eq!(delete_thread(pool, "42").await.unwrap(), 2);
        let thread = load_thread(pool, "42").await.unwrap();
        assert!(thread.verdict.is_none());
        assert!(thread.entries.is_empty());
        assert!(thread.messages.is_empty());
        let other = load_thread(pool, "43").await.unwrap();
        assert_eq!(other.entries.len(), 1);
        assert_eq!(delete_thread(pool, "missing").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn actor_deletion_sets_null_and_keeps_message() {
        let store = test_store().await;
        let pool = store.pool();
        let user_id = insert_user(pool).await;
        let inserted = insert_message(
            pool,
            &NewAiMessage::new("42", AiMessageKind::Question, "q").with_actor(&user_id),
        )
        .await
        .unwrap();
        assert_eq!(inserted.actor_name.as_deref(), Some("admin-ai"));

        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(&user_id)
            .execute(pool)
            .await
            .unwrap();
        let thread = load_thread(pool, "42").await.unwrap();
        assert_eq!(thread.entries.len(), 1);
        assert_eq!(thread.entries[0].actor_id, None);
        assert_eq!(thread.entries[0].actor_name, None);
    }
}
