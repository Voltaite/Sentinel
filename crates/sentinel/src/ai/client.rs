//! OpenAI-compatible chat-completions client.
//!
//! Two call shapes are supported:
//! - non-streaming first verdict: `POST {base_url}/chat/completions`,
//!   `stream: false`, parse `choices[0].message.content`;
//! - streaming follow-up: `POST {base_url}/chat/completions`, `stream: true`,
//!   parse standard SSE `data:` events and use `choices[0].delta.content` as
//!   incremental text.
//!
//! The configured `ai.timeout_secs` wraps the whole request, response body and
//! stream reading. Dropping the returned future (for example when the HTTP
//! client disconnects) cancels the upstream request and drops the response.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ai::AiError;
use crate::config::AiConfig;

/// Approximate character cap per output token.
///
/// Providers do not expose an exact token-to-character relationship across
/// models and languages, so the client caps accumulated text at
/// `max_output_tokens * 8` characters. This is deliberately generous for
/// Chinese/English while preventing unbounded response growth.
pub const OUTPUT_CHARS_PER_TOKEN: usize = 8;
/// Extra response body allowance for JSON/SSE protocol metadata.
const RESPONSE_METADATA_BYTES: usize = 64 * 1024;

/// One chat message sent to the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    /// `system`, `user` or `assistant`.
    pub role: String,
    /// Message content.
    pub content: String,
}

#[derive(Serialize)]
struct RequestPayload<'a> {
    model: &'a str,
    messages: &'a [ChatMessage],
    max_tokens: u32,
    stream: bool,
}

#[derive(Deserialize)]
struct CompletionResponse {
    choices: Vec<CompletionChoice>,
}

#[derive(Deserialize)]
struct CompletionChoice {
    #[serde(default)]
    message: Option<CompletionMessage>,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct CompletionMessage {
    #[serde(default)]
    content: Option<String>,
}

fn max_output_chars(config: &AiConfig) -> usize {
    usize::try_from(config.max_output_tokens)
        .unwrap_or(usize::MAX)
        .saturating_mul(OUTPUT_CHARS_PER_TOKEN)
        .max(1)
}

fn response_byte_cap(config: &AiConfig) -> usize {
    max_output_chars(config)
        .saturating_mul(4)
        .saturating_add(RESPONSE_METADATA_BYTES)
}

fn take_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    text.chars().take(max_chars).collect()
}

fn map_reqwest_error(err: reqwest::Error) -> AiError {
    if err.is_timeout() {
        AiError::Timeout
    } else {
        AiError::Unavailable(None)
    }
}

fn check_status(response: reqwest::Response) -> Result<reqwest::Response, AiError> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let code = status.as_u16();
    match code {
        401 | 403 => Err(AiError::Auth(code)),
        408 | 429 | 500..=599 => Err(AiError::Unavailable(Some(code))),
        _ => Err(AiError::Protocol),
    }
}

async fn send_request(
    config: &AiConfig,
    messages: &[ChatMessage],
    stream: bool,
) -> Result<reqwest::Response, AiError> {
    if !config.enabled {
        return Err(AiError::Disabled);
    }
    let base_url = config.base_url.trim();
    let model = config.model.trim();
    if base_url.is_empty()
        || model.is_empty()
        || !(base_url.starts_with("http://") || base_url.starts_with("https://"))
    {
        return Err(AiError::NotConfigured);
    }
    let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    let payload = RequestPayload {
        model,
        messages,
        max_tokens: config.max_output_tokens,
        stream,
    };
    // Keep reqwest's default proxy behavior: `auto_sys_proxy` is true and
    // hyper-util's system matcher reads HTTP_PROXY/HTTPS_PROXY/ALL_PROXY and
    // NO_PROXY from the environment even though the reqwest `system-proxy`
    // feature (only extra macOS/Windows system config) is not enabled.
    let client = reqwest::Client::builder()
        .user_agent("sentinel-ai/1.0")
        // Never follow redirects: the alert context must only go to the
        // configured base_url origin, not an arbitrary Location target.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AiError::Internal("无法创建 AI HTTP 客户端".to_owned()))?;
    let mut request = client.post(url).json(&payload);
    if !config.api_key.is_empty() {
        request = request.bearer_auth(config.api_key.as_str());
    }
    if stream {
        request = request.header(reqwest::header::ACCEPT, "text/event-stream");
    }
    let response = request.send().await.map_err(map_reqwest_error)?;
    check_status(response)
}

/// Non-streaming completion result: capped text plus optional upstream
/// `finish_reason` (for example `length` when the token limit was reached).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    /// `choices[0].message.content`, capped by the safety character limit.
    pub content: String,
    /// `choices[0].finish_reason`, when supplied by the provider.
    pub finish_reason: Option<String>,
}

fn parse_completion_body(body: &[u8], max_chars: usize) -> Result<Completion, AiError> {
    let parsed: CompletionResponse = serde_json::from_slice(body).map_err(|_| AiError::Protocol)?;
    let first = parsed.choices.into_iter().next().ok_or(AiError::Protocol)?;
    let content = first
        .message
        .and_then(|message| message.content)
        .unwrap_or_default();
    let finish_reason = first
        .finish_reason
        .map(|reason| reason.trim().to_ascii_lowercase())
        .filter(|reason| !reason.is_empty());
    Ok(Completion {
        content: take_chars(&content, max_chars),
        finish_reason,
    })
}

/// Non-streaming first verdict. Returns `choices[0].message.content` text
/// (capped) and the provider's optional `finish_reason`.
pub async fn complete(config: &AiConfig, messages: &[ChatMessage]) -> Result<Completion, AiError> {
    let limit = Duration::from_secs(config.timeout_secs);
    complete_with_timeout(config, messages, limit).await
}

async fn complete_with_timeout(
    config: &AiConfig,
    messages: &[ChatMessage],
    limit: Duration,
) -> Result<Completion, AiError> {
    let max_chars = max_output_chars(config);
    let max_bytes = response_byte_cap(config);
    let result = tokio::time::timeout(limit, async {
        let mut response = send_request(config, messages, false).await?;
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(AiError::Protocol);
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(err) => return Err(map_reqwest_error(err)),
            }
        }
        parse_completion_body(&body, max_chars)
    })
    .await;
    match result {
        Ok(value) => value,
        Err(_) => Err(AiError::Timeout),
    }
}

/// Streaming follow-up. Calls `on_delta` with each incremental
/// `choices[0].delta.content` text and returns the complete accumulated text.
pub async fn stream<F>(
    config: &AiConfig,
    messages: &[ChatMessage],
    on_delta: F,
) -> Result<String, AiError>
where
    F: FnMut(&str) + Send,
{
    let limit = Duration::from_secs(config.timeout_secs);
    stream_with_timeout(config, messages, limit, on_delta).await
}

async fn stream_with_timeout<F>(
    config: &AiConfig,
    messages: &[ChatMessage],
    limit: Duration,
    mut on_delta: F,
) -> Result<String, AiError>
where
    F: FnMut(&str) + Send,
{
    let max_chars = max_output_chars(config);
    let max_buffer = response_byte_cap(config);
    let result = tokio::time::timeout(limit, async {
        let mut response = send_request(config, messages, true).await?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if !content_type.starts_with("text/event-stream") {
            return Err(AiError::Protocol);
        }
        let mut parser = SseParser::new(max_buffer);
        let mut full = String::new();
        let mut used_chars = 0usize;
        let mut reached_cap = false;
        let mut saw_delta = false;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let payloads = parser.push_chunk(&chunk)?;
                    for payload in payloads {
                        if apply_sse_payload(
                            &payload,
                            &mut full,
                            &mut used_chars,
                            &mut saw_delta,
                            max_chars,
                            &mut on_delta,
                        )? {
                            reached_cap = true;
                            break;
                        }
                    }
                    if reached_cap {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => return Err(map_reqwest_error(err)),
            }
        }
        if !reached_cap {
            for payload in parser.finish()? {
                if apply_sse_payload(
                    &payload,
                    &mut full,
                    &mut used_chars,
                    &mut saw_delta,
                    max_chars,
                    &mut on_delta,
                )? {
                    break;
                }
            }
        }
        if !saw_delta {
            return Err(AiError::Protocol);
        }
        Ok::<_, AiError>(full)
    })
    .await;
    match result {
        Ok(value) => value,
        Err(_) => Err(AiError::Timeout),
    }
}

/// Parse one SSE data payload and append its delta content within the cap.
/// Returns `true` once the character cap is reached.
fn apply_sse_payload<F>(
    payload: &str,
    full: &mut String,
    used_chars: &mut usize,
    saw_delta: &mut bool,
    max_chars: usize,
    on_delta: &mut F,
) -> Result<bool, AiError>
where
    F: FnMut(&str),
{
    let Some(delta) = parse_sse_delta(payload)? else {
        return Ok(false);
    };
    if !delta.is_empty() {
        *saw_delta = true;
    }
    if *used_chars >= max_chars {
        return Ok(true);
    }
    let remaining = max_chars - *used_chars;
    let delta_chars = delta.chars().count();
    let piece: String = if delta_chars <= remaining {
        delta
    } else {
        delta.chars().take(remaining).collect()
    };
    *used_chars += piece.chars().count();
    if !piece.is_empty() {
        full.push_str(&piece);
        on_delta(&piece);
    }
    Ok(*used_chars >= max_chars)
}

/// Parse `choices[0].delta.content` from one SSE `data:` payload.
fn parse_sse_delta(payload: &str) -> Result<Option<String>, AiError> {
    let value: Value = serde_json::from_str(payload).map_err(|_| AiError::Protocol)?;
    let choices = value
        .get("choices")
        .and_then(Value::as_array)
        .ok_or(AiError::Protocol)?;
    let Some(choice) = choices.first() else {
        return Ok(None);
    };
    let Some(delta) = choice.get("delta") else {
        return Ok(None);
    };
    let Some(content) = delta.get("content") else {
        return Ok(None);
    };
    if content.is_null() {
        return Ok(None);
    }
    let text = content.as_str().ok_or(AiError::Protocol)?;
    Ok(Some(text.to_owned()))
}

/// Incremental Server-Sent Events parser for `data:` payloads.
///
/// Handles `\r\n`, `\n` and `\r` line endings across arbitrary chunk
/// boundaries, multi-line `data:` fields, comments (`:` lines), other SSE
/// fields (ignored) and `[DONE]`. Only standard `data:` lines contribute.
pub(crate) struct SseParser {
    buffer: Vec<u8>,
    data_lines: Vec<String>,
    max_buffer: usize,
}

impl SseParser {
    pub(crate) fn new(max_buffer: usize) -> Self {
        Self {
            buffer: Vec::new(),
            data_lines: Vec::new(),
            max_buffer: max_buffer.max(1024),
        }
    }

    pub(crate) fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<String>, AiError> {
        self.buffer.extend_from_slice(chunk);
        let mut payloads = Vec::new();
        let mut line_start = 0usize;
        let mut index = 0usize;
        while index < self.buffer.len() {
            match self.buffer[index] {
                b'\n' => {
                    process_sse_line(
                        &mut self.data_lines,
                        &self.buffer[line_start..index],
                        &mut payloads,
                        self.max_buffer,
                    )?;
                    index += 1;
                    line_start = index;
                }
                b'\r' => {
                    if index + 1 >= self.buffer.len() {
                        // Wait for the next chunk to distinguish `\r` from
                        // `\r\n`.
                        break;
                    }
                    process_sse_line(
                        &mut self.data_lines,
                        &self.buffer[line_start..index],
                        &mut payloads,
                        self.max_buffer,
                    )?;
                    index += if self.buffer[index + 1] == b'\n' {
                        2
                    } else {
                        1
                    };
                    line_start = index;
                }
                _ => index += 1,
            }
        }
        if line_start > 0 {
            self.buffer.drain(..line_start);
        }
        if self.buffer.len() > self.max_buffer {
            return Err(AiError::Protocol);
        }
        Ok(payloads)
    }

    pub(crate) fn finish(&mut self) -> Result<Vec<String>, AiError> {
        let mut payloads = Vec::new();
        if !self.buffer.is_empty() {
            let trailing = std::mem::take(&mut self.buffer);
            process_sse_line(
                &mut self.data_lines,
                &trailing,
                &mut payloads,
                self.max_buffer,
            )?;
        }
        flush_sse_data(&mut self.data_lines, &mut payloads, self.max_buffer)?;
        Ok(payloads)
    }
}

fn flush_sse_data(
    data_lines: &mut Vec<String>,
    payloads: &mut Vec<String>,
    max_buffer: usize,
) -> Result<(), AiError> {
    if data_lines.is_empty() {
        return Ok(());
    }
    let payload = data_lines.join("\n");
    data_lines.clear();
    if payload.len() > max_buffer {
        return Err(AiError::Protocol);
    }
    let trimmed = payload.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(());
    }
    payloads.push(payload);
    Ok(())
}

fn process_sse_line(
    data_lines: &mut Vec<String>,
    raw: &[u8],
    payloads: &mut Vec<String>,
    max_buffer: usize,
) -> Result<(), AiError> {
    let line = std::str::from_utf8(raw).map_err(|_| AiError::Protocol)?;
    if line.is_empty() {
        return flush_sse_data(data_lines, payloads, max_buffer);
    }
    if line.starts_with(':') {
        return Ok(());
    }
    let Some((field, value)) = line.split_once(':') else {
        return Ok(());
    };
    if field != "data" {
        return Ok(());
    }
    let value = value.strip_prefix(' ').unwrap_or(value);
    let pending: usize = data_lines.iter().map(String::len).sum();
    if pending.saturating_add(value.len()) > max_buffer {
        return Err(AiError::Protocol);
    }
    data_lines.push(value.to_owned());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_config(base_url: String) -> AiConfig {
        AiConfig {
            enabled: true,
            base_url,
            model: "gpt-test".to_owned(),
            api_key: "sk-test-secret".to_owned(),
            timeout_secs: 5,
            max_output_tokens: 1024,
        }
    }

    fn msg(role: &str, content: &str) -> ChatMessage {
        ChatMessage {
            role: role.to_owned(),
            content: content.to_owned(),
        }
    }

    #[test]
    fn sse_parser_handles_cross_chunk_crlf_multiline_comments_and_done() {
        let mut parser = SseParser::new(4096);
        let mut payloads = Vec::new();
        let chunks: &[&[u8]] = &[
            b": comment\r",
            b"\n\r\ndata: {\"a\":1}\r",
            b"\n\r\ndata: line1\ndata: line2\n\n",
            b"event: message\ndata: [DONE]\n\n",
            b"data: {\"text\":\"",
            b"\xe4\xbd",
            b"\xa0\"}\n\n",
        ];
        for chunk in chunks {
            payloads.extend(parser.push_chunk(chunk).unwrap());
        }
        payloads.extend(parser.finish().unwrap());
        assert_eq!(
            payloads,
            vec![
                "{\"a\":1}".to_owned(),
                "line1\nline2".to_owned(),
                "{\"text\":\"你\"}".to_owned()
            ]
        );
    }

    #[test]
    fn sse_parser_ignores_non_data_lines_but_delivers_final_trailing_data() {
        let mut parser = SseParser::new(4096);
        assert!(
            parser
                .push_chunk(b"event: x\nid: 1\nretry: 100\n: ping\n\n")
                .unwrap()
                .is_empty()
        );
        let mut payloads = parser.push_chunk(b"data:no-space\n").unwrap();
        payloads.extend(parser.finish().unwrap());
        assert_eq!(payloads, vec!["no-space".to_owned()]);
    }

    #[test]
    fn parse_sse_delta_extracts_content_and_rejects_bad_shapes() {
        assert_eq!(
            parse_sse_delta(r#"{"choices":[{"delta":{"content":"你好"}}]}"#).unwrap(),
            Some("你好".to_owned())
        );
        assert_eq!(
            parse_sse_delta(r#"{"choices":[{"delta":{"role":"assistant"}}]}"#).unwrap(),
            None
        );
        assert_eq!(parse_sse_delta(r#"{"choices":[]}"#).unwrap(), None);
        assert_eq!(
            parse_sse_delta(r#"{"choices":[{"delta":{"content":null}}]}"#).unwrap(),
            None
        );
        assert_eq!(
            parse_sse_delta(r#"{"choices":[{"delta":{"content":123}}]}"#).unwrap_err(),
            AiError::Protocol
        );
        assert_eq!(parse_sse_delta("not json").unwrap_err(), AiError::Protocol);
        assert_eq!(
            parse_sse_delta(r#"{"missing":"choices"}"#).unwrap_err(),
            AiError::Protocol
        );
    }

    #[test]
    fn completion_body_parser_reads_message_content_finish_reason_and_caps_chars() {
        let body = br#"{"choices":[{"message":{"content":"hello"}}]}"#;
        let parsed =
            parse_completion_body(body, max_output_chars(&test_config(String::new()))).unwrap();
        assert_eq!(parsed.content, "hello");
        assert_eq!(parsed.finish_reason, None);

        let with_reason = serde_json::json!({
            "choices": [{"message": {"content": "abcde"}, "finish_reason": " LENGTH "}]
        });
        let bytes = serde_json::to_vec(&with_reason).unwrap();
        let parsed = parse_completion_body(&bytes, 3).unwrap();
        assert_eq!(parsed.content, "abc");
        assert_eq!(parsed.finish_reason.as_deref(), Some("length"));

        let null_content =
            br#"{"choices":[{"message":{"content":null},"finish_reason":"content_filter"}]}"#;
        let parsed = parse_completion_body(null_content, 100).unwrap();
        assert_eq!(parsed.content, "");
        assert_eq!(parsed.finish_reason.as_deref(), Some("content_filter"));

        let missing_message = br#"{"choices":[{"finish_reason":"length"}]}"#;
        let parsed = parse_completion_body(missing_message, 100).unwrap();
        assert_eq!(parsed.content, "");
        assert_eq!(parsed.finish_reason.as_deref(), Some("length"));

        let missing_content = br#"{"choices":[{"message":{}}]}"#;
        let parsed = parse_completion_body(missing_content, 100).unwrap();
        assert_eq!(parsed.content, "");
        assert_eq!(parsed.finish_reason, None);

        let long = serde_json::json!({"choices":[{"message":{"content":"abcde"}}]});
        let bytes = serde_json::to_vec(&long).unwrap();
        assert_eq!(parse_completion_body(&bytes, 3).unwrap().content, "abc");
        assert_eq!(
            parse_completion_body(br#"{"choices":[]}"#, 100).unwrap_err(),
            AiError::Protocol
        );
        assert_eq!(
            parse_completion_body(br#"{"choices":[{"message":{"content":5}}]}"#, 100).unwrap_err(),
            AiError::Protocol
        );
        assert_eq!(
            parse_completion_body(b"not json", 100).unwrap_err(),
            AiError::Protocol
        );
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            buffer.extend_from_slice(&chunk[..read]);
            if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&buffer[..pos]).to_ascii_lowercase();
                let length = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if buffer.len() >= pos + 4 + length {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buffer).into_owned()
    }

    async fn spawn_once_server(
        response: String,
        delay: Duration,
    ) -> (String, tokio::sync::oneshot::Receiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let request = read_http_request(&mut stream).await;
            let _ = tx.send(request);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
        (format!("http://{addr}/v1"), rx)
    }

    fn http_response(status: &str, content_type: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn request_body(request: &str) -> Value {
        let (_, body) = request.split_once("\r\n\r\n").expect("body separator");
        serde_json::from_str(body).expect("JSON request body")
    }

    #[tokio::test]
    async fn complete_posts_openai_payload_and_reads_content() {
        let response = http_response(
            "200 OK",
            "application/json",
            r#"{"choices":[{"message":{"content":"模型结论"},"finish_reason":"stop"}]}"#,
        );
        let (base_url, request_rx) = spawn_once_server(response, Duration::ZERO).await;
        let config = test_config(base_url);
        let messages = vec![msg("system", "s"), msg("user", "u")];
        let completion = complete(&config, &messages).await.unwrap();
        assert_eq!(completion.content, "模型结论");
        assert_eq!(completion.finish_reason.as_deref(), Some("stop"));

        let request = request_rx.await.unwrap();
        let lower = request.to_ascii_lowercase();
        assert!(
            request.starts_with("POST /v1/chat/completions "),
            "{request}"
        );
        assert!(
            lower.contains("authorization: bearer sk-test-secret"),
            "{request}"
        );
        let body = request_body(&request);
        assert_eq!(body["model"], "gpt-test");
        assert_eq!(body["max_tokens"], 1024);
        assert_eq!(body["stream"], false);
        assert_eq!(body["messages"][0]["role"], "system");
        assert!(body.get("temperature").is_none());
        assert!(body.get("response_format").is_none());
    }

    #[tokio::test]
    async fn stream_parses_sse_deltas_across_chunks() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_http_request(&mut stream).await;
            let _ = tx.send(request);
            let header =
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(header.as_bytes()).await;
            let parts = [
                "data: {\"choices\":[{\"delta\":{\"content\":\"你\"}}]}\r",
                "\n\r\n: keepalive\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"好\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"！\"}}]}\n\n",
                "data: [DONE]\n\n",
            ];
            for part in parts {
                let _ = stream.write_all(part.as_bytes()).await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = stream.shutdown().await;
        });
        let config = test_config(format!("http://{addr}/v1"));
        let deltas = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&deltas);
        let text = stream(
            &config,
            &[msg("system", "s"), msg("user", "q")],
            move |delta| sink.lock().unwrap().push(delta.to_owned()),
        )
        .await
        .unwrap();
        assert_eq!(text, "你好！");
        assert_eq!(
            *deltas.lock().unwrap(),
            vec!["你".to_owned(), "好".to_owned(), "！".to_owned()]
        );
        let request = rx.await.unwrap();
        let body = request_body(&request);
        assert_eq!(body["stream"], true);
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains("accept: text/event-stream"), "{request}");
    }

    #[tokio::test]
    async fn errors_are_classified_without_leaking_key_or_body() {
        for (status, expected) in [
            ("401 Unauthorized", AiError::Auth(401)),
            ("403 Forbidden", AiError::Auth(403)),
            ("429 Too Many Requests", AiError::Unavailable(Some(429))),
            ("500 Internal Server Error", AiError::Unavailable(Some(500))),
            ("400 Bad Request", AiError::Protocol),
        ] {
            let response = http_response(status, "text/plain", "upstream-secret-body");
            let (base_url, _rx) = spawn_once_server(response, Duration::ZERO).await;
            let config = test_config(base_url);
            let err = complete(&config, &[]).await.unwrap_err();
            assert_eq!(err, expected, "{status}");
            let text = err.to_string();
            assert!(!text.contains("sk-test-secret"), "{text}");
            assert!(!text.contains("upstream-secret-body"), "{text}");
        }

        // Network failures and timeouts are distinct and safe.
        let mut config = test_config("http://127.0.0.1:1/v1".to_owned());
        let err = complete(&config, &[]).await.unwrap_err();
        assert_eq!(err, AiError::Unavailable(None));

        let response = http_response(
            "200 OK",
            "application/json",
            r#"{"choices":[{"message":{"content":"late"}}]}"#,
        );
        let (base_url, _rx) = spawn_once_server(response, Duration::from_millis(500)).await;
        config = test_config(base_url);
        let err = complete_with_timeout(&config, &[], Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(err, AiError::Timeout);
    }

    #[tokio::test]
    async fn stream_rejects_non_sse_and_done_only_or_role_only_streams() {
        let json_response = http_response(
            "200 OK",
            "application/json",
            r#"{"choices":[{"message":{"content":"not sse"}}]}"#,
        );
        let (base_url, _rx) = spawn_once_server(json_response, Duration::ZERO).await;
        let config = test_config(base_url);
        assert_eq!(
            stream(&config, &[], |_| {}).await.unwrap_err(),
            AiError::Protocol,
            "200 non-SSE response must not succeed"
        );

        for body in [
            "data: [DONE]\n\n",
            "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}]}\n\ndata: [DONE]\n\n",
            ": keepalive\n\n",
        ] {
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{body}"
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let body = body.to_owned();
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let _ = read_http_request(&mut stream).await;
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
            let config = test_config(format!("http://{addr}/v1"));
            assert_eq!(
                stream(&config, &[], |_| {}).await.unwrap_err(),
                AiError::Protocol,
                "empty/role-only stream must be Protocol: {response}"
            );
        }
    }

    #[test]
    fn sse_parser_accepts_large_chunk_with_many_small_events() {
        let mut parser = SseParser::new(1024);
        let chunk = "data: {\"a\":1}\n\n".repeat(100);
        assert!(chunk.len() > 1024);
        let payloads = parser.push_chunk(chunk.as_bytes()).unwrap();
        assert_eq!(payloads.len(), 100);
        assert!(parser.finish().unwrap().is_empty());
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let shared = Arc::clone(&count);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                shared.fetch_add(1, Ordering::SeqCst);
                let _ = read_http_request(&mut stream).await;
                let response = if shared.load(Ordering::SeqCst) == 1 {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/v1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    http_response(
                        "200 OK",
                        "application/json",
                        r#"{"choices":[{"message":{"content":"should not be reached"}}]}"#,
                    )
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let config = test_config(format!("http://{addr}/v1"));
        assert_eq!(complete(&config, &[]).await.unwrap_err(), AiError::Protocol);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "redirect must not be followed"
        );
        server.abort();
    }

    #[tokio::test]
    async fn disabled_and_unconfigured_errors_are_reported() {
        let mut config = test_config(String::new());
        config.enabled = false;
        assert_eq!(complete(&config, &[]).await.unwrap_err(), AiError::Disabled);

        let mut config = test_config(String::new());
        config.enabled = true;
        assert_eq!(
            complete(&config, &[]).await.unwrap_err(),
            AiError::NotConfigured
        );
        config.base_url = "https://api.example.test/v1".to_owned();
        config.model = " ".to_owned();
        assert_eq!(
            complete(&config, &[]).await.unwrap_err(),
            AiError::NotConfigured
        );
    }
}
