//! Rule source definitions, conditional downloads and safe unpacking
//! (PLAN.md §6.3 step 1).
//!
//! Every source keeps its last good payload under `rules.sources_dir`, next to
//! a small state file with the ETag, `Last-Modified`, SHA-256 and rule count.
//! The next run sends `If-None-Match` / `If-Modified-Since`; a `304` reuses the
//! stored payload and the source is not downloaded again.
//!
//! Archives are unpacked by this module, not by `tar`: absolute paths, `..`
//! components, symlinks, hard links, device nodes and oversized entries are
//! rejected before anything is written. `*.rules` members are parsed into
//! rules; `*.lst` and `*.txt` members are kept as auxiliary Suricata dataset
//! files with their archive-relative path (a leading `rules/` component is
//! stripped). Any other member (`classification.config`, license files) is
//! ignored.

use std::future::Future;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{
    RULE_AUTH_KEY_PLACEHOLDER, RuleSourceConfig, RuleSourceFormat, redact_secret,
    redact_secret_from_url, rule_url_uses_auth_key_placeholder,
    validate_rule_auth_key_path_segment,
};

use super::parse::{self, ParseError, Rule};

/// Timeout for establishing a TCP/TLS connection to a feed.
///
/// There is no total request timeout: a large export on a slow link can take
/// hours (URLhaus reached 206 MiB at about 15.5 KiB/s on the test host). A
/// stalled connection is caught by the read timeout instead, which resets
/// after every successful read.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Idle/read timeout for a feed response. Resets after each received chunk,
/// so a slow but continuously progressing download can finish while a stalled
/// connection fails in time.
pub const READ_TIMEOUT: Duration = Duration::from_secs(180);
/// Delays between retries of a transient send/read failure in one fetch.
pub const FETCH_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];
/// Largest single rule file accepted from an archive.
pub const MAX_RULE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest total auxiliary data accepted from one archive.
pub const MAX_AUX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
/// Largest total auxiliary data accepted across all usable sources.
///
/// Each archive is capped at [`MAX_AUX_TOTAL_BYTES`]; this bounds the
/// cross-source aggregate kept for staging and a version directory. Peaks in
/// memory are about twice the aggregate during aggregation (per-source bytes
/// plus the deduplicated copy).
pub const MAX_AGGREGATE_AUX_BYTES: u64 = 256 * 1024 * 1024;
/// Largest total payload accepted from one source.
///
/// The 206 MiB URLhaus export measured on 2026-12-31 leaves about 50 MiB of
/// headroom under this 256 MiB limit.
pub const MAX_SOURCE_BYTES: u64 = 256 * 1024 * 1024;
/// Largest decompressed rule payload accepted from one archive.
pub const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;
/// Largest number of members accepted from one archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;
/// Maximum redirects followed manually; the auth header is only kept on the
/// original scheme+host+port.
pub const MAX_REDIRECTS: usize = 5;
/// Base SID for generated Feodo Tracker rules; the feed itself carries no SIDs.
pub const FEODO_SID_BASE: u32 = 907_000_000;
/// Base SID for generated IP list rules (IPsum levels, etc.); the list carries
/// no SIDs. The range 908000000..=908999999 is reserved for a single ip-list
/// source because all such entries share this counter.
pub const IP_LIST_SID_BASE: u32 = 908_000_000;
/// Maximum number of distinct entries accepted from an ip-list source.
pub const IP_LIST_MAX_ENTRIES: usize = 1_000_000;
/// Source status when a URL needs `{auth_key}` but no `auth_key` is configured.
pub const NEEDS_AUTH_KEY_STATUS: &str = "needs_auth_key";
/// Operator-facing message for a source missing its required `auth_key`.
pub const NEEDS_AUTH_KEY_MESSAGE: &str = "需要配置 Auth-Key（设置 → 规则调度）";

/// Configured non-empty auth key, treating `None` and `Some("")` alike.
#[must_use]
pub fn configured_auth_key(source: &RuleSourceConfig) -> Option<&str> {
    source.auth_key.as_deref().filter(|key| !key.is_empty())
}

/// Whether the source URL contains the `{auth_key}` placeholder.
#[must_use]
pub fn source_requires_auth_key(source: &RuleSourceConfig) -> bool {
    rule_url_uses_auth_key_placeholder(&source.url)
}

/// Whether this source is enabled by configuration but cannot run until an
/// `auth_key` is configured.
#[must_use]
pub fn source_needs_auth_key(source: &RuleSourceConfig) -> bool {
    source_requires_auth_key(source) && configured_auth_key(source).is_none()
}

/// Expand `{auth_key}` only when it is a complete path segment. Returns `None`
/// when the URL has no complete `{auth_key}` segment. The result is meant to
/// live only in a request-local variable, never in state or logs.
#[must_use]
pub fn expand_rule_url(url: &str, auth_key: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let tail = &rest[authority_end..];
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    let (path, suffix) = tail.split_at(path_end);
    let mut replaced = false;
    let mut expanded = String::with_capacity(url.len() + auth_key.len());
    expanded.push_str(scheme);
    expanded.push_str("://");
    expanded.push_str(&rest[..authority_end]);
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            expanded.push('/');
        }
        if segment == RULE_AUTH_KEY_PLACEHOLDER {
            expanded.push_str(auth_key);
            replaced = true;
        } else {
            expanded.push_str(segment);
        }
    }
    if !replaced {
        return None;
    }
    expanded.push_str(suffix);
    Some(expanded)
}

/// Redact a configured auth key (and therefore any expanded URL containing
/// it) from free-form error text before it reaches logs or status.
#[must_use]
pub fn redact_error_text(source: &RuleSourceConfig, text: &str) -> String {
    redact_secret(text, configured_auth_key(source))
}

/// Rewrite a source error so none of its text carries the configured key.
#[must_use]
pub fn redact_source_error(source: &RuleSourceConfig, error: SourceError) -> SourceError {
    match error {
        SourceError::Http { name, message } => SourceError::Http {
            name,
            message: redact_error_text(source, &message),
        },
        SourceError::Status { name, status, body } => SourceError::Status {
            name,
            status,
            body: redact_error_text(source, &body),
        },
        SourceError::Io {
            path,
            source: cause,
        } => SourceError::Io {
            path: redact_error_text(source, &path),
            source: cause,
        },
        SourceError::NotModifiedWithoutCache { name } => {
            SourceError::NotModifiedWithoutCache { name }
        }
        SourceError::TooLarge { name, bytes, limit } => {
            SourceError::TooLarge { name, bytes, limit }
        }
        SourceError::UnsafeArchive {
            name,
            member,
            message,
        } => SourceError::UnsafeArchive {
            name,
            member: redact_error_text(source, &member),
            message: redact_error_text(source, &message),
        },
        SourceError::Archive { name, message } => SourceError::Archive {
            name,
            message: redact_error_text(source, &message),
        },
        SourceError::Parse { name, message } => SourceError::Parse {
            name,
            message: redact_error_text(source, &message),
        },
        SourceError::InsecureUrl { name } => SourceError::InsecureUrl { name },
        SourceError::SecretQuery { name } => SourceError::SecretQuery { name },
        SourceError::NeedsAuthKey { name } => SourceError::NeedsAuthKey { name },
        SourceError::InvalidAuthKey { name } => SourceError::InvalidAuthKey { name },
        SourceError::State(message) => SourceError::State(redact_error_text(source, &message)),
    }
}

fn http_error(source: &RuleSourceConfig, message: impl Into<String>) -> SourceError {
    SourceError::Http {
        name: source.name.clone(),
        message: redact_error_text(source, &message.into()),
    }
}

/// License shown in `rule_sources.license` for a known source name.
///
/// Based on the abuse.ch Terms of Use (<https://abuse.ch/terms-of-use/>):
/// §3.4 makes Feodo Tracker and SSL Blacklist (including the certificate
/// blacklist) CC0 for both commercial and non-commercial use, while
/// ThreatFox and URLhaus are under §3/§4 fair use and commercial use may
/// require a paid subscription (not CC0). ET Open is mixed BSD/GPLv2 per
/// rule file header. The additional example feeds use the licenses published
/// by their upstream projects (see `deploy/rules/LICENSES.md`).
#[must_use]
pub fn license_for(name: &str) -> &'static str {
    match name {
        "et/open" => "mixed GPLv2/BSD",
        "ipsum" => "Unlicense",
        "pawpatrules" => "CC BY-NC-SA 4.0",
        "the-hunters-ledger/open" | "offseq/mirage" => "CC-BY-4.0",
        "ipfire/dbl" => "CC-BY-SA-4.0",
        "julioliraup/antiphishing" => "GPL-3.0",
        "abuse.ch/feodotracker" | "abuse.ch/sslbl-ja3" | "abuse.ch/sslbl-cert" => "CC0-1.0",
        "abuse.ch/urlhaus" | "abuse.ch/threatfox" => {
            "abuse.ch Terms of Use (commercial use may require subscription)"
        }
        name if name.starts_with("abuse.ch/") => "abuse.ch Terms of Use",
        _ => "",
    }
}

/// Conditional request headers remembered from the previous download.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionalHeaders {
    /// `ETag` value.
    pub etag: Option<String>,
    /// `Last-Modified` value.
    pub last_modified: Option<String>,
}

/// One HTTP response, reduced to what the pipeline needs.
#[derive(Debug, Clone)]
pub struct FetchResponse {
    /// HTTP status.
    pub status: u16,
    /// Response headers the caller may need (`ETag`, `Last-Modified`).
    pub etag: Option<String>,
    /// `Last-Modified` response header.
    pub last_modified: Option<String>,
    /// Body; empty for `304`.
    pub body: Vec<u8>,
}

impl FetchResponse {
    /// Whether the server answered `304 Not Modified`.
    #[must_use]
    pub fn not_modified(&self) -> bool {
        self.status == 304
    }

    /// Whether the status is 2xx.
    #[must_use]
    pub fn success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Boxed future so the trait stays object-safe without an `async-trait`
/// dependency (same pattern as the ClickHouse writer's batch sink).
pub type FetchFuture<'a> =
    Pin<Box<dyn Future<Output = Result<FetchResponse, SourceError>> + Send + 'a>>;

/// HTTP transport used by the pipeline; tests inject a fake.
pub trait Fetcher: Send + Sync {
    /// Download `source` unless the conditional headers still match.
    fn fetch<'a>(
        &'a self,
        source: &'a RuleSourceConfig,
        conditional: &'a ConditionalHeaders,
    ) -> FetchFuture<'a>;
}

/// Production fetcher backed by `reqwest`.
pub struct HttpFetcher {
    client: reqwest::Client,
    allow_insecure_http: bool,
    max_source_bytes: u64,
    retry_delays: Vec<Duration>,
}

struct AttemptError {
    error: SourceError,
    retryable: bool,
}

fn send_error_message(err: reqwest::Error) -> String {
    let timed_out = err.is_timeout();
    let detail = err.without_url().to_string();
    if timed_out {
        format!("timeout: {detail}")
    } else {
        format!("connection error: {detail}")
    }
}

fn body_error_message(err: reqwest::Error) -> String {
    let timed_out = err.is_timeout();
    let detail = err.without_url().to_string();
    if timed_out {
        format!("response body timeout: {detail}")
    } else {
        format!("response body error: {detail}")
    }
}

fn is_transient_io_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::NotConnected
    )
}

fn has_rustls_error(err: &reqwest::Error) -> bool {
    let mut stack: Vec<&(dyn std::error::Error + 'static)> = vec![err];
    while let Some(source) = stack.pop() {
        if source
            .downcast_ref::<tokio_rustls::rustls::Error>()
            .is_some()
        {
            return true;
        }
        if let Some(io) = source.downcast_ref::<std::io::Error>()
            && let Some(inner) = io.get_ref()
        {
            stack.push(inner);
        }
        if let Some(next) = source.source() {
            stack.push(next);
        }
    }
    false
}

fn transient_network_source(err: &reqwest::Error) -> bool {
    let mut stack: Vec<&(dyn std::error::Error + 'static)> = vec![err];
    while let Some(source) = stack.pop() {
        if let Some(io) = source.downcast_ref::<std::io::Error>() {
            if is_transient_io_kind(io.kind()) {
                return true;
            }
            if let Some(inner) = io.get_ref() {
                stack.push(inner);
            }
        }
        let text = source.to_string().to_ascii_lowercase();
        if text.contains("connection closed before message completed")
            || text.contains("connection reset")
            || text.contains("broken pipe")
            || text.contains("unexpected eof")
            || text.contains("unexpected end of file")
            || text.contains("incomplete message")
            || text.contains("error reading a body from connection")
            || text.contains("operation timed out")
            || text.contains("timed out")
        {
            return true;
        }
        if let Some(next) = source.source() {
            stack.push(next);
        }
    }
    false
}

fn send_error_retryable(err: &reqwest::Error) -> bool {
    if err.is_timeout() {
        return true;
    }
    if err.is_builder() || err.is_redirect() || err.is_status() || err.is_decode() {
        return false;
    }
    if has_rustls_error(err) {
        return false;
    }
    if err.is_connect() || err.is_dns() {
        return true;
    }
    err.is_request() && transient_network_source(err)
}

fn body_error_retryable(err: &reqwest::Error) -> bool {
    if err.is_timeout() {
        return true;
    }
    if err.is_builder() || err.is_redirect() || err.is_status() {
        return false;
    }
    if has_rustls_error(err) {
        return false;
    }
    // `response.chunk()` maps body-frame errors to reqwest's Decode kind, so
    // both Body and Decode are considered argument-side candidates; only a
    // transient network source (reset/incomplete/timeout) is retried.
    (err.is_body() || err.is_decode()) && transient_network_source(err)
}

impl HttpFetcher {
    /// Build a client. The user agent names Sentinel so a feed operator can
    /// tell automated downloads apart from a browser.
    ///
    /// `allow_insecure_http` mirrors `rules.allow_insecure_http`; it is applied
    /// to redirect targets as well as the initial source URL.
    ///
    /// # Errors
    ///
    /// [`SourceError::Http`] when the TLS backend cannot be initialised.
    pub fn new(allow_insecure_http: bool) -> Result<Self, SourceError> {
        Self::build(allow_insecure_http, MAX_SOURCE_BYTES)
    }

    fn build(allow_insecure_http: bool, max_source_bytes: u64) -> Result<Self, SourceError> {
        Self::build_with_options(
            allow_insecure_http,
            max_source_bytes,
            CONNECT_TIMEOUT,
            READ_TIMEOUT,
            FETCH_RETRY_DELAYS.to_vec(),
        )
    }

    fn build_with_options(
        allow_insecure_http: bool,
        max_source_bytes: u64,
        connect_timeout: Duration,
        read_timeout: Duration,
        retry_delays: Vec<Duration>,
    ) -> Result<Self, SourceError> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("sentinel/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(connect_timeout)
            .read_timeout(read_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| SourceError::Http {
                name: "client".to_owned(),
                message: err.to_string(),
            })?;
        Ok(Self {
            client,
            allow_insecure_http,
            max_source_bytes,
            retry_delays,
        })
    }

    async fn fetch_attempt(
        &self,
        source: &RuleSourceConfig,
        initial_url: &reqwest::Url,
        origin: &reqwest::Url,
        auth: &Option<reqwest::header::HeaderValue>,
        conditional: &ConditionalHeaders,
    ) -> Result<FetchResponse, AttemptError> {
        let mut url = initial_url.clone();
        for hop in 0..=MAX_REDIRECTS {
            let mut request = self.client.get(url.clone());
            if let Some(etag) = &conditional.etag {
                request = request.header(reqwest::header::IF_NONE_MATCH, etag);
            }
            if let Some(last_modified) = &conditional.last_modified {
                request = request.header(reqwest::header::IF_MODIFIED_SINCE, last_modified);
            }
            if let Some(value) = redirect_auth(origin, &url, auth) {
                request = request.header("Auth-Key", value.clone());
            }

            let mut response = request.send().await.map_err(|err| {
                let retryable = send_error_retryable(&err);
                AttemptError {
                    // reqwest embeds the URL (including a query key) in its
                    // Display output.
                    error: http_error(source, send_error_message(err)),
                    retryable,
                }
            })?;
            let status = response.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_REDIRECTS {
                    return Err(AttemptError {
                        error: http_error(source, format!("more than {MAX_REDIRECTS} redirects")),
                        retryable: false,
                    });
                }
                let Some(location) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                else {
                    return Err(AttemptError {
                        error: http_error(source, format!("HTTP {status} without Location")),
                        retryable: false,
                    });
                };
                let target = url.join(location).map_err(|_| AttemptError {
                    error: http_error(source, "invalid redirect target"),
                    retryable: false,
                })?;
                validate_redirect_target(&target, self.allow_insecure_http).map_err(|message| {
                    AttemptError {
                        error: http_error(source, message),
                        retryable: false,
                    }
                })?;
                check_redirect_host(&target)
                    .await
                    .map_err(|message| AttemptError {
                        error: http_error(source, message),
                        retryable: false,
                    })?;
                url = target;
                continue;
            }

            let etag = header(&response, reqwest::header::ETAG);
            let last_modified = header(&response, reqwest::header::LAST_MODIFIED);
            let mut body = Vec::new();
            if status != 304 {
                while let Some(chunk) = response.chunk().await.map_err(|err| {
                    let retryable = body_error_retryable(&err);
                    AttemptError {
                        error: http_error(source, body_error_message(err)),
                        retryable,
                    }
                })? {
                    if body.len() as u64 + chunk.len() as u64 > self.max_source_bytes {
                        return Err(AttemptError {
                            error: SourceError::TooLarge {
                                name: source.name.clone(),
                                bytes: body.len() as u64 + chunk.len() as u64,
                                limit: self.max_source_bytes,
                            },
                            retryable: false,
                        });
                    }
                    body.extend_from_slice(&chunk);
                }
            }
            return Ok(FetchResponse {
                status,
                etag,
                last_modified,
                body,
            });
        }
        Err(AttemptError {
            error: http_error(source, "redirect loop"),
            retryable: false,
        })
    }
}

impl Fetcher for HttpFetcher {
    fn fetch<'a>(
        &'a self,
        source: &'a RuleSourceConfig,
        conditional: &'a ConditionalHeaders,
    ) -> FetchFuture<'a> {
        Box::pin(async move {
            let (url, auth) = if rule_url_uses_auth_key_placeholder(&source.url) {
                let key = configured_auth_key(source).ok_or_else(|| SourceError::NeedsAuthKey {
                    name: source.name.clone(),
                })?;
                if validate_rule_auth_key_path_segment(key).is_err() {
                    return Err(SourceError::InvalidAuthKey {
                        name: source.name.clone(),
                    });
                }
                let expanded = expand_rule_url(&source.url, key).ok_or_else(|| {
                    SourceError::InvalidAuthKey {
                        name: source.name.clone(),
                    }
                })?;
                // The expanded URL only lives in this request-local variable.
                let url = reqwest::Url::parse(&expanded).map_err(|_| SourceError::Http {
                    name: source.name.clone(),
                    message: "invalid source URL".to_owned(),
                })?;
                (url, None)
            } else {
                let url = reqwest::Url::parse(&source.url).map_err(|_| SourceError::Http {
                    name: source.name.clone(),
                    message: "invalid source URL".to_owned(),
                })?;
                let auth = match &source.auth_key {
                    Some(key) => {
                        Some(reqwest::header::HeaderValue::from_str(key).map_err(|_| {
                            SourceError::Http {
                                name: source.name.clone(),
                                message: "invalid auth_key header value".to_owned(),
                            }
                        })?)
                    }
                    None => None,
                };
                (url, auth)
            };
            let origin = url.clone();

            let mut retry_index = 0usize;
            loop {
                match self
                    .fetch_attempt(source, &url, &origin, &auth, conditional)
                    .await
                {
                    Ok(response) => return Ok(response),
                    Err(AttemptError { error, retryable }) => {
                        if !retryable {
                            return Err(error);
                        }
                        let Some(delay) = self.retry_delays.get(retry_index) else {
                            return Err(error);
                        };
                        retry_index += 1;
                        tracing::warn!(
                            target: "sentinel::rules",
                            "{}: download attempt {retry_index} failed: {error}; retrying in {}s",
                            source.name,
                            delay.as_secs_f64()
                        );
                        tokio::time::sleep(*delay).await;
                    }
                }
            }
        })
    }
}

/// Whether two URLs share scheme, host and port. Redirects that leave this
/// origin do not receive the feed's `Auth-Key`.
fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// The `Auth-Key` header to send to `target`, if `target` is still on the
/// original origin.
fn redirect_auth<'a>(
    origin: &reqwest::Url,
    target: &reqwest::Url,
    auth: &'a Option<reqwest::header::HeaderValue>,
) -> Option<&'a reqwest::header::HeaderValue> {
    if same_origin(origin, target) {
        auth.as_ref()
    } else {
        None
    }
}

/// Check a redirect target before following it: only `https://` unless
/// `allow_insecure_http` is enabled, and never a literal private address.
fn validate_redirect_target(url: &reqwest::Url, allow_insecure_http: bool) -> Result<(), String> {
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        other => {
            return Err(format!(
                "refusing redirect to {other}:// URL (set rules.allow_insecure_http for a test mirror)"
            ));
        }
    }
    let Some(host) = url.host_str() else {
        return Err("redirect target has no host".to_owned());
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_blocked_ip(ip)
    {
        return Err(format!(
            "refusing redirect to private or loopback address {ip}"
        ));
    }
    Ok(())
}

/// Resolve the redirect target's hostname and reject it if any address is
/// loopback, private, link-local or unspecified. This runs on every redirect
/// hop so a public hostname cannot point the feed download at an internal
/// service.
async fn check_redirect_host(url: &reqwest::Url) -> Result<(), String> {
    let Some(raw_host) = url.host_str() else {
        return Err("redirect target has no host".to_owned());
    };
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_blocked_ip(ip) {
            Err(format!(
                "refusing redirect to private or loopback address {ip}"
            ))
        } else {
            Ok(())
        };
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let addresses = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| format!("resolving redirect target {host} timed out"))?
    .map_err(|err| format!("cannot resolve redirect target {host}: {err}"))?;
    let mut saw_address = false;
    for address in addresses {
        saw_address = true;
        if is_blocked_ip(address.ip()) {
            return Err(format!(
                "refusing redirect to {host} ({}) because it resolves to a private or loopback address",
                address.ip()
            ));
        }
    }
    if !saw_address {
        return Err(format!("redirect target {host} resolved to no addresses"));
    }
    Ok(())
}

/// Whether `ip` is in a range a feed redirect must never reach: loopback,
/// RFC 1918 private, link-local, CGNAT-adjacent unspecified, ULA and IPv6
/// link-local; IPv4-mapped IPv6 addresses follow the IPv4 rules.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Keep an HTTP error body short and free of the configured auth key and URL
/// query strings before it is written to status.json, ClickHouse or a log line.
///
/// Redaction happens on the raw body first so a key longer than the output
/// limit (or one containing spaces) cannot survive as a truncated prefix; only
/// then is whitespace normalised, URLs stripped of query/userinfo and the
/// result capped at 200 characters.
fn sanitize_error_body(bytes: &[u8], auth_key: Option<&str>) -> String {
    let text = String::from_utf8_lossy(bytes);
    let redacted_secret = redact_secret(&text, auth_key);
    let normalised = redacted_secret
        .split_whitespace()
        .map(|word| {
            if word.starts_with("http://") || word.starts_with("https://") {
                public_url(word)
            } else {
                word.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    normalised.chars().take(200).collect()
}

fn header(response: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// One downloaded payload as recorded in [`SourceState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadState {
    /// SHA-256 of the raw payload.
    pub sha256: String,
    /// ETag from the response.
    pub etag: Option<String>,
    /// `Last-Modified` from the response.
    pub last_modified: Option<String>,
    /// When the payload was fetched.
    pub fetched_at: DateTime<Utc>,
    /// Number of rules parsed from it.
    pub rules: u64,
    /// On-disk payload, relative to `sources_dir`.
    pub raw_file: String,
}

/// Persisted state of one source.
///
/// `last_good` is the payload of the version Suricata is running and is what a
/// failed download falls back to. `last_download` is the most recent payload
/// that parsed, even when the candidate was later rejected; it is kept for
/// diagnostics and diffing but is never used as a fallback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceState {
    /// Source name.
    pub name: String,
    /// Public URL (query stripped, no auth key).
    pub url: String,
    /// Format that produced the cached payloads (`RuleSourceFormat::as_str`).
    /// Missing in state files written before format tracking; treated as
    /// matching the configured format so upgrades keep their cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Last accepted payload.
    #[serde(default)]
    pub last_good: Option<PayloadState>,
    /// Last payload that parsed.
    #[serde(default)]
    pub last_download: Option<PayloadState>,
}

impl SourceState {
    /// Whether the cached payloads were parsed with the current source format.
    #[must_use]
    pub fn matches_format(&self, format: RuleSourceFormat) -> bool {
        self.format
            .as_deref()
            .is_none_or(|cached| cached == format.as_str())
    }

    /// Conditional headers for the next request. They follow `last_good`, so a
    /// rejected download cannot be resurrected by a later `304`.
    #[must_use]
    pub fn conditional(&self) -> ConditionalHeaders {
        self.last_good
            .as_ref()
            .map(|payload| ConditionalHeaders {
                etag: payload.etag.clone(),
                last_modified: payload.last_modified.clone(),
            })
            .unwrap_or_default()
    }
}

/// Remove the configured auth key from persisted conditional headers.
///
/// An upstream that echoes the key inside `ETag` or `Last-Modified` must not
/// have it written to the state file. The redacted value simply fails to
/// match next time, causing a normal full download instead of a 304.
fn sanitize_state_headers(state: &mut SourceState, auth_key: Option<&str>) -> bool {
    let Some(auth_key) = auth_key else {
        return false;
    };
    let mut changed = false;
    for payload in [&mut state.last_good, &mut state.last_download]
        .into_iter()
        .flatten()
    {
        if let Some(etag) = &payload.etag {
            let redacted = redact_secret(etag, Some(auth_key));
            if redacted != *etag {
                payload.etag = Some(redacted);
                changed = true;
            }
        }
        if let Some(last_modified) = &payload.last_modified {
            let redacted = redact_secret(last_modified, Some(auth_key));
            if redacted != *last_modified {
                payload.last_modified = Some(redacted);
                changed = true;
            }
        }
    }
    changed
}

/// One source's payload after download or a 304 revalidation.
#[derive(Debug, Clone)]
pub struct SourceFetch {
    /// State after the fetch (`last_download` updated for a 200).
    pub state: SourceState,
    /// The payload the caller is about to use.
    pub payload: PayloadState,
    /// Payload bytes.
    pub body: Vec<u8>,
    /// Whether the server answered 304.
    pub not_modified: bool,
}

/// Download `source` or reuse its last good payload on `304`.
///
/// # Errors
///
/// [`SourceError`] when the HTTP call fails, the status is not 2xx/304, the
/// payload exceeds [`MAX_SOURCE_BYTES`], a `304` arrives without a cached last
/// good payload, or a plain `http://` URL is used without
/// `rules.allow_insecure_http`.
pub async fn obtain(
    fetcher: &dyn Fetcher,
    source: &RuleSourceConfig,
    sources_dir: &Path,
    allow_insecure_http: bool,
    read_only: bool,
) -> Result<SourceFetch, SourceError> {
    obtain_limited(
        fetcher,
        source,
        sources_dir,
        allow_insecure_http,
        read_only,
        MAX_SOURCE_BYTES,
    )
    .await
}

/// [`obtain`] with the body size limit explicit, so tests can exercise the
/// boundary with tiny payloads instead of allocating 256 MiB.
async fn obtain_limited(
    fetcher: &dyn Fetcher,
    source: &RuleSourceConfig,
    sources_dir: &Path,
    allow_insecure_http: bool,
    read_only: bool,
    max_source_bytes: u64,
) -> Result<SourceFetch, SourceError> {
    obtain_inner(
        fetcher,
        source,
        sources_dir,
        allow_insecure_http,
        read_only,
        max_source_bytes,
    )
    .await
    .map_err(|error| redact_source_error(source, error))
}

async fn obtain_inner(
    fetcher: &dyn Fetcher,
    source: &RuleSourceConfig,
    sources_dir: &Path,
    allow_insecure_http: bool,
    read_only: bool,
    max_source_bytes: u64,
) -> Result<SourceFetch, SourceError> {
    if !allow_insecure_http && !source.url.starts_with("https://") {
        return Err(SourceError::InsecureUrl {
            name: source.name.clone(),
        });
    }
    if url_has_secret_query(&source.url) {
        return Err(SourceError::SecretQuery {
            name: source.name.clone(),
        });
    }
    if source_requires_auth_key(source) {
        let Some(key) = configured_auth_key(source) else {
            return Err(SourceError::NeedsAuthKey {
                name: source.name.clone(),
            });
        };
        if validate_rule_auth_key_path_segment(key).is_err() {
            return Err(SourceError::InvalidAuthKey {
                name: source.name.clone(),
            });
        }
    }
    let public_url = source_public_url(source);
    let mut previous = load_state(sources_dir, &source.name, read_only)?;
    if let Some(state) = &previous {
        let url_changed = state.url != public_url;
        let format_changed = !state.matches_format(source.format);
        if url_changed || format_changed {
            let suffix = if read_only {
                "; ignoring the cached payload (read-only check)"
            } else {
                "; clearing the cached payload"
            };
            match (url_changed, format_changed) {
                (true, true) => {
                    let previous_url =
                        redact_secret_from_url(&state.url, configured_auth_key(source));
                    let previous_format = state.format.as_deref().unwrap_or("unknown");
                    tracing::warn!(
                        target: "sentinel::rules",
                        "{}: URL changed from {} to {} and format changed from {} to {}{}",
                        source.name,
                        previous_url,
                        public_url,
                        previous_format,
                        source.format.as_str(),
                        suffix
                    );
                }
                (true, false) => {
                    let previous_url =
                        redact_secret_from_url(&state.url, configured_auth_key(source));
                    tracing::warn!(
                        target: "sentinel::rules",
                        "{}: URL changed from {} to {}{}",
                        source.name,
                        previous_url,
                        public_url,
                        suffix
                    );
                }
                (false, true) => {
                    let previous_format = state.format.as_deref().unwrap_or("unknown");
                    tracing::warn!(
                        target: "sentinel::rules",
                        "{}: format changed from {} to {}{}",
                        source.name,
                        previous_format,
                        source.format.as_str(),
                        suffix
                    );
                }
                (false, false) => unreachable!(),
            }
            if !read_only {
                clear_state(sources_dir, &source.name);
            }
            previous = None;
        }
    }

    let auth_key = configured_auth_key(source);
    if let Some(state) = &mut previous {
        let changed = sanitize_state_headers(state, auth_key);
        if changed && !read_only {
            let sanitized = state.clone();
            if let Err(err) = save_state(sources_dir, &sanitized) {
                tracing::warn!(
                    target: "sentinel::rules",
                    "{}: cannot persist sanitized conditional headers: {err}",
                    source.name
                );
            }
        }
    }
    let conditional = previous
        .as_ref()
        .map(SourceState::conditional)
        .unwrap_or_default();
    let response = fetcher.fetch(source, &conditional).await?;

    if response.not_modified() {
        let mut state = previous.ok_or_else(|| SourceError::NotModifiedWithoutCache {
            name: source.name.clone(),
        })?;
        let good = state
            .last_good
            .clone()
            .ok_or_else(|| SourceError::NotModifiedWithoutCache {
                name: source.name.clone(),
            })?;
        state.format = Some(source.format.as_str().to_owned());
        let path = sources_dir.join(&good.raw_file);
        let body = std::fs::read(&path).map_err(|source_error| SourceError::Io {
            path: path.display().to_string(),
            source: source_error,
        })?;
        if body.len() as u64 > max_source_bytes {
            return Err(SourceError::TooLarge {
                name: source.name.clone(),
                bytes: body.len() as u64,
                limit: max_source_bytes,
            });
        }
        return Ok(SourceFetch {
            state,
            payload: good,
            body,
            not_modified: true,
        });
    }

    if !response.success() {
        let body = sanitize_error_body(&response.body, auth_key);
        return Err(SourceError::Status {
            name: source.name.clone(),
            status: response.status,
            body,
        });
    }
    if response.body.len() as u64 > max_source_bytes {
        return Err(SourceError::TooLarge {
            name: source.name.clone(),
            bytes: response.body.len() as u64,
            limit: max_source_bytes,
        });
    }

    let payload = PayloadState {
        sha256: sha256_hex(&response.body),
        etag: response.etag.map(|value| redact_secret(&value, auth_key)),
        last_modified: response
            .last_modified
            .map(|value| redact_secret(&value, auth_key)),
        fetched_at: Utc::now(),
        rules: 0,
        raw_file: download_file_name(source),
    };
    let mut state = previous.unwrap_or_else(|| SourceState {
        name: source.name.clone(),
        url: public_url.clone(),
        format: None,
        last_good: None,
        last_download: None,
    });
    state.url = public_url;
    state.format = Some(source.format.as_str().to_owned());
    state.last_download = Some(payload.clone());
    Ok(SourceFetch {
        state,
        payload,
        body: response.body,
        not_modified: false,
    })
}

/// Persist a parsed download as `last_download`; `last_good` is untouched.
///
/// # Errors
///
/// [`SourceError`] when the payload or state file cannot be written.
pub fn commit_download(sources_dir: &Path, fetch: &SourceFetch) -> Result<(), SourceError> {
    write_atomic(&sources_dir.join(&fetch.payload.raw_file), &fetch.body)?;
    save_state(sources_dir, &fetch.state)
}

/// Promote a payload to `last_good` after the candidate was accepted.
///
/// # Errors
///
/// [`SourceError`] when the payload or state file cannot be written.
pub fn commit_good(
    sources_dir: &Path,
    source: &RuleSourceConfig,
    fetch: &SourceFetch,
) -> Result<(), SourceError> {
    let mut payload = fetch.payload.clone();
    let auth_key = configured_auth_key(source);
    if let Some(etag) = &payload.etag {
        payload.etag = Some(redact_secret(etag, auth_key));
    }
    if let Some(last_modified) = &payload.last_modified {
        payload.last_modified = Some(redact_secret(last_modified, auth_key));
    }
    payload.raw_file = good_file_name(source);
    write_atomic(&sources_dir.join(&payload.raw_file), &fetch.body)?;
    let mut state = fetch.state.clone();
    state.format = Some(source.format.as_str().to_owned());
    state.last_good = Some(payload);
    save_state(sources_dir, &state)
}

/// Persist the state file.
///
/// # Errors
///
/// [`SourceError::Io`] when the state file cannot be written.
pub fn save_state(sources_dir: &Path, state: &SourceState) -> Result<(), SourceError> {
    let json =
        serde_json::to_vec_pretty(state).map_err(|err| SourceError::State(err.to_string()))?;
    write_atomic(&state_file_path(sources_dir, &state.name), &json)
}

/// Load the state of `name`, or `None` when it has never been downloaded.
///
/// In `read_only` mode (used by `rules update --check`) a corrupt state file
/// is only logged and left in place; otherwise it is renamed to `*.json.bad`
/// so the source can start from a clean cache.
///
/// # Errors
///
/// [`SourceError`] when a state file exists but cannot be read or parsed.
pub fn load_state(
    sources_dir: &Path,
    name: &str,
    read_only: bool,
) -> Result<Option<SourceState>, SourceError> {
    let path = state_file_path(sources_dir, name);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(SourceError::Io {
                path: path.display().to_string(),
                source,
            });
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(state) => Ok(Some(state)),
        Err(err) => {
            // A state file from an older build (or a partial write) must not
            // poison the source forever: treat it as "no cache". A real
            // update moves the bad file aside for diagnosis; `--check` must not
            // touch the filesystem, so it only warns.
            if read_only {
                tracing::warn!(
                    target: "sentinel::rules",
                    "ignoring unreadable source state {} ({err}); read-only check leaves the file in place",
                    path.display()
                );
            } else {
                let bad = path.with_extension("json.bad");
                let _ = std::fs::rename(&path, &bad);
                tracing::warn!(
                    target: "sentinel::rules",
                    "ignoring unreadable source state {} ({err}); moved to {}",
                    path.display(),
                    bad.display()
                );
            }
            Ok(None)
        }
    }
}

/// Remove a source's state file and both cached payloads.
pub fn clear_state(sources_dir: &Path, name: &str) {
    let _ = std::fs::remove_file(state_file_path(sources_dir, name));
    let prefix = format!("{}.", slug(name));
    if let Ok(entries) = std::fs::read_dir(sources_dir) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(prefix.as_str())
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// The `last_download` payload file name.
#[must_use]
pub fn download_file_name(source: &RuleSourceConfig) -> String {
    format!("{}.download.{}", slug(&source.name), extension(source))
}

/// The `last_good` payload file name.
#[must_use]
pub fn good_file_name(source: &RuleSourceConfig) -> String {
    format!("{}.good.{}", slug(&source.name), extension(source))
}

fn extension(source: &RuleSourceConfig) -> &'static str {
    match source.format {
        RuleSourceFormat::Rules => "rules",
        RuleSourceFormat::TarGz => "tar.gz",
        RuleSourceFormat::FeodoCsv => "csv",
        RuleSourceFormat::IpList => "list",
    }
}

fn state_file_path(sources_dir: &Path, name: &str) -> PathBuf {
    sources_dir.join(format!("{}.json", slug(name)))
}

/// Turn a source name into a file-name-safe slug.
#[must_use]
pub fn slug(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '-'
            }
        })
        .collect()
}

/// URL safe for logs, `status.json`, manifests and ClickHouse.
///
/// The query string and any `user:password@` authority are removed, so a feed
/// key passed as `?auth-key=...` never reaches persistent storage.
#[must_use]
pub fn public_url(url: &str) -> String {
    let without_fragment = url.split('#').next().unwrap_or(url);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let Some((scheme, rest)) = without_query.split_once("://") else {
        return without_query.to_owned();
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    match authority.rsplit_once('@') {
        Some((_, host)) => format!("{scheme}://{host}{}", &rest[authority_end..]),
        None => without_query.to_owned(),
    }
}

/// Public URL for a source: query/userinfo stripped, template `{auth_key}`
/// preserved (never literal-masked), and a legacy literal configured key
/// masked as `***` in the URL path/query.
#[must_use]
pub fn public_url_with_secret(url: &str, auth_key: Option<&str>) -> String {
    redact_secret_from_url(&public_url(url), auth_key)
}

/// Public URL derived from a source configuration (including its auth key for
/// legacy configurations that embedded the key literally in the path/query).
#[must_use]
pub fn source_public_url(source: &RuleSourceConfig) -> String {
    public_url_with_secret(&source.url, configured_auth_key(source))
}

/// Whether the URL query names look like a credential.
///
/// Shares [`crate::config::url_has_sensitive_query`] with configuration
/// validation, so runtime and startup checks agree on markers and
/// percent-decoding (for example `%61uth=`).
#[must_use]
pub fn url_has_secret_query(url: &str) -> bool {
    crate::config::url_has_sensitive_query(url)
}

/// Auxiliary dataset file extracted from a rule archive.
///
/// `path` is a validated archive-relative path (a leading `rules/` component
/// was stripped) and `bytes` are preserved verbatim. `.lst`/`.txt` files are
/// transferred as-is so Suricata `dataset` rules can find them next to the
/// rules file / under `default-rule-path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxFile {
    /// Relative path below the rules/version directory, using `/`.
    pub path: String,
    /// Raw file bytes.
    pub bytes: Vec<u8>,
}

/// Result of parsing one source payload: rules plus auxiliary data files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedPayload {
    /// Parsed rules.
    pub rules: Vec<Rule>,
    /// Auxiliary dataset files (only archives currently carry these).
    pub aux_files: Vec<AuxFile>,
    /// Duplicate archive members whose first copy was kept.
    pub aux_duplicates: usize,
    /// Archive duplicate warnings (content differed from the first copy).
    pub aux_warnings: Vec<String>,
}

/// Aggregate result for cross-source auxiliary data files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuxReport {
    /// Number of distinct paths kept.
    pub kept: usize,
    /// Duplicate paths whose bytes matched the first copy.
    pub duplicates: usize,
    /// Duplicate paths whose bytes differed from the first copy.
    pub conflicts: usize,
    /// Total bytes of the kept files.
    pub total_bytes: u64,
    /// `Some((total, limit))` when the aggregate size cap was exceeded.
    pub limit_exceeded: Option<(u64, u64)>,
    /// Conflict detail messages (already order-of-source deterministic).
    pub warnings: Vec<String>,
}

/// Whether `path` has an extension accepted for auxiliary data files.
#[must_use]
pub(crate) fn is_aux_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("lst") || extension.eq_ignore_ascii_case("txt")
        })
}

/// Normalize a safe relative member path, rejecting traversal and absolute
/// paths through [`validate_member_path`].
fn normalize_member_path(path: &Path) -> Result<PathBuf, String> {
    validate_member_path(path)?;
    let mut normalized = PathBuf::new();
    let mut saw_normal = false;
    for component in path.components() {
        if let std::path::Component::Normal(part) = component {
            normalized.push(part);
            saw_normal = true;
        }
    }
    if !saw_normal {
        return Err("empty path".to_owned());
    }
    Ok(normalized)
}

/// Strip one leading `rules/` component from a normalized member path.
fn strip_rules_prefix(path: PathBuf) -> PathBuf {
    let mut components = path.components();
    let strip = matches!(
        components.next(),
        Some(std::path::Component::Normal(part)) if part == "rules"
    );
    if strip {
        let rest: PathBuf = components.collect();
        if !rest.as_os_str().is_empty() {
            return rest;
        }
    }
    path
}

/// Reserved version/staging file names that auxiliary data files must never
/// use in any path component.
pub(crate) const RESERVED_AUX_COMPONENTS: [&str; 4] = [
    "sentinel.rules",
    "manifest.json",
    "rules.jsonl",
    "candidate.rules",
];

/// Return normalized UTF-8 components, rejecting traversal, absolute paths,
/// non-UTF-8 components (which `to_string_lossy` would silently collapse) and
/// control characters (which could forge log lines).
pub(crate) fn normalized_path_components(path: &Path) -> Result<Vec<String>, String> {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(part) => {
                let text = part
                    .to_str()
                    .ok_or_else(|| "path component is not valid UTF-8".to_owned())?;
                if text.chars().any(char::is_control) {
                    return Err("path component contains control characters".to_owned());
                }
                components.push(text.to_owned());
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => return Err("contains '..'".to_owned()),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err("absolute path".to_owned());
            }
        }
    }
    if components.is_empty() {
        return Err("empty path".to_owned());
    }
    Ok(components)
}

/// Validate an auxiliary data file path before it is written to staging or a
/// version directory. Rejects traversal, absolute paths, non-UTF-8 components,
/// non-data extensions, reserved version file names in any path component and
/// empty paths.
pub(crate) fn validate_aux_file_path(path: &Path) -> Result<PathBuf, String> {
    let normalized = normalize_member_path(path)?;
    let components = normalized_path_components(&normalized)?;
    let file_name = components.last().ok_or_else(|| "empty path".to_owned())?;
    if !is_aux_extension(Path::new(file_name)) {
        return Err("not an auxiliary data file extension (.lst/.txt)".to_owned());
    }
    for component in &components {
        if RESERVED_AUX_COMPONENTS.contains(&component.as_str()) {
            return Err("reserved version or staging file name".to_owned());
        }
    }
    Ok(normalized)
}

/// Whether one validated auxiliary path is a parent directory of the other
/// (for example `a.lst` and `a.lst/x.lst`). Equal paths return false; callers
/// handle duplicates separately.
pub(crate) fn aux_paths_parent_child_conflict(a: &Path, b: &Path) -> bool {
    let (Ok(a_components), Ok(b_components)) =
        (normalized_path_components(a), normalized_path_components(b))
    else {
        return true;
    };
    if a_components.len() == b_components.len() {
        return false;
    }
    let (shorter, longer) = if a_components.len() < b_components.len() {
        (a_components, b_components)
    } else {
        (b_components, a_components)
    };
    longer[..shorter.len()] == shorter[..]
}

/// Aggregate auxiliary files from usable sources in configuration order.
///
/// The first source that contributes a relative path keeps it. Later copies
/// with the same bytes are counted as duplicates; different bytes, or a
/// parent/child path conflict, count as a conflict and keep the first source's
/// file. The aggregate size is bounded by [`MAX_AGGREGATE_AUX_BYTES`].
pub fn aggregate_aux_files<'a, I>(sources: I) -> (Vec<AuxFile>, AuxReport)
where
    I: IntoIterator<Item = (&'a str, &'a [AuxFile])>,
{
    aggregate_aux_files_limited(sources, MAX_AGGREGATE_AUX_BYTES)
}

fn aggregate_aux_files_limited<'a, I>(
    sources: I,
    max_aggregate_bytes: u64,
) -> (Vec<AuxFile>, AuxReport)
where
    I: IntoIterator<Item = (&'a str, &'a [AuxFile])>,
{
    let mut files: Vec<AuxFile> = Vec::new();
    let mut origins: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut report = AuxReport::default();
    let mut kept_bytes = 0u64;
    'sources: for (source_name, source_files) in sources {
        for file in source_files {
            if let Some(existing) = files.iter().find(|existing| existing.path == file.path) {
                if existing.bytes == file.bytes {
                    report.duplicates += 1;
                } else {
                    let first = origins
                        .get(&file.path)
                        .map(String::as_str)
                        .unwrap_or("an earlier source");
                    report.conflicts += 1;
                    report.warnings.push(format!(
                        "auxiliary data file {} from source {} conflicts with the copy from {}; keeping the earlier copy from {}",
                        file.path, source_name, first, first
                    ));
                }
                continue;
            }
            if let Some(existing) = files.iter().find(|existing| {
                aux_paths_parent_child_conflict(Path::new(&existing.path), Path::new(&file.path))
            }) {
                let first = origins
                    .get(&existing.path)
                    .map(String::as_str)
                    .unwrap_or("an earlier source");
                report.conflicts += 1;
                report.warnings.push(format!(
                    "auxiliary data file {} from source {} conflicts with parent/child path {} from {}; keeping the earlier file",
                    file.path, source_name, existing.path, first
                ));
                continue;
            }
            let next_total = kept_bytes.saturating_add(file.bytes.len() as u64);
            if next_total > max_aggregate_bytes {
                report.limit_exceeded = Some((next_total, max_aggregate_bytes));
                break 'sources;
            }
            kept_bytes = next_total;
            origins.insert(file.path.clone(), source_name.to_owned());
            files.push(file.clone());
        }
    }
    report.kept = files.len();
    report.total_bytes = kept_bytes;
    (files, report)
}

/// Parse a source payload into rules and auxiliary data files.
///
/// Malformed individual lines are skipped and counted in a warning instead of
/// rejecting the whole source; an empty payload or a payload with no valid
/// rule still yields an empty set, which the update pipeline records as a
/// failure.
///
/// # Errors
///
/// [`SourceError`] when the payload cannot be decoded, an archive member is
/// unsafe or oversized, or a CSV row is malformed.
pub fn parse_payload_with_aux(
    source: &RuleSourceConfig,
    payload: &[u8],
) -> Result<ParsedPayload, SourceError> {
    match source.format {
        RuleSourceFormat::Rules => {
            let text = String::from_utf8_lossy(payload);
            Ok(ParsedPayload {
                rules: parse_rule_text_for_source(source, &text, None),
                ..ParsedPayload::default()
            })
        }
        RuleSourceFormat::TarGz => parse_archive(source, payload),
        RuleSourceFormat::FeodoCsv => Ok(ParsedPayload {
            rules: parse_feodo_csv(source, payload)?,
            ..ParsedPayload::default()
        }),
        RuleSourceFormat::IpList => Ok(ParsedPayload {
            rules: parse_ip_list(source, payload)?,
            ..ParsedPayload::default()
        }),
    }
}

/// Parse a source payload into rules, dropping any auxiliary data files.
///
/// Used by callers that only inspect rules; the update pipeline uses
/// [`parse_payload_with_aux`] so dataset files are carried with the ruleset.
///
/// # Errors
///
/// Same as [`parse_payload_with_aux`].
pub fn parse_payload(source: &RuleSourceConfig, payload: &[u8]) -> Result<Vec<Rule>, SourceError> {
    Ok(parse_payload_with_aux(source, payload)?.rules)
}

/// Lenient rule-file parsing for downloaded feeds: valid lines are kept and
/// malformed lines are logged (counted, with the first few line errors).
fn parse_rule_text_for_source(
    source: &RuleSourceConfig,
    text: &str,
    origin: Option<&str>,
) -> Vec<Rule> {
    let parsed = parse::parse_rule_text_lenient(text, &source.name);
    if parsed.skipped > 0 {
        let first = parsed
            .errors
            .first()
            .map_or("malformed rule line", String::as_str);
        tracing::warn!(
            target: "sentinel::rules",
            "{}",
            malformed_lines_warning(source, origin, parsed.skipped, first)
        );
    }
    parsed.rules
}

/// Warning line for skipped malformed lines. Both the archive member `origin`
/// and the parser error are redacted here so a key in a member name or rule
/// line never reaches the log. Kept pure so tests can assert the exact text.
fn malformed_lines_warning(
    source: &RuleSourceConfig,
    origin: Option<&str>,
    skipped: usize,
    first_error: &str,
) -> String {
    let detail = redact_error_text(source, first_error);
    match origin {
        Some(origin) => format!(
            "{}: skipped {skipped} malformed rule line(s) in {}; first: {detail}",
            source.name,
            redact_error_text(source, origin)
        ),
        None => format!(
            "{}: skipped {skipped} malformed rule line(s); first: {detail}",
            source.name
        ),
    }
}

/// Marker embedded in the error [`CountingReader`] returns. The tar crate can
/// flatten the underlying io error into a plain message, so the marker is
/// parsed back in [`map_archive_error`].
const ARCHIVE_LIMIT_MARKER: &str = "sentinel-archive-limit:";

/// Counts every byte pulled out of the gzip decoder, including tar headers,
/// padding and skipped members. A header that understates its size cannot
/// hide an unbounded decompression stream.
struct CountingReader<R> {
    inner: R,
    read: u64,
    limit: u64,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        if read > 0 {
            self.read = self.read.saturating_add(read as u64);
            if self.read > self.limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{ARCHIVE_LIMIT_MARKER}{}:{}", self.read, self.limit),
                ));
            }
        }
        Ok(read)
    }
}

fn map_archive_error(name: &str, error: &(dyn std::error::Error + 'static)) -> SourceError {
    let mut current = Some(error);
    while let Some(error) = current {
        let text = error.to_string();
        if let Some(rest) = text.split(ARCHIVE_LIMIT_MARKER).nth(1) {
            let mut parts = rest.split(':');
            if let (Some(bytes), Some(limit)) = (parts.next(), parts.next())
                && let (Ok(bytes), Ok(limit)) = (bytes.parse::<u64>(), limit.parse::<u64>())
            {
                return SourceError::TooLarge {
                    name: name.to_owned(),
                    bytes,
                    limit,
                };
            }
        }
        current = error.source();
    }
    SourceError::Archive {
        name: name.to_owned(),
        message: error.to_string(),
    }
}

fn parse_archive(source: &RuleSourceConfig, payload: &[u8]) -> Result<ParsedPayload, SourceError> {
    parse_archive_with_limits(
        source,
        payload,
        MAX_EXTRACTED_BYTES,
        MAX_ARCHIVE_ENTRIES,
        MAX_AUX_TOTAL_BYTES,
    )
}

#[cfg(test)]
fn parse_archive_limited(
    source: &RuleSourceConfig,
    payload: &[u8],
    max_extracted: u64,
    max_entries: usize,
) -> Result<ParsedPayload, SourceError> {
    parse_archive_with_limits(
        source,
        payload,
        max_extracted,
        max_entries,
        MAX_AUX_TOTAL_BYTES,
    )
}

fn parse_archive_with_limits(
    source: &RuleSourceConfig,
    payload: &[u8],
    max_extracted: u64,
    max_entries: usize,
    max_aux_total: u64,
) -> Result<ParsedPayload, SourceError> {
    if payload.len() as u64 > MAX_SOURCE_BYTES {
        return Err(SourceError::TooLarge {
            name: source.name.clone(),
            bytes: payload.len() as u64,
            limit: MAX_SOURCE_BYTES,
        });
    }
    let decoder = GzDecoder::new(std::io::Cursor::new(payload));
    let reader = CountingReader {
        inner: decoder,
        read: 0,
        limit: max_extracted,
    };
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|err| map_archive_error(&source.name, &err))?;

    let mut parsed_payload = ParsedPayload::default();
    let mut declared_total = 0u64;
    let mut aux_total = 0u64;
    let mut members = 0usize;
    for entry in entries {
        members += 1;
        if members > max_entries {
            return Err(SourceError::Archive {
                name: source.name.clone(),
                message: format!("archive has more than {max_entries} members"),
            });
        }
        let mut entry = entry.map_err(|err| map_archive_error(&source.name, &err))?;
        let path = entry
            .path()
            .map_err(|err| map_archive_error(&source.name, &err))?;
        let path = path.to_path_buf();
        validate_member_path(&path).map_err(|message| SourceError::UnsafeArchive {
            name: source.name.clone(),
            member: path.display().to_string(),
            message,
        })?;
        let kind = entry.header().entry_type();
        if !kind.is_dir() && !kind.is_file() {
            return Err(SourceError::UnsafeArchive {
                name: source.name.clone(),
                member: path.display().to_string(),
                message: format!("entry type {kind:?} is not a regular file"),
            });
        }
        let size = entry
            .header()
            .size()
            .map_err(|err| map_archive_error(&source.name, &err))?;
        // Account for every member's declared size before deciding whether to
        // read it. Skipping a non-`.rules` member still has to advance the
        // stream, so an oversized one must be rejected from its header first.
        declared_total = declared_total.saturating_add(size);
        if declared_total > max_extracted {
            return Err(SourceError::TooLarge {
                name: source.name.clone(),
                bytes: declared_total,
                limit: max_extracted,
            });
        }
        if kind.is_dir() {
            continue;
        }
        if size > MAX_RULE_FILE_BYTES {
            return Err(SourceError::TooLarge {
                name: source.name.clone(),
                bytes: size,
                limit: MAX_RULE_FILE_BYTES,
            });
        }
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or_default();
        if extension != "rules" && !is_aux_extension(&path) {
            continue;
        }
        let mut bytes = Vec::new();
        entry
            .by_ref()
            .take(MAX_RULE_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| map_archive_error(&source.name, &err))?;
        if bytes.len() as u64 > MAX_RULE_FILE_BYTES {
            return Err(SourceError::TooLarge {
                name: source.name.clone(),
                bytes: bytes.len() as u64,
                limit: MAX_RULE_FILE_BYTES,
            });
        }
        if extension == "rules" {
            // Decode leniently like raw rule payloads: one invalid UTF-8 byte
            // in a member must not discard the whole archive's valid rules.
            let text = String::from_utf8_lossy(&bytes);
            let origin = format!("{}:{}", source.name, path.display());
            let mut parsed = parse_rule_text_for_source(source, &text, Some(&origin));
            parsed_payload.rules.append(&mut parsed);
            continue;
        }
        let relative = strip_rules_prefix(normalize_member_path(&path).map_err(|message| {
            SourceError::UnsafeArchive {
                name: source.name.clone(),
                member: path.display().to_string(),
                message,
            }
        })?);
        let relative =
            validate_aux_file_path(&relative).map_err(|message| SourceError::UnsafeArchive {
                name: source.name.clone(),
                member: path.display().to_string(),
                message,
            })?;
        let relative = relative
            .to_str()
            .ok_or_else(|| SourceError::UnsafeArchive {
                name: source.name.clone(),
                member: path.display().to_string(),
                message: "path component is not valid UTF-8".to_owned(),
            })?
            .to_owned();
        // Count every auxiliary member conservatively, including duplicates
        // that are skipped below, so a crafted archive cannot hide repeated
        // members from the decompression/aux size budget.
        aux_total = aux_total.saturating_add(bytes.len() as u64);
        if aux_total > max_aux_total {
            return Err(SourceError::TooLarge {
                name: source.name.clone(),
                bytes: aux_total,
                limit: max_aux_total,
            });
        }
        if let Some(existing) = parsed_payload
            .aux_files
            .iter()
            .find(|existing| existing.path == relative)
        {
            parsed_payload.aux_duplicates += 1;
            if existing.bytes != bytes {
                parsed_payload.aux_warnings.push(format!(
                    "{}: duplicate data file {} in archive; keeping the first copy",
                    source.name, relative
                ));
            }
            continue;
        }
        if let Some(existing) = parsed_payload.aux_files.iter().find(|existing| {
            aux_paths_parent_child_conflict(Path::new(&existing.path), Path::new(&relative))
        }) {
            return Err(SourceError::UnsafeArchive {
                name: source.name.clone(),
                member: path.display().to_string(),
                message: format!(
                    "conflicts with parent/child archive member {}",
                    existing.path
                ),
            });
        }
        parsed_payload.aux_files.push(AuxFile {
            path: relative,
            bytes,
        });
    }
    Ok(parsed_payload)
}

fn validate_member_path(path: &Path) -> Result<(), String> {
    if path.is_absolute() {
        return Err("absolute path".to_owned());
    }
    if path.as_os_str().is_empty() {
        return Err("empty path".to_owned());
    }
    for component in path.components() {
        match component {
            std::path::Component::Normal(_) => {}
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => return Err("contains '..'".to_owned()),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err("absolute path".to_owned());
            }
        }
    }
    Ok(())
}

/// Convert the Feodo Tracker CSV export into rules.
///
/// Columns are `first_seen,dst_ip,dst_port,status,last_online,malware`. The
/// feed carries no SIDs, so SIDs are assigned deterministically after sorting
/// the unique IPs: `907000000 + index`. That keeps a SID stable while the set
/// of IPs is unchanged and makes collisions impossible.
fn parse_feodo_csv(source: &RuleSourceConfig, payload: &[u8]) -> Result<Vec<Rule>, SourceError> {
    let text = String::from_utf8_lossy(payload);
    let mut entries: Vec<(String, String, String)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = csv_fields(line);
        if fields[0].trim().eq_ignore_ascii_case("first_seen")
            || fields.get(1).is_some_and(|field| field.trim() == "dst_ip")
        {
            continue;
        }
        if fields.len() < 6 {
            return Err(SourceError::Parse {
                name: source.name.clone(),
                message: format!(
                    "line {}: expected 6 CSV columns, got {}",
                    index + 1,
                    fields.len()
                ),
            });
        }
        let ip = fields[1].trim();
        if ip.parse::<std::net::IpAddr>().is_err() {
            return Err(SourceError::Parse {
                name: source.name.clone(),
                message: format!("line {}: {ip:?} is not an IP address", index + 1),
            });
        }
        let status = fields[3].trim();
        let malware = fields[5].trim().to_owned();
        entries.push((ip.to_owned(), status.to_owned(), malware));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries.dedup_by(|a, b| a.0 == b.0);

    if entries.len() > 1_000_000 {
        return Err(SourceError::Parse {
            name: source.name.clone(),
            message: format!("{} entries exceed the generated SID range", entries.len()),
        });
    }

    let mut rules = Vec::with_capacity(entries.len());
    for (index, (ip, status, malware)) in entries.iter().enumerate() {
        let sid = FEODO_SID_BASE + index as u32;
        let message =
            parse::escape_option_value(&format!("Feodo Tracker C2 {ip} ({status}) {malware}"));
        let metadata = parse::escape_option_value(malware);
        let line = format!(
            "alert ip any any -> {ip} any (msg:\"{message}\"; \
             classtype:trojan-activity; sid:{sid}; rev:1; \
             metadata: source abuse.ch/feodotracker, malware {metadata};)"
        );
        let rule = parse::parse_rule_line(&line, &source.name, &format!("{}:{sid}", source.name))
            .map_err(|err| SourceError::Parse {
            name: source.name.clone(),
            message: err.to_string(),
        })?;
        rules.push(rule);
    }
    Ok(rules)
}

/// Convert a plain IPv4 list (IPsum levels) into `alert ip` rules.
///
/// Each non-blank, non-`#` line is trimmed and parsed as an IPv4 address or
/// CIDR block (`/1`..`/32`; `/32` is normalized to the bare address) with an
/// optional whitespace-separated numeric score. CIDR prefixes must be plain
/// ASCII decimal digits without a leading `+` or leading zeros, so `/024`,
/// `/+24` and `/032` are malformed. Host bits of non-`/32` CIDRs are not
/// normalized: entries are deduplicated by parsed IP text plus prefix.
/// Malformed lines (including IPv6) are skipped and summarized in one warning.
/// Unique entries are sorted by address then prefix and receive stable SIDs
/// `908000000 + index`. Adding a unique entry past [`IP_LIST_MAX_ENTRIES`]
/// fails immediately instead of collecting and sorting the whole list.
fn parse_ip_list(source: &RuleSourceConfig, payload: &[u8]) -> Result<Vec<Rule>, SourceError> {
    let text = String::from_utf8_lossy(payload);
    let mut by_entry: std::collections::HashMap<String, (u32, u8)> =
        std::collections::HashMap::new();
    let mut skipped = 0usize;
    let mut first_error: Option<String> = None;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_ip_list_line(line) {
            Ok((normalized, address, prefix)) => {
                let existing = by_entry.len();
                if existing >= IP_LIST_MAX_ENTRIES && !by_entry.contains_key(&normalized) {
                    let sid_end = IP_LIST_SID_BASE + IP_LIST_MAX_ENTRIES as u32 - 1;
                    return Err(SourceError::Parse {
                        name: source.name.clone(),
                        message: format!(
                            "{} entries exceed the generated SID range {IP_LIST_SID_BASE}..={sid_end}",
                            existing + 1
                        ),
                    });
                }
                by_entry.insert(normalized, (address, prefix));
            }
            Err(reason) => {
                skipped += 1;
                if first_error.is_none() {
                    first_error = Some(ip_list_first_error(source, index + 1, line, reason));
                }
            }
        }
    }
    if skipped > 0 {
        let first = first_error.as_deref().unwrap_or("malformed IP list line");
        tracing::warn!(
            target: "sentinel::rules",
            "{}",
            ip_list_warning(source, skipped, first)
        );
    }

    let mut entries: Vec<(u32, u8, String)> = by_entry
        .into_iter()
        .map(|(normalized, (address, prefix))| (address, prefix, normalized))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));

    let mut rules = Vec::with_capacity(entries.len());
    let message = parse::escape_option_value("IPsum listed scanner or abusive host");
    let metadata = parse::escape_option_value(&source.name);
    for (index, (_, _, address)) in entries.iter().enumerate() {
        let sid = IP_LIST_SID_BASE + index as u32;
        let line = format!(
            "alert ip any any -> {address} any (msg:\"{message}\"; \
             classtype:attempted-recon; sid:{sid}; rev:1; \
             metadata: source {metadata};)"
        );
        let rule = parse::parse_rule_line(&line, &source.name, &format!("{}:{sid}", source.name))
            .map_err(|err| SourceError::Parse {
            name: source.name.clone(),
            message: err.to_string(),
        })?;
        rules.push(rule);
    }
    Ok(rules)
}

/// Parse one IP list line into `(normalized, numeric address, prefix)`.
///
/// The first token must be IPv4 or IPv4 CIDR; any remaining tokens must be
/// decimal digits (an optional score column such as `IP<TAB>score`).
fn parse_ip_list_line(line: &str) -> Result<(String, u32, u8), &'static str> {
    let mut tokens = line.split_ascii_whitespace();
    let address = tokens.next().ok_or("missing address")?;
    for token in tokens {
        if !token.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("unexpected token after address (only a numeric score is allowed)");
        }
    }
    let (ip_text, prefix_text) = match address.split_once('/') {
        Some((ip_text, prefix_text)) => (ip_text, Some(prefix_text)),
        None => (address, None),
    };
    let ip: std::net::Ipv4Addr = ip_text
        .parse()
        .map_err(|_| "not an IPv4 address or CIDR block")?;
    let prefix: u8 = match prefix_text {
        Some(text) => parse_ip_list_prefix(text)?,
        None => 32,
    };
    let normalized = if prefix == 32 {
        ip.to_string()
    } else {
        format!("{ip}/{prefix}")
    };
    Ok((normalized, u32::from(ip), prefix))
}

/// Strict CIDR prefix: ASCII decimal digits only, no leading `+`, no leading
/// zeros (`/024`, `/+24`, `/032` are rejected), and the value must be 1..=32.
fn parse_ip_list_prefix(text: &str) -> Result<u8, &'static str> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err("CIDR prefix must be 1..=32");
    }
    let value: u8 = text.parse().map_err(|_| "CIDR prefix must be 1..=32")?;
    if !(1..=32).contains(&value) {
        return Err("CIDR prefix must be 1..=32");
    }
    Ok(value)
}

/// Format the first malformed-line diagnostic. The raw line is redacted
/// before truncation and debug escaping, so a long key, a key crossing the
/// 80-character boundary, or a key containing quotes/backslashes cannot leak
/// a prefix into the warning.
fn ip_list_first_error(
    source: &RuleSourceConfig,
    line_number: usize,
    line: &str,
    reason: &str,
) -> String {
    let redacted = redact_error_text(source, line);
    let snippet: String = redacted.chars().take(80).collect();
    format!("line {line_number}: {snippet:?}: {reason}")
}

/// Warning line for skipped malformed IP list lines. Redaction happens both
/// when the first error is formatted and here as defense in depth, so a key
/// in a malformed line never reaches the log. Kept pure so tests can assert
/// the exact text.
fn ip_list_warning(source: &RuleSourceConfig, skipped: usize, first_error: &str) -> String {
    format!(
        "{}: skipped {skipped} malformed IP list line(s); first: {}",
        source.name,
        redact_error_text(source, first_error)
    )
}

/// Minimal CSV field splitter: quoted fields may contain commas and `""`.
fn csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '"' if in_quotes => {
                if characters.peek() == Some(&'"') {
                    current.push('"');
                    characters.next();
                } else {
                    in_quotes = false;
                }
            }
            '"' => in_quotes = true,
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut current));
            }
            _ => current.push(character),
        }
    }
    fields.push(current);
    fields
}

/// `sha256:<hex>` style digest, without the prefix.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), SourceError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| SourceError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }
    let temporary = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&temporary, bytes).map_err(|source| SourceError::Io {
        path: temporary.display().to_string(),
        source,
    })?;
    std::fs::rename(&temporary, path).map_err(|source| SourceError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Source download or parsing failure.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// HTTP transport failure.
    #[error("{name}: download failed: {message}")]
    Http {
        /// Source name.
        name: String,
        /// Transport error.
        message: String,
    },
    /// Non-success HTTP status.
    #[error("{name}: HTTP {status}: {body}")]
    Status {
        /// Source name.
        name: String,
        /// HTTP status.
        status: u16,
        /// First bytes of the body, for the log.
        body: String,
    },
    /// Filesystem failure.
    #[error("{path}: {source}")]
    Io {
        /// Path.
        path: String,
        /// I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The server answered 304 but no cached payload exists.
    #[error("{name}: 304 Not Modified but no cached payload exists")]
    NotModifiedWithoutCache {
        /// Source name.
        name: String,
    },
    /// Payload larger than the configured safety limit.
    #[error("{name}: {bytes} bytes exceeds the {limit} byte limit")]
    TooLarge {
        /// Source name.
        name: String,
        /// Observed size.
        bytes: u64,
        /// Limit.
        limit: u64,
    },
    /// Archive member refused for security reasons.
    #[error("{name}: refusing archive member {member}: {message}")]
    UnsafeArchive {
        /// Source name.
        name: String,
        /// Member path.
        member: String,
        /// Reason.
        message: String,
    },
    /// Archive could not be read.
    #[error("{name}: invalid archive: {message}")]
    Archive {
        /// Source name.
        name: String,
        /// Decoder error.
        message: String,
    },
    /// Rule parsing failed.
    #[error("{name}: {message}")]
    Parse {
        /// Source name.
        name: String,
        /// Parser error.
        message: String,
    },
    /// Plain `http://` source URL without opting in.
    #[error("{name}: source URL is not https:// (set rules.allow_insecure_http for a test mirror)")]
    InsecureUrl {
        /// Source name.
        name: String,
    },
    /// Source URL query carries a credential-like parameter.
    #[error(
        "{name}: source URL query carries a credential-like parameter; move it to [[rules.sources]] auth_key"
    )]
    SecretQuery {
        /// Source name.
        name: String,
    },
    /// Source URL needs `{auth_key}` but no auth key is configured.
    #[error("{name}: {NEEDS_AUTH_KEY_MESSAGE}")]
    NeedsAuthKey {
        /// Source name.
        name: String,
    },
    /// Configured auth key is not usable as a URL path segment.
    #[error("{name}: auth_key is not valid for the {{auth_key}} URL placeholder")]
    InvalidAuthKey {
        /// Source name.
        name: String,
    },
    /// State file could not be encoded/decoded.
    #[error("source state: {0}")]
    State(String),
}

impl From<ParseError> for SourceError {
    fn from(err: ParseError) -> Self {
        SourceError::Parse {
            name: "rule".to_owned(),
            message: err.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn source(name: &str, format: RuleSourceFormat) -> RuleSourceConfig {
        RuleSourceConfig {
            name: name.to_owned(),
            url: format!("https://example.test/{name}"),
            auth_key: None,
            enabled: true,
            format,
        }
    }

    /// Build a tar.gz without letting `tar::Builder` sanitise the member
    /// names; the unsafe-member test needs the raw `../` and absolute forms a
    /// hostile server could send.
    fn tar_gz(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data, symlink) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(if *symlink {
                tar::EntryType::Symlink
            } else {
                tar::EntryType::Regular
            });
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            let name = path.as_bytes();
            assert!(name.len() < 100, "test member name too long");
            let bytes = header.as_mut_bytes();
            bytes[..100].fill(0);
            bytes[..name.len()].copy_from_slice(name);
            if *symlink {
                let target = b"/etc/passwd";
                bytes[157..257].fill(0);
                bytes[157..157 + target.len()].copy_from_slice(target);
            }
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&tar).unwrap();
        encoder.finish().unwrap()
    }

    /// Build a tar.gz with raw member-name bytes and an explicit entry type, so
    /// tests can cover non-UTF-8 names, hard links and FIFOs.
    fn tar_gz_raw(entries: &[(&[u8], tar::EntryType, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, kind, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            let name = *path;
            assert!(name.len() < 100, "test member name too long");
            let bytes = header.as_mut_bytes();
            bytes[..100].fill(0);
            bytes[..name.len()].copy_from_slice(name);
            if matches!(kind, tar::EntryType::Link | tar::EntryType::Symlink) {
                let target = b"/etc/passwd";
                bytes[157..257].fill(0);
                bytes[157..157 + target.len()].copy_from_slice(target);
            }
            header.set_cksum();
            builder.append(&header, *data).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&tar).unwrap();
        encoder.finish().unwrap()
    }

    use std::io::Write;

    #[test]
    fn conditional_headers_round_trip_through_the_state_file() {
        let dir = std::env::temp_dir().join(format!("sentinel-source-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload = PayloadState {
            sha256: sha256_hex(b"x"),
            etag: Some("\"abc\"".to_owned()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_owned()),
            fetched_at: Utc::now(),
            rules: 5,
            raw_file: "et-open.good.rules".to_owned(),
        };
        let state = SourceState {
            name: "et/open".to_owned(),
            url: "https://example.test/a".to_owned(),
            format: Some("rules".to_owned()),
            last_good: Some(payload.clone()),
            last_download: Some(payload),
        };
        save_state(&dir, &state).unwrap();
        let loaded = load_state(&dir, "et/open", false).unwrap().unwrap();
        assert_eq!(loaded, state);
        assert_eq!(loaded.format.as_deref(), Some("rules"));
        assert_eq!(loaded.conditional().etag.as_deref(), Some("\"abc\""));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_state_without_format_deserializes_and_matches_the_current_format() {
        let legacy = serde_json::json!({
            "name": "feed",
            "url": "https://example.test/feed.rules",
            "last_good": {
                "sha256": "abc",
                "etag": "\"old\"",
                "last_modified": null,
                "fetched_at": "2026-01-01T00:00:00Z",
                "rules": 1,
                "raw_file": "feed.good.rules"
            }
        });
        let state: SourceState = serde_json::from_value(legacy).unwrap();
        assert_eq!(state.format, None);
        assert!(state.matches_format(RuleSourceFormat::Rules));
        assert_eq!(
            serde_json::to_value(&state).unwrap().get("format"),
            None,
            "missing format stays omitted when serialized"
        );

        let mut tracked = state;
        tracked.format = Some("ip-list".to_owned());
        assert!(tracked.matches_format(RuleSourceFormat::IpList));
        assert!(!tracked.matches_format(RuleSourceFormat::Rules));
    }

    #[tokio::test]
    async fn upstream_etag_and_last_modified_never_store_the_auth_key() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-source-header-redaction-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = "https://example.test/exports/{auth_key}/feed.rules".to_owned();
        source.auth_key = Some("secret-key".to_owned());
        let fetcher = FakeFetcher::from_response(FetchResponse {
            status: 200,
            etag: Some("\"etag-secret-key\"".to_owned()),
            last_modified: Some("Wed, 21 Oct 2015 secret-key GMT".to_owned()),
            body: b"alert ip any any -> any any (sid:1; rev:1;)\n".to_vec(),
        });
        let fetch = obtain(&fetcher, &source, &dir, false, false).await.unwrap();
        assert_eq!(fetch.payload.etag.as_deref(), Some("\"etag-***\""));
        assert_eq!(
            fetch.payload.last_modified.as_deref(),
            Some("Wed, 21 Oct 2015 *** GMT")
        );
        assert_eq!(
            fetch.state.last_download.as_ref().unwrap().etag.as_deref(),
            Some("\"etag-***\"")
        );
        commit_download(&dir, &fetch).unwrap();
        commit_good(&dir, &source, &fetch).unwrap();
        let state_text = std::fs::read_to_string(dir.join("feed.json")).unwrap();
        assert!(!state_text.contains("secret-key"), "{state_text}");
        assert!(state_text.contains("***"), "{state_text}");

        // A legacy state file that still carries the key is sanitized in
        // memory before a conditional request is built.
        let legacy = serde_json::json!({
            "name": "feed",
            "url": "https://example.test/exports/{auth_key}/feed.rules",
            "last_good": {
                "sha256": "abc",
                "etag": "\"etag-secret-key\"",
                "last_modified": "Wed, 21 Oct 2015 secret-key GMT",
                "fetched_at": "2026-01-01T00:00:00Z",
                "rules": 1,
                "raw_file": "feed.good.rules"
            }
        });
        std::fs::write(dir.join("feed.json"), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let not_modified = FakeFetcher::not_modified();
        let fetch = obtain(&not_modified, &source, &dir, false, false)
            .await
            .unwrap();
        assert!(fetch.not_modified);
        let conditional = not_modified
            .seen_conditional
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        assert_eq!(conditional.etag.as_deref(), Some("\"etag-***\""));
        assert_eq!(
            conditional.last_modified.as_deref(),
            Some("Wed, 21 Oct 2015 *** GMT")
        );
        let state_text = std::fs::read_to_string(dir.join("feed.json")).unwrap();
        assert!(!state_text.contains("secret-key"), "{state_text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_old_flat_state_file_is_treated_as_no_cache() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-source-old-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The format written before last_good/last_download were split.
        let old = serde_json::json!({
            "name": "feed",
            "url": "https://example.test/feed.rules",
            "sha256": "abc",
            "etag": "\"old\"",
            "last_modified": null,
            "fetched_at": "2026-01-01T00:00:00Z",
            "rules": 7,
            "raw_file": "feed.rules"
        });
        std::fs::write(dir.join("feed.json"), serde_json::to_vec(&old).unwrap()).unwrap();
        let state = load_state(&dir, "feed", false).unwrap().expect("old state");
        assert!(state.last_good.is_none());
        assert!(state.last_download.is_none());
        assert!(!dir.join("feed.json.bad").exists());

        // A file that cannot be parsed at all is degraded to "no cache" and
        // kept aside for diagnosis.
        std::fs::write(dir.join("feed.json"), b"{not json").unwrap();
        assert!(load_state(&dir, "feed", false).unwrap().is_none());
        assert!(dir.join("feed.json.bad").exists());
        assert!(!dir.join("feed.json").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_only_state_loading_does_not_rename_a_corrupt_file() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-source-readonly-state-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("feed.json"), b"{not json").unwrap();

        assert!(load_state(&dir, "feed", true).unwrap().is_none());
        assert!(dir.join("feed.json").exists());
        assert!(!dir.join("feed.json.bad").exists());

        assert!(load_state(&dir, "feed", false).unwrap().is_none());
        assert!(!dir.join("feed.json").exists());
        assert!(dir.join("feed.json.bad").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_url_query_with_a_key_is_rejected_at_runtime() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-source-secret-query-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = "https://example.test/feed.rules?auth_key=secret".to_owned();
        let fetcher = FakeFetcher::ok(b"", "x");
        let error = obtain(&fetcher, &source, &dir, false, false)
            .await
            .unwrap_err();
        assert!(matches!(error, SourceError::SecretQuery { .. }), "{error}");
        assert!(error.to_string().contains("auth_key"), "{error}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn redirects_keep_the_key_only_on_the_original_origin() {
        let origin = reqwest::Url::parse("https://feeds.example.test/a").unwrap();
        // Same-origin https redirect keeps `Auth-Key`.
        assert!(same_origin(
            &origin,
            &reqwest::Url::parse("https://feeds.example.test/b").unwrap()
        ));
        // Cross-origin https redirect strips it.
        assert!(!same_origin(
            &origin,
            &reqwest::Url::parse("https://evil.example.test/a").unwrap()
        ));
        assert!(!same_origin(
            &origin,
            &reqwest::Url::parse("http://feeds.example.test/a").unwrap()
        ));
        assert!(!same_origin(
            &origin,
            &reqwest::Url::parse("https://feeds.example.test:8443/a").unwrap()
        ));
    }

    #[test]
    fn https_redirects_keep_the_auth_header_only_on_the_same_origin() {
        let origin = reqwest::Url::parse("https://feeds.example.test/a").unwrap();
        let auth = Some(reqwest::header::HeaderValue::from_static("secret-key"));
        assert_eq!(
            redirect_auth(
                &origin,
                &reqwest::Url::parse("https://feeds.example.test/b").unwrap(),
                &auth
            )
            .and_then(|value| value.to_str().ok()),
            Some("secret-key")
        );
        assert_eq!(
            redirect_auth(
                &origin,
                &reqwest::Url::parse("https://evil.example.test/b").unwrap(),
                &auth
            )
            .and_then(|value| value.to_str().ok()),
            None
        );
        assert!(
            redirect_auth(
                &origin,
                &reqwest::Url::parse("https://feeds.example.test/b").unwrap(),
                &None
            )
            .is_none()
        );
    }

    #[test]
    fn redirect_target_scheme_and_private_addresses_are_refused() {
        let https_to_http = reqwest::Url::parse("http://feeds.example.test/a").unwrap();
        assert!(validate_redirect_target(&https_to_http, false).is_err());
        assert!(validate_redirect_target(&https_to_http, true).is_ok());

        let private = reqwest::Url::parse("https://192.168.1.10/feed").unwrap();
        assert!(validate_redirect_target(&private, true).is_err());
        let loopback = reqwest::Url::parse("https://127.0.0.1:8080/feed").unwrap();
        assert!(validate_redirect_target(&loopback, false).is_err());
        let v6_loopback = reqwest::Url::parse("https://[::1]/feed").unwrap();
        assert!(validate_redirect_target(&v6_loopback, false).is_err());

        let public = reqwest::Url::parse("https://feeds.example.test/a").unwrap();
        assert!(validate_redirect_target(&public, false).is_ok());

        for blocked in [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_blocked_ip(ip), "{blocked} should be blocked");
        }
        for allowed in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_blocked_ip(ip), "{allowed} should be allowed");
        }
    }

    #[tokio::test]
    async fn redirect_host_resolution_rejects_loopback_names() {
        let url = reqwest::Url::parse("https://localhost/feed").unwrap();
        assert!(check_redirect_host(&url).await.is_err());
        let url = reqwest::Url::parse("https://127.0.0.1/feed").unwrap();
        assert!(check_redirect_host(&url).await.is_err());
    }

    #[test]
    fn http_error_bodies_are_short_and_redact_url_queries() {
        let body = format!(
            "failed https://example.test/feed?auth-key=SECRET {}",
            "x".repeat(300)
        );
        let sanitized = sanitize_error_body(body.as_bytes(), None);
        assert!(sanitized.len() <= 201, "too long: {}", sanitized.len());
        assert!(!sanitized.contains("SECRET"), "{sanitized}");
        assert!(
            sanitized.contains("https://example.test/feed"),
            "{sanitized}"
        );
    }

    #[test]
    fn error_body_redacts_long_and_spaced_keys_before_truncating() {
        // A key longer than the 200-character output cap at the start of the
        // body: truncating first would leak its prefix.
        let long_key = format!("key-{}", "A".repeat(400));
        let body = format!("{long_key} trailing error");
        let sanitized = sanitize_error_body(body.as_bytes(), Some(&long_key));
        assert!(!sanitized.contains("AAAA"), "{sanitized}");
        assert!(!sanitized.contains("key-AA"), "{sanitized}");
        assert!(sanitized.starts_with("***"), "{sanitized}");
        assert!(sanitized.contains("trailing error"), "{sanitized}");
        assert!(sanitized.chars().count() <= 200);

        // A key with consecutive spaces must be replaced before whitespace
        // normalisation splits it into tokens.
        let spaced_key = "key   with   spaces";
        let body = format!("denied for {spaced_key} at https://example.test/feed");
        let sanitized = sanitize_error_body(body.as_bytes(), Some(spaced_key));
        assert!(!sanitized.contains("with   spaces"), "{sanitized}");
        assert!(!sanitized.contains("with spaces"), "{sanitized}");
        assert!(!sanitized.contains("key with"), "{sanitized}");
        assert!(sanitized.contains("***"), "{sanitized}");
        assert!(
            sanitized.contains("https://example.test/feed"),
            "{sanitized}"
        );

        // A key longer than 200 chars appearing inside a URL path is redacted
        // before URL cleaning and truncation.
        let url = format!("https://example.test/{long_key}/feed.rules?token=leak");
        let sanitized = sanitize_error_body(url.as_bytes(), Some(&long_key));
        assert!(!sanitized.contains("AAAA"), "{sanitized}");
        assert!(
            sanitized.contains("https://example.test/***/feed.rules"),
            "{sanitized}"
        );
        assert!(!sanitized.contains("token"), "{sanitized}");
    }

    #[test]
    fn malformed_line_warnings_redact_keys_in_member_names_and_errors() {
        let mut source = source("feed", RuleSourceFormat::TarGz);
        source.url = "https://example.test/exports/{auth_key}/feed.tar.gz".to_owned();
        source.auth_key = Some("secret-key".to_owned());
        let warning = malformed_lines_warning(
            &source,
            Some("feed:rules/secret-key.rules"),
            2,
            "line 3 mentions secret-key",
        );
        assert!(!warning.contains("secret-key"), "{warning}");
        assert!(warning.contains("rules/***.rules"), "{warning}");
        assert!(warning.contains("***"), "{warning}");

        // The real parse path succeeds and keeps valid lines even when a
        // member name contains the key and has malformed lines.
        let archive = tar_gz(&[
            ("rules/secret-key.rules", b"not a rule secret-key\n", false),
            (
                "rules/ok.rules",
                b"alert ip any any -> any any (sid:1; rev:1;)\n",
                false,
            ),
        ]);
        let rules = parse_payload(&source, &archive).unwrap();
        assert_eq!(rules.len(), 1);
    }

    #[test]
    fn plain_rules_are_parsed() {
        let rules = parse_payload(
            &source("feed", RuleSourceFormat::Rules),
            b"alert ip any any -> any any (sid:1; rev:1;)\n",
        )
        .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].source, "feed");
    }

    #[test]
    fn archives_only_load_rules_members() {
        let parsed = parse_payload_with_aux(
            &source("feed", RuleSourceFormat::TarGz),
            &tar_gz(&[
                (
                    "rules/a.rules",
                    b"alert ip any any -> any any (sid:1;)\n",
                    false,
                ),
                (
                    "rules/classification.config",
                    b"config classification: x",
                    false,
                ),
                (
                    "rules/b.rules",
                    b"alert ip any any -> any any (sid:2;)\n",
                    false,
                ),
            ]),
        )
        .unwrap();
        assert_eq!(parsed.rules.len(), 2);
        assert_eq!(parsed.rules[0].sid, 1);
        assert_eq!(parsed.rules[1].sid, 2);
        assert!(parsed.aux_files.is_empty());
    }

    #[test]
    fn archives_extract_auxiliary_data_files_with_relative_paths() {
        let parsed = parse_payload_with_aux(
            &source("feed", RuleSourceFormat::TarGz),
            &tar_gz(&[
                (
                    "rules/mirage.rules",
                    b"alert dns any any -> any any (dns.query; dataset:isset,uas; sid:1;)\n",
                    false,
                ),
                ("rules/datasets/uas.lst", b"Example-Server/1.0\n", false),
                (
                    "rules/pawpatrules_x.lst",
                    b"TYPE string\nbase64:Zm9v\n",
                    false,
                ),
                ("datasets/ipfire.txt", b"198.51.100.0/24\n", false),
                ("rules/notes.txt", b"plain data\r\n", false),
                (
                    "rules/rules/nested.lst",
                    b"only one leading rules/ is stripped\n",
                    false,
                ),
                ("rules/classification.config", b"ignore me", false),
                ("rules/readme.md", b"# ignored", false),
            ]),
        )
        .unwrap();
        assert_eq!(parsed.rules.len(), 1);
        let paths: Vec<&str> = parsed
            .aux_files
            .iter()
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                "datasets/uas.lst",
                "pawpatrules_x.lst",
                "datasets/ipfire.txt",
                "notes.txt",
                "rules/nested.lst"
            ]
        );
        assert_eq!(parsed.aux_files[0].bytes, b"Example-Server/1.0\n");
        assert_eq!(parsed.aux_files[2].bytes, b"198.51.100.0/24\n");
        // `.txt` bytes are preserved verbatim (CRLF included, no base64 check).
        assert_eq!(parsed.aux_files[3].bytes, b"plain data\r\n");
        assert_eq!(
            parsed.aux_files[4].bytes,
            b"only one leading rules/ is stripped\n"
        );
    }

    #[test]
    fn archive_rules_prefix_strips_one_layer_and_ignores_empty_rules_dir() {
        let archive = tar_gz_raw(&[
            (b"rules/", tar::EntryType::Directory, b""),
            (
                b"rules/rules/only.lst",
                tar::EntryType::Regular,
                b"kept as rules/only.lst\n",
            ),
        ]);
        let parsed =
            parse_payload_with_aux(&source("prefix", RuleSourceFormat::TarGz), &archive).unwrap();
        assert!(parsed.rules.is_empty());
        assert_eq!(parsed.aux_files.len(), 1);
        assert_eq!(parsed.aux_files[0].path, "rules/only.lst");
        assert_eq!(parsed.aux_files[0].bytes, b"kept as rules/only.lst\n");
    }

    #[test]
    fn unsafe_or_oversized_auxiliary_members_are_refused() {
        for (name, entries) in [
            (
                "aux-traversal",
                vec![("rules/../evil.lst", b"evil" as &[u8], false)],
            ),
            (
                "aux-parent-traversal",
                vec![("rules/datasets/../manifest.json", b"evil" as &[u8], false)],
            ),
            (
                "aux-absolute",
                vec![("/etc/evil.lst", b"evil" as &[u8], false)],
            ),
            (
                "aux-symlink",
                vec![("rules/datasets/evil.lst", b"" as &[u8], true)],
            ),
            (
                "aux-hardlink",
                vec![("rules/datasets/evil.lst", b"" as &[u8], false)],
            ),
            (
                "aux-nested-reserved",
                vec![("rules/manifest.json/x.lst", b"evil" as &[u8], false)],
            ),
            (
                "aux-staging-reserved",
                vec![("rules/candidate.rules/x.lst", b"evil" as &[u8], false)],
            ),
            (
                "aux-control-char",
                vec![("rules/bad\nname.lst", b"evil" as &[u8], false)],
            ),
            (
                "aux-parent-child",
                vec![
                    ("rules/a.lst", b"a" as &[u8], false),
                    ("rules/a.lst/x.lst", b"x" as &[u8], false),
                ],
            ),
        ] {
            let payload = if name == "aux-hardlink" {
                tar_gz_raw(&[
                    (b"rules/a.lst", tar::EntryType::Regular, b"a"),
                    (b"rules/datasets/evil.lst", tar::EntryType::Link, b""),
                ])
            } else {
                tar_gz(&entries)
            };
            let error = parse_payload_with_aux(&source(name, RuleSourceFormat::TarGz), &payload)
                .unwrap_err();
            assert!(
                matches!(error, SourceError::UnsafeArchive { .. }),
                "{name}: {error}"
            );
        }

        // Hard link and FIFO members are not regular files.
        for kind in [tar::EntryType::Fifo, tar::EntryType::Link] {
            let payload = tar_gz_raw(&[(b"rules/datasets/evil.lst", kind, b"")]);
            let error =
                parse_payload_with_aux(&source("aux-special", RuleSourceFormat::TarGz), &payload)
                    .unwrap_err();
            assert!(
                matches!(error, SourceError::UnsafeArchive { .. }),
                "{kind:?}: {error}"
            );
        }

        // Non-UTF-8 path components are rejected instead of being collapsed by
        // to_string_lossy.
        let non_utf8 = tar_gz_raw(&[(b"rules/\xff/evil.lst", tar::EntryType::Regular, b"evil")]);
        let error =
            parse_payload_with_aux(&source("aux-non-utf8", RuleSourceFormat::TarGz), &non_utf8)
                .unwrap_err();
        assert!(
            matches!(error, SourceError::UnsafeArchive { .. }),
            "{error}"
        );

        let payload = tar_gz_headers(&[("rules/datasets/big.lst", MAX_RULE_FILE_BYTES + 1)]);
        let error = parse_payload_with_aux(&source("big-aux", RuleSourceFormat::TarGz), &payload)
            .unwrap_err();
        assert!(matches!(error, SourceError::TooLarge { .. }), "{error}");
    }

    #[test]
    fn duplicate_auxiliary_paths_in_one_archive_keep_the_first_and_record_it() {
        let archive = tar_gz(&[
            ("rules/datasets/dup.lst", b"first\n", false),
            ("rules/datasets/dup.lst", b"second\n", false),
            ("rules/datasets/same.txt", b"same\n", false),
            ("rules/datasets/same.txt", b"same\n", false),
        ]);
        let parsed =
            parse_payload_with_aux(&source("dup", RuleSourceFormat::TarGz), &archive).unwrap();
        assert!(parsed.rules.is_empty());
        assert_eq!(parsed.aux_files.len(), 2);
        assert_eq!(parsed.aux_files[0].path, "datasets/dup.lst");
        assert_eq!(parsed.aux_files[0].bytes, b"first\n");
        assert_eq!(parsed.aux_files[1].path, "datasets/same.txt");
        assert_eq!(parsed.aux_files[1].bytes, b"same\n");
        assert_eq!(parsed.aux_duplicates, 2);
        assert_eq!(parsed.aux_warnings.len(), 1);
        assert!(
            parsed.aux_warnings[0].contains("datasets/dup.lst"),
            "{:?}",
            parsed.aux_warnings
        );
        assert!(
            parsed.aux_warnings[0].contains("keeping the first copy"),
            "{:?}",
            parsed.aux_warnings
        );
    }

    #[test]
    fn auxiliary_total_size_is_capped() {
        let archive = tar_gz(&[("rules/datasets/a.lst", b"12345", false)]);
        let error = parse_archive_with_limits(
            &source("aux-total", RuleSourceFormat::TarGz),
            &archive,
            1_000_000,
            MAX_ARCHIVE_ENTRIES,
            4,
        )
        .unwrap_err();
        match error {
            SourceError::TooLarge { bytes, limit, .. } => {
                assert_eq!(bytes, 5);
                assert_eq!(limit, 4);
            }
            other => panic!("expected TooLarge, got {other}"),
        }
    }

    #[test]
    fn cross_source_auxiliary_conflicts_keep_the_first_source() {
        let first = vec![
            AuxFile {
                path: "datasets/shared.lst".to_owned(),
                bytes: b"first".to_vec(),
            },
            AuxFile {
                path: "datasets/same.lst".to_owned(),
                bytes: b"same".to_vec(),
            },
        ];
        let second = vec![
            AuxFile {
                path: "datasets/same.lst".to_owned(),
                bytes: b"same".to_vec(),
            },
            AuxFile {
                path: "datasets/shared.lst".to_owned(),
                bytes: b"second".to_vec(),
            },
            AuxFile {
                path: "other.txt".to_owned(),
                bytes: b"other".to_vec(),
            },
        ];
        let (files, report) = aggregate_aux_files([
            ("first-source", first.as_slice()),
            ("second-source", second.as_slice()),
        ]);
        assert_eq!(report.kept, 3);
        assert_eq!(report.duplicates, 1);
        assert_eq!(report.conflicts, 1);
        assert_eq!(report.warnings.len(), 1);
        assert!(
            report.warnings[0].contains("datasets/shared.lst"),
            "{:?}",
            report.warnings
        );
        assert!(
            report.warnings[0].contains("first-source"),
            "{:?}",
            report.warnings
        );
        assert!(
            report.warnings[0].contains("second-source"),
            "{:?}",
            report.warnings
        );
        let shared = files
            .iter()
            .find(|file| file.path == "datasets/shared.lst")
            .unwrap();
        assert_eq!(shared.bytes, b"first");
        assert_eq!(files.len(), 3);
        assert_eq!(report.total_bytes, 5 + 4 + 5);
        assert!(report.limit_exceeded.is_none());
    }

    #[test]
    fn aggregate_auxiliary_parent_child_conflicts_and_size_limit() {
        let first = vec![
            AuxFile {
                path: "a.lst".to_owned(),
                bytes: b"a".to_vec(),
            },
            AuxFile {
                path: "parent/child.lst".to_owned(),
                bytes: b"c".to_vec(),
            },
        ];
        let second = vec![
            AuxFile {
                path: "a.lst/x.lst".to_owned(),
                bytes: b"x".to_vec(),
            },
            AuxFile {
                path: "parent/child.lst/deeper.txt".to_owned(),
                bytes: b"d".to_vec(),
            },
            AuxFile {
                path: "parent.lst".to_owned(),
                bytes: b"p".to_vec(),
            },
        ];
        let (files, report) = aggregate_aux_files([
            ("first-source", first.as_slice()),
            ("second-source", second.as_slice()),
        ]);
        assert_eq!(report.conflicts, 2, "{report:?}");
        assert_eq!(report.kept, 3);
        assert_eq!(
            files
                .iter()
                .map(|file| file.path.as_str())
                .collect::<Vec<_>>(),
            vec!["a.lst", "parent/child.lst", "parent.lst"]
        );
        assert!(report.limit_exceeded.is_none());

        // The aggregate cap is configurable internally for testing; exceeding
        // it reports the limit and stops keeping further files.
        let small = vec![
            AuxFile {
                path: "one.lst".to_owned(),
                bytes: b"1234".to_vec(),
            },
            AuxFile {
                path: "two.lst".to_owned(),
                bytes: b"5678".to_vec(),
            },
        ];
        let (files, report) = aggregate_aux_files_limited([("source", small.as_slice())], 6);
        assert_eq!(files.len(), 1);
        assert_eq!(report.kept, 1);
        // `total_bytes` counts only kept files; the rejected file is reported
        // in `limit_exceeded`.
        assert_eq!(report.total_bytes, 4);
        assert_eq!(report.limit_exceeded, Some((8, 6)));
    }

    #[test]
    fn archive_members_with_invalid_utf8_keep_their_valid_lines() {
        let archive = tar_gz(&[(
            "rules/mixed.rules",
            b"alert ip any any -> any any (sid:1; rev:1;)\n\xff\xfe bad bytes\nalert ip any any -> any any (sid:2; rev:1;)\n",
            false,
        )]);
        let rules = parse_payload(&source("et/open", RuleSourceFormat::TarGz), &archive).unwrap();
        assert_eq!(
            rules.iter().map(|rule| rule.sid).collect::<Vec<_>>(),
            vec![1, 2]
        );

        // A single member that exceeds the 64 MiB read cap is still refused
        // without buffering the whole declared size. Use the bounded read path
        // with a small archive-level cap to assert the stream is stopped.
        let small = tar_gz(&[("rules/big.rules", b"\xffshort\n", false)]);
        let error = parse_archive_limited(
            &source("et/open", RuleSourceFormat::TarGz),
            &small,
            400,
            MAX_ARCHIVE_ENTRIES,
        )
        .unwrap_err();
        assert!(matches!(error, SourceError::TooLarge { .. }), "{error}");
    }

    #[test]
    fn malformed_lines_are_skipped_without_dropping_valid_rules() {
        let payload = concat!(
            "# mixed feed\r\n",
            "\r\n",
            "alert dns any any -> any any (msg:\"IDN host\"; dns.query; content:\"例子.测试\"; sid:300000001; rev:1;)\r\n",
            "alert ip any any -> any any (msg:\"missing sid\";)\r\n",
            "alert http any any => any any (sid:300000002; rev:1;)\r\n",
            "alert http any any -> 例子.测试 any (sid:300000004; rev:1;)\r\n",
            "alert http any any -> any any (msg:\"hex\"; http.uri; content:\"|47 45 54|\"; sid:300000003; rev:1;)\r\n",
        );
        let rules = parse_payload(
            &source("abuse.ch/threatfox", RuleSourceFormat::Rules),
            payload.as_bytes(),
        )
        .unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].sid, 300000001);
        assert_eq!(rules[0].msg.as_deref(), Some("IDN host"));
        assert_eq!(rules[1].sid, 300000003);
        assert_eq!(rules[1].source, "abuse.ch/threatfox");

        // An archive skips malformed lines in the same way.
        let archive = tar_gz(&[(
            "rules/a.rules",
            b"alert ip any any -> any any (sid:1;)\nnot a rule\n",
            false,
        )]);
        let rules = parse_payload(&source("et/open", RuleSourceFormat::TarGz), &archive).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].sid, 1);

        // No valid rule and an empty payload still produce an empty set; the
        // update pipeline records that as a failed source.
        let only_bad = b"alert ip any any -> any any (msg:\"missing sid\";)\nnot a rule\n";
        let rules = parse_payload(
            &source("abuse.ch/threatfox", RuleSourceFormat::Rules),
            only_bad,
        )
        .unwrap();
        assert!(rules.is_empty());
        let empty =
            parse_payload(&source("abuse.ch/threatfox", RuleSourceFormat::Rules), b"").unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn multi_megabyte_rule_file_parses_in_a_regression_test() {
        const RULES: u32 = 20_000;
        let mut text = String::with_capacity(3 * 1024 * 1024);
        for index in 0..RULES {
            let sid = 300_000_000 + index;
            let (protocol, options) = match index % 4 {
                0 => (
                    "http",
                    format!(
                        "flow:established,to_server; content:\"GET\"; http_method; \
                         sid:{sid}; rev:1; metadata: former_category POLICY, created_at 2020_01_01;"
                    ),
                ),
                1 => (
                    "tls",
                    format!(
                        "flow:established,to_server; tls.sni; content:\"example.test\"; \
                         sid:{sid}; rev:1;"
                    ),
                ),
                2 => (
                    "dns",
                    format!("dns.query; content:\"|01 00 00 01|\"; sid:{sid}; rev:1;"),
                ),
                _ => (
                    "ip",
                    format!("msg:\"synthetic IP block\"; sid:{sid}; rev:1;"),
                ),
            };
            text.push_str(&format!(
                "alert {protocol} any any -> any any (msg:\"synthetic rule {index}\"; {options})\n"
            ));
        }
        let size = text.len();
        assert!(
            (2 * 1024 * 1024..=5 * 1024 * 1024).contains(&size),
            "size {size} should be 2-5 MB"
        );
        let rules = parse_payload(
            &source("abuse.ch/urlhaus", RuleSourceFormat::Rules),
            text.as_bytes(),
        )
        .unwrap();
        assert_eq!(rules.len(), RULES as usize);
        assert_eq!(rules.last().unwrap().sid, 300_000_000 + RULES - 1);
    }

    #[test]
    #[ignore = "slow: generates and parses ~60 MB of synthetic rules"]
    fn sixty_megabyte_synthetic_ruleset_smoke() {
        const BYTES: usize = 60 * 1024 * 1024;
        let mut text = String::with_capacity(BYTES + 4096);
        let mut index: u32 = 0;
        while text.len() < BYTES {
            let sid = 300_000_000 + index;
            match index % 4 {
                0 => text.push_str(&format!(
                    "alert http any any -> any any (msg:\"synthetic HTTP rule {index}\"; \
                     flow:established,to_server; content:\"GET\"; http_method; \
                     classtype:policy-violation; sid:{sid}; rev:1; \
                     metadata: former_category POLICY, created_at 2020_01_01;)\n"
                )),
                1 => text.push_str(&format!(
                    "alert tls any any -> any any (msg:\"synthetic TLS rule {index}\"; \
                     flow:established,to_server; tls.sni; content:\"example.test\"; \
                     sid:{sid}; rev:1;)\n"
                )),
                2 => text.push_str(&format!(
                    "alert dns any any -> any any (msg:\"synthetic DNS rule {index}\"; \
                     dns.query; content:\"|01 00 00 01|\"; sid:{sid}; rev:1;)\n"
                )),
                _ => text.push_str(&format!(
                    "alert ip any any -> any any (msg:\"synthetic IP rule {index}\"; \
                     iprep:dst,1,1,1; sid:{sid}; rev:1;)\n"
                )),
            }
            index += 1;
        }
        let rules = parse_payload(
            &source("abuse.ch/urlhaus", RuleSourceFormat::Rules),
            text.as_bytes(),
        )
        .unwrap();
        assert_eq!(rules.len(), index as usize);
        assert!(rules.len() > 200_000);
    }

    #[test]
    fn source_size_limits_allow_expected_abuse_ch_exports() {
        const THREATFOX_MAX_REPORTED: u64 = 38 * 1024 * 1024;
        const URLHAUS_MAX_REPORTED: u64 = 60 * 1024 * 1024;
        // 206 MiB export observed on 2026-12-31.
        const URLHAUS_OBSERVED: u64 = 206 * 1024 * 1024;
        const {
            assert!(MAX_SOURCE_BYTES == 256 * 1024 * 1024);
            assert!(THREATFOX_MAX_REPORTED < MAX_SOURCE_BYTES);
            assert!(URLHAUS_MAX_REPORTED < MAX_SOURCE_BYTES);
            assert!(URLHAUS_OBSERVED < MAX_SOURCE_BYTES);
            assert!(MAX_SOURCE_BYTES - URLHAUS_OBSERVED == 50 * 1024 * 1024);
        }
        // Slow but progressing downloads are no longer killed by a total
        // timeout; stalled connections are bounded by the idle read timeout.
        assert!(CONNECT_TIMEOUT <= Duration::from_secs(60));
        assert!(READ_TIMEOUT >= Duration::from_secs(120));
        assert!(READ_TIMEOUT <= Duration::from_secs(300));
        assert_eq!(FETCH_RETRY_DELAYS.len(), 3);
    }

    #[test]
    fn traversal_absolute_paths_and_symlinks_are_refused() {
        for (name, entries) in [
            (
                "traversal",
                vec![(
                    "../evil.rules",
                    b"alert ip any any -> any any (sid:1;)\n" as &[u8],
                    false,
                )],
            ),
            (
                "absolute",
                vec![(
                    "/etc/evil.rules",
                    b"alert ip any any -> any any (sid:1;)\n" as &[u8],
                    false,
                )],
            ),
            ("symlink", vec![("rules/evil.rules", b"" as &[u8], true)]),
        ] {
            let error = parse_payload(&source(name, RuleSourceFormat::TarGz), &tar_gz(&entries))
                .unwrap_err();
            assert!(
                matches!(error, SourceError::UnsafeArchive { .. }),
                "{name}: {error}"
            );
        }
    }

    #[test]
    fn oversized_members_are_refused() {
        let big = vec![b'#'; (MAX_RULE_FILE_BYTES + 1) as usize];
        let mut builder = tar::Builder::new(Vec::new());
        // A sparse header claims a larger size than the data it carries; the
        // size check runs before reading.
        let mut header = tar::Header::new_gnu();
        header.set_size(big.len() as u64 + 1);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "rules/big.rules", big.as_slice())
            .unwrap();
        let tar = builder.into_inner().unwrap();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&tar).unwrap();
        let payload = encoder.finish().unwrap();
        let error = parse_payload(&source("big", RuleSourceFormat::TarGz), &payload).unwrap_err();
        assert!(matches!(error, SourceError::TooLarge { .. }), "{error}");
    }

    /// Build a tar.gz from raw 512-byte headers with no member data; used to
    /// verify that a hostile declared size is refused before skipping it.
    fn tar_gz_headers(entries: &[(&str, u64)]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (path, size) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(*size);
            header.set_mode(0o644);
            let name = path.as_bytes();
            assert!(name.len() < 100);
            let bytes = header.as_mut_bytes();
            bytes[..100].fill(0);
            bytes[..name.len()].copy_from_slice(name);
            header.set_cksum();
            tar.extend_from_slice(header.as_bytes());
        }
        tar.extend_from_slice(&[0u8; 1024]);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&tar).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn an_oversized_non_rules_member_is_refused_before_skipping() {
        let payload = tar_gz_headers(&[("rules/classification.config", MAX_RULE_FILE_BYTES + 1)]);
        let error =
            parse_payload(&source("big-config", RuleSourceFormat::TarGz), &payload).unwrap_err();
        assert!(matches!(error, SourceError::TooLarge { .. }), "{error}");
    }

    #[test]
    fn cumulative_non_rules_members_are_capped() {
        // One non-.rules member whose declared size crosses the total cap:
        // refused from the header, before its data would be skipped.
        let payload = tar_gz_headers(&[("rules/a.config", 601)]);
        let error = parse_archive_limited(
            &source("cumulative", RuleSourceFormat::TarGz),
            &payload,
            600,
            MAX_ARCHIVE_ENTRIES,
        )
        .unwrap_err();
        assert!(matches!(error, SourceError::TooLarge { .. }), "{error}");
    }

    #[test]
    fn too_many_members_are_refused() {
        let mut builder = tar::Builder::new(Vec::new());
        for index in 0..=MAX_ARCHIVE_ENTRIES {
            builder
                .append_data(
                    &mut tar::Header::new_gnu(),
                    format!("rules/f{index}.cfg"),
                    b"".as_slice(),
                )
                .unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&tar).unwrap();
        let payload = encoder.finish().unwrap();
        let error = parse_payload(&source("many", RuleSourceFormat::TarGz), &payload).unwrap_err();
        assert!(matches!(error, SourceError::Archive { .. }), "{error}");
    }

    #[test]
    fn a_gzip_stream_that_expands_past_the_limit_is_refused() {
        // Valid archive with one empty non-.rules member; the gzip stream's
        // trailing bytes alone take it past the small test limit.
        let payload = tar_gz(&[("rules/empty.config", b"", false)]);
        let error = parse_archive_limited(
            &source("bomb", RuleSourceFormat::TarGz),
            &payload,
            600,
            MAX_ARCHIVE_ENTRIES,
        )
        .unwrap_err();
        assert!(matches!(error, SourceError::TooLarge { .. }), "{error}");
    }

    struct FakeFetcher {
        response: std::sync::Mutex<Option<FetchResponse>>,
        seen_conditional: std::sync::Mutex<Option<ConditionalHeaders>>,
        seen_url: std::sync::Mutex<Option<String>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl FakeFetcher {
        fn from_response(response: FetchResponse) -> Self {
            Self {
                response: std::sync::Mutex::new(Some(response)),
                seen_conditional: std::sync::Mutex::new(None),
                seen_url: std::sync::Mutex::new(None),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn ok(body: &[u8], etag: &str) -> Self {
            Self::from_response(FetchResponse {
                status: 200,
                etag: Some(etag.to_owned()),
                last_modified: None,
                body: body.to_vec(),
            })
        }

        fn status(status: u16, body: &[u8]) -> Self {
            Self::from_response(FetchResponse {
                status,
                etag: None,
                last_modified: None,
                body: body.to_vec(),
            })
        }

        fn not_modified() -> Self {
            Self::from_response(FetchResponse {
                status: 304,
                etag: None,
                last_modified: None,
                body: Vec::new(),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Fetcher for FakeFetcher {
        fn fetch<'a>(
            &'a self,
            source: &'a RuleSourceConfig,
            conditional: &'a ConditionalHeaders,
        ) -> FetchFuture<'a> {
            Box::pin(async move {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                *self.seen_conditional.lock().unwrap() = Some(conditional.clone());
                *self.seen_url.lock().unwrap() = Some(source.url.clone());
                Ok(self.response.lock().unwrap().clone().expect("one response"))
            })
        }
    }

    #[test]
    fn public_url_drops_query_and_userinfo() {
        assert_eq!(
            public_url("https://user:pass@example.test/feed.rules?auth-key=secret#frag"),
            "https://example.test/feed.rules"
        );
        assert_eq!(
            public_url("https://example.test/feed.rules?x=1"),
            "https://example.test/feed.rules"
        );
        assert!(url_has_secret_query(
            "https://example.test/feed?auth-key=abc"
        ));
        assert!(url_has_secret_query(
            "https://example.test/feed?api_key=abc"
        ));
        assert!(!url_has_secret_query(
            "https://example.test/feed?format=tar"
        ));
        // Same percent-decoding and markers as configuration validation.
        assert!(url_has_secret_query("https://example.test/feed?%61uth=abc"));
        assert!(url_has_secret_query(
            "https://example.test/feed?api%5Fkey=abc"
        ));
        assert!(url_has_secret_query("https://example.test/feed?passwd=abc"));
        assert!(!url_has_secret_query(
            "https://example.test/feed?format=tar&x=1"
        ));
    }

    #[test]
    fn placeholder_expansion_replaces_only_a_complete_path_segment() {
        let template = "https://example.test/v2/exports/{auth_key}/feed.rules?format=rules";
        assert_eq!(
            expand_rule_url(template, "secret-key").as_deref(),
            Some("https://example.test/v2/exports/secret-key/feed.rules?format=rules")
        );
        assert_eq!(
            expand_rule_url("https://example.test/{auth_key}", "k").as_deref(),
            Some("https://example.test/k")
        );
        assert_eq!(
            expand_rule_url("https://example.test/feed.rules", "k"),
            None
        );
        assert_eq!(
            expand_rule_url("https://example.test/prefix{auth_key}/feed.rules", "k"),
            None
        );
        assert_eq!(
            expand_rule_url("https://example.test/{auth_key}suffix/feed.rules", "k"),
            None
        );
        assert_eq!(
            expand_rule_url("https://example.test/a{auth_key}b/feed.rules", "k"),
            None
        );
        // The template URL and literal key redaction keep `{auth_key}` intact.
        assert_eq!(
            public_url_with_secret(template, Some("secret-key")),
            "https://example.test/v2/exports/{auth_key}/feed.rules"
        );
        assert_eq!(
            public_url_with_secret(
                "https://example.test/secret-key/feed.rules?auth-key=x",
                Some("secret-key")
            ),
            "https://example.test/***/feed.rules"
        );
        let source = RuleSourceConfig {
            name: "feed".to_owned(),
            url: template.to_owned(),
            auth_key: Some("auth_key".to_owned()),
            enabled: true,
            format: RuleSourceFormat::Rules,
        };
        assert_eq!(
            source_public_url(&source),
            "https://example.test/v2/exports/{auth_key}/feed.rules"
        );
    }

    #[tokio::test]
    async fn placeholder_source_skips_fetch_without_a_key_and_keeps_template_in_state() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-source-placeholder-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let template =
            "https://example.test/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules";

        let mut missing = source("feed", RuleSourceFormat::Rules);
        missing.url = template.to_owned();
        let fetcher = FakeFetcher::ok(b"", "");
        let error = obtain(&fetcher, &missing, &dir, false, false)
            .await
            .unwrap_err();
        assert!(matches!(error, SourceError::NeedsAuthKey { .. }), "{error}");
        assert_eq!(fetcher.calls(), 0, "missing key must not start a request");

        missing.auth_key = Some(String::new());
        let error = obtain(&fetcher, &missing, &dir, false, false)
            .await
            .unwrap_err();
        assert!(matches!(error, SourceError::NeedsAuthKey { .. }), "{error}");
        assert_eq!(fetcher.calls(), 0, "empty key must not start a request");

        let mut with_key = missing.clone();
        with_key.auth_key = Some("secret-key".to_owned());
        let fetcher = FakeFetcher::ok(b"alert ip any any -> any any (sid:1;)\n", "\"x\"");
        let fetch = obtain(&fetcher, &with_key, &dir, false, false)
            .await
            .unwrap();
        assert_eq!(fetcher.calls(), 1);
        assert_eq!(
            fetcher.seen_url.lock().unwrap().as_deref(),
            Some(template),
            "the fetcher receives the template URL"
        );
        assert_eq!(fetch.state.url, template);
        commit_download(&dir, &fetch).unwrap();
        let state_text = std::fs::read_to_string(dir.join("feed.json")).unwrap();
        assert!(state_text.contains(template), "{state_text}");
        assert!(!state_text.contains("secret-key"), "{state_text}");

        // A legacy URL with a literal key is redacted before persisting state.
        let mut literal = source("literal", RuleSourceFormat::Rules);
        literal.url = "https://example.test/literal-key/feed.rules".to_owned();
        literal.auth_key = Some("literal-key".to_owned());
        let fetcher = FakeFetcher::ok(b"alert ip any any -> any any (sid:1;)\n", "\"x\"");
        let fetch = obtain(&fetcher, &literal, &dir, false, false)
            .await
            .unwrap();
        assert_eq!(fetch.state.url, "https://example.test/***/feed.rules");
        commit_download(&dir, &fetch).unwrap();
        let state_text = std::fs::read_to_string(dir.join("literal.json")).unwrap();
        assert!(!state_text.contains("literal-key"), "{state_text}");
        assert!(state_text.contains("***"), "{state_text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn http_errors_and_redirects_never_echo_the_auth_key() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-source-http-redaction-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = "https://example.test/exports/{auth_key}/feed.rules".to_owned();
        source.auth_key = Some("secret-key".to_owned());

        let body = b"denied for secret-key at https://example.test/exports/secret-key/feed.rules";
        let fetcher = FakeFetcher::status(401, body);
        let error = obtain(&fetcher, &source, &dir, false, false)
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("HTTP 401"), "{message}");
        assert!(!message.contains("secret-key"), "{message}");
        assert!(message.contains("***"), "{message}");

        let error = http_error(
            &source,
            "refusing redirect to https://evil.test/secret-key/feed with secret-key",
        );
        let message = error.to_string();
        assert!(!message.contains("secret-key"), "{message}");
        assert!(message.contains("***"), "{message}");

        // A URL parse error uses fixed text without echoing the URL or key.
        let mut invalid = source.clone();
        invalid.url = "https://exa mple.test/{auth_key}/feed.rules".to_owned();
        let http = HttpFetcher::new(true).unwrap();
        let error = http
            .fetch(&invalid, &ConditionalHeaders::default())
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("invalid source URL"), "{message}");
        assert!(!message.contains("secret-key"), "{message}");
        assert!(!message.contains("https://"), "{message}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn real_http_fetcher_does_not_echo_the_auth_key_on_401_or_redirect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn serve_once(response: Vec<u8>) -> std::net::SocketAddr {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let read = stream.read(&mut chunk).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = stream.write_all(&response).await;
                let _ = stream.flush().await;
            });
            address
        }

        // The request path contains the expanded key; the server echoes the
        // path in its 401 body and the fetcher must redact it.
        let body = b"denied for /exports/secret-key/feed.rules";
        let mut response = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        let address = serve_once(response).await;
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = format!("http://{address}/exports/{{auth_key}}/feed.rules");
        source.auth_key = Some("secret-key".to_owned());
        let dir =
            std::env::temp_dir().join(format!("sentinel-source-real-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fetcher = HttpFetcher::new(true).unwrap();
        let error = obtain(&fetcher, &source, &dir, true, false)
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("HTTP 401"), "{message}");
        assert!(!message.contains("secret-key"), "{message}");
        assert!(message.contains("***"), "{message}");

        // A redirect to a loopback target is refused by the SSRF guard with a
        // fixed message that never includes the expanded key in the URL.
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/secret-key/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();
        let address = serve_once(redirect).await;
        source.url = format!("http://{address}/exports/{{auth_key}}/feed.rules");
        let error = obtain(&fetcher, &source, &dir, true, false)
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("refusing redirect"), "{message}");
        assert!(!message.contains("secret-key"), "{message}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn http_fetcher_expands_placeholder_without_auth_header_and_keeps_header_mode() {
        async fn fetch_request(path: &str, auth_key: Option<&str>) -> (String, u16) {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let read = stream.read(&mut chunk).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                String::from_utf8_lossy(&buffer).into_owned()
            });
            let mut source = source("feed", RuleSourceFormat::Rules);
            source.url = format!("http://{address}{path}");
            source.auth_key = auth_key.map(str::to_owned);
            let fetcher = HttpFetcher::new(true).unwrap();
            let response = fetcher
                .fetch(&source, &ConditionalHeaders::default())
                .await
                .unwrap();
            let request = server.await.unwrap();
            (request, response.status)
        }

        let (request, status) =
            fetch_request("/v2/exports/{auth_key}/feed.rules", Some("secret-key")).await;
        assert_eq!(status, 200);
        assert!(
            request.starts_with("GET /v2/exports/secret-key/feed.rules "),
            "{request}"
        );
        assert!(!request.contains("{auth_key}"), "{request}");
        assert!(
            !request.to_ascii_lowercase().contains("auth-key:"),
            "{request}"
        );

        let (request, status) = fetch_request("/feed.rules", Some("header-key")).await;
        assert_eq!(status, 200);
        assert!(request.starts_with("GET /feed.rules "), "{request}");
        assert!(
            request
                .to_ascii_lowercase()
                .contains("auth-key: header-key"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn http_fetcher_rejects_a_body_over_the_size_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let read = stream.read(&mut chunk).await.unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            // 17 bytes with a 16-byte limit: the body must be refused without
            // buffering an oversized payload.
            let body = b"0123456789abcdefX";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.flush().await;
        });
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = format!("http://{address}/feed.rules");
        let fetcher = HttpFetcher::build(true, 16).unwrap();
        let error = fetcher
            .fetch(&source, &ConditionalHeaders::default())
            .await
            .unwrap_err();
        server.await.unwrap();
        match error {
            SourceError::TooLarge { bytes, limit, name } => {
                assert_eq!(name, "feed");
                assert_eq!(limit, 16);
                assert!(bytes > 16, "reported {bytes} bytes");
            }
            other => panic!("expected TooLarge, got {other}"),
        }
    }

    async fn read_request(stream: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap_or(0);
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
    }

    #[tokio::test]
    async fn http_fetcher_retries_transient_connection_and_body_errors() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for attempt in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                read_request(&mut stream).await;
                match attempt {
                    0 => drop(stream),
                    1 => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nab",
                            )
                            .await;
                        let _ = stream.flush().await;
                    }
                    _ => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )
                            .await;
                        let _ = stream.flush().await;
                    }
                }
            }
        });
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = format!("http://{address}/feed.rules");
        let fetcher = HttpFetcher::build_with_options(
            true,
            1024,
            Duration::from_secs(1),
            Duration::from_secs(1),
            vec![Duration::from_millis(1); 3],
        )
        .unwrap();
        let response = fetcher
            .fetch(&source, &ConditionalHeaders::default())
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_fetcher_retries_exhausted_reports_connection_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = {
            let accepted = std::sync::Arc::clone(&accepted);
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    read_request(&mut stream).await;
                    drop(stream);
                }
            })
        };
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = format!("http://{address}/feed.rules");
        let fetcher = HttpFetcher::build_with_options(
            true,
            1024,
            Duration::from_secs(1),
            Duration::from_secs(1),
            vec![Duration::ZERO; 3],
        )
        .unwrap();
        let error = fetcher
            .fetch(&source, &ConditionalHeaders::default())
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("download failed:"), "{message}");
        assert!(message.contains("connection error:"), "{message}");
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 4);
        server.abort();
    }

    #[tokio::test]
    async fn http_fetcher_does_not_retry_http_error_status() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = {
            let accepted = std::sync::Arc::clone(&accepted);
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    read_request(&mut stream).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope",
                        )
                        .await;
                }
            })
        };
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = format!("http://{address}/feed.rules");
        let fetcher = HttpFetcher::build_with_options(
            true,
            1024,
            Duration::from_secs(1),
            Duration::from_secs(1),
            vec![Duration::from_millis(1); 3],
        )
        .unwrap();
        let response = fetcher
            .fetch(&source, &ConditionalHeaders::default())
            .await
            .unwrap();
        assert_eq!(response.status, 503);
        assert_eq!(response.body, b"nope");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn http_fetcher_reports_response_body_timeout() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nab")
                .await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = format!("http://{address}/feed.rules");
        let fetcher = HttpFetcher::build_with_options(
            true,
            1024,
            Duration::from_secs(1),
            Duration::from_millis(50),
            Vec::new(),
        )
        .unwrap();
        let error = fetcher
            .fetch(&source, &ConditionalHeaders::default())
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("download failed:"), "{message}");
        assert!(message.contains("response body timeout"), "{message}");
        server.abort();
    }

    #[tokio::test]
    async fn http_fetcher_does_not_retry_non_transient_tls_handshake_errors() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let server = {
            let accepted = std::sync::Arc::clone(&accepted);
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = stream
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            })
        };
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = format!("https://{address}/feed.rules");
        let fetcher = HttpFetcher::build_with_options(
            false,
            1024,
            Duration::from_secs(1),
            Duration::from_secs(1),
            vec![Duration::from_millis(1); 3],
        )
        .unwrap();
        let error = fetcher
            .fetch(&source, &ConditionalHeaders::default())
            .await
            .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("download failed:"), "{message}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "TLS handshake errors are not retried"
        );
        server.abort();
    }

    #[test]
    fn transient_io_kinds_are_classified_narrowly() {
        assert!(is_transient_io_kind(std::io::ErrorKind::ConnectionReset));
        assert!(is_transient_io_kind(std::io::ErrorKind::UnexpectedEof));
        assert!(is_transient_io_kind(std::io::ErrorKind::TimedOut));
        assert!(!is_transient_io_kind(std::io::ErrorKind::InvalidData));
        assert!(!is_transient_io_kind(std::io::ErrorKind::PermissionDenied));
        assert!(!is_transient_io_kind(std::io::ErrorKind::Other));
    }

    #[tokio::test]
    async fn obtain_rejects_a_fetcher_body_over_the_limit_and_accepts_the_boundary() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-source-limit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = source("feed", RuleSourceFormat::Rules);

        let oversized = FakeFetcher::ok(b"0123456789abcdefX", "\"a\"");
        let error = obtain_limited(&oversized, &source, &dir, false, false, 16)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                SourceError::TooLarge {
                    bytes: 17,
                    limit: 16,
                    ..
                }
            ),
            "{error}"
        );

        let at_limit = FakeFetcher::ok(b"0123456789abcdef", "\"b\"");
        let fetch = obtain_limited(&at_limit, &source, &dir, false, false, 16)
            .await
            .unwrap();
        assert_eq!(fetch.body.len(), 16);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_304_uses_last_good_not_the_rejected_last_download() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-source-agreement-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = source("feed", RuleSourceFormat::Rules);

        let good = FakeFetcher::ok(b"alert ip any any -> any any (sid:1;)\n", "\"good\"");
        let fetch = obtain(&good, &source, &dir, false, false).await.unwrap();
        commit_download(&dir, &fetch).unwrap();
        commit_good(&dir, &source, &fetch).unwrap();

        // A parseable download that would later be rejected: it becomes
        // last_download, but last_good stays on the first payload.
        let bad = FakeFetcher::ok(b"alert ip any any -> any any (sid:2;)\n", "\"bad\"");
        let fetch = obtain(&bad, &source, &dir, false, false).await.unwrap();
        commit_download(&dir, &fetch).unwrap();
        let state = load_state(&dir, "feed", false).unwrap().unwrap();
        assert_eq!(
            state.last_download.as_ref().unwrap().sha256,
            sha256_hex(b"alert ip any any -> any any (sid:2;)\n")
        );
        assert_eq!(
            state.last_good.as_ref().unwrap().sha256,
            sha256_hex(b"alert ip any any -> any any (sid:1;)\n")
        );

        // The next request revalidates last_good, not the rejected download.
        let not_modified = FakeFetcher::not_modified();
        let fetch = obtain(&not_modified, &source, &dir, false, false)
            .await
            .unwrap();
        assert!(fetch.not_modified);
        assert_eq!(fetch.body, b"alert ip any any -> any any (sid:1;)\n");
        assert_eq!(
            not_modified
                .seen_conditional
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .etag
                .as_deref(),
            Some("\"good\"")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_url_change_clears_the_cached_state() {
        let dir = std::env::temp_dir().join(format!("sentinel-source-url-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut source = source("feed", RuleSourceFormat::Rules);
        let first = FakeFetcher::ok(b"alert ip any any -> any any (sid:1;)\n", "\"one\"");
        let fetch = obtain(&first, &source, &dir, false, false).await.unwrap();
        commit_download(&dir, &fetch).unwrap();
        commit_good(&dir, &source, &fetch).unwrap();

        source.url = "https://example.test/other.rules".to_owned();
        let second = FakeFetcher::ok(b"alert ip any any -> any any (sid:2;)\n", "\"two\"");
        // A read-only check must not delete the old cache.
        let _ = obtain(&second, &source, &dir, false, true).await.unwrap();
        assert_eq!(
            load_state(&dir, "feed", false).unwrap().unwrap().url,
            "https://example.test/feed"
        );
        let fetch = obtain(&second, &source, &dir, false, false).await.unwrap();
        assert_eq!(fetch.state.url, "https://example.test/other.rules");
        assert!(fetch.state.last_good.is_none());
        assert_eq!(
            second.seen_conditional.lock().unwrap().as_ref().unwrap(),
            &ConditionalHeaders::default()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_format_change_clears_the_cached_state_and_does_not_send_the_old_etag() {
        let dir =
            std::env::temp_dir().join(format!("sentinel-source-format-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut source = source("feed", RuleSourceFormat::Rules);
        let first = FakeFetcher::ok(b"alert ip any any -> any any (sid:1;)\n", "\"one\"");
        let fetch = obtain(&first, &source, &dir, false, false).await.unwrap();
        commit_download(&dir, &fetch).unwrap();
        commit_good(&dir, &source, &fetch).unwrap();
        let saved = load_state(&dir, "feed", false).unwrap().unwrap();
        assert_eq!(saved.format.as_deref(), Some("rules"));

        source.format = RuleSourceFormat::IpList;
        // A read-only check ignores the cache without deleting it.
        let read_only = FakeFetcher::ok(b"203.0.113.9\n", "\"two\"");
        let fetch = obtain(&read_only, &source, &dir, false, true)
            .await
            .unwrap();
        assert_eq!(fetch.state.format.as_deref(), Some("ip-list"));
        assert!(fetch.state.last_good.is_none());
        assert_eq!(
            read_only.seen_conditional.lock().unwrap().as_ref().unwrap(),
            &ConditionalHeaders::default()
        );
        assert_eq!(
            load_state(&dir, "feed", false)
                .unwrap()
                .unwrap()
                .format
                .as_deref(),
            Some("rules")
        );

        // A 304 after a format change must not reuse the old payload: with the
        // cache cleared there is no conditional header to revalidate.
        let not_modified = FakeFetcher::not_modified();
        let error = obtain(&not_modified, &source, &dir, false, false)
            .await
            .unwrap_err();
        assert!(
            matches!(error, SourceError::NotModifiedWithoutCache { .. }),
            "{error}"
        );
        assert_eq!(
            not_modified
                .seen_conditional
                .lock()
                .unwrap()
                .as_ref()
                .unwrap(),
            &ConditionalHeaders::default()
        );
        assert!(load_state(&dir, "feed", false).unwrap().is_none());

        // The next full download parses with the new format and saves it.
        let second = FakeFetcher::ok(b"203.0.113.9\n", "\"two\"");
        let fetch = obtain(&second, &source, &dir, false, false).await.unwrap();
        commit_download(&dir, &fetch).unwrap();
        let rules = parse_payload(&source, &fetch.body).unwrap();
        assert_eq!(rules[0].sid, IP_LIST_SID_BASE);
        assert_eq!(
            load_state(&dir, "feed", false)
                .unwrap()
                .unwrap()
                .format
                .as_deref(),
            Some("ip-list")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn plain_http_is_refused_unless_opted_in() {
        let dir = std::env::temp_dir().join(format!("sentinel-source-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut source = source("feed", RuleSourceFormat::Rules);
        source.url = "http://example.test/feed.rules".to_owned();
        let fetcher = FakeFetcher::ok(b"", "x");
        let error = obtain(&fetcher, &source, &dir, false, false)
            .await
            .unwrap_err();
        assert!(matches!(error, SourceError::InsecureUrl { .. }), "{error}");
        // Opting in lets it through.
        let fetch = obtain(&fetcher, &source, &dir, true, false).await.unwrap();
        assert_eq!(fetch.body, b"");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn source_licenses_follow_upstream_terms() {
        assert_eq!(license_for("et/open"), "mixed GPLv2/BSD");
        // abuse.ch Terms of Use §3.4: Feodo Tracker and SSL Blacklist are CC0.
        assert_eq!(license_for("abuse.ch/feodotracker"), "CC0-1.0");
        assert_eq!(license_for("abuse.ch/sslbl-ja3"), "CC0-1.0");
        assert_eq!(license_for("abuse.ch/sslbl-cert"), "CC0-1.0");
        // ThreatFox and URLhaus are fair-use / commercial subscription (§3/§4),
        // not CC0.
        for name in ["abuse.ch/urlhaus", "abuse.ch/threatfox"] {
            let license = license_for(name);
            assert_eq!(
                license,
                "abuse.ch Terms of Use (commercial use may require subscription)"
            );
            assert!(license.contains("Terms of Use"), "{license}");
            assert!(license.contains("commercial"), "{license}");
            assert!(!license.contains("CC0"), "{license}");
        }
        assert_eq!(license_for("abuse.ch/other"), "abuse.ch Terms of Use");
        assert_eq!(license_for("custom"), "");
        assert_eq!(license_for("ipsum"), "Unlicense");
        // Additional example feeds keep their upstream license strings so
        // ClickHouse `rule_sources.license` matches the documentation.
        assert_eq!(license_for("pawpatrules"), "CC BY-NC-SA 4.0");
        assert_eq!(license_for("the-hunters-ledger/open"), "CC-BY-4.0");
        assert_eq!(license_for("offseq/mirage"), "CC-BY-4.0");
        assert_eq!(license_for("ipfire/dbl"), "CC-BY-SA-4.0");
        assert_eq!(license_for("julioliraup/antiphishing"), "GPL-3.0");
    }

    #[test]
    fn default_sources_validate_and_only_the_v2_exports_need_a_key() {
        use crate::config::default_rule_sources;

        let mut config = crate::config::Config::default();
        config.rules.sources = default_rule_sources();
        config.validate().expect("default sources must validate");
        assert_eq!(config.rules.sources.len(), 4);
        assert!(!source_needs_auth_key(&config.rules.sources[0]));
        assert!(!source_needs_auth_key(&config.rules.sources[1]));
        assert!(source_needs_auth_key(&config.rules.sources[2]));
        assert!(source_needs_auth_key(&config.rules.sources[3]));
    }

    #[test]
    fn feodo_csv_becomes_stable_rules() {
        let csv = b"# comment\n\
            \"2025-01-01 00:00:00\",\"203.0.113.9\",\"443\",\"online\",\"2025-01-02\",\"QakBot\"\n\
            \"2025-01-01 00:00:00\",\"203.0.113.2\",\"8080\",\"offline\",\"2025-01-02\",\"Emotet\"\n";
        let rules = parse_payload(
            &source("abuse.ch/feodotracker", RuleSourceFormat::FeodoCsv),
            csv,
        )
        .unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].sid, FEODO_SID_BASE);
        assert_eq!(rules[0].dest_addr, "203.0.113.2");
        assert_eq!(rules[0].direction, "->");
        assert_eq!(rules[1].sid, FEODO_SID_BASE + 1);
        assert!(
            rules[0]
                .msg
                .as_deref()
                .unwrap()
                .contains("Feodo Tracker C2")
        );
    }

    #[test]
    fn ip_list_becomes_sorted_stable_rules() {
        let payload = b"# IPsum sample\n\n\
            203.0.113.9\n\
            198.51.100.0/24\n\
            203.0.113.9\n\
            203.0.113.5\t9\n\
            198.51.100.7/32\n\
            198.51.100.7\n";
        let source = source("ipsum", RuleSourceFormat::IpList);
        let rules = parse_payload(&source, payload).unwrap();
        let addresses: Vec<&str> = rules.iter().map(|rule| rule.dest_addr.as_str()).collect();
        assert_eq!(
            addresses,
            vec![
                "198.51.100.0/24",
                "198.51.100.7",
                "203.0.113.5",
                "203.0.113.9"
            ]
        );
        for (index, rule) in rules.iter().enumerate() {
            assert_eq!(rule.sid, IP_LIST_SID_BASE + index as u32);
            assert_eq!(rule.protocol, "ip");
            assert_eq!(rule.direction, "->");
            assert_eq!(rule.source, "ipsum");
            assert_eq!(
                rule.msg.as_deref(),
                Some("IPsum listed scanner or abusive host")
            );
            assert_eq!(rule.classtype.as_deref(), Some("attempted-recon"));
            assert_eq!(
                rule.metadata,
                vec![("source".to_owned(), "ipsum".to_owned())]
            );
            let reread = parse::parse_rule_line(&rule.raw, "ipsum", "test").unwrap();
            assert_eq!(reread, *rule);
        }

        // Input order and duplicates do not change SIDs or normalized entries.
        let reordered = b"203.0.113.9\n203.0.113.5 9\n198.51.100.7\n198.51.100.0/24\n";
        let again = parse_payload(&source, reordered).unwrap();
        assert_eq!(
            again
                .iter()
                .map(|rule| (rule.sid, rule.dest_addr.clone()))
                .collect::<Vec<_>>(),
            rules
                .iter()
                .map(|rule| (rule.sid, rule.dest_addr.clone()))
                .collect::<Vec<_>>()
        );
        assert!(good_file_name(&source).ends_with(".list"));
    }

    #[test]
    fn ip_list_skips_malformed_lines_and_ipv6() {
        let payload = b"# comment\n\
            \n\
            not-an-ip\n\
            2001:db8::1\n\
            1.2.3.4/0\n\
            1.2.3.4/33\n\
            1.2.3.4/024\n\
            1.2.3.4/+24\n\
            1.2.3.4/032\n\
            1.2.3.4/24 extra\n\
            1.2.3.4 12 x\n\
            1.2.3.4/abc\n\
            1.2.3.4/24/8\n\
            10.0.0.1\t7\n";
        let rules = parse_payload(&source("ipsum", RuleSourceFormat::IpList), payload).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].dest_addr, "10.0.0.1");
        assert_eq!(rules[0].sid, IP_LIST_SID_BASE);
    }

    #[test]
    fn ip_list_rejects_non_canonical_cidr_prefixes_and_keeps_valid_edges() {
        let payload = b"192.0.2.1/024\n\
            192.0.2.2/+24\n\
            192.0.2.3/032\n\
            192.0.2.4/0\n\
            192.0.2.5/33\n\
            192.0.2.6/1\n\
            192.0.2.7/32\n";
        let rules = parse_payload(&source("ipsum", RuleSourceFormat::IpList), payload).unwrap();
        let addresses: Vec<&str> = rules.iter().map(|rule| rule.dest_addr.as_str()).collect();
        assert_eq!(addresses, vec!["192.0.2.6/1", "192.0.2.7"]);
    }

    fn capture_warnings<F: FnOnce() -> R, R>(run: F) -> (R, String) {
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer = Buffer(buffer.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let result = tracing::subscriber::with_default(subscriber, run);
        let text = String::from_utf8_lossy(&buffer.lock().unwrap()).into_owned();
        (result, text)
    }

    #[test]
    fn ip_list_warnings_redact_long_boundary_and_quoted_keys_before_truncation() {
        let long_key = format!("leaklong-{}", "Q".repeat(120));
        let crossing_key = format!("leakcross-{}", "W".repeat(100));
        let quoted_key = "leaks3cr\"et\\k3y";

        let cases: Vec<(String, Vec<&str>, String)> = vec![
            (
                long_key.clone(),
                vec![&long_key[..12], &long_key[long_key.len() - 12..]],
                format!("not-an-ip {long_key}"),
            ),
            (
                crossing_key.clone(),
                // 70 "x" + space leaves 9 key characters inside the 80-char
                // snippet; a prefix longer than that can never appear.
                vec![&crossing_key[..9]],
                format!("{} {crossing_key}", "x".repeat(70)),
            ),
            (
                quoted_key.to_owned(),
                vec!["leaks3cr", "et\\k3y", "s3cr"],
                format!("not-an-ip {quoted_key}"),
            ),
        ];

        for (key, forbidden_fragments, line) in cases {
            let mut source = source("ipsum", RuleSourceFormat::IpList);
            source.url = "https://example.test/levels/3.txt".to_owned();
            source.auth_key = Some(key.clone());
            let payload = format!("{line}\n10.0.0.1\n");
            let (rules, logs) =
                capture_warnings(|| parse_payload(&source, payload.as_bytes()).unwrap());
            assert_eq!(rules.len(), 1, "valid line still yields a rule");
            assert!(
                logs.contains("skipped 1 malformed IP list line(s)"),
                "{logs}"
            );
            assert!(logs.contains("***"), "{logs}");
            assert!(!logs.contains(key.as_str()), "key leaked: {logs}");
            for fragment in forbidden_fragments {
                assert!(
                    !logs.contains(fragment),
                    "key fragment {fragment:?} leaked: {logs}"
                );
            }
        }
    }

    #[test]
    fn ip_list_warning_reports_first_error_and_redacts_keys() {
        let mut source = source("ipsum", RuleSourceFormat::IpList);
        source.url = "https://example.test/exports/{auth_key}/levels/3.txt".to_owned();
        source.auth_key = Some("secret-key".to_owned());
        let first = ip_list_first_error(&source, 2, "not-an-ip secret-key", "bad token");
        assert!(!first.contains("secret-key"), "{first}");
        assert!(first.contains("***"), "{first}");
        let warning = ip_list_warning(&source, 3, &first);
        assert!(
            warning.contains("ipsum: skipped 3 malformed IP list line(s); first:"),
            "{warning}"
        );
        assert!(!warning.contains("secret-key"), "{warning}");
        assert!(
            warning.contains("line 2: \"not-an-ip ***\": bad token"),
            "{warning}"
        );

        let long_key = format!("key-{}", "A".repeat(400));
        source.auth_key = Some(long_key.clone());
        let long_first = ip_list_first_error(&source, 7, &format!("bad {long_key}"), "bad token");
        assert!(!long_first.contains("AAAA"), "{long_first}");
        let warning = ip_list_warning(&source, 1, &long_first);
        assert!(!warning.contains(long_key.as_str()), "{warning}");
    }

    #[test]
    fn ip_list_empty_payload_yields_no_rules() {
        for payload in [&b""[..], b"# only comment\n\n"] {
            let rules = parse_payload(&source("ipsum", RuleSourceFormat::IpList), payload).unwrap();
            assert!(rules.is_empty());
        }
    }

    #[test]
    fn ip_list_over_one_million_entries_is_rejected() {
        use std::fmt::Write as _;

        let mut payload = String::with_capacity(16 * 1024 * 1024);
        for index in 0..=1_000_000u32 {
            writeln!(
                payload,
                "10.{}.{}.{}",
                index >> 16,
                (index >> 8) & 0xFF,
                index & 0xFF
            )
            .unwrap();
        }
        let error = parse_payload(
            &source("ipsum", RuleSourceFormat::IpList),
            payload.as_bytes(),
        )
        .unwrap_err();
        match error {
            SourceError::Parse { name, message } => {
                assert_eq!(name, "ipsum");
                assert!(message.contains("1000001"), "{message}");
                assert!(message.contains(&IP_LIST_SID_BASE.to_string()), "{message}");
                assert!(message.contains("SID range"), "{message}");
            }
            other => panic!("unexpected error: {other}"),
        }
    }
}
