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
//! rejected before anything is written. Only `*.rules` members are read; the
//! rest of an ET archive (`classification.config`, license files) is ignored.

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

use crate::config::{RuleSourceConfig, RuleSourceFormat};

use super::parse::{self, ParseError, Rule};

/// Overall download timeout. Sources are a few megabytes.
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
/// Largest single rule file accepted from an archive.
pub const MAX_RULE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest total payload accepted from one source.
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

/// License shown in `rule_sources.license` for a known source name.
///
/// Based on the abuse.ch Terms of Use (<https://abuse.ch/terms-of-use/>):
/// §3.4 makes Feodo Tracker and SSL Blacklist CC0 for both commercial and
/// non-commercial use, while URLhaus is under §3/§4 fair use and commercial
/// use may require a paid subscription (not CC0). ET Open is mixed BSD/GPLv2
/// per rule file header.
#[must_use]
pub fn license_for(name: &str) -> &'static str {
    match name {
        "et/open" => "mixed GPLv2/BSD",
        "abuse.ch/feodotracker" | "abuse.ch/sslbl-ja3" => "CC0-1.0",
        "abuse.ch/urlhaus" => "abuse.ch Terms of Use (commercial use may require subscription)",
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
        let client = reqwest::Client::builder()
            .user_agent(concat!("sentinel/", env!("CARGO_PKG_VERSION")))
            .timeout(DOWNLOAD_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| SourceError::Http {
                name: "client".to_owned(),
                message: err.to_string(),
            })?;
        Ok(Self {
            client,
            allow_insecure_http,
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
            let mut url = reqwest::Url::parse(&source.url).map_err(|err| SourceError::Http {
                name: source.name.clone(),
                message: format!("invalid source URL: {err}"),
            })?;
            let origin = url.clone();
            let auth = match &source.auth_key {
                Some(key) => Some(reqwest::header::HeaderValue::from_str(key).map_err(|err| {
                    SourceError::Http {
                        name: source.name.clone(),
                        message: format!("invalid auth_key header value: {err}"),
                    }
                })?),
                None => None,
            };

            for hop in 0..=MAX_REDIRECTS {
                let mut request = self.client.get(url.clone());
                if let Some(etag) = &conditional.etag {
                    request = request.header(reqwest::header::IF_NONE_MATCH, etag);
                }
                if let Some(last_modified) = &conditional.last_modified {
                    request = request.header(reqwest::header::IF_MODIFIED_SINCE, last_modified);
                }
                if let Some(value) = redirect_auth(&origin, &url, &auth) {
                    request = request.header("Auth-Key", value.clone());
                }

                let mut response = request.send().await.map_err(|err| SourceError::Http {
                    name: source.name.clone(),
                    // reqwest embeds the URL (including a query key) in its
                    // Display output.
                    message: err.without_url().to_string(),
                })?;
                let status = response.status().as_u16();
                if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    if hop == MAX_REDIRECTS {
                        return Err(SourceError::Http {
                            name: source.name.clone(),
                            message: format!("more than {MAX_REDIRECTS} redirects"),
                        });
                    }
                    let Some(location) = response
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|value| value.to_str().ok())
                    else {
                        return Err(SourceError::Http {
                            name: source.name.clone(),
                            message: format!("HTTP {status} without Location"),
                        });
                    };
                    let target = url.join(location).map_err(|err| SourceError::Http {
                        name: source.name.clone(),
                        message: format!("invalid redirect target: {err}"),
                    })?;
                    validate_redirect_target(&target, self.allow_insecure_http).map_err(
                        |message| SourceError::Http {
                            name: source.name.clone(),
                            message,
                        },
                    )?;
                    check_redirect_host(&target)
                        .await
                        .map_err(|message| SourceError::Http {
                            name: source.name.clone(),
                            message,
                        })?;
                    url = target;
                    continue;
                }

                let etag = header(&response, reqwest::header::ETAG);
                let last_modified = header(&response, reqwest::header::LAST_MODIFIED);
                let mut body = Vec::new();
                if status != 304 {
                    while let Some(chunk) =
                        response.chunk().await.map_err(|err| SourceError::Http {
                            name: source.name.clone(),
                            message: err.without_url().to_string(),
                        })?
                    {
                        if body.len() as u64 + chunk.len() as u64 > MAX_SOURCE_BYTES {
                            return Err(SourceError::TooLarge {
                                name: source.name.clone(),
                                bytes: body.len() as u64 + chunk.len() as u64,
                                limit: MAX_SOURCE_BYTES,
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
            Err(SourceError::Http {
                name: source.name.clone(),
                message: "redirect loop".to_owned(),
            })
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

/// Keep an HTTP error body short and free of URL query strings before it is
/// written to status.json, ClickHouse or a log line.
fn sanitize_error_body(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let redacted = text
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
    redacted.chars().take(200).collect()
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
    /// Last accepted payload.
    #[serde(default)]
    pub last_good: Option<PayloadState>,
    /// Last payload that parsed.
    #[serde(default)]
    pub last_download: Option<PayloadState>,
}

impl SourceState {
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
    let public_url = public_url(&source.url);
    let mut previous = load_state(sources_dir, &source.name, read_only)?;
    if let Some(state) = &previous
        && state.url != public_url
    {
        tracing::warn!(
            target: "sentinel::rules",
            "{}: URL changed from {} to {}{}",
            source.name,
            state.url,
            public_url,
            if read_only {
                "; ignoring the cached payload (read-only check)"
            } else {
                "; clearing the cached payload"
            }
        );
        if !read_only {
            clear_state(sources_dir, &source.name);
        }
        previous = None;
    }

    let conditional = previous
        .as_ref()
        .map(SourceState::conditional)
        .unwrap_or_default();
    let response = fetcher.fetch(source, &conditional).await?;

    if response.not_modified() {
        let state = previous.ok_or_else(|| SourceError::NotModifiedWithoutCache {
            name: source.name.clone(),
        })?;
        let good = state
            .last_good
            .clone()
            .ok_or_else(|| SourceError::NotModifiedWithoutCache {
                name: source.name.clone(),
            })?;
        let path = sources_dir.join(&good.raw_file);
        let body = std::fs::read(&path).map_err(|source_error| SourceError::Io {
            path: path.display().to_string(),
            source: source_error,
        })?;
        if body.len() as u64 > MAX_SOURCE_BYTES {
            return Err(SourceError::TooLarge {
                name: source.name.clone(),
                bytes: body.len() as u64,
                limit: MAX_SOURCE_BYTES,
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
        return Err(SourceError::Status {
            name: source.name.clone(),
            status: response.status,
            body: sanitize_error_body(&response.body),
        });
    }
    if response.body.len() as u64 > MAX_SOURCE_BYTES {
        return Err(SourceError::TooLarge {
            name: source.name.clone(),
            bytes: response.body.len() as u64,
            limit: MAX_SOURCE_BYTES,
        });
    }

    let payload = PayloadState {
        sha256: sha256_hex(&response.body),
        etag: response.etag,
        last_modified: response.last_modified,
        fetched_at: Utc::now(),
        rules: 0,
        raw_file: download_file_name(source),
    };
    let mut state = previous.unwrap_or_else(|| SourceState {
        name: source.name.clone(),
        url: public_url.clone(),
        last_good: None,
        last_download: None,
    });
    state.url = public_url;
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
    payload.raw_file = good_file_name(source);
    write_atomic(&sources_dir.join(&payload.raw_file), &fetch.body)?;
    let mut state = fetch.state.clone();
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

/// Whether the URL query names look like a credential.
#[must_use]
pub fn url_has_secret_query(url: &str) -> bool {
    let Some((_, query)) = url.split_once('?') else {
        return false;
    };
    const MARKERS: [&str; 6] = ["auth", "key", "token", "secret", "password", "sig"];
    query.split('&').any(|pair| {
        let name = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
        MARKERS.iter().any(|marker| name.contains(marker))
    })
}

/// Parse a source payload into rules.
///
/// # Errors
///
/// [`SourceError`] when the payload cannot be decoded, an archive member is
/// unsafe or oversized, or a rule is malformed.
pub fn parse_payload(source: &RuleSourceConfig, payload: &[u8]) -> Result<Vec<Rule>, SourceError> {
    match source.format {
        RuleSourceFormat::Rules => {
            let text = String::from_utf8_lossy(payload);
            parse::parse_rule_text(&text, &source.name).map_err(|err| SourceError::Parse {
                name: source.name.clone(),
                message: err.to_string(),
            })
        }
        RuleSourceFormat::TarGz => parse_archive(source, payload),
        RuleSourceFormat::FeodoCsv => parse_feodo_csv(source, payload),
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

fn parse_archive(source: &RuleSourceConfig, payload: &[u8]) -> Result<Vec<Rule>, SourceError> {
    parse_archive_limited(source, payload, MAX_EXTRACTED_BYTES, MAX_ARCHIVE_ENTRIES)
}

fn parse_archive_limited(
    source: &RuleSourceConfig,
    payload: &[u8],
    max_extracted: u64,
    max_entries: usize,
) -> Result<Vec<Rule>, SourceError> {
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

    let mut rules = Vec::new();
    let mut declared_total = 0u64;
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
        if path.extension().and_then(|extension| extension.to_str()) != Some("rules") {
            continue;
        }
        let mut text = String::new();
        entry
            .by_ref()
            .take(MAX_RULE_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|err| map_archive_error(&source.name, &err))?;
        if text.len() as u64 > MAX_RULE_FILE_BYTES {
            return Err(SourceError::TooLarge {
                name: source.name.clone(),
                bytes: text.len() as u64,
                limit: MAX_RULE_FILE_BYTES,
            });
        }
        let origin = format!("{}:{}", source.name, path.display());
        let mut parsed =
            parse::parse_rule_text(&text, &source.name).map_err(|err| SourceError::Parse {
                name: source.name.clone(),
                message: format!("{origin}: {err}"),
            })?;
        rules.append(&mut parsed);
    }
    Ok(rules)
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
            last_good: Some(payload.clone()),
            last_download: Some(payload),
        };
        save_state(&dir, &state).unwrap();
        let loaded = load_state(&dir, "et/open", false).unwrap().unwrap();
        assert_eq!(loaded, state);
        assert_eq!(loaded.conditional().etag.as_deref(), Some("\"abc\""));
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
        let sanitized = sanitize_error_body(body.as_bytes());
        assert!(sanitized.len() <= 201, "too long: {}", sanitized.len());
        assert!(!sanitized.contains("SECRET"), "{sanitized}");
        assert!(
            sanitized.contains("https://example.test/feed"),
            "{sanitized}"
        );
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
        let rules = parse_payload(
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
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].sid, 1);
        assert_eq!(rules[1].sid, 2);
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
    }

    impl FakeFetcher {
        fn ok(body: &[u8], etag: &str) -> Self {
            Self {
                response: std::sync::Mutex::new(Some(FetchResponse {
                    status: 200,
                    etag: Some(etag.to_owned()),
                    last_modified: None,
                    body: body.to_vec(),
                })),
                seen_conditional: std::sync::Mutex::new(None),
            }
        }

        fn not_modified() -> Self {
            Self {
                response: std::sync::Mutex::new(Some(FetchResponse {
                    status: 304,
                    etag: None,
                    last_modified: None,
                    body: Vec::new(),
                })),
                seen_conditional: std::sync::Mutex::new(None),
            }
        }
    }

    impl Fetcher for FakeFetcher {
        fn fetch<'a>(
            &'a self,
            _source: &'a RuleSourceConfig,
            conditional: &'a ConditionalHeaders,
        ) -> FetchFuture<'a> {
            Box::pin(async move {
                *self.seen_conditional.lock().unwrap() = Some(conditional.clone());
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
        // URLhaus is fair-use / commercial subscription (§3/§4), not CC0.
        let urlhaus = license_for("abuse.ch/urlhaus");
        assert!(urlhaus.contains("Terms of Use"), "{urlhaus}");
        assert!(urlhaus.contains("commercial"), "{urlhaus}");
        assert!(!urlhaus.contains("CC0"), "{urlhaus}");
        assert_eq!(license_for("abuse.ch/other"), "abuse.ch Terms of Use");
        assert_eq!(license_for("custom"), "");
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
}
