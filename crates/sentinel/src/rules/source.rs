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
/// Base SID for generated Feodo Tracker rules; the feed itself carries no SIDs.
pub const FEODO_SID_BASE: u32 = 907_000_000;

/// License shown in `rule_sources.license` for a known source name.
#[must_use]
pub fn license_for(name: &str) -> &'static str {
    match name {
        "et/open" => "mixed GPLv2/BSD",
        name if name.starts_with("abuse.ch/") => "CC0-1.0",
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
}

impl HttpFetcher {
    /// Build a client. The user agent names Sentinel so a feed operator can
    /// tell automated downloads apart from a browser.
    ///
    /// # Errors
    ///
    /// [`SourceError::Http`] when the TLS backend cannot be initialised.
    pub fn new() -> Result<Self, SourceError> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("sentinel/", env!("CARGO_PKG_VERSION")))
            .timeout(DOWNLOAD_TIMEOUT)
            .redirect(reqwest::redirect::Policy::limited(5))
            .build()
            .map_err(|err| SourceError::Http {
                name: "client".to_owned(),
                message: err.to_string(),
            })?;
        Ok(Self { client })
    }
}

impl Fetcher for HttpFetcher {
    fn fetch<'a>(
        &'a self,
        source: &'a RuleSourceConfig,
        conditional: &'a ConditionalHeaders,
    ) -> FetchFuture<'a> {
        Box::pin(async move {
            let mut request = self.client.get(&source.url);
            if let Some(etag) = &conditional.etag {
                request = request.header(reqwest::header::IF_NONE_MATCH, etag);
            }
            if let Some(last_modified) = &conditional.last_modified {
                request = request.header(reqwest::header::IF_MODIFIED_SINCE, last_modified);
            }
            let response = request.send().await.map_err(|err| SourceError::Http {
                name: source.name.clone(),
                message: err.to_string(),
            })?;
            let status = response.status().as_u16();
            let etag = header(&response, reqwest::header::ETAG);
            let last_modified = header(&response, reqwest::header::LAST_MODIFIED);
            let body = if status == 304 {
                Vec::new()
            } else {
                response
                    .bytes()
                    .await
                    .map_err(|err| SourceError::Http {
                        name: source.name.clone(),
                        message: err.to_string(),
                    })?
                    .to_vec()
            };
            Ok(FetchResponse {
                status,
                etag,
                last_modified,
                body,
            })
        })
    }
}

fn header(response: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// Persisted state of one source's last good download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceState {
    /// Source name.
    pub name: String,
    /// URL that produced the payload.
    pub url: String,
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

impl SourceState {
    /// Conditional headers to send on the next request.
    #[must_use]
    pub fn conditional(&self) -> ConditionalHeaders {
        ConditionalHeaders {
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
        }
    }
}

/// One source's payload after download or a 304 revalidation.
#[derive(Debug, Clone)]
pub struct SourceFetch {
    /// State to persist after a successful parse.
    pub state: SourceState,
    /// Payload bytes (from the network or the cached file).
    pub body: Vec<u8>,
    /// Whether the server answered 304.
    pub not_modified: bool,
}

/// Download `source` or reuse the cached payload on `304`.
///
/// # Errors
///
/// [`SourceError`] when the HTTP call fails, the status is not 2xx/304, the
/// payload exceeds [`MAX_SOURCE_BYTES`], or a `304` arrives without a usable
/// cached file.
pub async fn obtain(
    fetcher: &dyn Fetcher,
    source: &RuleSourceConfig,
    sources_dir: &Path,
) -> Result<SourceFetch, SourceError> {
    let previous = load_state(sources_dir, &source.name)?;
    let conditional = previous
        .as_ref()
        .map(SourceState::conditional)
        .unwrap_or_default();
    let response = fetcher.fetch(source, &conditional).await?;

    if response.not_modified() {
        let state = previous.ok_or_else(|| SourceError::NotModifiedWithoutCache {
            name: source.name.clone(),
        })?;
        let path = sources_dir.join(&state.raw_file);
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
        // A 304 may still carry a refreshed ETag.
        let etag = response.etag.or(state.etag.clone());
        let last_modified = response.last_modified.or(state.last_modified.clone());
        return Ok(SourceFetch {
            state: SourceState {
                etag,
                last_modified,
                ..state
            },
            body,
            not_modified: true,
        });
    }

    if !response.success() {
        return Err(SourceError::Status {
            name: source.name.clone(),
            status: response.status,
            body: String::from_utf8_lossy(&response.body[..response.body.len().min(400)])
                .trim()
                .to_owned(),
        });
    }
    if response.body.len() as u64 > MAX_SOURCE_BYTES {
        return Err(SourceError::TooLarge {
            name: source.name.clone(),
            bytes: response.body.len() as u64,
            limit: MAX_SOURCE_BYTES,
        });
    }

    let sha256 = sha256_hex(&response.body);
    let raw_file = raw_file_name(source);
    let state = SourceState {
        name: source.name.clone(),
        url: source.url.clone(),
        sha256,
        etag: response.etag,
        last_modified: response.last_modified,
        fetched_at: Utc::now(),
        rules: 0,
        raw_file,
    };
    Ok(SourceFetch {
        state,
        body: response.body,
        not_modified: false,
    })
}

/// Persist a parsed payload: the raw body first, then its state.
///
/// Only called after parsing succeeded, so a malformed download never replaces
/// the last good payload this source would fall back to.
///
/// # Errors
///
/// [`SourceError`] when the payload or state file cannot be written.
pub fn commit(sources_dir: &Path, fetch: &SourceFetch) -> Result<(), SourceError> {
    write_atomic(&sources_dir.join(&fetch.state.raw_file), &fetch.body)?;
    save_state(sources_dir, &fetch.state)
}

/// Persist the state after a successful parse.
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
/// # Errors
///
/// [`SourceError`] when a state file exists but cannot be read or parsed.
pub fn load_state(sources_dir: &Path, name: &str) -> Result<Option<SourceState>, SourceError> {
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
    let state = serde_json::from_slice(&bytes)
        .map_err(|err| SourceError::State(format!("{}: {err}", path.display())))?;
    Ok(Some(state))
}

/// The payload file name used for `source`.
#[must_use]
pub fn raw_file_name(source: &RuleSourceConfig) -> String {
    let extension = match source.format {
        RuleSourceFormat::Rules => "rules",
        RuleSourceFormat::TarGz => "tar.gz",
        RuleSourceFormat::FeodoCsv => "csv",
    };
    format!("{}.{}", slug(&source.name), extension)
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

fn parse_archive(source: &RuleSourceConfig, payload: &[u8]) -> Result<Vec<Rule>, SourceError> {
    if payload.len() as u64 > MAX_SOURCE_BYTES {
        return Err(SourceError::TooLarge {
            name: source.name.clone(),
            bytes: payload.len() as u64,
            limit: MAX_SOURCE_BYTES,
        });
    }
    let decoder = GzDecoder::new(std::io::Cursor::new(payload));
    let mut archive = tar::Archive::new(decoder);
    let entries = archive.entries().map_err(|err| SourceError::Archive {
        name: source.name.clone(),
        message: err.to_string(),
    })?;

    let mut rules = Vec::new();
    let mut total = 0u64;
    for entry in entries {
        let mut entry = entry.map_err(|err| SourceError::Archive {
            name: source.name.clone(),
            message: err.to_string(),
        })?;
        let path = entry.path().map_err(|err| SourceError::Archive {
            name: source.name.clone(),
            message: format!("invalid member path: {err}"),
        })?;
        let path = path.to_path_buf();
        validate_member_path(&path).map_err(|message| SourceError::UnsafeArchive {
            name: source.name.clone(),
            member: path.display().to_string(),
            message,
        })?;
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            return Err(SourceError::UnsafeArchive {
                name: source.name.clone(),
                member: path.display().to_string(),
                message: format!("entry type {kind:?} is not a regular file"),
            });
        }
        let size = entry.header().size().map_err(|err| SourceError::Archive {
            name: source.name.clone(),
            message: err.to_string(),
        })?;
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
            .map_err(|err| SourceError::Archive {
                name: source.name.clone(),
                message: format!("{}: {err}", path.display()),
            })?;
        total += text.len() as u64;
        if total > MAX_SOURCE_BYTES {
            return Err(SourceError::TooLarge {
                name: source.name.clone(),
                bytes: total,
                limit: MAX_SOURCE_BYTES,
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
        let malware = fields[5].trim().replace('"', "'");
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
        let line = format!(
            "alert ip any any -> {ip} any (msg:\"Feodo Tracker C2 {ip} ({status}) {malware}\"; \
             classtype:trojan-activity; sid:{sid}; rev:1; \
             metadata: source abuse.ch/feodotracker, malware {malware};)"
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
        let state = SourceState {
            name: "et/open".to_owned(),
            url: "https://example.test/a".to_owned(),
            sha256: sha256_hex(b"x"),
            etag: Some("\"abc\"".to_owned()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_owned()),
            fetched_at: Utc::now(),
            rules: 5,
            raw_file: "et-open.rules".to_owned(),
        };
        save_state(&dir, &state).unwrap();
        let loaded = load_state(&dir, "et/open").unwrap().unwrap();
        assert_eq!(loaded, state);
        assert_eq!(loaded.conditional().etag.as_deref(), Some("\"abc\""));
        std::fs::remove_dir_all(&dir).unwrap();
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
