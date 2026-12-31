//! Suricata rule parsing plus the local override syntax (PLAN.md §6.3 steps
//! 2 and 3).
//!
//! One rule is one line: `action proto src sport -> dst dport (options)`.
//! This module only extracts what Sentinel needs (`sid`, `rev`, action,
//! header, direction, `msg`, `classtype`, `metadata`) and keeps the rest of
//! the option list so a modified rule can be rendered back without losing
//! options such as `content`.
//!
//! Direction follows the `flow` keyword when it names a direction
//! (`to_server`, `to_client`, `from_server`, `from_client`); otherwise it is
//! the header arrow (`->` or `<>`). That is the vocabulary stored in
//! `rule_sids.direction` and copied to `alerts.rule_direction`.
//!
//! Override files live in `rules.overrides_dir`:
//!
//! - `disable.conf`: one selector per line; matching rules are dropped.
//! - `enable.conf`: one selector per line; matching rules are kept even when
//!   `disable.conf` also matches them.
//! - `modify.conf`: `<selector> <key>=<value>` changing `action`, `rev`,
//!   `msg` or `classtype`.
//!
//! A selector is a SID (`2030000`), a SID range (`2000000-2799999`), a source
//! name (`source:et/open`) or a regular expression over the full rule text
//! (`re:emerging-policy`). Lines starting with `#` and blank lines are
//! ignored.

use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// One parsed rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Signature id.
    pub sid: u32,
    /// Revision when the rule carries one.
    pub rev: Option<i64>,
    /// Rule action (`alert`, `drop`, `pass`, ...).
    pub action: String,
    /// Header protocol.
    pub protocol: String,
    /// Header source address/port text.
    pub source_addr: String,
    /// Header source port.
    pub source_port: String,
    /// Header destination address.
    pub dest_addr: String,
    /// Header destination port.
    pub dest_port: String,
    /// Header arrow, `->` or `<>`.
    pub header_direction: String,
    /// Direction used for enrichment: the `flow` keyword when it names one,
    /// otherwise `header_direction`.
    pub direction: String,
    /// Source name this rule was loaded from (`et/open`, `local`, ...).
    pub source: String,
    /// `msg` option with the surrounding quotes removed.
    pub msg: Option<String>,
    /// `classtype` option.
    pub classtype: Option<String>,
    /// `metadata:` key/value pairs.
    pub metadata: Vec<(String, String)>,
    /// Every option in file order, value text as written (quotes kept).
    pub options: Vec<RuleOption>,
    /// Rendered rule text.
    pub raw: String,
}

/// One `key: value` pair inside a rule's parentheses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOption {
    /// Lower-case option name.
    pub key: String,
    /// Raw value text (including quotes), or `None` for a bare keyword.
    pub value: Option<String>,
}

impl Rule {
    /// Full rule text stored in `rule_sids.signature`.
    #[must_use]
    pub fn signature(&self) -> &str {
        &self.raw
    }

    /// Replace or add a supported option and re-render the rule.
    ///
    /// # Errors
    ///
    /// [`OverrideError`] for an unsupported key, a non-numeric `rev`, an
    /// empty `msg`/`classtype`, or a SID change attempt.
    pub fn set_option(&mut self, key: &str, value: &str) -> Result<(), OverrideError> {
        match key {
            "sid" => {
                return Err(OverrideError::Modify(
                    "sid cannot be modified; use disable.conf/enable.conf".to_owned(),
                ));
            }
            "action" => {
                validate_action(value)?;
                self.action = value.to_owned();
                self.raw = self.render();
                return Ok(());
            }
            "rev" => {
                let rev: i64 = value.parse().map_err(|_| {
                    OverrideError::Modify(format!("rev must be an integer, got {value:?}"))
                })?;
                self.rev = Some(rev);
                self.put("rev", Some(rev.to_string()));
            }
            "msg" => {
                if value.is_empty() {
                    return Err(OverrideError::Modify("msg must not be empty".to_owned()));
                }
                let quoted = format!("\"{}\"", escape_option_value(value));
                self.msg = Some(value.to_owned());
                self.put("msg", Some(quoted));
            }
            "classtype" => {
                if value.is_empty() {
                    return Err(OverrideError::Modify(
                        "classtype must not be empty".to_owned(),
                    ));
                }
                self.classtype = Some(value.to_owned());
                self.put("classtype", Some(value.to_owned()));
            }
            other => {
                return Err(OverrideError::Modify(format!(
                    "unsupported option {other:?} in modify.conf (action, rev, msg, classtype)"
                )));
            }
        }
        self.raw = self.render();
        Ok(())
    }

    fn put(&mut self, key: &str, value: Option<String>) {
        if let Some(existing) = self.options.iter_mut().find(|option| option.key == key) {
            existing.value = value.clone();
            return;
        }
        let index = self
            .options
            .iter()
            .position(|option| option.key == "sid")
            .unwrap_or(self.options.len());
        self.options.insert(
            index,
            RuleOption {
                key: key.to_owned(),
                value,
            },
        );
    }

    /// Render `action header (options)`.
    #[must_use]
    pub fn render(&self) -> String {
        let options: Vec<String> = self
            .options
            .iter()
            .map(|option| match &option.value {
                Some(value) => format!("{}:{value};", option.key),
                None => format!("{};", option.key),
            })
            .collect();
        format!(
            "{} {} {} {} {} {} {} ({})",
            self.action,
            self.protocol,
            self.source_addr,
            self.source_port,
            self.header_direction,
            self.dest_addr,
            self.dest_port,
            options.join(" ")
        )
    }
}

/// Parse failure for one rule line.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// The line has no header or no option block.
    #[error("{origin}: not a Suricata rule: {reason}")]
    Syntax {
        /// File name or `<line N>`.
        origin: String,
        /// What was wrong.
        reason: String,
    },
    /// A required option is missing.
    #[error("{origin}: rule has no sid")]
    MissingSid {
        /// File name or `<line N>`.
        origin: String,
    },
    /// The option value did not parse.
    #[error("{origin}: {option}: {reason}")]
    Option {
        /// File name or `<line N>`.
        origin: String,
        /// Option name.
        option: String,
        /// What was wrong.
        reason: String,
    },
    /// The SID is outside the accepted range.
    #[error("{origin}: sid {sid} is outside 1..={max}")]
    SidRange {
        /// File name or `<line N>`.
        origin: String,
        /// SID as written.
        sid: String,
        /// Upper bound.
        max: u32,
    },
}

/// Override loading or application failure.
#[derive(Debug, thiserror::Error)]
pub enum OverrideError {
    /// The override file could not be read.
    #[error("cannot read override file {path}: {source}")]
    Io {
        /// File path.
        path: String,
        /// I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A line in an override file is invalid.
    #[error("{path}:{line}: {reason}")]
    Line {
        /// Override file path.
        path: String,
        /// 1-based line number.
        line: usize,
        /// What was wrong.
        reason: String,
    },
    /// Applying a modification failed.
    #[error("{0}")]
    Modify(String),
}

/// What [`Overrides::apply`] changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideReport {
    /// Rules removed by `disable.conf`.
    pub disabled: usize,
    /// Rules kept by `enable.conf` despite a matching disable selector.
    pub enabled: usize,
    /// Rules changed by `modify.conf`.
    pub modified: usize,
    /// Rules loaded from `*.rules` in the override directory.
    pub local: usize,
}

/// Parsed override files plus local rules.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    disable: Vec<Selector>,
    enable: Vec<Selector>,
    modify: Vec<Modification>,
    local: Vec<Rule>,
}

impl Overrides {
    /// Whether no override file and no local rule was found.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.disable.is_empty()
            && self.enable.is_empty()
            && self.modify.is_empty()
            && self.local.is_empty()
    }

    /// Drop disabled rules, re-enable matching ones and apply modifications.
    ///
    /// # Errors
    ///
    /// [`OverrideError::Modify`] when a modification cannot be applied.
    pub fn apply(&self, rules: &mut Vec<Rule>) -> Result<OverrideReport, OverrideError> {
        let mut report = OverrideReport::default();
        // Local rules go through the same disable/enable/modify pass as the
        // feeds; otherwise `modify.conf` silently ignores them.
        let mut all = std::mem::take(rules);
        report.local = self.local.len();
        all.extend(self.local.iter().cloned());

        let mut kept = Vec::with_capacity(all.len());
        for rule in all {
            let disabled = self.disable.iter().any(|selector| selector.matches(&rule));
            if !disabled {
                kept.push(rule);
                continue;
            }
            if self.enable.iter().any(|selector| selector.matches(&rule)) {
                report.enabled += 1;
                kept.push(rule);
            } else {
                report.disabled += 1;
            }
        }

        for rule in &mut kept {
            for modification in &self.modify {
                if modification.selector.matches(rule) {
                    rule.set_option(&modification.key, &modification.value)?;
                    report.modified += 1;
                }
            }
        }

        *rules = kept;
        Ok(report)
    }
}

/// Load `disable.conf`, `enable.conf`, `modify.conf` and `*.rules` from
/// `dir`. A missing directory or missing file is not an error.
///
/// # Errors
///
/// [`OverrideError`] when a file exists but cannot be read or parsed.
pub fn load_overrides(dir: &Path) -> Result<Overrides, OverrideError> {
    let mut overrides = Overrides::default();

    for (file, target) in [
        ("disable.conf", SelectorKind::Disable),
        ("enable.conf", SelectorKind::Enable),
    ] {
        let path = dir.join(file);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(OverrideError::Io {
                    path: path.display().to_string(),
                    source,
                });
            }
        };
        for (index, line) in text.lines().enumerate() {
            let Some(selector) =
                parse_selector_line(line).map_err(|reason| OverrideError::Line {
                    path: path.display().to_string(),
                    line: index + 1,
                    reason,
                })?
            else {
                continue;
            };
            match target {
                SelectorKind::Disable => overrides.disable.push(selector),
                SelectorKind::Enable => overrides.enable.push(selector),
            }
        }
    }

    let modify_path = dir.join("modify.conf");
    match std::fs::read_to_string(&modify_path) {
        Ok(text) => {
            for (index, line) in text.lines().enumerate() {
                let Some(modification) =
                    parse_modification_line(line).map_err(|reason| OverrideError::Line {
                        path: modify_path.display().to_string(),
                        line: index + 1,
                        reason,
                    })?
                else {
                    continue;
                };
                overrides.modify.push(modification);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(OverrideError::Io {
                path: modify_path.display().to_string(),
                source,
            });
        }
    }

    if dir.is_dir() {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .map_err(|source| OverrideError::Io {
                path: dir.display().to_string(),
                source,
            })?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "rules")
            })
            .collect();
        files.sort();
        for path in files {
            let text = std::fs::read_to_string(&path).map_err(|source| OverrideError::Io {
                path: path.display().to_string(),
                source,
            })?;
            let mut rules = parse_rule_text(&text, "local").map_err(|err| OverrideError::Line {
                path: path.display().to_string(),
                line: 1,
                reason: err.to_string(),
            })?;
            for rule in &mut rules {
                if rule.sid < LOCAL_SID_MIN {
                    return Err(OverrideError::Line {
                        path: path.display().to_string(),
                        line: 1,
                        reason: format!(
                            "local rule sid {} must be >= {LOCAL_SID_MIN}; \
                             local rules use the 1,000,000+ range",
                            rule.sid
                        ),
                    });
                }
            }
            overrides.local.append(&mut rules);
        }
    }

    Ok(overrides)
}

/// First SID reserved for local rules (Suricata convention: 1,000,000+).
pub const LOCAL_SID_MIN: u32 = 1_000_000;
/// Upper bound of a signature id.
pub const MAX_SID: u32 = u32::MAX;

enum SelectorKind {
    Disable,
    Enable,
}

/// One disable/enable selector.
#[derive(Debug, Clone)]
pub enum Selector {
    /// Exact SID.
    Sid(u32),
    /// Inclusive SID range.
    Range(u32, u32),
    /// Source name.
    Source(String),
    /// Regular expression over the full rule text.
    Regex(Regex),
}

impl Selector {
    /// Whether `rule` is selected.
    #[must_use]
    pub fn matches(&self, rule: &Rule) -> bool {
        match self {
            Selector::Sid(sid) => rule.sid == *sid,
            Selector::Range(start, end) => (*start..=*end).contains(&rule.sid),
            Selector::Source(source) => rule.source == *source,
            Selector::Regex(regex) => regex.is_match(&rule.raw),
        }
    }
}

/// One `modify.conf` entry.
#[derive(Debug, Clone)]
pub struct Modification {
    selector: Selector,
    key: String,
    value: String,
}

/// Parse one rule file strictly, skipping comments and blank lines.
///
/// Used for operator-authored local rules, where a broken line must be
/// reported rather than silently dropped.
///
/// # Errors
///
/// [`ParseError`] for the first malformed rule.
pub fn parse_rule_text(text: &str, source: &str) -> Result<Vec<Rule>, ParseError> {
    let mut rules = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let origin = format!("{source}:{}", index + 1);
        rules.push(parse_rule_line(line, source, &origin)?);
    }
    Ok(rules)
}

/// Outcome of leniently parsing one downloaded rule file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedRuleText {
    /// Valid rules in file order.
    pub rules: Vec<Rule>,
    /// Malformed non-comment lines skipped.
    pub skipped: usize,
    /// Short per-line errors (at most [`MAX_REPORTED_PARSE_ERRORS`]) for logs.
    pub errors: Vec<String>,
}

/// Maximum malformed-line errors kept per file for diagnostics.
pub const MAX_REPORTED_PARSE_ERRORS: usize = 3;

/// Parse one downloaded rule file, skipping comments, blank lines and
/// malformed rule lines.
///
/// Generated feeds occasionally contain one bad line (for example a missing
/// `sid` or an invalid header); dropping it keeps the rest of the source
/// usable while [`ParsedRuleText::skipped`] counts what was dropped. The
/// caller still fails the source when no valid rule remains.
#[must_use]
pub fn parse_rule_text_lenient(text: &str, source: &str) -> ParsedRuleText {
    let mut parsed = ParsedRuleText::default();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let origin = format!("{source}:{}", index + 1);
        match parse_rule_line(line, source, &origin) {
            Ok(rule) => parsed.rules.push(rule),
            Err(error) => {
                parsed.skipped += 1;
                if parsed.errors.len() < MAX_REPORTED_PARSE_ERRORS {
                    parsed.errors.push(error.to_string());
                }
            }
        }
    }
    parsed
}

/// Parse one rule line.
///
/// # Errors
///
/// [`ParseError`] when the line is not a valid rule or lacks `sid`.
pub fn parse_rule_line(line: &str, source: &str, origin: &str) -> Result<Rule, ParseError> {
    let line = line.trim();
    let open = line.find('(').ok_or_else(|| ParseError::Syntax {
        origin: origin.to_owned(),
        reason: "missing '(' before the options".to_owned(),
    })?;
    let close = line.rfind(')').ok_or_else(|| ParseError::Syntax {
        origin: origin.to_owned(),
        reason: "missing ')' after the options".to_owned(),
    })?;
    if close <= open {
        return Err(ParseError::Syntax {
            origin: origin.to_owned(),
            reason: "options are not closed".to_owned(),
        });
    }

    let header: Vec<&str> = line[..open].split_whitespace().collect();
    if header.len() != 7 {
        return Err(ParseError::Syntax {
            origin: origin.to_owned(),
            reason: format!(
                "header has {} fields, expected 'action proto src sport dir dst dport'",
                header.len()
            ),
        });
    }
    if header.iter().any(|field| !field.is_ascii()) {
        return Err(ParseError::Syntax {
            origin: origin.to_owned(),
            reason: "header contains non-ASCII characters".to_owned(),
        });
    }
    validate_action(header[0]).map_err(|err| ParseError::Syntax {
        origin: origin.to_owned(),
        reason: err.to_string(),
    })?;
    let header_direction = header[4];
    if header_direction != "->" && header_direction != "<>" {
        return Err(ParseError::Syntax {
            origin: origin.to_owned(),
            reason: format!("direction {header_direction:?} must be '->' or '<>'"),
        });
    }

    let mut options = Vec::new();
    for chunk in split_options(&line[open + 1..close]) {
        let chunk = chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        let (key, value) = match chunk.split_once(':') {
            Some((key, value)) => (
                key.trim().to_ascii_lowercase(),
                Some(value.trim().to_owned()),
            ),
            None => (chunk.to_ascii_lowercase(), None),
        };
        if key.is_empty() {
            return Err(ParseError::Syntax {
                origin: origin.to_owned(),
                reason: format!("empty option in {chunk:?}"),
            });
        }
        options.push(RuleOption { key, value });
    }

    let sid_text = option_value(&options, "sid").ok_or_else(|| ParseError::MissingSid {
        origin: origin.to_owned(),
    })?;
    let sid: u32 = sid_text.parse().map_err(|_| ParseError::Option {
        origin: origin.to_owned(),
        option: "sid".to_owned(),
        reason: format!("{sid_text:?} is not an integer"),
    })?;
    if sid == 0 {
        return Err(ParseError::SidRange {
            origin: origin.to_owned(),
            sid: sid_text.to_owned(),
            max: MAX_SID,
        });
    }
    let rev = match option_value(&options, "rev") {
        Some(text) => Some(text.parse::<i64>().map_err(|_| ParseError::Option {
            origin: origin.to_owned(),
            option: "rev".to_owned(),
            reason: format!("{text:?} is not an integer"),
        })?),
        None => None,
    };
    let msg = option_value(&options, "msg").map(unquote);
    let classtype = option_value(&options, "classtype").map(unquote);
    let metadata = option_value(&options, "metadata")
        .map(parse_metadata)
        .unwrap_or_default();
    let direction = flow_direction(&options).unwrap_or_else(|| header_direction.to_owned());

    Ok(Rule {
        sid,
        rev,
        action: header[0].to_owned(),
        protocol: header[1].to_owned(),
        source_addr: header[2].to_owned(),
        source_port: header[3].to_owned(),
        header_direction: header_direction.to_owned(),
        dest_addr: header[5].to_owned(),
        dest_port: header[6].to_owned(),
        direction,
        source: source.to_owned(),
        msg,
        classtype,
        metadata,
        options,
        raw: line.to_owned(),
    })
}

/// Validate that `value` is an action Suricata understands.
fn validate_action(value: &str) -> Result<(), OverrideError> {
    const ACTIONS: [&str; 7] = [
        "alert",
        "drop",
        "pass",
        "reject",
        "rejectsrc",
        "rejectdst",
        "rejectboth",
    ];
    if ACTIONS.contains(&value) {
        Ok(())
    } else {
        Err(OverrideError::Modify(format!(
            "unknown rule action {value:?}"
        )))
    }
}

fn option_value<'a>(options: &'a [RuleOption], key: &str) -> Option<&'a str> {
    options
        .iter()
        .find(|option| option.key == key)
        .and_then(|option| option.value.as_deref())
}

/// Split the option block on unescaped `;`.
///
/// Quotes are not tracked: Suricata's rule language lets a quoted value
/// contain a bare `"` (ET ships `pcre:"/^["']?post/Ri"`), so treating every
/// quote as a delimiter would swallow the rest of the rule. A literal
/// semicolon inside a value is written `\;`.
fn split_options(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (index, character) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            ';' => {
                parts.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        parts.push(&text[start..]);
    }
    parts
}

fn flow_direction(options: &[RuleOption]) -> Option<String> {
    let value = option_value(options, "flow")?;
    value
        .split(',')
        .map(str::trim)
        .find_map(|keyword| match keyword {
            // Normalise the client/server spelling to the same vocabulary as
            // the header arrow: `to_server` is `->`, `to_client` is `<-`.
            "to_server" | "from_client" => Some("to_server".to_owned()),
            "to_client" | "from_server" => Some("to_client".to_owned()),
            _ => None,
        })
}

/// Escape a value for the inside of a quoted Suricata option. `\`, `"` and
/// `;` are the three characters the rule grammar treats specially.
#[must_use]
pub fn escape_option_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            ';' => escaped.push_str("\\;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    let inner = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let mut unescaped = String::with_capacity(inner.len());
    let mut characters = inner.chars();
    while let Some(character) = characters.next() {
        if character == '\\' {
            match characters.next() {
                Some('\\') => unescaped.push('\\'),
                Some('"') => unescaped.push('"'),
                Some(';') => unescaped.push(';'),
                Some(other) => {
                    unescaped.push('\\');
                    unescaped.push(other);
                }
                None => unescaped.push('\\'),
            }
        } else {
            unescaped.push(character);
        }
    }
    unescaped
}

fn parse_metadata(value: &str) -> Vec<(String, String)> {
    value
        .split(',')
        .filter_map(|entry| {
            let entry = entry.trim();
            if entry.is_empty() {
                return None;
            }
            let (key, value) = entry.split_once(' ').unwrap_or((entry, ""));
            Some((key.to_owned(), value.trim().to_owned()))
        })
        .collect()
}

/// Parse a selector line; `None` for comments and blank lines.
fn parse_selector_line(line: &str) -> Result<Option<Selector>, String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    parse_selector(line).map(Some)
}

/// Parse one selector token.
fn parse_selector(token: &str) -> Result<Selector, String> {
    if let Some(source) = token.strip_prefix("source:") {
        if source.is_empty() {
            return Err("source selector is empty".to_owned());
        }
        return Ok(Selector::Source(source.to_owned()));
    }
    if let Some(pattern) = token.strip_prefix("re:") {
        let regex = Regex::new(pattern)
            .map_err(|err| format!("invalid regular expression {pattern:?}: {err}"))?;
        return Ok(Selector::Regex(regex));
    }
    let numeric = token.strip_prefix("sid:").unwrap_or(token);
    if let Some((start, end)) = numeric.split_once('-') {
        let start: u32 = start
            .parse()
            .map_err(|_| format!("invalid SID range start {start:?}"))?;
        let end: u32 = end
            .parse()
            .map_err(|_| format!("invalid SID range end {end:?}"))?;
        if start == 0 || start > end {
            return Err(format!("invalid SID range {start}-{end}"));
        }
        return Ok(Selector::Range(start, end));
    }
    let sid: u32 = numeric
        .parse()
        .map_err(|_| format!("invalid selector {token:?}"))?;
    if sid == 0 {
        return Err("SID must be >= 1".to_owned());
    }
    Ok(Selector::Sid(sid))
}

/// Parse `<selector> <key>=<value>`.
fn parse_modification_line(line: &str) -> Result<Option<Modification>, String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let (token, assignment) = line
        .split_once(char::is_whitespace)
        .ok_or_else(|| "expected '<selector> <key>=<value>'".to_owned())?;
    let assignment = assignment.trim();
    let (key, value) = assignment
        .split_once('=')
        .ok_or_else(|| format!("expected key=value, got {assignment:?}"))?;
    let key = key.trim().to_ascii_lowercase();
    let value = unquote(value.trim());
    if !matches!(key.as_str(), "action" | "rev" | "msg" | "classtype") {
        return Err(format!(
            "unsupported option {key:?} (action, rev, msg, classtype)"
        ));
    }
    if key == "action" {
        validate_action(&value).map_err(|err| err.to_string())?;
    }
    Ok(Some(Modification {
        selector: parse_selector(token)?,
        key,
        value,
    }))
}

/// SID conflict report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SidConflicts {
    /// Same-source duplicates; the update pipeline calls [`dedupe_rules`]
    /// first (keeping the earlier copy), so this only reports a standalone
    /// check that ran without dedupe.
    pub warnings: Vec<String>,
    /// A SID shared by two sources; the candidate must not be loaded because
    /// Suricata would silently keep one of them. The update pipeline calls
    /// [`dedupe_rules`] first (keeping the earlier copy), so this is a safety
    /// net for callers that skipped dedupe.
    pub fatal: Option<String>,
}

/// Normalized detection content of a rule, ignoring `sid` and `rev`.
///
/// Built from the parsed structured fields instead of `raw` text so spacing
/// differences between feeds do not hide identical signatures. Option order
/// is preserved and all other options (including `msg`) are part of the key.
#[must_use]
pub fn content_key(rule: &Rule) -> String {
    let mut key = String::new();
    for field in [
        rule.action.as_str(),
        rule.protocol.as_str(),
        rule.source_addr.as_str(),
        rule.source_port.as_str(),
        rule.dest_addr.as_str(),
        rule.dest_port.as_str(),
        rule.header_direction.as_str(),
    ] {
        push_key_part(&mut key, field);
    }
    for option in &rule.options {
        if option.key == "sid" || option.key == "rev" {
            continue;
        }
        match &option.value {
            Some(value) => {
                push_key_part(&mut key, &option.key);
                key.push('=');
                push_key_part(&mut key, value.trim());
            }
            None => {
                push_key_part(&mut key, &option.key);
                key.push(';');
            }
        }
    }
    key
}

fn push_key_part(key: &mut String, value: &str) {
    use std::fmt::Write as _;
    let _ = write!(key, "{}:{value};", value.len());
}

/// Outcome of [`dedupe_rules`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DedupeReport {
    /// Rules dropped because an earlier rule already used the same SID.
    pub removed_same_sid: u64,
    /// Rules dropped because an earlier rule with a different SID had exactly
    /// the same detection content (ignoring `sid` and `rev`).
    pub removed_same_content: u64,
    /// Same-SID duplicates whose content differed from the earlier copy.
    pub warnings: Vec<String>,
}

/// Drop duplicate rules in place, keeping the first occurrence.
///
/// Candidate order is priority: source configuration order, then file order
/// within each source. A repeated SID (same source or across sources) keeps
/// the earlier rule and warns when the content differs; rules with different
/// SIDs but identical detection content keep the first copy silently and are
/// counted. [`find_sid_conflicts`] remains as a post-dedupe safety net.
#[must_use]
pub fn dedupe_rules(rules: &mut Vec<Rule>) -> DedupeReport {
    let mut report = DedupeReport::default();
    let mut by_sid: std::collections::HashMap<u32, usize> =
        std::collections::HashMap::with_capacity(rules.len());
    // Compute each rule's content key once while filtering by SID, then reuse
    // it for the identical-content pass instead of recomputing both.
    let mut sid_unique: Vec<(Rule, String)> = Vec::with_capacity(rules.len());
    for rule in rules.drain(..) {
        let key = content_key(&rule);
        if let Some(&index) = by_sid.get(&rule.sid) {
            report.removed_same_sid += 1;
            let (first, first_key) = &sid_unique[index];
            if first_key != &key {
                if first.source == rule.source {
                    report.warnings.push(format!(
                        "SID {} appears more than once in source {:?}; keeping the first occurrence \
                         and dropping the later copy",
                        rule.sid, rule.source
                    ));
                } else {
                    report.warnings.push(format!(
                        "SID {} appears in {:?} and {:?}; keeping the earlier copy from {:?} and \
                         dropping the later copy from {:?}",
                        rule.sid, first.source, rule.source, first.source, rule.source
                    ));
                }
            }
        } else {
            by_sid.insert(rule.sid, sid_unique.len());
            sid_unique.push((rule, key));
        }
    }

    let mut seen_content: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(sid_unique.len());
    let mut kept = Vec::with_capacity(sid_unique.len());
    for (rule, key) in sid_unique {
        if seen_content.insert(key) {
            kept.push(rule);
        } else {
            report.removed_same_content += 1;
        }
    }
    *rules = kept;
    report
}

/// Check SID uniqueness.
///
/// A duplicate inside one source is a warning (common in generated feeds);
/// the same SID from two different sources is fatal, because which rule
/// wins is undefined. The fatal message names both sources and the action.
///
/// The update pipeline calls [`dedupe_rules`] first, which keeps the earlier
/// occurrence (by candidate order) for both same-source and cross-source
/// duplicates. This function is only a safety net for direct callers that
/// skipped dedupe, so its messages describe what would remain unhandled
/// rather than the normal pipeline path.
#[must_use]
pub fn find_sid_conflicts(rules: &[Rule]) -> SidConflicts {
    let mut first: std::collections::HashMap<u32, (&str, bool)> =
        std::collections::HashMap::with_capacity(rules.len());
    let mut report = SidConflicts::default();
    for rule in rules {
        match first.get(&rule.sid) {
            None => {
                first.insert(rule.sid, (&rule.source, false));
            }
            Some((source, warned)) if *source == rule.source => {
                if !*warned {
                    report.warnings.push(format!(
                        "SID {} appears more than once in source {source:?}; the update pipeline \
                         dedupe keeps the first occurrence and drops the later copy",
                        rule.sid
                    ));
                    if let Some(entry) = first.get_mut(&rule.sid) {
                        entry.1 = true;
                    }
                }
            }
            Some((source, _)) => {
                report.fatal = Some(format!(
                    "SID {} appears in both {source:?} and {:?}; disable one source in \
                     rules.sources[].enabled, disable one SID in disable.conf, or give the \
                     local rule a different SID",
                    rule.sid, rule.source
                ));
                return report;
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    const HTTP_RULE: &str = r#"alert http any any -> any any (msg:"ET POLICY test"; flow:established,to_server; content:"GET"; http_method; classtype:policy-violation; sid:2010935; rev:4; metadata: former_category POLICY, created_at 2020_01_01;)"#;

    fn rule(text: &str) -> Rule {
        parse_rule_line(text, "et/open", "test:1").unwrap()
    }

    fn rule_from(source: &str, text: &str) -> Rule {
        parse_rule_line(text, source, "test:1").unwrap()
    }

    #[test]
    fn parses_the_fields_enrichment_needs() {
        let rule = rule(HTTP_RULE);
        assert_eq!(rule.sid, 2010935);
        assert_eq!(rule.rev, Some(4));
        assert_eq!(rule.action, "alert");
        assert_eq!(rule.protocol, "http");
        assert_eq!(rule.header_direction, "->");
        assert_eq!(rule.direction, "to_server");
        assert_eq!(rule.msg.as_deref(), Some("ET POLICY test"));
        assert_eq!(rule.classtype.as_deref(), Some("policy-violation"));
        assert_eq!(
            rule.metadata,
            vec![
                ("former_category".to_owned(), "POLICY".to_owned()),
                ("created_at".to_owned(), "2020_01_01".to_owned()),
            ]
        );
        assert_eq!(rule.signature(), HTTP_RULE);
    }

    #[test]
    fn direction_falls_back_to_the_header_arrow() {
        let rule = rule("alert tcp any any <> any 80 (msg:\"bidir\"; sid:1; rev:1;)");
        assert_eq!(rule.direction, "<>");
    }

    #[test]
    fn escaped_semicolons_inside_values_survive() {
        let rule = rule(r#"alert dns any any -> any any (msg:"a\;b"; dns.query; sid:2;)"#);
        assert_eq!(rule.msg.as_deref(), Some("a;b"));
        assert_eq!(rule.rev, None);
    }

    #[test]
    fn a_quote_inside_a_quoted_value_does_not_swallow_the_options() {
        // Real ET rule: `pcre:"/^["']?post/Ri"`.
        let rule = rule(
            r#"alert http any any -> any any (msg:"pcre"; pcre:"/^["']?post/Ri"; sid:2029732; rev:2;)"#,
        );
        assert_eq!(rule.sid, 2029732);
        assert_eq!(rule.rev, Some(2));
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        let rules =
            parse_rule_text("# comment\n\nalert ip any any -> any any (sid:1;)\n", "s").unwrap();
        assert_eq!(rules.len(), 1);
    }

    #[test]
    fn lenient_parsing_skips_malformed_lines_and_keeps_valid_ones() {
        let text = concat!(
            "# comment\r\n",
            "\r\n",
            "alert dns any any -> any any (msg:\"IDN host\"; dns.query; content:\"例子.测试\"; sid:300000001; rev:1;)\r\n",
            "alert http any any -> any any (msg:\"hex\"; http.uri; content:\"|47 45 54|\"; sid:300000002; rev:1;)\r\n",
            "alert ip any any -> any any (msg:\"missing sid\";)\r\n",
            "not a rule at all\r\n",
            "alert http any any => any any (sid:300000003;)\r\n",
            "alert http any any -> 例子.测试 any (sid:300000004;)\r\n",
        );
        let parsed = parse_rule_text_lenient(text, "feed");
        assert_eq!(parsed.rules.len(), 2);
        assert_eq!(parsed.rules[0].sid, 300000001);
        assert_eq!(parsed.rules[0].msg.as_deref(), Some("IDN host"));
        assert_eq!(parsed.rules[1].sid, 300000002);
        assert_eq!(parsed.skipped, 4);
        assert_eq!(parsed.errors.len(), MAX_REPORTED_PARSE_ERRORS);
        assert!(parsed.errors[0].contains("feed:5"), "{:?}", parsed.errors);
        assert!(parsed.errors[1].contains("feed:6"), "{:?}", parsed.errors);
        let non_ascii = parse_rule_line(
            "alert http any any -> 例子.测试 any (sid:300000004;)",
            "feed",
            "feed:8",
        )
        .unwrap_err();
        assert!(
            matches!(non_ascii, ParseError::Syntax { .. }),
            "{non_ascii}"
        );
        assert!(non_ascii.to_string().contains("non-ASCII"), "{non_ascii}");
        assert!(!non_ascii.to_string().contains("例子"), "{non_ascii}");

        // Local rules and callers of the strict parser still fail loudly.
        let error = parse_rule_text(text, "local").unwrap_err();
        assert!(matches!(error, ParseError::MissingSid { .. }), "{error}");

        // No valid rules and only malformed lines yields an empty result;
        // the source pipeline treats an empty result as a failed source.
        let only_bad = parse_rule_text_lenient("not a rule\n", "feed");
        assert!(only_bad.rules.is_empty());
        assert_eq!(only_bad.skipped, 1);
        let empty = parse_rule_text_lenient("", "feed");
        assert!(empty.rules.is_empty());
        assert_eq!(empty.skipped, 0);
    }

    #[test]
    fn missing_or_zero_sid_is_an_error() {
        assert!(matches!(
            parse_rule_line("alert ip any any -> any any (msg:\"x\";)", "s", "o"),
            Err(ParseError::MissingSid { .. })
        ));
        assert!(matches!(
            parse_rule_line("alert ip any any -> any any (sid:0;)", "s", "o"),
            Err(ParseError::SidRange { .. })
        ));
    }

    #[test]
    fn malformed_headers_are_rejected() {
        assert!(parse_rule_line("alert ip any any -> any (sid:1;)", "s", "o").is_err());
        assert!(parse_rule_line("alert ip any any => any any (sid:1;)", "s", "o").is_err());
        assert!(parse_rule_line("beware ip any any -> any any (sid:1;)", "s", "o").is_err());
    }

    #[test]
    fn set_option_renders_a_valid_rule_again() {
        let mut parsed = rule(HTTP_RULE);
        parsed.set_option("rev", "9").unwrap();
        parsed.set_option("msg", "custom \"quoted\"").unwrap();
        parsed.set_option("action", "drop").unwrap();
        assert_eq!(parsed.rev, Some(9));
        assert_eq!(parsed.action, "drop");
        let reparsed = rule(&parsed.raw);
        assert_eq!(reparsed.sid, 2010935);
        assert_eq!(reparsed.rev, Some(9));
        assert_eq!(reparsed.action, "drop");
        assert_eq!(reparsed.msg.as_deref(), Some("custom \"quoted\""));
        assert!(parsed.set_option("sid", "1").is_err());
        assert!(parsed.set_option("content", "x").is_err());
    }

    #[test]
    fn option_escaping_round_trips_backslash_quote_and_semicolon() {
        let value = r#"a \ b "quoted" c;d"#;
        let escaped = escape_option_value(value);
        assert_eq!(escaped, r#"a \\ b \"quoted\" c\;d"#);
        assert_eq!(
            rule(&format!(
                "alert ip any any -> any any (msg:\"{escaped}\"; sid:1;)"
            ))
            .msg
            .as_deref(),
            Some(value)
        );
    }

    #[test]
    fn flow_client_server_spellings_are_normalised() {
        let server =
            rule("alert tcp any any -> any any (msg:\"x\"; flow:from_client,established; sid:1;)");
        assert_eq!(server.direction, "to_server");
        let client =
            rule("alert tcp any any -> any any (msg:\"x\"; flow:from_server,established; sid:2;)");
        assert_eq!(client.direction, "to_client");
    }

    #[test]
    fn selectors_match_the_documented_forms() {
        let rule = rule(HTTP_RULE);
        assert!(parse_selector("2010935").unwrap().matches(&rule));
        assert!(parse_selector("2000000-2799999").unwrap().matches(&rule));
        assert!(parse_selector("source:et/open").unwrap().matches(&rule));
        assert!(!parse_selector("source:local").unwrap().matches(&rule));
        assert!(
            parse_selector("re:policy-violation")
                .unwrap()
                .matches(&rule)
        );
        assert!(parse_selector("0").is_err());
        assert!(parse_selector("9-1").is_err());
        assert!(parse_selector("re:[").is_err());
    }

    #[test]
    fn disable_enable_and_modify_are_applied_in_that_order() {
        let dir = std::env::temp_dir().join(format!("sentinel-overrides-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("disable.conf"), "source:et/open\n# all of it\n").unwrap();
        std::fs::write(dir.join("enable.conf"), "2010935\n").unwrap();
        std::fs::write(dir.join("modify.conf"), "2010935 msg=\"changed\"\n").unwrap();

        let overrides = load_overrides(&dir).unwrap();
        let mut rules = vec![
            rule(HTTP_RULE),
            rule("alert ip any any -> any any (sid:2;)"),
        ];
        let report = overrides.apply(&mut rules).unwrap();
        assert_eq!(report.disabled, 1);
        assert_eq!(report.enabled, 1);
        assert_eq!(report.modified, 1);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].msg.as_deref(), Some("changed"));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn repo_local_rules_parse_strictly_and_use_the_documented_sid_range() {
        const LOCAL_RULES: &str =
            include_str!("../../../../deploy/rules/local/sentinel-local.rules");
        let rules = parse_rule_text(LOCAL_RULES, "local").unwrap();
        assert_eq!(rules.len(), 14, "expected the full 14-rule local rule set");

        let expected_sids: std::collections::BTreeSet<u32> = (9_001_001..=9_001_014).collect();
        let mut seen = std::collections::BTreeSet::new();
        let allowed_classtypes = [
            "attempted-dos",
            "attempted-admin",
            "web-application-attack",
            "trojan-activity",
            "unsuccessful-user",
        ];
        for rule in &rules {
            assert_eq!(rule.source, "local", "{}", rule.raw);
            assert!(rule.sid >= LOCAL_SID_MIN, "{}", rule.raw);
            assert!(
                (9_001_000..=9_001_999).contains(&rule.sid),
                "local rule SID must stay in the documented 9001000-9001999 range: {}",
                rule.raw
            );
            for (start, end, name) in [
                (9_100_001, 9_100_011, "behaviour"),
                (9_200_001, 9_200_099, "protocol anomaly"),
                (908_000_000, 908_999_999, "IPsum"),
                (903_200_000, 903_210_956, "sslbl-cert snapshot"),
            ] {
                assert!(
                    !(start..=end).contains(&rule.sid),
                    "local rule SID {} collides with reserved {name} range: {}",
                    rule.sid,
                    rule.raw
                );
            }
            assert!(
                seen.insert(rule.sid),
                "duplicate local rule SID {}",
                rule.sid
            );

            let msg = rule.msg.as_deref().unwrap_or_default();
            assert!(msg.starts_with("SENTINEL LOCAL "), "{}", rule.raw);
            assert!(!msg.starts_with("ET INFO "), "{}", rule.raw);
            let classtype = rule.classtype.as_deref().unwrap_or_default();
            assert!(
                allowed_classtypes.contains(&classtype),
                "unexpected classtype {classtype:?}: {}",
                rule.raw
            );

            // Evaluation runs both the default HOME_NET and a narrowed
            // HOME_NET; local rules must not depend on EXTERNAL_NET.
            assert!(!rule.source_addr.contains("$EXTERNAL_NET"), "{}", rule.raw);
            assert!(!rule.dest_addr.contains("$EXTERNAL_NET"), "{}", rule.raw);
            for forbidden in ["205.174.165.73", "192.168.10.50", "/dv/"] {
                assert!(
                    !rule.raw.contains(forbidden),
                    "local rule must not hard-code dataset literal {forbidden}: {}",
                    rule.raw
                );
            }
        }
        assert_eq!(seen, expected_sids);
        let ftp = rules.iter().find(|rule| rule.sid == 9_001_014).unwrap();
        assert!(
            ftp.raw
                .contains("threshold:type threshold, track by_dst, count 5, seconds 300"),
            "FTP response rule must track the attacking client (by_dst): {}",
            ftp.raw
        );
    }

    #[test]
    fn repo_local_rules_load_through_overrides_dir() {
        const LOCAL_RULES: &str =
            include_str!("../../../../deploy/rules/local/sentinel-local.rules");
        let dir = std::env::temp_dir().join(format!(
            "sentinel-repo-local-overrides-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sentinel-local.rules"), LOCAL_RULES).unwrap();

        let overrides = load_overrides(&dir).unwrap();
        assert_eq!(overrides.local.len(), 14);
        let mut rules = Vec::new();
        let report = overrides.apply(&mut rules).unwrap();
        assert_eq!(report.local, 14);
        assert_eq!(report.disabled, 0);
        assert_eq!(report.enabled, 0);
        assert_eq!(report.modified, 0);
        assert_eq!(rules.len(), 14);
        assert!(rules.iter().all(|rule| rule.source == "local"));
        let sids: std::collections::BTreeSet<u32> = rules.iter().map(|rule| rule.sid).collect();
        assert_eq!(sids, (9_001_001..=9_001_014).collect());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn local_rules_must_use_the_local_sid_range() {
        let dir = std::env::temp_dir().join(format!("sentinel-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("local.rules"),
            "alert ip any any -> any any (sid:9000101; rev:1;)\n",
        )
        .unwrap();
        let overrides = load_overrides(&dir).unwrap();
        assert_eq!(overrides.local.len(), 1);
        assert_eq!(overrides.local[0].source, "local");

        // modify.conf applies to local rules too.
        std::fs::write(dir.join("modify.conf"), "9000101 msg=\"local changed\"\n").unwrap();
        let overrides = load_overrides(&dir).unwrap();
        let mut rules = Vec::new();
        let report = overrides.apply(&mut rules).unwrap();
        assert_eq!(report.local, 1);
        assert_eq!(report.modified, 1);
        assert_eq!(rules[0].msg.as_deref(), Some("local changed"));

        std::fs::write(
            dir.join("local.rules"),
            "alert ip any any -> any any (sid:10; rev:1;)\n",
        )
        .unwrap();
        assert!(load_overrides(&dir).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_duplicate_sid_across_sources_is_fatal() {
        let a = rule("alert ip any any -> any any (sid:1;)");
        let mut b = rule("alert ip any any -> any any (sid:1;)");
        b.source = "local".to_owned();
        let report = find_sid_conflicts(&[a, b]);
        let message = report.fatal.expect("conflict");
        assert!(message.contains("SID 1"), "{message}");
        assert!(message.contains("local"), "{message}");
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn a_duplicate_sid_inside_one_source_is_a_warning() {
        // Standalone `find_sid_conflicts` only reports; the update pipeline
        // runs `dedupe_rules` first and keeps the first occurrence.
        let a = rule("alert ip any any -> any any (sid:1; msg:\"a\";)");
        let b = rule("alert ip any any -> any any (sid:1; msg:\"b\";)");
        let report = find_sid_conflicts(&[a, b]);
        assert!(report.fatal.is_none());
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("SID 1"));
        assert!(
            report.warnings[0].contains("first occurrence"),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn dedupe_keeps_the_first_rule_for_a_duplicate_sid_within_one_source() {
        let a = rule("alert ip any any -> any any (sid:1; msg:\"a\";)");
        let b = rule("alert ip any any -> any any (sid:1; msg:\"b\";)");
        let mut rules = vec![a, b];
        let report = dedupe_rules(&mut rules);
        assert_eq!(report.removed_same_sid, 1);
        assert_eq!(report.removed_same_content, 0);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].msg.as_deref(), Some("a"));
        assert_eq!(report.warnings.len(), 1);
        assert!(
            report.warnings[0].contains("SID 1"),
            "{:?}",
            report.warnings
        );
        let warning = &report.warnings[0];
        assert!(warning.contains("more than once"), "{warning}");
        assert!(warning.contains("first occurrence"), "{warning}");
        assert!(warning.contains("dropping the later copy"), "{warning}");
    }

    #[test]
    fn dedupe_keeps_the_first_rule_for_a_cross_source_sid_with_a_warning() {
        let first = rule_from(
            "first/source",
            "alert ip any any -> any any (sid:77; msg:\"first\";)",
        );
        let second = rule_from(
            "second/source",
            "alert ip any any -> any any (sid:77; msg:\"second\";)",
        );
        let mut rules = vec![first, second];
        let report = dedupe_rules(&mut rules);
        assert_eq!(report.removed_same_sid, 1);
        assert_eq!(report.removed_same_content, 0);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].source, "first/source");
        assert_eq!(report.warnings.len(), 1);
        let warning = &report.warnings[0];
        assert!(warning.contains("SID 77"), "{warning}");
        assert!(warning.contains("first/source"), "{warning}");
        assert!(warning.contains("second/source"), "{warning}");
        assert!(warning.contains("keeping the earlier copy"), "{warning}");
        assert!(warning.contains("dropping the later copy"), "{warning}");
        assert!(
            find_sid_conflicts(&rules).fatal.is_none(),
            "dedupe must leave no fatal conflict for the safety net"
        );
    }

    #[test]
    fn dedupe_does_not_warn_for_an_identical_duplicate_sid() {
        let first = rule_from("first", "alert ip any any -> any any (sid:5; rev:1;)");
        let second = rule_from("second", "alert ip any any -> any any (sid:5; rev:2;)");
        let mut rules = vec![first, second];
        let report = dedupe_rules(&mut rules);
        assert_eq!(report.removed_same_sid, 1);
        assert_eq!(rules.len(), 1);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(rules[0].source, "first");
    }

    #[test]
    fn dedupe_drops_different_sids_with_identical_detection_content() {
        let first = rule_from(
            "a",
            "alert tcp any any -> any any (msg:\"same\"; content:\"x\"; sid:10; rev:1;)",
        );
        let second = rule_from(
            "b",
            "alert tcp any any -> any any (msg:\"same\"; content:\"x\"; sid:11; rev:9;)",
        );
        let different = rule_from(
            "c",
            "alert tcp any any -> any any (msg:\"same\"; content:\"y\"; sid:12; rev:1;)",
        );
        let mut rules = vec![first, second, different];
        let report = dedupe_rules(&mut rules);
        assert_eq!(report.removed_same_sid, 0);
        assert_eq!(report.removed_same_content, 1);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules.iter().map(|rule| rule.sid).collect::<Vec<_>>(),
            vec![10, 12]
        );
    }

    #[test]
    fn dedupe_keeps_rules_with_different_content_in_order() {
        let first = rule_from("a", "alert tcp any any -> any any (sid:1; msg:\"a\";)");
        let second = rule_from("b", "alert tcp any any -> any any (sid:2; msg:\"b\";)");
        let third = rule_from("c", "alert udp any any -> any any (sid:3; msg:\"c\";)");
        let mut rules = vec![first, second, third];
        let report = dedupe_rules(&mut rules);
        assert_eq!(report.removed_same_sid, 0);
        assert_eq!(report.removed_same_content, 0);
        assert!(report.warnings.is_empty());
        assert_eq!(
            rules.iter().map(|rule| rule.sid).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn content_key_ignores_sid_and_rev_but_not_other_options() {
        let base = rule_from(
            "a",
            "alert tcp any any -> any any (msg:\"same\"; content:\"x\"; sid:1; rev:1; metadata: tag A;)",
        );
        let sid_and_rev_changed = rule_from(
            "a",
            "alert tcp any any -> any any (msg:\"same\"; content:\"x\"; sid:2; rev:7; metadata: tag A;)",
        );
        assert_eq!(content_key(&base), content_key(&sid_and_rev_changed));

        let content_changed = rule_from(
            "a",
            "alert tcp any any -> any any (msg:\"same\"; content:\"y\"; sid:1; rev:1; metadata: tag A;)",
        );
        assert_ne!(content_key(&base), content_key(&content_changed));

        let msg_changed = rule_from(
            "a",
            "alert tcp any any -> any any (msg:\"other\"; content:\"x\"; sid:1; rev:1; metadata: tag A;)",
        );
        assert_ne!(content_key(&base), content_key(&msg_changed));

        let option_reordered = rule_from(
            "a",
            "alert tcp any any -> any any (content:\"x\"; msg:\"same\"; sid:1; rev:1; metadata: tag A;)",
        );
        assert_ne!(content_key(&base), content_key(&option_reordered));
    }

    #[test]
    fn content_key_ignores_spacing_differences() {
        let compact = rule_from("a", "alert tcp any any -> any any (sid:1; msg:\"a\";)");
        let spaced = rule_from(
            "a",
            "alert   tcp  any any  -> any  any ( sid : 1 ;  msg : \"a\" ; )",
        );
        assert_eq!(content_key(&compact), content_key(&spaced));
    }
}
