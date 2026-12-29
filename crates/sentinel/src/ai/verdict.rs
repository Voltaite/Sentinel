//! Parsing and validation of the model's first-verdict JSON.
//!
//! The model is asked to emit one JSON object, but real providers sometimes
//! wrap it in markdown fences, explanation prose, `<think>` drafts or malformed
//! trailing commas. [`parse_verdict`] scans bounded candidate JSON objects
//! (respecting strings, escapes and nested objects), skips paired `<think>`
//! blocks, and validates each field independently until it finds a top-level
//! object with one of the three valid `verdict` values.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

/// Maximum number of `reasons` entries kept.
pub const MAX_REASONS: usize = 8;
/// Maximum characters of each `reasons` entry.
pub const MAX_REASON_CHARS: usize = 500;
/// Maximum characters of `summary`.
pub const MAX_SUMMARY_CHARS: usize = 1000;
/// Maximum characters of `suggested_action`.
pub const MAX_SUGGESTED_ACTION_CHARS: usize = 1000;
/// Maximum number of `missing_context` entries kept.
pub const MAX_MISSING_CONTEXT: usize = 8;
/// Maximum characters of each `missing_context` entry.
pub const MAX_MISSING_CONTEXT_CHARS: usize = 500;

/// Validated first-verdict payload.
///
/// `verdict` is the only mandatory field. Other fields whose JSON type is
/// wrong are discarded (falling back to empty / 0), and accepted values are
/// clamped/truncated to the documented bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AlertAiVerdict {
    /// `true_positive`, `false_positive` or `uncertain`.
    pub verdict: String,
    /// Confidence in 0..=100 (clamped).
    pub confidence: u8,
    /// Short conclusion summary (at most 1000 chars).
    pub summary: String,
    /// Supporting reasons (at most 8, each at most 500 chars).
    pub reasons: Vec<String>,
    /// Suggested next check for the operator (not a triage state change).
    pub suggested_action: String,
    /// Missing context notes (at most 8, each at most 500 chars).
    pub missing_context: Vec<String>,
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    text.chars().take(max_chars).collect()
}

fn string_list(value: Option<&Value>, max_items: usize, max_chars: usize) -> Vec<String> {
    let Some(Value::Array(items)) = value else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(Value::as_str)
        .take(max_items)
        .map(|item| truncate_chars(item, max_chars))
        .collect()
}

/// Maximum bytes of verdict text inspected for a JSON object.
const MAX_VERDICT_SCAN_BYTES: usize = 256 * 1024;
/// Maximum candidate `{` positions attempted, bounding pathological brace
/// input even when the text contains thousands of unmatched open braces.
const MAX_JSON_CANDIDATES: usize = 16;

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// Match a `<think>` or `</think>` tag (ASCII case-insensitive, allowing
/// surrounding whitespace inside the angle brackets such as `</think >`).
fn match_think_tag(bytes: &[u8], index: usize) -> Option<(bool, usize)> {
    if bytes.get(index) != Some(&b'<') {
        return None;
    }
    let mut cursor = index + 1;
    let closing = if bytes.get(cursor) == Some(&b'/') {
        cursor += 1;
        true
    } else {
        false
    };
    let tag = b"think";
    if cursor + tag.len() > bytes.len()
        || !bytes[cursor..cursor + tag.len()].eq_ignore_ascii_case(tag)
    {
        return None;
    }
    cursor += tag.len();
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'\r' | b'\n') {
        cursor += 1;
    }
    if bytes.get(cursor) == Some(&b'>') {
        Some((closing, cursor + 1))
    } else {
        None
    }
}

/// Linearly locate all paired `<think>...</think>` blocks within the bounded
/// scan window and report whether an unclosed `<think>` remains. Nesting is
/// tracked so nested tags do not leak draft text; stray closing tags are
/// ignored.
fn scan_think_blocks(text: &str) -> (Vec<(usize, usize)>, bool) {
    let limit = floor_char_boundary(text, text.len().min(MAX_VERDICT_SCAN_BYTES));
    let bytes = &text.as_bytes()[..limit];
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut depth = 0usize;
    let mut open_start = 0usize;
    // Quote state is only tracked inside a JSON object/array. This avoids
    // prose quotes (for example an unfinished `He said "`) poisoning the scan,
    // while tags inside JSON string literals are ignored for think depth.
    let mut containers: Vec<u8> = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' || matches!(byte, b'\n' | b'\r') {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' && !containers.is_empty() {
            in_string = true;
            escaped = false;
            index += 1;
            continue;
        }
        match byte {
            b'{' | b'[' => {
                containers.push(byte);
                index += 1;
                continue;
            }
            b'}' | b']' => {
                if let Some(&open) = containers.last()
                    && matches!((open, byte), (b'{', b'}') | (b'[', b']'))
                {
                    containers.pop();
                }
                index += 1;
                continue;
            }
            _ => {}
        }
        if let Some((closing, tag_end)) = match_think_tag(bytes, index) {
            if closing {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        ranges.push((open_start, tag_end));
                        containers.clear();
                        in_string = false;
                        escaped = false;
                    }
                }
            } else {
                if depth == 0 {
                    open_start = index;
                    containers.clear();
                    in_string = false;
                    escaped = false;
                }
                depth += 1;
            }
            index = tag_end;
        } else {
            index += 1;
        }
    }
    (ranges, depth > 0)
}

fn strip_think_blocks(text: &str, ranges: &[(usize, usize)]) -> String {
    let limit = floor_char_boundary(text, text.len().min(MAX_VERDICT_SCAN_BYTES));
    let mut stripped = String::with_capacity(limit);
    let mut cursor = 0usize;
    for &(start, end) in ranges {
        if start > cursor && start <= limit {
            stripped.push_str(&text[cursor..start]);
        }
        cursor = cursor.max(end);
    }
    if cursor < limit {
        stripped.push_str(&text[cursor..limit]);
    }
    stripped
}

fn find_object_end(bytes: &[u8], start: usize, scan_end: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    for (offset, byte) in bytes[start..scan_end].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match *byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(start + offset + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Remove trailing commas outside strings immediately before `}` or `]`.
/// This is deliberately minimal: no comments, single quotes or other relaxed
/// syntax are accepted.
fn strip_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_string = false;
    let mut escaped = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if in_string {
            out.push(byte);
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => {
                in_string = true;
                out.push(byte);
            }
            b',' => {
                let mut next = index + 1;
                while next < bytes.len() && matches!(bytes[next], b' ' | b'\t' | b'\n' | b'\r') {
                    next += 1;
                }
                if !matches!(bytes.get(next), Some(b'}' | b']')) {
                    out.push(byte);
                }
            }
            _ => out.push(byte),
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

fn parse_json_object_lenient(candidate: &str) -> Option<Value> {
    if let Ok(value @ Value::Object(_)) = serde_json::from_str::<Value>(candidate) {
        return Some(value);
    }
    let cleaned = strip_trailing_commas(candidate);
    if cleaned != candidate
        && let Ok(value @ Value::Object(_)) = serde_json::from_str::<Value>(&cleaned)
    {
        return Some(value);
    }
    None
}

fn normalize_verdict(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true_positive" => Some("true_positive"),
        "false_positive" => Some("false_positive"),
        "uncertain" => Some("uncertain"),
        _ => None,
    }
}

fn parse_confidence(value: Option<&Value>) -> u8 {
    let number = match value {
        Some(Value::Number(number)) => number.as_f64(),
        Some(Value::String(text)) => text.trim().parse::<f64>().ok(),
        _ => None,
    };
    number
        .filter(|value| value.is_finite())
        .map_or(0, |value| value.round().clamp(0.0, 100.0) as u8)
}

fn verdict_from_value(value: &Value) -> Option<AlertAiVerdict> {
    let map = value.as_object()?;
    let verdict = normalize_verdict(map.get("verdict")?.as_str()?)?;
    let confidence = parse_confidence(map.get("confidence"));
    let summary = map
        .get("summary")
        .and_then(Value::as_str)
        .map_or_else(String::new, |text| truncate_chars(text, MAX_SUMMARY_CHARS));
    let reasons = string_list(map.get("reasons"), MAX_REASONS, MAX_REASON_CHARS);
    let suggested_action = map
        .get("suggested_action")
        .and_then(Value::as_str)
        .map_or_else(String::new, |text| {
            truncate_chars(text, MAX_SUGGESTED_ACTION_CHARS)
        });
    let missing_context = string_list(
        map.get("missing_context"),
        MAX_MISSING_CONTEXT,
        MAX_MISSING_CONTEXT_CHARS,
    );
    Some(AlertAiVerdict {
        verdict: verdict.to_owned(),
        confidence,
        summary,
        reasons,
        suggested_action,
        missing_context,
    })
}

fn scan_verdict_objects(text: &str, skip_ranges: &[(usize, usize)]) -> Option<AlertAiVerdict> {
    let bytes = text.as_bytes();
    let scan_end = bytes.len().min(MAX_VERDICT_SCAN_BYTES);
    let mut candidates = 0usize;
    let mut start = 0usize;
    let mut range_index = 0usize;
    while start < scan_end {
        while range_index < skip_ranges.len() && skip_ranges[range_index].1 <= start {
            range_index += 1;
        }
        if let Some(&(range_start, range_end)) = skip_ranges.get(range_index)
            && start >= range_start
            && start < range_end
        {
            start = range_end.min(scan_end);
            continue;
        }
        if bytes[start] != b'{' {
            start += 1;
            continue;
        }
        candidates += 1;
        if candidates > MAX_JSON_CANDIDATES {
            break;
        }
        if let Some(end) = find_object_end(bytes, start, scan_end)
            && let Some(value) = parse_json_object_lenient(&text[start..end])
            && let Some(verdict) = verdict_from_value(&value)
        {
            return Some(verdict);
        }
        start += 1;
    }
    None
}

/// Scan for closed JSON object spans in one linear pass and test the latest
/// candidates first. Used when an unclosed `<think>` makes the boundary
/// ambiguous: draft verdicts inside the unfinished think should not win over a
/// later final verdict, and thousands of unmatched `{` must not exhaust the
/// forward candidate cap.
fn scan_last_verdict_object(text: &str) -> Option<AlertAiVerdict> {
    let bytes = text.as_bytes();
    let scan_end = bytes.len().min(MAX_VERDICT_SCAN_BYTES);
    let mut stack: Vec<usize> = Vec::new();
    let mut closed: VecDeque<(usize, usize)> = VecDeque::with_capacity(MAX_JSON_CANDIDATES);
    let mut in_string = false;
    let mut escaped = false;
    for (index, &byte) in bytes[..scan_end].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' || matches!(byte, b'\n' | b'\r') {
                in_string = false;
                escaped = false;
            }
            continue;
        }
        match byte {
            // Prose quotes before the first `{` must not poison JSON string
            // state; only quotes while an object is open are JSON delimiters.
            b'"' => {
                if !stack.is_empty() {
                    in_string = true;
                    escaped = false;
                }
            }
            b'{' => stack.push(index),
            b'}' => {
                if let Some(start) = stack.pop() {
                    if closed.len() == MAX_JSON_CANDIDATES {
                        closed.pop_front();
                    }
                    closed.push_back((start, index + 1));
                }
            }
            _ => {}
        }
    }
    for (start, end) in closed.into_iter().rev() {
        if let Some(value) = parse_json_object_lenient(&text[start..end])
            && let Some(verdict) = verdict_from_value(&value)
        {
            return Some(verdict);
        }
    }
    None
}

/// Parse the model's first-verdict text into a bounded structure.
///
/// Returns `None` when no JSON object containing a valid top-level `verdict`
/// is found. All paired `<think>...</think>` blocks inside the bounded scan
/// window are skipped on the first pass; if none are found, paired think
/// blocks are stripped and the bounded scan is retried. An unclosed `<think>`
/// switches to a single-pass last-candidate scan so its drafts and unmatched
/// braces cannot hide or replace a later final verdict.
#[must_use]
pub fn parse_verdict(raw: &str) -> Option<AlertAiVerdict> {
    let (think_ranges, has_unclosed) = scan_think_blocks(raw);
    if has_unclosed {
        let bounded = &raw[..floor_char_boundary(raw, raw.len().min(MAX_VERDICT_SCAN_BYTES))];
        let cleaned = if think_ranges.is_empty() {
            bounded.to_owned()
        } else {
            strip_think_blocks(bounded, &think_ranges)
        };
        return scan_last_verdict_object(&cleaned);
    }
    if let Some(verdict) = scan_verdict_objects(raw, &think_ranges) {
        return Some(verdict);
    }
    if !think_ranges.is_empty() {
        let stripped = strip_think_blocks(raw, &think_ranges);
        return scan_verdict_objects(&stripped, &[]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_fenced_json() {
        let raw = r#"{"verdict":"true_positive","confidence":85,"summary":"疑似真实攻击","reasons":["证据1","证据2"],"suggested_action":"检查主机","missing_context":["资产信息"]}"#;
        let parsed = parse_verdict(raw).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 85);
        assert_eq!(parsed.summary, "疑似真实攻击");
        assert_eq!(parsed.reasons, vec!["证据1", "证据2"]);
        assert_eq!(parsed.suggested_action, "检查主机");
        assert_eq!(parsed.missing_context, vec!["资产信息"]);

        let fenced = format!("Here is the result:\n```json\n{raw}\n```\nThanks.");
        assert_eq!(parse_verdict(&fenced).unwrap(), parsed);
    }

    #[test]
    fn braces_inside_strings_and_nested_objects_do_not_break_scanning() {
        let raw = r#"prefix {"verdict":"false_positive","confidence":99,"summary":"a } { \"quote\"","reasons":["x } y"],"extra":{"nested":true}} suffix"#;
        let parsed = parse_verdict(raw).unwrap();
        assert_eq!(parsed.verdict, "false_positive");
        assert_eq!(parsed.summary, "a } { \"quote\"");
        assert_eq!(parsed.reasons, vec!["x } y"]);

        // Prose braces before the actual object are skipped.
        let noisy = r#"Use {not json} and then {"verdict":"uncertain","summary":"ok"}."#;
        let parsed = parse_verdict(noisy).unwrap();
        assert_eq!(parsed.verdict, "uncertain");
        assert_eq!(parsed.summary, "ok");
    }

    #[test]
    fn wrong_types_discard_only_the_bad_field() {
        let raw = r#"{"verdict":"uncertain","confidence":"high","summary":123,"reasons":"nope","suggested_action":["x"],"missing_context":[1,"缺资产",null]}"#;
        let parsed = parse_verdict(raw).unwrap();
        assert_eq!(parsed.verdict, "uncertain");
        assert_eq!(parsed.confidence, 0);
        assert!(parsed.summary.is_empty());
        assert!(parsed.reasons.is_empty());
        assert!(parsed.suggested_action.is_empty());
        assert_eq!(parsed.missing_context, vec!["缺资产"]);

        // Invalid/missing core verdict fails the whole parse.
        assert!(parse_verdict(r#"{"verdict":"maybe"}"#).is_none());
        assert!(parse_verdict(r#"{"summary":"no verdict"}"#).is_none());
        assert!(parse_verdict(r#"{"verdict":123}"#).is_none());
        assert!(parse_verdict("not json at all").is_none());
        assert!(parse_verdict(r#"["array"]"#).is_none());
        assert!(parse_verdict("{}").is_none());
    }

    #[test]
    fn clamps_confidence_and_bounds_fields() {
        let long_summary = "s".repeat(1500);
        let long_reason = "r".repeat(700);
        let long_action = "a".repeat(1500);
        let long_missing = "m".repeat(700);
        let reasons: Vec<String> = (0..12).map(|_| format!("\"{long_reason}\"")).collect();
        let missing: Vec<String> = (0..12).map(|_| format!("\"{long_missing}\"")).collect();
        let raw = format!(
            r#"{{"verdict":"true_positive","confidence":150,"summary":"{long_summary}","reasons":[{}],"suggested_action":"{long_action}","missing_context":[{}]}}"#,
            reasons.join(","),
            missing.join(",")
        );
        let parsed = parse_verdict(&raw).unwrap();
        assert_eq!(parsed.confidence, 100);
        assert_eq!(parsed.summary.chars().count(), MAX_SUMMARY_CHARS);
        assert_eq!(parsed.reasons.len(), MAX_REASONS);
        assert_eq!(parsed.reasons[0].chars().count(), MAX_REASON_CHARS);
        assert_eq!(
            parsed.suggested_action.chars().count(),
            MAX_SUGGESTED_ACTION_CHARS
        );
        assert_eq!(parsed.missing_context.len(), MAX_MISSING_CONTEXT);
        assert_eq!(
            parsed.missing_context[0].chars().count(),
            MAX_MISSING_CONTEXT_CHARS
        );

        let negative = r#"{"verdict":"uncertain","confidence":-5}"#;
        assert_eq!(parse_verdict(negative).unwrap().confidence, 0);
    }

    #[test]
    fn paired_think_blocks_are_not_final_verdict_and_real_verdict_is_found() {
        let raw = r#"<think>draft {"verdict":"false_positive","confidence":10,"summary":"draft"}</think>
final {"verdict":"true_positive","confidence":90,"summary":"real"}"#;
        let parsed = parse_verdict(raw).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 90);
        assert_eq!(parsed.summary, "real");

        // Only a draft inside paired think: no final verdict exists.
        assert!(parse_verdict(r#"<think>{"verdict":"false_positive"}</think>"#).is_none());

        // An unclosed think tag must not hide the answer JSON.
        let unclosed = format!(
            "<think>still thinking without close\n{}",
            r#"{"verdict":"uncertain","confidence":42,"summary":"answer"}"#
        );
        let parsed = parse_verdict(&unclosed).unwrap();
        assert_eq!(parsed.verdict, "uncertain");
        assert_eq!(parsed.confidence, 42);
    }

    #[test]
    fn think_draft_with_many_braces_does_not_exhaust_candidates() {
        let draft = format!(
            "<think>{} {{\"verdict\":\"false_positive\"}}</think>",
            "{".repeat(10_000)
        );
        let raw = format!(
            "{draft}\n{}",
            r#"{"verdict":"true_positive","confidence":88,"summary":"after think"}"#
        );
        let parsed = parse_verdict(&raw).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 88);
    }

    #[test]
    fn skips_leading_non_verdict_objects_and_wrapper_objects() {
        let leading = r#"{"note":"x","nested":{"a":1}} {"verdict":"maybe"} {"verdict":"true_positive","confidence":81}"#;
        let parsed = parse_verdict(leading).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 81);

        let wrapper =
            r#"{"result":{"verdict":"false_positive","confidence":77,"summary":"wrapped"}}"#;
        let parsed = parse_verdict(wrapper).unwrap();
        assert_eq!(parsed.verdict, "false_positive");
        assert_eq!(parsed.confidence, 77);
        assert_eq!(parsed.summary, "wrapped");
    }

    #[test]
    fn all_paired_think_blocks_beyond_four_are_skipped() {
        let mut raw = String::new();
        for index in 0..6 {
            raw.push_str(&format!(
                "<think>draft {index} {{\"verdict\":\"false_positive\"}}</think>\n"
            ));
        }
        raw.push_str(r#"{"verdict":"true_positive","confidence":84,"summary":"final"}"#);
        let parsed = parse_verdict(&raw).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 84);
    }

    #[test]
    fn unclosed_think_prefers_later_verdict_and_ignores_brace_flood() {
        let draft_then_real = r#"<think>draft {"verdict":"false_positive","confidence":10} maybe more {"verdict":"true_positive","confidence":91,"summary":"final"}"#;
        let parsed = parse_verdict(draft_then_real).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 91);

        let flood = format!(
            "<think>{} {}",
            "{".repeat(10_000),
            r#"{"verdict":"true_positive","confidence":87,"summary":"after flood"}"#
        );
        let parsed = parse_verdict(&flood).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 87);
    }

    #[test]
    fn nested_and_whitespace_think_tags_do_not_panic() {
        let nested = r#"<think >draft <think>nested {"verdict":"false_positive"}</think> more</think >
{"verdict":"true_positive","confidence":73}"#;
        let parsed = parse_verdict(nested).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 73);

        // Stray/unbalanced tags are tolerated without panicking.
        for raw in [
            "</think>",
            " Antwort </think > text",
            "<think><think>",
            "<think>draft only",
        ] {
            let _ = parse_verdict(raw);
        }
    }

    #[test]
    fn think_tags_inside_json_strings_do_not_break_boundaries() {
        // Unclosed think: a `</think>` literal inside the final JSON summary
        // must not be treated as the real closing tag.
        let unclosed_with_close_literal = r#"<think>thinking...
{"verdict":"true_positive","confidence":90,"summary":"log contains </think> text"}"#;
        let parsed = parse_verdict(unclosed_with_close_literal).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 90);
        assert_eq!(parsed.summary, "log contains </think> text");

        // Paired think: tag literals inside JSON strings must not close the
        // block early or expose the draft verdict as final.
        let paired = r#"<think>draft {"note":"literal </think> and <think> tags"} {"verdict":"false_positive","confidence":10,"summary":"draft"}</think>
{"verdict":"true_positive","confidence":92,"summary":"final"}"#;
        let parsed = parse_verdict(paired).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 92);
        assert_eq!(parsed.summary, "final");

        // A `<think>` literal in a JSON string inside the only paired block
        // must not turn it into an unclosed think and leak the draft.
        let paired_only =
            r#"<think>{"note":"<think>"} {"verdict":"false_positive","confidence":10}</think>"#;
        assert!(parse_verdict(paired_only).is_none());

        // Balanced think tag literals inside the final JSON string are kept.
        let summary_literals = r#"{"verdict":"true_positive","confidence":88,"summary":"shows <think>draft</think> literal"}"#;
        let parsed = parse_verdict(summary_literals).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.summary, "shows <think>draft</think> literal");

        // Uppercase and spaced tag syntax remains recognized.
        let mixed_case = "<THINK>draft {\"verdict\":\"false_positive\"}</THINK >\n{\"verdict\":\"true_positive\",\"confidence\":77}";
        let parsed = parse_verdict(mixed_case).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 77);
    }

    #[test]
    fn unclosed_think_prose_quotes_do_not_poison_json_scanning() {
        let prose_quote = "<think>He said \"unfinished\n{\"verdict\":\"true_positive\",\"confidence\":90,\"summary\":\"ok\"}";
        let parsed = parse_verdict(prose_quote).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 90);
        assert_eq!(parsed.summary, "ok");

        let escaped = r#"<think>He said "unfinished draft {"verdict":"false_positive","confidence":10,"summary":"quote \" and } brace"} trailing "
{"verdict":"uncertain","confidence":65,"summary":"middle"}
and final {"verdict":"true_positive","confidence":93,"summary":"done \"ok\" }"}"#;
        let parsed = parse_verdict(escaped).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 93);
        assert_eq!(parsed.summary, "done \"ok\" }");

        // Documented heuristic: with no later answer, the only closed draft
        // candidate in an unclosed think is still used.
        let only_draft =
            r#"<think>draft {"verdict":"false_positive","confidence":11,"summary":"only draft"}"#;
        let parsed = parse_verdict(only_draft).unwrap();
        assert_eq!(parsed.verdict, "false_positive");
        assert_eq!(parsed.confidence, 11);
        assert_eq!(parsed.summary, "only draft");
    }

    #[test]
    fn accepts_trailing_commas_verdict_case_and_numeric_string_confidence() {
        let raw = r#"{"verdict":" True_Positive ","confidence":"85","summary":"a, ]","reasons":["ok",],"missing_context":[],}"#;
        let parsed = parse_verdict(raw).unwrap();
        assert_eq!(parsed.verdict, "true_positive");
        assert_eq!(parsed.confidence, 85);
        assert_eq!(parsed.summary, "a, ]");
        assert_eq!(parsed.reasons, vec!["ok"]);

        let tricky = r#"{"verdict":"uncertain","confidence":60,"summary":"escaped \" quote, } and , ]","reasons":["x \" , }",],"missing_context":[],}"#;
        let parsed = parse_verdict(tricky).unwrap();
        assert_eq!(parsed.verdict, "uncertain");
        assert_eq!(parsed.confidence, 60);
        assert_eq!(parsed.summary, "escaped \" quote, } and , ]");
        assert_eq!(parsed.reasons, vec!["x \" , }"]);

        for (input, expected) in [
            ("FALSE_POSITIVE", "false_positive"),
            ("\\tuncertain\\n", "uncertain"),
            (" True_Positive ", "true_positive"),
        ] {
            let raw = format!(r#"{{"verdict":"{input}"}}"#);
            assert_eq!(parse_verdict(&raw).unwrap().verdict, expected);
        }
        assert!(parse_verdict(r#"{"verdict":"不确定"}"#).is_none());
        assert_eq!(
            parse_verdict(r#"{"verdict":"uncertain","confidence":" 150 "}"#)
                .unwrap()
                .confidence,
            100
        );
        assert_eq!(
            parse_verdict(r#"{"verdict":"uncertain","confidence":"n/a"}"#)
                .unwrap()
                .confidence,
            0
        );
    }

    #[test]
    fn truncated_json_without_closing_brace_is_not_parsed() {
        assert!(
            parse_verdict(r#"{"verdict":"true_positive","confidence":90,"summary":"x"#).is_none()
        );
        assert!(
            parse_verdict(r#"{"verdict":"true_positive","confidence":90,"reasons":["x""#).is_none()
        );
    }

    #[test]
    fn malicious_brace_input_is_bounded() {
        let evil = "{".repeat(50_000);
        assert!(parse_verdict(&evil).is_none());
        let nested_invalid = format!("{}invalid", "{".repeat(10_000));
        assert!(parse_verdict(&nested_invalid).is_none());
        // A valid object after many unrelated candidates is still not found
        // beyond the candidate cap, but the parser returns quickly.
        let many_empty = format!("{}\n{}", "{}".repeat(100), r#"{"verdict":"uncertain"}"#);
        assert!(parse_verdict(&many_empty).is_none());

        let oversized = format!(
            " {}{}",
            "x".repeat(MAX_VERDICT_SCAN_BYTES + 10),
            r#"{"verdict":"uncertain"}"#
        );
        assert!(parse_verdict(&oversized).is_none());
    }
}
