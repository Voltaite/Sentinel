//! Parsing and validation of the model's first-verdict JSON.
//!
//! The model is asked to emit one JSON object, but real providers sometimes
//! wrap it in markdown fences or explanation prose. [`parse_verdict`] scans
//! for the first syntactically valid JSON object (respecting strings, escapes
//! and nested objects) and then validates each field independently.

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

/// Extract the first syntactically valid JSON object from `text`.
///
/// Scans for `{`, then tracks string literals, escapes and brace depth until
/// the matching `}` and confirms the slice parses as a JSON object. Braces
/// inside strings and nested objects do not end the candidate early, and
/// markdown fences/prose around the object are ignored by the scan. Both the
/// input window and the number of candidate starts are bounded so malicious
/// input with many `{` characters cannot cause quadratic work; oversized raw
/// text is rejected by [`parse_verdict`]'s scan window.
pub fn extract_first_json_object(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let scan_end = bytes.len().min(MAX_VERDICT_SCAN_BYTES);
    let mut candidates = 0usize;
    let mut start = 0usize;
    while start < scan_end {
        if bytes[start] != b'{' {
            start += 1;
            continue;
        }
        candidates += 1;
        if candidates > MAX_JSON_CANDIDATES {
            break;
        }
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
                        let end = start + offset + 1;
                        let candidate = &text[start..end];
                        if matches!(
                            serde_json::from_str::<Value>(candidate),
                            Ok(Value::Object(_))
                        ) {
                            return Some(candidate);
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
        start += 1;
    }
    None
}

/// Parse the model's first-verdict text into a bounded structure.
///
/// Returns `None` when no JSON object is found or when the core `verdict`
/// field is missing/invalid. Every other field is validated independently.
#[must_use]
pub fn parse_verdict(raw: &str) -> Option<AlertAiVerdict> {
    let object = extract_first_json_object(raw)?;
    let value: Value = serde_json::from_str(object).ok()?;
    let map = value.as_object()?;
    let verdict = map.get("verdict")?.as_str()?;
    if !matches!(verdict, "true_positive" | "false_positive" | "uncertain") {
        return None;
    }
    let confidence = match map.get("confidence") {
        Some(Value::Number(number)) => number
            .as_f64()
            .filter(|value| value.is_finite())
            .map_or(0, |value| value.round().clamp(0.0, 100.0) as u8),
        _ => 0,
    };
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
