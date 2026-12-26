//! Exact token-boundary matching and record-boundary detection for key-linked fact search.
use super::json::{self, JsonNode};

const MAX_ANCHOR_BYTES: usize = 64;
const RECORD_HEADERS: &[&str] = &[
    "event", "proof", "record", "item", "tx", "req", "order", "job", "task", "case", "step",
];
const LEVEL_PREFIXES: &[&str] = &[
    "INFO", "WARN", "WARNING", "ERROR", "DEBUG", "TRACE", "FATAL", "[INFO]", "[WARN]", "[ERROR]",
    "[DEBUG]", "[TRACE]",
];
const KEY_FIELDS: &[&str] = &[
    "id", "key", "event", "proof", "event_id", "proof_id", "req_id", "request_id", "trace_id",
    "tx_id", "order_id", "job_id", "item_id", "case_id", "correlation_id", "span_id", "run_id",
];

/// Compact label summarizing the anchor context around a matched key (e.g. `event 01`, `proof=01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MatchAnchor {
    pub(super) label: String,
    pub(super) is_json_object: bool,
}

pub(super) fn daemon_pattern(key: &str) -> String {
    let plain = escape_regex(key);
    let body = match json_escape_inner(key) {
        Some(escaped) => format!("(?:{plain}|{})", escape_regex(&escaped)),
        None => plain,
    };
    let left = r#"(?:^|[\s"'`(\[{<,;=|:])"#;
    let right = r#"(?:$|[\s"'`)\]},;|]|:(?:\s|$))"#;
    format!("(?m){left}{body}{right}")
}

pub(super) fn line_matches_key(line: &str, key: &str) -> Option<MatchAnchor> {
    if let Some(entries) = json::parse_object(line) {
        let label = match_json_entries(&entries, key)?;
        return Some(MatchAnchor {
            label: cap_anchor(&label),
            is_json_object: true,
        });
    }
    let at = find_delimited_key(line, key)?;
    let label = plain_anchor(line, at, key);
    Some(MatchAnchor {
        label: cap_anchor(&label),
        is_json_object: false,
    })
}

pub(super) fn match_json_entries(entries: &[(String, JsonNode)], key: &str) -> Option<String> {
    let kind_hint = entries.iter().find_map(|(k, v)| match v {
        JsonNode::Scalar(s) if matches!(k.as_str(), "kind" | "type") && s.len() <= 24 => {
            Some(s.as_str())
        }
        JsonNode::Scalar(_) | JsonNode::Object(_) | JsonNode::Array(_) => None,
    });
    find_in_json(entries, key, kind_hint)
}

fn find_in_json(
    entries: &[(String, JsonNode)],
    key: &str,
    kind_hint: Option<&str>,
) -> Option<String> {
    for (field, value) in entries {
        match value {
            JsonNode::Scalar(text) if text == key => {
                let label = match kind_hint {
                    Some(kind) if kind != field => format!("{kind} {field}={key}"),
                    Some(_) | None => format!("{field}={key}"),
                };
                return Some(label);
            }
            JsonNode::Scalar(text) => {
                if let Some(at) = find_delimited_key(text, key) {
                    return Some(plain_anchor(text, at, key));
                }
            }
            JsonNode::Object(child) => {
                if let Some(found) = find_in_json(child, key, kind_hint) {
                    return Some(found);
                }
            }
            JsonNode::Array(items) => {
                for item in items {
                    if let JsonNode::Scalar(text) = item
                        && (text == key || find_delimited_key(text, key).is_some())
                    {
                        return Some(format!("{field}={key}"));
                    }
                }
            }
        }
    }
    None
}

pub(super) fn find_delimited_key(text: &str, key: &str) -> Option<usize> {
    if key.is_empty() {
        return None;
    }
    for (start, _) in text.match_indices(key) {
        let end = start + key.len();
        if boundaries_match(text, start, end, key) {
            return Some(start);
        }
    }
    None
}

fn boundaries_match(text: &str, start: usize, end: usize, key: &str) -> bool {
    let left = text.get(..start).and_then(|s| s.chars().next_back());
    let right = text.get(end..).and_then(|s| s.chars().next());
    let left_ok = match left {
        None => true,
        Some(':') => !is_clock_prefix(text, start, key),
        Some(ch) => is_left_delim(ch),
    };
    let right_ok = match right {
        None => true,
        Some(':') => text
            .get(end + 1..)
            .is_none_or(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace)),
        Some(ch) => is_right_delim(ch),
    };
    if !left_ok || !right_ok {
        return false;
    }
    !is_doubled_wrapper(text, start, end, left, right, key)
}

fn is_clock_prefix(text: &str, start: usize, key: &str) -> bool {
    if !key.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    text.get(..start.saturating_sub(1))
        .and_then(|s| s.chars().next_back())
        .is_some_and(|ch| ch.is_ascii_digit())
}

fn is_doubled_wrapper(
    text: &str,
    start: usize,
    end: usize,
    left: Option<char>,
    right: Option<char>,
    key: &str,
) -> bool {
    let (Some(l), Some(r)) = (left, right) else {
        return false;
    };
    let expected_close = match l {
        '[' => Some(']'),
        '(' => Some(')'),
        '{' => Some('}'),
        '<' => Some('>'),
        '"' => Some('"'),
        '\'' => Some('\''),
        '`' => Some('`'),
        _ => None,
    };
    let Some(close) = expected_close else {
        return false;
    };
    if r != close {
        return false;
    }
    if key.starts_with(l) && key.ends_with(close) {
        return true;
    }
    let outer_left = text
        .get(..start.saturating_sub(l.len_utf8()))
        .and_then(|s| s.chars().next_back());
    let outer_right = text
        .get(end + r.len_utf8()..)
        .and_then(|s| s.chars().next());
    outer_left == Some(l) && outer_right == Some(close)
}

fn is_left_delim(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '(' | '[' | '{' | '<' | ',' | ';' | '=' | '|')
}

fn is_right_delim(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | ')' | ']' | '}' | '>' | ',' | ';' | '|')
}

fn plain_anchor(line: &str, key_start: usize, key: &str) -> String {
    let before = line.get(..key_start).unwrap_or("");
    let left_delim = before.chars().next_back();
    if matches!(left_delim, Some('=' | ':')) {
        let trimmed = before.trim_end_matches(['=', ':', ' ', '\t']);
        if let Some(word) = last_ident_token(trimmed) {
            return format!("{word}={key}");
        }
    }
    let trimmed = before.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '[' | '{' | '<')
    });
    if let Some(word) = last_ident_token(trimmed)
        && !looks_like_timestamp(word)
    {
        return format!("{word} {key}");
    }
    key.to_owned()
}

fn last_ident_token(text: &str) -> Option<&str> {
    let token = text
        .rsplit(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '|' | '{' | '[' | '('))
        .next()?
        .trim_matches(|c: char| matches!(c, '"' | '\'' | ':' | '=' | '[' | ']' | '(' | ')'));
    if token.is_empty() || token.len() > 24 || token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(token)
}

fn cap_anchor(label: &str) -> String {
    if label.len() <= MAX_ANCHOR_BYTES {
        return label.to_owned();
    }
    let end = label.floor_char_boundary(MAX_ANCHOR_BYTES);
    format!("{}…", label.get(..end).unwrap_or(""))
}

pub(super) fn starts_new_record(line: &str, key: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with('{') || looks_like_timestamp(trimmed) {
        return true;
    }
    let first = trimmed.split_whitespace().next().unwrap_or("");
    if LEVEL_PREFIXES.contains(&first) {
        return true;
    }
    let lower = first.to_ascii_lowercase();
    if RECORD_HEADERS.contains(&lower.as_str()) {
        return true;
    }
    if let Some((lhs, rhs)) = first.split_once(['=', ':'])
        && is_conflicting_pair(lhs, rhs, key)
    {
        return true;
    }
    trimmed
        .split_whitespace()
        .any(|tok| tok.split_once('=').is_some_and(|(lhs, rhs)| is_conflicting_pair(lhs, rhs, key)))
}

fn is_conflicting_pair(lhs: &str, rhs: &str, key: &str) -> bool {
    let name = lhs.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '|'));
    if !KEY_FIELDS.contains(&name.to_ascii_lowercase().as_str()) {
        return false;
    }
    let val = rhs.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '|'));
    !val.is_empty() && val != key
}

pub(super) fn is_continuation_line(line: &str) -> bool {
    if line.starts_with([' ', '\t']) {
        return true;
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    // An unindented continuation must look like a pure field assignment (`k=v` or `k: v`).
    if let Some((lhs, rhs)) = trimmed.split_once('=') {
        return is_field_ident(lhs) && !rhs.is_empty();
    }
    if let Some((lhs, rhs)) = trimmed.split_once(':') {
        return is_field_ident(lhs) && !rhs.trim().is_empty() && !rhs.starts_with(['/', ':']);
    }
    false
}

fn is_field_ident(raw: &str) -> bool {
    let name = raw.trim_matches('"');
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !name.bytes().all(|b| b.is_ascii_digit())
}

fn looks_like_timestamp(text: &str) -> bool {
    let trimmed = text.trim_start_matches('[');
    let bytes = trimmed.as_bytes();
    bytes.len() >= 8
        && bytes.first().is_some_and(u8::is_ascii_digit)
        && bytes.get(1).is_some_and(u8::is_ascii_digit)
        && (bytes.get(2) == Some(&b':') || bytes.get(4) == Some(&b'-'))
}

fn escape_regex(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len() + 8);
    for ch in literal.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn json_escape_inner(literal: &str) -> Option<String> {
    if !literal.contains(['"', '\\']) {
        return None;
    }
    let mut out = String::with_capacity(literal.len() + 4);
    for ch in literal.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    Some(out)
}
