//! Pure JSON framing and conservative single-line isolation for mixed local transcripts.
//!
//! Pure malformed JSON documents, multi-line broken JSON, JSONL payloads, PEM spans,
//! and unclear container/string boundaries always fail closed.

use std::ops::Range;

use serde_json::value::RawValue;

use super::json_node::JsonNode;

mod frame;
mod quotes;
mod scan;
pub use frame::{JsonFrame, json_frame};
pub use quotes::MultilineQuoteState;
use frame::damaged_prefix;

/// Fixed, non-leaking replacement emitted in place of an isolated malformed private JSON line.
pub const OMITTED_MALFORMED_JSON_LINE: &str = "[broxy: omitted malformed private JSON line]";

/// One segment of a mixed local transcript after safe line-level isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MixedSegment {
    Kept(Range<usize>),
    Omitted { line_ending: &'static str },
}

/// Verified isolation plan for a mixed local transcript containing self-contained malformed JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MixedIsolationPlan {
    pub segments: Vec<MixedSegment>,
    pub omitted_lines: usize,
}

/// Plans conservative line-level isolation for a mixed local transcript that failed strict JSON
/// redaction. Returns `None` whenever boundaries are ambiguous or the input is a pure document.
#[must_use]
pub fn plan_mixed_isolation(text: &str) -> Option<MixedIsolationPlan> {
    let mut raw_lines = Vec::new();
    let mut offset = 0usize;
    for slice in text.split_inclusive('\n') {
        let end = offset.checked_add(slice.len())?;
        let (body, line_ending) = split_line_ending(slice);
        raw_lines.push((offset..end, body, line_ending));
        offset = end;
    }
    if raw_lines.len() < 2 {
        return None;
    }

    let mut segments: Vec<MixedSegment> = Vec::new();
    let mut omitted_lines = 0usize;
    let mut has_plain_kept = false;
    for (range, body, line_ending) in raw_lines {
        if line_has_json_error(body) {
            if !is_self_contained_problem_line(body) {
                return None;
            }
            omitted_lines = omitted_lines.checked_add(1)?;
            segments.push(MixedSegment::Omitted { line_ending });
        } else {
            if is_non_json_text_line(body) {
                has_plain_kept = true;
            }
            if let Some(MixedSegment::Kept(prev)) = segments.last_mut()
                && prev.end == range.start
            {
                prev.end = range.end;
            } else {
                segments.push(MixedSegment::Kept(range));
            }
        }
    }
    if omitted_lines == 0 || !has_plain_kept {
        return None;
    }

    for (idx, seg) in segments.iter().enumerate() {
        let MixedSegment::Kept(range) = seg else {
            continue;
        };
        let block = text.get(range.clone())?;
        if scan::has_unbalanced_pem(block) {
            return None;
        }
        let next_is_omitted = matches!(segments.get(idx + 1), Some(MixedSegment::Omitted { .. }));
        if next_is_omitted && block_ends_with_open_context(block) {
            return None;
        }
        let prev_is_omitted = idx > 0
            && matches!(segments.get(idx - 1), Some(MixedSegment::Omitted { .. }));
        if prev_is_omitted
            && let Some(first_non_empty) = block.lines().find(|line| !line.trim().is_empty())
            && line_starts_with_closing_fragment(first_non_empty)
        {
            return None;
        }
    }
    Some(MixedIsolationPlan {
        segments,
        omitted_lines,
    })
}

/// Returns true iff a single line (without line terminator) fails strict JSON checks on its own.
#[must_use]
pub fn line_has_json_error(body: &str) -> bool {
    line_has_json_error_depth(body, 0)
}

fn line_has_json_error_depth(body: &str, depth: u8) -> bool {
    let mut rest = body;
    while !rest.is_empty() {
        match json_frame(rest, true) {
            Ok(JsonFrame::Text) => return false,
            Ok(JsonFrame::Pending(_)) | Err(_) => return true,
            Ok(JsonFrame::Complete(span)) => {
                if depth >= 4 {
                    return true;
                }
                let Some(doc) = rest.get(span.clone()) else {
                    return true;
                };
                let Ok(node) = super::guard_json::parse(doc.as_bytes()) else {
                    return true;
                };
                if node_has_nested_json_error(&node, depth + 1) {
                    return true;
                }
                rest = rest.get(span.end..).unwrap_or("");
            }
        }
    }
    false
}

fn node_has_nested_json_error(node: &JsonNode, depth: u8) -> bool {
    match node {
        JsonNode::Array(items) => items
            .iter()
            .any(|item| node_has_nested_json_error(item, depth)),
        JsonNode::Object(map) => map
            .values()
            .any(|val| node_has_nested_json_error(val, depth)),
        JsonNode::String(text) if text.contains(['{', '[']) => {
            line_has_json_error_depth(text, depth)
        }
        JsonNode::String(_) | JsonNode::Null | JsonNode::Bool(_) | JsonNode::Number(_) => false,
    }
}

/// Returns true iff `body` is a provably self-contained single-line problem line with closed
/// JSON containers, balanced delimiters/quotes, and no multi-line opener/closer or PEM markers.
#[must_use]
pub fn is_self_contained_problem_line(body: &str) -> bool {
    if body.is_empty()
        || body.contains(['\n', '\r', '\0'])
        || body.contains("-----BEGIN")
        || body.contains("-----END")
        || body.contains("{{ref:")
        || !line_has_json_error(body)
    {
        return false;
    }

    let mut gaps: Vec<&str> = Vec::new();
    let mut gap_start = 0usize;
    let mut search_from = 0usize;
    let mut saw_container = false;

    while search_from < body.len() {
        let Some(rel) = body[search_from..].find(['{', '[']) else {
            break;
        };
        let start = search_from + rel;
        let tail = &body[start..];
        let mut items = serde_json::Deserializer::from_str(tail).into_iter::<&RawValue>();
        match items.next() {
            Some(Ok(raw)) => {
                let prefix = &body[..start];
                if scan::is_json_member_prefix(prefix) {
                    return false;
                }
                let end = start + raw.get().len();
                if prefix.trim().is_empty() && body[end..].trim() == "," {
                    return false;
                }
                gaps.push(&body[gap_start..start]);
                saw_container = true;
                gap_start = end;
                search_from = end;
            }
            Some(Err(e)) => {
                let fragment = damaged_prefix(tail, &e);
                let trimmed = tail.get(1..).unwrap_or("").trim_start();
                let looks_json = e.is_eof()
                    || (tail.starts_with('{') && (trimmed.starts_with('"') || fragment.contains(':')))
                    || (tail.starts_with('[') && trimmed.starts_with('{'));
                if looks_json {
                    let prefix = &body[..start];
                    if scan::is_json_member_prefix(prefix) {
                        return false;
                    }
                    let Some(len) = scan::strict_balanced_json_end(tail) else {
                        return false;
                    };
                    let end = start + len;
                    if prefix.trim().is_empty() && body[end..].trim() == "," {
                        return false;
                    }
                    gaps.push(&body[gap_start..start]);
                    saw_container = true;
                    gap_start = end;
                    search_from = end;
                } else {
                    search_from = start + 1;
                }
            }
            None => break,
        }
    }
    if !saw_container {
        return false;
    }
    gaps.push(&body[gap_start..]);
    scan::outer_gaps_balanced(&gaps)
}

/// Returns true when a kept block leaves a JSON container or multi-line string open at its end.
#[must_use]
pub fn block_ends_with_open_context(block: &str) -> bool {
    scan::has_open_multiline_context(block)
}

/// Returns true when a line immediately following an omitted line looks like a closing fragment.
#[must_use]
pub fn line_starts_with_closing_fragment(line: &str) -> bool {
    scan::has_stray_closing_syntax(line.trim())
}

/// Returns true when a complete physical line is ordinary non-JSON text (not empty,
/// not a standalone JSON value such as a boolean/number/null/string/container, and not
/// a bare JSON member or comma-terminated element fragment).
#[must_use]
pub fn is_non_json_text_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with(['{', '[', '}', ']', ','])
        || scan::is_json_member_prefix(trimmed)
        || (trimmed.starts_with('"') && trimmed.contains("\":"))
    {
        return false;
    }
    let candidate = trimmed.strip_suffix(',').map_or(trimmed, str::trim_end);
    !candidate.is_empty() && !is_only_json_values(candidate)
}

fn is_only_json_values(text: &str) -> bool {
    let mut iter = serde_json::Deserializer::from_str(text).into_iter::<&RawValue>();
    let mut count = 0usize;
    for item in &mut iter {
        if item.is_err() {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// Splits a line slice into body (without line terminator) and exact line ending.
#[must_use]
pub fn split_line_ending(line: &str) -> (&str, &'static str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}
