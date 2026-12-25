//! Pure Sans-I/O short Gate-2 redacted-span extraction (`>= 3` alnum chars) and boundary-safe
//! post-redaction OCR needle matching.

use super::super::{
    image_buf::Rect,
    ocr_post::{OcrDocument, OcrLine},
};
use broxy_ru_pii::{iter_semantic_tokens, scan_ru_pii};
use std::ops::Range;

/// Pass-1 OCR line that live Gate 1 + Gate 2 explicitly cleared as `Safe` (`!outcome.redacted`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedSafeLine {
    pub bbox: Rect,
    pub text: String,
}

/// Minimum alphanumeric characters required for a short Gate-2 redacted span to be checked.
pub const MIN_SHORT_SPAN_ALNUM: usize = 3;
/// Short spans (`3..=5` alnum chars) use word-boundary matching across unrelated page text so
/// short names like `"Анна"` do not false-match inside clean Russian words like `"указанная"`.
const SUBSTRING_MATCH_MIN_ALNUM: usize = 6;

/// Counts Unicode alphanumeric characters in `text`.
#[must_use]
pub fn alnum_char_count(text: &str) -> usize {
    text.chars().filter(|c| c.is_alphanumeric()).count()
}

/// Splits `text` on non-alphanumeric boundaries into lowercase alphanumeric tokens,
/// preserving word and punctuation boundaries (never collapsing `"Иванов К.А."` into `"ивановка"`).
#[must_use]
pub fn alnum_tokens_lowercase(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Extracts exact sensitive substrings replaced by Gate 1 / Gate 2 between `query` and `wire_line`,
/// clipped to the `raw_line` suffix (when cross-line context was prepended) and filtered to spans
/// carrying at least [`MIN_SHORT_SPAN_ALNUM`] (`>= 3`) alphanumeric characters.
#[must_use]
pub fn extract_replaced_spans(
    raw_line: &str,
    query: &str,
    wire_line: &str,
    is_blocked: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed_raw = raw_line.trim();
    if is_blocked {
        push_if_eligible(&mut out, trimmed_raw);
        return out;
    }
    if wire_line == query {
        return out;
    }
    let tokens = find_wire_replacement_tokens(wire_line);
    if tokens.is_empty() {
        push_if_eligible(&mut out, trimmed_raw);
        return out;
    }
    let anchors = split_anchors(wire_line, &tokens);
    let prefix_len = if query.len() > raw_line.len() && query.ends_with(raw_line) {
        query.len() - raw_line.len()
    } else {
        0
    };
    if !align_anchors_and_collect(query, &anchors, prefix_len, &mut out) {
        push_if_eligible(&mut out, trimmed_raw);
    }
    out
}

fn push_if_eligible(out: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if alnum_char_count(trimmed) >= MIN_SHORT_SPAN_ALNUM
        && !out.iter().any(|existing| existing == trimmed)
    {
        out.push(trimmed.to_owned());
    }
}

fn find_wire_replacement_tokens(wire_line: &str) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    let mut cursor = 0_usize;
    while let Some(rest) = wire_line.get(cursor..)
        && let Some(rel) = rest.find("{{ref:")
    {
        let start = cursor + rel;
        let body = start + "{{ref:".len();
        let end = wire_line
            .get(body..)
            .and_then(|tail| tail.find("}}"))
            .map_or(wire_line.len(), |n| body + n + 2);
        ranges.push(start..end);
        cursor = end;
    }
    for (start, _) in wire_line.match_indices('@') {
        let Some(rest) = wire_line.get(start + 1..) else {
            continue;
        };
        let mut chars = rest.chars();
        if let Some(prefix) = chars.next()
            && matches!(prefix, 'O' | 'I' | 'P' | 'M' | 'A' | 'H')
        {
            let digits = chars.take_while(char::is_ascii_digit).count();
            if digits > 0 {
                ranges.push(start..start + 2 + digits);
            }
        }
    }
    ranges.extend(iter_semantic_tokens(wire_line).map(|s| s.start..s.end));
    merge_ranges(ranges)
}

fn merge_ranges(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = merged.last_mut()
            && r.start <= last.end
        {
            last.end = last.end.max(r.end);
            continue;
        }
        merged.push(r);
    }
    merged
}

fn split_anchors<'a>(wire_line: &'a str, tokens: &[Range<usize>]) -> Vec<&'a str> {
    let mut anchors = Vec::with_capacity(tokens.len().saturating_add(1));
    let mut pos = 0_usize;
    for tok in tokens {
        anchors.push(wire_line.get(pos..tok.start).unwrap_or(""));
        pos = tok.end;
    }
    anchors.push(wire_line.get(pos..).unwrap_or(""));
    anchors
}

fn align_anchors_and_collect(
    query: &str,
    anchors: &[&str],
    prefix_len: usize,
    out: &mut Vec<String>,
) -> bool {
    let (Some(&first), Some(&last)) = (anchors.first(), anchors.last()) else {
        return false;
    };
    if !query.starts_with(first) || !query.ends_with(last) || first.len() + last.len() > query.len()
    {
        return false;
    }
    let mut q_pos = first.len();
    let q_end_limit = query.len() - last.len();
    let mid_anchors = anchors
        .get(1..anchors.len().saturating_sub(1))
        .unwrap_or(&[]);
    for &anchor in mid_anchors {
        if anchor.is_empty() {
            continue;
        }
        let Some(rel) = query
            .get(q_pos..q_end_limit)
            .and_then(|slice| slice.find(anchor))
        else {
            return false;
        };
        let span_end = q_pos + rel;
        emit_clipped_span(query, q_pos, span_end, prefix_len, out);
        q_pos = span_end + anchor.len();
    }
    emit_clipped_span(query, q_pos, q_end_limit, prefix_len, out);
    true
}

fn emit_clipped_span(
    query: &str,
    start: usize,
    end: usize,
    prefix_len: usize,
    out: &mut Vec<String>,
) {
    let clipped_start = start.max(prefix_len);
    if clipped_start < end
        && let Some(slice) = query.get(clipped_start..end)
    {
        push_if_eligible(out, slice);
    }
}

/// Checks whether an OCR document still contains `needle` (supports short Gate-2 spans `>= 3`
/// alnum chars with word-boundary matching across clean text and exact substring matching inside
/// any OCR line intersecting `redacted_boxes`).
#[must_use]
pub fn text_contains_sensitive_needle(
    doc: &OcrDocument,
    needle: &str,
    redacted_boxes: &[Rect],
) -> bool {
    let trimmed = needle.trim();
    let alnum_len = alnum_char_count(trimmed);
    if alnum_len < MIN_SHORT_SPAN_ALNUM {
        return false;
    }
    let needle_lower = trimmed.to_lowercase();
    let full_lower = doc.full_text.to_lowercase();
    if alnum_len >= SUBSTRING_MATCH_MIN_ALNUM {
        return full_lower.contains(&needle_lower);
    }
    if contains_word_bounded(&full_lower, &needle_lower) {
        return true;
    }
    doc.lines.iter().any(|line| {
        redacted_boxes.iter().any(|r| r.intersects(line.bbox))
            && line.text.to_lowercase().contains(&needle_lower)
    })
}

/// Checks whether an emitted OCR document leaks a `blocked_fail_closed`-only full-line needle.
/// Every matching line fails closed UNLESS deterministic Gate 1 (`scan_ru_pii`) finds ZERO PII
/// spans on the Pass-2 line, both the Pass-2 line and its Pass-1 Gate-approved safe match lie
/// strictly outside all `redacted_boxes`, they overlap tightly (`iou >= 0.75`), the Pass-2 line
/// carries strictly more alphanumeric tokens than the blocked needle, and its exact punctuation-
/// preserving whitespace-normalized lowercase text equals the Pass-1 approved safe line.
#[must_use]
pub fn text_contains_blocked_context_needle(
    doc: &OcrDocument,
    needle: &str,
    redacted_boxes: &[Rect],
    approved_safe_lines: &[ApprovedSafeLine],
) -> bool {
    let trimmed = needle.trim();
    let alnum_len = alnum_char_count(trimmed);
    if alnum_len < MIN_SHORT_SPAN_ALNUM {
        return false;
    }
    let needle_lower = trimmed.to_lowercase();
    let needle_token_count = alnum_tokens_lowercase(trimmed).len();
    for line in &doc.lines {
        let touches_mask = redacted_boxes.iter().any(|r| r.intersects(line.bbox));
        if !line_matches_needle(&line.text, &needle_lower, alnum_len, touches_mask) {
            continue;
        }
        if touches_mask
            || !matches_approved_safe_context(
                line,
                (&needle_lower, alnum_len, needle_token_count),
                redacted_boxes,
                approved_safe_lines,
            )
        {
            return true;
        }
    }
    false
}

fn line_matches_needle(text: &str, needle_lower: &str, alnum_len: usize, in_mask: bool) -> bool {
    let lower = text.to_lowercase();
    if alnum_len >= SUBSTRING_MATCH_MIN_ALNUM || in_mask {
        lower.contains(needle_lower)
    } else {
        contains_word_bounded(&lower, needle_lower)
    }
}

fn normalize_ws_lowercase(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn matches_approved_safe_context(
    line: &OcrLine,
    needle_meta: (&str, usize, usize),
    redacted_boxes: &[Rect],
    approved_safe_lines: &[ApprovedSafeLine],
) -> bool {
    let (needle_lower, needle_alnum, needle_token_count) = needle_meta;
    if !scan_ru_pii(&line.text).is_empty() {
        return false;
    }
    let line_tokens = alnum_tokens_lowercase(&line.text);
    if line_tokens.len() <= needle_token_count {
        return false;
    }
    let line_exact = normalize_ws_lowercase(&line.text);
    approved_safe_lines.iter().any(|safe| {
        let safe_outside_masks = !redacted_boxes.iter().any(|r| r.intersects(safe.bbox));
        let tight_spatial = safe.bbox.iou(line.bbox) >= 0.75;
        safe_outside_masks
            && tight_spatial
            && alnum_char_count(&safe.text) > needle_alnum
            && normalize_ws_lowercase(&safe.text) == line_exact
            && line_matches_needle(&safe.text, needle_lower, needle_alnum, false)
    })
}

fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut from = 0_usize;
    while let Some(rel) = haystack.get(from..).and_then(|s| s.find(needle)) {
        let start = from + rel;
        let end = start + needle.len();
        let left_ok = haystack
            .get(..start)
            .and_then(|s| s.chars().next_back())
            .is_none_or(|c| !c.is_alphanumeric());
        let right_ok = haystack
            .get(end..)
            .and_then(|s| s.chars().next())
            .is_none_or(|c| !c.is_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        from = haystack.ceil_char_boundary(start + 1);
    }
    false
}
