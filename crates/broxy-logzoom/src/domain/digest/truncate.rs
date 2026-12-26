//! Handle-safe, UTF-8-safe monotone fixed-point truncation and late-cause windowing for digest
//! headlines, continuation lines, and bounded stderr excerpts.
//!
//! Invariant: no slice boundary may split a UTF-8 code point or any validated `{{ref:...}}` handle
//! returned by `broxy_vault::iter_handles`.

use std::collections::HashSet;

use broxy_vault::{HandleSpan, MAX_HANDLE_BYTES, iter_handles};

use super::super::diagnostics::{DiagnosticKind, classify_line};

const MAX_TAIL_SCAN_HALF: usize = 8192;

/// Truncates an error headline to `max_chars` bytes while preserving unseen diagnostic codes via
/// a monotone fixed-point suffix tag, never splitting UTF-8 characters or `{{ref:...}}` handles.
/// Returns `(rendered_head, prefix_cut_byte_offset_in_line)`.
pub(super) fn truncate_error_head(line: &str, max_chars: usize) -> (String, usize) {
    if line.len() <= max_chars {
        return (line.to_owned(), line.len());
    }
    let Some(DiagnosticKind::Coded { primary, extra }) = classify_line(line) else {
        return truncate_line_with_cut(line, max_chars);
    };
    let mut families = HashSet::new();
    let (first, rest): (Vec<_>, Vec<_>) = std::iter::once(primary)
        .chain(extra)
        .partition(|m| families.insert(m.category));
    let codes: Vec<String> = first.into_iter().chain(rest).map(|m| m.code).collect();
    let mut missing_flags = vec![false; codes.len()];
    let mut cut = safe_prefix_cut(line, max_chars.saturating_sub(3));
    let mut tag = String::new();
    loop {
        let prefix = line.get(..cut).unwrap_or("");
        mark_missing_codes(prefix, &codes, &mut missing_flags);
        let missing: Vec<&str> = codes
            .iter()
            .zip(missing_flags.iter())
            .filter_map(|(code, &is_missing)| is_missing.then_some(code.as_str()))
            .collect();
        if missing.is_empty() {
            return (format!("{prefix}..."), cut);
        }
        let next_tag = fit_code_tag(&missing, max_chars);
        let Some(avail) = (!next_tag.is_empty())
            .then(|| max_chars.checked_sub(next_tag.len() + 3))
            .flatten()
        else {
            return truncate_line_with_cut(line, max_chars);
        };
        let next_cut = safe_prefix_cut(line, avail).min(cut);
        if next_tag == tag && next_cut == cut {
            return (format!("{prefix}...{tag}"), cut);
        }
        tag = next_tag;
        cut = next_cut;
    }
}

/// Extracts a bounded causal window from the truncated tail of an oversized error line when that
/// tail carries unseen diagnostic detail. Preserves UTF-8 and whole `{{ref:...}}` handles on both
/// left and right boundaries.
pub(super) fn extract_long_line_evidence(
    line: &str,
    head_cut: usize,
    max_chars: usize,
) -> Option<String> {
    if line.len() <= max_chars || max_chars < 64 {
        return None;
    }
    let cut = line.floor_char_boundary(head_cut.min(line.len()));
    if line.get(cut..)?.trim().len() < 12 {
        return None;
    }
    let scan_start = line.floor_char_boundary(cut.saturating_sub(16));
    let min_offset = cut.saturating_sub(scan_start);
    let anchor = find_tail_anchor(line, scan_start, min_offset)?;
    slice_around_anchor(line, anchor, max_chars.saturating_sub(6))
}

/// Truncates `line` to at most `max_chars` bytes without splitting UTF-8 or `{{ref:...}}` handles.
pub(super) fn truncate_line(line: &str, max_chars: usize) -> String {
    truncate_line_with_cut(line, max_chars).0
}

fn truncate_line_with_cut(line: &str, max_chars: usize) -> (String, usize) {
    if line.len() <= max_chars {
        return (line.to_owned(), line.len());
    }
    if max_chars < 3 {
        let cut = safe_prefix_cut(line, max_chars);
        return (line.get(..cut).unwrap_or("").to_owned(), cut);
    }
    let cut = safe_prefix_cut(line, max_chars - 3);
    (format!("{}...", line.get(..cut).unwrap_or("")), cut)
}

fn handles_in_window(line: &str, lo: usize, hi: usize) -> Vec<HandleSpan> {
    let scan_lo = line.floor_char_boundary(lo.saturating_sub(MAX_HANDLE_BYTES));
    let scan_hi = line.ceil_char_boundary(hi.saturating_add(MAX_HANDLE_BYTES).min(line.len()));
    let Some(segment) = line.get(scan_lo..scan_hi) else {
        return Vec::new();
    };
    iter_handles(segment)
        .map(|mut span| {
            span.start += scan_lo;
            span.end += scan_lo;
            span
        })
        .collect()
}

fn safe_prefix_cut(line: &str, max_bytes: usize) -> usize {
    let raw = line.floor_char_boundary(max_bytes.min(line.len()));
    let handles = handles_in_window(line, raw, raw);
    snap_end_before_handle(raw, &handles)
}

fn snap_end_before_handle(pos: usize, handles: &[HandleSpan]) -> usize {
    handles
        .iter()
        .find(|h| h.start < pos && pos < h.end)
        .map_or(pos, |h| h.start)
}

fn strictly_inside_handle(pos: usize, handles: &[HandleSpan]) -> Option<&HandleSpan> {
    handles.iter().find(|h| h.start < pos && pos < h.end)
}

fn find_tail_anchor(line: &str, scan_start: usize, min_offset: usize) -> Option<usize> {
    if line.len().saturating_sub(scan_start) <= MAX_TAIL_SCAN_HALF * 2 {
        return find_anchor_in_slice(line.get(scan_start..)?, min_offset).map(|r| scan_start + r);
    }
    let tail_start = line.ceil_char_boundary(line.len().saturating_sub(MAX_TAIL_SCAN_HALF));
    if let Some(rel) = line.get(tail_start..).and_then(|s| find_anchor_in_slice(s, 0)) {
        return Some(tail_start + rel);
    }
    let head_end =
        line.floor_char_boundary(scan_start.saturating_add(MAX_TAIL_SCAN_HALF).min(line.len()));
    find_anchor_in_slice(line.get(scan_start..head_end)?, min_offset).map(|r| scan_start + r)
}

fn find_anchor_in_slice(slice: &str, min_offset: usize) -> Option<usize> {
    let lower = slice.to_ascii_lowercase();
    const DETAIL_KEYS: &[&str] = &[
        "detail=", "message=", "msg=", "reason=", "cause=", "caused by", "\"detail\":",
        "\"message\":", "\"error\":", "\"err\":", "\"reason\":", "\"cause\":", "panicked at ",
        "expected ",
    ];
    for needle in DETAIL_KEYS {
        for (pos, _) in lower.match_indices(needle) {
            if pos + needle.len() > min_offset {
                return Some(pos);
            }
        }
    }
    find_source_location_offset(slice, min_offset)
}

fn find_source_location_offset(slice: &str, min_offset: usize) -> Option<usize> {
    const EXTS: &[&str] = &[".rs:", ".py:", ".go:", ".ts:", ".js:", ".sql:", ".toml:", ".yaml:", ".yml:"];
    for ext in EXTS {
        for (idx, _) in slice.match_indices(ext) {
            let after = idx + ext.len();
            if after > min_offset
                && slice
                    .get(after..)
                    .and_then(|s| s.bytes().next())
                    .is_some_and(|b| b.is_ascii_digit())
            {
                let start = slice
                    .get(..idx)
                    .and_then(|p| {
                        p.rfind(|c: char| {
                            c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '[' | '{' | ',' | ';')
                        })
                    })
                    .map_or(0, |sep| sep + 1);
                return Some(start);
            }
        }
    }
    None
}

fn slice_around_anchor(line: &str, anchor: usize, budget: usize) -> Option<String> {
    if budget < 16 || anchor >= line.len() {
        return None;
    }
    let lead_lo = anchor.saturating_sub(24);
    let handles = handles_in_window(line, lead_lo, anchor);
    let mut start = pick_safe_start(line, lead_lo, anchor, budget, &handles);
    let (mut end, mut truncated) = fit_safe_end(line, start, budget);

    if truncated
        && start < anchor
        && strictly_inside_handle(anchor, &handles).is_none()
        && let Some(cut_handle) = handles_in_window(line, end, end)
            .into_iter()
            .find(|h| h.start == end && h.end > end)
    {
        let (alt_end, alt_trunc) = fit_safe_end(line, anchor, budget);
        if alt_end >= cut_handle.end {
            start = anchor;
            end = alt_end;
            truncated = alt_trunc;
        }
    }
    if end <= start
        && let Some(blocking) = handles_in_window(line, start, start)
            .into_iter()
            .find(|h| h.start == start)
    {
        start = skip_leading_ws(line, blocking.end);
        let (next_end, next_trunc) = fit_safe_end(line, start, budget);
        end = next_end;
        truncated = next_trunc;
    }
    let body = line.get(start..end)?.trim_end();
    if body.is_empty() {
        return None;
    }
    Some(if truncated { format!("{body}...") } else { body.to_owned() })
}

fn pick_safe_start(
    line: &str,
    lead_lo: usize,
    anchor: usize,
    budget: usize,
    handles: &[HandleSpan],
) -> usize {
    let mut start = line.ceil_char_boundary(lead_lo.min(line.len()));
    if let Some(h) = strictly_inside_handle(start, handles) {
        start = if h.end <= anchor || h.end - h.start > budget {
            h.end
        } else {
            h.start
        };
    }
    if start > 0
        && start < anchor
        && let Some(lead) = line.get(start..anchor)
    {
        for (rel, ch) in lead.char_indices() {
            if ch.is_whitespace() || matches!(ch, ',' | ';' | '{' | '"') {
                let abs = start + rel;
                let after = abs + ch.len_utf8();
                if after <= anchor
                    && line.is_char_boundary(after)
                    && strictly_inside_handle(abs, handles).is_none()
                    && strictly_inside_handle(after, handles).is_none()
                {
                    start = after;
                    break;
                }
            }
        }
    }
    let trimmed = skip_leading_ws(line, start);
    strictly_inside_handle(trimmed, handles).map_or(trimmed, |h| skip_leading_ws(line, h.end))
}

fn fit_safe_end(line: &str, start: usize, budget: usize) -> (usize, bool) {
    let Some(rest) = line.get(start..) else {
        return (start, false);
    };
    if rest.len() <= budget {
        return (line.len(), false);
    }
    let raw_end = start + rest.floor_char_boundary(budget.saturating_sub(3));
    let handles = handles_in_window(line, raw_end, raw_end);
    (snap_end_before_handle(raw_end, &handles).max(start), true)
}

fn skip_leading_ws(line: &str, pos: usize) -> usize {
    let Some(rest) = line.get(pos..) else {
        return line.len();
    };
    pos + (rest.len() - rest.trim_start().len())
}

fn mark_missing_codes(prefix: &str, codes: &[String], missing_flags: &mut [bool]) {
    let visible = detected_code_names(prefix);
    for (idx, code) in codes.iter().enumerate() {
        if !visible.iter().any(|v| v == code)
            && let Some(flag) = missing_flags.get_mut(idx)
        {
            *flag = true;
        }
    }
}

fn detected_code_names(prefix: &str) -> Vec<String> {
    match classify_line(prefix) {
        Some(DiagnosticKind::Coded { primary, extra }) => std::iter::once(primary)
            .chain(extra)
            .map(|m| m.code)
            .collect(),
        Some(DiagnosticKind::Unclassified) | None => Vec::new(),
    }
}

fn fit_code_tag(missing: &[&str], max_chars: usize) -> String {
    let room = max_chars.saturating_sub(4);
    let needed: usize = missing.iter().map(|code| code.len() + 2).sum();
    let budget = if needed > room { room - (room / 3).min(64) } else { room };
    let mut tag = String::new();
    for code in missing {
        if tag.len() + code.len() + 2 > budget {
            break;
        }
        tag.push_str(if tag.is_empty() { " [" } else { ", " });
        tag.push_str(code);
    }
    if !tag.is_empty() {
        tag.push(']');
    }
    tag
}
