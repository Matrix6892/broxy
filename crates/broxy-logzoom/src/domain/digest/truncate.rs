//! Monotone fixed-point truncation and late-cause windowing for digest error headlines so codes
//! and late causal details cut by `max_line_chars` are never silently dropped.

use super::super::diagnostics::{DiagnosticKind, classify_line};

const MAX_TAIL_SCAN_HALF: usize = 8192;

pub(super) fn truncate_error_head(line: &str, max_chars: usize) -> String {
    if line.len() <= max_chars {
        return line.to_string();
    }
    let Some(DiagnosticKind::Coded { primary, extra }) = classify_line(line) else {
        return truncate_line(line, max_chars);
    };
    // Give every diagnostic family a slot before allocating more to the same family.
    let mut families = std::collections::HashSet::new();
    let (first, rest): (Vec<_>, Vec<_>) = std::iter::once(primary)
        .chain(extra)
        .partition(|m| families.insert(m.category));
    let codes: Vec<String> = first.into_iter().chain(rest).map(|m| m.code).collect();
    let mut missing_flags = vec![false; codes.len()];
    let mut cut = line.floor_char_boundary(max_chars.saturating_sub(3));
    let mut tag = String::new();
    loop {
        let prefix = line.get(..cut).unwrap_or("");
        let visible = detected_code_names(prefix);
        for (idx, code) in codes.iter().enumerate() {
            if !visible.iter().any(|v| v == code)
                && let Some(flag) = missing_flags.get_mut(idx)
            {
                *flag = true;
            }
        }
        let missing: Vec<&str> = codes
            .iter()
            .zip(missing_flags.iter())
            .filter_map(|(code, &is_missing)| is_missing.then_some(code.as_str()))
            .collect();
        if missing.is_empty() {
            return format!("{prefix}...");
        }
        let next_tag = fit_code_tag(&missing, max_chars);
        if next_tag.is_empty() {
            return truncate_line(line, max_chars);
        }
        let Some(avail) = max_chars.checked_sub(next_tag.len() + 3) else {
            return truncate_line(line, max_chars);
        };
        let next_cut = line.floor_char_boundary(avail).min(cut);
        if next_tag == tag && next_cut == cut {
            return format!("{prefix}...{tag}");
        }
        tag = next_tag;
        cut = next_cut;
    }
}

/// Extracts a bounded causal window from the truncated tail of an oversized error line when that
/// tail carries unseen diagnostic detail (reason key, location, or expected/found payload).
pub(super) fn extract_long_line_evidence(line: &str, max_chars: usize) -> Option<String> {
    if line.len() <= max_chars || max_chars < 64 {
        return None;
    }
    let cut = line.floor_char_boundary(max_chars.saturating_sub(3));
    if line.get(cut..)?.trim().len() < 12 {
        return None;
    }
    // Start slightly before `cut` so a key split right across the boundary (e.g. `det|ail=`)
    // is still matched, while requiring the anchor payload to extend past `cut`.
    let scan_start = line.floor_char_boundary(cut.saturating_sub(16));
    let tail = line.get(scan_start..)?;
    let min_offset = cut.saturating_sub(scan_start);
    let window_budget = max_chars.saturating_sub(6);
    if let Some((slice, anchor)) = find_tail_anchor(tail, min_offset) {
        return slice_around_anchor(slice, anchor, window_budget);
    }
    None
}

pub(super) fn truncate_line(line: &str, max_chars: usize) -> String {
    if line.len() <= max_chars {
        return line.to_string();
    }
    let cut = line.floor_char_boundary(max_chars.saturating_sub(3));
    format!("{}...", line.get(..cut).unwrap_or(""))
}

fn find_tail_anchor(tail: &str, min_offset: usize) -> Option<(&str, usize)> {
    if tail.len() <= MAX_TAIL_SCAN_HALF * 2 {
        return find_anchor_in_slice(tail, min_offset).map(|pos| (tail, pos));
    }
    let tail_start = tail.ceil_char_boundary(tail.len().saturating_sub(MAX_TAIL_SCAN_HALF));
    let tail_end = tail.get(tail_start..).unwrap_or("");
    if let Some(pos) = find_anchor_in_slice(tail_end, 0) {
        return Some((tail_end, pos));
    }
    let head_end = tail.floor_char_boundary(MAX_TAIL_SCAN_HALF);
    let head = tail.get(..head_end).unwrap_or("");
    find_anchor_in_slice(head, min_offset).map(|pos| (head, pos))
}

fn find_anchor_in_slice(slice: &str, min_offset: usize) -> Option<usize> {
    let lower = slice.to_ascii_lowercase();
    const DETAIL_KEYS: &[&str] = &[
        "detail=",
        "message=",
        "msg=",
        "reason=",
        "cause=",
        "caused by",
        "\"detail\":",
        "\"message\":",
        "\"error\":",
        "\"err\":",
        "\"reason\":",
        "\"cause\":",
        "panicked at ",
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
    const EXTS: &[&str] = &[
        ".rs:", ".py:", ".go:", ".ts:", ".js:", ".sql:", ".toml:", ".yaml:", ".yml:",
    ];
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
                    .and_then(|prefix| {
                        prefix.rfind(|c: char| {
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

fn slice_around_anchor(slice: &str, anchor: usize, budget: usize) -> Option<String> {
    if budget < 16 {
        return None;
    }
    let raw_start = anchor.saturating_sub(24);
    let mut start = slice.ceil_char_boundary(raw_start.min(slice.len()));
    if start > 0
        && let Some(gap) = slice.get(start..anchor).and_then(|s| {
            s.find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '{' | '"'))
        })
    {
        let snapped = start + gap + 1;
        if snapped <= anchor && slice.is_char_boundary(snapped) {
            start = snapped;
        }
    }
    let rest = slice.get(start..)?.trim_start();
    if rest.is_empty() {
        return None;
    }
    let out = if rest.len() <= budget {
        rest.to_owned()
    } else {
        let cut = rest.floor_char_boundary(budget.saturating_sub(3));
        format!("{}...", rest.get(..cut).unwrap_or(""))
    };
    (!out.is_empty()).then_some(out)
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
    // Reserve three bytes for the ellipsis and one for the closing bracket.
    // Keep a readable prefix only when listing all missing codes is impossible.
    let room = max_chars.saturating_sub(4);
    let needed: usize = missing.iter().map(|code| code.len() + 2).sum();
    let budget = if needed > room {
        room - (room / 3).min(64)
    } else {
        room
    };
    let mut tag = String::new();
    for code in missing {
        if tag.len() + code.len() + 2 > budget {
            break;
        }
        if tag.is_empty() {
            tag.push_str(" [");
        } else {
            tag.push_str(", ");
        }
        tag.push_str(code);
    }
    if !tag.is_empty() {
        tag.push(']');
    }
    tag
}
