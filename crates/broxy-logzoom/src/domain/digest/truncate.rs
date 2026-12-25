//! Monotone fixed-point truncation for digest error headlines so codes cut by the suffix tag
//! are never silently dropped.

use super::super::diagnostics::{DiagnosticKind, classify_line};

pub(super) fn truncate_error_head(line: &str, max_chars: usize) -> String {
    if line.len() <= max_chars {
        return line.to_string();
    }
    let Some(DiagnosticKind::Coded { primary, extra }) = classify_line(line) else {
        return truncate_line(line, max_chars);
    };
    let codes: Vec<String> = std::iter::once(primary)
        .chain(extra)
        .map(|m| m.code)
        .collect();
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
        // Preserve the beginning of the cause even when the missing codes alone fill the budget.
        let reserved = (max_chars / 3).min(64);
        let next_tag = fit_code_tag(&missing, max_chars.saturating_sub(reserved));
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

pub(super) fn truncate_line(line: &str, max_chars: usize) -> String {
    if line.len() <= max_chars {
        return line.to_string();
    }
    let cut = line.floor_char_boundary(max_chars.saturating_sub(3));
    format!("{}...", line.get(..cut).unwrap_or(""))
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
    let mut tag = String::new();
    for code in missing {
        if tag.len() + code.len() + 9 > max_chars {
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
