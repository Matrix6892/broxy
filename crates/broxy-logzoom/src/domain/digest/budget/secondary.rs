//! Byte-bounded secondary Agent digest sections (`[TAIL]`, `[TOP REPEATED]`, `[STDERR]`).

use std::collections::HashMap;

use super::super::super::window::LineMap;
use super::super::causal::ErrorBlock;
use super::super::truncate::truncate_line;
use super::super::DigestConfig;

pub(super) fn build_bounded_tail(
    map: &LineMap,
    lines: &[&str],
    tail_lines: usize,
    max_chars: usize,
    cap: usize,
) -> String {
    if lines.is_empty() || tail_lines == 0 || cap <= "[TAIL]\n".len() {
        return String::new();
    }
    let start = lines.len().saturating_sub(tail_lines);
    let mut rows = Vec::new();
    for (offset, raw_line) in lines.iter().skip(start).enumerate() {
        let trimmed = raw_line.trim_end_matches('\r');
        if !trimmed.is_empty() {
            let line_no = map.source(start + offset + 1);
            rows.push(format!("L{line_no} {}\n", truncate_line(trimmed, max_chars)));
        }
    }
    let mut chosen = Vec::new();
    let mut used = "[TAIL]\n".len();
    for row in rows.into_iter().rev() {
        if used + row.len() <= cap {
            used += row.len();
            chosen.push(row);
        }
    }
    if chosen.is_empty() {
        return String::new();
    }
    chosen.reverse();
    let mut out = String::with_capacity(used);
    out.push_str("[TAIL]\n");
    for row in chosen {
        out.push_str(&row);
    }
    out
}

pub(super) fn build_bounded_repeats(
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    config: &DigestConfig,
    cap: usize,
) -> String {
    if config.max_top_repeated == 0 || cap <= "[TOP REPEATED]\n".len() {
        return String::new();
    }
    let mut frequencies = HashMap::new();
    for (index, &row) in lines.iter().enumerate() {
        let (_, count) = frequencies.entry(row).or_insert((index + 1, 0usize));
        *count += 1;
    }
    let mut repeats: Vec<_> = frequencies
        .into_iter()
        .filter(|(row, (line, count))| {
            *count >= 2
                && !row.trim().is_empty()
                && !error_rows.get(line - 1).copied().unwrap_or(false)
        })
        .collect();
    if repeats.is_empty() {
        return String::new();
    }
    repeats.sort_unstable_by_key(|(_, (line, count))| (std::cmp::Reverse(*count), *line));
    let mut out = String::from("[TOP REPEATED]\n");
    let mut added = false;
    for (literal, (line, count)) in repeats.into_iter().take(config.max_top_repeated) {
        let src = map.source(line);
        let rendered = if literal.len() <= config.max_line_chars {
            format!("L{src} [x{count}] {literal}\n")
        } else {
            let preview = truncate_line(literal, config.max_line_chars);
            format!("L{src} [{count} identical lines, truncated] {preview}\n")
        };
        if out.len() + rendered.len() > cap {
            break;
        }
        out.push_str(&rendered);
        added = true;
    }
    if added { out } else { String::new() }
}

pub(super) fn build_bounded_stderr(
    map: &LineMap,
    lines: &[&str],
    errors: &[ErrorBlock],
    boundary: usize,
    max_line_chars: usize,
    cap: usize,
) -> String {
    if cap <= "[STDERR]\n".len() || boundary >= lines.len() {
        return String::new();
    }
    let uncovered = collect_uncovered_stderr(map, lines, errors, boundary, max_line_chars);
    if uncovered.is_empty() {
        return String::new();
    }
    let full_bytes: usize =
        "[STDERR]\n".len() + uncovered.iter().map(|(_, s)| s.len()).sum::<usize>();
    if full_bytes <= cap {
        let mut out = String::with_capacity(full_bytes);
        out.push_str("[STDERR]\n");
        for (_, row) in uncovered {
            out.push_str(&row);
        }
        return out;
    }
    render_truncated_stderr(&uncovered, cap)
}

fn collect_uncovered_stderr(
    map: &LineMap,
    lines: &[&str],
    errors: &[ErrorBlock],
    boundary: usize,
    max_line_chars: usize,
) -> Vec<(usize, String)> {
    let stderr_len = lines.len().saturating_sub(boundary);
    let mut covered = vec![false; stderr_len];
    for block in errors {
        for &idx in &block.before {
            if idx >= boundary && let Some(slot) = covered.get_mut(idx - boundary) {
                *slot = true;
            }
        }
        for idx in block.rows.clone() {
            if idx >= boundary && let Some(slot) = covered.get_mut(idx - boundary) {
                *slot = true;
            }
        }
    }
    (boundary..lines.len())
        .filter(|&idx| !covered.get(idx - boundary).copied().unwrap_or(false))
        .filter_map(|idx| {
            let clean = lines.get(idx)?.trim_end_matches('\r');
            (!clean.trim().is_empty()).then(|| {
                let src = map.source(idx + 1);
                (src, format!("L{src} {}\n", truncate_line(clean, max_line_chars)))
            })
        })
        .collect()
}

fn render_truncated_stderr(uncovered: &[(usize, String)], cap: usize) -> String {
    let max_src = uncovered.last().map_or(1, |(src, _)| *src);
    let max_notice =
        format!("... (+{} omitted stderr lines, L{max_src}..{max_src})\n", uncovered.len()).len();
    if "[STDERR]\n".len() + max_notice > cap {
        return String::new();
    }
    let mut kept_from = uncovered.len();
    let mut tail_bytes = 0usize;
    for (idx, (_, row)) in uncovered.iter().enumerate().rev() {
        if "[STDERR]\n".len() + max_notice + tail_bytes + row.len() <= cap {
            tail_bytes += row.len();
            kept_from = idx;
        } else {
            break;
        }
    }
    let omitted = uncovered.get(..kept_from).unwrap_or(&[]);
    let notice = if omitted.is_empty() {
        String::new()
    } else {
        let first = omitted.first().map_or(1, |(s, _)| *s);
        let last = omitted.last().map_or(first, |(s, _)| *s);
        let unit = if omitted.len() == 1 { "line" } else { "lines" };
        if first == last {
            format!("... (+{} omitted stderr {unit}, L{first})\n", omitted.len())
        } else {
            format!("... (+{} omitted stderr {unit}, L{first}..{last})\n", omitted.len())
        }
    };
    let mut out = String::with_capacity("[STDERR]\n".len() + notice.len() + tail_bytes);
    out.push_str("[STDERR]\n");
    out.push_str(&notice);
    for (_, row) in uncovered.get(kept_from..).unwrap_or(&[]) {
        out.push_str(row);
    }
    out
}
