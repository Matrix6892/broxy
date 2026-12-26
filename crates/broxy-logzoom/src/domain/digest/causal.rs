//! Causal diagnostic block classification and rendering (backward + forward context, gap-safe).

use std::collections::HashMap;

use super::super::diagnostics::{
    BlockKind, advance_block, is_js_test_continuation, is_pytest_error_line,
    is_pytest_footer_location,
};
use super::super::window::LineMap;
use super::truncate::{extract_long_line_evidence, truncate_error_head, truncate_line};
use super::{DigestConfig, normalize_error_identity};

mod preceding;
use preceding::{MAX_PRECEDING_KEEP, collect_preceding, is_contiguous};

const STRUCTURED_BLOCK_CAP: usize = 24;
const COMPACT_ERROR_THRESHOLD: usize = 16;

pub(super) struct ErrorBlock {
    pub count: usize,
    pub before: Vec<usize>,
    pub rows: std::ops::Range<usize>,
}

pub(super) fn classify_errors(
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    config: &DigestConfig,
    stream_boundary: usize,
) -> Vec<ErrorBlock> {
    let mut errors: Vec<ErrorBlock> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    let mut index = 0usize;
    let mut last_end = 0usize;

    while let Some(&head) = lines.get(index) {
        if !error_rows.get(index).copied().unwrap_or(false) {
            index += 1;
            continue;
        }
        let next_contiguous = lines
            .get(index + 1)
            .copied()
            .filter(|_| index + 1 != stream_boundary && is_contiguous(map, index, index + 1));
        let mut state = BlockKind::from_head(head, next_contiguous);
        let floor = last_end.max(if index >= stream_boundary {
            stream_boundary
        } else {
            0
        });
        let before = collect_preceding(map, lines, error_rows, index, floor);
        let max_follow = structured_block_limit(state, config.max_stack_lines);

        let mut key = build_block_key(&before, head, lines);
        let mut end = index + 1;
        while end - index <= max_follow {
            let Some(&trace) = lines.get(end) else {
                break;
            };
            if end == stream_boundary || !is_contiguous(map, end - 1, end) {
                break;
            }
            if let Some(next_state) = advance_block(state, trace) {
                state = next_state;
                key.push('\n');
                key.push_str(&normalize_error_identity(trace));
                end += 1;
                continue;
            }
            if can_bridge_blank(state, map, lines, end, stream_boundary) {
                end += 1;
                continue;
            }
            break;
        }
        last_end = end;
        let position = positions.entry(key).or_insert_with(|| {
            errors.push(ErrorBlock {
                before,
                rows: index..end,
                count: 0,
            });
            errors.len() - 1
        });
        if let Some(block) = errors.get_mut(*position) {
            block.count += 1;
        }
        index = end;
    }
    errors
}

pub(super) fn render_errors(
    map: &LineMap,
    errors: &[ErrorBlock],
    lines: &[&str],
    max_chars: usize,
    out: &mut String,
) {
    if errors.is_empty() {
        return;
    }
    let compact_mode = errors.len() > COMPACT_ERROR_THRESHOLD;
    out.push_str("[ERRORS]\n");
    for block in errors {
        let line = map.source(block.rows.start + 1);
        let Some((head, trace_lines)) = lines
            .get(block.rows.clone())
            .and_then(|rows| rows.split_first())
        else {
            continue;
        };
        let rendered_head = truncate_error_head(head, max_chars);
        out.push_str(&format!(
            "L{line} [occurrences={}] {rendered_head}\n",
            block.count
        ));
        if let Some(evidence) = extract_long_line_evidence(head, max_chars) {
            out.push_str(&format!("  … {evidence}\n"));
        }
        let before_limit = if compact_mode { 3 } else { MAX_PRECEDING_KEEP };
        for &prev_idx in block.before.iter().take(before_limit) {
            if let Some(prev_line) = lines.get(prev_idx) {
                let prev_no = map.source(prev_idx + 1);
                let trimmed = prev_line.trim_end_matches('\r');
                out.push_str(&format!(
                    "  ^ L{prev_no} {}\n",
                    truncate_line(trimmed, max_chars)
                ));
            }
        }
        render_trace_lines(trace_lines, max_chars, compact_mode, out);
    }
}

fn render_trace_lines(trace_lines: &[&str], max_chars: usize, compact_mode: bool, out: &mut String) {
    let trace_cap = if compact_mode { 10 } else { STRUCTURED_BLOCK_CAP };
    let mut emitted = 0usize;
    let mut skipped = 0usize;
    for trace in trace_lines {
        let clean = trace.trim_end_matches('\r');
        if clean.trim().is_empty() {
            continue;
        }
        if emitted < trace_cap {
            out.push_str(&format!("  {}\n", truncate_line(clean, max_chars)));
            emitted += 1;
        } else {
            skipped += 1;
        }
    }
    if skipped > 0 {
        out.push_str(&format!("  ... (+{skipped} lines)\n"));
    }
}

fn structured_block_limit(state: BlockKind, config_limit: usize) -> usize {
    match state {
        BlockKind::Rustc
        | BlockKind::RustcNote
        | BlockKind::PanicHeader
        | BlockKind::Assert
        | BlockKind::Traceback
        | BlockKind::PytestError
        | BlockKind::JsTestFailure => {
            if config_limit >= 10 {
                config_limit.max(STRUCTURED_BLOCK_CAP)
            } else {
                config_limit
            }
        }
        BlockKind::Idle | BlockKind::TracebackDone | BlockKind::Generic => config_limit,
    }
}

fn can_bridge_blank(
    state: BlockKind,
    map: &LineMap,
    lines: &[&str],
    blank_idx: usize,
    stream_boundary: usize,
) -> bool {
    if !lines.get(blank_idx).is_some_and(|l| l.trim().is_empty()) {
        return false;
    }
    let next_idx = blank_idx + 1;
    if next_idx == stream_boundary || !is_contiguous(map, blank_idx, next_idx) {
        return false;
    }
    let Some(&next_line) = lines.get(next_idx) else {
        return false;
    };
    match state {
        BlockKind::JsTestFailure | BlockKind::Assert => is_js_test_continuation(next_line),
        BlockKind::PytestError => {
            is_pytest_error_line(next_line) || is_pytest_footer_location(next_line)
        }
        BlockKind::Idle
        | BlockKind::Rustc
        | BlockKind::RustcNote
        | BlockKind::PanicHeader
        | BlockKind::Traceback
        | BlockKind::TracebackDone
        | BlockKind::Generic => false,
    }
}

fn build_block_key(before: &[usize], head: &str, lines: &[&str]) -> String {
    let mut key = String::new();
    for &idx in before {
        if let Some(prev) = lines.get(idx) {
            key.push_str(&normalize_error_identity(prev));
            key.push('\n');
        }
    }
    key.push_str(&normalize_error_identity(head));
    key
}
