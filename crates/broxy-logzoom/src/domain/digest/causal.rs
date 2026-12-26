//! Causal diagnostic block classification and salience-preserving rendering (backward + forward
//! context, gap-safe).

use std::collections::HashMap;

use super::super::diagnostics::{
    BlockKind, advance_block, is_js_test_continuation, is_pytest_error_line,
};
use super::super::window::LineMap;
use super::salience::{
    SpanKind, block_priority, classify_before_tiers, classify_trace_tiers, render_span_with_gaps,
    select_before_by_cap, select_by_cap,
};
use super::truncate::{extract_long_line_evidence, truncate_error_head, truncate_line};
use super::{DigestConfig, normalize_error_identity};

mod preceding;
use preceding::{GoSegmentDigest, MAX_PRECEDING_KEEP, collect_preceding, is_contiguous};

const MAX_STRUCTURED_CAPTURE: usize = 128;
const PLAIN_BLOCK_CAP: usize = 24;
const COMPACT_BLOCK_CAP: usize = 10;
const COMPACT_BEFORE_CAP: usize = 3;
const COMPACT_ERROR_THRESHOLD: usize = 16;

pub(super) struct ErrorBlock {
    pub kind: BlockKind,
    pub priority: u8,
    pub family: String,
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
    let mut go_state = GoSegmentDigest::default();

    while let Some(&head) = lines.get(index) {
        go_state.sync_segment(map, index, stream_boundary);
        if !error_rows.get(index).copied().unwrap_or(false) {
            go_state.observe_line(index, head, false);
            index += 1;
            continue;
        }
        let next_contiguous = lines
            .get(index + 1)
            .copied()
            .filter(|_| index + 1 != stream_boundary && is_contiguous(map, index, index + 1));
        let initial_kind = BlockKind::from_head(head, next_contiguous);
        let mut state = initial_kind;
        let tb_base_indent = BlockKind::leading_ws_len(head);
        let mut tb_file_indent = None;
        let mut pytest_exc = (initial_kind == BlockKind::PytestError)
            .then(|| BlockKind::pytest_error_exception(head))
            .flatten();
        let floor = last_end.max(if index >= stream_boundary {
            stream_boundary
        } else {
            0
        });
        let before = collect_preceding(map, lines, error_rows, index, floor, &mut go_state);
        let max_follow = structured_capture_limit(state, config.max_stack_lines);

        let mut key = build_block_key(&before, head, lines);
        let mut end = index + 1;
        while end - index <= max_follow {
            let Some(&trace) = lines.get(end) else {
                break;
            };
            if end == stream_boundary || !is_contiguous(map, end - 1, end) {
                break;
            }
            if let Some(next_state) = advance_causal_line(
                state,
                tb_base_indent,
                &mut tb_file_indent,
                &mut pytest_exc,
                trace,
            ) {
                state = next_state;
                key.push('\n');
                key.push_str(&normalize_error_identity(trace));
                end += 1;
                continue;
            }
            if can_bridge_blank(state, pytest_exc, map, lines, end, stream_boundary) {
                end += 1;
                continue;
            }
            break;
        }
        for row_idx in index..end {
            if let Some(&row_line) = lines.get(row_idx) {
                go_state.observe_line(row_idx, row_line, true);
            }
        }
        last_end = end;
        let (priority, family) = block_priority(initial_kind, head);
        let position = positions.entry(key).or_insert_with(|| {
            errors.push(ErrorBlock {
                kind: initial_kind,
                priority,
                family,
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
    let (before_cap, trace_cap) = if errors.len() > COMPACT_ERROR_THRESHOLD {
        (COMPACT_BEFORE_CAP, COMPACT_BLOCK_CAP)
    } else {
        (MAX_PRECEDING_KEEP, PLAIN_BLOCK_CAP)
    };
    out.push_str("[ERRORS]\n");
    for block in errors {
        let line = map.source(block.rows.start + 1);
        let Some((head, trace_lines)) = lines
            .get(block.rows.clone())
            .and_then(|rows| rows.split_first())
        else {
            continue;
        };
        let (rendered_head, head_cut) = truncate_error_head(head, max_chars);
        out.push_str(&format!(
            "L{line} [occurrences={}] {rendered_head}\n",
            block.count
        ));
        if let Some(evidence) = extract_long_line_evidence(head, head_cut, max_chars) {
            out.push_str(&format!("  … {evidence}\n"));
        }
        render_before_lines(map, &block.before, lines, max_chars, before_cap, out);
        render_trace_lines(
            map,
            block.kind,
            block.rows.start + 1,
            trace_lines,
            max_chars,
            trace_cap,
            out,
        );
    }
}

fn render_before_lines(
    map: &LineMap,
    before: &[usize],
    lines: &[&str],
    max_chars: usize,
    cap: usize,
    out: &mut String,
) {
    if before.is_empty() {
        return;
    }
    let tiers = classify_before_tiers(before, lines);
    let keep = select_before_by_cap(&tiers, cap);
    let entries: Vec<(usize, String)> = before
        .iter()
        .filter_map(|&prev_idx| {
            let prev_line = lines.get(prev_idx)?;
            let prev_no = map.source(prev_idx + 1);
            let trimmed = prev_line.trim_end_matches('\r');
            Some((
                prev_idx,
                format!("  ^ L{prev_no} {}\n", truncate_line(trimmed, max_chars)),
            ))
        })
        .collect();
    render_span_with_gaps(map, SpanKind::Before, &entries, &keep, out);
}

fn render_trace_lines(
    map: &LineMap,
    kind: BlockKind,
    trace_start: usize,
    trace_lines: &[&str],
    max_chars: usize,
    cap: usize,
    out: &mut String,
) {
    if trace_lines.is_empty() {
        return;
    }
    let tiers = classify_trace_tiers(kind, trace_lines);
    let selected = select_by_cap(kind, trace_lines, &tiers, cap);
    let mut entries = Vec::with_capacity(trace_lines.len());
    let mut keep = Vec::with_capacity(trace_lines.len());
    for (offset, &raw) in trace_lines.iter().enumerate() {
        let clean = raw.trim_end_matches('\r');
        if clean.trim().is_empty() {
            continue;
        }
        entries.push((
            trace_start + offset,
            format!("  {}\n", truncate_line(clean, max_chars)),
        ));
        keep.push(selected.get(offset).copied().unwrap_or(false));
    }
    render_span_with_gaps(map, SpanKind::Trace, &entries, &keep, out);
}

fn structured_capture_limit(state: BlockKind, config_limit: usize) -> usize {
    match state {
        BlockKind::Rustc
        | BlockKind::RustcNote
        | BlockKind::PanicHeader
        | BlockKind::Assert
        | BlockKind::Traceback
        | BlockKind::PytestError
        | BlockKind::JsTestFailure => {
            if config_limit >= 10 {
                config_limit.max(MAX_STRUCTURED_CAPTURE)
            } else {
                config_limit
            }
        }
        BlockKind::Idle | BlockKind::TracebackDone | BlockKind::Generic => config_limit,
    }
}

fn advance_causal_line<'a>(
    state: BlockKind,
    tb_base_indent: usize,
    tb_file_indent: &mut Option<usize>,
    pytest_exc: &mut Option<&'a str>,
    trace: &'a str,
) -> Option<BlockKind> {
    match state {
        BlockKind::Traceback => BlockKind::step_traceback(tb_base_indent, tb_file_indent, trace),
        BlockKind::PytestError => BlockKind::step_pytest_error(pytest_exc, trace),
        BlockKind::Idle
        | BlockKind::Rustc
        | BlockKind::RustcNote
        | BlockKind::PanicHeader
        | BlockKind::Assert
        | BlockKind::TracebackDone
        | BlockKind::JsTestFailure
        | BlockKind::Generic => advance_block(state, trace),
    }
}

fn can_bridge_blank(
    state: BlockKind,
    pytest_exc: Option<&str>,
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
            is_pytest_error_line(next_line)
                || BlockKind::is_compatible_pytest_footer(pytest_exc, next_line)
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
