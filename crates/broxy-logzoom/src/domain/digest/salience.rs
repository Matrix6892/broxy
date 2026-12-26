//! Semantic salience classification, root-cause block priority, and gap-honest span rendering.

use super::super::diagnostics::{
    BlockKind, DiagnosticKind, classify_line, is_rust_test_stdout_header,
};
use super::super::window::LineMap;

mod tiers;
pub(super) use tiers::classify_trace_tiers;

/// Salience tier for a line within a captured diagnostic block (P3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum LineTier {
    /// Decisive causal anchor (terminal exception, primary location, caret mismatch, assert diff).
    Decisive = 0,
    /// High-signal supporting proof (source above caret, secondary location, outer frame, help diff).
    Proof = 1,
    /// Ordinary surrounding context (middle stack frames, unmarked source lines).
    Context = 2,
    /// Pure visual padding or boilerplate (bare `|` gutter, `RUST_BACKTRACE=1`, proptest counters).
    Boilerplate = 3,
}

/// Distinguishes backward-context lines (`^ L<n>`) from forward continuation lines (`  <text>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SpanKind {
    Before,
    Trace,
}

/// Returns `(priority_rank, family_key)` aligned with `triage::report` category priority so root
/// causes (crash/traceback/panic/rustc/test/OS) beat downstream HTTP/noisy errors under budget.
pub(super) fn block_priority(kind: BlockKind, head: &str) -> (u8, String) {
    let kind_rank = match kind {
        BlockKind::Traceback
        | BlockKind::TracebackDone
        | BlockKind::PanicHeader
        | BlockKind::Assert
        | BlockKind::PytestError
        | BlockKind::JsTestFailure => Some(0u8),
        BlockKind::Rustc | BlockKind::RustcNote => Some(1u8),
        BlockKind::Idle | BlockKind::Generic => None,
    };
    let (code_rank, family) = match classify_line(head) {
        Some(DiagnosticKind::Coded { primary, .. }) => {
            (category_rank(primary.category), primary.code)
        }
        Some(DiagnosticKind::Unclassified) | None => (5u8, block_kind_tag(kind).to_owned()),
    };
    let rank = kind_rank.map_or(code_rank, |r| r.min(code_rank));
    (rank, family)
}

fn category_rank(category: &str) -> u8 {
    match category {
        "signal" => 0,
        "rustc" | "test" => 1,
        "os" => 2,
        "parse" => 3,
        "http" => 4,
        _ => 5,
    }
}

const fn block_kind_tag(kind: BlockKind) -> &'static str {
    match kind {
        BlockKind::Traceback | BlockKind::TracebackDone => "TRACEBACK",
        BlockKind::PanicHeader => "PANIC",
        BlockKind::Assert => "ASSERT",
        BlockKind::PytestError => "PYTEST",
        BlockKind::JsTestFailure => "JSTEST",
        BlockKind::Rustc | BlockKind::RustcNote => "RUSTC",
        BlockKind::Idle | BlockKind::Generic => "GENERIC",
    }
}

/// Assigns a `LineTier` to each backward preceding line collected before an error head.
pub(super) fn classify_before_tiers(before: &[usize], lines: &[&str]) -> Vec<LineTier> {
    let len = before.len();
    let mut tiers = vec![LineTier::Context; len];
    for (pos, &line_idx) in before.iter().enumerate() {
        let line = lines.get(line_idx).copied().unwrap_or("");
        let trimmed = line.trim();
        let is_banner = is_rust_test_stdout_header(line)
            || line.starts_with("=== RUN ")
            || is_pytest_banner(trimmed)
            || trimmed.starts_with("● ")
            || trimmed.starts_with("× ")
            || trimmed.starts_with("✕ ");
        let tier = if is_banner
            || line.starts_with("> ")
            || trimmed.starts_with("File \"")
            || pos + 1 == len
        {
            LineTier::Decisive
        } else if trimmed.contains(".py:") || pos + 2 == len {
            LineTier::Proof
        } else {
            LineTier::Context
        };
        if let Some(slot) = tiers.get_mut(pos) {
            *slot = tier;
        }
    }
    tiers
}

/// Selects up to `cap` non-empty lines by salience tier, keeping Traceback `(File, code)` pairs
/// intact when choosing Context lines so orphaned `File` lines are avoided.
pub(super) fn select_by_cap(
    kind: BlockKind,
    trace_lines: &[&str],
    tiers: &[LineTier],
    cap: usize,
) -> Vec<bool> {
    let mut keep = vec![false; trace_lines.len()];
    let mut used = 0usize;
    let is_traceback = matches!(kind, BlockKind::Traceback | BlockKind::TracebackDone);
    for target in [
        LineTier::Decisive,
        LineTier::Proof,
        LineTier::Context,
        LineTier::Boilerplate,
    ] {
        let mut idx = 0usize;
        while idx < trace_lines.len() && used < cap {
            let line = trace_lines.get(idx).copied().unwrap_or("");
            if line.trim().is_empty()
                || keep.get(idx).copied().unwrap_or(true)
                || tiers.get(idx).copied() != Some(target)
            {
                idx += 1;
                continue;
            }
            if is_traceback
                && target == LineTier::Context
                && line.trim_start().starts_with("File \"")
                && idx + 1 < trace_lines.len()
                && !keep.get(idx + 1).copied().unwrap_or(true)
            {
                if used + 2 > cap {
                    idx += 2;
                    continue;
                }
                set_kept(&mut keep, idx);
                set_kept(&mut keep, idx + 1);
                used += 2;
                idx += 2;
                continue;
            }
            set_kept(&mut keep, idx);
            used += 1;
            idx += 1;
        }
    }
    keep
}

/// Selects up to `cap` preceding lines by salience tier.
pub(super) fn select_before_by_cap(tiers: &[LineTier], cap: usize) -> Vec<bool> {
    let mut keep = vec![false; tiers.len()];
    let mut used = 0usize;
    for target in [
        LineTier::Decisive,
        LineTier::Proof,
        LineTier::Context,
        LineTier::Boilerplate,
    ] {
        for (idx, &tier) in tiers.iter().enumerate() {
            if used >= cap {
                break;
            }
            if tier == target && !keep.get(idx).copied().unwrap_or(true) {
                set_kept(&mut keep, idx);
                used += 1;
            }
        }
    }
    keep
}

/// Formats an honest in-place omission marker with exact 1-based `LineMap` source coordinates.
pub(super) fn format_gap_marker(
    span_kind: SpanKind,
    omitted_count: usize,
    first_src: usize,
    last_src: usize,
) -> String {
    let prefix = match span_kind {
        SpanKind::Before => "  ^ ... ",
        SpanKind::Trace => "  ... ",
    };
    let unit = if omitted_count == 1 { "line" } else { "lines" };
    if first_src == last_src {
        format!("{prefix}(+{omitted_count} omitted {unit}, L{first_src})\n")
    } else {
        format!("{prefix}(+{omitted_count} omitted {unit}, L{first_src}..{last_src})\n")
    }
}

/// Renders a selected subset of lines in original source order with in-place gap markers.
/// Whenever an omitted gap's rendered bytes are no larger than its omission marker, emits the
/// original lines instead so omission markers never bloat output.
pub(super) fn render_span_with_gaps(
    map: &LineMap,
    span_kind: SpanKind,
    entries: &[(usize, String)],
    keep: &[bool],
    out: &mut String,
) {
    let mut idx = 0usize;
    while idx < entries.len() {
        if keep.get(idx).copied().unwrap_or(false) {
            if let Some((_, rendered)) = entries.get(idx) {
                out.push_str(rendered);
            }
            idx += 1;
            continue;
        }
        let gap_start = idx;
        while idx < entries.len() && !keep.get(idx).copied().unwrap_or(false) {
            idx += 1;
        }
        emit_gap(map, span_kind, entries, gap_start, idx, out);
    }
}

/// Exact rendered byte length matching `render_span_with_gaps`.
pub(super) fn measure_span_with_gaps(
    map: &LineMap,
    span_kind: SpanKind,
    entries: &[(usize, String)],
    keep: &[bool],
) -> usize {
    let mut total = 0usize;
    let mut idx = 0usize;
    while idx < entries.len() {
        if keep.get(idx).copied().unwrap_or(false) {
            if let Some((_, rendered)) = entries.get(idx) {
                total += rendered.len();
            }
            idx += 1;
            continue;
        }
        let gap_start = idx;
        while idx < entries.len() && !keep.get(idx).copied().unwrap_or(false) {
            idx += 1;
        }
        total += measure_gap(map, span_kind, entries, gap_start, idx);
    }
    total
}

fn emit_gap(
    map: &LineMap,
    span_kind: SpanKind,
    entries: &[(usize, String)],
    start: usize,
    end: usize,
    out: &mut String,
) {
    let Some(slice) = entries.get(start..end) else {
        return;
    };
    let count = slice.len();
    if count == 0 {
        return;
    }
    let raw_bytes: usize = slice.iter().map(|(_, text)| text.len()).sum();
    let first_src = slice.first().map_or(1, |(line_idx, _)| map.source(*line_idx + 1));
    let last_src = slice.last().map_or(first_src, |(line_idx, _)| map.source(*line_idx + 1));
    let marker = format_gap_marker(span_kind, count, first_src, last_src);
    if raw_bytes <= marker.len() {
        for (_, text) in slice {
            out.push_str(text);
        }
    } else {
        out.push_str(&marker);
    }
}

fn measure_gap(
    map: &LineMap,
    span_kind: SpanKind,
    entries: &[(usize, String)],
    start: usize,
    end: usize,
) -> usize {
    let Some(slice) = entries.get(start..end) else {
        return 0;
    };
    let count = slice.len();
    if count == 0 {
        return 0;
    }
    let raw_bytes: usize = slice.iter().map(|(_, text)| text.len()).sum();
    let first_src = slice.first().map_or(1, |(line_idx, _)| map.source(*line_idx + 1));
    let last_src = slice.last().map_or(first_src, |(line_idx, _)| map.source(*line_idx + 1));
    let marker_len = format_gap_marker(span_kind, count, first_src, last_src).len();
    raw_bytes.min(marker_len)
}

fn set_kept(keep: &mut [bool], idx: usize) {
    if let Some(slot) = keep.get_mut(idx) {
        *slot = true;
    }
}

fn is_pytest_banner(trimmed: &str) -> bool {
    trimmed.len() >= 6 && trimmed.starts_with("__") && trimmed.ends_with("__")
}
