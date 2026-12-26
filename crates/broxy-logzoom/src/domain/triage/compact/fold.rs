//! Single-pass certified online folder combining closed-world progress, lossless exact repeats,
//! and narrow-grammar typed telemetry with MAD latency outlier extraction.

use super::super::super::command::ReportMode;
use super::super::super::diagnostics::is_error_line;
use super::super::scrub::{has_diagnostic_substance, scrub_json_fields, scrub_prose};
use super::classify::{
    ParsedProgress, ProgressKind, classify_progress, go_pass_duration_ns, go_run_name,
};
use super::diff::{is_row_protected, protected_diff_rows};
use super::metrics::{DurationUnit, detect_duration_anomalies, format_duration_range};
use super::prefix::is_leveled_log_line;
use super::telemetry::fold_telemetry_run;

const GO_ZERO_OUTLIER_NS: u64 = 250_000_000;

pub(super) enum FoldedLine {
    Literal(String),
    Folded { text: String, scrubbed: bool },
}

pub(super) struct FoldedOutput {
    pub lines: Vec<FoldedLine>,
    pub folded_lines: usize,
    pub folded_spans: usize,
    pub lossy_folds: bool,
    pub dropped_scrubbed: bool,
}

struct FoldAcc {
    lines: Vec<FoldedLine>,
    folded_lines: usize,
    folded_spans: usize,
    lossy_folds: bool,
    dropped_scrubbed: bool,
}

struct FoldCommit {
    consumed: usize,
    folded_lines: usize,
    folded_spans: usize,
    lossy: bool,
    items: Vec<FoldedLine>,
}

pub(super) fn fold_online(text: &str, stderr_start: usize, failed: bool) -> FoldedOutput {
    let rows: Vec<&str> = text.split_inclusive('\n').collect();
    let protected = protected_diff_rows(&rows);
    let stderr_row = row_index_at_byte(&rows, stderr_start);
    let mut acc = FoldAcc {
        lines: Vec::with_capacity(rows.len()),
        folded_lines: 0,
        folded_spans: 0,
        lossy_folds: false,
        dropped_scrubbed: false,
    };

    let mut idx = 0usize;
    while idx < rows.len() {
        if is_row_protected(protected.as_deref(), idx) {
            if let Some(&row) = rows.get(idx) {
                acc.lines.push(FoldedLine::Literal(row.to_owned()));
            }
            idx += 1;
            continue;
        }
        let stream_end = if idx < stderr_row { stderr_row } else { rows.len() };
        let mut seg_end = idx + 1;
        while seg_end < stream_end && !is_row_protected(protected.as_deref(), seg_end) {
            seg_end += 1;
        }
        let visible = rows.get(..seg_end).unwrap_or(&rows);
        fold_segment(visible, idx, failed, &mut acc);
        idx = seg_end;
    }

    FoldedOutput {
        lines: acc.lines,
        folded_lines: acc.folded_lines,
        folded_spans: acc.folded_spans,
        lossy_folds: acc.lossy_folds,
        dropped_scrubbed: acc.dropped_scrubbed,
    }
}

pub(super) fn row_index_at_byte(rows: &[&str], byte_offset: usize) -> usize {
    let mut pos = 0usize;
    for (idx, row) in rows.iter().enumerate() {
        if pos >= byte_offset {
            return idx;
        }
        pos = pos.saturating_add(row.len());
    }
    rows.len()
}

fn fold_segment(rows: &[&str], start: usize, failed: bool, acc: &mut FoldAcc) {
    let mut idx = start;
    while let Some(&row) = rows.get(idx) {
        if let Some(commit) = fold_go_pass_pairs(rows, idx)
            .or_else(|| fold_progress_run(rows, idx))
        {
            acc.lines.extend(commit.items);
            acc.folded_lines += commit.folded_lines;
            acc.folded_spans += commit.folded_spans;
            acc.lossy_folds |= commit.lossy;
            idx += commit.consumed;
            continue;
        }
        if let Some(count) = count_exact_run(rows, idx) {
            let line_start = idx + 1;
            let end = idx + count;
            if failed && is_uninformative_heartbeat(row) {
                acc.lossy_folds = true;
                acc.dropped_scrubbed |= render_agent_line(row).1;
            } else {
                let (rendered, scrubbed) = render_agent_line(row);
                acc.lines.push(FoldedLine::Folded {
                    text: format!("L{line_start}..{end} [x{count}] {rendered}"),
                    scrubbed,
                });
            }
            acc.folded_lines += count;
            acc.folded_spans += 1;
            idx = end;
            continue;
        }
        if let Some(emitted) = fold_telemetry_run(rows, idx) {
            acc.lines.extend(emitted.items);
            acc.folded_lines += emitted.folded_lines;
            acc.folded_spans += emitted.folded_spans;
            acc.lossy_folds = true;
            idx += emitted.consumed;
            continue;
        }
        acc.lines.push(FoldedLine::Literal(row.to_owned()));
        idx += 1;
    }
}

pub(super) fn render_agent_line(line: &str) -> (String, bool) {
    // Complete successful compact JSON already passed through. A slash inside
    // a JSON value can otherwise make the prose classifier see a bare path.
    if let Some(clean) = scrub_json_fields(line) {
        return (clean, true);
    }
    if !is_leveled_log_line(line) && !is_error_line(line) {
        return (line.to_owned(), false);
    }
    let (safe, _) = scrub_prose(line, ReportMode::Agent);
    if !scrub_changed_content(line, &safe) {
        return (line.to_owned(), false);
    }
    let indent_len = line.len().saturating_sub(line.trim_start_matches([' ', '\t']).len());
    let indent = line.get(..indent_len).unwrap_or("");
    let summary = safe.strip_suffix(" for <redacted>").unwrap_or(&safe);
    let mut rendered = String::with_capacity(indent.len() + summary.len() + 1);
    rendered.push_str(indent);
    rendered.push_str(summary);
    if line.ends_with('\n') {
        rendered.push('\n');
    }
    (rendered, true)
}

pub(super) fn scrub_changed_content(raw: &str, scrubbed: &str) -> bool {
    let mut orig = raw.split_whitespace();
    let mut clean = scrubbed.split_whitespace();
    loop {
        match (orig.next(), clean.next()) {
            (None, None) => return false,
            (Some(a), Some(b)) if a == b => continue,
            _ => return true,
        }
    }
}

pub(super) fn is_uninformative_heartbeat(line: &str) -> bool {
    line.strip_prefix("INFO heartbeat ").is_some_and(|tail| {
        !has_diagnostic_substance(&scrub_prose(tail, ReportMode::Agent).0)
    })
}

fn fold_go_pass_pairs(rows: &[&str], start: usize) -> Option<FoldCommit> {
    let mut durs = Vec::new();
    let mut cursor = start;
    while let (Some(&run_row), Some(&pass_row)) = (rows.get(cursor), rows.get(cursor + 1)) {
        let Some(run_name) = go_run_name(run_row) else {
            break;
        };
        let Some(dur_ns) = go_pass_duration_ns(pass_row, run_name) else {
            break;
        };
        durs.push(dur_ns);
        cursor += 2;
    }
    split_go_timed_records(rows, start, &durs, 2, "go test ok")
}

fn fold_progress_run(rows: &[&str], start: usize) -> Option<FoldCommit> {
    let first: ParsedProgress = classify_progress(rows.get(start)?)?;
    let mut durs = vec![first.duration_ns];
    let mut cursor = start + 1;
    while let Some(&next) = rows.get(cursor) {
        let Some(parsed) = classify_progress(next) else {
            break;
        };
        if parsed.kind != first.kind {
            break;
        }
        durs.push(parsed.duration_ns);
        cursor += 1;
    }
    let count = durs.len();
    if count < 3 {
        return None;
    }
    if first.kind == ProgressKind::GoPkgOk {
        let timed: Vec<u64> = durs.iter().map(|d| d.unwrap_or(0)).collect();
        return split_go_timed_records(rows, start, &timed, 1, "go pkg ok");
    }
    let line_a = start + 1;
    let line_b = start + count;
    let label = first.kind.label();
    Some(FoldCommit {
        consumed: count,
        folded_lines: count,
        folded_spans: 1,
        lossy: true,
        items: vec![FoldedLine::Folded {
            text: format!("L{line_a}..{line_b} {label} [x{count}]\n"),
            scrubbed: false,
        }],
    })
}

fn split_go_timed_records(
    rows: &[&str],
    start: usize,
    durs: &[u64],
    stride: usize,
    label: &str,
) -> Option<FoldCommit> {
    if durs.len() < 3 {
        return None;
    }
    let anomalies = detect_duration_anomalies(durs, GO_ZERO_OUTLIER_NS);
    let mut items = Vec::new();
    let mut folded_lines = 0usize;
    let mut folded_spans = 0usize;
    let mut pos = 0usize;

    while pos < durs.len() {
        if anomalies.get(pos).copied().unwrap_or(false) {
            push_stride_literal(rows, start + pos * stride, stride, &mut items);
            pos += 1;
            continue;
        }
        let mut end = pos + 1;
        while end < durs.len() && !anomalies.get(end).copied().unwrap_or(false) {
            end += 1;
        }
        let count = end - pos;
        if count >= 3 {
            let line_a = start + pos * stride + 1;
            let line_b = start + end * stride;
            let dur_note = format_go_duration_note(durs.get(pos..end).unwrap_or(&[]));
            items.push(FoldedLine::Folded {
                text: format!("L{line_a}..{line_b} {label} [x{count}]{dur_note}\n"),
                scrubbed: false,
            });
            folded_lines += count * stride;
            folded_spans += 1;
        } else {
            for p in pos..end {
                push_stride_literal(rows, start + p * stride, stride, &mut items);
            }
        }
        pos = end;
    }

    (folded_spans > 0).then_some(FoldCommit {
        consumed: durs.len() * stride,
        folded_lines,
        folded_spans,
        lossy: true,
        items,
    })
}

fn push_stride_literal(rows: &[&str], at: usize, stride: usize, out: &mut Vec<FoldedLine>) {
    for offset in 0..stride {
        if let Some(&row) = rows.get(at + offset) {
            out.push(FoldedLine::Literal(row.to_owned()));
        }
    }
}

fn format_go_duration_note(durs_ns: &[u64]) -> String {
    let mut min_ns = u64::MAX;
    let mut max_ns = 0u64;
    for &v in durs_ns {
        min_ns = min_ns.min(v);
        max_ns = max_ns.max(v);
    }
    if max_ns == 0 || min_ns == u64::MAX {
        return String::new();
    }
    format!(" ({})", format_duration_range(min_ns, max_ns, DurationUnit::Sec))
}

fn count_exact_run(rows: &[&str], start: usize) -> Option<usize> {
    let first = *rows.get(start)?;
    if first.trim().is_empty() || !is_leveled_log_line(first) {
        return None;
    }
    let mut count = 1usize;
    while rows.get(start + count).copied() == Some(first) {
        count += 1;
    }
    (count >= 3).then_some(count)
}
