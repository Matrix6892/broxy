//! Certified local folding and privacy-preserving presentation for complete `ReportMode::Agent`
//! runs within budget.
//!
//! Only formally parsed routine progress records, exact byte-identical diagnostic repeats, and
//! narrow-grammar routine telemetry with MAD latency outlier extraction may fold. Unrecognized
//! rows, successful compact JSON, and unified diff hunks stay intact, and privacy scrubbing
//! always flows through the shared budgeted Agent digest preserving the stdout/stderr boundary.

use super::super::command::{Evidence, ExitOutcome, is_passthrough_json};
use super::super::diagnostics::{diagnostic, fold_runs};
use super::super::digest::DigestConfig;
use super::super::progress;
use super::BUDGET;

mod classify;
mod diff;
mod fold;
mod metrics;
mod prefix;
mod telemetry;
mod telemetry_parse;

use diff::{is_row_protected, protected_diff_rows};
use fold::{
    FoldedLine, fold_online, is_uninformative_heartbeat, render_agent_line, row_index_at_byte,
};

pub(super) fn compact(
    text: &str,
    outcome: ExitOutcome,
    stderr_start: usize,
    handle: Option<&str>,
) -> Option<String> {
    if is_passthrough_json(text, outcome, false) {
        return None;
    }
    match handle {
        Some(h) => compact_online(text, outcome, stderr_start, h),
        None => compact_offline(text, outcome, stderr_start),
    }
}

struct RenderedBody {
    body: String,
    scrubbed_any: bool,
    over_budget: bool,
}

fn render_folded_body(items: Vec<FoldedLine>, hint_len: usize, init_scrubbed: bool) -> RenderedBody {
    let mut body = String::with_capacity(hint_len.min(BUDGET));
    let mut scrubbed_any = init_scrubbed;
    let mut over_budget = false;

    for item in items {
        let (piece, scrubbed) = match item {
            FoldedLine::Folded { text, scrubbed } => (text, scrubbed),
            FoldedLine::Literal(line) => render_agent_line(&line),
        };
        scrubbed_any |= scrubbed;
        if body.len().saturating_add(piece.len()) > BUDGET {
            over_budget = true;
            break;
        }
        body.push_str(&piece);
    }

    RenderedBody {
        body,
        scrubbed_any,
        over_budget,
    }
}

fn compact_online(
    text: &str,
    outcome: ExitOutcome,
    stderr_start: usize,
    handle: &str,
) -> Option<String> {
    let failure = outcome.failure();
    let folded = fold_online(text, stderr_start, failure.is_some());
    let rendered = render_folded_body(folded.lines, text.len(), folded.dropped_scrubbed);

    if !rendered.over_budget && folded.folded_spans > 0 {
        let header = online_header(
            failure.as_deref(),
            handle,
            text.lines().count(),
            folded.folded_lines,
            folded.lossy_folds,
        );
        let total_len = header.len().saturating_add(rendered.body.len());
        if total_len <= BUDGET && (total_len < text.len() || rendered.scrubbed_any) {
            let mut out = String::with_capacity(total_len);
            out.push_str(&header);
            out.push_str(&rendered.body);
            return Some(out);
        }
        if total_len <= BUDGET && !rendered.scrubbed_any {
            return None;
        }
    }

    if !rendered.over_budget && folded.folded_spans == 0 {
        if !rendered.scrubbed_any {
            return None;
        }
        return literal_scrubbed(failure.as_deref(), &rendered.body)
            .or_else(|| scrubbed_budget_fallback(text, stderr_start, outcome, handle));
    }

    if rendered.scrubbed_any || any_line_needs_scrub(text) {
        return scrubbed_budget_fallback(text, stderr_start, outcome, handle);
    }
    None
}

fn online_header(
    failure: Option<&str>,
    handle: &str,
    total_lines: usize,
    folded_lines: usize,
    lossy_folds: bool,
) -> String {
    let mode = if lossy_folds { "summarized" } else { "exact" };
    match failure {
        Some(prefix) => format!(
            "{prefix} {handle} lines={total_lines} folded={folded_lines} {mode} (full log stored)\n"
        ),
        None => format!(
            "{handle} lines={total_lines} folded={folded_lines} {mode} (full log stored)\n"
        ),
    }
}

fn compact_offline(text: &str, outcome: ExitOutcome, stderr_start: usize) -> Option<String> {
    let failure = outcome.failure();
    let failed = failure.is_some();
    if let Some(folded_text) = fold_offline_segments(text, stderr_start, failed)
        && let Some(rendered) = render_offline_folded(&folded_text, failure.as_deref(), text)
    {
        return Some(rendered);
    }
    scrubbed_budget_fallback(text, stderr_start, outcome, "")
}

fn fold_offline_segments(text: &str, stderr_start: usize, failed: bool) -> Option<String> {
    let rows: Vec<&str> = text.split_inclusive('\n').collect();
    let protected = protected_diff_rows(&rows);
    let stderr_row = row_index_at_byte(&rows, stderr_start);
    if protected.is_none() && (stderr_row == 0 || stderr_row == rows.len()) {
        return fold_offline_chunk(text, failed);
    }

    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut idx = 0usize;
    let mut byte_pos = 0usize;

    while idx < rows.len() {
        if is_row_protected(protected.as_deref(), idx) {
            if let Some(&row) = rows.get(idx) {
                out.push_str(row);
                byte_pos = byte_pos.saturating_add(row.len());
            }
            idx += 1;
            continue;
        }
        let stream_end = if idx < stderr_row { stderr_row } else { rows.len() };
        let mut seg_end = idx + 1;
        let mut seg_bytes = rows.get(idx).map_or(0, |r| r.len());
        while seg_end < stream_end && !is_row_protected(protected.as_deref(), seg_end) {
            seg_bytes = seg_bytes.saturating_add(rows.get(seg_end).map_or(0, |r| r.len()));
            seg_end += 1;
        }
        let chunk = text.get(byte_pos..byte_pos.saturating_add(seg_bytes)).unwrap_or("");
        if let Some(folded) = fold_offline_chunk(chunk, failed) {
            out.push_str(&folded);
            changed = true;
        } else {
            out.push_str(chunk);
        }
        byte_pos = byte_pos.saturating_add(seg_bytes);
        idx = seg_end;
    }
    changed.then_some(out)
}

fn fold_offline_chunk(chunk: &str, failed: bool) -> Option<String> {
    // Inspect the original run, never trust a displayed [xN] prefix as evidence.
    let grouped = progress::group(chunk, false);
    fold_runs(grouped.as_deref().unwrap_or(chunk), diagnostic, |line| {
        failed && is_uninformative_heartbeat(line)
    })
    .or(grouped)
}

fn render_offline_folded(
    folded: &str,
    failure: Option<&str>,
    original: &str,
) -> Option<String> {
    if folded.len() > BUDGET {
        return None;
    }
    let mut out = String::new();
    if let Some(prefix) = failure {
        out.push_str(prefix);
        out.push_str(&format!(" lines={}\n", original.lines().count()));
    }
    let mut scrubbed_any = false;
    for line in folded.split_inclusive('\n') {
        if let Some((prefix, body)) = split_repeat_prefix(line) {
            let (rendered, scrubbed) = render_agent_line(body);
            scrubbed_any |= scrubbed;
            out.push_str(prefix);
            out.push_str(&rendered);
        } else {
            let (rendered, scrubbed) = render_agent_line(line);
            scrubbed_any |= scrubbed;
            out.push_str(&rendered);
        }
        if out.len() > BUDGET {
            return None;
        }
    }
    (out.len() <= BUDGET && (out.len() < original.len() || scrubbed_any)).then_some(out)
}

fn split_repeat_prefix(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("[x")?;
    let (digits, body) = rest.split_once("] ")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix_len = line.len().checked_sub(body.len())?;
    let prefix = line.get(..prefix_len)?;
    Some((prefix, body))
}

fn literal_scrubbed(failure: Option<&str>, body: &str) -> Option<String> {
    let prefix_len = failure.map_or(0, |p| p.len().saturating_add(1));
    if prefix_len.saturating_add(body.len()) > BUDGET {
        return None;
    }
    let mut out = String::with_capacity(prefix_len.saturating_add(body.len()));
    if let Some(prefix) = failure {
        out.push_str(prefix);
        out.push('\n');
    }
    out.push_str(body);
    Some(out)
}

fn any_line_needs_scrub(text: &str) -> bool {
    text.split_inclusive('\n')
        .any(|line| render_agent_line(line).1)
}

fn scrub_all_lines(text: &str) -> (String, bool) {
    let mut out = String::with_capacity(text.len());
    let mut scrubbed_any = false;
    for line in text.split_inclusive('\n') {
        let (rendered, scrubbed) = render_agent_line(line);
        scrubbed_any |= scrubbed;
        out.push_str(&rendered);
    }
    (out, scrubbed_any)
}

fn scrubbed_budget_fallback(
    text: &str,
    stderr_start: usize,
    outcome: ExitOutcome,
    handle: &str,
) -> Option<String> {
    let split = text.floor_char_boundary(stderr_start.min(text.len()));
    let (raw_stdout, raw_stderr) = text.split_at(split);
    let (clean_stdout, scrubbed_out) = scrub_all_lines(raw_stdout);
    let (clean_stderr, scrubbed_err) = scrub_all_lines(raw_stderr);
    if !(scrubbed_out || scrubbed_err) {
        return None;
    }
    let evidence = Evidence::from_cleaned_streams(clean_stdout, clean_stderr, text.len(), outcome);
    let failure = outcome.failure();
    if let Some(literal) = literal_scrubbed(failure.as_deref(), &evidence.text) {
        return Some(literal);
    }
    Some(evidence.agent_digest(handle, &DigestConfig::default(), BUDGET).digest)
}
