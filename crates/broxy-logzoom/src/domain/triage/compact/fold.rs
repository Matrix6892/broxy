//! Certified local folding for complete online `ReportMode::Agent` transcripts.
//! Every folded span carries exact 1-based source coordinates (`L<a>..<b>`) so the full retained
//! lines remain directly addressable in `LogStore`.

use super::super::super::command::ReportMode;
use super::super::super::diagnostics::{diagnostic, is_error_line};
use super::super::super::digest::normalize_template;
use super::super::scrub::{has_diagnostic_substance, scrub_prose};
use super::classify::{
    ProgressKind, classify_progress, go_pass_matches, go_run_name, routine_telemetry_level,
};

pub(super) enum FoldedLine {
    Literal(String),
    Folded(String),
}

pub(super) struct FoldedOutput {
    pub lines: Vec<FoldedLine>,
    pub changed: bool,
}

pub(super) fn fold_online(text: &str, failed: bool) -> FoldedOutput {
    let rows: Vec<&str> = text.split_inclusive('\n').collect();
    let mut lines = Vec::with_capacity(rows.len());
    let mut changed = false;
    let mut idx = 0usize;

    while let Some(&row) = rows.get(idx) {
        if let Some(pairs) = count_go_pass_pairs(&rows, idx) {
            let start = idx + 1;
            let end = idx + pairs * 2;
            lines.push(FoldedLine::Folded(format!(
                "L{start}..{end} go test ok [x{pairs}]\n"
            )));
            idx = end;
            changed = true;
            continue;
        }
        if let Some((kind, count)) = count_progress_run(&rows, idx) {
            let start = idx + 1;
            let end = idx + count;
            let label = kind.label();
            lines.push(FoldedLine::Folded(format!(
                "L{start}..{end} {label} [x{count}]\n"
            )));
            idx = end;
            changed = true;
            continue;
        }
        if let Some(count) = count_exact_run(&rows, idx) {
            let start = idx + 1;
            let end = idx + count;
            if !(failed && is_uninformative_heartbeat(row)) {
                let rendered = render_agent_line(row);
                lines.push(FoldedLine::Folded(format!(
                    "L{start}..{end} [x{count}] {rendered}"
                )));
            }
            idx = end;
            changed = true;
            continue;
        }
        if let Some((count, summary)) = count_telemetry_run(&rows, idx) {
            let start = idx + 1;
            let end = idx + count;
            lines.push(FoldedLine::Folded(format!(
                "L{start}..{end} [x{count} ~] {summary}\n"
            )));
            idx = end;
            changed = true;
            continue;
        }
        lines.push(FoldedLine::Literal(row.to_owned()));
        idx += 1;
    }

    FoldedOutput { lines, changed }
}

pub(super) fn render_agent_line(line: &str) -> String {
    if !diagnostic(line) && !is_error_line(line) {
        return line.to_owned();
    }
    let (safe, _) = scrub_prose(line, ReportMode::Agent);
    let summary = safe.strip_suffix(" for <redacted>").unwrap_or(&safe);
    let mut rendered = summary.to_owned();
    if line.ends_with('\n') {
        rendered.push('\n');
    }
    rendered
}

pub(super) fn is_uninformative_heartbeat(line: &str) -> bool {
    line.strip_prefix("INFO heartbeat ").is_some_and(|tail| {
        !has_diagnostic_substance(&scrub_prose(tail, ReportMode::Agent).0)
    })
}

fn count_go_pass_pairs(rows: &[&str], start: usize) -> Option<usize> {
    let mut pairs = 0usize;
    let mut cursor = start;
    while let (Some(&run_row), Some(&pass_row)) = (rows.get(cursor), rows.get(cursor + 1)) {
        let Some(run_name) = go_run_name(run_row) else {
            break;
        };
        if !go_pass_matches(pass_row, run_name) {
            break;
        }
        pairs += 1;
        cursor += 2;
    }
    (pairs >= 3).then_some(pairs)
}

fn count_progress_run(rows: &[&str], start: usize) -> Option<(ProgressKind, usize)> {
    let kind = classify_progress(rows.get(start)?)?;
    let mut count = 1usize;
    while let Some(&next) = rows.get(start + count) {
        if classify_progress(next) != Some(kind) {
            break;
        }
        count += 1;
    }
    (count >= 3).then_some((kind, count))
}

fn count_exact_run(rows: &[&str], start: usize) -> Option<usize> {
    let first = *rows.get(start)?;
    if first.trim().is_empty() {
        return None;
    }
    let mut count = 1usize;
    while rows.get(start + count).copied() == Some(first) {
        count += 1;
    }
    (count >= 3).then_some(count)
}

fn count_telemetry_run(rows: &[&str], start: usize) -> Option<(usize, String)> {
    let first = *rows.get(start)?;
    let level = routine_telemetry_level(first)?;
    let tmpl = normalize_template(first);
    if tmpl.is_empty() {
        return None;
    }
    let mut count = 1usize;
    while let Some(&next) = rows.get(start + count) {
        if routine_telemetry_level(next) != Some(level) || normalize_template(next) != tmpl {
            break;
        }
        count += 1;
    }
    if count < 3 {
        return None;
    }
    // Scrub the concrete representative before normalizing numbers so bare hostnames,
    // emails, and IPs (e.g. `prod-01.acme.net`) are redacted before digits become `#`.
    let (safe, _) = scrub_prose(first, ReportMode::Agent);
    let trimmed = safe.strip_suffix(" for <redacted>").unwrap_or(&safe);
    Some((count, normalize_template(trimmed)))
}
