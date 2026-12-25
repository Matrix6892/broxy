//! Certified folding for complete `ReportMode::Agent` diagnostic runs within budget.

use super::super::command::{ExitOutcome, ReportMode};
use super::super::diagnostics::{diagnostic, fold_runs, is_error_line};
use super::super::progress;
use super::scrub::{has_diagnostic_substance, scrub_prose};
use super::BUDGET;

pub(super) fn compact(text: &str, outcome: ExitOutcome, handle: Option<&str>) -> Option<String> {
    let mut out = outcome.failure().unwrap_or_default();
    let failed = !out.is_empty();
    // Inspect the original run, never trust a displayed [xN] prefix as evidence.
    let grouped = progress::group(text, handle.is_some());
    let eligible = |line: &str| diagnostic(line) || handle.is_some();
    let folded = fold_runs(grouped.as_deref().unwrap_or(text), eligible, |line| {
        failed
            && line.strip_prefix("INFO heartbeat ").is_some_and(|tail| {
                !has_diagnostic_substance(&scrub_prose(tail, ReportMode::Agent).0)
            })
    })
    .or(grouped)?;
    if folded.len() > BUDGET {
        return None;
    }
    if let Some(h) = handle {
        if failed {
            out.push(' ');
        }
        out.push_str(h);
    }
    if !out.is_empty() {
        out.push_str(&format!(" lines={}\n", text.lines().count()));
    }
    for line in folded.split_inclusive('\n') {
        let body = line
            .strip_prefix("[x")
            .and_then(|s| s.split_once("] "))
            .map_or(line, |(_, s)| s);
        if !diagnostic(body) && !is_error_line(body) {
            out.push_str(line);
            continue;
        }
        let (safe, _) = scrub_prose(line, ReportMode::Agent);
        let summary = safe.strip_suffix(" for <redacted>").unwrap_or(&safe);
        out.push_str(summary);
        if line.ends_with('\n') {
            out.push('\n');
        }
    }
    (out.len() < text.len()).then_some(out)
}
