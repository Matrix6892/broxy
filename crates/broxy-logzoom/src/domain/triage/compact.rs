//! Certified folding for complete `ReportMode::Agent` diagnostic runs within budget.

use super::super::command::ExitOutcome;
use super::super::diagnostics::{diagnostic, fold_runs};
use super::super::progress;
use super::BUDGET;

mod classify;
mod fold;
use fold::{FoldedLine, fold_online, is_uninformative_heartbeat, render_agent_line};

pub(super) fn compact(text: &str, outcome: ExitOutcome, handle: Option<&str>) -> Option<String> {
    match handle {
        Some(h) => compact_online(text, outcome, h),
        None => compact_offline(text, outcome),
    }
}

fn compact_online(text: &str, outcome: ExitOutcome, handle: &str) -> Option<String> {
    let mut out = outcome.failure().unwrap_or_default();
    let failed = !out.is_empty();
    let folded = fold_online(text, failed);
    if !folded.changed {
        return None;
    }
    if failed {
        out.push(' ');
    }
    out.push_str(handle);
    out.push_str(&format!(" lines={} complete\n", text.lines().count()));
    for item in folded.lines {
        match item {
            FoldedLine::Folded(summary) => out.push_str(&summary),
            FoldedLine::Literal(line) => out.push_str(&render_agent_line(&line)),
        }
        if out.len() > BUDGET {
            return None;
        }
    }
    (out.len() <= BUDGET && out.len() < text.len()).then_some(out)
}

fn compact_offline(text: &str, outcome: ExitOutcome) -> Option<String> {
    let mut out = outcome.failure().unwrap_or_default();
    let failed = !out.is_empty();
    // Inspect the original run, never trust a displayed [xN] prefix as evidence.
    let grouped = progress::group(text, false);
    let folded = fold_runs(grouped.as_deref().unwrap_or(text), diagnostic, |line| {
        failed && is_uninformative_heartbeat(line)
    })
    .or(grouped)?;
    if folded.len() > BUDGET {
        return None;
    }
    if !out.is_empty() {
        out.push_str(&format!(" lines={}\n", text.lines().count()));
    }
    for line in folded.split_inclusive('\n') {
        let body = line
            .strip_prefix("[x")
            .and_then(|s| s.split_once("] "))
            .map_or(line, |(_, s)| s);
        if !diagnostic(body) && !super::super::diagnostics::is_error_line(body) {
            out.push_str(line);
        } else {
            out.push_str(&render_agent_line(line));
        }
        if out.len() > BUDGET {
            return None;
        }
    }
    (out.len() <= BUDGET && out.len() < text.len()).then_some(out)
}
