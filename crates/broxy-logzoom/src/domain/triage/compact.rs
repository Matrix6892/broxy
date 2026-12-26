//! Certified local folding and privacy-preserving presentation for complete `ReportMode::Agent`
//! runs within budget.
//!
//! Only formally parsed routine progress records, exact byte-identical diagnostic repeats, and
//! narrow-grammar routine telemetry with MAD latency outlier extraction may fold. Unrecognized
//! rows stay literal, and refusal to fold never leaks private diagnostic entities.

use super::super::command::{CommandLogInput, ExitOutcome, build_command_digest};
use super::super::diagnostics::{diagnostic, fold_runs};
use super::super::digest::DigestConfig;
use super::super::progress;
use super::BUDGET;

mod classify;
mod fold;
mod metrics;
mod prefix;
mod telemetry;
mod telemetry_parse;

use fold::{FoldedLine, fold_online, is_uninformative_heartbeat, render_agent_line};

pub(super) fn compact(text: &str, outcome: ExitOutcome, handle: Option<&str>) -> Option<String> {
    match handle {
        Some(h) => compact_online(text, outcome, h),
        None => compact_offline(text, outcome),
    }
}

struct RenderedBody {
    body: String,
    scrubbed_any: bool,
    over_budget: bool,
}

fn render_folded_body(items: Vec<FoldedLine>, hint_len: usize) -> RenderedBody {
    let mut body = String::with_capacity(hint_len.min(BUDGET));
    let mut scrubbed_any = false;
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

fn compact_online(text: &str, outcome: ExitOutcome, handle: &str) -> Option<String> {
    let failure = outcome.failure();
    let folded = fold_online(text, failure.is_some());
    let rendered = render_folded_body(folded.lines, text.len());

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
            .or_else(|| scrubbed_digest_fallback(text, outcome, handle));
    }

    if rendered.scrubbed_any || any_line_needs_scrub(text) {
        return scrubbed_digest_fallback(text, outcome, handle);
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

fn compact_offline(text: &str, outcome: ExitOutcome) -> Option<String> {
    let failure = outcome.failure();
    let failed = failure.is_some();
    // Inspect the original run, never trust a displayed [xN] prefix as evidence.
    let grouped = progress::group(text, false);
    let folded = fold_runs(grouped.as_deref().unwrap_or(text), diagnostic, |line| {
        failed && is_uninformative_heartbeat(line)
    })
    .or(grouped);

    if let Some(folded_text) = folded
        && let Some(rendered) = render_offline_folded(&folded_text, failure.as_deref(), text)
    {
        return Some(rendered);
    }

    offline_privacy_fallback(text, outcome, failure.as_deref())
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

fn offline_privacy_fallback(
    text: &str,
    outcome: ExitOutcome,
    failure: Option<&str>,
) -> Option<String> {
    let (scrubbed_text, scrubbed_any) = scrub_all_lines(text);
    if !scrubbed_any {
        return None;
    }
    literal_scrubbed(failure, &scrubbed_text)
        .or_else(|| build_scrubbed_digest(scrubbed_text, text.len(), outcome, ""))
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

fn scrubbed_digest_fallback(text: &str, outcome: ExitOutcome, handle: &str) -> Option<String> {
    let (scrubbed, scrubbed_any) = scrub_all_lines(text);
    if !scrubbed_any {
        return None;
    }
    build_scrubbed_digest(scrubbed, text.len(), outcome, handle)
}

fn build_scrubbed_digest(
    scrubbed: String,
    raw_len: usize,
    outcome: ExitOutcome,
    handle: &str,
) -> Option<String> {
    let input = CommandLogInput {
        stdout: scrubbed,
        stderr: String::new(),
        outcome,
    };
    let digest = build_command_digest(&input, handle, &DigestConfig::default()).digest;
    (digest.len() <= BUDGET || digest.len() < raw_len).then_some(digest)
}
