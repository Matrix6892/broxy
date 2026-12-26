//! Post-execution delivery-loss salvage helpers.
//!
//! Never re-transmits raw output for a second scan, never degrades a live daemon session to
//! offline scanning, and validates every candidate summary through closed-world `broxy.triage.v2`
//! parsing with explicit line-count bounds and `drill_needed` invariants.

use broxy_logzoom::{RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap};
use broxy_proxy::IpcTermination;

use super::super::{
    capture::{recovery::SafeSummary, validate_delivery_triage},
    io::Terminal,
};

pub(super) struct LocalRendered {
    pub(super) body: String,
    pub(super) transcript: RedactedTranscript,
    pub(super) map: LineMap,
    pub(super) has_gaps: bool,
    pub(super) max_lines: usize,
    pub(super) omitted: usize,
}

/// Computes the exact source-line upper bound implied by retained text and capture gap jumps.
pub(super) fn bounded_source_lines(text: &str, jumps: &[(usize, usize)]) -> usize {
    text.lines()
        .count()
        .saturating_add(jumps.last().map_or(0, |&(_, skip)| skip))
}

/// Renders and validates a closed-world `broxy.triage.v2` fallback summary from an
/// already-redacted local transcript after `stdout` delivery has already failed.
pub(super) fn salvage_delivery_local(
    transcript: &RedactedTranscript,
    map: LineMap,
    has_gaps: bool,
    max_lines: usize,
    omitted: usize,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    let truncated = transcript.truncated || has_gaps;
    let rendered = transcript.report_partial(map, omitted, None, ReportMode::Triage);
    validate_delivery_triage(
        &rendered,
        termination,
        truncated,
        Some(max_lines),
        omitted,
        true,
    )
}

/// Emits a locally rendered presentation to `stdout` and attaches a closed-world triage
/// fallback summary to `RecoveryContext` only if `stdout` delivery already failed.
pub(super) fn emit_local_rendered(
    terminal: &mut dyn Terminal,
    rendered: LocalRendered,
    end: &str,
    view: ReportMode,
    termination: IpcTermination,
) {
    let LocalRendered {
        body,
        transcript,
        map,
        has_gaps,
        max_lines,
        omitted,
    } = rendered;
    if !terminal.out(format_args!("{body}{end}")) {
        let fallback = if view == ReportMode::Triage {
            let truncated = transcript.truncated || has_gaps;
            validate_delivery_triage(&body, termination, truncated, Some(max_lines), omitted, true)
        } else {
            salvage_delivery_local(&transcript, map, has_gaps, max_lines, omitted, termination)
        };
        if let Some(summary) = fallback {
            terminal.recovery().record_delivery_summary(summary);
        }
    }
}

/// Emits offline default output when logzoom is disabled, salvaging a verified triage
/// fallback from the already-redacted text if `stdout` failed.
pub(super) fn emit_offline_plain(
    terminal: &mut dyn Terminal,
    body: String,
    jumps: Vec<(usize, usize)>,
    omitted: usize,
    truncated: bool,
    termination: IpcTermination,
) {
    let has_gaps = !jumps.is_empty();
    let max_lines = bounded_source_lines(&body, &jumps);
    if !terminal.out(format_args!("{body}"))
        && let Ok(map) = LineMap::new(jumps, body.lines().count())
    {
        let transcript = RedactedTranscript {
            capture: TranscriptCapture::Combined(body),
            outcome: termination.into(),
            truncated,
        };
        if let Some(summary) =
            salvage_delivery_local(&transcript, map, has_gaps, max_lines, omitted, termination)
        {
            terminal.recovery().record_delivery_summary(summary);
        }
    }
}

/// Validates an already-rendered `broxy.triage.v2` JSON string returned by the daemon's first
/// response for `stderr` delivery fallback when `stdout` failed and no trusted `log_ref` exists.
pub(super) fn salvage_delivery_triage_text(
    text: &str,
    termination: IpcTermination,
    truncated: bool,
    max_lines: Option<usize>,
    omitted: usize,
    scan_excerpts: bool,
) -> Option<SafeSummary> {
    validate_delivery_triage(
        text,
        termination,
        truncated,
        max_lines,
        omitted,
        scan_excerpts,
    )
}
