//! Post-execution salvage helpers for `LogCapacity` refusals and delivery-loss fallbacks.
//!
//! Never degrades a live daemon session to offline scanning, never switches sessions, and
//! always validates candidate summaries through closed-world `broxy.triage.v2` parsing.

use broxy_logzoom::{RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap};
use broxy_proxy::{IpcRequest, IpcResponse, IpcTermination, domain::ipc::Diagnostic};

use super::super::{
    capture::{recovery::SafeSummary, validate_delivery_triage, validate_refusal_triage},
    endpoint::Endpoint,
    io::Terminal,
};

pub(super) struct LocalRendered {
    pub(super) body: String,
    pub(super) transcript: RedactedTranscript,
    pub(super) map: LineMap,
    pub(super) has_gaps: bool,
    pub(super) omitted: usize,
}

/// Salvages a closed-world `broxy.triage.v2` summary over the same live `Endpoint` when
/// `store_log=true` failed with `LogCapacity` on a daemon supporting `capture_window.v1`.
pub(super) fn salvage_log_capacity(
    ep: &Endpoint,
    text: String,
    jumps: Vec<(usize, usize)>,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    if !ep.supports_capture_window() {
        return None;
    }
    let req = IpcRequest::Diagnose(Diagnostic {
        text,
        termination,
        jumps,
        truncated: true,
        spin: None,
        mode: ReportMode::Triage,
        store_log: false,
    });
    let Ok(IpcResponse::Presented {
        text,
        omitted_lines,
        log_ref: None,
        ..
    }) = ep.request(&req)
    else {
        return None;
    };
    validate_refusal_triage(&text, termination, Some(omitted_lines), true)
}

/// Renders and validates a closed-world `broxy.triage.v2` fallback summary from an
/// already-redacted local transcript after `stdout` delivery has already failed.
pub(super) fn salvage_delivery_local(
    transcript: &RedactedTranscript,
    map: LineMap,
    has_gaps: bool,
    omitted: usize,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    let truncated = transcript.truncated || has_gaps;
    let rendered = transcript.report_partial(map, omitted, None, ReportMode::Triage);
    validate_delivery_triage(&rendered, termination, truncated, omitted, true)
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
    let LocalRendered { body, transcript, map, has_gaps, omitted } = rendered;
    if !terminal.out(format_args!("{body}{end}")) {
        let fallback = if view == ReportMode::Triage {
            let truncated = transcript.truncated || has_gaps;
            validate_delivery_triage(&body, termination, truncated, omitted, true)
        } else {
            salvage_delivery_local(&transcript, map, has_gaps, omitted, termination)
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
    if !terminal.out(format_args!("{body}"))
        && let Ok(map) = LineMap::new(jumps, body.lines().count())
    {
        let transcript = RedactedTranscript {
            capture: TranscriptCapture::Combined(body),
            outcome: termination.into(),
            truncated,
        };
        if let Some(summary) =
            salvage_delivery_local(&transcript, map, has_gaps, omitted, termination)
        {
            terminal.recovery().record_delivery_summary(summary);
        }
    }
}

/// Validates an already-rendered `broxy.triage.v2` JSON string for `stderr` delivery fallback
/// when `stdout` failed and no trusted `log_ref` exists.
pub(super) fn salvage_delivery_triage_text(
    text: &str,
    termination: IpcTermination,
    truncated: bool,
    omitted: usize,
    scan_excerpts: bool,
) -> Option<SafeSummary> {
    validate_delivery_triage(text, termination, truncated, omitted, scan_excerpts)
}
