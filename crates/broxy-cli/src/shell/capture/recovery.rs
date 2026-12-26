//! Fail-closed safe prefix salvage for refused local/daemon command transcripts.
//!
//! Never transmits raw text, never forwards untrusted daemon JSON verbatim, never bypasses a live
//! daemon with the local scanner, and never re-reads `SessionBinding::from_env()` after capture.

use broxy_logzoom::{
    RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::{LineMap, Window},
    strip_ansi,
};
use broxy_proxy::{
    CaptureFinish, IpcRequest, IpcResponse, IpcTermination,
    domain::{ipc::Diagnostic, mixed_json::block_ends_with_open_context},
    shell::redaction::Surface,
};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{MonotonicClock, Vault, VaultConfig};

mod presentation;
pub use presentation::PresentationBinding;
pub(super) use presentation::precompute_daemon_presentation_salvage;
pub(crate) use presentation::salvage_presentation_malformed;

use super::{
    drain::LocalWindowSalvage,
    keepalive::CaptureLease,
    triage_schema::{TriageExpectation, TriageProfile, parse_closed_triage},
    witness::{PrefixProof, PrefixWitness},
};
use super::super::endpoint::Endpoint;

pub use super::triage_schema::SafeSummary;

/// Proves via [`PrefixWitness`] that `raw_prefix` is a non-empty, newline-terminated mixed-text
/// prefix with zero open multi-line JSON, PEM, ANSI, or quote context.
pub(super) fn prove_complete_prefix(raw_prefix: &str) -> Option<PrefixProof> {
    if raw_prefix.is_empty() || !raw_prefix.ends_with('\n') {
        return None;
    }
    let mut witness = PrefixWitness::new();
    for line in raw_prefix.split_inclusive('\n') {
        witness.feed_line(line);
    }
    witness.prove_salvageable()
}

/// Validates and canonically re-serializes a `broxy.triage.v2` summary against observed facts.
#[cfg(test)]
pub(super) fn validate_triage_json(
    text: &str,
    termination: IpcTermination,
    max_lines: usize,
    scan_excerpts: bool,
) -> Option<SafeSummary> {
    parse_closed_triage(
        text,
        TriageExpectation {
            termination,
            max_lines,
            expected_omitted: None,
            scan_excerpts,
            profile: TriageProfile::RefusalPrefix,
        },
    )
}

fn prepare_local_scanner(len: usize) -> Option<(MonotonicClock, ScannerEngine, Vault)> {
    let clock = MonotonicClock::new();
    let engine = if len <= 512 * 1024 {
        ScannerEngine::for_short_input()
    } else {
        ScannerEngine::new()
    }
    .ok()?;
    let vault = Vault::new(VaultConfig::default()).ok()?;
    Some((clock, engine, vault))
}

fn render_triage(
    redacted: String,
    map: LineMap,
    omitted_lines: usize,
    termination: IpcTermination,
    max_lines: usize,
) -> Option<SafeSummary> {
    let rendered = RedactedTranscript {
        capture: TranscriptCapture::Combined(redacted),
        outcome: termination.into(),
        truncated: true,
    }
    .report_partial(map, omitted_lines, None, ReportMode::Triage);
    parse_closed_triage(
        &rendered,
        TriageExpectation {
            termination,
            max_lines,
            expected_omitted: Some(omitted_lines),
            scan_excerpts: false,
            profile: TriageProfile::RefusalPrefix,
        },
    )
}

/// Salvages closed-world triage evidence from complete UTF-8 lines preceding an invalid byte.
pub(super) fn salvage_utf8_prefix(
    raw_prefix: &str,
    ep: Option<&Endpoint>,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    let proof = prove_complete_prefix(raw_prefix)?;
    let cleaned = strip_ansi(raw_prefix);
    if block_ends_with_open_context(&cleaned) {
        return None;
    }
    if let Some(endpoint) = ep {
        if !endpoint.supports_capture_window() {
            return None;
        }
        let req = IpcRequest::Diagnose(Diagnostic {
            text: cleaned,
            termination,
            jumps: Vec::new(),
            truncated: true,
            spin: None,
            mode: ReportMode::Triage,
            store_log: false,
        });
        let Ok(IpcResponse::Presented { text, omitted_lines, log_ref: None, .. }) =
            endpoint.request(&req)
        else {
            return None;
        };
        return parse_closed_triage(
            &text,
            TriageExpectation {
                termination,
                max_lines: proof.complete_lines(),
                expected_omitted: Some(omitted_lines),
                scan_excerpts: true,
                profile: TriageProfile::RefusalPrefix,
            },
        );
    }
    let (clock, engine, mut vault) = prepare_local_scanner(cleaned.len())?;
    let mixed = Surface::Local
        .redact_mixed_transcript(&engine, &ScanPolicy::default(), &mut vault, &cleaned, clock.now_ms())
        .ok()?;
    render_triage(
        mixed.text,
        LineMap::default(),
        mixed.omitted_lines,
        termination,
        proof.complete_lines(),
    )
}

/// Salvages closed-world triage evidence from an already-redacted offline overflow [`Window`]
/// gated by a pre-truncation [`PrefixProof`].
pub(super) fn salvage_window_prefix(
    saved: LocalWindowSalvage,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    let LocalWindowSalvage {
        window,
        omitted_lines,
        proof,
    } = saved;
    salvage_proven_window(*window, omitted_lines, proof, termination).map(SafeSummary::into_window)
}

fn salvage_proven_window(
    window: Window,
    omitted_lines: usize,
    proof: PrefixProof,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    let (mut text, mut jumps) = window.finish();
    if !text.ends_with('\n') {
        let nl = text.rfind('\n')?;
        text.truncate(nl + 1);
    }
    // Defense-in-depth: also verify closure on the retained window excerpt itself.
    let window_proof = prove_complete_prefix(&text)?;
    let line_count = window_proof.complete_lines();
    jumps.retain(|&(row, _)| row <= line_count);
    let map = LineMap::new(jumps, line_count).ok()?;
    render_triage(
        text,
        map,
        omitted_lines,
        termination,
        proof.complete_lines(),
    )
}

/// Salvages closed-world triage evidence from an active daemon overflow capture cleanly paused
/// at a complete-line boundary proven closed by [`PrefixProof`] before invalid UTF-8.
pub(super) fn salvage_daemon_capture(
    ep: &Endpoint,
    mut lease: CaptureLease,
    proof: PrefixProof,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    lease.stop_keepalive();
    let capture_id = lease.id().cloned()?;
    let req = IpcRequest::CaptureFinish(CaptureFinish {
        capture_id,
        termination,
        spin: None,
        mode: ReportMode::Triage,
        store_log: false,
    });
    let Ok(IpcResponse::Presented { text, omitted_lines, log_ref, .. }) = ep.request(&req) else {
        return None;
    };
    lease.disarm();
    if log_ref.is_some() {
        return None;
    }
    parse_closed_triage(
        &text,
        TriageExpectation {
            termination,
            max_lines: proof.complete_lines(),
            expected_omitted: Some(omitted_lines),
            scan_excerpts: true,
            profile: TriageProfile::RefusalPrefix,
        },
    )
    .map(SafeSummary::into_window)
}
