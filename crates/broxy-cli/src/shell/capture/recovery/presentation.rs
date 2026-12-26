//! Presentation-refusal salvage and explicit session binding without `SessionBinding::from_env()`.

use std::{fmt, path::PathBuf};

use broxy_logzoom::{ReportMode, domain::window::LineMap, strip_ansi};
use broxy_proxy::{
    IpcRequest, IpcResponse, IpcTermination,
    domain::{
        ipc::Diagnostic,
        mixed_json::{
            JsonFrame, MultilineQuoteState, block_ends_with_open_context, json_frame,
            line_has_json_error, line_starts_with_closing_fragment, plan_mixed_isolation,
            split_line_ending,
        },
    },
    send_ipc_request, send_scoped_ipc_request,
    shell::redaction::Surface,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::SessionId;

use super::{
    SafeSummary, prepare_local_scanner, prove_complete_prefix, render_triage,
};
use super::super::{
    triage_schema::{TriageExpectation, TriageProfile, parse_closed_triage},
    witness::is_genuine_non_json_line,
};
use super::super::super::endpoint::Endpoint;

/// Explicit session/route binding captured during `capture::run` for presentation-refusal salvage.
/// Eliminates `Option<PathBuf>` conflation and forbids `SessionBinding::from_env()` re-reads.
#[derive(Clone, PartialEq, Eq)]
pub enum PresentationBinding {
    /// Truly offline run (`ep.is_none()`): local offline redaction salvage is permitted.
    Offline,
    /// Live daemon without `capture_window.v1` or ambiguous binding: NEVER fall back to offline.
    RefuseLiveDaemon,
    /// Live daemon with `capture_window.v1` on an unscoped route (workspace or legacy socket).
    DaemonUnscoped { socket: PathBuf },
    /// Live daemon with `capture_window.v1` bound via immutable `BROXY_SESSION_ID`.
    DaemonScoped { socket: PathBuf, session_id: SessionId },
    /// Verified closed-world summary already obtained from the already-open `Endpoint`
    /// (used for `BROXY_SESSION_FILE` so file rotation can never switch sessions).
    PrecomputedDaemon(SafeSummary),
}

impl fmt::Debug for PresentationBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offline => f.write_str("PresentationBinding::Offline"),
            Self::RefuseLiveDaemon => f.write_str("PresentationBinding::RefuseLiveDaemon"),
            Self::DaemonUnscoped { .. } => f.write_str("PresentationBinding::DaemonUnscoped"),
            Self::DaemonScoped { .. } => f.write_str("PresentationBinding::DaemonScoped"),
            Self::PrecomputedDaemon(_) => f.write_str("PresentationBinding::PrecomputedDaemon"),
        }
    }
}

fn line_has_only_closed_json(body: &str) -> bool {
    let mut rest = body;
    while !rest.is_empty() {
        match json_frame(rest, false) {
            Ok(JsonFrame::Text) => return true,
            Ok(JsonFrame::Complete(span)) => {
                let Some(next) = rest.get(span.end..) else {
                    return false;
                };
                rest = next;
            }
            Ok(JsonFrame::Pending(_)) | Err(_) => return false,
        }
    }
    true
}

/// Checks via pure syntax framing whether `cleaned` will fail strict JSON redaction AND cannot
/// be recovered by conservative single-line isolation (so presentation will fail `malformed_json`).
pub(in super::super) fn has_unrecoverable_malformed_json(cleaned: &str) -> bool {
    let mut rest = cleaned;
    let mut failed = false;
    while !rest.is_empty() {
        match json_frame(rest, true) {
            Ok(JsonFrame::Text) => break,
            Ok(JsonFrame::Pending(_)) | Err(_) => {
                failed = true;
                break;
            }
            Ok(JsonFrame::Complete(span)) => {
                let Some(doc) = rest.get(span.clone()) else {
                    failed = true;
                    break;
                };
                if line_has_json_error(doc) {
                    failed = true;
                    break;
                }
                rest = rest.get(span.end..).unwrap_or("");
            }
        }
    }
    failed && plan_mixed_isolation(cleaned).is_none()
}

/// Extracts the maximal complete-line prefix strictly preceding the first broken/unclosed JSON,
/// multi-line quote, stray closer, or PEM boundary.
pub(in super::super) fn extract_pre_malformed_prefix(cleaned: &str) -> Option<(&str, usize)> {
    let mut end = 0usize;
    let mut line_count = 0usize;
    let mut has_non_json = false;
    let mut quotes = MultilineQuoteState::default();
    for slice in cleaned.split_inclusive('\n') {
        let (body, ending) = split_line_ending(slice);
        if ending.is_empty()
            || body.contains("-----BEGIN")
            || body.contains("-----END")
            || line_has_json_error(body)
            || !line_has_only_closed_json(body)
            || line_starts_with_closing_fragment(body)
        {
            break;
        }
        quotes.advance(slice);
        if quotes.is_open() {
            break;
        }
        end = end.checked_add(slice.len())?;
        line_count = line_count.checked_add(1)?;
        if is_genuine_non_json_line(body) {
            has_non_json = true;
        }
    }
    if end == 0 || end >= cleaned.len() || line_count == 0 || !has_non_json {
        return None;
    }
    let prefix = cleaned.get(..end)?;
    if block_ends_with_open_context(prefix) || prove_complete_prefix(prefix).is_none() {
        return None;
    }
    Some((prefix, line_count))
}

/// Precomputes closed-world presentation salvage directly via the already-open [`Endpoint`]
/// (used when `BROXY_SESSION_FILE` is set so file rotation can never switch sessions).
pub(in super::super) fn precompute_daemon_presentation_salvage(
    endpoint: &Endpoint,
    raw: &str,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    let cleaned = strip_ansi(raw);
    if !has_unrecoverable_malformed_json(&cleaned) {
        return None;
    }
    let (prefix, prefix_lines) = extract_pre_malformed_prefix(&cleaned)?;
    let req = diagnose_prefix_req(prefix, termination);
    let Ok(IpcResponse::Presented { text, omitted_lines: 0, log_ref: None, .. }) =
        endpoint.request(&req)
    else {
        return None;
    };
    parse_closed_triage(
        &text,
        TriageExpectation {
            termination,
            max_lines: prefix_lines,
            expected_omitted: Some(0),
            scan_excerpts: true,
            profile: TriageProfile::RefusalPrefix,
        },
    )
}

/// Salvages closed-world triage evidence strictly before a malformed/unclosed multi-line JSON
/// presentation refusal using the explicit [`PresentationBinding`] captured during `capture::run`.
pub(crate) fn salvage_presentation_malformed(
    raw: &str,
    termination: IpcTermination,
    binding: PresentationBinding,
) -> Option<SafeSummary> {
    match binding {
        PresentationBinding::RefuseLiveDaemon => None,
        PresentationBinding::PrecomputedDaemon(summary) => Some(summary),
        PresentationBinding::Offline => {
            let cleaned = strip_ansi(raw);
            let (prefix, prefix_lines) = extract_pre_malformed_prefix(&cleaned)?;
            let (clock, engine, mut vault) = prepare_local_scanner(prefix.len())?;
            let redacted = Surface::Local
                .content(&engine, &ScanPolicy::default(), &mut vault, prefix, clock.now_ms())
                .ok()?;
            render_triage(redacted, LineMap::default(), 0, termination, prefix_lines)
        }
        PresentationBinding::DaemonUnscoped { socket } => {
            let cleaned = strip_ansi(raw);
            let (prefix, prefix_lines) = extract_pre_malformed_prefix(&cleaned)?;
            let req = diagnose_prefix_req(prefix, termination);
            let IpcResponse::Presented { text, omitted_lines: 0, log_ref: None, .. } =
                send_ipc_request(&socket, &req).ok()?
            else {
                return None;
            };
            parse_closed_triage(
                &text,
                TriageExpectation {
                    termination,
                    max_lines: prefix_lines,
                    expected_omitted: Some(0),
                    scan_excerpts: true,
                    profile: TriageProfile::RefusalPrefix,
                },
            )
        }
        PresentationBinding::DaemonScoped { socket, session_id } => {
            let cleaned = strip_ansi(raw);
            let (prefix, prefix_lines) = extract_pre_malformed_prefix(&cleaned)?;
            let req = diagnose_prefix_req(prefix, termination);
            let IpcResponse::Presented { text, omitted_lines: 0, log_ref: None, .. } =
                send_scoped_ipc_request(&socket, &session_id, &req).ok()?
            else {
                return None;
            };
            parse_closed_triage(
                &text,
                TriageExpectation {
                    termination,
                    max_lines: prefix_lines,
                    expected_omitted: Some(0),
                    scan_excerpts: true,
                    profile: TriageProfile::RefusalPrefix,
                },
            )
        }
    }
}

fn diagnose_prefix_req(prefix: &str, termination: IpcTermination) -> IpcRequest {
    IpcRequest::Diagnose(Diagnostic {
        text: prefix.to_owned(),
        termination,
        jumps: Vec::new(),
        truncated: true,
        spin: None,
        mode: ReportMode::Triage,
        store_log: false,
    })
}
