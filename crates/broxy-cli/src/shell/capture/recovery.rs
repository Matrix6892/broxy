//! Fail-closed safe prefix salvage for refused local/daemon command transcripts.
//!
//! Never transmits raw text. Emits ONLY closed-world `broxy.triage.v2` diagnostic JSON extracted
//! from provably closed, non-JSON complete-line prefixes that passed full redaction.

use std::path::Path;

use broxy_logzoom::{
    RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::{LineMap, Window},
    strip_ansi,
};
use broxy_proxy::{
    CaptureFinish, IpcRequest, IpcResponse, IpcTermination, OMITTED_MALFORMED_JSON_LINE,
    SessionBinding,
    domain::{
        ipc::Diagnostic,
        mixed_json::{
            JsonFrame, MultilineQuoteState, block_ends_with_open_context, is_non_json_text_line,
            json_frame, line_has_json_error, split_line_ending,
        },
    },
    send_ipc_request, send_scoped_ipc_request,
    shell::redaction::Surface,
};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{MonotonicClock, Vault, VaultConfig};

use super::keepalive::CaptureLease;
use super::super::endpoint::Endpoint;

const MAX_SAFE_SUMMARY_BYTES: usize = 16 * 1024;

/// Verified, closed-world triage evidence salvaged strictly prior to a capture/presentation fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SafeSummary {
    pub(crate) triage_json: String,
    pub(crate) prefix_lines: usize,
}

fn is_genuine_non_json_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed != OMITTED_MALFORMED_JSON_LINE && is_non_json_text_line(trimmed)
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

/// Returns the line count when `cleaned` is a non-empty, newline-terminated mixed-text prefix
/// with zero open multi-line JSON, PEM, or quote context.
pub(super) fn is_salvageable_prefix(cleaned: &str) -> Option<usize> {
    if cleaned.is_empty() || !cleaned.ends_with('\n') {
        return None;
    }
    let lines = cleaned.lines().count();
    if lines == 0
        || !cleaned.lines().any(is_genuine_non_json_line)
        || block_ends_with_open_context(cleaned)
    {
        return None;
    }
    Some(lines)
}

/// Extracts the maximal complete-line prefix strictly preceding the first broken/unclosed JSON,
/// multi-line quote, or PEM boundary. Returns `None` when no later problem line exists or when
/// the prefix is empty / pure JSON / pure JSONL.
pub(super) fn extract_pre_malformed_prefix(cleaned: &str) -> Option<(&str, usize)> {
    let mut end = 0usize;
    let mut line_count = 0usize;
    let mut has_non_json = false;
    let mut quotes = MultilineQuoteState::default();
    for slice in cleaned.split_inclusive('\n') {
        let (body, ending) = split_line_ending(slice);
        if ending.is_empty()
            || body.contains("-----BEGIN ")
            || body.contains("-----END ")
            || line_has_json_error(body)
            || !line_has_only_closed_json(body)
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
    if block_ends_with_open_context(prefix) {
        return None;
    }
    Some((prefix, line_count))
}

/// Validates that a candidate summary is bounded, single-line, closed-world `broxy.triage.v2`
/// JSON without any log handle or free-form daemon text.
pub(super) fn validate_triage_json(text: &str) -> Option<SafeSummary> {
    if text.is_empty()
        || text.len() > MAX_SAFE_SUMMARY_BYTES
        || text.contains(['\n', '\r'])
        || text.contains("{{ref:log_")
    {
        return None;
    }
    let doc: serde_json::Value = serde_json::from_str(text).ok()?;
    if doc.get("schema").and_then(serde_json::Value::as_str) != Some("broxy.triage.v2") {
        return None;
    }
    if !doc.get("log_ref").is_none_or(serde_json::Value::is_null) {
        return None;
    }
    if doc.get("truncated").and_then(serde_json::Value::as_bool) != Some(true)
        || doc.get("drill_needed").and_then(serde_json::Value::as_bool) != Some(true)
    {
        return None;
    }
    let total = doc.get("total_lines").and_then(serde_json::Value::as_u64)?;
    let prefix_lines = usize::try_from(total).ok()?;
    if prefix_lines == 0 {
        return None;
    }
    Some(SafeSummary {
        triage_json: text.to_owned(),
        prefix_lines,
    })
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
) -> Option<SafeSummary> {
    let rendered = RedactedTranscript {
        capture: TranscriptCapture::Combined(redacted),
        outcome: termination.into(),
        truncated: true,
    }
    .report_partial(map, omitted_lines, None, ReportMode::Triage);
    validate_triage_json(&rendered)
}

/// Salvages closed-world triage evidence from complete UTF-8 lines preceding an invalid byte.
pub(super) fn salvage_utf8_prefix(
    raw_prefix: &str,
    ep: Option<&Endpoint>,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    let cleaned = strip_ansi(raw_prefix);
    let _lines = is_salvageable_prefix(&cleaned)?;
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
        let Ok(IpcResponse::Presented { text, .. }) = endpoint.request(&req) else {
            return None;
        };
        return validate_triage_json(&text);
    }
    let (clock, engine, mut vault) = prepare_local_scanner(cleaned.len())?;
    let mixed = Surface::Local
        .redact_mixed_transcript(&engine, &ScanPolicy::default(), &mut vault, &cleaned, clock.now_ms())
        .ok()?;
    render_triage(mixed.text, LineMap::default(), mixed.omitted_lines, termination)
}

/// Salvages closed-world triage evidence from an already-redacted local overflow [`Window`].
pub(super) fn salvage_window_prefix(
    window: Window,
    omitted_lines: usize,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    let (mut text, mut jumps) = window.finish();
    if !text.ends_with('\n') {
        let nl = text.rfind('\n')?;
        text.truncate(nl + 1);
    }
    let line_count = is_salvageable_prefix(&text)?;
    jumps.retain(|&(row, _)| row <= line_count);
    let map = LineMap::new(jumps, line_count).ok()?;
    render_triage(text, map, omitted_lines, termination)
}

/// Salvages closed-world triage evidence from an active daemon overflow capture cleanly paused
/// at a complete-line boundary before invalid UTF-8. Disarms lease ONLY on daemon finish success.
pub(super) fn salvage_daemon_capture(
    ep: &Endpoint,
    mut lease: CaptureLease,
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
    let Ok(IpcResponse::Presented { text, .. }) = ep.request(&req) else {
        return None;
    };
    lease.disarm();
    validate_triage_json(&text)
}

/// Salvages closed-world triage evidence strictly before a malformed/unclosed multi-line JSON
/// presentation refusal, honoring daemon policy when a live daemon rejected the full output.
pub(crate) fn salvage_presentation_malformed(
    raw: &str,
    termination: IpcTermination,
    daemon_socket: Option<&Path>,
) -> Option<SafeSummary> {
    let cleaned = strip_ansi(raw);
    let (prefix, _) = extract_pre_malformed_prefix(&cleaned)?;
    if let Some(socket) = daemon_socket {
        let binding = SessionBinding::from_env().ok()?;
        let req = IpcRequest::Diagnose(Diagnostic {
            text: prefix.to_owned(),
            termination,
            jumps: Vec::new(),
            truncated: true,
            spin: None,
            mode: ReportMode::Triage,
            store_log: false,
        });
        let reply = match binding {
            SessionBinding::Legacy => send_ipc_request(socket, &req).ok()?,
            SessionBinding::Scoped { session_id } => {
                send_scoped_ipc_request(socket, &session_id, &req).ok()?
            }
        };
        let IpcResponse::Presented { text, .. } = reply else {
            return None;
        };
        return validate_triage_json(&text);
    }
    let (clock, engine, mut vault) = prepare_local_scanner(prefix.len())?;
    let redacted = Surface::Local
        .content(&engine, &ScanPolicy::default(), &mut vault, prefix, clock.now_ms())
        .ok()?;
    render_triage(redacted, LineMap::default(), 0, termination)
}
