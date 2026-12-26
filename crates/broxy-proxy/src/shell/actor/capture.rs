//! Daemon-owned command presentation and overflow capture windows.

use std::collections::HashMap;

use broxy_logzoom::{
    ExitOutcome, RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::{LineMap, Window},
};
use broxy_vault::Zeroizing;

use super::{ActorState, IpcResponse, ipc_error_coded};
use crate::domain::ipc::{CaptureFinish, CaptureId, Diagnostic, IpcErrorCode, IpcTermination};
use crate::domain::stream_redactor::{JsonRecovery, OversizedJsonPolicy, StreamRedactor};
use crate::shell::redaction::Surface;

pub(super) const CAPTURE_TTL_MS: u64 = 60_000;
pub(super) const MAX_CAPTURES_PER_SESSION: usize = 8;
pub(super) const MAX_CAPTURE_CHUNK_BYTES: usize = 1024 * 1024;

pub(super) struct CaptureSession {
    redactor: StreamRedactor,
    window: Window,
    expires_at_ms: u64,
}

pub(super) type CaptureMap = HashMap<CaptureId, CaptureSession>;

pub(super) struct FinalizeTranscript {
    text: String,
    jumps: Vec<(usize, usize)>,
    truncated: bool,
    omitted_lines: usize,
    termination: IpcTermination,
    spin: Option<(String, i32)>,
    mode: ReportMode,
    store_log: bool,
}

impl ActorState {
    pub(super) fn evict_expired_captures(&mut self, now: u64) {
        self.captures
            .retain(|_, session| session.expires_at_ms > now);
    }

    pub(super) fn clear_captures(&mut self) {
        self.captures.clear();
    }

    pub(super) fn present(&mut self, input: Diagnostic, now: u64) -> IpcResponse {
        let Diagnostic {
            text,
            termination,
            jumps,
            truncated,
            spin,
            mode,
            store_log,
        } = input;
        let raw = Zeroizing::new(text);
        if !truncated && !jumps.is_empty() {
            return ipc_error_coded(IpcErrorCode::InvalidRequest, "complete transcript has gaps");
        }
        if let Err(err) = self.vault.ensure_active() {
            return ipc_error_coded(IpcErrorCode::RedactionError, err);
        }
        let mixed = match Surface::Local.redact_mixed_transcript(
            &self.engine,
            &self.policy,
            &mut self.vault,
            &raw,
            now,
        ) {
            Ok(mixed) => mixed,
            Err(err) => return ipc_error_coded(IpcErrorCode::from_proxy_error(&err), err),
        };
        self.finalize_transcript(
            FinalizeTranscript {
                text: mixed.text,
                jumps,
                truncated,
                omitted_lines: mixed.omitted_lines,
                termination,
                spin,
                mode,
                store_log,
            },
            now,
        )
    }

    pub(super) fn capture_chunk(
        &mut self,
        capture_id: Option<CaptureId>,
        chunk: String,
        now: u64,
    ) -> IpcResponse {
        let chunk = Zeroizing::new(chunk);
        if chunk.len() > MAX_CAPTURE_CHUNK_BYTES {
            return ipc_error_coded(
                IpcErrorCode::SizeLimit,
                "capture chunk exceeds maximum allowed size",
            );
        }
        if let Err(err) = self.vault.ensure_active() {
            return ipc_error_coded(IpcErrorCode::RedactionError, err);
        }
        self.evict_expired_captures(now);
        // Empty chunk on an active capture acts as a no-op command-scoped TTL keepalive.
        if let Some(id) = &capture_id
            && chunk.is_empty()
        {
            let Some(session) = self.captures.get_mut(id) else {
                return ipc_error_coded(IpcErrorCode::NotFound, "unknown or expired capture session");
            };
            session.expires_at_ms = now.saturating_add(CAPTURE_TTL_MS);
            return IpcResponse::Ok;
        }
        let (id, opened) = match capture_id {
            Some(id) => (id, false),
            None => match self.open_capture_session(now) {
                Ok(id) => (id, true),
                Err(resp) => return resp,
            },
        };
        let Some(mut session) = self.captures.remove(&id) else {
            return ipc_error_coded(IpcErrorCode::NotFound, "unknown or expired capture session");
        };
        let pushed = self.push_capture_session(&mut session, Some(chunk.as_str()), now);
        if let Err(err) = pushed {
            return ipc_error_coded(IpcErrorCode::from_proxy_error(&err), err);
        }
        session.expires_at_ms = now.saturating_add(CAPTURE_TTL_MS);
        self.captures.insert(id.clone(), session);
        if opened {
            IpcResponse::CaptureOpened { capture_id: id }
        } else {
            IpcResponse::Ok
        }
    }

    pub(super) fn capture_finish(&mut self, finish: CaptureFinish, now: u64) -> IpcResponse {
        let CaptureFinish {
            capture_id,
            termination,
            spin,
            mode,
            store_log,
        } = finish;
        self.evict_expired_captures(now);
        let Some(mut session) = self.captures.remove(&capture_id) else {
            return ipc_error_coded(IpcErrorCode::NotFound, "unknown or expired capture session");
        };
        if let Err(err) = self.push_capture_session(&mut session, None, now) {
            return ipc_error_coded(IpcErrorCode::from_proxy_error(&err), err);
        }
        let omitted_lines = session.redactor.omitted_lines();
        let (text, jumps) = session.window.finish();
        self.finalize_transcript(
            FinalizeTranscript {
                text,
                jumps,
                truncated: true,
                omitted_lines,
                termination,
                spin,
                mode,
                store_log,
            },
            now,
        )
    }

    pub(super) fn capture_abort(&mut self, capture_id: &CaptureId) -> IpcResponse {
        let _ = self.captures.remove(capture_id);
        IpcResponse::Ok
    }

    fn open_capture_session(&mut self, now: u64) -> Result<CaptureId, IpcResponse> {
        if self.captures.len() >= MAX_CAPTURES_PER_SESSION {
            return Err(ipc_error_coded(
                IpcErrorCode::LogCapacity,
                "active capture capacity exceeded",
            ));
        }
        let mut raw = Zeroizing::new([0u8; 16]);
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), raw.as_mut()).is_err() {
            return Err(ipc_error_coded(
                IpcErrorCode::IpcError,
                "OS entropy unavailable for capture id",
            ));
        }
        let id = CaptureId::from_entropy(*raw);
        self.captures.insert(
            id.clone(),
            CaptureSession {
                redactor: StreamRedactor::new(
                    OversizedJsonPolicy::FailClosed,
                    JsonRecovery::IsolateMixedLines,
                ),
                window: Window::default(),
                expires_at_ms: now.saturating_add(CAPTURE_TTL_MS),
            },
        );
        Ok(id)
    }

    fn push_capture_session(
        &mut self,
        session: &mut CaptureSession,
        chunk: Option<&str>,
        now: u64,
    ) -> Result<(), crate::ProxyError> {
        let engine = &self.engine;
        let policy = &self.policy;
        let out = session.redactor.push(
            chunk,
            engine,
            policy,
            &mut self.vault,
            &mut |vault, kind, bytes| vault.put(kind, bytes, now),
            &mut |vault, json| Surface::Local.content(engine, policy, vault, json, now),
        )?;
        if !out.is_empty() {
            session.window.push(&out);
        }
        Ok(())
    }

    fn finalize_transcript(&mut self, input: FinalizeTranscript, now: u64) -> IpcResponse {
        let FinalizeTranscript {
            text,
            jumps,
            truncated,
            omitted_lines,
            termination,
            spin,
            mode,
            store_log,
        } = input;
        let map = match LineMap::new(jumps, text.lines().count()) {
            Ok(map) => map,
            Err(err) => return ipc_error_coded(IpcErrorCode::InvalidRequest, err),
        };
        let mut notice = None;
        if let Some((command, code)) = spin {
            let start = text
                .char_indices()
                .rev()
                .nth(511)
                .map_or(0, |(index, _)| index);
            let sample = text.split_at(start).1.to_owned();
            if let IpcResponse::SpinOutcome {
                action,
                count,
                signature,
                hint,
            } = self.observe_spin(command, code, sample)
                && action != "continue"
            {
                notice = Some(format!("anti-spin [{action} x{count} sig={signature}]: {hint}"));
            }
        }
        if !store_log {
            return render_unstored(text, map, truncated, omitted_lines, termination, mode, notice);
        }
        let handle = match self.reserve_log_handle(text.as_bytes()) {
            Ok(handle) => handle,
            Err((code, err)) => return ipc_error_coded(code, err),
        };
        let transcript = RedactedTranscript {
            capture: TranscriptCapture::Combined(text),
            outcome: termination.into(),
            truncated,
        };
        let stored = transcript.report_partial_stored(
            map,
            omitted_lines,
            Some((&mut self.logs, handle, now)),
            mode,
        );
        IpcResponse::Presented {
            text: stored.text,
            notice,
            omitted_lines,
            log_ref: stored.log_ref,
        }
    }
}

fn render_unstored(
    text: String,
    map: LineMap,
    truncated: bool,
    omitted_lines: usize,
    termination: IpcTermination,
    mode: ReportMode,
    mut notice: Option<String>,
) -> IpcResponse {
    if mode == ReportMode::Triage {
        let transcript = RedactedTranscript {
            capture: TranscriptCapture::Combined(text),
            outcome: termination.into(),
            truncated,
        };
        let rendered = transcript.report_partial(map, omitted_lines, None, ReportMode::Triage);
        return IpcResponse::Presented {
            text: rendered,
            notice,
            omitted_lines,
            log_ref: None,
        };
    }
    let mut out = String::new();
    if let Some(status) = ExitOutcome::from(termination).failure() {
        out.push_str(&status);
        out.push('\n');
    }
    if omitted_lines > 0 {
        let unit = if omitted_lines == 1 { "line" } else { "lines" };
        out.push_str(&format!(
            "partial output: omitted {omitted_lines} malformed private JSON {unit}\n"
        ));
    }
    out.push_str(&text);
    let mut extra = Vec::new();
    if let Some(prev) = notice.take() {
        extra.push(prev);
    }
    if truncated {
        extra.push("capture truncated".into());
    }
    if omitted_lines > 0 {
        let unit = if omitted_lines == 1 { "line" } else { "lines" };
        extra.push(format!(
            "partial output: omitted {omitted_lines} malformed private JSON {unit}"
        ));
    }
    IpcResponse::Presented {
        text: out,
        notice: (!extra.is_empty()).then(|| extra.join(" | ")),
        omitted_lines,
        log_ref: None,
    }
}
