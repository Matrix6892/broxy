//! Local offline redaction helpers and `broxy scan` command handler with typed failure classification.

use std::{io, path::PathBuf, process::ExitCode};

use broxy_ops::read_bounded;
use broxy_proxy::{
    IpcRequest, ProxyError,
    shell::redaction::{MixedRedaction, Surface},
};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{MonotonicClock, Vault, VaultConfig};

use super::super::{
    capture::recovery::{PresentationBinding, salvage_presentation_malformed},
    efficiency::{fail, stage},
    endpoint::Endpoint,
    io::{OutputAvailability, RefusalReceipt, Terminal, format_refusal},
};
use super::MAX_TEXT_INPUT_BYTES;
use crate::domain::efficiency::{FailureReason, Stage, code as parse_code};

pub(crate) struct LocalRedactError {
    pub(crate) reason: FailureReason,
    pub(crate) message: String,
}

impl From<LocalRedactError> for String {
    fn from(error: LocalRedactError) -> Self {
        error.message
    }
}

pub(crate) fn classify_proxy_error(error: &ProxyError) -> FailureReason {
    match error {
        ProxyError::InvalidHttp(_) => FailureReason::MalformedJson,
        ProxyError::BodyTooLarge { .. } => FailureReason::SizeLimit,
        ProxyError::ResidualPii | ProxyError::Scanner(_) | ProxyError::Vault(_) => {
            FailureReason::RedactionError
        }
        ProxyError::ActorClosed
        | ProxyError::Io(_)
        | ProxyError::IpcProtocol(_)
        | ProxyError::InvalidUpstream(_)
        | ProxyError::ServiceUnavailable(_) => FailureReason::IpcError,
    }
}

fn prepare_local(input_len: usize) -> Result<(MonotonicClock, ScannerEngine, Vault), LocalRedactError> {
    let clock = MonotonicClock::new();
    // Build the full DFA only when one local scan can repay the construction cost.
    let engine = if input_len <= 512 * 1024 {
        ScannerEngine::for_short_input()
    } else {
        ScannerEngine::new()
    }
    .map_err(|e| LocalRedactError {
        reason: FailureReason::RedactionError,
        message: e.to_string(),
    })?;
    let vault = Vault::new(VaultConfig::default()).map_err(|e| LocalRedactError {
        reason: FailureReason::RedactionError,
        message: e.to_string(),
    })?;
    Ok((clock, engine, vault))
}

pub(crate) fn local_redact_typed(
    input: &str,
    policy: &ScanPolicy,
) -> Result<String, LocalRedactError> {
    let (clock, engine, mut vault) = prepare_local(input.len())?;
    Surface::Local
        .content(&engine, policy, &mut vault, input, clock.now_ms())
        .map_err(|err| LocalRedactError {
            reason: classify_proxy_error(&err),
            message: err.to_string(),
        })
}

pub(crate) fn local_redact_mixed(
    input: &str,
    policy: &ScanPolicy,
) -> Result<MixedRedaction, LocalRedactError> {
    let (clock, engine, mut vault) = prepare_local(input.len())?;
    Surface::Local
        .redact_mixed_transcript(&engine, policy, &mut vault, input, clock.now_ms())
        .map_err(|err| LocalRedactError {
            reason: classify_proxy_error(&err),
            message: err.to_string(),
        })
}

pub(crate) fn local_redact(input: &str, policy: &ScanPolicy) -> Result<String, String> {
    local_redact_typed(input, policy).map_err(String::from)
}

pub(super) fn run_scan(
    terminal: &mut dyn Terminal,
    rehydrate: bool,
    socket: Option<PathBuf>,
) -> Result<ExitCode, String> {
    if rehydrate && crate::shell::io::agent_mode() {
        fail(terminal, Stage::Policy, FailureReason::PolicyBlocked);
        return Err("agent output cannot rehydrate local values".into());
    }
    let ep = Endpoint::scan(socket, rehydrate).map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    let online = ep.online().map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    if online && crate::shell::io::agent_mode() {
        ep.require_reports().map_err(|err| {
            fail(terminal, Stage::Ipc, err.reason);
            err.message
        })?;
    }
    if rehydrate && !online {
        fail(terminal, Stage::Ipc, FailureReason::IpcError);
        return Err("rehydrate requires a live session or a running `broxy proxy` daemon".into());
    }
    stage(terminal, Stage::Capture);
    let bytes = read_bounded(io::stdin(), MAX_TEXT_INPUT_BYTES).map_err(|e| {
        let reason = match &e {
            broxy_ops::OpsError::Io { message, .. } if message.contains("-byte limit") => {
                FailureReason::SizeLimit
            }
            broxy_ops::OpsError::Io { .. }
            | broxy_ops::OpsError::InvalidSha256(_)
            | broxy_ops::OpsError::UnknownFormat(_)
            | broxy_ops::OpsError::SnapshotNotFound(_)
            | broxy_ops::OpsError::CorruptManifest(_)
            | broxy_ops::OpsError::CorruptSnapshot { .. } => FailureReason::CaptureError,
        };
        fail(terminal, Stage::Capture, reason);
        format!("read stdin: {e}")
    })?;
    fail(terminal, Stage::InvalidUtf8, FailureReason::InvalidUtf8);
    let input = String::from_utf8(bytes).map_err(|e| format!("stdin is not valid UTF-8: {e}"))?;
    if !rehydrate && let Ok(bytes) = u64::try_from(input.len()) {
        if let Some(call) = terminal.observation() {
            call.input.stdout = bytes;
        }
        if let Some(meter) = terminal.meter() {
            meter.input(bytes, Some(&input));
        }
    }
    let agent = crate::shell::io::agent_mode();
    let input = if agent && input.contains('\x1b') {
        broxy_logzoom::strip_ansi(&input)
    } else {
        input
    };
    stage(terminal, if online { Stage::Ipc } else { Stage::Redaction });
    let out = if online {
        let req = if rehydrate {
            IpcRequest::RehydrateClean { text: input }
        } else {
            IpcRequest::Redact { text: input }
        };
        ep.text(&req).map_err(|err| {
            fail(terminal, Stage::Ipc, err.reason);
            format!(
                "scan refused (protection=refused, output=refused_none, stage=ipc, reason={}, safe_summary=none): {}",
                err.reason.as_str(),
                err.reason.safe_description()
            )
        })?
    } else {
        local_redact_typed(&input, &ScanPolicy::default()).map_err(|err| {
            fail(terminal, Stage::Redaction, err.reason);
            err.message
        })?
    };
    let out = if agent {
        broxy_logzoom::fold_diagnostics(&out).unwrap_or(out)
    } else {
        out
    };
    terminal.out(format_args!("{out}"));
    Ok(ExitCode::SUCCESS)
}

fn parse_refusal_tag<'a>(message: &'a str, key: &str) -> Option<&'a str> {
    let start = message.find(key)?.checked_add(key.len())?;
    let tail = message.get(start..)?;
    let end = tail.find([',', ')']).unwrap_or(tail.len());
    tail.get(..end)
}

pub(super) fn refine_presentation_refusal(
    terminal: &mut dyn Terminal,
    err_msg: String,
    raw_candidate: Option<broxy_vault::Zeroizing<String>>,
    binding: Option<PresentationBinding>,
) -> String {
    if !err_msg.contains("output presentation refused (") {
        return err_msg;
    }
    let snapshot = {
        let rec = terminal.recovery();
        (rec.child, rec.child_code, rec.termination)
    };
    let (Some(child), Some(code), term) = snapshot else {
        return err_msg;
    };
    let obs = terminal
        .observation()
        .map(|call| (call.stage, call.failure_reason));
    let stage = obs.map_or_else(
        || {
            parse_refusal_tag(&err_msg, "stage=")
                .and_then(parse_code::<Stage>)
                .unwrap_or(Stage::Presentation)
        },
        |(s, _)| s,
    );
    let reason = obs.map_or_else(
        || {
            parse_refusal_tag(&err_msg, "reason=")
                .and_then(parse_code::<FailureReason>)
                .unwrap_or(FailureReason::Unknown)
        },
        |(_, r)| r,
    );
    let precomputed = terminal.recovery().take_precomputed_refusal_summary();
    let summary = precomputed.or_else(|| {
        if reason == FailureReason::MalformedJson
            && let (Some(raw), Some(termination), Some(binding)) = (raw_candidate, term, binding)
        {
            salvage_presentation_malformed(&raw, termination, binding)
        } else {
            None
        }
    });
    let (availability, safe_summary_json) = match summary {
        Some(saved) => (
            OutputAvailability::SafeTriagePrefix {
                lines: saved.prefix_lines,
            },
            Some(saved.triage_json),
        ),
        None => (OutputAvailability::RefusedNone, None),
    };
    terminal
        .recovery()
        .record_refusal(stage, reason, availability);
    format_refusal(&RefusalReceipt {
        prefix: format!("child status {code}, output presentation refused"),
        child,
        code,
        include_status_in_parens: false,
        stage,
        reason,
        availability,
        safe_summary_json,
        include_description: true,
    })
}
