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
    efficiency::{fail, stage},
    endpoint::Endpoint,
    io::Terminal,
};
use super::MAX_TEXT_INPUT_BYTES;
use crate::domain::efficiency::{FailureReason, Stage};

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
            err.message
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
