//! Default capture preserves write order. Raw pipelines keep the descriptors independent.
mod drain;
mod keepalive;
mod outcome;
mod raw;
pub(super) mod recovery;
mod stream;
mod utf8;
pub use keepalive::CaptureLease;
use drain::{DrainOutcome, Utf8Salvage, drain};
use outcome::finalize_outcome;
use super::{
    efficiency::{fail, stage},
    endpoint::Endpoint,
    io::{ChildState, OutputStream, Terminal},
};
use crate::domain::{
    args::OutputMode,
    efficiency::{Child, FailureReason, Stage},
};
use broxy_logzoom::domain::window::Window;
use broxy_proxy::IpcTermination;
use std::{
    io::{self, Read},
    os::unix::process::ExitStatusExt,
    process::{Child as OsChild, Command, ExitStatus, Stdio},
};

pub struct Output {
    pub text: String,
    pub jumps: Vec<(usize, usize)>,
    pub termination: IpcTermination,
    pub code: u8,
    pub truncated: bool,
    pub omitted_lines: usize,
    pub capture_lease: Option<CaptureLease>,
}

pub(super) struct Captured {
    pub(super) text: String,
    pub(super) jumps: Vec<(usize, usize)>,
    pub(super) truncated: bool,
    pub(super) omitted_lines: usize,
    pub(super) capture_lease: Option<CaptureLease>,
}

enum CaptureOutcome {
    Complete(Captured),
    InvalidUtf8 {
        offset: u64,
        salvage: Utf8Salvage,
    },
    Fault {
        failure: FilterFailure,
        eof_reached: bool,
        raw_emitted: Option<(OutputStream, u64)>,
        salvage_window: Option<(Box<Window>, usize)>,
    },
}

#[derive(Debug)]
pub(super) struct FilterFailure {
    pub(super) stage: Stage,
    pub(super) reason: FailureReason,
    pub(super) offset: Option<u64>,
    pub(super) stream: Option<OutputStream>,
}

impl FilterFailure {
    pub(super) const fn new(stage: Stage, reason: FailureReason, offset: Option<u64>) -> Self {
        Self { stage, reason, offset, stream: None }
    }

    pub(super) const fn for_stream(
        stage: Stage,
        reason: FailureReason,
        offset: Option<u64>,
        stream: OutputStream,
    ) -> Self {
        Self { stage, reason, offset, stream: Some(stream) }
    }
}

impl std::fmt::Display for FilterFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason.safe_description())
    }
}

impl std::error::Error for FilterFailure {}

fn termination(status: ExitStatus) -> Result<(IpcTermination, u8), String> {
    match (status.code(), status.signal()) {
        (Some(0), _) => Ok((IpcTermination::Success, 0)),
        (Some(n), _) => Ok((
            IpcTermination::ExitCode(n),
            u8::try_from(n).map_err(|e| e.to_string())?,
        )),
        (None, Some(sig)) => {
            let code = u8::try_from(sig)
                .ok()
                .and_then(|s| 128u8.checked_add(s))
                .ok_or("invalid child signal")?;
            Ok((IpcTermination::Signal(sig), code))
        }
        (None, None) => Err("missing child exit status".into()),
    }
}

fn spawn_error(error: io::Error) -> Result<Output, String> {
    let code = match error.kind() {
        io::ErrorKind::NotFound => 127,
        io::ErrorKind::PermissionDenied | io::ErrorKind::IsADirectory => 126,
        // POSIX ENOEXEC on Linux and Darwin.
        _ if error.raw_os_error() == Some(8) => 126,
        _ => return Err(format!("spawn command: {error}")),
    };
    Ok(Output {
        text: format!("spawn command: {error}\n"),
        termination: IpcTermination::SpawnFailed,
        code,
        truncated: false,
        omitted_lines: 0,
        capture_lease: None,
        jumps: Vec::new(),
    })
}

fn maybe_abort_child(
    child: &mut OsChild,
    outcome: &CaptureOutcome,
    dual_pipe: bool,
    terminal: &mut dyn Terminal,
) -> (bool, Option<ExitStatus>) {
    let mid_stream = match outcome {
        CaptureOutcome::Complete(_) | CaptureOutcome::InvalidUtf8 { .. } => false,
        CaptureOutcome::Fault { eof_reached, .. } => !*eof_reached,
    };
    let check_live_dual =
        dual_pipe && matches!(outcome, CaptureOutcome::Fault { eof_reached: true, .. });
    if !mid_stream && !check_live_dual {
        return (false, None);
    }
    if !mid_stream
        && let Ok(Some(status)) = child.try_wait()
    {
        return (false, Some(status));
    }
    if let Some(call) = terminal.observation() {
        call.abort_requested = true;
    }
    let _killed = child.kill();
    (true, None)
}

fn run_single_pipe(
    out: io::PipeReader,
    ep: Option<&Endpoint>,
    terminal: &mut dyn Terminal,
) -> CaptureOutcome {
    // Count the complete stream even if the excerpt omits the middle.
    let mut reader = out.take(u64::MAX);
    let drained = drain(&mut reader, ep);
    if let Some(call) = terminal.observation() {
        call.input.stdout = u64::MAX - reader.limit();
    }
    if let DrainOutcome::Complete(captured) = &drained
        && let Some(meter) = terminal.meter()
    {
        meter.input(
            u64::MAX - reader.limit(),
            (!captured.truncated).then_some(captured.text.as_str()),
        );
    }
    match drained {
        DrainOutcome::Complete(captured) => CaptureOutcome::Complete(captured),
        DrainOutcome::InvalidUtf8 { offset, salvage } => {
            CaptureOutcome::InvalidUtf8 { offset, salvage }
        }
        DrainOutcome::Fault {
            failure,
            eof_reached,
            salvage_window,
        } => CaptureOutcome::Fault {
            failure,
            eof_reached,
            raw_emitted: None,
            salvage_window,
        },
    }
}

pub fn run(
    mut command: Command,
    ep: Option<&Endpoint>,
    terminal: &mut dyn Terminal,
    mode: OutputMode,
) -> Result<Output, String> {
    let (out, stdout) = io::pipe().map_err(|e| e.to_string())?;
    let (err, stderr) = match mode {
        OutputMode::Default | OutputMode::Triage => {
            (None, stdout.try_clone().map_err(|e| e.to_string())?)
        }
        OutputMode::Raw | OutputMode::RawWithStdin => {
            let (reader, writer) = io::pipe().map_err(|e| e.to_string())?;
            (Some(reader), writer)
        }
    };
    if mode != OutputMode::RawWithStdin {
        command.stdin(Stdio::null());
    }
    stage(terminal, Stage::Spawn);
    let child = command.stdout(stdout).stderr(stderr).spawn();
    drop(command); // Release both writers so readers can observe EOF.
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            if let Some(call) = terminal.observation() {
                call.child = Child::SpawnFailed;
            }
            terminal.recovery().child = Some(ChildState::SpawnFailed);
            let failure = spawn_error(error)?;
            if err.is_some() {
                terminal.err(format_args!("{}", failure.text));
            }
            return Ok(failure);
        }
    };
    if let Some(call) = terminal.observation() {
        call.child = Child::Unknown;
    }
    let dual_pipe = err.is_some();
    let (outcome, abort_requested, early_status) = std::thread::scope(|scope| {
        let outcome = match err {
            None => run_single_pipe(out, ep, terminal),
            Some(err_pipe) => match raw::run_raw(scope, out, err_pipe, ep, terminal) {
                Ok(Ok(captured)) => CaptureOutcome::Complete(captured),
                Ok(Err(fault)) => {
                    let raw_emitted = fault.failure.stream.map(|s| (s, fault.emitted_bytes));
                    CaptureOutcome::Fault {
                        failure: fault.failure,
                        eof_reached: fault.eof_reached,
                        raw_emitted,
                        salvage_window: None,
                    }
                }
                Err(_) => CaptureOutcome::Fault {
                    failure: FilterFailure::new(Stage::Capture, FailureReason::CaptureError, None),
                    eof_reached: false,
                    raw_emitted: None,
                    salvage_window: None,
                },
            },
        };
        let (aborted, status) = maybe_abort_child(&mut child, &outcome, dual_pipe, terminal);
        (outcome, aborted, status)
    });
    stage(terminal, Stage::Wait);
    let status = match early_status {
        Some(status) => status,
        None => child.wait().map_err(|e| {
            fail(terminal, Stage::Wait, FailureReason::CaptureError);
            format!("wait for child: {e}")
        })?,
    };
    let (term, code) = termination(status)?;
    let child_state = ChildState::from_termination(term, code, abort_requested);
    let (cap_stage, cap_reason) = match &outcome {
        CaptureOutcome::Complete(_) => (Stage::Presentation, FailureReason::Unknown),
        CaptureOutcome::InvalidUtf8 { .. } => (Stage::InvalidUtf8, FailureReason::InvalidUtf8),
        CaptureOutcome::Fault { failure, .. } => (failure.stage, failure.reason),
    };
    if let Some(call) = terminal.observation() {
        call.terminated(term);
        call.stage = cap_stage;
        call.failure_reason = cap_reason;
    }
    let rec = terminal.recovery();
    rec.child = Some(child_state);
    rec.termination = Some(term);
    rec.child_code = Some(code);
    rec.output_mode = Some(mode);
    rec.has_live_daemon = ep.is_some();
    finalize_outcome(outcome, ep, mode, child_state, term, code, terminal)
}

#[cfg(test)]
mod tests;
