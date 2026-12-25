//! Default capture preserves write order. Raw pipelines keep the descriptors independent.
mod keepalive;
mod stream;
pub use keepalive::CaptureLease;
use stream::{DaemonCapture, Filter, read_utf8};
use super::{endpoint::Endpoint, io::{OutputStream, Terminal}};
use broxy_logzoom::domain::window::{Window, CAPTURE_BYTES as LIMIT};
use crate::domain::args::OutputMode;
use crate::domain::efficiency::{Child, FailureReason, Stage};
use super::efficiency::{fail, stage};
use broxy_proxy::{IpcTermination, JsonRecovery, OversizedJsonPolicy};
use std::{
    io::{self, Read},
    os::unix::process::ExitStatusExt,
    process::{Command, ExitStatus, Stdio},
};

pub struct Output {
    pub text: String,
    pub jumps: Vec<(usize,usize)>,
    pub termination: IpcTermination,
    pub code: u8,
    pub truncated: bool,
    pub omitted_lines: usize,
    pub capture_lease: Option<CaptureLease>,
}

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
        termination: IpcTermination::SpawnFailed, code,
        truncated: false, omitted_lines: 0, capture_lease: None, jumps: Vec::new(),
    })
}

struct Captured {
    text: String,
    jumps: Vec<(usize, usize)>,
    truncated: bool,
    omitted_lines: usize,
    capture_lease: Option<CaptureLease>,
}

pub fn run(
    mut command: Command, ep: Option<&Endpoint>, terminal: &mut dyn Terminal, mode: OutputMode,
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
    if mode != OutputMode::RawWithStdin { command.stdin(Stdio::null()); }
    stage(terminal, Stage::Spawn);
    let child = command.stdout(stdout).stderr(stderr).spawn();
    drop(command); // Release both writers so readers can observe EOF.
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            if let Some(call) = terminal.observation() { call.child = Child::SpawnFailed; }
            let failure = spawn_error(error)?;
            if err.is_some() { terminal.err(format_args!("{}", failure.text)); }
            return Ok(failure);
        }
    };
    if let Some(call) = terminal.observation() { call.child = Child::Unknown; }
    let capture = std::thread::scope(|scope| {
        let result = match err {
            None => {
                // Count the complete stream even if the excerpt omits the middle.
                let mut reader = out.take(u64::MAX);
                let result = drain(&mut reader, ep);
                if let Some(call) = terminal.observation() {
                    call.input.stdout = u64::MAX - reader.limit();
                }
                if let Ok(Ok(captured)) = &result
                    && let Some(meter) = terminal.meter()
                {
                    meter.input(
                        u64::MAX - reader.limit(),
                        (!captured.truncated).then_some(captured.text.as_str()),
                    );
                }
                result
            }
            Some(err) => raw(scope, out, err, ep, terminal).map(Ok),
        };
        // Stop the writer before joining a reader still blocked on the other pipe.
        if result.is_err() {
            if let Some(call) = terminal.observation() { call.abort_requested = true; }
            let _killed = child.kill();
        }
        result
    });
    stage(terminal, Stage::Wait);
    let status = child.wait().map_err(|e| {
        fail(terminal, Stage::Wait, FailureReason::CaptureError);
        format!("wait for child: {e}")
    })?;
    let (termination, code) = termination(status)?;
    let (cap_stage, cap_reason, cap_offset) = match &capture {
        Err(error) => error
            .get_ref()
            .and_then(|e| e.downcast_ref::<FilterFailure>())
            .map_or((Stage::Capture, FailureReason::CaptureError, None), |fault| {
                (fault.stage, fault.reason, fault.offset)
            }),
        Ok(Err(at)) => (Stage::InvalidUtf8, FailureReason::InvalidUtf8, Some(*at)),
        Ok(Ok(_)) => (Stage::Presentation, FailureReason::Unknown, None),
    };
    if let Some(call) = terminal.observation() {
        call.terminated(termination);
        call.stage = cap_stage;
        call.failure_reason = cap_reason;
    }
    let captured = capture
        .map_err(|_| {
            if let (FailureReason::InvalidUtf8, Some(at)) = (cap_reason, cap_offset) {
                format!(
                    "non-UTF-8 child output at byte offset {at} (child status {code}, stage=invalid_utf8, reason=invalid_utf8, safe_summary=none)"
                )
            } else {
                format!(
                    "capture refused (child status {code}, stage={}, reason={}, safe_summary=none): {}",
                    cap_stage.as_str(),
                    cap_reason.as_str(),
                    cap_reason.safe_description()
                )
            }
        })?
        .map_err(|at| {
            format!(
                "non-UTF-8 child output at byte offset {at} (child status {code}, stage=invalid_utf8, reason=invalid_utf8, safe_summary=none)"
            )
        })?;
    Ok(Output {
        text: captured.text, jumps: captured.jumps, termination, code,
        truncated: captured.truncated, omitted_lines: captured.omitted_lines,
        capture_lease: captured.capture_lease,
    })
}

enum Overflow {
    Local(Box<(Filter, Window)>),
    Daemon(DaemonCapture),
}

fn drain(reader: impl Read, ep: Option<&Endpoint>) -> io::Result<Result<Captured, u64>> {
    let mut prefix = String::new();
    let mut overflow: Option<Overflow> = None;
    let status = read_utf8(reader, |chunk| {
        if overflow.is_none() && prefix.len() + chunk.len() <= LIMIT {
            prefix.push_str(chunk);
            return Ok(());
        }
        if overflow.is_none() {
            overflow = Some(match ep {
                Some(ep) if ep.supports_capture_window() => Overflow::Daemon(DaemonCapture::default()),
                Some(_) => Overflow::Local(Box::new((
                    Filter::new(OversizedJsonPolicy::FailClosed, JsonRecovery::Strict)?,
                    Window::default(),
                ))),
                None => Overflow::Local(Box::new((
                    Filter::new(OversizedJsonPolicy::FailClosed, JsonRecovery::IsolateMixedLines)?,
                    Window::default(),
                ))),
            });
        }
        match overflow.as_mut() {
            Some(Overflow::Daemon(daemon)) => {
                if let Some(ep) = ep {
                    if !prefix.is_empty() {
                        daemon.push(ep, &std::mem::take(&mut prefix))?;
                    }
                    daemon.push(ep, chunk)?;
                }
            }
            Some(Overflow::Local(local)) => {
                let (filter, window) = &mut **local;
                if !prefix.is_empty() {
                    // Start the scanner at byte zero, even when a PEM spans the cut.
                    window.push(&filter.filter(ep, Some(&std::mem::take(&mut prefix)))?);
                }
                window.push(&filter.filter(ep, Some(chunk))?);
            }
            None => (),
        }
        Ok(())
    });
    match status {
        Err(error) => return Err(error),
        Ok(Err(at)) => return Ok(Err(at)),
        Ok(Ok(())) => (),
    }
    match overflow {
        Some(Overflow::Daemon(daemon)) => {
            let ep = ep.ok_or_else(|| io::Error::other("missing daemon endpoint"))?;
            Ok(Ok(Captured {
                text: String::new(), jumps: Vec::new(), truncated: true,
                omitted_lines: 0, capture_lease: Some(daemon.finish(ep)?),
            }))
        }
        Some(Overflow::Local(local)) => {
            let (mut filter, mut window) = *local;
            window.push(&filter.filter(ep, None)?);
            let omitted_lines = filter.omitted_lines();
            let (text, jumps) = window.finish();
            Ok(Ok(Captured { text, jumps, truncated: true, omitted_lines, capture_lease: None }))
        }
        None => Ok(Ok(Captured {
            text: prefix, jumps: Vec::new(), truncated: false, omitted_lines: 0, capture_lease: None,
        })),
    }
}

enum Packet {
    Chunk(OutputStream, String),
    End(OutputStream, u64),
}

fn raw<'s>(
    scope: &'s std::thread::Scope<'s, '_>, out: io::PipeReader, err: io::PipeReader,
    ep: Option<&'s Endpoint>, terminal: &mut dyn Terminal,
) -> io::Result<Captured> {
    let mut sample = String::new();
    let (send, recv) = std::sync::mpsc::sync_channel(4);
    let measure = terminal.observation().is_some();
    for (channel, reader) in [(OutputStream::Stdout, out), (OutputStream::Stderr, err)] {
        let tx = send.clone();
        std::thread::Builder::new().spawn_scoped(scope, move || {
            let mut reader = reader.take(u64::MAX);
            let result = pump(&mut reader, ep, |text| {
                let _sent = tx.send(Ok(Packet::Chunk(channel, text)));
            });
            match result {
                Err(error) => { let _sent = tx.send(Err(error)); }
                Ok(()) if measure => {
                    let _sent = tx.send(Ok(Packet::End(channel, u64::MAX - reader.limit())));
                }
                Ok(()) => (),
            }
        })?;
    }
    drop(send);
    for next in recv {
        match next? {
            Packet::End(stream, bytes) => if let Some(call) = terminal.observation() {
                match stream {
                    OutputStream::Stdout => call.input.stdout = bytes,
                    OutputStream::Stderr => call.input.stderr = bytes,
                }
            }
            Packet::Chunk(OutputStream::Stdout, text) => { terminal.out(format_args!("{text}")); }
            Packet::Chunk(OutputStream::Stderr, text) => {
                terminal.err(format_args!("{text}"));
                sample.push_str(&text);
                let cut = sample.ceil_char_boundary(sample.len().saturating_sub(2048));
                sample.drain(..cut);
            }
        }
    }
    Ok(Captured {
        text: sample, jumps: Vec::new(), truncated: false, omitted_lines: 0, capture_lease: None,
    })
}

// Keep structured stage/reason intact across the reader thread boundary without leaking raw IPC text.
#[derive(Debug)]
struct FilterFailure {
    stage: Stage,
    reason: FailureReason,
    offset: Option<u64>,
}

impl FilterFailure {
    const fn new(stage: Stage, reason: FailureReason, offset: Option<u64>) -> Self {
        Self { stage, reason, offset }
    }
}

impl std::fmt::Display for FilterFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason.safe_description())
    }
}

impl std::error::Error for FilterFailure {}

fn pump(reader: impl Read, ep: Option<&Endpoint>, mut emit: impl FnMut(String)) -> io::Result<()> {
    let oversized = if super::io::agent_mode() {
        OversizedJsonPolicy::FailClosed
    } else {
        OversizedJsonPolicy::ScanAsText
    };
    let mut filter = Filter::new(oversized, JsonRecovery::Strict)?;
    let status = read_utf8(reader, |chunk| {
        let text = filter.filter(ep, Some(chunk))?;
        if !text.is_empty() { emit(text); }
        Ok(())
    })?;
    if let Err(at) = status {
        return Err(io::Error::other(FilterFailure::new(
            Stage::InvalidUtf8,
            FailureReason::InvalidUtf8,
            Some(at),
        )));
    }
    emit(filter.filter(ep, None)?);
    Ok(())
}

#[cfg(test)]
mod tests;
