//! Unit tests proving `ShellIo::finish_with` attempts recovery delivery BEFORE emitting
//! `Event::Finished`, survives partial/EINTR writes, and records exact post-attempt outcomes.

use std::{cell::Cell, io, process::ExitCode, rc::Rc};

use broxy_proxy::IpcTermination;
use broxy_vault::{RefHandle, RefKind};

use super::*;
use crate::domain::{
    args,
    efficiency::{
        FailureReason, Labels, RecoveryArtifact, RecoveryObservation, RecoveryTrigger,
        RecoveryWrite, Stage,
    },
};

struct SpyWriter {
    bytes: Vec<u8>,
    writes: Rc<Cell<usize>>,
    chunk: usize,
    eintr_every: bool,
    fail: Option<io::ErrorKind>,
    interrupt_next: bool,
}

impl SpyWriter {
    fn ok(writes: Rc<Cell<usize>>, chunk: usize, eintr_every: bool) -> Self {
        Self {
            bytes: Vec::new(),
            writes,
            chunk,
            eintr_every,
            fail: None,
            interrupt_next: eintr_every,
        }
    }

    fn failing(writes: Rc<Cell<usize>>, kind: io::ErrorKind) -> Self {
        Self {
            bytes: Vec::new(),
            writes,
            chunk: usize::MAX,
            eintr_every: false,
            fail: Some(kind),
            interrupt_next: false,
        }
    }
}

impl io::Write for SpyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writes.set(self.writes.get() + 1);
        if self.interrupt_next {
            self.interrupt_next = false;
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(kind) = self.fail {
            return Err(kind.into());
        }
        let n = buf.len().min(self.chunk);
        if let Some(slice) = buf.get(..n) {
            self.bytes.extend_from_slice(slice);
        }
        self.interrupt_next = self.eintr_every;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(kind) = self.fail {
            return Err(kind.into());
        }
        Ok(())
    }
}

fn run_call() -> Result<Call, String> {
    let cmd = args::parse(["run", "--", "printf", "x"].into_iter().map(Into::into))?;
    let mut call = Call::start(&cmd, Labels::parse("initial", "planned", "unchanged"))
        .ok_or("expected run call")?;
    call.terminated(IpcTermination::Success);
    call.dispatched();
    Ok(call)
}

fn log_handle() -> Result<RefHandle, String> {
    RefHandle::build(RefKind::Log, "0123456789abcdef", b"log").map_err(|e| e.to_string())
}

#[test]
fn observe_runs_after_stderr_recovery_write_and_survives_short_eintr_writes() -> Result<(), String> {
    let out_writes = Rc::new(Cell::new(0));
    let err_writes = Rc::new(Cell::new(0));
    let mut stdout = SpyWriter::failing(out_writes, io::ErrorKind::BrokenPipe);
    let mut stderr = SpyWriter::ok(Rc::clone(&err_writes), 1, true);
    let handle = log_handle()?;
    let mut shell = ShellIo::new(&mut stdout, &mut stderr);
    shell.view = Some(agent::View::local());
    shell.pending = Some(run_call()?);
    shell.recovery.child = Some(ChildState::ExitZero);
    shell.recovery.record_presentation(0, Some(handle.clone()));
    assert!(!shell.out_line(format_args!("body")));

    let mut writes_at_observe = 0usize;
    let mut seen = RecoveryObservation::NotApplicable;
    let code = shell.finish_with(ExitCode::SUCCESS, |event| {
        writes_at_observe = err_writes.get();
        if let Event::Finished(call, ..) = event {
            seen = call.recovery;
        }
    });

    assert_eq!(code, ExitCode::SUCCESS);
    assert!(writes_at_observe > 0, "observe fired before stderr write attempt!");
    assert_eq!(
        seen,
        RecoveryObservation::Recorded {
            trigger: RecoveryTrigger::DeliveryLoss,
            artifact: RecoveryArtifact::LogRef,
            write: RecoveryWrite::Written,
        }
    );
    let notice = String::from_utf8(stderr.bytes).map_err(|e| e.to_string())?;
    assert!(notice.contains(handle.as_str()), "truncated log_ref: {notice}");
    assert!(notice.ends_with('\n'), "truncated newline: {notice}");
    Ok(())
}

#[test]
fn delivery_notice_failures_and_non_agent_suppression_record_real_write_outcomes()
-> Result<(), String> {
    let handle = log_handle()?;
    for (agent, stderr_fail, expected_write, expected_code) in [
        (true, Some(io::ErrorKind::BrokenPipe), RecoveryWrite::ReaderClosed, 0),
        (true, Some(io::ErrorKind::StorageFull), RecoveryWrite::WriteFault, 2),
        (false, None, RecoveryWrite::SuppressedNonAgent, 0),
    ] {
        let mut stdout = SpyWriter::failing(Rc::new(Cell::new(0)), io::ErrorKind::BrokenPipe);
        let mut stderr = match stderr_fail {
            Some(kind) => SpyWriter::failing(Rc::new(Cell::new(0)), kind),
            None => SpyWriter::ok(Rc::new(Cell::new(0)), usize::MAX, false),
        };
        let mut shell = ShellIo::new(&mut stdout, &mut stderr);
        if agent {
            shell.view = Some(agent::View::local());
        }
        shell.pending = Some(run_call()?);
        shell.recovery.child = Some(ChildState::ExitZero);
        shell.recovery.record_presentation(0, Some(handle.clone()));
        assert!(!shell.out_line(format_args!("body")));

        let mut seen = RecoveryObservation::NotApplicable;
        let code = shell.finish_with(ExitCode::SUCCESS, |event| {
            if let Event::Finished(call, ..) = event {
                seen = call.recovery;
            }
        });
        assert_eq!(code, ExitCode::from(expected_code));
        assert_eq!(
            seen,
            RecoveryObservation::Recorded {
                trigger: RecoveryTrigger::DeliveryLoss,
                artifact: RecoveryArtifact::LogRef,
                write: expected_write,
            }
        );
        if !agent {
            assert!(stderr.bytes.is_empty());
        }
    }
    Ok(())
}

#[test]
fn refusal_receipt_separates_prepared_summary_from_failed_stderr_write() -> Result<(), String> {
    for (stderr_fail, expected_trigger, expected_write) in [
        (None, RecoveryTrigger::ProcessingRefusal, RecoveryWrite::Written),
        (
            Some(io::ErrorKind::StorageFull),
            RecoveryTrigger::Both,
            RecoveryWrite::WriteFault,
        ),
        (
            Some(io::ErrorKind::BrokenPipe),
            RecoveryTrigger::Both,
            RecoveryWrite::ReaderClosed,
        ),
    ] {
        let mut stdout = SpyWriter::ok(Rc::new(Cell::new(0)), usize::MAX, false);
        let mut stderr = match stderr_fail {
            Some(kind) => SpyWriter::failing(Rc::new(Cell::new(0)), kind),
            None => SpyWriter::ok(Rc::new(Cell::new(0)), usize::MAX, false),
        };
        let mut shell = ShellIo::new(&mut stdout, &mut stderr);
        let mut call = run_call()?;
        call.stage = Stage::Redaction;
        call.failure_reason = FailureReason::MalformedJson;
        shell.pending = Some(call);
        shell.recovery.child = Some(ChildState::ExitZero);
        shell.recovery.record_refusal(
            Stage::Redaction,
            FailureReason::MalformedJson,
            OutputAvailability::SafeTriagePrefix { lines: 2 },
        );
        shell.err_line(format_args!("broxy: refusal receipt"));

        let mut seen = RecoveryObservation::NotApplicable;
        let code = shell.finish_with(ExitCode::from(2), |event| {
            if let Event::Finished(call, ..) = event {
                seen = call.recovery;
            }
        });
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(
            seen,
            RecoveryObservation::Recorded {
                trigger: expected_trigger,
                artifact: RecoveryArtifact::SafeSummary,
                write: expected_write,
            }
        );
    }
    Ok(())
}
