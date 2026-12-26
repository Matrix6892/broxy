//! Unit tests proving `ShellIo::finish_with` attempts recovery delivery BEFORE emitting
//! `Event::Finished`, preserves business exit codes (0/47) on secondary stderr ENOSPC,
//! enforces single-owner single-attempt stderr writes (no duplicates with `main.rs`),
//! and verifies real closed-world `SafeSummary` refusal delivery vs write failure.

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
    fn with_fail(writes: Rc<Cell<usize>>, fail: Option<io::ErrorKind>) -> Self {
        match fail {
            Some(kind) => Self::failing(writes, kind),
            None => Self::ok(writes, usize::MAX, false),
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
        Ok(())
    }
}

fn run_call(termination: IpcTermination) -> Result<Call, String> {
    let cmd = args::parse(["run", "--", "printf", "x"].into_iter().map(Into::into))?;
    let mut call = Call::start(&cmd, Labels::parse("initial", "planned", "unchanged"))
        .ok_or("expected run call")?;
    call.terminated(termination);
    call.dispatched();
    Ok(call)
}

fn log_handle() -> Result<RefHandle, String> {
    RefHandle::build(RefKind::Log, "0123456789abcdef", b"log").map_err(|e| e.to_string())
}

fn real_safe_summary_json() -> String {
    r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"rustc","code":"E0308","file":"src/lib.rs","line":42,"col":13,"count":1}]}"#.to_owned()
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
    shell.pending = Some(run_call(IpcTermination::Success)?);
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
fn closed_stdout_preserves_business_exit_code_even_on_secondary_stderr_enospc()
-> Result<(), String> {
    let handle = log_handle()?;
    for (business, term, child_state) in [
        (0u8, IpcTermination::Success, ChildState::ExitZero),
        (47u8, IpcTermination::ExitCode(47), ChildState::ExitNonzero(47)),
    ] {
        for (agent, stderr_fail, expected_write, expected_writes) in [
            (true, Some(io::ErrorKind::BrokenPipe), RecoveryWrite::ReaderClosed, 1),
            (true, Some(io::ErrorKind::StorageFull), RecoveryWrite::WriteFault, 1),
            (false, None, RecoveryWrite::SuppressedNonAgent, 0),
        ] {
            let err_writes = Rc::new(Cell::new(0));
            let mut stdout = SpyWriter::failing(Rc::new(Cell::new(0)), io::ErrorKind::BrokenPipe);
            let mut stderr = SpyWriter::with_fail(Rc::clone(&err_writes), stderr_fail);
            let mut shell = ShellIo::new(&mut stdout, &mut stderr);
            if agent {
                shell.view = Some(agent::View::local());
            }
            shell.pending = Some(run_call(term)?);
            shell.recovery.child = Some(child_state);
            shell.recovery.record_presentation(0, Some(handle.clone()));
            assert!(!shell.out_line(format_args!("body")));

            let mut seen = RecoveryObservation::NotApplicable;
            let code = shell.finish_with(ExitCode::from(business), |event| {
                if let Event::Finished(call, ..) = event {
                    seen = call.recovery;
                }
            });
            assert_eq!(code, ExitCode::from(business));
            assert_eq!(err_writes.get(), expected_writes);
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
    }
    Ok(())
}

#[test]
fn refusal_receipt_delivers_real_safe_summary_once_and_never_duplicates_on_stdout_fault()
-> Result<(), String> {
    let summary_json = real_safe_summary_json();
    let receipt_text = format_refusal(&RefusalReceipt {
        prefix: "child status 0, output presentation refused".to_owned(),
        child: ChildState::ExitZero,
        code: 0,
        include_status_in_parens: false,
        stage: Stage::Redaction,
        reason: FailureReason::MalformedJson,
        availability: OutputAvailability::SafeTriage { prefix_lines: Some(2) },
        safe_summary_json: Some(summary_json.clone()),
        include_description: true,
    });

    for (stdout_fail, stderr_fail, expected_trigger, expected_write) in [
        (None, None, RecoveryTrigger::ProcessingRefusal, RecoveryWrite::Written),
        // Combined --raw/stdout ENOSPC + refusal receipt: main.rs writes refusal ONCE, finish adds ZERO duplicate!
        (
            Some(io::ErrorKind::StorageFull),
            None,
            RecoveryTrigger::Both,
            RecoveryWrite::Written,
        ),
        (
            None,
            Some(io::ErrorKind::StorageFull),
            RecoveryTrigger::Both,
            RecoveryWrite::WriteFault,
        ),
        (
            None,
            Some(io::ErrorKind::BrokenPipe),
            RecoveryTrigger::Both,
            RecoveryWrite::ReaderClosed,
        ),
    ] {
        let err_writes = Rc::new(Cell::new(0));
        let mut stdout = SpyWriter::with_fail(Rc::new(Cell::new(0)), stdout_fail);
        let mut stderr = SpyWriter::with_fail(Rc::clone(&err_writes), stderr_fail);
        let mut shell = ShellIo::new(&mut stdout, &mut stderr);
        let mut call = run_call(IpcTermination::Success)?;
        call.stage = Stage::Redaction;
        call.failure_reason = FailureReason::MalformedJson;
        shell.pending = Some(call);
        shell.recovery.child = Some(ChildState::ExitZero);
        if stdout_fail.is_some() {
            assert!(!shell.out(format_args!("partial raw")));
        }
        shell.recovery.record_refusal(
            Stage::Redaction,
            FailureReason::MalformedJson,
            OutputAvailability::SafeTriage { prefix_lines: Some(2) },
        );
        shell.err_line(format_args!("broxy: {receipt_text}"));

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
        if stderr_fail.is_none() {
            let emitted = String::from_utf8(stderr.bytes).map_err(|e| e.to_string())?;
            assert!(emitted.contains("safe_summary=triage_prefix"), "{emitted}");
            assert!(
                emitted.contains(&format!("broxy: safe_summary={summary_json}")),
                "missing real closed-world SafeSummary payload: {emitted}"
            );
            assert!(
                !emitted.contains("stdout output failed"),
                "duplicate stdout fault diagnostic emitted after refusal receipt: {emitted}"
            );
        } else {
            assert!(stderr.bytes.is_empty());
            assert_eq!(err_writes.get(), 1, "failed stderr must not be retried in finish");
        }
    }
    Ok(())
}

#[test]
fn pre_failed_stderr_records_not_attempted_and_both_closed_notice_records_reader_closed()
-> Result<(), String> {
    let cases = [
        // --raw child wrote only to closed stderr (exit 47): no notice attempted.
        (None, Some(io::ErrorKind::BrokenPipe), true, false, 47u8, 47u8, RecoveryWrite::NotAttempted, 1usize),
        // --raw child wrote only to full stderr (exit 47): no notice attempted, exit 2.
        (None, Some(io::ErrorKind::StorageFull), true, false, 47u8, 2u8, RecoveryWrite::NotAttempted, 1usize),
        // Both streams closed, stderr already failed on child stderr before notice: not attempted.
        (Some(io::ErrorKind::BrokenPipe), Some(io::ErrorKind::BrokenPipe), true, false, 47u8, 47u8, RecoveryWrite::NotAttempted, 1usize),
        // Both streams closed, stderr untouched before finish: notice attempt hits BrokenPipe -> ReaderClosed.
        (Some(io::ErrorKind::BrokenPipe), Some(io::ErrorKind::BrokenPipe), false, false, 47u8, 47u8, RecoveryWrite::ReaderClosed, 1usize),
        // Pre-failed stderr before refusal receipt: refusal write skipped -> NotAttempted.
        (None, Some(io::ErrorKind::BrokenPipe), true, true, 2u8, 2u8, RecoveryWrite::NotAttempted, 1usize),
    ];
    for (out_fail, err_fail, write_child_err, emit_refusal, biz, want_code, want_write, want_writes) in cases {
        let err_writes = Rc::new(Cell::new(0));
        let mut stdout = SpyWriter::with_fail(Rc::new(Cell::new(0)), out_fail);
        let mut stderr = SpyWriter::with_fail(Rc::clone(&err_writes), err_fail);
        let mut shell = ShellIo::new(&mut stdout, &mut stderr);
        shell.view = Some(agent::View::local());
        let mut call = run_call(IpcTermination::ExitCode(47))?;
        if emit_refusal {
            call.stage = Stage::InvalidUtf8;
            call.failure_reason = FailureReason::InvalidUtf8;
        }
        shell.pending = Some(call);
        shell.recovery.child = Some(ChildState::ExitNonzero(47));
        shell.recovery.finalize_ok_protection();
        if out_fail.is_some() {
            assert!(!shell.out_line(format_args!("child stdout")));
        }
        if write_child_err {
            shell.err_line(format_args!("child stderr"));
        }
        if emit_refusal {
            shell.recovery.record_refusal(
                Stage::InvalidUtf8,
                FailureReason::InvalidUtf8,
                OutputAvailability::RefusedNone,
            );
            shell.err_line(format_args!("broxy: refusal receipt"));
        }
        let mut seen = RecoveryObservation::NotApplicable;
        let code = shell.finish_with(ExitCode::from(biz), |event| {
            if let Event::Finished(c, ..) = event {
                seen = c.recovery;
            }
        });
        assert_eq!(code, ExitCode::from(want_code));
        assert_eq!(err_writes.get(), want_writes);
        let expected_trigger = if emit_refusal {
            RecoveryTrigger::Both
        } else {
            RecoveryTrigger::DeliveryLoss
        };
        assert_eq!(
            seen,
            RecoveryObservation::Recorded {
                trigger: expected_trigger,
                artifact: RecoveryArtifact::None,
                write: want_write,
            }
        );
    }
    Ok(())
}
