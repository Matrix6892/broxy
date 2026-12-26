use super::*;
use broxy_vault::Zeroizing;
use proptest::prelude::*;
use std::{cell::Cell, rc::Rc};

#[derive(Debug, Clone, Copy)]
enum Failure {
    Pipe,
    Storage,
    Zero,
}

impl Failure {
    fn write_result(self) -> io::Result<usize> {
        match self {
            Self::Pipe => Err(io::ErrorKind::BrokenPipe.into()),
            Self::Storage => Err(io::Error::from_raw_os_error(28)), // ENOSPC on Unix
            Self::Zero => Ok(0),
        }
    }
}

fn failures() -> impl Strategy<Value = Failure> {
    prop_oneof![
        Just(Failure::Pipe),
        Just(Failure::Storage),
        Just(Failure::Zero)
    ]
}

/// After accepting exactly `limit` bytes, fail once. A retry after a
/// definitive error would therefore be observable in the accepted prefix.
struct Script {
    bytes: Vec<u8>,
    limit: usize,
    chunk: usize,
    failure: Option<Failure>,
    interrupt_write: bool,
    interrupt_flush: bool,
    write_calls: usize,
    flushes: usize,
    fail_flush: Option<(usize, io::ErrorKind)>,
}

impl Script {
    fn new(limit: usize, chunk: usize, failure: Failure) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            chunk,
            failure: Some(failure),
            interrupt_write: true,
            interrupt_flush: true,
            write_calls: 0,
            flushes: 0,
            fail_flush: None,
        }
    }
}

impl Write for Script {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls += 1;
        if std::mem::take(&mut self.interrupt_write) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.bytes.len() == self.limit
            && let Some(fail) = self.failure.take()
        {
            return fail.write_result();
        }
        let available = if self.failure.is_some() {
            self.limit - self.bytes.len()
        } else {
            usize::MAX
        };
        let n = buf.len().min(self.chunk).min(available);
        self.bytes.extend(buf.iter().take(n));
        self.interrupt_write = true;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if std::mem::take(&mut self.interrupt_flush) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.interrupt_flush = true;
        self.flushes += 1;
        match self.fail_flush {
            Some((at, kind)) if self.flushes == at => Err(kind.into()),
            _ => Ok(()),
        }
    }
}

struct Witness(Rc<Cell<usize>>);

impl Drop for Witness {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

proptest! {
    #[test]
    fn accepted_prefix_and_business_status_survive_output_failure(
        (message, k) in "[a-z]{0,512}".prop_flat_map(|s| {
            let length = s.len() + 1;
            (Just(s), 0..=length)
        }),
        chunk in 1usize..32, failure in failures(), business in any::<u8>(),
        diagnostic_fails in any::<bool>(),
    ) {
        let mut stdout = Script::new(k, chunk, failure);
        let diagnostic_limit = if diagnostic_fails { 0 } else { usize::MAX };
        let mut stderr = Script::new(diagnostic_limit, usize::MAX, Failure::Storage);
        stderr.interrupt_write = false;
        let mut secret = [42u8; 8];
        let drops = Rc::new(Cell::new(0));
        let code = {
            let _drop = Witness(Rc::clone(&drops));
            let _wipe = Zeroizing::new(secret.iter_mut());
            let mut shell = ShellIo::new(&mut stdout, &mut stderr);
            shell.out(format_args!("{message}"));
            shell.out_line(format_args!(""));
            shell.finish(ExitCode::from(business))
        };
        let wanted = format!("{message}\n");
        let fault = k < wanted.len() && !matches!(failure, Failure::Pipe);
        prop_assert_eq!(&stdout.bytes, &wanted.as_bytes()[..k]);
        prop_assert_eq!(code, ExitCode::from(if fault { 2 } else { business }));
        prop_assert_eq!(!stderr.bytes.is_empty(), fault && !diagnostic_fails);
        prop_assert_eq!(stderr.write_calls, usize::from(fault));
        prop_assert!(stderr.bytes.len() <= 128);
        prop_assert_eq!(drops.get(), 1);
        prop_assert_eq!(secret, [0; 8]);
    }
}

fn flush_errors() -> impl Strategy<Value = Option<io::ErrorKind>> {
    prop_oneof![
        Just(None),
        Just(Some(io::ErrorKind::BrokenPipe)),
        Just(Some(io::ErrorKind::StorageFull)),
        Just(Some(io::ErrorKind::WriteZero)),
    ]
}

proptest! {
    #[test]
    fn late_flush_failure_checks_every_stream_once(
        out in flush_errors(), err in flush_errors(), business in any::<u8>()
    ) {
        let mut stdout = Script::new(usize::MAX, 32, Failure::Pipe);
        let mut stderr = Script::new(usize::MAX, 32, Failure::Pipe);
        stdout.fail_flush = out.map(|kind| (2, kind));
        stderr.fail_flush = err.map(|kind| (2, kind));
        let mut shell = ShellIo::new(&mut stdout, &mut stderr);
        shell.out_line(format_args!("out"));
        shell.err_line(format_args!("err"));
        let status = shell.finish(ExitCode::from(business));
        let hard_fault = [out, err].into_iter().flatten().any(|kind| kind != io::ErrorKind::BrokenPipe);
        let emit_diag = matches!(out, Some(kind) if kind != io::ErrorKind::BrokenPipe) && err.is_none();
        prop_assert_eq!(status, ExitCode::from(if hard_fault { 2 } else { business }));
        prop_assert_eq!(stdout.bytes, b"out\n");
        if emit_diag {
            prop_assert!(stderr.bytes.starts_with(b"err\nbroxy: "));
            prop_assert!(stderr.bytes.ends_with(b"\n"));
            prop_assert_eq!(stderr.flushes, 3);
            prop_assert!(stderr.write_calls > 2);
        } else {
            prop_assert_eq!(stderr.bytes, b"err\n");
            prop_assert_eq!(stderr.flushes, 2);
            prop_assert_eq!(stderr.write_calls, 2);
        }
        prop_assert_eq!(stdout.flushes, 2);
    }
}

#[test]
fn final_flush_checks_both_streams_and_prioritizes_a_fault() {
    let mut stdout = Script::new(usize::MAX, 2, Failure::Pipe);
    let mut stderr = Script::new(usize::MAX, 2, Failure::Pipe);
    stdout.fail_flush = Some((2, io::ErrorKind::BrokenPipe));
    stderr.fail_flush = Some((2, io::ErrorKind::StorageFull));
    let mut shell = ShellIo::new(&mut stdout, &mut stderr);
    shell.out_line(format_args!("stdout"));
    shell.err_line(format_args!("stderr"));
    assert_eq!(shell.finish(ExitCode::from(17)), ExitCode::from(2));
    assert_eq!(stdout.bytes, b"stdout\n");
    assert!(stderr.bytes.starts_with(b"stderr\n"));
    assert_eq!(stdout.flushes, 2);
    assert!(stderr.flushes >= 2);
}

#[test]
fn storage_error_preserves_stream_and_errno() {
    let mut stdout = Script::new(0, 1, Failure::Storage);
    let mut shell = ShellIo::new(&mut stdout, io::sink());
    assert!(!shell.out_line(format_args!("line")));
    assert!(
        matches!(&shell.stdout_error, Some(OutputError::Fault { stream: OutputStream::Stdout, source }) if source.raw_os_error() == Some(28))
    );
    assert_eq!(shell.finish(ExitCode::SUCCESS), ExitCode::from(2));
    assert!(stdout.bytes.is_empty());
}

#[test]
fn paired_counters_wait_for_final_delivery() -> crate::shell::Outcome {
    use crate::domain::{
        args,
        efficiency::Labels,
        feedback::{Feature, ObserveStatus},
        impact::Impact,
    };
    let mut terminal = ShellIo::new(io::sink(), io::sink());
    let cmd = args::parse(["scan"].into_iter().map(Into::into))?;
    let call = Call::start(&cmd, Labels::parse("initial", "planned", "unchanged"))
        .ok_or("scan observation missing")?;
    terminal.pending = Some(call);
    let impact = Impact {
        pairs: 1,
        input_bytes: 19,
        ..Impact::default()
    };
    crate::shell::feedback::observe(
        &mut terminal,
        Feature::Scan,
        std::time::Instant::now(),
        ObserveStatus::Ok,
        impact,
    )?;
    let sample = terminal
        .deferred
        .take()
        .ok_or("must defer when both are on")?;
    assert_eq!(sample.impact.input_bytes, 19);
    assert_eq!(sample.feature, Feature::Scan);
    assert_eq!(sample.status, ObserveStatus::Ok);
    let mut delivered = 0;
    let result = terminal.finish_with(ExitCode::SUCCESS, |_| delivered += 1);
    assert_eq!(result, ExitCode::SUCCESS);
    assert_eq!(delivered, 1);
    Ok(())
}

#[test]
fn only_final_delivery_can_complete_an_efficiency_sample() -> Result<(), String> {
    use crate::domain::{
        args,
        efficiency::{Day, History, Labels, ReasonDay, ReasonHistory},
    };
    for (fault, expected, code) in [
        (None, "complete", 0),
        (Some(io::ErrorKind::StorageFull), "write_fault", 2),
        (Some(io::ErrorKind::BrokenPipe), "reader_closed", 0),
    ] {
        let mut stdout = Script::new(usize::MAX, 2, Failure::Pipe);
        stdout.fail_flush = fault.map(|kind| (2, kind));
        let mut shell = ShellIo::new(&mut stdout, io::sink());
        let cmd = args::parse(["run", "--", "printf", "a"].into_iter().map(Into::into))?;
        let mut call = Call::start(&cmd, Labels::parse("initial", "", "")).ok_or("call")?;
        call.input.stdout = 1;
        call.terminated(broxy_proxy::IpcTermination::Success);
        call.dispatched();
        shell.pending = Some(call);
        assert!(shell.out(format_args!("abc")));
        let mut day = Day::default();
        let mut reason_day = ReasonDay::default();
        let status = shell.finish_with(ExitCode::SUCCESS, |event| {
            if let Event::Finished(ref c, delivery, _, _) = event {
                reason_day.observe(c, delivery);
            }
            day.record(event);
        });
        let report = Day::report_with_reasons(&History::from([(1, day)]), &ReasonHistory::from([(1, reason_day)]), 1, 7);
        let json = serde_json::to_value(report).map_err(|e| e.to_string())?;
        let (counts, reasons, metrics) = (&json["counts"], &json["reasons"], &json["metrics"]);
        assert_eq!(status, ExitCode::from(code));
        assert_eq!(stdout.flushes, 2);
        assert_eq!(counts["delivery"][expected], 1);
        assert_eq!(counts["child_zero_and_output_failed"], u64::from(fault.is_some()));
        assert_eq!(counts["late_flush_failed"], u64::from(fault.is_some()));
        assert_eq!(metrics["reasons_status"], "complete");
        assert_eq!(metrics["child_zero_delivery_losses"], u64::from(fault.is_some()));
        assert_eq!(metrics["child_zero_protection_refusals"], 0);
        match fault {
            Some(io::ErrorKind::StorageFull) => {
                assert_eq!(reasons["child_zero_failure_reasons"]["delivery_write_fault"], 1);
            }
            Some(io::ErrorKind::BrokenPipe) => {
                assert_eq!(reasons["child_zero_failure_reasons"]["delivery_reader_closed"], 1);
            }
            _ => {
                assert_eq!(reasons["child_zero_failure_reasons"], serde_json::json!({}));
            }
        }
        let run = &counts["operations"]["run"];
        assert_eq!(run["complete"], u64::from(fault.is_none()));
        assert_eq!(run["expanded_bytes"], if fault.is_none() { 2 } else { 0 });
        assert_eq!(run["output_bytes"], if fault.is_none() { 3 } else { 0 });
    }
    Ok(())
}

#[test]
fn exit_zero_filter_refusal_and_stderr_fault_record_both_causes_without_double_counting()
-> Result<(), String> {
    use crate::domain::{
        args,
        efficiency::{Day, FailureReason, History, Labels, ReasonDay, ReasonHistory, Stage},
    };
    let mut stderr = Script::new(0, 1, Failure::Storage);
    let mut shell = ShellIo::new(io::sink(), &mut stderr);
    let cmd = args::parse(["run", "--", "cat", "bad"].into_iter().map(Into::into))?;
    let mut call = Call::start(&cmd, Labels::parse("initial", "", "")).ok_or("call")?;
    call.terminated(broxy_proxy::IpcTermination::Success);
    call.stage = Stage::Redaction;
    call.failure_reason = FailureReason::MalformedJson;
    shell.pending = Some(call);
    shell.err_line(format_args!("broxy: child status 0, output presentation refused"));
    let mut day = Day::default();
    let mut reason_day = ReasonDay::default();
    let status = shell.finish_with(ExitCode::from(2), |event| {
        if let Event::Finished(ref c, delivery, _, _) = event {
            reason_day.observe(c, delivery);
        }
        day.record(event);
    });
    assert_eq!(status, ExitCode::from(2));
    let report = Day::report_with_reasons(
        &History::from([(1, day)]),
        &ReasonHistory::from([(1, reason_day)]),
        1,
        7,
    );
    let json = serde_json::to_value(report).map_err(|e| e.to_string())?;
    assert_eq!(json["counts"]["operations"]["run"]["calls"], 1);
    assert_eq!(json["counts"]["child_zero_and_output_failed"], 1);
    assert_eq!(json["reasons"]["failed_calls"], 1);
    assert_eq!(json["reasons"]["child_zero_calls"], 1);
    assert_eq!(json["reasons"]["child_zero_failure_reasons"]["malformed_json"], 1);
    assert_eq!(json["reasons"]["child_zero_failure_reasons"]["delivery_write_fault"], 1);
    assert_eq!(json["metrics"]["child_zero_protection_refusals"], 1);
    assert_eq!(json["metrics"]["child_zero_delivery_losses"], 1);
    assert_eq!(json["metrics"]["child_zero_unattributed"], 0);
    assert_eq!(json["metrics"]["reasons_status"], "complete");
    Ok(())
}
