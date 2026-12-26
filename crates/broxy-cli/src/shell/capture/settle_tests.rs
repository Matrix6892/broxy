//! Deterministic, zero-sleep unit tests for refusal child settlement, signal/stop separation,
//! and physical write-byte accounting independent of telemetry.

use std::{
    collections::VecDeque,
    io::{self, Write},
    os::unix::process::ExitStatusExt,
    process::ExitStatus,
    time::Duration,
};

use super::outcome::{ManagedChild, RefusalWait, WaitClock, WaitPolicy, settle_child};
use super::super::io::{
    ChildState, ChildStop, OutputAvailability, OutputStream, RefusalReceipt, ShellIo, Terminal,
    format_refusal_with_stop,
};
use crate::domain::efficiency::{FailureReason, Stage};
use broxy_proxy::IpcTermination;

const POLICY: WaitPolicy = WaitPolicy {
    eof_grace: Duration::from_millis(250),
    reap_limit: Duration::from_millis(2_000),
    poll_step: Duration::from_millis(25),
};

fn exit_status(code: i32) -> ExitStatus {
    ExitStatus::from_raw(code << 8)
}

fn signal_status(sig: i32) -> ExitStatus {
    ExitStatus::from_raw(sig)
}

struct FakeChild {
    exit_after_polls: Option<usize>,
    exit_status: ExitStatus,
    kill_result: io::Result<()>,
    post_kill_polls: Option<usize>,
    post_kill_status: ExitStatus,
    polls: usize,
    killed_at_poll: Option<usize>,
    kill_calls: usize,
    wait_calls: usize,
    scripted_try_waits: VecDeque<Option<ExitStatus>>,
}

impl FakeChild {
    fn new(exit_after_polls: Option<usize>, status: ExitStatus) -> Self {
        Self {
            exit_after_polls,
            exit_status: status,
            kill_result: Ok(()),
            post_kill_polls: Some(2),
            post_kill_status: signal_status(9),
            polls: 0,
            killed_at_poll: None,
            kill_calls: 0,
            wait_calls: 0,
            scripted_try_waits: VecDeque::new(),
        }
    }
}

impl ManagedChild for FakeChild {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.polls += 1;
        if let Some(next) = self.scripted_try_waits.pop_front() {
            return Ok(next);
        }
        if let Some(at) = self.killed_at_poll
            && let Some(delay) = self.post_kill_polls
            && self.polls.saturating_sub(at) >= delay
        {
            return Ok(Some(self.post_kill_status));
        }
        if let Some(target) = self.exit_after_polls
            && self.polls >= target
        {
            return Ok(Some(self.exit_status));
        }
        Ok(None)
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        self.wait_calls += 1;
        Ok(self.exit_status)
    }

    fn kill(&mut self) -> io::Result<()> {
        self.kill_calls += 1;
        match &self.kill_result {
            Ok(()) => {
                self.killed_at_poll = Some(self.polls);
                Ok(())
            }
            Err(err) => Err(io::Error::new(err.kind(), "simulated kill error")),
        }
    }
}

struct VirtualClock(Duration);

impl WaitClock for VirtualClock {
    fn elapsed(&self) -> Duration {
        self.0
    }

    fn sleep(&mut self, duration: Duration) {
        self.0 = self.0.saturating_add(duration);
    }
}

fn run_virtual(
    mut child: FakeChild,
    mode: RefusalWait,
) -> io::Result<(Option<ExitStatus>, ChildStop, FakeChild, Duration)> {
    let mut clock = VirtualClock(Duration::ZERO);
    let (status, stop) = settle_child(&mut child, mode, POLICY, &mut clock)?;
    Ok((status, stop, child, clock.0))
}

#[test]
fn complete_waits_ordinarily_and_after_eof_preserves_status_within_grace() -> io::Result<()> {
    let (status, stop, child, elapsed) =
        run_virtual(FakeChild::new(None, exit_status(0)), RefusalWait::Complete)?;
    assert_eq!(status.and_then(|s| s.code()), Some(0));
    assert_eq!(stop, ChildStop::NotRequested);
    assert_eq!((child.wait_calls, child.kill_calls, elapsed), (1, 0, Duration::ZERO));

    // Immediate exit on AfterEof: zero sleep, zero kill.
    let (status, stop, child, elapsed) =
        run_virtual(FakeChild::new(Some(1), exit_status(7)), RefusalWait::AfterEof)?;
    assert_eq!(status.and_then(|s| s.code()), Some(7));
    assert_eq!(stop, ChildStop::NotRequested);
    assert_eq!((child.kill_calls, elapsed), (0, Duration::ZERO));

    // Delayed exit at 75ms (poll #4: 0ms, 25ms, 50ms, 75ms < 250ms grace): zero kill.
    let (status, stop, child, elapsed) =
        run_virtual(FakeChild::new(Some(4), exit_status(42)), RefusalWait::AfterEof)?;
    assert_eq!(status.and_then(|s| s.code()), Some(42));
    assert_eq!(stop, ChildStop::NotRequested);
    assert_eq!((child.kill_calls, elapsed), (0, Duration::from_millis(75)));
    Ok(())
}

#[test]
fn after_eof_60s_child_is_killed_after_grace_without_long_wait() -> io::Result<()> {
    // Simulates a 60s child (2400 polls at 25ms): killed at 250ms grace and reaped in 25ms.
    let child = FakeChild::new(Some(2_400), exit_status(0));
    let (status, stop, child, elapsed) = run_virtual(child, RefusalWait::AfterEof)?;
    assert_eq!(status.and_then(|s| s.signal()), Some(9));
    assert_eq!(stop, ChildStop::Requested);
    assert_eq!(child.kill_calls, 1);
    assert_eq!(elapsed, Duration::from_millis(275));
    Ok(())
}

#[test]
fn mid_stream_checks_try_wait_first_and_separates_external_sigkill_from_stop() -> io::Result<()> {
    let dead = FakeChild::new(Some(1), signal_status(9));
    let (status, stop, child, elapsed) = run_virtual(dead, RefusalWait::MidStream)?;
    assert_eq!(status.and_then(|s| s.signal()), Some(9));
    assert_eq!(stop, ChildStop::NotRequested);
    assert_eq!((child.polls, child.kill_calls, elapsed), (1, 0, Duration::ZERO));

    let receipt = format_refusal_with_stop(
        &RefusalReceipt {
            prefix: "capture refused".into(),
            child: ChildState::from_termination(IpcTermination::Signal(9), 137),
            code: 137,
            include_status_in_parens: true,
            stage: Stage::Redaction,
            reason: FailureReason::MalformedJson,
            availability: OutputAvailability::RefusedNone,
            safe_summary_json: None,
            include_description: true,
        },
        stop,
    );
    assert!(
        receipt.contains("child=signal(9), child status 137, stop_requested=false"),
        "{receipt}"
    );
    assert!(!receipt.contains("aborted_by_broxy"), "{receipt}");

    // Live child on MidStream: killed immediately (0ms grace), reaped cleanly.
    let live = FakeChild::new(None, exit_status(0));
    let (status, stop, child, elapsed) = run_virtual(live, RefusalWait::MidStream)?;
    assert_eq!(status.and_then(|s| s.signal()), Some(9));
    assert_eq!(stop, ChildStop::Requested);
    assert_eq!((child.kill_calls, elapsed), (1, Duration::from_millis(25)));
    Ok(())
}

#[test]
fn kill_failure_race_and_unkillable_child_are_bounded_and_honest() -> io::Result<()> {
    // 1) kill() succeeds, but child already exited 0 in the race window before SIGKILL took effect.
    let mut raced = FakeChild::new(None, exit_status(0));
    raced.post_kill_polls = Some(1);
    raced.post_kill_status = exit_status(0);
    let (status, stop, _, _) = run_virtual(raced, RefusalWait::MidStream)?;
    assert_eq!(status.and_then(|s| s.code()), Some(0));
    assert_eq!(stop, ChildStop::Requested);

    // 2) kill() returns Err(ESRCH); immediate try_wait reaps external SIGKILL -> stop_requested=failed.
    let mut failed_esrch = FakeChild::new(None, exit_status(0));
    failed_esrch.kill_result = Err(io::Error::from_raw_os_error(libc::ESRCH));
    failed_esrch.scripted_try_waits = VecDeque::from([None, Some(signal_status(9))]);
    let (status, stop, _, _) = run_virtual(failed_esrch, RefusalWait::MidStream)?;
    assert_eq!(status.and_then(|s| s.signal()), Some(9));
    assert_eq!(stop, ChildStop::Failed);

    // 3) kill() returns Err(EPERM) and child stays alive -> StillRunning, stop_requested=failed.
    let mut failed_eperm = FakeChild::new(None, exit_status(0));
    failed_eperm.kill_result = Err(io::Error::from_raw_os_error(libc::EPERM));
    let (status, stop, _, elapsed) = run_virtual(failed_eperm, RefusalWait::MidStream)?;
    assert!(status.is_none());
    assert_eq!(stop, ChildStop::Failed);
    assert_eq!(elapsed, Duration::ZERO);

    // 4) Unkillable (D-state) child after kill() Ok: stops strictly at reap_limit.
    let mut stuck = FakeChild::new(None, exit_status(0));
    stuck.post_kill_polls = None;
    let (status, stop, _, elapsed) = run_virtual(stuck, RefusalWait::MidStream)?;
    assert!(status.is_none());
    assert_eq!(stop, ChildStop::Requested);
    assert_eq!(elapsed, POLICY.reap_limit);

    let receipt = format_refusal_with_stop(
        &RefusalReceipt {
            prefix: "capture refused".into(),
            child: ChildState::StillRunning,
            code: 0,
            include_status_in_parens: false,
            stage: Stage::Redaction,
            reason: FailureReason::MalformedJson,
            availability: OutputAvailability::RefusedNone,
            safe_summary_json: None,
            include_description: true,
        },
        stop,
    );
    assert!(receipt.contains("child=still_running, stop_requested=true"), "{receipt}");
    assert!(!receipt.contains("child status "), "{receipt}");
    Ok(())
}

struct PartialSink {
    limit: usize,
    written: usize,
    err_kind: io::ErrorKind,
    interrupt_once: bool,
}

impl Write for PartialSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if std::mem::take(&mut self.interrupt_once) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let room = self.limit.saturating_sub(self.written);
        if room == 0 {
            return Err(self.err_kind.into());
        }
        let n = buf.len().min(room);
        self.written += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn shell_io_counts_exact_written_bytes_across_faults_without_telemetry() {
    let mut full = PartialSink {
        limit: 0,
        written: 0,
        err_kind: io::ErrorKind::StorageFull,
        interrupt_once: false,
    };
    let mut partial_err = PartialSink {
        limit: 11,
        written: 0,
        err_kind: io::ErrorKind::BrokenPipe,
        interrupt_once: true,
    };
    let mut shell = ShellIo::new(&mut full, &mut partial_err);
    assert!(shell.pending.is_none());
    assert!(!shell.out(format_args!("{}", "a".repeat(22_500))));
    shell.err(format_args!("0123456789abcdefghij"));
    assert_eq!(shell.written_bytes(OutputStream::Stdout), 0);
    assert_eq!(shell.written_bytes(OutputStream::Stderr), 11);
    let _ = shell.finish(std::process::ExitCode::SUCCESS);

    let both = format_refusal_with_stop(
        &RefusalReceipt {
            prefix: "capture refused".into(),
            child: ChildState::ExitZero,
            code: 0,
            include_status_in_parens: true,
            stage: Stage::InvalidUtf8,
            reason: FailureReason::InvalidUtf8,
            availability: OutputAvailability::PartialRawStream {
                stdout_bytes: 22_500,
                stderr_bytes: 11,
            },
            safe_summary_json: None,
            include_description: false,
        },
        ChildStop::NotRequested,
    );
    assert!(
        both.contains(
            "stream=both, emitted_bytes=22511, stdout_emitted_bytes=22500, stderr_emitted_bytes=11"
        ),
        "{both}"
    );
}
