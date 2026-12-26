//! Child settlement after capture and finalization into [`super::Output`] or refusal receipts.

use std::{
    io,
    path::Path,
    process::{Child as OsChild, ExitStatus},
    time::Duration,
};

use broxy_proxy::IpcTermination;
use broxy_vault::{SessionId, Zeroizing};

use super::super::{
    endpoint::Endpoint,
    io::{
        ChildState, ChildStop, OutputAvailability, ProtectionState, RefusalReceipt, Terminal,
        format_refusal_with_stop,
    },
};
use super::{
    CaptureOutcome, Output, RawEmitted,
    drain::resolve_utf8_salvage,
    recovery::{
        PresentationBinding, SafeSummary, precompute_daemon_presentation_salvage,
        salvage_window_prefix,
    },
};
use crate::domain::{
    args::OutputMode,
    efficiency::{FailureReason, Stage},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RefusalWait {
    Complete,
    MidStream,
    AfterEof,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct WaitPolicy {
    pub(super) eof_grace: Duration,
    pub(super) reap_limit: Duration,
    pub(super) poll_step: Duration,
}

pub(super) const DEFAULT_WAIT_POLICY: WaitPolicy = WaitPolicy {
    eof_grace: Duration::from_millis(250),
    reap_limit: Duration::from_millis(2_000),
    poll_step: Duration::from_millis(5),
};

pub(super) trait ManagedChild {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    fn wait(&mut self) -> io::Result<ExitStatus>;
    fn kill(&mut self) -> io::Result<()>;
}

impl ManagedChild for OsChild {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Self::try_wait(self)
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        Self::wait(self)
    }

    fn kill(&mut self) -> io::Result<()> {
        Self::kill(self)
    }
}

pub(super) trait WaitClock {
    fn elapsed(&self) -> Duration;
    fn sleep(&mut self, duration: Duration);
}

pub(super) const fn refusal_wait_mode(outcome: &CaptureOutcome) -> RefusalWait {
    match outcome {
        CaptureOutcome::Complete(_) => RefusalWait::Complete,
        CaptureOutcome::InvalidUtf8 { .. } | CaptureOutcome::Fault { eof_reached: true, .. } => {
            RefusalWait::AfterEof
        }
        CaptureOutcome::Fault {
            eof_reached: false, ..
        } => RefusalWait::MidStream,
    }
}

fn poll_exit(
    child: &mut impl ManagedChild,
    budget: Duration,
    step: Duration,
    clock: &mut impl WaitClock,
) -> io::Result<Option<ExitStatus>> {
    if let Some(status) = child.try_wait()? {
        return Ok(Some(status));
    }
    let deadline = clock.elapsed().saturating_add(budget);
    loop {
        let remaining = deadline.saturating_sub(clock.elapsed());
        if remaining.is_zero() {
            return Ok(None);
        }
        clock.sleep(step.min(remaining));
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
    }
}

/// Settles child termination after capture with bounded refusal waits and explicit stop status.
pub(super) fn settle_child(
    child: &mut impl ManagedChild,
    mode: RefusalWait,
    policy: WaitPolicy,
    clock: &mut impl WaitClock,
) -> io::Result<(Option<ExitStatus>, ChildStop)> {
    let grace = match mode {
        RefusalWait::Complete => return Ok((Some(child.wait()?), ChildStop::NotRequested)),
        RefusalWait::MidStream => Duration::ZERO,
        RefusalWait::AfterEof => policy.eof_grace,
    };
    if let Some(status) = poll_exit(child, grace, policy.poll_step, clock)? {
        return Ok((Some(status), ChildStop::NotRequested));
    }
    let stop = match child.kill() {
        Ok(()) => ChildStop::Requested,
        Err(_) => ChildStop::Failed,
    };
    let reap = match stop {
        ChildStop::Requested => policy.reap_limit,
        ChildStop::Failed | ChildStop::NotRequested => Duration::ZERO,
    };
    let status = poll_exit(child, reap, policy.poll_step, clock)?;
    Ok((status, stop))
}

pub(super) fn finalize_outcome(
    outcome: CaptureOutcome,
    ep: Option<&Endpoint>,
    mode: OutputMode,
    child_state: ChildState,
    child_stop: ChildStop,
    exit_info: Option<(IpcTermination, u8)>,
    terminal: &mut dyn Terminal,
) -> Result<Output, String> {
    let (code, include_status_in_parens) = match exit_info {
        Some((_, code)) => (code, true),
        None => (0, false),
    };
    match outcome {
        CaptureOutcome::Complete(captured) => {
            let Some((term, exit_code)) = exit_info else {
                return Err("missing child exit status".into());
            };
            if matches!(mode, OutputMode::Default | OutputMode::Triage)
                && !captured.truncated
                && captured.text.contains(['{', '['])
                && captured.text.contains('\n')
            {
                let binding = capture_presentation_binding(ep, &captured.text, term);
                let rec = terminal.recovery();
                rec.raw_candidate = Some(Zeroizing::new(captured.text.clone()));
                rec.daemon_triage_socket = Some(binding);
            }
            Ok(Output {
                text: captured.text,
                jumps: captured.jumps,
                termination: term,
                code: exit_code,
                truncated: captured.truncated,
                omitted_lines: captured.omitted_lines,
                capture_lease: captured.capture_lease,
            })
        }
        CaptureOutcome::InvalidUtf8 { offset, salvage } => {
            terminal.recovery().protection = Some(ProtectionState::Refused {
                stage: Stage::InvalidUtf8,
                reason: FailureReason::InvalidUtf8,
            });
            let summary =
                exit_info.and_then(|(term, _)| resolve_utf8_salvage(salvage, ep, term));
            let (availability, safe_summary_json) = summary_fields(summary, None);
            Err(format_refusal_with_stop(
                &RefusalReceipt {
                    prefix: format!("non-UTF-8 child output at byte offset {offset}"),
                    child: child_state,
                    code,
                    include_status_in_parens,
                    stage: Stage::InvalidUtf8,
                    reason: FailureReason::InvalidUtf8,
                    availability,
                    safe_summary_json,
                    include_description: false,
                },
                child_stop,
            ))
        }
        CaptureOutcome::Fault {
            failure,
            raw_emitted,
            salvage_window,
            ..
        } => {
            terminal.recovery().protection = Some(ProtectionState::Refused {
                stage: failure.stage,
                reason: failure.reason,
            });
            let summary = exit_info.and_then(|(term, _)| {
                if ep.is_none()
                    && matches!(failure.reason, FailureReason::MalformedJson | FailureReason::SizeLimit)
                {
                    salvage_window.and_then(|saved| salvage_window_prefix(saved, term))
                } else {
                    None
                }
            });
            let (availability, safe_summary_json) = summary_fields(summary, raw_emitted);
            let (prefix, include_description) = if failure.reason == FailureReason::InvalidUtf8
                && let Some(at) = failure.offset
            {
                (format!("non-UTF-8 child output at byte offset {at}"), false)
            } else {
                ("capture refused".to_owned(), true)
            };
            Err(format_refusal_with_stop(
                &RefusalReceipt {
                    prefix,
                    child: child_state,
                    code,
                    include_status_in_parens,
                    stage: failure.stage,
                    reason: failure.reason,
                    availability,
                    safe_summary_json,
                    include_description,
                },
                child_stop,
            ))
        }
    }
}

fn capture_presentation_binding(
    ep: Option<&Endpoint>,
    raw: &str,
    termination: IpcTermination,
) -> PresentationBinding {
    let Some(endpoint) = ep else {
        return PresentationBinding::Offline;
    };
    if !endpoint.supports_capture_window() {
        return PresentationBinding::RefuseLiveDaemon;
    }
    let Some(socket) = endpoint.socket_path().map(std::path::Path::to_path_buf) else {
        return PresentationBinding::RefuseLiveDaemon;
    };
    match (
        std::env::var_os("BROXY_SESSION_ID"),
        std::env::var_os("BROXY_SESSION_FILE"),
    ) {
        (None, None) => PresentationBinding::DaemonUnscoped { socket },
        (Some(raw_id), None) => {
            let Ok(id_str) = raw_id.into_string() else {
                return PresentationBinding::RefuseLiveDaemon;
            };
            let Ok(session_id) = SessionId::parse(&id_str) else {
                return PresentationBinding::RefuseLiveDaemon;
            };
            PresentationBinding::DaemonScoped { socket, session_id }
        }
        (None, Some(_)) => {
            // File-backed session tokens may rotate on disk; never re-read BROXY_SESSION_FILE.
            // Use the already-open Endpoint directly, or fail closed if unrecoverable.
            match precompute_daemon_presentation_salvage(endpoint, raw, termination) {
                Some(summary) => PresentationBinding::PrecomputedDaemon(summary),
                None => PresentationBinding::RefuseLiveDaemon,
            }
        }
        (Some(_), Some(_)) => PresentationBinding::RefuseLiveDaemon,
    }
}

fn summary_fields(
    summary: Option<SafeSummary>,
    raw_emitted: Option<RawEmitted>,
) -> (OutputAvailability, Option<String>) {
    if let Some(saved) = summary {
        return (
            OutputAvailability::SafeTriagePrefix {
                lines: saved.prefix_lines,
            },
            Some(saved.triage_json),
        );
    }
    if let Some(raw) = raw_emitted
        && (raw.stdout_bytes > 0 || raw.stderr_bytes > 0)
    {
        return (
            OutputAvailability::PartialRawStream {
                stdout_bytes: raw.stdout_bytes,
                stderr_bytes: raw.stderr_bytes,
            },
            None,
        );
    }
    (OutputAvailability::RefusedNone, None)
}
