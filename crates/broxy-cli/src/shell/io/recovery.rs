//! Orthogonal three-axis command recovery state and non-leaking refusal/delivery receipts.
//!
//! Separates child execution outcome, protection status, and output channel availability so
//! callers never misread an output loss or protection refusal as a reason to repeat side effects.

use std::fmt;
mod guidance;
use guidance::{delivery_next_action, refusal_next_action};

use broxy_proxy::IpcTermination;
use broxy_vault::{RefHandle, Zeroizing};

use super::{OutputError, OutputStream};
use crate::{
    domain::{
        args::OutputMode,
        efficiency::{FailureReason, Stage},
    },
    shell::capture::recovery::PresentationBinding,
};

/// Observed child lifecycle outcome independent of output filtering, delivery,
/// or whether Broxy requested stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildState {
    ExitZero,
    ExitNonzero(u8),
    Signaled(i32),
    StillRunning,
    SpawnFailed,
}

impl ChildState {
    #[must_use]
    pub const fn from_termination(termination: IpcTermination, code: u8) -> Self {
        match termination {
            IpcTermination::Success => Self::ExitZero,
            IpcTermination::ExitCode(_) => Self::ExitNonzero(code),
            IpcTermination::Signal(sig) => Self::Signaled(sig),
            IpcTermination::SpawnFailed => Self::SpawnFailed,
        }
    }

    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::ExitZero => "exit_zero(0)".to_owned(),
            Self::ExitNonzero(code) => format!("exit_nonzero({code})"),
            Self::Signaled(sig) => format!("signal({sig})"),
            Self::StillRunning => "still_running".to_owned(),
            Self::SpawnFailed => "spawn_failed".to_owned(),
        }
    }
}

/// Whether Broxy issued an OS stop (`SIGKILL`) request for a still-running child.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChildStop {
    #[default]
    NotRequested,
    Requested,
    Failed,
}

impl ChildStop {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequested => "false",
            Self::Requested => "true",
            Self::Failed => "failed",
        }
    }
}

/// Outcome of Broxy privacy/redaction protection for the command output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionState {
    Passed,
    Partial { omitted_lines: usize },
    Refused { stage: Stage, reason: FailureReason },
}

impl ProtectionState {
    #[must_use]
    pub const fn from_omitted_lines(omitted_lines: usize) -> Self {
        if omitted_lines > 0 {
            Self::Partial { omitted_lines }
        } else {
            Self::Passed
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "ok",
            Self::Partial { .. } => "partial",
            Self::Refused { .. } => "refused",
        }
    }
}

/// Availability of command output across capture, salvage, and terminal delivery channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputAvailability {
    SafeTriagePrefix { lines: usize },
    PartialRawStream { stdout_bytes: u64, stderr_bytes: u64 },
    RefusedNone,
}

impl OutputAvailability {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SafeTriagePrefix { .. } => "partial_safe_summary",
            Self::PartialRawStream { .. } => "partial_stream",
            Self::RefusedNone => "refused_none",
        }
    }
}

/// Single-owner command recovery metadata attached to [`super::ShellIo`].
///
/// Any buffered raw candidate is wrapped in [`Zeroizing`] and must be taken and dropped before
/// command dispatch returns.
#[derive(Default)]
pub struct RecoveryContext {
    pub child: Option<ChildState>,
    pub child_stop: ChildStop,
    pub termination: Option<IpcTermination>,
    pub child_code: Option<u8>,
    pub protection: Option<ProtectionState>,
    log_ref: Option<RefHandle>,
    pub output_mode: Option<OutputMode>,
    pub has_live_daemon: bool,
    pub raw_candidate: Option<Zeroizing<String>>,
    pub daemon_triage_socket: Option<PresentationBinding>,
}

impl fmt::Debug for RecoveryContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryContext")
            .field("child", &self.child)
            .field("child_stop", &self.child_stop)
            .field("protection", &self.protection)
            .field("has_log_ref", &self.log_ref.is_some())
            .field("output_mode", &self.output_mode)
            .field("has_live_daemon", &self.has_live_daemon)
            .field("has_raw_candidate", &self.raw_candidate.is_some())
            .finish()
    }
}

impl RecoveryContext {
    /// Records execution-owned presentation state directly from the redaction/storage owner.
    /// Never scrapes stdout or depends on optional telemetry.
    pub fn record_presentation(&mut self, omitted_lines: usize, log_ref: Option<RefHandle>) {
        if matches!(self.protection, Some(ProtectionState::Refused { .. })) {
            self.log_ref = None;
            return;
        }
        self.log_ref = log_ref;
        self.protection = Some(match self.protection {
            Some(ProtectionState::Partial {
                omitted_lines: prev,
            }) => ProtectionState::from_omitted_lines(prev.saturating_add(omitted_lines)),
            Some(ProtectionState::Passed | ProtectionState::Refused { .. }) | None => {
                ProtectionState::from_omitted_lines(omitted_lines)
            }
        });
    }

    /// Marks protection as `Passed` when a guarded command succeeded without an earlier
    /// presentation transition (for example `--raw` streaming or spawn failure).
    pub fn finalize_ok_protection(&mut self) {
        if self.protection.is_none() {
            self.protection = Some(ProtectionState::Passed);
        }
    }

    /// Clears any recovery `log_ref` on refusal and ensures a run that already launched a child
    /// never defaults to `protection=ok` if a subsequent stderr fault occurs.
    pub fn finalize_err_protection(&mut self) {
        self.log_ref = None;
        if self.child.is_some() && self.protection.is_none() {
            self.protection = Some(ProtectionState::Refused {
                stage: Stage::Unknown,
                reason: FailureReason::Unknown,
            });
        }
    }

    fn trusted_log_ref(&self) -> Option<&RefHandle> {
        matches!(
            self.protection,
            Some(ProtectionState::Passed | ProtectionState::Partial { .. })
        )
        .then_some(self.log_ref.as_ref())
        .flatten()
    }

    #[must_use]
    pub fn format_fault(&self, fault: &OutputError, stderr_ok: bool) -> String {
        let Some(child) = self.child else {
            return format!("broxy: {fault}\n");
        };
        let protection = self.protection.map_or("unknown", ProtectionState::as_str);
        let child_label = child.label();
        if !stderr_ok || matches!(fault, OutputError::Fault { stream: OutputStream::Stderr, .. }) {
            return format!(
                "broxy: {fault} (child={child_label}, protection={protection}, output=channel_unavailable)\n"
            );
        }
        if let Some(handle) = self.trusted_log_ref() {
            let ref_str = handle.as_str();
            return format!(
                "broxy: {fault} (child={child_label}, protection={protection}, output=write_fault, log_ref={ref_str}, next=do_not_rerun; use the same session and --socket if set; broxy log triage {ref_str})\n"
            );
        }
        let next = delivery_next_action(child, self.child_stop);
        format!(
            "broxy: {fault} (child={child_label}, protection={protection}, output=write_fault, next={next})\n"
        )
    }

    #[must_use]
    pub fn format_reader_closed(&self, stream: OutputStream) -> Option<String> {
        let child = self.child?;
        let protection = self.protection.map_or("unknown", ProtectionState::as_str);
        let child_label = child.label();
        if let Some(handle) = self.trusted_log_ref() {
            let ref_str = handle.as_str();
            return Some(format!(
                "broxy: {stream} reader closed (child={child_label}, protection={protection}, output=reader_closed, log_ref={ref_str}, next=do_not_rerun; use the same session and --socket if set; broxy log triage {ref_str})\n"
            ));
        }
        let next = delivery_next_action(child, self.child_stop);
        Some(format!(
            "broxy: {stream} reader closed (child={child_label}, protection={protection}, output=reader_closed, next={next})\n"
        ))
    }
}

/// Parameters for rendering a fail-closed command refusal receipt (P5: owned fields only).
pub struct RefusalReceipt {
    pub prefix: String,
    pub child: ChildState,
    pub code: u8,
    pub include_status_in_parens: bool,
    pub stage: Stage,
    pub reason: FailureReason,
    pub availability: OutputAvailability,
    pub safe_summary_json: Option<String>,
    pub include_description: bool,
}

/// Renders a fail-closed, non-leaking 3-axis refusal receipt preserving all legacy machine fields.
#[must_use]
pub fn format_refusal(receipt: &RefusalReceipt) -> String {
    format_refusal_with_stop(receipt, ChildStop::NotRequested)
}

/// Renders a refusal receipt with observed child state separated from Broxy's stop request.
#[must_use]
pub fn format_refusal_with_stop(receipt: &RefusalReceipt, stop: ChildStop) -> String {
    let has_summary = receipt.safe_summary_json.is_some();
    let next = refusal_next_action(receipt.child, stop, receipt.reason, has_summary);
    let child_label = receipt.child.label();
    let output_label = receipt.availability.as_str();
    let status_part = if receipt.include_status_in_parens {
        format!(", child status {}", receipt.code)
    } else {
        String::new()
    };
    let extra = match receipt.availability {
        OutputAvailability::SafeTriagePrefix { lines } => {
            format!("safe_summary=triage_prefix, safe_prefix_lines={lines}")
        }
        OutputAvailability::PartialRawStream { stdout_bytes, stderr_bytes } => {
            match (stdout_bytes > 0, stderr_bytes > 0) {
                (true, false) => {
                    format!("stream=stdout, emitted_bytes={stdout_bytes}, safe_summary=none")
                }
                (false, true) => {
                    format!("stream=stderr, emitted_bytes={stderr_bytes}, safe_summary=none")
                }
                (true, true) => format!(
                    "stream=both, emitted_bytes={}, stdout_emitted_bytes={stdout_bytes}, stderr_emitted_bytes={stderr_bytes}, safe_summary=none",
                    stdout_bytes.saturating_add(stderr_bytes),
                ),
                (false, false) => "safe_summary=none".to_owned(),
            }
        }
        OutputAvailability::RefusedNone => "safe_summary=none".to_owned(),
    };
    let mut message = format!(
        "{} (child={child_label}{status_part}, stop_requested={}, protection=refused, output={output_label}, stage={}, reason={}, {extra}, next={next})",
        receipt.prefix,
        stop.as_str(),
        receipt.stage.as_str(),
        receipt.reason.as_str(),
    );
    if receipt.include_description {
        message.push_str(": ");
        message.push_str(receipt.reason.safe_description());
    }
    if let Some(json) = &receipt.safe_summary_json {
        message.push_str("\nbroxy: safe_summary=");
        message.push_str(json);
    }
    message
}

#[cfg(test)]
mod tests;
