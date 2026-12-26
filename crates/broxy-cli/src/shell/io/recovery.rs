//! Orthogonal three-axis command recovery state and non-leaking refusal/delivery receipts.
//!
//! Separates child execution outcome, protection status, and output channel availability so
//! callers never misread an output loss or protection refusal as a reason to repeat side effects.

use std::fmt;
use std::path::PathBuf;

use broxy_proxy::IpcTermination;
use broxy_vault::{RefHandle, RefKind, Zeroizing, iter_handles};

use super::{OutputError, OutputStream};
use crate::domain::{
    args::OutputMode,
    efficiency::{FailureReason, Stage},
};

/// Observed child lifecycle outcome independent of output filtering or terminal delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildState {
    ExitZero,
    ExitNonzero(u8),
    Signaled(i32),
    AbortedByBroxy(i32),
    SpawnFailed,
}

impl ChildState {
    #[must_use]
    pub const fn from_termination(
        termination: IpcTermination,
        code: u8,
        aborted_by_broxy: bool,
    ) -> Self {
        match termination {
            IpcTermination::Success => Self::ExitZero,
            IpcTermination::ExitCode(_) => Self::ExitNonzero(code),
            IpcTermination::Signal(sig) if aborted_by_broxy && sig == 9 => {
                Self::AbortedByBroxy(sig)
            }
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
            Self::AbortedByBroxy(sig) => format!("aborted_by_broxy(signal={sig})"),
            Self::SpawnFailed => "spawn_failed".to_owned(),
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
    PartialRawStream { stream: OutputStream, emitted_bytes: u64 },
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
    pub termination: Option<IpcTermination>,
    pub child_code: Option<u8>,
    pub protection: Option<ProtectionState>,
    pub log_ref: Option<RefHandle>,
    pub output_mode: Option<OutputMode>,
    pub has_live_daemon: bool,
    pub raw_candidate: Option<Zeroizing<String>>,
    pub daemon_triage_socket: Option<PathBuf>,
}

impl fmt::Debug for RecoveryContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryContext")
            .field("child", &self.child)
            .field("protection", &self.protection)
            .field("has_log_ref", &self.log_ref.is_some())
            .field("output_mode", &self.output_mode)
            .field("has_live_daemon", &self.has_live_daemon)
            .field("has_raw_candidate", &self.raw_candidate.is_some())
            .finish()
    }
}

impl RecoveryContext {
    #[must_use]
    pub const fn should_capture_log_ref(&self) -> bool {
        self.child.is_some()
            && self.has_live_daemon
            && self.log_ref.is_none()
            && matches!(self.output_mode, Some(OutputMode::Default | OutputMode::Triage))
    }

    pub fn capture_log_ref_str(&mut self, text: &str) {
        if !self.should_capture_log_ref() {
            return;
        }
        let end = text.floor_char_boundary(text.len().min(1024));
        if let Some(prefix) = text.get(..end)
            && let Some(handle) = extract_log_ref(prefix)
        {
            self.log_ref = Some(handle);
        }
    }

    #[must_use]
    pub fn format_fault(&self, fault: &OutputError, stderr_ok: bool) -> String {
        let Some(child) = self.child else {
            return format!("broxy: {fault}\n");
        };
        let protection = self.protection.unwrap_or(ProtectionState::Passed).as_str();
        let child_label = child.label();
        if !stderr_ok || matches!(fault, OutputError::Fault { stream: OutputStream::Stderr, .. }) {
            return format!(
                "broxy: {fault} (child={child_label}, protection={protection}, output=channel_unavailable)\n"
            );
        }
        if let Some(handle) = &self.log_ref {
            let ref_str = handle.as_str();
            return format!(
                "broxy: {fault} (child={child_label}, protection={protection}, output=write_fault, log_ref={ref_str}, next=do_not_rerun; broxy log triage {ref_str})\n"
            );
        }
        let next = delivery_next_action(child);
        format!(
            "broxy: {fault} (child={child_label}, protection={protection}, output=write_fault, next={next})\n"
        )
    }

    #[must_use]
    pub fn format_reader_closed(&self, stream: OutputStream) -> Option<String> {
        let child = self.child?;
        let protection = self.protection.unwrap_or(ProtectionState::Passed).as_str();
        let child_label = child.label();
        if let Some(handle) = &self.log_ref {
            let ref_str = handle.as_str();
            return Some(format!(
                "broxy: {stream} reader closed (child={child_label}, protection={protection}, output=reader_closed, log_ref={ref_str}, next=do_not_rerun; broxy log triage {ref_str})\n"
            ));
        }
        let next = delivery_next_action(child);
        Some(format!(
            "broxy: {stream} reader closed (child={child_label}, protection={protection}, output=reader_closed, next={next})\n"
        ))
    }
}

/// Extracts the first validated `RefKind::Log` handle from a bounded text slice.
#[must_use]
pub fn extract_log_ref(text: &str) -> Option<RefHandle> {
    iter_handles(text)
        .find(|span| span.handle.kind() == RefKind::Log)
        .map(|span| span.handle)
}

#[must_use]
const fn delivery_next_action(child: ChildState) -> &'static str {
    match child {
        ChildState::ExitZero => "do_not_rerun; verify_local_state",
        ChildState::ExitNonzero(_) | ChildState::Signaled(_) => "verify_local_state",
        ChildState::AbortedByBroxy(_) => "child_aborted_mid_stream; verify_partial_local_state",
        ChildState::SpawnFailed => "fix_command_and_retry",
    }
}

/// Safe, closed-vocabulary guidance for capture/presentation refusals without repeating effects.
#[must_use]
pub const fn refusal_next_action(
    child: ChildState,
    reason: FailureReason,
    has_summary: bool,
) -> &'static str {
    match child {
        ChildState::SpawnFailed => "fix_command_and_retry",
        ChildState::AbortedByBroxy(_) => {
            "child_aborted_mid_stream; verify_partial_local_state_before_any_retry"
        }
        ChildState::ExitNonzero(_) | ChildState::Signaled(_) => {
            if has_summary {
                "verify_partial_local_state_and_inspect_safe_summary"
            } else {
                "verify_local_state_before_retry"
            }
        }
        ChildState::ExitZero => match reason {
            FailureReason::InvalidUtf8 if has_summary => {
                "do_not_rerun_side_effects; inspect_safe_summary_or_verify_local_state"
            }
            FailureReason::InvalidUtf8 => {
                "do_not_rerun_side_effects; inspect_artifact_with_broxy_diff_or_verify_file"
            }
            FailureReason::MalformedJson if has_summary => {
                "do_not_rerun_side_effects; inspect_safe_summary_or_validate_file_with_broxy_validate_json"
            }
            FailureReason::MalformedJson => {
                "do_not_rerun_side_effects; verify_local_state_or_read_section_with_broxy_validate_json"
            }
            FailureReason::SizeLimit => {
                "do_not_rerun_side_effects; inspect_large_artifact_in_bounded_slices_or_broxy_scan_project"
            }
            FailureReason::LogCapacity => {
                "do_not_rerun_side_effects; verify_local_state_and_free_session_logs_before_new_capture"
            }
            FailureReason::IpcError | FailureReason::UnsupportedDaemon => {
                "do_not_rerun_side_effects; verify_local_state_and_check_broxy_doctor"
            }
            FailureReason::RedactionError
            | FailureReason::CaptureError
            | FailureReason::DeliveryReaderClosed
            | FailureReason::DeliveryWriteFault
            | FailureReason::PolicyBlocked
            | FailureReason::SpawnFailed
            | FailureReason::Unknown => "do_not_rerun_side_effects; verify_local_state",
        },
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
    let has_summary = receipt.safe_summary_json.is_some();
    let next = refusal_next_action(receipt.child, receipt.reason, has_summary);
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
        OutputAvailability::PartialRawStream {
            stream,
            emitted_bytes,
        } => {
            format!(
                "stream={stream}, emitted_bytes={emitted_bytes}, safe_summary=none"
            )
        }
        OutputAvailability::RefusedNone => "safe_summary=none".to_owned(),
    };
    let mut message = format!(
        "{} (child={child_label}{status_part}, protection=refused, output={output_label}, stage={}, reason={}, {extra}, next={next})",
        receipt.prefix,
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
