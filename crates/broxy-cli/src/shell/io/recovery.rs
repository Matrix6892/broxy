//! Orthogonal three-axis command recovery state and non-leaking refusal/delivery receipts.
//!
//! Separates child execution outcome, protection status, and output channel availability so
//! callers never misread an output loss or protection refusal as a reason to repeat side effects.

use std::fmt;

mod format;
mod guidance;
pub use format::{format_refusal, format_refusal_with_stop};

use broxy_proxy::IpcTermination;
use broxy_vault::{RefHandle, Zeroizing};

use super::{OutputError, OutputStream};
use crate::{
    domain::{
        args::OutputMode,
        efficiency::{
            Child, Delivery, FailureReason, RecoveryArtifact, RecoveryObservation, RecoveryWrite,
            Stage, classify_recovery_observation,
        },
    },
    shell::capture::recovery::{PresentationBinding, SafeSummary},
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

    #[must_use]
    pub const fn artifact(self) -> RecoveryArtifact {
        match self {
            Self::SafeTriagePrefix { .. } => RecoveryArtifact::SafeSummary,
            Self::PartialRawStream { .. } => RecoveryArtifact::PartialStream,
            Self::RefusedNone => RecoveryArtifact::None,
        }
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
    delivery_summary: Option<SafeSummary>,
    precomputed_refusal_summary: Option<SafeSummary>,
    prepared_artifact: RecoveryArtifact,
    refusal_receipt_emitted: bool,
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
            .field("has_delivery_summary", &self.delivery_summary.is_some())
            .field("prepared_artifact", &self.prepared_artifact)
            .field("refusal_receipt_emitted", &self.refusal_receipt_emitted)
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
        if log_ref.is_some() {
            self.delivery_summary = None;
            self.prepared_artifact = RecoveryArtifact::LogRef;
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

    /// Attaches a verified closed-world delivery fallback summary when `stdout` delivery
    /// failed and no trusted daemon `log_ref` exists.
    pub fn record_delivery_summary(&mut self, summary: SafeSummary) {
        if matches!(self.protection, Some(ProtectionState::Refused { .. }))
            || self.log_ref.is_some()
        {
            return;
        }
        self.delivery_summary = Some(summary);
        self.prepared_artifact = RecoveryArtifact::SafeSummary;
    }

    /// Stores a verified precomputed refusal summary (e.g. live daemon `LogCapacity` salvage).
    pub fn record_precomputed_refusal_summary(&mut self, summary: SafeSummary) {
        self.precomputed_refusal_summary = Some(summary);
    }

    /// Consumes any precomputed refusal summary for receipt rendering.
    pub fn take_precomputed_refusal_summary(&mut self) -> Option<SafeSummary> {
        self.precomputed_refusal_summary.take()
    }

    /// Records a fail-closed processing/protection refusal together with its typed availability.
    pub fn record_refusal(
        &mut self,
        stage: Stage,
        reason: FailureReason,
        availability: OutputAvailability,
    ) {
        self.protection = Some(ProtectionState::Refused { stage, reason });
        self.log_ref = None;
        self.delivery_summary = None;
        self.prepared_artifact = availability.artifact();
        self.refusal_receipt_emitted = true;
    }

    /// Marks protection as `Passed` when a guarded command succeeded without an earlier
    /// presentation transition (for example `--raw` streaming or spawn failure).
    pub fn finalize_ok_protection(&mut self) {
        if self.protection.is_none() {
            self.protection = Some(ProtectionState::Passed);
        }
    }

    /// Clears any recovery `log_ref` or delivery summary on refusal and ensures a run that
    /// already launched a child never defaults to `protection=ok` if a subsequent stderr fault occurs.
    pub fn finalize_err_protection(&mut self) {
        self.log_ref = None;
        self.delivery_summary = None;
        self.precomputed_refusal_summary = None;
        if let Some(child) = self.child {
            if child != ChildState::SpawnFailed {
                self.refusal_receipt_emitted = true;
            }
            if self.protection.is_none() {
                self.protection = Some(ProtectionState::Refused {
                    stage: Stage::Unknown,
                    reason: FailureReason::Unknown,
                });
                self.prepared_artifact = RecoveryArtifact::None;
            }
        }
    }

    #[must_use]
    pub const fn has_refusal_receipt(&self) -> bool {
        self.refusal_receipt_emitted
    }

    pub(super) fn trusted_log_ref(&self) -> Option<&RefHandle> {
        matches!(
            self.protection,
            Some(ProtectionState::Passed | ProtectionState::Partial { .. })
        )
        .then_some(self.log_ref.as_ref())
        .flatten()
    }

    pub(super) fn trusted_delivery_summary(&self) -> Option<&SafeSummary> {
        matches!(
            self.protection,
            Some(ProtectionState::Passed | ProtectionState::Partial { .. })
        )
        .then_some(self.delivery_summary.as_ref())
        .flatten()
    }

    #[must_use]
    pub fn prepared_artifact(&self) -> RecoveryArtifact {
        if self.trusted_log_ref().is_some() {
            RecoveryArtifact::LogRef
        } else if self.trusted_delivery_summary().is_some() {
            RecoveryArtifact::SafeSummary
        } else {
            self.prepared_artifact
        }
    }

    /// Classifies the final post-attempt recovery observation for telemetry after `ShellIo::finish`.
    #[must_use]
    pub fn classify_observation(
        &self,
        child: Child,
        stage: Stage,
        delivery: Delivery,
        write: RecoveryWrite,
    ) -> RecoveryObservation {
        classify_recovery_observation(child, stage, delivery, self.prepared_artifact(), write)
    }

    #[must_use]
    pub fn format_fault(&self, fault: &OutputError, stderr_ok: bool) -> String {
        format::format_fault(self, fault, stderr_ok)
    }

    #[must_use]
    pub fn format_reader_closed(&self, stream: OutputStream) -> Option<String> {
        format::format_reader_closed(self, stream)
    }
}

#[cfg(test)]
mod tests;
