//! Next actions depend on the child's observed status and available evidence.
use super::{ChildState, ChildStop, FailureReason};

#[must_use]
pub(super) const fn delivery_next_action(child: ChildState, stop: ChildStop) -> &'static str {
    match (child, stop) {
        (ChildState::SpawnFailed, ChildStop::NotRequested | ChildStop::Requested | ChildStop::Failed) => "fix_command_and_retry",
        (ChildState::StillRunning, ChildStop::Failed) => "child_stop_failed_still_running; verify_partial_local_state",
        (ChildState::StillRunning, ChildStop::NotRequested | ChildStop::Requested) => "child_stop_requested_still_running; verify_partial_local_state",
        (ChildState::ExitZero | ChildState::ExitNonzero(_) | ChildState::Signaled(_), ChildStop::Requested) => "child_stop_requested; verify_partial_local_state",
        (ChildState::ExitZero, ChildStop::NotRequested | ChildStop::Failed) => "do_not_rerun; verify_local_state",
        (ChildState::ExitNonzero(_) | ChildState::Signaled(_), ChildStop::NotRequested | ChildStop::Failed) => "verify_local_state",
    }
}

#[must_use]
pub(super) const fn delivery_summary_next_action(child: ChildState, stop: ChildStop) -> &'static str {
    match (child, stop) {
        (ChildState::SpawnFailed, ChildStop::NotRequested | ChildStop::Requested | ChildStop::Failed) => "fix_command_and_retry",
        (ChildState::StillRunning, ChildStop::Failed) => "child_stop_failed_still_running; inspect_safe_summary_and_verify_partial_local_state",
        (ChildState::StillRunning, ChildStop::NotRequested | ChildStop::Requested) => "child_stop_requested_still_running; inspect_safe_summary_and_verify_partial_local_state",
        (ChildState::ExitZero | ChildState::ExitNonzero(_) | ChildState::Signaled(_), ChildStop::Requested) => "child_stop_requested; inspect_safe_summary_and_verify_partial_local_state",
        (ChildState::ExitZero, ChildStop::NotRequested | ChildStop::Failed) => "do_not_rerun; inspect_safe_summary_and_verify_local_state",
        (ChildState::ExitNonzero(_) | ChildState::Signaled(_), ChildStop::NotRequested | ChildStop::Failed) => "verify_local_state_and_inspect_safe_summary",
    }
}

/// Safe, closed-vocabulary guidance for capture/presentation refusals without repeating effects.
#[must_use]
pub(super) const fn refusal_next_action(
    child: ChildState,
    stop: ChildStop,
    reason: FailureReason,
    has_summary: bool,
) -> &'static str {
    match (child, stop) {
        (ChildState::SpawnFailed, ChildStop::NotRequested | ChildStop::Requested | ChildStop::Failed) => "fix_command_and_retry",
        (ChildState::StillRunning, ChildStop::Failed) => "child_stop_failed_still_running; verify_partial_local_state_before_any_retry",
        (ChildState::StillRunning, ChildStop::NotRequested | ChildStop::Requested) => "child_stop_requested_still_running; verify_partial_local_state_before_any_retry",
        (ChildState::ExitZero | ChildState::ExitNonzero(_) | ChildState::Signaled(_), ChildStop::Requested) => if has_summary {
            "child_stop_requested; inspect_safe_summary_and_verify_partial_local_state"
        } else {
            "child_stop_requested; verify_partial_local_state_before_any_retry"
        },
        (ChildState::ExitNonzero(_) | ChildState::Signaled(_), ChildStop::NotRequested | ChildStop::Failed) => if has_summary {
            "verify_partial_local_state_and_inspect_safe_summary"
        } else {
            "verify_local_state_before_retry"
        },
        (ChildState::ExitZero, ChildStop::NotRequested | ChildStop::Failed) => match reason {
            FailureReason::InvalidUtf8 if has_summary => "do_not_rerun_side_effects; inspect_safe_summary_or_verify_local_state",
            FailureReason::InvalidUtf8 => "do_not_rerun_side_effects; inspect_artifact_with_broxy_diff_or_verify_file",
            FailureReason::MalformedJson if has_summary => "do_not_rerun_side_effects; inspect_safe_summary_or_validate_file_with_broxy_validate_json",
            FailureReason::MalformedJson => "do_not_rerun_side_effects; verify_local_state_or_read_section_with_broxy_validate_json",
            FailureReason::SizeLimit => "do_not_rerun_side_effects; inspect_large_artifact_in_bounded_slices_or_broxy_scan_project",
            FailureReason::LogCapacity if has_summary => "do_not_rerun_side_effects; inspect_safe_summary_and_free_session_logs_before_new_capture",
            FailureReason::LogCapacity => "do_not_rerun_side_effects; verify_local_state_and_free_session_logs_before_new_capture",
            FailureReason::IpcError | FailureReason::UnsupportedDaemon => "do_not_rerun_side_effects; verify_local_state_and_check_broxy_doctor",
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
