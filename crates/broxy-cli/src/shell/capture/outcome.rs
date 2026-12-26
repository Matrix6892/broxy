//! Finalization of capture outcomes into either command [`super::Output`] or 3-axis refusal receipts.

use std::path::Path;

use broxy_proxy::IpcTermination;
use broxy_vault::Zeroizing;

use super::super::{
    endpoint::Endpoint,
    io::{
        ChildState, OutputAvailability, OutputStream, ProtectionState, RefusalReceipt, Terminal,
        format_refusal,
    },
};
use super::{
    CaptureOutcome, Output,
    drain::resolve_utf8_salvage,
    recovery::{SafeSummary, salvage_window_prefix},
};
use crate::domain::{
    args::OutputMode,
    efficiency::{FailureReason, Stage},
};

pub(super) fn finalize_outcome(
    outcome: CaptureOutcome,
    ep: Option<&Endpoint>,
    mode: OutputMode,
    child_state: ChildState,
    term: IpcTermination,
    code: u8,
    terminal: &mut dyn Terminal,
) -> Result<Output, String> {
    match outcome {
        CaptureOutcome::Complete(captured) => {
            if matches!(mode, OutputMode::Default | OutputMode::Triage)
                && !captured.truncated
                && captured.text.contains(['{', '['])
                && captured.text.contains('\n')
            {
                let rec = terminal.recovery();
                rec.raw_candidate = Some(Zeroizing::new(captured.text.clone()));
                rec.daemon_triage_socket = ep
                    .filter(|e| e.supports_capture_window())
                    .and_then(Endpoint::socket_path)
                    .map(Path::to_path_buf);
            }
            Ok(Output {
                text: captured.text,
                jumps: captured.jumps,
                termination: term,
                code,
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
            let summary = resolve_utf8_salvage(salvage, ep, term);
            let (availability, safe_summary_json) = summary_fields(summary, None);
            Err(format_refusal(&RefusalReceipt {
                prefix: format!("non-UTF-8 child output at byte offset {offset}"),
                child: child_state,
                code,
                include_status_in_parens: true,
                stage: Stage::InvalidUtf8,
                reason: FailureReason::InvalidUtf8,
                availability,
                safe_summary_json,
                include_description: false,
            }))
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
            let summary = salvage_window
                .and_then(|(window, omitted)| salvage_window_prefix(*window, omitted, term));
            let (availability, safe_summary_json) = summary_fields(summary, raw_emitted);
            let (prefix, include_description) = if failure.reason == FailureReason::InvalidUtf8
                && let Some(at) = failure.offset
            {
                (format!("non-UTF-8 child output at byte offset {at}"), false)
            } else {
                ("capture refused".to_owned(), true)
            };
            Err(format_refusal(&RefusalReceipt {
                prefix,
                child: child_state,
                code,
                include_status_in_parens: true,
                stage: failure.stage,
                reason: failure.reason,
                availability,
                safe_summary_json,
                include_description,
            }))
        }
    }
}

fn summary_fields(
    summary: Option<SafeSummary>,
    raw_emitted: Option<(OutputStream, u64)>,
) -> (OutputAvailability, Option<String>) {
    if let Some(saved) = summary {
        return (
            OutputAvailability::SafeTriagePrefix {
                lines: saved.prefix_lines,
            },
            Some(saved.triage_json),
        );
    }
    if let Some((stream, emitted_bytes)) = raw_emitted
        && emitted_bytes > 0
    {
        return (
            OutputAvailability::PartialRawStream {
                stream,
                emitted_bytes,
            },
            None,
        );
    }
    (OutputAvailability::RefusedNone, None)
}
