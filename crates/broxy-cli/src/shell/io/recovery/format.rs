//! Non-leaking formatting for delivery-loss and processing-refusal recovery receipts.

use super::{
    ChildStop, OutputAvailability, OutputError, OutputStream, ProtectionState, RecoveryContext,
    RefusalReceipt,
    guidance::{delivery_next_action, delivery_summary_next_action, refusal_next_action},
};

fn safe_summary_tag(truncated: bool) -> &'static str {
    if truncated {
        "triage_prefix"
    } else {
        "triage_fallback"
    }
}

pub(super) fn format_fault(ctx: &RecoveryContext, fault: &OutputError, stderr_ok: bool) -> String {
    let Some(child) = ctx.child else {
        return format!("broxy: {fault}\n");
    };
    let protection = ctx.protection.map_or("unknown", ProtectionState::as_str);
    let child_label = child.label();
    if !stderr_ok || matches!(fault, OutputError::Fault { stream: OutputStream::Stderr, .. }) {
        return format!(
            "broxy: {fault} (child={child_label}, protection={protection}, output=channel_unavailable)\n"
        );
    }
    if let Some(handle) = ctx.trusted_log_ref() {
        let ref_str = handle.as_str();
        return format!(
            "broxy: {fault} (child={child_label}, protection={protection}, output=write_fault, log_ref={ref_str}, next=do_not_rerun; use the same session and --socket if set; broxy log triage {ref_str})\n"
        );
    }
    if let Some(saved) = ctx.trusted_delivery_summary() {
        let tag = safe_summary_tag(saved.truncated);
        let next = delivery_summary_next_action(child, ctx.child_stop);
        return format!(
            "broxy: {fault} (child={child_label}, protection={protection}, output=write_fault, safe_summary={tag}, next={next})\nbroxy: safe_summary={}\n",
            saved.triage_json,
        );
    }
    let next = delivery_next_action(child, ctx.child_stop);
    format!(
        "broxy: {fault} (child={child_label}, protection={protection}, output=write_fault, next={next})\n"
    )
}

pub(super) fn format_reader_closed(ctx: &RecoveryContext, stream: OutputStream) -> Option<String> {
    let child = ctx.child?;
    let protection = ctx.protection.map_or("unknown", ProtectionState::as_str);
    let child_label = child.label();
    if let Some(handle) = ctx.trusted_log_ref() {
        let ref_str = handle.as_str();
        return Some(format!(
            "broxy: {stream} reader closed (child={child_label}, protection={protection}, output=reader_closed, log_ref={ref_str}, next=do_not_rerun; use the same session and --socket if set; broxy log triage {ref_str})\n"
        ));
    }
    if let Some(saved) = ctx.trusted_delivery_summary() {
        let tag = safe_summary_tag(saved.truncated);
        let next = delivery_summary_next_action(child, ctx.child_stop);
        return Some(format!(
            "broxy: {stream} reader closed (child={child_label}, protection={protection}, output=reader_closed, safe_summary={tag}, next={next})\nbroxy: safe_summary={}\n",
            saved.triage_json,
        ));
    }
    let next = delivery_next_action(child, ctx.child_stop);
    Some(format!(
        "broxy: {stream} reader closed (child={child_label}, protection={protection}, output=reader_closed, next={next})\n"
    ))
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
        OutputAvailability::PartialRawStream {
            stdout_bytes,
            stderr_bytes,
        } => match (stdout_bytes > 0, stderr_bytes > 0) {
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
        },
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
