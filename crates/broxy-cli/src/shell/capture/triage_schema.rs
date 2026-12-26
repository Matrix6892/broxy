//! Parse-Don't-Validate closed-world schema and canonical re-emitter for `broxy.triage.v2`.
//!
//! Never forwards raw daemon JSON bytes to `stderr`. Every candidate summary is deserialized with
//! `#[serde(deny_unknown_fields)]`, verified against the caller's observed [`IpcTermination`],
//! bounded line counts, closed frame categories/codes, repo-relative paths, and excerpt privacy
//! invariants, then canonically re-serialized from typed Rust values.

use broxy_proxy::IpcTermination;
use broxy_vault::RefHandle;
use serde::{Deserialize, Serialize};

mod frames;
mod rules;

const MAX_SAFE_SUMMARY_BYTES: usize = 16 * 1024;
const MAX_FRAMES: usize = 32;
const TRIAGE_SCHEMA_V2: &str = "broxy.triage.v2";
const INCOMPLETE_REASON_MALFORMED_JSON: &str = "malformed_private_json";

/// Verified, closed-world triage evidence salvaged prior to a refusal or delivery loss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeSummary {
    pub triage_json: String,
    pub prefix_lines: Option<usize>,
}

impl SafeSummary {
    /// A window can retain a diagnostic from the tail after discarding
    /// the middle. Its absolute line count is not a retained prefix length.
    pub(super) fn into_window(self) -> Self {
        Self { prefix_lines: None, ..self }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FrameCategory {
    Signal,
    Rustc,
    Test,
    Os,
    Parse,
    Http,
    Unclassified,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTriageFrame {
    category: FrameCategory,
    code: String,
    file: Option<String>,
    line: Option<usize>,
    col: Option<usize>,
    excerpt: Option<String>,
    count: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTriageReport {
    schema: String,
    outcome: String,
    exit_code: Option<i32>,
    truncated: Option<bool>,
    partial: Option<bool>,
    omitted_lines: Option<usize>,
    incomplete_reason: Option<String>,
    log_ref: Option<String>,
    total_lines: usize,
    error_lines: usize,
    unique_frames: usize,
    unclassified_errors: usize,
    drill_needed: bool,
    frames: Vec<WireTriageFrame>,
}

#[derive(Serialize)]
struct ClosedTriageFrame {
    category: FrameCategory,
    code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    col: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    excerpt: Option<String>,
    count: usize,
}

#[derive(Serialize)]
struct ClosedTriageReport {
    schema: &'static str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    partial: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    omitted_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    incomplete_reason: Option<&'static str>,
    total_lines: usize,
    error_lines: usize,
    unique_frames: usize,
    unclassified_errors: usize,
    drill_needed: bool,
    frames: Vec<ClosedTriageFrame>,
}

/// Whether closed-world validation enforces a truncated refusal prefix or a delivery fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TriageProfile {
    RefusalPrefix,
    DeliveryFallback { truncated: bool },
}

/// Verification context supplied by the caller for closed-world triage acceptance.
#[derive(Clone, Copy, Debug)]
pub(super) struct TriageExpectation {
    pub(super) termination: IpcTermination,
    pub(super) max_lines: usize,
    pub(super) expected_omitted: Option<usize>,
    pub(super) scan_excerpts: bool,
    pub(super) profile: TriageProfile,
}

/// Parses, verifies against `expect`, and canonically re-serializes a `broxy.triage.v2` JSON line.
pub(super) fn parse_closed_triage(text: &str, expect: TriageExpectation) -> Option<SafeSummary> {
    if !is_bounded_single_line(text) {
        return None;
    }
    let wire: WireTriageReport = serde_json::from_str(text).ok()?;
    let report = verify_report(wire, expect)?;
    let rendered = serde_json::to_string(&report).ok()?;
    if !is_bounded_single_line(&rendered) {
        return None;
    }
    Some(SafeSummary {
        triage_json: rendered,
        prefix_lines: (expect.profile == TriageProfile::RefusalPrefix && report.partial.is_none())
            .then_some(report.total_lines),
    })
}

/// Validates a closed-world `broxy.triage.v2` summary for `stderr` delivery-loss fallback.
pub(in crate::shell) fn validate_delivery_triage(
    text: &str,
    termination: IpcTermination,
    truncated: bool,
    max_lines: usize,
    expected_omitted: usize,
    scan_excerpts: bool,
) -> Option<SafeSummary> {
    parse_closed_triage(
        text,
        TriageExpectation {
            termination,
            max_lines,
            expected_omitted: Some(expected_omitted),
            scan_excerpts,
            profile: TriageProfile::DeliveryFallback { truncated },
        },
    )
}

fn is_bounded_single_line(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_SAFE_SUMMARY_BYTES
        && !text.contains(['\n', '\r'])
        && !text.contains("{{ref:log_")
}

pub(in crate::shell) fn matches_observation(
    text: &str,
    termination: IpcTermination,
    omitted: usize,
    store_log: bool,
    outer_log_ref: Option<&RefHandle>,
    truncated: bool,
    max_lines: Option<usize>,
) -> bool {
    let Ok(wire) = serde_json::from_str::<WireTriageReport>(text) else {
        return false;
    };
    let (outcome, code) = expected_outcome(termination);
    let log_ref_ok = if store_log {
        outer_log_ref.is_none_or(|expected| wire.log_ref.as_deref() == Some(expected.as_str()))
    } else {
        wire.log_ref.is_none()
    };
    wire.schema == TRIAGE_SCHEMA_V2
        && wire.outcome == outcome
        && wire.exit_code == code
        && log_ref_ok
        && verify_omission_fields(&wire, Some(omitted)).is_some()
        && wire.truncated.unwrap_or(false) == truncated
        && frames::verified_frames(wire, max_lines, None).is_some()
}

fn expected_outcome(termination: IpcTermination) -> (&'static str, Option<i32>) {
    match termination {
        IpcTermination::Success | IpcTermination::ExitCode(0) => ("ok", Some(0)),
        IpcTermination::ExitCode(code) => ("exit_code", Some(code)),
        IpcTermination::Signal(sig) => ("signal", Some(sig)),
        IpcTermination::SpawnFailed => ("spawn_failed", None),
    }
}

fn verify_omission_fields(
    wire: &WireTriageReport,
    expected_omitted: Option<usize>,
) -> Option<usize> {
    let omitted = if wire.partial.is_none()
        && wire.omitted_lines.is_none()
        && wire.incomplete_reason.is_none()
    {
        0
    } else if wire.partial == Some(true)
        && wire.incomplete_reason.as_deref() == Some(INCOMPLETE_REASON_MALFORMED_JSON)
        && let Some(n) = wire.omitted_lines
        && n >= 1
        && n <= wire.total_lines
    {
        n
    } else {
        return None;
    };
    if expected_omitted.is_some_and(|exp| omitted != exp) {
        return None;
    }
    Some(omitted)
}

fn verify_report(
    wire: WireTriageReport,
    expect: TriageExpectation,
) -> Option<ClosedTriageReport> {
    let (outcome_kind, exit_code) = expected_outcome(expect.termination);
    let omitted = verify_omission_fields(&wire, expect.expected_omitted)?;
    let expect_trunc = match expect.profile {
        TriageProfile::RefusalPrefix => true,
        TriageProfile::DeliveryFallback { truncated } => truncated,
    };
    if wire.schema != TRIAGE_SCHEMA_V2
        || wire.outcome != outcome_kind
        || wire.exit_code != exit_code
        || wire.truncated != expect_trunc.then_some(true)
        || wire.log_ref.is_some()
        || wire.total_lines == 0
    {
        return None;
    }
    Some(ClosedTriageReport {
        schema: TRIAGE_SCHEMA_V2,
        outcome: outcome_kind,
        exit_code,
        truncated: expect_trunc.then_some(true),
        partial: (omitted > 0).then_some(true),
        omitted_lines: (omitted > 0).then_some(omitted),
        incomplete_reason: (omitted > 0).then_some(INCOMPLETE_REASON_MALFORMED_JSON),
        total_lines: wire.total_lines,
        error_lines: wire.error_lines,
        unique_frames: wire.unique_frames,
        unclassified_errors: wire.unclassified_errors,
        drill_needed: wire.drill_needed,
        frames: frames::verified_frames(wire, Some(expect.max_lines), Some(expect.scan_excerpts))?,
    })
}
