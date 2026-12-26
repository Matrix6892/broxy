//! Parse-Don't-Validate closed-world schema and canonical re-emitter for `broxy.triage.v2`.
//!
//! Never forwards raw daemon JSON bytes to `stderr`. Every candidate summary is deserialized with
//! `#[serde(deny_unknown_fields)]`, verified against the caller's observed [`IpcTermination`],
//! bounded line counts, closed frame categories/codes, repo-relative paths, and excerpt privacy
//! invariants, then canonically re-serialized from typed Rust values.

use std::collections::BTreeSet;

use broxy_proxy::IpcTermination;
use broxy_vault::RefHandle;
use serde::{Deserialize, Serialize};

mod rules;
use rules::{is_safe_repo_path, is_valid_code, is_valid_excerpt};

const MAX_SAFE_SUMMARY_BYTES: usize = 16 * 1024;
const MAX_FRAMES: usize = 32;
const TRIAGE_SCHEMA_V2: &str = "broxy.triage.v2";
const INCOMPLETE_REASON_MALFORMED_JSON: &str = "malformed_private_json";

/// Verified, closed-world triage evidence salvaged prior to a refusal or delivery loss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeSummary {
    pub triage_json: String,
    pub prefix_lines: usize,
    pub truncated: bool,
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
        prefix_lines: report.total_lines,
        truncated: report.truncated == Some(true),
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

fn verify_counts(wire: &WireTriageReport, max_lines: usize) -> bool {
    if wire.total_lines == 0
        || wire.total_lines > max_lines
        || wire.error_lines > wire.total_lines
        || wire.unclassified_errors > wire.error_lines
        || wire.frames.len() > MAX_FRAMES
    {
        return false;
    }
    let frame_count_ok = if wire.frames.len() < MAX_FRAMES {
        wire.unique_frames == wire.frames.len()
    } else {
        wire.unique_frames >= MAX_FRAMES
    };
    let zero_frame_ok = wire.unique_frames > 0 || wire.unclassified_errors == wire.error_lines;
    let zero_error_ok = wire.error_lines > 0
        || (wire.unique_frames == 0 && wire.unclassified_errors == 0 && wire.frames.is_empty());
    frame_count_ok && zero_frame_ok && zero_error_ok
}

fn verify_report(
    wire: WireTriageReport,
    expect: TriageExpectation,
) -> Option<ClosedTriageReport> {
    let (outcome_kind, exit_code) = expected_outcome(expect.termination);
    let omitted = verify_omission_fields(&wire, expect.expected_omitted)?;
    let failure_needs_drill = !matches!(
        expect.termination,
        IpcTermination::Success | IpcTermination::ExitCode(0)
    ) && wire.unique_frames == 0;
    let frames_capped = wire.unique_frames > MAX_FRAMES;
    let (expect_trunc, trunc_ok, base_drill_ok) = match expect.profile {
        TriageProfile::RefusalPrefix => (true, wire.truncated == Some(true), wire.drill_needed),
        TriageProfile::DeliveryFallback { truncated } => (
            truncated,
            wire.truncated == truncated.then_some(true),
            !(truncated || omitted > 0 || failure_needs_drill || frames_capped)
                || wire.drill_needed,
        ),
    };
    if wire.schema != TRIAGE_SCHEMA_V2
        || wire.outcome != outcome_kind
        || wire.exit_code != exit_code
        || !trunc_ok
        || !base_drill_ok
        || wire.log_ref.is_some()
        || !verify_counts(&wire, expect.max_lines)
    {
        return None;
    }
    let (frames, unclassified_count) =
        verify_frames(wire.frames, wire.error_lines, expect.scan_excerpts)?;
    if unclassified_count > wire.unclassified_errors
        || (unclassified_count < wire.unclassified_errors && !wire.drill_needed)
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
        frames,
    })
}

fn verify_frames(
    wire_frames: Vec<WireTriageFrame>,
    error_lines: usize,
    scan_excerpts: bool,
) -> Option<(Vec<ClosedTriageFrame>, usize)> {
    let mut seen = BTreeSet::new();
    let mut closed = Vec::with_capacity(wire_frames.len());
    let mut unclassified_count = 0usize;
    for frame in wire_frames {
        if frame.count == 0
            || frame.count > error_lines
            || !is_valid_code(frame.category, &frame.code)
            || frame.line == Some(0)
            || frame.col == Some(0)
            || (frame.col.is_some() && frame.line.is_none())
            || frame.file.as_deref().is_some_and(|p| !is_safe_repo_path(p))
            || !is_valid_excerpt(frame.category, frame.excerpt.as_deref(), scan_excerpts)
        {
            return None;
        }
        if frame.category == FrameCategory::Unclassified {
            unclassified_count = unclassified_count.checked_add(frame.count)?;
        }
        let dedup_key = (
            frame.category,
            frame.code.clone(),
            frame.file.clone(),
            frame.line,
            frame.col,
            frame.excerpt.clone(),
        );
        if !seen.insert(dedup_key) {
            return None;
        }
        closed.push(ClosedTriageFrame {
            category: frame.category,
            code: frame.code,
            file: frame.file,
            line: frame.line,
            col: frame.col,
            excerpt: frame.excerpt,
            count: frame.count,
        });
    }
    Some((closed, unclassified_count))
}
