//! Serializable triage report schema, frame ordering, and fail-closed `drill_needed` rendering.

use std::collections::BTreeMap;

use super::super::command::{ExitOutcome, Extent};
use super::MAX_FRAMES;
use super::extract::ScrubbedExcerpt;

#[derive(PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub(super) struct FrameKey {
    pub category: &'static str,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<ScrubbedExcerpt>,
}

pub(super) struct FrameStats {
    pub count: usize,
    pub first_seen: usize,
}

pub(super) type FrameMap = BTreeMap<FrameKey, FrameStats>;

#[derive(serde::Serialize)]
struct Frame {
    #[serde(flatten)]
    key: FrameKey,
    count: usize,
}

#[derive(serde::Serialize)]
struct Report {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    log_ref: Option<String>,
    total_lines: usize,
    error_lines: usize,
    unique_frames: usize,
    unclassified_errors: usize,
    drill_needed: bool,
    frames: Vec<Frame>,
}

pub(super) struct Findings {
    pub frames: FrameMap,
    pub total_lines: usize,
    pub has_gaps: bool,
    pub error_lines: usize,
    pub unclassified_errors: usize,
    pub incomplete: bool,
}

pub(super) fn record_frame(frames: &mut FrameMap, key: FrameKey) {
    let order = frames.len();
    frames
        .entry(key)
        .and_modify(|s| s.count += 1)
        .or_insert(FrameStats {
            count: 1,
            first_seen: order,
        });
}

fn category_rank(category: &str) -> u8 {
    match category {
        "signal" => 0,
        "rustc" | "test" => 1,
        "os" => 2,
        "parse" => 3,
        "http" => 4,
        _ => 5,
    }
}

impl Findings {
    pub(super) fn json(
        self,
        outcome: Option<ExitOutcome>,
        log_ref: Option<&str>,
        extent: Extent,
        omitted: usize,
    ) -> String {
        let Self {
            frames,
            total_lines,
            has_gaps,
            error_lines,
            unclassified_errors,
            incomplete,
        } = self;
        let (outcome_kind, exit_code) = match outcome {
            None => ("unknown", None),
            Some(ExitOutcome::Success | ExitOutcome::ExitCode(0)) => ("ok", Some(0)),
            Some(ExitOutcome::ExitCode(code)) => ("exit_code", Some(code)),
            Some(ExitOutcome::Signal(sig)) => ("signal", Some(sig)),
            Some(ExitOutcome::SpawnFailed) => ("spawn_failed", None),
        };
        let failure = outcome.and_then(ExitOutcome::failure);
        let is_truncated = extent != Extent::Complete || has_gaps;
        let unique_frames = frames.len();
        let drill_needed = is_truncated
            || omitted > 0
            || outcome.is_none()
            || incomplete
            || (failure.is_some() && unique_frames == 0);
        let mut ranked: Vec<(FrameKey, FrameStats)> = frames.into_iter().collect();
        ranked.sort_by(|(ka, sa), (kb, sb)| {
            (category_rank(ka.category), sa.first_seen, ka)
                .cmp(&(category_rank(kb.category), sb.first_seen, kb))
        });
        let report = Report {
            schema: "broxy.triage.v2",
            outcome: outcome_kind,
            exit_code,
            truncated: is_truncated.then_some(true),
            partial: (omitted > 0).then_some(true),
            omitted_lines: (omitted > 0).then_some(omitted),
            incomplete_reason: (omitted > 0).then_some("malformed_private_json"),
            log_ref: log_ref.filter(|h| !h.is_empty()).map(str::to_owned),
            total_lines,
            error_lines,
            unique_frames,
            unclassified_errors,
            drill_needed,
            frames: ranked
                .into_iter()
                .take(MAX_FRAMES)
                .map(|(key, s)| Frame {
                    key,
                    count: s.count,
                })
                .collect(),
        };
        serde_json::to_string(&report).unwrap_or_else(|_| r#"{"drill_needed":true}"#.to_owned())
    }
}
