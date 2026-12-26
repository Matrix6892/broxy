//! Causal transcript segments, validated repo coordinates, scrubbed excerpts, and fail-closed
//! triage report serialization.

use std::collections::BTreeMap;

use super::super::command::{ExitOutcome, Extent, ReportMode};
use super::super::window::LineMap;
use super::MAX_FRAMES;
use super::scrub::scrub_prose;

/// Type-level privacy & length guard: every triage excerpt must pass through `scrub_prose` (P3).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(transparent)]
pub(super) struct ScrubbedExcerpt(String);

impl ScrubbedExcerpt {
    pub(super) fn from_raw(raw: &str, incomplete: &mut bool) -> Option<Self> {
        let (scrubbed, clipped) = scrub_prose(raw, ReportMode::Triage);
        *incomplete |= clipped;
        (!scrubbed.is_empty()).then_some(Self(scrubbed))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Byte span and 1-based source line number for one line inside a causal segment (P5: owned).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LineSpan {
    pub start: usize,
    pub end: usize,
    pub source_line: usize,
}

impl LineSpan {
    pub(super) fn text(self, buf: &str) -> &str {
        buf.get(self.start..self.end).unwrap_or("")
    }
}

/// Exclusive index range into `Vec<LineSpan>` covering one same-stream, gap-free causal segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SegmentRange {
    pub start: usize,
    pub end: usize,
}

/// Validated repo-relative source coordinate (P3: non-optional file and positive line).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RepoLoc {
    file: String,
    line: usize,
    col: Option<usize>,
}

impl RepoLoc {
    pub(super) fn new(raw_path: &str, line: usize, col: Option<usize>) -> Option<Self> {
        let (file, col) = (safe_repo_path(raw_path)?, col.filter(|&c| c > 0));
        (line > 0).then_some(Self { file, line, col })
    }
    pub(super) fn into_source_loc(self) -> SourceLoc {
        SourceLoc { file: Some(self.file), line: Some(self.line), col: self.col }
    }
}

/// Optional source coordinate attached to a triage frame.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct SourceLoc {
    pub file: Option<String>,
    pub line: Option<usize>,
    pub col: Option<usize>,
}

impl SourceLoc {
    pub(super) const fn has_repo_file(&self) -> bool { self.file.is_some() }
    pub(super) fn file_only(raw_path: &str) -> Option<Self> {
        Some(Self { file: Some(safe_repo_path(raw_path)?), line: None, col: None })
    }
    /// Preserves an existing repo-anchored coordinate; otherwise upgrades to a repo-anchored fallback.
    pub(super) fn or_prefer_repo(self, fallback: Option<Self>) -> Self {
        if self.has_repo_file() { return self; }
        match fallback {
            Some(other) if other.has_repo_file() => other,
            Some(other) if self.line.is_none() => other,
            Some(_) | None => self,
        }
    }
}

/// Partitions a transcript into disjoint causal segments cut at every `stdout`/`stderr` seam
/// and every `LineMap` capture gap so no parser can ever step across a stream or gap boundary.
pub(super) fn split_segments(
    cleaned: &str,
    map: &LineMap,
    stderr_start: usize,
) -> (Vec<LineSpan>, Vec<SegmentRange>) {
    let (mut spans, mut segments): (Vec<LineSpan>, Vec<SegmentRange>) = (Vec::new(), Vec::new());
    let (mut byte_offset, mut row_idx, mut active_stderr) = (0usize, 0usize, false);
    let mut prev_source: Option<usize> = None;

    for raw in cleaned.split_inclusive('\n') {
        let trimmed = raw.strip_suffix('\n').unwrap_or(raw);
        let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
        let in_stderr = byte_offset >= stderr_start;
        let source_line = map.source(row_idx + 1);
        let continuous = prev_source.is_some_and(|p| p.checked_add(1) == Some(source_line));
        if segments.is_empty() || in_stderr != active_stderr || !continuous {
            segments.push(SegmentRange { start: row_idx, end: row_idx + 1 });
            active_stderr = in_stderr;
        } else if let Some(last) = segments.last_mut() {
            last.end = row_idx + 1;
        }
        spans.push(LineSpan { start: byte_offset, end: byte_offset + trimmed.len(), source_line });
        prev_source = Some(source_line);
        byte_offset += raw.len();
        row_idx += 1;
    }
    (spans, segments)
}

/// Extracts a repo-anchored `path:line[:col]` or `File "<repo>", line N` coordinate.
/// Rejects non-repo paths and `HH:MM:SS` timestamps so they never shadow real coordinates.
pub(super) fn extract_repo_location(line: &str) -> Option<RepoLoc> {
    for token in line.split_whitespace() {
        let clean = token
            .trim_matches(|c: char| matches!(c, '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ';'))
            .trim_end_matches([':', '.']);
        let parts: Vec<&str> = clean.split(':').collect();
        if let Some((last, head)) = parts.split_last()
            && !head.is_empty()
            && let Ok(n) = last.parse::<usize>()
            && n > 0
        {
            if let Some((prev, prefix)) = head.split_last()
                && !prefix.is_empty()
                && let Ok(p) = prev.parse::<usize>()
                && p > 0
                && let Some(loc) = RepoLoc::new(&prefix.join(":"), p, Some(n))
            {
                return Some(loc);
            }
            if let Some(loc) = RepoLoc::new(&head.join(":"), n, None) {
                return Some(loc);
            }
        }
    }
    let (file, line_no, col_no) = parse_labeled_location(line);
    RepoLoc::new(&file?, line_no?, col_no)
}

/// Extracts a coordinate from `line`, strictly preferring repo-anchored paths over bare `line N`.
pub(super) fn extract_location(line: &str) -> Option<SourceLoc> {
    if let Some(repo) = extract_repo_location(line) {
        return Some(repo.into_source_loc());
    }
    let (file, line_no, col_no) = parse_labeled_location(line);
    line_no.map(|n| SourceLoc { file, line: Some(n), col: col_no })
}

fn parse_labeled_location(line: &str) -> (Option<String>, Option<usize>, Option<usize>) {
    let words: Vec<&str> = line.split_whitespace().collect();
    let (mut file, mut line_no, mut col_no) = (None, None, None);
    for pair in words.windows(2) {
        if let [label, raw_val] = pair {
            if label.eq_ignore_ascii_case("file") {
                file = safe_repo_path(raw_val.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';')));
            }
            let num = raw_val.trim_end_matches([',', ':', '.', ')']);
            if label.eq_ignore_ascii_case("line") && let Ok(n) = num.parse::<usize>() && n > 0 {
                line_no = Some(n);
            } else if (label.eq_ignore_ascii_case("column") || label.eq_ignore_ascii_case("col"))
                && let Ok(n) = num.parse::<usize>()
                && n > 0
            {
                col_no = Some(n);
            }
        }
    }
    (file, line_no, col_no)
}

pub(super) fn safe_repo_path(raw: &str) -> Option<String> {
    let p = raw.strip_prefix("./").unwrap_or(raw);
    if p.is_empty()
        || p.len() > 64
        || p.starts_with(['/', '~', '$', '.'])
        || p.contains("..")
        || p.contains(['\\', '@', ':'])
        || !p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return None;
    }
    const ROOTS: &[&str] = &[
        "src/", "crates/", "tests/", "tools/", "docs/", "config/",
        "scripts/", "app/", "lib/", "pkg/", "cmd/", "migrations/",
    ];
    const EXTS: &[&str] = &[
        ".rs", ".py", ".ts", ".js", ".go", ".toml", ".yaml", ".yml", ".json", ".sql", ".sh", ".md",
    ];
    (ROOTS.iter().any(|r| p.starts_with(r))
        || (!p.contains('/') && EXTS.iter().any(|e| p.ends_with(e))))
    .then(|| p.to_owned())
}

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
        .or_insert(FrameStats { count: 1, first_seen: order });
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
        let Self { frames, total_lines, has_gaps, error_lines, unclassified_errors, incomplete } = self;
        let (outcome_kind, exit_code) = match outcome {
            None => ("unknown", None),
            Some(ExitOutcome::Success | ExitOutcome::ExitCode(0)) => ("ok", Some(0)),
            Some(ExitOutcome::ExitCode(code)) => ("exit_code", Some(code)),
            Some(ExitOutcome::Signal(sig)) => ("signal", Some(sig)),
            Some(ExitOutcome::SpawnFailed) => ("spawn_failed", None),
        };
        let is_truncated = extent != Extent::Complete || has_gaps;
        let unique_frames = frames.len();
        let drill_needed = is_truncated
            || omitted > 0
            || outcome.is_none()
            || incomplete
            || (outcome.and_then(ExitOutcome::failure).is_some() && unique_frames == 0);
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
                .map(|(key, s)| Frame { key, count: s.count })
                .collect(),
        };
        serde_json::to_string(&report).unwrap_or_else(|_| r#"{"drill_needed":true}"#.to_owned())
    }
}
