//! Execution evidence supplied by callers after redaction.

use super::window::LineMap;
use super::ansi::strip_ansi;
use super::digest::{DigestConfig, DigestResult};

/// Process termination as observed by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitOutcome {
    Success,
    ExitCode(i32),
    Signal(i32),
    SpawnFailed,
}

/// Separately captured, redacted streams. Digest line numbers put stdout before stderr.
#[derive(Debug)]
pub struct CommandLogInput {
    pub stdout: String,
    pub stderr: String,
    pub outcome: ExitOutcome,
}

/// Summarizes a command with its observed outcome and stderr diagnostics.
#[must_use]
pub fn build_command_digest(
    input: &CommandLogInput,
    handle: &str,
    config: &DigestConfig,
) -> DigestResult {
    input.evidence().digest(handle, config)
}

/// Returns true when replacing the redacted bytes with the final rendering saves bytes.
#[must_use]
pub const fn should_use_digest(raw_bytes: usize, rendered_digest_bytes: usize) -> bool {
    rendered_digest_bytes < raw_bytes
}

/// Returns true when a complete, non-truncated successful output is compact single-line JSON
/// that must pass through verbatim after scanner redaction.
pub(super) fn is_passthrough_json(text: &str, outcome: ExitOutcome, truncated: bool) -> bool {
    matches!(outcome, ExitOutcome::Success | ExitOutcome::ExitCode(0))
        && !truncated
        && super::json::is_compact_json_line(text)
}

/// Returns true when replacing redacted output with a LogZoom digest saves bytes and does not
/// break a compact single-line valid JSON object/array on a non-truncated successful run.
#[must_use]
pub fn should_compress_output(
    text: &str,
    raw_bytes: usize,
    rendered_digest_bytes: usize,
    outcome: ExitOutcome,
    truncated: bool,
) -> bool {
    should_use_digest(raw_bytes, rendered_digest_bytes)
        && !is_passthrough_json(text, outcome, truncated)
}

impl ExitOutcome {
    pub fn failure(self) -> Option<String> {
        match self {
            Self::Success | Self::ExitCode(0) => None,
            Self::ExitCode(code) => Some(format!("FAILED (exit code {code})")),
            Self::Signal(signal) => Some(format!("FAILED (signal {signal})")),
            Self::SpawnFailed => Some("FAILED (spawn failed)".to_string()),
        }
    }
}

/// Redacted capture in observed pipe order, or independently collected streams.
#[derive(Debug)]
pub enum TranscriptCapture {
    Combined(String),
    Separated { stdout: String, stderr: String },
}

/// Evidence available before presentation and store retention.
#[derive(Debug)]
pub struct RedactedTranscript {
    pub capture: TranscriptCapture,
    pub outcome: ExitOutcome,
    pub truncated: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Presentation {
    Plain(String),
    Digest(DigestResult),
}

/// Selects a digest only when the final rendering saves bytes.
#[must_use]
pub fn select_presentation(
    transcript: &RedactedTranscript, handle: Option<&str>, cfg: &DigestConfig,
) -> Presentation {
    let evidence = transcript.evidence();
    let digest = evidence.digest(handle.unwrap_or(""), cfg);
    transcript.present(&evidence, digest)
}

/// Whether the available bytes cover the original output through its end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Extent {
    Complete,
    Truncated,
    TruncatedPartialLastLine,
}

/// Canonical ANSI-clean line order plus the observed facts needed by both renderers.
pub(super) struct Evidence<T = String> {
    pub map: LineMap,
    pub text: T,
    pub raw_bytes: usize,
    pub outcome: Option<ExitOutcome>,
    pub stderr_start: usize,
    pub note: String,
    pub extent: Extent,
    /// Present only when retention shortened the captured text before drill-down.
    pub retained_lines: Option<usize>,
    /// Number of self-contained malformed private JSON lines isolated out of a mixed transcript.
    pub omitted_lines: usize,
}

/// Plain keeps the established LogZoom contract. Agent can fold complete diagnostic runs.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportMode { Plain, Agent, Triage }

impl RedactedTranscript {
    pub fn report(
        &self,
        map: LineMap,
        store: Option<(&mut super::store::LogStore, broxy_vault::RefHandle, u64)>,
        mode: ReportMode,
    ) -> String {
        self.report_partial(map, 0, store, mode)
    }

    pub fn report_partial(
        &self,
        map: LineMap,
        omitted_lines: usize,
        store: Option<(&mut super::store::LogStore, broxy_vault::RefHandle, u64)>,
        mode: ReportMode,
    ) -> String {
        let mut evidence = self.evidence().with_omitted_lines(omitted_lines);
        if map.has_gaps() && !self.truncated {
            let line_count = evidence.text.lines().count();
            let gap_lines = map.source(line_count).saturating_sub(line_count);
            evidence.extent = Extent::Truncated;
            evidence
                .note
                .push_str(&format!(" | capture truncated (omitted {gap_lines} lines)"));
        }
        evidence.map = map;
        let render = |e: &Evidence, h: &str| {
            let ctx = super::triage::TriageContext {
                outcome: e.outcome,
                stderr_start: e.stderr_start,
                extent: e.extent,
                omitted_lines: e.omitted_lines,
            };
            if let Some(report) =
                super::triage::diagnose(&e.text, (!h.is_empty()).then_some(h), &e.map, ctx, mode)
            {
                return report;
            }
            if mode == ReportMode::Agent {
                return self.render_agent_fallback(e, h);
            }
            let digest = e.digest(h, &DigestConfig::default());
            match self.present(e, digest) {
                Presentation::Plain(text) => text,
                Presentation::Digest(d) => d.digest,
            }
        };
        match store {
            Some((logs, handle, now)) => logs.record(handle, evidence, now, render),
            None => render(&evidence, ""),
        }
    }

    pub fn render(&self, map: LineMap, store: Option<(&mut super::store::LogStore, broxy_vault::RefHandle, u64)>) -> String {
        self.report(map, store, ReportMode::Plain)
    }

    pub(super) fn evidence(&self) -> Evidence {
        let evidence = match &self.capture {
            TranscriptCapture::Combined(text) => {
                let mut evidence = Evidence::new(text, "", self.outcome);
                evidence.raw_bytes = text.len();
                evidence
            }
            TranscriptCapture::Separated { stdout, stderr } => Evidence::new(stdout, stderr, self.outcome),
        };
        evidence.with_capture_truncation(self.truncated)
    }

    pub(super) fn present(&self, evidence: &Evidence, digest: DigestResult) -> Presentation {
        let truncated =
            self.truncated || evidence.extent != Extent::Complete || evidence.omitted_lines > 0;
        if should_compress_output(
            &evidence.text,
            evidence.raw_bytes,
            digest.digest.len(),
            self.outcome,
            truncated,
        ) {
            return Presentation::Digest(digest);
        }
        Presentation::Plain(self.plain(evidence))
    }

    fn render_agent_fallback(&self, evidence: &Evidence, handle: &str) -> String {
        let truncated = self.truncated
            || evidence.extent != Extent::Complete
            || evidence.omitted_lines > 0
            || evidence.map.has_gaps();
        if is_passthrough_json(&evidence.text, self.outcome, truncated) {
            return self.plain(evidence);
        }
        let plain_len = self.plain_len(evidence);
        // A smaller digest is not evidence of completeness. For bounded agent output,
        // only the certified folds above may replace the original redacted lines.
        if !truncated && plain_len <= super::triage::BUDGET {
            return self.plain(evidence);
        }
        let target = if plain_len > super::triage::BUDGET {
            super::triage::BUDGET.min(evidence.raw_bytes.saturating_sub(1))
        } else {
            super::triage::BUDGET
        };
        let digest = evidence.agent_digest(handle, &DigestConfig::default(), target);
        match self.present(evidence, digest) {
            Presentation::Plain(text) => text,
            Presentation::Digest(d) => d.digest,
        }
    }

    fn plain_len(&self, evidence: &Evidence) -> usize {
        let header_len = match self.outcome.failure() {
            Some(failure) => failure.len().saturating_add(evidence.note.len()),
            None => evidence.note.trim_start_matches(" | ").len(),
        };
        let sep = usize::from(header_len > 0);
        let body_len = match &self.capture {
            TranscriptCapture::Combined(raw) => raw.len(),
            TranscriptCapture::Separated { .. } => evidence.text.len(),
        };
        header_len.saturating_add(sep).saturating_add(body_len)
    }

    fn plain(&self, evidence: &Evidence) -> String {
        let mut plain = match self.outcome.failure() {
            Some(failure) => failure + &evidence.note,
            None => evidence.note.trim_start_matches(" | ").to_owned(),
        };
        if !plain.is_empty() {
            plain.push('\n');
        }
        plain.push_str(match &self.capture {
            TranscriptCapture::Combined(raw) => raw,
            TranscriptCapture::Separated { .. } => &evidence.text,
        });
        plain
    }
}

impl CommandLogInput {
    pub(super) fn evidence(&self) -> Evidence {
        Evidence::new(&self.stdout, &self.stderr, self.outcome)
    }
}

impl Evidence {
    pub(super) fn with_omitted_lines(mut self, omitted: usize) -> Self {
        if omitted > 0 {
            self.omitted_lines = omitted;
            let unit = if omitted == 1 { "line" } else { "lines" };
            self.note.push_str(&format!(
                " | partial output: omitted {omitted} malformed private JSON {unit}"
            ));
        }
        self
    }

    pub(super) fn with_capture_truncation(mut self, truncated: bool) -> Self {
        if truncated {
            self.extent = Extent::Truncated;
            self.note.push_str(" | capture truncated");
        }
        self
    }

    pub(super) fn from_cleaned_streams(
        mut stdout: String,
        stderr: String,
        raw_bytes: usize,
        outcome: ExitOutcome,
    ) -> Self {
        if !stdout.is_empty() && !stdout.ends_with('\n') && !stderr.is_empty() {
            stdout.push('\n');
        }
        let stderr_start = stdout.len();
        stdout.push_str(&stderr);
        Self {
            map: LineMap::default(),
            text: stdout,
            raw_bytes,
            stderr_start,
            outcome: Some(outcome),
            note: String::new(),
            extent: Extent::Complete,
            retained_lines: None,
            omitted_lines: 0,
        }
    }

    pub(super) fn new(first: &str, stderr: &str, outcome: ExitOutcome) -> Self {
        let mut text = strip_ansi(first);
        let stderr = strip_ansi(stderr);
        let raw_bytes = text.len() + stderr.len();
        if !text.is_empty() && !text.ends_with('\n') && !stderr.is_empty() {
            text.push('\n');
        }
        let stderr_start = text.len();
        text.push_str(&stderr);
        Self { map: LineMap::default(), text, raw_bytes, stderr_start, outcome: Some(outcome),
            note: String::new(), extent: Extent::Complete, retained_lines: None, omitted_lines: 0 }
    }
}
