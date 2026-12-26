//! Log digest compression: ANSI stripping, exact repeat folding, and 100% unique error retention.

use std::collections::HashMap;

use super::command::{Evidence, ExitOutcome, Extent};
use super::diagnostics::is_error_line;
use super::window::LineMap;

mod budget;
mod causal;
mod normalize;
mod salience;
mod truncate;
use budget::{AgentSpec, render_agent_body};
use causal::{classify_errors, render_errors};
pub use normalize::{normalize_error_identity, normalize_template};
use truncate::truncate_line;

const OPAQUE_FAILURE_TAIL_LINES: usize = 12;

/// Controls digest verbosity and stack-trace capture window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestConfig {
    /// Maximum continuation stack-trace lines kept per unique error block.
    pub max_stack_lines: usize,
    /// Maximum top non-error repeated patterns shown in summary.
    pub max_top_repeated: usize,
    /// Trailing lines appended for final status context.
    pub tail_lines: usize,
    /// Maximum byte length of a single line rendered in the digest.
    pub max_line_chars: usize,
}

impl Default for DigestConfig {
    fn default() -> Self {
        Self {
            max_stack_lines: 10,
            max_top_repeated: 5,
            tail_lines: 3,
            max_line_chars: 240,
        }
    }
}

/// Result of compressing a raw log into a compact LLM digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestResult {
    pub digest: String,
    pub total_lines: usize,
    pub unique_errors: usize,
    pub raw_chars: usize,
    pub digest_chars: usize,
    pub reduction_percent: u8,
}

/// Compresses `raw` (stripping ANSI once) into a structured digest referencing `handle`.
#[must_use]
pub fn build_digest(raw: &str, handle: &str, config: &DigestConfig) -> DigestResult {
    Evidence::new(raw, "", ExitOutcome::Success).digest(handle, config)
}

/// Compresses already ANSI-stripped `cleaned` text into a structured digest (avoids double strip).
#[must_use]
pub fn build_digest_from_cleaned(
    cleaned: &str,
    handle: &str,
    config: &DigestConfig,
) -> DigestResult {
    Evidence {
        map: LineMap::default(),
        text: cleaned,
        raw_bytes: cleaned.len(),
        stderr_start: cleaned.len(),
        outcome: None,
        note: String::new(),
        extent: Extent::Complete,
        retained_lines: None,
        omitted_lines: 0,
    }
    .digest(handle, config)
}

enum RenderTarget {
    Plain,
    Agent { budget: usize },
}

impl<T: AsRef<str>> Evidence<T> {
    pub(super) fn digest(&self, handle: &str, config: &DigestConfig) -> DigestResult {
        self.render_with_target(handle, config, RenderTarget::Plain)
    }

    pub(super) fn agent_digest(
        &self,
        handle: &str,
        config: &DigestConfig,
        budget: usize,
    ) -> DigestResult {
        self.render_with_target(handle, config, RenderTarget::Agent { budget })
    }

    fn render_with_target(
        &self,
        handle: &str,
        config: &DigestConfig,
        target: RenderTarget,
    ) -> DigestResult {
        let cleaned = self.text.as_ref();
        let lines: Vec<&str> = cleaned.lines().collect();
        let total_lines = self.map.source(lines.len());
        let raw_chars = self.raw_bytes;
        let (stdout, stderr) = cleaned.split_at(self.stderr_start);
        let boundary = if stderr.is_empty() {
            lines.len()
        } else {
            stdout.lines().count()
        };
        let error_rows: Vec<bool> = lines.iter().map(|line| is_error_line(line)).collect();
        let errors = classify_errors(&self.map, &lines, &error_rows, config, boundary);
        let unique_errors = errors.len();
        let failure = self.outcome.and_then(ExitOutcome::failure);
        let tail_window = effective_tail_window(failure.is_some(), unique_errors, config.tail_lines);

        let (mut digest, percent_start) = build_header(
            failure.as_deref(),
            handle,
            total_lines,
            lines.len(),
            unique_errors,
            &self.note,
        );
        let index_at = digest.len();
        let sections = self.build_sections(handle, &lines, &error_rows, boundary);

        match target {
            RenderTarget::Plain => {
                render_errors(&self.map, &errors, &lines, config.max_line_chars, &mut digest);
                render_repeats(&self.map, &lines, &error_rows, config, &mut digest);
                render_tail(&self.map, &lines, tail_window, config.max_line_chars, &mut digest);
                if failure.is_some() && !stderr.is_empty() {
                    digest.push_str("[STDERR]\n");
                    digest.push_str(stderr);
                }
                if let Some(sec) = sections.as_deref()
                    && digest.len() + sec.len() < raw_chars
                {
                    digest.insert_str(index_at, sec);
                }
            }
            RenderTarget::Agent { budget } => {
                let spec = AgentSpec {
                    boundary,
                    has_stderr: !stderr.is_empty(),
                    is_failure: failure.is_some(),
                    tail_window,
                    raw_chars,
                    index_at,
                    budget,
                    config: *config,
                };
                render_agent_body(
                    &spec,
                    &self.map,
                    &lines,
                    &error_rows,
                    &errors,
                    sections.as_deref(),
                    &mut digest,
                );
            }
        }
        finalize_digest(digest, percent_start, total_lines, unique_errors, raw_chars)
    }

    fn build_sections(
        &self,
        handle: &str,
        lines: &[&str],
        error_rows: &[bool],
        boundary: usize,
    ) -> Option<String> {
        if handle.is_empty() || self.raw_bytes < 4096 || lines.len() < 32 {
            return None;
        }
        let visible = lines.get(..self.retained_lines.unwrap_or(lines.len()))?;
        let sections = super::sections::index(visible, error_rows, &self.map, boundary);
        (!sections.is_empty()).then_some(sections)
    }
}

fn build_header(
    failure: Option<&str>,
    handle: &str,
    total_lines: usize,
    visible_lines: usize,
    unique_errors: usize,
    note: &str,
) -> (String, usize) {
    let mut digest = failure.map_or_else(String::new, |message| format!("{message} | "));
    digest.push_str(if handle.is_empty() {
        "[offline log digest"
    } else {
        handle
    });
    digest.push_str(&format!(" | lines={total_lines}"));
    if failure.is_some() && unique_errors == 0 {
        digest.push_str(" | no classified error lines");
    } else {
        digest.push_str(&format!(" | unique_errors={unique_errors}"));
    }
    digest.push_str(note);
    if total_lines > visible_lines {
        digest.push_str(&format!(" | omitted={} lines", total_lines - visible_lines));
    }
    digest.push_str(" | saved=");
    let percent_start = digest.len();
    digest.push_str("00% | ");
    if handle.is_empty() {
        digest.push_str("start `broxy proxy` for slice/grep]\n");
    } else {
        digest.push_str(
            "drill: broxy log slice <ref> <a..b> | grep <ref> <pat> | facts <ref> <key>\n",
        );
    }
    (digest, percent_start)
}

fn effective_tail_window(is_failure: bool, unique_errors: usize, tail_lines: usize) -> usize {
    if is_failure && unique_errors == 0 && tail_lines > 0 {
        tail_lines.max(OPAQUE_FAILURE_TAIL_LINES)
    } else {
        tail_lines
    }
}

fn finalize_digest(
    mut digest: String,
    percent_start: usize,
    total_lines: usize,
    unique_errors: usize,
    raw_chars: usize,
) -> DigestResult {
    let digest_chars = digest.len();
    let final_pct = compute_reduction_percent(raw_chars, digest_chars);
    digest.replace_range(percent_start..percent_start + 2, &format!("{final_pct:02}"));
    DigestResult {
        digest,
        total_lines,
        unique_errors,
        raw_chars,
        digest_chars,
        reduction_percent: final_pct,
    }
}

fn render_repeats(
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    config: &DigestConfig,
    out: &mut String,
) {
    if config.max_top_repeated == 0 {
        return;
    }
    let mut frequencies = HashMap::new();
    for (index, &row) in lines.iter().enumerate() {
        let (_, count) = frequencies.entry(row).or_insert((index + 1, 0usize));
        *count += 1;
    }
    let mut repeats: Vec<_> = frequencies
        .into_iter()
        .filter(|(row, (line, count))| {
            *count >= 2
                && !row.trim().is_empty()
                && !error_rows.get(line - 1).copied().unwrap_or(false)
        })
        .collect();
    if repeats.is_empty() {
        return;
    }
    repeats.sort_unstable_by_key(|(_, (line, count))| (std::cmp::Reverse(*count), *line));
    out.push_str("[TOP REPEATED]\n");
    for (literal, (line, count)) in repeats.into_iter().take(config.max_top_repeated) {
        let line = map.source(line);
        if literal.len() <= config.max_line_chars {
            out.push_str(&format!("L{line} [x{count}] {literal}\n"));
        } else {
            let preview = truncate_line(literal, config.max_line_chars);
            out.push_str(&format!(
                "L{line} [{count} identical lines, truncated] {preview}\n"
            ));
        }
    }
}

fn render_tail(
    map: &LineMap,
    lines: &[&str],
    tail_lines: usize,
    max_chars: usize,
    out: &mut String,
) {
    if lines.is_empty() || tail_lines == 0 {
        return;
    }
    let start = lines.len().saturating_sub(tail_lines);
    out.push_str("[TAIL]\n");
    for (offset, raw_line) in lines.iter().skip(start).enumerate() {
        let trimmed = raw_line.trim_end_matches('\r');
        if !trimmed.is_empty() {
            let line_no = map.source(start + offset + 1);
            out.push_str(&format!("L{line_no} {}\n", truncate_line(trimmed, max_chars)));
        }
    }
}

fn compute_reduction_percent(raw_chars: usize, digest_chars: usize) -> u8 {
    if raw_chars == 0 || digest_chars >= raw_chars {
        return 0;
    }
    let saved = raw_chars.saturating_sub(digest_chars);
    let pct = saved.saturating_mul(100) / raw_chars;
    u8::try_from(pct.min(100)).unwrap_or(100)
}
