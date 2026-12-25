//! Log digest compression: ANSI stripping, exact repeat folding, and 100% unique error retention.

use std::collections::HashMap;

use super::window::LineMap;
use super::diagnostics::{BlockKind, DiagnosticKind, advance_block, classify_line, is_error_line};
use super::command::{Evidence, ExitOutcome, Extent};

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

struct ErrorBlock {
    count: usize,
    rows: std::ops::Range<usize>,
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
        map: LineMap::default(), text: cleaned, raw_bytes: cleaned.len(), stderr_start: cleaned.len(),
        outcome: None, note: String::new(), extent: Extent::Complete, retained_lines: None, omitted_lines: 0,
    }.digest(handle, config)
}

impl<T: AsRef<str>> Evidence<T> {
    pub(super) fn digest(&self, handle: &str, config: &DigestConfig) -> DigestResult {
        let cleaned = self.text.as_ref();
        let lines: Vec<&str> = cleaned.lines().collect();
        let total_lines = self.map.source(lines.len());
        let start = self.stderr_start;
        let raw_chars = self.raw_bytes;
        let (stdout, stderr) = cleaned.split_at(start);
        let boundary = if stderr.is_empty() { lines.len() } else { stdout.lines().count() };
        let error_rows: Vec<bool> = lines.iter().map(|line| is_error_line(line)).collect();
        let errors = classify_errors(&self.map, &lines, &error_rows, config, boundary);
        let unique_errors = errors.len();

        let failure = self.outcome.and_then(ExitOutcome::failure);
        let mut digest = failure.as_ref().map_or_else(String::new, |message| format!("{message} | "));
        digest.push_str(if handle.is_empty() { "[offline log digest" } else { handle });
        digest.push_str(&format!(" | lines={total_lines}"));
        if failure.is_some() && unique_errors == 0 {
            digest.push_str(" | no classified error lines");
        } else {
            digest.push_str(&format!(" | unique_errors={unique_errors}"));
        }
        digest.push_str(&self.note);
        if total_lines > lines.len() {
            digest.push_str(&format!(" | omitted={} lines", total_lines - lines.len()));
        }
        digest.push_str(" | saved=");
        let percent_start = digest.len();
        // Two digits reserve the precise header size even when the percentage is zero.
        digest.push_str("00% | ");
        if handle.is_empty() {
            digest.push_str("start `broxy proxy` for slice/grep]\n");
        } else {
            digest.push_str(&format!(
                "drill: broxy log slice {handle} <a..b> | broxy log grep {handle} <pat>\n"
            ));
        }
        let index_at = digest.len();
        render_errors(&self.map, &errors, &lines, config.max_line_chars, &mut digest);
        render_repeats(&self.map, &lines, &error_rows, config, &mut digest);
        render_tail(&self.map, &lines, config.tail_lines, config.max_line_chars, &mut digest);
        if failure.is_some() && !stderr.is_empty() {
            digest.push_str("[STDERR]\n");
            digest.push_str(stderr);
        }
        if !handle.is_empty() && raw_chars >= 4096 && lines.len() >= 32
            && let Some(visible) = lines.get(..self.retained_lines.unwrap_or(lines.len()))
        {
            let sections = super::sections::index(visible, &error_rows, &self.map, boundary);
            if digest.len() + sections.len() < raw_chars {
                digest.insert_str(index_at, &sections);
            }
        }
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
}

/// Preserves exact error codes (e.g., HTTP 401 vs 403, E0308, os error 104) while stripping only
/// leading timestamps and hex memory pointers so distinct errors are NEVER merged together.
#[must_use]
pub fn normalize_error_identity(line: &str) -> String {
    let trimmed = strip_leading_timestamp(line.trim());
    let mut out = String::with_capacity(trimmed.len());
    for word in trimmed.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if word.strip_prefix("0x").is_some_and(|hex| hex.len() > 2 && hex.bytes().all(|b| b.is_ascii_hexdigit())) {
            out.push_str("0x#");
        } else if let Some((k, _)) = word.split_once('=')
            && matches!(k, "req_id" | "request_id" | "trace_id" | "pid" | "tid" | "latency")
        {
            out.push_str(k);
            out.push_str("=#");
        } else {
            out.push_str(word);
        }
    }
    out
}

fn strip_leading_timestamp(line: &str) -> &str {
    let bytes = line.as_bytes();
    // Match leading ISO-8601 `2026-11-29T13:00:01Z ` or `12:34:56.789 ` prefixes.
    let looks_like_ts = bytes.len() >= 8
        && bytes.first().is_some_and(u8::is_ascii_digit)
        && bytes.get(1).is_some_and(u8::is_ascii_digit)
        && (bytes.get(2) == Some(&b':') || bytes.get(4) == Some(&b'-'));
    if !looks_like_ts {
        return line;
    }
    line.split_once(char::is_whitespace).map_or(line, |(_, rest)| rest.trim_start())
}

/// Normalizes volatile numbers, timestamps, and hex addresses so repeated log lines group together.
#[must_use]
pub fn normalize_template(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_digit() {
            if !out.ends_with('#') {
                out.push('#');
            }
            while chars.next_if(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '-' | '.' | 'T' | 'Z' | 'x' | 'X')).is_some() {}
        } else if ch.is_whitespace() {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

fn classify_errors(
    map: &LineMap, lines: &[&str], error_rows: &[bool], config: &DigestConfig, stream_boundary: usize,
) -> Vec<ErrorBlock> {
    let mut errors: Vec<ErrorBlock> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    let mut rows = lines.iter().copied().enumerate().peekable();
    while let Some((index, head)) = rows.next() {
        if !error_rows.get(index).copied().unwrap_or(false) {
            continue;
        }
        let next_contiguous = rows
            .peek()
            .filter(|(i, _)| *i != stream_boundary && map.source(*i + 1) == map.source(*i) + 1)
            .map(|(_, line)| *line);
        let mut state = BlockKind::from_head(head, next_contiguous);
        let mut key = normalize_error_identity(head);
        let mut end = index + 1;
        while end - index <= config.max_stack_lines
            && let Some((_, trace)) = rows.peek().copied()
            && end != stream_boundary
            && map.source(end + 1) == map.source(end) + 1
            && let Some(next_state) = advance_block(state, trace)
        {
            let _ = rows.next();
            state = next_state;
            key.push('\n');
            key.push_str(&normalize_error_identity(trace));
            end += 1;
        }
        let position = positions.entry(key).or_insert_with(|| {
            errors.push(ErrorBlock { rows: index..end, count: 0 });
            errors.len() - 1
        });
        if let Some(block) = errors.get_mut(*position) {
            block.count += 1;
        }
    }
    errors
}

fn render_errors(map: &LineMap, errors: &[ErrorBlock], lines: &[&str], max_chars: usize, out: &mut String) {
    if errors.is_empty() {
        return;
    }
    out.push_str("[ERRORS]\n");
    for block in errors {
        let line = map.source(block.rows.start + 1);
        let Some((head, trace_lines)) = lines.get(block.rows.clone()).and_then(|rows| rows.split_first()) else { continue };
        let head = truncate_error_head(head, max_chars);
        out.push_str(&format!("L{line} [occurrences={}] {head}\n", block.count));
        for trace in trace_lines {
            out.push_str(&format!("  {}\n", truncate_line(trace.trim_end_matches('\r'), max_chars)));
        }
    }
}

fn render_repeats(map: &LineMap, lines: &[&str], error_rows: &[bool], config: &DigestConfig, out: &mut String) {
    if config.max_top_repeated == 0 {
        return;
    }
    let mut frequencies = HashMap::new();
    for (index, &row) in lines.iter().enumerate() {
        let (_, count) = frequencies.entry(row).or_insert((index + 1, 0usize));
        *count += 1;
    }
    let mut repeats: Vec<_> = frequencies.into_iter()
        .filter(|(row, (line, count))| {
            *count >= 2 && !row.trim().is_empty() && !error_rows.get(line - 1).copied().unwrap_or(false)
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
            out.push_str(&format!("L{line} [{count} identical lines, truncated] {preview}\n"));
        }
    }
}

fn render_tail(map: &LineMap, lines: &[&str], tail_lines: usize, max_chars: usize, out: &mut String) {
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

fn truncate_error_head(line: &str, max_chars: usize) -> String {
    if line.len() <= max_chars {
        return line.to_string();
    }
    let plain_cut = line.floor_char_boundary(max_chars.saturating_sub(3));
    let plain_prefix = line.get(..plain_cut).unwrap_or("");
    if let Some(DiagnosticKind::Coded { primary, extra }) = classify_line(line) {
        let missing: Vec<String> = std::iter::once(primary)
            .chain(extra)
            .map(|m| m.code)
            .filter(|code| !code_visible_in(plain_prefix, code))
            .collect();
        if !missing.is_empty() {
            let tag = format!(" [{}]", missing.join(", "));
            if max_chars >= tag.len() + 6 {
                let cut = line.floor_char_boundary(max_chars - tag.len() - 3);
                let prefix = line.get(..cut).unwrap_or("");
                return format!("{prefix}...{tag}");
            }
        }
    }
    truncate_line(line, max_chars)
}

fn code_visible_in(prefix: &str, code: &str) -> bool {
    prefix.contains(code.strip_prefix("HTTP_").unwrap_or(code))
}

fn truncate_line(line: &str, max_chars: usize) -> String {
    if line.len() <= max_chars { return line.to_string(); }
    let cut = line.floor_char_boundary(max_chars.saturating_sub(3));
    format!("{}...", line.get(..cut).unwrap_or(""))
}

fn compute_reduction_percent(raw_chars: usize, digest_chars: usize) -> u8 {
    if raw_chars == 0 || digest_chars >= raw_chars {
        return 0;
    }
    let saved = raw_chars.saturating_sub(digest_chars);
    let pct = saved.saturating_mul(100) / raw_chars;
    u8::try_from(pct.min(100)).unwrap_or(100)
}
