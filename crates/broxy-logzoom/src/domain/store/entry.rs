use broxy_vault::RefHandle;
use regex_automata::meta::{BuildError, Regex};

use super::super::window::LineMap;
use super::{Extent, LogZoomError};

/// Output formatting mode for log slice and grep views (P3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SliceFormat {
    /// Prefix each line with its 1-based line number (`N: ...`).
    Numbered,
    /// Emit exact redacted line contents without `N: ` prefixes.
    Raw,
}

/// Raw log slice separating line contents from any truncation disclosure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSlice {
    pub text: String,
    pub truncation_notice: Option<String>,
}

const TRUNCATION_NOTICE_PREFIX: &str = "[broxy log truncated: ";
const INCOMPLETE_NOTICE_PREFIX: &str = "[broxy log incomplete: ";

/// Decodes a numbered slice returned by [`LogEntry::slice`] into raw lines and any trailing
/// truncation notice without altering literal log content.
pub fn parse_numbered_slice(numbered: &str, start_line: usize) -> Result<RawSlice, LogZoomError> {
    if start_line == 0 {
        return Err(LogZoomError::InvalidRange { start: 0, end: 0 });
    }
    let mut text = String::with_capacity(numbered.len());
    let mut truncation_notice = None;
    let mut expected = start_line;
    let mut rows = numbered.split_inclusive('\n').peekable();
    while let Some(row) = rows.next() {
        let prefix = format!("{expected}: ");
        if let Some(body) = row.strip_prefix(&prefix) {
            if !body.ends_with('\n') {
                return Err(LogZoomError::InvalidSliceFormat);
            }
            text.push_str(body);
            expected = expected
                .checked_add(1)
                .ok_or(LogZoomError::InvalidSliceFormat)?;
        } else if rows.peek().is_none()
            && (row.starts_with(TRUNCATION_NOTICE_PREFIX)
                || row.starts_with(INCOMPLETE_NOTICE_PREFIX))
            && row.ends_with("]\n")
        {
            truncation_notice = Some(row.trim_end_matches('\n').to_owned());
        } else {
            return Err(LogZoomError::InvalidSliceFormat);
        }
    }
    Ok(RawSlice {
        text,
        truncation_notice,
    })
}

/// One matching line returned by [`super::LogStore::grep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrepMatch {
    pub line_number: usize,
    pub text: String,
}

/// Indexed raw log stored in memory with O(1) line start offsets and single ANSI strip.
#[derive(Debug, Clone)]
pub struct LogEntry {
    handle: RefHandle,
    pub(super) cleaned: String,
    line_starts: Vec<usize>,
    pub(super) map: LineMap,
    pub(super) stderr_start: usize,
    pub(super) extent: Extent,
    pub(super) omitted_lines: usize,
    pub(super) outcome: Option<super::ExitOutcome>,
    pub(super) expires_at_ms: u64,
}

impl LogEntry {
    /// Builds an indexed log entry from already ANSI-stripped text.
    #[must_use]
    pub fn from_cleaned(handle: RefHandle, cleaned: String, expires_at_ms: u64) -> Self {
        Self::indexed(handle, cleaned, expires_at_ms, Extent::Complete)
    }

    pub(super) fn indexed(
        handle: RefHandle,
        cleaned: String,
        expires_at_ms: u64,
        extent: Extent,
    ) -> Self {
        let line_starts = index_line_starts(&cleaned);
        let stderr_start = cleaned.len();
        Self {
            handle,
            cleaned,
            line_starts,
            map: LineMap::default(),
            stderr_start,
            expires_at_ms,
            outcome: None,
            omitted_lines: 0,
            extent,
        }
    }

    /// Returns the total number of lines indexed.
    #[must_use]
    pub fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    /// Returns the byte length of the stored cleaned log.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.cleaned.len()
    }

    /// Returns the handle associated with this log entry.
    #[must_use]
    pub const fn handle(&self) -> &RefHandle {
        &self.handle
    }

    /// Inclusive source lines. Numbered output includes a notice for omitted ranges.
    pub fn slice(&self, start: usize, end: usize) -> Result<String, LogZoomError> {
        let RawSlice { mut text, truncation_notice } = self.view(start, end, SliceFormat::Numbered)?;
        if let Some(notice) = truncation_notice {
            text.push_str(&notice);
            text.push('\n');
        }
        Ok(text)
    }

    pub fn slice_raw(&self, start: usize, end: usize) -> Result<RawSlice, LogZoomError> {
        self.view(start, end, SliceFormat::Raw)
    }

    fn view(&self, start: usize, end: usize, format: SliceFormat) -> Result<RawSlice, LogZoomError> {
        if start == 0 || start > end {
            return Err(LogZoomError::InvalidRange { start, end });
        }
        let (start_line, end_line) = self.map.bounds(start, end, self.line_count());
        let mut text = String::new();
        for (offset, line) in self.rows(start_line, end_line).lines().enumerate() {
            let line_no = start_line + offset;
            if format == SliceFormat::Numbered {
                text.push_str(&format!("{}: ", self.map.source(line_no)));
            }
            text.push_str(line.trim_end_matches('\r'));
            text.push('\n');
        }
        let available = end_line + 1 - start_line;
        let truncation_notice = self.truncation_notice(start, end, available);
        Ok(RawSlice { text, truncation_notice })
    }

    pub(super) fn missing(&self, start_line: usize, end_line: usize, available: usize) -> bool {
        let retained_end = self.map.source(self.line_count());
        let gap = available < end_line.min(retained_end).saturating_sub(start_line - 1);
        let needs_notice = match self.extent {
            Extent::Complete => false,
            Extent::Truncated => end_line > retained_end,
            Extent::TruncatedPartialLastLine => end_line >= retained_end,
        };
        gap || needs_notice
    }

    pub(super) fn omission_notice(&self) -> Option<String> {
        if self.omitted_lines == 0 {
            return None;
        }
        let unit = if self.omitted_lines == 1 { "line" } else { "lines" };
        Some(format!(
            "{INCOMPLETE_NOTICE_PREFIX}omitted {} malformed private JSON {unit}]",
            self.omitted_lines
        ))
    }

    fn truncation_notice(&self, start_line: usize, end_line: usize, available: usize) -> Option<String> {
        let missing = self.missing(start_line, end_line, available);
        if !missing {
            return self.omission_notice();
        }
        let retained_end = self.map.source(self.line_count());
        let bounds = if retained_end == 0 {
            "none".into()
        } else {
            self.map.ranges(self.line_count())
        };
        if self.omitted_lines > 0 {
            let unit = if self.omitted_lines == 1 { "line" } else { "lines" };
            return Some(format!(
                "{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}; omitted {} malformed private JSON {unit}]",
                self.omitted_lines
            ));
        }
        Some(format!("{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}]"))
    }

    pub(super) fn rows(&self, first: usize, last: usize) -> &str {
        let offset = |index| {
            self.line_starts
                .get(index)
                .copied()
                .unwrap_or(self.cleaned.len())
        };
        self.cleaned
            .get(offset(first - 1)..offset(last))
            .unwrap_or("")
    }

    /// Visit unique matching rows before copying text. Returning false stops the scan.
    pub(super) fn search(
        &self, pattern: &str, mut visit: impl FnMut(usize, usize) -> bool,
    ) -> Result<(), LogZoomError> {
        let row = |at| self.line_starts.partition_point(|&s| s <= at);
        // Each start row consumes one hit. Later alternatives starting on the
        // same row can cross additional lines. Emit only after the row closes.
        let mut pending: Option<(usize, usize)> = None;
        let mut accept = |start: usize, end: usize| {
            let line = row(start);
            if line == 0 { return true; }
            let last = row(end.saturating_sub(1).max(start));
            if let Some((first, furthest)) = &mut pending
                && *first == line
            {
                *furthest = (*furthest).max(last);
                return true;
            }
            pending.replace((line, last)).is_none_or(|(a, b)| visit(a, b))
        };
        if !pattern.is_empty() && !pattern.bytes().any(|b| b"\n\r\\.+*?()|[]{}^$".contains(&b)) {
            for (at, text) in self.cleaned.match_indices(pattern) {
                if !accept(at, at + text.len()) { return Ok(()); }
            }
        } else {
            let regex = Regex::new(pattern).map_err(|err| pattern_error(&err, pattern))?;
            // Post-filtering a greedy match across a gap also discards valid
            // hits inside it. A bounded span keeps whole-transcript anchors.
            let mut start = 0;
            for stop in self.map.segment_ends(self.line_count()) {
                let end = self.line_starts.get(stop).copied().unwrap_or(self.cleaned.len());
                let input = regex_automata::Input::new(&self.cleaned).span(start..end);
                for hit in regex.find_iter(input) {
                    if hit.start() == end && end < self.cleaned.len() { break; }
                    if !accept(hit.start(), hit.end()) { return Ok(()); }
                }
                start = end;
            }
        }
        if let Some((first, last)) = pending {
            visit(first, last);
        }
        Ok(())
    }

    /// Searches the full buffer in a single linear pass (literal substring search for plain
    /// literals, SIMD-prefiltered `regex-automata` for regex patterns; use `(?m)` for
    /// line-relative anchors) and resolves line numbers via O(log N) binary search over `line_starts`.
    pub fn grep(&self, pattern: &str, max_matches: usize) -> Result<Vec<GrepMatch>, LogZoomError> {
        let mut matches = Vec::new();
        self.search(pattern, |line, _| {
            if matches.len() >= max_matches { return false; }
            matches.push(GrepMatch {
                line_number: self.map.source(line),
                text: self.rows(line, line).trim_end_matches(['\r','\n']).into(),
            });
            matches.len() < max_matches
        })?;
        Ok(matches)
    }
}

// regex-automata exposes the syntax error but does not re-export the enum needed to
// match its AST/HIR variants. Its formatter ends with the parser's own cause.
// Keep that cause and numeric marker coordinates only, never the annotated source.
fn pattern_error(error: &BuildError, pattern: &str) -> LogZoomError {
    let Some(syntax) = error.syntax_error() else {
        let message = match error.size_limit() {
            Some(limit) => format!("compiled regex exceeds the {limit}-byte limit"),
            None => "regex compilation failed".to_string(),
        };
        return LogZoomError::InvalidPattern(message);
    };
    if pattern.len() > 8192 {
        return LogZoomError::InvalidPattern(
            "regex syntax error in a long pattern; check smaller subexpressions".into(),
        );
    }
    let report = syntax.to_string();
    let Some((annotated, cause)) = report.rsplit_once("\nerror: ") else {
        return LogZoomError::InvalidPattern("invalid regex syntax".into());
    };
    let cause = if cause.len() <= 120 && !cause.contains(char::is_control) {
        cause
    } else {
        "invalid regex syntax"
    };
    let message = match marker_position(annotated, pattern) {
        Some((line, column)) => format!("{cause} at line {line}, column {column}"),
        None => cause.to_string(),
    };
    LogZoomError::InvalidPattern(message)
}

fn marker_position(annotated: &str, pattern: &str) -> Option<(usize, usize)> {
    let mut lines = annotated.lines();
    lines.next()?; // "regex parse error:"
    if !pattern.contains('\n') {
        lines.next()?; // the literal input, potentially containing carets itself
        let marker = lines.next()?.strip_prefix("    ")?;
        return Some((1, marker.find('^')? + 1));
    }
    lines.next()?; // divider before numbered input lines
    let mut numbered = lines.peekable();
    for (index, _) in pattern.lines().enumerate() {
        let (number, _) = numbered.next()?.split_once(": ")?;
        let marker = numbered.peek()?;
        if marker.trim_start().starts_with('^') {
            let padding = number.len() + 2;
            return Some((index + 1, marker.get(padding..)?.find('^')? + 1));
        }
    }
    None
}

fn index_line_starts(text: &str) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut offset = 0;
    for row in text.split_inclusive('\n') {
        starts.push(offset);
        offset += row.len();
    }
    starts
}
