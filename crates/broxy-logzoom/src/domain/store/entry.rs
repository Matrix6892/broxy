use broxy_vault::RefHandle;
use regex_automata::meta::{BuildError, Regex};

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
            && row.starts_with(TRUNCATION_NOTICE_PREFIX)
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
    extent: Extent,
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
        Self {
            handle,
            cleaned,
            line_starts,
            expires_at_ms,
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

    /// Extracts 1-based inclusive line range `start_line..=end_line` in O(1) byte slice time.
    pub fn slice(&self, start_line: usize, end_line: usize) -> Result<String, LogZoomError> {
        if start_line == 0 || end_line == 0 || start_line > end_line {
            return Err(LogZoomError::InvalidRange {
                start: start_line,
                end: end_line,
            });
        }
        let mut out = String::new();
        for (offset, line) in self.rows(start_line, end_line).lines().enumerate() {
            let line_no = start_line + offset;
            out.push_str(&format!("{line_no}: {}\n", line.trim_end_matches('\r')));
        }
        if let Some(notice) = self.truncation_notice(end_line) {
            out.push_str(&notice);
            out.push('\n');
        }
        Ok(out)
    }

    /// Extracts 1-based inclusive line range `start_line..=end_line` without `N: ` prefixes,
    /// returning any truncation notice separately so callers can pipe raw stdout cleanly.
    pub fn slice_raw(&self, start_line: usize, end_line: usize) -> Result<RawSlice, LogZoomError> {
        if start_line == 0 || end_line == 0 || start_line > end_line {
            return Err(LogZoomError::InvalidRange {
                start: start_line,
                end: end_line,
            });
        }
        let mut text = String::new();
        for line in self.rows(start_line, end_line).lines() {
            text.push_str(line.trim_end_matches('\r'));
            text.push('\n');
        }
        Ok(RawSlice {
            text,
            truncation_notice: self.truncation_notice(end_line),
        })
    }

    fn truncation_notice(&self, end_line: usize) -> Option<String> {
        let retained_end = self.line_count();
        let needs_notice = match self.extent {
            Extent::Complete => false,
            Extent::Truncated => end_line > retained_end,
            Extent::TruncatedPartialLastLine => end_line >= retained_end,
        };
        if !needs_notice {
            return None;
        }
        let bounds = if retained_end == 0 {
            "none".into()
        } else {
            format!("1..={retained_end}")
        };
        Some(format!("{TRUNCATION_NOTICE_PREFIX}retained lines {bounds}]"))
    }

    fn rows(&self, first: usize, last: usize) -> &str {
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

    /// Searches the full buffer in a single linear pass (literal substring search for plain
    /// literals, SIMD-prefiltered `regex-automata` for regex patterns; use `(?m)` for
    /// line-relative anchors) and resolves line numbers via O(log N) binary search over `line_starts`.
    pub fn grep(&self, pattern: &str, max_matches: usize) -> Result<Vec<GrepMatch>, LogZoomError> {
        if is_plain_literal(pattern) {
            return Ok(self.grep_literal(pattern, max_matches));
        }
        let regex = Regex::new(pattern).map_err(|err| pattern_error(&err, pattern))?;
        let mut matches = Vec::new();
        let mut last_line_no = 0usize;
        for m in regex.find_iter(&self.cleaned) {
            if matches.len() >= max_matches {
                break;
            }
            let line_no = self.line_starts.partition_point(|&s| s <= m.start());
            if line_no == 0 || line_no == last_line_no {
                continue;
            }
            last_line_no = line_no;
            matches.push(GrepMatch {
                line_number: line_no,
                text: self
                    .rows(line_no, line_no)
                    .trim_end_matches(['\r', '\n'])
                    .into(),
            });
        }
        Ok(matches)
    }

    fn grep_literal(&self, pattern: &str, max_matches: usize) -> Vec<GrepMatch> {
        let mut matches = Vec::new();
        let mut cursor = 0usize;
        while matches.len() < max_matches && cursor < self.cleaned.len() {
            let Some(rel) = self.cleaned.get(cursor..).and_then(|s| s.find(pattern)) else {
                break;
            };
            let hit_start = cursor + rel;
            let line_no = self.line_starts.partition_point(|&s| s <= hit_start);
            if line_no == 0 {
                break;
            }
            matches.push(GrepMatch {
                line_number: line_no,
                text: self
                    .rows(line_no, line_no)
                    .trim_end_matches(['\r', '\n'])
                    .into(),
            });
            cursor = self
                .line_starts
                .get(line_no)
                .copied()
                .unwrap_or(self.cleaned.len());
        }
        matches
    }
}

fn is_plain_literal(pattern: &str) -> bool {
    !pattern.is_empty()
        && !pattern.bytes().any(|b| {
            matches!(
                b,
                b'\n'
                    | b'\r'
                    | b'\\'
                    | b'.'
                    | b'+'
                    | b'*'
                    | b'?'
                    | b'('
                    | b')'
                    | b'|'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'^'
                    | b'$'
            )
        })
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
