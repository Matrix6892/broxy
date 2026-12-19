//! Pure Sans-I/O unified diff parser for hunk-context-aware leak checking.
//! Reconstructs post-image hunks (` ` context + `+` additions) while mapping
//! every added byte range to both its hunk line and destination file line.

use std::ops::Range;

/// One added (`+`) line inside a reconstructed hunk post-image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedLine {
    /// Byte range within [`DiffHunk::post_text`].
    pub range: Range<usize>,
    /// 1-based line number within [`DiffHunk::post_text`].
    pub hunk_line: usize,
    /// 1-based line number in the destination file.
    pub file_line: usize,
}

/// One parsed unified diff hunk carrying context and added-line coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffHunk {
    pub path: String,
    pub post_text: String,
    pub added_lines: Vec<AddedLine>,
}

impl DiffHunk {
    /// Returns the first added destination file line whose byte range intersects `span`,
    /// or `None` when `span` lies strictly within untouched context lines.
    #[must_use]
    pub fn added_line_for_span(&self, span: Range<usize>) -> Option<usize> {
        self.added_lines
            .iter()
            .find(|line| span.start < line.range.end && line.range.start < span.end)
            .map(|line| line.file_line)
    }

    /// Maps a 1-based line index inside [`Self::post_text`] to its destination file line
    /// only when that line was added (`+`) in this hunk.
    #[must_use]
    pub fn added_line_for_hunk_line(&self, hunk_line: usize) -> Option<usize> {
        self.added_lines
            .binary_search_by_key(&hunk_line, |line| line.hunk_line)
            .ok()
            .and_then(|idx| self.added_lines.get(idx))
            .map(|line| line.file_line)
    }
}

/// Parsed unified diff ready for context-aware scanning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedDiff {
    pub hunks: Vec<DiffHunk>,
    pub skipped_binaries: usize,
    /// Destination paths reported by `Binary files ... and b/<path> differ` for optional
    /// disguised-text inspection (e.g. `.gitattributes binary` / `-diff`).
    pub binary_paths: Vec<String>,
}

/// Parses raw unified diff bytes (including `git diff --cached` and `git log -p`).
/// Binary patches are skipped safely; invalid UTF-8 bytes are decoded lossily.
#[must_use]
pub fn parse_unified_diff(raw: &[u8]) -> ParsedDiff {
    let mut out = ParsedDiff::default();
    let mut state = ParserState::default();
    for raw_line in raw.split_inclusive(|&b| b == b'\n') {
        let line = String::from_utf8_lossy(raw_line);
        state.feed_line(&line, &mut out);
    }
    state.flush(&mut out);
    out
}

#[derive(Default)]
struct ParserState {
    current_path: String,
    in_binary: bool,
    in_hunk: bool,
    next_file_line: usize,
    next_hunk_line: usize,
    post_text: String,
    added_lines: Vec<AddedLine>,
}

impl ParserState {
    fn flush(&mut self, out: &mut ParsedDiff) {
        if self.in_hunk && !self.added_lines.is_empty() {
            out.hunks.push(DiffHunk {
                path: self.current_path.clone(),
                post_text: std::mem::take(&mut self.post_text),
                added_lines: std::mem::take(&mut self.added_lines),
            });
        } else {
            self.post_text.clear();
            self.added_lines.clear();
        }
        self.in_hunk = false;
        self.next_hunk_line = 0;
    }

    fn feed_line(&mut self, line: &str, out: &mut ParsedDiff) {
        if line.starts_with("diff --git ") {
            self.flush(out);
            self.in_binary = false;
            return;
        }
        if line.starts_with("GIT binary patch") || line.starts_with("Binary files ") {
            self.flush(out);
            self.in_binary = true;
            out.skipped_binaries = out.skipped_binaries.saturating_add(1);
            if let Some(path) = parse_binary_dest_path(line) {
                out.binary_paths.push(path);
            }
            return;
        }
        if self.in_binary {
            return;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            self.current_path = parse_plus_path(rest);
            return;
        }
        if line.starts_with("--- ") {
            return;
        }
        if let Some(start) = parse_hunk_new_start(line) {
            self.flush(out);
            self.in_hunk = true;
            self.next_file_line = start;
            self.next_hunk_line = 1;
            return;
        }
        if !self.in_hunk || line.starts_with("\\ No newline at end of file") {
            return;
        }
        if let Some(added) = line.strip_prefix('+') {
            let start = self.post_text.len();
            self.post_text.push_str(added);
            let end = self.post_text.len();
            self.added_lines.push(AddedLine {
                range: start..end,
                hunk_line: self.next_hunk_line,
                file_line: self.next_file_line,
            });
            self.next_file_line = self.next_file_line.saturating_add(1);
            self.next_hunk_line = self.next_hunk_line.saturating_add(1);
        } else if let Some(ctx) = line.strip_prefix(' ') {
            self.post_text.push_str(ctx);
            self.next_file_line = self.next_file_line.saturating_add(1);
            self.next_hunk_line = self.next_hunk_line.saturating_add(1);
        } else if !line.starts_with('-') {
            self.flush(out);
        }
    }
}

fn parse_plus_path(raw: &str) -> String {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    let unquoted = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(trimmed);
    let no_tab = unquoted.split('\t').next().unwrap_or(unquoted);
    no_tab.strip_prefix("b/").unwrap_or(no_tab).to_owned()
}

fn parse_binary_dest_path(line: &str) -> Option<String> {
    let rest = line.strip_prefix("Binary files ")?;
    let trimmed = rest.trim_end_matches(['\r', '\n']);
    let (_, right) = trimmed.split_once(" and ")?;
    let path = right.strip_suffix(" differ")?;
    if path == "/dev/null" {
        return None;
    }
    let clean = parse_plus_path(path);
    (!clean.is_empty()).then_some(clean)
}

fn parse_hunk_new_start(line: &str) -> Option<usize> {
    let rest = line.strip_prefix("@@ ")?;
    let (_, after_plus) = rest.split_once(" +")?;
    let digits: String = after_plus
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let parsed = digits.parse::<usize>().ok()?;
    Some(parsed.max(1))
}
