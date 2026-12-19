//! Pure Sans-I/O unified diff parser for hunk-context-aware leak checking.
//! Tracks exact `@@ -old,count +new,count @@` hunk line counts so content lines
//! starting with `++ ` (rendered as `+++ `) inside a hunk can never spoof file headers.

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
}

/// Parses raw unified diff bytes (including `git diff --cached` and `git log -p`).
/// Headers are recognized strictly outside active hunk line counts.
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
    saw_file_header: bool,
    in_binary: bool,
    in_hunk: bool,
    rem_old: usize,
    rem_new: usize,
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
        self.rem_old = 0;
        self.rem_new = 0;
        self.next_hunk_line = 0;
    }

    fn feed_line(&mut self, line: &str, out: &mut ParsedDiff) {
        if self.in_hunk {
            if self.consume_hunk_line(line) {
                if self.rem_old == 0 && self.rem_new == 0 {
                    self.flush(out);
                }
                return;
            }
            self.flush(out);
        }
        if line.starts_with("diff --git ") {
            self.in_binary = false;
            self.saw_file_header = true;
            self.current_path.clear();
            return;
        }
        if line.starts_with("GIT binary patch") || line.starts_with("Binary files ") {
            self.in_binary = true;
            out.skipped_binaries = out.skipped_binaries.saturating_add(1);
            return;
        }
        if self.in_binary {
            return;
        }
        if line.starts_with("--- ") {
            self.saw_file_header = true;
            return;
        }
        if self.saw_file_header
            && let Some(rest) = line.strip_prefix("+++ ")
        {
            self.current_path = sanitize_diff_path(rest);
            return;
        }
        if let Some((old_count, new_start, new_count)) = parse_hunk_header(line) {
            self.in_hunk = true;
            self.rem_old = old_count;
            self.rem_new = new_count;
            self.next_file_line = new_start;
            self.next_hunk_line = 1;
            if self.rem_old == 0 && self.rem_new == 0 {
                self.flush(out);
            }
        }
    }

    fn consume_hunk_line(&mut self, line: &str) -> bool {
        if line.starts_with("\\ No newline at end of file") {
            return true;
        }
        if let Some(added) = line.strip_prefix('+')
            && self.rem_new > 0
        {
            let start = self.post_text.len();
            self.post_text.push_str(added);
            let end = self.post_text.len();
            self.added_lines.push(AddedLine {
                range: start..end,
                hunk_line: self.next_hunk_line,
                file_line: self.next_file_line,
            });
            self.rem_new -= 1;
            self.next_file_line = self.next_file_line.saturating_add(1);
            self.next_hunk_line = self.next_hunk_line.saturating_add(1);
            return true;
        }
        if let Some(ctx) = line.strip_prefix(' ')
            && self.rem_old > 0
            && self.rem_new > 0
        {
            self.post_text.push_str(ctx);
            self.rem_old -= 1;
            self.rem_new -= 1;
            self.next_file_line = self.next_file_line.saturating_add(1);
            self.next_hunk_line = self.next_hunk_line.saturating_add(1);
            return true;
        }
        if line.starts_with('-') && self.rem_old > 0 {
            self.rem_old -= 1;
            return true;
        }
        false
    }
}

fn sanitize_diff_path(raw: &str) -> String {
    const MAX_PATH_BYTES: usize = 256;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    let no_tab = unquoted.split('\t').next().unwrap_or(unquoted);
    let stripped = no_tab.strip_prefix("b/").unwrap_or(no_tab);
    let mut clean = String::with_capacity(stripped.len().min(MAX_PATH_BYTES));
    for ch in stripped.chars() {
        if ch.is_control() {
            continue;
        }
        if clean.len() + ch.len_utf8() > MAX_PATH_BYTES {
            break;
        }
        clean.push(ch);
    }
    clean
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old_spec, after_old) = rest.split_once(" +")?;
    let (new_spec, _) = after_old.split_once(" @@")?;
    let (_, old_count) = parse_range_spec(old_spec)?;
    let (new_start, new_count) = parse_range_spec(new_spec)?;
    Some((old_count, new_start.max(1), new_count))
}

fn parse_range_spec(spec: &str) -> Option<(usize, usize)> {
    match spec.split_once(',') {
        Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
        None => Some((spec.parse().ok()?, 1)),
    }
}
