//! Strict language-matched block scanners and Go test ownership tracking within one causal segment.

use std::collections::BTreeMap;

use super::super::diagnostics::{
    BlockKind, advance_block, is_assert_continuation, is_error_line, is_pytest_error_line,
};
use super::report::{LineSpan, RepoLoc, ScrubbedExcerpt, SourceLoc};

const MAX_BLOCK_SCAN: usize = 24;
const MAX_TRACEBACK_SCAN: usize = 128;
const MAX_HEADLESS_PYTHON_BACK: usize = 16;
const MAX_GO_ORPHAN_BACK: usize = 6;
const MAX_GO_PANIC_SCAN: usize = 64;
const MAX_GO_TRACKED_TESTS: usize = 256;

/// Outcome of scanning a `Traceback (most recent call last):` block inside one segment (P3).
pub(super) enum TracebackBlock {
    Complete { exception_idx: usize, end_idx: usize, repo_loc: Option<RepoLoc> },
    Incomplete { end_idx: usize, repo_loc: Option<RepoLoc> },
}

pub(super) fn scan_traceback_block(buf: &str, seg: &[LineSpan], idx: usize) -> TracebackBlock {
    let base_indent = seg.get(idx).map_or(0, |s| BlockKind::leading_ws_len(s.text(buf)));
    let (mut cur, mut scanned, mut repo_loc, mut file_indent) = (idx + 1, 0usize, None, None);
    while scanned < MAX_TRACEBACK_SCAN && let Some(&span) = seg.get(cur) {
        let next = span.text(buf);
        match BlockKind::step_traceback(base_indent, &mut file_indent, next) {
            Some(BlockKind::Traceback) => {
                if let Some(found) = extract_python_file_loc(next.trim()) { repo_loc = Some(found); }
                cur += 1;
                scanned += 1;
            }
            Some(BlockKind::TracebackDone) => {
                return TracebackBlock::Complete { exception_idx: cur, end_idx: cur + 1, repo_loc };
            }
            Some(
                BlockKind::Idle | BlockKind::Rustc | BlockKind::RustcNote | BlockKind::PanicHeader
                | BlockKind::Assert | BlockKind::PytestError | BlockKind::JsTestFailure
                | BlockKind::Generic,
            )
            | None => break,
        }
    }
    TracebackBlock::Incomplete { end_idx: cur, repo_loc }
}

/// Recovers the deepest repo `File "<path>", line <N>` frame immediately preceding a headless
/// Python exception, never crossing `claimed_end`, blank lines, or unindented lines.
pub(super) fn find_headless_python_loc(
    buf: &str, seg: &[LineSpan], claimed_end: usize, idx: usize,
) -> Option<RepoLoc> {
    let line = seg.get(idx)?.text(buf);
    if !BlockKind::is_strict_python_exception(line.trim()) { return None; }
    let exc_indent = BlockKind::leading_ws_len(line);
    let (floor, mut cur, mut steps) = (claimed_end.min(idx), idx, 0usize);
    while cur > floor && steps < MAX_HEADLESS_PYTHON_BACK {
        cur -= 1;
        steps += 1;
        let prev = seg.get(cur)?.text(buf);
        let trimmed = prev.trim();
        let indent = BlockKind::leading_ws_len(prev);
        if trimmed.is_empty() || indent <= exc_indent { break; }
        if let Some(loc) = extract_python_file_loc(trimmed) { return Some(loc); }
        let blocked = if is_after_python_file_frame(buf, seg, floor, cur, indent) {
            BlockKind::is_traceback_code_boundary(prev)
        } else {
            BlockKind::is_indented_block_boundary(prev)
        };
        if blocked { break; }
    }
    None
}

fn is_after_python_file_frame(
    buf: &str, seg: &[LineSpan], floor: usize, cur: usize, code_indent: usize,
) -> bool {
    let (mut probe, mut steps) = (cur, 0usize);
    while probe > floor && steps < MAX_HEADLESS_PYTHON_BACK {
        probe -= 1;
        steps += 1;
        let Some(above) = seg.get(probe).map(|s| s.text(buf)) else { return false; };
        let trimmed = above.trim();
        if trimmed.is_empty() { return false; }
        if BlockKind::leading_ws_len(above) < code_indent {
            return BlockKind::parse_python_file_frame(trimmed).is_some();
        }
        if BlockKind::is_traceback_code_boundary(above) { return false; }
    }
    false
}

fn extract_python_file_loc(trimmed: &str) -> Option<RepoLoc> {
    let (raw_path, line_no) = BlockKind::parse_python_file_frame(trimmed)?;
    RepoLoc::new(raw_path, line_no, None)
}

/// Parsed pytest `E   ...` block plus its optional trailing `<path>.py:<line>: <Exc>` footer.
pub(super) struct PytestBlock {
    pub error_end_idx: usize,
    pub footer_idx: Option<usize>,
    pub end_idx: usize,
    pub footer_loc: Option<RepoLoc>,
}

pub(super) fn scan_pytest_error_block(buf: &str, seg: &[LineSpan], idx: usize) -> PytestBlock {
    let mut source_exc = seg.get(idx).and_then(|s| BlockKind::pytest_error_exception(s.text(buf)));
    let (mut cur, mut scanned) = (idx + 1, 0usize);
    while scanned < MAX_BLOCK_SCAN && let Some(&span) = seg.get(cur) {
        let text = span.text(buf);
        if !is_pytest_error_line(text) { break; }
        if source_exc.is_none() { source_exc = BlockKind::pytest_error_exception(text); }
        cur += 1;
        scanned += 1;
    }
    let error_end_idx = cur;
    let probe = error_end_idx
        + usize::from(seg.get(error_end_idx).is_some_and(|s| s.text(buf).trim().is_empty()));
    if let Some(trimmed) = seg.get(probe).map(|s| s.text(buf).trim())
        && let Some((path, line_no, footer_exc)) = BlockKind::parse_pytest_footer(trimmed)
        && source_exc.is_some_and(|src| BlockKind::pytest_exception_compatible(src, footer_exc))
    {
        let footer_loc = RepoLoc::new(path, line_no, None);
        return PytestBlock { error_end_idx, footer_idx: Some(probe), end_idx: probe + 1, footer_loc };
    }
    PytestBlock { error_end_idx, footer_idx: None, end_idx: error_end_idx, footer_loc: None }
}

/// Per-segment Go test ownership state tracking `=== RUN`, `=== PAUSE`, `=== CONT`, `=== NAME`,
/// `--- PASS:`, `--- SKIP:`, and non-verbose forward `--- FAIL:` bodies without cross-test theft.
#[derive(Default)]
pub(super) struct GoSegmentState {
    active: Option<String>,
    locs: BTreeMap<String, RepoLoc>,
    saw_control: bool,
    orphan_barrier: usize,
}

impl GoSegmentState {
    pub(super) fn observe_line(&mut self, idx: usize, line: &str) {
        let trimmed = line.trim();
        if let Some(name) = BlockKind::parse_go_run_name(trimmed) {
            self.saw_control = true;
            let _ = self.locs.remove(name);
            self.active = Some(name.to_owned());
        } else if let Some(name) = BlockKind::parse_go_resume_name(trimmed) {
            self.saw_control = true;
            self.active = Some(name.to_owned());
        } else if let Some(name) = BlockKind::parse_go_non_fail_done(trimmed) {
            self.saw_control = true;
            let _ = self.locs.remove(name);
            if self.active.as_deref() == Some(name) { self.active = None; }
        } else if BlockKind::is_go_package_boundary(trimmed) {
            self.saw_control = true;
            self.active = None;
            self.locs.clear();
        } else if BlockKind::parse_go_fail_name(trimmed).is_some() {
            self.active = None;
        } else if BlockKind::is_go_control_header(trimmed) {
            self.saw_control = true;
            self.active = None;
        } else if trimmed.starts_with("goroutine ") && trimmed.ends_with("]:") {
            self.active = None;
        } else if idx >= self.orphan_barrier
            && let Some(owner) = &self.active
            && let Some(loc) = extract_go_test_loc(line)
            && (self.locs.len() < MAX_GO_TRACKED_TESTS || self.locs.contains_key(owner))
        {
            let _ = self.locs.insert(owner.clone(), loc);
        }
    }
    pub(super) fn resolve_go_fail(
        &mut self, buf: &str, seg: &[LineSpan], idx: usize, claimed_end: usize, test_name: &str,
    ) -> Option<SourceLoc> {
        let allow_orphan = !self.saw_control;
        self.saw_control = true;
        self.active = None;
        let (forward_loc, body_end) = scan_go_fail_forward_body(buf, seg, idx);
        if body_end > idx + 1 { self.orphan_barrier = self.orphan_barrier.max(body_end); }
        let owned = self.locs.remove(test_name);
        if let Some(loc) = forward_loc.or(owned) { return Some(loc.into_source_loc()); }
        allow_orphan
            .then(|| find_orphan_go_test_loc(buf, seg, claimed_end.max(self.orphan_barrier), idx))
            .flatten()
            .map(RepoLoc::into_source_loc)
    }
}

fn scan_go_fail_forward_body(buf: &str, seg: &[LineSpan], idx: usize) -> (Option<RepoLoc>, usize) {
    let fail_indent = seg.get(idx).map_or(0, |s| BlockKind::leading_ws_len(s.text(buf)));
    let (mut cur, mut scanned, mut loc) = (idx + 1, 0usize, None);
    while scanned < MAX_BLOCK_SCAN && let Some(&span) = seg.get(cur) {
        let next = span.text(buf);
        let trimmed = next.trim();
        if trimmed.is_empty() || BlockKind::leading_ws_len(next) <= fail_indent || BlockKind::is_go_control_header(trimmed) {
            break;
        }
        if let Some(found) = extract_go_test_loc(next) { loc = Some(found); }
        cur += 1;
        scanned += 1;
    }
    (loc, cur)
}

fn find_orphan_go_test_loc(buf: &str, seg: &[LineSpan], floor: usize, idx: usize) -> Option<RepoLoc> {
    let (stop, mut cur, mut steps) = (floor.min(idx), idx, 0usize);
    while cur > stop && steps < MAX_GO_ORPHAN_BACK {
        cur -= 1;
        steps += 1;
        let prev = seg.get(cur)?.text(buf);
        if prev.trim().is_empty() || !(prev.starts_with("    ") || prev.starts_with('\t')) || is_error_line(prev) {
            break;
        }
        if let Some(loc) = extract_go_test_loc(prev) { return Some(loc); }
    }
    None
}

fn extract_go_test_loc(line: &str) -> Option<RepoLoc> {
    let (raw_path, line_no) = BlockKind::parse_go_test_loc(line)?;
    RepoLoc::new(raw_path, line_no, None)
}
pub(super) fn scan_go_panic_loc(buf: &str, seg: &[LineSpan], idx: usize) -> Option<RepoLoc> {
    if !seg.get(idx)?.text(buf).trim().starts_with("panic:") { return None; }
    let mut header_idx = None;
    for offset in 1..=3 {
        let trimmed = seg.get(idx + offset)?.text(buf).trim();
        if trimmed.starts_with("goroutine ") && trimmed.ends_with("]:") { header_idx = Some(idx + offset); break; }
        if !trimmed.is_empty() && !trimmed.starts_with("[signal ") { break; }
    }
    let start = header_idx? + 1;
    for offset in 0..MAX_GO_PANIC_SCAN {
        let Some(text) = seg.get(start + offset).map(|s| s.text(buf)) else { break };
        if text.trim().is_empty() { break; }
        if text.starts_with('\t') && let Some(tok) = text.split_whitespace().next()
            && let Some((raw_path, digits)) = tok.rsplit_once(':') && raw_path.ends_with(".go")
            && let Ok(line_no) = digits.parse::<usize>() && let Some(loc) = RepoLoc::new(raw_path, line_no, None)
        {
            return Some(loc);
        }
    }
    None
}

pub(super) fn collect_rustc_excerpt(
    buf: &str, seg: &[LineSpan], idx: usize, incomplete: &mut bool,
) -> (Option<ScrubbedExcerpt>, usize) {
    let head = seg.get(idx).map_or("", |s| s.text(buf));
    let mut parts: Vec<String> = rustc_headline(head).map(str::to_owned).into_iter().collect();
    let (mut cur, mut scanned, mut state, mut note_indent) = (idx, 0usize, BlockKind::Rustc, 0usize);
    while scanned < MAX_BLOCK_SCAN
        && let Some(&span) = seg.get(cur + 1)
        && let Some((next_state, next_indent)) = next_rustc_step(state, note_indent, span.text(buf))
    {
        cur += 1;
        scanned += 1;
        collect_rustc_detail(span.text(buf), state, next_state, &mut parts);
        (state, note_indent) = (next_state, next_indent);
    }
    if scanned == MAX_BLOCK_SCAN
        && seg.get(cur + 1).is_some_and(|s| next_rustc_step(state, note_indent, s.text(buf)).is_some())
    { *incomplete = true; }
    let ex = (!parts.is_empty()).then(|| ScrubbedExcerpt::from_raw(&parts.join(" | "), incomplete)).flatten();
    (ex, cur + 1)
}

fn next_rustc_step(state: BlockKind, note_indent: usize, line: &str) -> Option<(BlockKind, usize)> {
    let next_state = advance_block(state, line)?;
    if BlockKind::is_rustc_note_start(line.trim()) {
        return Some((next_state, BlockKind::leading_ws_len(line)));
    }
    if state == BlockKind::RustcNote
        && next_state == BlockKind::RustcNote
        && BlockKind::leading_ws_len(line) <= note_indent
    {
        return None;
    }
    Some((next_state, note_indent))
}

fn collect_rustc_detail(next: &str, state: BlockKind, next_state: BlockKind, parts: &mut Vec<String>) {
    let trimmed = next.trim_start();
    if let Some(rest) = trimmed.strip_prefix("= ") {
        parts.push(rest.trim().to_owned());
    } else if trimmed.starts_with("help:") || trimmed.starts_with("note:")
        || (state == BlockKind::RustcNote && next_state == BlockKind::RustcNote && !trimmed.trim().is_empty())
    {
        parts.push(trimmed.trim().to_owned());
    } else if let Some(bar) = trimmed.strip_prefix("| ")
        && let Some((_, detail)) = bar.rsplit_once('^') && !detail.trim().is_empty()
    {
        parts.push(detail.trim().to_owned());
    }
}
fn rustc_headline(line: &str) -> Option<&str> {
    if let Some((_, tail)) = line.split_once("error[E") && let Some((d, rest)) = tail.split_at_checked(4)
        && d.bytes().all(|c| c.is_ascii_digit()) && let Some(after) = rest.strip_prefix(']')
    {
        let msg = after.strip_prefix(':').unwrap_or(after).trim();
        return (!msg.is_empty()).then_some(msg);
    }
    let msg = line.trim();
    (!msg.is_empty()).then_some(msg)
}
pub(super) fn is_rustc_pointer_host(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("error[") || t.starts_with("error:") || t.starts_with("warning[") || t.starts_with("warning:") || t.starts_with("PANIC ")
}
pub(super) fn collect_assert_excerpt(
    buf: &str, seg: &[LineSpan], idx: usize, incomplete: &mut bool,
) -> (Option<ScrubbedExcerpt>, usize) {
    let mut parts = vec![seg.get(idx).map_or("", |s| s.text(buf)).trim().to_owned()];
    let (mut cur, mut scanned) = (idx, 0usize);
    while scanned < MAX_BLOCK_SCAN && seg.get(cur + 1).is_some_and(|s| is_assert_continuation(s.text(buf))) {
        cur += 1;
        scanned += 1;
        parts.push(seg.get(cur).map_or("", |s| s.text(buf)).trim().to_owned());
    }
    if seg.get(cur + 1).is_some_and(|s| is_assert_continuation(s.text(buf))) { *incomplete = true; }
    (ScrubbedExcerpt::from_raw(&parts.join(" | "), incomplete), cur + 1)
}
