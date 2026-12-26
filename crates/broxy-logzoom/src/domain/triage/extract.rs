//! Strict language-matched block scanners and Go test ownership tracking within one causal segment.

use std::collections::BTreeMap;

use super::super::diagnostics::{
    BlockKind, advance_block, is_assert_continuation, is_error_line, is_pytest_error_line,
    is_pytest_footer_location,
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
    let base_indent = seg.get(idx).map_or(0, |s| leading_ws_len(s.text(buf)));
    let (mut cur, mut scanned, mut repo_loc) = (idx + 1, 0usize, None);
    while scanned < MAX_TRACEBACK_SCAN && let Some(&span) = seg.get(cur) {
        let next = span.text(buf);
        let trimmed = next.trim();
        if trimmed.is_empty() { break; }
        let indent = leading_ws_len(next);
        if indent > base_indent {
            if let Some(found) = extract_python_file_loc(trimmed) { repo_loc = Some(found); }
            cur += 1;
            scanned += 1;
            continue;
        }
        if indent == base_indent && is_strict_python_exception_line(trimmed) {
            return TracebackBlock::Complete { exception_idx: cur, end_idx: cur + 1, repo_loc };
        }
        break;
    }
    TracebackBlock::Incomplete { end_idx: cur, repo_loc }
}

/// Strict Python exception footer check (`<ExcName>[: <msg>]` or `<mod.ExcName>[: <msg>]`).
pub(super) fn is_strict_python_exception_line(trimmed: &str) -> bool {
    let (head, tail_ok) = match trimmed.split_once(':') {
        Some((h, rest)) => (h, rest.is_empty() || rest.starts_with(' ')),
        None => (trimmed, true),
    };
    if !tail_ok || head.is_empty() || head.contains(char::is_whitespace) { return false; }
    let (mut has_dot, mut last) = (false, "");
    for part in head.split('.') {
        let mut bytes = part.bytes();
        let valid = bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid { return false; }
        has_dot |= !last.is_empty();
        last = part;
    }
    is_python_exception_class(last, has_dot)
}

fn is_python_exception_class(name: &str, has_module_prefix: bool) -> bool {
    if !name.as_bytes().first().is_some_and(u8::is_ascii_uppercase) { return false; }
    let err = name.ends_with("Error") && (name.len() > "Error".len() || has_module_prefix);
    let warn = name.ends_with("Warning") && (name.len() > "Warning".len() || has_module_prefix);
    err || warn || name.ends_with("Exception") || name.ends_with("ExceptionGroup")
        || name.ends_with("Interrupt") || name.ends_with("Exit")
        || matches!(name, "StopIteration" | "StopAsyncIteration")
}

/// Recovers the deepest repo `File "<path>", line <N>` frame immediately preceding a headless
/// Python exception, never crossing `claimed_end`, blank lines, or unindented lines.
pub(super) fn find_headless_python_loc(
    buf: &str, seg: &[LineSpan], claimed_end: usize, idx: usize,
) -> Option<RepoLoc> {
    let line = seg.get(idx)?.text(buf);
    if !is_strict_python_exception_line(line.trim()) { return None; }
    let exc_indent = leading_ws_len(line);
    let (floor, mut cur, mut steps) = (claimed_end.min(idx), idx, 0usize);
    while cur > floor && steps < MAX_HEADLESS_PYTHON_BACK {
        cur -= 1;
        steps += 1;
        let prev = seg.get(cur)?.text(buf);
        let trimmed = prev.trim();
        if trimmed.is_empty() || leading_ws_len(prev) <= exc_indent { break; }
        if let Some(loc) = extract_python_file_loc(trimmed) { return Some(loc); }
    }
    None
}

fn extract_python_file_loc(trimmed: &str) -> Option<RepoLoc> {
    let (raw_path, after_quote) = trimmed.strip_prefix("File \"")?.split_once("\", line ")?;
    let digits = after_quote.split(|c: char| !c.is_ascii_digit()).next()?;
    RepoLoc::new(raw_path, digits.parse::<usize>().ok()?, None)
}

/// Parsed pytest `E   ...` block plus its optional trailing `<path>.py:<line>: <Exc>` footer.
pub(super) struct PytestBlock {
    pub error_end_idx: usize,
    pub footer_idx: Option<usize>,
    pub end_idx: usize,
    pub footer_loc: Option<RepoLoc>,
}

pub(super) fn scan_pytest_error_block(buf: &str, seg: &[LineSpan], idx: usize) -> PytestBlock {
    let (mut cur, mut scanned) = (idx + 1, 0usize);
    while scanned < MAX_BLOCK_SCAN && seg.get(cur).is_some_and(|s| is_pytest_error_line(s.text(buf))) {
        cur += 1;
        scanned += 1;
    }
    let error_end_idx = cur;
    let probe = error_end_idx
        + usize::from(seg.get(error_end_idx).is_some_and(|s| s.text(buf).trim().is_empty()));
    if let Some(trimmed) = seg.get(probe).map(|s| s.text(buf).trim())
        && is_pytest_footer_location(trimmed)
    {
        let footer_loc = trimmed.split_once(':').and_then(|(path, rest)| {
            let (digits, _) = rest.split_once(':')?;
            path.ends_with(".py").then(|| RepoLoc::new(path, digits.parse().ok()?, None)).flatten()
        });
        return PytestBlock { error_end_idx, footer_idx: Some(probe), end_idx: probe + 1, footer_loc };
    }
    PytestBlock { error_end_idx, footer_idx: None, end_idx: error_end_idx, footer_loc: None }
}

pub(super) fn extract_pytest_nodeid_file(line: &str) -> Option<SourceLoc> {
    let trimmed = line.trim();
    if !(trimmed.starts_with("FAILED ") || trimmed.contains(" FAILED")) {
        return None;
    }
    let (raw_path, _) = trimmed.strip_prefix("FAILED ").unwrap_or(trimmed).split_once("::")?;
    raw_path.ends_with(".py").then(|| SourceLoc::file_only(raw_path)).flatten()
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
        if let Some(name) = parse_go_run_or_resume(trimmed) {
            self.saw_control = true;
            if trimmed.starts_with("=== RUN") { let _ = self.locs.remove(name); }
            self.active = Some(name.to_owned());
        } else if trimmed.starts_with("=== PAUSE") {
            self.saw_control = true;
            self.active = None;
        } else if let Some(name) = parse_go_non_fail_done(trimmed) {
            self.saw_control = true;
            let _ = self.locs.remove(name);
            if self.active.as_deref() == Some(name) { self.active = None; }
        } else if idx >= self.orphan_barrier
            && let Some(owner) = &self.active
            && (line.starts_with("    ") || line.starts_with('\t'))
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
    let fail_indent = seg.get(idx).map_or(0, |s| leading_ws_len(s.text(buf)));
    let (mut cur, mut scanned, mut loc) = (idx + 1, 0usize, None);
    while scanned < MAX_BLOCK_SCAN && let Some(&span) = seg.get(cur) {
        let next = span.text(buf);
        let trimmed = next.trim();
        if trimmed.is_empty() || leading_ws_len(next) <= fail_indent || is_go_control_line(trimmed) {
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

/// Parses a strict Go `--- FAIL: <TestName> [(<duration>)]` line, returning `<TestName>`.
pub(super) fn parse_go_fail_name(line: &str) -> Option<&str> {
    let rest = line.trim().strip_prefix("--- FAIL:")?.trim();
    let (name, tail) = rest.split_once(char::is_whitespace).map_or((rest, ""), |(n, t)| (n, t.trim()));
    let valid_name = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && !name.contains(':');
    let valid_tail = tail.is_empty()
        || tail.strip_prefix('(').and_then(|s| s.strip_suffix(')')).is_some_and(|i| !i.is_empty() && !i.contains(char::is_whitespace));
    (valid_name && valid_tail).then_some(name)
}

fn parse_go_run_or_resume(trimmed: &str) -> Option<&str> {
    let name = trimmed.strip_prefix("=== RUN").or_else(|| trimmed.strip_prefix("=== CONT"))
        .or_else(|| trimmed.strip_prefix("=== NAME"))?.trim();
    (!name.is_empty() && !name.contains(char::is_whitespace)).then_some(name)
}
fn parse_go_non_fail_done(trimmed: &str) -> Option<&str> {
    trimmed.strip_prefix("--- PASS:").or_else(|| trimmed.strip_prefix("--- SKIP:"))?.split_whitespace().next()
}
fn is_go_control_line(trimmed: &str) -> bool {
    parse_go_run_or_resume(trimmed).is_some() || trimmed.starts_with("=== PAUSE")
        || parse_go_non_fail_done(trimmed).is_some() || parse_go_fail_name(trimmed).is_some()
}
fn extract_go_test_loc(line: &str) -> Option<RepoLoc> {
    let first = line.split_whitespace().next()?.strip_suffix(':')?;
    let (raw_path, digits) = first.rsplit_once(':')?;
    raw_path.ends_with(".go").then(|| RepoLoc::new(raw_path, digits.parse().ok()?, None)).flatten()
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
    let (mut cur, mut scanned, mut state) = (idx, 0usize, BlockKind::Rustc);
    while scanned < MAX_BLOCK_SCAN
        && let Some(&span) = seg.get(cur + 1)
        && let Some(next_state) = advance_block(state, span.text(buf))
    {
        cur += 1;
        scanned += 1;
        collect_rustc_detail(span.text(buf), state, next_state, &mut parts);
        state = next_state;
    }
    if seg.get(cur + 1).is_some_and(|s| advance_block(state, s.text(buf)).is_some()) {
        *incomplete = true;
    }
    let ex = (!parts.is_empty()).then(|| ScrubbedExcerpt::from_raw(&parts.join(" | "), incomplete)).flatten();
    (ex, cur + 1)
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
pub(super) fn is_rust_assert_line(line: &str) -> bool {
    let trimmed = line.trim();
    if is_pytest_error_line(line) || is_strict_python_exception_line(trimmed) { return false; }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("assertion failed") || lower.contains("failed assertion") || lower.contains("assertion `")
}
fn leading_ws_len(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ' || b == b'\t')
        .fold(0usize, |w, b| w.saturating_add(if b == b'\t' { 4 } else { 1 }))
}
