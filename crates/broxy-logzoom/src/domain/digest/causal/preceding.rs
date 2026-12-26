//! Gap-safe backward causal context collectors for test and traceback failures.

use std::collections::BTreeMap;

use super::super::super::diagnostics::{
    BlockKind, is_pytest_error_line, is_rust_panic_header, is_rust_test_stdout_header,
};
use super::super::super::window::LineMap;

const MAX_PRECEDING_SCAN: usize = 10;
const MAX_PYTEST_SCAN: usize = 16;
const MAX_GO_TRACKED_TESTS: usize = 256;
pub(super) const MAX_PRECEDING_KEEP: usize = 6;

/// Per-segment Go test ownership state persisted across error lines within one contiguous
/// same-stream, gap-free segment so an inner error never erases subtest ownership (P5: owned).
#[derive(Default)]
pub(super) struct GoSegmentDigest {
    active: Option<String>,
    owned: BTreeMap<String, Vec<usize>>,
    saw_control: bool,
    orphan_barrier: usize,
}

impl GoSegmentDigest {
    pub(super) fn sync_segment(&mut self, map: &LineMap, row_idx: usize, stream_boundary: usize) {
        if row_idx == stream_boundary || (row_idx > 0 && !is_contiguous(map, row_idx - 1, row_idx)) {
            self.active = None;
            self.owned.clear();
            self.saw_control = false;
            self.orphan_barrier = row_idx;
        }
    }

    pub(super) fn observe_line(&mut self, row_idx: usize, line: &str, claimed_by_error: bool) {
        let trimmed = line.trim();
        if let Some(name) = BlockKind::parse_go_run_name(trimmed) {
            self.saw_control = true;
            self.active = Some(name.to_owned());
            if self.owned.len() < MAX_GO_TRACKED_TESTS || self.owned.contains_key(name) {
                let _ = self.owned.insert(name.to_owned(), vec![row_idx]);
            }
        } else if let Some(name) = BlockKind::parse_go_resume_name(trimmed) {
            self.saw_control = true;
            self.active = Some(name.to_owned());
            push_owned_go_row(&mut self.owned, name, row_idx);
        } else if let Some(name) = BlockKind::parse_go_non_fail_done(trimmed) {
            self.saw_control = true;
            let _ = self.owned.remove(name);
            if self.active.as_deref() == Some(name) { self.active = None; }
        } else if BlockKind::is_go_package_boundary(trimmed) {
            self.saw_control = true;
            self.active = None;
            self.owned.clear();
            self.orphan_barrier = row_idx + 1;
        } else if BlockKind::is_go_control_header(trimmed) {
            self.saw_control = true;
            self.active = None;
            self.orphan_barrier = row_idx + 1;
        } else if trimmed.starts_with("goroutine ") && trimmed.ends_with("]:") {
            self.active = None;
            self.orphan_barrier = row_idx + 1;
        } else if !claimed_by_error
            && row_idx >= self.orphan_barrier
            && let Some(owner) = self.active.as_deref()
            && (line.starts_with("    ") || line.starts_with('\t'))
            && !trimmed.is_empty()
        {
            push_owned_go_row(&mut self.owned, owner, row_idx);
        }
    }

    fn resolve_before(
        &mut self, map: &LineMap, lines: &[&str], error_rows: &[bool], index: usize, floor: usize,
    ) -> Vec<usize> {
        let head = lines.get(index).copied().unwrap_or("");
        let Some(target) = BlockKind::parse_go_fail_name(head) else { return Vec::new(); };
        let allow_orphan = !self.saw_control;
        self.saw_control = true;
        self.active = None;
        if let Some(rows) = self.owned.remove(target) { return rows; }
        if !allow_orphan { return Vec::new(); }
        let start = contiguous_non_error_start(map, error_rows, index, floor.max(self.orphan_barrier));
        if start >= index { return Vec::new(); }
        collect_orphan_go_before(lines, start, index)
    }
}

pub(super) fn collect_preceding(
    map: &LineMap, lines: &[&str], error_rows: &[bool], index: usize, floor: usize,
    go_state: &mut GoSegmentDigest,
) -> Vec<usize> {
    let head = lines.get(index).copied().unwrap_or("");
    let trimmed = head.trim();
    if trimmed.starts_with("--- FAIL:") {
        return go_state.resolve_before(map, lines, error_rows, index, floor);
    }
    if index <= floor { return Vec::new(); }
    if is_pytest_error_line(head) {
        return collect_pytest_before(map, lines, error_rows, index, floor);
    }
    if is_rust_test_failure_anchor(trimmed)
        && let Some(rows) = collect_rust_stdout_before(map, lines, error_rows, index, floor)
    { return rows; }
    if BlockKind::is_strict_python_exception(trimmed)
        && let Some(rows) = collect_python_file_before(map, lines, error_rows, index, floor)
    { return rows; }
    if (trimmed.starts_with("AssertionError") || trimmed.starts_with("expect("))
        && let Some(rows) = collect_js_header_before(map, lines, error_rows, index, floor)
    { return rows; }
    Vec::new()
}

pub(super) fn is_contiguous(map: &LineMap, prev: usize, next: usize) -> bool {
    map.source(prev + 1).checked_add(1) == Some(map.source(next + 1))
}

fn collect_rust_stdout_before(
    map: &LineMap, lines: &[&str], error_rows: &[bool], index: usize, floor: usize,
) -> Option<Vec<usize>> {
    let limit = index.saturating_sub(MAX_PRECEDING_SCAN).max(floor);
    let mut cur = index;
    while cur > limit {
        let prev = cur - 1;
        if !is_contiguous(map, prev, cur) || error_rows.get(prev).copied().unwrap_or(false) {
            break;
        }
        let line = lines.get(prev).copied().unwrap_or("");
        if is_rust_test_stdout_header(line) {
            let mut body: Vec<usize> = (prev + 1..index)
                .filter(|&i| lines.get(i).is_some_and(|l| !l.trim().is_empty()))
                .collect();
            let keep_body = MAX_PRECEDING_KEEP.saturating_sub(1);
            if body.len() > keep_body { body.drain(..body.len() - keep_body); }
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(prev);
            out.extend(body);
            return Some(out);
        }
        cur = prev;
    }
    None
}

fn contiguous_non_error_start(
    map: &LineMap, error_rows: &[bool], index: usize, floor: usize,
) -> usize {
    let mut cur = index;
    while cur > floor {
        let prev = cur - 1;
        if !is_contiguous(map, prev, cur) || error_rows.get(prev).copied().unwrap_or(false) {
            break;
        }
        cur = prev;
    }
    cur
}

fn push_owned_go_row(owned: &mut BTreeMap<String, Vec<usize>>, owner: &str, row_idx: usize) {
    if let Some(rows) = owned.get_mut(owner) {
        if rows.len() >= MAX_PRECEDING_KEEP {
            rows.drain(1..2);
        }
        rows.push(row_idx);
    } else if owned.len() < MAX_GO_TRACKED_TESTS {
        let _ = owned.insert(owner.to_owned(), vec![row_idx]);
    }
}

fn collect_orphan_go_before(lines: &[&str], start: usize, index: usize) -> Vec<usize> {
    let limit = index.saturating_sub(MAX_PRECEDING_SCAN).max(start);
    let mut rev = Vec::new();
    let mut cur = index;
    while cur > limit && rev.len() < MAX_PRECEDING_KEEP {
        let prev = cur - 1;
        let line = lines.get(prev).copied().unwrap_or("");
        if BlockKind::parse_go_test_loc(line).is_some() {
            rev.push(prev);
            cur = prev;
        } else {
            break;
        }
    }
    rev.reverse();
    rev
}

fn collect_pytest_before(
    map: &LineMap, lines: &[&str], error_rows: &[bool], index: usize, floor: usize,
) -> Vec<usize> {
    let limit = index.saturating_sub(MAX_PYTEST_SCAN).max(floor);
    let mut rev = Vec::new();
    let mut cur = index;
    while cur > limit {
        let prev = cur - 1;
        if !is_contiguous(map, prev, cur) || error_rows.get(prev).copied().unwrap_or(false) { break; }
        let line = lines.get(prev).copied().unwrap_or("");
        let trimmed = line.trim();
        if trimmed.is_empty() || is_pytest_frame_sep(trimmed) { cur = prev; continue; }
        if is_pytest_test_banner(trimmed) {
            if rev.len() >= MAX_PRECEDING_KEEP { let _ = rev.pop(); }
            rev.push(prev);
            break;
        }
        if line.starts_with("> ") || line.starts_with("    ")
            || is_pytest_caret_line(trimmed) || is_pytest_frame_loc(trimmed)
        {
            if rev.len() < MAX_PRECEDING_KEEP { rev.push(prev); }
            cur = prev;
            continue;
        }
        break;
    }
    rev.reverse();
    rev
}

fn collect_python_file_before(
    map: &LineMap, lines: &[&str], error_rows: &[bool], index: usize, floor: usize,
) -> Option<Vec<usize>> {
    let limit = index.saturating_sub(6).max(floor);
    let mut cur = index;
    while cur > limit {
        let prev = cur - 1;
        if !is_contiguous(map, prev, cur) || error_rows.get(prev).copied().unwrap_or(false) { break; }
        let line = lines.get(prev).copied().unwrap_or("");
        if line.trim_start().starts_with("File \"") {
            let out: Vec<usize> = (prev..index)
                .filter(|&i| lines.get(i).is_some_and(|l| !l.trim().is_empty()))
                .take(MAX_PRECEDING_KEEP)
                .collect();
            return (!out.is_empty()).then_some(out);
        }
        cur = prev;
    }
    None
}

fn collect_js_header_before(
    map: &LineMap, lines: &[&str], error_rows: &[bool], index: usize, floor: usize,
) -> Option<Vec<usize>> {
    let limit = index.saturating_sub(4).max(floor);
    let mut cur = index;
    while cur > limit {
        let prev = cur - 1;
        if !is_contiguous(map, prev, cur) || error_rows.get(prev).copied().unwrap_or(false) { break; }
        let trimmed = lines.get(prev).copied().unwrap_or("").trim();
        if trimmed.starts_with("● ") || trimmed.starts_with("× ") || trimmed.starts_with("✕ ") {
            return Some(vec![prev]);
        }
        cur = prev;
    }
    None
}

fn is_rust_test_failure_anchor(trimmed: &str) -> bool {
    is_rust_panic_header(trimmed)
        || trimmed.starts_with("note: test did not panic")
        || trimmed.starts_with("Error:")
        || trimmed.starts_with("assertion ")
}

fn is_pytest_test_banner(trimmed: &str) -> bool {
    trimmed.len() >= 6 && trimmed.starts_with("__") && trimmed.ends_with("__")
}

fn is_pytest_caret_line(trimmed: &str) -> bool {
    !trimmed.is_empty() && trimmed.bytes().all(|b| matches!(b, b'^' | b'~' | b' '))
}

fn is_pytest_frame_sep(trimmed: &str) -> bool {
    trimmed.len() >= 5 && trimmed.bytes().all(|b| b == b'_' || b == b' ')
}

fn is_pytest_frame_loc(trimmed: &str) -> bool {
    let Some((path, rest)) = trimmed.split_once(':') else {
        return false;
    };
    if !path.ends_with(".py") || path.contains(char::is_whitespace) {
        return false;
    }
    let digits = rest.split(':').next().unwrap_or("");
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}
