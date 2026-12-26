//! Gap-safe backward causal context collectors for test and traceback failures.

use super::super::super::diagnostics::{
    is_pytest_error_line, is_rust_panic_header, is_rust_test_stdout_header,
};
use super::super::super::window::LineMap;

const MAX_PRECEDING_SCAN: usize = 10;
const MAX_PYTEST_SCAN: usize = 16;
pub(super) const MAX_PRECEDING_KEEP: usize = 6;

pub(super) fn collect_preceding(
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    index: usize,
    floor: usize,
) -> Vec<usize> {
    if index <= floor {
        return Vec::new();
    }
    let head = lines.get(index).copied().unwrap_or("");
    let trimmed = head.trim();
    if trimmed.starts_with("--- FAIL:") {
        return collect_go_test_before(map, lines, error_rows, index, floor);
    }
    if is_pytest_error_line(head) {
        return collect_pytest_before(map, lines, error_rows, index, floor);
    }
    if is_rust_test_failure_anchor(trimmed)
        && let Some(rows) = collect_rust_stdout_before(map, lines, error_rows, index, floor)
    {
        return rows;
    }
    if is_python_exception_anchor(trimmed)
        && let Some(rows) = collect_python_file_before(map, lines, error_rows, index, floor)
    {
        return rows;
    }
    if (trimmed.starts_with("AssertionError") || trimmed.starts_with("expect("))
        && let Some(rows) = collect_js_header_before(map, lines, error_rows, index, floor)
    {
        return rows;
    }
    Vec::new()
}

pub(super) fn is_contiguous(map: &LineMap, prev: usize, next: usize) -> bool {
    map.source(prev + 1).checked_add(1) == Some(map.source(next + 1))
}

fn collect_rust_stdout_before(
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    index: usize,
    floor: usize,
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
            if body.len() > keep_body {
                body.drain(..body.len() - keep_body);
            }
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(prev);
            out.extend(body);
            return Some(out);
        }
        cur = prev;
    }
    None
}

fn collect_go_test_before(
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    index: usize,
    floor: usize,
) -> Vec<usize> {
    let limit = index.saturating_sub(MAX_PRECEDING_SCAN).max(floor);
    let mut rev = Vec::new();
    let mut cur = index;
    while cur > limit && rev.len() < MAX_PRECEDING_KEEP {
        let prev = cur - 1;
        if !is_contiguous(map, prev, cur) || error_rows.get(prev).copied().unwrap_or(false) {
            break;
        }
        let line = lines.get(prev).copied().unwrap_or("");
        if line.starts_with("=== RUN ") {
            rev.push(prev);
            break;
        }
        if (line.starts_with("    ") || line.starts_with('\t')) && !line.trim().is_empty() {
            rev.push(prev);
            cur = prev;
            continue;
        }
        break;
    }
    rev.reverse();
    rev
}

fn collect_pytest_before(
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    index: usize,
    floor: usize,
) -> Vec<usize> {
    let limit = index.saturating_sub(MAX_PYTEST_SCAN).max(floor);
    let mut rev = Vec::new();
    let mut cur = index;
    while cur > limit {
        let prev = cur - 1;
        if !is_contiguous(map, prev, cur) || error_rows.get(prev).copied().unwrap_or(false) {
            break;
        }
        let line = lines.get(prev).copied().unwrap_or("");
        let trimmed = line.trim();
        if trimmed.is_empty() || is_pytest_frame_sep(trimmed) {
            cur = prev;
            continue;
        }
        if is_pytest_test_banner(trimmed) {
            if rev.len() >= MAX_PRECEDING_KEEP {
                let _ = rev.pop();
            }
            rev.push(prev);
            break;
        }
        if line.starts_with("> ")
            || line.starts_with("    ")
            || is_pytest_caret_line(trimmed)
            || is_pytest_frame_loc(trimmed)
        {
            if rev.len() < MAX_PRECEDING_KEEP {
                rev.push(prev);
            }
            cur = prev;
            continue;
        }
        break;
    }
    rev.reverse();
    rev
}

fn collect_python_file_before(
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    index: usize,
    floor: usize,
) -> Option<Vec<usize>> {
    let limit = index.saturating_sub(6).max(floor);
    let mut cur = index;
    while cur > limit {
        let prev = cur - 1;
        if !is_contiguous(map, prev, cur) || error_rows.get(prev).copied().unwrap_or(false) {
            break;
        }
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
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    index: usize,
    floor: usize,
) -> Option<Vec<usize>> {
    let limit = index.saturating_sub(4).max(floor);
    let mut cur = index;
    while cur > limit {
        let prev = cur - 1;
        if !is_contiguous(map, prev, cur) || error_rows.get(prev).copied().unwrap_or(false) {
            break;
        }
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

fn is_python_exception_anchor(trimmed: &str) -> bool {
    let head = trimmed.split_once(':').map_or(trimmed, |(h, _)| h).trim();
    !head.is_empty()
        && !head.contains(char::is_whitespace)
        && (head.ends_with("Error") || head.ends_with("Exception"))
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
