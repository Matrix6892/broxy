//! Positive single-source language-ownership grammars for Python/pytest, JS/Node, Go test,
//! Rust assertions, and rustc diagnostics shared across `diagnostics`, `triage`, and `digest`.

use super::{is_pytest_error_line, is_python_traceback_head, is_rust_panic_header};

impl super::BlockKind {
    /// Strict Python exception headline/footer (`<ExcName>[: <msg>]` or `<mod.ExcName>[: <msg>]`).
    pub(in super::super::super) fn is_strict_python_exception(trimmed: &str) -> bool {
        parse_python_exception_head(trimmed, false).is_some()
    }

    /// Parses a Python traceback frame header `File "<path>", line <N>...` (repo or external).
    pub(in super::super::super) fn parse_python_file_frame(trimmed: &str) -> Option<(&str, usize)> {
        let (raw_path, after_quote) = trimmed.strip_prefix("File \"")?.split_once("\", line ")?;
        let digits = after_quote.split(|c: char| !c.is_ascii_digit()).next()?;
        let line_no = digits.parse::<usize>().ok().filter(|&n| n > 0)?;
        (!raw_path.is_empty()).then_some((raw_path, line_no))
    }

    /// Visual indentation width (spaces = 1, tabs = 4) shared across traceback and rustc scanners.
    pub(in super::super::super) fn leading_ws_len(line: &str) -> usize {
        line.bytes().take_while(|&b| b == b' ' || b == b'\t')
            .fold(0usize, |w, b| w.saturating_add(if b == b'\t' { 4 } else { 1 }))
    }

    /// Advances a Python traceback while tracking active `File "..."` indent so source code lines
    /// after `File` (such as `    expect(x)`) stay attached without absorbing peer foreign blocks.
    pub(in super::super::super) fn step_traceback(
        base_indent: usize, file_indent: &mut Option<usize>, line: &str,
    ) -> Option<Self> {
        let trimmed = line.trim();
        if trimmed.is_empty() { return None; }
        let indent = Self::leading_ws_len(line);
        if indent == base_indent && Self::is_strict_python_exception(trimmed) {
            return Some(Self::TracebackDone);
        }
        if indent <= base_indent { return None; }
        if Self::parse_python_file_frame(trimmed).is_some() {
            *file_indent = Some(indent);
            return Some(Self::Traceback);
        }
        // Only the first source line after a frame belongs to its code slot.
        let in_code_slot = file_indent.take().is_some_and(|fi| indent > fi);
        let blocked = if in_code_slot { Self::is_traceback_code_boundary(line) } else { Self::is_indented_block_boundary(line) };
        if blocked { return None; }
        Some(Self::Traceback)
    }

    /// Returns the `.py` path from a strict pytest failure summary or item status line.
    pub(in super::super::super) fn pytest_failed_file(line: &str) -> Option<&str> {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("FAILED ") {
            let (path, tail) = parse_pytest_nodeid(rest)?;
            return (tail.is_empty() || tail.starts_with(" - ")).then_some(path);
        }
        let (path, tail) = parse_pytest_nodeid(trimmed)?;
        let after = tail.strip_prefix(" FAILED")?;
        (after.is_empty() || after.trim_start().starts_with('[')).then_some(path)
    }

    pub(in super::super::super) fn is_pytest_failed_line(line: &str) -> bool {
        Self::pytest_failed_file(line).is_some()
    }

    /// Parses a strict pytest `ReprFileLocation` footer: `<path>.py:<line>: <ExcTypeName>`.
    pub(in super::super::super) fn parse_pytest_footer(line: &str) -> Option<(&str, usize, &str)> {
        let (path, line_no, tail) = py_file_line_tail(line.trim())?;
        is_python_exception_typename(tail, true).then_some((path, line_no, tail))
    }

    /// Extracts the declared exception or pytest outcome type from an `E   ...` line.
    pub(in super::super::super) fn pytest_error_exception(line: &str) -> Option<&str> {
        let body = line.strip_prefix("E   ")?.trim();
        if body == "assert" || body.starts_with("assert ") || body.starts_with("assert(") {
            return Some("AssertionError");
        }
        parse_python_exception_head(body, true)
    }

    /// Verifies exact or dot-qualified suffix match between `E   ` exception and pytest footer.
    pub(in super::super::super) fn pytest_exception_compatible(source: &str, footer: &str) -> bool {
        source == footer
            || source.strip_suffix(footer).is_some_and(|p| p.ends_with('.'))
            || footer.strip_suffix(source).is_some_and(|p| p.ends_with('.'))
    }

    /// Verifies that `line` is a strict pytest footer compatible with the block's `source_exc`.
    pub(in super::super::super) fn is_compatible_pytest_footer(
        source_exc: Option<&str>, line: &str,
    ) -> bool {
        source_exc.is_some_and(|src| {
            Self::parse_pytest_footer(line)
                .is_some_and(|(_, _, footer_exc)| Self::pytest_exception_compatible(src, footer_exc))
        })
    }

    /// Parses a strict Go `--- FAIL: <TestName> [(<duration>)]` line, returning `<TestName>`.
    pub(in super::super::super) fn parse_go_fail_name(line: &str) -> Option<&str> {
        strip_go_prefix(line.trim(), "--- FAIL:").and_then(parse_go_status_name)
    }

    pub(in super::super::super) fn parse_go_run_name(line: &str) -> Option<&str> {
        strip_go_prefix(line.trim(), "=== RUN").filter(|name| is_go_test_name(name))
    }

    pub(in super::super::super) fn parse_go_resume_name(line: &str) -> Option<&str> {
        let trimmed = line.trim();
        strip_go_prefix(trimmed, "=== CONT")
            .or_else(|| strip_go_prefix(trimmed, "=== NAME"))
            .filter(|name| is_go_test_name(name))
    }

    pub(in super::super::super) fn parse_go_non_fail_done(line: &str) -> Option<&str> {
        let trimmed = line.trim();
        strip_go_prefix(trimmed, "--- PASS:")
            .or_else(|| strip_go_prefix(trimmed, "--- SKIP:"))
            .and_then(parse_go_status_name)
    }

    pub(in super::super::super) fn is_go_control_header(trimmed: &str) -> bool {
        const PREFIXES: &[&str] = &[
            "=== RUN", "=== CONT", "=== NAME", "=== PAUSE", "--- PASS:", "--- SKIP:", "--- FAIL:",
        ];
        PREFIXES.iter().any(|p| strip_go_prefix(trimmed, p).is_some())
            || Self::is_go_package_boundary(trimmed)
    }

    pub(in super::super::super) fn parse_go_test_loc(line: &str) -> Option<(&str, usize)> {
        if !(line.starts_with("    ") || line.starts_with('\t')) { return None; }
        let first = line.split_whitespace().next()?.strip_suffix(':')?;
        let (raw_path, digits) = first.rsplit_once(':')?;
        let line_no = digits.parse::<usize>().ok()?;
        (raw_path.ends_with(".go") && line_no > 0).then_some((raw_path, line_no))
    }

    pub(in super::super::super) fn is_go_package_boundary(trimmed: &str) -> bool {
        matches!(trimmed, "PASS" | "FAIL")
            || trimmed.starts_with("FAIL\t") || trimmed.starts_with("ok\t") || trimmed.starts_with("ok  ")
    }

    /// Identifies non-Rust coded diagnostic/exception headlines (Python, pytest, JS/Node, Go)
    /// so Rust assert/rustc excerpt collectors can never cross language boundaries.
    pub(in super::super::super) fn is_foreign_coded_line(raw: &str) -> bool {
        Self::is_hard_foreign_coded_line(raw) || raw.trim().starts_with("expect(")
    }

    /// Foreign diagnostic headlines excluding bare `expect(...)` calls (valid Python frame code).
    pub(in super::super::super) fn is_hard_foreign_coded_line(raw: &str) -> bool {
        let trimmed = raw.trim();
        is_pytest_error_line(raw)
            || is_pytest_error_line(trimmed)
            || Self::is_pytest_failed_line(trimmed)
            || is_pytest_footer_location(trimmed)
            || is_python_loc_exception_line(trimmed)
            || is_python_traceback_head(trimmed)
            || Self::is_strict_python_exception(trimmed)
            || is_js_harness_head(trimmed)
            || Self::parse_go_fail_name(trimmed).is_some()
    }

    /// Positive grammar for Rust assertion failure headlines (`std`/`core`/`proptest`/legacy panic).
    pub(in super::super::super) fn is_rust_assert_head(raw: &str) -> bool {
        let trimmed = raw.trim();
        if Self::is_foreign_coded_line(raw) {
            return false;
        }
        if let Some(after_thread) = trimmed.strip_prefix("thread '")
            && let Some((_, body)) = after_thread.split_once(" panicked at ")
        {
            return starts_with_rust_assert_body(body.trim_start_matches(['\'', '"']));
        }
        if let Some(body) = trimmed.strip_prefix("panicked at ") {
            return starts_with_rust_assert_body(body.trim_start_matches(['\'', '"']));
        }
        let body = trimmed.strip_prefix("Test failed: ").unwrap_or(trimmed);
        let body = strip_rust_loc_prefix(body).unwrap_or(body);
        starts_with_rust_assert_body(body)
    }

    /// Positive grammar for rustc `error[Edddd]` headlines, excluding foreign coded errors and asserts.
    pub(in super::super::super) fn is_rustc_diagnostic_head(raw: &str) -> bool {
        let trimmed = raw.trim();
        if Self::is_foreign_coded_line(raw)
            || Self::is_rust_assert_head(raw)
            || is_rust_panic_header(trimmed)
        {
            return false;
        }
        trimmed
            .split_once("error[E")
            .is_some_and(|(prefix, _)| !super::is_assert_head(prefix))
    }
}

/// Strict pytest `ReprFileLocation` footer check: `<path>.py:<positive_line>: <ExcTypeName>`.
/// Rejects mypy/ruff/flake8/grep tails (`error: ...`, column numbers, `: <msg>` tails, etc.).
pub(in super::super::super) fn is_pytest_footer_location(line: &str) -> bool {
    super::BlockKind::parse_pytest_footer(line).is_some()
}

fn is_python_loc_exception_line(trimmed: &str) -> bool {
    py_file_line_tail(trimmed)
        .is_some_and(|(_, _, tail)| super::BlockKind::is_strict_python_exception(tail))
}

fn parse_python_exception_head(s: &str, allow_pytest_outcome: bool) -> Option<&str> {
    let (head, tail_ok) = match s.split_once(':') {
        Some((h, rest)) => (h, rest.is_empty() || rest.starts_with(' ')),
        None => (s, true),
    };
    (tail_ok && is_python_exception_typename(head, allow_pytest_outcome)).then_some(head)
}

fn py_file_line_tail(trimmed: &str) -> Option<(&str, usize, &str)> {
    let (path, rest) = trimmed.split_once(':')?;
    let stem = path.strip_suffix(".py")?;
    if stem.is_empty() || stem.ends_with(['/', '.']) || path.starts_with('-') || path.contains(char::is_whitespace) {
        return None;
    }
    let (digits, tail) = rest.split_once(':')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let line_no = digits.parse::<usize>().ok().filter(|&n| n > 0)?;
    let after_space = tail.strip_prefix(' ')?.trim();
    (!after_space.is_empty()).then_some((path, line_no, after_space))
}

fn is_python_exception_typename(head: &str, allow_pytest_outcome: bool) -> bool {
    if head.is_empty() || head.contains(char::is_whitespace) { return false; }
    let (mut has_dot, mut last) = (false, "");
    for part in head.split('.') {
        let mut bytes = part.bytes();
        let valid = bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid { return false; }
        has_dot |= !last.is_empty();
        last = part;
    }
    is_python_exception_class(last, has_dot, allow_pytest_outcome)
}

fn is_python_exception_class(name: &str, has_module_prefix: bool, allow_pytest_outcome: bool) -> bool {
    if !name.as_bytes().first().is_some_and(u8::is_ascii_uppercase) { return false; }
    let err = name.ends_with("Error") && (name.len() > "Error".len() || has_module_prefix);
    let warn = name.ends_with("Warning") && (name.len() > "Warning".len() || has_module_prefix);
    let outcome = allow_pytest_outcome && matches!(name, "Failed" | "Skipped" | "XFailed");
    err || warn || outcome || name.ends_with("Exception") || name.ends_with("ExceptionGroup")
        || name.ends_with("Interrupt") || name.ends_with("Exit")
        || matches!(name, "StopIteration" | "StopAsyncIteration")
}

fn parse_pytest_nodeid(s: &str) -> Option<(&str, &str)> {
    let (path, after_sep) = s.split_once("::")?;
    let stem = path.strip_suffix(".py")?;
    let valid_path = !stem.is_empty() && !stem.ends_with(['/', '.']) && !path.starts_with('-')
        && !path.contains(':') && path.bytes().all(|b| !b.is_ascii_whitespace() && !b.is_ascii_control());
    if !valid_path || !after_sep.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let (mut depth, mut end) = (0usize, after_sep.len());
    for (idx, ch) in after_sep.char_indices() {
        match ch {
            '[' => depth = depth.checked_add(1)?,
            ']' => depth = depth.checked_sub(1)?,
            c if c.is_ascii_whitespace() && depth == 0 => { end = idx; break; }
            c if c.is_control() => return None,
            _ => {}
        }
    }
    (depth == 0 && end > 0).then(|| (path, after_sep.get(end..).unwrap_or("")))
}

fn strip_go_prefix<'a>(trimmed: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = trimmed.strip_prefix(prefix)?;
    (prefix.ends_with(':') || rest.is_empty() || rest.starts_with(char::is_whitespace))
        .then(|| rest.trim())
}

fn parse_go_status_name(rest: &str) -> Option<&str> {
    let (name, tail) = rest.split_once(char::is_whitespace).map_or((rest, ""), |(n, t)| (n, t.trim()));
    let valid_tail = if tail.is_empty() {
        !name.contains('/') || ["Test", "Benchmark", "Fuzz", "Example"].iter().any(|p| name.starts_with(p))
    } else {
        tail.strip_prefix('(').and_then(|s| s.strip_suffix(')'))
            .is_some_and(|i| !i.is_empty() && !i.contains(char::is_whitespace))
    };
    (is_go_test_name(name) && valid_tail).then_some(name)
}

fn is_go_test_name(name: &str) -> bool {
    match name.split_once('/') {
        Some((root, sub)) => is_go_ident(root) && !sub.is_empty() && sub.chars().all(|c| !c.is_whitespace() && !c.is_control()),
        None => is_go_ident(name),
    }
}

fn is_go_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
        && chars.all(|c| c.is_alphanumeric() || c == '_')
}

fn is_js_harness_head(trimmed: &str) -> bool {
    const PREFIXES: &[&str] = &["Error:", "FAIL ", "FAIL\t", "● ", "× ", "✕ ", "❯ "];
    is_node_coded_error(trimmed)
        || PREFIXES.iter().any(|p| trimmed.starts_with(p))
        || trimmed.strip_prefix("Uncaught ").is_some_and(|rest| {
            rest.starts_with("Error:")
                || super::BlockKind::is_strict_python_exception(rest)
                || is_node_coded_error(rest)
        })
}

fn is_node_coded_error(trimmed: &str) -> bool {
    let Some((head, rest)) = trimmed.split_once(" [") else { return false; };
    let Some((code, after)) = rest.split_once(']') else { return false; };
    let valid_head = head == "Error" || is_python_exception_typename(head, false);
    let valid_code = !code.is_empty()
        && code.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    valid_head && valid_code && (after.is_empty() || after.starts_with(':'))
}

fn starts_with_rust_assert_body(body: &str) -> bool {
    body.starts_with("assertion failed") || body.starts_with("assertion `")
        || body.starts_with("Assertion failed") || body.starts_with("failed assertion")
}

fn strip_rust_loc_prefix(trimmed: &str) -> Option<&str> {
    let (path, rest) = trimmed.split_once(':')?;
    if !path.ends_with(".rs") || path.contains(char::is_whitespace) { return None; }
    let (line_digits, after_line) = rest.split_once(':')?;
    if line_digits.is_empty() || !line_digits.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let after = if let Some((col_digits, after_col)) = after_line.split_once(':')
        && !col_digits.is_empty()
        && col_digits.bytes().all(|b| b.is_ascii_digit())
    { after_col } else { after_line };
    Some(after.trim_start())
}
