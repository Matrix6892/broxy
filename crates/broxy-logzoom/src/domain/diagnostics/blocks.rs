//! Multi-line diagnostic block framing for rustc snippets, panic headers, assert left/right,
//! Python tracebacks, pytest failures, and JS/TS test assertion blocks.

use super::{codes, is_error_line};

mod grammar;
pub(in super::super) use grammar::is_pytest_footer_location;

/// Active multi-line diagnostic block state shared by digest, triage, sections, and overflow window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in super::super) enum BlockKind {
    #[default]
    Idle,
    Rustc,
    RustcNote,
    PanicHeader,
    Assert,
    Traceback,
    TracebackDone,
    PytestError,
    JsTestFailure,
    Generic,
}

impl BlockKind {
    pub(in super::super) fn from_head(line: &str, next: Option<&str>) -> Self {
        let trimmed = line.trim();
        if is_rustc_head(trimmed, next) {
            Self::Rustc
        } else if is_rust_panic_header(trimmed) {
            Self::PanicHeader
        } else if is_python_traceback_head(trimmed) {
            Self::Traceback
        } else if is_pytest_error_line(line) {
            Self::PytestError
        } else if is_js_test_fail_head(trimmed, next) {
            Self::JsTestFailure
        } else if Self::is_pytest_failed_line(trimmed) {
            Self::Generic
        } else if is_assert_head(trimmed) {
            Self::Assert
        } else {
            Self::Generic
        }
    }
    pub(in super::super) fn is_rustc_note_start(trimmed: &str) -> bool {
        trimmed.starts_with("= note:")
            || trimmed.starts_with("= help:")
            || trimmed.starts_with("help:")
            || trimmed.starts_with("note:")
    }

    /// Single-source boundary stopping indented continuations from crossing into a new block.
    pub(in super::super) fn is_indented_block_boundary(raw: &str) -> bool {
        Self::is_traceback_code_boundary(raw) || raw.trim().starts_with("expect(")
    }

    /// Boundary inside a Python traceback code slot after `File "..."`: allows `expect(...)` calls.
    pub(in super::super) fn is_traceback_code_boundary(raw: &str) -> bool {
        let trimmed = raw.trim();
        is_hard_common_block_boundary(raw, trimmed)
            || Self::is_rust_assert_head(raw)
            || is_standalone_diagnostic_prefix(trimmed)
    }

    /// Advances a pytest `E   ...` block while enforcing source-to-footer exception compatibility.
    pub(in super::super) fn step_pytest_error<'a>(
        source_exc: &mut Option<&'a str>,
        line: &'a str,
    ) -> Option<Self> {
        if is_pytest_error_line(line) {
            if source_exc.is_none() { *source_exc = Self::pytest_error_exception(line); }
            Some(Self::PytestError)
        } else if Self::is_compatible_pytest_footer(*source_exc, line) {
            Some(Self::TracebackDone)
        } else {
            is_stacktrace_continuation(line).then_some(Self::PytestError)
        }
    }
}

/// Advances an active diagnostic block across one contiguous line; returns `None` when the block ends.
pub(in super::super) fn advance_block(kind: BlockKind, line: &str) -> Option<BlockKind> {
    let trimmed = line.trim();
    match kind {
        BlockKind::Idle | BlockKind::TracebackDone => None,
        BlockKind::PanicHeader => {
            if trimmed.is_empty() || is_common_block_boundary(line, trimmed) {
                return None;
            }
            Some(if is_assert_head(trimmed) { BlockKind::Assert } else { BlockKind::Generic })
        }
        BlockKind::Rustc => {
            if BlockKind::is_rustc_note_start(trimmed) {
                Some(BlockKind::RustcNote)
            } else if is_rustc_gutter(line) {
                Some(BlockKind::Rustc)
            } else {
                None
            }
        }
        BlockKind::RustcNote => {
            if BlockKind::is_rustc_note_start(trimmed) {
                Some(BlockKind::RustcNote)
            } else if is_rustc_gutter(line) {
                Some(BlockKind::Rustc)
            } else if is_rustc_note_continuation(line, trimmed) {
                Some(BlockKind::RustcNote)
            } else {
                None
            }
        }
        BlockKind::Assert => (is_assert_continuation(line)
            || is_proptest_continuation(line)
            || is_js_test_continuation(line)
            || is_stacktrace_continuation(line))
        .then_some(BlockKind::Assert),
        BlockKind::Traceback => {
            if trimmed.is_empty() {
                None
            } else if is_indented_non_empty(line, trimmed) {
                let blocked = if line.starts_with("    ") || line.starts_with('\t') {
                    BlockKind::is_traceback_code_boundary(line)
                } else {
                    BlockKind::is_indented_block_boundary(line)
                };
                (!blocked).then_some(BlockKind::Traceback)
            } else if BlockKind::is_strict_python_exception(trimmed) {
                Some(BlockKind::TracebackDone)
            } else {
                None
            }
        }
        BlockKind::PytestError => {
            if is_pytest_error_line(line) {
                Some(BlockKind::PytestError)
            } else if is_pytest_footer_location(trimmed) {
                Some(BlockKind::TracebackDone)
            } else if is_stacktrace_continuation(line) {
                Some(BlockKind::PytestError)
            } else {
                None
            }
        }
        BlockKind::JsTestFailure => is_js_test_continuation(line).then_some(BlockKind::JsTestFailure),
        BlockKind::Generic => {
            (is_proptest_continuation(line) || is_stacktrace_continuation(line))
                .then_some(BlockKind::Generic)
        }
    }
}

pub(in super::super) fn is_rust_panic_header(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("thread '") && trimmed.contains(" panicked at ") && trimmed.ends_with(':')
}

pub(in super::super) fn is_rust_test_stdout_header(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("---- ")
        && trimmed.ends_with(" stdout ----")
        && trimmed.len() > "----  stdout ----".len()
}

pub(in super::super) fn is_python_traceback_head(line: &str) -> bool {
    line.trim() == "Traceback (most recent call last):"
}

pub(in super::super) fn is_pytest_error_line(line: &str) -> bool {
    line.starts_with("E   ")
}

fn is_rustc_gutter(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed == "|"
        || trimmed == "..."
        || trimmed.starts_with("| ")
        || trimmed.starts_with("--> ")
        || trimmed.starts_with("::: ")
        || BlockKind::is_rustc_note_start(trimmed)
    {
        return true;
    }
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return false;
    }
    let after = trimmed.get(digits..).unwrap_or("").trim_start_matches(' ');
    after == "|"
        || after.starts_with("| ")
        || after.starts_with("+ ")
        || after.starts_with("- ")
        || after.starts_with("~ ")
}

pub(in super::super) fn is_assert_continuation(line: &str) -> bool {
    let trimmed = line.trim_start();
    (line.starts_with(' ') || line.starts_with('\t'))
        && (trimmed.starts_with("left:") || trimmed.starts_with("right:"))
}

pub(in super::super) fn is_js_test_continuation(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "● ", "× ", "✕ ", "❯ ", "expect(", "Expected:", "Received:", "Expected substring:",
        "Expected value:", "- Expected", "+ Received", "AssertionError", "at ",
    ];
    if PREFIXES.iter().any(|p| trimmed.starts_with(p)) || is_js_code_frame_line(line) {
        return true;
    }
    (line.starts_with("- ") || line.starts_with("+ ") || line.starts_with("  - ") || line.starts_with("  + "))
        && !trimmed.starts_with("--- ")
        && !trimmed.starts_with("+++ ")
}

fn is_stacktrace_continuation(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || BlockKind::is_indented_block_boundary(line) {
        return false;
    }
    let indented = line.starts_with("  ") || line.starts_with('\t');
    const TRACE_PREFIX: &[&str] = &[
        "at ", "--> ", "::: ", "| ", "Caused by:", "File \"", "note:", "help:", "= note:",
        "= help:", "stack backtrace:",
    ];
    trimmed == "|"
        || is_assert_continuation(line)
        || TRACE_PREFIX.iter().any(|prefix| trimmed.starts_with(prefix))
        || (indented && (trimmed.contains(':') || trimmed.starts_with("0x")) && !is_error_line(trimmed))
}

fn is_indented_non_empty(line: &str, trimmed: &str) -> bool {
    !trimmed.is_empty() && (line.starts_with("  ") || line.starts_with('\t'))
}

fn is_common_block_boundary(raw: &str, trimmed: &str) -> bool {
    is_hard_common_block_boundary(raw, trimmed) || trimmed.starts_with("expect(")
}

fn is_hard_common_block_boundary(raw: &str, trimmed: &str) -> bool {
    is_rustc_head(trimmed, None)
        || is_rust_panic_header(trimmed)
        || BlockKind::is_hard_foreign_coded_line(raw)
        || BlockKind::is_go_control_header(trimmed)
        || is_rust_test_stdout_header(trimmed)
        || is_cargo_test_line(trimmed)
        || trimmed.starts_with("error:")
        || trimmed.starts_with("warning:")
}

fn is_rustc_note_continuation(line: &str, trimmed: &str) -> bool {
    is_indented_non_empty(line, trimmed)
        && !BlockKind::is_indented_block_boundary(line)
        && BlockKind::parse_go_test_loc(line).is_none()
        && !is_error_line_outside_backticks(trimmed)
}

fn is_error_line_outside_backticks(trimmed: &str) -> bool {
    if !trimmed.contains('`') { return is_error_line(trimmed); }
    let mut outside = String::with_capacity(trimmed.len());
    let mut rest = trimmed;
    while let Some((before, after_open)) = rest.split_once('`') {
        outside.push_str(before);
        outside.push(' ');
        let Some((_, after_close)) = after_open.split_once('`') else {
            outside.push('`');
            outside.push_str(after_open);
            rest = "";
            break;
        };
        rest = after_close;
    }
    outside.push_str(rest);
    is_error_line(&outside)
}

fn is_cargo_test_line(trimmed: &str) -> bool {
    trimmed.starts_with("test result:")
        || (trimmed.starts_with("test ")
            && (trimmed.ends_with(" ... ok")
                || trimmed.ends_with(" ... ignored")
                || trimmed.contains(" ... FAILED")))
}

fn is_standalone_diagnostic_prefix(trimmed: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "FAILED ", "ERROR:", "ERROR ", "FATAL:", "FATAL ", "PANIC:", "PANIC ", "panic:",
    ];
    PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

fn is_proptest_continuation(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("minimal failing input:")
        || trimmed.starts_with("Test failed:")
        || (is_indented_non_empty(line, trimmed)
            && (trimmed.starts_with("successes:")
                || trimmed.starts_with("local rejects:")
                || trimmed.starts_with("global rejects:")))
}

fn is_js_test_fail_head(trimmed: &str, next: Option<&str>) -> bool {
    (trimmed.starts_with("FAIL ") || trimmed.starts_with("FAIL\t"))
        && next.is_some_and(|n| {
            n.trim().is_empty() || is_js_test_continuation(n) || is_error_line(n)
        })
}

fn is_js_code_frame_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    let rest = trimmed
        .strip_prefix("> ")
        .map_or(trimmed, str::trim_start);
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 {
        let after = rest.get(digits..).unwrap_or("").trim_start_matches(' ');
        return after == "|" || after.starts_with("| ");
    }
    (line.starts_with("  ") || line.starts_with('\t'))
        && (trimmed == "|" || trimmed.starts_with("| "))
}

fn is_rustc_head(trimmed: &str, next: Option<&str>) -> bool {
    if BlockKind::is_foreign_coded_line(trimmed) || BlockKind::is_rust_assert_head(trimmed) {
        return false;
    }
    // A diagnostic quoted by an assertion or panic belongs to that enclosing block.
    if let Some((prefix, _)) = trimmed.split_once("error[E") {
        return !is_assert_head(prefix) && !is_rust_panic_header(trimmed);
    }
    (trimmed.starts_with("error:") || trimmed.starts_with("warning:"))
        && next.is_some_and(|n| n.trim_start().starts_with("--> "))
}

fn is_assert_head(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    codes::has_assertion_failure(&lower)
}
