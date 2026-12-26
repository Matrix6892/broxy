//! Multi-line diagnostic block framing for rustc snippets, panic headers, assert left/right,
//! Python tracebacks, pytest failures, and JS/TS test assertion blocks.

use super::{codes, is_error_line};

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
        } else if is_assert_head(trimmed) {
            Self::Assert
        } else {
            Self::Generic
        }
    }
}

/// Advances an active diagnostic block across one contiguous line; returns `None` when the block ends.
pub(in super::super) fn advance_block(kind: BlockKind, line: &str) -> Option<BlockKind> {
    let trimmed = line.trim();
    match kind {
        BlockKind::Idle | BlockKind::TracebackDone => None,
        BlockKind::PanicHeader => {
            // A new compiler diagnostic owns its own coordinates and follow-up lines.
            if trimmed.is_empty()
                || is_rustc_head(trimmed, None)
                || is_rust_panic_header(trimmed)
                || trimmed.starts_with("error:")
                || trimmed.starts_with("warning:")
            {
                return None;
            }
            Some(if is_assert_head(trimmed) {
                BlockKind::Assert
            } else {
                BlockKind::Generic
            })
        }
        BlockKind::Rustc => {
            if is_rustc_note_start(trimmed) {
                Some(BlockKind::RustcNote)
            } else if is_rustc_gutter(line) {
                Some(BlockKind::Rustc)
            } else {
                None
            }
        }
        BlockKind::RustcNote => {
            if is_rustc_note_start(trimmed) {
                Some(BlockKind::RustcNote)
            } else if is_rustc_gutter(line) {
                Some(BlockKind::Rustc)
            } else if is_indented_non_empty(line, trimmed) && !is_new_block_boundary(trimmed) {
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
            } else if line.starts_with("  ") || line.starts_with('\t') {
                Some(BlockKind::Traceback)
            } else if is_python_exception_footer(trimmed) {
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

pub(in super::super) fn is_pytest_footer_location(line: &str) -> bool {
    let trimmed = line.trim();
    let Some((path, rest)) = trimmed.split_once(':') else {
        return false;
    };
    if !path.ends_with(".py") || path.contains(char::is_whitespace) {
        return false;
    }
    let Some((digits, tail)) = rest.split_once(':') else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !tail.trim().is_empty()
}

fn is_rustc_gutter(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed == "|"
        || trimmed == "..."
        || trimmed.starts_with("| ")
        || trimmed.starts_with("--> ")
        || trimmed.starts_with("::: ")
        || is_rustc_note_start(trimmed)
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
        "● ",
        "× ",
        "✕ ",
        "❯ ",
        "expect(",
        "Expected:",
        "Received:",
        "Expected substring:",
        "Expected value:",
        "- Expected",
        "+ Received",
        "AssertionError",
        "at ",
    ];
    if PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    if is_js_code_frame_line(line) {
        return true;
    }
    (line.starts_with("- ")
        || line.starts_with("+ ")
        || line.starts_with("  - ")
        || line.starts_with("  + "))
        && !trimmed.starts_with("--- ")
        && !trimmed.starts_with("+++ ")
}

fn is_stacktrace_continuation(line: &str) -> bool {
    let trimmed = line.trim();
    let indented = line.starts_with("  ") || line.starts_with('\t');
    let trace_prefix = [
        "at ",
        "--> ",
        "::: ",
        "| ",
        "Caused by:",
        "File \"",
        "note:",
        "help:",
        "= note:",
        "= help:",
        "stack backtrace:",
    ];
    trimmed == "|"
        || is_assert_continuation(line)
        || trace_prefix
            .iter()
            .any(|prefix| trimmed.starts_with(prefix))
        || (indented
            && (trimmed.contains(':') || trimmed.starts_with("0x"))
            && !is_error_line(trimmed))
}

fn is_rustc_note_start(trimmed: &str) -> bool {
    trimmed.starts_with("= note:")
        || trimmed.starts_with("= help:")
        || trimmed.starts_with("help:")
        || trimmed.starts_with("note:")
}

fn is_indented_non_empty(line: &str, trimmed: &str) -> bool {
    !trimmed.is_empty() && (line.starts_with("  ") || line.starts_with('\t'))
}

fn is_new_block_boundary(trimmed: &str) -> bool {
    is_rustc_head(trimmed, None)
        || is_rust_panic_header(trimmed)
        || is_python_traceback_head(trimmed)
        || trimmed.starts_with("error:")
        || trimmed.starts_with("warning:")
        || trimmed.starts_with("test ")
        || trimmed.starts_with("---- ")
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

fn is_python_exception_footer(trimmed: &str) -> bool {
    if is_rustc_head(trimmed, None)
        || is_rust_panic_header(trimmed)
        || is_python_traceback_head(trimmed)
    {
        return false;
    }
    if is_error_line(trimmed) {
        return true;
    }
    let head = trimmed.split_once(':').map_or(trimmed, |(h, _)| h).trim();
    !head.is_empty()
        && !head.contains(char::is_whitespace)
        && (head.ends_with("Error")
            || head.ends_with("Exception")
            || head.ends_with("Interrupt")
            || head.ends_with("Exit"))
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
