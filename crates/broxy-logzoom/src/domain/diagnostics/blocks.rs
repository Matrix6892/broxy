//! Multi-line diagnostic block framing for rustc snippets, panic headers, and assert left/right.

use super::{codes, is_error_line};

/// Active multi-line diagnostic block state shared by digest, triage, and overflow windowing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in super::super) enum BlockKind {
    #[default]
    Idle,
    Rustc,
    PanicHeader,
    Assert,
    Generic,
}

impl BlockKind {
    pub(in super::super) fn from_head(line: &str, next: Option<&str>) -> Self {
        let trimmed = line.trim();
        if is_rustc_head(trimmed, next) {
            Self::Rustc
        } else if is_rust_panic_header(trimmed) {
            Self::PanicHeader
        } else if is_assert_head(trimmed) {
            Self::Assert
        } else {
            Self::Generic
        }
    }
}

/// Advances an active diagnostic block across one contiguous line; returns `None` when the block ends.
pub(in super::super) fn advance_block(kind: BlockKind, line: &str) -> Option<BlockKind> {
    match kind {
        BlockKind::Idle => None,
        BlockKind::PanicHeader => {
            let trimmed = line.trim();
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
        BlockKind::Rustc => is_rustc_gutter(line).then_some(BlockKind::Rustc),
        BlockKind::Assert => (is_assert_continuation(line) || is_stacktrace_continuation(line))
            .then_some(BlockKind::Assert),
        BlockKind::Generic => is_stacktrace_continuation(line).then_some(BlockKind::Generic),
    }
}

pub(in super::super) fn is_rust_panic_header(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("thread '") && trimmed.contains(" panicked at ") && trimmed.ends_with(':')
}

pub(in super::super) fn is_rustc_gutter(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed == "|"
        || trimmed == "..."
        || trimmed.starts_with("| ")
        || trimmed.starts_with("--> ")
        || trimmed.starts_with("= note:")
        || trimmed.starts_with("= help:")
        || trimmed.starts_with("help:")
        || trimmed.starts_with("note:")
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

pub(in super::super) fn is_stacktrace_continuation(line: &str) -> bool {
    let trimmed = line.trim();
    let indented = line.starts_with("  ") || line.starts_with('\t');
    let trace_prefix = [
        "at ",
        "--> ",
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
