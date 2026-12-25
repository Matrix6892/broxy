//! Single-source diagnostic classifier and multi-line block framing for digest, triage, and window.

mod codes;
pub(super) use codes::CodeMatch;

/// Classified diagnostic signal for a single log line (P3: non-empty typed codes or unclassified).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DiagnosticKind {
    Coded {
        primary: CodeMatch,
        extra: Vec<CodeMatch>,
    },
    Unclassified,
}

/// Active multi-line diagnostic block state shared by digest, triage, and overflow windowing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum BlockKind {
    #[default]
    Idle,
    Rustc,
    PanicHeader,
    Assert,
    Generic,
}

impl BlockKind {
    pub(super) fn from_head(line: &str, next: Option<&str>) -> Self {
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
pub(super) fn advance_block(kind: BlockKind, line: &str) -> Option<BlockKind> {
    match kind {
        BlockKind::Idle => None,
        BlockKind::PanicHeader => {
            let trimmed = line.trim();
            if trimmed.is_empty() {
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

/// Single source of truth for diagnostic line classification across digest, triage, and window.
pub(super) fn classify_line(line: &str) -> Option<DiagnosticKind> {
    let trimmed = line.trim();
    if trimmed.is_empty() || is_progress_record(trimmed) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let text = lower.as_str();
    if is_bare_path(text) {
        return None;
    }
    let has_err = is_shell_error(text) || has_error_word(text);
    let mut typed = codes::detect_typed_codes(trimmed, text, has_err).into_iter();
    if let Some(primary) = typed.next() {
        return Some(DiagnosticKind::Coded {
            primary,
            extra: typed.collect(),
        });
    }
    has_err.then_some(DiagnosticKind::Unclassified)
}

pub(super) fn is_error_line(line: &str) -> bool {
    classify_line(line).is_some()
}

pub(super) fn is_rust_panic_header(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("thread '") && trimmed.contains(" panicked at ") && trimmed.ends_with(':')
}

pub(super) fn is_rustc_gutter(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed == "|"
        || trimmed == "..."
        || trimmed.starts_with("| ")
        || trimmed.starts_with("--> ")
        || trimmed.starts_with("= note:")
        || trimmed.starts_with("= help:")
    {
        return true;
    }
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return false;
    }
    let after = trimmed.get(digits..).unwrap_or("").trim_start_matches(' ');
    after == "|" || after.starts_with("| ")
}

pub(super) fn is_assert_continuation(line: &str) -> bool {
    let trimmed = line.trim_start();
    (line.starts_with(' ') || line.starts_with('\t'))
        && (trimmed.starts_with("left:") || trimmed.starts_with("right:"))
}

fn is_rustc_head(trimmed: &str, next: Option<&str>) -> bool {
    if trimmed.contains("error[E") {
        return true;
    }
    (trimmed.starts_with("error:") || trimmed.starts_with("warning:"))
        && next.is_some_and(|n| n.trim_start().starts_with("--> "))
}

fn is_assert_head(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    codes::has_assertion_failure(&lower)
}

/// Ignore only the counter attached to this marker. Other markers on the line still count.
pub(super) fn zero_count_at(lower: &str, start: usize, len: usize) -> bool {
    zero_after(lower, start, len) || zero_before(lower, start, len)
}

fn zero_after(lower: &str, start: usize, len: usize) -> bool {
    let after_raw = lower.get(start + len..).unwrap_or("");
    let after_ident = after_raw
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    let value = if let Some(rest) = after_ident.trim_start().strip_prefix(['=', ':']) {
        rest
    } else if lower.get(start..start + len) == Some("error")
        && after_raw.starts_with(char::is_whitespace)
        && lower
            .get(..start)
            .and_then(|b| b.split_whitespace().next_back())
            .is_some_and(|w| w.trim_start_matches(['(', '[']) == "os")
    {
        after_raw
    } else {
        return false;
    };
    let token = value
        .trim_start()
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
        .next()
        .unwrap_or("");
    let number = token.trim_end_matches('.');
    !number.is_empty() && number.bytes().all(|b| b == b'0')
}

fn zero_before(lower: &str, start: usize, len: usize) -> bool {
    let before = lower.get(..start).unwrap_or("");
    let before_ident = before
        .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if !before_ident.ends_with(char::is_whitespace) {
        return false;
    }
    let mut fields = before_ident.split_whitespace().rev();
    let Some(last) = fields.next() else { return false };
    let number = last.trim_start_matches(['(', '[']);
    if !number.is_empty() && number.bytes().all(|b| b == b'0') {
        return true;
    }
    // Handle "0 assertions failed" / "0 tests failed" plural zero counters.
    if lower.get(start..start + len) == Some("failed")
        && last.ends_with('s')
        && last.bytes().all(|b| b.is_ascii_alphabetic())
        && let Some(prev) = fields.next()
    {
        let count = prev.trim_start_matches(['(', '[']);
        return !count.is_empty() && count.bytes().all(|b| b == b'0');
    }
    false
}

fn is_progress_record(line: &str) -> bool {
    if line.starts_with("test ") && (line.ends_with(" ... ok") || line.ends_with(" ... ignored")) {
        return true;
    }
    // In these records package names are data, even when a crate is named quick-error.
    let mut fields = line.split_whitespace();
    match (fields.next(), fields.next(), fields.next(), fields.next(), fields.next()) {
        (Some("ok"), Some(_), Some(time), None, None) => {
            time == "(cached)"
                || time
                    .strip_suffix('s')
                    .is_some_and(|n| n.parse::<f64>().is_ok())
        }
        (
            Some("Compiling" | "Checking" | "Downloading" | "Downloaded" | "Fresh"),
            Some(_),
            Some(version),
            loc,
            None,
        ) => {
            let valid_loc = loc.is_none_or(|p| p.starts_with('(') && p.ends_with(')'));
            valid_loc
                && version
                    .strip_prefix('v')
                    .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        }
        _ => false,
    }
}

fn is_shell_error(text: &str) -> bool {
    const SHELL_ERRORS: &[&str] = &[
        "command not found",
        "invalid option",
        "option requires an argument",
        "permission denied",
        "no such file or directory",
        "cannot access",
        "cannot open",
        "segmentation fault",
    ];
    text.starts_with("err:")
        || text.starts_with("sh:")
        || text.starts_with("bash:")
        || SHELL_ERRORS.iter().any(|s| text.contains(s))
}

fn has_error_word(lower: &str) -> bool {
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| {
            let matched = match word {
                "error" | "errors" | "fail" | "failed" | "failure" | "failures"
                | "killed" | "oom" | "fatal" | "critical" | "traceback" => true,
                other => {
                    other.contains("exception")
                        || other.ends_with("error")
                        || ["panic", "segfault", "oomkill"]
                            .iter()
                            .any(|prefix| other.starts_with(prefix))
                }
            };
            if !matched {
                return false;
            }
            lower.substr_range(word).is_some_and(|range| {
                let after = lower.get(range.end..).unwrap_or("");
                let is_header = word == "error"
                    && after.starts_with([':', '['])
                    && !zero_after(lower, range.start, word.len());
                is_header || !zero_count_at(lower, range.start, word.len())
            })
        })
}

pub(super) fn is_stacktrace_continuation(line: &str) -> bool {
    let trimmed = line.trim_start();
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

/// The token has already been trimmed and ASCII case-folded.
fn is_bare_path(line: &str) -> bool {
    if !line.contains('/') || line.contains(char::is_whitespace) {
        return false;
    }
    let Some((prefix, suffix)) = line.split_once(':') else {
        return true;
    };
    // A severity/shell prefix or a source location can directly adjoin a path.
    if !prefix.contains('/') && (matches!(prefix, "err" | "sh" | "bash") || has_error_word(prefix))
    {
        return false;
    }
    !suffix
        .split(':')
        .any(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()))
        && !line.contains(":error:")
}

/// Fold only exact adjacent diagnostic lines. Data records and near misses stay literal.
#[must_use]
pub fn fold_diagnostics(text: &str) -> Option<String> {
    fold_runs(text, diagnostic, |_| false)
}

pub(super) fn fold_runs(text: &str, eligible: impl Fn(&str) -> bool, omit: impl Fn(&str) -> bool) -> Option<String> {
    let mut lines = text.split_inclusive('\n').peekable();
    let mut out = String::new();
    let mut copied = 0;
    while let Some(line) = lines.next() {
        if lines.peek() != Some(&line) || !eligible(line) { continue; }
        let mut count = 1;
        while lines.next_if_eq(&line).is_some() { count += 1; }
        if count < 3 { continue; }
        let start = text.substr_range(line)?.start;
        out.push_str(&text[copied..start]);
        if !omit(line) { out.push_str(&format!("[x{count}] {line}")); }
        copied = start + count * line.len();
    }
    if copied == 0 { return None; }
    out.push_str(&text[copied..]);
    Some(out)
}

pub(super) fn diagnostic(line: &str) -> bool {
    matches!(line.split_once(' '), Some(("INFO" | "WARN" | "ERROR" | "DEBUG" | "TRACE" | "FATAL", _)))
}
