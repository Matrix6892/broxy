//! Single-source diagnostic classifier and multi-line block framing for digest, triage, and window.

mod blocks;
mod codes;
mod http;
mod safe_value;
mod zero;

pub(super) use blocks::{
    BlockKind, advance_block, is_assert_continuation, is_js_test_continuation,
    is_pytest_error_line, is_pytest_footer_location, is_python_traceback_head,
    is_rust_panic_header, is_rust_test_stdout_header,
};
pub(super) use codes::CodeMatch;
pub(super) use safe_value::{
    is_safe_closed_quote_tail, is_safe_diagnostic_prefix, is_safe_diagnostic_token,
};
use zero::{zero_after, zero_count_at};

/// Classified diagnostic signal for a single log line (P3: non-empty typed codes or unclassified).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DiagnosticKind {
    Coded {
        primary: CodeMatch,
        extra: Vec<CodeMatch>,
    },
    Unclassified,
}

/// Single source of truth for diagnostic line classification across digest, triage, and window.
pub(super) fn classify_line(line: &str) -> Option<DiagnosticKind> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !has_diagnostic_candidate(trimmed) || is_progress_record(trimmed) {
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

/// Zero-allocation sound prefilter covering every trigger word/prefix across all rules.
fn has_diagnostic_candidate(trimmed: &str) -> bool {
    trimmed
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| word.len() >= 2 && is_trigger_word(word))
}

fn is_trigger_word(word: &str) -> bool {
    let bytes = word.as_bytes();
    if bytes.len() >= 3
        && bytes.first() == Some(&b'E')
        && bytes.get(1).is_some_and(u8::is_ascii_uppercase)
    {
        return true;
    }
    if bytes.len() >= 5 && ends_with_ascii_ci(bytes, b"error") {
        return true;
    }
    if bytes.len() >= 9 && contains_ascii_ci(bytes, b"exception") {
        return true;
    }
    match bytes.first().map(u8::to_ascii_lowercase) {
        Some(b'a') => matches_any_ci(word, &["address", "assert", "assertion", "assertions"]),
        Some(b'b') => matches_any_ci(word, &["bash", "broken"]),
        Some(b'c') => matches_any_ci(word, &["cannot", "command", "critical"]),
        Some(b'd') => matches_any_ci(word, &["decode", "denied", "directory"]),
        Some(b'e') => matches_any_ci(word, &["err", "errors", "exist"]),
        Some(b'f') => matches_any_ci(word, &["fail", "failed", "failure", "failures", "fatal"]),
        Some(b'h') => word.eq_ignore_ascii_case("http"),
        Some(b'i') => word.eq_ignore_ascii_case("invalid"),
        Some(b'j') => word.eq_ignore_ascii_case("jq"),
        Some(b'k') => word.eq_ignore_ascii_case("killed"),
        Some(b'm') => matches_any_ci(word, &["malformed", "memory"]),
        Some(b'o') => word.eq_ignore_ascii_case("oom") || starts_with_ascii_ci(bytes, b"oomkill"),
        Some(b'p') => {
            starts_with_ascii_ci(bytes, b"panic")
                || matches_any_ci(word, &["parse", "parsing", "pipe"])
        }
        Some(b'r') => matches_any_ci(word, &["refused", "requires", "reset"]),
        Some(b's') => {
            starts_with_ascii_ci(bytes, b"segfault")
                || matches_any_ci(
                    word,
                    &["segmentation", "sh", "sigsegv", "status", "syntax"],
                )
        }
        Some(b't') => matches_any_ci(word, &["timed", "timeout", "timeouts", "traceback"]),
        _ => false,
    }
}

fn matches_any_ci(word: &str, candidates: &[&str]) -> bool {
    candidates.iter().any(|c| word.eq_ignore_ascii_case(c))
}

fn starts_with_ascii_ci(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn ends_with_ascii_ci(bytes: &[u8], suffix: &[u8]) -> bool {
    bytes
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| bytes.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn contains_ascii_ci(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

pub(super) fn is_error_line(line: &str) -> bool {
    classify_line(line).is_some()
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
                // A negated component of a snake_case identifier is data. Keep
                // scanning the rest of the line for an independent diagnostic.
                if word == "error" && after.starts_with('_')
                    && let Some(prefix) = lower.get(..range.start).and_then(|s| s.strip_suffix("non_"))
                    && !prefix.ends_with(char::is_alphanumeric)
                {
                    return false;
                }
                let is_header = word == "error"
                    && after.starts_with([':', '['])
                    && !zero_after(lower, range.start, word.len());
                is_header || !zero_count_at(lower, range.start, word.len())
            })
        })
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
