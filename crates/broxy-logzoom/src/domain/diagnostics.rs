/// Ignore only the counter attached to this marker. Other markers on the line still count.
fn zero_count(before: &str, after: &str) -> bool {
    if let Some(value) = after.trim_start().strip_prefix(['=', ':']) {
        let number = value
            .trim_start()
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
            .next()
            .unwrap_or("");
        return !number.is_empty() && number.bytes().all(|b| b == b'0');
    }
    before.ends_with(char::is_whitespace)
        && before.split_whitespace().next_back().is_some_and(|field| {
            let number = field.trim_start_matches(['(', '[']);
            !number.is_empty() && number.bytes().all(|b| b == b'0')
        })
}

fn is_progress_record(line: &str) -> bool {
    if line.starts_with("test ") && line.ends_with(" ... ok") {
        return true;
    }
    // In these records package names are data, even when a crate is named quick-error.
    let mut fields = line.split_whitespace();
    match (fields.next(), fields.next(), fields.next(), fields.next()) {
        (Some("ok"), Some(_), Some(time), None) => {
            time == "(cached)"
                || time
                    .strip_suffix('s')
                    .is_some_and(|n| n.parse::<f64>().is_ok())
        }
        (Some("Compiling" | "Checking"), Some(_), Some(version), None) => version
            .strip_prefix('v')
            .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit())),
        _ => false,
    }
}

pub(super) fn is_error_line(line: &str) -> bool {
    let line = line.trim();
    if is_progress_record(line) {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    let text = lower.as_str();
    if is_bare_path(text) {
        return false;
    }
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
    if text.starts_with("err:")
        || text.starts_with("sh:")
        || text.starts_with("bash:")
        || SHELL_ERRORS.iter().any(|s| text.contains(s))
    {
        return true;
    }
    has_error_word(text)
}

fn has_error_word(lower: &str) -> bool {
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| match word {
            "error" | "errors" | "fail" | "failed" | "failure" | "failures" => {
                lower.substr_range(word).is_some_and(|range| {
                    let (before, rest) = lower.split_at(range.start);
                    let (_, after) = rest.split_at(word.len());
                    (word == "error" && after.starts_with([':', '['])) || !zero_count(before, after)
                })
            }
            "killed" | "oom" | "fatal" | "critical" | "assertion" | "traceback" => true,
            other => {
                other.contains("exception")
                    || other.ends_with("error")
                    || ["panic", "segfault", "oomkill"]
                        .iter()
                        .any(|prefix| other.starts_with(prefix))
            }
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
        "stack backtrace:",
    ];
    trace_prefix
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
