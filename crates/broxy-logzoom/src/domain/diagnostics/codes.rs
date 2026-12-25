//! Typed diagnostic code detection shared by digest, triage, and overflow windowing.

use super::zero_count_at;

/// Structured error code extracted from a single diagnostic line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct CodeMatch {
    pub category: &'static str,
    pub code: String,
}

const OS_CODES: &[&str] = &[
    "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EHOSTUNREACH",
    "ENETUNREACH", "ECONNABORTED", "EAI_AGAIN", "EACCES", "ENOENT", "EISDIR",
    "EPIPE", "EADDRINUSE", "ENOSPC", "ENOMEM", "EMFILE",
];

const PYTHON_EXCEPTIONS: &[(&str, &str, &str)] = &[
    ("SyntaxError", "parse", "SYNTAX_ERROR"), ("ValueError", "parse", "VALUE_ERROR"),
    ("KeyError", "parse", "KEY_ERROR"), ("TypeError", "parse", "TYPE_ERROR"),
    ("FileNotFoundError", "os", "ENOENT"), ("PermissionError", "os", "EACCES"),
    ("ImportError", "parse", "IMPORT_ERROR"), ("ModuleNotFoundError", "parse", "IMPORT_ERROR"),
    ("RuntimeError", "parse", "RUNTIME_ERROR"), ("ZeroDivisionError", "parse", "ZERO_DIVISION"),
    ("TimeoutError", "os", "ETIMEDOUT"), ("ConnectionRefusedError", "os", "ECONNREFUSED"),
    ("ConnectionResetError", "os", "ECONNRESET"), ("BrokenPipeError", "os", "EPIPE"),
    ("AssertionError", "test", "ASSERTION_FAILED"),
];

const OS_PHRASES: &[(&str, &str)] = &[
    ("no such file or directory", "ENOENT"), ("permission denied", "EACCES"),
    ("connection refused", "ECONNREFUSED"), ("connection reset", "ECONNRESET"),
    ("broken pipe", "EPIPE"), ("address already in use", "EADDRINUSE"),
    ("command not found", "CMD_NOT_FOUND"),
];

const TIMEOUT_PHRASES: &[&str] = &[
    "gateway timeout", "request timeout", "connection timeout", "connect timeout",
    "read timeout", "write timeout", "dial timeout", "handshake timeout",
    "idle timeout", "lock timeout", "command timeout", "timeout expired",
    "timeout exceeded", "timeout reached", "timeout waiting", "timeout after",
];

const PARSE_FAIL_PHRASES: &[&str] = &[
    "parse error", "parsing error", "syntax error", "decode error", "failed to parse",
    "cannot parse", "could not parse", "unable to parse", "error parsing",
    "invalid json", "invalid yaml", "invalid toml", "invalid sql",
    "malformed json", "malformed yaml", "malformed toml", "malformed sql",
    "jsondecodeerror", "yamlerror", "tomlerror", "parseerror",
];

/// Extracts all distinct typed diagnostic codes from `line` (already trimmed) and its lowercase copy.
pub(super) fn detect_typed_codes(line: &str, lower: &str, has_err_word: bool) -> Vec<CodeMatch> {
    let mut out = Vec::new();
    detect_rustc(line, &mut out);
    detect_http(line, lower, &mut out);
    detect_os_tokens(line, lower, &mut out);
    detect_python(line, lower, &mut out);
    if line.starts_with("test ") && line.contains("FAILED") {
        push_unique(&mut out, "test", "TEST_FAILED".into());
    }
    detect_phrases(lower, has_err_word, &mut out);
    detect_os_number(lower, &mut out);
    detect_parse(lower, has_err_word, &mut out);
    out
}

fn push_unique(out: &mut Vec<CodeMatch>, category: &'static str, code: String) {
    if !out.iter().any(|m| m.category == category && m.code == code) {
        out.push(CodeMatch { category, code });
    }
}

fn has_category(out: &[CodeMatch], category: &str) -> bool {
    out.iter().any(|m| m.category == category)
}

fn detect_rustc(line: &str, out: &mut Vec<CodeMatch>) {
    for tail in line.split("error[E").skip(1) {
        if let Some((digits, end)) = tail.split_at_checked(4)
            && digits.bytes().all(|c| c.is_ascii_digit())
            && end.starts_with(']')
        {
            push_unique(out, "rustc", format!("E{digits}"));
        }
    }
}

fn detect_http(line: &str, lower: &str, out: &mut Vec<CodeMatch>) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for (i, &raw_tok) in tokens.iter().enumerate() {
        let trimmed = raw_tok.trim_matches(|c: char| {
            matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '\'' | '"')
        });
        if let Some((k, v)) = trimmed.split_once(['=', ':'])
            && is_http_key(k)
            && let Some((code, clean_v)) = parse_http_err(v)
            && !span_zero_counted(line, lower, trimmed, clean_v)
        {
            push_unique(out, "http", format!("HTTP_{code}"));
            continue;
        }
        let label = trimmed.trim_end_matches([':', '=']);
        if !is_http_label(label) {
            continue;
        }
        let Some(&next_raw) = tokens.get(i + 1) else { continue };
        let next = next_raw.trim_matches(|c: char| {
            matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | ':' | '.' | '\'' | '"')
        });
        let Some((code, clean_next)) = parse_http_err(next) else { continue };
        if label.eq_ignore_ascii_case("status")
            && !trimmed.ends_with([':', '='])
            && tokens.get(i + 2).is_some_and(|u| is_non_http_unit(u))
        {
            continue;
        }
        if !span_zero_counted(line, lower, label, clean_next) {
            push_unique(out, "http", format!("HTTP_{code}"));
        }
    }
}

fn span_zero_counted(line: &str, lower: &str, first: &str, last: &str) -> bool {
    let Some(start) = line.substr_range(first).map(|r| r.start) else { return false };
    let Some(end) = line.substr_range(last).map(|r| r.end) else { return false };
    end >= start && zero_count_at(lower, start, end - start)
}

fn is_http_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "http" | "status" | "http_status" | "http-status" | "status_code" | "status-code"
            | "http_code" | "http-code"
    )
}

fn is_http_label(label: &str) -> bool {
    is_http_key(label)
        || matches!(
            label.to_ascii_lowercase().as_str(),
            "http/1.0" | "http/1.1" | "http/2" | "http/2.0" | "http/3"
        )
}

fn parse_http_err(raw: &str) -> Option<(u16, &str)> {
    let clean = raw.trim_end_matches([',', ';', ':', '.', ')', ']']);
    if clean.len() != 3 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code = clean.parse::<u16>().ok()?;
    (400..=599).contains(&code).then_some((code, clean))
}

fn is_non_http_unit(tok: &str) -> bool {
    let clean = tok
        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "ms" | "us" | "ns" | "s" | "sec" | "kb" | "mb" | "gb" | "b" | "bytes"
            | "items" | "rows" | "lines" | "files" | "tests" | "passed" | "ok"
    )
}

fn detect_os_tokens(line: &str, lower: &str, out: &mut Vec<CodeMatch>) {
    for word in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if let Some(&code) = OS_CODES.iter().find(|&&k| k == word)
            && let Some(range) = line.substr_range(word)
            && !zero_count_at(lower, range.start, word.len())
        {
            push_unique(out, "os", code.to_owned());
        }
    }
}

fn detect_python(line: &str, lower: &str, out: &mut Vec<CodeMatch>) {
    for word in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if let Some(&(_, cat, code)) = PYTHON_EXCEPTIONS.iter().find(|&&(n, _, _)| n == word)
            && let Some(range) = line.substr_range(word)
            && !zero_count_at(lower, range.start, word.len())
        {
            push_unique(out, cat, code.to_owned());
        }
    }
}

fn detect_phrases(lower: &str, has_err_word: bool, out: &mut Vec<CodeMatch>) {
    for &(phrase, code) in OS_PHRASES {
        if !has_category(out, "os") && phrase_active(lower, phrase) {
            push_unique(out, "os", code.to_owned());
        }
    }
    if !has_category(out, "os")
        && (lower.contains(": is a directory")
            || lower.starts_with("is a directory")
            || (has_err_word && phrase_active(lower, "is a directory")))
    {
        push_unique(out, "os", "EISDIR".into());
    }
    if !has_category(out, "os")
        && (has_err_word
            || (!lower.starts_with("info ")
                && !lower.starts_with("debug ")
                && !lower.starts_with("trace ")))
        && phrase_active(lower, "does not exist")
    {
        push_unique(out, "os", "ENOENT".into());
    }
    if !has_category(out, "os") && has_timeout_failure(lower, has_err_word) {
        push_unique(out, "os", "ETIMEDOUT".into());
    }
    if !has_category(out, "test") && has_assertion_failure(lower) {
        push_unique(out, "test", "ASSERTION_FAILED".into());
    }
    if phrase_active(lower, "segmentation fault") || phrase_active(lower, "sigsegv") {
        push_unique(out, "signal", "SIGSEGV".into());
    }
    if phrase_active(lower, "oomkill") || phrase_active(lower, "out of memory") {
        push_unique(out, "signal", "OOM".into());
    }
}

fn detect_os_number(lower: &str, out: &mut Vec<CodeMatch>) {
    if has_category(out, "os") {
        return;
    }
    if let Some((_, tail)) = lower.split_once("os error ") {
        let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() && digits.len() <= 5 && digits.bytes().any(|b| b != b'0') {
            push_unique(out, "os", format!("OS_ERR_{digits}"));
        }
    }
}

fn detect_parse(lower: &str, has_err_word: bool, out: &mut Vec<CodeMatch>) {
    if has_category(out, "parse") {
        return;
    }
    if lower.contains("jq:") && lower.contains("parse error") {
        push_unique(out, "parse", "JSON_PARSE".into());
        return;
    }
    let has_parse_fail = PARSE_FAIL_PHRASES.iter().any(|p| phrase_active(lower, p))
        || (has_err_word
            && (phrase_active(lower, "parse")
                || phrase_active(lower, "syntax")
                || phrase_active(lower, "invalid")));
    if !has_parse_fail {
        return;
    }
    for &(fmt, code) in &[
        ("json", "JSON_PARSE"),
        ("yaml", "YAML_PARSE"),
        ("toml", "TOML_PARSE"),
        ("sql", "SQL_PARSE"),
    ] {
        if phrase_active(lower, fmt) {
            push_unique(out, "parse", code.to_owned());
            return;
        }
    }
    if phrase_active(lower, "parse error")
        || phrase_active(lower, "parsing error")
        || phrase_active(lower, "syntax error")
    {
        push_unique(out, "parse", "SYNTAX_ERROR".into());
    }
}

fn has_timeout_failure(lower: &str, has_err_word: bool) -> bool {
    if phrase_active(lower, "timed out") || phrase_active(lower, "timed-out") {
        return true;
    }
    if TIMEOUT_PHRASES.iter().any(|p| timeout_phrase_active(lower, p)) {
        return true;
    }
    has_err_word && timeout_phrase_active(lower, "timeout")
}

fn timeout_phrase_active(lower: &str, phrase: &str) -> bool {
    for (start, _) in lower.match_indices(phrase) {
        if !word_bounded(lower, start, phrase.len()) || zero_count_at(lower, start, phrase.len()) {
            continue;
        }
        let before = lower.get(..start).unwrap_or("");
        let after = lower.get(start + phrase.len()..).unwrap_or("");
        let flag = before.ends_with("--") || before.ends_with('-');
        let assigned = after.trim_start().starts_with('=')
            || after
                .trim_start()
                .strip_prefix(':')
                .is_some_and(|v| v.trim_start().starts_with(|c: char| c.is_ascii_digit()));
        if !flag && !assigned {
            return true;
        }
    }
    false
}

pub(super) fn has_assertion_failure(lower: &str) -> bool {
    if phrase_active(lower, "assertion failed")
        || phrase_active(lower, "failed assertion")
        || phrase_active(lower, "assertionerror")
        || lower.contains("assertion `")
    {
        return !zero_count_phrase_prefix(lower, "assertion");
    }
    if !phrase_active(lower, "assertion") {
        return false;
    }
    !phrase_active(lower, "passed")
        && !phrase_active(lower, "succeeded")
        && !phrase_active(lower, "ok")
}

fn zero_count_phrase_prefix(lower: &str, word: &str) -> bool {
    lower
        .match_indices(word)
        .all(|(start, _)| zero_count_at(lower, start, word.len()))
}

pub(super) fn phrase_active(lower: &str, phrase: &str) -> bool {
    lower.match_indices(phrase).any(|(start, _)| {
        word_bounded(lower, start, phrase.len()) && !zero_count_at(lower, start, phrase.len())
    })
}

fn word_bounded(text: &str, start: usize, len: usize) -> bool {
    let left_ok = text
        .get(..start)
        .and_then(|s| s.chars().next_back())
        .is_none_or(|c| !c.is_alphanumeric());
    let right_ok = text
        .get(start + len..)
        .and_then(|s| s.chars().next())
        .is_none_or(|c| !c.is_alphanumeric());
    left_ok && right_ok
}
