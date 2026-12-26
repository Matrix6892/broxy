//! Typed diagnostic code detection shared by digest, triage, and overflow windowing.

use std::collections::HashSet;

use super::{http, zero_count_at};

/// Structured error code extracted from a single diagnostic line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct CodeMatch {
    pub category: &'static str,
    pub code: String,
}

/// Zero-allocation deduplicating sink for small lines, upgrading to O(1) hashing at 8+ codes.
#[derive(Default)]
struct CodeSink {
    out: Vec<CodeMatch>,
    seen: Option<HashSet<(&'static str, String)>>,
}

impl CodeSink {
    fn push(&mut self, category: &'static str, code: String) {
        if let Some(seen) = &mut self.seen {
            if seen.insert((category, code.clone())) {
                self.out.push(CodeMatch { category, code });
            }
            return;
        }
        if self
            .out
            .iter()
            .any(|m| m.category == category && m.code == code)
        {
            return;
        }
        self.out.push(CodeMatch { category, code });
        if self.out.len() >= 8 {
            let mut set = HashSet::with_capacity(16);
            for item in &self.out {
                let _ = set.insert((item.category, item.code.clone()));
            }
            self.seen = Some(set);
        }
    }

    fn has_category(&self, category: &str) -> bool {
        self.out.iter().any(|m| m.category == category)
    }

    fn into_vec(self) -> Vec<CodeMatch> {
        self.out
    }
}

pub(super) mod patterns;
use patterns::{OS_CODES, OS_PHRASES, PARSE_FAIL_PHRASES, PYTHON_EXCEPTIONS, TIMEOUT_PHRASES};

/// Extracts all distinct typed diagnostic codes from `line` (already trimmed) and its lowercase copy.
pub(super) fn detect_typed_codes(line: &str, lower: &str, has_err_word: bool) -> Vec<CodeMatch> {
    let mut sink = CodeSink::default();
    if line.contains("error[E") {
        detect_rustc(line, &mut sink);
    }
    if lower.contains("http") || lower.contains("status") {
        http::detect_http(line, lower, |cat, code| sink.push(cat, code));
    }
    if line.as_bytes().contains(&b'E') {
        detect_os_tokens(line, lower, &mut sink);
    }
    if line.contains("Error") {
        detect_python(line, lower, &mut sink);
    }
    if is_test_failed_line(line, lower) {
        sink.push("test", "TEST_FAILED".into());
    }
    if is_pytest_assert_line(line) {
        sink.push("test", "ASSERTION_FAILED".into());
    }
    detect_phrases(lower, has_err_word, &mut sink);
    detect_os_number(lower, &mut sink);
    detect_parse(lower, has_err_word, &mut sink);
    sink.into_vec()
}

fn is_test_failed_line(line: &str, lower: &str) -> bool {
    is_cargo_test_failed(line, lower) || is_go_test_failed(line) || is_pytest_failed_line(line)
}

fn is_cargo_test_failed(line: &str, lower: &str) -> bool {
    if line.starts_with("test result: FAILED") {
        return !zero_count_at(lower, "test result: ".len(), "failed".len());
    }
    line.strip_prefix("test ")
        .and_then(|rest| rest.split_once(" ... FAILED"))
        .is_some_and(|(n, after)| !n.is_empty() && !n.contains(char::is_whitespace) && (after.is_empty() || after.starts_with(' ')))
}

fn is_go_test_failed(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("--- FAIL:").map(str::trim) else { return false };
    let (name, tail) = rest.split_once(char::is_whitespace).map_or((rest, ""), |(n, t)| (n, t.trim()));
    let valid_name = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && !name.contains(':');
    valid_name
        && (tail.is_empty()
            || tail.strip_prefix('(').and_then(|s| s.strip_suffix(')'))
                .is_some_and(|inner| !inner.is_empty() && !inner.contains(char::is_whitespace)))
}

fn is_pytest_failed_line(line: &str) -> bool {
    if let Some(rest) = line.strip_prefix("FAILED ") {
        return parse_pytest_nodeid(rest).is_some_and(|(_, tail)| tail.is_empty() || tail.starts_with(" - "));
    }
    parse_pytest_nodeid(line)
        .and_then(|(_, tail)| tail.strip_prefix(" FAILED"))
        .is_some_and(|after| after.is_empty() || after.trim_start().starts_with('['))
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

fn is_pytest_assert_line(line: &str) -> bool {
    line.strip_prefix("E   ")
        .is_some_and(|rest| rest.trim_start().starts_with("assert "))
}

fn detect_rustc(line: &str, sink: &mut CodeSink) {
    for tail in line.split("error[E").skip(1) {
        if let Some((digits, end)) = tail.split_at_checked(4)
            && digits.bytes().all(|c| c.is_ascii_digit())
            && end.starts_with(']')
        {
            sink.push("rustc", format!("E{digits}"));
        }
    }
}

fn detect_os_tokens(line: &str, lower: &str, sink: &mut CodeSink) {
    let mut found = [false; OS_CODES.len()];
    for word in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if let Some((idx, &code)) = OS_CODES.iter().enumerate().find(|(_, k)| **k == word)
            && found.get(idx) == Some(&false)
            && let Some(range) = line.substr_range(word)
            && !zero_count_at(lower, range.start, word.len())
        {
            if let Some(slot) = found.get_mut(idx) {
                *slot = true;
            }
            sink.push("os", code.to_owned());
        }
    }
}

fn detect_python(line: &str, lower: &str, sink: &mut CodeSink) {
    let mut found = [false; PYTHON_EXCEPTIONS.len()];
    for word in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if let Some((idx, &(_, cat, code))) = PYTHON_EXCEPTIONS
            .iter()
            .enumerate()
            .find(|(_, (n, _, _))| *n == word)
            && found.get(idx) == Some(&false)
            && let Some(range) = line.substr_range(word)
            && !zero_count_at(lower, range.start, word.len())
        {
            if let Some(slot) = found.get_mut(idx) {
                *slot = true;
            }
            sink.push(cat, code.to_owned());
        }
    }
}

fn detect_phrases(lower: &str, has_err_word: bool, sink: &mut CodeSink) {
    for &(phrase, code) in OS_PHRASES {
        if phrase_active(lower, phrase) {
            sink.push("os", code.to_owned());
        }
    }
    if lower.contains("directory")
        && (lower.contains(": is a directory")
            || lower.starts_with("is a directory")
            || (has_err_word && phrase_active(lower, "is a directory")))
    {
        sink.push("os", "EISDIR".into());
    }
    if lower.contains("exist")
        && (has_err_word
            || (!lower.starts_with("info ")
                && !lower.starts_with("debug ")
                && !lower.starts_with("trace ")))
        && phrase_active(lower, "does not exist")
    {
        sink.push("os", "ENOENT".into());
    }
    if lower.contains("time") && has_timeout_failure(lower, has_err_word) {
        sink.push("os", "ETIMEDOUT".into());
    }
    if lower.contains("assert") && has_assertion_failure(lower) {
        sink.push("test", "ASSERTION_FAILED".into());
    }
    if lower.contains("seg")
        && (phrase_active(lower, "segmentation fault") || phrase_active(lower, "sigsegv"))
    {
        sink.push("signal", "SIGSEGV".into());
    }
    if (lower.contains("oom") || lower.contains("memory"))
        && (phrase_active(lower, "oomkill") || phrase_active(lower, "out of memory"))
    {
        sink.push("signal", "OOM".into());
    }
}

fn detect_os_number(lower: &str, sink: &mut CodeSink) {
    if sink.has_category("os") || !lower.contains("os error ") {
        return;
    }
    if let Some((_, tail)) = lower.split_once("os error ") {
        let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() && digits.len() <= 5 && digits.bytes().any(|b| b != b'0') {
            sink.push("os", format!("OS_ERR_{digits}"));
        }
    }
}

fn detect_parse(lower: &str, has_err_word: bool, sink: &mut CodeSink) {
    if !lower.contains("parse")
        && !lower.contains("syntax")
        && !lower.contains("invalid")
        && !lower.contains("malformed")
        && !lower.contains("error")
    {
        return;
    }
    if lower.contains("jq:") && lower.contains("parse error") {
        sink.push("parse", "JSON_PARSE".into());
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
            sink.push("parse", code.to_owned());
        }
    }
    if !sink.has_category("parse")
        && (phrase_active(lower, "parse error")
            || phrase_active(lower, "parsing error")
            || phrase_active(lower, "syntax error"))
    {
        sink.push("parse", "SYNTAX_ERROR".into());
    }
}

fn has_timeout_failure(lower: &str, has_err_word: bool) -> bool {
    if phrase_active(lower, "timed out") || phrase_active(lower, "timed-out") {
        return true;
    }
    if TIMEOUT_PHRASES
        .iter()
        .any(|p| timeout_phrase_active(lower, p))
    {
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
        return !lower
            .match_indices("assertion")
            .all(|(start, _)| zero_count_at(lower, start, "assertion".len()));
    }
    phrase_active(lower, "assertion")
        && !phrase_active(lower, "passed")
        && !phrase_active(lower, "succeeded")
        && !phrase_active(lower, "ok")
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
