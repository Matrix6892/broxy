//! Closed-world safe diagnostic value predicates for non-secret component/role fields.

use super::codes::patterns::{
    OS_CODES, OS_PHRASES, PARSE_FAIL_PHRASES, PYTHON_EXCEPTIONS, TIMEOUT_PHRASES,
};
use super::http;

/// Returns true iff `raw` is a single closed-world diagnostic code or status token.
pub(in super::super) fn is_safe_diagnostic_token(raw: &str) -> bool {
    let trimmed = raw.trim_end_matches([',', ';', ':', '.', ')', ']', '}']);
    if let Some(q @ ('"' | '\'' | '`')) = trimmed.chars().next()
        && !trimmed.get(1..).is_some_and(|rest| rest.ends_with(q))
    {
        return false;
    }
    let clean = strip_wrappers(raw);
    if clean.is_empty() {
        return false;
    }
    if clean.contains([',', ';']) {
        let mut saw = false;
        for part in clean.split([',', ';']) {
            if !part.is_empty() {
                if !is_single_safe_token(part) {
                    return false;
                }
                saw = true;
            }
        }
        return saw;
    }
    is_single_safe_token(clean)
}

/// Returns true iff `words` starts with a closed-world diagnostic code, status, or phrase.
pub(in super::super) fn is_safe_diagnostic_prefix(words: &[&str]) -> bool {
    let Some(&first) = words.first() else {
        return false;
    };
    if let Some(q @ ('"' | '\'' | '`')) = first.chars().next() {
        let end_trimmed = first.trim_end_matches([',', ';', ':', '.', ')', ']', '}']);
        if end_trimmed.get(1..).is_some_and(|rest| rest.ends_with(q)) {
            return is_safe_diagnostic_token(first);
        }
        return is_safe_closed_quote_tail(words, q);
    }
    if is_safe_diagnostic_token(first) {
        return true;
    }
    matches_safe_multiword(words, false)
}

/// Returns true iff `words` closes `quote` within a short span and the entire enclosed content is safe.
pub(in super::super) fn is_safe_closed_quote_tail(words: &[&str], quote: char) -> bool {
    let mut span = Vec::new();
    for &w in words.iter().take(6) {
        let stripped = w.trim_end_matches([',', ';', ':', '.', ')', ']', '}']);
        let closed = if span.is_empty() && stripped.starts_with(quote) {
            stripped.get(1..).is_some_and(|rest| rest.ends_with(quote))
        } else {
            stripped.ends_with(quote)
        };
        let clean = stripped.trim_matches(quote);
        if !clean.is_empty() {
            span.push(clean);
        }
        if closed {
            return match span.as_slice() {
                [single] => is_safe_diagnostic_token(single),
                many => matches_safe_multiword(many, true),
            };
        }
    }
    false
}

fn is_single_safe_token(clean: &str) -> bool {
    if OS_CODES.contains(&clean)
        || PYTHON_EXCEPTIONS.iter().any(|&(name, _, _)| name == clean)
        || is_rustc_code_token(clean)
    {
        return true;
    }
    if let Some((k, v)) = clean.split_once(['=', ':'])
        && http::is_http_key(k)
        && http::parse_http_err(v).is_some()
    {
        return true;
    }
    is_safe_status_word(clean)
}

fn strip_wrappers(raw: &str) -> &str {
    raw.trim_matches(|c: char| {
        matches!(
            c,
            '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':' | '.' | '\'' | '"' | '`'
        )
    })
}

fn matches_safe_multiword(words: &[&str], exact_len: bool) -> bool {
    if let [first, second, rest @ ..] = words
        && (!exact_len || rest.is_empty())
        && is_http_pair(first, second)
    {
        return true;
    }
    if let [first, second, third, rest @ ..] = words
        && (!exact_len || rest.is_empty())
        && first.eq_ignore_ascii_case("os")
        && second.eq_ignore_ascii_case("error")
        && is_os_err_digits(third)
    {
        return true;
    }
    const EXTRA_PHRASES: &[&str] = &[
        "timed out",
        "not found",
        "out of memory",
        "segmentation fault",
        "assertion failed",
        "failed assertion",
        "is a directory",
        "does not exist",
    ];
    EXTRA_PHRASES
        .iter()
        .copied()
        .chain(OS_PHRASES.iter().map(|&(p, _)| p))
        .chain(TIMEOUT_PHRASES.iter().copied())
        .chain(PARSE_FAIL_PHRASES.iter().copied())
        .any(|phrase| words_match_phrase(words, phrase, exact_len))
}

fn is_http_pair(first: &str, second: &str) -> bool {
    let label = first.trim_end_matches([':', '=']);
    if !http::is_http_label(label) {
        return false;
    }
    if http::parse_http_err(second).is_some() {
        return true;
    }
    if let Some((head, tail)) = second.split_once([',', ';']) {
        return http::parse_http_err(head).is_some()
            && !tail.is_empty()
            && is_safe_diagnostic_token(tail);
    }
    false
}

fn is_os_err_digits(word: &str) -> bool {
    let digits = word.trim_end_matches([',', ';', ':', '.', ')', ']']);
    !digits.is_empty() && digits.len() <= 5 && digits.bytes().all(|b| b.is_ascii_digit())
}

fn words_match_phrase(words: &[&str], phrase: &str, exact_len: bool) -> bool {
    let mut parts = phrase.split_whitespace();
    let mut idx = 0usize;
    while let Some(expected) = parts.next() {
        let Some(&actual) = words.get(idx) else {
            return false;
        };
        let is_last = parts.clone().next().is_none();
        let candidate = if is_last {
            actual.trim_end_matches([',', ';', ':', '.', '!', '?', ')', ']'])
        } else {
            actual
        };
        if !candidate.eq_ignore_ascii_case(expected) {
            return false;
        }
        idx += 1;
    }
    idx > 0 && (!exact_len || idx == words.len())
}

fn is_rustc_code_token(token: &str) -> bool {
    token
        .strip_prefix("error[E")
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|digits| digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn is_safe_status_word(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "timed-out"
            | "timeout"
            | "oom"
            | "oomkill"
            | "oomkilled"
            | "sigsegv"
            | "sigkill"
            | "sigterm"
            | "sigabrt"
            | "sigbus"
            | "jsondecodeerror"
            | "yamlerror"
            | "tomlerror"
            | "parseerror"
            | "assertionerror"
            | "unreachable"
            | "down"
            | "missing"
            | "reset"
            | "unavailable"
            | "refused"
            | "disconnected"
            | "denied"
            | "failed"
            | "closed"
            | "killed"
            | "panicked"
            | "crashed"
            | "expired"
            | "exceeded"
    )
}
