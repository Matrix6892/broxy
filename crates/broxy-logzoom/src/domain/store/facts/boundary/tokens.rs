//! Token-boundary matching, wrapper checks, anchor formatting, regex escaping, and JSON tail split.

use super::super::kv::roles::looks_like_timestamp;

const MAX_ANCHOR_BYTES: usize = 64;

pub(in super::super) fn daemon_pattern(key: &str) -> String {
    let plain = escape_regex(key);
    let body = match json_escape_inner(key) {
        Some(escaped) => format!("(?:{plain}|{})", escape_regex(&escaped)),
        None => plain,
    };
    let left = r#"(?:^|[\s"'`(\[{<,;=|:])"#;
    let right = r#"(?:$|[\s"'`)\]},;|]|:(?:\s|$))"#;
    format!("(?m){left}{body}{right}")
}

pub(in super::super) fn cap_anchor(label: &str) -> String {
    if label.len() <= MAX_ANCHOR_BYTES {
        return label.to_owned();
    }
    let end = label.floor_char_boundary(MAX_ANCHOR_BYTES);
    format!("{}…", label.get(..end).unwrap_or(""))
}

/// Splits pure JSON (`{...}`/`[...]`) or whitespace-prefixed trailing balanced JSON (`prefix {...}` / `prefix [...]`).
pub(in super::super) fn extract_trailing_json(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Some(("", trimmed));
    }
    let last_byte = trimmed.as_bytes().last().copied()?;
    if !matches!(last_byte, b'}' | b']') {
        return None;
    }
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let prev = idx.checked_sub(1).and_then(|i| bytes.get(i).copied());
            if prev.is_none_or(|p| {
                p.is_ascii_whitespace() || matches!(p, b'=' | b':' | b',' | b';' | b'|')
            }) {
                in_quote = Some(b);
            }
            continue;
        }
        let expected_close = match b {
            b'{' => b'}',
            b'[' => b']',
            _ => continue,
        };
        if expected_close == last_byte
            && idx > 0
            && bytes.get(idx - 1).is_some_and(u8::is_ascii_whitespace)
        {
            let tail = line.get(idx..)?.trim_end();
            if balanced_json_end(tail) == Some(tail.len()) {
                let prefix = line.get(..idx)?.trim_end();
                return Some((prefix, tail));
            }
        }
    }
    None
}

fn balanced_json_end(slice: &str) -> Option<usize> {
    let mut braces = 0usize;
    let mut brackets = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut opened = false;
    for (idx, b) in slice.bytes().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                opened = true;
                braces += 1;
            }
            b'[' => {
                opened = true;
                brackets += 1;
            }
            b'}' => {
                braces = braces.checked_sub(1)?;
                if opened && braces == 0 && brackets == 0 {
                    return Some(idx + 1);
                }
            }
            b']' => {
                brackets = brackets.checked_sub(1)?;
                if opened && braces == 0 && brackets == 0 {
                    return Some(idx + 1);
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn bare_token_matches_key(
    tok_start: usize,
    token: &str,
    raw_visible: &str,
    key: &str,
) -> bool {
    if token == key {
        return !is_doubled_wrapper_at(raw_visible, tok_start, tok_start + token.len(), key);
    }
    for (rel, _) in token.match_indices(key) {
        let before = token.get(..rel).unwrap_or("");
        let after = token.get(rel + key.len()..).unwrap_or("");
        if only_single_wrappers(before, after, key) {
            let abs_start = tok_start + rel;
            let abs_end = abs_start + key.len();
            if boundaries_match(raw_visible, abs_start, abs_end, key) {
                return true;
            }
        }
    }
    false
}

pub(in super::super) fn find_delimited_key(text: &str, key: &str) -> Option<usize> {
    if key.is_empty() {
        return None;
    }
    find_delimited_in_span(text, 0, text.len(), key)
}

pub(super) fn find_delimited_in_span(
    text: &str,
    start: usize,
    end: usize,
    key: &str,
) -> Option<usize> {
    let slice = text.get(start..end)?;
    for (rel, _) in slice.match_indices(key) {
        let abs_start = start + rel;
        let abs_end = abs_start + key.len();
        if boundaries_match(text, abs_start, abs_end, key) {
            return Some(abs_start);
        }
    }
    None
}

pub(super) fn plain_anchor(line: &str, key_start: usize, key: &str) -> String {
    let before = line.get(..key_start).unwrap_or("");
    let left_delim = before.chars().next_back();
    if matches!(left_delim, Some('=' | ':')) {
        let trimmed = before.trim_end_matches(['=', ':', ' ', '\t']);
        if let Some(word) = last_ident_token(trimmed) {
            return format!("{word}={key}");
        }
    }
    let trimmed = before.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '[' | '{' | '<')
    });
    if let Some(word) = last_ident_token(trimmed)
        && !looks_like_timestamp(word)
    {
        return format!("{word} {key}");
    }
    key.to_owned()
}

fn only_single_wrappers(before: &str, after: &str, key: &str) -> bool {
    let b_ok = before.is_empty()
        || (before.chars().count() == 1
            && before
                .chars()
                .next()
                .is_some_and(|c| matches!(c, '(' | '[' | '{' | '<' | '"' | '\'' | '`')));
    let a_ok = after.is_empty()
        || (after.chars().count() == 1
            && after
                .chars()
                .next()
                .is_some_and(|c| matches!(c, ')' | ']' | '}' | '>' | '"' | '\'' | '`' | ':')));
    if !b_ok || !a_ok {
        return false;
    }
    if let (Some(l), Some(r)) = (before.chars().next(), after.chars().next())
        && matching_close(l) == Some(r)
        && key.starts_with(l)
        && key.ends_with(r)
    {
        return false;
    }
    true
}

fn boundaries_match(text: &str, start: usize, end: usize, key: &str) -> bool {
    let left = text.get(..start).and_then(|s| s.chars().next_back());
    let right = text.get(end..).and_then(|s| s.chars().next());
    let left_ok = match left {
        None => true,
        Some(':') => !is_clock_prefix(text, start, key),
        Some(ch) => is_left_delim(ch),
    };
    let right_ok = match right {
        None => true,
        Some(':') => text
            .get(end + 1..)
            .is_none_or(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace)),
        Some(ch) => is_right_delim(ch),
    };
    left_ok && right_ok && !is_doubled_wrapper_at(text, start, end, key)
}

fn is_clock_prefix(text: &str, start: usize, key: &str) -> bool {
    if !key.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    text.get(..start.saturating_sub(1))
        .and_then(|s| s.chars().next_back())
        .is_some_and(|ch| ch.is_ascii_digit())
}

fn is_doubled_wrapper_at(text: &str, start: usize, end: usize, key: &str) -> bool {
    let left = text.get(..start).and_then(|s| s.chars().next_back());
    let right = text.get(end..).and_then(|s| s.chars().next());
    let (Some(l), Some(r)) = (left, right) else {
        return false;
    };
    let Some(close) = matching_close(l) else {
        return false;
    };
    if r != close {
        return false;
    }
    if key.starts_with(l) && key.ends_with(close) {
        return true;
    }
    let outer_left = text
        .get(..start.saturating_sub(l.len_utf8()))
        .and_then(|s| s.chars().next_back());
    let outer_right = text
        .get(end + r.len_utf8()..)
        .and_then(|s| s.chars().next());
    outer_left == Some(l) && outer_right == Some(close)
}

fn matching_close(ch: char) -> Option<char> {
    match ch {
        '[' => Some(']'),
        '(' => Some(')'),
        '{' => Some('}'),
        '<' => Some('>'),
        '"' => Some('"'),
        '\'' => Some('\''),
        '`' => Some('`'),
        _ => None,
    }
}

fn is_left_delim(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '(' | '[' | '{' | '<' | ',' | ';' | '=' | '|')
}

fn is_right_delim(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | ')' | ']' | '}' | '>' | ',' | ';' | '|')
}

fn last_ident_token(text: &str) -> Option<&str> {
    let token = text
        .rsplit(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '|' | '{' | '[' | '('))
        .next()?
        .trim_matches(|c: char| matches!(c, '"' | '\'' | ':' | '=' | '[' | ']' | '(' | ')'));
    if token.is_empty() || token.len() > 24 || token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(token)
}

fn escape_regex(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len() + 8);
    for ch in literal.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

pub(super) fn looks_like_foreign_id_token(token: &str) -> bool {
    let clean = token.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | ':' | ','));
    if clean.is_empty() {
        return false;
    }
    clean.bytes().any(|b| b.is_ascii_digit())
        || clean
            .chars()
            .any(|c| matches!(c, '-' | '_' | '.' | '/' | '#' | '+'))
}

fn json_escape_inner(literal: &str) -> Option<String> {
    if !literal.contains(['"', '\\']) {
        return None;
    }
    let mut out = String::with_capacity(literal.len() + 4);
    for ch in literal.chars() {
        if matches!(ch, '"' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    Some(out)
}
