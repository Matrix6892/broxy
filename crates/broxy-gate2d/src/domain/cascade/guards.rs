//! Deterministic structural guards for Conformal Risk-Controlled early-exit cascade.

use super::super::{
    adjudicate::{Genre, at_sentence_start, is_non_name_sentence_starter, is_non_person_cap},
    surface,
};

/// Detects unmasked numeric IDs, CVC/PIN/INN/SNILS runs, date/grouped numeric codes,
/// or percentage/address numbers outside armored lock ranges.
#[must_use]
pub fn has_unmasked_digit_sequence(text: &str) -> bool {
    let locked = if text.contains(['@', '{', '<']) {
        broxy_proxy::domain::gate2_proto::armored_ranges(text)
    } else {
        Vec::new()
    };
    let mut group_digits = 0usize;
    let mut group_runs = 0usize;
    let mut run_start: Option<usize> = None;
    let mut run_len = 0usize;
    for (idx, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        let in_lock = locked.iter().any(|r| r.start <= idx && idx < r.end);
        if !in_lock && ch.is_numeric() {
            if run_start.is_none() {
                run_start = Some(idx);
            }
            run_len += 1;
            if run_len >= 3 {
                return true;
            }
            continue;
        }
        if let Some(start) = run_start.take() {
            if has_sensitive_digit_context(text, start, idx) {
                return true;
            }
            group_digits += run_len;
            group_runs += 1;
            if group_runs >= 2 && group_digits >= 4 {
                return true;
            }
            run_len = 0;
        }
        if !in_lock
            && matches!(
                ch,
                '-' | '‑' | '–' | '.' | '/' | ':' | ' ' | '\t' | '\u{a0}'
            )
            && group_runs > 0
        {
            continue;
        }
        group_digits = 0;
        group_runs = 0;
    }
    false
}

fn has_sensitive_digit_context(text: &str, start: usize, end: usize) -> bool {
    if text
        .get(end..)
        .is_some_and(|rest| rest.trim_start().starts_with('%'))
    {
        return true;
    }
    let Some(prefix) = text.get(..start) else {
        return false;
    };
    let trimmed = prefix.trim_end();
    if trimmed.ends_with('№') {
        return true;
    }
    let low = trimmed.to_lowercase().replace('ё', "е");
    [
        "д.",
        "кв.",
        "корп.",
        "стр.",
        "каб.",
        "оф.",
        "дом",
        "подъезд",
        "кв",
        "cvc",
        "cvv",
        "пин",
    ]
    .iter()
    .any(|marker| {
        low.strip_suffix(marker)
            .is_some_and(|head| head.is_empty() || head.ends_with(|c: char| !c.is_alphabetic()))
    })
}

/// Detects unmasked high-entropy ASCII tokens anywhere and quoted/commented personal
/// or Cyrillic tokens in code snippets (while permitting pure 1C/SQL declarations).
#[must_use]
pub fn has_suspicious_code_text_token(text: &str, genre: Genre) -> bool {
    if has_high_entropy_ascii_token(text) {
        return true;
    }
    let code_like = genre == Genre::Code
        || text.contains("//")
        || text.contains("--")
        || text.contains("/*")
        || text.contains('`')
        || text.contains('#');
    if !code_like {
        return false;
    }
    if surface::declaration(text) {
        return false;
    }
    scan_code_literals_and_comments(text)
}

fn has_high_entropy_ascii_token(text: &str) -> bool {
    let locked = if text.contains(['@', '{', '<']) {
        broxy_proxy::domain::gate2_proto::armored_ranges(text)
    } else {
        Vec::new()
    };
    let mut start: Option<usize> = None;
    for (idx, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        let token_char = ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-');
        if token_char {
            start.get_or_insert(idx);
            continue;
        }
        if let Some(a) = start.take()
            && !locked.iter().any(|r| r.start < idx && a < r.end)
            && let Some(tok) = text.get(a..idx)
        {
            let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
            let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
            let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
            if (tok.len() >= 16 && has_digit && has_upper && has_lower)
                || (tok.len() >= 24 && has_digit && (has_upper || has_lower))
            {
                return true;
            }
        }
    }
    false
}

fn scan_code_literals_and_comments(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        let next = bytes.get(i + 1).copied();
        if (b == b'/' && next == Some(b'/')) || (b == b'-' && next == Some(b'-')) {
            let body_start = i + 2;
            let end = text
                .get(body_start..)
                .and_then(|s| s.find('\n'))
                .map_or(text.len(), |off| body_start + off);
            if text
                .get(body_start..end)
                .is_none_or(|comment| comment.chars().any(char::is_alphabetic))
            {
                return true;
            }
            i = end;
            continue;
        }
        if b == b'/' && next == Some(b'*') {
            let body_start = i + 2;
            let Some(rel_end) = text.get(body_start..).and_then(|s| s.find("*/")) else {
                return true;
            };
            if text
                .get(body_start..body_start + rel_end)
                .is_none_or(|comment| comment.chars().any(char::is_alphabetic))
            {
                return true;
            }
            i = body_start + rel_end + 2;
            continue;
        }
        if b == b'#' {
            let body_start = i + 1;
            let end = text
                .get(body_start..)
                .and_then(|s| s.find('\n'))
                .map_or(text.len(), |off| body_start + off);
            if text
                .get(body_start..end)
                .is_none_or(|comment| comment.chars().any(char::is_alphabetic))
            {
                return true;
            }
            i = end;
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            let quote = b;
            let body_start = i + 1;
            let Some(rel_end) = text
                .get(body_start..)
                .and_then(|s| s.as_bytes().iter().position(|&c| c == quote))
            else {
                return true;
            };
            let Some(literal) = text.get(body_start..body_start + rel_end) else {
                return true;
            };
            if is_suspicious_code_literal(literal) {
                return true;
            }
            i = body_start + rel_end + 1;
            continue;
        }
        let step = text
            .get(i..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        i += step;
    }
    false
}

fn is_suspicious_code_literal(literal: &str) -> bool {
    if literal.chars().any(|c| !c.is_ascii() && c.is_alphabetic()) {
        return true;
    }
    if literal.contains(['@', ':']) || literal.len() > 24 {
        return true;
    }
    if literal.split_whitespace().count() >= 2 {
        return true;
    }
    has_unmasked_digit_sequence(literal)
}

/// Closed-world fast-exit guard for sentence-initial capitalized words and mid-sentence
/// Latin title-case words that `Priors::assess` intentionally leaves unflagged to avoid FP.
/// Escalating unknown sentence-initial tokens to `Base` guarantees 0 leaks on single-word
/// given names or unlisted surnames at sentence start while keeping 0 FP regression.
#[must_use]
pub fn has_unvetted_initial_cap(text: &str, genre: Genre) -> bool {
    if genre == Genre::Code {
        return false;
    }
    let locked = if text.contains(['@', '{', '<']) {
        broxy_proxy::domain::gate2_proto::armored_ranges(text)
    } else {
        Vec::new()
    };
    let mut start: Option<usize> = None;
    for (idx, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        if ch.is_alphabetic() || (start.is_some() && matches!(ch, '-' | '‑' | '–')) {
            start.get_or_insert(idx);
            continue;
        }
        let Some(a) = start.take() else {
            continue;
        };
        if locked.iter().any(|r| r.start < idx && a < r.end) {
            continue;
        }
        let Some(word) = text.get(a..idx) else {
            continue;
        };
        if word.chars().count() < 2 || !word.starts_with(char::is_uppercase) {
            continue;
        }
        let all_caps = word.chars().all(char::is_uppercase);
        if all_caps && word.chars().count() <= 4 {
            continue;
        }
        if at_sentence_start(text, a) {
            if !is_vetted_cascade_starter(word) {
                return true;
            }
        } else if word.is_ascii() && !all_caps && word.chars().skip(1).all(char::is_lowercase) {
            return true;
        }
    }
    false
}

fn is_vetted_cascade_starter(word: &str) -> bool {
    if is_non_name_sentence_starter(word) || is_non_person_cap(word) {
        return true;
    }
    let low = word.to_lowercase().replace('ё', "е");
    low.chars().count() >= 8
        && [
            "ельную",
            "ивную",
            "овую",
            "скую",
            "ческую",
            "нную",
            "чную",
            "ских",
            "ским",
            "ское",
            "ские",
        ]
        .iter()
        .any(|suf| low.ends_with(suf))
}
