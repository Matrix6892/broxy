//! Context-aware Russian detectors: RF internal passport, department code, RF phone numbers,
//! and UTF-8-safe Cyrillic context window matching.

use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

const PASSPORT_KEYWORDS: &[&str] = &[
    "паспорт",
    "серия",
    "уфмс",
    "мвд",
    "овд",
    "увд",
    "отдел",
    "выдан",
    "удостоверяющ",
    "passport",
];

const DEPT_KEYWORDS: &[&str] = &[
    "подразделен",
    "к/п",
    "код подр",
    "паспорт",
    "уфмс",
    "мвд",
    "овд",
];

const PHONE_KEYWORDS: &[&str] = &[
    "тел",
    "phone",
    "моб",
    "звон",
    "контакт",
    "факс",
    "whatsapp",
    "telegram",
    "связ",
];

/// Returns a UTF-8-safe lowercased (`ё -> е`) context slice surrounding `start..end`.
#[must_use]
pub fn context_window(text: &str, start: usize, end: usize, before: usize, after: usize) -> String {
    let win_start = text.floor_char_boundary(start.saturating_sub(before));
    let win_end = text.ceil_char_boundary(end.saturating_add(after).min(text.len()));
    let slice = text.get(win_start..win_end).unwrap_or("");
    fold_lower_ru(slice)
}

/// Returns true if `window` contains any of the lowercased Cyrillic/Latin keywords.
#[must_use]
pub fn window_has_any(window: &str, keywords: &[&str]) -> bool {
    keywords.iter().any(|&kw| window.contains(kw))
}

/// Returns true if `window` contains `word` bounded by non-alphanumeric token boundaries.
#[must_use]
pub(crate) fn window_has_word(window: &str, word: &str) -> bool {
    window.match_indices(word).any(|(pos, _)| {
        is_left_boundary(window, pos) && is_right_boundary(window, pos + word.len())
    })
}

/// Returns true if `window` carries explicit Russian/English passport context (including `пасп.`).
#[must_use]
pub(crate) fn has_passport_context(window: &str) -> bool {
    window_has_any(window, PASSPORT_KEYWORDS) || window_has_word(window, "пасп")
}

/// Folds text to Unicode lowercase with Cyrillic `ё -> е`.
#[must_use]
pub fn fold_lower_ru(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        for lower in ch.to_lowercase() {
            out.push(if lower == 'ё' { 'е' } else { lower });
        }
    }
    out
}

/// Returns true when byte index `pos` sits on a valid left token boundary.
#[must_use]
pub fn is_left_boundary(text: &str, pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    text.get(..pos)
        .and_then(|s| s.chars().next_back())
        .is_some_and(|ch| !ch.is_alphanumeric() && ch != '_')
}

/// Returns true when byte index `pos` sits on a valid right token boundary.
#[must_use]
pub fn is_right_boundary(text: &str, pos: usize) -> bool {
    if pos >= text.len() {
        return true;
    }
    text.get(pos..)
        .and_then(|s| s.chars().next())
        .is_some_and(|ch| !ch.is_alphanumeric() && ch != '_')
}

/// Scans `text` for context-verified RF passport numbers, department codes, and RF phones.
pub fn scan_context_detectors(text: &str, out: &mut Vec<DetectedRuSpan>) {
    scan_rf_phones(text, out);
    scan_passports(text, out);
    scan_passport_dept_codes(text, out);
}

fn scan_rf_phones(text: &str, out: &mut Vec<DetectedRuSpan>) {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let starts_plus7 = bytes.get(idx..idx + 2) == Some(b"+7");
        let starts_8 = bytes.get(idx) == Some(&b'8') && is_left_boundary(text, idx);
        let starts_7 = bytes.get(idx) == Some(&b'7') && is_left_boundary(text, idx);

        if starts_plus7 || starts_8 || starts_7 {
            let lead_boundary = if starts_plus7 {
                is_left_boundary(text, idx)
            } else {
                true
            };
            if lead_boundary
                && let Some((end, formatted, second_digit)) = parse_phone_candidate(text, idx)
                && matches!(second_digit, 3 | 4 | 8 | 9)
                && is_right_boundary(text, end)
            {
                let strong = starts_plus7 || (starts_8 && formatted);
                let has_ctx = strong
                    || window_has_any(&context_window(text, idx, end, 48, 12), PHONE_KEYWORDS);
                if has_ctx {
                    out.push(DetectedRuSpan {
                        start: idx,
                        end,
                        kind: RuEntityKind::PhoneRf,
                        basis: DetectionBasis::ContextVerified,
                        canonical_key: None,
                    });
                    idx = end;
                    continue;
                }
            }
        }
        idx = next_char_index(text, idx);
    }
}

fn parse_phone_candidate(text: &str, start: usize) -> Option<(usize, bool, u8)> {
    let bytes = text.as_bytes();
    let mut cursor = start;
    if bytes.get(cursor) == Some(&b'+') {
        cursor += 1;
    }
    let mut digits = [0u8; 11];
    let mut count = 0usize;
    let mut has_formatting = false;
    let mut open_parens = 0usize;
    let mut last_digit_end = cursor;

    while let Some(&b) = bytes.get(cursor) {
        if count >= 11 {
            break;
        }
        if b.is_ascii_digit() {
            if let Some(slot) = digits.get_mut(count) {
                *slot = b - b'0';
            }
            count += 1;
            cursor += 1;
            last_digit_end = cursor;
        } else if matches!(b, b' ' | b'-') {
            has_formatting = true;
            cursor += 1;
        } else if b == b'(' && open_parens == 0 && count == 1 {
            has_formatting = true;
            open_parens = 1;
            cursor += 1;
        } else if b == b')' && open_parens == 1 && count == 4 {
            has_formatting = true;
            open_parens = 0;
            cursor += 1;
        } else {
            break;
        }
    }
    if count != 11 || open_parens != 0 {
        return None;
    }
    // Reject if immediately followed by another digit (e.g. part of a longer number).
    if bytes.get(last_digit_end).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some((last_digit_end, has_formatting, digits[1]))
}

fn scan_passports(text: &str, out: &mut Vec<DetectedRuSpan>) {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes.get(idx).is_some_and(u8::is_ascii_digit)
            && is_left_boundary(text, idx)
            && let Some(end) = match_passport_digits(text, idx)
            && is_right_boundary(text, end)
        {
            let region_nonzero = bytes.get(idx) != Some(&b'0') || bytes.get(idx + 1) != Some(&b'0');
            if region_nonzero {
                let win = context_window(text, idx, end, 80, 120);
                if has_passport_context(&win) {
                    out.push(DetectedRuSpan {
                        start: idx,
                        end,
                        kind: RuEntityKind::PassportRf,
                        basis: DetectionBasis::ContextVerified,
                        canonical_key: None,
                    });
                    idx = end;
                    continue;
                }
            }
        }
        idx = next_char_index(text, idx);
    }
}

fn match_passport_digits(text: &str, start: usize) -> Option<usize> {
    let rest = text.get(start..)?;
    // Case A: `DDDD` + sep + `DDDDDD`
    if let Some(after_4) = take_n_digits(rest, 4)
        && let Some(after_sep) = take_passport_separator(after_4)
        && let Some(after_6) = take_n_digits(after_sep, 6)
    {
        return Some(text.len() - after_6.len());
    }
    // Case B: `DD DD` + sep + `DDDDDD`
    if let Some(after_2a) = take_n_digits(rest, 2)
        && let Some(after_sp) = after_2a.strip_prefix(' ')
        && let Some(after_2b) = take_n_digits(after_sp, 2)
        && let Some(after_sep) = take_passport_separator(after_2b)
        && let Some(after_6) = take_n_digits(after_sep, 6)
    {
        return Some(text.len() - after_6.len());
    }
    None
}

fn take_passport_separator(s: &str) -> Option<&str> {
    const MAX_PASSPORT_LABEL_CHARS: usize = 6;

    let trimmed = s.trim_start_matches([' ', '-']);
    if trimmed.len() == s.len() {
        return None;
    }
    if let Some(after_no) = trimmed.strip_prefix('№') {
        return Some(after_no.trim_start_matches(' '));
    }
    if let Some(after_n) = trimmed.strip_prefix("N ") {
        return Some(after_n.trim_start_matches(' '));
    }
    if !matches!(trimmed.chars().next(), Some('н' | 'Н' | 'n' | 'N')) {
        return Some(trimmed);
    }
    let prefix_end = trimmed
        .char_indices()
        .nth(MAX_PASSPORT_LABEL_CHARS)
        .map_or(trimmed.len(), |(idx, _)| idx);
    let folded = fold_lower_ru(trimmed.get(..prefix_end)?);
    for prefix in ["номер ", "номер:", "no ", "n° "] {
        if folded.starts_with(prefix) {
            // Advance by original byte count matching prefix char count.
            let char_count = prefix.chars().count();
            let byte_len: usize = trimmed.chars().take(char_count).map(char::len_utf8).sum();
            return trimmed.get(byte_len..).map(|r| r.trim_start_matches(' '));
        }
    }
    Some(trimmed)
}

fn scan_passport_dept_codes(text: &str, out: &mut Vec<DetectedRuSpan>) {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    while idx + 7 <= bytes.len() {
        if let Some(raw) = bytes.get(idx..idx + 7)
            && let Ok([c0, c1, c2, c3, c4, c5, c6]) = <[u8; 7]>::try_from(raw)
            && [c0, c1, c2].iter().all(u8::is_ascii_digit)
            && c3 == b'-'
            && [c4, c5, c6].iter().all(u8::is_ascii_digit)
            && is_left_boundary(text, idx)
            && is_right_boundary(text, idx + 7)
        {
            let region_ok = c0 != b'0' || c1 != b'0';
            let level_ok = matches!(c2, b'0'..=b'3');
            if region_ok && level_ok {
                let win = context_window(text, idx, idx + 7, 64, 16);
                if window_has_any(&win, DEPT_KEYWORDS) || window_has_word(&win, "пасп") {
                    out.push(DetectedRuSpan {
                        start: idx,
                        end: idx + 7,
                        kind: RuEntityKind::PassportDeptCode,
                        basis: DetectionBasis::ContextVerified,
                        canonical_key: None,
                    });
                    idx += 7;
                    continue;
                }
            }
        }
        idx = next_char_index(text, idx);
    }
}

fn take_n_digits(s: &str, n: usize) -> Option<&str> {
    let bytes = s.as_bytes();
    let head = bytes.get(..n)?;
    if !head.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if bytes.get(n).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    s.get(n..)
}

fn next_char_index(text: &str, idx: usize) -> usize {
    text.get(idx..)
        .and_then(|s| s.chars().next())
        .map_or(text.len(), |ch| idx + ch.len_utf8())
}
