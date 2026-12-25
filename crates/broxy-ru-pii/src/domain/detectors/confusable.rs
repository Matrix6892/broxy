//! Context-gated O(N) OCR/typo confusable-digit detectors for anchored RF document numbers.
//!
//! Maps only genuine Cyrillic/Latin digit lookalikes (`О`/`о`/`O`/`o` -> `0`, `З`/`з` -> `3`,
//! `I`/`l` -> `1`, `Б` -> `6`), requires an explicit document anchor, majority real ASCII digits,
//! at most 2 substitutions, and exact original UTF-8 byte offsets.

mod anchors;

use self::anchors::{
    CarryAnchors, LineAnchors, analyze_line, has_birth_anchor, has_oms_anchor, has_passport_anchor,
    has_snils_anchor,
};
use crate::domain::detectors::context::{fold_lower_ru, is_left_boundary, is_right_boundary};
use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

const MAX_CONFUSABLE_SUBS: usize = 2;
const PREFIX_WINDOW_BYTES: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DigitKind {
    Ascii,
    Confusable,
}

/// Scans `text` line-by-line in O(N) for anchored document IDs containing 1..=2 lookalike letters.
pub(super) fn scan(text: &str, out: &mut Vec<DetectedRuSpan>) {
    let mut carry = CarryAnchors::default();
    let mut line_start = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\n', '\r']);
        let line_anchors = analyze_line(line);
        if carry.any() || line_anchors.has_any_anchor {
            scan_line(text, line_start, line, &line_anchors, carry, out);
        }
        carry = line_anchors.next_carry(line);
        line_start += raw_line.len();
    }
}

fn scan_line(
    text: &str,
    line_start: usize,
    line: &str,
    line_anchors: &LineAnchors,
    carry: CarryAnchors,
    out: &mut Vec<DetectedRuSpan>,
) {
    let line_end = line_start + line.len();
    for (local_idx, ch) in line.char_indices() {
        let idx = line_start + local_idx;
        if !is_left_boundary(text, idx) {
            continue;
        }
        if is_roman_char(ch)
            && let Some(end) = match_confusable_birth_cert(text, idx)
            && has_birth_anchor(text, line_end, local_idx, end, line_anchors, carry)
        {
            push_span(out, idx, end, RuEntityKind::IdentityDocument);
            continue;
        }
        if classify_digit(ch).is_none() {
            continue;
        }
        if let Some(end) = match_confusable_oms(text, idx)
            && has_oms_anchor(text, line_end, local_idx, end, line_anchors, carry)
        {
            push_span(out, idx, end, RuEntityKind::OmsPolicy);
        }
        if let Some(end) = match_confusable_snils(text, idx)
            && has_snils_anchor(text, line_end, local_idx, end, line_anchors, carry)
        {
            push_span(out, idx, end, RuEntityKind::Snils);
        }
        if let Some(end) = match_confusable_passport(text, idx)
            && has_passport_anchor(text, line_end, local_idx, end, line_anchors, carry)
        {
            push_span(out, idx, end, RuEntityKind::PassportRf);
        }
    }
}

fn classify_digit(ch: char) -> Option<DigitKind> {
    match ch {
        '0'..='9' => Some(DigitKind::Ascii),
        'О' | 'о' | 'O' | 'o' | 'З' | 'з' | 'I' | 'l' | 'Б' => Some(DigitKind::Confusable),
        _ => None,
    }
}

fn take_confusable_group(s: &str, n: usize) -> Option<(&str, usize, usize)> {
    let (mut real_digits, mut subs, mut consumed) = (0usize, 0usize, 0usize);
    let mut chars = s.chars();
    for _ in 0..n {
        let ch = chars.next()?;
        match classify_digit(ch)? {
            DigitKind::Ascii => real_digits += 1,
            DigitKind::Confusable => subs += 1,
        }
        consumed += ch.len_utf8();
    }
    let rest = s.get(consumed..)?;
    if rest.chars().next().is_some_and(|next| next.is_alphanumeric() || next == '_') {
        return None;
    }
    Some((rest, real_digits, subs))
}

fn valid_confusable_counts(real_digits: usize, subs: usize, min_real: usize) -> bool {
    (1..=MAX_CONFUSABLE_SUBS).contains(&subs) && real_digits >= min_real && real_digits > subs
}

fn finish_span(text: &str, rest: &str) -> Option<usize> {
    let end = text.len().checked_sub(rest.len())?;
    is_right_boundary(text, end).then_some(end)
}

fn match_confusable_passport(text: &str, start: usize) -> Option<usize> {
    let rest = text.get(start..)?;
    // Format A: `DDDD` + separator + `DDDDDD`
    if let Some((after_4, r1, s1)) = take_confusable_group(rest, 4)
        && let Some(after_sep) = take_passport_sep(after_4)
        && let Some((after_6, r2, s2)) = take_confusable_group(after_sep, 6)
        && valid_confusable_counts(r1 + r2, s1 + s2, 8)
        && let Some(end) = finish_span(text, after_6)
    {
        return Some(end);
    }
    // Format B: `DD` + sep + `DD` + separator + `DDDDDD`
    if let Some((after_2a, r1, s1)) = take_confusable_group(rest, 2)
        && let Some(after_sp) = take_short_sep(after_2a, &[' ', '-', '–', '—'])
        && let Some((after_2b, r2, s2)) = take_confusable_group(after_sp, 2)
        && let Some(after_sep) = take_passport_sep(after_2b)
        && let Some((after_6, r3, s3)) = take_confusable_group(after_sep, 6)
        && valid_confusable_counts(r1 + r2 + r3, s1 + s2 + s3, 8)
        && let Some(end) = finish_span(text, after_6)
    {
        return Some(end);
    }
    // Format C: compact 10-char passport (`451012О456`)
    let (after_10, real, subs) = take_confusable_group(rest, 10)?;
    valid_confusable_counts(real, subs, 8)
        .then(|| finish_span(text, after_10))
        .flatten()
}

fn take_short_sep<'a>(s: &'a str, allowed: &[char]) -> Option<&'a str> {
    let mut chars = s.chars();
    let first = chars.next()?;
    if !allowed.contains(&first) {
        return None;
    }
    let mut consumed = first.len_utf8();
    if let Some(second) = chars.next()
        && allowed.contains(&second)
    {
        consumed += second.len_utf8();
    }
    s.get(consumed..)
}

/// Folds only a bounded O(1) prefix of `trimmed` (never the entire remaining string).
fn strip_folded_prefix<'a>(trimmed: &'a str, prefixes: &[&str], trim_tail: &[char]) -> Option<&'a str> {
    if !matches!(trimmed.chars().next(), Some('н' | 'Н' | 'n' | 'N')) {
        return None;
    }
    let cap = trimmed.floor_char_boundary(trimmed.len().min(PREFIX_WINDOW_BYTES));
    let folded = fold_lower_ru(trimmed.get(..cap)?);
    for prefix in prefixes {
        if folded.starts_with(prefix) {
            let char_count = prefix.chars().count();
            let byte_len: usize = trimmed.chars().take(char_count).map(char::len_utf8).sum();
            return trimmed.get(byte_len..).map(|r| r.trim_start_matches(trim_tail));
        }
    }
    None
}

fn take_passport_sep(s: &str) -> Option<&str> {
    let trimmed = s.trim_start_matches([' ', '-', '–', '—', ',', ':']);
    let had_punct = trimmed.len() < s.len();
    if let Some(after_no) = trimmed.strip_prefix('№') {
        return Some(after_no.trim_start_matches([' ', ':', '-']));
    }
    if let Some(after) = strip_folded_prefix(
        trimmed,
        &["номер ", "номер:", "ном. ", "ном.", "ном ", "no ", "n° ", "n "],
        &[' ', ':', '-'],
    ) {
        return Some(after);
    }
    had_punct.then_some(trimmed)
}

fn match_confusable_snils(text: &str, start: usize) -> Option<usize> {
    let rest = text.get(start..)?;
    if let Some((after_11, real, subs)) = take_confusable_group(rest, 11)
        && valid_confusable_counts(real, subs, 9)
        && let Some(end) = finish_span(text, after_11)
    {
        return Some(end);
    }
    let (r, d1, s1) = take_confusable_group(rest, 3)?;
    let (r, d2, s2) = take_confusable_group(take_snils_sep(r)?, 3)?;
    let (r, d3, s3) = take_confusable_group(take_snils_sep(r)?, 3)?;
    let (r, d4, s4) = take_confusable_group(take_snils_sep(r)?, 2)?;
    valid_confusable_counts(d1 + d2 + d3 + d4, s1 + s2 + s3 + s4, 9)
        .then(|| finish_span(text, r))
        .flatten()
}

fn take_snils_sep(s: &str) -> Option<&str> {
    let (mut count, mut consumed) = (0usize, 0usize);
    for ch in s.chars() {
        if matches!(ch, ' ' | '-' | '–' | '—' | '.') && count < 3 {
            count += 1;
            consumed += ch.len_utf8();
        } else {
            break;
        }
    }
    (count >= 1).then(|| s.get(consumed..)).flatten()
}

fn match_confusable_birth_cert(text: &str, start: usize) -> Option<usize> {
    let rest = text.get(start..)?;
    let (mut roman_bytes, mut roman_chars) = (0usize, 0usize);
    for ch in rest.chars() {
        if is_roman_char(ch) && roman_chars < 4 {
            roman_chars += 1;
            roman_bytes += ch.len_utf8();
        } else {
            break;
        }
    }
    if roman_chars == 0 {
        return None;
    }
    let after_sep1 = take_non_word_sep(rest.get(roman_bytes..)?, 1, 3)?;
    let mut cyr = after_sep1.chars();
    let (c0, c1) = (cyr.next()?, cyr.next()?);
    if !is_cyrillic_letter(c0) || !is_cyrillic_letter(c1) {
        return None;
    }
    let after_sep2 = take_birth_num_sep(after_sep1.get(c0.len_utf8() + c1.len_utf8()..)?)?;
    let (after_6, real_digits, subs) = take_confusable_group(after_sep2, 6)?;
    valid_confusable_counts(real_digits, subs, 4)
        .then(|| finish_span(text, after_6))
        .flatten()
}

fn take_non_word_sep(s: &str, min_chars: usize, max_chars: usize) -> Option<&str> {
    let (mut count, mut consumed) = (0usize, 0usize);
    for ch in s.chars() {
        if !ch.is_alphanumeric() && ch != '_' && !matches!(ch, '\n' | '\r') && count < max_chars {
            count += 1;
            consumed += ch.len_utf8();
        } else {
            break;
        }
    }
    (count >= min_chars).then(|| s.get(consumed..)).flatten()
}

fn take_birth_num_sep(s: &str) -> Option<&str> {
    if let Some(after) = take_non_word_sep(s, 1, 4)
        && after.chars().next().is_some_and(|c| classify_digit(c).is_some())
    {
        return Some(after);
    }
    let trimmed = s.trim_start_matches([' ', '-', '–', '—']);
    if trimmed.len() == s.len() {
        return None;
    }
    strip_folded_prefix(trimmed, &["no ", "no.", "n ", "n° "], &[' '])
}

fn match_confusable_oms(text: &str, start: usize) -> Option<usize> {
    let rest = text.get(start..)?;
    if let Some((after_16, real, subs)) = take_confusable_group(rest, 16)
        && valid_confusable_counts(real, subs, 14)
        && let Some(end) = finish_span(text, after_16)
    {
        return Some(end);
    }
    let (r, d1, s1) = take_confusable_group(rest, 4)?;
    let (r, d2, s2) = take_confusable_group(take_short_sep(r, &[' ', '-', '–', '—'])?, 4)?;
    let (r, d3, s3) = take_confusable_group(take_short_sep(r, &[' ', '-', '–', '—'])?, 4)?;
    let (r, d4, s4) = take_confusable_group(take_short_sep(r, &[' ', '-', '–', '—'])?, 4)?;
    valid_confusable_counts(d1 + d2 + d3 + d4, s1 + s2 + s3 + s4, 14)
        .then(|| finish_span(text, r))
        .flatten()
}

fn is_roman_char(ch: char) -> bool {
    matches!(ch, 'I' | 'V' | 'X' | 'L' | 'C' | 'D' | 'M' | 'i' | 'v' | 'x' | 'l' | 'c' | 'd' | 'm')
}

fn is_cyrillic_letter(ch: char) -> bool {
    matches!(ch, 'А'..='Я' | 'а'..='я' | 'Ё' | 'ё')
}

fn push_span(out: &mut Vec<DetectedRuSpan>, start: usize, end: usize, kind: RuEntityKind) {
    out.push(DetectedRuSpan {
        start,
        end,
        kind,
        basis: DetectionBasis::ContextVerified,
        canonical_key: None,
    });
}
