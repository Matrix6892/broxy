//! Russian clinical free-text identifier scrubber preserving clinical signal tokens.

use super::timeline::{TimelineAnchor, parse_any_date};
use super::timeline_text::shift_text_dates;

/// Result of scrubbing free-text Russian clinical notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextScrubStats {
    pub text: String,
    pub identifiers_removed: usize,
    pub dates_shifted: usize,
    pub settlement_marker_seen: bool,
    pub occupation_marker_seen: bool,
}

const LINE_REDACT_RULES: &[(&[&str], &str, bool, bool)] = &[
    (&["пациент:", "фио пациента:", "фио:", "больной:", "больная:"], "[PATIENT_REDACTED]", false, false),
    (&["родственник:", "контактное лицо:"], "[RELATIVE_REDACTED]", false, false),
    (&["лечащий врач:", "врач:", "исполнитель:", "зав. отделением:", "медсестра:"], "[CLINICIAN_REDACTED]", false, false),
    (&["клиника:", "медорганизация:", "организация:", "больница:", "поликлиника:"], "[ORG_REDACTED]", false, false),
    (&["отделение:", "корпус:", "палата:", "койка:"], "[UNIT_REDACTED]", false, false),
    (&["адрес:", "проживает:", "населенный пункт:", "населённый пункт:", "город:", "село:", "деревня:", "район:"], "[GEO_REDACTED]", true, false),
    (&["место работы:", "место учебы:", "место учёбы:", "профессия:", "должность:", "работает:"], "[OCCUPATION_REDACTED]", false, true),
    (&["иб №", "иб:", "история болезни:", "амб. карта:", "амбулаторная карта:", "карта №", "номер карты:"], "[RECORD_ID_REDACTED]", false, false),
];

const DOB_PREFIXES: &[&str] = &[
    "дата рождения:",
    "др:",
    "д.р.:",
    "рожд.:",
];

/// Scrubs direct identifiers, institutional markers, DOBs, and calendar dates from Russian clinical text.
#[must_use]
pub fn scrub_free_text(input: &str, anchor: TimelineAnchor) -> TextScrubStats {
    let mut identifiers_removed = 0usize;
    let mut dates_shifted = 0usize;
    let mut settlement_marker_seen = false;
    let mut occupation_marker_seen = false;
    let mut lines_out = Vec::new();

    for line in input.lines() {
        let processed = scrub_single_line(
            line,
            anchor,
            &mut identifiers_removed,
            &mut dates_shifted,
            &mut settlement_marker_seen,
            &mut occupation_marker_seen,
        );
        lines_out.push(processed);
    }

    TextScrubStats {
        text: lines_out.join("\n"),
        identifiers_removed,
        dates_shifted,
        settlement_marker_seen,
        occupation_marker_seen,
    }
}

fn scrub_single_line(
    line: &str,
    anchor: TimelineAnchor,
    removed: &mut usize,
    dates_shifted: &mut usize,
    geo_seen: &mut bool,
    occ_seen: &mut bool,
) -> String {
    let trimmed = line.trim_start();
    let indent_len = line.len().saturating_sub(trimmed.len());
    let indent = line.get(..indent_len).unwrap_or("");
    let lower = trimmed.to_lowercase();

    if let Some((prefix, rest)) = match_prefix(&lower, trimmed, DOB_PREFIXES) {
        if let Ok(dob) = parse_any_date(rest.trim()) {
            *removed += 1;
            let age = anchor.age_bucket(dob).format_token();
            return format!("{indent}Age: {age}");
        }
        *removed += 1;
        let _ = prefix;
        return format!("{indent}Age: [REDACTED]");
    }

    for &(prefixes, replacement, is_geo, is_occ) in LINE_REDACT_RULES {
        if let Some((label, _)) = match_prefix(&lower, trimmed, prefixes) {
            *removed += 1;
            if is_geo {
                *geo_seen = true;
            }
            if is_occ {
                *occ_seen = true;
            }
            return format!("{indent}{label} {replacement}");
        }
    }

    let (after_ids, id_count) = scrub_inline_identifiers(line);
    *removed += id_count;
    let (after_dates, shifted) = shift_text_dates(&after_ids, anchor);
    *dates_shifted += shifted;
    after_dates
}

fn match_prefix<'a>(lower: &str, original: &'a str, prefixes: &[&str]) -> Option<(&'a str, &'a str)> {
    for &p in prefixes {
        if lower.starts_with(p) {
            let byte_len = p.len();
            let orig_prefix = original.get(..byte_len)?;
            let rest = original.get(byte_len..)?;
            return Some((orig_prefix, rest));
        }
    }
    None
}

/// Counts residual direct RF identifiers (OMS, SNILS, passport, phone, email) in `text`.
#[must_use]
pub fn count_residual_direct_ids(text: &str) -> usize {
    let (_, count) = scrub_inline_identifiers(text);
    count
}

fn scrub_inline_identifiers(input: &str) -> (String, usize) {
    let mut removed = 0usize;
    let (s1, c1) = replace_snils(input);
    removed += c1;
    let (s2, c2) = replace_oms(&s1);
    removed += c2;
    let (s3, c3) = replace_passport(&s2);
    removed += c3;
    let (s4, c4) = replace_phone(&s3);
    removed += c4;
    let (s5, c5) = replace_email(&s4);
    removed += c5;
    (s5, removed)
}

/// Replaces SNILS (`NNN-NNN-NNN NN`).
fn replace_snils(text: &str) -> (String, usize) {
    replace_pattern(text, "[SNILS_REDACTED]", is_snils_at)
}

/// Replaces 16-digit Russian OMS policy numbers (contiguous or grouped in 4s).
fn replace_oms(text: &str) -> (String, usize) {
    replace_pattern(text, "[OMS_REDACTED]", is_oms_at)
}

/// Replaces Russian internal passport numbers (`NN NN NNNNNN` or `NNNN NNNNNN`).
fn replace_passport(text: &str) -> (String, usize) {
    replace_pattern(text, "[PASSPORT_REDACTED]", is_passport_at)
}

/// Replaces Russian phone numbers (`+7...` or `8(9...)...`).
fn replace_phone(text: &str) -> (String, usize) {
    replace_pattern(text, "[PHONE_REDACTED]", is_phone_at)
}

fn replace_email(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut idx = 0usize;
    for part in text.split_inclusive(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '<' | '>' | '(' | ')')) {
        let trimmed_end = part.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '<' | '>' | '(' | ')'));
        let suffix = part.get(trimmed_end.len()..).unwrap_or("");
        if is_email_token(trimmed_end) {
            out.push_str("[EMAIL_REDACTED]");
            out.push_str(suffix);
            count += 1;
        } else {
            out.push_str(part);
        }
        idx += part.len();
    }
    let _ = idx;
    (out, count)
}

fn replace_pattern(
    text: &str,
    replacement: &str,
    matcher: fn(&[u8], usize) -> Option<usize>,
) -> (String, usize) {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut idx = 0usize;
    while idx < text.len() {
        let left_ok = idx == 0 || bytes.get(idx - 1).is_none_or(|b| !b.is_ascii_alphanumeric());
        if left_ok && let Some(len) = matcher(bytes, idx) {
            let end = idx + len;
            let right_ok = bytes.get(end).is_none_or(|b| !b.is_ascii_alphanumeric());
            if right_ok {
                out.push_str(replacement);
                count += 1;
                idx = end;
                continue;
            }
        }
        if let Some(ch) = text.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, count)
}

fn is_snils_at(bytes: &[u8], start: usize) -> Option<usize> {
    let s = bytes.get(start..start + 14)?;
    let ok = digits(s, 0..3)
        && s.get(3) == Some(&b'-')
        && digits(s, 4..7)
        && s.get(7) == Some(&b'-')
        && digits(s, 8..11)
        && matches!(s.get(11), Some(b' ' | b'-'))
        && digits(s, 12..14);
    ok.then_some(14)
}

fn is_oms_at(bytes: &[u8], start: usize) -> Option<usize> {
    if let Some(s) = bytes.get(start..start + 16)
        && s.iter().all(u8::is_ascii_digit)
    {
        return Some(16);
    }
    let s = bytes.get(start..start + 19)?;
    let grouped = digits(s, 0..4)
        && matches!(s.get(4), Some(b' ' | b'-'))
        && digits(s, 5..9)
        && matches!(s.get(9), Some(b' ' | b'-'))
        && digits(s, 10..14)
        && matches!(s.get(14), Some(b' ' | b'-'))
        && digits(s, 15..19);
    grouped.then_some(19)
}

fn is_passport_at(bytes: &[u8], start: usize) -> Option<usize> {
    if let Some(s) = bytes.get(start..start + 12)
        && digits(s, 0..2)
        && s.get(2) == Some(&b' ')
        && digits(s, 3..5)
        && s.get(5) == Some(&b' ')
        && digits(s, 6..12)
    {
        return Some(12);
    }
    let s = bytes.get(start..start + 11)?;
    let ok = digits(s, 0..4) && s.get(4) == Some(&b' ') && digits(s, 5..11);
    ok.then_some(11)
}

fn is_phone_at(bytes: &[u8], start: usize) -> Option<usize> {
    let first = *bytes.get(start)?;
    if first != b'+' && first != b'8' {
        return None;
    }
    if first == b'+' && bytes.get(start + 1) != Some(&b'7') {
        return None;
    }
    let mut pos = start;
    let mut digit_count = 0usize;
    while let Some(&b) = bytes.get(pos) {
        if b.is_ascii_digit() {
            digit_count += 1;
            pos += 1;
        } else if (pos == start && b == b'+') || matches!(b, b' ' | b'-' | b'(' | b')') {
            if digit_count >= 11 {
                break;
            }
            pos += 1;
        } else {
            break;
        }
        if digit_count == 11 {
            break;
        }
    }
    if digit_count == 11 {
        Some(pos.saturating_sub(start))
    } else {
        None
    }
}

fn is_email_token(tok: &str) -> bool {
    let Some((local, domain)) = tok.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && tok.bytes().all(|b| b.is_ascii_graphic())
}

fn digits(slice: &[u8], range: std::ops::Range<usize>) -> bool {
    slice.get(range).is_some_and(|s| s.iter().all(u8::is_ascii_digit))
}
