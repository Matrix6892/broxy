//! Pure text rewriting helpers shifting calendar dates to `T±Nd` and restoring them locally.

use super::timeline::{ClinicalDate, RelativeDay, TimelineAnchor, parse_iso_date, parse_ru_date};

/// Replaces all ISO (`YYYY-MM-DD`) and Russian (`DD.MM.YYYY`) dates in `text` with `T±Nd` markers.
/// Returns the rewritten text and the count of shifted dates.
#[must_use]
pub fn shift_text_dates(text: &str, anchor: TimelineAnchor) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut idx = 0usize;
    let bytes = text.as_bytes();

    while idx < text.len() {
        let left_ok = idx == 0 || bytes.get(idx - 1).is_none_or(|b| !b.is_ascii_digit());
        if left_ok
            && let Some((date, consumed)) = try_match_date_at(text, idx)
            && let Ok(rel) = anchor.shift(date)
        {
            out.push_str(&rel.format_marker());
            count += 1;
            idx += consumed;
            continue;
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

/// Restores `T±Nd` markers back to Russian `DD.MM.YYYY` (or ISO `YYYY-MM-DD`) dates locally.
#[must_use]
pub fn relink_markers(text: &str, anchor: TimelineAnchor, use_russian_format: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut idx = 0usize;
    let bytes = text.as_bytes();

    while idx < text.len() {
        let left_ok = idx == 0 || bytes.get(idx - 1).is_none_or(|b| !b.is_ascii_alphanumeric());
        if left_ok
            && let Some((rel, consumed)) = try_match_marker_at(text, idx)
            && let Ok(date) = anchor.unshift(rel)
        {
            if use_russian_format {
                out.push_str(&date.to_ru());
            } else {
                out.push_str(&date.to_iso());
            }
            idx += consumed;
            continue;
        }
        if let Some(ch) = text.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn try_match_date_at(text: &str, idx: usize) -> Option<(ClinicalDate, usize)> {
    let slice = text.get(idx..)?;
    if slice.len() < 10 {
        return None;
    }
    let after_10 = slice.as_bytes().get(10);
    if after_10.is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let candidate = slice.get(..10)?;
    let parsed = parse_iso_date(candidate).or_else(|_| parse_ru_date(candidate)).ok()?;
    Some((parsed, 10))
}

fn try_match_marker_at(text: &str, idx: usize) -> Option<(RelativeDay, usize)> {
    let slice = text.get(idx..)?;
    if !slice.starts_with("T+") && !slice.starts_with("T-") {
        return None;
    }
    let mut pos = 2usize;
    let bytes = slice.as_bytes();
    while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
        pos += 1;
    }
    if pos == 2 || bytes.get(pos) != Some(&b'd') {
        return None;
    }
    let end = pos + 1;
    if bytes.get(end).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
    }
    let marker = RelativeDay::parse_marker(slice.get(..end)?).ok()?;
    Some((marker, end))
}
