//! Formatted multi-group RU detectors: formatted SNILS (`XXX-XXX-XXX YY`),
//! grouped 16-digit cards/OMS (`XXXX XXXX XXXX XXXX`), and Rosreestr cadastral numbers.

use crate::domain::checksum::{SnilsCheck, is_valid_oms_enp, validate_card_number, validate_snils};
use crate::domain::detectors::context::{
    context_window, is_left_boundary, is_right_boundary, window_has_any,
};
use crate::domain::detectors::numeric::{OMS_CONTEXT, SNILS_CONTEXT, card_kind, push};
use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

/// Scans formatted SNILS patterns (`XXX-XXX-XXX YY`, `XXX-XXX-XXX-YY`, `XXX XXX XXX YY`,
/// and spaced-hyphenated `XXX - XXX - XXX YY`).
pub(crate) fn scan_formatted_snils(text: &str, out: &mut Vec<DetectedRuSpan>) {
    let b = text.as_bytes();
    let mut idx = 0usize;
    while idx + 14 <= b.len() {
        let Some(slice) = b.get(idx..idx + 14) else {
            break;
        };
        if let Ok([d0, d1, d2, s1, d3, d4, d5, s2, d6, d7, d8, s3, c0, c1]) =
            <[u8; 14]>::try_from(slice)
        {
            let sep_dash = s1 == b'-' && s2 == b'-' && matches!(s3, b' ' | b'-');
            let sep_space = s1 == b' ' && s2 == b' ' && s3 == b' ';
            let digits_ok = [d0, d1, d2, d3, d4, d5, d6, d7, d8, c0, c1]
                .iter()
                .all(u8::is_ascii_digit);

            if (sep_dash || sep_space)
                && digits_ok
                && is_left_boundary(text, idx)
                && is_right_boundary(text, idx + 14)
                && let Some(token) = text.get(idx..idx + 14)
            {
                match validate_snils(token) {
                    SnilsCheck::ValidChecksum => {
                        push(
                            out,
                            idx,
                            idx + 14,
                            RuEntityKind::Snils,
                            DetectionBasis::ChecksumVerified,
                        );
                        idx += 14;
                        continue;
                    }
                    SnilsCheck::LegacyRangeUnchecked => {
                        let win = context_window(text, idx, idx + 14, 48, 16);
                        if sep_dash || window_has_any(&win, SNILS_CONTEXT) {
                            push(
                                out,
                                idx,
                                idx + 14,
                                RuEntityKind::Snils,
                                DetectionBasis::ContextVerified,
                            );
                            idx += 14;
                            continue;
                        }
                    }
                    SnilsCheck::Invalid => {}
                }
            }
        }
        if b.get(idx).is_some_and(u8::is_ascii_digit)
            && is_left_boundary(text, idx)
            && let Some((end, tail_has_dash)) = match_spaced_dash_snils(text, idx)
            && is_right_boundary(text, end)
            && let Some(token) = text.get(idx..end)
        {
            let normalized = token.replace(['–', '—'], "-");
            match validate_snils(&normalized) {
                SnilsCheck::ValidChecksum => {
                    push(
                        out,
                        idx,
                        end,
                        RuEntityKind::Snils,
                        DetectionBasis::ChecksumVerified,
                    );
                    idx = end;
                    continue;
                }
                SnilsCheck::LegacyRangeUnchecked | SnilsCheck::Invalid => {
                    let win = context_window(text, idx, end, 48, 16);
                    if !tail_has_dash || window_has_any(&win, SNILS_CONTEXT) {
                        push(
                            out,
                            idx,
                            end,
                            RuEntityKind::Snils,
                            DetectionBasis::ContextVerified,
                        );
                        idx = end;
                        continue;
                    }
                }
            }
        }
        idx = next_char_index(text, idx);
    }
}

fn match_spaced_dash_snils(text: &str, start: usize) -> Option<(usize, bool)> {
    let rest = text.get(start..)?;
    let r = take_exact_digits(rest, 3)?;
    let r = take_dash_sep(r)?;
    let r = take_exact_digits(r, 3)?;
    let r = take_dash_sep(r)?;
    let r = take_exact_digits(r, 3)?;
    let (r, tail_has_dash) = take_tail_sep(r)?;
    let r = take_exact_digits(r, 2)?;
    let end = text.len().checked_sub(r.len())?;
    (end - start > 14).then_some((end, tail_has_dash))
}

fn take_exact_digits(s: &str, n: usize) -> Option<&str> {
    let head = s.as_bytes().get(..n)?;
    if !head.iter().all(u8::is_ascii_digit) || s.as_bytes().get(n).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    s.get(n..)
}

fn take_dash_sep(s: &str) -> Option<&str> {
    let after_sp = s.trim_start_matches(' ');
    let dash = after_sp
        .strip_prefix('-')
        .or_else(|| after_sp.strip_prefix('–'))
        .or_else(|| after_sp.strip_prefix('—'))?;
    let tail = dash.trim_start_matches(' ');
    let consumed = s.len().checked_sub(tail.len())?;
    (consumed <= 5).then_some(tail)
}

fn take_tail_sep(s: &str) -> Option<(&str, bool)> {
    let tail = s.trim_start_matches([' ', '-', '–', '—']);
    let consumed = s.len().checked_sub(tail.len())?;
    let sep = s.get(..consumed)?;
    let has_dash = sep.contains(['-', '–', '—']);
    (1..=5).contains(&consumed).then_some((tail, has_dash))
}

/// Scans space- or hyphen-grouped 16-digit cards & OMS numbers (`XXXX XXXX XXXX XXXX`).
pub(crate) fn scan_formatted_cards_and_oms(text: &str, out: &mut Vec<DetectedRuSpan>) {
    let b = text.as_bytes();
    let mut idx = 0usize;
    while idx + 19 <= b.len() {
        let Some(slice) = b.get(idx..idx + 19) else {
            break;
        };
        if let Ok(
            [
                a0,
                a1,
                a2,
                a3,
                s1,
                b0,
                b1,
                b2,
                b3,
                s2,
                c0,
                c1,
                c2,
                c3,
                s3,
                d0,
                d1,
                d2,
                d3,
            ],
        ) = <[u8; 19]>::try_from(slice)
        {
            let grouped = matches!(s1, b' ' | b'-')
                && s2 == s1
                && s3 == s1
                && [
                    a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3,
                ]
                .iter()
                .all(u8::is_ascii_digit);

            if grouped
                && is_left_boundary(text, idx)
                && is_right_boundary(text, idx + 19)
                && let Some(token) = text.get(idx..idx + 19)
            {
                let win = context_window(text, idx, idx + 19, 48, 16);
                if window_has_any(&win, OMS_CONTEXT) && is_valid_oms_enp(token) {
                    push(
                        out,
                        idx,
                        idx + 19,
                        RuEntityKind::OmsPolicy,
                        DetectionBasis::ChecksumVerified,
                    );
                    idx += 19;
                    continue;
                }
                if let Some(network) = validate_card_number(token) {
                    push(
                        out,
                        idx,
                        idx + 19,
                        card_kind(network),
                        DetectionBasis::ChecksumVerified,
                    );
                    idx += 19;
                    continue;
                }
            }
        }
        idx = next_char_index(text, idx);
    }
}

/// Scans Rosreestr cadastral numbers (`AA:BB:CCCCCC(C):K+`).
pub(crate) fn scan_cadastral_numbers(text: &str, out: &mut Vec<DetectedRuSpan>) {
    let b = text.as_bytes();
    let mut idx = 0usize;
    while idx + 14 <= b.len() {
        if b.get(idx).is_some_and(u8::is_ascii_digit)
            && is_left_boundary(text, idx)
            && let Some(end) = match_cadastral(text, idx)
            && is_right_boundary(text, end)
        {
            push(
                out,
                idx,
                end,
                RuEntityKind::CadastralNumber,
                DetectionBasis::ContextVerified,
            );
            idx = end;
            continue;
        }
        idx = next_char_index(text, idx);
    }
}

fn match_cadastral(text: &str, start: usize) -> Option<usize> {
    let b = text.as_bytes();
    let head = b.get(start..start + 6)?;
    let Ok([a0, a1, c1, b0, b1, c2]) = <[u8; 6]>::try_from(head) else {
        return None;
    };
    if c1 != b':' || c2 != b':' || ![a0, a1, b0, b1].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let okrug = (a0 - b'0') * 10 + (a1 - b'0');
    let raion = (b0 - b'0') * 10 + (b1 - b'0');
    if !(1..=91).contains(&okrug) || raion == 0 {
        return None;
    }
    let q_start = start + 6;
    let q_end = take_up_to_digits(b, q_start, 7);
    if !(6..=7).contains(&(q_end - q_start)) || b.get(q_end) != Some(&b':') {
        return None;
    }
    let p_start = q_end + 1;
    let p_end = take_up_to_digits(b, p_start, 6);
    let parcel = b.get(p_start..p_end)?;
    if parcel.is_empty() || parcel.iter().all(|&c| c == b'0') {
        return None;
    }
    if b.get(p_end)
        .is_some_and(|&c| c.is_ascii_digit() || c == b':')
    {
        return None;
    }
    Some(p_end)
}

fn take_up_to_digits(bytes: &[u8], start: usize, max_len: usize) -> usize {
    let mut end = start;
    while end - start < max_len && bytes.get(end).is_some_and(u8::is_ascii_digit) {
        end += 1;
    }
    end
}

fn next_char_index(text: &str, idx: usize) -> usize {
    text.get(idx..)
        .and_then(|s| s.chars().next())
        .map_or(text.len(), |ch| idx + ch.len_utf8())
}
