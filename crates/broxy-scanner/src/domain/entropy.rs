//! Stack-allocated Shannon entropy detector for unlabeled high-entropy secrets.

use super::lex::{Left, Rules};
use super::patterns::{DetectedSpan, extract_handles_if_present, gaps};
use super::syntax::{Resume, Syntax};
use broxy_vault::RefKind;
use std::ops::Range;

/// Maximum token length inspected by the entropy scanner.
const MAX_ENTROPY_TOKEN_LEN: usize = 256;

/// Scans token components for high-entropy secrets outside the supplied occupied spans.
#[must_use]
pub fn find_high_entropy_spans(
    text: &str,
    min_len: usize,
    threshold_milli: u32,
    excluded: &[(usize, usize)],
) -> Vec<DetectedSpan> {
    let mut syntax = Syntax::default();
    if text.as_bytes().contains(&b':') || text.contains("sha") {
        // This lower-level API has no caller-supplied engine. Reuse an immutable grammar
        // for structural exemptions; compilation failure leaves the entropy scan enabled.
        static RULES: std::sync::LazyLock<Result<Rules, super::error::ScannerError>> =
            std::sync::LazyLock::new(Rules::new);
        if let Ok(rules) = &*RULES {
            syntax = Syntax::read(
                text,
                Left::Boundary,
                rules,
                Resume::Plain,
                &extract_handles_if_present(text),
            );
            syntax.finish();
        }
    }
    collect_entropy_spans(text, min_len, threshold_milli, excluded, &syntax.breaks, |_| {})
}

/// Structural separators split tokens *before* scoring. Protected handles and detected
/// credentials instead subtract occupied bytes from an already identified candidate.
pub(super) fn collect_entropy_spans(
    text: &str,
    min_len: usize,
    threshold_milli: u32,
    excluded: &[(usize, usize)],
    separators: &[(usize, usize)],
    mut padded_overlap: impl FnMut(DetectedSpan),
) -> Vec<DetectedSpan> {
    let mut spans = Vec::new();
    let mut ahead = excluded;
    let candidate = |range: Range<usize>| {
        let token = text.get(range.clone())?;
        if !(min_len..=MAX_ENTROPY_TOKEN_LEN).contains(&token.len())
            || !is_entropy_secret_candidate(token, threshold_milli)
        {
            return None;
        }
        Some(DetectedSpan {
            start: range.start,
            end: range.end,
            context_start: range.start,
            kind: RefKind::Secret,
        })
    };
    let mut score = |range: Range<usize>| {
        if range.len() < min_len {
            return;
        }
        while let Some(((_, end), tail)) = ahead.split_first() {
            if *end > range.start {
                break;
            }
            ahead = tail;
        }
        let Some(&(s, e)) = ahead.first().filter(|&&(s, _)| s < range.end) else {
            spans.extend(candidate(range));
            return;
        };
        if s <= range.start && range.end <= e {
            return;
        }
        if range.len() <= MAX_ENTROPY_TOKEN_LEN
            && is_padded_encoding(&text[range.clone()])
            && let Some(hit) = candidate(range.clone())
        {
            padded_overlap(hit);
        } else {
            for gap in gaps(range, ahead) {
                spans.extend(candidate(gap));
            }
        }
    };
    for window in gaps(0..text.len(), separators) {
        let source = &text[window.clone()];
        for run in super::runs::candidates(source.as_bytes(), min_len, is_token_byte) {
            let at = window.start + run.start;
            let Some(token) = source.as_bytes().get(run) else {
                continue;
            };
            for part in super::lex::assignment_parts(token) {
                let range = at + part.start..at + part.end;
                if range.len() >= min_len {
                    visit_components(&text[range.clone()], range.start, &mut score);
                }
            }
        }
    }
    spans
}

fn visit_components(token: &str, start: usize, mut visit: impl FnMut(Range<usize>)) {
    if !token.contains('/') || is_slash_encoding(token) {
        visit(start..start + token.len());
        return;
    }
    let mut at = start;
    for component in token.split('/') {
        visit(at..at + component.len());
        at += component.len() + 1;
    }
}

// Padding and the 40-symbol AWS Secret Access Key are evidence that '/' is Base64
// data. URL path separators have already been removed by the URL grammar.
fn is_slash_encoding(token: &str) -> bool {
    let Some((first, _)) = token.split_once('/') else {
        return false;
    };
    let alphabet = token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if alphabet
        && token.len() == 40
        && !token.contains('=')
        && token.bytes().any(|b| b.is_ascii_uppercase())
        && token.bytes().any(|b| b.is_ascii_lowercase())
    {
        return true;
    }
    if first.is_empty() || first.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    if is_padded_encoding(token) {
        return true;
    }
    // Unpadded Base64 also has complete quanta. Require encoding evidence in the
    // would-be directory, so an ordinary source tree still gets scanned component by component.
    alphabet
        && token.len().is_multiple_of(4)
        && !token.contains('=')
        && (first.contains('+')
            || first.bytes().filter(u8::is_ascii_uppercase).count() >= 2
                && first.bytes().any(|b| b.is_ascii_lowercase())
                && first.bytes().any(|b| b.is_ascii_digit()))
}
/// Computes Shannon entropy in milli-bits per byte (e.g., `4200` == 4.200 bits/char).
#[must_use]
pub fn shannon_entropy_milli(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut freq = [0u32; 128];
    let mut total = 0u32;
    for &b in bytes {
        if b < 128 {
            let slot = usize::from(b);
            if let Some(count) = freq.get_mut(slot) {
                *count = count.saturating_add(1);
                total = total.saturating_add(1);
            }
        }
    }
    if total == 0 {
        return 0;
    }
    let total_f = f64::from(total);
    let mut entropy = 0.0f64;
    for count in freq {
        if count > 0 {
            let p = f64::from(count) / total_f;
            entropy -= p * p.log2();
        }
    }
    f64_to_milli_u32(entropy)
}

fn is_entropy_secret_candidate(token: &str, threshold_milli: u32) -> bool {
    let bytes = token.as_bytes();
    if bytes.iter().all(u8::is_ascii_hexdigit) {
        // Hex carries at most four bits per symbol. Express its score on the
        // six-bit base64 scale used for general tokens.
        return bytes.len() >= 32 && shannon_entropy_milli(bytes) * 3 >= threshold_milli.saturating_mul(2);
    }
    if is_metadata_slug(token) || is_camel_case_words(token) || is_screaming_snake(token) {
        return false;
    }
    shannon_entropy_milli(bytes) >= threshold_milli
}

fn is_padded_encoding(token: &str) -> bool {
    if !token.ends_with('=') {
        return false;
    }
    let body = token.trim_end_matches('=');
    token.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-'))
}

/// A sequence of words, dates or version components is evidence of metadata.
/// An opaque component or encoding punctuation removes that evidence.
fn is_metadata_slug(token: &str) -> bool {
    let separators = ['/', '-', '_', '.'];
    let filename = token.ends_with("-LICENSE")
        || token.rsplit_once('.').is_some_and(|(_, ext)| {
            (2..=8).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_lowercase())
        });
    let dotted = token.contains('.') && !token.contains(['/', '-', '_']);
    token.contains(separators)
        && token.split(separators).all(|part| {
            if (dotted || filename) && is_camel_case_words(part) {
                return true;
            }
            if part.len() >= 24 {
                return false;
            }
            let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
            if letters.bytes().all(|b| b.is_ascii_lowercase()) {
                return true;
            }
            if filename
                && !letters.is_empty()
                && (letters.bytes().all(|b| b.is_ascii_uppercase()) || is_camel_case_words(part))
            {
                return true;
            }
            // Platform/standard identifiers such as mips64el, s390x and w3c contain
            // one internal digit group, with short lowercase names on either side.
            let Some(digit) = part.find(|c: char| c.is_ascii_digit()) else {
                return false;
            };
            let suffix = part
                .get(digit..)
                .unwrap_or("")
                .trim_start_matches(|c: char| c.is_ascii_digit());
            (1..=6).contains(&digit)
                && part
                    .get(..digit)
                    .is_some_and(|head| head.bytes().all(|b| b.is_ascii_lowercase()))
                && (1..=3).contains(&suffix.len())
                && suffix.bytes().all(|b| b.is_ascii_lowercase())
        })
}

/// Pure ASCII-letter camelCase or PascalCase identifier words (e.g. `reportDetailByPeriod`),
/// rejecting digits, uppercase runs, and dense alternating case used by random tokens.
fn is_camel_case_words(part: &str) -> bool {
    let bytes = part.as_bytes();
    if bytes.len() < 4 || !bytes.iter().all(u8::is_ascii_alphabetic) {
        return false;
    }
    let mut upper_count = 0usize;
    let mut prev_upper = false;
    let mut current_word_len = 0usize;
    let mut min_word_len = usize::MAX;
    for &b in bytes {
        if b.is_ascii_uppercase() {
            if prev_upper {
                return false;
            }
            if current_word_len > 0 {
                min_word_len = min_word_len.min(current_word_len);
            }
            upper_count += 1;
            prev_upper = true;
            current_word_len = 1;
        } else {
            prev_upper = false;
            current_word_len += 1;
        }
    }
    min_word_len = min_word_len.min(current_word_len);
    !prev_upper && upper_count > 0 && min_word_len >= 2 && upper_count * 3 <= bytes.len()
}

fn is_screaming_snake(token: &str) -> bool {
    token.contains('_')
        && token
            .split('_')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_uppercase()))
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'/' | b'=' | b'.')
}

fn f64_to_milli_u32(val: f64) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let scaled = (val * 1000.0).round();
    // Bounded integer search avoids `as` casts (P4); Shannon entropy over ASCII is <= 7.0 bits (7000).
    let mut lo = 0u32;
    let mut hi = 8_000u32;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if f64::from(mid) <= scaled {
            lo = mid;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    lo
}
