//! Single-source deterministic Russian identity-document detection for Gate 2 standalone
//! adjudication, residual verification, and multi-clause span completion.
//!
//! Delegates to `broxy_ru_pii::scan_ru_pii` after stripping zero-width/invisible characters,
//! normalizing Unicode digit/space/hyphen variants with exact UTF-8 byte-offset preservation,
//! and collapsing isolated spaced-out single-letter labels (`С Н И Л С`, `П а с п о р т`),
//! covering numeric, formatted, confusable, Unicode-digit, and spoken Russian document IDs.

use super::super::wire::{Hit, Kind};
use broxy_proxy::domain::gate2_proto::armored_ranges;
use broxy_ru_pii::{
    CharSpan, NormalizedText, RuEntityKind, is_invisible, normalize_space, scan_ru_pii,
};
use std::ops::Range;

const MAX_DOC_HITS: usize = 64;
const MIN_SPACED_LETTERS: usize = 4;

fn is_identity_doc_kind(kind: RuEntityKind) -> Option<Kind> {
    match kind {
        RuEntityKind::OmsPolicy => Some(Kind::Patient),
        RuEntityKind::PassportRf | RuEntityKind::Snils | RuEntityKind::IdentityDocument => {
            Some(Kind::Person)
        }
        RuEntityKind::InnPerson | RuEntityKind::InnOrg | RuEntityKind::Ogrn
        | RuEntityKind::Ogrnip | RuEntityKind::Kpp | RuEntityKind::Bik
        | RuEntityKind::BankAccountSettlement | RuEntityKind::BankAccountCorrespondent
        | RuEntityKind::BankCardMir | RuEntityKind::BankCardVisa
        | RuEntityKind::BankCardMastercard | RuEntityKind::PassportDeptCode
        | RuEntityKind::PhoneRf | RuEntityKind::CadastralNumber | RuEntityKind::PersonName
        | RuEntityKind::EmployeeName | RuEntityKind::PatientName | RuEntityKind::OrgOoo
        | RuEntityKind::OrgAo | RuEntityKind::OrgIp | RuEntityKind::OrgOther
        | RuEntityKind::AddressRf | RuEntityKind::BirthDate | RuEntityKind::NetworkAddress => None,
    }
}

fn digit_from_offset(ch: char, base: u32, start_digit: u32) -> Option<char> {
    let offset = u32::from(ch).checked_sub(base)?;
    char::from_u32(u32::from(b'0') + start_digit + offset)
}

/// Maps single-digit Unicode variants (fullwidth, circled, dingbat/negative-circled,
/// superscript/subscript, and mathematical alphanumeric digits) to ASCII `'0'..='9'`.
fn normalize_unicode_digit(ch: char) -> Option<char> {
    match ch {
        '\u{FF10}'..='\u{FF19}' => digit_from_offset(ch, 0xFF10, 0),
        '\u{24EA}' | '\u{24FF}' | '\u{1F100}' | '\u{1F10B}' | '\u{1F10C}' => Some('0'),
        '\u{2460}'..='\u{2468}' => digit_from_offset(ch, 0x2460, 1),
        '\u{2776}'..='\u{277E}' => digit_from_offset(ch, 0x2776, 1),
        '\u{2780}'..='\u{2788}' => digit_from_offset(ch, 0x2780, 1),
        '\u{278A}'..='\u{2792}' => digit_from_offset(ch, 0x278A, 1),
        '\u{2070}' => Some('0'),
        '\u{00B9}' => Some('1'),
        '\u{00B2}' => Some('2'),
        '\u{00B3}' => Some('3'),
        '\u{2074}'..='\u{2079}' => digit_from_offset(ch, 0x2074, 4),
        '\u{2080}'..='\u{2089}' => digit_from_offset(ch, 0x2080, 0),
        '\u{1D7CE}'..='\u{1D7FF}' => char::from_u32(u32::from(b'0') + (u32::from(ch) - 0x1D7CE) % 10),
        _ => None,
    }
}

fn normalize_doc_char(ch: char) -> char {
    if let Some(d) = normalize_unicode_digit(ch) {
        return d;
    }
    match normalize_space(ch) {
        '\u{3000}' => ' ',
        '\u{FF0D}' | '\u{2010}' | '\u{2011}' | '\u{2212}' => '-',
        other => other,
    }
}

fn needs_doc_normalization(text: &str) -> bool {
    text.chars()
        .any(|ch| is_invisible(ch) || normalize_doc_char(ch) != ch)
}

/// Strips zero-width/invisible chars and normalizes Unicode digits, exotic spaces, and
/// Unicode hyphens to ASCII while preserving exact original UTF-8 byte-offset spans.
fn normalize_doc_view(orig: &str) -> NormalizedText {
    let mut text = String::with_capacity(orig.len());
    let mut spans = Vec::with_capacity(orig.chars().count());
    let mut stripped_invisibles = 0usize;
    for (orig_start, ch) in orig.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        if is_invisible(ch) {
            stripped_invisibles += 1;
            continue;
        }
        let mapped = normalize_doc_char(ch);
        let norm_start = text.len();
        text.push(mapped);
        spans.push(CharSpan {
            norm_start,
            norm_end: text.len(),
            orig_start,
            orig_end,
        });
    }
    NormalizedText {
        text,
        spans,
        obfuscated_chars: 0,
        stripped_invisibles,
    }
}

/// Maximum digit contribution of a folded Russian numeral word recognized by
/// `broxy_ru_pii`'s `spoken` detector (`1` units, `2` teens/tens, `3` hundreds/thousands).
fn spoken_word_digits(folded: &str) -> usize {
    match folded {
        "ноль" | "нуль" | "один" | "одна" | "одно" | "единица" | "два" | "две" | "двойка"
        | "три" | "тройка" | "четыре" | "четверка" | "пять" | "пятерка" | "шесть" | "шестерка"
        | "семь" | "семерка" | "восемь" | "восьмерка" | "девять" | "девятка" => 1,
        "десять" | "одиннадцать" | "двенадцать" | "тринадцать" | "четырнадцать" | "пятнадцать"
        | "шестнадцать" | "семнадцать" | "восемнадцать" | "девятнадцать" | "двадцать"
        | "тридцать" | "сорок" | "пятьдесят" | "шестьдесят" | "семьдесят" | "восемьдесят"
        | "девяносто" => 2,
        "сто" | "двести" | "триста" | "четыреста" | "пятьсот" | "шестьсот" | "семьсот"
        | "восемьсот" | "девятьсот" | "тысяча" | "тысячи" | "тысяч" => 3,
        _ => 0,
    }
}

/// Lossless O(N) precondition: every RF identity document emitted by `broxy_ru_pii::scan_ru_pii`
/// has either `>= 4` digits (numeric/formatted/anchored/confusable/Unicode-digit) or `>= 3`
/// spoken Russian numeral digits (`spoken.rs` minimum is 3 for PIN/CVV/CVC and 6 for docs).
fn has_doc_candidate(text: &str) -> bool {
    let (mut digits, mut spoken_budget) = (0usize, 0usize);
    let mut word_start: Option<usize> = None;
    let mut buf = String::new();
    for (idx, ch) in text.char_indices().chain(std::iter::once((text.len(), ' '))) {
        if ch.is_ascii_digit() || normalize_unicode_digit(ch).is_some() {
            digits += 1;
            if digits >= 4 {
                return true;
            }
        }
        if ch.is_alphabetic() {
            word_start.get_or_insert(idx);
            continue;
        }
        if let Some(a) = word_start.take()
            && let Some(slice) = text.get(a..idx)
            && (6..=24).contains(&slice.len())
            && !slice.is_ascii()
        {
            buf.clear();
            for lower in slice.chars().flat_map(char::to_lowercase) {
                buf.push(if lower == 'ё' { 'е' } else { lower });
            }
            spoken_budget += spoken_word_digits(&buf);
            if spoken_budget >= 3 {
                return true;
            }
        }
    }
    false
}

fn push_mapped_hits(
    text: &str,
    locked: &[Range<usize>],
    scan_text: &str,
    map_range: impl Fn(usize, usize) -> Option<(usize, usize)>,
    out: &mut Vec<Hit>,
) {
    for span in scan_ru_pii(scan_text) {
        if out.len() >= MAX_DOC_HITS {
            break;
        }
        let Some(kind) = is_identity_doc_kind(span.kind) else {
            continue;
        };
        let Some((orig_start, orig_end)) = map_range(span.start, span.end) else {
            continue;
        };
        if orig_start >= orig_end
            || locked.iter().any(|r| r.start < orig_end && orig_start < r.end)
        {
            continue;
        }
        let Some(sub) = text.get(orig_start..orig_end) else {
            continue;
        };
        if sub.is_empty() {
            continue;
        }
        if let Some(existing) = out.iter_mut().find(|h| h.substring == sub) {
            existing.kind = super::strictest(existing.kind, kind);
        } else {
            out.push(Hit { substring: sub.to_owned(), kind });
        }
    }
}

/// Returns `true` when `s` contains at least `MIN_SPACED_LETTERS` consecutive single-letter
/// alphabetic tokens separated by single ASCII spaces (e.g. `С Н И Л С`, `П а с п о р т`).
fn has_spaced_letter_run(s: &str) -> bool {
    let mut run = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if !ch.is_alphabetic() {
            run = 0;
            continue;
        }
        if chars.peek().is_some_and(|c| c.is_alphabetic()) {
            run = 0;
            while chars.peek().is_some_and(|c| c.is_alphabetic()) {
                chars.next();
            }
            continue;
        }
        run += 1;
        if run >= MIN_SPACED_LETTERS {
            return true;
        }
        if chars.peek() == Some(&' ') {
            chars.next();
        } else {
            run = 0;
        }
    }
    false
}

/// Collapses runs of `>= MIN_SPACED_LETTERS` single-letter alphabetic tokens separated by
/// single ASCII spaces (`С Н И Л С` -> `СНИЛС`) while preserving exact byte-offset mapping.
fn collapse_spaced_letters(input: &str) -> NormalizedText {
    let mut tokens: Vec<(usize, usize, bool)> = Vec::new();
    let mut i = 0usize;
    while let Some(rest) = input.get(i..) {
        let Some(ch) = rest.chars().next() else { break };
        if ch.is_alphabetic() {
            let len: usize = rest.chars().take_while(|c| c.is_alphabetic()).map(char::len_utf8).sum();
            let single = input.get(i..i + len).is_some_and(|w| w.chars().count() == 1);
            tokens.push((i, i + len, single));
            i += len;
        } else {
            i += ch.len_utf8();
        }
    }
    let mut skip_spaces: Vec<usize> = Vec::new();
    let mut idx = 0usize;
    while let Some(&(_, end, single)) = tokens.get(idx) {
        if !single {
            idx += 1;
            continue;
        }
        let (mut run_end, mut prev_end) = (idx, end);
        while let Some(&(next_start, next_end, next_single)) = tokens.get(run_end + 1) {
            if next_single && next_start == prev_end + 1 && input.as_bytes().get(prev_end) == Some(&b' ') {
                run_end += 1;
                prev_end = next_end;
            } else {
                break;
            }
        }
        if run_end + 1 - idx >= MIN_SPACED_LETTERS {
            for slot in idx..run_end {
                if let Some(&(_, tok_end, _)) = tokens.get(slot) {
                    skip_spaces.push(tok_end);
                }
            }
        }
        idx = run_end + 1;
    }
    let mut text = String::with_capacity(input.len());
    let mut spans = Vec::with_capacity(input.chars().count());
    let mut skip_cursor = 0usize;
    for (orig_start, ch) in input.char_indices() {
        if skip_spaces.get(skip_cursor).copied() == Some(orig_start) {
            skip_cursor += 1;
            continue;
        }
        let norm_start = text.len();
        text.push(ch);
        spans.push(CharSpan {
            norm_start,
            norm_end: text.len(),
            orig_start,
            orig_end: orig_start + ch.len_utf8(),
        });
    }
    NormalizedText {
        text,
        spans,
        obfuscated_chars: 0,
        stripped_invisibles: skip_spaces.len(),
    }
}

fn scan_view_and_collapsed(
    orig: &str,
    locked: &[Range<usize>],
    view: &str,
    map_range: impl Fn(usize, usize) -> Option<(usize, usize)>,
    out: &mut Vec<Hit>,
) {
    if has_doc_candidate(view) {
        push_mapped_hits(orig, locked, view, &map_range, out);
    }
    if has_spaced_letter_run(view) {
        let collapsed = collapse_spaced_letters(view);
        if has_doc_candidate(&collapsed.text) {
            push_mapped_hits(
                orig,
                locked,
                &collapsed.text,
                |a, b| {
                    let (sa, sb) = collapsed.map_span(a, b)?;
                    map_range(sa, sb)
                },
                out,
            );
        }
    }
}

/// Returns deterministic verified RF identity-document spans (`PassportRf`, `Snils`,
/// `OmsPolicy`, `IdentityDocument`) mapped back to original UTF-8 substrings of `text`,
/// skipping existing armored lock ranges.
pub(crate) fn ru_identity_document_hits(text: &str) -> Vec<Hit> {
    let needs_norm = needs_doc_normalization(text);
    let spaced_raw = !needs_norm && has_spaced_letter_run(text);
    if !needs_norm && !spaced_raw && !has_doc_candidate(text) {
        return Vec::new();
    }
    let locked = if text.contains(['@', '{', '<']) {
        armored_ranges(text)
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    if needs_norm {
        let norm = normalize_doc_view(text);
        scan_view_and_collapsed(text, &locked, &norm.text, |a, b| norm.map_span(a, b), &mut out);
    } else {
        scan_view_and_collapsed(text, &locked, text, |a, b| Some((a, b)), &mut out);
    }
    out
}

/// Returns `true` when `text` contains at least one unmasked verified Russian identity document.
pub(crate) fn has_ru_identity_document(text: &str) -> bool {
    !ru_identity_document_hits(text).is_empty()
}
