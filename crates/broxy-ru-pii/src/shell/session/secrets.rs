//! Contextual credentials. Only source byte offsets leave this scanner.
use crate::domain::{
    fields::normalize_field_key,
    homoglyph::{is_invisible, strip_invisibles},
};
use broxy_vault::iter_handles;
use std::collections::HashSet;
use std::ops::Range;
use zeroize::{Zeroize, Zeroizing};

mod nearby;

enum Label {
    Verification,
    CardDigits4To6,
    Credential,
    Authentication,
}

/// Ordered, non-overlapping byte ranges for irreversible Gate 1 masking.
#[must_use]
pub fn ranges(text: &str) -> Vec<Range<usize>> {
    if !text.chars().any(is_invisible) {
        return scan(text);
    }
    let mut view = strip_invisibles(text);
    let mut hits = Vec::new();
    for r in scan(&view.text) {
        if let Some((start, end)) = view.map_span(r.start, r.end) {
            hits.push(start..end);
        }
    }
    view.text.zeroize();
    hits
}

fn scan(text: &str) -> Vec<Range<usize>> {
    let mut hits = Vec::new();
    let mut repeats = HashSet::new();
    for (span, value) in words(text) {
        let Some(prefix) = text.get(..span.start) else {
            continue;
        };
        let Some(kind) = context(prefix).or_else(|| nearby::label(prefix, value)) else {
            continue;
        };
        if !accepts(kind, value) || text.get(span.end..).is_some_and(|s| s.starts_with('(')) {
            continue;
        }
        if value.len() >= 8 {
            repeats.insert(value);
        } else {
            hits.push(span);
        }
    }
    // Close exact token repeats in either direction. Never extend a short
    // payment code to coincidentally equal years, ports or article numbers.
    if !repeats.is_empty() {
        for (span, value) in words(text) {
            if repeats.contains(value) {
                hits.push(span);
            }
        }
        hits.sort_unstable_by_key(|r| r.start);
    }
    hits
}

fn label(raw: &str) -> Option<Label> {
    if raw.len() > 96 {
        return None;
    }
    let name = Zeroizing::new(normalize_field_key(raw));
    match name.as_str() {
        "cvv"
        | "cvc"
        | "cvv2"
        | "cvc2"
        | "cvvcvc"
        | "cvccvv"
        | "cvv2cvc2"
        | "cvc2cvv2"
        | "кодcvv"
        | "кодcvc"
        | "cvcкодкарты"
        | "cvvкодкарты"
        | "картойкодбезопасности"
        | "оплатыкодбезопасности"
        | "картакодбезопасности"
        | "cvvкод"
        | "cvcкод"
        | "cvvкарты"
        | "cvcкарты"
        | "cvv2карты"
        | "cvc2карты"
        | "кодбезопасностикарты"
        | "кодпроверкикарты"
        | "коднаоборотекарты"
        | "кодсобратнойстороныкарты"
        | "cardsecuritycode"
        | "cardcvv"
        | "cardcvc" => Some(Label::Verification),
        "pin"
        | "pincode"
        | "пин"
        | "пинкод"
        | "pinкод"
        | "pinкарты"
        | "cardpin"
        | "пинкарты"
        | "пинкодкарты"
        | "pinкодкарты" => Some(Label::CardDigits4To6),
        "token"
        | "accesstoken"
        | "refreshtoken"
        | "authtoken"
        | "apitoken"
        | "bearertoken"
        | "bottoken"
        | "apikey"
        | "xapikey"
        | "bearer"
        | "secret"
        | "secretkey"
        | "clientsecret"
        | "apisecret"
        | "ключ"
        | "ключapi"
        | "apiключ"
        | "секрет"
        | "секретныйключ"
        | "ключдоступа"
        | "токен"
        | "токендоступа"
        | "токенавторизации"
        | "токенapi"
        | "apiтокен"
        | "токенсессии"
        | "токенинтеграции"
        | "ключинтеграции"
        | "коддоступа"
        | "кодавторизации"
        | "кодподтверждения"
        | "кодактивации"
        | "кодинтеграции"
        | "кодверификации"
        | "секретныйкод" => Some(Label::Credential),
        "authorization" | "авторизация" | "auth" | "key" | "авторизации" => {
            Some(Label::Authentication)
        }
        _ => None,
    }
}

fn accepts(kind: Label, value: &str) -> bool {
    let digits = value.bytes().all(|b| b.is_ascii_digit());
    match kind {
        Label::Verification => digits && (3..=4).contains(&value.len()),
        Label::CardDigits4To6 => digits && is_four_to_six(value.len()),
        Label::Authentication => !uuid(value) && high_entropy(value),
        Label::Credential => {
            let variable = value.strip_prefix('$').is_some_and(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
            });
            let lookup = ["process.env.", "config.", "os.environ.", "std.env."]
                .iter()
                .any(|prefix| value.starts_with(prefix));
            if variable || lookup || value.len() < 8 || uuid(value) || value.starts_with("//") {
                return false;
            }
            // A strong label outranks low entropy, even for repeated and hex keys.
            value.len() >= 12
                || value.bytes().any(|b| !b.is_ascii_alphabetic())
                || value
                    .as_bytes()
                    .windows(2)
                    .all(|pair| pair.first() == pair.last())
        }
    }
}

fn high_entropy(value: &str) -> bool {
    // A generic authorization label also occurs in documentation and code.
    if value.len() < 16 || value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let mut counts = [0_u32; 128];
    let mut total = 0_u32;
    for byte in value.bytes().take(256) {
        let Some(count) = counts.get_mut(usize::from(byte)) else {
            return false;
        };
        *count += 1;
        total += 1;
    }
    let mut bits = 0.0;
    for count in counts.into_iter().filter(|n| *n > 0) {
        let p = f64::from(count) / f64::from(total);
        bits -= p * p.log2();
    }
    bits >= 3.5 && value.bytes().any(|b| b.is_ascii_digit())
}

fn context(prefix: &str) -> Option<Label> {
    let window = prefix.get(prefix.ceil_char_boundary(prefix.len().saturating_sub(128))..)?;
    let trim = |c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '«' | '»' | '\x60' | '—' | '–' | '№')
    };
    let head = window.trim_end_matches(trim);
    let before = match head.strip_suffix(['=', ':']) {
        Some(s) => s.trim_end_matches(trim),
        None => head,
    };
    if before.len() == window.len() || before.ends_with(['=', ':', '.']) {
        return None;
    }
    let before = before.rsplit([',', ';', '{', '(', '[']).next()?;
    let mut start = before.len();
    let mut found = None;
    for word in before.split_whitespace().rev().take(5) {
        let clean = word.trim_start_matches(['[', '(', '{', '\'', '"', '«', '\x60']);
        start = before
            .get(..start)?
            .trim_end()
            .len()
            .checked_sub(clean.len())?;
        let phrase = before.get(start..)?;
        if let Some(kind) = label(phrase) {
            found = Some(kind);
        }
        if clean.len() != word.len() {
            break;
        }
    }
    found
}

fn candidate(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '_' | '-' | '.' | '+' | '/' | '~' | '%' | '!' | '@' | '$' | '*' | '^' | '#'
        )
}

fn is_four_to_six(len: usize) -> bool {
    (4..=6).contains(&len)
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

pub(super) fn field(key: &str, value: &str) -> bool {
    let raw = value.trim();
    label(key).is_some_and(|kind| opaque(raw) && accepts(kind, raw))
}

fn words(text: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    let mut cursor = 0;
    let separators = text
        .match_indices(|c| !candidate(c))
        .map(|(i, c)| (i, c.len()));
    let mut locks = iter_handles(text).peekable();
    separators
        .chain(std::iter::once((text.len(), 0)))
        .filter_map(move |(end, skip)| {
            if end < cursor {
                return None;
            }
            let start = cursor;
            cursor = end + skip;
            if let Some(raw) = quoted(text, start) {
                let last = start + raw.len();
                cursor = last + 1;
                return Some((start..last, raw));
            }
            if end - start < 3 {
                return None;
            }
            while locks.peek().is_some_and(|h| h.end <= start) {
                locks.next();
            }
            if locks.peek().is_some_and(|h| h.start < end) {
                return None;
            }
            let body = text.get(start..end)?.trim_end_matches('.');
            let bare = body.trim_end_matches('!');
            let body = if bare.bytes().all(|b| b.is_ascii_digit()) {
                bare
            } else {
                body
            };
            let mut last = start + body.len();
            // Keep Base64 padding, without absorbing the next assignment.
            if last == end {
                last += text
                    .get(end..)?
                    .bytes()
                    .take(2)
                    .take_while(|b| *b == b'=')
                    .count();
            }
            let value = text.get(start..last)?;
            (value.len() >= 3).then_some((start..last, value))
        })
}

pub(super) fn has_label(key: &str) -> bool {
    label(key).is_some()
}

fn opaque(value: &str) -> bool {
    !value.contains("://")
        && !value.contains(['{', '}', '"', '\'', '\\'])
        && value.bytes().all(|b| b.is_ascii_graphic())
}

fn quoted(text: &str, start: usize) -> Option<&str> {
    let prefix = text.get(..start)?;
    let quote = prefix.chars().next_back()?;
    if !matches!(quote, '"' | '\'')
        || !matches!(
            context(prefix),
            Some(Label::Credential | Label::Authentication)
        )
    {
        return None;
    }
    let (raw, _) = text.get(start..)?.split_once(quote)?;
    (opaque(raw) && raw.len() >= 8).then_some(raw)
}
