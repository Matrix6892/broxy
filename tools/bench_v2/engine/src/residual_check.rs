//! Bit-exact mirrors of `pub(crate)` domain helpers in `broxy-gate2d` needed for faithful
//! model-evidence replay (`regions_offsets`, `project_spans_with_prefer`, `harmless_residual`).
use crate::residual_lexicon::{
    MONTHS, NON_NAME_SUFFIXES, NON_PERSON_ACRONYMS, NON_PERSON_CAPS, SENTENCE_STARTERS,
};
use broxy_gate2d::domain::{
    adjudicate::strictest,
    wire::{Hit, Kind},
};
use broxy_ru_pii::domain::orthography::Normalized;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ops::Range};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpanOffset {
    pub start_byte: u32,
    pub end_byte: u32,
    pub kind: u8,
}

pub fn kind_to_u8(kind: Kind) -> u8 {
    match kind {
        Kind::Person => 1,
        Kind::Address => 2,
        Kind::Patient => 3,
        Kind::Employee => 4,
        Kind::CommercialSecret => 5,
    }
}

pub fn u8_to_kind(code: u8) -> Result<Kind, &'static str> {
    match code {
        1 => Ok(Kind::Person),
        2 => Ok(Kind::Address),
        3 => Ok(Kind::Patient),
        4 => Ok(Kind::Employee),
        5 => Ok(Kind::CommercialSecret),
        _ => Err("invalid kind code"),
    }
}

const LABELS: [Option<Kind>; 6] = [
    None,
    Some(Kind::Person),
    Some(Kind::Address),
    Some(Kind::Patient),
    Some(Kind::Employee),
    Some(Kind::CommercialSecret),
];

/// Exact mirror of `broxy_gate2d::domain::tag::regions`, returning byte offsets + kind tags
/// in the normalized view (never raw substrings, so `/dev/shm` stores zero corpus text).
pub fn regions_offsets(
    text: &str,
    offsets: &[(usize, usize)],
    scores: &[f32],
) -> Result<Vec<SpanOffset>, &'static str> {
    if offsets.len() * 11 != scores.len() || scores.iter().any(|s| !s.is_finite()) {
        return Err("invalid BIO shape");
    }
    let mut spans: Vec<(Kind, usize, usize)> = Vec::new();
    let mut previous = 0;
    for (&(a, b), values) in offsets.iter().zip(scores.as_chunks::<11>().0) {
        let token = text.get(a..b).ok_or("bad byte range")?;
        if token.trim().is_empty() {
            continue;
        }
        let mut start = a + token.len() - token.trim_start().len();
        let end = a + token.trim_end().len();
        let (label, _) = values
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .ok_or("empty prediction")?;
        let prediction = LABELS
            .get(label.div_ceil(2))
            .copied()
            .ok_or("invalid label")?;
        if start < previous {
            let shared = text.get(start..previous).ok_or("bad overlap")?;
            if end < previous || shared.is_ascii() || shared.chars().count() != 1 {
                return Err("token ordering");
            }
            if let Some((prior, _, tail)) = spans.last_mut()
                && *tail == previous
            {
                if let Some(kind) = prediction {
                    *prior = strictest(*prior, kind);
                }
                if end == previous {
                    continue;
                }
                start = previous;
            }
        }
        previous = end;
        let Some(kind) = prediction else {
            continue;
        };
        if label.is_multiple_of(2)
            && let Some((last, head, tail)) = spans.last_mut()
            && *last == kind
            && text.get(*tail..start).is_some_and(|s| s.trim().is_empty())
        {
            if kind != Kind::Person || !trailing_preposition(text, *head, *tail, start, end) {
                *tail = end;
            }
        } else {
            spans.push((kind, start, end));
        }
    }
    let mut out = Vec::with_capacity(spans.len());
    for (kind, start, end) in spans {
        let _ = text.get(start..end).ok_or("span bounds")?;
        out.push(SpanOffset {
            start_byte: u32::try_from(start).map_err(|_| "offset overflow")?,
            end_byte: u32::try_from(end).map_err(|_| "offset overflow")?,
            kind: kind_to_u8(kind),
        });
    }
    Ok(out)
}

fn trailing_preposition(text: &str, head: usize, tail: usize, start: usize, end: usize) -> bool {
    if tail >= start
        || !matches!(
            text.get(start..end),
            Some("до" | "из" | "по" | "от" | "для" | "при" | "после" | "без")
        )
        || !text
            .get(end..)
            .is_some_and(|s| s.starts_with(char::is_whitespace))
    {
        return false;
    }
    let Some(name) = text.get(head..tail) else {
        return false;
    };
    let words: Vec<_> = name.split_whitespace().collect();
    let [_, _, last] = words.as_slice() else {
        return false;
    };
    words.iter().all(|s| s.starts_with(char::is_uppercase))
        && ["ович", "евич", "овна", "евна", "ична"]
            .iter()
            .any(|suffix| last.ends_with(suffix))
}

/// Exact mirror of `broxy_gate2d::domain::window::project_with(..., prefer)` reprojecting
/// cached normalized-view span offsets onto the original UTF-8 source text.
pub fn project_spans_with_prefer(
    source: &str,
    view: &Normalized,
    cached_spans: &[SpanOffset],
) -> Result<Vec<Hit>, &'static str> {
    let mut spans: Vec<(Range<usize>, Kind)> = Vec::new();
    let mut seen: BTreeMap<&str, Kind> = BTreeMap::new();
    for item in cached_spans {
        let a = usize::try_from(item.start_byte).map_err(|_| "offset")?;
        let b = usize::try_from(item.end_byte).map_err(|_| "offset")?;
        let kind = u8_to_kind(item.kind)?;
        let value = view.text().get(a..b).ok_or("cached offset out of bounds")?;
        if value.is_empty() {
            return Err("empty model text");
        }
        if seen.insert(value, kind) == Some(kind) {
            continue;
        }
        let mut cursor = 0;
        let mut found = false;
        while let Some(tail) = view.text().get(cursor..)
            && let Some(i) = tail.find(value)
        {
            found = true;
            let start = cursor + i;
            let original = view
                .original(start..start + value.len())
                .map_err(|_| "armored lock violation in gate2 span")?;
            spans.push((original, kind));
            if spans.len() > 8192 {
                return Err("too many spans");
            }
            cursor = view.text().ceil_char_boundary(start + 1);
        }
        if !found {
            return Err("unmatched model text");
        }
    }
    merge_prefer(source, spans)
}

fn merge_prefer(source: &str, mut spans: Vec<(Range<usize>, Kind)>) -> Result<Vec<Hit>, &'static str> {
    spans.sort_by_key(|(range, _)| range.start);
    let mut merged: Vec<(Range<usize>, Kind)> = Vec::new();
    for (range, kind) in spans {
        if range.is_empty() || source.get(range.clone()).is_none() {
            return Err("bad byte range");
        }
        if let Some((last, class)) = merged.last_mut()
            && range.start < last.end
        {
            *class = strictest(*class, kind);
            last.end = last.end.max(range.end);
        } else {
            merged.push((range, kind));
        }
    }
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut result: Vec<Hit> = Vec::new();
    for (range, kind) in merged {
        let value = source.get(range).ok_or("span range")?;
        if let Some(&index) = seen.get(value) {
            let previous = result.get_mut(index).ok_or("missing span")?;
            previous.kind = strictest(previous.kind, kind);
        } else {
            seen.insert(value, result.len());
            result.push(Hit {
                substring: value.into(),
                kind,
            });
        }
    }
    Ok(result)
}

fn is_non_name_morphology(low: &str) -> bool {
    low.chars().count() >= 5 && NON_NAME_SUFFIXES.iter().any(|s| low.ends_with(s))
}

fn at_sentence_start(text: &str, pos: usize) -> bool {
    let Some(prefix) = text.get(..pos) else {
        return true;
    };
    let trimmed = prefix.trim_end();
    trimmed.is_empty() || trimmed.ends_with(['.', ';', '!', '?', ':', '\n', '«', '"', '('])
}

fn is_benign_cap(text: &str, a: usize, token: &str) -> bool {
    let low = token.to_lowercase().replace('ё', "е");
    if NON_PERSON_CAPS.contains(&low.as_str()) || is_non_name_morphology(&low) {
        return true;
    }
    if at_sentence_start(text, a) && SENTENCE_STARTERS.contains(&low.as_str()) {
        return true;
    }
    let len = token.chars().count();
    if token.chars().all(char::is_uppercase) {
        if (2..=3).contains(&len) {
            return true;
        }
        return NON_PERSON_ACRONYMS.contains(&low.as_str());
    }
    false
}

fn is_calendar_number(text: &str, a: usize, b: usize, token: &str) -> bool {
    if !token.bytes().all(|x| x.is_ascii_digit()) {
        return false;
    }
    let touches_dot_slash = text.get(..a).is_some_and(|p| p.ends_with(['.', '/']))
        || text.get(b..).is_some_and(|s| s.starts_with(['.', '/', '%']));
    if touches_dot_slash {
        return false;
    }
    let next_word = text
        .get(b..)
        .and_then(|s| s.split_whitespace().next())
        .map(|w| w.trim_matches(|c: char| !c.is_alphabetic()).to_lowercase());
    let Ok(val) = token.parse::<u16>() else {
        return false;
    };
    if token.len() == 4 && (1800..=2099).contains(&val) {
        return !text.get(..a).is_some_and(|p| p.ends_with([',', ':']))
            && !text.get(b..).is_some_and(|s| s.starts_with(['%']));
    }
    (1..=31).contains(&val) && next_word.as_deref().is_some_and(|w| MONTHS.contains(&w))
}

/// Exact mirror of `broxy_gate2d::domain::adjudicate::residual::harmless_residual`.
pub fn harmless_residual(text: &str) -> bool {
    if text.contains(['@', '#', '%', '=', ':', '{', '}']) {
        return false;
    }
    let mut start = None;
    for (i, c) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        if c.is_alphanumeric() {
            start.get_or_insert(i);
            continue;
        }
        if let Some(a) = start.take() {
            let Some(token) = text.get(a..i) else {
                return false;
            };
            if token.contains(char::is_numeric) {
                if !is_calendar_number(text, a, i, token) {
                    return false;
                }
            } else if token.starts_with(char::is_uppercase) && !is_benign_cap(text, a, token) {
                return false;
            }
        }
    }
    true
}
