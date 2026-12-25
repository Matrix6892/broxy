//! Build the view for a second opinion from original UTF-8 ranges. Never
//! send a neutral placeholder back across the protocol as a predicted span.
use super::{
    defense::{breaks, expand},
    window::{Resolve, merge_with, prefer},
    wire::{Hit, Kind},
};
use broxy_proxy::domain::gate2_proto::armored_ranges;
use std::ops::Range;

type Piece = (Range<usize>, Kind);
#[derive(Default, Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Markers {
    #[default]
    Words,
    Codes,
    #[serde(skip)]
    Blank,
}
fn marker(kind: Kind, markers: Markers) -> &'static str {
    if matches!(markers, Markers::Blank) {
        return " ";
    }
    if matches!(markers, Markers::Codes) {
        return match kind {
            Kind::Person => "[P]",
            Kind::Employee => "[E]",
            Kind::Patient => "[M]",
            Kind::Address => "[A]",
            Kind::CommercialSecret => "[C]",
        };
    }
    match kind {
        Kind::Person => "[ЛИЦО]",
        Kind::Employee => "[СОТРУДНИК]",
        Kind::Patient => "[ПАЦИЕНТ]",
        Kind::Address => "[АДРЕС]",
        Kind::CommercialSecret => "[УСЛОВИЕ]",
    }
}
fn exact(text: &str, hits: Vec<Hit>, rule: Option<Resolve>) -> Result<Vec<Piece>, &'static str> {
    let resolve = rule.unwrap_or(|_, _| Err("ambiguous overlap"));
    let locks = armored_ranges(text);
    let mut parts = Vec::new();
    for hit in hits {
        if hit.substring.is_empty() || !text.contains(&hit.substring) {
            return Err("empty prediction");
        }
        for (a, s) in text.match_indices(&hit.substring) {
            let b = a + s.len();
            if parts.len() >= 8192 || locks.iter().any(|r| r.start < b && a < r.end) {
                return Err("unverifiable region");
            }
            parts.push((a..b, hit.kind));
        }
    }
    parts.sort_by_key(|(r, _)| r.start);
    let mut merged: Vec<Piece> = Vec::new();
    for (r, k) in parts {
        if let Some((last, class)) = merged.last_mut()
            && (last.end > r.start
                || (rule.is_some()
                    && *class == k
                    && text.get(last.end..r.start).is_some_and(|s| {
                        s.len() <= 4 && s.chars().all(|c| matches!(c, ' ' | '\u{a0}' | '\t'))
                    })))
        {
            *class = resolve(*class, k)?;
            last.end = last.end.max(r.end);
        } else {
            merged.push((r, k));
        }
    }
    Ok(merged)
}
fn residual(
    text: &str,
    clause: &Range<usize>,
    parts: &[Piece],
    markers: Markers,
) -> Result<String, &'static str> {
    let mut left = clause.start;
    let mut output = String::new();
    for (r, kind) in parts {
        output.push_str(text.get(left..r.start).ok_or("bad mask head")?);
        output.push_str(marker(*kind, markers));
        left = r.end;
    }
    output.push_str(text.get(left..clause.end).ok_or("bad mask tail")?);
    Ok(output)
}
pub(super) fn widen(
    text: &str,
    clause: Range<usize>,
    kind: Kind,
    result: &mut Vec<Piece>,
) -> Result<(), &'static str> {
    let mut left = clause.start;
    let mut add = |r: Range<usize>| -> Result<(), &'static str> {
        let raw = text.get(r.clone()).ok_or("split lock")?;
        if !raw.trim().is_empty() {
            result.push((
                r.end - raw.trim_start().len()..r.start + raw.trim_end().len(),
                kind,
            ));
        }
        Ok(())
    };
    for r in armored_ranges(text) {
        if r.start >= clause.end || r.end <= clause.start {
            continue;
        }
        if r.start < clause.start || r.end > clause.end {
            return Err("partial lock");
        }
        // The proxy orders locks by start. A semantic token may contain a reference.
        if left < r.start {
            add(left..r.start)?;
        }
        left = left.max(r.end);
    }
    add(left..clause.end)
}
pub fn apply(
    text: &str,
    hits: Vec<Hit>,
    is_clear: impl FnMut(&str) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    with_markers(text, hits, Markers::Words, is_clear)
}
pub fn with_markers(
    text: &str,
    hits: Vec<Hit>,
    markers: Markers,
    mut is_clear: impl FnMut(&str) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    review(text, hits, markers, breaks(text), None, |view, _| {
        is_clear(view)
    })
}
pub fn structured(
    text: &str,
    hits: Vec<Hit>,
    markers: Markers,
    mut is_clear: impl FnMut(&str) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    structured_local(text, hits, markers, |view, _| is_clear(view))
}
/// A name in one clause cannot relax the check on the rest of the document.
pub fn structured_local(
    text: &str,
    mut hits: Vec<Hit>,
    markers: Markers,
    is_clear: impl FnMut(&str, bool) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    for doc_hit in super::adjudicate::ru_identity_document_hits(text) {
        if !hits.iter().any(|h| h.substring == doc_hit.substring) {
            hits.push(doc_hit);
        }
    }
    review(
        text,
        hits,
        markers,
        super::adjudicate::boundaries(text),
        Some(prefer),
        is_clear,
    )
}
fn review(
    text: &str,
    hits: Vec<Hit>,
    markers: Markers,
    points: Vec<usize>,
    rule: Option<Resolve>,
    mut is_clear: impl FnMut(&str, bool) -> bool,
) -> Result<(Vec<Hit>, usize), &'static str> {
    let resolve = rule.unwrap_or(Kind::combine);
    let parts = exact(text, hits, rule)?;

    let mut i = 0;
    let mut result = Vec::new();
    let mut promoted = 0;
    while let Some((r, kind)) = parts.get(i) {
        let mut clause = expand(text, r.clone(), &points)?;
        if rule.is_some() {
            for (other, _) in parts.iter().skip(i + 1) {
                if other.start >= clause.end {
                    break;
                }
                if other.end > clause.end {
                    clause.end = expand(text, other.clone(), &points)?.end;
                }
            }
        }
        let j = parts.partition_point(|(p, _)| p.start < clause.end);
        let group = parts.get(i..j).ok_or("crossed clauses")?;
        if group.is_empty() || group.iter().any(|(p, _)| p.end > clause.end) {
            return Err("split span");
        }
        let view = residual(text, &clause, group, markers)?;
        let named = group.iter().any(|(r, k)| {
            *k == Kind::Person
                && text.get(r.clone()).is_some_and(|s| {
                    s.starts_with(char::is_uppercase)
                        && s.chars().nth(1).is_some()
                        && !s.contains(char::is_numeric)
                })
        });
        if is_clear(&view, named) {
            result.extend_from_slice(group);
        } else {
            let class = group
                .iter()
                .try_fold(*kind, |k, (_, other)| resolve(k, *other))?;
            widen(text, clause, class, &mut result)?;
            promoted += 1;
        }
        i = j;
    }
    Ok((merge_with(text, result, resolve)?, promoted))
}
