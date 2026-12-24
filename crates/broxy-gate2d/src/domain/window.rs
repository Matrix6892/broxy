//! Sliding inference uses global offsets from a single untruncated encoding.
use super::wire::{Hit, Kind};
use broxy_ru_pii::domain::orthography::Normalized;
use std::ops::Range;

pub fn chunks(
    total: usize,
    capacity: usize,
    overlap: usize,
) -> Result<Vec<Range<usize>>, &'static str> {
    let width = capacity.checked_sub(2).ok_or("special tokens")?;
    if total < 2 || overlap >= width {
        return Err("window geometry");
    }
    let mut left = 1usize;
    let mut result = Vec::new();
    loop {
        let end = left.saturating_add(width).min(total - 1);
        result.push(left..end);
        if end == total - 1 {
            break;
        }
        left = end - overlap;
    }
    Ok(result)
}

pub fn project(source: &str, view: &Normalized, hits: Vec<Hit>) -> Result<Vec<Hit>, &'static str> {
    project_with(source, view, hits, Kind::combine)
}
pub(crate) type Resolve = fn(Kind, Kind) -> Result<Kind, &'static str>;
pub(crate) fn prefer(a: Kind, b: Kind) -> Result<Kind, &'static str> {
    Ok(super::adjudicate::strictest(a, b))
}
pub(crate) fn project_with(
    source: &str,
    view: &Normalized,
    hits: Vec<Hit>,
    resolve: Resolve,
) -> Result<Vec<Hit>, &'static str> {
    let mut spans = Vec::new();
    let mut seen = std::collections::BTreeMap::new();
    for hit in hits {
        let value = hit.substring.as_str();
        if value.is_empty() {
            return Err("empty model text");
        }
        if seen.insert(hit.substring.to_owned(), hit.kind) == Some(hit.kind) {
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
            spans.push((original, hit.kind));
            if spans.len() > 8192 {
                return Err("too many spans");
            }
            cursor = view.text().ceil_char_boundary(start + 1);
        }
        if !found {
            return Err("unmatched model text");
        }
    }
    merge_with(source, spans, resolve)
}
pub fn merge(source: &str, spans: Vec<(Range<usize>, Kind)>) -> Result<Vec<Hit>, &'static str> {
    merge_with(source, spans, Kind::combine)
}
pub(crate) fn merge_with(
    source: &str,
    spans: Vec<(Range<usize>, Kind)>,
    resolve: Resolve,
) -> Result<Vec<Hit>, &'static str> {
    let mut spans = spans;
    spans.sort_by_key(|(range, _)| range.start);
    let mut merged: Vec<(Range<usize>, Kind)> = Vec::new();
    for (range, kind) in spans {
        if range.is_empty() || source.get(range.clone()).is_none() {
            return Err("bad byte range");
        }
        if let Some((last, class)) = merged.last_mut()
            && range.start < last.end
        {
            *class = resolve(*class, kind)?;
            last.end = last.end.max(range.end);
        } else {
            merged.push((range, kind));
        }
    }
    let mut seen = std::collections::BTreeMap::new();
    let mut result: Vec<Hit> = Vec::new();
    for (range, kind) in merged {
        let value = source.get(range).ok_or("span range")?;
        if let Some(&index) = seen.get(value) {
            let previous: &mut Hit = result.get_mut(index).ok_or("missing span")?;
            previous.kind = resolve(previous.kind, kind)?;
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
