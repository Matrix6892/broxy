//! Bit-exact mirrors of `pub(crate)` domain helpers in `broxy-gate2d` needed for faithful
//! model-evidence replay (`regions_offsets`, `project_spans_with_prefer`), plus unified
//! 152-FZ E4 projection and panic-free numeric formatting helpers.
//!
//! `harmless_residual` is NOT duplicated here — replay calls `broxy_gate2d::harmless_residual`
//! directly as the single source of truth.
use broxy_gate2d::domain::{
    adjudicate::strictest,
    wire::{Hit, Kind},
};
use broxy_ru_pii::domain::orthography::Normalized;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ops::Range};

/// Entity tags excluded from 152-FZ personal-data projection (bare geographic/URL tokens).
pub const BARE_E4_TYPES: &[&str] = &["CITY", "COUNTRY", "REGION", "DISTRICT", "URL"];

/// Returns `true` when `entity_type` belongs to the 152-FZ projected metric.
#[must_use]
pub fn is_152fz_entity_type(entity_type: &str) -> bool {
    !BARE_E4_TYPES.contains(&entity_type)
}

/// Projects a single document's span-level `entity_types`, `missing_indices`, and `broken_lock`
/// flag onto 152-FZ.
///
/// Returns `(is_152fz_sensitive, has_152fz_leak)`.
/// Fail-closed parity contract (identical across Rust and Python):
/// - On sensitive documents (`!entity_types.is_empty()`), `broken_lock == true` ALWAYS counts
///   as a 152-FZ leak regardless of `missing_indices`.
/// - On clean documents (`entity_types.is_empty()`), `broken_lock` is tracked via `broken_locks`
///   and clean failure counters rather than E4 sensitive leak counts (`(false, false)`).
/// - Any out-of-bounds missing index (`idx >= entity_types.len()`) is treated as an unmapped
///   protected span (`has_152fz_leak = true`).
#[must_use]
pub fn project_152fz_doc(
    entity_types: &[String],
    missing_indices: &[usize],
    broken_lock: bool,
) -> (bool, bool) {
    let is_sensitive = entity_types.iter().any(|t| is_152fz_entity_type(t));
    let has_missing_leak = missing_indices
        .iter()
        .any(|&idx| entity_types.get(idx).is_none_or(|t| is_152fz_entity_type(t)));
    let broken_lock_leak = broken_lock && !entity_types.is_empty();
    (is_sensitive, broken_lock_leak || has_missing_leak)
}

/// Computes `(scale * num / den)` rounded to `decimals` (e.g. `100.0` for 2 decimal places)
/// without `as` casts.
pub fn ratio_rounded(
    num: usize,
    den: usize,
    scale: f64,
    decimals: f64,
) -> std::result::Result<f64, &'static str> {
    if den == 0 {
        return Ok(0.0);
    }
    let n = f64::from(u32::try_from(num).map_err(|_| "ratio numerator overflow")?);
    let d = f64::from(u32::try_from(den).map_err(|_| "ratio denominator overflow")?);
    Ok((scale * n / d * decimals).round() / decimals)
}

/// Converts microseconds into milliseconds rounded to 2 decimal places without `as` casts.
pub fn micros_to_ms_rounded(us: u128) -> std::result::Result<f64, &'static str> {
    let whole_s = u32::try_from(us / 1_000_000).map_err(|_| "duration seconds overflow")?;
    let rem_us = u32::try_from(us % 1_000_000).map_err(|_| "duration micros overflow")?;
    let ms = f64::from(whole_s) * 1000.0 + f64::from(rem_us) / 1000.0;
    Ok((ms * 100.0).round() / 100.0)
}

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

fn merge_prefer(
    source: &str,
    mut spans: Vec<(Range<usize>, Kind)>,
) -> Result<Vec<Hit>, &'static str> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_uses_single_source_harmless_residual_on_all_eight_astra_cases() {
        for case in [
            "Поставщик",
            "Контракт",
            "прилагается Протокол",
            "Инсулины",
            "сверить Раздел",
            "Заказчик",
            "нужна подпись",
            "2026",
        ] {
            assert!(
                broxy_gate2d::harmless_residual(case),
                "expected harmless_residual=true for {case}"
            );
        }
        assert!(!broxy_gate2d::harmless_residual("Поставщиков"));
        assert!(!broxy_gate2d::harmless_residual("Иванов"));
    }

    #[test]
    fn span_level_152fz_projection_matches_e4_semantics() {
        assert_eq!(project_152fz_doc(&["URL".into()], &[0], false), (false, false));
        assert_eq!(project_152fz_doc(&["REGION".into()], &[0], false), (false, false));
        assert_eq!(
            project_152fz_doc(&["URL".into(), "IP_ADDRESS".into()], &[0], false),
            (true, false)
        );
        assert_eq!(
            project_152fz_doc(&["URL".into(), "IP_ADDRESS".into()], &[1], false),
            (true, true)
        );
        assert_eq!(project_152fz_doc(&["STREET".into()], &[0], false), (true, true));
        // Fail-closed parity: sensitive BrokenLock always leaks; clean BrokenLock yields 0 E4 leaks; OOB missing index always leaks.
        assert_eq!(project_152fz_doc(&["STREET".into()], &[], true), (true, true));
        assert_eq!(project_152fz_doc(&["URL".into()], &[], true), (false, true));
        assert_eq!(project_152fz_doc(&[], &[], true), (false, false));
        assert_eq!(project_152fz_doc(&["CITY".into()], &[1], false), (false, true));
    }
}
