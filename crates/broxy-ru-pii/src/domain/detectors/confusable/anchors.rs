//! Linear-time per-line document-anchor analysis for confusable-digit detectors,
//! with per-occurrence technical-passport, product-series, and SQL-alias exclusions.

use crate::domain::detectors::context::{
    fold_lower_ru, is_left_boundary, is_right_boundary, window_has_word,
};

const TRAILING_ANCHOR_BYTES: usize = 32;

const SERIES_NOUN_WORDS: &[&str] = &["серия", "серии", "серию", "серией", "сер"];
const POLIS_WORDS: &[&str] = &[
    "полис", "полиса", "полису", "полисом", "полисе", "полисы", "полисов", "полисам", "полисами",
    "полисах",
];
const TECH_PASSPORT_SUFFIXES: &[&str] = &[
    "паспорт издели", "паспорт объект", "паспорт оборудован", "паспорт прибор",
    "паспорт товар", "паспорт качеств", "паспорт безопасн",
];
const TECH_ADJECTIVE_WORDS: &[&str] = &[
    "технический", "технического", "техническому", "техническим",
    "техническом", "технические", "технических", "техническими",
];
const NON_DOC_SERIES_PHRASES: &[&str] = &[
    "серия товар", "серии товар", "серию товар",
    "серия издели", "серии издели", "серию издели",
];

const CARRY_PASSPORT: u8 = 1 << 0;
const CARRY_SNILS: u8 = 1 << 1;
const CARRY_BIRTH: u8 = 1 << 2;
const CARRY_OMS: u8 = 1 << 3;

#[derive(Clone, Copy, Default)]
pub(super) struct CarryAnchors(u8);

impl CarryAnchors {
    pub(super) const fn any(self) -> bool {
        self.0 != 0
    }

    const fn has(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }
}

pub(super) struct LineAnchors {
    /// Sorted `(orig_byte_offset, is_personal_passport)` events on this line.
    pub(super) passport_events: Vec<(usize, bool)>,
    pub(super) snils_before: Option<usize>,
    pub(super) birth_before: Option<usize>,
    pub(super) oms_before: Option<usize>,
    pub(super) has_any_anchor: bool,
}

impl LineAnchors {
    pub(super) fn next_carry(&self, line: &str) -> CarryAnchors {
        if !line.trim_end().ends_with([':', '-', '—', '–']) {
            return CarryAnchors::default();
        }
        let mut bits = 0u8;
        if self.passport_events.last().is_some_and(|&(_, ok)| ok) {
            bits |= CARRY_PASSPORT;
        }
        if self.snils_before.is_some() {
            bits |= CARRY_SNILS;
        }
        if self.birth_before.is_some() {
            bits |= CARRY_BIRTH;
        }
        if self.oms_before.is_some() {
            bits |= CARRY_OMS;
        }
        CarryAnchors(bits)
    }
}

fn fold_with_orig_bytes(line: &str) -> (String, Vec<usize>) {
    let mut folded = String::with_capacity(line.len());
    let mut orig = Vec::with_capacity(line.len());
    for (orig_pos, ch) in line.char_indices() {
        for lower in ch.to_lowercase() {
            let f = if lower == 'ё' { 'е' } else { lower };
            for _ in 0..f.len_utf8() {
                orig.push(orig_pos);
            }
            folded.push(f);
        }
    }
    (folded, orig)
}

fn is_preceded_by_word(folded: &str, pos: usize, word: &str) -> bool {
    let Some(prefix) = folded.get(..pos).map(str::trim_end) else {
        return false;
    };
    prefix.strip_suffix(word).is_some_and(|head| {
        head.is_empty()
            || head
                .chars()
                .next_back()
                .is_some_and(|c| !c.is_alphanumeric() && c != '_')
    })
}

fn is_preceded_by_tech_adj(folded: &str, pos: usize) -> bool {
    TECH_ADJECTIVE_WORDS
        .iter()
        .any(|adj| is_preceded_by_word(folded, pos, adj))
}

fn is_tech_passport_occurrence(folded: &str, pos: usize) -> bool {
    is_preceded_by_tech_adj(folded, pos)
        || folded
            .get(pos..)
            .is_some_and(|tail| TECH_PASSPORT_SUFFIXES.iter().any(|p| tail.starts_with(p)))
}

fn is_non_doc_series_occurrence(folded: &str, pos: usize) -> bool {
    folded
        .get(pos..)
        .is_some_and(|tail| NON_DOC_SERIES_PHRASES.iter().any(|p| tail.starts_with(p)))
}

fn earliest_word_prefix(folded: &str, orig: &[usize], prefix: &str) -> Option<usize> {
    folded
        .match_indices(prefix)
        .find(|&(pos, _)| is_left_boundary(folded, pos))
        .and_then(|(pos, _)| orig.get(pos).copied())
}

fn earliest_exact_word(folded: &str, orig: &[usize], word: &str) -> Option<usize> {
    folded
        .match_indices(word)
        .find(|&(pos, _)| {
            is_left_boundary(folded, pos) && is_right_boundary(folded, pos + word.len())
        })
        .and_then(|(pos, _)| orig.get(pos).copied())
}

fn push_events(
    folded: &str,
    orig: Option<&[usize]>,
    needle: &str,
    exact: bool,
    personal: impl Fn(usize) -> bool,
    out: &mut Vec<(usize, bool)>,
) {
    for (pos, _) in folded.match_indices(needle) {
        let right_ok = !exact || is_right_boundary(folded, pos + needle.len());
        if is_left_boundary(folded, pos)
            && right_ok
            && let Some(p) = orig.map_or(Some(pos), |o| o.get(pos).copied())
        {
            out.push((p, personal(pos)));
        }
    }
}

fn collect_passport_events(
    folded: &str,
    orig: Option<&[usize]>,
    include_series: bool,
) -> Vec<(usize, bool)> {
    let mut events = Vec::new();
    push_events(folded, orig, "паспорт", false, |p| !is_tech_passport_occurrence(folded, p), &mut events);
    push_events(folded, orig, "загранпаспорт", false, |_| true, &mut events);
    push_events(folded, orig, "загранпасп", true, |_| true, &mut events);
    push_events(folded, orig, "пасп", true, |p| !is_preceded_by_tech_adj(folded, p), &mut events);
    push_events(folded, orig, "passport", true, |p| !is_preceded_by_word(folded, p, "as"), &mut events);
    push_events(folded, orig, "техпаспорт", false, |_| false, &mut events);
    push_events(folded, orig, "техпасп", true, |_| false, &mut events);
    push_events(folded, orig, "серийн", false, |_| false, &mut events);
    if include_series {
        for w in SERIES_NOUN_WORDS {
            push_events(folded, orig, w, true, |p| !is_non_doc_series_occurrence(folded, p), &mut events);
        }
    }
    events.sort_unstable_by_key(|&(pos, _)| pos);
    events
}

fn min_opt(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

pub(super) fn analyze_line(line: &str) -> LineAnchors {
    let (folded, orig) = fold_with_orig_bytes(line);
    let passport_events = collect_passport_events(&folded, Some(&orig), true);
    let snils_before = {
        let mut best = earliest_word_prefix(&folded, &orig, "снилс");
        best = min_opt(best, earliest_exact_word(&folded, &orig, "snils"));
        if folded.contains("страх")
            && (window_has_word(&folded, "свид") || folded.contains("свидетельств"))
        {
            best = min_opt(best, earliest_word_prefix(&folded, &orig, "страх"));
        }
        best
    };
    let birth_before = if folded.contains("о рожд")
        && (window_has_word(&folded, "свид")
            || folded.contains("свидетельств")
            || folded.contains("св-во"))
    {
        folded.find("о рожд").and_then(|p| orig.get(p).copied())
    } else {
        None
    };
    let oms_before = {
        let mut best = earliest_exact_word(&folded, &orig, "омс");
        best = min_opt(best, earliest_exact_word(&folded, &orig, "oms"));
        best = min_opt(best, earliest_exact_word(&folded, &orig, "енп"));
        for w in POLIS_WORDS {
            best = min_opt(best, earliest_exact_word(&folded, &orig, w));
        }
        best
    };
    let has_any_anchor = passport_events.iter().any(|&(_, ok)| ok)
        || snils_before.is_some()
        || birth_before.is_some()
        || oms_before.is_some();
    LineAnchors {
        passport_events,
        snils_before,
        birth_before,
        oms_before,
        has_any_anchor,
    }
}

fn trailing_window(text: &str, end: usize, line_end: usize) -> String {
    let tail = text.get(end..line_end).unwrap_or("");
    let cap = tail.floor_char_boundary(tail.len().min(TRAILING_ANCHOR_BYTES));
    fold_lower_ru(tail.get(..cap).unwrap_or(""))
}

pub(super) fn has_passport_anchor(
    text: &str,
    line_end: usize,
    local_start: usize,
    end: usize,
    a: &LineAnchors,
    carry: CarryAnchors,
) -> bool {
    let idx = a.passport_events.partition_point(|&(p, _)| p <= local_start);
    if let Some(&(_, is_personal)) = idx.checked_sub(1).and_then(|i| a.passport_events.get(i)) {
        return is_personal;
    }
    if carry.has(CARRY_PASSPORT) {
        return true;
    }
    let after = trailing_window(text, end, line_end);
    collect_passport_events(&after, None, false)
        .first()
        .is_some_and(|&(_, is_personal)| is_personal)
}

pub(super) fn has_snils_anchor(
    text: &str,
    line_end: usize,
    local_start: usize,
    end: usize,
    a: &LineAnchors,
    carry: CarryAnchors,
) -> bool {
    if carry.has(CARRY_SNILS) || a.snils_before.is_some_and(|p| p <= local_start) {
        return true;
    }
    let after = trailing_window(text, end, line_end);
    after.contains("снилс") || window_has_word(&after, "snils")
}

pub(super) fn has_birth_anchor(
    text: &str,
    line_end: usize,
    local_start: usize,
    end: usize,
    a: &LineAnchors,
    carry: CarryAnchors,
) -> bool {
    if carry.has(CARRY_BIRTH) || a.birth_before.is_some_and(|p| p <= local_start) {
        return true;
    }
    let after = trailing_window(text, end, line_end);
    after.contains("о рожд")
        && (window_has_word(&after, "свид")
            || after.contains("свидетельств")
            || after.contains("св-во"))
}

pub(super) fn has_oms_anchor(
    text: &str,
    line_end: usize,
    local_start: usize,
    end: usize,
    a: &LineAnchors,
    carry: CarryAnchors,
) -> bool {
    if carry.has(CARRY_OMS) || a.oms_before.is_some_and(|p| p <= local_start) {
        return true;
    }
    let after = trailing_window(text, end, line_end);
    window_has_word(&after, "омс")
        || window_has_word(&after, "oms")
        || window_has_word(&after, "енп")
        || POLIS_WORDS.iter().any(|w| window_has_word(&after, w))
}
