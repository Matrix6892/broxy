//! Multinational RF, CIS, Baltic, and historical Soviet/Russian onomastic rules
//! for Gate 2 residual detection and span completion (zero corpus leakage).

mod tables;

use tables::{
    DISTINCT_PERSONAL_STEMS, FEM_ICH_CASES, HYPHEN_NAME_SUFFIXES, IRREGULAR_ICH_FEM,
    IRREGULAR_ICH_MASC, KARELIAN_SUFFIXES, MASC_ICH_CASES, NON_SURNAME_IN, NON_SURNAME_NEN,
    NON_SURNAME_OSSETIAN, NON_SURNAME_TSKY, NON_SURNAME_YAN, OSSETIAN_SUFFIXES, PATRONYMIC_ENDINGS,
    PERSONAL_CASE_ENDINGS, POSTPOSITIVE_PARTICLES, UNAMBIGUOUS_SURNAME_SUFFIXES,
};

/// Returns `true` for Russian standard and historical `-ич`/`-ична` patronymics (all 6 cases).
pub(crate) fn is_patronymic_word(low: &str) -> bool {
    if low.chars().count() >= 6 && PATRONYMIC_ENDINGS.iter().any(|s| low.ends_with(s)) {
        return true;
    }
    if IRREGULAR_ICH_MASC.iter().any(|stem| {
        low.strip_prefix(stem)
            .is_some_and(|r| MASC_ICH_CASES.contains(&r))
    }) {
        return true;
    }
    IRREGULAR_ICH_FEM.iter().any(|stem| {
        low.strip_prefix(stem)
            .is_some_and(|r| FEM_ICH_CASES.contains(&r))
    })
}

/// Returns `true` for Turkic/Caucasian/Tajik space-separated patronymic suffix particles.
pub(crate) fn is_postpositive_patronymic_particle(low: &str) -> bool {
    POSTPOSITIVE_PARTICLES.contains(&low)
}

/// Returns `true` for hyphen-attached surname/patronymic particles (`Али-заде`, `Кара-оол`).
pub(crate) fn is_hyphen_name_suffix(low: &str) -> bool {
    HYPHEN_NAME_SUFFIXES.contains(&low)
}

/// Returns `true` for FP-safe sentence-initial surnames and unambiguous regional/historical names.
pub(crate) fn is_init_surname_or_name(low: &str) -> bool {
    if is_patronymic_word(low) {
        return true;
    }
    if !NON_SURNAME_IN.contains(&low)
        && UNAMBIGUOUS_SURNAME_SUFFIXES
            .iter()
            .any(|s| low.ends_with(s))
    {
        return true;
    }
    let chars = low.chars().count();
    if chars >= 6 && low.ends_with("ян") && !NON_SURNAME_YAN.contains(&low) {
        return true;
    }
    if chars >= 7
        && OSSETIAN_SUFFIXES.iter().any(|s| low.ends_with(s))
        && !NON_SURNAME_OSSETIAN.contains(&low)
    {
        return true;
    }
    if chars >= 6
        && KARELIAN_SUFFIXES.iter().any(|s| low.ends_with(s))
        && !NON_SURNAME_NEN.contains(&low)
    {
        return true;
    }
    if (low.ends_with("чук") && low != "каучук")
        || (chars >= 6 && low.ends_with("юк") && !matches!(low, "курдюк" | "бирюк" | "индюк"))
    {
        return true;
    }
    if chars >= 6 && is_turkic_bek_bay(low) {
        return true;
    }
    if chars >= 7
        && (low.ends_with("цкий") || low.ends_with("цкая"))
        && !NON_SURNAME_TSKY.contains(&low)
    {
        return true;
    }
    DISTINCT_PERSONAL_STEMS.iter().any(|stem| {
        low.strip_prefix(stem)
            .is_some_and(|r| PERSONAL_CASE_ENDINGS.contains(&r))
    })
}

fn is_turkic_bek_bay(low: &str) -> bool {
    (low.ends_with("бек")
        && !matches!(
            low,
            "кешбек" | "кэшбек" | "фидбек" | "кикбек" | "халфбек" | "фулбек" | "квотербек"
        ))
        || (low.ends_with("бай") && !matches!(low, "бомбай" | "дубай"))
}

/// Extends a capitalized name span in `text` to cover an attached hyphen suffix (`Али-заде`)
/// or trailing compound patronymic particle across one or more horizontal spaces
/// (`Бекзод Рахимов угли`, `Гасанов  оглы`).
pub(crate) fn extend_trailing_name_suffix(text: &str, range: &mut std::ops::Range<usize>) {
    let Some(rest) = text.get(range.end..) else {
        return;
    };
    let Some(sep) = rest.chars().next() else {
        return;
    };
    if matches!(sep, '-' | '‑' | '–') {
        let tail_start = sep.len_utf8();
        let word_len: usize = rest.get(tail_start..).map_or(0, |s| {
            s.chars()
                .take_while(|c| c.is_alphabetic())
                .map(char::len_utf8)
                .sum()
        });
        if let Some(suffix) = (word_len > 0)
            .then(|| rest.get(tail_start..tail_start + word_len))
            .flatten()
        {
            let low = suffix.to_lowercase().replace('ё', "е");
            if is_hyphen_name_suffix(&low) {
                range.end += tail_start + word_len;
            }
        }
        return;
    }
    let space_len: usize = rest
        .chars()
        .take_while(|c| matches!(*c, ' ' | '\u{a0}' | '\t'))
        .map(char::len_utf8)
        .sum();
    if space_len == 0 {
        return;
    }
    let word_len: usize = rest.get(space_len..).map_or(0, |s| {
        s.chars()
            .take_while(|c| c.is_alphabetic())
            .map(char::len_utf8)
            .sum()
    });
    let Some(suffix) = (word_len > 0)
        .then(|| rest.get(space_len..space_len + word_len))
        .flatten()
    else {
        return;
    };
    let low = suffix.to_lowercase().replace('ё', "е");
    if suffix.chars().all(char::is_lowercase) {
        let span = text.get(range.clone()).unwrap_or("");
        let multi_word = span.contains(char::is_whitespace);
        let safe_ugli = low != "угли"
            || multi_word
            || is_init_surname_or_name(&span.to_lowercase().replace('ё', "е"));
        if is_postpositive_patronymic_particle(&low) && safe_ugli {
            range.end += space_len + word_len;
        }
    }
}
