//! Model-side session-risk extractor adapter: delegates shared structural quasi-identifier
//! extraction to `broxy_ru_pii::domain::session_risk` with SHA-256 64-bit bucket keys and
//! preserves optional Gate 2 `Context` person-name enrichment.

use crate::domain::adjudicate::{
    Context, at_sentence_start, is_init_surname_or_name, is_non_name_sentence_starter,
    is_non_person_cap,
};
use broxy_ru_pii::domain::session_risk::{
    CATEGORY_COUNT, ExtractedSignal, QuasiCategory, REGION_OR_CITY_EXACT, REGION_OR_CITY_STEMS,
    extract_turn_signals as extract_shared_signals, is_eponym_word, push_best,
};
use sha2::{Digest, Sha256};

pub(super) fn extract_turn_signals(
    text: &str,
    ctx: Option<Context>,
    salt: &[u8; 32],
    out: &mut [Option<ExtractedSignal<u64>>; CATEGORY_COUNT],
) {
    // Apply optional Gate 2 Context person-name signal first so equal-bit ties preserve
    // exact historical precedence over shared initials extraction.
    if let Some(c) = ctx
        && (c.has_multi_word_name || c.has_person_name)
        && has_non_geo_person_cap(text)
    {
        let (key, bits) = if c.has_multi_word_name {
            ("multi_name", 11)
        } else {
            ("single_name", 8)
        };
        let slot_idx = QuasiCategory::InitialsOrNameFragment.index();
        if let Some(slot) = out.get_mut(slot_idx) {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::InitialsOrNameFragment,
                    bucket_tag: keyed_bucket(salt, QuasiCategory::InitialsOrNameFragment, key),
                    bits,
                },
            );
        }
    }
    extract_shared_signals(
        text,
        |category, key| keyed_bucket(salt, category, key),
        out,
    );
}

fn keyed_bucket(salt: &[u8; 32], category: QuasiCategory, feature_key: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(b"broxy.session_risk.v1|");
    hasher.update(salt);
    hasher.update([u8::try_from(category.index()).unwrap_or(0)]);
    hasher.update(feature_key.as_bytes());
    let digest = hasher.finalize();
    let head = digest
        .as_slice()
        .first_chunk::<8>()
        .copied()
        .unwrap_or([0u8; 8]);
    u64::from_le_bytes(head)
}

fn is_known_geo_word(word: &str) -> bool {
    let low = word.to_lowercase().replace('ё', "е");
    REGION_OR_CITY_EXACT.contains(&low.as_str())
        || REGION_OR_CITY_STEMS
            .iter()
            .any(|stem| low.starts_with(stem))
        || [
            "северн",
            "южн",
            "западн",
            "восточн",
            "центральн",
            "горн",
            "степн",
            "арктич",
            "морск",
            "речн",
        ]
        .iter()
        .any(|stem| low.starts_with(stem))
        || (word.contains(['-', '‑', '–'])
            && word
                .split(['-', '‑', '–'])
                .filter(|p| !p.is_empty())
                .all(|p| {
                    let p_low = p.to_lowercase().replace('ё', "е");
                    REGION_OR_CITY_EXACT.contains(&p_low.as_str())
                        || REGION_OR_CITY_STEMS.iter().any(|s| p_low.starts_with(s))
                        || is_non_person_cap(p)
                }))
}

fn has_non_geo_person_cap(text: &str) -> bool {
    let mut start: Option<usize> = None;
    for (idx, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        if ch.is_alphabetic() || (start.is_some() && matches!(ch, '-' | '‑' | '–')) {
            start.get_or_insert(idx);
            continue;
        }
        let Some(a) = start.take() else {
            continue;
        };
        let Some(word) = text.get(a..idx) else {
            continue;
        };
        if word.chars().count() < 2 || !word.starts_with(char::is_uppercase) {
            continue;
        }
        if is_non_person_cap(word) || is_known_geo_word(word) {
            continue;
        }
        let low = word.to_lowercase().replace('ё', "е");
        if at_sentence_start(text, a)
            && (is_non_name_sentence_starter(word) || !is_init_surname_or_name(&low))
        {
            continue;
        }
        if prefix_has_eponym(text, a) {
            continue;
        }
        return true;
    }
    false
}

fn prefix_has_eponym(text: &str, pos: usize) -> bool {
    let Some(prefix) = text.get(..pos) else {
        return false;
    };
    prefix
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
        .rev()
        .take(4)
        .any(is_eponym_word)
}
