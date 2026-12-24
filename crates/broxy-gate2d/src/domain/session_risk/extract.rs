//! Zero-PII-storing structural quasi-identifier feature extraction per turn.

mod details;

use super::{
    CATEGORY_COUNT, QuasiCategory,
    lexicon::{
        DURATION_PRECEDERS, ORG_ROLE_PHRASES, RARE_ROLE_STEMS, REGION_OR_CITY_EXACT,
        REGION_OR_CITY_STEMS, SMALL_LOCALITY_EXACT, SMALL_LOCALITY_STEMS,
    },
};
use crate::domain::adjudicate::Context;
use details::{extract_clinical, extract_financial, extract_initials_or_name};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
pub(super) struct ExtractedSignal {
    pub(super) category: QuasiCategory,
    pub(super) bucket_tag: u64,
    pub(super) bits: u16,
}

pub(super) fn extract_turn_signals(
    text: &str,
    ctx: Option<Context>,
    salt: &[u8; 32],
    out: &mut [Option<ExtractedSignal>; CATEGORY_COUNT],
) {
    let folded = text.to_lowercase().replace('ё', "е");
    let words: Vec<&str> = folded
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '.' | '/'))
        .filter(|w| !w.is_empty())
        .collect();
    let [region, role, age, clinical, initials, financial] = out;
    extract_region(&words, salt, region);
    extract_role(&folded, &words, salt, role);
    extract_age_or_birth(&folded, &words, salt, age);
    extract_clinical(&folded, &words, salt, clinical);
    extract_initials_or_name(text, &folded, ctx, salt, initials);
    extract_financial(&folded, salt, financial);
}

pub(super) fn keyed_bucket(salt: &[u8; 32], category: QuasiCategory, feature_key: &str) -> u64 {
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

pub(super) fn push_best(slot: &mut Option<ExtractedSignal>, candidate: ExtractedSignal) {
    match slot {
        Some(existing) if existing.bits >= candidate.bits => {}
        Some(_) | None => *slot = Some(candidate),
    }
}

fn extract_region(words: &[&str], salt: &[u8; 32], slot: &mut Option<ExtractedSignal>) {
    for &raw in words {
        let w = raw.trim_matches('.');
        if SMALL_LOCALITY_EXACT.contains(&w)
            || SMALL_LOCALITY_STEMS.iter().any(|s| w.starts_with(s))
        {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::RegionOrCity,
                    bucket_tag: keyed_bucket(salt, QuasiCategory::RegionOrCity, "small_locality"),
                    bits: 10,
                },
            );
            return;
        }
        if REGION_OR_CITY_EXACT.contains(&w)
            || REGION_OR_CITY_STEMS.iter().any(|s| w.starts_with(s))
        {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::RegionOrCity,
                    bucket_tag: keyed_bucket(salt, QuasiCategory::RegionOrCity, w),
                    bits: 6,
                },
            );
        }
    }
    for pair in words.windows(2) {
        if let [a, b] = pair
            && matches!(*a, "г." | "город" | "городе" | "города")
            && b.chars().count() >= 3
            && b.chars().all(|c| c.is_alphabetic() || c == '-')
        {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::RegionOrCity,
                    bucket_tag: keyed_bucket(salt, QuasiCategory::RegionOrCity, b),
                    bits: 6,
                },
            );
        }
    }
}

fn is_profession_adjective(word: &str) -> bool {
    [
        "ический",
        "ическая",
        "ическое",
        "ические",
        "ических",
        "ическим",
        "ической",
        "ического",
        "ическому",
        "ическую",
        "ическими",
        "ский",
        "ская",
        "ское",
        "ские",
        "ских",
        "ским",
        "ской",
        "ского",
        "скому",
        "скую",
        "скими",
    ]
    .iter()
    .any(|suf| word.ends_with(suf))
}

fn extract_role(folded: &str, words: &[&str], salt: &[u8; 32], slot: &mut Option<ExtractedSignal>) {
    for &stem in RARE_ROLE_STEMS {
        let matched = if stem.contains(' ') {
            folded.contains(stem)
        } else {
            words.iter().any(|w| {
                let clean = w.trim_matches('.');
                clean.starts_with(stem) && !is_profession_adjective(clean)
            })
        };
        if matched {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::RareRoleOrOrg,
                    bucket_tag: keyed_bucket(salt, QuasiCategory::RareRoleOrOrg, stem),
                    bits: 9,
                },
            );
            return;
        }
    }
    for &phrase in ORG_ROLE_PHRASES {
        if folded.contains(phrase) {
            push_best(
                slot,
                ExtractedSignal {
                    category: QuasiCategory::RareRoleOrOrg,
                    bucket_tag: keyed_bucket(salt, QuasiCategory::RareRoleOrOrg, phrase),
                    bits: 6,
                },
            );
            return;
        }
    }
}

fn extract_age_or_birth(
    folded: &str,
    words: &[&str],
    salt: &[u8; 32],
    slot: &mut Option<ExtractedSignal>,
) {
    let has_birth_cue = [
        "г.р.",
        "года рожден",
        "дата рожден",
        "родился",
        "родилась",
        "день рожден",
        "возраст",
        "исполнилось",
    ]
    .iter()
    .any(|k| folded.contains(k));
    if has_birth_cue {
        for &w in words {
            let trimmed = w.trim_matches('.');
            if is_full_date(trimmed) {
                push_best(
                    slot,
                    ExtractedSignal {
                        category: QuasiCategory::BirthYearOrAge,
                        bucket_tag: keyed_bucket(salt, QuasiCategory::BirthYearOrAge, trimmed),
                        bits: 9,
                    },
                );
                return;
            }
            if let Ok(year) = trimmed.parse::<u16>()
                && (1920..=2024).contains(&year)
            {
                push_best(
                    slot,
                    ExtractedSignal {
                        category: QuasiCategory::BirthYearOrAge,
                        bucket_tag: keyed_bucket(salt, QuasiCategory::BirthYearOrAge, trimmed),
                        bits: 8,
                    },
                );
                return;
            }
        }
    }
    for (idx, &raw) in words.iter().enumerate() {
        let w = raw.trim_matches('.');
        if !matches!(w, "лет" | "года" | "год") {
            continue;
        }
        let num_tok = idx
            .checked_sub(1)
            .and_then(|j| words.get(j))
            .copied()
            .unwrap_or("")
            .trim_matches('.');
        let Ok(age) = num_tok.parse::<u8>() else {
            continue;
        };
        if !(1..=110).contains(&age) {
            continue;
        }
        let lookback_start = idx.saturating_sub(8);
        let lookback_end = idx.saturating_sub(1);
        let is_duration = words
            .get(lookback_start..lookback_end)
            .is_some_and(|window| {
                window
                    .iter()
                    .any(|tok| DURATION_PRECEDERS.contains(&tok.trim_matches('.')))
            });
        if is_duration {
            continue;
        }
        push_best(
            slot,
            ExtractedSignal {
                category: QuasiCategory::BirthYearOrAge,
                bucket_tag: keyed_bucket(salt, QuasiCategory::BirthYearOrAge, num_tok),
                bits: 7,
            },
        );
        return;
    }
}

fn is_full_date(token: &str) -> bool {
    let mut parts = token.split(['.', '-', '/']);
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (year, day) = if a.len() == 4 { (a, c) } else { (c, a) };
    day.parse::<u8>().is_ok_and(|d| (1..=31).contains(&d))
        && b.parse::<u8>().is_ok_and(|m| (1..=12).contains(&m))
        && year
            .parse::<u16>()
            .is_ok_and(|y| (1920..=2024).contains(&y))
}
