//! Indeclinable surname and hyphenated/multinational name rules for Russian 6-case declension.

use super::decline_first_name;
use super::decline_surname;

pub(super) const HYPHENS: [char; 3] = ['-', '‑', '–'];

pub(super) const STRESSED_ICH_PATRONYMICS: &[&str] = &["ильич", "кузьмич", "фомич", "лукич"];

pub(super) const FEMININE_SOFT_NAMES: &[&str] = &[
    "нинель",
    "айгуль",
    "гузель",
    "асель",
    "гюнель",
    "рахиль",
    "этель",
    "адель",
    "ассоль",
];

const POSTPOSITIVE_SURNAME_PARTICLES: &[&str] = &[
    "заде",
    "зода",
    "оглы",
    "оглу",
    "кызы",
    "кизи",
    "улы",
    "уулу",
    "угли",
    "ходжа",
];

/// Returns `true` for surnames that remain uninflected in Russian declension tables
/// (indigenous Arctic/Far-East, Caucasian, Central Asian, Ossetian, Armenian, Ukrainian, etc.).
#[must_use]
pub fn is_indeclinable_surname(word: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "енко",
        "ко",
        "их",
        "ых",
        "аго",
        "яго",
        "ово",
        "ия",
        "иа",
        "уа",
        "ава",
        "ян",
        "янц",
        "уни",
        "зода",
        "заде",
        "ходжа",
        "йта",
        "ута",
        "ыта",
        "оол",
        "о",
        "е",
        "и",
        "у",
        "ю",
        "ы",
        "э",
    ];
    SUFFIXES.iter().any(|&s| word.ends_with(s))
}

pub(super) fn is_indeclinable_first_name(word: &str) -> bool {
    const VOWELS: &[&str] = &["о", "е", "и", "у", "ю", "ы", "э"];
    const FEMININE_CONSONANT_ENDINGS: &[&str] =
        &["мат", "нат", "жат", "наб", "сет", "ят", "гюн", "ндж", "нуш"];
    VOWELS.iter().any(|&s| word.ends_with(s))
        || (word.chars().count() >= 5
            && FEMININE_CONSONANT_ENDINGS
                .iter()
                .any(|&s| word.ends_with(s)))
}

pub(super) fn is_indeclinable_patronymic(word: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "зода", "заде", "оглы", "оглу", "кызы", "кизи", "улы", "уулу", "угли",
    ];
    SUFFIXES.iter().any(|&s| word.ends_with(s))
}

pub(super) fn split_hyphen_pair(word: &str) -> Option<(&str, char, &str)> {
    let idx = word.find(HYPHENS)?;
    let sep = word.get(idx..)?.chars().next()?;
    let left = word.get(..idx)?;
    let right = word.get(idx + sep.len_utf8()..)?;
    if left.is_empty() || right.is_empty() || right.contains(HYPHENS) {
        return None;
    }
    Some((left, sep, right))
}

pub(super) fn decline_hyphenated_surname(
    word: &str,
    left: &str,
    sep: char,
    right: &str,
) -> [String; 6] {
    let is_particle = POSTPOSITIVE_SURNAME_PARTICLES.contains(&right);
    if right == "оол" || (is_indeclinable_surname(right) && !is_particle) {
        return super::same_six(word);
    }
    if is_particle {
        if is_indeclinable_surname(left) {
            return super::same_six(word);
        }
        return decline_surname(left).map(|l| format!("{l}{sep}{right}"));
    }
    let right_forms = decline_surname(right);
    if has_declinable_ru_surname_ending(left) {
        let [l0, l1, l2, l3, l4, l5] = decline_surname(left);
        let [r0, r1, r2, r3, r4, r5] = right_forms;
        return [
            format!("{l0}{sep}{r0}"),
            format!("{l1}{sep}{r1}"),
            format!("{l2}{sep}{r2}"),
            format!("{l3}{sep}{r3}"),
            format!("{l4}{sep}{r4}"),
            format!("{l5}{sep}{r5}"),
        ];
    }
    right_forms.map(|r| format!("{left}{sep}{r}"))
}

pub(super) fn decline_hyphenated_first_name(
    word: &str,
    left: &str,
    sep: char,
    right: &str,
) -> [String; 6] {
    if is_indeclinable_first_name(right) || matches!(right, "сай" | "суу" | "ай") {
        return super::same_six(word);
    }
    decline_first_name(right).map(|r| format!("{left}{sep}{r}"))
}

fn has_declinable_ru_surname_ending(word: &str) -> bool {
    const ENDINGS: &[&str] = &[
        "ов", "ова", "ев", "ева", "ин", "ина", "ын", "ына", "ский", "ская", "цкий", "цкая", "ой",
        "ый", "ий", "ая", "яя",
    ];
    !is_indeclinable_surname(word) && ENDINGS.iter().any(|&s| word.ends_with(s))
}
