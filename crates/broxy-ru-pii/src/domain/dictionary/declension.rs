//! Productive Russian 6-case declension tables for surnames, first names, patronymics, and nouns,
//! including indeclinable multinational surnames and hyphenated personal names across RF & CIS.

mod rules;

pub use rules::is_indeclinable_surname;
use rules::{
    FEMININE_SOFT_NAMES, HYPHENS, STRESSED_ICH_PATRONYMICS, decline_hyphenated_first_name,
    decline_hyphenated_surname, is_indeclinable_first_name, is_indeclinable_patronymic,
    split_hyphen_pair,
};

/// Declines a lowercased (`ё -> е`) Russian or multinational surname across 6 cases:
/// `[Nom, Gen, Dat, Acc, Ins, Pre]`.
#[must_use]
pub fn decline_surname(word: &str) -> [String; 6] {
    if let Some((left, sep, right)) = split_hyphen_pair(word) {
        return decline_hyphenated_surname(word, left, sep, right);
    }
    if is_indeclinable_surname(word) {
        return same_six(word);
    }
    if strip_any_suffix(word, &["ова", "ева", "ина", "ына"]).is_some() {
        let base = strip_last_char(word);
        return [
            word.to_owned(),
            format!("{base}ой"),
            format!("{base}ой"),
            format!("{base}у"),
            format!("{base}ой"),
            format!("{base}ой"),
        ];
    }
    if strip_any_suffix(word, &["ов", "ев", "ин", "ын"]).is_some() {
        return [
            word.to_owned(),
            format!("{word}а"),
            format!("{word}у"),
            format!("{word}а"),
            format!("{word}ым"),
            format!("{word}е"),
        ];
    }
    if let Some(forms) = decline_adjectival_surname(word) {
        return forms;
    }
    decline_single_noun(word)
}

/// Declines a lowercased (`ё -> е`) Russian or regional first name across 6 cases.
#[must_use]
pub fn decline_first_name(word: &str) -> [String; 6] {
    if let Some((left, sep, right)) = split_hyphen_pair(word) {
        return decline_hyphenated_first_name(word, left, sep, right);
    }
    if word == "павел" {
        return [
            "павел".into(),
            "павла".into(),
            "павлу".into(),
            "павла".into(),
            "павлом".into(),
            "павле".into(),
        ];
    }
    if FEMININE_SOFT_NAMES.contains(&word) {
        let stem = strip_last_char(word);
        return [
            word.to_owned(),
            format!("{stem}и"),
            format!("{stem}и"),
            word.to_owned(),
            format!("{word}ю"),
            format!("{stem}и"),
        ];
    }
    if is_indeclinable_first_name(word) {
        return same_six(word);
    }
    if let Some(stem) = word.strip_suffix("ия") {
        return [
            word.to_owned(),
            format!("{stem}ии"),
            format!("{stem}ии"),
            format!("{stem}ию"),
            format!("{stem}ией"),
            format!("{stem}ии"),
        ];
    }
    if let Some(stem) = word.strip_suffix("ий") {
        return [
            word.to_owned(),
            format!("{stem}ия"),
            format!("{stem}ию"),
            format!("{stem}ия"),
            format!("{stem}ием"),
            format!("{stem}ии"),
        ];
    }
    if let Some(stem) = word.strip_suffix('й') {
        return [
            word.to_owned(),
            format!("{stem}я"),
            format!("{stem}ю"),
            format!("{stem}я"),
            format!("{stem}ем"),
            format!("{stem}е"),
        ];
    }
    decline_single_noun(word)
}

/// Declines a lowercased (`ё -> е`) Russian or compound patronymic across 6 cases.
#[must_use]
pub fn decline_patronymic(word: &str) -> [String; 6] {
    if word.contains(' ') || word.contains(HYPHENS) || is_indeclinable_patronymic(word) {
        return same_six(word);
    }
    if word.ends_with("ич") {
        let ins = if STRESSED_ICH_PATRONYMICS.contains(&word) {
            "ом"
        } else {
            "ем"
        };
        return [
            word.to_owned(),
            format!("{word}а"),
            format!("{word}у"),
            format!("{word}а"),
            format!("{word}{ins}"),
            format!("{word}е"),
        ];
    }
    if let Some(stem) = word.strip_suffix('а') {
        return [
            word.to_owned(),
            format!("{stem}ы"),
            format!("{stem}е"),
            format!("{stem}у"),
            format!("{stem}ой"),
            format!("{stem}е"),
        ];
    }
    same_six(word)
}

/// Declines a generic lowercased (`ё -> е`) single Russian noun across 6 cases.
#[must_use]
pub fn decline_single_noun(word: &str) -> [String; 6] {
    if let Some(stem) = word.strip_suffix('а') {
        let genitive = if ends_velar_or_sibilant(stem) {
            "и"
        } else {
            "ы"
        };
        return [
            word.to_owned(),
            format!("{stem}{genitive}"),
            format!("{stem}е"),
            format!("{stem}у"),
            format!("{stem}ой"),
            format!("{stem}е"),
        ];
    }
    if let Some(stem) = word.strip_suffix('я') {
        return [
            word.to_owned(),
            format!("{stem}и"),
            format!("{stem}е"),
            format!("{stem}ю"),
            format!("{stem}ей"),
            format!("{stem}е"),
        ];
    }
    if let Some(stem) = word.strip_suffix('ь') {
        return [
            word.to_owned(),
            format!("{stem}я"),
            format!("{stem}ю"),
            format!("{stem}я"),
            format!("{stem}ем"),
            format!("{stem}е"),
        ];
    }
    if ends_cyrillic_consonant(word) {
        return [
            word.to_owned(),
            format!("{word}а"),
            format!("{word}у"),
            format!("{word}а"),
            format!("{word}ом"),
            format!("{word}е"),
        ];
    }
    same_six(word)
}

fn decline_adjectival_surname(word: &str) -> Option<[String; 6]> {
    if let Some(stem) = word.strip_suffix("ая") {
        return Some([
            word.to_owned(),
            format!("{stem}ой"),
            format!("{stem}ой"),
            format!("{stem}ую"),
            format!("{stem}ой"),
            format!("{stem}ой"),
        ]);
    }
    if let Some(stem) = word.strip_suffix("яя") {
        return Some([
            word.to_owned(),
            format!("{stem}ей"),
            format!("{stem}ей"),
            format!("{stem}юю"),
            format!("{stem}ей"),
            format!("{stem}ей"),
        ]);
    }
    if let Some(stem) = strip_any_suffix(word, &["ский", "цкий"]) {
        let base = word.strip_suffix("ий").unwrap_or(stem);
        return Some([
            word.to_owned(),
            format!("{base}ого"),
            format!("{base}ому"),
            format!("{base}ого"),
            format!("{base}им"),
            format!("{base}ом"),
        ]);
    }
    if let Some(stem) = word.strip_suffix("ой") {
        let ins = if ends_velar(stem) { "им" } else { "ым" };
        return Some([
            word.to_owned(),
            format!("{stem}ого"),
            format!("{stem}ому"),
            format!("{stem}ого"),
            format!("{stem}{ins}"),
            format!("{stem}ом"),
        ]);
    }
    if let Some(stem) = word.strip_suffix("ый") {
        return Some([
            word.to_owned(),
            format!("{stem}ого"),
            format!("{stem}ому"),
            format!("{stem}ого"),
            format!("{stem}ым"),
            format!("{stem}ом"),
        ]);
    }
    if let Some(stem) = word.strip_suffix("ий") {
        let (genitive, dat, pre) = if ends_velar(stem) {
            ("ого", "ому", "ом")
        } else {
            ("его", "ему", "ем")
        };
        return Some([
            word.to_owned(),
            format!("{stem}{genitive}"),
            format!("{stem}{dat}"),
            format!("{stem}{genitive}"),
            format!("{stem}им"),
            format!("{stem}{pre}"),
        ]);
    }
    None
}

fn strip_any_suffix<'a>(word: &'a str, suffixes: &[&str]) -> Option<&'a str> {
    suffixes.iter().find_map(|&suf| word.strip_suffix(suf))
}

fn strip_last_char(word: &str) -> &str {
    word.chars()
        .next_back()
        .and_then(|c| word.get(..word.len().saturating_sub(c.len_utf8())))
        .unwrap_or(word)
}

fn ends_velar(stem: &str) -> bool {
    stem.chars()
        .next_back()
        .is_some_and(|c| matches!(c, 'г' | 'к' | 'х'))
}

fn ends_velar_or_sibilant(stem: &str) -> bool {
    stem.chars()
        .next_back()
        .is_some_and(|c| matches!(c, 'г' | 'к' | 'х' | 'ж' | 'ч' | 'ш' | 'щ'))
}

fn ends_cyrillic_consonant(word: &str) -> bool {
    word.chars().next_back().is_some_and(|c| {
        matches!(
            c,
            'б' | 'в'
                | 'г'
                | 'д'
                | 'ж'
                | 'з'
                | 'к'
                | 'л'
                | 'м'
                | 'н'
                | 'п'
                | 'р'
                | 'с'
                | 'т'
                | 'ф'
                | 'х'
                | 'ц'
                | 'ч'
                | 'ш'
                | 'щ'
        )
    })
}

pub(super) fn same_six(word: &str) -> [String; 6] {
    std::array::from_fn(|_| word.to_owned())
}
