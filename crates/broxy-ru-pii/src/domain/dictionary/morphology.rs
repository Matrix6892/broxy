//! Variant expansion for Russian personal names (initials + declensions) and organizations.

use std::collections::BTreeSet;

use crate::domain::detectors::context::fold_lower_ru;
use crate::domain::dictionary::declension::{
    decline_first_name, decline_patronymic, decline_single_noun, decline_surname,
};
use crate::domain::types::RuEntityKind;

const MIN_STANDALONE_SURNAME_CHARS: usize = 4;
const MIN_STANDALONE_ORG_CHARS: usize = 4;

/// Expands a Russian personal full name (`Ф И О`, `Ф И`, or `Ф`) into lowercased (`ё -> е`)
/// inflected variants, word-order permutations, and initial forms (`Иванова И.И.`, `И. И. Иванову`, etc.).
#[must_use]
pub fn expand_person_variants(full_name: &str) -> Vec<String> {
    let folded = fold_lower_ru(full_name);
    let parts: Vec<&str> = folded
        .split_whitespace()
        .map(|p| p.trim_matches(|c: char| !c.is_alphabetic() && c != '-'))
        .filter(|p| !p.is_empty())
        .collect();

    let mut variants = BTreeSet::new();
    match parts.as_slice() {
        [] => return Vec::new(),
        [surname] => {
            for s in decline_surname(surname) {
                variants.insert(s);
            }
        }
        [surname, first] => {
            add_two_part_variants(surname, first, &mut variants);
        }
        [surname, first, patronymic, ..] => {
            add_three_part_variants(surname, first, patronymic, &mut variants);
        }
    }
    variants.into_iter().filter(|v| !v.is_empty()).collect()
}

/// Classifies an organization legal form (`ООО`, `АО`, `ИП`, etc.) and expands quote/case variants.
#[must_use]
pub fn expand_org_variants(org_name: &str) -> (RuEntityKind, Vec<String>) {
    let folded = fold_lower_ru(org_name);
    let trimmed = folded.trim();
    if trimmed.is_empty() {
        return (RuEntityKind::OrgOther, Vec::new());
    }

    let (kind, form_prefix, core_raw) = split_legal_form(trimmed);
    let core = strip_quotes(core_raw).trim();
    let mut variants = BTreeSet::new();
    variants.insert(trimmed.to_owned());

    if kind == RuEntityKind::OrgIp && !core.is_empty() {
        for person_form in expand_person_variants(core) {
            variants.insert(format!("ип {person_form}"));
            variants.insert(person_form);
        }
        return (kind, variants.into_iter().collect());
    }

    if !core.is_empty() {
        if let Some(prefix) = form_prefix {
            variants.insert(format!("{prefix} {core}"));
            variants.insert(format!("{prefix} \"{core}\""));
            variants.insert(format!("{prefix} «{core}»"));
            variants.insert(format!("{prefix} '{core}'"));
        }
        variants.insert(format!("\"{core}\""));
        variants.insert(format!("«{core}»"));
        if core.chars().count() >= MIN_STANDALONE_ORG_CHARS {
            variants.insert(core.to_owned());
            if !core.contains(' ') && core.chars().count() >= 5 {
                for inflected in decline_single_noun(core) {
                    variants.insert(inflected);
                }
            }
        }
    }
    (kind, variants.into_iter().collect())
}

fn add_two_part_variants(surname: &str, first: &str, out: &mut BTreeSet<String>) {
    let s_forms = decline_surname(surname);
    let f_forms = decline_first_name(first);
    let f_init = first_char_str(first);

    for (s, f) in s_forms.iter().zip(f_forms.iter()) {
        out.insert(format!("{s} {f}"));
        out.insert(format!("{f} {s}"));
    }
    for s in &s_forms {
        if !f_init.is_empty() {
            out.insert(format!("{s} {f_init}."));
            out.insert(format!("{f_init}. {s}"));
        }
        if s.chars().count() >= MIN_STANDALONE_SURNAME_CHARS {
            out.insert(s.clone());
        }
    }
}

fn add_three_part_variants(
    surname: &str,
    first: &str,
    patronymic: &str,
    out: &mut BTreeSet<String>,
) {
    let s_forms = decline_surname(surname);
    let f_forms = decline_first_name(first);
    let p_forms = decline_patronymic(patronymic);
    let f_init = first_char_str(first);
    let p_init = first_char_str(patronymic);

    for ((s, f), p) in s_forms.iter().zip(f_forms.iter()).zip(p_forms.iter()) {
        out.insert(format!("{s} {f} {p}"));
        out.insert(format!("{f} {p} {s}"));
        out.insert(format!("{s} {f}"));
        out.insert(format!("{f} {s}"));
    }
    for s in &s_forms {
        if !f_init.is_empty() && !p_init.is_empty() {
            out.insert(format!("{s} {f_init}.{p_init}."));
            out.insert(format!("{s} {f_init}. {p_init}."));
            out.insert(format!("{s} {f_init}."));
            out.insert(format!("{f_init}.{p_init}. {s}"));
            out.insert(format!("{f_init}. {p_init}. {s}"));
            out.insert(format!("{f_init}. {s}"));
        }
        if s.chars().count() >= MIN_STANDALONE_SURNAME_CHARS {
            out.insert(s.clone());
        }
    }
}

fn split_legal_form(trimmed: &str) -> (RuEntityKind, Option<&'static str>, &str) {
    const FORMS: &[(&str, RuEntityKind, &str)] = &[
        ("ооо ", RuEntityKind::OrgOoo, "ооо"),
        ("общество с ограниченной ответственностью ", RuEntityKind::OrgOoo, "ооо"),
        ("пао ", RuEntityKind::OrgAo, "пао"),
        ("зао ", RuEntityKind::OrgAo, "зао"),
        ("оао ", RuEntityKind::OrgAo, "оао"),
        ("ао ", RuEntityKind::OrgAo, "ао"),
        ("ип ", RuEntityKind::OrgIp, "ип"),
        ("индивидуальный предприниматель ", RuEntityKind::OrgIp, "ип"),
        ("гбуз ", RuEntityKind::OrgOther, "гбуз"),
        ("фгбу ", RuEntityKind::OrgOther, "фгбу"),
        ("гуп ", RuEntityKind::OrgOther, "гуп"),
        ("муп ", RuEntityKind::OrgOther, "муп"),
    ];
    for &(prefix, kind, canonical_form) in FORMS {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return (kind, Some(canonical_form), rest.trim());
        }
    }
    (RuEntityKind::OrgOther, None, trimmed)
}

fn strip_quotes(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, '"' | '\'' | '«' | '»' | '„' | '“' | '”'))
}

fn first_char_str(word: &str) -> String {
    word.chars().next().map_or_else(String::new, |c| c.to_string())
}
