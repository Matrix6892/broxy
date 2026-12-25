//! Context and geometry for the optional R4 policy. No access to verification corpora.
use super::wire::Kind;
use daachorse::DoubleArrayAhoCorasick;
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Genre {
    Medical,
    Public,
    Code,
    Business,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    Individual,
    Confidential,
    Quasi,
    Absent,
}
#[derive(Clone, Copy)]
pub struct Context {
    pub genre: Genre,
    pub anchor: Anchor,
    pub evidence: usize,
    pub refs: usize,
    pub explicit_anchor: bool,
    pub has_person_name: bool,
    pub has_multi_word_name: bool,
}
pub struct Priors {
    lexicon: DoubleArrayAhoCorasick<usize>,
    labels: Vec<usize>,
}
mod code;
mod docs;
mod lexicon;
mod residual;
mod terms;
pub(crate) use docs::{has_ru_identity_document, ru_identity_document_hits};
use lexicon::ORDINARY_CONFIDENTIAL;
pub(crate) use lexicon::{
    at_sentence_start, extend_trailing_name_suffix, is_init_surname_or_name, is_institutional_cap,
    is_non_name_sentence_starter, is_non_person_cap, is_patronymic_word,
};
use residual::named;
pub use residual::harmless_residual;
pub(crate) use residual::has_code_text_person_hit;
use terms::TERMS;

fn has_secret_word(folded: &str) -> bool {
    folded.split(|c: char| !c.is_alphabetic()).any(|word| {
        word.starts_with("секрет") && !word.starts_with("секретар") && !word.starts_with("секрец")
    })
}

/// Detects a leading public WHO ATC code (`A10AE `) or RF Ministry of Health medical service
/// nomenclature code (`A05.10.008 `) and returns the byte offset immediately after it.
pub(super) fn leading_medical_catalog_code_end(text: &str) -> Option<usize> {
    let trimmed = text.trim_start();
    let offset = text.len() - trimmed.len();
    let token = trimmed.split_whitespace().next()?;
    let b = token.as_bytes();
    let is_atc = b.len() == 5
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.get(1).is_some_and(u8::is_ascii_digit)
        && b.get(2).is_some_and(u8::is_ascii_digit)
        && b.get(3).is_some_and(u8::is_ascii_uppercase)
        && b.get(4).is_some_and(u8::is_ascii_uppercase);
    let is_nomenclature = b.len() == 10
        && matches!(b.first(), Some(b'A' | b'B'))
        && b.get(1..3).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        && b.get(3) == Some(&b'.')
        && b.get(4..6).is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        && b.get(6) == Some(&b'.')
        && b.get(7..10).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    if (is_atc || is_nomenclature) && trimmed.len() > token.len() {
        Some(offset + token.len())
    } else {
        None
    }
}

impl Priors {
    pub fn new() -> Result<Self, &'static str> {
        let labels = TERMS
            .iter()
            .enumerate()
            .flat_map(|(i, words)| std::iter::repeat_n(i, words.len()))
            .collect();
        let lexicon =
            DoubleArrayAhoCorasick::new(TERMS.iter().flat_map(|words| words.iter().copied()))
                .map_err(|_| "prior dictionary")?;
        Ok(Self { lexicon, labels })
    }
    pub fn assess(&self, text: &str) -> Context {
        let folded = text.to_lowercase().replace('ё', "е");
        let mut votes = [0usize; 12];
        for m in self.lexicon.find_overlapping_iter(folded.as_bytes()) {
            if let Some(&i) = self.labels.get(m.value())
                && let Some(n) = votes.get_mut(i)
            {
                *n += 1;
            }
        }
        let numbered = text.split_whitespace().next().is_some_and(|s| {
            s.len() <= 15
                && s.ends_with(['.', ')'])
                && s.trim_end_matches(['.', ')'])
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        });
        let [
            med,
            law,
            code,
            direct_strict,
            secret_strict,
            role,
            place,
            illness,
            village,
            short,
            direct_soft,
            secret_soft,
        ] = votes;
        let code_votes = code + usize::from(code::has_bsl_code_syntax(text));
        let med_catalog = leading_medical_catalog_code_end(text).is_some();
        let med_votes = med + usize::from(med_catalog);
        let (genre, evidence) = if code_votes > 0 {
            (Genre::Code, code_votes)
        } else if med_votes > 0 {
            (Genre::Medical, med_votes)
        } else if law > 0 || numbered {
            (Genre::Public, law + usize::from(numbered))
        } else {
            (Genre::Business, 0)
        };
        let locked = if text.contains(['@', '{']) {
            broxy_proxy::domain::gate2_proto::armored_ranges(text)
        } else {
            Vec::new()
        };
        let refs = locked.len();
        let restriction = short > 0
            && folded
                .split(|c: char| !c.is_alphabetic())
                .any(|word| matches!(word, "нда" | "дсп" | "nda"));
        let ordinary_conf = ORDINARY_CONFIDENTIAL.iter().any(|k| folded.contains(k));
        let soft_conf = (secret_soft > 0 || has_secret_word(&folded)) && !ordinary_conf;
        let (has_person_name, has_multi_word_name) = named(text, &locked, genre == Genre::Code);
        // A bare leading ATC/service code alone must never establish `public_norm`
        // or suppress `secret_soft` / `direct_soft` (e.g. `A10AE внутренний прайс 500 рублей`).
        let public_norm =
            (genre == Genre::Medical && med > 0) || (genre == Genre::Public && evidence > 0);
        let has_unlocked_at = text
            .match_indices('@')
            .any(|(pos, _)| !locked.iter().any(|r| r.start <= pos && pos < r.end));
        let has_identity_doc = has_ru_identity_document(text);
        let (anchor, explicit_anchor) =
            if role + place + illness + village > 0 && super::defense::quasi(text) {
                (Anchor::Quasi, true)
            } else if restriction || secret_strict > 0 || (soft_conf && !public_norm) {
                (Anchor::Confidential, true)
            } else if direct_strict > 0 || refs > 0 || has_unlocked_at || has_identity_doc {
                (Anchor::Individual, true)
            } else if soft_conf {
                (Anchor::Confidential, false)
            } else if direct_soft > 0 {
                (Anchor::Individual, !public_norm)
            } else if has_person_name {
                (Anchor::Individual, false)
            } else {
                (Anchor::Absent, false)
            };
        Context {
            genre,
            anchor,
            evidence,
            refs,
            explicit_anchor,
            has_person_name,
            has_multi_word_name,
        }
    }
}
pub fn strictest(left: Kind, right: Kind) -> Kind {
    fn rank(k: Kind) -> u8 {
        match k {
            Kind::Person => 0,
            Kind::Address => 1,
            Kind::Employee => 2,
            Kind::CommercialSecret => 3,
            Kind::Patient => 4,
        }
    }
    if rank(left) >= rank(right) {
        left
    } else {
        right
    }
}
fn trailing_word(prefix: &str) -> Option<&str> {
    prefix.rsplit(|c: char| !c.is_alphabetic()).next()
}
fn is_sht(prefix: &str) -> bool {
    trailing_word(prefix).is_some_and(|word| word.to_lowercase() == "шт")
}
fn abbreviated(prefix: &str) -> bool {
    let Some(word) = trailing_word(prefix) else {
        return false;
    };
    (word.chars().count() == 1 && word.starts_with(char::is_uppercase))
        || matches!(
            word.to_lowercase().as_str(),
            "ул" | "пр"
                | "ст"
                | "д"
                | "г"
                | "с"
                | "им"
                | "кв"
                | "п"
                | "т"
                | "ч"
                | "пос"
                | "корп"
                | "стр"
                | "обл"
                | "р"
                | "пер"
                | "тел"
                | "см"
                | "руб"
        )
}
pub fn boundaries(text: &str) -> Vec<usize> {
    let mut points = vec![0];
    for (i, c) in text.char_indices() {
        if c == '.'
            && let Some(prefix) = text.get(..i)
            && is_sht(prefix)
            && let Some(rest) = text.get(i + 1..)
        {
            // Keep `'.'` inside `"шт."` before newline/EOF/lowercase continuations,
            // but split AFTER `'.'` when inline whitespace starts a capitalized sentence.
            let is_inline_ws = |ch: char| ch.is_whitespace() && !matches!(ch, '\n' | '\r');
            if rest.starts_with(is_inline_ws)
                && rest
                    .trim_start_matches(is_inline_ws)
                    .chars()
                    .next()
                    .is_some_and(char::is_uppercase)
            {
                let after = i + c.len_utf8();
                points.extend([after, after]);
            }
            continue;
        }
        let stop = c == '.'
            && text.get(i + 1..).is_some_and(|s| {
                s.is_empty()
                    || (s.starts_with(char::is_whitespace)
                        && !text.get(..i).is_some_and(abbreviated))
            });
        if stop || matches!(c, ';' | '\n' | '!' | '?') {
            points.extend([i, i + c.len_utf8()]);
        }
    }
    points.push(text.len());
    points
}
/// Count only intervals containing text, irrespective of trailing punctuation.
pub fn multiple_clauses(text: &str) -> bool {
    boundaries(text)
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|&[a, b]| text.get(a..b))
        .filter(|s| s.contains(char::is_alphanumeric))
        .nth(1)
        .is_some()
}
// Backtrack the best legal BIO path. A small opening cost suppresses isolated
// marginal positives. Non-content positions cannot emit spans.
pub fn viterbi(rows: &[f32], positions: &[(usize, usize)]) -> Result<Vec<f32>, &'static str> {
    if rows.len() != positions.len() * 11 || rows.iter().any(|x| !x.is_finite()) {
        return Err("bad emissions");
    }
    let mut back = Vec::with_capacity(positions.len());
    let mut best = [f32::NEG_INFINITY; 11];
    best[0] = 0.;
    for (row, (a, b)) in rows.as_chunks::<11>().0.iter().zip(positions) {
        let mut next = [f32::NEG_INFINITY; 11];
        let mut prev = [0usize; 11];
        for (j, ((&logit, best_next), predecessor)) in
            row.iter().zip(&mut next).zip(&mut prev).enumerate()
        {
            if j != 0 && a == b {
                continue;
            }
            for (k, &value) in best.iter().enumerate() {
                if j != 0 && j % 2 == 0 && k != j && k + 1 != j {
                    continue;
                }
                let cost = if j % 2 == 1 { 0.75 } else { 0. };
                let candidate = value + logit - cost;
                if candidate > *best_next {
                    *best_next = candidate;
                    *predecessor = k;
                }
            }
        }
        best = next;
        back.push(prev);
    }
    let (mut at, _) = best
        .iter()
        .enumerate()
        .filter(|(_, v)| v.is_finite())
        .max_by(|a, b| a.1.total_cmp(b.1))
        .ok_or("no legal path")?;
    let mut output = vec![0.; rows.len()];
    for (row, prev) in output.as_chunks_mut::<11>().0.iter_mut().zip(back).rev() {
        *row.get_mut(at).ok_or("tag")? = 1.;
        at = *prev.get(at).ok_or("invalid path")?;
    }
    Ok(output)
}
