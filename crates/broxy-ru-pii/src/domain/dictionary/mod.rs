//! RAM Session Entity Dictionary backed by `aho-corasick` (microsecond O(n) scan, zero NLP deps).

pub mod declension;
pub mod morphology;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use zeroize::Zeroize;

use crate::domain::detectors::context::{is_left_boundary, is_right_boundary};
use crate::domain::error::RuPiiError;
use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

use morphology::{expand_org_variants, expand_person_variants};

/// One entity registered into a RAM session dictionary for declension-aware detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DictionaryEntity {
    pub kind: RuEntityKind,
    pub canonical: String,
    pub extra_aliases: Vec<String>,
}

struct PatternMeta {
    kind: RuEntityKind,
    canonical_key: String,
}

/// Builder that compiles Russian person/employee/patient/organization entities into a single
/// leftmost-longest `Aho-Corasick` automaton with automatic declension and initial expansion.
#[derive(Default)]
pub struct SessionDictionaryBuilder {
    patterns: Vec<String>,
    metas: Vec<PatternMeta>,
}

impl SessionDictionaryBuilder {
    /// Creates an empty session dictionary builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a person (`PersonName`, `EmployeeName`, or `PatientName`) with automatic
    /// Russian 6-case declension and initialism expansion (`Иванов И.И.`, `И. И. Иванову`, etc.).
    pub fn add_person(
        &mut self,
        kind: RuEntityKind,
        full_name: &str,
    ) -> Result<&mut Self, RuPiiError> {
        let variants = expand_person_variants(full_name);
        if variants.is_empty() {
            return Err(RuPiiError::EmptyDictionaryEntity);
        }
        let canonical_key = format!("{}:{}", kind.semantic_tag(), full_name.trim());
        for variant in variants {
            self.push_pattern(variant, kind, &canonical_key);
        }
        Ok(self)
    }

    /// Registers a Russian organization (`ООО`, `АО`, `ИП`, etc.) with automatic quote/form variants.
    pub fn add_organization(&mut self, org_name: &str) -> Result<&mut Self, RuPiiError> {
        let (kind, variants) = expand_org_variants(org_name);
        if variants.is_empty() {
            return Err(RuPiiError::EmptyDictionaryEntity);
        }
        let canonical_key = format!("{}:{}", kind.semantic_tag(), org_name.trim());
        for variant in variants {
            self.push_pattern(variant, kind, &canonical_key);
        }
        Ok(self)
    }

    /// Registers an entity with explicit extra aliases.
    pub fn add_entity(&mut self, entity: &DictionaryEntity) -> Result<&mut Self, RuPiiError> {
        let variants = if is_org_entity(entity.kind) {
            expand_org_variants(&entity.canonical).1
        } else {
            expand_person_variants(&entity.canonical)
        };
        if variants.is_empty() && entity.extra_aliases.is_empty() {
            return Err(RuPiiError::EmptyDictionaryEntity);
        }
        let canonical_key = format!("{}:{}", entity.kind.semantic_tag(), entity.canonical.trim());
        for variant in variants {
            self.push_pattern(variant, entity.kind, &canonical_key);
        }
        for alias in &entity.extra_aliases {
            let folded = crate::domain::detectors::context::fold_lower_ru(alias.trim());
            if !folded.is_empty() {
                self.push_pattern(folded, entity.kind, &canonical_key);
            }
        }
        Ok(self)
    }

    /// Compiles all registered variants into an immutable RAM [`SessionDictionary`].
    pub fn build(mut self) -> Result<SessionDictionary, RuPiiError> {
        let automaton = if self.patterns.is_empty() {
            None
        } else {
            let ac = AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&self.patterns)
                .map_err(|_| RuPiiError::AutomatonBuildFailed)?;
            Some(ac)
        };
        let pattern_count = self.patterns.len();
        for p in &mut self.patterns {
            p.zeroize();
        }
        Ok(SessionDictionary {
            automaton,
            metas: self.metas,
            pattern_count,
        })
    }

    fn push_pattern(&mut self, pattern: String, kind: RuEntityKind, canonical_key: &str) {
        self.patterns.push(pattern);
        self.metas.push(PatternMeta {
            kind,
            canonical_key: canonical_key.to_owned(),
        });
    }
}

/// Compiled RAM-only `Aho-Corasick` session dictionary for Russian entities.
pub struct SessionDictionary {
    automaton: Option<AhoCorasick>,
    metas: Vec<PatternMeta>,
    pattern_count: usize,
}

impl SessionDictionary {
    /// Creates an empty session dictionary (zero matches).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            automaton: None,
            metas: Vec::new(),
            pattern_count: 0,
        }
    }

    /// Number of compiled inflected patterns held in RAM.
    #[must_use]
    pub const fn pattern_count(&self) -> usize {
        self.pattern_count
    }

    /// Scans `text` in linear time and returns boundary-verified matches mapped back to exact
    /// original UTF-8 byte offsets, carrying canonical keys for session-scoped referential integrity.
    #[must_use]
    pub fn find_matches(&self, text: &str) -> Vec<DetectedRuSpan> {
        let Some(ac) = &self.automaton else {
            return Vec::new();
        };
        let (folded, byte_map) = fold_with_byte_map(text);
        let mut out = Vec::new();

        for mat in ac.find_iter(&folded) {
            let (Some(&orig_start), Some(&orig_end)) =
                (byte_map.get(mat.start()), byte_map.get(mat.end()))
            else {
                continue;
            };
            if !is_left_boundary(text, orig_start) || !is_right_boundary(text, orig_end) {
                continue;
            }
            if let Some(meta) = self.metas.get(mat.pattern().as_usize()) {
                out.push(DetectedRuSpan {
                    start: orig_start,
                    end: orig_end,
                    kind: meta.kind,
                    basis: DetectionBasis::SessionDictionary,
                    canonical_key: Some(meta.canonical_key.clone()),
                });
            }
        }
        out
    }
}

impl Drop for SessionDictionary {
    fn drop(&mut self) {
        for meta in &mut self.metas {
            meta.canonical_key.zeroize();
        }
    }
}

impl std::fmt::Debug for SessionDictionary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionDictionary")
            .field("pattern_count", &self.pattern_count)
            .finish_non_exhaustive()
    }
}

fn is_org_entity(kind: RuEntityKind) -> bool {
    match kind {
        RuEntityKind::OrgOoo
        | RuEntityKind::OrgAo
        | RuEntityKind::OrgIp
        | RuEntityKind::OrgOther => true,
        RuEntityKind::InnPerson
        | RuEntityKind::InnOrg
        | RuEntityKind::Snils
        | RuEntityKind::Ogrn
        | RuEntityKind::Ogrnip
        | RuEntityKind::Kpp
        | RuEntityKind::Bik
        | RuEntityKind::BankAccountSettlement
        | RuEntityKind::BankAccountCorrespondent
        | RuEntityKind::BankCardMir
        | RuEntityKind::BankCardVisa
        | RuEntityKind::BankCardMastercard
        | RuEntityKind::PassportRf
        | RuEntityKind::PassportDeptCode
        | RuEntityKind::PhoneRf
        | RuEntityKind::OmsPolicy
        | RuEntityKind::CadastralNumber
        | RuEntityKind::PersonName
        | RuEntityKind::EmployeeName
        | RuEntityKind::PatientName
        | RuEntityKind::AddressRf
        | RuEntityKind::NetworkAddress
        | RuEntityKind::IdentityDocument
        | RuEntityKind::BirthDate => false,
    }
}

/// Folds `text` to lowercase (`ё -> е`) while recording a byte-index mapping back to `text`
/// (with sentinel entry at `folded.len() -> text.len()`).
fn fold_with_byte_map(text: &str) -> (String, Vec<usize>) {
    let mut folded = String::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len() + 1);
    for (orig_idx, ch) in text.char_indices() {
        for lower in ch.to_lowercase() {
            let mapped_ch = if lower == 'ё' { 'е' } else { lower };
            let start_len = folded.len();
            folded.push(mapped_ch);
            for _ in start_len..folded.len() {
                map.push(orig_idx);
            }
        }
    }
    map.push(text.len());
    (folded, map)
}
