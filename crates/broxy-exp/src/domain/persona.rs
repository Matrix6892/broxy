//! `exp-persona`: session-salted de-identification preserving payment corridors,
//! public search mechanics, inline overrides (`!word` / `#word`), and tax/legal thresholds (INV-11).

use std::collections::{HashMap, HashSet};

use broxy_vault::SessionSalt;

mod numbers;
mod text;
use numbers::{band_large_numbers, scale_plain_amounts};
use text::{contains_word_prefix, replace_word_bounded_ci, take_inline_term};

/// Category of personal or business identifier masked by `exp-persona`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersonaKind {
    Person,
    Counterparty,
    Address,
}

impl PersonaKind {
    const fn tag_prefix(self) -> &'static str {
        match self {
            Self::Person => "@p_",
            Self::Counterparty => "@org_",
            Self::Address => "@addr_",
        }
    }

    const fn namespace(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Counterparty => "org",
            Self::Address => "addr",
        }
    }
}

/// One configured personal/business entity binding to de-identify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaEntity {
    pub kind: PersonaKind,
    pub canonical: String,
    pub aliases: Vec<String>,
}

/// Policy for numeric amounts when sensitive financial context is processed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NumericPolicy {
    /// Never distort numbers.
    KeepExact,
    /// Express amounts as coarse corridor bands when in tax/legal contexts.
    CorridorBandOnThreshold,
    /// Linearly scale amounts by `factor` ONLY when no tax/limit/legal threshold is present;
    /// falls back to keeping exact or corridor band automatically when threshold keywords appear.
    ScaleOutsideThresholds {
        factor: f64,
        use_band_on_threshold: bool,
    },
}

/// Decision recorded for numeric transformation (proves INV-11 tax-threshold protection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NumericDecision {
    Unchanged,
    ScaledSafely,
    PreservedForTaxThreshold {
        trigger_keyword: String,
    },
    BandedForTaxThreshold {
        trigger_keyword: String,
        band: String,
    },
}

/// Configuration for [`PersonaScrubber`].
#[derive(Debug, Clone, PartialEq)]
pub struct PersonaConfig {
    pub entities: Vec<PersonaEntity>,
    pub protected_public_terms: Vec<String>,
    pub numeric_policy: NumericPolicy,
}

impl Default for PersonaConfig {
    fn default() -> Self {
        Self {
            entities: Vec::new(),
            protected_public_terms: Vec::new(),
            numeric_policy: NumericPolicy::KeepExact,
        }
    }
}

/// Result of running [`PersonaScrubber::scrub`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaReport {
    pub text: String,
    pub replacements: usize,
    pub numeric_decision: NumericDecision,
}

const PROTECTED_RAILS_AND_CURRENCIES: &[&str] = &[
    "sepa", "swift", "ach", "fps", "fedwire", "wire", "iban", "bic", "target2", "chaps", "pix",
    "upi", "bacs", "zelle", "usd", "eur", "gbp", "chf", "jpy", "cad", "aud", "rub", "aed", "sgd",
    "cny", "hkd", "try", "pln", "czk", "kzt", "uah", "ils", "inr", "brl", "usdt", "usdc",
];

const TAX_AND_THRESHOLD_KEYWORDS: &[&str] = &[
    "налог",
    "ндс",
    "усн",
    "ндфл",
    "порог",
    "лимит",
    "ставка",
    "вычет",
    "штраф",
    "тамож",
    "пошлин",
    "декларац",
    "взнос",
    "прогрессивн",
    "ступен",
    "tax",
    "vat",
    "gst",
    "bracket",
    "threshold",
    "limit",
    "cap",
    "deduction",
    "exemption",
    "fine",
    "penalty",
    "customs",
    "duty",
    "tariff",
    "statutory",
    "withholding",
    "irs",
];

/// Session-scoped de-identification engine enforcing all 3 `exp-persona` privacy invariants.
pub struct PersonaScrubber {
    salt: SessionSalt,
    config: PersonaConfig,
    protected_lower: HashSet<String>,
    tag_map: HashMap<String, String>,
}

impl PersonaScrubber {
    /// Creates a new persona scrubber bound to an ephemeral per-session [`SessionSalt`].
    #[must_use]
    pub fn new(salt: SessionSalt, config: PersonaConfig) -> Self {
        let mut protected_lower: HashSet<String> = PROTECTED_RAILS_AND_CURRENCIES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for term in &config.protected_public_terms {
            protected_lower.insert(term.to_lowercase());
        }
        Self {
            salt,
            config,
            protected_lower,
            tag_map: HashMap::new(),
        }
    }

    /// De-identifies `input` while honoring inline `!mask` / `#keep` overrides,
    /// protecting payment corridors/currencies/public terms, and banning blind `* k`
    /// scaling inside tax/legal threshold contexts (detected BEFORE masking so masking a
    /// trigger word can never unlock linear scaling).
    pub fn scrub(&mut self, input: &str) -> PersonaReport {
        let pre_mask_threshold = detect_tax_threshold_keyword(input);
        let (after_inline, force_kept, inline_count) = self.apply_inline_directives(input);
        let (after_entities, entity_count) = self.apply_entity_masks(&after_inline, &force_kept);
        let threshold_kw =
            pre_mask_threshold.or_else(|| detect_tax_threshold_keyword(&after_entities));
        let (final_text, numeric_decision) =
            self.apply_numeric_policy(&after_entities, threshold_kw);

        PersonaReport {
            text: final_text,
            replacements: inline_count + entity_count,
            numeric_decision,
        }
    }

    /// Generates an ephemeral session-salted tag (never static `@P1`).
    fn ephemeral_tag(&mut self, kind: PersonaKind, canonical_key: &str) -> String {
        let map_key = format!("{}:{}", kind.namespace(), canonical_key.to_lowercase());
        if let Some(existing) = self.tag_map.get(&map_key) {
            return existing.clone();
        }
        let hex = self.salt.derive_persona_hex(kind.namespace(), &map_key);
        let tag = format!("{}{hex}", kind.tag_prefix());
        self.tag_map.insert(map_key, tag.clone());
        tag
    }

    fn apply_inline_directives(&mut self, input: &str) -> (String, HashSet<String>, usize) {
        let mut out = String::with_capacity(input.len());
        let mut force_kept = HashSet::new();
        let mut replacements = 0usize;
        let mut idx = 0usize;

        while idx < input.len() {
            let rest = input.get(idx..).unwrap_or("");
            let at_boundary = idx == 0
                || input
                    .get(..idx)
                    .and_then(|s| s.chars().next_back())
                    .is_some_and(|c| !c.is_alphanumeric() && c != '_');

            if at_boundary && let Some(first_ch) = rest.chars().next() {
                if first_ch == '!' {
                    if let Some((term, consumed)) = take_inline_term(rest.get(1..).unwrap_or("")) {
                        let tag = self.ephemeral_tag(PersonaKind::Person, &term);
                        out.push_str(&tag);
                        replacements += 1;
                        idx += 1 + consumed;
                        continue;
                    }
                } else if first_ch == '#'
                    && let Some((term, consumed)) = take_inline_term(rest.get(1..).unwrap_or(""))
                {
                    force_kept.insert(term.to_lowercase());
                    out.push_str(&term);
                    idx += 1 + consumed;
                    continue;
                }
            }

            if let Some(ch) = rest.chars().next() {
                out.push(ch);
                idx += ch.len_utf8();
            } else {
                break;
            }
        }
        (out, force_kept, replacements)
    }

    fn apply_entity_masks(&mut self, input: &str, force_kept: &HashSet<String>) -> (String, usize) {
        let mut terms: Vec<(String, PersonaKind, String)> = Vec::new();
        for entity in &self.config.entities {
            terms.push((
                entity.canonical.clone(),
                entity.kind,
                entity.canonical.clone(),
            ));
            for alias in &entity.aliases {
                terms.push((alias.clone(), entity.kind, entity.canonical.clone()));
            }
        }
        // Longest phrases first to avoid partial shadowing.
        terms.sort_by_key(|t| std::cmp::Reverse(t.0.len()));

        let mut current = input.to_string();
        let mut total_replacements = 0usize;
        for (needle, kind, canonical) in terms {
            let needle_lower = needle.to_lowercase();
            if needle.is_empty()
                || self.protected_lower.contains(&needle_lower)
                || force_kept.contains(&needle_lower)
            {
                continue;
            }
            let tag = self.ephemeral_tag(kind, &canonical);
            let (replaced, count) = replace_word_bounded_ci(&current, &needle, &tag);
            current = replaced;
            total_replacements += count;
        }
        (current, total_replacements)
    }

    fn apply_numeric_policy(
        &self,
        text: &str,
        threshold_kw: Option<String>,
    ) -> (String, NumericDecision) {
        match self.config.numeric_policy {
            NumericPolicy::KeepExact => (text.to_string(), NumericDecision::Unchanged),
            NumericPolicy::CorridorBandOnThreshold => {
                if let Some(kw) = threshold_kw {
                    let (banded, sample_band) = band_large_numbers(text);
                    let decision = match sample_band {
                        Some(band) => NumericDecision::BandedForTaxThreshold {
                            trigger_keyword: kw,
                            band,
                        },
                        None => NumericDecision::PreservedForTaxThreshold {
                            trigger_keyword: kw,
                        },
                    };
                    (banded, decision)
                } else {
                    (text.to_string(), NumericDecision::Unchanged)
                }
            }
            NumericPolicy::ScaleOutsideThresholds {
                factor,
                use_band_on_threshold,
            } => {
                // INV-11: STRICTLY FORBID blind linear scaling (* k) whenever any tax/limit/legal
                // threshold keyword was present in original or masked context.
                if let Some(kw) = threshold_kw {
                    if use_band_on_threshold {
                        let (banded, sample_band) = band_large_numbers(text);
                        let decision = match sample_band {
                            Some(band) => NumericDecision::BandedForTaxThreshold {
                                trigger_keyword: kw,
                                band,
                            },
                            None => NumericDecision::PreservedForTaxThreshold {
                                trigger_keyword: kw,
                            },
                        };
                        return (banded, decision);
                    }
                    return (
                        text.to_string(),
                        NumericDecision::PreservedForTaxThreshold {
                            trigger_keyword: kw,
                        },
                    );
                }
                if !factor.is_finite() || factor <= 0.0 {
                    return (text.to_string(), NumericDecision::Unchanged);
                }
                let scaled = scale_plain_amounts(text, factor);
                (scaled, NumericDecision::ScaledSafely)
            }
        }
    }
}

/// Detects whether `text` contains any tax, limit, or legal-threshold trigger keyword.
#[must_use]
pub fn detect_tax_threshold_keyword(text: &str) -> Option<String> {
    let lower = text.to_lowercase();
    for &kw in TAX_AND_THRESHOLD_KEYWORDS {
        if contains_word_prefix(&lower, kw) {
            return Some(kw.to_string());
        }
    }
    None
}
