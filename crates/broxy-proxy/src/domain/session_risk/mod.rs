//! Scope-local linkage of quasi-identifiers. The actor supplies time and entropy.
//! E8 lexical signals use the gate2d rules without optional model context.
//! A duplicate consumes neither capacity nor bits. A full set accepts replays,
//! but the first unrecordable item latches Saturated until expiry or burn.
//! Neither normalized text nor roles are retained.
mod table;
pub(crate) mod turns;

use broxy_ru_pii::domain::session_risk::{CATEGORY_COUNT, ExtractedSignal, extract_turn_signals};
use broxy_vault::Zeroizing;
use ring::hmac;
use serde::Deserialize;

pub use broxy_ru_pii::domain::session_risk::{MAX_TOTAL_BITS, QuasiCategory};
pub use table::SessionRiskTable;

const MAX_ATTRIBUTES: usize = 64;
pub const MAX_TURNS: usize = 1024;
type Fingerprint = [u8; 16];

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "Limits")]
pub struct SessionRiskConfig {
    escalate_bits: u16,
    min_categories: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    escalate_bits: u16,
    min_categories: usize,
}

impl TryFrom<Limits> for SessionRiskConfig {
    type Error = &'static str;
    fn try_from(limits: Limits) -> Result<Self, Self::Error> {
        Self::new(limits.escalate_bits, limits.min_categories)
    }
}

impl SessionRiskConfig {
    pub fn new(escalate_bits: u16, min_categories: usize) -> Result<Self, &'static str> {
        if !(12..=MAX_TOTAL_BITS).contains(&escalate_bits)
            || !(2..=CATEGORY_COUNT).contains(&min_categories)
        {
            return Err("invalid session risk config");
        }
        Ok(Self {
            escalate_bits,
            min_categories,
        })
    }
}

impl Default for SessionRiskConfig {
    fn default() -> Self {
        Self {
            escalate_bits: 18,
            min_categories: 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Normal,
    Escalate,
    Saturated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiskSummary {
    pub verdict: Verdict,
    pub cumulative_bits: u16,
    pub distinct_categories: usize,
    pub unique_turns: usize,
    pub unique_attributes: usize,
}

/// One highest-weight feature per category, keyed separately from turn IDs.
struct QuasiAttributeExtractor {
    salt: Zeroizing<[u8; 32]>,
}

impl QuasiAttributeExtractor {
    fn extract(&self, text: &str) -> impl Iterator<Item = ExtractedSignal<Fingerprint>> + use<> {
        let mut out = [None; CATEGORY_COUNT];
        extract_turn_signals(
            text,
            |category, key| keyed_bucket(&self.salt, category, key),
            &mut out,
        );
        out.into_iter().flatten()
    }
}

fn fingerprint(salt: &[u8; 32], domain: &[u8], label: &[u8], value: &str) -> Fingerprint {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(domain);
    ctx.update(&label.len().to_le_bytes());
    ctx.update(label);
    ctx.update(value.as_bytes());
    let tag = ctx.sign();
    let mut prefix = [0; 16];
    for (out, byte) in prefix.iter_mut().zip(tag.as_ref()) {
        *out = *byte;
    }
    prefix
}

fn keyed_bucket(salt: &[u8; 32], category: QuasiCategory, feature_key: &str) -> Fingerprint {
    fingerprint(
        salt,
        b"attribute",
        &category.index().to_le_bytes(),
        feature_key,
    )
}

pub struct SessionRiskAccumulator {
    config: SessionRiskConfig,
    extractor: QuasiAttributeExtractor,
    category_bits: Zeroizing<[u16; CATEGORY_COUNT]>,
    attributes: Zeroizing<Vec<Fingerprint>>,
    seen_turn_hashes: Zeroizing<Vec<Fingerprint>>,
    verdict: Verdict,
}

impl SessionRiskAccumulator {
    pub fn new(salt: [u8; 32], config: SessionRiskConfig) -> Result<Self, &'static str> {
        if salt == [0; 32] {
            return Err("zero session salt forbidden");
        }
        Ok(Self {
            config,
            extractor: QuasiAttributeExtractor {
                salt: Zeroizing::new(salt),
            },
            category_bits: Zeroizing::new([0; CATEGORY_COUNT]),
            attributes: Zeroizing::new(Vec::with_capacity(MAX_ATTRIBUTES)),
            seen_turn_hashes: Zeroizing::new(Vec::with_capacity(MAX_TURNS)),
            verdict: Verdict::Normal,
        })
    }

    #[must_use]
    pub fn cumulative_bits(&self) -> u16 {
        self.category_bits.iter().sum()
    }

    #[must_use]
    pub fn summary(&self) -> RiskSummary {
        RiskSummary {
            verdict: self.verdict,
            cumulative_bits: self.cumulative_bits(),
            distinct_categories: self.category_bits.iter().filter(|&&n| n != 0).count(),
            unique_turns: self.seen_turn_hashes.len(),
            unique_attributes: self.attributes.len(),
        }
    }

    /// Preserve case for initials. Use identical whitespace for the digest and extractor.
    pub fn observe_turn(&mut self, role: &str, text: &str) -> Verdict {
        if self.verdict != Verdict::Normal {
            return self.verdict;
        }
        let normalized = turns::normalize(text);
        let role = role.trim().to_ascii_lowercase();
        let id = fingerprint(&self.extractor.salt, b"turn", role.as_bytes(), &normalized);
        if normalized.is_empty() || self.seen_turn_hashes.contains(&id) {
            return self.verdict;
        }
        if self.seen_turn_hashes.len() >= MAX_TURNS {
            self.verdict = Verdict::Saturated;
            return self.verdict;
        }
        self.seen_turn_hashes.push(id);
        for signal in self.extractor.extract(&normalized) {
            self.record(signal);
            if self.verdict == Verdict::Saturated {
                return self.verdict;
            }
        }
        if self.cumulative_bits() >= self.config.escalate_bits
            && self.summary().distinct_categories >= self.config.min_categories
        {
            self.verdict = Verdict::Escalate;
        }
        self.verdict
    }

    fn record(&mut self, signal: ExtractedSignal<Fingerprint>) {
        if self.attributes.contains(&signal.bucket_tag) {
            return;
        }
        if self.attributes.len() >= MAX_ATTRIBUTES {
            self.verdict = Verdict::Saturated;
            return;
        }
        self.attributes.push(signal.bucket_tag);
        if let Some(bits) = self.category_bits.get_mut(signal.category.index()) {
            *bits = bits
                .saturating_add(signal.bits)
                .min(signal.category.max_bits());
        }
    }
}
