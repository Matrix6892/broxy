//! Pure Sans-I/O Cross-Turn Quasi-Identifier Risk Accumulator (`k`-Anonymity linkage).
//!
//! Extracts coarse structural quasi-identifier categories from each turn (or OCR text),
//! stores ONLY salted opaque 64-bit hashes and saturated per-category bit counters inside
//! `broxy_vault::Zeroizing` buffers (NEVER raw PII strings), and signals escalation once
//! cumulative identifying entropy crosses the calibrated multi-category threshold.

mod extract;
mod lexicon;

use super::{
    adjudicate::{Context, Genre},
    cascade::has_suspicious_code_text_token,
};
use broxy_vault::Zeroizing;
use extract::{ExtractedSignal, extract_turn_signals};
use serde::{Deserialize, Serialize};

const CATEGORY_COUNT: usize = 6;
const MAX_BUCKETS: usize = 64;
const DEFAULT_ESCALATE_BITS: u16 = 18;
const DEFAULT_MIN_CATEGORIES: usize = 2;

/// Coarse quasi-identifier categories tracked across turns without retaining raw text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuasiCategory {
    RegionOrCity,
    RareRoleOrOrg,
    BirthYearOrAge,
    ClinicalHint,
    InitialsOrNameFragment,
    FinancialDealHint,
}

impl QuasiCategory {
    pub(super) const fn index(self) -> usize {
        match self {
            Self::RegionOrCity => 0,
            Self::RareRoleOrOrg => 1,
            Self::BirthYearOrAge => 2,
            Self::ClinicalHint => 3,
            Self::InitialsOrNameFragment => 4,
            Self::FinancialDealHint => 5,
        }
    }

    /// Conservative ceiling per category so repeating one axis alone never crosses linkage threshold.
    const fn max_bits(self) -> u16 {
        match self {
            Self::RegionOrCity
            | Self::RareRoleOrOrg
            | Self::BirthYearOrAge
            | Self::ClinicalHint
            | Self::FinancialDealHint => 10,
            Self::InitialsOrNameFragment => 12,
        }
    }
}

/// Exact sum of per-category ceilings (`5 * 10 + 12 = 62`), the highest reachable `cumulative_bits`.
pub const MAX_TOTAL_BITS: u16 = QuasiCategory::RegionOrCity.max_bits()
    + QuasiCategory::RareRoleOrOrg.max_bits()
    + QuasiCategory::BirthYearOrAge.max_bits()
    + QuasiCategory::ClinicalHint.max_bits()
    + QuasiCategory::InitialsOrNameFragment.max_bits()
    + QuasiCategory::FinancialDealHint.max_bits();

/// Session-level linkage decision returned after observing a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLinkageVerdict {
    Normal,
    Escalate,
}

/// Configurable thresholds for cross-turn quasi-identifier composition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UncheckedSessionRiskConfig")]
pub struct SessionRiskConfig {
    pub escalate_bits: u16,
    pub min_categories: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UncheckedSessionRiskConfig {
    escalate_bits: u16,
    min_categories: usize,
}

impl TryFrom<UncheckedSessionRiskConfig> for SessionRiskConfig {
    type Error = &'static str;

    fn try_from(value: UncheckedSessionRiskConfig) -> Result<Self, Self::Error> {
        let cfg = Self {
            escalate_bits: value.escalate_bits,
            min_categories: value.min_categories,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

impl Default for SessionRiskConfig {
    fn default() -> Self {
        Self {
            escalate_bits: DEFAULT_ESCALATE_BITS,
            min_categories: DEFAULT_MIN_CATEGORIES,
        }
    }
}

impl SessionRiskConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.escalate_bits < 12
            || self.escalate_bits > MAX_TOTAL_BITS
            || self.min_categories < 2
            || self.min_categories > CATEGORY_COUNT
        {
            return Err("invalid session risk config");
        }
        Ok(())
    }
}

/// Opaque summary returned per turn (contains zero raw PII strings).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct TurnRiskSummary {
    pub verdict: SessionLinkageVerdict,
    pub turn_bits_added: u16,
    pub cumulative_bits: u16,
    pub distinct_categories: usize,
    pub turn_index: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaltState {
    Active,
    Cleared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BucketCapacity {
    Available,
    Saturated,
}

fn is_zero_salt(salt: &[u8; 32]) -> bool {
    salt.iter().all(|&b| b == 0)
}

/// Zero-PII-storing cross-turn risk accumulator with explicit `Zeroize` on reset and drop.
pub struct SessionRiskAccumulator {
    salt: Zeroizing<[u8; 32]>,
    state: SaltState,
    buckets: BucketCapacity,
    category_bits: Zeroizing<[u16; CATEGORY_COUNT]>,
    feature_hashes: Zeroizing<[u64; MAX_BUCKETS]>,
    bucket_count: Zeroizing<usize>,
    turn_count: Zeroizing<u32>,
    config: SessionRiskConfig,
}

impl SessionRiskAccumulator {
    /// Creates an empty accumulator keyed with a non-zero per-session 32-byte salt.
    pub fn new(salt: [u8; 32], config: SessionRiskConfig) -> Result<Self, &'static str> {
        config.validate()?;
        if is_zero_salt(&salt) {
            return Err("zero session salt forbidden");
        }
        Ok(Self {
            salt: Zeroizing::new(salt),
            state: SaltState::Active,
            buckets: BucketCapacity::Available,
            category_bits: Zeroizing::new([0u16; CATEGORY_COUNT]),
            feature_hashes: Zeroizing::new([0u64; MAX_BUCKETS]),
            bucket_count: Zeroizing::new(0),
            turn_count: Zeroizing::new(0),
            config,
        })
    }

    /// Explicitly zeroizes all internal salted digests, counters, and key material.
    /// Places the accumulator into `Cleared` state so `observe_turn` refuses all-zero salt
    /// until `reseed()` / `reset_with_salt()` installs a fresh non-zero session salt.
    pub fn reset(&mut self) {
        self.salt = Zeroizing::new([0u8; 32]);
        self.state = SaltState::Cleared;
        self.buckets = BucketCapacity::Available;
        self.category_bits = Zeroizing::new([0u16; CATEGORY_COUNT]);
        self.feature_hashes = Zeroizing::new([0u64; MAX_BUCKETS]);
        self.bucket_count = Zeroizing::new(0);
        self.turn_count = Zeroizing::new(0);
    }

    /// Zeroizes prior state and re-keys the accumulator with a fresh non-zero session salt.
    pub fn reseed(&mut self, fresh_salt: [u8; 32]) -> Result<(), &'static str> {
        self.reset();
        if is_zero_salt(&fresh_salt) {
            return Err("zero session salt forbidden");
        }
        self.salt = Zeroizing::new(fresh_salt);
        self.state = SaltState::Active;
        Ok(())
    }

    /// Alias for `reseed`: zeroizes prior state and installs a fresh non-zero session salt.
    pub fn reset_with_salt(&mut self, new_salt: [u8; 32]) -> Result<(), &'static str> {
        self.reseed(new_salt)
    }

    /// Returns `true` when every zeroizable state buffer is strictly all-zero and cleared.
    #[must_use]
    pub fn is_zeroized(&self) -> bool {
        self.state == SaltState::Cleared
            && self.buckets == BucketCapacity::Available
            && is_zero_salt(&self.salt)
            && self.category_bits.iter().all(|&b| b == 0)
            && self.feature_hashes.iter().all(|&h| h == 0)
            && *self.bucket_count == 0
            && *self.turn_count == 0
    }

    /// Total conservative identifying information bits accumulated across all categories.
    #[must_use]
    pub fn cumulative_bits(&self) -> u16 {
        self.category_bits
            .iter()
            .copied()
            .fold(0u16, u16::saturating_add)
    }

    /// Number of distinct quasi-identifier categories observed so far in this session.
    #[must_use]
    pub fn distinct_categories(&self) -> usize {
        self.category_bits.iter().filter(|&&b| b > 0).count()
    }

    /// Current session linkage verdict without mutating state.
    #[must_use]
    pub fn verdict(&self) -> SessionLinkageVerdict {
        if self.buckets == BucketCapacity::Saturated
            || (self.cumulative_bits() >= self.config.escalate_bits
                && self.distinct_categories() >= self.config.min_categories)
        {
            SessionLinkageVerdict::Escalate
        } else {
            SessionLinkageVerdict::Normal
        }
    }

    /// Observes a single dialogue turn (plain text or OCR transcript) and updates cumulative risk.
    /// Fails closed if called after `reset()` without reseeding a non-zero salt.
    pub fn observe_turn(
        &mut self,
        text: &str,
        ctx: Option<Context>,
    ) -> Result<TurnRiskSummary, &'static str> {
        if self.state != SaltState::Active || is_zero_salt(&self.salt) {
            return Err("session accumulator requires non-zero salt after reset");
        }
        *self.turn_count = self.turn_count.saturating_add(1);
        let before = self.cumulative_bits();
        let skip_clean_code = ctx.is_some_and(|c| {
            c.genre == Genre::Code && !has_suspicious_code_text_token(text, Genre::Code)
        });
        if !skip_clean_code {
            let mut signals = [None; CATEGORY_COUNT];
            extract_turn_signals(text, ctx, &self.salt, &mut signals);
            for signal in signals.into_iter().flatten() {
                self.record_signal(signal);
            }
        }
        let cumulative_bits = self.cumulative_bits();
        Ok(TurnRiskSummary {
            verdict: self.verdict(),
            turn_bits_added: cumulative_bits.saturating_sub(before),
            cumulative_bits,
            distinct_categories: self.distinct_categories(),
            turn_index: *self.turn_count,
        })
    }

    fn record_signal(&mut self, signal: ExtractedSignal) {
        let count = (*self.bucket_count).min(MAX_BUCKETS);
        let seen = self
            .feature_hashes
            .get(..count)
            .is_some_and(|slice| slice.contains(&signal.bucket_tag));
        if seen {
            return;
        }
        let Some(slot) = self.feature_hashes.get_mut(count) else {
            // Fail closed once deduplication capacity is exhausted without double-counting points.
            self.buckets = BucketCapacity::Saturated;
            return;
        };
        *slot = signal.bucket_tag;
        *self.bucket_count = count + 1;
        if let Some(cat_bits) = self.category_bits.get_mut(signal.category.index()) {
            let cap = signal.category.max_bits();
            *cat_bits = cat_bits.saturating_add(signal.bits).min(cap);
        }
    }
}
