//! Pure Sans-I/O shared quasi-identifier categories, lexicons, and feature extraction
//! for cross-turn linkage risk tracking (`broxy-proxy` and `broxy-gate2d`).
//!
//! Stores zero raw PII strings and retains zero mutable state; each consumer supplies
//! its own keyed bucket tagger (e.g. HMAC-SHA256 in `broxy-proxy`, SHA-256 in `broxy-gate2d`)
//! and owns its own session accumulator lifecycle.

mod extract;
mod lexicon;

use serde::{Deserialize, Serialize};

pub use extract::{extract_turn_signals, is_eponym_word};
pub use lexicon::{REGION_OR_CITY_EXACT, REGION_OR_CITY_STEMS};

/// Number of coarse quasi-identifier categories tracked across turns.
pub const CATEGORY_COUNT: usize = 6;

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
    #[must_use]
    pub const fn index(self) -> usize {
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
    #[must_use]
    pub const fn max_bits(self) -> u16 {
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

/// Opaque keyed signal emitted by the pure extractor for a single quasi-identifier category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtractedSignal<T> {
    pub category: QuasiCategory,
    pub bucket_tag: T,
    pub bits: u16,
}

/// Keeps the highest-weight signal in `slot` (strictly preserving earlier ties).
pub fn push_best<T>(slot: &mut Option<ExtractedSignal<T>>, candidate: ExtractedSignal<T>) {
    match slot {
        Some(existing) if existing.bits >= candidate.bits => {}
        Some(_) | None => *slot = Some(candidate),
    }
}
