/// Coarse quasi-identifier categories tracked across turns without retaining raw text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
    pub(super) const fn max_bits(self) -> u16 {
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
