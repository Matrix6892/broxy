//! Quasi-identifier uniqueness risk gate before external cloud egress (Tier 2).

use super::timeline::AgeBucket;

/// High-uniqueness ICD-10 prefixes representing rare/orphan conditions in typical clinic panels.
const RARE_ICD10_PREFIXES: &[&str] = &[
    "A30", "B57", "C96", "D66", "D67", "E70", "E71", "E72", "E74", "E75", "E76", "E77", "E84",
    "G12", "G71", "Q87", "Q91", "Q92", "Q93", "Q96", "Q97", "Q99",
];

/// Input features inspected by the quasi-identifier risk gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuasiIdInput {
    pub age: Option<AgeBucket>,
    pub icd10_codes: Vec<String>,
    pub has_small_settlement_leak: bool,
    pub has_rare_occupation_leak: bool,
    pub residual_absolute_dates: usize,
    pub residual_direct_identifiers: usize,
}

/// Specific risk factor contributing to a case's re-identification score.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuasiIdFactor {
    ElderlyNinetyPlus,
    RareIcd10(String),
    SmallSettlementResidual,
    RareOccupationResidual,
    ResidualAbsoluteDate(usize),
    ResidualDirectIdentifier(usize),
}

impl QuasiIdFactor {
    #[must_use]
    pub const fn weight(&self) -> u16 {
        match self {
            Self::ElderlyNinetyPlus => 25,
            Self::RareIcd10(_) => 40,
            Self::SmallSettlementResidual => 30,
            Self::RareOccupationResidual => 25,
            Self::ResidualAbsoluteDate(_) => 50,
            Self::ResidualDirectIdentifier(_) => 100,
        }
    }
}

/// Routing decision enforced by the fail-closed quasi-identifier gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuasiIdDecision {
    /// Low uniqueness risk; eligible for Tier 2 (subject to clinic legal basis) or Tier 1.
    Low,
    /// Automatically coarsened (e.g. `>=90y`, stripped geo/occupation); emit with audit flag.
    Coarsened,
    /// Fail-closed: blocked from external cloud egress; route to local Tier 1 only.
    Blocked,
}

/// Evaluation result returned by [`assess_quasi_id_risk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuasiIdRiskReport {
    pub score: u16,
    pub decision: QuasiIdDecision,
    pub factors: Vec<QuasiIdFactor>,
    pub recommended_actions: Vec<String>,
}

/// Returns true if an ICD-10 code belongs to the rare/orphan uniqueness watch list.
#[must_use]
pub fn is_rare_icd10(code: &str) -> bool {
    let prefix = code.get(..3).unwrap_or(code).to_ascii_uppercase();
    RARE_ICD10_PREFIXES.contains(&prefix.as_str())
}

/// Computes the quasi-identifier uniqueness risk score and fail-closed egress decision.
#[must_use]
pub fn assess_quasi_id_risk(input: &QuasiIdInput) -> QuasiIdRiskReport {
    let mut factors = Vec::new();
    let mut actions = Vec::new();

    if input.age.is_some_and(AgeBucket::is_elderly_coarsened) {
        factors.push(QuasiIdFactor::ElderlyNinetyPlus);
        actions.push("coarsen age to >=90y".to_string());
    }
    if let Some(rare) = input.icd10_codes.iter().find(|c| is_rare_icd10(c)) {
        factors.push(QuasiIdFactor::RareIcd10(rare.clone()));
        actions.push(format!("flag rare ICD-10 {rare}; consider Tier 1 local model"));
    }
    if input.has_small_settlement_leak {
        factors.push(QuasiIdFactor::SmallSettlementResidual);
        actions.push("strip settlement/district before egress".to_string());
    }
    if input.has_rare_occupation_leak {
        factors.push(QuasiIdFactor::RareOccupationResidual);
        actions.push("strip employer/occupation before egress".to_string());
    }
    if input.residual_absolute_dates > 0 {
        factors.push(QuasiIdFactor::ResidualAbsoluteDate(
            input.residual_absolute_dates,
        ));
        actions.push("shift remaining absolute dates into T±Nd".to_string());
    }
    if input.residual_direct_identifiers > 0 {
        factors.push(QuasiIdFactor::ResidualDirectIdentifier(
            input.residual_direct_identifiers,
        ));
        actions.push("block cloud egress: direct identifier survived scrubbing".to_string());
    }

    let score = factors
        .iter()
        .fold(0u16, |acc, f| acc.saturating_add(f.weight()));

    let hard_block = input.residual_direct_identifiers > 0 || input.residual_absolute_dates > 0;
    let decision = if hard_block || score >= 60 {
        QuasiIdDecision::Blocked
    } else if score >= 25 {
        QuasiIdDecision::Coarsened
    } else {
        QuasiIdDecision::Low
    };

    QuasiIdRiskReport {
        score,
        decision,
        factors,
        recommended_actions: actions,
    }
}
