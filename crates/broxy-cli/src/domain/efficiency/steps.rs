//! Explicit step outcome counts, coverage shares, and exact `u128` Manski `first_pass` bounds.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    Step,
    wide::{RatioBounds, fit_u64, ratio_u128},
};

/// Explicit step outcome counts, coverage shares, and Manski `first_pass` bounds.
/// Derived sums (`total`, `evaluable`, `solved`) exceeding `u64::MAX` serialize as `null`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct StepMetrics {
    pub total: Option<u64>,
    pub evaluable: Option<u64>,
    pub solved: Option<u64>,
    pub first_pass: u64,
    pub recovered: u64,
    pub unresolved: u64,
    pub abandoned: u64,
    pub unknown: u64,
    pub coverage: Option<f64>,
    pub abandoned_share: Option<f64>,
    pub unknown_share: Option<f64>,
    pub first_pass_bounds: RatioBounds,
}

/// Step metrics paired with the exact `u128`-derived legacy `first_pass_rate`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct StepSummary {
    pub(super) metrics: StepMetrics,
    pub(super) first_pass_rate: Option<f64>,
}

impl StepSummary {
    #[must_use]
    pub(super) fn from_steps(steps: &BTreeMap<Step, u64>) -> Self {
        let count = |key| steps.get(&key).copied().unwrap_or(0);
        let first_pass = count(Step::FirstPass);
        let recovered = count(Step::Recovered);
        let unresolved = count(Step::Unresolved);
        let abandoned = count(Step::Abandoned);
        let unknown = count(Step::Unknown);
        let solved = u128::from(first_pass) + u128::from(recovered);
        let evaluable = solved + u128::from(unresolved);
        let uncertain = u128::from(abandoned) + u128::from(unknown);
        let total = evaluable + uncertain;
        Self {
            first_pass_rate: ratio_u128(u128::from(first_pass), evaluable),
            metrics: StepMetrics {
                total: fit_u64(total),
                evaluable: fit_u64(evaluable),
                solved: fit_u64(solved),
                first_pass,
                recovered,
                unresolved,
                abandoned,
                unknown,
                coverage: ratio_u128(evaluable, total),
                abandoned_share: ratio_u128(u128::from(abandoned), total),
                unknown_share: ratio_u128(u128::from(unknown), total),
                first_pass_bounds: RatioBounds::from_u128(u128::from(first_pass), uncertain, total),
            },
        }
    }
}
