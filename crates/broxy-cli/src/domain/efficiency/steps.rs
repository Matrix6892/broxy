//! Explicit step outcome counts, coverage shares, and exact `u128` Manski `first_pass` bounds.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    Step,
    wide::{RatioBounds, fit_u64, ratio_u128},
};

/// Exact `u128` step counts summed across a reporting window before `u64` saturation.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExactSteps {
    pub(super) first_pass: u128,
    pub(super) recovered: u128,
    pub(super) unresolved: u128,
    pub(super) abandoned: u128,
    pub(super) unknown: u128,
}

impl ExactSteps {
    pub(super) fn add_day(&mut self, steps: &BTreeMap<Step, u64>) {
        for (&step, &count) in steps {
            let n = u128::from(count);
            match step {
                Step::FirstPass => self.first_pass += n,
                Step::Recovered => self.recovered += n,
                Step::Unresolved => self.unresolved += n,
                Step::Abandoned => self.abandoned += n,
                Step::Unknown => self.unknown += n,
            }
        }
    }
}

/// Explicit step outcome counts, coverage shares, and Manski `first_pass` bounds.
/// Any window sum exceeding `u64::MAX` serializes as `null` while rates stay exact.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct StepMetrics {
    pub total: Option<u64>,
    pub evaluable: Option<u64>,
    pub solved: Option<u64>,
    pub first_pass: Option<u64>,
    pub recovered: Option<u64>,
    pub unresolved: Option<u64>,
    pub abandoned: Option<u64>,
    pub unknown: Option<u64>,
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
    pub(super) fn from_exact(exact: ExactSteps) -> Self {
        let solved = exact.first_pass + exact.recovered;
        let evaluable = solved + exact.unresolved;
        let uncertain = exact.abandoned + exact.unknown;
        let total = evaluable + uncertain;
        Self {
            first_pass_rate: ratio_u128(exact.first_pass, evaluable),
            metrics: StepMetrics {
                total: fit_u64(total),
                evaluable: fit_u64(evaluable),
                solved: fit_u64(solved),
                first_pass: fit_u64(exact.first_pass),
                recovered: fit_u64(exact.recovered),
                unresolved: fit_u64(exact.unresolved),
                abandoned: fit_u64(exact.abandoned),
                unknown: fit_u64(exact.unknown),
                coverage: ratio_u128(evaluable, total),
                abandoned_share: ratio_u128(exact.abandoned, total),
                unknown_share: ratio_u128(exact.unknown, total),
                first_pass_bounds: RatioBounds::from_u128(exact.first_pass, uncertain, total),
            },
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(super) fn from_steps(steps: &BTreeMap<Step, u64>) -> Self {
        let mut exact = ExactSteps::default();
        exact.add_day(steps);
        Self::from_exact(exact)
    }
}
