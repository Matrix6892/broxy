//! Pure rework attribution and Manski uncertainty bounds for `efficiency1` reports.
//!
//! Strictly derived from existing wire-compatible `Day` counters without changing on-disk schemas,
//! guessing missing labels, or double-counting calls across categories.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    Day, Operation, Purpose, Reason, Step,
    totals::{Volume, ratio},
};

/// Mutually exclusive, collectively exhaustive classification of explicit `Reason` codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonClass {
    /// Broxy/tooling-induced rework: `missing_detail`, `capture_gap`,
    /// `reference_unavailable`, `filter_failure`.
    Forced,
    /// Explicitly planned check or expected follow-up: `planned`.
    Planned,
    /// Rework caused by the command, request, or changing inputs:
    /// `child_failure`, `wrong_request`, `changed_input`.
    TaskFix,
    /// Unclassified or absent reason: `other`, `unknown`.
    Unknown,
}

/// Explicit completeness state of `retry_reasons` and `drill_reasons` relative to `purpose`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionStatus {
    /// Every `retry` and `drill` call is backed by operation × reason tables (or zero exist).
    Complete,
    /// Only a subset of `retry`/`drill` calls has table attribution (mixed legacy and new days).
    Partial,
    /// `retry`/`drill` calls exist, but operation × reason tables are empty (legacy-only data).
    Unavailable,
}

/// Inclusive `[lower, upper]` uncertainty bounds for a rate in `[0, 1]`.
/// Both endpoints are `None` if and only if the denominator is zero.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct RatioBounds {
    pub lower: Option<f64>,
    pub upper: Option<f64>,
}

/// Mutually exclusive breakdown of calls within one follow-up purpose (`retry` or `drill`).
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ReworkBreakdown {
    pub calls: u64,
    pub forced: u64,
    pub planned: u64,
    pub task_fix: u64,
    pub unknown_reason: u64,
    pub unattributed: u64,
}

/// Complete, non-overlapping call attribution for one scope (`all` operations or `logs` only).
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ScopeAttribution {
    pub total_calls: u64,
    pub initial_calls: u64,
    pub verify_calls: u64,
    pub unknown_purpose_calls: u64,
    pub retry: ReworkBreakdown,
    pub drill: ReworkBreakdown,
    pub forced_rework_calls: u64,
    pub planned_check_calls: u64,
    pub task_fix_calls: u64,
    pub unknown_rework_calls: u64,
    pub unattributed_rework_calls: u64,
}

/// Joint attribution summary across all operations and log reads, with legacy coverage status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct CallAttribution {
    pub status: AttributionStatus,
    pub all: ScopeAttribution,
    pub logs: ScopeAttribution,
}

/// Explicit step outcome counts, coverage shares, and Manski `first_pass` bounds.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct StepMetrics {
    pub total: u64,
    pub evaluable: u64,
    pub solved: u64,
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

fn purpose_calls(purpose: &BTreeMap<Purpose, Volume>, key: Purpose) -> u64 {
    purpose.get(&key).map_or(0, |v| v.calls)
}

fn classify_attribution_status(
    expected: (u64, u64, u64, u64),
    attributed: (u64, u64, u64, u64),
) -> AttributionStatus {
    let (retry_exp, drill_exp, log_retry_exp, log_drill_exp) = expected;
    let (retry_attr, drill_attr, log_retry_attr, log_drill_attr) = attributed;
    let total_expected = retry_exp.saturating_add(drill_exp);
    let total_attributed = retry_attr.saturating_add(drill_attr);
    if total_expected == 0 && total_attributed == 0 {
        AttributionStatus::Complete
    } else if total_attributed == 0 {
        AttributionStatus::Unavailable
    } else if retry_attr == retry_exp
        && drill_attr == drill_exp
        && log_retry_attr == log_retry_exp
        && log_drill_attr == log_drill_exp
    {
        AttributionStatus::Complete
    } else {
        AttributionStatus::Partial
    }
}

impl ReasonClass {
    /// Classifies each explicit `Reason` into exactly one attribution bucket.
    #[must_use]
    pub const fn of(reason: Reason) -> Self {
        match reason {
            Reason::MissingDetail
            | Reason::CaptureGap
            | Reason::ReferenceUnavailable
            | Reason::FilterFailure => Self::Forced,
            Reason::Planned => Self::Planned,
            Reason::ChildFailure | Reason::WrongRequest | Reason::ChangedInput => Self::TaskFix,
            Reason::Other | Reason::Unknown => Self::Unknown,
        }
    }
}

impl RatioBounds {
    /// Builds conservative `[lower, upper]` bounds from guaranteed, uncertain, and total counts.
    #[must_use]
    pub fn from_parts(guaranteed: u64, uncertain: u64, total: u64) -> Self {
        if total == 0 {
            return Self {
                lower: None,
                upper: None,
            };
        }
        let low = guaranteed.min(total);
        let high = guaranteed.saturating_add(uncertain).min(total);
        Self {
            lower: ratio(low, total),
            upper: ratio(high, total),
        }
    }
}

impl ReworkBreakdown {
    pub(super) fn from_table(
        expected_calls: u64,
        table: &BTreeMap<Operation, BTreeMap<Reason, u64>>,
        log_only: bool,
    ) -> (Self, u64) {
        let mut forced = 0u64;
        let mut planned = 0u64;
        let mut task_fix = 0u64;
        let mut unknown_reason = 0u64;
        for (&op, reasons) in table {
            if log_only && !op.is_log() {
                continue;
            }
            for (&reason, &count) in reasons {
                match ReasonClass::of(reason) {
                    ReasonClass::Forced => forced = forced.saturating_add(count),
                    ReasonClass::Planned => planned = planned.saturating_add(count),
                    ReasonClass::TaskFix => task_fix = task_fix.saturating_add(count),
                    ReasonClass::Unknown => unknown_reason = unknown_reason.saturating_add(count),
                }
            }
        }
        let attributed = forced
            .saturating_add(planned)
            .saturating_add(task_fix)
            .saturating_add(unknown_reason);
        let breakdown = Self {
            calls: expected_calls,
            forced,
            planned,
            task_fix,
            unknown_reason,
            unattributed: expected_calls.saturating_sub(attributed),
        };
        (breakdown, attributed)
    }
}

impl ScopeAttribution {
    pub(super) fn build(
        total_calls: u64,
        purpose: &BTreeMap<Purpose, Volume>,
        retry: ReworkBreakdown,
        drill: ReworkBreakdown,
    ) -> Self {
        let initial_calls = purpose_calls(purpose, Purpose::Initial);
        let verify_calls = purpose_calls(purpose, Purpose::Verify);
        let unknown_purpose_calls = purpose_calls(purpose, Purpose::Unknown);
        Self {
            total_calls,
            initial_calls,
            verify_calls,
            unknown_purpose_calls,
            retry,
            drill,
            forced_rework_calls: retry.forced.saturating_add(drill.forced),
            planned_check_calls: verify_calls
                .saturating_add(retry.planned)
                .saturating_add(drill.planned),
            task_fix_calls: retry.task_fix.saturating_add(drill.task_fix),
            unknown_rework_calls: retry.unknown_reason.saturating_add(drill.unknown_reason),
            unattributed_rework_calls: retry.unattributed.saturating_add(drill.unattributed),
        }
    }

    fn rework_uncertainty(&self) -> u64 {
        self.unknown_rework_calls
            .saturating_add(self.unattributed_rework_calls)
            .saturating_add(self.unknown_purpose_calls)
    }

    #[must_use]
    pub fn retry_bounds(&self) -> RatioBounds {
        RatioBounds::from_parts(self.retry.calls, self.unknown_purpose_calls, self.total_calls)
    }

    #[must_use]
    pub fn forced_retry_bounds(&self) -> RatioBounds {
        let uncertain = self
            .retry
            .unknown_reason
            .saturating_add(self.retry.unattributed)
            .saturating_add(self.unknown_purpose_calls);
        RatioBounds::from_parts(self.retry.forced, uncertain, self.total_calls)
    }

    #[must_use]
    pub fn forced_drill_bounds(&self) -> RatioBounds {
        let uncertain = self
            .drill
            .unknown_reason
            .saturating_add(self.drill.unattributed)
            .saturating_add(self.unknown_purpose_calls);
        RatioBounds::from_parts(self.drill.forced, uncertain, self.total_calls)
    }

    #[must_use]
    pub fn forced_rework_bounds(&self) -> RatioBounds {
        RatioBounds::from_parts(
            self.forced_rework_calls,
            self.rework_uncertainty(),
            self.total_calls,
        )
    }

    #[must_use]
    pub fn planned_check_bounds(&self) -> RatioBounds {
        RatioBounds::from_parts(
            self.planned_check_calls,
            self.rework_uncertainty(),
            self.total_calls,
        )
    }

    #[must_use]
    pub fn task_fix_bounds(&self) -> RatioBounds {
        RatioBounds::from_parts(
            self.task_fix_calls,
            self.rework_uncertainty(),
            self.total_calls,
        )
    }
}

impl CallAttribution {
    #[must_use]
    pub fn from_day(day: &Day, all_calls: u64, log_calls: u64) -> Self {
        let retry_exp = purpose_calls(&day.purpose, Purpose::Retry);
        let drill_exp = purpose_calls(&day.purpose, Purpose::Drill);
        let log_retry_exp = purpose_calls(&day.log_purpose, Purpose::Retry);
        let log_drill_exp = purpose_calls(&day.log_purpose, Purpose::Drill);
        let (all_retry, retry_attr) =
            ReworkBreakdown::from_table(retry_exp, &day.retry_reasons, false);
        let (all_drill, drill_attr) =
            ReworkBreakdown::from_table(drill_exp, &day.drill_reasons, false);
        let (log_retry, log_retry_attr) =
            ReworkBreakdown::from_table(log_retry_exp, &day.retry_reasons, true);
        let (log_drill, log_drill_attr) =
            ReworkBreakdown::from_table(log_drill_exp, &day.drill_reasons, true);
        Self {
            status: classify_attribution_status(
                (retry_exp, drill_exp, log_retry_exp, log_drill_exp),
                (retry_attr, drill_attr, log_retry_attr, log_drill_attr),
            ),
            all: ScopeAttribution::build(all_calls, &day.purpose, all_retry, all_drill),
            logs: ScopeAttribution::build(log_calls, &day.log_purpose, log_retry, log_drill),
        }
    }
}

impl StepMetrics {
    #[must_use]
    pub fn from_steps(steps: &BTreeMap<Step, u64>) -> Self {
        let count = |key| steps.get(&key).copied().unwrap_or(0);
        let first_pass = count(Step::FirstPass);
        let recovered = count(Step::Recovered);
        let unresolved = count(Step::Unresolved);
        let abandoned = count(Step::Abandoned);
        let unknown = count(Step::Unknown);
        let solved = first_pass.saturating_add(recovered);
        let evaluable = solved.saturating_add(unresolved);
        let uncertain = abandoned.saturating_add(unknown);
        let total = evaluable.saturating_add(uncertain);
        Self {
            total,
            evaluable,
            solved,
            first_pass,
            recovered,
            unresolved,
            abandoned,
            unknown,
            coverage: ratio(evaluable, total),
            abandoned_share: ratio(abandoned, total),
            unknown_share: ratio(unknown, total),
            first_pass_bounds: RatioBounds::from_parts(first_pass, uncertain, total),
        }
    }
}
