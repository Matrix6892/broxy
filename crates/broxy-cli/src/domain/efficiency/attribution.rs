//! Pure rework attribution and Manski uncertainty bounds for `efficiency1` reports.
//!
//! Computes all intermediate totals and bounds in exact `u128` arithmetic without `u64`
//! saturation; derived totals exceeding `u64::MAX` serialize explicitly as `null` (`None`).

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    Day, Operation, Purpose, Reason,
    totals::Volume,
    wide::{RatioBounds, fit_u64},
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

/// Mutually exclusive breakdown of calls within one follow-up purpose (`retry` or `drill`).
/// Derived sums exceeding `u64::MAX` serialize as `null` (`None`).
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ReworkBreakdown {
    pub calls: u64,
    pub forced: Option<u64>,
    pub planned: Option<u64>,
    pub task_fix: Option<u64>,
    pub unknown_reason: Option<u64>,
    pub unattributed: u64,
}

/// Complete, non-overlapping call attribution for one scope (`all` operations or `logs` only).
/// Derived sums exceeding `u64::MAX` serialize as `null` (`None`).
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ScopeAttribution {
    pub total_calls: Option<u64>,
    pub initial_calls: u64,
    pub verify_calls: u64,
    pub unknown_purpose_calls: u64,
    pub retry: ReworkBreakdown,
    pub drill: ReworkBreakdown,
    pub forced_rework_calls: Option<u64>,
    pub planned_check_calls: Option<u64>,
    pub task_fix_calls: Option<u64>,
    pub unknown_rework_calls: Option<u64>,
    pub unattributed_rework_calls: Option<u64>,
}

/// Joint attribution summary across all operations and log reads, with legacy coverage status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct CallAttribution {
    pub status: AttributionStatus,
    pub all: ScopeAttribution,
    pub logs: ScopeAttribution,
}

/// Attribution projection together with exact `u128`-derived bounds for `Metrics`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct AttributionSummary {
    pub(super) attribution: CallAttribution,
    pub(super) retry_bounds: RatioBounds,
    pub(super) forced_retry_bounds: RatioBounds,
    pub(super) forced_drill_bounds: RatioBounds,
    pub(super) forced_rework_bounds: RatioBounds,
    pub(super) planned_check_bounds: RatioBounds,
    pub(super) task_fix_bounds: RatioBounds,
    pub(super) log_forced_rework_bounds: RatioBounds,
}

#[derive(Default, Clone, Copy)]
struct ExactBreakdown {
    calls: u64,
    forced: u128,
    planned: u128,
    task_fix: u128,
    unknown_reason: u128,
    attributed: u128,
    unattributed: u64,
}

#[derive(Default, Clone, Copy)]
struct ExactScope {
    total_calls: u128,
    initial_calls: u64,
    verify_calls: u64,
    unknown_purpose_calls: u64,
    retry: ExactBreakdown,
    drill: ExactBreakdown,
    forced_rework: u128,
    planned_check: u128,
    task_fix: u128,
    unknown_rework: u128,
    unattributed_rework: u128,
}

fn purpose_calls(purpose: &BTreeMap<Purpose, Volume>, key: Purpose) -> u64 {
    purpose.get(&key).map_or(0, |v| v.calls)
}

fn classify_attribution_status(
    expected: (u128, u128, u128, u128),
    attributed: (u128, u128, u128, u128),
) -> AttributionStatus {
    let (retry_exp, drill_exp, log_retry_exp, log_drill_exp) = expected;
    let (retry_attr, drill_attr, log_retry_attr, log_drill_attr) = attributed;
    let total_expected = retry_exp + drill_exp;
    let total_attributed = retry_attr + drill_attr;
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

impl ExactBreakdown {
    fn from_table(
        expected_calls: u64,
        table: &BTreeMap<Operation, BTreeMap<Reason, u64>>,
        log_only: bool,
    ) -> Self {
        let mut forced = 0u128;
        let mut planned = 0u128;
        let mut task_fix = 0u128;
        let mut unknown_reason = 0u128;
        for (&op, reasons) in table {
            if log_only && !op.is_log() {
                continue;
            }
            for (&reason, &count) in reasons {
                let n = u128::from(count);
                match ReasonClass::of(reason) {
                    ReasonClass::Forced => forced += n,
                    ReasonClass::Planned => planned += n,
                    ReasonClass::TaskFix => task_fix += n,
                    ReasonClass::Unknown => unknown_reason += n,
                }
            }
        }
        let attributed = forced + planned + task_fix + unknown_reason;
        let unattributed =
            fit_u64(attributed).map_or(0, |attr| expected_calls.saturating_sub(attr));
        Self {
            calls: expected_calls,
            forced,
            planned,
            task_fix,
            unknown_reason,
            attributed,
            unattributed,
        }
    }

    fn to_report(self) -> ReworkBreakdown {
        ReworkBreakdown {
            calls: self.calls,
            forced: fit_u64(self.forced),
            planned: fit_u64(self.planned),
            task_fix: fit_u64(self.task_fix),
            unknown_reason: fit_u64(self.unknown_reason),
            unattributed: self.unattributed,
        }
    }
}

impl ExactScope {
    fn build(
        total_calls: u128,
        purpose: &BTreeMap<Purpose, Volume>,
        retry: ExactBreakdown,
        drill: ExactBreakdown,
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
            forced_rework: retry.forced + drill.forced,
            planned_check: u128::from(verify_calls) + retry.planned + drill.planned,
            task_fix: retry.task_fix + drill.task_fix,
            unknown_rework: retry.unknown_reason + drill.unknown_reason,
            unattributed_rework: u128::from(retry.unattributed) + u128::from(drill.unattributed),
        }
    }

    fn uncertainty(self) -> u128 {
        self.unknown_rework + self.unattributed_rework + u128::from(self.unknown_purpose_calls)
    }

    fn retry_bounds(self) -> RatioBounds {
        RatioBounds::from_u128(
            u128::from(self.retry.calls),
            u128::from(self.unknown_purpose_calls),
            self.total_calls,
        )
    }

    fn forced_retry_bounds(self) -> RatioBounds {
        let uncertain = self.retry.unknown_reason
            + u128::from(self.retry.unattributed)
            + u128::from(self.unknown_purpose_calls);
        RatioBounds::from_u128(self.retry.forced, uncertain, self.total_calls)
    }

    fn forced_drill_bounds(self) -> RatioBounds {
        let uncertain = self.drill.unknown_reason
            + u128::from(self.drill.unattributed)
            + u128::from(self.unknown_purpose_calls);
        RatioBounds::from_u128(self.drill.forced, uncertain, self.total_calls)
    }

    fn forced_rework_bounds(self) -> RatioBounds {
        RatioBounds::from_u128(self.forced_rework, self.uncertainty(), self.total_calls)
    }

    fn planned_check_bounds(self) -> RatioBounds {
        RatioBounds::from_u128(self.planned_check, self.uncertainty(), self.total_calls)
    }

    fn task_fix_bounds(self) -> RatioBounds {
        RatioBounds::from_u128(self.task_fix, self.uncertainty(), self.total_calls)
    }

    fn to_report(self) -> ScopeAttribution {
        ScopeAttribution {
            total_calls: fit_u64(self.total_calls),
            initial_calls: self.initial_calls,
            verify_calls: self.verify_calls,
            unknown_purpose_calls: self.unknown_purpose_calls,
            retry: self.retry.to_report(),
            drill: self.drill.to_report(),
            forced_rework_calls: fit_u64(self.forced_rework),
            planned_check_calls: fit_u64(self.planned_check),
            task_fix_calls: fit_u64(self.task_fix),
            unknown_rework_calls: fit_u64(self.unknown_rework),
            unattributed_rework_calls: fit_u64(self.unattributed_rework),
        }
    }
}

impl AttributionSummary {
    #[must_use]
    pub(super) fn from_day(day: &Day, all_calls: u128, log_calls: u128) -> Self {
        let retry_exp = purpose_calls(&day.purpose, Purpose::Retry);
        let drill_exp = purpose_calls(&day.purpose, Purpose::Drill);
        let log_retry_exp = purpose_calls(&day.log_purpose, Purpose::Retry);
        let log_drill_exp = purpose_calls(&day.log_purpose, Purpose::Drill);
        let all_retry = ExactBreakdown::from_table(retry_exp, &day.retry_reasons, false);
        let all_drill = ExactBreakdown::from_table(drill_exp, &day.drill_reasons, false);
        let log_retry = ExactBreakdown::from_table(log_retry_exp, &day.retry_reasons, true);
        let log_drill = ExactBreakdown::from_table(log_drill_exp, &day.drill_reasons, true);
        let all = ExactScope::build(all_calls, &day.purpose, all_retry, all_drill);
        let logs = ExactScope::build(log_calls, &day.log_purpose, log_retry, log_drill);
        let status = classify_attribution_status(
            (
                u128::from(retry_exp),
                u128::from(drill_exp),
                u128::from(log_retry_exp),
                u128::from(log_drill_exp),
            ),
            (
                all_retry.attributed,
                all_drill.attributed,
                log_retry.attributed,
                log_drill.attributed,
            ),
        );
        Self {
            attribution: CallAttribution {
                status,
                all: all.to_report(),
                logs: logs.to_report(),
            },
            retry_bounds: all.retry_bounds(),
            forced_retry_bounds: all.forced_retry_bounds(),
            forced_drill_bounds: all.forced_drill_bounds(),
            forced_rework_bounds: all.forced_rework_bounds(),
            planned_check_bounds: all.planned_check_bounds(),
            task_fix_bounds: all.task_fix_bounds(),
            log_forced_rework_bounds: logs.forced_rework_bounds(),
        }
    }
}
