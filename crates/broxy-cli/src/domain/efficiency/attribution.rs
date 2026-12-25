//! Pure rework attribution and Manski uncertainty bounds for `efficiency1` reports.
//!
//! Computes all intermediate totals and bounds in exact `u128` arithmetic without `u64`
//! saturation; derived totals exceeding `u64::MAX` serialize explicitly as `null` (`None`).

use serde::Serialize;

use super::{
    Reason,
    wide::{ExactPurposes, ExactReasonBuckets, ExactWindow, RatioBounds, fit_u64},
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
/// Any window sum exceeding `u64::MAX` serializes explicitly as `null` (`None`).
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ReworkBreakdown {
    pub calls: Option<u64>,
    pub forced: Option<u64>,
    pub planned: Option<u64>,
    pub task_fix: Option<u64>,
    pub unknown_reason: Option<u64>,
    pub unattributed: Option<u64>,
}

/// Complete, non-overlapping call attribution for one scope (`all` operations or `logs` only).
/// Any window sum exceeding `u64::MAX` serializes explicitly as `null` (`None`).
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ScopeAttribution {
    pub total_calls: Option<u64>,
    pub initial_calls: Option<u64>,
    pub verify_calls: Option<u64>,
    pub unknown_purpose_calls: Option<u64>,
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
    calls: u128,
    forced: u128,
    planned: u128,
    task_fix: u128,
    unknown_reason: u128,
    attributed: u128,
    unattributed: u128,
}

#[derive(Default, Clone, Copy)]
struct ExactScope {
    total_calls: u128,
    initial_calls: u128,
    verify_calls: u128,
    unknown_purpose_calls: u128,
    retry: ExactBreakdown,
    drill: ExactBreakdown,
    forced_rework: u128,
    planned_check: u128,
    task_fix: u128,
    unknown_rework: u128,
    unattributed_rework: u128,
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
    fn from_buckets(expected_calls: u128, buckets: ExactReasonBuckets) -> Self {
        let attributed = buckets.attributed();
        Self {
            calls: expected_calls,
            forced: buckets.forced,
            planned: buckets.planned,
            task_fix: buckets.task_fix,
            unknown_reason: buckets.unknown_reason,
            attributed,
            unattributed: expected_calls.saturating_sub(attributed),
        }
    }

    fn to_report(self) -> ReworkBreakdown {
        ReworkBreakdown {
            calls: fit_u64(self.calls),
            forced: fit_u64(self.forced),
            planned: fit_u64(self.planned),
            task_fix: fit_u64(self.task_fix),
            unknown_reason: fit_u64(self.unknown_reason),
            unattributed: fit_u64(self.unattributed),
        }
    }
}

impl ExactScope {
    fn build(
        total_calls: u128,
        purposes: ExactPurposes,
        retry: ExactBreakdown,
        drill: ExactBreakdown,
    ) -> Self {
        Self {
            total_calls,
            initial_calls: purposes.initial,
            verify_calls: purposes.verify,
            unknown_purpose_calls: purposes.unknown,
            retry,
            drill,
            forced_rework: retry.forced + drill.forced,
            planned_check: purposes.verify + retry.planned + drill.planned,
            task_fix: retry.task_fix + drill.task_fix,
            unknown_rework: retry.unknown_reason + drill.unknown_reason,
            unattributed_rework: retry.unattributed + drill.unattributed,
        }
    }

    fn uncertainty(self) -> u128 {
        self.unknown_rework + self.unattributed_rework + self.unknown_purpose_calls
    }

    fn retry_bounds(self) -> RatioBounds {
        RatioBounds::from_u128(
            self.retry.calls,
            self.unknown_purpose_calls,
            self.total_calls,
        )
    }

    fn forced_retry_bounds(self) -> RatioBounds {
        let uncertain =
            self.retry.unknown_reason + self.retry.unattributed + self.unknown_purpose_calls;
        RatioBounds::from_u128(self.retry.forced, uncertain, self.total_calls)
    }

    fn forced_drill_bounds(self) -> RatioBounds {
        let uncertain =
            self.drill.unknown_reason + self.drill.unattributed + self.unknown_purpose_calls;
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
            initial_calls: fit_u64(self.initial_calls),
            verify_calls: fit_u64(self.verify_calls),
            unknown_purpose_calls: fit_u64(self.unknown_purpose_calls),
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
    pub(super) fn from_exact(exact: &ExactWindow) -> Self {
        let retry_exp = exact.purpose.retry;
        let drill_exp = exact.purpose.drill;
        let log_retry_exp = exact.log_purpose.retry;
        let log_drill_exp = exact.log_purpose.drill;
        let all_retry = ExactBreakdown::from_buckets(retry_exp, exact.all_retry);
        let all_drill = ExactBreakdown::from_buckets(drill_exp, exact.all_drill);
        let log_retry = ExactBreakdown::from_buckets(log_retry_exp, exact.log_retry);
        let log_drill = ExactBreakdown::from_buckets(log_drill_exp, exact.log_drill);
        let all = ExactScope::build(exact.volumes.all_calls, exact.purpose, all_retry, all_drill);
        let logs = ExactScope::build(
            exact.volumes.logs_calls,
            exact.log_purpose,
            log_retry,
            log_drill,
        );
        let status = classify_attribution_status(
            (retry_exp, drill_exp, log_retry_exp, log_drill_exp),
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
