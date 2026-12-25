//! Automatic factual action classes and strict missing-purpose bounds for `efficiency1` reports.
//!
//! Partitions all 16 `Operation` variants into four disjoint factual classes without inferring
//! intent from operation kind, `--raw`, or child exit status. Exact `logs` vs `non_logs` missing
//! purpose counts and sharp Fréchet-Hoeffding bounds for non-log classes are computed in `u128`
//! before `u64` saturation; incomplete or contradictory inputs never fabricate zeroes.

use std::collections::BTreeMap;

mod consistency;

use serde::Serialize;

pub use super::wide::CountBounds;
use super::wide::{
    DayAccounting, ExactPurposes, ExactWindow, FollowupIntegrity, RatioBounds, fit_u64, ratio_u128,
};
use super::{Day, Operation, Reason};

/// Mutually exclusive, collectively exhaustive factual action classes derived from `Operation`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    CommandRun,
    LogRead,
    Scan,
    LocalCompute,
}

impl ActionClass {
    /// Classifies every `Operation` variant into exactly one factual action class.
    #[must_use]
    pub const fn of(op: Operation) -> Self {
        match op {
            Operation::Run | Operation::RunTriage | Operation::Raw | Operation::RawStdin => {
                Self::CommandRun
            }
            Operation::Grep
            | Operation::GrepRaw
            | Operation::Slice
            | Operation::SliceRaw
            | Operation::SliceBudget
            | Operation::GrepView
            | Operation::GrepViewRaw
            | Operation::LogTriage => Self::LogRead,
            Operation::Scan => Self::Scan,
            Operation::Handoff | Operation::Project | Operation::Reconcile => Self::LocalCompute,
        }
    }
}

/// Consistency state of `purpose` and `log_purpose` counters relative to `operations`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PurposeCoverageStatus {
    Complete,
    Partial,
    Unavailable,
    Inconsistent,
}

/// Factual volume and missing-purpose bounds for one disjoint action class.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct ActionClassMetrics {
    pub calls: Option<u64>,
    pub complete: Option<u64>,
    pub share: Option<f64>,
    pub missing_purpose_calls: CountBounds,
    pub missing_purpose_share: RatioBounds,
    pub share_of_missing_purpose: RatioBounds,
}

/// Exact missing-purpose accounting for one scope (`all`, `logs`, or `non_logs`).
#[derive(Default, Clone, Copy, Debug, PartialEq, Serialize)]
pub struct PurposeGapScope {
    pub calls: Option<u64>,
    pub labeled_calls: Option<u64>,
    pub missing_calls: Option<u64>,
    pub missing_share: Option<f64>,
    pub share_of_missing: Option<f64>,
}

/// Exact missing-purpose decomposition across all operations, `logs`, and `non_logs`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct MissingPurposeSummary {
    pub status: PurposeCoverageStatus,
    pub all: PurposeGapScope,
    pub logs: PurposeGapScope,
    pub non_logs: PurposeGapScope,
}

/// Compact automatic action breakdown and missing-purpose localization for one report window.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct ActionMetrics {
    pub total_calls: Option<u64>,
    pub command_run: ActionClassMetrics,
    pub log_read: ActionClassMetrics,
    pub scan: ActionClassMetrics,
    pub local_compute: ActionClassMetrics,
    pub missing_purpose: MissingPurposeSummary,
}

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
struct ClassTotals {
    calls: u128,
    complete: u128,
    followups: u128,
}

/// Pre-saturation `u128` per-class action sums and per-day accounting closure across a window.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExactActionWindow {
    command_run: ClassTotals,
    log_read: ClassTotals,
    scan: ClassTotals,
    local_compute: ClassTotals,
    all_purpose: DayAccounting,
    log_purpose: DayAccounting,
    followup: FollowupIntegrity,
}

impl ExactActionWindow {
    pub(super) fn add_day(&mut self, day: &Day) {
        let (all_calls, log_calls) = self.add_operations(day);
        let purpose = ExactPurposes::from_map(&day.purpose);
        let log_purpose = ExactPurposes::from_map(&day.log_purpose);
        let (all_st, log_st) = day_accounting(all_calls, log_calls, purpose, log_purpose);
        self.all_purpose = self.all_purpose.max(all_st);
        self.log_purpose = self.log_purpose.max(log_st);
        let day_followup = self.add_followups(day, purpose, log_purpose);
        self.followup = self.followup.max(day_followup);
    }

    fn class_mut(&mut self, class: ActionClass) -> &mut ClassTotals {
        match class {
            ActionClass::CommandRun => &mut self.command_run,
            ActionClass::LogRead => &mut self.log_read,
            ActionClass::Scan => &mut self.scan,
            ActionClass::LocalCompute => &mut self.local_compute,
        }
    }

    fn add_operations(&mut self, day: &Day) -> (u128, u128) {
        let (mut all, mut logs) = (0u128, 0u128);
        for (&op, totals) in &day.operations {
            let calls = u128::from(totals.calls);
            let class = ActionClass::of(op);
            all += calls;
            if class == ActionClass::LogRead {
                logs += calls;
            }
            let entry = self.class_mut(class);
            entry.calls += calls;
            entry.complete += u128::from(totals.complete);
        }
        (all, logs)
    }

    fn add_followups(
        &mut self,
        day: &Day,
        p: ExactPurposes,
        lp: ExactPurposes,
    ) -> FollowupIntegrity {
        let mut by_op = BTreeMap::new();
        let (lr, nlr) = self.sum_table(&day.retry_reasons, &mut by_op);
        let (ld, nld) = self.sum_table(&day.drill_reasons, &mut by_op);
        let ops_ok = by_op
            .into_iter()
            .all(|(op, n)| n <= day.operations.get(&op).map_or(0, |t| u128::from(t.calls)));
        let non_log_ok = p.retry.checked_sub(lp.retry).is_some_and(|a| nlr <= a)
            && p.drill.checked_sub(lp.drill).is_some_and(|a| nld <= a);
        let reasons_ok = consistency::fits(day, p, lp);
        if ops_ok && lr <= lp.retry && ld <= lp.drill && non_log_ok && reasons_ok {
            FollowupIntegrity::Consistent
        } else {
            FollowupIntegrity::Inconsistent
        }
    }

    fn sum_table(
        &mut self,
        table: &BTreeMap<Operation, BTreeMap<Reason, u64>>,
        by_op: &mut BTreeMap<Operation, u128>,
    ) -> (u128, u128) {
        let (mut logs, mut non_logs) = (0u128, 0u128);
        for (&op, reasons) in table {
            let sum = reasons.values().fold(0u128, |acc, &n| acc + u128::from(n));
            if sum == 0 {
                continue;
            }
            *by_op.entry(op).or_default() += sum;
            let class = ActionClass::of(op);
            self.class_mut(class).followups += sum;
            *(if class == ActionClass::LogRead {
                &mut logs
            } else {
                &mut non_logs
            }) += sum;
        }
        (logs, non_logs)
    }

    fn capacity(self, totals: ClassTotals) -> Option<u128> {
        match self.followup {
            FollowupIntegrity::Consistent => totals.calls.checked_sub(totals.followups),
            FollowupIntegrity::Inconsistent => Some(totals.calls),
        }
    }
}

fn day_accounting(
    all_calls: u128,
    log_calls: u128,
    purpose: ExactPurposes,
    log_purpose: ExactPurposes,
) -> (DayAccounting, DayAccounting) {
    let all_st = DayAccounting::compare(purpose.total(), all_calls);
    let log_st = DayAccounting::compare(log_purpose.total(), log_calls);
    if !purpose.contains(log_purpose) || all_st.max(log_st) == DayAccounting::Contradictory {
        return (DayAccounting::Contradictory, DayAccounting::Contradictory);
    }
    (all_st, log_st)
}

fn classify_status(exact: &ExactWindow, all_calls: u128) -> PurposeCoverageStatus {
    match exact.actions.all_purpose.max(exact.actions.log_purpose) {
        DayAccounting::Contradictory => PurposeCoverageStatus::Inconsistent,
        DayAccounting::Exact => PurposeCoverageStatus::Complete,
        DayAccounting::Incomplete
            if all_calls > 0 && exact.purpose.total() == 0 && exact.log_purpose.total() == 0 =>
        {
            PurposeCoverageStatus::Unavailable
        }
        DayAccounting::Incomplete => PurposeCoverageStatus::Partial,
    }
}

type ScopePair = Option<(u128, u128)>;
type BoundPair = Option<(u128, u128)>;

fn scope_pairs(
    exact: &ExactWindow,
    status: PurposeCoverageStatus,
) -> (ScopePair, ScopePair, ScopePair) {
    let all = (exact.purpose.known(), exact.purpose.unknown);
    let logs = (exact.log_purpose.known(), exact.log_purpose.unknown);
    match status {
        PurposeCoverageStatus::Complete => (
            Some(all),
            Some(logs),
            all.0.checked_sub(logs.0).zip(all.1.checked_sub(logs.1)),
        ),
        PurposeCoverageStatus::Partial => (
            (exact.actions.all_purpose == DayAccounting::Exact).then_some(all),
            (exact.actions.log_purpose == DayAccounting::Exact).then_some(logs),
            None,
        ),
        PurposeCoverageStatus::Unavailable | PurposeCoverageStatus::Inconsistent => {
            (None, None, None)
        }
    }
}

fn non_log_bounds(a: ExactActionWindow, non_log_p: ScopePair) -> (BoundPair, BoundPair, BoundPair) {
    let Some((_, miss)) = non_log_p else {
        return (None, None, None);
    };
    let (Some(rc), Some(sc), Some(lc)) = (
        a.capacity(a.command_run),
        a.capacity(a.scan),
        a.capacity(a.local_compute),
    ) else {
        return (None, None, None);
    };
    let bound = |own: u128, other: u128| {
        let (lo, hi) = (miss.saturating_sub(other), own.min(miss));
        (lo <= hi).then_some((lo, hi))
    };
    (bound(rc, sc + lc), bound(sc, rc + lc), bound(lc, rc + sc))
}

fn gap_scope(calls: u128, pair: ScopePair, all_missing: Option<u128>) -> PurposeGapScope {
    let mut out = PurposeGapScope {
        calls: fit_u64(calls),
        ..PurposeGapScope::default()
    };
    if let Some((labeled, missing)) = pair {
        out.labeled_calls = fit_u64(labeled);
        out.missing_calls = fit_u64(missing);
        out.missing_share = ratio_u128(missing, calls);
        out.share_of_missing = all_missing.and_then(|tot| ratio_u128(missing, tot));
    }
    out
}

fn class_metrics(
    class: ClassTotals,
    all_calls: u128,
    bounds: BoundPair,
    all_missing: Option<u128>,
) -> ActionClassMetrics {
    let (calls_b, share_b, gap_b) = bounds.map_or_else(Default::default, |(lo, hi)| {
        let spread = hi.saturating_sub(lo);
        let gap = all_missing.map_or_else(RatioBounds::default, |m| {
            RatioBounds::from_u128(lo, spread, m)
        });
        (
            CountBounds::from_u128(lo, hi),
            RatioBounds::from_u128(lo, spread, class.calls),
            gap,
        )
    });
    ActionClassMetrics {
        calls: fit_u64(class.calls),
        complete: fit_u64(class.complete),
        share: ratio_u128(class.calls, all_calls),
        missing_purpose_calls: calls_b,
        missing_purpose_share: share_b,
        share_of_missing_purpose: gap_b,
    }
}

impl ActionMetrics {
    #[must_use]
    pub(super) fn from_exact(exact: &ExactWindow) -> Self {
        let a = exact.actions;
        let non_log = a.command_run.calls + a.scan.calls + a.local_compute.calls;
        let all = non_log + a.log_read.calls;
        let status = classify_status(exact, all);
        let (all_p, log_p, non_log_p) = scope_pairs(exact, status);
        let all_miss = all_p.map(|(_, m)| m);
        let (run_b, scan_b, local_b) = non_log_bounds(a, non_log_p);
        let log_b = log_p.map(|(_, m)| (m, m));
        Self {
            total_calls: fit_u64(all),
            command_run: class_metrics(a.command_run, all, run_b, all_miss),
            log_read: class_metrics(a.log_read, all, log_b, all_miss),
            scan: class_metrics(a.scan, all, scan_b, all_miss),
            local_compute: class_metrics(a.local_compute, all, local_b, all_miss),
            missing_purpose: MissingPurposeSummary {
                status,
                all: gap_scope(all, all_p, all_miss),
                logs: gap_scope(a.log_read.calls, log_p, all_miss),
                non_logs: gap_scope(non_log, non_log_p, all_miss),
            },
        }
    }
}
