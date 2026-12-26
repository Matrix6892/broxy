//! Exact `u128` per-shard window aggregation and per-axis Manski uncertainty bounds for `log_views`.

mod volume;
use volume::LogTotals;

use std::collections::{BTreeMap, BTreeSet};

use super::closure::{AxisGap, check_day_closure, legacy_triple};
use super::{
    LogViewDay, LogViewHistory, LogViewKind, LogViewMetrics, LogViewSlice, LogViewStatus,
    LogViewSummary, LogViewTotals,
};
use crate::domain::efficiency::{
    Day, History, Reason,
    attribution::ReasonClass,
    wide::{RatioBounds, fit_u64},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ExactKind {
    calls: u128,
    complete: u128,
    output_bytes: Option<u128>,
    forced: u128,
    planned: u128,
    task_fix: u128,
    unknown_rework: u128,
}

impl Default for ExactKind {
    fn default() -> Self {
        Self {
            calls: 0,
            complete: 0,
            output_bytes: Some(0),
            forced: 0,
            planned: 0,
            task_fix: 0,
            unknown_rework: 0,
        }
    }
}

impl ExactKind {
    fn add_totals(&mut self, totals: LogViewTotals, gap: AxisGap) {
        self.calls += u128::from(totals.calls);
        self.complete += u128::from(totals.complete);
        self.output_bytes = if totals.output_bytes == u64::MAX && gap == AxisGap::Saturated {
            None
        } else {
            self.output_bytes.map(|b| b + u128::from(totals.output_bytes))
        };
    }

    fn add_reasons(&mut self, reasons: &BTreeMap<Reason, u64>) {
        for (&reason, &count) in reasons {
            let n = u128::from(count);
            match ReasonClass::of(reason) {
                ReasonClass::Forced => self.forced += n,
                ReasonClass::Planned => self.planned += n,
                ReasonClass::TaskFix => self.task_fix += n,
                ReasonClass::Unknown => self.unknown_rework += n,
            }
        }
    }

    fn combine(self, other: Self) -> Self {
        Self {
            calls: self.calls + other.calls,
            complete: self.complete + other.complete,
            output_bytes: self.output_bytes.zip(other.output_bytes).map(|(a, b)| a + b),
            forced: self.forced + other.forced,
            planned: self.planned + other.planned,
            task_fix: self.task_fix + other.task_fix,
            unknown_rework: self.unknown_rework + other.unknown_rework,
        }
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct ExactTriple {
    pub(super) calls: u128,
    pub(super) complete: u128,
    pub(super) output_bytes: u128,
}

impl ExactTriple {
    #[must_use]
    pub(super) const fn is_valid(self) -> bool {
        self.complete <= self.calls && (self.complete > 0 || self.output_bytes == 0)
    }
}

/// Per-axis `u128` legacy and unattributed-gap accumulator isolating `u64` saturation by axis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AxisTotal {
    Exact { legacy: u128, gap: u128 },
    Saturated { legacy: u128 },
}

impl Default for AxisTotal {
    fn default() -> Self {
        Self::Exact { legacy: 0, gap: 0 }
    }
}

impl AxisTotal {
    fn add(&mut self, legacy: u128, gap: AxisGap) {
        *self = match (*self, gap) {
            (
                Self::Exact {
                    legacy: acc_l,
                    gap: acc_g,
                },
                AxisGap::Exact(rem),
            ) => Self::Exact {
                legacy: acc_l + legacy,
                gap: acc_g + rem,
            },
            (
                Self::Exact {
                    legacy: acc_l,
                    gap: _,
                },
                AxisGap::Saturated,
            )
            | (
                Self::Saturated { legacy: acc_l },
                AxisGap::Exact(_) | AxisGap::Saturated,
            ) => Self::Saturated {
                legacy: acc_l + legacy,
            },
        };
    }

    const fn exact_legacy(self) -> Option<u128> {
        match self {
            Self::Exact { legacy, .. } => Some(legacy),
            Self::Saturated { .. } => None,
        }
    }

    const fn exact_gap(self) -> Option<u128> {
        match self {
            Self::Exact { gap, .. } => Some(gap),
            Self::Saturated { .. } => None,
        }
    }

    const fn total_legacy(self) -> u128 {
        match self {
            Self::Exact { legacy, .. } | Self::Saturated { legacy } => legacy,
        }
    }
}

/// Pre-saturation `u128` accumulator over per-shard per-day `(Day, LogViewDay)` pairs.
#[derive(Default)]
pub(in crate::domain::efficiency) struct LogViewAccumulator {
    merged: LogViewDay,
    logs: LogTotals,
    calls: AxisTotal,
    complete: AxisTotal,
    output_bytes: AxisTotal,
    grep_view: ExactKind,
    facts_key_only: ExactKind,
    facts_projected: ExactKind,
    accounting: LogViewStatus,
}

impl LogViewAccumulator {
    pub(in crate::domain::efficiency) fn add_shards(
        &mut self,
        shards: &[(&History, &LogViewHistory)],
        today: u64,
        days: u64,
    ) {
        let window = today.saturating_sub(days.saturating_sub(1))..=today;
        for &(eff_shard, facts_shard) in shards {
            let mut dates = BTreeSet::new();
            for &date in eff_shard.keys().chain(facts_shard.keys()) {
                if window.contains(&date) {
                    dates.insert(date);
                }
            }
            for date in dates {
                self.add_day(eff_shard.get(&date), facts_shard.get(&date));
            }
        }
    }

    pub(in crate::domain::efficiency) fn add_day(
        &mut self,
        eff: Option<&Day>,
        facts: Option<&LogViewDay>,
    ) {
        let mut legacy = legacy_triple(eff);
        if let Some(day) = facts {
            self.merged.merge_for_report(day);
        }
        let mut gaps = match check_day_closure(eff, legacy, facts) {
            Ok(gaps) => gaps,
            Err(status) => {
                self.accounting = self.accounting.max(status);
                return;
            }
        };
        if let Some(day) = eff {
            let Some(logs) = LogTotals::from_day(day) else {
                self.accounting = LogViewStatus::Inconsistent;
                return;
            };
            self.logs.add(logs);
            if gaps.output_bytes == AxisGap::Saturated
                && gaps.complete == AxisGap::Exact(0)
                && let Some(known) = facts.and_then(|f| logs.correction(day, f))
            {
                if let Some((kind, extra)) = known.excess {
                    let row = self.kind_mut(kind);
                    row.output_bytes = row.output_bytes.map(|n| n + extra);
                }
                legacy.output_bytes = known.total;
                gaps.output_bytes = AxisGap::Exact(0);
            }
        }
        if let Some(day) = facts {
            self.add_facts_exact(day, gaps.output_bytes);
        }
        if [gaps.calls, gaps.complete, gaps.output_bytes] != [AxisGap::Exact(0); 3] {
            self.accounting = self.accounting.max(LogViewStatus::Partial);
        }
        self.calls.add(legacy.calls, gaps.calls);
        self.complete.add(legacy.complete, gaps.complete);
        self.output_bytes.add(legacy.output_bytes, gaps.output_bytes);
    }

    fn add_facts_exact(&mut self, day: &LogViewDay, gap: AxisGap) {
        for (&kind, &totals) in &day.views {
            self.kind_mut(kind).add_totals(totals, gap);
        }
        for (&kind, &count) in &day.verify_calls {
            self.kind_mut(kind).planned += u128::from(count);
        }
        for (&kind, reasons) in &day.retry_reasons {
            self.kind_mut(kind).add_reasons(reasons);
        }
        for (&kind, reasons) in &day.drill_reasons {
            self.kind_mut(kind).add_reasons(reasons);
        }
    }

    fn kind_mut(&mut self, kind: LogViewKind) -> &mut ExactKind {
        match kind {
            LogViewKind::GrepView => &mut self.grep_view,
            LogViewKind::LogFactsKeyOnly => &mut self.facts_key_only,
            LogViewKind::LogFactsProjected => &mut self.facts_projected,
        }
    }

    pub(in crate::domain::efficiency) fn finish(self) -> (LogViewDay, LogViewMetrics) {
        let facts_all = self.facts_key_only.combine(self.facts_projected);
        let companion_calls = self.grep_view.calls + facts_all.calls;
        let status = match self.accounting {
            LogViewStatus::Inconsistent | LogViewStatus::Unavailable => {
                return (self.merged, LogViewMetrics::unverified(self.accounting));
            }
            LogViewStatus::Complete => LogViewStatus::Complete,
            LogViewStatus::Partial
                if companion_calls == 0 && self.calls.total_legacy() > 0 =>
            {
                LogViewStatus::Unavailable
            }
            LogViewStatus::Partial => LogViewStatus::Partial,
        };
        let total_views = LogViewSummary {
            calls: self.calls.exact_legacy().and_then(fit_u64),
            complete: self.complete.exact_legacy().and_then(fit_u64),
            output_bytes: self.output_bytes.exact_legacy().and_then(fit_u64),
        };
        let unattributed = LogViewSummary {
            calls: self.calls.exact_gap().and_then(fit_u64),
            complete: self.complete.exact_gap().and_then(fit_u64),
            output_bytes: self.output_bytes.exact_gap().and_then(fit_u64),
        };
        let ctx = SliceContext {
            calls: self.calls,
            output_bytes: self.output_bytes,
            logs: self.logs,
        };
        let metrics = LogViewMetrics {
            status,
            total_views,
            grep_view: ctx.slice(self.grep_view),
            log_facts: ctx.slice(facts_all),
            log_facts_projected: ctx.slice(self.facts_projected),
            log_facts_key_only: ctx.slice(self.facts_key_only),
            unattributed,
        };
        (self.merged, metrics)
    }
}

#[derive(Clone, Copy)]
struct SliceContext {
    calls: AxisTotal,
    output_bytes: AxisTotal,
    logs: LogTotals,
}

impl SliceContext {
    fn slice(self, kind: ExactKind) -> LogViewSlice {
        let (share_of_views, share_of_logs) = match self.calls {
            AxisTotal::Exact { legacy, gap } => (
                RatioBounds::from_u128(kind.calls, gap, legacy),
                self.logs.calls.map_or_else(RatioBounds::default, |all| {
                    RatioBounds::from_u128(kind.calls, gap, all)
                }),
            ),
            AxisTotal::Saturated { .. } => (RatioBounds::default(), RatioBounds::default()),
        };
        let (byte_share_of_views, byte_share_of_logs) = match (self.output_bytes, kind.output_bytes) {
            (AxisTotal::Exact { legacy, gap }, Some(bytes)) => (
                RatioBounds::from_u128(bytes, gap, legacy),
                self.logs.bytes.map_or_else(RatioBounds::default, |all| {
                    RatioBounds::from_u128(bytes, gap, all)
                }),
            ),
            (AxisTotal::Saturated { .. }, _) | (AxisTotal::Exact { .. }, None) => {
                (RatioBounds::default(), RatioBounds::default())
            }
        };
        LogViewSlice {
            calls: fit_u64(kind.calls),
            complete: fit_u64(kind.complete),
            output_bytes: kind.output_bytes.and_then(fit_u64),
            share_of_views,
            byte_share_of_views,
            share_of_logs,
            byte_share_of_logs,
            forced_rework_calls: fit_u64(kind.forced),
            planned_check_calls: fit_u64(kind.planned),
            task_fix_calls: fit_u64(kind.task_fix),
            unknown_rework_calls: fit_u64(kind.unknown_rework),
        }
    }
}
