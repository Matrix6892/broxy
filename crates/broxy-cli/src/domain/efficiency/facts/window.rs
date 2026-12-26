//! Exact `u128` per-shard window aggregation and Manski uncertainty bounds for `log_views`.

use std::collections::{BTreeMap, BTreeSet};

use super::closure::{check_day_closure, legacy_triple};
use super::{
    LogViewDay, LogViewHistory, LogViewKind, LogViewMetrics, LogViewSlice, LogViewStatus,
    LogViewSummary, LogViewTotals,
};
use crate::domain::efficiency::{
    Day, History, Reason,
    attribution::ReasonClass,
    wide::{DayAccounting, RatioBounds, fit_u64},
};

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
struct ExactKind {
    calls: u128,
    complete: u128,
    output_bytes: u128,
    forced: u128,
    planned: u128,
    task_fix: u128,
    unknown_rework: u128,
}

impl ExactKind {
    fn add_totals(&mut self, totals: LogViewTotals) {
        self.calls += u128::from(totals.calls);
        self.complete += u128::from(totals.complete);
        self.output_bytes += u128::from(totals.output_bytes);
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
            output_bytes: self.output_bytes + other.output_bytes,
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
    fn to_summary(self) -> LogViewSummary {
        LogViewSummary {
            calls: fit_u64(self.calls),
            complete: fit_u64(self.complete),
            output_bytes: fit_u64(self.output_bytes),
        }
    }
}

/// Pre-saturation `u128` accumulator over per-shard per-day `(Day, LogViewDay)` pairs.
#[derive(Default)]
pub(in crate::domain::efficiency) struct LogViewAccumulator {
    merged: LogViewDay,
    legacy: ExactTriple,
    grep_view: ExactKind,
    facts_key_only: ExactKind,
    facts_projected: ExactKind,
    accounting: DayAccounting,
    saturated_legacy_day: bool,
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
        let legacy_day = legacy_triple(eff);
        self.legacy.calls += legacy_day.calls;
        self.legacy.complete += legacy_day.complete;
        self.legacy.output_bytes += legacy_day.output_bytes;

        if let Some(day) = facts {
            self.merged.merge(day);
            self.add_facts_exact(day);
        }
        let (state, saturated) = check_day_closure(eff, legacy_day, facts);
        self.accounting = self.accounting.max(state);
        self.saturated_legacy_day |= saturated;
    }

    fn add_facts_exact(&mut self, day: &LogViewDay) {
        for (&kind, &totals) in &day.views {
            self.kind_mut(kind).add_totals(totals);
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

    pub(in crate::domain::efficiency) fn finish(
        self,
        logs_calls: u128,
        logs_output: u128,
    ) -> (LogViewDay, LogViewMetrics) {
        let facts_all = self.facts_key_only.combine(self.facts_projected);
        let companion_calls = self.grep_view.calls + facts_all.calls;
        let companion_complete = self.grep_view.complete + facts_all.complete;
        let companion_bytes = self.grep_view.output_bytes + facts_all.output_bytes;
        let status = match self.accounting {
            DayAccounting::Contradictory => LogViewStatus::Inconsistent,
            DayAccounting::Exact => LogViewStatus::Complete,
            DayAccounting::Incomplete if companion_calls == 0 && self.legacy.calls > 0 => {
                LogViewStatus::Unavailable
            }
            DayAccounting::Incomplete => LogViewStatus::Partial,
        };
        let bounds_valid = status != LogViewStatus::Inconsistent && !self.saturated_legacy_day;
        let unattr = bounds_valid.then_some(ExactTriple {
            calls: self.legacy.calls.saturating_sub(companion_calls),
            complete: self.legacy.complete.saturating_sub(companion_complete),
            output_bytes: self.legacy.output_bytes.saturating_sub(companion_bytes),
        });
        let unattributed = unattr.map_or_else(LogViewSummary::default, ExactTriple::to_summary);
        let ctx = SliceContext {
            consistent: status != LogViewStatus::Inconsistent,
            unattr,
            legacy: self.legacy,
            logs_calls,
            logs_output,
        };
        let metrics = LogViewMetrics {
            status,
            total_views: self.legacy.to_summary(),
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
    consistent: bool,
    unattr: Option<ExactTriple>,
    legacy: ExactTriple,
    logs_calls: u128,
    logs_output: u128,
}

impl SliceContext {
    fn slice(self, kind: ExactKind) -> LogViewSlice {
        if !self.consistent {
            return LogViewSlice::default();
        }
        let (share_of_views, byte_share_of_views, share_of_logs, byte_share_of_logs) =
            match self.unattr {
                Some(gap) => (
                    RatioBounds::from_u128(kind.calls, gap.calls, self.legacy.calls),
                    RatioBounds::from_u128(
                        kind.output_bytes,
                        gap.output_bytes,
                        self.legacy.output_bytes,
                    ),
                    RatioBounds::from_u128(kind.calls, gap.calls, self.logs_calls),
                    RatioBounds::from_u128(kind.output_bytes, gap.output_bytes, self.logs_output),
                ),
                None => Default::default(),
            };
        LogViewSlice {
            calls: fit_u64(kind.calls),
            complete: fit_u64(kind.complete),
            output_bytes: fit_u64(kind.output_bytes),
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
