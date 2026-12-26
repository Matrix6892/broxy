//! Companion daily accounting separating `broxy log facts` from `grep_view` without changing
//! the legacy `0.2.7-efficiency1` disk schema (`deny_unknown_fields`).
//!
//! Legacy `0.2.7-efficiency1` keeps `Command::LogFacts` under `Operation::GrepView` so older
//! builds and rollback transitions keep working. This companion store records every
//! `Operation::GrepView` invocation written by this build across three disjoint closed kinds
//! (`grep_view`, `log_facts_key_only`, `log_facts_projected`), enabling exact per-day closure,
//! honest `unavailable`/`partial`/`inconsistent` states, and per-axis `u128` Manski bounds
//! without ever attributing prior legacy history to `grep_view` or `log_facts`.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use super::{Call, Delivery, Operation, Purpose, Reason, Stage, Streams, wide::RatioBounds};
use crate::domain::{
    args::Command,
    counter_map::{reasons, unique},
};

mod bounds;
mod closure;
#[cfg(test)]
mod regression_tests;
#[cfg(test)]
mod tests;
mod window;
pub(super) use window::LogViewAccumulator;

pub type LogViewHistory = BTreeMap<u64, LogViewDay>;

/// Disjoint closed partition of legacy `Operation::GrepView` calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogViewKind {
    GrepView,
    LogFactsKeyOnly,
    LogFactsProjected,
}

impl LogViewKind {
    pub(super) const ALL: [Self; 3] = [
        Self::GrepView,
        Self::LogFactsKeyOnly,
        Self::LogFactsProjected,
    ];

    /// Classifies commands recorded under `Operation::GrepView` into closed companion kinds.
    #[must_use]
    pub(super) fn of(op: Operation, cmd: &Command) -> Option<Self> {
        if op != Operation::GrepView {
            return None;
        }
        if let Command::LogFacts(args) = cmd {
            return Some(if args.query.fields().is_empty() {
                Self::LogFactsKeyOnly
            } else {
                Self::LogFactsProjected
            });
        }
        // Operation::of already excludes raw grep, slices and triage.
        matches!(cmd, Command::Ipc { .. }).then_some(Self::GrepView)
    }
}

/// Explicit coverage state of companion `log_views` counters relative to legacy `grep_view`.
/// Window aggregation takes the most severe day, in declaration order.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogViewStatus {
    #[default]
    Complete,
    Partial,
    Unavailable,
    Inconsistent,
}

/// Per-kind daily call and byte sums stored in the companion `efficiency1-facts` file.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct LogViewTotals {
    pub calls: u64,
    pub complete: u64,
    pub output_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLogViewTotals {
    calls: u64,
    complete: u64,
    output_bytes: u64,
}

impl LogViewTotals {
    #[must_use]
    pub(super) const fn is_valid(self) -> bool {
        self.complete <= self.calls && (self.complete > 0 || self.output_bytes == 0)
    }

    fn merge(&mut self, other: &Self) {
        self.calls = self.calls.saturating_add(other.calls);
        self.complete = self.complete.saturating_add(other.complete);
        self.output_bytes = self.output_bytes.saturating_add(other.output_bytes);
    }
}

impl<'de> Deserialize<'de> for LogViewTotals {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawLogViewTotals::deserialize(deserializer)?;
        let totals = Self {
            calls: raw.calls,
            complete: raw.complete,
            output_bytes: raw.output_bytes,
        };
        if !totals.is_valid() {
            return Err(serde::de::Error::custom(
                "inconsistent log view totals counters",
            ));
        }
        Ok(totals)
    }
}

/// Sparse per-UTC-day companion counts separating `log facts` from numbered `grep -C`/budgeted views.
#[derive(Default, Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LogViewDay {
    pub views: BTreeMap<LogViewKind, LogViewTotals>,
    pub verify_calls: BTreeMap<LogViewKind, u64>,
    pub retry_reasons: BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
    pub drill_reasons: BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLogViewDay {
    #[serde(default, deserialize_with = "unique")]
    views: BTreeMap<LogViewKind, LogViewTotals>,
    #[serde(default, deserialize_with = "unique")]
    verify_calls: BTreeMap<LogViewKind, u64>,
    #[serde(default, deserialize_with = "reasons")]
    retry_reasons: BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
    #[serde(default, deserialize_with = "reasons")]
    drill_reasons: BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
}

pub(super) fn sum_kind_reasons(row: Option<&BTreeMap<Reason, u64>>) -> u128 {
    row.map_or(0, |m| m.values().fold(0u128, |acc, &n| acc + u128::from(n)))
}

impl<'de> Deserialize<'de> for LogViewDay {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawLogViewDay::deserialize(deserializer)?;
        let day = Self {
            views: raw.views,
            verify_calls: raw.verify_calls,
            retry_reasons: raw.retry_reasons,
            drill_reasons: raw.drill_reasons,
        };
        if !day.is_valid() {
            return Err(serde::de::Error::custom(
                "inconsistent log view day counters",
            ));
        }
        Ok(day)
    }
}

impl LogViewDay {
    pub(super) fn tagged_calls(&self, kind: LogViewKind) -> u128 {
        u128::from(self.verify_calls.get(&kind).copied().unwrap_or(0))
            + sum_kind_reasons(self.retry_reasons.get(&kind))
            + sum_kind_reasons(self.drill_reasons.get(&kind))
    }

    #[must_use]
    pub(super) fn is_valid(&self) -> bool {
        LogViewKind::ALL.into_iter().all(|kind| {
            let totals = self.views.get(&kind).copied().unwrap_or_default();
            totals.is_valid() && self.tagged_calls(kind) <= u128::from(totals.calls)
        })
    }

    /// Records one completed `Operation::GrepView` invocation into the companion daily histogram.
    pub fn observe(&mut self, call: &Call, delivery: Delivery, output: Streams) {
        let Some(kind) = call.log_view_kind() else {
            return;
        };
        if self.views.get(&kind).is_some_and(|t| t.calls == u64::MAX) {
            return;
        }
        let complete = call.stage == Stage::Ok && delivery == Delivery::Complete;
        let totals = self.views.entry(kind).or_default();
        totals.calls += 1;
        if complete {
            let bytes = output.stdout.saturating_add(output.stderr);
            totals.complete = totals.complete.saturating_add(1);
            totals.output_bytes = totals.output_bytes.saturating_add(bytes);
        }
        match call.labels.purpose {
            Purpose::Verify => {
                let entry = self.verify_calls.entry(kind).or_default();
                *entry = entry.saturating_add(1);
            }
            Purpose::Retry => {
                let entry = self
                    .retry_reasons
                    .entry(kind)
                    .or_default()
                    .entry(call.labels.reason)
                    .or_default();
                *entry = entry.saturating_add(1);
            }
            Purpose::Drill => {
                let entry = self
                    .drill_reasons
                    .entry(kind)
                    .or_default()
                    .entry(call.labels.reason)
                    .or_default();
                *entry = entry.saturating_add(1);
            }
            Purpose::Initial | Purpose::Unknown => (),
        }
    }

    /// Merges another day into `self` while preserving `LogViewDay` conservation invariants.
    pub fn merge(&mut self, other: &Self) {
        for kind in LogViewKind::ALL {
            self.merge_kind(kind, other);
        }
    }

    /// Sums another day into a report-window aggregate without truncating reasons at `u64::MAX`.
    pub(super) fn merge_for_report(&mut self, other: &Self) {
        for (&kind, totals) in &other.views {
            self.views.entry(kind).or_default().merge(totals);
        }
        for (&kind, &count) in &other.verify_calls {
            if count > 0 {
                let entry = self.verify_calls.entry(kind).or_default();
                *entry = entry.saturating_add(count);
            }
        }
        for (&kind, row) in &other.retry_reasons {
            merge_reason_row(&mut self.retry_reasons, kind, row, None);
        }
        for (&kind, row) in &other.drill_reasons {
            merge_reason_row(&mut self.drill_reasons, kind, row, None);
        }
    }

    fn merge_kind(&mut self, kind: LogViewKind, other: &Self) {
        if self.views.get(&kind).is_some_and(|t| t.calls == u64::MAX) {
            return;
        }
        let self_tagged = self.tagged_calls(kind);
        if let Some(totals) = other.views.get(&kind) {
            self.views.entry(kind).or_default().merge(totals);
        }
        let new_calls = u128::from(self.views.get(&kind).map_or(0, |t| t.calls));
        let Ok(mut budget) = u64::try_from(new_calls.saturating_sub(self_tagged)) else {
            return;
        };
        if let Some(&count) = other.verify_calls.get(&kind) {
            let delta = count.min(budget);
            if delta > 0 {
                let entry = self.verify_calls.entry(kind).or_default();
                *entry = entry.saturating_add(delta);
                budget -= delta;
            }
        }
        if let Some(row) = other.retry_reasons.get(&kind) {
            merge_reason_row(&mut self.retry_reasons, kind, row, Some(&mut budget));
        }
        if let Some(row) = other.drill_reasons.get(&kind) {
            merge_reason_row(&mut self.drill_reasons, kind, row, Some(&mut budget));
        }
    }
}

fn merge_reason_row(
    dst: &mut BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
    kind: LogViewKind,
    src: &BTreeMap<Reason, u64>,
    mut budget: Option<&mut u64>,
) {
    for (&reason, &count) in src {
        let delta = budget.as_deref().map_or(count, |&rem| count.min(rem));
        if delta > 0 {
            let entry = dst.entry(kind).or_default().entry(reason).or_default();
            *entry = entry.saturating_add(delta);
            if let Some(rem) = budget.as_deref_mut() {
                *rem -= delta;
            }
        }
    }
}

/// Exact `u128` count/byte triple projected to JSON `Option<u64>` without silent saturation.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct LogViewSummary {
    pub calls: Option<u64>,
    pub complete: Option<u64>,
    pub output_bytes: Option<u64>,
}

/// Observed totals, rework classes, and conservative Manski bounds for one `log_views` slice.
#[derive(Default, Clone, Copy, Debug, PartialEq, Serialize)]
pub struct LogViewSlice {
    pub calls: Option<u64>,
    pub complete: Option<u64>,
    pub output_bytes: Option<u64>,
    pub share_of_views: RatioBounds,
    pub byte_share_of_views: RatioBounds,
    pub share_of_logs: RatioBounds,
    pub byte_share_of_logs: RatioBounds,
    pub forced_rework_calls: Option<u64>,
    pub planned_check_calls: Option<u64>,
    pub task_fix_calls: Option<u64>,
    pub unknown_rework_calls: Option<u64>,
}

/// Derived window breakdown separating `log facts` from numbered `grep_view` with legacy honesty.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct LogViewMetrics {
    pub status: LogViewStatus,
    pub total_views: LogViewSummary,
    pub grep_view: LogViewSlice,
    pub log_facts: LogViewSlice,
    pub log_facts_projected: LogViewSlice,
    pub log_facts_key_only: LogViewSlice,
    pub unattributed: LogViewSummary,
}

impl LogViewMetrics {
    pub(super) fn unverified(status: LogViewStatus) -> Self {
        Self {
            status,
            total_views: LogViewSummary::default(),
            grep_view: LogViewSlice::default(),
            log_facts: LogViewSlice::default(),
            log_facts_projected: LogViewSlice::default(),
            log_facts_key_only: LogViewSlice::default(),
            unattributed: LogViewSummary::default(),
        }
    }
}
