//! Companion daily accounting separating `broxy log facts` from `grep_view` without changing
//! the legacy `0.2.7-efficiency1` disk schema (`deny_unknown_fields`).
//!
//! Legacy `0.2.7-efficiency1` keeps `Command::LogFacts` under `Operation::GrepView` so older
//! builds and rollback transitions keep working. This companion store records every
//! `Operation::GrepView` invocation written by this build across three disjoint closed kinds
//! (`grep_view`, `log_facts_key_only`, `log_facts_projected`), enabling exact per-day closure,
//! honest `unavailable`/`partial`/`inconsistent` states, and `u128` Manski bounds without ever
//! attributing prior legacy history to `grep_view` or `log_facts`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Call, Delivery, Operation, Purpose, Reason, Stage, Streams, wide::RatioBounds};
use crate::domain::{
    args::Command,
    counter_map::{reasons, unique},
};

mod closure;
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
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogViewStatus {
    Complete,
    Partial,
    Unavailable,
    Inconsistent,
}

/// Per-kind daily call and byte sums stored in the companion `efficiency1-facts` file.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogViewTotals {
    pub calls: u64,
    pub complete: u64,
    pub output_bytes: u64,
}

impl LogViewTotals {
    fn merge(&mut self, other: &Self) {
        self.calls = self.calls.saturating_add(other.calls);
        self.complete = self.complete.saturating_add(other.complete);
        self.output_bytes = self.output_bytes.saturating_add(other.output_bytes);
    }
}

/// Sparse per-UTC-day companion counts separating `log facts` from numbered `grep -C`/budgeted views.
#[derive(Default, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogViewDay {
    #[serde(default, deserialize_with = "unique")]
    pub views: BTreeMap<LogViewKind, LogViewTotals>,
    #[serde(default, deserialize_with = "reasons")]
    pub retry_reasons: BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
    #[serde(default, deserialize_with = "reasons")]
    pub drill_reasons: BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
}

impl LogViewDay {
    /// Records one completed `Operation::GrepView` invocation into the companion daily histogram.
    pub fn observe(&mut self, call: &Call, delivery: Delivery, output: Streams) {
        let Some(kind) = call.log_view_kind() else {
            return;
        };
        let complete = call.stage == Stage::Ok && delivery == Delivery::Complete;
        let totals = self.views.entry(kind).or_default();
        totals.calls = totals.calls.saturating_add(1);
        if complete {
            let bytes = output.stdout.saturating_add(output.stderr);
            totals.complete = totals.complete.saturating_add(1);
            totals.output_bytes = totals.output_bytes.saturating_add(bytes);
        }
        let table = match call.labels.purpose {
            Purpose::Retry => &mut self.retry_reasons,
            Purpose::Drill => &mut self.drill_reasons,
            Purpose::Initial | Purpose::Verify | Purpose::Unknown => return,
        };
        let entry = table
            .entry(kind)
            .or_default()
            .entry(call.labels.reason)
            .or_default();
        *entry = entry.saturating_add(1);
    }

    pub fn merge(&mut self, other: &Self) {
        let Self {
            views,
            retry_reasons,
            drill_reasons,
        } = other;
        for (&kind, totals) in views {
            self.views.entry(kind).or_default().merge(totals);
        }
        merge_reason_map(&mut self.retry_reasons, retry_reasons);
        merge_reason_map(&mut self.drill_reasons, drill_reasons);
    }
}

fn merge_reason_map(
    dst: &mut BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
    src: &BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
) {
    for (&kind, reasons) in src {
        let row = dst.entry(kind).or_default();
        for (&reason, &count) in reasons {
            let entry = row.entry(reason).or_default();
            *entry = entry.saturating_add(count);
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
