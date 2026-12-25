//! Companion daily failure-reason and partial-omission histograms stored separately from legacy
//! `0.2.7-efficiency1` so older builds with `deny_unknown_fields` remain fully compatible.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Call, Child, Delivery, FailureReason, Stage};
use crate::domain::counter_map::unique;

pub type ReasonHistory = BTreeMap<u64, ReasonDay>;

/// Explicit coverage state of companion reason counters relative to legacy `efficiency1` totals.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonsStatus {
    /// Companion counters match every failed invocation in the reporting window.
    Complete,
    /// Companion counters cover only a subset of failed invocations (e.g., mixed old/new runs).
    Partial,
    /// Legacy window recorded failures while companion counters were absent (old build only).
    Unavailable,
}

/// Sparse per-UTC-day companion counts without identities, text, paths, or raw data.
///
/// `failed_calls` and `child_zero_calls` count affected commands (at most 1 per invocation),
/// whereas `failure_reasons` and `child_zero_failure_reasons` record independent causes: if a
/// command with child exit 0 hits both a filter refusal and a stderr delivery fault, both cause
/// buckets increment once without double-counting the command.
#[derive(Default, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonDay {
    #[serde(default, deserialize_with = "unique")]
    pub failure_reasons: BTreeMap<FailureReason, u64>,
    #[serde(default, deserialize_with = "unique")]
    pub child_zero_failure_reasons: BTreeMap<FailureReason, u64>,
    #[serde(default)]
    pub failed_calls: u64,
    #[serde(default)]
    pub child_zero_calls: u64,
    #[serde(default)]
    pub partial_redaction_omissions: u64,
}

impl ReasonDay {
    /// Records one completed invocation into the companion daily histogram.
    pub fn observe(&mut self, call: &Call, delivery: Delivery) {
        self.partial_redaction_omissions = self
            .partial_redaction_omissions
            .saturating_add(u64::from(call.partial_omissions > 0));
        let stage_failed = call.stage != Stage::Ok;
        let delivery_reason = match delivery {
            Delivery::Complete => None,
            Delivery::ReaderClosed => Some(FailureReason::DeliveryReaderClosed),
            Delivery::WriteFault => Some(FailureReason::DeliveryWriteFault),
        };
        if !stage_failed && delivery_reason.is_none() {
            return;
        }
        self.failed_calls = self.failed_calls.saturating_add(1);
        let child_zero = call.child == Child::ExitZero;
        if child_zero {
            self.child_zero_calls = self.child_zero_calls.saturating_add(1);
        }
        if stage_failed {
            self.record_cause(call.failure_reason, child_zero);
        }
        if let Some(reason) = delivery_reason {
            self.record_cause(reason, child_zero);
        }
    }

    fn record_cause(&mut self, reason: FailureReason, child_zero: bool) {
        let entry = self.failure_reasons.entry(reason).or_default();
        *entry = entry.saturating_add(1);
        if child_zero {
            let zero_entry = self.child_zero_failure_reasons.entry(reason).or_default();
            *zero_entry = zero_entry.saturating_add(1);
        }
    }

    /// Merges another day's companion counters exhaustively into `self`.
    fn merge(&mut self, other: &Self) {
        let Self {
            failure_reasons,
            child_zero_failure_reasons,
            failed_calls,
            child_zero_calls,
            partial_redaction_omissions,
        } = other;
        for (&reason, &count) in failure_reasons {
            let entry = self.failure_reasons.entry(reason).or_default();
            *entry = entry.saturating_add(count);
        }
        for (&reason, &count) in child_zero_failure_reasons {
            let entry = self.child_zero_failure_reasons.entry(reason).or_default();
            *entry = entry.saturating_add(count);
        }
        self.failed_calls = self.failed_calls.saturating_add(*failed_calls);
        self.child_zero_calls = self.child_zero_calls.saturating_add(*child_zero_calls);
        self.partial_redaction_omissions = self
            .partial_redaction_omissions
            .saturating_add(*partial_redaction_omissions);
    }

    /// Sums companion counters over `[today - (days - 1) ..= today]` in both saturated `u64`
    /// wire form and exact `u128` form for status classification.
    #[must_use]
    pub(super) fn window_with_exact<'a>(
        history: impl IntoIterator<Item = (&'a u64, &'a ReasonDay)>,
        today: u64,
        days: u64,
    ) -> (Self, ExactReasons) {
        let mut total = Self::default();
        let mut exact = ExactReasons::default();
        let window = today.saturating_sub(days.saturating_sub(1))..=today;
        for (date, day) in history {
            if !window.contains(date) {
                continue;
            }
            total.merge(day);
            exact.add_day(day);
        }
        (total, exact)
    }
}

/// Exact `u128` companion counts summed across a reporting window before `u64` saturation.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExactReasons {
    pub(super) failed_calls: u128,
    pub(super) child_zero_calls: u128,
    pub(super) partial_redaction_omissions: u128,
}

impl ExactReasons {
    fn add_day(&mut self, day: &ReasonDay) {
        self.failed_calls += u128::from(day.failed_calls);
        self.child_zero_calls += u128::from(day.child_zero_calls);
        self.partial_redaction_omissions += u128::from(day.partial_redaction_omissions);
    }
}
