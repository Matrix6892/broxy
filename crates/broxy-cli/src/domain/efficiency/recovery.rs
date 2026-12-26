//! Companion post-spawn command recovery counters separating artifact preparation
//! from the real OS write/flush result observed after `ShellIo::finish` attempts delivery.
//!
//! Stored in an independent bounded companion file (`0.2.7-efficiency1-recovery.*`) so legacy
//! `0.2.7-efficiency1`, `0.2.7-efficiency1-reasons`, `0.2.7-storage1`, and `0.2.7-losses1`
//! files remain byte-compatible across upgrades and rollbacks.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize};

use super::{Child, Day, Delivery, History, Stage};
use crate::domain::counter_map::{reasons, unique};

mod metrics;
pub use metrics::RecoveryReport;
use metrics::{ExactRecovery, WindowParity};

pub type RecoveryHistory = BTreeMap<u64, RecoveryDay>;

/// Explicit honesty boundary exposed on every `feedback efficiency` recovery report.
pub const RECOVERY_SCOPE_LIMIT: &str = "cli_write_only_client_read_and_answer_unobserved";

/// Per-UTC-day legacy denominator snapshot used to verify recovery coverage per shard and per day.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryDenominator {
    pub failed_total: u128,
    pub failed_before_spawn: u128,
    pub failed_after_spawn: u128,
    pub child_zero_failed: u128,
    pub delivery_failed_upper: u128,
    pub stage_failed_upper: u128,
}

impl RecoveryDenominator {
    fn permits_spawned_processing(self, day: &RecoveryDay) -> bool {
        // NotStarted and SpawnFailed already consumed a non-OK stage. They
        // cannot explain any processing failure in the post-spawn ledger.
        let processed: u128 = day
            .by_trigger
            .iter()
            .filter(|&(&trigger, _)| trigger != RecoveryTrigger::DeliveryLoss)
            .map(|(_, &n)| u128::from(n))
            .sum();
        self.stage_failed_upper
            .checked_sub(self.failed_before_spawn)
            .is_some_and(|remaining| processed <= remaining)
    }

    fn permits(self, trigger: RecoveryTrigger, count: u128) -> bool {
        // All failed calls are the union of processing and delivery failures.
        // Only some belong to spawned commands, so each disjoint group sets
        // an upper bound for its corresponding recovery trigger.
        let limit = match trigger {
            RecoveryTrigger::ProcessingRefusal => self.failed_total.checked_sub(self.delivery_failed_upper),
            RecoveryTrigger::DeliveryLoss => self.failed_total.checked_sub(self.stage_failed_upper),
            RecoveryTrigger::Both => (self.stage_failed_upper + self.delivery_failed_upper)
                .checked_sub(self.failed_total),
        };
        limit.is_some_and(|max| count <= max)
    }
}

/// Non-leaking recovery artifact prepared by Broxy for a post-spawn output failure.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryArtifact {
    #[default]
    None,
    SafeSummary,
    LogRef,
    PartialStream,
}

/// Real OS write/flush outcome observed AFTER attempting to deliver the recovery notice.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryWrite {
    #[default]
    NotAttempted,
    SuppressedNonAgent,
    Written,
    ReaderClosed,
    WriteFault,
}

/// Cause class that required post-spawn recovery handling on an invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryTrigger {
    ProcessingRefusal,
    DeliveryLoss,
    Both,
}

/// Coverage status of companion recovery counters relative to legacy `failed_after_spawn` totals.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryStatus {
    Complete,
    Partial,
    Unavailable,
}

/// Single-call post-attempt recovery observation attached to [`super::Call`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RecoveryObservation {
    #[default]
    NotApplicable,
    Recorded {
        trigger: RecoveryTrigger,
        artifact: RecoveryArtifact,
        write: RecoveryWrite,
    },
}

impl RecoveryObservation {
    #[must_use]
    pub const fn is_recorded(self) -> bool {
        matches!(self, Self::Recorded { .. })
    }
}

/// Pure Sans-I/O classification of whether a finished invocation requires a recovery record.
#[must_use]
pub const fn classify_recovery_observation(
    child: Child,
    stage: Stage,
    delivery: Delivery,
    artifact: RecoveryArtifact,
    write: RecoveryWrite,
) -> RecoveryObservation {
    match child {
        Child::NotStarted | Child::SpawnFailed | Child::NotApplicable => {
            return RecoveryObservation::NotApplicable;
        }
        Child::ExitZero | Child::ExitNonzero | Child::Signal | Child::Unknown => (),
    }
    let stage_failed = !matches!(stage, Stage::Ok);
    let delivery_failed = !matches!(delivery, Delivery::Complete);
    let trigger = match (stage_failed, delivery_failed) {
        (false, false) => return RecoveryObservation::NotApplicable,
        (true, false) => RecoveryTrigger::ProcessingRefusal,
        (false, true) => RecoveryTrigger::DeliveryLoss,
        (true, true) => RecoveryTrigger::Both,
    };
    RecoveryObservation::Recorded {
        trigger,
        artifact,
        write,
    }
}

/// Sparse per-UTC-day companion recovery counts without identities, paths, handles, or text.
#[derive(Default, Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RecoveryDay {
    pub events: u64,
    pub child_zero_events: u64,
    pub by_trigger: BTreeMap<RecoveryTrigger, u64>,
    pub by_artifact_write: BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
    pub child_zero_by_artifact_write: BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecoveryDay {
    #[serde(default)]
    events: u64,
    #[serde(default)]
    child_zero_events: u64,
    #[serde(default, deserialize_with = "unique")]
    by_trigger: BTreeMap<RecoveryTrigger, u64>,
    #[serde(default, deserialize_with = "reasons")]
    by_artifact_write: BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
    #[serde(default, deserialize_with = "reasons")]
    child_zero_by_artifact_write: BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
}

fn sum_matrix(table: &BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>) -> u128 {
    table
        .values()
        .flat_map(BTreeMap::values)
        .map(|&v| u128::from(v))
        .sum()
}

fn child_zero_nested(
    all: &BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
    child_zero: &BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
) -> bool {
    for (art, row) in child_zero {
        let all_row = all.get(art);
        for (write, &cz) in row {
            let total = all_row
                .and_then(|map| map.get(write))
                .copied()
                .unwrap_or(0);
            if cz > total {
                return false;
            }
        }
    }
    true
}

impl<'de> Deserialize<'de> for RecoveryDay {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawRecoveryDay::deserialize(deserializer)?;
        let trigger_sum: u128 = raw.by_trigger.values().map(|&v| u128::from(v)).sum();
        let all_sum = sum_matrix(&raw.by_artifact_write);
        let cz_sum = sum_matrix(&raw.child_zero_by_artifact_write);
        let valid = raw.child_zero_events <= raw.events
            && trigger_sum == u128::from(raw.events)
            && all_sum == u128::from(raw.events)
            && cz_sum == u128::from(raw.child_zero_events)
            && child_zero_nested(&raw.by_artifact_write, &raw.child_zero_by_artifact_write);
        if !valid {
            return Err(serde::de::Error::custom(
                "inconsistent recovery day counters",
            ));
        }
        Ok(Self {
            events: raw.events,
            child_zero_events: raw.child_zero_events,
            by_trigger: raw.by_trigger,
            by_artifact_write: raw.by_artifact_write,
            child_zero_by_artifact_write: raw.child_zero_by_artifact_write,
        })
    }
}

fn add_cell(
    table: &mut BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
    artifact: RecoveryArtifact,
    write: RecoveryWrite,
    delta: u64,
) {
    let entry = table.entry(artifact).or_default().entry(write).or_default();
    *entry = entry.saturating_add(delta);
}

fn merge_matrix(
    dst: &mut BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
    src: &BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
) {
    for (&artifact, row) in src {
        for (&write, &count) in row {
            add_cell(dst, artifact, write, count);
        }
    }
}

impl RecoveryDay {
    /// Records one post-spawn recovery observation into this UTC day's sparse counters.
    pub fn observe(&mut self, child: Child, observation: RecoveryObservation) {
        let RecoveryObservation::Recorded {
            trigger,
            artifact,
            write,
        } = observation
        else {
            return;
        };
        if self.events == u64::MAX {
            return;
        }
        self.events += 1;
        let trig = self.by_trigger.entry(trigger).or_default();
        *trig = trig.saturating_add(1);
        add_cell(&mut self.by_artifact_write, artifact, write, 1);
        if child == Child::ExitZero {
            self.child_zero_events += 1;
            add_cell(&mut self.child_zero_by_artifact_write, artifact, write, 1);
        }
    }

    fn merge(&mut self, other: &Self) {
        let Self {
            events,
            child_zero_events,
            by_trigger,
            by_artifact_write,
            child_zero_by_artifact_write,
        } = other;
        self.events = self.events.saturating_add(*events);
        self.child_zero_events = self.child_zero_events.saturating_add(*child_zero_events);
        for (&trigger, &count) in by_trigger {
            let entry = self.by_trigger.entry(trigger).or_default();
            *entry = entry.saturating_add(count);
        }
        merge_matrix(&mut self.by_artifact_write, by_artifact_write);
        merge_matrix(
            &mut self.child_zero_by_artifact_write,
            child_zero_by_artifact_write,
        );
    }

    /// Builds a window [`RecoveryReport`] reconciled per shard and per UTC day against
    /// exact legacy `Day` denominators so cross-day or cross-shard errors cannot cancel.
    #[must_use]
    pub fn report(
        shards: [(&History, &RecoveryHistory); 2],
        today: u64,
        days: u64,
    ) -> RecoveryReport {
        let mut counts = Self::default();
        let mut exact = ExactRecovery::default();
        let mut parity = WindowParity::default();
        let window = today.saturating_sub(days.saturating_sub(1))..=today;
        for (calls_shard, rec_shard) in shards {
            let mut dates = BTreeSet::new();
            for &date in calls_shard.keys().chain(rec_shard.keys()) {
                if window.contains(&date) {
                    dates.insert(date);
                }
            }
            for date in dates {
                let exp = calls_shard
                    .get(&date)
                    .map_or_else(RecoveryDenominator::default, Day::recovery_denominator);
                let obs = rec_shard.get(&date);
                if let Some(day) = obs {
                    counts.merge(day);
                    exact.add_day(day);
                }
                parity.check_day(exp, obs);
            }
        }
        exact.into_report(counts, parity)
    }
}

#[cfg(test)]
mod tests;
