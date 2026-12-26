//! Companion post-spawn command recovery counters separating artifact preparation
//! from the real OS write/flush result observed after `ShellIo::finish` attempts delivery.
//!
//! Stored in an independent bounded companion file (`0.2.7-efficiency1-recovery.*`) so legacy
//! `0.2.7-efficiency1`, `0.2.7-efficiency1-reasons`, `0.2.7-storage1`, and `0.2.7-losses1`
//! files remain byte-compatible across upgrades and rollbacks.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Child, Delivery, Stage};
use crate::domain::counter_map::{reasons, unique};

mod metrics;
pub use metrics::{RecoveryMetrics, RecoveryReport};
use metrics::ExactRecovery;

pub type RecoveryHistory = BTreeMap<u64, RecoveryDay>;

/// Explicit honesty boundary exposed on every `feedback efficiency` recovery report.
pub const RECOVERY_SCOPE_LIMIT: &str = "cli_write_only_client_read_and_answer_unobserved";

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
#[derive(Default, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryDay {
    #[serde(default)]
    pub events: u64,
    #[serde(default)]
    pub child_zero_events: u64,
    #[serde(default, deserialize_with = "unique")]
    pub by_trigger: BTreeMap<RecoveryTrigger, u64>,
    #[serde(default, deserialize_with = "reasons")]
    pub by_artifact_write: BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
    #[serde(default, deserialize_with = "reasons")]
    pub child_zero_by_artifact_write: BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>,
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
        self.events = self.events.saturating_add(1);
        let trig = self.by_trigger.entry(trigger).or_default();
        *trig = trig.saturating_add(1);
        add_cell(&mut self.by_artifact_write, artifact, write, 1);
        if child == Child::ExitZero {
            self.child_zero_events = self.child_zero_events.saturating_add(1);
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

    /// Builds a window [`RecoveryReport`] reconciled against exact legacy `failed_after_spawn`
    /// and `child_zero_and_output_failed` denominators in `u128`.
    #[must_use]
    pub fn report<'a>(
        history: impl IntoIterator<Item = (&'a u64, &'a RecoveryDay)>,
        failed_after_spawn: u128,
        child_zero_and_output_failed: u128,
        today: u64,
        days: u64,
    ) -> RecoveryReport {
        let mut counts = Self::default();
        let mut exact = ExactRecovery::default();
        let window = today.saturating_sub(days.saturating_sub(1))..=today;
        for (date, day) in history {
            if !window.contains(date) {
                continue;
            }
            counts.merge(day);
            exact.add_day(day);
        }
        exact.into_report(counts, failed_after_spawn, child_zero_and_output_failed)
    }
}

#[cfg(test)]
mod tests;
