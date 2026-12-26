//! Exact pre-saturation `u128` recovery window metrics separating artifact preparation
//! from observed OS write/flush outcomes.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    RECOVERY_SCOPE_LIMIT, RecoveryArtifact, RecoveryDay, RecoveryDenominator, RecoveryStatus,
    RecoveryWrite,
};
use crate::domain::efficiency::wide::fit_u64;

/// Derived window recovery counters separating prepared artifacts from OS write outcomes.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RecoveryMetrics {
    pub unattributed_events: u64,
    pub child_zero_unattributed_events: u64,
    pub safe_summary_prepared: Option<u64>,
    pub safe_summary_written: Option<u64>,
    pub safe_summary_write_lost: Option<u64>,
    pub log_ref_prepared: Option<u64>,
    pub log_ref_written: Option<u64>,
    pub log_ref_write_lost: Option<u64>,
    pub log_ref_suppressed_non_agent: Option<u64>,
    pub no_artifact_prepared: Option<u64>,
    pub no_artifact_written: Option<u64>,
    pub partial_stream_prepared: Option<u64>,
    pub notice_written_total: Option<u64>,
    pub notice_write_lost_total: Option<u64>,
    pub notice_reader_closed_total: Option<u64>,
    pub notice_write_fault_total: Option<u64>,
    pub notice_suppressed_non_agent_total: Option<u64>,
    pub child_zero_safe_summary_prepared: Option<u64>,
    pub child_zero_safe_summary_written: Option<u64>,
    pub child_zero_safe_summary_write_lost: Option<u64>,
    pub child_zero_log_ref_prepared: Option<u64>,
    pub child_zero_log_ref_written: Option<u64>,
    pub child_zero_log_ref_write_lost: Option<u64>,
    pub child_zero_no_artifact_prepared: Option<u64>,
    pub child_zero_notice_written: Option<u64>,
    pub child_zero_notice_write_lost: Option<u64>,
}

/// Window report section serialized under `last_7_days.recovery` / `last_30_days.recovery`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RecoveryReport {
    pub status: RecoveryStatus,
    pub counts: RecoveryDay,
    pub metrics: RecoveryMetrics,
    pub scope_limit: &'static str,
}

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
struct ExactRow {
    not_attempted: u128,
    suppressed_non_agent: u128,
    written: u128,
    reader_closed: u128,
    write_fault: u128,
}

impl ExactRow {
    fn add(&mut self, write: RecoveryWrite, count: u128) {
        match write {
            RecoveryWrite::NotAttempted => self.not_attempted += count,
            RecoveryWrite::SuppressedNonAgent => self.suppressed_non_agent += count,
            RecoveryWrite::Written => self.written += count,
            RecoveryWrite::ReaderClosed => self.reader_closed += count,
            RecoveryWrite::WriteFault => self.write_fault += count,
        }
    }

    const fn get(self, write: RecoveryWrite) -> u128 {
        match write {
            RecoveryWrite::NotAttempted => self.not_attempted,
            RecoveryWrite::SuppressedNonAgent => self.suppressed_non_agent,
            RecoveryWrite::Written => self.written,
            RecoveryWrite::ReaderClosed => self.reader_closed,
            RecoveryWrite::WriteFault => self.write_fault,
        }
    }

    const fn total(self) -> u128 {
        self.not_attempted
            + self.suppressed_non_agent
            + self.written
            + self.reader_closed
            + self.write_fault
    }
}

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
struct ExactMatrix {
    none: ExactRow,
    safe_summary: ExactRow,
    log_ref: ExactRow,
    partial_stream: ExactRow,
}

impl ExactMatrix {
    fn row_mut(&mut self, artifact: RecoveryArtifact) -> &mut ExactRow {
        match artifact {
            RecoveryArtifact::None => &mut self.none,
            RecoveryArtifact::SafeSummary => &mut self.safe_summary,
            RecoveryArtifact::LogRef => &mut self.log_ref,
            RecoveryArtifact::PartialStream => &mut self.partial_stream,
        }
    }

    const fn row(self, artifact: RecoveryArtifact) -> ExactRow {
        match artifact {
            RecoveryArtifact::None => self.none,
            RecoveryArtifact::SafeSummary => self.safe_summary,
            RecoveryArtifact::LogRef => self.log_ref,
            RecoveryArtifact::PartialStream => self.partial_stream,
        }
    }

    fn add_map(&mut self, table: &BTreeMap<RecoveryArtifact, BTreeMap<RecoveryWrite, u64>>) {
        for (&artifact, row) in table {
            let target = self.row_mut(artifact);
            for (&write, &count) in row {
                target.add(write, u128::from(count));
            }
        }
    }

    const fn cell(self, artifact: RecoveryArtifact, write: RecoveryWrite) -> u128 {
        self.row(artifact).get(write)
    }

    const fn artifact_total(self, artifact: RecoveryArtifact) -> u128 {
        self.row(artifact).total()
    }

    const fn artifact_lost(self, artifact: RecoveryArtifact) -> u128 {
        let row = self.row(artifact);
        row.reader_closed + row.write_fault
    }

    const fn write_total(self, write: RecoveryWrite) -> u128 {
        self.none.get(write)
            + self.safe_summary.get(write)
            + self.log_ref.get(write)
            + self.partial_stream.get(write)
    }
}

#[derive(Clone, Copy)]
pub(super) struct WindowParity {
    total_expected: u128,
    total_observed: u128,
    unattributed: u128,
    child_zero_unattributed: u128,
    all_pairs_matched: bool,
}

impl Default for WindowParity {
    fn default() -> Self {
        Self {
            total_expected: 0,
            total_observed: 0,
            unattributed: 0,
            child_zero_unattributed: 0,
            all_pairs_matched: true,
        }
    }
}

impl WindowParity {
    pub(super) fn check_day(&mut self, exp: RecoveryDenominator, obs: Option<&RecoveryDay>) {
        let obs_all = obs.map_or(0, |d| u128::from(d.events));
        let obs_cz = obs.map_or(0, |d| u128::from(d.child_zero_events));
        let obs_deliv = obs.map_or(0, RecoveryDay::delivery_trigger_count);
        let obs_refusal = obs.map_or(0, RecoveryDay::refusal_trigger_count);
        self.total_expected += exp.failed_after_spawn;
        self.total_observed += obs_all;
        self.unattributed += exp.failed_after_spawn.saturating_sub(obs_all);
        self.child_zero_unattributed += exp.child_zero_failed.saturating_sub(obs_cz);
        let day_matched = obs_all == exp.failed_after_spawn
            && obs_cz == exp.child_zero_failed
            && obs_deliv <= exp.delivery_failed_upper
            && obs_refusal <= exp.stage_failed_upper;
        if !day_matched {
            self.all_pairs_matched = false;
        }
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct ExactRecovery {
    all: ExactMatrix,
    child_zero: ExactMatrix,
}

impl ExactRecovery {
    pub(super) fn add_day(&mut self, day: &RecoveryDay) {
        self.all.add_map(&day.by_artifact_write);
        self.child_zero.add_map(&day.child_zero_by_artifact_write);
    }

    pub(super) fn into_report(self, counts: RecoveryDay, parity: WindowParity) -> RecoveryReport {
        RecoveryReport {
            status: classify_status(parity),
            counts,
            metrics: build_metrics(parity, self),
            scope_limit: RECOVERY_SCOPE_LIMIT,
        }
    }
}

const fn classify_status(parity: WindowParity) -> RecoveryStatus {
    if parity.total_expected == 0 && parity.total_observed == 0 {
        RecoveryStatus::Complete
    } else if parity.total_observed == 0 {
        RecoveryStatus::Unavailable
    } else if parity.all_pairs_matched {
        RecoveryStatus::Complete
    } else {
        RecoveryStatus::Partial
    }
}

fn build_metrics(parity: WindowParity, exact: ExactRecovery) -> RecoveryMetrics {
    let all = &exact.all;
    let cz = &exact.child_zero;
    let reader_closed = all.write_total(RecoveryWrite::ReaderClosed);
    let write_fault = all.write_total(RecoveryWrite::WriteFault);
    let cz_lost =
        cz.write_total(RecoveryWrite::ReaderClosed) + cz.write_total(RecoveryWrite::WriteFault);
    RecoveryMetrics {
        unattributed_events: fit_u64(parity.unattributed).unwrap_or(u64::MAX),
        child_zero_unattributed_events: fit_u64(parity.child_zero_unattributed)
            .unwrap_or(u64::MAX),
        safe_summary_prepared: fit_u64(all.artifact_total(RecoveryArtifact::SafeSummary)),
        safe_summary_written: fit_u64(
            all.cell(RecoveryArtifact::SafeSummary, RecoveryWrite::Written),
        ),
        safe_summary_write_lost: fit_u64(all.artifact_lost(RecoveryArtifact::SafeSummary)),
        log_ref_prepared: fit_u64(all.artifact_total(RecoveryArtifact::LogRef)),
        log_ref_written: fit_u64(all.cell(RecoveryArtifact::LogRef, RecoveryWrite::Written)),
        log_ref_write_lost: fit_u64(all.artifact_lost(RecoveryArtifact::LogRef)),
        log_ref_suppressed_non_agent: fit_u64(
            all.cell(RecoveryArtifact::LogRef, RecoveryWrite::SuppressedNonAgent),
        ),
        no_artifact_prepared: fit_u64(all.artifact_total(RecoveryArtifact::None)),
        no_artifact_written: fit_u64(all.cell(RecoveryArtifact::None, RecoveryWrite::Written)),
        partial_stream_prepared: fit_u64(all.artifact_total(RecoveryArtifact::PartialStream)),
        notice_written_total: fit_u64(all.write_total(RecoveryWrite::Written)),
        notice_write_lost_total: fit_u64(reader_closed + write_fault),
        notice_reader_closed_total: fit_u64(reader_closed),
        notice_write_fault_total: fit_u64(write_fault),
        notice_suppressed_non_agent_total: fit_u64(
            all.write_total(RecoveryWrite::SuppressedNonAgent),
        ),
        child_zero_safe_summary_prepared: fit_u64(cz.artifact_total(RecoveryArtifact::SafeSummary)),
        child_zero_safe_summary_written: fit_u64(
            cz.cell(RecoveryArtifact::SafeSummary, RecoveryWrite::Written),
        ),
        child_zero_safe_summary_write_lost: fit_u64(cz.artifact_lost(RecoveryArtifact::SafeSummary)),
        child_zero_log_ref_prepared: fit_u64(cz.artifact_total(RecoveryArtifact::LogRef)),
        child_zero_log_ref_written: fit_u64(
            cz.cell(RecoveryArtifact::LogRef, RecoveryWrite::Written),
        ),
        child_zero_log_ref_write_lost: fit_u64(cz.artifact_lost(RecoveryArtifact::LogRef)),
        child_zero_no_artifact_prepared: fit_u64(cz.artifact_total(RecoveryArtifact::None)),
        child_zero_notice_written: fit_u64(cz.write_total(RecoveryWrite::Written)),
        child_zero_notice_write_lost: fit_u64(cz_lost),
    }
}
