//! Coordinated fast-path compaction, lock-free contention spill, and explicit commit flows.
use super::{
    apply_impact_batch,
    health::{HealthDelta, StorageSchema, record_health_events},
    locks::{DirLock, DropReason, ErrorText, LockBudget, StorageError, WriteMode},
    spill::{ParseDeltaMode, SpillDelta, parse_deltas, read_raw_deltas, remove_deltas, write_spill},
};
use crate::{
    domain::{
        efficiency::{Day as EfficiencyDay, ReasonDay},
        feedback::Day as FeedbackDay,
    },
    shell::efficiency::{apply_efficiency_batch, apply_reasons_batch},
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

struct GroupedBatches {
    paths: Vec<PathBuf>,
    impact: BTreeMap<u64, Vec<FeedbackDay>>,
    efficiency: BTreeMap<u64, Vec<EfficiencyDay>>,
    reasons: BTreeMap<u64, Vec<ReasonDay>>,
    pending_impact: BTreeMap<u64, u64>,
    pending_efficiency: BTreeMap<u64, u64>,
    pending_reasons: BTreeMap<u64, u64>,
}

impl GroupedBatches {
    fn from_pending(pending: Vec<(PathBuf, SpillDelta)>) -> Self {
        let mut grouped = Self {
            paths: Vec::with_capacity(pending.len()),
            impact: BTreeMap::new(),
            efficiency: BTreeMap::new(),
            reasons: BTreeMap::new(),
            pending_impact: BTreeMap::new(),
            pending_efficiency: BTreeMap::new(),
            pending_reasons: BTreeMap::new(),
        };
        for (path, delta) in pending {
            grouped.paths.push(path);
            let day = delta.utc_day;
            if let Some(imp) = delta.impact {
                grouped.impact.entry(day).or_default().push(imp);
                increment(&mut grouped.pending_impact, day);
            }
            if let Some(eff) = delta.efficiency {
                grouped.efficiency.entry(day).or_default().push(eff);
                increment(&mut grouped.pending_efficiency, day);
            }
            if let Some(rsn) = delta.reasons {
                grouped.reasons.entry(day).or_default().push(rsn);
                increment(&mut grouped.pending_reasons, day);
            }
        }
        grouped
    }

    fn push_current(&mut self, delta: SpillDelta) {
        let day = delta.utc_day;
        if let Some(imp) = delta.impact {
            self.impact.entry(day).or_default().push(imp);
        }
        if let Some(eff) = delta.efficiency {
            self.efficiency.entry(day).or_default().push(eff);
        }
        if let Some(rsn) = delta.reasons {
            self.reasons.entry(day).or_default().push(rsn);
        }
    }
}

fn increment(counts: &mut BTreeMap<u64, u64>, day: u64) {
    let entry = counts.entry(day).or_default();
    *entry = entry.saturating_add(1);
}

fn batch_counts<T>(batch: &BTreeMap<u64, Vec<T>>) -> Vec<(u64, u64)> {
    batch
        .iter()
        .filter_map(|(&day, items)| {
            let n = u64::try_from(items.len()).ok()?;
            (n > 0).then_some((day, n))
        })
        .collect()
}

fn record_outcome(
    health: &mut Vec<(u64, StorageSchema, HealthDelta)>,
    schema: StorageSchema,
    result: Result<(), StorageError>,
    pending_counts: &BTreeMap<u64, u64>,
    total_counts: &[(u64, u64)],
) {
    match result {
        Ok(()) => {
            for (&day, &n) in pending_counts {
                health.push((day, schema, HealthDelta::Spilled(n)));
            }
        }
        Err(err) => {
            for &(day, n) in total_counts {
                health.push((day, schema, HealthDelta::Dropped(err.reason, n)));
            }
        }
    }
}

fn flush_auto_batch<T>(
    health: &mut Vec<(u64, StorageSchema, HealthDelta)>,
    schema: StorageSchema,
    batch: BTreeMap<u64, Vec<T>>,
    pending_counts: &BTreeMap<u64, u64>,
    apply: impl FnOnce(BTreeMap<u64, Vec<T>>) -> Result<(), StorageError>,
) {
    if batch.is_empty() {
        return;
    }
    let totals = batch_counts(&batch);
    let result = apply(batch);
    record_outcome(health, schema, result, pending_counts, &totals);
}

fn push_spill_drops(dir: &Path, now: u64, delta: &SpillDelta, reason: DropReason) {
    let mut updates = Vec::new();
    if delta.impact.is_some() {
        updates.push((now, StorageSchema::Impact, HealthDelta::Dropped(reason, 1)));
    }
    if delta.efficiency.is_some() {
        updates.push((
            now,
            StorageSchema::Efficiency,
            HealthDelta::Dropped(reason, 1),
        ));
    }
    if delta.reasons.is_some() {
        updates.push((now, StorageSchema::Reasons, HealthDelta::Dropped(reason, 1)));
    }
    let _recorded = record_health_events(dir, now, &updates);
}

pub(in crate::shell) fn record_automatic(
    dir: &Path,
    now: u64,
    delta: SpillDelta,
) -> Result<(), StorageError> {
    let _lock = match DirLock::exclusive(dir, LockBudget::AutoFast) {
        Ok(lock) => lock,
        Err(err) if err.reason == DropReason::LockTimeout => {
            if let Err(drop_reason) = write_spill(dir, &delta) {
                push_spill_drops(dir, now, &delta, drop_reason);
            }
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    let valid_pending: Vec<_> = parse_deltas(read_raw_deltas(dir)?, ParseDeltaMode::SkipInvalid)?
        .into_iter()
        .filter(|(_, item)| item.utc_day <= now)
        .collect();
    let mut grouped = GroupedBatches::from_pending(valid_pending);
    grouped.push_current(delta);

    let mut health = Vec::new();
    flush_auto_batch(
        &mut health,
        StorageSchema::Impact,
        grouped.impact,
        &grouped.pending_impact,
        |b| apply_impact_batch(dir, now, WriteMode::Automatic, b),
    );
    flush_auto_batch(
        &mut health,
        StorageSchema::Reasons,
        grouped.reasons,
        &grouped.pending_reasons,
        |b| apply_reasons_batch(dir, now, WriteMode::Automatic, b),
    );
    flush_auto_batch(
        &mut health,
        StorageSchema::Efficiency,
        grouped.efficiency,
        &grouped.pending_efficiency,
        |b| apply_efficiency_batch(dir, now, WriteMode::Automatic, b),
    );

    remove_deltas(&grouped.paths);
    let _recorded = record_health_events(dir, now, &health);
    Ok(())
}

fn load_explicit_pending(
    dir: &Path,
    now: u64,
    clock_text: ErrorText,
) -> Result<GroupedBatches, StorageError> {
    let pending = parse_deltas(read_raw_deltas(dir)?, ParseDeltaMode::Strict)?;
    if pending.iter().any(|(_, item)| item.utc_day > now) {
        return Err(StorageError::clock(clock_text));
    }
    Ok(GroupedBatches::from_pending(pending))
}

pub(in crate::shell) fn commit_explicit_impact(
    dir: &Path,
    now: u64,
    current: FeedbackDay,
) -> Result<(), StorageError> {
    let _lock = DirLock::exclusive(dir, LockBudget::Wait)?;
    let mut grouped = load_explicit_pending(dir, now, ErrorText::FeedbackClock)?;
    grouped.impact.entry(now).or_default().push(current);

    apply_impact_batch(dir, now, WriteMode::Explicit, grouped.impact)?;

    let mut health = Vec::new();
    for (&day, &n) in &grouped.pending_impact {
        health.push((day, StorageSchema::Impact, HealthDelta::Spilled(n)));
    }
    flush_auto_batch(
        &mut health,
        StorageSchema::Reasons,
        grouped.reasons,
        &grouped.pending_reasons,
        |b| apply_reasons_batch(dir, now, WriteMode::Automatic, b),
    );
    flush_auto_batch(
        &mut health,
        StorageSchema::Efficiency,
        grouped.efficiency,
        &grouped.pending_efficiency,
        |b| apply_efficiency_batch(dir, now, WriteMode::Automatic, b),
    );

    remove_deltas(&grouped.paths);
    let _recorded = record_health_events(dir, now, &health);
    Ok(())
}

pub(in crate::shell) fn commit_explicit_efficiency(
    dir: &Path,
    now: u64,
    current: EfficiencyDay,
) -> Result<(), StorageError> {
    let _lock = DirLock::exclusive(dir, LockBudget::Wait)?;
    let mut grouped = load_explicit_pending(dir, now, ErrorText::EfficiencyClock)?;
    grouped.efficiency.entry(now).or_default().push(current);

    apply_efficiency_batch(dir, now, WriteMode::Explicit, grouped.efficiency)?;

    let mut health = Vec::new();
    for (&day, &n) in &grouped.pending_efficiency {
        health.push((day, StorageSchema::Efficiency, HealthDelta::Spilled(n)));
    }
    flush_auto_batch(
        &mut health,
        StorageSchema::Impact,
        grouped.impact,
        &grouped.pending_impact,
        |b| apply_impact_batch(dir, now, WriteMode::Automatic, b),
    );
    flush_auto_batch(
        &mut health,
        StorageSchema::Reasons,
        grouped.reasons,
        &grouped.pending_reasons,
        |b| apply_reasons_batch(dir, now, WriteMode::Automatic, b),
    );

    remove_deltas(&grouped.paths);
    let _recorded = record_health_events(dir, now, &health);
    Ok(())
}
