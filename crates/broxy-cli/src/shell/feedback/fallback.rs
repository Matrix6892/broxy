//! Independent daily-aggregate fallback shard (`*-overflow.json`/`.archive.json`) and
//! zero-nested-wait coordinated snapshot readers across primary and fallback shards.
//!
//! Only UTC daily sums are stored on disk. There are no per-invocation delta files, no compaction
//! into primary files, and no double-counting crash window between shards.
use super::{
    encode_impact_packed,
    health::{
        FallbackLock, HealthDelta, SharedLockAttempt, StorageSchema, read_raw_health_locked,
        update_health_locked,
    },
    locks::{DirLock, DropReason, ErrorText, LockBudget, StorageError, WriteMode, utc_day_now},
    losses::{self, Miss},
    recovery_store::{RECOVERY_FALLBACK_STORE, read_recovery_raw, record_automatic},
    store::{RawStorePair, StoreLayout, encode_json, read_store_raw, update_store},
};
use crate::domain::{
    efficiency::{Delivery, Event, ReasonDay, Stage},
    feedback::{Day as FeedbackDay, Sample},
};
use std::path::Path;

const IMPACT_OVERFLOW_PREFIX: &str = concat!(env!("CARGO_PKG_VERSION"), "-impact1-overflow");
const EFF_OVERFLOW_PREFIX: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-overflow");
const REASONS_OVERFLOW_PREFIX: &str =
    concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-reasons-overflow");
const FACTS_OVERFLOW_PREFIX: &str =
    concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-facts-overflow");

pub(in crate::shell) const IMPACT_FALLBACK_STORE: StoreLayout = StoreLayout {
    prefix: IMPACT_OVERFLOW_PREFIX,
    archive_limit: 128 * 1024,
    active_limit: 128 * 1024,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::InvalidFeedback,
    clock_text: ErrorText::FeedbackClock,
};

const fn eff_store(prefix: &'static str, archive_limit: usize, active_limit: usize) -> StoreLayout {
    StoreLayout {
        prefix,
        archive_limit,
        active_limit,
        invalid_text: ErrorText::InvalidFeedback,
        oversized_text: ErrorText::OversizedEfficiency,
        clock_text: ErrorText::EfficiencyClock,
    }
}

pub(in crate::shell) const EFFICIENCY_FALLBACK_STORE: StoreLayout =
    eff_store(EFF_OVERFLOW_PREFIX, 560 * 1024, 24 * 1024);

pub(in crate::shell) const REASONS_FALLBACK_STORE: StoreLayout =
    eff_store(REASONS_OVERFLOW_PREFIX, 48 * 1024, 4 * 1024);

pub(in crate::shell) const FACTS_FALLBACK_STORE: StoreLayout =
    eff_store(FACTS_OVERFLOW_PREFIX, 96 * 1024, 4 * 1024);

pub(in crate::shell) struct RawImpactSnapshot {
    pub(in crate::shell) losses: Option<Vec<u8>>,
    pub(in crate::shell) now: u64,
    pub(in crate::shell) primary: RawStorePair,
    pub(in crate::shell) fallback: RawStorePair,
    pub(in crate::shell) health: RawStorePair,
}

pub(in crate::shell) struct RawEfficiencySnapshot {
    pub(in crate::shell) losses: Option<Vec<u8>>,
    pub(in crate::shell) now: u64,
    pub(in crate::shell) eff_primary: RawStorePair,
    pub(in crate::shell) rsn_primary: RawStorePair,
    pub(in crate::shell) facts_primary: RawStorePair,
    pub(in crate::shell) eff_fallback: RawStorePair,
    pub(in crate::shell) rsn_fallback: RawStorePair,
    pub(in crate::shell) rec_primary: RawStorePair,
    pub(in crate::shell) rec_fallback: RawStorePair,
    pub(in crate::shell) facts_fallback: RawStorePair,
    pub(in crate::shell) health: RawStorePair,
}

/// Read both stores and the independently replaced loss file in one UTC window.
/// Discard the entire snapshot if a writer or midnight races the read.
fn read_snapshot<T>(
    dir: &Path,
    mut today: impl FnMut() -> Result<u64, StorageError>,
    mut read: impl FnMut(u64) -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    let deadline = LockBudget::Wait.deadline();
    let budget = LockBudget::Until(deadline);
    while std::time::Instant::now() < deadline {
        let primary = DirLock::shared(dir, budget)?;
        let fallback = match FallbackLock::try_shared_if_exists(dir)? {
            SharedLockAttempt::Acquired(lock) => lock,
            SharedLockAttempt::Busy => {
                // Never wait under the primary lock.
                drop(primary);
                drop(FallbackLock::shared_if_exists(dir, budget)?);
                continue;
            }
        };
        let now = today()?;
        let result = read(now);
        if now != today()? || matches!(&result, Err(e) if e.reason == DropReason::LockTimeout) {
            continue;
        }
        // The first fallback writer may have created its persistent lock after our probe.
        if fallback.is_some()
            || matches!(
                FallbackLock::try_shared_if_exists(dir)?,
                SharedLockAttempt::Acquired(None)
            )
        {
            return result;
        }
    }
    Err(StorageError::lock_busy())
}

/// Reads primary and fallback raw bytes without ever waiting on Lock 2 while holding Lock 1.
pub(in crate::shell) fn read_impact_snapshot(
    dir: &Path,
    primary_layout: StoreLayout,
) -> Result<RawImpactSnapshot, StorageError> {
    read_snapshot(
        dir,
        || utc_day_now(ErrorText::FeedbackClock),
        |now| {
            Ok(RawImpactSnapshot {
                now,
                primary: read_store_raw(dir, primary_layout)?,
                fallback: read_store_raw(dir, IMPACT_FALLBACK_STORE)?,
                losses: losses::snapshot(dir)?,
                health: read_raw_health_locked(dir)?,
            })
        },
    )
}

/// Reads primary and fallback efficiency, reasons, and log-view bytes without nested lock waiting.
pub(in crate::shell) fn read_efficiency_snapshot(
    dir: &Path,
    eff_layout: StoreLayout,
    rsn_layout: StoreLayout,
    facts_layout: StoreLayout,
) -> Result<RawEfficiencySnapshot, StorageError> {
    read_snapshot(
        dir,
        || utc_day_now(ErrorText::EfficiencyClock),
        |now| {
            let (rec_primary, rec_fallback) = read_recovery_raw(dir)?;
            Ok(RawEfficiencySnapshot {
                now,
                eff_primary: read_store_raw(dir, eff_layout)?,
                rsn_primary: read_store_raw(dir, rsn_layout)?,
                facts_primary: read_store_raw(dir, facts_layout)?,
                eff_fallback: read_store_raw(dir, EFFICIENCY_FALLBACK_STORE)?,
                rsn_fallback: read_store_raw(dir, REASONS_FALLBACK_STORE)?,
                rec_primary,
                rec_fallback,
                facts_fallback: read_store_raw(dir, FACTS_FALLBACK_STORE)?,
                losses: losses::snapshot(dir)?,
                health: read_raw_health_locked(dir)?,
            })
        },
    )
}

fn push_health_result(
    updates: &mut Vec<(StorageSchema, HealthDelta)>,
    schema: StorageSchema,
    result: Result<(), StorageError>,
) {
    let delta = match result {
        Ok(()) => HealthDelta::FallbackWrite,
        Err(err) => HealthDelta::Dropped(err.reason),
    };
    updates.push((schema, delta));
}

pub(in crate::shell) fn record_fallback_impact(dir: &Path, sample: Sample) {
    let _guard = match FallbackLock::exclusive(dir, LockBudget::FallbackFast) {
        Ok(lock) => lock,
        Err(err) => {
            let missed = Miss::Automatic(vec![(StorageSchema::Impact, err.reason)]);
            let _recorded = losses::note(dir, missed);
            return;
        }
    };
    let Ok(now) = utc_day_now(ErrorText::FeedbackClock) else {
        return;
    };
    let res = update_store::<FeedbackDay, _>(
        dir,
        IMPACT_FALLBACK_STORE,
        now,
        WriteMode::Automatic,
        |day| day.observe(sample),
        encode_impact_packed,
    );
    let mut updates = Vec::new();
    push_health_result(&mut updates, StorageSchema::Impact, res);
    let _recorded = update_health_locked(dir, now, &updates);
}

pub(in crate::shell) fn needs_reason(event: &Event) -> bool {
    matches!(event, Event::Finished(call, delivery, _, _)
        if call.stage != Stage::Ok || *delivery != Delivery::Complete || call.partial_omissions > 0)
}

pub(in crate::shell) fn record_fallback_efficiency(
    dir: &Path,
    event: Event,
    sample: Option<Sample>,
) {
    let _guard = match FallbackLock::exclusive(dir, LockBudget::FallbackFast) {
        Ok(lock) => lock,
        Err(err) => {
            let mut missed = vec![(StorageSchema::Efficiency, err.reason)];
            if sample.is_some() {
                missed.push((StorageSchema::Impact, err.reason));
            }
            if needs_reason(&event) {
                missed.push((StorageSchema::Reasons, err.reason));
            }
            let _recorded = losses::note(dir, Miss::Automatic(missed));
            return;
        }
    };
    let Ok(now) = utc_day_now(ErrorText::EfficiencyClock) else {
        return;
    };
    let mut updates = Vec::new();
    if let Some(sample) = sample {
        let res = update_store::<FeedbackDay, _>(
            dir,
            IMPACT_FALLBACK_STORE,
            now,
            WriteMode::Automatic,
            |day| day.observe(sample),
            encode_impact_packed,
        );
        push_health_result(&mut updates, StorageSchema::Impact, res);
    }
    if let Event::Finished(ref call, delivery, _, _) = event
        && needs_reason(&event)
    {
        let res = update_store::<ReasonDay, _>(
            dir,
            REASONS_FALLBACK_STORE,
            now,
            WriteMode::Automatic,
            |day| day.observe(call, delivery),
            encode_json,
        );
        push_health_result(&mut updates, StorageSchema::Reasons, res);
    }
    let res = record_automatic(
        dir,
        now,
        event,
        EFFICIENCY_FALLBACK_STORE,
        RECOVERY_FALLBACK_STORE,
        FACTS_FALLBACK_STORE,
    );
    push_health_result(&mut updates, StorageSchema::Efficiency, res);
    let _recorded = update_health_locked(dir, now, &updates);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_fallback_writer_invalidates_a_lockless_read() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let mut reads = 0;
        let observed = read_snapshot(
            dir,
            || Ok(1),
            |_| {
                reads += 1;
                if reads == 1 {
                    let _writer = FallbackLock::exclusive(dir, LockBudget::FallbackFast)?;
                }
                Ok(reads)
            },
        )?;
        assert_eq!(observed, 2);
        assert_eq!(read_snapshot(dir, || Ok(1), |_| Ok(9))?, 9);
        Ok(())
    }

    #[test]
    fn busy_fallback_never_reads_a_partial_snapshot() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let _writer = FallbackLock::exclusive(dir, LockBudget::Wait)?;
        let mut reads = 0;
        let result = read_snapshot(
            dir,
            || Ok(1),
            |_| {
                reads += 1;
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(reads, 0);
        Ok(())
    }

    #[test]
    fn discard_cross_day_or_replaced_snapshots_on_both_lock_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        for has_lock in [false, true] {
            if has_lock {
                drop(FallbackLock::exclusive(dir, LockBudget::Wait)?);
            }
            let mut dates = [99, 100, 100, 100, 100, 100, 100, 100].into_iter();
            let mut inputs = Vec::new();
            let snapshot = read_snapshot(
                dir,
                || dates.next().ok_or_else(StorageError::io),
                |day| {
                    inputs.push(day);
                    match inputs.len() {
                        2 | 3 => Err(StorageError::lock_busy()),
                        _ => Ok((day, inputs.len())),
                    }
                },
            )?;
            assert_eq!(snapshot, (100, 4));
            assert_eq!(inputs, [99, 100, 100, 100]);
        }
        Ok(())
    }
}
