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
    locks::{DirLock, ErrorText, LockBudget, StorageError, WriteMode, utc_day_now},
    store::{RawStorePair, StoreLayout, encode_json, read_store_raw, update_store},
};
use crate::domain::{
    efficiency::{Day as EfficiencyDay, Delivery, Event, ReasonDay, Stage},
    feedback::{Day as FeedbackDay, Sample},
};
use std::path::Path;

const IMPACT_OVERFLOW_PREFIX: &str = concat!(env!("CARGO_PKG_VERSION"), "-impact1-overflow");
const EFF_OVERFLOW_PREFIX: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-overflow");
const REASONS_OVERFLOW_PREFIX: &str =
    concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-reasons-overflow");

pub(in crate::shell) const IMPACT_FALLBACK_STORE: StoreLayout = StoreLayout {
    prefix: IMPACT_OVERFLOW_PREFIX,
    archive_limit: 128 * 1024,
    active_limit: 128 * 1024,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::InvalidFeedback,
    clock_text: ErrorText::FeedbackClock,
};

pub(in crate::shell) const EFFICIENCY_FALLBACK_STORE: StoreLayout = StoreLayout {
    prefix: EFF_OVERFLOW_PREFIX,
    archive_limit: 560 * 1024,
    active_limit: 24 * 1024,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::OversizedEfficiency,
    clock_text: ErrorText::EfficiencyClock,
};

pub(in crate::shell) const REASONS_FALLBACK_STORE: StoreLayout = StoreLayout {
    prefix: REASONS_OVERFLOW_PREFIX,
    archive_limit: 48 * 1024,
    active_limit: 4 * 1024,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::OversizedEfficiency,
    clock_text: ErrorText::EfficiencyClock,
};

pub(in crate::shell) struct RawImpactSnapshot {
    pub(in crate::shell) now: u64,
    pub(in crate::shell) primary: RawStorePair,
    pub(in crate::shell) fallback: RawStorePair,
    pub(in crate::shell) health: RawStorePair,
}

pub(in crate::shell) struct RawEfficiencySnapshot {
    pub(in crate::shell) now: u64,
    pub(in crate::shell) eff_primary: RawStorePair,
    pub(in crate::shell) rsn_primary: RawStorePair,
    pub(in crate::shell) eff_fallback: RawStorePair,
    pub(in crate::shell) rsn_fallback: RawStorePair,
    pub(in crate::shell) health: RawStorePair,
}

/// Reads primary and fallback raw bytes without ever waiting on Lock 2 while holding Lock 1.
pub(in crate::shell) fn read_impact_snapshot(
    dir: &Path,
    primary_layout: StoreLayout,
) -> Result<RawImpactSnapshot, StorageError> {
    let dir_lock = DirLock::shared(dir, LockBudget::Wait)?;
    let now_primary = utc_day_now(ErrorText::FeedbackClock)?;
    let primary = read_store_raw(dir, primary_layout)?;

    match FallbackLock::try_shared_if_exists(dir)? {
        SharedLockAttempt::Acquired(fb_lock) => {
            let fallback = read_store_raw(dir, IMPACT_FALLBACK_STORE)?;
            let health = read_raw_health_locked(dir)?;
            let now = now_primary.max(utc_day_now(ErrorText::FeedbackClock)?);
            drop(fb_lock);
            drop(dir_lock);
            Ok(RawImpactSnapshot {
                now,
                primary,
                fallback,
                health,
            })
        }
        SharedLockAttempt::Busy => {
            // Release primary shared lock immediately before waiting on the fallback lock.
            drop(dir_lock);
            let fb_lock = FallbackLock::shared_if_exists(dir, LockBudget::Wait)?;
            let now_fb = utc_day_now(ErrorText::FeedbackClock)?;
            let fallback = read_store_raw(dir, IMPACT_FALLBACK_STORE)?;
            let health = read_raw_health_locked(dir)?;
            drop(fb_lock);
            Ok(RawImpactSnapshot {
                now: now_primary.max(now_fb),
                primary,
                fallback,
                health,
            })
        }
    }
}

/// Reads primary and fallback efficiency + reasons raw bytes without nested lock waiting.
pub(in crate::shell) fn read_efficiency_snapshot(
    dir: &Path,
    eff_layout: StoreLayout,
    rsn_layout: StoreLayout,
) -> Result<RawEfficiencySnapshot, StorageError> {
    let dir_lock = DirLock::shared(dir, LockBudget::Wait)?;
    let now_primary = utc_day_now(ErrorText::EfficiencyClock)?;
    let eff_primary = read_store_raw(dir, eff_layout)?;
    let rsn_primary = read_store_raw(dir, rsn_layout)?;

    match FallbackLock::try_shared_if_exists(dir)? {
        SharedLockAttempt::Acquired(fb_lock) => {
            let eff_fallback = read_store_raw(dir, EFFICIENCY_FALLBACK_STORE)?;
            let rsn_fallback = read_store_raw(dir, REASONS_FALLBACK_STORE)?;
            let health = read_raw_health_locked(dir)?;
            let now = now_primary.max(utc_day_now(ErrorText::EfficiencyClock)?);
            drop(fb_lock);
            drop(dir_lock);
            Ok(RawEfficiencySnapshot {
                now,
                eff_primary,
                rsn_primary,
                eff_fallback,
                rsn_fallback,
                health,
            })
        }
        SharedLockAttempt::Busy => {
            drop(dir_lock);
            let fb_lock = FallbackLock::shared_if_exists(dir, LockBudget::Wait)?;
            let now_fb = utc_day_now(ErrorText::EfficiencyClock)?;
            let eff_fallback = read_store_raw(dir, EFFICIENCY_FALLBACK_STORE)?;
            let rsn_fallback = read_store_raw(dir, REASONS_FALLBACK_STORE)?;
            let health = read_raw_health_locked(dir)?;
            drop(fb_lock);
            Ok(RawEfficiencySnapshot {
                now: now_primary.max(now_fb),
                eff_primary,
                rsn_primary,
                eff_fallback,
                rsn_fallback,
                health,
            })
        }
    }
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
    let Ok(_guard) = FallbackLock::exclusive(dir, LockBudget::FallbackFast) else {
        return;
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

pub(in crate::shell) fn record_fallback_efficiency(
    dir: &Path,
    event: Event,
    sample: Option<Sample>,
) {
    let Ok(_guard) = FallbackLock::exclusive(dir, LockBudget::FallbackFast) else {
        return;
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
        && (call.stage != Stage::Ok
            || delivery != Delivery::Complete
            || call.partial_omissions > 0)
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
    let res = update_store::<EfficiencyDay, _>(
        dir,
        EFFICIENCY_FALLBACK_STORE,
        now,
        WriteMode::Automatic,
        |day| day.record(event),
        encode_json,
    );
    push_health_result(&mut updates, StorageSchema::Efficiency, res);
    let _recorded = update_health_locked(dir, now, &updates);
}
