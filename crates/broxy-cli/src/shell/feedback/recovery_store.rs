//! Independent bounded companion store for post-spawn recovery counters
//! (`0.2.7-efficiency1-recovery.*` and overflow shard) preserving full rollback compatibility.

use std::path::Path;

use super::{
    locks::{ErrorText, StorageError, WriteMode},
    store::{
        RawStorePair, StoreLayout, encode_json, parse_store_window, read_store_raw, update_store,
    },
};
use crate::domain::efficiency::{
    Child, Day, Event, LogViewDay, RecoveryDay, RecoveryHistory, RecoveryObservation,
};

const RECOVERY_BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-recovery");
const RECOVERY_OVERFLOW_BUILD: &str =
    concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-recovery-overflow");
// 30 saturated days (20 artifact x write cells x 2 scopes + 3 triggers <= ~1.8 KiB/day <= 64 KiB).
const RECOVERY_ARCHIVE_LIMIT: usize = 64 * 1024;
const RECOVERY_ACTIVE_LIMIT: usize = 4 * 1024;

pub(in crate::shell) const RECOVERY_STORE: StoreLayout = StoreLayout {
    prefix: RECOVERY_BUILD,
    archive_limit: RECOVERY_ARCHIVE_LIMIT,
    active_limit: RECOVERY_ACTIVE_LIMIT,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::OversizedEfficiency,
    clock_text: ErrorText::EfficiencyClock,
};

pub(in crate::shell) const RECOVERY_FALLBACK_STORE: StoreLayout = StoreLayout {
    prefix: RECOVERY_OVERFLOW_BUILD,
    archive_limit: RECOVERY_ARCHIVE_LIMIT,
    active_limit: RECOVERY_ACTIVE_LIMIT,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::OversizedEfficiency,
    clock_text: ErrorText::EfficiencyClock,
};

fn recovery_payload(event: &Event) -> Option<(Child, RecoveryObservation)> {
    match event {
        Event::Finished(call, ..) if call.recovery.is_recorded() => {
            Some((call.child, call.recovery))
        }
        Event::Finished(..) | Event::Step(_) => None,
    }
}

pub(in crate::shell) fn read_recovery_raw(
    dir: &Path,
) -> Result<(RawStorePair, RawStorePair), StorageError> {
    Ok((
        read_store_raw(dir, RECOVERY_STORE)?,
        read_store_raw(dir, RECOVERY_FALLBACK_STORE)?,
    ))
}

pub(in crate::shell) fn parse_recovery_window(
    raw: RawStorePair,
    layout: StoreLayout,
    now: u64,
) -> Result<RecoveryHistory, StorageError> {
    parse_store_window(raw, layout, now)
}

fn record_recovery_into(
    dir: &Path,
    layout: StoreLayout,
    now: u64,
    child: Child,
    obs: RecoveryObservation,
) -> Result<(), StorageError> {
    update_store::<RecoveryDay, _>(
        dir,
        layout,
        now,
        WriteMode::Automatic,
        |day| day.observe(child, obs),
        encode_json,
    )
}

/// Both optional breakdowns are subsets of the same durable call. Publish a
/// breakdown only after its denominator, on the same shard and under its lock.
pub(in crate::shell) fn record_automatic(
    dir: &Path,
    now: u64,
    event: Event,
    calls: StoreLayout,
    recovery: StoreLayout,
    views: StoreLayout,
) -> Result<(), StorageError> {
    let recovery_record = recovery_payload(&event);
    let mut delta = LogViewDay::default();
    if let Event::Finished(ref call, delivery, output, _) = event {
        delta.observe(call, delivery, output);
    }
    update_store::<Day, _>(
        dir,
        calls,
        now,
        WriteMode::Automatic,
        |day| day.record(event),
        encode_json,
    )?;
    // Legacy and interrupted writers leave a measurable gap in coverage.
    if let Some((child, obs)) = recovery_record {
        let _stored = record_recovery_into(dir, recovery, now, child, obs);
    }
    if !delta.views.is_empty() {
        let _stored = update_store::<LogViewDay, _>(
            dir,
            views,
            now,
            WriteMode::Automatic,
            |day| day.merge(&delta),
            encode_json,
        );
    }
    Ok(())
}
