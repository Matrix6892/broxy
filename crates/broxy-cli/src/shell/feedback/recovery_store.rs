//! Independent bounded companion store for post-spawn recovery counters
//! (`0.2.7-efficiency1-recovery.*` and overflow shard) preserving full rollback compatibility.

use std::path::Path;

use super::{
    locks::{ErrorText, StorageError, WriteMode},
    store::{
        RawStorePair, StoreLayout, encode_json, parse_store_window, read_store_raw, update_store,
    },
};
use crate::domain::efficiency::{Event, RecoveryDay, RecoveryHistory};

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

pub(in crate::shell) fn needs_recovery(event: &Event) -> bool {
    matches!(event, Event::Finished(call, ..) if call.recovery.is_recorded())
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

pub(in crate::shell) fn record_recovery_into(
    dir: &Path,
    layout: StoreLayout,
    now: u64,
    event: &Event,
) -> Result<(), StorageError> {
    let Event::Finished(call, ..) = event else {
        return Ok(());
    };
    if !call.recovery.is_recorded() {
        return Ok(());
    }
    let child = call.child;
    let obs = call.recovery;
    update_store::<RecoveryDay, _>(
        dir,
        layout,
        now,
        WriteMode::Automatic,
        |day| day.observe(child, obs),
        encode_json,
    )
}
