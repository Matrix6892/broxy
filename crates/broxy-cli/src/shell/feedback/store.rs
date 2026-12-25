//! Unified active/archive daily store operations with crash-safe rollover and hot-day isolation.
use super::locks::{
    ErrorText, StorageError, WriteMode, check_clock, parse_unique_map, read_private_bytes, replace,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

pub(in crate::shell) const WINDOW_DAYS: u64 = 30;

#[derive(Clone, Copy)]
pub(in crate::shell) struct StoreLayout {
    pub(in crate::shell) prefix: &'static str,
    pub(in crate::shell) archive_limit: usize,
    pub(in crate::shell) active_limit: usize,
    pub(in crate::shell) invalid_text: ErrorText,
    pub(in crate::shell) oversized_text: ErrorText,
    pub(in crate::shell) clock_text: ErrorText,
}

impl StoreLayout {
    pub(in crate::shell) fn active_path(self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.json", self.prefix))
    }

    pub(in crate::shell) fn archive_path(self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.archive.json", self.prefix))
    }
}

pub(in crate::shell) struct RawStorePair {
    archive: Option<Vec<u8>>,
    active: Option<Vec<u8>>,
}

pub(in crate::shell) fn read_store_raw(
    dir: &Path,
    layout: StoreLayout,
) -> Result<RawStorePair, StorageError> {
    let archive = read_private_bytes(
        &layout.archive_path(dir),
        layout.archive_limit,
        layout.invalid_text,
        layout.oversized_text,
    )?;
    let active = read_private_bytes(
        &layout.active_path(dir),
        layout.archive_limit,
        layout.invalid_text,
        layout.oversized_text,
    )?;
    Ok(RawStorePair { archive, active })
}

pub(in crate::shell) fn parse_store_window<T: DeserializeOwned>(
    raw: RawStorePair,
    layout: StoreLayout,
    now: u64,
) -> Result<BTreeMap<u64, T>, StorageError> {
    let mut days: BTreeMap<u64, T> = parse_unique_map(raw.archive.as_deref(), layout.invalid_text)?;
    let active: BTreeMap<u64, T> = parse_unique_map(raw.active.as_deref(), layout.invalid_text)?;
    // Active entries supersede duplicate dates so an interrupted rollover never double-counts.
    days.extend(active);
    days.retain(|&day, _| day <= now && now - day < WINDOW_DAYS);
    Ok(days)
}

pub(in crate::shell) fn merge_histories<T>(
    primary: &mut BTreeMap<u64, T>,
    fallback: BTreeMap<u64, T>,
    merge: impl Fn(&mut T, &T),
) {
    for (day, extra) in fallback {
        match primary.get_mut(&day) {
            Some(base) => merge(base, &extra),
            None => {
                primary.insert(day, extra);
            }
        }
    }
}

pub(in crate::shell) fn encode_json<T: Serialize>(
    days: BTreeMap<u64, T>,
) -> Result<Vec<u8>, StorageError> {
    serde_json::to_vec(&days).map_err(|_| StorageError::io())
}

fn write_encoded<T, E>(
    path: &Path,
    days: BTreeMap<u64, T>,
    limit: usize,
    oversized_text: ErrorText,
    encode: &E,
) -> Result<(), StorageError>
where
    E: Fn(BTreeMap<u64, T>) -> Result<Vec<u8>, StorageError>,
{
    let bytes = encode(days)?;
    if bytes.len() > limit {
        return Err(StorageError::oversized(oversized_text));
    }
    replace(path, &bytes)
}

enum ArchiveSync {
    Keep,
    Write,
}

fn sync_archive<T, E>(
    archive_path: &Path,
    layout: StoreLayout,
    past: BTreeMap<u64, T>,
    sync: ArchiveSync,
    encode: &E,
) -> Result<(), StorageError>
where
    E: Fn(BTreeMap<u64, T>) -> Result<Vec<u8>, StorageError>,
{
    match sync {
        ArchiveSync::Keep => Ok(()),
        ArchiveSync::Write => write_encoded(
            archive_path,
            past,
            layout.archive_limit,
            layout.oversized_text,
            encode,
        ),
    }
}

struct RolloverCtx {
    dir: PathBuf,
    layout: StoreLayout,
    now: u64,
}

fn recover_today_from_archive<T, E>(
    ctx: &RolloverCtx,
    mut past: BTreeMap<u64, T>,
    had_other_active: bool,
    archive_had_days: bool,
    apply: impl FnOnce(&mut T),
    encode: &E,
) -> Result<(), StorageError>
where
    T: Default + DeserializeOwned,
    E: Fn(BTreeMap<u64, T>) -> Result<Vec<u8>, StorageError>,
{
    let archive_path = ctx.layout.archive_path(&ctx.dir);
    let active_path = ctx.layout.active_path(&ctx.dir);
    if had_other_active {
        // Preserve prior active days in archive while keeping today's only copy intact.
        let raw_staged = encode(past)?;
        if raw_staged.len() > ctx.layout.archive_limit {
            return Err(StorageError::oversized(ctx.layout.oversized_text));
        }
        replace(&archive_path, &raw_staged)?;
        past = parse_unique_map(Some(&raw_staged), ctx.layout.invalid_text)?;
    }
    let mut day = past.remove(&ctx.now).unwrap_or_default();
    apply(&mut day);
    // Write active BEFORE removing today's only copy from archive.
    write_encoded(
        &active_path,
        BTreeMap::from([(ctx.now, day)]),
        ctx.layout.active_limit,
        ctx.layout.oversized_text,
        encode,
    )?;
    let sync = if !past.is_empty() || archive_had_days {
        ArchiveSync::Write
    } else {
        ArchiveSync::Keep
    };
    // The active entry has committed and masks its archive duplicate. Reporting failure here
    // invites a duplicate increment. The next rollover also removes any stale duplicate.
    let _cleanup = sync_archive(&archive_path, ctx.layout, past, sync, encode);
    Ok(())
}

fn rollover_and_write<T, E>(
    ctx: &RolloverCtx,
    active: BTreeMap<u64, T>,
    current: Option<T>,
    apply: impl FnOnce(&mut T),
    encode: &E,
) -> Result<(), StorageError>
where
    T: Default + DeserializeOwned,
    E: Fn(BTreeMap<u64, T>) -> Result<Vec<u8>, StorageError>,
{
    let archive_path = ctx.layout.archive_path(&ctx.dir);
    let raw_past = read_private_bytes(
        &archive_path,
        ctx.layout.archive_limit,
        ctx.layout.invalid_text,
        ctx.layout.oversized_text,
    )?;
    let mut past: BTreeMap<u64, T> =
        parse_unique_map(raw_past.as_deref(), ctx.layout.invalid_text)?;
    check_clock(&past, ctx.now, ctx.layout.clock_text)?;

    let archive_had_days = !past.is_empty();
    let had_other_active = !active.is_empty();
    let archive_has_today = past.contains_key(&ctx.now);
    // Active entries supersede duplicate dates.
    past.extend(active);
    let before_prune = past.len();
    past.retain(|&day, _| day <= ctx.now && ctx.now - day < WINDOW_DAYS);
    let pruned = past.len() != before_prune;

    if current.is_none() && archive_has_today {
        return recover_today_from_archive(
            ctx,
            past,
            had_other_active,
            archive_had_days,
            apply,
            encode,
        );
    }

    let dropped_today = past.remove(&ctx.now).is_some();
    let sync = if (had_other_active || dropped_today || pruned)
        && (!past.is_empty() || archive_had_days)
    {
        ArchiveSync::Write
    } else {
        ArchiveSync::Keep
    };
    sync_archive(&archive_path, ctx.layout, past, sync, encode)?;

    let mut day = current.unwrap_or_default();
    apply(&mut day);
    write_encoded(
        &ctx.layout.active_path(&ctx.dir),
        BTreeMap::from([(ctx.now, day)]),
        ctx.layout.active_limit,
        ctx.layout.oversized_text,
        encode,
    )
}

pub(in crate::shell) fn update_store<T, E>(
    dir: &Path,
    layout: StoreLayout,
    now: u64,
    mode: WriteMode,
    apply: impl FnOnce(&mut T),
    encode: E,
) -> Result<(), StorageError>
where
    T: Default + DeserializeOwned,
    E: Fn(BTreeMap<u64, T>) -> Result<Vec<u8>, StorageError>,
{
    let active_path = layout.active_path(dir);
    let raw_active = read_private_bytes(
        &active_path,
        layout.archive_limit,
        layout.invalid_text,
        layout.oversized_text,
    )?;
    let mut active: BTreeMap<u64, T> =
        parse_unique_map(raw_active.as_deref(), layout.invalid_text)?;
    check_clock(&active, now, layout.clock_text)?;

    let current = active.remove(&now);
    if matches!(mode, WriteMode::Automatic)
        && active.is_empty()
        && let Some(mut day) = current
    {
        // Hot path: never open or depend on archive while updating an open today file.
        apply(&mut day);
        return write_encoded(
            &active_path,
            BTreeMap::from([(now, day)]),
            layout.active_limit,
            layout.oversized_text,
            &encode,
        );
    }

    let ctx = RolloverCtx {
        dir: dir.to_path_buf(),
        layout,
        now,
    };
    rollover_and_write(&ctx, active, current, apply, &encode)
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
