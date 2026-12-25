//! Unified active/archive daily store operations shared across impact, efficiency, reasons, and health.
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
    let mut days: BTreeMap<u64, T> =
        parse_unique_map(raw.archive.as_deref(), layout.invalid_text)?;
    let active: BTreeMap<u64, T> = parse_unique_map(raw.active.as_deref(), layout.invalid_text)?;
    // Active entries supersede duplicate dates so an interrupted rollover never double-counts.
    days.extend(active);
    days.retain(|&day, _| day <= now && now - day < WINDOW_DAYS);
    Ok(days)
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

#[derive(Clone, Copy)]
enum PriorActive {
    Empty,
    NonEmpty,
}

struct Target {
    dir: PathBuf,
    layout: StoreLayout,
    now: u64,
}

struct RolloverInput<T> {
    active: BTreeMap<u64, T>,
    current: Option<T>,
    past_updates: BTreeMap<u64, Vec<T>>,
    today_updates: Vec<T>,
}

fn roll_archive<T, M, E>(
    target: &Target,
    active: BTreeMap<u64, T>,
    past_updates: BTreeMap<u64, Vec<T>>,
    merge: &M,
    encode: &E,
) -> Result<Option<T>, StorageError>
where
    T: DeserializeOwned,
    M: Fn(Option<T>, Vec<T>) -> Result<T, StorageError>,
    E: Fn(BTreeMap<u64, T>) -> Result<Vec<u8>, StorageError>,
{
    let layout = target.layout;
    let now = target.now;
    let archive_path = layout.archive_path(&target.dir);
    let raw_past = read_private_bytes(
        &archive_path,
        layout.archive_limit,
        layout.invalid_text,
        layout.oversized_text,
    )?;
    let mut past: BTreeMap<u64, T> = parse_unique_map(raw_past.as_deref(), layout.invalid_text)?;
    check_clock(&past, now, layout.clock_text)?;

    let archive_had_days = !past.is_empty();
    let had_other_active = !active.is_empty();
    let archive_today = past.remove(&now);
    let dropped_today = archive_today.is_some();
    past.extend(active);

    let mut merged_past = false;
    for (day, deltas) in past_updates {
        if now - day < WINDOW_DAYS && !deltas.is_empty() {
            let existing = past.remove(&day);
            past.insert(day, merge(existing, deltas)?);
            merged_past = true;
        }
    }

    let before_prune = past.len();
    past.retain(|&day, _| day < now && now - day < WINDOW_DAYS);
    let archive_changed =
        had_other_active || dropped_today || merged_past || past.len() != before_prune;
    if archive_changed && (!past.is_empty() || archive_had_days) {
        write_encoded(
            &archive_path,
            past,
            layout.archive_limit,
            layout.oversized_text,
            encode,
        )?;
    }
    Ok(archive_today)
}

fn write_active<T, M, E>(
    target: &Target,
    base_today: Option<T>,
    today_updates: Vec<T>,
    prior: PriorActive,
    merge: &M,
    encode: &E,
) -> Result<(), StorageError>
where
    M: Fn(Option<T>, Vec<T>) -> Result<T, StorageError>,
    E: Fn(BTreeMap<u64, T>) -> Result<Vec<u8>, StorageError>,
{
    let layout = target.layout;
    let now = target.now;
    let active_path = layout.active_path(&target.dir);
    let next = if !today_updates.is_empty() {
        Some(BTreeMap::from([(now, merge(base_today, today_updates)?)]))
    } else if let Some(today_val) = base_today {
        Some(BTreeMap::from([(now, today_val)]))
    } else if matches!(prior, PriorActive::NonEmpty) {
        Some(BTreeMap::new())
    } else {
        None
    };
    if let Some(map) = next {
        write_encoded(
            &active_path,
            map,
            layout.active_limit,
            layout.oversized_text,
            encode,
        )?;
    }
    Ok(())
}

fn apply_rollover<T, M, E>(
    target: &Target,
    input: RolloverInput<T>,
    merge: &M,
    encode: &E,
) -> Result<(), StorageError>
where
    T: DeserializeOwned,
    M: Fn(Option<T>, Vec<T>) -> Result<T, StorageError>,
    E: Fn(BTreeMap<u64, T>) -> Result<Vec<u8>, StorageError>,
{
    let prior = if input.active.is_empty() {
        PriorActive::Empty
    } else {
        PriorActive::NonEmpty
    };
    let archive_today = roll_archive(target, input.active, input.past_updates, merge, encode)?;
    write_active(
        target,
        input.current.or(archive_today),
        input.today_updates,
        prior,
        merge,
        encode,
    )
}

pub(in crate::shell) fn apply_store_batch<T, M, E>(
    dir: &Path,
    layout: StoreLayout,
    now: u64,
    mode: WriteMode,
    mut updates: BTreeMap<u64, Vec<T>>,
    merge: M,
    encode: E,
) -> Result<(), StorageError>
where
    T: DeserializeOwned,
    M: Fn(Option<T>, Vec<T>) -> Result<T, StorageError>,
    E: Fn(BTreeMap<u64, T>) -> Result<Vec<u8>, StorageError>,
{
    if updates.is_empty() {
        return Ok(());
    }
    check_clock(&updates, now, layout.clock_text)?;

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
    let today_updates = updates.remove(&now).unwrap_or_default();
    if matches!(mode, WriteMode::Automatic)
        && active.is_empty()
        && updates.is_empty()
        && let Some(day) = current
    {
        let merged = merge(Some(day), today_updates)?;
        return write_encoded(
            &active_path,
            BTreeMap::from([(now, merged)]),
            layout.active_limit,
            layout.oversized_text,
            &encode,
        );
    }

    let target = Target {
        dir: dir.to_path_buf(),
        layout,
        now,
    };
    let input = RolloverInput {
        active,
        current,
        past_updates: updates,
        today_updates,
    };
    apply_rollover(&target, input, &merge, &encode)
}
