//! Independent bounded storage-health companion store (`0.2.7-storage1.*`).
//!
//! Uses a Level-2 lock (`0.2.7-storage1.lock`) so drop accounting remains available even while
//! the Level-1 directory lock (`feedback/`) is held externally.
use super::{
    locks::{
        DropReason, ErrorText, LockBudget, LockMode, StorageError, WriteMode, acquire_lock,
        validate_private_file,
    },
    store::{
        RawStorePair, StoreLayout, apply_store_batch, encode_json, parse_store_window,
        read_store_raw,
    },
};
use crate::domain::counter_map::unique;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const HEALTH_PREFIX: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1");
const HEALTH_LOCK_NAME: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1.lock");
const HEALTH_ARCHIVE_LIMIT: usize = 48 * 1024;
const HEALTH_ACTIVE_LIMIT: usize = 4 * 1024;

const HEALTH_STORE: StoreLayout = StoreLayout {
    prefix: HEALTH_PREFIX,
    archive_limit: HEALTH_ARCHIVE_LIMIT,
    active_limit: HEALTH_ACTIVE_LIMIT,
    invalid_text: ErrorText::InvalidStorage,
    oversized_text: ErrorText::OversizedStorage,
    clock_text: ErrorText::StorageClock,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::shell) enum StorageSchema {
    Impact,
    Efficiency,
    Reasons,
}

#[derive(Default, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::shell) struct SchemaHealth {
    #[serde(default)]
    pub(in crate::shell) spilled: u64,
    #[serde(default)]
    pub(in crate::shell) dropped: u64,
    #[serde(default, deserialize_with = "unique")]
    pub(in crate::shell) dropped_by_reason: BTreeMap<DropReason, u64>,
}

impl SchemaHealth {
    fn merge(&mut self, other: &Self) {
        self.spilled = self.spilled.saturating_add(other.spilled);
        self.dropped = self.dropped.saturating_add(other.dropped);
        for (&reason, &count) in &other.dropped_by_reason {
            let entry = self.dropped_by_reason.entry(reason).or_default();
            *entry = entry.saturating_add(count);
        }
    }
}

#[derive(Default, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::shell) struct HealthDay {
    #[serde(default, deserialize_with = "unique")]
    pub(in crate::shell) schemas: BTreeMap<StorageSchema, SchemaHealth>,
}

impl HealthDay {
    fn merge(&mut self, other: &Self) {
        for (&schema, item) in &other.schemas {
            self.schemas.entry(schema).or_default().merge(item);
        }
    }
}

pub(in crate::shell) type HealthHistory = BTreeMap<u64, HealthDay>;

#[derive(Clone, Copy, Debug)]
pub(in crate::shell) enum HealthDelta {
    Spilled(u64),
    Dropped(DropReason, u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::shell) enum StorageStatus {
    Complete,
    Degraded,
}

#[derive(Serialize)]
pub(in crate::shell) struct ImpactStorageReport {
    pub(in crate::shell) status: StorageStatus,
    pub(in crate::shell) pending_deltas: u64,
    pub(in crate::shell) last_7_days: SchemaHealth,
    pub(in crate::shell) last_30_days: SchemaHealth,
}

impl ImpactStorageReport {
    pub(in crate::shell) fn empty() -> Self {
        Self {
            status: StorageStatus::Complete,
            pending_deltas: 0,
            last_7_days: SchemaHealth::default(),
            last_30_days: SchemaHealth::default(),
        }
    }
}

#[derive(Serialize)]
pub(in crate::shell) struct EfficiencyHealthWindow {
    pub(in crate::shell) efficiency: SchemaHealth,
    pub(in crate::shell) reasons: SchemaHealth,
}

#[derive(Serialize)]
pub(in crate::shell) struct EfficiencyStorageReport {
    pub(in crate::shell) status: StorageStatus,
    pub(in crate::shell) pending_deltas: u64,
    pub(in crate::shell) last_7_days: EfficiencyHealthWindow,
    pub(in crate::shell) last_30_days: EfficiencyHealthWindow,
}

impl EfficiencyStorageReport {
    pub(in crate::shell) fn empty() -> Self {
        Self {
            status: StorageStatus::Complete,
            pending_deltas: 0,
            last_7_days: EfficiencyHealthWindow {
                efficiency: SchemaHealth::default(),
                reasons: SchemaHealth::default(),
            },
            last_30_days: EfficiencyHealthWindow {
                efficiency: SchemaHealth::default(),
                reasons: SchemaHealth::default(),
            },
        }
    }
}

/// Level-2 lock guard on `0.2.7-storage1.lock`. Never acquire Level-1 `DirLock` while holding this.
struct HealthLock(File);

impl Drop for HealthLock {
    fn drop(&mut self) {
        let _unlocked = self.0.unlock();
    }
}

impl HealthLock {
    fn shared_if_exists(dir: &Path, budget: LockBudget) -> Result<Option<Self>, StorageError> {
        let path = dir.join(HEALTH_LOCK_NAME);
        let file = match File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(StorageError::invalid(ErrorText::InvalidStorage));
            }
            Err(_) => return Err(StorageError::io()),
        };
        validate_private_file(&file, ErrorText::InvalidStorage)?;
        acquire_lock(&file, LockMode::Shared, budget)?;
        Ok(Some(Self(file)))
    }

    fn exclusive(dir: &Path, budget: LockBudget) -> Result<Self, StorageError> {
        let path = dir.join(HEALTH_LOCK_NAME);
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|err| match err.raw_os_error() {
                Some(libc::ELOOP) => StorageError::invalid(ErrorText::InvalidStorage),
                _ => StorageError::io(),
            })?;
        validate_private_file(&file, ErrorText::InvalidStorage)?;
        acquire_lock(&file, LockMode::Exclusive, budget)?;
        Ok(Self(file))
    }
}

pub(in crate::shell) fn read_raw_health(dir: &Path) -> Result<RawStorePair, StorageError> {
    let _guard = HealthLock::shared_if_exists(dir, LockBudget::Wait)?;
    read_store_raw(dir, HEALTH_STORE)
}

pub(in crate::shell) fn parse_health_window(
    raw: RawStorePair,
    now: u64,
) -> Result<HealthHistory, StorageError> {
    parse_store_window(raw, HEALTH_STORE, now)
}

fn merge_health_days(
    base: Option<HealthDay>,
    extras: Vec<HealthDay>,
) -> Result<HealthDay, StorageError> {
    let mut acc = base.unwrap_or_default();
    for item in extras {
        acc.merge(&item);
    }
    Ok(acc)
}

pub(in crate::shell) fn record_health_events(
    dir: &Path,
    now: u64,
    updates: &[(u64, StorageSchema, HealthDelta)],
) -> Result<(), StorageError> {
    if updates.is_empty() {
        return Ok(());
    }
    let _guard = HealthLock::exclusive(dir, LockBudget::HealthFast)?;
    let mut by_day: BTreeMap<u64, HealthDay> = BTreeMap::new();
    for &(day, schema, delta) in updates {
        let entry = by_day
            .entry(day)
            .or_default()
            .schemas
            .entry(schema)
            .or_default();
        match delta {
            HealthDelta::Spilled(n) => {
                entry.spilled = entry.spilled.saturating_add(n);
            }
            HealthDelta::Dropped(reason, n) => {
                entry.dropped = entry.dropped.saturating_add(n);
                let bucket = entry.dropped_by_reason.entry(reason).or_default();
                *bucket = bucket.saturating_add(n);
            }
        }
    }
    let batch: BTreeMap<u64, Vec<HealthDay>> = by_day
        .into_iter()
        .map(|(day, val)| (day, vec![val]))
        .collect();
    apply_store_batch(
        dir,
        HEALTH_STORE,
        now,
        WriteMode::Automatic,
        batch,
        merge_health_days,
        encode_json,
    )
}

fn schema_window(
    history: &HealthHistory,
    pending_days: &[u64],
    schema: StorageSchema,
    now: u64,
    days: u64,
) -> SchemaHealth {
    let start = now.saturating_sub(days.saturating_sub(1));
    let mut total = SchemaHealth::default();
    for (_, day) in history.range(start..=now) {
        if let Some(item) = day.schemas.get(&schema) {
            total.merge(item);
        }
    }
    for &pending_day in pending_days {
        if pending_day >= start && pending_day <= now {
            total.spilled = total.spilled.saturating_add(1);
        }
    }
    total
}

pub(in crate::shell) fn build_impact_report(
    history: &HealthHistory,
    pending_impact_days: &[u64],
    now: u64,
) -> ImpactStorageReport {
    let last_7_days = schema_window(history, pending_impact_days, StorageSchema::Impact, now, 7);
    let last_30_days = schema_window(history, pending_impact_days, StorageSchema::Impact, now, 30);
    let status = if last_30_days.dropped > 0 {
        StorageStatus::Degraded
    } else {
        StorageStatus::Complete
    };
    ImpactStorageReport {
        status,
        pending_deltas: u64::try_from(pending_impact_days.len()).unwrap_or(u64::MAX),
        last_7_days,
        last_30_days,
    }
}

pub(in crate::shell) fn build_efficiency_report(
    history: &HealthHistory,
    pending_eff_days: &[u64],
    pending_rsn_days: &[u64],
    pending_delta_files: u64,
    now: u64,
) -> EfficiencyStorageReport {
    let eff_7 = schema_window(history, pending_eff_days, StorageSchema::Efficiency, now, 7);
    let rsn_7 = schema_window(history, pending_rsn_days, StorageSchema::Reasons, now, 7);
    let eff_30 = schema_window(history, pending_eff_days, StorageSchema::Efficiency, now, 30);
    let rsn_30 = schema_window(history, pending_rsn_days, StorageSchema::Reasons, now, 30);
    let status = if eff_30.dropped > 0 || rsn_30.dropped > 0 {
        StorageStatus::Degraded
    } else {
        StorageStatus::Complete
    };
    EfficiencyStorageReport {
        status,
        pending_deltas: pending_delta_files,
        last_7_days: EfficiencyHealthWindow {
            efficiency: eff_7,
            reasons: rsn_7,
        },
        last_30_days: EfficiencyHealthWindow {
            efficiency: eff_30,
            reasons: rsn_30,
        },
    }
}
