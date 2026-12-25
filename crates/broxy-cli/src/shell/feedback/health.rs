//! Independent Level-2 fallback lock and bounded storage-health daily counters (`0.2.7-storage1.*`).
use super::{
    locks::{
        DropReason, ErrorText, LockBudget, LockMode, StorageError, WriteMode, acquire_lock,
        try_lock_once, utc_day_now, validate_private_file,
    },
    store::{
        RawStorePair, StoreLayout, encode_json, parse_store_window, read_store_raw, update_store,
    },
};
use crate::domain::counter_map::unique;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, io, os::unix::fs::OpenOptionsExt, path::Path};

const HEALTH_PREFIX: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1");
const FALLBACK_LOCK_NAME: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1.lock");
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
    pub(in crate::shell) fallback_writes: u64,
    #[serde(default)]
    pub(in crate::shell) dropped: u64,
    #[serde(default, deserialize_with = "unique")]
    pub(in crate::shell) dropped_by_reason: BTreeMap<DropReason, u64>,
}

impl SchemaHealth {
    fn merge(&mut self, other: &Self) {
        self.fallback_writes = self.fallback_writes.saturating_add(other.fallback_writes);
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

pub(in crate::shell) type HealthHistory = BTreeMap<u64, HealthDay>;

#[derive(Clone, Copy, Debug)]
pub(in crate::shell) enum HealthDelta {
    FallbackWrite,
    Dropped(DropReason),
}

/// Honest observability status: `best_effort` indicates zero recorded drops (unrecorded losses
/// remain possible if both primary and fallback locks or storage were simultaneously unavailable);
/// `degraded` indicates at least one recorded drop in the 30-day window.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::shell) enum StorageStatus {
    BestEffort,
    Degraded,
}

#[derive(Serialize)]
pub(in crate::shell) struct ImpactStorageReport {
    pub(in crate::shell) status: StorageStatus,
    pub(in crate::shell) last_7_days: SchemaHealth,
    pub(in crate::shell) last_30_days: SchemaHealth,
}

impl ImpactStorageReport {
    pub(in crate::shell) fn empty() -> Self {
        Self {
            status: StorageStatus::BestEffort,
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
    pub(in crate::shell) last_7_days: EfficiencyHealthWindow,
    pub(in crate::shell) last_30_days: EfficiencyHealthWindow,
}

impl EfficiencyStorageReport {
    pub(in crate::shell) fn empty() -> Self {
        Self {
            status: StorageStatus::BestEffort,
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

/// Level-2 lock guard protecting the fallback daily aggregates and `0.2.7-storage1.*`.
/// Never acquire Level-1 `DirLock` while holding this guard.
pub(in crate::shell) struct FallbackLock(File);

impl Drop for FallbackLock {
    fn drop(&mut self) {
        let _unlocked = self.0.unlock();
    }
}

pub(in crate::shell) enum SharedLockAttempt {
    Acquired(Option<FallbackLock>),
    Busy,
}

impl FallbackLock {
    fn open_existing(dir: &Path) -> Result<Option<File>, StorageError> {
        let path = dir.join(FALLBACK_LOCK_NAME);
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
        Ok(Some(file))
    }

    pub(in crate::shell) fn try_shared_if_exists(
        dir: &Path,
    ) -> Result<SharedLockAttempt, StorageError> {
        let Some(file) = Self::open_existing(dir)? else {
            return Ok(SharedLockAttempt::Acquired(None));
        };
        if try_lock_once(&file, LockMode::Shared)? {
            Ok(SharedLockAttempt::Acquired(Some(Self(file))))
        } else {
            Ok(SharedLockAttempt::Busy)
        }
    }

    pub(in crate::shell) fn shared_if_exists(
        dir: &Path,
        budget: LockBudget,
    ) -> Result<Option<Self>, StorageError> {
        let Some(file) = Self::open_existing(dir)? else {
            return Ok(None);
        };
        acquire_lock(&file, LockMode::Shared, budget)?;
        Ok(Some(Self(file)))
    }

    pub(in crate::shell) fn exclusive(
        dir: &Path,
        budget: LockBudget,
    ) -> Result<Self, StorageError> {
        let path = dir.join(FALLBACK_LOCK_NAME);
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

pub(in crate::shell) fn read_raw_health_locked(dir: &Path) -> Result<RawStorePair, StorageError> {
    read_store_raw(dir, HEALTH_STORE)
}

pub(in crate::shell) fn parse_health_window(
    raw: RawStorePair,
    now: u64,
) -> Result<HealthHistory, StorageError> {
    parse_store_window(raw, HEALTH_STORE, now)
}

pub(in crate::shell) fn update_health_locked(
    dir: &Path,
    now: u64,
    updates: &[(StorageSchema, HealthDelta)],
) -> Result<(), StorageError> {
    if updates.is_empty() {
        return Ok(());
    }
    update_store::<HealthDay, _>(
        dir,
        HEALTH_STORE,
        now,
        WriteMode::Automatic,
        |day| {
            for &(schema, delta) in updates {
                let entry = day.schemas.entry(schema).or_default();
                match delta {
                    HealthDelta::FallbackWrite => {
                        entry.fallback_writes = entry.fallback_writes.saturating_add(1);
                    }
                    HealthDelta::Dropped(reason) => {
                        entry.dropped = entry.dropped.saturating_add(1);
                        let bucket = entry.dropped_by_reason.entry(reason).or_default();
                        *bucket = bucket.saturating_add(1);
                    }
                }
            }
        },
        encode_json,
    )
}

pub(in crate::shell) fn record_primary_drops(dir: &Path, drops: &[(StorageSchema, DropReason)]) {
    if drops.is_empty() {
        return;
    }
    let Ok(_guard) = FallbackLock::exclusive(dir, LockBudget::FallbackFast) else {
        return;
    };
    let Ok(now) = utc_day_now(ErrorText::StorageClock) else {
        return;
    };
    let updates: Vec<_> = drops
        .iter()
        .map(|&(schema, reason)| (schema, HealthDelta::Dropped(reason)))
        .collect();
    let _recorded = update_health_locked(dir, now, &updates);
}

fn schema_window(
    history: &HealthHistory,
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
    total
}

pub(in crate::shell) fn build_impact_report(
    history: &HealthHistory,
    now: u64,
) -> ImpactStorageReport {
    let last_7_days = schema_window(history, StorageSchema::Impact, now, 7);
    let last_30_days = schema_window(history, StorageSchema::Impact, now, 30);
    let status = if last_30_days.dropped > 0 {
        StorageStatus::Degraded
    } else {
        StorageStatus::BestEffort
    };
    ImpactStorageReport {
        status,
        last_7_days,
        last_30_days,
    }
}

pub(in crate::shell) fn build_efficiency_report(
    history: &HealthHistory,
    now: u64,
) -> EfficiencyStorageReport {
    let eff_7 = schema_window(history, StorageSchema::Efficiency, now, 7);
    let rsn_7 = schema_window(history, StorageSchema::Reasons, now, 7);
    let eff_30 = schema_window(history, StorageSchema::Efficiency, now, 30);
    let rsn_30 = schema_window(history, StorageSchema::Reasons, now, 30);
    let status = if eff_30.dropped > 0 || rsn_30.dropped > 0 {
        StorageStatus::Degraded
    } else {
        StorageStatus::BestEffort
    };
    EfficiencyStorageReport {
        status,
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
