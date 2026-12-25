//! Independent evidence of rejected writes. Never replay an observation.
use super::{
    health::{FallbackLock, HealthHistory, StorageSchema},
    locks::{
        DropReason, ErrorText, LockBudget, StorageError, check_clock, parse_unique_map,
        read_private_bytes, replace, utc_day_now,
    },
    store::{WINDOW_DAYS, encode_json},
};
use crate::domain::counter_map::{reasons, unique};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};

const FILE: &str = concat!(env!("CARGO_PKG_VERSION"), "-losses1.json");
const LOCK: &str = concat!(env!("CARGO_PKG_VERSION"), "-losses1.lock");
// Four buckets x five reasons x thirty days, including saturated counts.
const LIMIT: usize = 32 * 1024;

pub(in crate::shell) type Counts = BTreeMap<DropReason, u64>;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Day {
    #[serde(deserialize_with = "unique")]
    steps: Counts,
    #[serde(deserialize_with = "reasons")]
    automatic: BTreeMap<StorageSchema, Counts>,
}

#[derive(Default)]
pub(in crate::shell) struct Rejections {
    pub(in crate::shell) week: Counts,
    pub(in crate::shell) month: Counts,
}

pub(in crate::shell) enum Miss {
    Step(DropReason),
    Automatic(Vec<(StorageSchema, DropReason)>),
}

fn increment(counts: &mut Counts, reason: DropReason, delta: u64) {
    let count = counts.entry(reason).or_default();
    *count = count.saturating_add(delta);
}

/// This lock only protects rejected attempts and is independent of both data locks.
/// Its holder never calls a data writer. Losing this race cannot change a command's result.
pub(in crate::shell) fn note(dir: &Path, miss: Miss) -> Result<(), StorageError> {
    let _guard = FallbackLock::exclusive_file(&dir.join(LOCK), LockBudget::FallbackFast)?;
    let now = utc_day_now(ErrorText::StorageClock)?;
    let raw = snapshot(dir)?;
    let mut days = parse_unique_map::<Day>(raw.as_deref(), ErrorText::InvalidStorage)?;
    check_clock(&days, now, ErrorText::StorageClock)?;
    days.retain(|&day, _| now.saturating_sub(day) < WINDOW_DAYS);
    let today = days.entry(now).or_default();
    match miss {
        Miss::Step(reason) => increment(&mut today.steps, reason, 1),
        Miss::Automatic(drops) => {
            for (schema, reason) in drops {
                increment(today.automatic.entry(schema).or_default(), reason, 1);
            }
        }
    }
    let bytes = encode_json(days)?;
    if bytes.len() > LIMIT {
        return Err(StorageError::oversized(ErrorText::OversizedStorage));
    }
    replace(&dir.join(FILE), &bytes)
}

// One atomic replacement covers the whole window. Readers take no third lock.
// If replacement unlinks the open file before metadata validation, reopen once.
pub(super) fn snapshot(dir: &Path) -> Result<Option<Vec<u8>>, StorageError> {
    let path = dir.join(FILE);
    let read = || {
        read_private_bytes(
            &path,
            LIMIT,
            ErrorText::InvalidStorage,
            ErrorText::OversizedStorage,
        )
    };
    match read() {
        Err(err) if err.reason == DropReason::StoreInvalid => read(),
        result => result,
    }
}

pub(in crate::shell) fn include(
    raw: Option<Vec<u8>>,
    now: u64,
    health: &mut HealthHistory,
) -> Result<Rejections, StorageError> {
    let days = parse_unique_map::<Day>(raw.as_deref(), ErrorText::InvalidStorage)?;
    let mut rejected = Rejections::default();
    for (day, row) in days {
        if day > now || now - day >= WINDOW_DAYS {
            continue;
        }
        for (&reason, &count) in &row.steps {
            increment(&mut rejected.month, reason, count);
            if now - day < 7 {
                increment(&mut rejected.week, reason, count);
            }
        }
        // The step breakdown is a subset of efficiency drops. Count it only once.
        let step = (StorageSchema::Efficiency, row.steps);
        let schemas = &mut health.entry(day).or_default().schemas;
        for (schema, counts) in row.automatic.into_iter().chain([step]) {
            let entry = schemas.entry(schema).or_default();
            for (reason, count) in counts {
                entry.dropped = entry.dropped.saturating_add(count);
                increment(&mut entry.dropped_by_reason, reason, count);
            }
        }
    }
    Ok(rejected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_loss_history_fits_the_read_bound() -> Result<(), StorageError> {
        let saturated: Counts = [
            DropReason::LockTimeout,
            DropReason::StoreInvalid,
            DropReason::ClockSkew,
            DropReason::SizeLimit,
            DropReason::IoError,
        ]
        .map(|reason| (reason, u64::MAX))
        .into();
        let history = (0..WINDOW_DAYS)
            .map(|age| {
                let row = Day {
                    steps: saturated.clone(),
                    automatic: [
                        StorageSchema::Impact,
                        StorageSchema::Efficiency,
                        StorageSchema::Reasons,
                    ]
                    .map(|schema| (schema, saturated.clone()))
                    .into(),
                };
                (u64::MAX - age, row)
            })
            .collect();
        let bytes = encode_json(history)?;
        assert!(bytes.len() <= LIMIT);
        let mut health = HealthHistory::new();
        let rejected = include(Some(bytes), u64::MAX, &mut health)?;
        assert_eq!(rejected.month, saturated);
        assert_eq!(rejected.week, saturated);
        assert_eq!(
            health[&u64::MAX].schemas[&StorageSchema::Efficiency].dropped,
            u64::MAX
        );
        Ok(())
    }

    #[test]
    fn a_rejected_step_only_increments_its_own_bucket() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        note(dir, Miss::Step(DropReason::LockTimeout))?;
        note(
            dir,
            Miss::Automatic(vec![(StorageSchema::Efficiency, DropReason::LockTimeout)]),
        )?;
        let mut health = HealthHistory::new();
        let now = utc_day_now(ErrorText::StorageClock)?;
        let rejected = include(snapshot(dir)?, now, &mut health)?;
        let window = super::super::health::build_efficiency_report(&health, now).last_7_days;
        assert_eq!(window.efficiency.dropped, 2);
        assert_eq!(
            window.efficiency.dropped_by_reason[&DropReason::LockTimeout],
            2
        );
        assert_eq!(rejected.week[&DropReason::LockTimeout], 1);
        assert_eq!(window.reasons.dropped, 0);
        Ok(())
    }
}
