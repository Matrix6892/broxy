//! Bounded lock-free spill deltas on 64 static slots (`0.2.7-delta1.00..63.json`).
//!
//! Uses `NamedTempFile::persist_noclobber` (`renameat2(RENAME_NOREPLACE)` on Linux) to publish
//! complete 0600 JSON deltas atomically with a hard cap of 64 pending slots and 4 KiB per delta.
use super::locks::{DropReason, ErrorText, StorageError, read_private_bytes};
use crate::domain::{
    efficiency::{Day as EfficiencyDay, History as EfficiencyHistory, ReasonDay, ReasonHistory},
    feedback::{Day as FeedbackDay, History as FeedbackHistory},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};

const DELTA_PREFIX: &str = concat!(env!("CARGO_PKG_VERSION"), "-delta1.");
const DELTA_SUFFIX: &str = ".json";
const MAX_SPILL_SLOTS: usize = 64;
const MAX_DELTA_BYTES: usize = 4 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::shell) struct SpillDelta {
    pub(in crate::shell) utc_day: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::shell) impact: Option<FeedbackDay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::shell) efficiency: Option<EfficiencyDay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::shell) reasons: Option<ReasonDay>,
}

impl SpillDelta {
    pub(in crate::shell) fn from_parts(
        utc_day: u64,
        impact: Option<FeedbackDay>,
        efficiency: Option<EfficiencyDay>,
        reasons: Option<ReasonDay>,
    ) -> Option<Self> {
        if impact.is_none() && efficiency.is_none() && reasons.is_none() {
            return None;
        }
        Some(Self {
            utc_day,
            impact,
            efficiency,
            reasons,
        })
    }

    fn parse(bytes: &[u8]) -> Result<Self, StorageError> {
        let delta: Self = serde_json::from_slice(bytes)
            .map_err(|_| StorageError::invalid(ErrorText::InvalidDelta))?;
        if delta.impact.is_none() && delta.efficiency.is_none() && delta.reasons.is_none() {
            return Err(StorageError::invalid(ErrorText::InvalidDelta));
        }
        Ok(delta)
    }
}

pub(in crate::shell) enum RawDelta {
    Valid { path: PathBuf, bytes: Vec<u8> },
    Invalid,
}

#[derive(Clone, Copy)]
pub(in crate::shell) enum ParseDeltaMode {
    Strict,
    SkipInvalid,
}

fn is_delta_name(name: &str) -> bool {
    name.starts_with(DELTA_PREFIX) && name.ends_with(DELTA_SUFFIX)
}

fn is_valid_slot_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(DELTA_PREFIX) else {
        return false;
    };
    let Some(slot) = rest.strip_suffix(DELTA_SUFFIX) else {
        return false;
    };
    slot.len() == 2
        && slot.bytes().all(|b| b.is_ascii_digit())
        && slot
            .parse::<usize>()
            .is_ok_and(|idx| idx < MAX_SPILL_SLOTS)
}

fn start_slot() -> usize {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let mixed = nanos ^ std::process::id().wrapping_mul(2_654_435_761);
    usize::try_from(mixed % 64).unwrap_or(0)
}

pub(in crate::shell) fn write_spill(dir: &Path, delta: &SpillDelta) -> Result<(), DropReason> {
    let bytes = serde_json::to_vec(delta).map_err(|_| DropReason::SpillIo)?;
    if bytes.len() > MAX_DELTA_BYTES {
        return Err(DropReason::SizeLimit);
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|_| DropReason::SpillIo)?;
    tmp.write_all(&bytes).map_err(|_| DropReason::SpillIo)?;
    let start = start_slot();
    for offset in 0..MAX_SPILL_SLOTS {
        let slot = (start + offset) % MAX_SPILL_SLOTS;
        let target = dir.join(format!("{DELTA_PREFIX}{slot:02}{DELTA_SUFFIX}"));
        match tmp.persist_noclobber(&target) {
            Ok(_) => return Ok(()),
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {
                tmp = err.file;
            }
            Err(_) => return Err(DropReason::SpillIo),
        }
    }
    Err(DropReason::SpillFull)
}

pub(in crate::shell) fn read_raw_deltas(dir: &Path) -> Result<Vec<RawDelta>, StorageError> {
    let entries = fs::read_dir(dir).map_err(|_| StorageError::io())?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| StorageError::io())?;
        let os_name = entry.file_name();
        if let Some(name) = os_name.to_str()
            && is_delta_name(name)
        {
            names.push((name.to_owned(), entry.path()));
        }
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));

    let mut result = Vec::with_capacity(names.len());
    for (name, path) in names {
        if !is_valid_slot_name(&name) {
            result.push(RawDelta::Invalid);
            continue;
        }
        match read_private_bytes(
            &path,
            MAX_DELTA_BYTES,
            ErrorText::InvalidDelta,
            ErrorText::InvalidDelta,
        ) {
            Ok(Some(bytes)) => result.push(RawDelta::Valid { path, bytes }),
            Ok(None) => (),
            Err(_) => result.push(RawDelta::Invalid),
        }
    }
    Ok(result)
}

pub(in crate::shell) fn parse_deltas(
    raw: Vec<RawDelta>,
    mode: ParseDeltaMode,
) -> Result<Vec<(PathBuf, SpillDelta)>, StorageError> {
    let mut parsed = Vec::with_capacity(raw.len());
    for item in raw {
        match item {
            RawDelta::Valid { path, bytes } => match SpillDelta::parse(&bytes) {
                Ok(delta) => parsed.push((path, delta)),
                Err(err) => match mode {
                    ParseDeltaMode::Strict => return Err(err),
                    ParseDeltaMode::SkipInvalid => (),
                },
            },
            RawDelta::Invalid => match mode {
                ParseDeltaMode::Strict => {
                    return Err(StorageError::invalid(ErrorText::InvalidDelta));
                }
                ParseDeltaMode::SkipInvalid => (),
            },
        }
    }
    Ok(parsed)
}

pub(in crate::shell) fn remove_deltas(paths: &[PathBuf]) {
    for path in paths {
        let _removed = fs::remove_file(path);
    }
}

pub(in crate::shell) fn merge_feedback_days(
    base: Option<FeedbackDay>,
    extras: Vec<FeedbackDay>,
) -> Result<FeedbackDay, StorageError> {
    let mut iter = base.into_iter().chain(extras);
    let Some(mut acc) = iter.next() else {
        return Ok(FeedbackDay::default());
    };
    loop {
        let mut batch = FeedbackHistory::new();
        let mut count: u64 = 0;
        for next in iter.by_ref().take(6) {
            count = count.saturating_add(1);
            batch.insert(count, next);
        }
        if count == 0 {
            return Ok(acc);
        }
        batch.insert(0, acc);
        acc = FeedbackDay::week(&batch, count);
    }
}

#[derive(Deserialize)]
struct ReportCounts {
    counts: EfficiencyDay,
}

pub(in crate::shell) fn merge_efficiency_days(
    base: Option<EfficiencyDay>,
    extras: Vec<EfficiencyDay>,
) -> Result<EfficiencyDay, StorageError> {
    let mut iter = base.into_iter().chain(extras);
    let Some(first) = iter.next() else {
        return Ok(EfficiencyDay::default());
    };
    let Some(second) = iter.next() else {
        return Ok(first);
    };
    let mut batch = EfficiencyHistory::new();
    batch.insert(0, first);
    batch.insert(1, second);
    let mut last_key: u64 = 1;
    for next in iter {
        last_key = last_key.saturating_add(1);
        batch.insert(last_key, next);
    }
    let count = last_key.saturating_add(1);
    let report = EfficiencyDay::report_with_reasons(&batch, &ReasonHistory::new(), last_key, count);
    let bytes = serde_json::to_vec(&report).map_err(|_| StorageError::io())?;
    let decoded: ReportCounts = serde_json::from_slice(&bytes)
        .map_err(|_| StorageError::invalid(ErrorText::InvalidFeedback))?;
    Ok(decoded.counts)
}

pub(in crate::shell) fn merge_reason_days(
    base: Option<ReasonDay>,
    extras: Vec<ReasonDay>,
) -> Result<ReasonDay, StorageError> {
    let mut acc = base.unwrap_or_default();
    for item in extras {
        acc.merge(&item);
    }
    Ok(acc)
}
