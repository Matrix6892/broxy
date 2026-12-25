//! Independent opt-in. Only an explicit step submission can report a write error.
//!
//! Legacy `0.2.7-efficiency1` files stay strictly byte-schema-compatible with older builds.
//! Companion failure-reason (`0.2.7-efficiency1-reasons`) and storage-health (`0.2.7-storage1`)
//! stores live in separate bounded files with shared read snapshots and lock-free contention spill.
use super::{
    Outcome,
    feedback::{
        Access, compact, directory,
        health::{
            EfficiencyStorageReport, build_efficiency_report, parse_health_window, read_raw_health,
        },
        locks::{DirLock, ErrorText, LockBudget, StorageError, WriteMode},
        spill::{
            ParseDeltaMode, SpillDelta, merge_efficiency_days, merge_reason_days, parse_deltas,
            read_raw_deltas,
        },
        store::{
            StoreLayout, WINDOW_DAYS, apply_store_batch, encode_json, parse_store_window,
            read_store_raw,
        },
        today,
    },
    io::Terminal,
};
use crate::domain::{
    args::Command,
    efficiency::{
        Call, Day, Delivery, Event, FailureReason, History, Labels, ReasonDay, ReasonHistory, Stage,
        Step,
    },
    feedback::{Day as FeedbackDay, Sample},
};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1");
const REASONS_BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-reasons");
// 30 saturated legacy days, including sparse operation x reason tables.
const LIMIT: usize = 560 * 1024;
// One saturated legacy day plus its single-entry map wrapper; legacy reads still use LIMIT.
const ACTIVE_LIMIT: usize = 24 * 1024;
// 30 saturated companion reason days (30 * ~1.2 KiB <= 48 KiB).
const REASONS_LIMIT: usize = 48 * 1024;
const ACTIVE_REASONS_LIMIT: usize = 4 * 1024;

const LEGACY_STORE: StoreLayout = StoreLayout {
    prefix: BUILD,
    archive_limit: LIMIT,
    active_limit: ACTIVE_LIMIT,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::OversizedEfficiency,
    clock_text: ErrorText::EfficiencyClock,
};

const REASONS_STORE: StoreLayout = StoreLayout {
    prefix: REASONS_BUILD,
    archive_limit: REASONS_LIMIT,
    active_limit: ACTIVE_REASONS_LIMIT,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::OversizedEfficiency,
    clock_text: ErrorText::EfficiencyClock,
};

pub(super) fn apply_efficiency_batch(
    dir: &Path,
    now: u64,
    mode: WriteMode,
    updates: BTreeMap<u64, Vec<Day>>,
) -> Result<(), StorageError> {
    apply_store_batch(
        dir,
        LEGACY_STORE,
        now,
        mode,
        updates,
        merge_efficiency_days,
        encode_json,
    )
}

pub(super) fn apply_reasons_batch(
    dir: &Path,
    now: u64,
    mode: WriteMode,
    updates: BTreeMap<u64, Vec<ReasonDay>>,
) -> Result<(), StorageError> {
    apply_store_batch(
        dir,
        REASONS_STORE,
        now,
        mode,
        updates,
        merge_reason_days,
        encode_json,
    )
}

struct PendingEfficiency {
    eff_days: Vec<u64>,
    rsn_days: Vec<u64>,
    delta_files: u64,
}

fn merge_pending_efficiency(
    days: &mut History,
    reasons: &mut ReasonHistory,
    pending: Vec<(PathBuf, SpillDelta)>,
    now: u64,
) -> Result<PendingEfficiency, StorageError> {
    let mut eff_by_day: BTreeMap<u64, Vec<Day>> = BTreeMap::new();
    let mut rsn_by_day: BTreeMap<u64, Vec<ReasonDay>> = BTreeMap::new();
    let mut eff_days = Vec::new();
    let mut rsn_days = Vec::new();
    let mut delta_files: u64 = 0;

    for (_, delta) in pending {
        let in_window = delta.utc_day <= now && now - delta.utc_day < WINDOW_DAYS;
        let touches_eff = delta.efficiency.is_some() || delta.reasons.is_some();
        if touches_eff {
            delta_files = delta_files.saturating_add(1);
        }
        if let Some(eff) = delta.efficiency {
            eff_days.push(delta.utc_day);
            if in_window {
                eff_by_day.entry(delta.utc_day).or_default().push(eff);
            }
        }
        if let Some(rsn) = delta.reasons {
            rsn_days.push(delta.utc_day);
            if in_window {
                rsn_by_day.entry(delta.utc_day).or_default().push(rsn);
            }
        }
    }

    for (day, extras) in eff_by_day {
        let existing = days.remove(&day);
        let merged = merge_efficiency_days(existing, extras)?;
        days.insert(day, merged);
    }
    for (day, extras) in rsn_by_day {
        let existing = reasons.remove(&day);
        let merged = merge_reason_days(existing, extras)?;
        reasons.insert(day, merged);
    }
    Ok(PendingEfficiency {
        eff_days,
        rsn_days,
        delta_files,
    })
}

struct RawEfficiencySnapshot {
    now: u64,
    eff: super::feedback::store::RawStorePair,
    rsn: super::feedback::store::RawStorePair,
    deltas: Vec<super::feedback::spill::RawDelta>,
    health: super::feedback::store::RawStorePair,
}

fn read_efficiency_snapshot(dir: &Path) -> Outcome<RawEfficiencySnapshot> {
    let dir_lock = DirLock::shared(dir, LockBudget::Wait)
        .map_err(|_| "private efficiency state unavailable")?;
    let now = today()?;
    let eff = read_store_raw(dir, LEGACY_STORE)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    let rsn = read_store_raw(dir, REASONS_STORE)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    let deltas =
        read_raw_deltas(dir).map_err(|_| "invalid or unavailable efficiency counters")?;
    let health =
        read_raw_health(dir).map_err(|_| "invalid or unavailable efficiency counters")?;
    drop(dir_lock);
    Ok(RawEfficiencySnapshot {
        now,
        eff,
        rsn,
        deltas,
        health,
    })
}

fn report_days() -> Outcome<(u64, History, ReasonHistory, EfficiencyStorageReport)> {
    let dir = directory(Access::Inspect).map_err(|_| "private efficiency state unavailable")?;
    match fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((
                today()?,
                History::new(),
                ReasonHistory::new(),
                EfficiencyStorageReport::empty(),
            ));
        }
        Err(_) => return Err("private efficiency state unavailable".into()),
        Ok(meta) if !meta.is_dir() => return Err("private efficiency state unavailable".into()),
        Ok(_) => (),
    }
    let snap = read_efficiency_snapshot(&dir)?;
    let now = snap.now;
    let mut days: History = parse_store_window(snap.eff, LEGACY_STORE, now)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    let mut reasons: ReasonHistory = parse_store_window(snap.rsn, REASONS_STORE, now)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    let pending = parse_deltas(snap.deltas, ParseDeltaMode::Strict)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    let health = parse_health_window(snap.health, now)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    let merged = merge_pending_efficiency(&mut days, &mut reasons, pending, now)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    days.retain(|&day, _| day <= now && now - day < WINDOW_DAYS);
    reasons.retain(|&day, _| day <= now && now - day < WINDOW_DAYS);
    let storage = build_efficiency_report(
        &health,
        &merged.eff_days,
        &merged.rsn_days,
        merged.delta_files,
        now,
    );
    Ok((now, days, reasons, storage))
}

fn enabled() -> bool {
    ["BROXY_FEEDBACK", "BROXY_EFFICIENCY"]
        .iter()
        .all(|name| std::env::var_os(name).as_deref() == Some("1".as_ref()))
}

pub fn begin(command: &Command) -> Option<Call> {
    if !enabled() {
        return None;
    }
    let label = |key| std::env::var(key).ok().filter(|s| s.len() <= 32);
    let purpose = label("BROXY_EFFICIENCY_PURPOSE");
    let reason = label("BROXY_EFFICIENCY_REASON");
    let switch = label("BROXY_EFFICIENCY_SWITCH");
    let labels = Labels::parse(
        purpose.as_deref().unwrap_or(""),
        reason.as_deref().unwrap_or(""),
        switch.as_deref().unwrap_or(""),
    );
    Call::start(command, labels)
}

pub(super) fn stage(terminal: &mut dyn Terminal, stage: Stage) {
    if let Some(call) = terminal.observation() {
        call.stage = stage;
    }
}

pub(super) fn fail(terminal: &mut dyn Terminal, stage: Stage, reason: FailureReason) {
    if let Some(call) = terminal.observation() {
        call.stage = stage;
        call.failure_reason = reason;
    }
}

pub(super) fn partial_omissions(terminal: &mut dyn Terminal, count: usize) {
    if let Some(call) = terminal.observation()
        && let Ok(n) = u64::try_from(count)
    {
        call.partial_omissions = call.partial_omissions.saturating_add(n);
    }
}

pub(super) fn local_input(terminal: &mut dyn Terminal, bytes: usize) {
    if let Some(call) = terminal.observation()
        && let Ok(bytes) = u64::try_from(bytes)
    {
        call.input.stdout = bytes;
        call.stage = Stage::LocalCompute;
    }
}

pub(super) fn record(event: Event, sample: Option<Sample>) -> Outcome {
    let dir = directory(Access::Record)?;
    let now = today()?;
    match event {
        Event::Step(step) => {
            let mut day = Day::default();
            day.record(Event::Step(step));
            compact::commit_explicit_efficiency(&dir, now, day)?;
            Ok(())
        }
        Event::Finished(call, delivery, output, flush) => {
            let impact = sample.map(|s| {
                let mut day = FeedbackDay::default();
                day.observe(s);
                day
            });
            let reasons = if call.stage != Stage::Ok
                || delivery != Delivery::Complete
                || call.partial_omissions > 0
            {
                let mut rday = ReasonDay::default();
                rday.observe(&call, delivery);
                Some(rday)
            } else {
                None
            };
            let mut eff = Day::default();
            eff.record(Event::Finished(call, delivery, output, flush));
            if let Some(delta) = SpillDelta::from_parts(now, impact, Some(eff), reasons) {
                compact::record_automatic(&dir, now, delta)?;
            }
            Ok(())
        }
    }
}

pub(super) fn submit(terminal: &mut dyn Terminal, step: Step) -> Outcome {
    if !enabled() {
        return Err("step requires BROXY_FEEDBACK=1 and BROXY_EFFICIENCY=1".into());
    }
    record(Event::Step(step), None).map_err(|_| "could not record local step")?;
    terminal.out_line(format_args!("recorded locally"));
    Ok(())
}

pub(super) fn report(terminal: &mut dyn Terminal) -> Outcome {
    let (now, days, reasons, storage) = report_days()?;
    let report = serde_json::json!({
        "build": BUILD,
        "utc_day": now,
        "last_7_days": Day::report_with_reasons(&days, &reasons, now, 7),
        "last_30_days": Day::report_with_reasons(&days, &reasons, now, 30),
        "storage": storage,
    });
    terminal.out_line(format_args!("{report}"));
    Ok(())
}
