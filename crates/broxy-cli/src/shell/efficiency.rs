//! Independent opt-in. Only an explicit step submission can report a write error.
//!
//! Legacy `0.2.7-efficiency1` files stay strictly byte-schema-compatible with older builds.
//! New failure-reason and partial-omission counters live in a separate bounded companion store
//! (`0.2.7-efficiency1-reasons`) updated independently under the same directory lock.
use super::{
    Outcome,
    feedback::{Access, directory, lock, read_private, replace, today, update_locked},
    io::Terminal,
};
use crate::domain::{
    args::Command,
    efficiency::{
        Call, Day, Event, FailureReason, History, Labels, ReasonDay, ReasonHistory, Stage, Step,
    },
    feedback::Sample,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1");
const REASONS_BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-reasons");
const WINDOW_DAYS: u64 = 30;
// 30 saturated legacy days, including sparse operation × reason tables.
const LIMIT: usize = 560 * 1024;
// One saturated legacy day plus its single-entry map wrapper; legacy reads still use LIMIT.
const ACTIVE_LIMIT: usize = 24 * 1024;
// 30 saturated companion reason days (30 * ~1.2 KiB <= 48 KiB).
const REASONS_LIMIT: usize = 48 * 1024;
const ACTIVE_REASONS_LIMIT: usize = 4 * 1024;

#[derive(Clone, Copy)]
struct StoreLayout {
    prefix: &'static str,
    archive_limit: usize,
    active_limit: usize,
}

const LEGACY_STORE: StoreLayout = StoreLayout {
    prefix: BUILD,
    archive_limit: LIMIT,
    active_limit: ACTIVE_LIMIT,
};

const REASONS_STORE: StoreLayout = StoreLayout {
    prefix: REASONS_BUILD,
    archive_limit: REASONS_LIMIT,
    active_limit: ACTIVE_REASONS_LIMIT,
};

enum ActiveToday {
    Present,
    Absent,
}

enum ArchiveUpdate {
    Keep,
    Write,
}

impl StoreLayout {
    fn active_path(self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.json", self.prefix))
    }

    fn archive_path(self, dir: &Path) -> PathBuf {
        dir.join(format!("{}.archive.json", self.prefix))
    }
}

fn check_clock<T>(history: &BTreeMap<u64, T>, now: u64) -> Outcome {
    if history.last_key_value().is_some_and(|(&day, _)| day > now) {
        return Err("efficiency clock moved backwards".into());
    }
    Ok(())
}

fn write_history<T: Serialize>(path: &Path, days: &BTreeMap<u64, T>, limit: usize) -> Outcome {
    let bytes = serde_json::to_vec(days)?;
    if bytes.len() > limit {
        return Err("oversized efficiency counters".into());
    }
    replace(path, &bytes)
}

fn prepare_archive<T>(
    past: &mut BTreeMap<u64, T>,
    active: BTreeMap<u64, T>,
    today_state: ActiveToday,
    now: u64,
) -> ArchiveUpdate {
    let archive_had_days = !past.is_empty();
    let had_other_active = !active.is_empty();
    let dropped_today = match today_state {
        ActiveToday::Present => past.remove(&now).is_some(),
        ActiveToday::Absent => false,
    };
    // Active entries win on duplicate dates, so an interrupted rollover never
    // counts a day twice.
    past.extend(active);
    let before_prune = past.len();
    past.retain(|&day, _| day <= now && now - day < WINDOW_DAYS);
    let changed = had_other_active || dropped_today || past.len() != before_prune;
    if changed && (!past.is_empty() || archive_had_days) {
        ArchiveUpdate::Write
    } else {
        ArchiveUpdate::Keep
    }
}

fn rollover<T: Default + Serialize + DeserializeOwned>(
    dir: &Path,
    layout: StoreLayout,
    active: BTreeMap<u64, T>,
    current: Option<T>,
    now: u64,
) -> Outcome<T> {
    let archive_file = layout.archive_path(dir);
    let mut past: BTreeMap<u64, T> = read_private(&archive_file, layout.archive_limit)?;
    check_clock(&past, now)?;
    let today_state = if current.is_some() {
        ActiveToday::Present
    } else {
        ActiveToday::Absent
    };
    match prepare_archive(&mut past, active, today_state, now) {
        ArchiveUpdate::Write => write_history(&archive_file, &past, layout.archive_limit)?,
        ArchiveUpdate::Keep => (),
    }
    Ok(current.or_else(|| past.remove(&now)).unwrap_or_default())
}

fn update_store<T: Default + Serialize + DeserializeOwned>(
    dir: &Path,
    layout: StoreLayout,
    now: u64,
    allow_hot_skip_archive: bool,
    apply: impl FnOnce(&mut T),
) -> Outcome {
    let active_file = layout.active_path(dir);
    let mut active: BTreeMap<u64, T> = read_private(&active_file, layout.archive_limit)?;
    check_clock(&active, now)?;
    let current = active.remove(&now);
    let mut day = match current {
        // Explicit confirmations require a readable history. Automatic samples
        // stay on the single-day path even when the archive is unavailable.
        Some(day) if active.is_empty() && allow_hot_skip_archive => day,
        current => rollover(dir, layout, active, current, now)?,
    };
    apply(&mut day);
    write_history(&active_file, &BTreeMap::from([(now, day)]), layout.active_limit)
}

fn read_store_window<T: DeserializeOwned>(
    dir: &Path,
    layout: StoreLayout,
    now: u64,
) -> Outcome<BTreeMap<u64, T>> {
    let mut days: BTreeMap<u64, T> = read_private(&layout.archive_path(dir), layout.archive_limit)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    let active: BTreeMap<u64, T> = read_private(&layout.active_path(dir), layout.archive_limit)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    days.extend(active);
    days.retain(|&day, _| day <= now && now - day < WINDOW_DAYS);
    Ok(days)
}

fn report_days() -> Outcome<(u64, History, ReasonHistory)> {
    let dir = directory(Access::Inspect).map_err(|_| "private efficiency state unavailable")?;
    match fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((today()?, History::new(), ReasonHistory::new()));
        }
        Err(_) => return Err("private efficiency state unavailable".into()),
        Ok(_) => (),
    }
    let _lock = lock(&dir).map_err(|_| "private efficiency state unavailable")?;
    let now = today()?;
    let days: History = read_store_window(&dir, LEGACY_STORE, now)?;
    let reasons: ReasonHistory = read_store_window(&dir, REASONS_STORE, now)?;
    Ok((now, days, reasons))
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
    let _lock = lock(&dir)?;
    let now = today()?;
    // One lock wait after final delivery. Each schema can fail independently.
    if let Some(sample) = sample {
        let _impact = update_locked(&dir, now, |day| day.observe(sample));
    }
    if let Event::Finished(ref call, delivery, _, _) = event
        && (call.stage != Stage::Ok
            || delivery != crate::domain::efficiency::Delivery::Complete
            || call.partial_omissions > 0)
    {
        let _reasons = update_store::<ReasonDay>(&dir, REASONS_STORE, now, true, |day| {
            day.observe(call, delivery);
        });
    }
    let hot = matches!(&event, Event::Finished(..));
    update_store::<Day>(&dir, LEGACY_STORE, now, hot, |day| day.record(event))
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
    let (now, days, reasons) = report_days()?;
    let report = serde_json::json!({
        "build": BUILD,
        "utc_day": now,
        "last_7_days": Day::report_with_reasons(&days, &reasons, now, 7),
        "last_30_days": Day::report_with_reasons(&days, &reasons, now, 30),
    });
    terminal.out_line(format_args!("{report}"));
    Ok(())
}
