//! Independent opt-in. Only an explicit step submission can report a write error.
use super::{
    Outcome,
    feedback::{Access, directory, lock, read_private, replace, today, update_locked},
    io::Terminal,
};
use crate::domain::{
    args::Command,
    efficiency::{Call, Day, Event, FailureReason, History, Labels, Stage, Step},
    feedback::Sample,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1");
const WINDOW_DAYS: u64 = 30;
// 30 saturated days, including sparse operation × reason and failure-reason tables.
const LIMIT: usize = 608 * 1024;
// One saturated day plus its single-entry map wrapper; legacy reads still use LIMIT.
const ACTIVE_LIMIT: usize = 24 * 1024;

enum ActiveToday {
    Present,
    Absent,
}

enum ArchiveUpdate {
    Keep,
    Write,
}

fn active_path(dir: &Path) -> PathBuf {
    dir.join(format!("{BUILD}.json"))
}

fn archive_path(dir: &Path) -> PathBuf {
    dir.join(format!("{BUILD}.archive.json"))
}

fn check_clock(history: &History, now: u64) -> Outcome {
    if history.last_key_value().is_some_and(|(&day, _)| day > now) {
        return Err("efficiency clock moved backwards".into());
    }
    Ok(())
}

fn write_history(path: &Path, days: &History, limit: usize) -> Outcome {
    let bytes = serde_json::to_vec(days)?;
    if bytes.len() > limit {
        return Err("oversized efficiency counters".into());
    }
    replace(path, &bytes)
}

fn prepare_archive(
    past: &mut History,
    active: History,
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

fn rollover(dir: &Path, active: History, current: Option<Day>, now: u64) -> Outcome<Day> {
    let archive_file = archive_path(dir);
    let mut past: History = read_private(&archive_file, LIMIT)?;
    check_clock(&past, now)?;
    let today_state = if current.is_some() {
        ActiveToday::Present
    } else {
        ActiveToday::Absent
    };
    match prepare_archive(&mut past, active, today_state, now) {
        ArchiveUpdate::Write => write_history(&archive_file, &past, LIMIT)?,
        ArchiveUpdate::Keep => (),
    }
    Ok(current.or_else(|| past.remove(&now)).unwrap_or_default())
}

fn report_days() -> Outcome<(u64, History)> {
    let dir = directory(Access::Inspect).map_err(|_| "private efficiency state unavailable")?;
    match fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((today()?, History::new()));
        }
        Err(_) => return Err("private efficiency state unavailable".into()),
        Ok(_) => (),
    }
    let _lock = lock(&dir).map_err(|_| "private efficiency state unavailable")?;
    let now = today()?;
    let mut days: History = read_private(&archive_path(&dir), LIMIT)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    let active: History = read_private(&active_path(&dir), LIMIT)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    days.extend(active);
    days.retain(|&day, _| day <= now && now - day < WINDOW_DAYS);
    Ok((now, days))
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
    let active_file = active_path(&dir);
    let mut active: History = read_private(&active_file, LIMIT)?;
    check_clock(&active, now)?;
    let current = active.remove(&now);
    let mut day = match current {
        // Explicit confirmations require a readable history. Automatic samples
        // stay on the single-day path even when the archive is unavailable.
        Some(day) if active.is_empty() && matches!(&event, Event::Finished(..)) => day,
        current => rollover(&dir, active, current, now)?,
    };
    day.record(event);
    write_history(&active_file, &History::from([(now, day)]), ACTIVE_LIMIT)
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
    let (now, days) = report_days()?;
    let report = serde_json::json!({
        "build": BUILD,
        "utc_day": now,
        "last_7_days": Day::report(&days, now, 7),
        "last_30_days": Day::report(&days, now, 30),
    });
    terminal.out_line(format_args!("{report}"));
    Ok(())
}
