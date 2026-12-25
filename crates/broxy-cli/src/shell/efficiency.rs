//! Independent opt-in. Only an explicit step submission can report a write error.
use super::{
    Outcome,
    feedback::{Access, directory, lock, read_private, replace, today},
    io::Terminal,
};

use crate::domain::{
    args::Command,
    efficiency::{Call, Day, Event, History, Labels, Stage, Step},
};

const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1");
// 30 saturated days, including both sparse 16-operation × 10-reason tables.
const LIMIT: usize = 560 * 1024;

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

pub(super) fn local_input(terminal: &mut dyn Terminal, bytes: usize) {
    if let Some(call) = terminal.observation()
        && let Ok(bytes) = u64::try_from(bytes)
    {
        call.input.stdout = bytes;
        call.stage = Stage::LocalCompute;
    }
}

pub(super) fn record(event: Event) -> Outcome {
    let dir = directory(Access::Record)?;
    let _lock = lock(&dir)?;
    let now = today()?;
    let path = dir.join(format!("{BUILD}.json"));
    let mut days: History = read_private(&path, LIMIT)?;
    if days.last_key_value().is_some_and(|(&day, _)| day > now) {
        return Err("efficiency clock moved backwards".into());
    }
    days.retain(|&day, _| now - day < 30);
    days.entry(now).or_default().record(event);
    let bytes = serde_json::to_vec(&days)?;
    if bytes.len() > LIMIT {
        return Err("oversized efficiency counters".into());
    }
    replace(&path, &bytes)
}

pub(super) fn submit(terminal: &mut dyn Terminal, step: Step) -> Outcome {
    if !enabled() {
        return Err("step requires BROXY_FEEDBACK=1 and BROXY_EFFICIENCY=1".into());
    }
    record(Event::Step(step)).map_err(|_| "could not record local step")?;
    terminal.out_line(format_args!("recorded locally"));
    Ok(())
}

pub(super) fn report(terminal: &mut dyn Terminal) -> Outcome {
    let dir = directory(Access::Inspect).map_err(|_| "private efficiency state unavailable")?;
    // Atomic replacement publishes the whole window at once. No shared lock needed.
    let days: History = read_private(&dir.join(format!("{BUILD}.json")), LIMIT)
        .map_err(|_| "invalid or unavailable efficiency counters")?;
    let now = today()?;
    let report = serde_json::json!({
        "build": BUILD,
        "utc_day": now,
        "last_7_days": Day::report(&days, now, 7),
        "last_30_days": Day::report(&days, now, 30),
    });
    terminal.out_line(format_args!("{report}"));
    Ok(())
}
