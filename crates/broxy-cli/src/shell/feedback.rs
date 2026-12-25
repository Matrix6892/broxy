//! Private, local daily counters. Automatic collection is opt-in and best effort.
use super::{Outcome, effective_uid, io::Terminal};
use crate::domain::{
    counter_map::Unique,
    feedback::{Day, Feature, Feedback, History, ObserveStatus, Sample},
    impact::Impact,
};
use std::{
    env,
    fs::{self, File},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Instant, SystemTime},
};

fn estimate(impact: Impact) -> Outcome<serde_json::Value> {
    // Scenario rates in USD per million input tokens, never written to disk.
    let net = i64::try_from(impact.net_bytes())?;
    let tokens = serde_json::Number::from(net)
        .as_f64()
        .ok_or("unrepresentable delta")?
        / 4.0;
    let (standard, cached) = (8.0, 0.4);
    Ok(serde_json::json!({
        "net_bytes": net, "bytes_per_token": 4, "tokens": tokens,
        "scenario": "gpt-6.3-astra-standard", "usd_per_million": standard, "as_of": "2026-12-14",
        "cached_usd_per_million": cached,
        "input_usd": tokens * standard / 1_000_000.0,
        "cached_input_usd": tokens * cached / 1_000_000.0
    }))
}

const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-impact1");

pub(super) enum Access {
    Inspect,
    Record,
}

pub(super) fn directory(access: Access) -> Outcome<PathBuf> {
    let base = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/state"))
        })
        .ok_or("feedback requires a private state directory")?;
    let base = broxy_ops::shell::store::resolve_existing_prefix(&base)?;
    if base.ancestors().any(|p| p.join(".git").exists()) {
        return Err("feedback storage inside a worktree".into());
    }
    let app = base.join("broxy");
    let dir = app.join("feedback");
    if matches!(access, Access::Inspect) && !dir.try_exists()? {
        return Ok(dir);
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&base)?;
    for path in [&app, &dir] {
        broxy_ops::shell::store::claim_runtime_directory(path, effective_uid())?;
    }
    Ok(dir)
}

pub(super) fn today() -> Outcome<u64> {
    Ok(SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs()
        / 86400)
}

fn read(path: &Path) -> Outcome<History> {
    read_private(path, 128 * 1024)
}

pub(super) fn read_private<T: serde::de::DeserializeOwned>(
    path: &Path,
    max_bytes: usize,
) -> Outcome<std::collections::BTreeMap<u64, T>> {
    let file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(std::collections::BTreeMap::new()),
        Err(e) => return Err(e.into()),
    };
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != effective_uid() || m.mode() & 0o077 != 0 || m.nlink() != 1 {
        return Err("expected private feedback counters".into());
    }
    let bytes = broxy_ops::read_bounded(file, max_bytes)?;
    serde_json::from_slice::<Unique<u64, T>>(&bytes)
        .map(|history| history.0)
        .map_err(|_| "invalid feedback counters".into())
}

fn write(path: &Path, days: History) -> Outcome {
    let packed: std::collections::BTreeMap<_, _> = days
        .into_iter()
        .map(|(date, day)| (date, day.packed()))
        .collect();
    replace(path, &serde_json::to_vec(&packed)?)
}

pub(super) fn replace(path: &Path, bytes: &[u8]) -> Outcome {
    use std::io::Write;
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().ok_or("missing directory")?)?;
    tmp.write_all(bytes)?;
    tmp.persist(path)?;
    Ok(())
}

pub(super) fn lock(dir: &Path) -> Outcome<File> {
    let lock = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    let deadline = Instant::now() + std::time::Duration::from_millis(50);
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(lock),
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(1))
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn report_days() -> Outcome<(u64, History)> {
    let dir = directory(Access::Inspect)?;
    if !dir.try_exists()? {
        return Ok((today()?, History::new()));
    }
    let _lock = lock(&dir)?;
    let now = today()?;
    let mut days = read(&dir.join(format!("{BUILD}.archive.json")))?;
    days.extend(read(&dir.join(format!("{BUILD}.json")))?);
    days.retain(|&day, _| day <= now && now - day < 30);
    Ok((now, days))
}

fn update(change: impl FnOnce(&mut Day)) -> Outcome {
    let dir = directory(Access::Record)?;
    let _lock = lock(&dir)?;
    update_locked(&dir, today()?, change)
}

/// The caller owns the directory lock until both counters have been attempted.
pub(super) fn update_locked(dir: &Path, now: u64, change: impl FnOnce(&mut Day)) -> Outcome {
    let path = dir.join(format!("{BUILD}.json"));
    let mut active = read(&path)?;
    let mut current = active.remove(&now);
    if !active.is_empty() || current.is_none() {
        let archive = dir.join(format!("{BUILD}.archive.json"));
        let mut past = read(&archive)?;
        // The active file wins on duplicate dates. A retry after an interrupted
        // rollover therefore never adds a day's counters twice.
        past.extend(active);
        if past.last_key_value().is_some_and(|(&date, _)| date > now) {
            return Err("feedback clock moved backwards".into());
        }
        if current.is_none() {
            current = past.remove(&now);
        }
        if !past.is_empty() {
            past.retain(|&day, _| day < now && now - day < 30);
            write(&archive, past)?;
        }
    }
    let mut day = current.unwrap_or_default();
    change(&mut day);
    write(&path, History::from([(now, day)]))
}

pub(super) fn run(terminal: &mut dyn Terminal, action: Feedback) -> Outcome {
    match action {
        Feedback::Efficiency => return super::efficiency::report(terminal),
        Feedback::Step(step) => return super::efficiency::submit(terminal, step),
        Feedback::Report | Feedback::Bug(_) | Feedback::Suggestion(_) => (),
    }
    if action == Feedback::Report {
        let (today, days) = report_days()?;
        let week = Day::week(&days, today);
        let estimate = if week.impact.pairs > 0 {
            Some(estimate(week.impact)?)
        } else {
            None
        };
        let report = serde_json::json!({
            "build": BUILD, "days": days, "utc_day": today, "last_7_days": week, "estimate_7d": estimate
        });
        terminal.out_line(format_args!("{report}"));
        return Ok(());
    }
    update(|day| day.submit(action))?;
    terminal.out_line(format_args!("recorded locally"));
    Ok(())
}

pub(super) fn observe(
    terminal: &mut dyn Terminal,
    feature: Feature,
    start: Instant,
    status: ObserveStatus,
    impact: Impact,
) -> Outcome {
    let elapsed_ms = u64::try_from(start.elapsed().as_millis())?;
    let sample = Sample {
        feature,
        elapsed_ms,
        status,
        impact,
    };
    if terminal.observation().is_some() {
        terminal.defer(sample);
        return Ok(());
    }
    update(|day| day.observe(sample))
}
