//! Private, local daily counters. Automatic collection is opt-in and best effort.
use super::{Outcome, effective_uid, io::Terminal};
use crate::domain::feedback::{Day, Feature, Feedback, History};
use std::{
    env,
    fs::{self, File},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Instant, SystemTime},
};

const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-w4");

enum Access {
    Inspect,
    Record,
}

fn directory(access: Access) -> Outcome<PathBuf> {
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

fn read(path: &Path) -> Outcome<(u64, History)> {
    let today = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs()
        / 86400;
    let file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((today, History::new())),
        Err(e) => return Err(e.into()),
    };
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != effective_uid() || m.mode() & 0o077 != 0 || m.nlink() != 1 {
        return Err("expected private feedback counters".into());
    }
    let bytes = broxy_ops::read_bounded(file, 128 * 1024)?;
    let mut days: History =
        serde_json::from_slice(&bytes).map_err(|_| "invalid feedback counters")?;
    days.retain(|day, _| *day <= today && today - *day < 30);
    Ok((today, days))
}

fn update(change: impl FnOnce(&mut Day)) -> Outcome {
    let dir = directory(Access::Record)?;
    let lock = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&dir)?;
    let deadline = Instant::now() + std::time::Duration::from_millis(50);
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(1))
            }
            Err(error) => return Err(error.into()),
        }
    }
    let path = dir.join(format!("{BUILD}.json"));
    let (today, mut days) = read(&path)?;
    change(days.entry(today).or_default());
    let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
    serde_json::to_writer(&mut tmp, &days)?;
    tmp.persist(path)?;
    Ok(())
}

pub(super) fn run(terminal: &mut dyn Terminal, action: Feedback) -> Outcome {
    if action == Feedback::Report {
        let (today, days) = read(&directory(Access::Inspect)?.join(format!("{BUILD}.json")))?;
        let report = serde_json::json!({
            "build": BUILD, "days": days, "utc_day": today, "last_7_days": Day::week(&days, today)
        });
        terminal.out_line(format_args!("{report}"));
        return Ok(());
    }
    update(|day| day.submit(action))?;
    terminal.out_line(format_args!("recorded locally"));
    Ok(())
}

pub(super) fn observe(feature: Feature, start: Instant, failed: bool) -> Outcome {
    let elapsed = u64::try_from(start.elapsed().as_millis())?;
    update(|day| day.observe(feature, elapsed, failed))
}
