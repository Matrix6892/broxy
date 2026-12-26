//! Private, local daily counters. Automatic collection is opt-in and best effort.
pub(super) mod fallback;
pub(super) mod health;
pub(super) mod locks;
pub(super) mod losses;
pub(super) mod recovery_store;
pub(super) mod step;
pub(super) mod store;

use super::{Outcome, effective_uid, io::Terminal};
use crate::domain::{
    feedback::{Day, Feature, Feedback, History, ObserveStatus, Sample},
    impact::Impact,
};
use fallback::{IMPACT_FALLBACK_STORE, read_impact_snapshot, record_fallback_impact};
use health::{
    ImpactStorageReport, StorageSchema, build_impact_report, parse_health_window,
    record_primary_drops,
};
use locks::{DirLock, DropReason, ErrorText, LockBudget, StorageError, WriteMode, utc_day_now};
use store::{StoreLayout, merge_histories, parse_store_window, update_store};
use std::{
    collections::BTreeMap,
    env, fs, io,
    os::unix::fs::DirBuilderExt,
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
const IMPACT_LIMIT: usize = 128 * 1024;

pub(super) const IMPACT_STORE: StoreLayout = StoreLayout {
    prefix: BUILD,
    archive_limit: IMPACT_LIMIT,
    active_limit: IMPACT_LIMIT,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::InvalidFeedback,
    clock_text: ErrorText::FeedbackClock,
};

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
    if matches!(access, Access::Inspect)
        && matches!(
            fs::symlink_metadata(&dir),
            Err(ref err) if err.kind() == io::ErrorKind::NotFound
        )
    {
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

pub(super) fn encode_impact_packed(days: History) -> Result<Vec<u8>, StorageError> {
    let packed: BTreeMap<_, _> = days
        .into_iter()
        .map(|(date, day)| (date, day.packed()))
        .collect();
    serde_json::to_vec(&packed).map_err(|_| StorageError::io())
}

pub(super) fn update_impact_locked(
    dir: &Path,
    now: u64,
    mode: WriteMode,
    change: impl FnOnce(&mut Day),
) -> Result<(), StorageError> {
    update_store(dir, IMPACT_STORE, now, mode, change, encode_impact_packed)
}

fn report_days() -> Outcome<(u64, History, ImpactStorageReport)> {
    let dir = directory(Access::Inspect)?;
    match fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((today()?, History::new(), ImpactStorageReport::empty()));
        }
        Err(error) => return Err(error.into()),
        Ok(meta) if !meta.is_dir() => return Err("expected private feedback counters".into()),
        Ok(_) => (),
    }
    let snap = read_impact_snapshot(&dir, IMPACT_STORE)?;
    let now = snap.now;
    let mut days: History = parse_store_window(snap.primary, IMPACT_STORE, now)?;
    let fallback: History = parse_store_window(snap.fallback, IMPACT_FALLBACK_STORE, now)?;
    let mut health = parse_health_window(snap.health, now)?;
    losses::include(snap.losses, now, &mut health)?;
    merge_histories(&mut days, fallback, Day::merge);
    let storage = build_impact_report(&health, now);
    Ok((now, days, storage))
}

pub(super) fn run(terminal: &mut dyn Terminal, action: Feedback) -> Outcome {
    match action {
        Feedback::Efficiency => return super::efficiency::report(terminal),
        Feedback::Step(step) => return super::efficiency::submit(terminal, step),
        Feedback::Report | Feedback::Bug(_) | Feedback::Suggestion(_) => (),
    }
    if action == Feedback::Report {
        let (today, days, storage) = report_days()?;
        let week = Day::week(&days, today);
        let estimate = if week.impact.pairs > 0 {
            Some(estimate(week.impact)?)
        } else {
            None
        };
        let report = serde_json::json!({
            "build": BUILD,
            "days": days,
            "utc_day": today,
            "last_7_days": week,
            "estimate_7d": estimate,
            "storage": storage,
        });
        terminal.out_line(format_args!("{report}"));
        return Ok(());
    }
    let dir = directory(Access::Record)?;
    let lock = DirLock::exclusive(&dir, LockBudget::Wait)?;
    let now = utc_day_now(ErrorText::FeedbackClock)?;
    update_impact_locked(&dir, now, WriteMode::Explicit, |day| day.submit(action))?;
    drop(lock);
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
    let dir = directory(Access::Record)?;
    match DirLock::exclusive(&dir, LockBudget::AutoFast) {
        Ok(lock) => {
            let now = utc_day_now(ErrorText::FeedbackClock)?;
            let res = update_impact_locked(&dir, now, WriteMode::Automatic, |day| {
                day.observe(sample);
            });
            drop(lock);
            if let Err(err) = res {
                record_primary_drops(&dir, &[(StorageSchema::Impact, err.reason)]);
            }
            Ok(())
        }
        Err(err) if err.reason == DropReason::LockTimeout => {
            record_fallback_impact(&dir, sample);
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}
