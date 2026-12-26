//! Independent opt-in. Only an explicit step submission can report a write error.
//!
//! Legacy `0.2.7-efficiency1` files stay strictly byte-schema-compatible with older builds.
//! Companion failure-reason (`0.2.7-efficiency1-reasons`), overflow daily aggregates, and
//! storage-health (`0.2.7-storage1`) live in separate bounded files with shared read snapshots.
use super::{
    Outcome,
    feedback::{
        Access, directory,
        fallback::{
            EFFICIENCY_FALLBACK_STORE, FACTS_FALLBACK_STORE, REASONS_FALLBACK_STORE, needs_reason,
            read_efficiency_snapshot, record_fallback_efficiency,
        },
        health::{
            EfficiencyHealthWindow, EfficiencyStorageReport, StorageSchema,
            build_efficiency_report, parse_health_window, record_primary_drops,
        },
        locks::{DirLock, DropReason, ErrorText, LockBudget, WriteMode, utc_day_now},
        losses::{self, Counts, Rejections},
        recovery_store::{
            RECOVERY_FALLBACK_STORE, RECOVERY_STORE, parse_recovery_window, record_automatic,
        },
        step::commit_step,
        store::{StoreLayout, encode_json, parse_store_window, update_store},
        today, update_impact_locked,
    },
    io::Terminal,
};
use crate::domain::{
    args::Command,
    efficiency::{
        Call, Day, EnvValue, Event, FailureReason, History, Labels, LogViewHistory,
        ReasonDay, ReasonHistory, RecoveryDay, RecoveryHistory, RecoveryReport, SignalEnv, Stage, Step,
    },
    feedback::Sample,
};
use std::{fs, io};

const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1");
const REASONS_BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-reasons");
const FACTS_BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-facts");
// 30 saturated legacy days, including sparse operation x reason tables.
const LIMIT: usize = 560 * 1024;
// One saturated legacy day plus its single-entry map wrapper; legacy reads still use LIMIT.
const ACTIVE_LIMIT: usize = 24 * 1024;
// 30 saturated companion reason days (30 * ~1.2 KiB <= 48 KiB).
const REASONS_LIMIT: usize = 48 * 1024;
const ACTIVE_REASONS_LIMIT: usize = 4 * 1024;
// 30 saturated companion log-view days (30 * ~2.9 KiB <= 96 KiB).
const FACTS_LIMIT: usize = 96 * 1024;
const ACTIVE_FACTS_LIMIT: usize = 4 * 1024;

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

const FACTS_STORE: StoreLayout = StoreLayout {
    prefix: FACTS_BUILD,
    archive_limit: FACTS_LIMIT,
    active_limit: ACTIVE_FACTS_LIMIT,
    invalid_text: ErrorText::InvalidFeedback,
    oversized_text: ErrorText::OversizedEfficiency,
    clock_text: ErrorText::EfficiencyClock,
};

struct ReportDays {
    now: u64,
    calls: [History; 2],
    reasons: [ReasonHistory; 2],
    recovery: [RecoveryHistory; 2],
    log_views: [LogViewHistory; 2],
    storage: EfficiencyStorageReport,
    rejected: Rejections,
}

// Keep the v1 root keys for strict readers. Storage quality belongs to the measured window.
#[derive(serde::Serialize)]
struct Window<T> {
    #[serde(flatten)]
    report: T,
    recovery: RecoveryReport,
    storage: EfficiencyHealthWindow,
    rejected_steps_by_reason: Counts,
}

fn snapshot_error(error: super::feedback::locks::StorageError) -> &'static str {
    match error.reason {
        DropReason::LockTimeout => "efficiency snapshot unavailable (lock_timeout)",
        DropReason::StoreInvalid => "efficiency snapshot unavailable (store_invalid)",
        DropReason::ClockSkew => "efficiency snapshot unavailable (clock_skew)",
        DropReason::SizeLimit => "efficiency snapshot unavailable (size_limit)",
        DropReason::IoError => "efficiency snapshot unavailable (io_error)",
    }
}

fn report_days() -> Outcome<ReportDays> {
    let dir = directory(Access::Inspect).map_err(|_| "private efficiency state unavailable")?;
    match fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ReportDays {
                now: today()?,
                calls: Default::default(),
                reasons: Default::default(),
                recovery: Default::default(),
                log_views: Default::default(),
                storage: EfficiencyStorageReport::empty(),
                rejected: Rejections::default(),
            });
        }
        Err(_) => return Err("private efficiency state unavailable".into()),
        Ok(meta) if !meta.is_dir() => return Err("private efficiency state unavailable".into()),
        Ok(_) => (),
    }
    let snap = read_efficiency_snapshot(&dir, LEGACY_STORE, REASONS_STORE, FACTS_STORE)
        .map_err(snapshot_error)?;
    let now = snap.now;
    let days: History =
        parse_store_window(snap.eff_primary, LEGACY_STORE, now).map_err(snapshot_error)?;
    let reasons: ReasonHistory =
        parse_store_window(snap.rsn_primary, REASONS_STORE, now).map_err(snapshot_error)?;
    let facts: LogViewHistory =
        parse_store_window(snap.facts_primary, FACTS_STORE, now).map_err(snapshot_error)?;
    let eff_fallback: History =
        parse_store_window(snap.eff_fallback, EFFICIENCY_FALLBACK_STORE, now)
            .map_err(snapshot_error)?;
    let rsn_fallback: ReasonHistory =
        parse_store_window(snap.rsn_fallback, REASONS_FALLBACK_STORE, now)
            .map_err(snapshot_error)?;
    let rec_primary =
        parse_recovery_window(snap.rec_primary, RECOVERY_STORE, now).map_err(snapshot_error)?;
    let rec_fallback = parse_recovery_window(snap.rec_fallback, RECOVERY_FALLBACK_STORE, now)
        .map_err(snapshot_error)?;
    let facts_fallback: LogViewHistory =
        parse_store_window(snap.facts_fallback, FACTS_FALLBACK_STORE, now)
            .map_err(snapshot_error)?;
    let mut health = parse_health_window(snap.health, now).map_err(snapshot_error)?;
    let rejected = losses::include(snap.losses, now, &mut health).map_err(snapshot_error)?;
    Ok(ReportDays {
        now,
        rejected,
        calls: [days, eff_fallback],
        reasons: [reasons, rsn_fallback],
        recovery: [rec_primary, rec_fallback],
        log_views: [facts, facts_fallback],
        storage: build_efficiency_report(&health, now),
    })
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
    let env = |key| EnvValue::from_os(std::env::var_os(key).as_deref());
    let signals = SignalEnv {
        purpose: env("BROXY_EFFICIENCY_PURPOSE"),
        reason: env("BROXY_EFFICIENCY_REASON"),
        action: env("BROXY_EFFICIENCY_ACTION"),
        switch: env("BROXY_EFFICIENCY_SWITCH"),
    };
    Call::start(command, Labels::from_env(&signals))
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

fn record_primary_auto(
    dir: &std::path::Path,
    now: u64,
    event: Event,
    sample: Option<Sample>,
) -> Vec<(StorageSchema, DropReason)> {
    let mut drops = Vec::new();
    if let Some(sample) = sample
        && let Err(err) = update_impact_locked(dir, now, WriteMode::Automatic, |day| {
            day.observe(sample);
        })
    {
        drops.push((StorageSchema::Impact, err.reason));
    }
    if let Event::Finished(ref call, delivery, _, _) = event
        && needs_reason(&event)
        && let Err(err) = update_store::<ReasonDay, _>(
            dir,
            REASONS_STORE,
            now,
            WriteMode::Automatic,
            |day| day.observe(call, delivery),
            encode_json,
        )
    {
        drops.push((StorageSchema::Reasons, err.reason));
    }
    if let Err(err) = record_automatic(dir, now, event, LEGACY_STORE, RECOVERY_STORE, FACTS_STORE) {
        drops.push((StorageSchema::Efficiency, err.reason));
    }
    drops
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StepFailure {
    Unavailable,
    Storage(DropReason),
}

impl StepFailure {
    const fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "could not record local step (unavailable)",
            Self::Storage(DropReason::LockTimeout) => "could not record local step (lock_timeout)",
            Self::Storage(DropReason::StoreInvalid) => {
                "could not record local step (store_invalid)"
            }
            Self::Storage(DropReason::SizeLimit) => "could not record local step (size_limit)",
            Self::Storage(DropReason::ClockSkew) => "could not record local step (clock_skew)",
            Self::Storage(DropReason::IoError) => "could not record local step (io_error)",
        }
    }
}

fn record_step(step: Step) -> Result<(), StepFailure> {
    let dir = directory(Access::Record).map_err(|_| StepFailure::Unavailable)?;
    commit_step(&dir, LEGACY_STORE, step).map_err(|err| {
        let _recorded = losses::note(&dir, losses::Miss::Step(err.reason));
        StepFailure::Storage(err.reason)
    })
}

pub(super) fn record(event: Event, sample: Option<Sample>) -> Outcome {
    if let Event::Step(step) = event {
        return record_step(step).map_err(|failure| failure.message().into());
    }
    let dir = directory(Access::Record)?;
    match DirLock::exclusive(&dir, LockBudget::AutoFast) {
        Ok(lock) => {
            let now = utc_day_now(ErrorText::EfficiencyClock)?;
            let drops = record_primary_auto(&dir, now, event, sample);
            drop(lock);
            record_primary_drops(&dir, &drops);
            Ok(())
        }
        Err(err) if err.reason == DropReason::LockTimeout => {
            record_fallback_efficiency(&dir, event, sample);
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

pub(super) fn submit(terminal: &mut dyn Terminal, step: Step) -> Outcome {
    if !enabled() {
        return Err("step requires BROXY_FEEDBACK=1 and BROXY_EFFICIENCY=1".into());
    }
    record_step(step).map_err(StepFailure::message)?;
    terminal.out_line(format_args!("recorded locally"));
    Ok(())
}

pub(super) fn report(terminal: &mut dyn Terminal) -> Outcome {
    let ReportDays {
        now,
        calls,
        reasons,
        recovery,
        log_views,
        storage,
        rejected,
    } = report_days()?;
    let window = |days, storage, rejected_steps_by_reason| {
        let [primary_calls, fallback_calls] = &calls;
        let [primary_rec, fallback_rec] = &recovery;
        let [primary_views, fallback_views] = &log_views;
        Window {
            report: Day::report_with_companions(
                &[(primary_calls, primary_views), (fallback_calls, fallback_views)],
                reasons.iter().flatten(),
                now,
                days,
            ),
            recovery: RecoveryDay::report(
                [(primary_calls, primary_rec), (fallback_calls, fallback_rec)],
                now,
                days,
            ),
            storage,
            rejected_steps_by_reason,
        }
    };
    let report = serde_json::json!({
        "build": BUILD,
        "utc_day": now,
        "last_7_days": window(7, storage.last_7_days, rejected.week),
        "last_30_days": window(30, storage.last_30_days, rejected.month),
    });
    terminal.out_line(format_args!("{report}"));
    Ok(())
}
