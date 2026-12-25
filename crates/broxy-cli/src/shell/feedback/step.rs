//! Choose one store before attempting the only write for an explicit step.
use super::{
    fallback::EFFICIENCY_FALLBACK_STORE,
    health::{FallbackLock, HealthDelta, StorageSchema, update_health_locked},
    locks::{DirLock, DropReason, ErrorText, LockBudget, StorageError, WriteMode, utc_day_now},
    store::{StoreLayout, encode_json, update_store},
};
use crate::domain::efficiency::{Day, Event, Step};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

/// Linear single-lock lease for one explicit step commit.
/// Never holds Level-1 and Level-2 locks simultaneously and cannot be cloned or reused.
enum StepLease {
    Primary(DirLock),
    Fallback(FallbackLock),
}

fn backoff_wait(step: &mut Option<Duration>, remaining: Duration) {
    match *step {
        None => {
            thread::yield_now();
            *step = Some(Duration::from_micros(100));
        }
        Some(delay) => {
            thread::sleep(delay.min(remaining));
            *step = Some(delay.saturating_mul(2).min(Duration::from_millis(2)));
        }
    }
}

fn poll_lock<T>(res: Result<T, StorageError>) -> Result<Option<T>, StorageError> {
    match res {
        Ok(lock) => Ok(Some(lock)),
        Err(err) if err.reason == DropReason::LockTimeout => Ok(None),
        Err(err) => Err(err),
    }
}

/// Acquire either primary `DirLock` or fallback `FallbackLock` within one shared budget.
/// Waits briefly for primary first, then polls primary before fallback so a returning primary
/// wins without holding both locks or masking non-lock errors as `lock_timeout`.
fn acquire_step_lease(dir: &Path, budget: LockBudget) -> Result<StepLease, StorageError> {
    let deadline = budget.deadline();
    let grace_until = LockBudget::AutoFast.deadline().min(deadline);
    if let Some(lock) = poll_lock(DirLock::exclusive(dir, LockBudget::Until(grace_until)))? {
        return Ok(StepLease::Primary(lock));
    }
    let mut step = None;
    let mut fallback_error: Option<StorageError> = None;
    loop {
        if Instant::now() >= deadline {
            return Err(fallback_error.unwrap_or_else(StorageError::lock_busy));
        }
        let probe = LockBudget::Probe(deadline);
        if let Some(lock) = poll_lock(DirLock::exclusive(dir, probe))? {
            return Ok(StepLease::Primary(lock));
        }
        if fallback_error.is_none() {
            match poll_lock(FallbackLock::exclusive(dir, probe)) {
                Ok(Some(lock)) => return Ok(StepLease::Fallback(lock)),
                Ok(None) => (),
                Err(err) => fallback_error = Some(err),
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(fallback_error.unwrap_or_else(StorageError::lock_busy));
        }
        backoff_wait(&mut step, remaining);
    }
}

pub(in crate::shell) fn commit_step(
    dir: &Path,
    primary: StoreLayout,
    step: Step,
) -> Result<(), StorageError> {
    let deadline = LockBudget::Wait.deadline();
    let lease = acquire_step_lease(dir, LockBudget::Until(deadline))?;
    if Instant::now() >= deadline {
        return Err(StorageError::lock_busy());
    }
    let now = utc_day_now(ErrorText::EfficiencyClock)?;
    let layout = match &lease {
        StepLease::Primary(_) => primary,
        StepLease::Fallback(_) => EFFICIENCY_FALLBACK_STORE,
    };
    update_store::<Day, _>(
        dir,
        layout,
        now,
        WriteMode::Explicit,
        |day| day.record(Event::Step(step)),
        encode_json,
    )?;
    match lease {
        StepLease::Primary(lock) => drop(lock),
        StepLease::Fallback(lock) => {
            // A committed step must not become a rejection if auxiliary counters fail.
            let _recorded = update_health_locked(
                dir,
                now,
                &[(StorageSchema::Efficiency, HealthDelta::FallbackWrite)],
            );
            drop(lock);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_selection_cannot_take_a_newly_free_lock() -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let expired = LockBudget::Until(Instant::now());
        let result = acquire_step_lease(temp.path(), expired);
        assert!(matches!(result, Err(e) if e.reason == DropReason::LockTimeout));
        assert_eq!(std::fs::read_dir(temp.path())?.count(), 0);
        Ok(())
    }
}
