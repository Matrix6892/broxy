//! Idempotent crash-recovery (`recover_wal`), read-only owner reconciliation (`reconcile_wal`),
//! and two-barrier read-back-verified CAS commit finalization under a single held per-account lock.

use crate::domain::wal::{
    JournalRecord, JournalState, LoginProbe, ReconcileDecision, RecoveryAction, SecretRole,
    ValidId, WalError, decide_reconcile,
};
use crate::shell::rotation::{SiteRotationAdapter, VaultCasStore};
use crate::shell::wal_store::{AccountLockGuard, JournalStore};
use subtle::ConstantTimeEq;

/// Outcome of `finalize_verified_commit_locked` so `LocalRotation::commit` never silently succeeds on divergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitOutcome {
    Committed,
    NeedsReconciliation,
}

/// Crash-recovery entrypoint for any 6-state WAL record (zero remote `submit` calls).
/// Holds a single per-account exclusive `flock` across the ENTIRE recovery, CAS, read-back,
/// and terminal transition lifecycle without releasing it between steps:
/// - `Prepared` -> `AbortedBeforeSubmit` (keeps `enc_prev`, drops `enc_new`).
/// - `SubmitIntent` -> `NeedsReconciliation` (keeps BOTH secrets until owner calls `reconcile_wal`).
/// - `Verified` -> read-only store check + idempotent CAS `commit` / `NeedsReconciliation`.
/// - `Committed` (verified, secrets retained) -> verifies read-back & completes Barrier B cleanup,
///   failing closed with `ReadBackVerificationFailed` (retaining both secrets) on any mismatch!
/// - `Committed` with `read_back_verified == false` -> rejected (`InvariantViolation` /
///   `ReadBackVerificationFailed`), NEVER treated as `AlreadyTerminal`!
pub fn recover_wal<J: JournalStore, V: VaultCasStore>(
    op_id: &ValidId,
    aead_key: &[u8; 32],
    journal: &mut J,
    cas_store: &mut V,
) -> Result<JournalRecord, WalError> {
    let (guard, mut current) = journal.lock_op_account(op_id)?;
    verify_retained_secrets_aead(&current, aead_key)?;

    match current.recovery_action() {
        RecoveryAction::AbortBeforeSubmit => {
            let mut next = current.clone();
            next.transition_to_aborted()?;
            journal.compare_and_replace_locked(&guard, &current, &next)?;
            Ok(next)
        }
        RecoveryAction::ReconcileReadOnly => {
            if current.state == JournalState::SubmitIntent {
                let mut next = current.clone();
                next.transition_to_needs_reconciliation()?;
                journal.compare_and_replace_locked(&guard, &current, &next)?;
                Ok(next)
            } else {
                Ok(current)
            }
        }
        RecoveryAction::VerifyStoreAndCommit => {
            match finalize_verified_commit_locked(&guard, &mut current, aead_key, journal, cas_store)?
            {
                CommitOutcome::Committed | CommitOutcome::NeedsReconciliation => Ok(current),
            }
        }
        RecoveryAction::FinishCommittedCleanup => {
            let new_pw = current.open_secret(aead_key, SecretRole::New)?;
            let stored = cas_store
                .read_item(&current.item_id)
                .map_err(|_| WalError::IoFailed)?;
            let expected_rev = current.base_rev.saturating_add(1);
            if stored.rev == expected_rev && ct_slice_eq(&stored.secret, &new_pw) {
                let mut next = current.clone();
                next.clear_secrets_after_committed_readback()?;
                journal.compare_and_replace_locked(&guard, &current, &next)?;
                Ok(next)
            } else {
                // Fail closed retaining BOTH encrypted secrets; NEVER return silent Ok!
                Err(WalError::ReadBackVerificationFailed)
            }
        }
        RecoveryAction::NeedsVerification => Err(WalError::ReadBackVerificationFailed),
        RecoveryAction::AlreadyTerminal => Ok(current),
    }
}

/// Owner-triggered read-only reconciliation from `NeedsReconciliation` (NEVER retries `submit`).
/// Holds a single per-account exclusive `flock` across load, read-only login probes, CAS,
/// read-back verification, and terminal WAL persistence:
/// - `login(new) == Accepted` -> `NeedsReconciliation -> Verified` -> CAS `commit` + read-back.
/// - `login(new) == AuthRejected` AND `login(prev) == Accepted` -> `AbortedBeforeSubmit`.
/// - `login(new) == TransportError` or neither accepted -> remains `NeedsReconciliation` keeping BOTH secrets.
pub fn reconcile_wal<J: JournalStore, A: SiteRotationAdapter, V: VaultCasStore>(
    op_id: &ValidId,
    aead_key: &[u8; 32],
    journal: &mut J,
    adapter: &mut A,
    cas_store: &mut V,
) -> Result<JournalRecord, WalError> {
    let (guard, current) = journal.lock_op_account(op_id)?;
    if current.state != JournalState::NeedsReconciliation {
        return Err(WalError::IllegalTransition);
    }
    verify_retained_secrets_aead(&current, aead_key)?;
    let prev = current.open_secret(aead_key, SecretRole::Prev)?;
    let new_pw = current.open_secret(aead_key, SecretRole::New)?;

    let new_probe = adapter.verify_fresh_login(&current.origin, &new_pw);
    let prev_probe = match new_probe {
        LoginProbe::AuthRejected => Some(adapter.verify_fresh_login(&current.origin, &prev)),
        LoginProbe::Accepted | LoginProbe::TransportError => None,
    };
    match decide_reconcile(new_probe, prev_probe) {
        ReconcileDecision::VerifyAndCommit => {
            let mut verified = current.clone();
            verified.transition_to_verified()?;
            journal.compare_and_replace_locked(&guard, &current, &verified)?;
            match finalize_verified_commit_locked(
                &guard,
                &mut verified,
                aead_key,
                journal,
                cas_store,
            )? {
                CommitOutcome::Committed | CommitOutcome::NeedsReconciliation => Ok(verified),
            }
        }
        ReconcileDecision::ConfirmedAbort => {
            let mut aborted = current.clone();
            aborted.transition_to_aborted()?;
            journal.compare_and_replace_locked(&guard, &current, &aborted)?;
            Ok(aborted)
        }
        ReconcileDecision::KeepBothSecrets => Ok(current),
    }
}

/// Executes read-only store inspection, idempotent CAS + read-back verification, and two-barrier
/// commit while the caller continuously holds `guard` for `record.item_id`.
pub(crate) fn finalize_verified_commit_locked<J: JournalStore, V: VaultCasStore>(
    guard: &AccountLockGuard,
    record: &mut JournalRecord,
    aead_key: &[u8; 32],
    journal: &mut J,
    cas_store: &mut V,
) -> Result<CommitOutcome, WalError> {
    if record.state != JournalState::Verified {
        return Err(WalError::IllegalTransition);
    }
    if *guard.item_id() != record.item_id {
        return Err(WalError::StateConflict);
    }
    let new_pw = record.open_secret(aead_key, SecretRole::New)?;
    let expected_next_rev = record.base_rev.saturating_add(1);

    let current = cas_store
        .read_item(&record.item_id)
        .map_err(|_| WalError::IoFailed)?;
    if current.rev == expected_next_rev && ct_slice_eq(&current.secret, &new_pw) {
        persist_committed_barriers_locked(guard, record, journal)?;
        return Ok(CommitOutcome::Committed);
    }
    if current.rev != record.base_rev {
        let mut next = record.clone();
        next.transition_to_needs_reconciliation()?;
        journal.compare_and_replace_locked(guard, record, &next)?;
        *record = next;
        return Ok(CommitOutcome::NeedsReconciliation);
    }

    let new_rev = cas_store
        .compare_and_swap(&record.item_id, record.base_rev, &new_pw)
        .map_err(|_| WalError::IoFailed)?;
    let read_back = cas_store
        .read_item(&record.item_id)
        .map_err(|_| WalError::IoFailed)?;
    if new_rev != expected_next_rev
        || read_back.rev != expected_next_rev
        || !ct_slice_eq(&read_back.secret, &new_pw)
    {
        return Err(WalError::ReadBackVerificationFailed);
    }

    persist_committed_barriers_locked(guard, record, journal)?;
    Ok(CommitOutcome::Committed)
}

fn persist_committed_barriers_locked<J: JournalStore>(
    guard: &AccountLockGuard,
    record: &mut JournalRecord,
    journal: &mut J,
) -> Result<(), WalError> {
    // Barrier A: atomically verify `Verified` -> persist `Committed` + `read_back_verified=true`
    // WITH secrets still intact.
    let mut barrier_a = record.clone();
    barrier_a.transition_to_committed_verified()?;
    journal.compare_and_replace_locked(guard, record, &barrier_a)?;
    *record = barrier_a;

    // Barrier B: ONLY AFTER Barrier A is fsync'd, atomically clear `enc_prev_secret` and `enc_new_secret`.
    let mut barrier_b = record.clone();
    barrier_b.clear_secrets_after_committed_readback()?;
    journal.compare_and_replace_locked(guard, record, &barrier_b)?;
    *record = barrier_b;
    Ok(())
}

fn verify_retained_secrets_aead(
    record: &JournalRecord,
    aead_key: &[u8; 32],
) -> Result<(), WalError> {
    if record.enc_prev_secret.is_some() {
        let _prev = record.open_secret(aead_key, SecretRole::Prev)?;
    }
    if record.enc_new_secret.is_some() {
        let _new = record.open_secret(aead_key, SecretRole::New)?;
    }
    Ok(())
}

fn ct_slice_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
