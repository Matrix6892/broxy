//! Idempotent crash-recovery (`recover_wal`), read-only owner reconciliation (`reconcile_wal`),
//! and two-barrier read-back-verified CAS commit finalization.

use crate::domain::wal::{
    JournalRecord, JournalState, LoginProbe, ReconcileDecision, RecoveryAction, SecretRole,
    ValidId, WalError, decide_reconcile,
};
use crate::shell::rotation::{SiteRotationAdapter, VaultCasStore};
use crate::shell::wal_store::JournalStore;
use subtle::ConstantTimeEq;

/// Outcome of `finalize_verified_commit` so `LocalRotation::commit` never silently succeeds on divergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitOutcome {
    Committed,
    NeedsReconciliation,
}

/// Crash-recovery entrypoint for any 6-state WAL record (zero remote `submit` calls).
/// - `Prepared` -> `AbortedBeforeSubmit` (keeps `enc_prev`, drops `enc_new`).
/// - `SubmitIntent` -> `NeedsReconciliation` (keeps BOTH secrets until owner calls `reconcile_wal`).
/// - `Verified` -> read-only store check + idempotent CAS `commit` / `NeedsReconciliation`.
/// - `Committed` -> verifies read-back and completes Barrier B secret cleanup if needed.
pub fn recover_wal<J: JournalStore, V: VaultCasStore>(
    op_id: &ValidId,
    aead_key: &[u8; 32],
    journal: &mut J,
    cas_store: &mut V,
) -> Result<JournalRecord, WalError> {
    let mut record = journal.load(op_id)?;
    verify_retained_secrets_aead(&record, aead_key)?;

    match record.recovery_action() {
        RecoveryAction::AbortBeforeSubmit => {
            record.transition_to_aborted()?;
            journal.persist_update(&record)?;
            Ok(record)
        }
        RecoveryAction::ReconcileReadOnly => {
            if record.state == JournalState::SubmitIntent {
                record.transition_to_needs_reconciliation()?;
                journal.persist_update(&record)?;
            }
            Ok(record)
        }
        RecoveryAction::VerifyStoreAndCommit => {
            match finalize_verified_commit(&mut record, aead_key, journal, cas_store)? {
                CommitOutcome::Committed | CommitOutcome::NeedsReconciliation => Ok(record),
            }
        }
        RecoveryAction::FinishCommittedCleanup => {
            let new_pw = record.open_secret(aead_key, SecretRole::New)?;
            let stored = cas_store
                .read_item(&record.item_id)
                .map_err(|_| WalError::IoFailed)?;
            let expected_rev = record.base_rev.saturating_add(1);
            if stored.rev == expected_rev && ct_slice_eq(&stored.secret, &new_pw) {
                record.clear_secrets_after_committed_readback()?;
                journal.persist_update(&record)?;
            }
            Ok(record)
        }
        RecoveryAction::AlreadyTerminal => Ok(record),
    }
}

/// Owner-triggered read-only reconciliation from `NeedsReconciliation` (NEVER retries `submit`).
/// - `login(new) == Accepted` -> `Verified` -> CAS `commit` + read-back -> `Committed` + cleanup.
/// - `login(new) == AuthRejected` AND `login(prev) == Accepted` -> `AbortedBeforeSubmit`.
/// - `login(new) == TransportError` or neither accepted -> remains `NeedsReconciliation` keeping BOTH secrets.
pub fn reconcile_wal<J: JournalStore, A: SiteRotationAdapter, V: VaultCasStore>(
    op_id: &ValidId,
    aead_key: &[u8; 32],
    journal: &mut J,
    adapter: &mut A,
    cas_store: &mut V,
) -> Result<JournalRecord, WalError> {
    let mut record = journal.load(op_id)?;
    if record.state != JournalState::NeedsReconciliation {
        return Err(WalError::IllegalTransition);
    }
    verify_retained_secrets_aead(&record, aead_key)?;
    let prev = record.open_secret(aead_key, SecretRole::Prev)?;
    let new_pw = record.open_secret(aead_key, SecretRole::New)?;

    let new_probe = adapter.verify_fresh_login(&record.origin, &new_pw);
    let prev_probe = match new_probe {
        LoginProbe::AuthRejected => Some(adapter.verify_fresh_login(&record.origin, &prev)),
        LoginProbe::Accepted | LoginProbe::TransportError => None,
    };
    match decide_reconcile(new_probe, prev_probe) {
        ReconcileDecision::VerifyAndCommit => {
            record.transition_to_verified()?;
            journal.persist_update(&record)?;
            match finalize_verified_commit(&mut record, aead_key, journal, cas_store)? {
                CommitOutcome::Committed | CommitOutcome::NeedsReconciliation => Ok(record),
            }
        }
        ReconcileDecision::ConfirmedAbort => {
            record.transition_to_aborted()?;
            journal.persist_update(&record)?;
            Ok(record)
        }
        ReconcileDecision::KeepBothSecrets => Ok(record),
    }
}

/// Executes read-only store inspection, idempotent CAS + read-back verification, and two-barrier commit.
pub(crate) fn finalize_verified_commit<J: JournalStore, V: VaultCasStore>(
    record: &mut JournalRecord,
    aead_key: &[u8; 32],
    journal: &mut J,
    cas_store: &mut V,
) -> Result<CommitOutcome, WalError> {
    let new_pw = record.open_secret(aead_key, SecretRole::New)?;
    let expected_next_rev = record.base_rev.saturating_add(1);

    let current = cas_store
        .read_item(&record.item_id)
        .map_err(|_| WalError::IoFailed)?;
    if current.rev == expected_next_rev && ct_slice_eq(&current.secret, &new_pw) {
        persist_committed_barriers(record, journal)?;
        return Ok(CommitOutcome::Committed);
    }
    if current.rev != record.base_rev {
        record.transition_to_needs_reconciliation()?;
        journal.persist_update(record)?;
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
        return Err(WalError::IoFailed);
    }

    persist_committed_barriers(record, journal)?;
    Ok(CommitOutcome::Committed)
}

fn persist_committed_barriers<J: JournalStore>(
    record: &mut JournalRecord,
    journal: &mut J,
) -> Result<(), WalError> {
    // Barrier A: persist `Committed` + `read_back_verified=true` WITH secrets still intact.
    record.transition_to_committed_verified()?;
    journal.persist_update(record)?;
    // Barrier B: ONLY AFTER Barrier A is fsync'd, clear `enc_prev_secret` and `enc_new_secret`.
    record.clear_secrets_after_committed_readback()?;
    journal.persist_update(record)?;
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
