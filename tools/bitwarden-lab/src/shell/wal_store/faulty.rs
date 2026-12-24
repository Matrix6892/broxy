//! Fault-injecting `JournalStore` wrapper for deterministic crash & I/O barrier testing.

use super::{AccountLockGuard, JournalStore};
use crate::domain::wal::{JournalRecord, JournalState, ValidId, WalError};

/// Fault injection selector for WAL I/O barriers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalIoFault {
    None,
    FailBeforePreparedFsync,
    FailBeforeSubmitIntentFsync,
    FailBeforeVerifiedFsync,
    FailBeforeCommittedFsync,
}

/// Wrapper around any `JournalStore` (e.g. `FsJournalStore`) that injects I/O failures
/// strictly BEFORE the target `fsync` barrier and records every persisted state transition.
pub struct FaultyJournalStore<S> {
    inner: S,
    fault: WalIoFault,
    fault_fired: bool,
    persisted_history: Vec<(JournalState, bool, bool)>,
}

impl<S: JournalStore> FaultyJournalStore<S> {
    #[must_use]
    pub const fn new(inner: S, fault: WalIoFault) -> Self {
        Self {
            inner,
            fault,
            fault_fired: false,
            persisted_history: Vec::new(),
        }
    }

    /// Borrows the underlying durable store (e.g. for disk byte / permission inspection).
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    /// Mutably borrows the underlying store (e.g. to clear faults during recovery).
    pub fn set_fault(&mut self, fault: WalIoFault) {
        self.fault = fault;
        self.fault_fired = false;
    }

    /// History of `(state, has_prev_secret, read_back_verified)` persisted across every fsync.
    #[must_use]
    pub fn persisted_history(&self) -> &[(JournalState, bool, bool)] {
        &self.persisted_history
    }

    /// Proves invariant (c): `enc_prev_secret` was NEVER cleared before `Committed && read_back_verified`.
    #[must_use]
    pub fn prev_secret_never_cleared_early(&self) -> bool {
        self.persisted_history
            .iter()
            .all(|(state, has_prev, rb)| *has_prev || (*state == JournalState::Committed && *rb))
    }
}

const fn should_fail_update(fault: WalIoFault, state: JournalState) -> bool {
    match fault {
        WalIoFault::None | WalIoFault::FailBeforePreparedFsync => false,
        WalIoFault::FailBeforeSubmitIntentFsync => matches!(state, JournalState::SubmitIntent),
        WalIoFault::FailBeforeVerifiedFsync => matches!(state, JournalState::Verified),
        WalIoFault::FailBeforeCommittedFsync => matches!(state, JournalState::Committed),
    }
}

impl<S: JournalStore> JournalStore for FaultyJournalStore<S> {
    fn lock_account(&self, item_id: &ValidId) -> Result<AccountLockGuard, WalError> {
        self.inner.lock_account(item_id)
    }

    fn try_lock_account(&self, item_id: &ValidId) -> Result<Option<AccountLockGuard>, WalError> {
        self.inner.try_lock_account(item_id)
    }

    fn lock_op_account(
        &self,
        op_id: &ValidId,
    ) -> Result<(AccountLockGuard, JournalRecord), WalError> {
        self.inner.lock_op_account(op_id)
    }

    fn create_prepared_locked(
        &mut self,
        guard: &AccountLockGuard,
        record: &JournalRecord,
    ) -> Result<(), WalError> {
        if !self.fault_fired && self.fault == WalIoFault::FailBeforePreparedFsync {
            self.fault_fired = true;
            return Err(WalError::IoFailed);
        }
        self.inner.create_prepared_locked(guard, record)?;
        self.persisted_history.push((
            record.state,
            record.enc_prev_secret.is_some(),
            record.read_back_verified,
        ));
        Ok(())
    }

    fn load_locked(
        &self,
        guard: &AccountLockGuard,
        op_id: &ValidId,
    ) -> Result<JournalRecord, WalError> {
        self.inner.load_locked(guard, op_id)
    }

    fn compare_and_replace_locked(
        &mut self,
        guard: &AccountLockGuard,
        expected_prev: &JournalRecord,
        next: &JournalRecord,
    ) -> Result<(), WalError> {
        if !self.fault_fired && should_fail_update(self.fault, next.state) {
            self.fault_fired = true;
            return Err(WalError::IoFailed);
        }
        self.inner
            .compare_and_replace_locked(guard, expected_prev, next)?;
        self.persisted_history.push((
            next.state,
            next.enc_prev_secret.is_some(),
            next.read_back_verified,
        ));
        Ok(())
    }

    fn load(&self, op_id: &ValidId) -> Result<JournalRecord, WalError> {
        self.inner.load(op_id)
    }

    fn exists(&self, op_id: &ValidId) -> bool {
        self.inner.exists(op_id)
    }
}
