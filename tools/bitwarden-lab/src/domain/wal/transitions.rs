//! Strict single-step 6-state WAL transition rules and storage-layer transition validation.

use super::{JournalRecord, JournalState, WalError};

impl JournalRecord {
    /// Validates that replacing `prev` with `self` is a legal single-step WAL transition
    /// preserving immutable metadata (`version`, `op_id`, `item_id`, `origin`, `base_rev`)
    /// and secret-retention invariants. Rejects stale or illegal jumps (such as
    /// `SubmitIntent -> AbortedBeforeSubmit` or skipping Barrier A to cleared secrets).
    pub fn validate_transition_from(&self, prev: &Self) -> Result<(), WalError> {
        if self.version != prev.version
            || self.op_id != prev.op_id
            || self.item_id != prev.item_id
            || self.origin != prev.origin
            || self.base_rev != prev.base_rev
        {
            return Err(WalError::StateConflict);
        }
        prev.validate_invariants()?;
        self.validate_invariants()?;

        let prev_unchanged = self.enc_prev_secret == prev.enc_prev_secret;
        let new_unchanged = self.enc_new_secret == prev.enc_new_secret;
        let legal = match (prev.state, self.state) {
            (JournalState::Prepared, JournalState::SubmitIntent)
            | (
                JournalState::SubmitIntent,
                JournalState::Verified | JournalState::NeedsReconciliation,
            )
            | (JournalState::Verified, JournalState::NeedsReconciliation)
            | (JournalState::NeedsReconciliation, JournalState::Verified) => {
                prev_unchanged && new_unchanged && !self.read_back_verified
            }
            (
                JournalState::Prepared | JournalState::NeedsReconciliation,
                JournalState::AbortedBeforeSubmit,
            ) => prev_unchanged && self.enc_new_secret.is_none() && !self.read_back_verified,
            (JournalState::Verified, JournalState::Committed) => {
                // Barrier A: `read_back_verified` becomes true while BOTH ciphertexts stay intact.
                prev_unchanged && new_unchanged && self.read_back_verified
            }
            (JournalState::Committed, JournalState::Committed) => {
                // Barrier B: clears secrets ONLY after Barrier A (`Committed && read_back_verified`).
                prev.read_back_verified
                    && self.read_back_verified
                    && prev.enc_prev_secret.is_some()
                    && prev.enc_new_secret.is_some()
                    && self.enc_prev_secret.is_none()
                    && self.enc_new_secret.is_none()
            }
            _ => false,
        };
        if !legal {
            return Err(WalError::IllegalTransition);
        }
        Ok(())
    }

    /// Transitions `Prepared -> SubmitIntent` (must be fsync'd BEFORE sending bytes to form).
    pub fn transition_to_submit_intent(&mut self) -> Result<(), WalError> {
        if self.state != JournalState::Prepared {
            return Err(WalError::IllegalTransition);
        }
        self.state = JournalState::SubmitIntent;
        self.validate_invariants()
    }

    /// Transitions `SubmitIntent | NeedsReconciliation -> Verified` after fresh login with `new`.
    pub fn transition_to_verified(&mut self) -> Result<(), WalError> {
        if !matches!(
            self.state,
            JournalState::SubmitIntent | JournalState::NeedsReconciliation
        ) {
            return Err(WalError::IllegalTransition);
        }
        self.state = JournalState::Verified;
        self.validate_invariants()
    }

    /// Transitions `SubmitIntent | Verified -> NeedsReconciliation` retaining BOTH encrypted secrets.
    pub fn transition_to_needs_reconciliation(&mut self) -> Result<(), WalError> {
        if !matches!(
            self.state,
            JournalState::SubmitIntent | JournalState::Verified | JournalState::NeedsReconciliation
        ) {
            return Err(WalError::IllegalTransition);
        }
        self.state = JournalState::NeedsReconciliation;
        self.validate_invariants()
    }

    /// Transitions `Prepared | NeedsReconciliation -> AbortedBeforeSubmit`, retaining `enc_prev`
    /// and safely dropping `enc_new`.
    pub fn transition_to_aborted(&mut self) -> Result<(), WalError> {
        if !matches!(
            self.state,
            JournalState::Prepared | JournalState::NeedsReconciliation
        ) {
            return Err(WalError::IllegalTransition);
        }
        self.state = JournalState::AbortedBeforeSubmit;
        self.enc_new_secret = None;
        self.validate_invariants()
    }

    /// Barrier A: transitions `Verified -> Committed` AFTER CAS + read-back succeeded,
    /// still retaining encrypted secrets until Barrier A is durably fsync'd.
    pub fn transition_to_committed_verified(&mut self) -> Result<(), WalError> {
        if self.state != JournalState::Verified {
            return Err(WalError::IllegalTransition);
        }
        self.state = JournalState::Committed;
        self.read_back_verified = true;
        self.validate_invariants()
    }

    /// Barrier B: ONLY permitted AFTER `state == Committed && read_back_verified == true`.
    pub fn clear_secrets_after_committed_readback(&mut self) -> Result<(), WalError> {
        if self.state != JournalState::Committed || !self.read_back_verified {
            return Err(WalError::IllegalTransition);
        }
        self.enc_prev_secret = None;
        self.enc_new_secret = None;
        self.validate_invariants()
    }
}
