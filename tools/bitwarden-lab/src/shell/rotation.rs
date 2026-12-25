//! Crash-safe `WalRotationPort` implementing `broxy_gate2d::shell::rotation::LocalRotation`.

use crate::domain::wal::{
    JournalRecord, JournalState, LoginProbe, SecretRole, ValidId, WAL_VERSION, WalError,
};
use crate::shell::wal_recover::{CommitOutcome, finalize_verified_commit_locked};
use crate::shell::wal_store::{AccountLockGuard, JournalStore};
use broxy_gate2d::shell::rotation::{LocalRotation, Stop};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

/// Errors emitted by a remote site adapter during password submission or fresh login check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteSubmitError {
    LostResponse,
    LoginRejected,
    NetworkUnavailable,
}

/// Errors emitted by the backing CAS vault store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasError {
    NotFound,
    RevisionMismatch,
    LostCommit,
    StorageFailed,
}

/// Current stored item snapshot returned by read-only `VaultCasStore::read_item`.
pub struct StoredItem {
    pub rev: u64,
    pub secret: Zeroizing<Vec<u8>>,
}

/// Local site form + fresh login verification port (mocked in tests/CLI; zero live network).
pub trait SiteRotationAdapter {
    fn current_origin(&self) -> Result<String, Stop>;
    fn confirm_owner(&mut self, origin: &str, item_id: &ValidId, base_rev: u64)
    -> Result<(), Stop>;
    fn submit_password_change(
        &mut self,
        origin: &str,
        prev_secret: &[u8],
        new_secret: &[u8],
    ) -> Result<(), SiteSubmitError>;
    /// Must verify via a fresh, independent login (no session cookies/cache!), distinguishing
    /// explicit auth rejection from transient transport/network errors.
    fn verify_fresh_login(&mut self, origin: &str, candidate: &[u8]) -> LoginProbe;
}

/// Backing vault storage with atomic Compare-And-Swap and read-back verification.
pub trait VaultCasStore {
    fn read_item(&self, item_id: &ValidId) -> Result<StoredItem, CasError>;
    fn compare_and_swap(
        &mut self,
        item_id: &ValidId,
        expected_rev: u64,
        new_secret: &[u8],
    ) -> Result<u64, CasError>;
}

/// Single-use linear rotation ticket (non-`Copy`, non-`Clone`, private fields).
///
/// Cloning is forbidden (linear single-use).
///
/// ```compile_fail,E0599
/// use bitwarden_lab::shell::rotation::RotationTicket;
/// fn dup(t: RotationTicket) { let _ = t.clone(); }
/// ```
///
/// Direct construction outside `prepare_once` is forbidden.
///
/// ```compile_fail,E0451
/// use bitwarden_lab::domain::wal::ValidId;
/// use bitwarden_lab::shell::rotation::RotationTicket;
/// fn forge(op_id: ValidId) {
///     let _ = RotationTicket { op_id, origin: String::new(), base_rev: 0 };
/// }
/// ```
pub struct RotationTicket {
    op_id: ValidId,
    origin: String,
    base_rev: u64,
    // Held continuously from `prepare_once` through `submit_and_verify` and `commit` (or drop on stop).
    account_lock: AccountLockGuard,
}

/// Optional deterministic crash points for WAL fault-injection testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    None,
    AfterPreparedBeforeSubmit,
    AfterVerifiedBeforeCommit,
}

/// Configuration for one WAL-backed `LocalRotation` execution.
pub struct RotationSpec {
    pub op_id: ValidId,
    pub item_id: ValidId,
    pub base_rev: u64,
    pub candidate_new_secret: Zeroizing<Vec<u8>>,
    pub aead_key: Zeroizing<[u8; 32]>,
    pub crash_point: CrashPoint,
}

/// Crash-safe `LocalRotation` adapter backed by 6-state AEAD WAL + CAS vault store.
pub struct WalRotationPort<J, A, V> {
    spec: RotationSpec,
    journal: J,
    adapter: A,
    cas_store: V,
    prepared_done: bool,
}

impl<J: JournalStore, A: SiteRotationAdapter, V: VaultCasStore> WalRotationPort<J, A, V> {
    #[must_use]
    pub const fn new(spec: RotationSpec, journal: J, adapter: A, cas_store: V) -> Self {
        Self {
            spec,
            journal,
            adapter,
            cas_store,
            prepared_done: false,
        }
    }

    /// Consumes the port and returns `(journal, adapter, cas_store)` for recovery or inspection.
    #[must_use]
    pub fn into_parts(self) -> (J, A, V) {
        (self.journal, self.adapter, self.cas_store)
    }

    /// Mutably borrows the backing CAS store (e.g. to simulate external concurrent writes in tests).
    pub const fn cas_store_mut(&mut self) -> &mut V {
        &mut self.cas_store
    }

    fn fresh_nonce() -> Result<[u8; 12], Stop> {
        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Stop::Storage)?;
        Ok(nonce)
    }
}

impl<J: JournalStore, A: SiteRotationAdapter, V: VaultCasStore> LocalRotation
    for WalRotationPort<J, A, V>
{
    type Ticket = RotationTicket;

    fn current_origin(&self) -> Result<String, Stop> {
        if self.prepared_done && self.spec.crash_point == CrashPoint::AfterPreparedBeforeSubmit {
            return Err(Stop::RecoveryRequired);
        }
        self.adapter.current_origin()
    }

    fn confirm(&mut self, origin: &str) -> Result<(), Stop> {
        self.adapter
            .confirm_owner(origin, &self.spec.item_id, self.spec.base_rev)
    }

    fn prepare_once(&mut self, origin: &str) -> Result<Self::Ticket, Stop> {
        let account_lock = self
            .journal
            .lock_account(&self.spec.item_id)
            .map_err(map_prepare_err)?;
        if self.journal.exists(&self.spec.op_id) {
            return Err(Stop::RecoveryRequired);
        }
        let stored = self
            .cas_store
            .read_item(&self.spec.item_id)
            .map_err(|_| Stop::Storage)?;
        if stored.rev != self.spec.base_rev {
            return Err(Stop::RecoveryRequired);
        }

        let mut record = JournalRecord {
            version: WAL_VERSION,
            op_id: self.spec.op_id.clone(),
            item_id: self.spec.item_id.clone(),
            origin: origin.to_owned(),
            base_rev: self.spec.base_rev,
            state: JournalState::Prepared,
            enc_prev_secret: None,
            enc_new_secret: None,
            read_back_verified: false,
        };
        let prev_nonce = Self::fresh_nonce()?;
        let new_nonce = Self::fresh_nonce()?;
        let enc_prev = record
            .seal_secret(
                &self.spec.aead_key,
                prev_nonce,
                SecretRole::Prev,
                &stored.secret,
            )
            .map_err(|_| Stop::Storage)?;
        let enc_new = record
            .seal_secret(
                &self.spec.aead_key,
                new_nonce,
                SecretRole::New,
                &self.spec.candidate_new_secret,
            )
            .map_err(|_| Stop::Storage)?;
        record.enc_prev_secret = Some(enc_prev);
        record.enc_new_secret = Some(enc_new);

        self.journal
            .create_prepared_locked(&account_lock, &record)
            .map_err(map_prepare_err)?;
        self.prepared_done = true;

        Ok(RotationTicket {
            op_id: self.spec.op_id.clone(),
            origin: origin.to_owned(),
            base_rev: self.spec.base_rev,
            account_lock,
        })
    }

    fn submit_and_verify(&mut self, ticket: &Self::Ticket, origin: &str) -> Result<(), Stop> {
        let observed = self.adapter.current_origin()?;
        if observed != origin || origin != ticket.origin {
            return Err(Stop::Origin);
        }

        // Hold `ticket.account_lock` continuously across `Prepared -> SubmitIntent`, site submit,
        // independent fresh login check, and `SubmitIntent -> Verified` (zero gap between steps).
        let current = self
            .journal
            .load_locked(&ticket.account_lock, &ticket.op_id)
            .map_err(map_submit_intent_err)?;
        if current.base_rev != ticket.base_rev || current.origin != origin {
            return Err(Stop::RecoveryRequired);
        }
        let mut intent = current.clone();
        intent
            .transition_to_submit_intent()
            .map_err(map_submit_intent_err)?;
        let prev = intent
            .open_secret(&self.spec.aead_key, SecretRole::Prev)
            .map_err(map_submit_intent_err)?;
        let new_pw = intent
            .open_secret(&self.spec.aead_key, SecretRole::New)
            .map_err(map_submit_intent_err)?;
        self.journal
            .compare_and_replace_locked(&ticket.account_lock, &current, &intent)
            .map_err(map_submit_intent_err)?;

        self.adapter
            .submit_password_change(origin, &prev, &new_pw)
            .map_err(|_| Stop::RecoveryRequired)?;

        // Independent fresh login verification (no cached session!).
        if self.adapter.verify_fresh_login(origin, &new_pw) != LoginProbe::Accepted {
            return Err(Stop::RecoveryRequired);
        }

        let mut verified = intent.clone();
        verified
            .transition_to_verified()
            .map_err(|_| Stop::RecoveryRequired)?;
        self.journal
            .compare_and_replace_locked(&ticket.account_lock, &intent, &verified)
            .map_err(|_| Stop::RecoveryRequired)?;

        if self.spec.crash_point == CrashPoint::AfterVerifiedBeforeCommit {
            return Err(Stop::RecoveryRequired);
        }
        Ok(())
    }

    fn commit(&mut self, ticket: Self::Ticket) -> Result<(), Stop> {
        let mut record = self
            .journal
            .load_locked(&ticket.account_lock, &ticket.op_id)
            .map_err(|_| Stop::RecoveryRequired)?;
        match finalize_verified_commit_locked(
            &ticket.account_lock,
            &mut record,
            &self.spec.aead_key,
            &mut self.journal,
            &mut self.cas_store,
        ) {
            Ok(CommitOutcome::Committed) => Ok(()),
            Ok(CommitOutcome::NeedsReconciliation) | Err(_) => Err(Stop::RecoveryRequired),
        }
    }
}

const fn map_prepare_err(err: WalError) -> Stop {
    match err {
        WalError::DuplicateOpId
        | WalError::OpIdMismatch
        | WalError::StateConflict
        | WalError::ReadBackVerificationFailed => Stop::RecoveryRequired,
        WalError::InvalidIdentifier
        | WalError::InvalidVersion
        | WalError::InvariantViolation
        | WalError::IllegalTransition
        | WalError::NotFound
        | WalError::AeadAuthFailed
        | WalError::IoFailed
        | WalError::PermissionDenied
        | WalError::CorruptRecord => Stop::Storage,
    }
}

const fn map_submit_intent_err(err: WalError) -> Stop {
    match err {
        WalError::IoFailed | WalError::PermissionDenied => Stop::Storage,
        WalError::InvalidIdentifier
        | WalError::InvalidVersion
        | WalError::InvariantViolation
        | WalError::IllegalTransition
        | WalError::DuplicateOpId
        | WalError::OpIdMismatch
        | WalError::StateConflict
        | WalError::ReadBackVerificationFailed
        | WalError::NotFound
        | WalError::AeadAuthFailed
        | WalError::CorruptRecord => Stop::RecoveryRequired,
    }
}
