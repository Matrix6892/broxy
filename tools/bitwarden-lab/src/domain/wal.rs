//! Pure Sans-I/O 6-state crash-safe WAL domain model for `LocalRotation`.
//! All secrets on disk are AES-256-GCM sealed with AAD `op_id | item_id | base_rev | role`.

mod valid_id;

pub use valid_id::ValidId;

use crate::domain::crypto::{CryptoError, open_aead, seal_aead};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// WAL record schema version.
pub const WAL_VERSION: u8 = 1;
/// Maximum validated identifier byte length.
pub const MAX_WAL_ID_BYTES: usize = 128;

/// Strict 6-state crash-safe rotation WAL state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalState {
    Prepared,
    SubmitIntent,
    Verified,
    Committed,
    AbortedBeforeSubmit,
    NeedsReconciliation,
}

/// Role bound into AEAD AAD so `prev` and `new` ciphertexts cannot be swapped on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretRole {
    Prev,
    New,
}

impl SecretRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prev => "prev",
            Self::New => "new",
        }
    }
}

/// AEAD-encrypted secret envelope stored inside WAL JSON (zero plaintext bytes on disk).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedSecret {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Durable crash-safe WAL record on disk (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRecord {
    pub version: u8,
    pub op_id: ValidId,
    pub item_id: ValidId,
    pub origin: String,
    pub base_rev: u64,
    pub state: JournalState,
    pub enc_prev_secret: Option<SealedSecret>,
    pub enc_new_secret: Option<SealedSecret>,
    pub read_back_verified: bool,
}

/// Pure Sans-I/O recovery action derived strictly from `JournalRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    AbortBeforeSubmit,
    ReconcileReadOnly,
    VerifyStoreAndCommit,
    FinishCommittedCleanup,
    AlreadyTerminal,
}

/// Typed result of a read-only fresh login probe (strictly separates auth rejection from I/O errors).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginProbe {
    Accepted,
    AuthRejected,
    TransportError,
}

/// Pure Sans-I/O reconciliation decision derived strictly from typed login probe outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileDecision {
    VerifyAndCommit,
    ConfirmedAbort,
    KeepBothSecrets,
}

/// Pure Sans-I/O rule: erasing `enc_new_secret` (confirmed abort) is ONLY permitted when
/// `login(new) == AuthRejected` AND `login(prev) == Accepted`. Any `TransportError` on `new`
/// MUST stay in `NeedsReconciliation` preserving BOTH secrets.
#[must_use]
pub const fn decide_reconcile(
    new_probe: LoginProbe,
    prev_probe: Option<LoginProbe>,
) -> ReconcileDecision {
    match (new_probe, prev_probe) {
        (LoginProbe::Accepted, _) => ReconcileDecision::VerifyAndCommit,
        (LoginProbe::AuthRejected, Some(LoginProbe::Accepted)) => ReconcileDecision::ConfirmedAbort,
        (LoginProbe::TransportError, _)
        | (
            LoginProbe::AuthRejected,
            Some(LoginProbe::AuthRejected | LoginProbe::TransportError) | None,
        ) => ReconcileDecision::KeepBothSecrets,
    }
}

/// WAL domain and storage errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalError {
    InvalidIdentifier,
    InvalidVersion,
    InvariantViolation,
    IllegalTransition,
    DuplicateOpId,
    NotFound,
    AeadAuthFailed,
    IoFailed,
    PermissionDenied,
    CorruptRecord,
}

impl fmt::Display for WalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidIdentifier => "invalid WAL op_id or item_id",
            Self::InvalidVersion => "unsupported WAL schema version",
            Self::InvariantViolation => "WAL record violates state/secret retention invariants",
            Self::IllegalTransition => "illegal 6-state WAL transition",
            Self::DuplicateOpId => "duplicate WAL op_id rejected",
            Self::NotFound => "WAL record not found",
            Self::AeadAuthFailed => "WAL AEAD authentication or AAD verification failed",
            Self::IoFailed => "WAL durable I/O or fsync failed",
            Self::PermissionDenied => "WAL directory or file permissions are insecure",
            Self::CorruptRecord => "WAL JSON record is corrupt",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for WalError {}

impl JournalRecord {
    /// Builds canonical AAD binding `op_id | item_id | base_rev | role`.
    #[must_use]
    pub fn build_aad(&self, role: SecretRole) -> Vec<u8> {
        format!(
            "broxy-wal-v{}|{}|{}|{}|{}",
            self.version,
            self.op_id.as_str(),
            self.item_id.as_str(),
            self.base_rev,
            role.as_str()
        )
        .into_bytes()
    }

    /// Validates version and mandatory secret-retention invariants for the current state.
    pub fn validate_invariants(&self) -> Result<(), WalError> {
        if self.version != WAL_VERSION {
            return Err(WalError::InvalidVersion);
        }
        let has_prev = self.enc_prev_secret.is_some();
        let has_new = self.enc_new_secret.is_some();
        let ok = match self.state {
            JournalState::Prepared
            | JournalState::SubmitIntent
            | JournalState::Verified
            | JournalState::NeedsReconciliation => has_prev && has_new && !self.read_back_verified,
            JournalState::AbortedBeforeSubmit => has_prev && !has_new && !self.read_back_verified,
            JournalState::Committed => {
                // Secrets may ONLY be cleared AFTER `read_back_verified == true`.
                if !self.read_back_verified {
                    has_prev && has_new
                } else {
                    (has_prev && has_new) || (!has_prev && !has_new)
                }
            }
        };
        if !ok {
            return Err(WalError::InvariantViolation);
        }
        Ok(())
    }

    /// Seals a secret with AES-256-GCM bound to this record's AAD `(op_id, item_id, base_rev, role)`.
    pub fn seal_secret(
        &self,
        key: &[u8; 32],
        nonce: [u8; 12],
        role: SecretRole,
        plaintext: &[u8],
    ) -> Result<SealedSecret, WalError> {
        let aad = self.build_aad(role);
        let ct = seal_aead(key, nonce, &aad, plaintext).map_err(map_aead_err)?;
        Ok(SealedSecret {
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ct),
        })
    }

    /// Opens `enc_prev_secret` or `enc_new_secret` verifying AES-256-GCM tag and AAD.
    pub fn open_secret(
        &self,
        key: &[u8; 32],
        role: SecretRole,
    ) -> Result<Zeroizing<Vec<u8>>, WalError> {
        let sealed = match role {
            SecretRole::Prev => self.enc_prev_secret.as_ref(),
            SecretRole::New => self.enc_new_secret.as_ref(),
        }
        .ok_or(WalError::InvariantViolation)?;
        let nonce_vec = B64
            .decode(&sealed.nonce_b64)
            .map_err(|_| WalError::AeadAuthFailed)?;
        let nonce: [u8; 12] = nonce_vec.try_into().map_err(|_| WalError::AeadAuthFailed)?;
        let ct = B64
            .decode(&sealed.ciphertext_b64)
            .map_err(|_| WalError::AeadAuthFailed)?;
        let aad = self.build_aad(role);
        open_aead(key, nonce, &aad, &ct).map_err(map_aead_err)
    }

    /// Pure Sans-I/O recovery dispatch based solely on the current durable state.
    #[must_use]
    pub fn recovery_action(&self) -> RecoveryAction {
        match self.state {
            JournalState::Prepared => RecoveryAction::AbortBeforeSubmit,
            JournalState::SubmitIntent | JournalState::NeedsReconciliation => {
                RecoveryAction::ReconcileReadOnly
            }
            JournalState::Verified => RecoveryAction::VerifyStoreAndCommit,
            JournalState::Committed => {
                if self.read_back_verified
                    && (self.enc_prev_secret.is_some() || self.enc_new_secret.is_some())
                {
                    RecoveryAction::FinishCommittedCleanup
                } else {
                    RecoveryAction::AlreadyTerminal
                }
            }
            JournalState::AbortedBeforeSubmit => RecoveryAction::AlreadyTerminal,
        }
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

fn map_aead_err(_err: CryptoError) -> WalError {
    WalError::AeadAuthFailed
}
