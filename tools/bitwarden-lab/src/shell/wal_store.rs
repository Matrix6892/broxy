//! Durable filesystem WAL store (`0700` dir, `0600` file, `tmp -> fsync -> rename -> fsync(dir)`)
//! plus fault-injecting wrapper for deterministic crash & I/O barrier testing.

use crate::domain::wal::{JournalRecord, JournalState, ValidId, WalError};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Persistence contract for the 6-state rotation WAL.
pub trait JournalStore {
    /// Atomically creates a brand-new `Prepared` WAL record; MUST reject duplicate `op_id`.
    fn create_prepared(&mut self, record: &JournalRecord) -> Result<(), WalError>;
    /// Atomically updates an existing WAL record (`tmp -> fsync(file) -> rename -> fsync(dir)`).
    fn persist_update(&mut self, record: &JournalRecord) -> Result<(), WalError>;
    /// Loads and validates an existing WAL record from durable storage.
    fn load(&self, op_id: &ValidId) -> Result<JournalRecord, WalError>;
    /// Checks whether a WAL record already exists for `op_id`.
    fn exists(&self, op_id: &ValidId) -> bool;
}

/// Real POSIX filesystem WAL store enforcing `0700` directory, `0600` file, and dual `fsync`.
pub struct FsJournalStore {
    dir: PathBuf,
}

impl FsJournalStore {
    /// Opens or creates a private `0700` WAL directory and verifies its permissions.
    pub fn open(dir: PathBuf) -> Result<Self, WalError> {
        if !dir.exists() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(|_| WalError::IoFailed)?;
        }
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).map_err(|_| WalError::IoFailed)?;
        verify_mode(&dir, 0o700)?;
        Ok(Self { dir })
    }

    /// Returns the filesystem path of the WAL file for `op_id`.
    #[must_use]
    pub fn record_path(&self, op_id: &ValidId) -> PathBuf {
        self.dir.join(format!("{}.wal.json", op_id.as_str()))
    }

    /// Returns the root WAL directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Scans every file in the WAL directory to prove zero bytes of plaintext secrets exist on disk.
    pub fn count_plaintext_secret_hits_on_disk(
        &self,
        secrets: &[&[u8]],
    ) -> Result<usize, WalError> {
        let mut hits = 0usize;
        let entries = fs::read_dir(&self.dir).map_err(|_| WalError::IoFailed)?;
        for entry_res in entries {
            let entry = entry_res.map_err(|_| WalError::IoFailed)?;
            let path = entry.path();
            if path.is_file() {
                let bytes = fs::read(&path).map_err(|_| WalError::IoFailed)?;
                for secret in secrets {
                    if !secret.is_empty() && contains_subslice(&bytes, secret) {
                        hits += 1;
                    }
                }
            }
        }
        Ok(hits)
    }

    fn write_temp_file(&self, record: &JournalRecord) -> Result<PathBuf, WalError> {
        record.validate_invariants()?;
        verify_mode(&self.dir, 0o700)?;
        let bytes = serde_json::to_vec_pretty(record).map_err(|_| WalError::CorruptRecord)?;
        let tmp_path = self.random_tmp_path(&record.op_id)?;

        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|_| WalError::IoFailed)?;
        if fs::set_permissions(&tmp_path, Permissions::from_mode(0o600)).is_err() {
            cleanup_tmp_file(&tmp_path)?;
            return Err(WalError::IoFailed);
        }
        if tmp_file.write_all(&bytes).is_err() || tmp_file.sync_all().is_err() {
            cleanup_tmp_file(&tmp_path)?;
            return Err(WalError::IoFailed);
        }
        drop(tmp_file);
        Ok(tmp_path)
    }

    fn random_tmp_path(&self, op_id: &ValidId) -> Result<PathBuf, WalError> {
        let mut suffix = [0u8; 8];
        SystemRandom::new()
            .fill(&mut suffix)
            .map_err(|_| WalError::IoFailed)?;
        let mut hex = String::with_capacity(16);
        for b in suffix {
            hex.push(hex_nibble(b >> 4));
            hex.push(hex_nibble(b & 0x0f));
        }
        Ok(self.dir.join(format!(".{}-{hex}.tmp", op_id.as_str())))
    }

    fn sync_dir_and_verify(&self, final_path: &Path) -> Result<(), WalError> {
        let dir_handle = File::open(&self.dir).map_err(|_| WalError::IoFailed)?;
        dir_handle.sync_all().map_err(|_| WalError::IoFailed)?;
        verify_mode(final_path, 0o600)?;
        Ok(())
    }
}

impl JournalStore for FsJournalStore {
    fn create_prepared(&mut self, record: &JournalRecord) -> Result<(), WalError> {
        if record.state != JournalState::Prepared {
            return Err(WalError::IllegalTransition);
        }
        let final_path = self.record_path(&record.op_id);
        let tmp_path = self.write_temp_file(record)?;
        // Atomic POSIX create-if-absent: hard_link fails with EEXIST and NEVER overwrites an existing WAL.
        match fs::hard_link(&tmp_path, &final_path) {
            Ok(()) => {
                cleanup_tmp_file(&tmp_path)?;
                self.sync_dir_and_verify(&final_path)
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                cleanup_tmp_file(&tmp_path)?;
                Err(WalError::DuplicateOpId)
            }
            Err(_) => {
                cleanup_tmp_file(&tmp_path)?;
                Err(WalError::IoFailed)
            }
        }
    }

    fn persist_update(&mut self, record: &JournalRecord) -> Result<(), WalError> {
        let final_path = self.record_path(&record.op_id);
        if !final_path.exists() {
            return Err(WalError::NotFound);
        }
        let tmp_path = self.write_temp_file(record)?;
        if fs::rename(&tmp_path, &final_path).is_err() {
            cleanup_tmp_file(&tmp_path)?;
            return Err(WalError::IoFailed);
        }
        self.sync_dir_and_verify(&final_path)
    }

    fn load(&self, op_id: &ValidId) -> Result<JournalRecord, WalError> {
        verify_mode(&self.dir, 0o700)?;
        let final_path = self.record_path(op_id);
        if !final_path.exists() {
            return Err(WalError::NotFound);
        }
        verify_mode(&final_path, 0o600)?;
        let bytes = fs::read(&final_path).map_err(|_| WalError::IoFailed)?;
        let record: JournalRecord =
            serde_json::from_slice(&bytes).map_err(|_| WalError::CorruptRecord)?;
        record.validate_invariants()?;
        Ok(record)
    }

    fn exists(&self, op_id: &ValidId) -> bool {
        self.record_path(op_id).exists()
    }
}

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

impl<S: JournalStore> JournalStore for FaultyJournalStore<S> {
    fn create_prepared(&mut self, record: &JournalRecord) -> Result<(), WalError> {
        if !self.fault_fired && self.fault == WalIoFault::FailBeforePreparedFsync {
            self.fault_fired = true;
            return Err(WalError::IoFailed);
        }
        self.inner.create_prepared(record)?;
        self.persisted_history.push((
            record.state,
            record.enc_prev_secret.is_some(),
            record.read_back_verified,
        ));
        Ok(())
    }

    fn persist_update(&mut self, record: &JournalRecord) -> Result<(), WalError> {
        let should_fail = match self.fault {
            WalIoFault::None | WalIoFault::FailBeforePreparedFsync => false,
            WalIoFault::FailBeforeSubmitIntentFsync => record.state == JournalState::SubmitIntent,
            WalIoFault::FailBeforeVerifiedFsync => record.state == JournalState::Verified,
            WalIoFault::FailBeforeCommittedFsync => record.state == JournalState::Committed,
        };
        if !self.fault_fired && should_fail {
            self.fault_fired = true;
            return Err(WalError::IoFailed);
        }
        self.inner.persist_update(record)?;
        self.persisted_history.push((
            record.state,
            record.enc_prev_secret.is_some(),
            record.read_back_verified,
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

fn cleanup_tmp_file(path: &Path) -> Result<(), WalError> {
    if path.exists() {
        fs::remove_file(path).map_err(|_| WalError::IoFailed)?;
    }
    Ok(())
}

fn verify_mode(path: &Path, expected_mode: u32) -> Result<(), WalError> {
    let meta = fs::metadata(path).map_err(|_| WalError::IoFailed)?;
    let actual = meta.permissions().mode() & 0o777;
    if actual != expected_mode {
        return Err(WalError::PermissionDenied);
    }
    Ok(())
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        10..=15 => char::from(b'a' + (n - 10)),
        _ => '0',
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
