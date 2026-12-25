//! Durable filesystem WAL store (`0700` dir, `0600` file, held per-account exclusive `flock`,
//! `tmp -> fsync -> rename -> fsync(dir)`) plus fault-injecting wrapper for crash testing.

mod faulty;
mod lock;

pub use faulty::{FaultyJournalStore, WalIoFault};
pub use lock::AccountLockGuard;

use crate::domain::wal::{JournalRecord, JournalState, ValidId, WalError};
use lock::{
    lock_account_blocking, try_lock_account_nonblocking, verify_dir_mode, verify_file_mode,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Persistence contract for the 6-state rotation WAL.
///
/// Every mutating state transition requires a held per-account [`AccountLockGuard`] and an exact
/// `expected_prev` snapshot validated against the 6-state transition table — there is NO public
/// unguarded overwrite method.
pub trait JournalStore {
    /// Acquires the blocking per-account exclusive `flock` for `item_id` and returns a held guard.
    fn lock_account(&self, item_id: &ValidId) -> Result<AccountLockGuard, WalError>;

    /// Non-blocking probe for the per-account exclusive `flock`; returns `Ok(None)` if held.
    fn try_lock_account(&self, item_id: &ValidId) -> Result<Option<AccountLockGuard>, WalError>;

    /// Acquires the per-account exclusive `flock` for `op_id`'s account, then re-loads and
    /// validates the durable WAL record strictly AFTER acquiring the lock.
    fn lock_op_account(
        &self,
        op_id: &ValidId,
    ) -> Result<(AccountLockGuard, JournalRecord), WalError>;

    /// Atomically creates a brand-new `Prepared` WAL record under a held `AccountLockGuard`;
    /// MUST reject duplicate `op_id`.
    fn create_prepared_locked(
        &mut self,
        guard: &AccountLockGuard,
        record: &JournalRecord,
    ) -> Result<(), WalError>;

    /// Acquires the per-account lock for `record.item_id` and creates a brand-new `Prepared` WAL.
    fn create_prepared(&mut self, record: &JournalRecord) -> Result<(), WalError> {
        let guard = self.lock_account(&record.item_id)?;
        self.create_prepared_locked(&guard, record)
    }

    /// Loads and validates an existing WAL record under a held `AccountLockGuard`, verifying
    /// `record.op_id == op_id` and that `guard` owns `record.item_id` in this store.
    fn load_locked(
        &self,
        guard: &AccountLockGuard,
        op_id: &ValidId,
    ) -> Result<JournalRecord, WalError>;

    /// Atomically replaces an existing WAL record under a held `AccountLockGuard` if `guard`
    /// covers `next.item_id`, `expected_prev -> next` is legal, and on-disk equals `expected_prev`.
    fn compare_and_replace_locked(
        &mut self,
        guard: &AccountLockGuard,
        expected_prev: &JournalRecord,
        next: &JournalRecord,
    ) -> Result<(), WalError>;

    /// Acquires the per-account lock for `next.item_id` and runs `compare_and_replace_locked`.
    fn compare_and_replace(
        &mut self,
        expected_prev: &JournalRecord,
        next: &JournalRecord,
    ) -> Result<(), WalError> {
        if expected_prev.op_id != next.op_id
            || expected_prev.item_id != next.item_id
            || expected_prev.base_rev != next.base_rev
        {
            return Err(WalError::StateConflict);
        }
        let guard = self.lock_account(&next.item_id)?;
        self.compare_and_replace_locked(&guard, expected_prev, next)
    }

    /// Read-only load and validation of an existing WAL record, verifying `record.op_id == op_id`.
    fn load(&self, op_id: &ValidId) -> Result<JournalRecord, WalError>;

    /// Checks whether a WAL record already exists for `op_id`.
    fn exists(&self, op_id: &ValidId) -> bool;
}

/// Real POSIX filesystem WAL store enforcing `0700` directory, `0600` file, per-account `flock`,
/// and dual `fsync`.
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
        let _ = verify_dir_mode(&dir, 0o700)?;
        Ok(Self { dir })
    }

    /// Returns the filesystem path of the WAL file for `op_id`.
    #[must_use]
    pub fn record_path(&self, op_id: &ValidId) -> PathBuf {
        self.dir.join(format!("{}.wal.json", op_id.as_str()))
    }

    /// Returns the per-account lockfile path for `item_id`.
    #[must_use]
    pub fn account_lock_path(&self, item_id: &ValidId) -> PathBuf {
        self.dir.join(format!(".acct-{}.lock", item_id.as_str()))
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

    fn verify_guard(&self, guard: &AccountLockGuard, item_id: &ValidId) -> Result<(), WalError> {
        let (dir_dev, dir_ino) = verify_dir_mode(&self.dir, 0o700)?;
        if !guard.matches(dir_dev, dir_ino, item_id) {
            return Err(WalError::StateConflict);
        }
        Ok(())
    }

    fn load_unlocked(&self, op_id: &ValidId) -> Result<JournalRecord, WalError> {
        let _ = verify_dir_mode(&self.dir, 0o700)?;
        let final_path = self.record_path(op_id);
        match fs::symlink_metadata(&final_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() || (meta.permissions().mode() & 0o7777) != 0o600 {
                    return Err(WalError::PermissionDenied);
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Err(WalError::NotFound),
            Err(_) => return Err(WalError::IoFailed),
        }
        let bytes = fs::read(&final_path).map_err(|_| WalError::IoFailed)?;
        let record: JournalRecord =
            serde_json::from_slice(&bytes).map_err(|_| WalError::CorruptRecord)?;
        if record.op_id != *op_id {
            return Err(WalError::OpIdMismatch);
        }
        record.validate_invariants()?;
        Ok(record)
    }

    fn atomic_replace_locked(&self, record: &JournalRecord) -> Result<(), WalError> {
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

    fn write_temp_file(&self, record: &JournalRecord) -> Result<PathBuf, WalError> {
        record.validate_invariants()?;
        let _ = verify_dir_mode(&self.dir, 0o700)?;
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
        verify_file_mode(final_path, 0o600)?;
        Ok(())
    }
}

impl JournalStore for FsJournalStore {
    fn lock_account(&self, item_id: &ValidId) -> Result<AccountLockGuard, WalError> {
        let lock_path = self.account_lock_path(item_id);
        lock_account_blocking(&self.dir, &lock_path, item_id)
    }

    fn try_lock_account(&self, item_id: &ValidId) -> Result<Option<AccountLockGuard>, WalError> {
        let lock_path = self.account_lock_path(item_id);
        try_lock_account_nonblocking(&self.dir, &lock_path, item_id)
    }

    fn lock_op_account(
        &self,
        op_id: &ValidId,
    ) -> Result<(AccountLockGuard, JournalRecord), WalError> {
        let peek = self.load_unlocked(op_id)?;
        let guard = self.lock_account(&peek.item_id)?;
        let current = self.load_locked(&guard, op_id)?;
        Ok((guard, current))
    }

    fn create_prepared_locked(
        &mut self,
        guard: &AccountLockGuard,
        record: &JournalRecord,
    ) -> Result<(), WalError> {
        if record.state != JournalState::Prepared {
            return Err(WalError::IllegalTransition);
        }
        self.verify_guard(guard, &record.item_id)?;
        guard.with_exclusive_mutation(|| {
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
        })
    }

    fn load_locked(
        &self,
        guard: &AccountLockGuard,
        op_id: &ValidId,
    ) -> Result<JournalRecord, WalError> {
        let record = self.load_unlocked(op_id)?;
        self.verify_guard(guard, &record.item_id)?;
        Ok(record)
    }

    fn compare_and_replace_locked(
        &mut self,
        guard: &AccountLockGuard,
        expected_prev: &JournalRecord,
        next: &JournalRecord,
    ) -> Result<(), WalError> {
        self.verify_guard(guard, &next.item_id)?;
        guard.with_exclusive_mutation(|| {
            next.validate_transition_from(expected_prev)?;
            let current = self.load_unlocked(&next.op_id)?;
            if current != *expected_prev {
                return Err(WalError::StateConflict);
            }
            self.atomic_replace_locked(next)
        })
    }

    fn load(&self, op_id: &ValidId) -> Result<JournalRecord, WalError> {
        self.load_unlocked(op_id)
    }

    fn exists(&self, op_id: &ValidId) -> bool {
        self.record_path(op_id).exists()
    }
}

fn cleanup_tmp_file(path: &Path) -> Result<(), WalError> {
    if path.exists() {
        fs::remove_file(path).map_err(|_| WalError::IoFailed)?;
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
