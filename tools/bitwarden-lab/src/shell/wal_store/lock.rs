//! Held per-account exclusive `flock` guard with `O_NOFOLLOW`, `0700` dir, and `0600` inode checks.

use crate::domain::wal::{ValidId, WalError};
use std::cell::Cell;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::marker::PhantomData;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

// Linux `O_NOFOLLOW` from `<asm-generic/fcntl.h>` / arch `fcntl.h` (zero extra crate deps).
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0x10000;

/// Held per-account exclusive `flock` guard bound to a specific WAL directory inode and `item_id`.
///
/// Non-`Copy`, non-`Clone`, and `!Sync` so a single held guard can never be shared across threads
/// to interleave compare-and-replace mutations:
///
/// ```compile_fail
/// use bitwarden_lab::shell::wal_store::AccountLockGuard;
/// fn assert_not_sync<T: Sync>() {}
/// fn main() {
///     assert_not_sync::<AccountLockGuard>();
/// }
/// ```
pub struct AccountLockGuard {
    dir_dev: u64,
    dir_ino: u64,
    item_id: ValidId,
    _lock_file: File,
    in_mutation: Cell<bool>,
    _not_sync: PhantomData<Cell<()>>,
}

impl AccountLockGuard {
    /// Returns the account `item_id` covered by this held exclusive lock.
    #[must_use]
    pub const fn item_id(&self) -> &ValidId {
        &self.item_id
    }

    /// Checks whether this guard covers `(dir_dev, dir_ino, item_id)`.
    #[must_use]
    pub(super) fn matches(&self, dir_dev: u64, dir_ino: u64, item_id: &ValidId) -> bool {
        self.dir_dev == dir_dev && self.dir_ino == dir_ino && self.item_id == *item_id
    }

    /// Serializes a WAL mutation on this `!Sync` guard, preventing re-entrant overlap.
    pub(super) fn with_exclusive_mutation<T>(
        &self,
        op: impl FnOnce() -> Result<T, WalError>,
    ) -> Result<T, WalError> {
        if self.in_mutation.replace(true) {
            return Err(WalError::StateConflict);
        }
        let outcome = op();
        self.in_mutation.set(false);
        outcome
    }
}

/// Verifies `path` is a real directory with exact mode `expected_mode` (including special bits)
/// and returns its `(dev, ino)` identity.
pub(super) fn verify_dir_mode(path: &Path, expected_mode: u32) -> Result<(u64, u64), WalError> {
    let meta = fs::symlink_metadata(path).map_err(|_| WalError::IoFailed)?;
    if !meta.file_type().is_dir() || (meta.permissions().mode() & 0o7777) != expected_mode {
        return Err(WalError::PermissionDenied);
    }
    Ok((meta.dev(), meta.ino()))
}

/// Verifies `path` is a real regular file with exact mode `expected_mode` (including special bits).
pub(super) fn verify_file_mode(path: &Path, expected_mode: u32) -> Result<(), WalError> {
    let meta = fs::symlink_metadata(path).map_err(|_| WalError::IoFailed)?;
    if !meta.file_type().is_file() || (meta.permissions().mode() & 0o7777) != expected_mode {
        return Err(WalError::PermissionDenied);
    }
    Ok(())
}

/// Acquires the blocking per-account exclusive `flock` and returns a held [`AccountLockGuard`].
pub(super) fn lock_account_blocking(
    dir: &Path,
    lock_path: &Path,
    item_id: &ValidId,
) -> Result<AccountLockGuard, WalError> {
    let (dir_dev, dir_ino, file) = open_verified_lock_file(dir, lock_path)?;
    file.lock().map_err(|_| WalError::IoFailed)?;
    Ok(AccountLockGuard {
        dir_dev,
        dir_ino,
        item_id: item_id.clone(),
        _lock_file: file,
        in_mutation: Cell::new(false),
        _not_sync: PhantomData,
    })
}

/// Non-blocking probe for the per-account exclusive `flock`; returns `Ok(None)` when held.
pub(super) fn try_lock_account_nonblocking(
    dir: &Path,
    lock_path: &Path,
    item_id: &ValidId,
) -> Result<Option<AccountLockGuard>, WalError> {
    let (dir_dev, dir_ino, file) = open_verified_lock_file(dir, lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(AccountLockGuard {
            dir_dev,
            dir_ino,
            item_id: item_id.clone(),
            _lock_file: file,
            in_mutation: Cell::new(false),
            _not_sync: PhantomData,
        })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(_)) => Err(WalError::IoFailed),
    }
}

fn open_verified_lock_file(dir: &Path, lock_path: &Path) -> Result<(u64, u64, File), WalError> {
    let (dir_dev, dir_ino) = verify_dir_mode(dir, 0o700)?;
    match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || (meta.permissions().mode() & 0o7777) != 0o600 {
                return Err(WalError::PermissionDenied);
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(WalError::IoFailed),
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600);
    #[cfg(target_os = "linux")]
    opts.custom_flags(O_NOFOLLOW);
    let file = opts.open(lock_path).map_err(|err| {
        if err.raw_os_error() == Some(40) {
            WalError::PermissionDenied
        } else {
            WalError::IoFailed
        }
    })?;
    let opened = file.metadata().map_err(|_| WalError::IoFailed)?;
    let on_disk = fs::symlink_metadata(lock_path).map_err(|_| WalError::IoFailed)?;
    if !opened.file_type().is_file()
        || !on_disk.file_type().is_file()
        || opened.dev() != on_disk.dev()
        || opened.ino() != on_disk.ino()
        || (opened.permissions().mode() & 0o7777) != 0o600
    {
        return Err(WalError::PermissionDenied);
    }
    Ok((dir_dev, dir_ino, file))
}
