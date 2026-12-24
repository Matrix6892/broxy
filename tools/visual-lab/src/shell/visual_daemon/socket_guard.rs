//! Exclusive `flock`-guarded Unix domain socket lifecycle with owner/mode and inode checks.

use crate::{Failure, Result};
use std::{
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::ErrorKind,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
};

// Linux `O_NOFOLLOW` from `<asm-generic/fcntl.h>` / arch `fcntl.h` (zero extra crate deps).
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0x10000;

/// Exclusive, inode-pinned `0600` Unix domain socket listener.
///
/// Enforces:
/// 1. Parent directory is a non-symlink directory owned by the current UID with exact mode `0700`
///    (`(mode & 0o7777) == 0o700`).
/// 2. Sibling `<socket>.lock` regular file is opened with `O_NOFOLLOW` (mode `0600`) and locked via
///    non-blocking exclusive `flock` (`File::try_lock`) BEFORE inspecting or touching `socket_path`.
/// 3. Pre-existing `socket_path` is NEVER unlinked unless it is an owner-matched Unix socket whose
///    `connect()` fails strictly with `ConnectionRefused` (stale). Regular files, symlinks,
///    directories, foreign sockets, and live/busy sockets fail closed untouched.
/// 4. On `Drop`, `socket_path` is unlinked ONLY while the `flock` is still held AND `symlink_metadata`
///    confirms the path is still a socket matching our bound `(dev, ino)`.
pub struct BoundUnixSocket {
    listener: UnixListener,
    socket_path: PathBuf,
    bound_dev: u64,
    bound_ino: u64,
    // Kept as the final field so `Drop::drop` runs (and unlinks our socket) before the lock closes.
    _lock_file: File,
}

impl BoundUnixSocket {
    /// Verifies parent directory security, acquires the exclusive lockfile, validates/cleans any
    /// stale socket owned by us, binds `socket_path` with mode `0600`, and records `(dev, ino)`.
    pub fn bind(socket_path: &Path) -> Result<Self> {
        let my_uid = current_process_uid()?;
        let file_name = socket_path.file_name().ok_or(Failure::Export)?;
        let parent = match socket_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => return Err(Failure::Export),
        };
        ensure_private_parent_dir(parent, my_uid)?;

        let mut lock_name = OsString::from(file_name);
        lock_name.push(".lock");
        let lock_path = parent.join(lock_name);
        let lock_file = acquire_exclusive_lockfile(&lock_path, my_uid)?;

        prepare_socket_path(socket_path, my_uid)?;

        let listener = UnixListener::bind(socket_path).map_err(|_| Failure::Export)?;
        if fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)).is_err() {
            remove_if_owned_socket(socket_path, my_uid);
            return Err(Failure::Export);
        }
        let bound_meta = match fs::symlink_metadata(socket_path) {
            Ok(m) if m.file_type().is_socket() && m.uid() == my_uid => m,
            _ => {
                remove_if_owned_socket(socket_path, my_uid);
                return Err(Failure::Export);
            }
        };

        Ok(Self {
            listener,
            socket_path: socket_path.to_path_buf(),
            bound_dev: bound_meta.dev(),
            bound_ino: bound_meta.ino(),
            _lock_file: lock_file,
        })
    }

    #[must_use]
    pub const fn listener(&self) -> &UnixListener {
        &self.listener
    }

    #[must_use]
    pub const fn bound_inode(&self) -> (u64, u64) {
        (self.bound_dev, self.bound_ino)
    }
}

impl Drop for BoundUnixSocket {
    fn drop(&mut self) {
        if let Ok(cur) = fs::symlink_metadata(&self.socket_path)
            && cur.file_type().is_socket()
            && cur.dev() == self.bound_dev
            && cur.ino() == self.bound_ino
            && fs::remove_file(&self.socket_path).is_ok()
        {
            // Removed our exact bound socket inode while holding `_lock_file`.
        }
    }
}

fn current_process_uid() -> Result<u32> {
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|_| Failure::Export)
}

fn ensure_private_parent_dir(parent: &Path, my_uid: u32) -> Result<()> {
    match fs::symlink_metadata(parent) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|_| Failure::Export)?;
        }
        Err(_) => return Err(Failure::Export),
    }
    let meta = fs::symlink_metadata(parent).map_err(|_| Failure::Export)?;
    if !meta.file_type().is_dir() || meta.uid() != my_uid || (meta.mode() & 0o7777) != 0o700 {
        return Err(Failure::Export);
    }
    Ok(())
}

fn acquire_exclusive_lockfile(lock_path: &Path, my_uid: u32) -> Result<File> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.uid() != my_uid {
                return Err(Failure::Export);
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(Failure::Export),
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600);
    #[cfg(target_os = "linux")]
    opts.custom_flags(O_NOFOLLOW);
    let file = opts.open(lock_path).map_err(|_| Failure::Export)?;
    let opened = file.metadata().map_err(|_| Failure::Export)?;
    let on_disk = fs::symlink_metadata(lock_path).map_err(|_| Failure::Export)?;
    if !opened.file_type().is_file()
        || !on_disk.file_type().is_file()
        || opened.uid() != my_uid
        || (opened.mode() & 0o7777) != 0o600
        || opened.dev() != on_disk.dev()
        || opened.ino() != on_disk.ino()
    {
        return Err(Failure::Export);
    }
    file.try_lock().map_err(|_| Failure::Export)?;
    Ok(file)
}

fn prepare_socket_path(socket_path: &Path, my_uid: u32) -> Result<()> {
    let meta = match fs::symlink_metadata(socket_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(Failure::Export),
    };
    // Refuse to unlink regular files, symlinks, directories, FIFOs, or foreign-owned sockets.
    if !meta.file_type().is_socket() || meta.uid() != my_uid {
        return Err(Failure::Export);
    }
    // Only remove a genuinely stale socket (`ConnectionRefused`); live or full-backlog sockets
    // (`Ok` or `WouldBlock`) fail closed untouched.
    match UnixStream::connect(socket_path) {
        Ok(_) => Err(Failure::Export),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
            fs::remove_file(socket_path).map_err(|_| Failure::Export)
        }
        Err(_) => Err(Failure::Export),
    }
}

fn remove_if_owned_socket(socket_path: &Path, my_uid: u32) {
    if let Ok(meta) = fs::symlink_metadata(socket_path)
        && meta.file_type().is_socket()
        && meta.uid() == my_uid
        && fs::remove_file(socket_path).is_ok()
    {
        // Cleaned up partially-initialized socket owned by us.
    }
}
