use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::ProxyError;
use crate::domain::pem::{encode_pem, parse_strict_single_pem};
use rustls_pki_types::CertificateDer;
use zeroize::Zeroizing;

fn io_err(err: std::io::Error) -> ProxyError {
    ProxyError::Io(err.to_string())
}

fn dir_error() -> ProxyError {
    ProxyError::Io("certificate or private key operation failed".into())
}

fn allowed_created_mask(dir: &Path) -> u32 {
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if fs::metadata(parent)
        .ok()
        .is_some_and(|m| m.mode() & 0o2000 != 0)
    {
        0o2700
    } else {
        0o0700
    }
}

/// Resolve child file operations inside an opened, exclusively locked CA directory.
///
/// On Linux, `/proc/self/fd/<lock>` binds subsequent child opens, staging files, and
/// renames to the locked directory descriptor even if `dir` is renamed afterward.
/// On non-Linux, child operations resolve `dir.join(...)` and require path stability
/// through CA publication.
pub(super) fn locked_dir_path(lock: &File, dir: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        let _ = dir;
        PathBuf::from(format!("/proc/self/fd/{}", lock.as_raw_fd()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = lock;
        dir.to_path_buf()
    }
}

/// Create or open and exclusively lock a private `0700` CA directory.
///
/// `O_NOFOLLOW` protects the final path component when opening `dir`; ancestor path
/// components must remain stable across `mkdir` and `open` (and through publication on
/// non-Linux). Normal non-setgid umasks (`0000`, `0022`, `0077`) create `0700` directly
/// and skip repair. Because POSIX `mkdir(2)` returns no descriptor, repair under
/// restrictive umasks or setgid parents assumes no uncooperative same-UID writer swaps
/// `dir` before open:
/// - On Linux, readable repair acquires the exclusive directory lock before checking
///   fd-bound emptiness (`/proc/self/fd`) and upgrading to `0700`. Unreadable
///   (`0000`–`0300`) repair opens `O_PATH | O_NOFOLLOW | O_DIRECTORY`, checks
///   `is_dir`, `uid == self_uid`, mode mask, and `nlink <= 2`, temporarily sets `0500`
///   (never `0700`, so concurrent initializers reject the directory rather than
///   publishing into it), reopens and matches `(dev, ino)` while `O_PATH` stays open,
///   acquires the exclusive directory lock, verifies emptiness via `/proc/self/fd`, and
///   only then upgrades to `0700`. If validation fails and restoring the original mode
///   also fails, both errors are reported and manual permission recovery is required.
/// - On non-Linux (e.g. macOS), non-`0700` directories fail closed without repair.
pub(super) fn create_and_lock(dir: &Path) -> Result<File, ProxyError> {
    let allowed_mask = allowed_created_mask(dir);
    let created = match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(io_err(e)),
    };
    let lock = open_and_lock_ca_dir(dir, created, allowed_mask)?;
    if lock.metadata().map_err(io_err)?.permissions().mode() & 0o7777 != 0o700 {
        return Err(dir_error());
    }
    Ok(lock)
}

/// Open and exclusively lock an existing `0700` CA directory without creating or mutating it.
pub(super) fn open_and_lock_existing(dir: &Path) -> Result<File, ProxyError> {
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)
        .map_err(io_err)?;
    if lock.metadata().map_err(io_err)?.permissions().mode() & 0o7777 != 0o700 {
        return Err(dir_error());
    }
    lock.lock().map_err(io_err)?;
    if lock.metadata().map_err(io_err)?.permissions().mode() & 0o7777 != 0o700 {
        return Err(dir_error());
    }
    Ok(lock)
}

#[cfg(not(target_os = "linux"))]
fn open_and_lock_ca_dir(dir: &Path, _created: bool, _allowed_mask: u32) -> Result<File, ProxyError> {
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)
        .map_err(io_err)?;
    if lock.metadata().map_err(io_err)?.permissions().mode() & 0o7777 != 0o700 {
        return Err(dir_error());
    }
    lock.lock().map_err(io_err)?;
    Ok(lock)
}

#[cfg(target_os = "linux")]
fn dir_fd_is_empty(dir_fd: &File) -> Result<bool, ProxyError> {
    let mut entries =
        fs::read_dir(format!("/proc/self/fd/{}", dir_fd.as_raw_fd())).map_err(io_err)?;
    match entries.next() {
        None => Ok(true),
        Some(Ok(_)) => Ok(false),
        Some(Err(err)) => Err(io_err(err)),
    }
}

#[cfg(target_os = "linux")]
fn self_uid() -> Result<u32, ProxyError> {
    Ok(fs::metadata("/proc/self").map_err(io_err)?.uid())
}

#[cfg(target_os = "linux")]
fn combine_restore_error(primary: ProxyError, restore: std::io::Result<()>) -> ProxyError {
    match restore {
        Ok(()) => primary,
        Err(err) => ProxyError::Io(format!(
            "{primary}; failed to restore directory mode (manual permission check required): {err}"
        )),
    }
}

#[cfg(target_os = "linux")]
fn open_and_lock_ca_dir(dir: &Path, created: bool, allowed_mask: u32) -> Result<File, ProxyError> {
    let open_dir = || {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(dir)
    };
    match open_dir() {
        Ok(lock) => lock_opened_ca_dir(lock, created, allowed_mask),
        Err(e) if created && e.kind() == std::io::ErrorKind::PermissionDenied => {
            repair_unreadable_created_dir(dir, allowed_mask, open_dir)
        }
        Err(e) => Err(io_err(e)),
    }
}

#[cfg(target_os = "linux")]
fn lock_opened_ca_dir(lock: File, created: bool, allowed_mask: u32) -> Result<File, ProxyError> {
    let meta = lock.metadata().map_err(io_err)?;
    let mode = meta.permissions().mode() & 0o7777;
    if created && mode != 0o700 {
        if meta.uid() != self_uid()? || mode & !allowed_mask != 0 {
            return Err(dir_error());
        }
        lock.lock().map_err(io_err)?;
        let locked_meta = lock.metadata().map_err(io_err)?;
        let locked_mode = locked_meta.permissions().mode() & 0o7777;
        if locked_mode != 0o700 {
            if locked_meta.uid() != self_uid()?
                || locked_mode & !allowed_mask != 0
                || !dir_fd_is_empty(&lock)?
            {
                return Err(dir_error());
            }
            lock.set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(io_err)?;
        }
        return Ok(lock);
    }
    if mode != 0o700 {
        return Err(dir_error());
    }
    lock.lock().map_err(io_err)?;
    Ok(lock)
}

#[cfg(target_os = "linux")]
fn reopen_verified_inode(
    _path_fd: &File,
    meta: &fs::Metadata,
    proc_fd: &str,
    orig_mode: u32,
    open_dir: impl Fn() -> std::io::Result<File>,
) -> Result<File, ProxyError> {
    let verified = open_dir().and_then(|reopened| {
        let rm = reopened.metadata()?;
        Ok((reopened, rm.dev() == meta.dev() && rm.ino() == meta.ino()))
    });
    match verified {
        Ok((reopened, true)) => Ok(reopened),
        Ok((_, false)) => Err(combine_restore_error(
            dir_error(),
            fs::set_permissions(proc_fd, fs::Permissions::from_mode(orig_mode)),
        )),
        Err(err) => Err(combine_restore_error(
            io_err(err),
            fs::set_permissions(proc_fd, fs::Permissions::from_mode(orig_mode)),
        )),
    }
}

#[cfg(target_os = "linux")]
fn repair_unreadable_created_dir(
    dir: &Path,
    allowed_mask: u32,
    open_dir: impl Fn() -> std::io::Result<File>,
) -> Result<File, ProxyError> {
    let path_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)
        .map_err(io_err)?;
    let meta = path_fd.metadata().map_err(io_err)?;
    let orig_mode = meta.mode() & 0o7777;
    if !meta.is_dir()
        || meta.uid() != self_uid()?
        || orig_mode & !allowed_mask != 0
        || meta.nlink() > 2
    {
        return Err(dir_error());
    }
    // Temporarily grant 0500 (never 0700) so concurrent initializers reject the dir
    // until we hold the exclusive lock and verify emptiness.
    let proc_fd = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
    fs::set_permissions(&proc_fd, fs::Permissions::from_mode(0o500)).map_err(io_err)?;
    let reopened = reopen_verified_inode(&path_fd, &meta, &proc_fd, orig_mode, open_dir)?;
    drop(path_fd);
    let orig = fs::Permissions::from_mode(orig_mode);
    if let Err(err) = reopened.lock() {
        return Err(combine_restore_error(
            io_err(err),
            reopened.set_permissions(orig),
        ));
    }
    match dir_fd_is_empty(&reopened) {
        Ok(true) => (),
        outcome => {
            let primary = outcome.err().unwrap_or_else(dir_error);
            return Err(combine_restore_error(
                primary,
                reopened.set_permissions(orig),
            ));
        }
    }
    if let Err(err) = reopened.set_permissions(fs::Permissions::from_mode(0o700)) {
        return Err(combine_restore_error(
            io_err(err),
            reopened.set_permissions(orig),
        ));
    }
    Ok(reopened)
}

pub(super) fn entry_exists(path: &Path) -> Result<bool, ProxyError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(e)),
    }
}

pub(super) fn read_private_key(key_path: &Path) -> Result<Zeroizing<Vec<u8>>, ProxyError> {
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(key_path)
        .map_err(io_err)?;
    let metadata = input.metadata().map_err(io_err)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o7777 != 0o600 || metadata.len() > 4096 {
        return Err(dir_error());
    }
    let mut pem = Zeroizing::new(Vec::with_capacity(4096));
    input.read_to_end(&mut pem).map_err(io_err)?;
    parse_strict_single_pem(&pem, "PRIVATE KEY")
}

pub(super) fn read_certificate(cert_path: &Path) -> Result<CertificateDer<'static>, ProxyError> {
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(cert_path)
        .map_err(io_err)?;
    let metadata = input.metadata().map_err(io_err)?;
    if !metadata.is_file() || metadata.len() > 65536 {
        return Err(dir_error());
    }
    let mut pem = Vec::new();
    input.read_to_end(&mut pem).map_err(io_err)?;
    let der = parse_strict_single_pem(&pem, "CERTIFICATE")?;
    Ok(CertificateDer::from(der.to_vec()))
}

// Publish a complete PEM by rename while holding the CA directory lock.
pub(super) fn publish(path: &Path, label: &str, der: &[u8]) -> Result<(), ProxyError> {
    let tmp = path.with_extension("pending");
    match fs::remove_file(&tmp) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(io_err(e)),
    }
    let pem = Zeroizing::new(encode_pem(label, der)?);
    let mut file = OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(io_err)?;
    let result = file
        .set_permissions(fs::Permissions::from_mode(0o600))
        .and_then(|()| file.write_all(&pem))
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _removed = fs::remove_file(tmp);
    }
    result.map_err(io_err)
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
