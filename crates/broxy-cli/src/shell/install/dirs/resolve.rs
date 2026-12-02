use crate::shell::install::{Level, Outcome, Target};
#[cfg(target_os = "linux")]
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::fs::{File, OpenOptions};
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub(in crate::shell::install) struct CreatedDir {
    pub(in crate::shell::install) logical: PathBuf,
    id: (u64, u64),
    #[cfg(target_os = "linux")]
    parent_fd: File,
    #[cfg(target_os = "linux")]
    name: OsString,
}

#[cfg(test)]
impl CreatedDir {
    pub(in crate::shell::install) fn from_existing(target: &Target, logical: PathBuf) -> Outcome<Self> {
        let dest = target.path(&logical)?;
        let meta = fs::symlink_metadata(&dest)?;
        #[cfg(target_os = "linux")]
        let (parent_fd, name) = {
            let parent = dest.parent().ok_or("missing parent")?;
            let fd = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
                .open(parent)?;
            let name = dest.file_name().ok_or("missing directory name")?.to_owned();
            (fd, name)
        };
        Ok(Self {
            logical,
            id: (meta.dev(), meta.ino()),
            #[cfg(target_os = "linux")]
            parent_fd,
            #[cfg(target_os = "linux")]
            name,
        })
    }
}

pub(in crate::shell::install) fn create_config_dir(
    target: &Target,
    config: &Path,
    level: Level,
) -> Outcome<Vec<CreatedDir>> {
    let mut ancestors: Vec<&Path> = config.ancestors().filter(|p| *p != Path::new("")).collect();
    ancestors.reverse();
    let mut created = Vec::new();
    for dir in ancestors {
        if dir == Path::new("/") {
            continue;
        }
        let dest = target.path(dir)?;
        match fs::metadata(&dest) {
            Ok(meta)
                if !meta.is_dir()
                    || (level == Level::Hardened
                        && target.live()
                        && (meta.uid() != 0 || meta.mode() & 0o022 != 0)) =>
            {
                return Err(format!("untrusted directory {}", dest.display()).into());
            }
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mode = if level == Level::Hardened { 0o755 } else { 0o700 };
                if let Some(record) = create_bound_dir(dir, &dest, mode)? {
                    created.push(record);
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(created)
}

/// Create a directory and bind `fchmod` + `(dev, ino)` capture to one opened descriptor.
///
/// POSIX has no atomic `mkdir`-returning-fd syscall; opening the child with
/// `O_NOFOLLOW | O_DIRECTORY` immediately after `DirBuilder::create` keeps permission
/// enforcement and identity capture on the same directory inode under cooperating-installer
/// serialization.
fn create_bound_dir(dir: &Path, dest: &Path, mode: u32) -> Outcome<Option<CreatedDir>> {
    #[cfg(target_os = "linux")]
    {
        let parent = dest.parent().ok_or("missing parent")?;
        let name = dest.file_name().ok_or("missing directory name")?.to_owned();
        let parent_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(parent)?;
        let bound = PathBuf::from(format!("/proc/self/fd/{}", parent_fd.as_raw_fd())).join(&name);
        match fs::DirBuilder::new().mode(mode).create(&bound) {
            Ok(()) => {
                let child = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
                    .open(&bound)?;
                let proc_child = format!("/proc/self/fd/{}", child.as_raw_fd());
                fs::set_permissions(&proc_child, fs::Permissions::from_mode(mode))?;
                let meta = child.metadata()?;
                Ok(Some(CreatedDir {
                    logical: dir.to_owned(),
                    id: (meta.dev(), meta.ino()),
                    parent_fd,
                    name,
                }))
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    match fs::DirBuilder::new().mode(mode).create(dest) {
        Ok(()) => {
            fs::set_permissions(dest, fs::Permissions::from_mode(mode))?;
            let meta = fs::symlink_metadata(dest)?;
            Ok(Some(CreatedDir {
                logical: dir.to_owned(),
                id: (meta.dev(), meta.ino()),
            }))
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
        Err(err) => Err(err.into()),
    }
}

pub(in crate::shell::install) fn remove_created_dirs(
    target: &Target,
    created: Vec<CreatedDir>,
) -> Outcome {
    for item in created.into_iter().rev() {
        #[cfg(target_os = "linux")]
        let dest = PathBuf::from(format!("/proc/self/fd/{}", item.parent_fd.as_raw_fd()))
            .join(&item.name);
        #[cfg(not(target_os = "linux"))]
        let dest = target.path(&item.logical)?;
        let meta = match fs::symlink_metadata(&dest) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if dest != target.root()
            && !meta.is_symlink()
            && meta.is_dir()
            && (meta.dev(), meta.ino()) == item.id
            && let Err(err) = fs::remove_dir(&dest)
            && !matches!(
                err.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::DirectoryNotEmpty
                    | std::io::ErrorKind::AlreadyExists
            )
        {
            return Err(err.into());
        }
    }
    Ok(())
}

/// Resolve a recorded directory entry while validating all ancestor components.
pub(in crate::shell::install) fn resolve_recorded_dir(
    target: &Target,
    recorded: &BTreeSet<PathBuf>,
    dir: &Path,
) -> Outcome<Option<PathBuf>> {
    if dir == Path::new("/") {
        return Ok(Some(target.root().to_owned()));
    }
    let err = match target.entry_path(dir) {
        Ok(dest) => match fs::symlink_metadata(&dest) {
            Ok(_) => return Ok(Some(dest)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Some(dest)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => e.into(),
            Err(e) => return Err(e.into()),
        },
        Err(err) => err,
    };
    if !err
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
    {
        return Err(err);
    }
    if blocked_by_recorded_ancestor(target, recorded, dir)? {
        Ok(None)
    } else {
        Err(err)
    }
}

pub(in crate::shell::install) fn blocked_by_recorded_ancestor(
    target: &Target,
    recorded: &BTreeSet<PathBuf>,
    dir: &Path,
) -> Outcome<bool> {
    let mut prefix = PathBuf::from("/");
    let mut full = target.root().to_owned();
    let mut parent_is_dir = true;
    for part in dir.strip_prefix("/")?.components() {
        full.push(part);
        match fs::symlink_metadata(&full) {
            Ok(meta) if meta.is_symlink() => return Ok(false),
            Ok(meta) => parent_is_dir = meta.is_dir(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => parent_is_dir = false,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Ok(parent_is_dir && recorded.contains(&prefix));
            }
            Err(_) => return Ok(false),
        }
        prefix.push(part);
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
fn fd_mount_id(fd: &File) -> Outcome<u64> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    for line in info.lines() {
        if let Some(rest) = line.strip_prefix("mnt_id:") {
            return Ok(rest.trim().parse::<u64>()?);
        }
    }
    Err("missing mnt_id in /proc/self/fdinfo".into())
}

#[cfg(target_os = "linux")]
pub(super) fn preflight_parent_delete(
    path_fd: &File,
    proc_parent: &str,
    bound_dest: &Path,
    expected_child_id: (u64, u64),
) -> Outcome {
    let parent_meta = path_fd.metadata()?;
    let child_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(bound_dest)?;
    let child_meta = child_fd.metadata()?;
    if (child_meta.dev(), child_meta.ino()) != expected_child_id {
        return Err(
            format!("ancestor directory changed during preflight: {}", bound_dest.display()).into(),
        );
    }
    if parent_meta.dev() != child_meta.dev() || fd_mount_id(path_fd)? != fd_mount_id(&child_fd)? {
        return Err(format!("cannot remove mount point {}", bound_dest.display()).into());
    }
    if parent_meta.mode() & 0o1000 != 0 {
        let self_uid = crate::shell::effective_uid()?;
        if self_uid != 0 && child_meta.uid() != self_uid && parent_meta.uid() != self_uid {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
        }
    }
    // Non-destructive write check on `path_fd`'s exact inode via anonymous O_TMPFILE.
    match OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .mode(0o600)
        .open(proc_parent)
    {
        Ok(_anon) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::Unsupported
                    | std::io::ErrorKind::InvalidInput
                    | std::io::ErrorKind::IsADirectory
            ) =>
        {
            preflight_rmdir(bound_dest)
        }
        Err(e) => Err(e.into()),
    }
}

/// Fallback permission probe for non-Linux and Linux filesystems lacking `O_TMPFILE`.
///
/// Assumes cooperating installers serialized via the config directory lock; POSIX offers
/// no safe non-mutating write-permission syscall without `unsafe` `faccessat`.
pub(super) fn preflight_rmdir(dest: &Path) -> Outcome {
    match fs::remove_dir(dest) {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::DirectoryNotEmpty | std::io::ErrorKind::AlreadyExists
            ) =>
        {
            Ok(())
        }
        Ok(()) => Err(format!("receipt ancestor unexpectedly empty: {}", dest.display()).into()),
        Err(e) => Err(e.into()),
    }
}
