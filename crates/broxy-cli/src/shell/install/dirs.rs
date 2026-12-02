use super::{Outcome, Target};
#[cfg(target_os = "linux")]
use std::ffi::OsString;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

mod resolve;
#[cfg(target_os = "linux")]
use resolve::preflight_parent_delete;
#[cfg(not(target_os = "linux"))]
use resolve::preflight_rmdir;
pub(super) use resolve::{
    CreatedDir, blocked_by_recorded_ancestor, create_config_dir, remove_created_dirs,
    resolve_recorded_dir,
};

enum AncestorPlan {
    Preserve,
    MayRemove((u64, u64)),
}

#[cfg(target_os = "linux")]
struct RemoveStep {
    child_name: OsString,
    child_id: (u64, u64),
    parent_fd: File,
}

#[cfg(not(target_os = "linux"))]
struct RemoveStep {
    logical: PathBuf,
    parent_id: (u64, u64),
    child_id: (u64, u64),
    parent_sync: Option<File>,
}

/// Verified cleanup plan for recorded ancestors of the uninstall receipt.
///
/// Built while the receipt still exists on disk. On Linux, each step opens its parent
/// descriptor (`O_PATH | O_NOFOLLOW | O_DIRECTORY`) first, inspects the child and records
/// its `(dev, ino)`, performs a non-destructive `O_TMPFILE` parent write check (falling
/// back to `remove_dir` only on filesystems without `O_TMPFILE`), upgrades the same inode
/// for live `fsync`, and executes `remove_dir` + `fsync` through `/proc/self/fd/<parent>`
/// only while the child matches its recorded `(dev, ino)`. On non-Linux, both live and
/// staged steps retain and re-check parent and child `(dev, ino)` identities. Later
/// filesystem I/O errors during unlink, `rmdir`, or `sync_all` remain possible and propagate.
pub(super) struct AncestorCleanup {
    steps: Vec<RemoveStep>,
}

impl AncestorCleanup {
    pub(super) fn execute(self, target: &Target, recorded: &BTreeSet<PathBuf>) -> Outcome {
        #[cfg(target_os = "linux")]
        let _ = recorded;
        for step in self.steps {
            #[cfg(target_os = "linux")]
            let removed = {
                let target_dir =
                    PathBuf::from(format!("/proc/self/fd/{}", step.parent_fd.as_raw_fd()))
                        .join(&step.child_name);
                let sync_fd = target.live().then_some(&step.parent_fd);
                remove_empty_dir_inner(target, &target_dir, sync_fd, Some(step.child_id))?
            };
            #[cfg(not(target_os = "linux"))]
            let removed = {
                let Some(dest) = resolve_recorded_dir(target, recorded, &step.logical)? else {
                    break;
                };
                let parent = dest.parent().ok_or("missing parent")?;
                let cur_meta = fs::symlink_metadata(parent)?;
                if (cur_meta.dev(), cur_meta.ino()) != step.parent_id {
                    return Err("ancestor parent directory changed during cleanup".into());
                }
                remove_empty_dir_inner(target, &dest, step.parent_sync.as_ref(), Some(step.child_id))?
            };
            if !removed {
                break;
            }
        }
        Ok(())
    }
}

/// Plan and preflight cleanup for recorded ancestors of `path` before deleting the receipt.
pub(super) fn plan_receipt_ancestor_cleanup(
    target: &Target,
    path: &Path,
    config_lock: &File,
    recorded: &BTreeSet<PathBuf>,
) -> Outcome<AncestorCleanup> {
    if target.live() {
        config_lock.sync_all()?;
    }
    let Some(receipt_parent) = path.parent() else {
        return Ok(AncestorCleanup { steps: Vec::new() });
    };
    let mut ancestors: Vec<(&Path, PathBuf)> = Vec::new();
    for dir in recorded.iter().rev() {
        let Some(dest) = resolve_recorded_dir(target, recorded, dir)? else {
            continue;
        };
        if dest != target.root() && dest != path && path.starts_with(&dest) {
            ancestors.push((dir.as_path(), dest));
        }
    }
    let mut steps = Vec::new();
    let mut prev_logical: Option<&Path> = None;
    for (logical, dest) in ancestors {
        let child_is_dir = dest != receipt_parent;
        let expected_name = if !child_is_dir {
            path.file_name()
        } else {
            let child_name = path
                .strip_prefix(&dest)?
                .components()
                .next()
                .map(|c| c.as_os_str());
            if prev_logical != child_name.map(|name| logical.join(name)).as_deref() {
                break;
            }
            child_name
        };
        let Some(expected_name) = expected_name else {
            break;
        };
        let Some(step) = plan_bound_step(target, logical, &dest, expected_name, child_is_dir)? else {
            break;
        };
        steps.push(step);
        prev_logical = Some(logical);
    }
    Ok(AncestorCleanup { steps })
}

#[cfg(target_os = "linux")]
fn plan_bound_step(
    target: &Target,
    _logical: &Path,
    dest: &Path,
    expected_name: &OsStr,
    child_is_dir: bool,
) -> Outcome<Option<RemoveStep>> {
    let parent = dest.parent().ok_or("missing parent")?;
    let child_name = dest.file_name().ok_or("missing directory name")?.to_owned();
    let path_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(parent)?;
    let proc_parent = format!("/proc/self/fd/{}", path_fd.as_raw_fd());
    let bound_dest = PathBuf::from(&proc_parent).join(&child_name);
    let AncestorPlan::MayRemove(child_id) =
        ancestor_plan(&bound_dest, expected_name, child_is_dir)?
    else {
        return Ok(None);
    };
    preflight_parent_delete(&path_fd, &proc_parent, &bound_dest, child_id)?;
    let parent_fd = if target.live() {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(&proc_parent)?;
        handle.sync_all()?;
        handle
    } else {
        path_fd
    };
    Ok(Some(RemoveStep {
        child_name,
        child_id,
        parent_fd,
    }))
}

#[cfg(not(target_os = "linux"))]
fn plan_bound_step(
    target: &Target,
    logical: &Path,
    dest: &Path,
    expected_name: &OsStr,
    child_is_dir: bool,
) -> Outcome<Option<RemoveStep>> {
    let parent = dest.parent().ok_or("missing parent")?;
    let parent_meta = fs::symlink_metadata(parent)?;
    let parent_id = (parent_meta.dev(), parent_meta.ino());
    let AncestorPlan::MayRemove(child_id) = ancestor_plan(dest, expected_name, child_is_dir)?
    else {
        return Ok(None);
    };
    if parent_id.0 != child_id.0 {
        return Err(format!("cannot remove mount point {}", dest.display()).into());
    }
    let check_meta = fs::symlink_metadata(parent)?;
    if (check_meta.dev(), check_meta.ino()) != parent_id {
        return Err("ancestor parent directory changed before preflight".into());
    }
    preflight_rmdir(dest)?;
    let parent_sync = if target.live() {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(parent)?;
        let hm = handle.metadata()?;
        if (hm.dev(), hm.ino()) != parent_id {
            return Err("ancestor parent directory changed during preflight".into());
        }
        handle.sync_all()?;
        Some(handle)
    } else {
        None
    };
    Ok(Some(RemoveStep {
        logical: logical.to_path_buf(),
        parent_id,
        child_id,
        parent_sync,
    }))
}

fn ancestor_plan(dest: &Path, expected_child: &OsStr, child_is_dir: bool) -> Outcome<AncestorPlan> {
    let meta = fs::symlink_metadata(dest)?;
    if meta.is_symlink() || !meta.is_dir() {
        return Ok(AncestorPlan::Preserve);
    }
    let child_id = (meta.dev(), meta.ino());
    match fs::read_dir(dest) {
        Ok(entries) => {
            let mut saw_expected = false;
            for entry in entries {
                if entry?.file_name() == expected_child {
                    saw_expected = true;
                } else {
                    return Ok(AncestorPlan::Preserve);
                }
            }
            if !saw_expected {
                return Err(format!("expected entry missing inside {}", dest.display()).into());
            }
            Ok(AncestorPlan::MayRemove(child_id))
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            #[cfg(target_os = "linux")]
            {
                let preserve_nlink = if child_is_dir { 3 } else { 2 };
                if meta.nlink() > preserve_nlink {
                    return Ok(AncestorPlan::Preserve);
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = child_is_dir;
            fs::symlink_metadata(dest.join(expected_child))?;
            Ok(AncestorPlan::MayRemove(child_id))
        }
        Err(e) => Err(e.into()),
    }
}

/// Remove a managed directory only when it is provably empty.
pub(super) fn remove_empty_dir(target: &Target, dest: &Path) -> Outcome {
    let _removed = remove_empty_dir_inner(target, dest, None, None)?;
    Ok(())
}

fn remove_empty_dir_inner(
    target: &Target,
    dest: &Path,
    preopened_parent: Option<&File>,
    expected_id: Option<(u64, u64)>,
) -> Outcome<bool> {
    if dest == target.root() {
        return Ok(false);
    }
    let meta = match fs::symlink_metadata(dest) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e.into()),
    };
    if meta.is_symlink()
        || !meta.is_dir()
        || expected_id.is_some_and(|id| (meta.dev(), meta.ino()) != id)
    {
        return Ok(false);
    }
    match fs::read_dir(dest) {
        Ok(mut entries) => match entries.next() {
            Some(Ok(_)) => return Ok(false),
            Some(Err(err)) => return Err(err.into()),
            None => (),
        },
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            #[cfg(target_os = "linux")]
            if meta.nlink() > 2 {
                return Ok(false);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e.into()),
    }
    match fs::remove_dir(dest) {
        Ok(()) => {
            match preopened_parent {
                Some(handle) => handle.sync_all()?,
                None => target.sync_parent(dest)?,
            }
            Ok(true)
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::DirectoryNotEmpty | std::io::ErrorKind::AlreadyExists
            ) =>
        {
            Ok(false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests;
