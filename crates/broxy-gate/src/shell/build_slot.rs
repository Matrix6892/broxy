use super::process::Result;
use std::{
    env,
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const ARENA_ROOT: &str = "/mnt/vint-build-arena";
const ARENA_OWNER_NAME: &str = "agent";
const OWNER_MARKER: &str = "vintctl-arena-v1\n";
const CONFLICTING_ENV: [&str; 3] = [
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_OUT_DIR",
];
const RUN_IN_POOL: &str =
    "run from the project root with ~/.local/bin/vint-ramshift --pool 2 -- <command>";

fn on_vint() -> bool {
    Path::new(ARENA_ROOT).exists()
        || env::var_os("VINT_ARENA_SHIM_ACTIVE").is_some()
        || env::var_os("VINT_RAMSHIFT_ACTIVE").is_some()
        || env::var_os("HOME")
            .map(PathBuf::from)
            .is_some_and(|home| home.join(".local/bin/vint-ramshift").is_file())
}

fn current_uid() -> Option<u32> {
    fs::metadata("/proc/self").ok().map(|meta| meta.uid())
}

fn in_ramshift_cgroup(cgroup_text: &str) -> bool {
    cgroup_text.lines().any(|line| {
        let Some((_, path)) = line.rsplit_once(':') else {
            return false;
        };
        path.split('/').any(|seg| {
            seg == "vintbuild.slice"
                || seg == "vintcheck.slice"
                || (seg.starts_with("vintbuild-") && seg.ends_with(".scope"))
        })
    })
}

fn has_conflicting_cargo_env() -> bool {
    CONFLICTING_ENV
        .iter()
        .any(|key| env::var_os(key).is_some_and(|val| !val.is_empty()))
}

fn is_real_owned_dir(path: &Path, uid: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.file_type().is_dir()
            && meta.uid() == uid
            && path.canonicalize().is_ok_and(|canon| canon == path)
    })
}

fn valid_active_lock(lock_path: &Path, uid: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(lock_path) else {
        return false;
    };
    if !meta.file_type().is_file()
        || meta.uid() != uid
        || (meta.mode() & 0o7777) != 0o600
        || meta.nlink() != 1
    {
        return false;
    }
    let Ok(file) = File::open(lock_path) else {
        return false;
    };
    let Ok(fmeta) = file.metadata() else {
        return false;
    };
    if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
        return false;
    }
    let Ok(bytes) = fs::read(lock_path) else {
        return false;
    };
    if bytes != OWNER_MARKER.as_bytes() {
        return false;
    }
    // Explicitly release any probe lock via LOCK_UN before dropping `file`:
    // Linux flock(2) binds to the open file description, so a concurrent fork()
    // could inherit the descriptor until execve() and keep a probe LOCK_SH alive
    // (causing an idle lease to be falsely accepted) if we relied on close(2) alone.
    match file.try_lock() {
        Ok(()) => {
            let _unlocked = file.unlock();
            false
        }
        Err(fs::TryLockError::WouldBlock) => {
            if file.try_lock_shared().is_ok() {
                file.unlock().is_ok()
            } else {
                false
            }
        }
        Err(fs::TryLockError::Error(_)) => false,
    }
}

fn valid_pool_origin(origin_path: &Path, slot: &Path, repo: Option<&Path>, uid: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(origin_path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.uid() != uid || meta.nlink() != 1 {
        return false;
    }
    let Ok(raw) = fs::read_to_string(origin_path) else {
        return false;
    };
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return false;
    }
    let Ok(origin) = Path::new(trimmed).canonicalize() else {
        return false;
    };
    if !origin.is_dir() {
        return false;
    }
    match repo {
        None => true,
        Some(repo_path) => repo_path
            .canonicalize()
            .is_ok_and(|canon| canon == origin || canon.starts_with(slot)),
    }
}

fn is_valid_pool_lease(
    arena_owner: &Path,
    tmp: &Path,
    cargo: &Path,
    repo: Option<&Path>,
) -> bool {
    let Some(uid) = current_uid() else {
        return false;
    };
    let Ok(owner) = arena_owner.canonicalize() else {
        return false;
    };
    let Some(slot) = tmp.parent() else {
        return false;
    };
    slot.parent() == Some(owner.as_path())
        && tmp == slot.join("tmp")
        && cargo == slot.join("cargo")
        && [slot, tmp, cargo]
            .into_iter()
            .all(|dir| is_real_owned_dir(dir, uid))
        && valid_active_lock(&slot.join(".active.lock"), uid)
        && valid_pool_origin(&slot.join(".pool-origin"), slot, repo, uid)
}

/// Vint owns the sibling cargo/ and tmp/ directories for the lifetime of the lease.
/// On other hosts Cargo and the OS retain their usual target and temp defaults.
pub(super) fn managed_tmp(repo: Option<&Path>) -> Result<Option<PathBuf>> {
    if !on_vint() {
        return Ok(None);
    }
    if has_conflicting_cargo_env() {
        return Err(RUN_IN_POOL.into());
    }
    let tmp = env::temp_dir();
    let in_scope = fs::read_to_string("/proc/self/cgroup")
        .is_ok_and(|text| in_ramshift_cgroup(&text));
    let arena_owner = Path::new(ARENA_ROOT).join(ARENA_OWNER_NAME);
    if in_scope
        && env::var("VINT_ARENA_SHIM_ACTIVE").as_deref() == Ok("1")
        && env::var("VINT_RAMSHIFT_ACTIVE").as_deref() == Ok("1")
        && let Some(cargo) = env::var_os("CARGO_TARGET_DIR")
        && is_valid_pool_lease(&arena_owner, &tmp, Path::new(&cargo), repo)
    {
        return Ok(Some(tmp));
    }
    Err(RUN_IN_POOL.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn make_slot(parent: &Path, name: &str, repo: &Path) -> Result<(PathBuf, PathBuf, PathBuf, File)> {
        let slot = parent.join(name);
        let tmp = slot.join("tmp");
        let cargo = slot.join("cargo");
        fs::create_dir_all(&tmp)?;
        fs::create_dir_all(&cargo)?;
        let lock_path = slot.join(".active.lock");
        fs::write(&lock_path, OWNER_MARKER)?;
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600))?;
        let origin_path = slot.join(".pool-origin");
        fs::write(&origin_path, format!("{}\n", repo.display()))?;
        fs::set_permissions(&origin_path, fs::Permissions::from_mode(0o600))?;
        let holder = File::open(&lock_path)?;
        holder.lock_shared()?;
        Ok((slot, tmp, cargo, holder))
    }

    #[test]
    fn only_actively_locked_direct_child_pool_leases_are_accepted() -> Result<()> {
        let base = env::temp_dir()
            .canonicalize()?
            .join(format!("pool-lease-test-{}", std::process::id()));
        if base.exists() {
            fs::remove_dir_all(&base)?;
        }
        let owner = base.join("agent");
        let repo = base.join("repo");
        let other_repo = base.join("other");
        fs::create_dir_all(&owner)?;
        fs::create_dir_all(&repo)?;
        fs::create_dir_all(&other_repo)?;

        let (slot, tmp, cargo, holder) = make_slot(&owner, "broxy-slot-0", &repo)?;
        assert!(is_valid_pool_lease(&owner, &tmp, &cargo, Some(&repo)));
        assert!(!is_valid_pool_lease(&owner, &tmp, &cargo, Some(&other_repo)));
        let nested_copy = tmp.join("clean-copy");
        fs::create_dir(&nested_copy)?;
        assert!(is_valid_pool_lease(&owner, &tmp, &cargo, Some(&nested_copy)));

        // Idle unlocked slot must be rejected; explicit unlock precedes drop so a
        // concurrent fork() cannot inherit the open file description's flock, and
        // probing must also leave the lock file unlocked afterwards.
        holder.unlock()?;
        drop(holder);
        assert!(!is_valid_pool_lease(&owner, &tmp, &cargo, Some(&repo)));
        let verify_free = File::open(slot.join(".active.lock"))?;
        assert!(verify_free.try_lock().is_ok());
        verify_free.unlock()?;
        drop(verify_free);

        // Exclusive lock must be rejected; only an active shared lease is valid.
        let excl_holder = File::open(slot.join(".active.lock"))?;
        excl_holder.lock()?;
        assert!(!is_valid_pool_lease(&owner, &tmp, &cargo, Some(&repo)));
        excl_holder.unlock()?;
        drop(excl_holder);

        // Wrong lock marker content must be rejected even when locked.
        fs::write(slot.join(".active.lock"), "wrong\n")?;
        let bad_holder = File::open(slot.join(".active.lock"))?;
        bad_holder.lock_shared()?;
        assert!(!is_valid_pool_lease(&owner, &tmp, &cargo, Some(&repo)));
        bad_holder.unlock()?;
        drop(bad_holder);

        // Nested directory under owner must be rejected.
        let nested_parent = owner.join("nested");
        fs::create_dir(&nested_parent)?;
        let (_, n_tmp, n_cargo, _n_hold) = make_slot(&nested_parent, "slot-1", &repo)?;
        assert!(!is_valid_pool_lease(&owner, &n_tmp, &n_cargo, Some(&repo)));

        // Symlinked lock or origin must be rejected.
        let (sym_slot, s_tmp, s_cargo, _s_hold) = make_slot(&owner, "slot-sym", &repo)?;
        let target_origin = base.join("real-origin");
        fs::write(&target_origin, format!("{}\n", repo.display()))?;
        fs::remove_file(sym_slot.join(".pool-origin"))?;
        symlink(&target_origin, sym_slot.join(".pool-origin"))?;
        assert!(!is_valid_pool_lease(&owner, &s_tmp, &s_cargo, Some(&repo)));

        assert!(in_ramshift_cgroup("0::/user.slice/user-1002.slice/user@1002.service/vintbuild.slice/vintbuild-1.scope\n"));
        assert!(in_ramshift_cgroup("0::/user.slice/user-1002.slice/user@1002.service/vintcheck.slice/run.scope\n"));
        assert!(!in_ramshift_cgroup("0::/user.slice/user-1002.slice/user@1002.service/app.slice/t3code.service\n"));

        fs::remove_dir_all(base)?;
        Ok(())
    }
}
