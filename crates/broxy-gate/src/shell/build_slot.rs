use super::process::Result;
use std::{
    env,
    path::{Path, PathBuf},
};

const ARENA: &str = "/mnt/vint-build-arena";
const RUN_IN_POOL: &str =
    "run from the project root with ~/.local/bin/vint-ramshift --pool 2 -- <command>";

fn on_vint() -> bool {
    Path::new(ARENA).exists()
        || env::var_os("VINT_ARENA_SHIM_ACTIVE").is_some()
        || env::var_os("VINT_RAMSHIFT_ACTIVE").is_some()
        || env::var_os("HOME")
            .map(PathBuf::from)
            .is_some_and(|home| home.join(".local/bin/vint-ramshift").is_file())
}

fn is_pool_pair(arena: &Path, tmp: &Path, cargo: &Path) -> bool {
    let Some(slot) = tmp.parent() else {
        return false;
    };
    slot.starts_with(arena)
        && tmp == slot.join("tmp")
        && cargo == slot.join("cargo")
        && [tmp, cargo]
            .into_iter()
            .all(|dir| dir.is_dir() && dir.canonicalize().is_ok_and(|path| path == dir))
        && slot.join(".pool-origin").is_file()
        && slot.join(".active.lock").is_file()
}

/// Vint owns the sibling cargo/ and tmp/ directories for the lifetime of the lease.
/// On other hosts Cargo and the OS retain their usual target and temp defaults.
pub(super) fn managed_tmp() -> Result<Option<PathBuf>> {
    if !on_vint() {
        return Ok(None);
    }
    let tmp = env::temp_dir();
    if env::var("VINT_ARENA_SHIM_ACTIVE").as_deref() == Ok("1")
        && let Some(cargo) = env::var_os("CARGO_TARGET_DIR")
        && is_pool_pair(Path::new(ARENA), &tmp, Path::new(&cargo))
    {
        return Ok(Some(tmp));
    }
    Err(RUN_IN_POOL.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn only_real_siblings_in_a_marked_pool_are_accepted() -> Result<()> {
        let root = env::temp_dir()
            .canonicalize()?
            .join(format!("pool-pair-{}", std::process::id()));
        fs::create_dir(&root)?;
        let tmp = root.join("tmp");
        let cargo = root.join("cargo");
        fs::create_dir(&tmp)?;
        fs::create_dir(&cargo)?;
        fs::write(root.join(".active.lock"), "")?;
        assert!(!is_pool_pair(&root, &tmp, &cargo));
        fs::write(root.join(".pool-origin"), "")?;
        assert!(is_pool_pair(&root, &tmp, &cargo));
        assert!(!is_pool_pair(&root, &tmp, &root));
        fs::remove_dir(&cargo)?;
        symlink(&tmp, &cargo)?;
        assert!(!is_pool_pair(&root, &tmp, &cargo));
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
