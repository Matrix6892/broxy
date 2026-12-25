use super::{build_slot::managed_tmp, process::{Result, git}};
use std::{
    env, fs,
    io::{self, ErrorKind},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

pub struct Scratch {
    path: PathBuf,
    target: PathBuf,
    cache_lock: Option<fs::File>,
}
impl Scratch {
    pub fn new(repo: &Path) -> Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("broxy-gate-scratch-{}-{nanos}", std::process::id());
        let managed = managed_tmp(Some(repo))?;
        let in_pool = managed.is_some();
        let parent = managed.unwrap_or_else(env::temp_dir);
        let path = create_scratch(&parent, &name, repo)?;
        let target = path.join("target");
        let mut scratch = Self {
            path,
            target,
            cache_lock: None,
        };
        let list = git(
            repo,
            &[
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--deduplicate",
            ],
        )?;
        for name in list.split_terminator('\0') {
            let src = repo.join(name);
            let meta = match src.symlink_metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !meta.is_file() || src.canonicalize()? != src {
                return Err(format!("unsupported workspace entry {name}").into());
            }
            let dest = scratch.path.join(name);
            fs::create_dir_all(dest.parent().ok_or("invalid workspace path")?)?;
            fs::copy(src, dest)?;
        }
        if let Some(cache) = env::var_os("BROXY_GATE_CACHE") {
            let cache = PathBuf::from(cache).canonicalize()?;
            if in_pool && (cache == parent || !cache.starts_with(&parent)) {
                return Err("create BROXY_GATE_CACHE inside the managed TMPDIR".into());
            }
            if cache.starts_with(repo) || repo.starts_with(&cache) || !cache.is_dir() {
                return Err("use a dedicated cache directory outside the repository".into());
            }
            let lock = fs::File::open(&cache)?;
            lock.try_lock()?;
            validate_cache(&cache, &cache)?;
            let target = cache.join("gate-target");
            if !target.exists() {
                create(&target)?;
            }
            if !target.symlink_metadata()?.is_dir() {
                return Err("gate-target must be a directory".into());
            }
            scratch.target = target;
            scratch.cache_lock = Some(lock);
        }
        Ok(scratch)
    }
    pub fn root(&self) -> &Path {
        &self.path
    }
    pub fn target_dir(&self) -> &Path {
        &self.target
    }
    pub fn clean(mut self) -> Result<()> {
        let path = std::mem::take(&mut self.path);
        fs::remove_dir_all(path)?;
        Ok(())
    }
}
fn validate_cache(cache: &Path, dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() && !entry.path().canonicalize()?.starts_with(cache) {
            return Err(format!("cache link escapes dedicated cache: {:?}", entry.path()).into());
        }
        if kind.is_dir() {
            validate_cache(cache, &entry.path())?;
        }
    }
    Ok(())
}

fn create_scratch(parent: &Path, name: &str, repo: &Path) -> io::Result<PathBuf> {
    let path = parent.canonicalize()?.join(name);
    if path.starts_with(repo) || repo.starts_with(&path) {
        return Err(io::Error::other("scratch overlaps repository"));
    }
    create(&path)?;
    Ok(path)
}

fn create(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty()
            && let Err(e) = fs::remove_dir_all(&self.path)
        {
            eprintln!("scratch cleanup: {e}");
        }
    }
}

fn copy_snapshot_tree(src_root: &Path, cur: &Path, dest_root: &Path) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(src_root)
            .map_err(|_| "snapshot relative path error")?;
        if rel == Path::new("target") || rel == Path::new(".git") {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(format!("unsupported symlink in snapshot: {}", rel.display()).into());
        }
        let dest = dest_root.join(rel);
        if meta.is_dir() {
            fs::create_dir_all(&dest)?;
            copy_snapshot_tree(src_root, &path, dest_root)?;
        } else if meta.is_file() {
            fs::copy(&path, &dest)?;
        }
    }
    Ok(())
}

/// Private secondary workspace copy with its own isolated `target/` directory for admitted
/// 2-worker Layer F execution, cloned strictly from the single immutable base snapshot
/// created before baseline (never re-copying the live working tree).
pub struct PrivateSlot {
    path: PathBuf,
}

impl PrivateSlot {
    pub fn clone_from_snapshot(snapshot_root: &Path) -> Result<Self> {
        let canon_snap = snapshot_root.canonicalize()?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("broxy-gate-slot2-{}-{nanos}", std::process::id());
        let parent = managed_tmp(Some(&canon_snap))?.unwrap_or_else(env::temp_dir);
        let path = create_scratch(&parent, &name, &canon_snap)?;
        let slot = Self { path };
        copy_snapshot_tree(&canon_snap, &canon_snap, &slot.path)?;
        Ok(slot)
    }

    pub fn root(&self) -> &Path {
        &self.path
    }

    pub fn clean(mut self) -> Result<()> {
        let path = std::mem::take(&mut self.path);
        fs::remove_dir_all(path)?;
        Ok(())
    }
}

impl Drop for PrivateSlot {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty()
            && let Err(e) = fs::remove_dir_all(&self.path)
        {
            eprintln!("slot2 cleanup: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_never_falls_back_from_an_overlapping_temporary_root() -> Result<()> {
        let root = env::temp_dir().canonicalize()?;
        match Scratch::new(&root) {
            Err(error) => assert!(error.to_string().contains("scratch overlaps repository")),
            Ok(scratch) => {
                scratch.clean()?;
                return Err("expected temporary root overlap to be rejected".into());
            }
        }
        Ok(())
    }

    #[test]
    fn cache_links_and_scratch_paths_cannot_enter_repository() -> Result<()> {
        let dir = env::temp_dir()
            .canonicalize()?
            .join(format!("broxy-cache-test-{}", std::process::id()));
        create(&dir)?;
        let repo = dir.join("repo");
        let cache = dir.join("cache");
        create(&repo)?;
        create(&cache)?;
        let inner = cache.join("gate-target");
        create(&inner)?;
        std::os::unix::fs::symlink(&repo, inner.join("debug"))?;
        let overlap = create_scratch(&repo, "scratch", &repo);
        let parent = create_scratch(&dir, "repo", &repo.join("nested"));
        let cache_check = validate_cache(&cache, &cache);
        fs::remove_dir_all(dir)?;
        assert_eq!(overlap.err().map(|e| e.kind()), Some(ErrorKind::Other));
        assert_eq!(parent.err().map(|e| e.kind()), Some(ErrorKind::Other));
        assert!(cache_check.is_err());
        Ok(())
    }

    #[test]
    fn private_slot_clones_from_frozen_snapshot_not_live_repo() -> Result<()> {
        let dir = env::temp_dir()
            .canonicalize()?
            .join(format!("broxy-slot-snap-test-{}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        create(&dir)?;
        let live_repo = dir.join("live");
        let snapshot = dir.join("snapshot");
        let shared_target = dir.join("shared-target");
        create(&live_repo)?;
        create(&snapshot)?;
        create(&shared_target)?;
        fs::write(live_repo.join("lib.rs"), "v1-frozen")?;
        fs::copy(live_repo.join("lib.rs"), snapshot.join("lib.rs"))?;
        std::os::unix::fs::symlink(&shared_target, snapshot.join("target"))?;
        // Mutate live repo AFTER frozen snapshot is taken.
        fs::write(live_repo.join("lib.rs"), "v2-mutated-live")?;

        let slot = PrivateSlot::clone_from_snapshot(&snapshot)?;
        assert_eq!(slot.root().parent(), Some(env::temp_dir().canonicalize()?.as_path()));
        let cloned = fs::read_to_string(slot.root().join("lib.rs"))?;
        let has_target = slot.root().join("target").exists();
        slot.clean()?;
        fs::remove_dir_all(&dir)?;
        assert_eq!(cloned, "v1-frozen");
        assert!(!has_target);
        Ok(())
    }
}
