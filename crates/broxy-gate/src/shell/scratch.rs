use super::process::{Result, git};
use std::{
    env, fs,
    io::{self, ErrorKind},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

pub struct Scratch {
    path: PathBuf,
    cache_lock: Option<fs::File>,
}
impl Scratch {
    pub fn new(repo: &Path) -> Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!("broxy-gate-scratch-{}-{nanos}", std::process::id());
        // Use the caller's reserved temporary space, never an unmanaged sibling.
        let path = create_scratch(&env::temp_dir(), &name, repo)?;
        let mut scratch = Self {
            path,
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
            std::os::unix::fs::symlink(target, scratch.path.join("target"))?;
            scratch.cache_lock = Some(lock);
        }
        Ok(scratch)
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
}
