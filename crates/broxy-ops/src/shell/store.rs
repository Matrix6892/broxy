//! Workspace-scoped transaction storage. Implicit stores claim private directories before returning a path.
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::OpsError;
use crate::domain::compare::sha256_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreSource {
    Explicit,
    PrivateState,
    PrivateTemp,
    LegacyWorktree,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxStoreLocation {
    pub path: PathBuf,
    pub source: StoreSource,
}

impl TxStoreLocation {
    /// Open this location with the usual manifest locking and atomic writes.
    pub fn store(&self) -> crate::TxStore {
        crate::TxStore::new(self.path.clone())
    }
}

pub struct TxStoreResolver;

impl TxStoreResolver {
    pub fn resolve(cwd: &Path, explicit: Option<&Path>) -> Result<TxStoreLocation, OpsError> {
        let state = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
        let home = std::env::var_os("HOME").map(PathBuf::from);
        Self::resolve_with(
            cwd,
            explicit,
            state.as_deref(),
            home.as_deref(),
            &std::env::temp_dir(),
        )
    }

    /// Environment-injected resolver. Relative XDG/HOME values cannot identify a private base.
    pub fn resolve_with(
        cwd: &Path,
        explicit: Option<&Path>,
        state: Option<&Path>,
        home: Option<&Path>,
        temp: &Path,
    ) -> Result<TxStoreLocation, OpsError> {
        let cwd = cwd.canonicalize().map_err(|err| io_error(cwd, err))?;
        if let Some(path) = explicit {
            return Ok(TxStoreLocation {
                path: cwd.join(path),
                source: StoreSource::Explicit,
            });
        }
        let hash = sha256_hex(cwd.as_os_str().as_bytes());
        let scope = hash
            .get(..32)
            .ok_or_else(|| io_error(&cwd, "incomplete workspace hash"))?;
        let boundary = cwd
            .ancestors()
            .find(|dir| dir.join(".git").exists())
            .unwrap_or(&cwd);
        let home_state = home.map(|path| path.join(".local/state"));
        for base in [state, home_state.as_deref()]
            .into_iter()
            .flatten()
            .filter(|p| p.is_absolute())
        {
            let base = resolve_existing_prefix(base)?;
            let app = base.join("broxy");
            let tx = app.join("tx");
            let path = tx.join(scope);
            if !path.starts_with(boundary) {
                let uid = effective_uid()?;
                create_store(&base)?;
                check_parent(&base, uid)?;
                for dir in [&app, &tx, &path] {
                    claim_private(dir, uid)?;
                }
                return Ok(TxStoreLocation {
                    path,
                    source: StoreSource::PrivateState,
                });
            }
        }
        let base = temp.canonicalize().map_err(|err| io_error(temp, err))?;
        let uid = effective_uid()?;
        let path = base.join(format!("broxy-tx-{uid}-{scope}"));
        if path.starts_with(boundary) {
            return Err(io_error(&path, "temporary store is inside workspace"));
        }
        check_parent(&base, uid)?;
        claim_private(&path, uid)?;
        Ok(TxStoreLocation {
            path,
            source: StoreSource::PrivateTemp,
        })
    }

    /// Detect an existing legacy directory without creating a directory or lock file.
    pub fn legacy(cwd: &Path) -> Result<Option<TxStoreLocation>, OpsError> {
        let path = cwd.join(".broxy/tx");
        match fs::metadata(&path) {
            Ok(meta) => Ok(meta.is_dir().then_some(TxStoreLocation {
                path,
                source: StoreSource::LegacyWorktree,
            })),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(io_error(&path, err)),
        }
    }
}

fn check_parent(path: &Path, uid: u32) -> Result<(), OpsError> {
    // Sticky shared roots (e.g. /tmp) protect a newly claimed, owner-only child.
    let meta = fs::metadata(path).map_err(|err| io_error(path, err))?;
    if ![0, uid].contains(&meta.uid()) || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0) {
        return Err(io_error(path, "untrusted transaction store parent"));
    }
    Ok(())
}

fn claim_private(path: &Path, uid: u32) -> Result<(), OpsError> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => (),
        Err(err) => return Err(io_error(path, err)),
    }
    let meta = fs::symlink_metadata(path).map_err(|err| io_error(path, err))?;
    if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o777 != 0o700 {
        return Err(io_error(
            path,
            "expected caller-owned private directory (0700)",
        ));
    }
    Ok(())
}

fn resolve_existing_prefix(path: &Path) -> Result<PathBuf, OpsError> {
    match path.canonicalize() {
        Ok(canonical) => Ok(canonical),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(io_error(path, err));
            };
            Ok(resolve_existing_prefix(parent)?.join(name))
        }
        Err(err) => Err(io_error(path, err)),
    }
}

pub(super) fn resolve_parent_without_leaf(parent: &Path) -> Result<PathBuf, OpsError> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    enum Step {
        Root,
        Prefix(OsString),
        Parent,
        Normal(OsString),
    }
    let push_path = |queue: &mut VecDeque<Step>, path: &Path, front: bool| {
        let steps = path.components().filter_map(|c| match c {
            std::path::Component::RootDir => Some(Step::Root),
            std::path::Component::Prefix(p) => Some(Step::Prefix(p.as_os_str().to_owned())),
            std::path::Component::CurDir => None,
            std::path::Component::ParentDir => Some(Step::Parent),
            std::path::Component::Normal(part) => Some(Step::Normal(part.to_owned())),
        });
        if front {
            for step in steps.collect::<Vec<_>>().into_iter().rev() {
                queue.push_front(step);
            }
        } else {
            queue.extend(steps);
        }
    };
    let mut queue = VecDeque::new();
    push_path(&mut queue, parent, false);
    let mut resolved = PathBuf::new();
    let mut hops = 0u8;
    while let Some(step) = queue.pop_front() {
        match step {
            Step::Root => resolved = PathBuf::from("/"),
            Step::Prefix(prefix) => resolved.push(prefix),
            Step::Parent => {
                resolved.pop();
            }
            Step::Normal(part) => {
                resolved.push(&part);
                match fs::symlink_metadata(&resolved) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > 40 {
                            return Err(io_error(&resolved, "too many levels of symbolic links"));
                        }
                        let link = fs::read_link(&resolved).map_err(|e| io_error(&resolved, e))?;
                        resolved.pop();
                        push_path(&mut queue, &link, true);
                    }
                    Ok(meta) if !meta.is_dir() => {
                        return Err(io_error(&resolved, "not a directory"));
                    }
                    Ok(_) => (),
                    Err(e) if e.kind() == ErrorKind::NotFound => (),
                    Err(e) => return Err(io_error(&resolved, e)),
                }
            }
        }
    }
    Ok(resolved)
}

pub(super) fn create_store(path: &Path) -> Result<(), OpsError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|err| io_error(path, err))
}

fn io_error(path: &Path, err: impl std::fmt::Display) -> OpsError {
    OpsError::Io {
        path: path.display().to_string(),
        message: err.to_string(),
    }
}

// POSIX id reports the effective UID. A fixed path avoids trusting PATH or UID environment variables.
fn effective_uid() -> Result<u32, OpsError> {
    let id = Path::new("/usr/bin/id");
    let result = std::process::Command::new(id)
        .arg("-u")
        .output()
        .map_err(|err| io_error(id, err))?;
    if !result.status.success() {
        return Err(io_error(id, result.status));
    }
    String::from_utf8_lossy(&result.stdout)
        .trim()
        .parse()
        .map_err(|err| io_error(id, err))
}
