//! Validate all requested entries before opening a transaction store.
use crate::domain::args::Store;
use broxy_ops::{FsNodeState, TxStoreLocation, TxStoreResolver};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub fn location(choice: &Store) -> Result<TxStoreLocation, String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let resolved = match choice {
        Store::Default => TxStoreResolver::resolve(&cwd, None),
        Store::Explicit(dir) => TxStoreResolver::resolve(&cwd, Some(dir)),
        Store::Legacy => {
            return TxStoreResolver::legacy(&cwd)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "no existing .broxy/tx legacy store".into());
        }
    };
    resolved.map_err(|e| e.to_string())
}

pub fn validate(paths: &[PathBuf]) -> Result<(), String> {
    for path in paths {
        if path.as_os_str().is_empty() {
            return Err("empty snapshot path".into());
        }
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() || meta.is_symlink() => (),
            Ok(_) => return Err(format!("unsupported snapshot entry {}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Ok(())
}

fn describe(node: &FsNodeState) -> String {
    match node {
        FsNodeState::Absent => "node=absent".into(),
        FsNodeState::RegularFile { mode, sha256, .. } => {
            format!("node=regular mode={mode:04o} sha256={sha256}")
        }
        FsNodeState::Symlink { target } => format!("node=symlink target={target:?}"),
    }
}

pub fn snapshot(loc: &TxStoreLocation, path: &Path) -> Result<String, String> {
    let meta = loc.store().snapshot(path).map_err(|e| e.to_string())?;
    Ok(format!(
        "SNAPSHOT tx_id={} path={} {} tx_dir={}",
        meta.tx_id,
        meta.path().display(),
        describe(&meta.node_state()),
        loc.path.display()
    ))
}

pub fn rollback(choice: &Store, id: Option<&str>) -> Result<String, String> {
    let loc = location(choice)?;
    let store = loc.store();
    let res = match id {
        Some(id) => store.rollback_id(id),
        None => store.rollback_latest(),
    }
    .map_err(|e| format!("tx_dir={}: {e}", loc.path.display()))?;
    Ok(format!(
        "ROLLBACK tx_id={} path={} {} tx_dir={}",
        res.tx_id,
        res.target_path.display(),
        describe(res.node_state()),
        loc.path.display()
    ))
}
