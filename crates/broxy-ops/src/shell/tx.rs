//! Transactions capture and atomically restore a directory entry under a manifest lock.
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::entry::{self, Entry, io_error};
use super::stream::{copy_sha256, read_bounded_at};
use crate::domain::node::SnapshotRecord;
pub use crate::domain::node::{RollbackResult, SnapshotMeta};
use crate::{FsNodeState, OpsError};
use broxy_vault::domain::salt::encode_lower_hex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
struct TxManifest {
    snapshots: Vec<SnapshotRecord>,
}

// Bound both the input accepted from disk and the history a writer may publish.
const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;

/// Transaction store with an 8 MiB serialized manifest budget per history.
#[derive(Debug, Clone)]
pub struct TxStore {
    root_dir: PathBuf,
}

impl TxStore {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    /// Capture the final path component itself. Neither capture nor restoration
    /// resolves a symlink stored in that entry.
    pub fn snapshot(&self, target_path: &Path) -> Result<SnapshotMeta, OpsError> {
        super::store::create_store(&self.root_dir)?;
        let _lock = self.acquire_manifest_lock()?;
        let target = std::path::absolute(target_path).map_err(|e| io_error(target_path, e))?;
        let resolved = self.ensure_outside_store(&target)?;
        let now = current_epoch_ms();
        let mut manifest = self.load_manifest()?;
        let tx_id = format!(
            "tx_{now}_{}_{}",
            manifest.snapshots.len() + 1,
            random_hex_nonce()?
        );
        let node = self.capture(&resolved, &tx_id)?;
        let record = SnapshotRecord {
            tx_id,
            path: target,
            created_at_ms: now,
            node,
        };
        manifest.snapshots.push(record.clone());
        if let Err(err) = self.save_manifest(&manifest) {
            if let FsNodeState::RegularFile { blob_name, .. } = &record.node {
                let _removed = fs::remove_file(self.root_dir.join(blob_name));
            }
            return Err(err);
        }
        Ok(record.into())
    }

    fn ensure_outside_store(&self, target: &Path) -> Result<PathBuf, OpsError> {
        let root = std::path::absolute(&self.root_dir).map_err(|e| io_error(&self.root_dir, e))?;
        let canonical = root.canonicalize().map_err(|e| io_error(&root, e))?;
        let conflict = || io_error(target, "transaction target is inside its store");
        let abs = std::path::absolute(target).map_err(|e| io_error(target, e))?;
        let Some(name) = abs.file_name() else {
            let resolved = super::store::resolve_parent_without_leaf(&abs)?;
            return if resolved.starts_with(&canonical) {
                Err(conflict())
            } else {
                Ok(resolved)
            };
        };
        let parent = abs.parent().unwrap_or_else(|| Path::new("/"));
        let resolved_parent = super::store::resolve_parent_without_leaf(parent)?;
        let resolved_entry = resolved_parent.join(name);
        if resolved_parent.starts_with(&canonical)
            || resolved_entry == canonical
            || resolved_entry.starts_with(&canonical)
        {
            return Err(conflict());
        }
        Ok(resolved_entry)
    }

    fn capture(&self, path: &Path, tx_id: &str) -> Result<FsNodeState, OpsError> {
        match entry::inspect(path)? {
            Entry::Absent => Ok(FsNodeState::Absent),
            Entry::Link => {
                let target = fs::read_link(path).map_err(|e| io_error(path, e))?;
                Ok(FsNodeState::Symlink { target })
            }
            Entry::Regular(metadata) => {
                let (source, mode) = entry::open_regular(path, &metadata)?;
                let blob_name = format!("{tx_id}.blob");
                let blob = self.root_dir.join(&blob_name);
                let digest = entry::write_atomic(&blob, 0o600, |staged| {
                    copy_sha256(source, staged)
                        .map_err(|e| io_error(&blob, format!("copy from {}: {e}", path.display())))
                })?;
                Ok(FsNodeState::RegularFile {
                    blob_name,
                    sha256: encode_lower_hex(&digest),
                    mode,
                })
            }
        }
    }

    pub fn list(&self) -> Result<Vec<SnapshotMeta>, OpsError> {
        let (_lock, manifest) = self.locked_history()?;
        Ok(manifest
            .snapshots
            .into_iter()
            .map(SnapshotMeta::from)
            .collect())
    }

    pub fn rollback_latest(&self) -> Result<RollbackResult, OpsError> {
        let (_lock, mut manifest) = self.locked_history()?;
        let latest = manifest
            .snapshots
            .pop()
            .ok_or_else(|| OpsError::SnapshotNotFound("latest".into()))?;
        self.restore_record(latest)
    }

    pub fn rollback_id(&self, tx_id: &str) -> Result<RollbackResult, OpsError> {
        let (_lock, manifest) = self.locked_history()?;
        let record = manifest
            .snapshots
            .into_iter()
            .find(|s| s.tx_id == tx_id)
            .ok_or_else(|| OpsError::SnapshotNotFound(tx_id.to_owned()))?;
        self.restore_record(record)
    }

    fn restore_record(&self, record: SnapshotRecord) -> Result<RollbackResult, OpsError> {
        let resolved = self.ensure_outside_store(&record.path)?;
        let current = entry::inspect(&resolved)?;
        let node = record.node;
        let (restored_bytes, restored_mode, deleted_new_file) = match &node {
            FsNodeState::Absent => (0, 0, entry::remove(&resolved, current)?),
            FsNodeState::Symlink { target } => {
                let publish_path = self.prepare_restore_parent(&resolved)?;
                entry::link_atomic(&publish_path, target)?;
                (0, 0, false)
            }
            FsNodeState::RegularFile {
                blob_name,
                sha256,
                mode,
            } => {
                let publish_path = self.prepare_restore_parent(&resolved)?;
                let count =
                    self.restore_blob(&publish_path, &record.tx_id, blob_name, sha256, *mode)?;
                (count, *mode, false)
            }
        };
        Ok(RollbackResult {
            tx_id: record.tx_id,
            target_path: record.path,
            node,
            restored_bytes,
            restored_mode,
            deleted_new_file,
        })
    }

    fn prepare_restore_parent(&self, target: &Path) -> Result<PathBuf, OpsError> {
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| io_error(parent, e))?;
        }
        self.ensure_outside_store(target)
    }

    fn restore_blob(
        &self,
        target: &Path,
        tx_id: &str,
        name: &str,
        expected: &str,
        mode: u32,
    ) -> Result<usize, OpsError> {
        let blob = self.root_dir.join(name);
        let Entry::Regular(m) = entry::inspect(&blob)? else {
            return Err(io_error(&blob, "expected regular snapshot blob"));
        };
        let (source, _) = entry::open_regular(&blob, &m)?;
        entry::write_atomic(target, mode, |staged| {
            let digest = copy_sha256(source, &mut *staged)
                .map_err(|e| io_error(target, format!("copy from {}: {e}", blob.display())))?;
            let actual = encode_lower_hex(&digest);
            if actual != expected {
                return Err(OpsError::CorruptSnapshot {
                    tx_id: tx_id.to_owned(),
                    expected_sha256: expected.to_owned(),
                    actual_sha256: actual,
                });
            }
            let len = staged.metadata().map_err(|e| io_error(target, e))?.len();
            usize::try_from(len).map_err(|e| io_error(target, e))
        })
    }

    fn acquire_manifest_lock(&self) -> Result<File, OpsError> {
        let path = self.root_dir.join("manifest.lock");
        let file = entry::guarded_open(
            &path,
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600),
        )?;
        file.lock().map_err(|e| io_error(&path, e))?;
        Ok(file)
    }

    fn locked_history(&self) -> Result<(Option<File>, TxManifest), OpsError> {
        match fs::symlink_metadata(&self.root_dir) {
            Ok(_) => {
                let lock = self.acquire_manifest_lock()?;
                Ok((Some(lock), self.load_manifest()?))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok((None, TxManifest::default())),
            Err(e) => Err(io_error(&self.root_dir, e)),
        }
    }

    fn load_manifest(&self) -> Result<TxManifest, OpsError> {
        let path = self.root_dir.join("manifest.json");
        match entry::inspect(&path)? {
            Entry::Absent => Ok(TxManifest::default()),
            Entry::Link => Err(io_error(&path, "expected regular manifest")),
            Entry::Regular(m) => {
                check_manifest_size(&path, m.len())?;
                let (file, _) = entry::open_regular(&path, &m)?;
                let bytes = read_bounded_at(&path, file, MAX_MANIFEST_BYTES)?;
                serde_json::from_slice(&bytes).map_err(|e| OpsError::CorruptManifest(e.to_string()))
            }
        }
    }

    fn save_manifest(&self, manifest: &TxManifest) -> Result<(), OpsError> {
        let path = self.root_dir.join("manifest.json");
        entry::write_atomic(&path, 0o600, |file| {
            let mut writer = BufWriter::new(file);
            serde_json::to_writer_pretty(&mut writer, manifest).map_err(|e| {
                if e.is_io() {
                    io_error(&path, e)
                } else {
                    OpsError::CorruptManifest(e.to_string())
                }
            })?;
            writer.flush().map_err(|e| io_error(&path, e))?;
            let len = writer
                .get_ref()
                .metadata()
                .map_err(|e| io_error(&path, e))?
                .len();
            check_manifest_size(&path, len)
        })
    }
}

fn check_manifest_size(path: &Path, len: u64) -> Result<(), OpsError> {
    if usize::try_from(len).is_ok_and(|size| size <= MAX_MANIFEST_BYTES) {
        Ok(())
    } else {
        Err(io_error(
            path,
            format!("manifest exceeds {MAX_MANIFEST_BYTES}-byte limit"),
        ))
    }
}

pub(super) fn random_hex_nonce() -> Result<String, OpsError> {
    let mut raw = [0u8; 12];
    getrandom::fill(&mut raw).map_err(|err| io_error(Path::new("getrandom"), err))?;
    Ok(encode_lower_hex(&raw))
}

fn current_epoch_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}
