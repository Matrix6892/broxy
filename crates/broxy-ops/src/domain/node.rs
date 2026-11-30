use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The directory entry saved in a transaction. A regular file refers to its verified store blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsNodeState {
    Absent,
    RegularFile {
        blob_name: String,
        sha256: String,
        mode: u32,
    },
    Symlink {
        target: PathBuf,
    },
}

/// Wire-compatible metadata. The two optional fields extend the original manifest
/// for links and non-UTF-8 paths. Use node_state and path for entry operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub tx_id: String,
    pub target_path: String,
    pub existed: bool,
    pub mode: u32,
    pub sha256: String,
    pub blob_name: String,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    symlink_target: Option<OsString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native_path: Option<OsString>,
}

/// The manifest's in-memory record. Only its wire representation carries the
/// legacy fields. All filesystem decisions consume the typed entry state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "SnapshotMeta", into = "SnapshotMeta")]
pub(crate) struct SnapshotRecord {
    pub tx_id: String,
    pub path: PathBuf,
    pub created_at_ms: u64,
    pub node: FsNodeState,
}

impl From<SnapshotRecord> for SnapshotMeta {
    fn from(record: SnapshotRecord) -> Self {
        let SnapshotRecord {
            tx_id,
            path,
            created_at_ms,
            node,
        } = record;
        let existed = !matches!(node, FsNodeState::Absent);
        let (mode, sha256, blob_name, symlink_target) = match node {
            FsNodeState::Absent => (0o644, String::new(), String::new(), None),
            FsNodeState::RegularFile {
                mode,
                sha256,
                blob_name,
            } => (mode, sha256, blob_name, None),
            FsNodeState::Symlink { target } => (
                0,
                String::new(),
                String::new(),
                Some(target.into_os_string()),
            ),
        };
        let target_path = path.display().to_string();
        let native_path = if path.to_str().is_none() {
            Some(path.into_os_string())
        } else {
            None
        };
        Self {
            tx_id,
            target_path,
            existed,
            mode,
            sha256,
            blob_name,
            created_at_ms,
            symlink_target,
            native_path,
        }
    }
}

impl TryFrom<SnapshotMeta> for SnapshotRecord {
    type Error = String;

    fn try_from(meta: SnapshotMeta) -> Result<Self, Self::Error> {
        let node = meta.node_state();
        let valid = match &node {
            FsNodeState::RegularFile { blob_name, .. } => {
                Path::new(blob_name).file_name() == Some(std::ffi::OsStr::new(blob_name))
            }
            FsNodeState::Absent => meta.blob_name.is_empty() && meta.sha256.is_empty(),
            FsNodeState::Symlink { target } => {
                meta.existed
                    && !target.as_os_str().is_empty()
                    && meta.blob_name.is_empty()
                    && meta.sha256.is_empty()
            }
        };
        if !valid || !meta.path().is_absolute() {
            return Err(format!("inconsistent snapshot entry {}", meta.tx_id));
        }
        Ok(Self {
            path: meta.path().into(),
            tx_id: meta.tx_id,
            created_at_ms: meta.created_at_ms,
            node,
        })
    }
}

impl SnapshotMeta {
    /// The exact target path, including non-UTF-8 Unix filenames.
    pub fn path(&self) -> &Path {
        self.native_path
            .as_deref()
            .map_or_else(|| Path::new(&self.target_path), Path::new)
    }

    pub fn node_state(&self) -> FsNodeState {
        if let Some(target) = &self.symlink_target {
            return FsNodeState::Symlink {
                target: target.into(),
            };
        }
        if self.existed {
            return FsNodeState::RegularFile {
                blob_name: self.blob_name.clone(),
                sha256: self.sha256.clone(),
                mode: self.mode & 0o7777,
            };
        }
        FsNodeState::Absent
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackResult {
    pub tx_id: String,
    pub target_path: PathBuf,
    pub restored_bytes: usize,
    pub restored_mode: u32,
    pub deleted_new_file: bool,
    pub node: FsNodeState,
}

impl RollbackResult {
    pub fn node_state(&self) -> &FsNodeState {
        &self.node
    }
}
