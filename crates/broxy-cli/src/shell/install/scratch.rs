use super::{KEY, Outcome, Target};
use broxy_proxy::CA_CERT_FILENAME;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub(super) struct StagedFile {
    pub(super) file: File,
    pub(super) path: PathBuf,
    pub(super) device: u64,
    pub(super) inode: u64,
}

impl StagedFile {
    pub(super) fn create(path: &Path, mode: u32) -> Outcome<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        let meta = file.metadata()?;
        Ok(Self {
            file,
            path: path.to_owned(),
            device: meta.dev(),
            inode: meta.ino(),
        })
    }

    pub(super) fn still_owns_path(&self) -> Outcome<bool> {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                Ok(!meta.is_symlink() && meta.dev() == self.device && meta.ino() == self.inode)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub(super) fn remove_if_owned(&self) -> Outcome {
        if self.still_owns_path()? {
            match fs::remove_file(&self.path) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn write_partial(&mut self, bytes: &[u8]) -> Outcome {
        use std::io::Write;
        self.file.write_all(bytes)?;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum ScratchKind {
    File,
    CaDir,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Scratch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<ScratchKind>,
    pub(super) path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inode: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uid: Option<u32>,
}

impl Scratch {
    pub(super) fn reserved(logical: PathBuf, uid: u32, kind: ScratchKind) -> Self {
        Self {
            path: logical,
            kind: Some(kind),
            device: None,
            inode: None,
            uid: Some(uid),
        }
    }

    pub(super) fn bound(
        logical: PathBuf,
        device: u64,
        inode: u64,
        uid: u32,
        kind: ScratchKind,
    ) -> Self {
        Self {
            path: logical,
            kind: Some(kind),
            device: Some(device),
            inode: Some(inode),
            uid: Some(uid),
        }
    }

    pub(super) fn record(target: &Target, path: &Path) -> Outcome<Self> {
        let meta = fs::symlink_metadata(path)?;
        let logical = Path::new("/").join(path.strip_prefix(target.root())?);
        Ok(Self::bound(
            logical,
            meta.dev(),
            meta.ino(),
            meta.uid(),
            ScratchKind::CaDir,
        ))
    }

    pub(super) fn owns(&self, meta: &fs::Metadata) -> bool {
        self.device == Some(meta.dev()) && self.inode == Some(meta.ino())
    }

    pub(super) fn cleanup(&self, target: &Target, role: ScratchKind) -> Outcome {
        let Some(parent_logical) = self.path.parent() else {
            return Ok(());
        };
        let Some(name) = self.path.file_name() else {
            return Ok(());
        };
        let path = target.path(parent_logical)?.join(name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        // Older receipts encode the reservation kind through its receipt field.
        if self.kind.is_some_and(|kind| kind != role)
            || self.uid.is_some_and(|uid| uid != meta.uid())
        {
            return Ok(());
        }
        let bound = self.owns(&meta);
        let reserved = self.device.is_none() && self.inode.is_none() && self.uid.is_some();
        match role {
            ScratchKind::File if meta.is_file() && (bound || (reserved && meta.len() == 0)) => {
                fs::remove_file(&path)?;
                target.sync_parent(&path)
            }
            ScratchKind::CaDir if meta.is_dir() && bound => {
                remove_ca_stage_if_owned(target, &path, meta.uid())
            }
            ScratchKind::CaDir if meta.is_dir() && reserved => match fs::remove_dir(&path) {
                Ok(()) => target.sync_parent(&path),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::DirectoryNotEmpty | std::io::ErrorKind::AlreadyExists
                    ) =>
                {
                    Ok(())
                }
                Err(e) => Err(e.into()),
            },
            ScratchKind::File | ScratchKind::CaDir => Ok(()),
        }
    }
}

fn remove_ca_stage_if_owned(target: &Target, path: &Path, uid: u32) -> Outcome {
    const NAMES: [&str; 4] = [KEY, CA_CERT_FILENAME, "root.pending", "root-key.pending"];
    let mut owned = Vec::new();
    for entry in path.read_dir()? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.is_file() || meta.uid() != uid || !NAMES.iter().any(|n| entry.file_name() == *n) {
            return Ok(());
        }
        owned.push(entry.path());
    }
    for entry in owned {
        fs::remove_file(entry)?;
    }
    fs::remove_dir(path)?;
    target.sync_parent(path)
}
