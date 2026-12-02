use super::{
    InstalledFile, Outcome, Phase, Publication, RECEIPT_PENDING, RECEIPT_PREFIX, Receipt, Scratch,
    ScratchKind, Trust, file_matches, plan::valid_journal_slot, scratch::StagedFile,
};
use crate::domain::hardening::valid_path;
use broxy_ops::domain::compare::sha256_hex;
use broxy_vault::SessionId;
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub(super) struct Journal {
    pub(super) path: PathBuf,
    pub(super) lock: File,
}
impl Journal {
    pub(super) fn bound_path(&self) -> Outcome<PathBuf> {
        super::apply::bound_entry_path(&self.path, &self.lock)
    }
    pub(super) fn bound_dir(&self) -> Outcome<PathBuf> {
        super::apply::bound_dir_path(&self.path, &self.lock)
    }
}

pub(super) enum Target {
    Live,
    Staged(PathBuf),
}
impl Target {
    pub(super) fn new(root: Option<&Path>) -> Outcome<Self> {
        match root {
            Some(dir) => {
                let path = fs::canonicalize(dir)?;
                if path == Path::new("/") || !path.is_dir() {
                    return Err("staging requires a separate directory".into());
                }
                if crate::shell::effective_uid()? == 0 {
                    for ancestor in path.ancestors() {
                        let m = fs::metadata(ancestor)?;
                        if m.uid() != 0
                            || (m.mode() & 0o022 != 0
                                && (ancestor == path || m.mode() & 0o1000 == 0))
                        {
                            return Err(
                                "privileged staging requires a root-controlled directory".into()
                            );
                        }
                    }
                }
                Ok(Self::Staged(path))
            }
            None => Ok(Self::Live),
        }
    }
    pub(super) fn root(&self) -> &Path {
        match self {
            Self::Live => Path::new("/"),
            Self::Staged(path) => path,
        }
    }
    pub(super) fn live(&self) -> bool {
        matches!(self, Self::Live)
    }
    pub(super) fn services(&self) -> bool {
        cfg!(target_os = "linux") && self.live()
    }
    pub(super) fn path(&self, path: &Path) -> Outcome<PathBuf> {
        valid_path(path)?;
        let mut full = self.root().to_owned();
        for part in path.strip_prefix("/")?.components() {
            full.push(part);
            match fs::symlink_metadata(&full) {
                Ok(meta) if meta.is_symlink() => {
                    return Err(format!("symlink installation path: {}", full.display()).into());
                }
                Ok(_) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(full)
    }
    pub(super) fn entry_path(&self, path: &Path) -> Outcome<PathBuf> {
        valid_path(path)?;
        Ok(self
            .path(path.parent().ok_or("missing parent")?)?
            .join(path.file_name().ok_or("missing file name")?))
    }

    pub(super) fn trust(&self) -> Outcome<Trust> {
        let staged = self.root().join("etc/os-release");
        let path = if !self.live() && staged.try_exists()? {
            self.path(Path::new("/etc/os-release"))?
        } else {
            "/etc/os-release".into()
        };
        let release = fs::read_to_string(path)?;
        let ids = release
            .lines()
            .filter_map(|l| l.strip_prefix("ID=").or_else(|| l.strip_prefix("ID_LIKE=")))
            .map(|v| v.trim_matches('"'))
            .collect::<Vec<_>>();
        let trust = Trust::detect(&ids.join(" "))?;
        let redhat_tool = ["usr/bin/update-ca-trust", "usr/sbin/update-ca-trust"]
            .iter()
            .any(|p| self.root().join(p).is_file());
        Ok(if trust == Trust::Suse && redhat_tool {
            Trust::RedHat
        } else {
            trust
        })
    }
    pub(super) fn cleanup_pending_receipt(
        &self,
        directory: &Path,
        owned_slot: Option<&str>,
    ) -> Outcome {
        let uid = crate::shell::effective_uid()?;
        if let Some(slot) = owned_slot.filter(|s| valid_journal_slot(s)) {
            self.remove_pending_file(&directory.join(slot), uid, PendingMatch::OwnedSlot)?;
        }
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name == RECEIPT_PENDING {
                self.remove_pending_file(&entry.path(), uid, PendingMatch::LegacyFull)?;
            } else if valid_journal_slot(&name) && owned_slot != Some(name.as_str()) {
                self.remove_pending_file(&entry.path(), uid, PendingMatch::RandomSlot)?;
            }
        }
        Ok(())
    }

    fn remove_pending_file(&self, pending: &Path, uid: u32, mode: PendingMatch) -> Outcome {
        let meta = match fs::symlink_metadata(pending) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if meta.is_symlink() || !meta.is_file() || meta.uid() != uid {
            return Ok(());
        }
        if mode != PendingMatch::OwnedSlot {
            let file_mode = meta.mode() & 0o7777;
            if mode == PendingMatch::RandomSlot {
                if file_mode & !0o600 != 0 {
                    return Ok(());
                }
                if file_mode != 0o600 {
                    if meta.len() != 0 {
                        return Ok(());
                    }
                    // Empty owner-only subset of 0600 (e.g. 0400/0200/0000 under strict umask before fchmod).
                    let current = fs::symlink_metadata(pending)?;
                    if current.dev() == meta.dev() && current.ino() == meta.ino() {
                        fs::remove_file(pending)?;
                        self.sync_parent(pending)?;
                    }
                    return Ok(());
                }
            }
            let mut file = match File::open(pending) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            let mut prefix = [0u8; 32];
            let read_len = file.read(&mut prefix)?;
            let head = prefix.get(..read_len).unwrap_or(&[]);
            let matches = match mode {
                PendingMatch::LegacyFull => head.starts_with(RECEIPT_PREFIX),
                PendingMatch::RandomSlot => {
                    head.starts_with(RECEIPT_PREFIX) || RECEIPT_PREFIX.starts_with(head)
                }
                PendingMatch::OwnedSlot => true,
            };
            if !matches {
                return Ok(());
            }
        }
        let current = fs::symlink_metadata(pending)?;
        if current.dev() == meta.dev() && current.ino() == meta.ino() {
            fs::remove_file(pending)?;
            self.sync_parent(pending)?;
        }
        Ok(())
    }

    pub(super) fn save(&self, journal: &Journal, r: &mut Receipt) -> Outcome {
        let bound = journal.bound_path()?;
        let parent = bound.parent().ok_or("missing parent")?;
        let slot = match &r.journal_slot {
            Some(existing) if valid_journal_slot(existing) => existing.clone(),
            Some(_) => return Err("invalid pending receipt slot".into()),
            None => {
                let minted = format!(".broxy-install-receipt.{}.pending", SessionId::mint()?.as_str());
                r.journal_slot = Some(minted.clone());
                minted
            }
        };
        self.cleanup_pending_receipt(parent, Some(&slot))?;
        let bytes = serde_json::to_vec(r)?;
        let staged = StagedFile::create(&parent.join(slot), 0o600)?;
        let identity = InstalledFile::observed(&staged.file.metadata()?, &bytes);
        self.commit(staged, &bound, &bytes, 0o600, r.journal.as_ref())?;
        r.journal = Some(identity);
        Ok(())
    }

    pub(super) fn commit(
        &self,
        mut staged: StagedFile,
        dest: &Path,
        bytes: &[u8],
        mode: u32,
        previous: Option<&InstalledFile>,
    ) -> Outcome {
        staged.file.write_all(bytes)?;
        staged
            .file
            .set_permissions(fs::Permissions::from_mode(mode))?;
        if self.live() {
            staged.file.sync_all()?;
        }
        if let Some(previous) = previous
            && !file_matches(&fs::symlink_metadata(dest)?, dest, previous)?
        {
            staged.remove_if_owned()?;
            return Err(format!("preserving modified file {}", dest.display()).into());
        }
        if !staged.still_owns_path()? {
            return Err(format!(
                "preserving replaced staging entry {}",
                staged.path.display()
            )
            .into());
        }
        if previous.is_some() {
            fs::rename(&staged.path, dest)?;
        } else if let Err(err) = fs::hard_link(&staged.path, dest) {
            if let Err(cleanup_err) = staged.remove_if_owned() {
                return Err(format!("{err}; staging cleanup failed: {cleanup_err}").into());
            }
            return Err(err.into());
        } else {
            staged.remove_if_owned()?;
        }
        self.sync_parent(dest)
    }

    pub(super) fn sync_parent(&self, path: &Path) -> Outcome {
        if self.live() {
            File::open(path.parent().ok_or("missing parent")?)?.sync_all()?;
        }
        Ok(())
    }

    /// Re-verifies device, inode, mode, UID, and digest immediately before unlink.
    /// Cooperating installers serialize via the config directory lock; POSIX has no
    /// atomic compare-and-unlink syscall against an uncooperative same-UID writer.
    pub(super) fn remove_verified(&self, dest: &Path, expected: &InstalledFile) -> Outcome {
        match fs::symlink_metadata(dest) {
            Ok(meta) if file_matches(&meta, dest, expected)? => {
                fs::remove_file(dest)?;
                self.sync_parent(dest)
            }
            Ok(_) => Err(format!("preserving modified file {}", dest.display()).into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub(super) fn publish(
        &self,
        journal: &Journal,
        r: &mut Receipt,
        file: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Outcome {
        let dest = self.path(file)?;
        let staged = self.prepare_publication(journal, r, file, bytes, mode)?;
        self.commit(staged, &dest, bytes, mode, None)?;
        r.pending = None;
        r.phase = Phase::Applied;
        self.save(journal, r)
    }

    pub(super) fn prepare_publication(
        &self,
        journal: &Journal,
        r: &mut Receipt,
        file: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Outcome<StagedFile> {
        let uid = crate::shell::effective_uid()?;
        let parent_logical = file.parent().ok_or("missing parent")?;
        let parent_real = self.path(parent_logical)?;
        let nonce = SessionId::mint()?;
        let stage_name = format!(".broxy-install-stage-{}", nonce.as_str());
        let stage_logical = parent_logical.join(&stage_name);
        let stage_real = parent_real.join(&stage_name);
        let planned = InstalledFile {
            digest: sha256_hex(bytes),
            mode,
            uid,
            device: None,
            inode: None,
        };
        r.files.insert(file.into(), planned);
        r.pending = Some(Publication {
            file: file.into(),
            scratch: Scratch::reserved(stage_logical.clone(), uid, ScratchKind::File),
        });
        r.phase = Phase::Pending;
        self.save(journal, r)?;
        let staged = StagedFile::create(&stage_real, 0o600)?;
        if let Some(entry) = r.files.get_mut(file) {
            entry.device = Some(staged.device);
            entry.inode = Some(staged.inode);
        }
        r.pending = Some(Publication {
            file: file.into(),
            scratch: Scratch::bound(
                stage_logical,
                staged.device,
                staged.inode,
                uid,
                ScratchKind::File,
            ),
        });
        self.save(journal, r)?;
        Ok(staged)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingMatch {
    OwnedSlot,
    RandomSlot,
    LegacyFull,
}
