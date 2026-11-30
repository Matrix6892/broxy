use super::{InstalledFile, Outcome, Phase, Publication, Receipt, Scratch, Trust};
use crate::domain::hardening::valid_path;
use broxy_ops::domain::compare::sha256_hex;
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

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
    pub(super) fn persist(&self, path: &Path, bytes: &[u8], mode: u32, replace: bool) -> Outcome {
        let parent = path.parent().ok_or("missing parent")?;
        let tmp = tempfile::NamedTempFile::new_in(parent)?;
        self.commit(tmp, path, bytes, mode, replace)
    }

    pub(super) fn commit(
        &self,
        mut tmp: tempfile::NamedTempFile,
        dest: &Path,
        bytes: &[u8],
        mode: u32,
        replace: bool,
    ) -> Outcome {
        tmp.write_all(bytes)?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        if self.live() {
            tmp.as_file().sync_all()?;
        }
        if replace {
            tmp.persist(dest)?;
        } else {
            tmp.persist_noclobber(dest)?;
        }
        self.sync_parent(dest)
    }

    pub(super) fn sync_parent(&self, path: &Path) -> Outcome {
        if self.live() {
            File::open(path.parent().ok_or("missing parent")?)?.sync_all()?;
        }
        Ok(())
    }

    pub(super) fn save(&self, path: &Path, r: &Receipt) -> Outcome {
        self.persist(path, &serde_json::to_vec(r)?, 0o600, true)
    }

    pub(super) fn publish(
        &self,
        journal: &Path,
        r: &mut Receipt,
        file: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Outcome {
        let dest = self.path(file)?;
        let tmp = self.prepare_publication(journal, r, file, bytes, mode)?;
        self.commit(tmp, &dest, bytes, mode, false)?;
        r.pending = None;
        r.phase = Phase::Applied;
        self.save(journal, r)
    }
    pub(super) fn prepare_publication(
        &self,
        journal: &Path,
        r: &mut Receipt,
        file: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Outcome<tempfile::NamedTempFile> {
        let dest = self.path(file)?;
        let tmp = tempfile::NamedTempFile::new_in(dest.parent().ok_or("missing parent")?)?;
        let scratch = Scratch::record(self, tmp.path())?;
        let planned = InstalledFile {
            digest: sha256_hex(bytes),
            mode,
            uid: tmp.as_file().metadata()?.uid(),
        };
        r.files.insert(file.into(), planned);
        r.pending = Some(Publication {
            file: file.into(),
            scratch,
        });
        r.phase = Phase::Pending;
        self.save(journal, r)?;
        Ok(tmp)
    }
}
