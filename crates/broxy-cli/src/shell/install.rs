//! Apply a pure plan. Staged installs translate paths and never execute host actions.
use super::{Outcome, io::Terminal};
use crate::domain::{
    args::{Execution, InstallArgs, Level, Operation},
    hardening::{Contents, Layout, Trust},
};
use broxy_ops::domain::compare::sha256_hex;
use broxy_proxy::CA_CERT_FILENAME;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

mod apply;
mod plan;
mod system;
mod target;
use apply::{install, uninstall};
use plan::{describe, layout};
use target::Target;

const KEY: &str = "root-key.pem";
const RECEIPT: &str = "install-receipt.json";
pub(super) const BUNDLES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

#[derive(Clone, Serialize, Deserialize)]
struct Scratch {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl Scratch {
    fn record(target: &Target, path: &Path) -> Outcome<Self> {
        let meta = fs::symlink_metadata(path)?;
        let logical = Path::new("/").join(path.strip_prefix(target.root())?);
        Ok(Self {
            path: logical,
            device: meta.dev(),
            inode: meta.ino(),
        })
    }
    fn owns(&self, meta: &fs::Metadata) -> bool {
        self.device == meta.dev() && self.inode == meta.ino()
    }
    fn cleanup(&self, target: &Target) -> Outcome {
        let path = target.path(&self.path)?;
        if !path.try_exists()? {
            return Ok(());
        }
        let meta = fs::symlink_metadata(&path)?;
        if !self.owns(&meta) {
            return Err(format!("preserving replaced staging entry {}", path.display()).into());
        }
        if meta.is_dir() {
            // The CA generator owns exactly these four names, including interrupted PEM writes.
            for name in [KEY, CA_CERT_FILENAME, "root.pending", "root-key.pending"] {
                let pem = path.join(name);
                match fs::remove_file(pem) {
                    Ok(()) => (),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.into()),
                }
            }
            fs::remove_dir(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
        target.sync_parent(&path)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Publication {
    file: PathBuf,
    scratch: Scratch,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    #[default]
    Pending,
    Applied,
    Removing,
    Complete,
}

// Keep the v0.1 complete bit on disk. Only Phase owns this state in memory.
mod progress {
    use super::Phase;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    #[derive(Serialize, Deserialize)]
    struct Wire {
        phase: Option<Phase>,
        complete: bool,
    }
    pub fn serialize<S: Serializer>(phase: &Phase, serializer: S) -> Result<S::Ok, S::Error> {
        Wire {
            phase: Some(*phase),
            complete: *phase == Phase::Complete,
        }
        .serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Phase, D::Error> {
        let wire = Wire::deserialize(d)?;
        let legacy = if wire.complete {
            Phase::Complete
        } else {
            Phase::Pending
        };
        Ok(wire.phase.unwrap_or(legacy))
    }
}
#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
enum Activation {
    #[default]
    Files,
    Proxy,
    Egress,
}
#[derive(Clone, Serialize, Deserialize)]
struct InstalledFile {
    digest: String,
    mode: u32,
    uid: u32,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Receipt {
    files: BTreeMap<PathBuf, InstalledFile>,
    directories: BTreeSet<PathBuf>,
    ca: PathBuf,
    account: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_marker: Option<String>,
    activation: Activation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Publication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ca_stage: Option<Scratch>,
    #[serde(flatten, with = "progress")]
    phase: Phase,
}
pub fn run(terminal: &mut dyn Terminal, spec: &InstallArgs) -> Outcome {
    let target = Target::new(spec.root.as_deref())?;
    let plan = layout(spec, &target)?;
    describe(terminal, &plan, spec.operation);
    if spec.execution == Execution::Preview {
        if !target.live() {
            terminal.out_line(format_args!(
                "Staging root {}. Host commands skipped.",
                target.root().display()
            ));
        }
        if spec.operation == Operation::Uninstall {
            let file = target.path(&plan.config.join(RECEIPT))?;
            if file.try_exists()? {
                let receipt: Receipt = serde_json::from_slice(&fs::read(file)?)?;
                for path in receipt.files.keys() {
                    terminal.out_line(format_args!("Remove if unmodified: {}", path.display()));
                }
            } else {
                terminal.out_line(format_args!("No receipt; no files to remove."));
            }
        }
        return Ok(());
    }
    if spec.level == Level::Hardened && target.live() && super::effective_uid()? != 0 {
        terminal.out_line(format_args!(
            "Administrator action: sudo broxy {} --hardened",
            match spec.operation {
                Operation::Install => "install",
                Operation::Uninstall => "uninstall",
            }
        ));
        return Ok(());
    }
    let directory = target.path(&plan.config)?;
    if spec.operation == Operation::Uninstall && !directory.try_exists()? {
        return Ok(());
    }
    let missing = plan_directories(&target, &plan)?;
    fs::create_dir_all(&directory)?;
    if spec.level == Level::Hardened && missing.contains(&plan.config) {
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755))?;
    }
    let lock = File::open(&directory)?;
    lock.try_lock()?;
    let receipt_path = target.path(&plan.config.join(RECEIPT))?;
    let receipt = match fs::read(&receipt_path) {
        Ok(data) => Some(serde_json::from_slice::<Receipt>(&data)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    match (spec.operation, receipt) {
        (Operation::Install, Some(r)) => {
            verify(&target, &r)?;
            if r.phase != Phase::Complete {
                return Err(
                    "interrupted install: uninstall recorded artifacts before retrying".into(),
                );
            }
            terminal.out_line(format_args!("Existing installation verified."));
            Ok(())
        }
        (Operation::Install, None) => install(terminal, &target, &plan, &receipt_path, missing),
        (Operation::Uninstall, Some(r)) => uninstall(&target, &plan, &receipt_path, r),
        (Operation::Uninstall, None) => {
            terminal.out_line(format_args!("No managed installation."));
            Ok(())
        }
    }
}
fn plan_directories(target: &Target, plan: &Layout) -> Outcome<BTreeSet<PathBuf>> {
    let mut missing = BTreeSet::new();
    for path in plan
        .files
        .iter()
        .map(|f| f.path.as_path())
        .chain([plan.ca.as_path()])
    {
        let parent = path.parent().ok_or("missing parent")?;
        for dir in parent.ancestors() {
            let dest = target.path(dir)?;
            match fs::metadata(&dest) {
                Ok(meta)
                    if !meta.is_dir()
                        || (plan.level == Level::Hardened
                            && target.live()
                            && (meta.uid() != 0 || meta.mode() & 0o022 != 0)) =>
                {
                    return Err(format!("untrusted directory {}", dest.display()).into());
                }
                Ok(_) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing.insert(dir.into());
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(missing)
}
fn verify(target: &Target, r: &Receipt) -> Outcome {
    for (path, file) in &r.files {
        let dest = target.path(path)?;
        if dest.try_exists()? {
            let meta = fs::symlink_metadata(&dest)?;
            if !meta.is_file()
                || meta.mode() & 0o7777 != file.mode
                || r.pending
                    .as_ref()
                    .is_some_and(|p| p.file == *path && !p.scratch.owns(&meta))
                || meta.uid() != file.uid
                || sha256_hex(&broxy_vault::Zeroizing::new(fs::read(&dest)?)) != file.digest
            {
                return Err(format!("preserving modified file {}", dest.display()).into());
            }
        } else if r.phase == Phase::Complete {
            return Err(format!("managed file missing: {}", dest.display()).into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
