//! Apply a pure plan. Staged installs translate paths and never execute host actions.
use super::{Outcome, io::Terminal};
use crate::domain::{
    args::{Execution, InstallArgs, Level, Operation},
    hardening::{Contents, Layout, Trust},
};
use broxy_ops::domain::compare::sha256_hex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

mod apply;
mod dirs;
mod plan;
mod scratch;
mod system;
mod target;
mod verify;
use apply::{install, uninstall};
use dirs::{CreatedDir, create_config_dir, remove_created_dirs};
use plan::{config_dir, describe, layout, plan_directories, valid_journal_slot};
use scratch::{Scratch, ScratchKind};
use target::{Journal, Target};
#[cfg(test)]
use verify::verify;
use verify::{file_matches, validate_existing_install, verify_for_uninstall};

const KEY: &str = "root-key.pem";
const RECEIPT: &str = "install-receipt.json";
const RECEIPT_PENDING: &str = ".broxy-install-receipt.pending";
const RECEIPT_PREFIX: &[u8] = b"{\"broxy_receipt\":1,\"files\":";
pub(super) const BUNDLES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inode: Option<u64>,
}
const fn default_receipt_magic() -> u8 {
    1
}
#[derive(Clone, Serialize, Deserialize)]
struct Receipt {
    #[serde(skip)]
    journal: Option<InstalledFile>,
    #[serde(default = "default_receipt_magic")]
    broxy_receipt: u8,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    journal_slot: Option<String>,
    #[serde(flatten, with = "progress")]
    phase: Phase,
}
impl Default for Receipt {
    fn default() -> Self {
        Self {
            journal: None,
            broxy_receipt: default_receipt_magic(),
            files: BTreeMap::new(),
            directories: BTreeSet::new(),
            ca: PathBuf::new(),
            account: false,
            account_marker: None,
            activation: Activation::default(),
            pending: None,
            ca_stage: None,
            journal_slot: None,
            phase: Phase::default(),
        }
    }
}
pub fn run(terminal: &mut dyn Terminal, spec: &InstallArgs) -> Outcome {
    let target = Target::new(spec.root.as_deref())?;
    if spec.execution == Execution::Preview {
        let plan = layout(spec, &target)?;
        describe(terminal, &plan, spec.operation);
        if !target.live() {
            terminal.out_line(format_args!(
                "Staging root {}. Host commands skipped.",
                target.root().display()
            ));
        }
        let file = target.path(&plan.config.join(RECEIPT))?;
        let receipt = read_receipt(&file)?;
        if spec.operation == Operation::Uninstall {
            if let Some(receipt) = receipt {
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
        let plan = layout(spec, &target)?;
        describe(terminal, &plan, spec.operation);
        terminal.out_line(format_args!(
            "Administrator action: sudo broxy {} --hardened",
            match spec.operation {
                Operation::Install => "install",
                Operation::Uninstall => "uninstall",
            }
        ));
        return Ok(());
    }
    if let Some(ca) = &spec.ca_dir {
        crate::domain::hardening::valid_path(ca)?;
    }
    let config = config_dir(spec, &target)?;
    let directory = target.path(&config)?;
    if spec.operation == Operation::Uninstall && !directory.try_exists()? {
        describe(terminal, &layout(spec, &target)?, spec.operation);
        return Ok(());
    }
    let created = create_config_dir(&target, &config, spec.level)?;
    run_locked(terminal, spec, &target, &directory, created)
}
fn run_locked(
    terminal: &mut dyn Terminal,
    spec: &InstallArgs,
    target: &Target,
    directory: &Path,
    created: Vec<CreatedDir>,
) -> Outcome {
    let lock = File::open(directory)?;
    lock.try_lock()?;
    let (fd_meta, cur_meta) = (lock.metadata()?, fs::symlink_metadata(directory)?);
    if fd_meta.dev() != cur_meta.dev() || fd_meta.ino() != cur_meta.ino() {
        return Err("config directory changed before lock".into());
    }
    let journal = Journal {
        path: directory.join(RECEIPT),
        lock,
    };
    let outcome = (|| -> Outcome {
        let plan = layout(spec, target)?;
        describe(terminal, &plan, spec.operation);
        let _verified_receipt_path = target.path(&plan.config.join(RECEIPT))?;
        let receipt = read_receipt(&journal.bound_path()?)?;
        match (spec.operation, receipt) {
            (Operation::Install, Some(r)) => {
                let _missing = plan_directories(target, &plan)?;
                if r.phase != Phase::Complete || r.pending.is_some() || r.ca_stage.is_some() {
                    verify_for_uninstall(target, &r)?;
                    return Err("interrupted install: uninstall recorded artifacts before retrying".into());
                }
                validate_existing_install(target, &plan, &journal.lock, &r)?;
                terminal.out_line(format_args!("Existing installation verified."));
                Ok(())
            }
            (Operation::Install, None) => {
                let mut missing = plan_directories(target, &plan)?;
                missing.extend(created.iter().map(|c| c.logical.clone()));
                install(terminal, target, &plan, &journal, missing)
            }
            (Operation::Uninstall, Some(r)) => uninstall(target, &plan, &journal, r),
            (Operation::Uninstall, None) => {
                target.cleanup_pending_receipt(&journal.bound_dir()?, None)?;
                terminal.out_line(format_args!("No managed installation."));
                Ok(())
            }
        }
    })();
    if let Err(err) = outcome {
        let absent = matches!(
            journal.bound_path().and_then(|p| Ok(p.try_exists()?)),
            Ok(false)
        );
        if absent && let Err(cleanup_err) = remove_created_dirs(target, created) {
            return Err(format!("{err}; directory cleanup failed: {cleanup_err}").into());
        }
        return Err(err);
    }
    Ok(())
}
fn read_receipt(path: &Path) -> Outcome<Option<Receipt>> {
    let mut handle = match File::open(path) {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = handle.metadata()?;
    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut handle, &mut data)?;
    let mut receipt: Receipt = serde_json::from_slice(&data)?;
    if receipt.broxy_receipt != default_receipt_magic() {
        return Err(format!("unsupported receipt version {}", receipt.broxy_receipt).into());
    }
    if receipt.journal_slot.as_deref().is_some_and(|s| !valid_journal_slot(s)) {
        return Err("invalid pending receipt slot".into());
    }
    receipt.journal = Some(InstalledFile::observed(&meta, &data));
    Ok(Some(receipt))
}

impl InstalledFile {
    fn observed(meta: &fs::Metadata, bytes: &[u8]) -> Self {
        Self {
            digest: sha256_hex(bytes),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            device: Some(meta.dev()),
            inode: Some(meta.ino()),
        }
    }
}

#[cfg(test)]
mod tests;
