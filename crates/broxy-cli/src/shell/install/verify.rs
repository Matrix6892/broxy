use super::{
    Contents, InstalledFile, Layout, Outcome, Phase, Receipt, Target,
    plan::{check_dir_trust, validate_receipt_parents},
};
use broxy_ops::domain::compare::sha256_hex;
use broxy_proxy::{CaAuthority, verify_trust_bundle_pem};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// Reject a CA directory that aliases the locked config directory inode (prevents flock self-deadlock).
pub(super) fn ensure_ca_separate_from_config(ca: &Path, config_lock: &File) -> Outcome {
    match fs::symlink_metadata(ca) {
        Ok(ca_meta) => {
            let lock_meta = config_lock.metadata()?;
            if ca_meta.dev() == lock_meta.dev() && ca_meta.ino() == lock_meta.ino() {
                return Err("CA directory must be separate from config directory".into());
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Validate plan/receipt CA agreement, receipt parents, managed file integrity, the existing
/// CA pair read-only, and exact DER inclusion of the active CA certificate in installed
/// client trust material.
pub(super) fn validate_existing_install(
    target: &Target,
    plan: &Layout,
    config_lock: &File,
    receipt: &Receipt,
) -> Outcome {
    if plan.ca != receipt.ca {
        return Err(format!(
            "configured CA {} differs from installed CA {}; uninstall before reconfiguring",
            plan.ca.display(),
            receipt.ca.display()
        )
        .into());
    }
    validate_receipt_parents(target, plan.level, &plan.config, receipt)?;
    verify(target, receipt)?;
    for dir in receipt.ca.ancestors() {
        check_dir_trust(target, plan.level, dir, None)?;
    }
    let ca = target.path(&receipt.ca)?;
    ensure_ca_separate_from_config(&ca, config_lock)?;
    let authority = CaAuthority::load_existing(&ca)?;
    let active_der = authority.certificate();
    for artifact in &plan.files {
        let single_cert = match artifact.contents {
            Contents::Certificate => true,
            Contents::TrustBundle => false,
            Contents::Text(_) | Contents::Binary | Contents::ExistingPolicy => continue,
        };
        if !receipt.files.contains_key(&artifact.path) {
            return Err(format!(
                "installed layout differs from current plan (missing {}); uninstall before reconfiguring",
                artifact.path.display()
            )
            .into());
        }
        let dest = target.path(&artifact.path)?;
        trust_material_matches(&dest, active_der.as_ref(), single_cert)?;
    }
    Ok(())
}

fn trust_material_matches(dest: &Path, active_der: &[u8], single_cert: bool) -> Outcome {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dest)?;
    if !file.metadata()?.is_file() {
        return Err(
            format!("installed trust material {} is not a regular file", dest.display()).into(),
        );
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    verify_trust_bundle_pem(&bytes, active_der, single_cert).map_err(|_| {
        format!(
            "installed trust material {} is invalid or does not trust active CA; uninstall before rotating CA",
            dest.display()
        )
    })?;
    Ok(())
}

pub(super) fn file_matches(meta: &fs::Metadata, dest: &Path, file: &InstalledFile) -> Outcome<bool> {
    if !meta.is_file()
        || meta.mode() & 0o7777 != file.mode
        || meta.uid() != file.uid
        || file.device.is_some_and(|d| d != meta.dev())
        || file.inode.is_some_and(|i| i != meta.ino())
    {
        return Ok(false);
    }
    let mut opened = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dest)
    {
        Ok(opened) => opened,
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    let observed = opened.metadata()?;
    if !observed.is_file() || observed.dev() != meta.dev() || observed.ino() != meta.ino() {
        return Ok(false);
    }
    let mut bytes = broxy_vault::Zeroizing::new(Vec::new());
    opened.read_to_end(&mut bytes)?;
    let digest = sha256_hex(&bytes);
    let current = fs::symlink_metadata(dest)?;
    Ok(digest == file.digest
        && current.dev() == meta.dev()
        && current.ino() == meta.ino()
        && current.mode() == meta.mode()
        && current.uid() == meta.uid())
}

pub(super) fn verify(target: &Target, r: &Receipt) -> Outcome {
    if r.phase != Phase::Complete || r.pending.is_some() || r.ca_stage.is_some() {
        return Err("installation incomplete".into());
    }
    for (path, file) in &r.files {
        let dest = target.path(path)?;
        if !dest.try_exists()? {
            return Err(format!("managed file missing: {}", dest.display()).into());
        }
        let meta = fs::symlink_metadata(&dest)?;
        if !file_matches(&meta, &dest, file)? {
            return Err(format!("preserving modified file {}", dest.display()).into());
        }
    }
    Ok(())
}

pub(super) fn verify_for_uninstall(
    target: &Target,
    r: &Receipt,
) -> Outcome<BTreeMap<PathBuf, InstalledFile>> {
    let mut removable = BTreeMap::new();
    for (path, file) in &r.files {
        let dest = target.entry_path(path)?;
        let meta = match fs::symlink_metadata(&dest) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if r.pending
            .as_ref()
            .is_some_and(|p| p.file == *path && !p.scratch.owns(&meta))
        {
            continue;
        }
        if !file_matches(&meta, &dest, file)? {
            return Err(format!("preserving modified file {}", dest.display()).into());
        }
        removable.insert(
            path.clone(),
            InstalledFile {
                device: Some(meta.dev()),
                inode: Some(meta.ino()),
                ..file.clone()
            },
        );
    }
    Ok(removable)
}
