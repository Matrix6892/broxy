use super::dirs::{plan_receipt_ancestor_cleanup, remove_empty_dir, resolve_recorded_dir};
use super::plan::validate_receipt_parents;
use super::system::{activate, command, output, preflight_system, remove_account, service};
use super::verify::ensure_ca_separate_from_config;
use super::{
    Activation, BUNDLES, Contents, InstalledFile, Journal, KEY, Layout, Level, Outcome, Phase,
    Receipt, Scratch, ScratchKind, Target, Terminal, file_matches, verify_for_uninstall,
};
use crate::domain::hardening::Artifact;
use broxy_proxy::CA_CERT_FILENAME;
use broxy_vault::SessionId;
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};

fn material(
    file: &Artifact,
    os_roots: Option<&[u8]>,
    cert_pem: &[u8],
    active_der: &[u8],
) -> Outcome<Vec<u8>> {
    match &file.contents {
        Contents::Text(s) => Ok(s.as_bytes().to_vec()),
        Contents::Binary => Ok(fs::read(std::env::current_exe()?)?),
        Contents::Certificate => {
            broxy_proxy::verify_trust_bundle_pem(cert_pem, active_der, true)?;
            Ok(cert_pem.to_vec())
        }
        Contents::ExistingPolicy => Err("existing policy must be preserved".into()),
        Contents::TrustBundle => {
            let mut bytes = match os_roots {
                Some(roots) => roots.to_vec(),
                None => broxy_proxy::canonicalize_roots_pem(&system_roots()?)?,
            };
            if !bytes.ends_with(b"\n") {
                bytes.push(b'\n');
            }
            bytes.extend_from_slice(cert_pem);
            broxy_proxy::verify_trust_bundle_pem(&bytes, active_der, false)?;
            Ok(bytes)
        }
    }
}
fn system_roots() -> Outcome<Vec<u8>> {
    if let Some(path) = BUNDLES.iter().find(|p| Path::new(p).is_file()) {
        return Ok(fs::read(path)?);
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("/usr/bin/security");
        crate::shell::guarded::sanitize_child_env(&mut cmd);
        let roots = cmd
            .args([
                "find-certificate",
                "-a",
                "-p",
                "/System/Library/Keychains/SystemRootCertificates.keychain",
            ])
            .output()?;
        if roots.status.success() && roots.stdout.starts_with(b"-----BEGIN CERTIFICATE-----") {
            return Ok(roots.stdout);
        }
    }
    Err("cannot locate OS trust bundle".into())
}

pub(super) fn install(
    terminal: &mut dyn Terminal,
    target: &Target,
    plan: &Layout,
    journal: &Journal,
    directories: BTreeSet<PathBuf>,
) -> Outcome {
    for f in &plan.files {
        let dest = target.path(&f.path)?;
        if !matches!(f.contents, Contents::ExistingPolicy) && dest.try_exists()? {
            return Err(format!("preserving existing {}", dest.display()).into());
        }
    }
    for name in [KEY, CA_CERT_FILENAME] {
        target.path(&plan.ca.join(name))?;
    }
    let ca = target.path(&plan.ca)?;
    ensure_ca_separate_from_config(&ca, &journal.lock)?;
    let preexisting_ca = if ca.try_exists()? {
        if plan.level == Level::Hardened
            || !ca.join(KEY).is_file()
            || !ca.join(CA_CERT_FILENAME).is_file()
        {
            return Err("CA collision or incomplete CA: existing directory preserved".into());
        }
        // Validate the pre-existing CA read-only and capture canonical single-cert PEM before writing Pending.
        let authority = broxy_proxy::CaAuthority::load_existing(&ca)?;
        Some((authority.certificate_pem()?, authority.certificate()))
    } else {
        None
    };
    let os_roots = if plan.files.iter().any(|f| matches!(f.contents, Contents::TrustBundle)) {
        Some(broxy_proxy::canonicalize_roots_pem(&system_roots()?)?)
    } else {
        None
    };
    if target.services() {
        service(plan.level, &["show", "--property=Version", "--value"])?;
        if plan.level == Level::Hardened {
            preflight_system()?;
        }
    }
    let mut receipt = Receipt {
        ca: plan.ca.clone(),
        directories,
        ..Default::default()
    };
    target.save(journal, &mut receipt)?;
    for dir in &receipt.directories {
        let dest = target.path(dir)?;
        if !dest.try_exists()? {
            let mode = if plan.level == Level::Hardened { 0o755 } else { 0o700 };
            fs::DirBuilder::new().mode(mode).create(&dest)?;
            fs::set_permissions(&dest, fs::Permissions::from_mode(mode))?;
            target.sync_parent(&dest)?;
        }
    }
    let (cert_pem, active_der) = match preexisting_ca {
        Some(pair) => pair,
        None => publish_ca(target, plan, journal, &mut receipt)?,
    };
    for file in &plan.files {
        if matches!(file.contents, Contents::ExistingPolicy) {
            if !target.path(&file.path)?.is_file() {
                return Err(format!("expected existing policy {}", file.path.display()).into());
            }
        } else {
            let bytes = material(file, os_roots.as_deref(), &cert_pem, active_der.as_ref())?;
            target.publish(journal, &mut receipt, &file.path, &bytes, file.mode)?;
        }
    }
    if target.services() {
        activate(target, plan, journal, &mut receipt)?;
    }
    receipt.phase = Phase::Complete;
    target.save(journal, &mut receipt)?;
    if plan.level == Level::User {
        terminal.out_line(format_args!(
            "Source {} in client shells.",
            plan.config.join("env.sh").display()
        ));
    }
    Ok(())
}
fn publish_ca(
    target: &Target,
    plan: &Layout,
    journal: &Journal,
    r: &mut Receipt,
) -> Outcome<(Vec<u8>, rustls_pki_types::CertificateDer<'static>)> {
    let uid = crate::shell::effective_uid();
    let nonce = SessionId::mint()?;
    let stage_name = format!(".broxy-install-ca-{}", nonce.as_str());
    let stage_logical = plan.config.join(&stage_name);
    let stage = target.path(&plan.config)?.join(&stage_name);
    r.ca_stage = Some(Scratch::reserved(stage_logical, uid, ScratchKind::CaDir));
    r.directories.insert(plan.ca.clone());
    target.save(journal, r)?;
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))?;
    target.sync_parent(&stage)?;
    r.ca_stage = Some(Scratch::record(target, &stage)?);
    target.save(journal, r)?;
    let authority = crate::shell::ca::initialize(&stage)?;
    let cert_pem = authority.certificate_pem()?;
    let active_der = authority.certificate();
    let ca = target.path(&plan.ca)?;
    fs::DirBuilder::new().mode(0o700).create(&ca)?;
    fs::set_permissions(&ca, fs::Permissions::from_mode(0o700))?;
    target.sync_parent(&ca)?;
    for name in [KEY, CA_CERT_FILENAME] {
        let bytes = broxy_vault::Zeroizing::new(fs::read(stage.join(name))?);
        target.publish(journal, r, &plan.ca.join(name), &bytes, 0o600)?;
    }
    if let Some(stage_scratch) = r.ca_stage.take() {
        stage_scratch.cleanup(target, ScratchKind::CaDir)?;
    }
    target.save(journal, r)?;
    Ok((cert_pem, active_der))
}
pub(super) fn uninstall(
    target: &Target,
    plan: &Layout,
    journal: &Journal,
    mut receipt: Receipt,
) -> Outcome {
    validate_receipt_parents(target, plan.level, &plan.config, &receipt)?;
    let removable = verify_for_uninstall(target, &receipt)?;
    receipt.phase = Phase::Removing;
    // Older receipts tracked new CA ownership through the key entry alone.
    if receipt.files.contains_key(&receipt.ca.join(KEY)) {
        receipt.directories.insert(receipt.ca.clone());
    }
    target.save(journal, &mut receipt)?;
    if let Some(pending) = &receipt.pending {
        pending.scratch.cleanup(target, ScratchKind::File)?;
    }
    if let Some(stage) = &receipt.ca_stage {
        stage.cleanup(target, ScratchKind::CaDir)?;
    }
    if target.services() {
        if receipt.activation == Activation::Egress {
            service(plan.level, &["disable", "--now", "broxy-egress.service"])?;
            let tables = output("nft", &["list", "tables"])?;
            if !tables.status.success() {
                return Err("could not inspect egress rules".into());
            }
            if String::from_utf8(tables.stdout)?
                .lines()
                .any(|l| l == "table inet broxy_egress")
            {
                command("nft", &["delete", "table", "inet", "broxy_egress"])?;
            }
        }
        if receipt.activation != Activation::Files {
            service(plan.level, &["disable", "--now", "broxy-proxy.service"])?;
        }
    }
    receipt.activation = Activation::Files;
    target.save(journal, &mut receipt)?;
    for (file, expected) in removable {
        let dest = target.entry_path(&file)?;
        target.remove_verified(&dest, &expected)?;
    }
    if target.services() {
        service(plan.level, &["daemon-reload"])?;
        if let Some(trust) = plan.trust {
            command(trust.refresh(), &[])?;
        }
        remove_account(&receipt)?;
    }
    for dir in receipt.directories.iter().rev() {
        let Some(dest) = resolve_recorded_dir(target, &receipt.directories, dir)? else {
            continue;
        };
        if !journal.path.starts_with(&dest) {
            remove_empty_dir(target, &dest)?;
        }
    }
    target.cleanup_pending_receipt(&journal.bound_dir()?, receipt.journal_slot.as_deref())?;
    let ancestor_cleanup =
        plan_receipt_ancestor_cleanup(target, &journal.path, &journal.lock, &receipt.directories)?;
    remove_verified_in_dir(
        target,
        &journal.path,
        &journal.lock,
        receipt.journal.as_ref().ok_or("missing receipt identity")?,
    )?;
    ancestor_cleanup.execute(target, &receipt.directories)?;
    Ok(())
}

pub(super) fn bound_dir_path(path: &Path, dir_fd: &File) -> Outcome<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let _ = path;
        Ok(PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd())))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let parent = path.parent().ok_or("missing parent")?;
        let (fd_meta, cur_meta) = (dir_fd.metadata()?, fs::symlink_metadata(parent)?);
        if fd_meta.dev() != cur_meta.dev() || fd_meta.ino() != cur_meta.ino() {
            return Err("config directory changed while locked".into());
        }
        Ok(parent.to_path_buf())
    }
}

pub(super) fn bound_entry_path(path: &Path, dir_fd: &File) -> Outcome<PathBuf> {
    let name = path.file_name().ok_or("missing file name")?;
    Ok(bound_dir_path(path, dir_fd)?.join(name))
}

/// Unlink a verified file inside the already-held, exclusively locked directory descriptor.
///
/// On Linux, verification and unlink execute through `/proc/self/fd/<dir_fd>/<name>` and
/// live-mode `fsync` reuses `dir_fd` directly. On non-Linux, parent `(dev, ino)` equality
/// is checked against `dir_fd` before unlinking and live-mode `fsync` reuses `dir_fd`
/// without reopening the parent directory. A missing receipt is treated as an error because
/// the caller just saved and verified it inside `dir_fd`.
pub(super) fn remove_verified_in_dir(
    target: &Target,
    path: &Path,
    dir_fd: &File,
    expected: &InstalledFile,
) -> Outcome {
    let bound = bound_entry_path(path, dir_fd)?;
    let meta = fs::symlink_metadata(&bound)?;
    if !file_matches(&meta, &bound, expected)? {
        return Err(format!("preserving modified file {}", path.display()).into());
    }
    fs::remove_file(&bound)?;
    if target.live() {
        dir_fd.sync_all()?;
    }
    Ok(())
}
