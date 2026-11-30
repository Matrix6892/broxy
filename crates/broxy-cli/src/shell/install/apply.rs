use super::system::{activate, command, output, preflight_system, remove_account, service};
use super::{
    Activation, BUNDLES, Contents, KEY, Layout, Level, Outcome, Phase, Receipt, Scratch, Target,
    Terminal, verify,
};
use crate::domain::hardening::Artifact;
use broxy_proxy::CA_CERT_FILENAME;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};

fn material(file: &Artifact, cert: &Path) -> Outcome<Vec<u8>> {
    match &file.contents {
        Contents::Text(s) => Ok(s.as_bytes().to_vec()),
        Contents::Binary => Ok(fs::read(std::env::current_exe()?)?),
        Contents::Certificate => Ok(fs::read(cert)?),
        Contents::ExistingPolicy => Err("existing policy must be preserved".into()),
        Contents::TrustBundle => {
            let mut bytes = system_roots()?;
            bytes.push(b'\n');
            bytes.extend(fs::read(cert)?);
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
        let roots = Command::new("/usr/bin/security")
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
    path: &Path,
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
    let had_ca = ca.try_exists()?;
    if had_ca
        && (plan.level == Level::Hardened
            || !ca.join(KEY).is_file()
            || !ca.join(CA_CERT_FILENAME).is_file())
    {
        return Err("CA collision or incomplete CA: existing directory preserved".into());
    }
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
    target.persist(path, &serde_json::to_vec(&receipt)?, 0o600, false)?;
    for dir in &receipt.directories {
        let dest = target.path(dir)?;
        if !dest.try_exists()? {
            fs::create_dir(&dest)?;
            target.sync_parent(&dest)?;
            if plan.level == Level::Hardened {
                fs::set_permissions(dest, fs::Permissions::from_mode(0o755))?;
            }
        }
    }
    if had_ca {
        crate::shell::ca::initialize(&ca)?;
    } else {
        publish_ca(target, plan, path, &mut receipt)?;
    }
    for file in &plan.files {
        if !matches!(file.contents, Contents::ExistingPolicy) {
            let bytes = material(file, &ca.join(CA_CERT_FILENAME))?;
            target.publish(path, &mut receipt, &file.path, &bytes, file.mode)?;
        }
    }
    if target.services() {
        activate(target, plan, path, &mut receipt)?;
    }
    receipt.phase = Phase::Complete;
    target.save(path, &receipt)?;
    if plan.level == Level::User {
        terminal.out_line(format_args!(
            "Source {} in client shells.",
            plan.config.join("env.sh").display()
        ));
    }
    Ok(())
}
fn publish_ca(target: &Target, plan: &Layout, journal: &Path, r: &mut Receipt) -> Outcome {
    let scratch = tempfile::Builder::new()
        .prefix(".broxy-install-ca-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(journal.parent().ok_or("missing receipt directory")?)?;
    r.ca_stage = Some(Scratch::record(target, scratch.path())?);
    r.directories.insert(plan.ca.clone());
    target.save(journal, r)?;
    let stage = scratch.keep();
    crate::shell::ca::initialize(&stage)?;
    let ca = target.path(&plan.ca)?;
    fs::DirBuilder::new().mode(0o700).create(&ca)?;
    target.sync_parent(&ca)?;
    for name in [KEY, CA_CERT_FILENAME] {
        let bytes = broxy_vault::Zeroizing::new(fs::read(stage.join(name))?);
        target.publish(journal, r, &plan.ca.join(name), &bytes, 0o600)?;
    }
    if let Some(stage) = r.ca_stage.take() {
        stage.cleanup(target)?;
    }
    target.save(journal, r)
}
pub(super) fn uninstall(
    target: &Target,
    plan: &Layout,
    path: &Path,
    mut receipt: Receipt,
) -> Outcome {
    verify(target, &receipt)?;
    receipt.phase = Phase::Removing;
    // Older receipts tracked new CA ownership through the key entry alone.
    if receipt.files.contains_key(&receipt.ca.join(KEY)) {
        receipt.directories.insert(receipt.ca.clone());
    }
    target.save(path, &receipt)?;
    if let Some(pending) = &receipt.pending {
        pending.scratch.cleanup(target)?;
    }
    if let Some(stage) = &receipt.ca_stage {
        stage.cleanup(target)?;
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
    target.save(path, &receipt)?;
    for file in receipt.files.keys() {
        let dest = target.path(file)?;
        if dest.try_exists()? {
            fs::remove_file(&dest)?;
            target.sync_parent(&dest)?;
        }
    }
    if target.services() {
        service(plan.level, &["daemon-reload"])?;
        if let Some(trust) = plan.trust {
            command(trust.refresh(), &[])?;
        }
        remove_account(&receipt)?;
    }
    fs::remove_file(path)?;
    target.sync_parent(path)?;
    for dir in receipt.directories.iter().rev() {
        let dest = target.path(dir)?;
        if dest != target.root() && dest.is_dir() && dest.read_dir()?.next().is_none() {
            fs::remove_dir(&dest)?;
            target.sync_parent(&dest)?;
        }
    }
    Ok(())
}
