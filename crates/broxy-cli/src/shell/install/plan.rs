use super::{
    Contents, InstallArgs, Layout, Level, Operation, Outcome, RECEIPT, Receipt, Target, Terminal,
    dirs,
};
use crate::domain::{
    config::BroxyConfig,
    hardening::{COMPARISON, Level2Plan, Level3HardenedPlan},
};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(super) fn config_dir(spec: &InstallArgs, target: &Target) -> Outcome<PathBuf> {
    if spec.level == Level::Hardened {
        if target.live() && !cfg!(target_os = "linux") {
            return Err("hardened installation requires Linux".into());
        }
        return Ok(PathBuf::from("/etc/broxy"));
    }
    if !target.live() {
        Ok(PathBuf::from("/home/broxy/.config/broxy"))
    } else {
        let path = crate::shell::runner::user_config_policy_path()
            .ok_or("missing user config directory")?;
        Ok(path.parent().ok_or("invalid config path")?.to_owned())
    }
}

pub(super) fn valid_journal_slot(slot: &str) -> bool {
    slot.strip_prefix(".broxy-install-receipt.")
        .and_then(|s| s.strip_suffix(".pending"))
        .is_some_and(|hex| {
            hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

pub(super) fn plan_directories(target: &Target, plan: &Layout) -> Outcome<BTreeSet<PathBuf>> {
    if plan.ca == plan.config {
        return Err("CA directory must be separate from config directory".into());
    }
    let mut missing = BTreeSet::new();
    for path in plan
        .files
        .iter()
        .map(|f| f.path.as_path())
        .chain([plan.ca.as_path()])
    {
        let parent = path.parent().ok_or("missing parent")?;
        for dir in parent.ancestors() {
            check_dir_trust(target, plan.level, dir, Some(&mut missing))?;
        }
    }
    check_dir_trust(target, plan.level, &plan.ca, None)?;
    Ok(missing)
}

/// Validate all parent ancestors required for a receipt-backed uninstall.
///
/// Managed files, pending/CA scratch entries, and the receipt config directory require
/// trusted non-symlink parents (and root ownership without group/world write bits in live
/// hardened mode). Recorded directories validate only their strict ancestors so a
/// directory-only leaf replaced by a symlink can still be preserved cleanly.
pub(super) fn validate_receipt_parents(
    target: &Target,
    level: Level,
    config: &Path,
    receipt: &Receipt,
) -> Outcome {
    for dir in config.ancestors() {
        check_dir_trust(target, level, dir, None)?;
    }
    let file_parents = receipt
        .files
        .keys()
        .map(PathBuf::as_path)
        .chain(receipt.pending.iter().flat_map(|p| [p.file.as_path(), p.scratch.path.as_path()]))
        .chain(receipt.ca_stage.iter().map(|s| s.path.as_path()));
    for entry in file_parents {
        let parent = entry.parent().ok_or("missing parent")?;
        for dir in parent.ancestors() {
            check_dir_trust(target, level, dir, None)?;
        }
    }
    for recorded_dir in &receipt.directories {
        let Some(parent) = recorded_dir.parent() else {
            continue;
        };
        for anc in parent.ancestors() {
            match check_dir_trust(target, level, anc, None) {
                Ok(()) => (),
                Err(err)
                    if err
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
                        && dirs::blocked_by_recorded_ancestor(target, &receipt.directories, anc)? =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

pub(super) fn check_dir_trust(
    target: &Target,
    level: Level,
    dir: &Path,
    missing: Option<&mut BTreeSet<PathBuf>>,
) -> Outcome {
    let dest = target.path(dir)?;
    match fs::symlink_metadata(&dest) {
        Ok(meta)
            if meta.is_symlink()
                || !meta.is_dir()
                || (level == Level::Hardened
                    && target.live()
                    && (meta.uid() != 0 || meta.mode() & 0o022 != 0)) =>
        {
            Err(format!("untrusted directory {}", dest.display()).into())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(set) = missing {
                set.insert(dir.into());
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

pub(super) fn layout(spec: &InstallArgs, target: &Target) -> Outcome<Layout> {
    let config = config_dir(spec, target)?;
    if spec.level == Level::Hardened {
        let ca = spec.ca_dir.as_deref().unwrap_or(Path::new("/etc/broxy/ca"));
        return Ok(Level3HardenedPlan::generate(target.trust()?, ca)?);
    }
    if spec.operation == Operation::Uninstall {
        return Ok(Layout {
            level: spec.level,
            ca: config.join("ca"),
            config,
            files: Vec::new(),
            trust: None,
        });
    }
    let policy = target.path(&config.join("broxy.toml"))?;
    let existing = policy.try_exists()?;
    let cfg = if existing {
        BroxyConfig::parse_toml(&fs::read_to_string(policy)?)?
    } else {
        BroxyConfig::default()
    };
    let configured = &cfg.proxy.mitm.ca_dir;
    if existing
        && spec.ca_dir.as_ref().is_some_and(|d| {
            Path::new(d)
                != if configured.is_empty() {
                    config.join("ca")
                } else {
                    configured.into()
                }
        })
    {
        return Err("requested CA directory conflicts with existing policy".into());
    }
    let ca = spec
        .ca_dir
        .as_deref()
        .or_else(|| (!configured.is_empty()).then_some(Path::new(configured)));
    let ca = ca.map_or_else(|| config.join("ca"), PathBuf::from);
    let listen = cfg.proxy.listen.parse()?;
    Ok(Level2Plan::generate(
        &config,
        &ca,
        &std::env::current_exe()?,
        listen,
        existing,
    )?)
}
pub(super) fn describe(terminal: &mut dyn Terminal, plan: &Layout, op: Operation) {
    terminal.out_line(format_args!(
        "{COMPARISON}\n{op:?} {:?} | CA {} (root.pem + private 0600 key)\nReceipt {}/{}",
        plan.level,
        plan.ca.display(),
        plan.config.display(),
        RECEIPT
    ));
    for file in &plan.files {
        terminal.out_line(format_args!("{:04o} {}", file.mode, file.path.display()));
        if op == Operation::Install {
            match &file.contents {
                Contents::Text(s) => terminal.out(format_args!("{s}")),
                Contents::ExistingPolicy => {
                    terminal.out_line(format_args!("preserve existing policy"))
                }
                Contents::Binary => terminal.out_line(format_args!("copy current executable")),
                Contents::Certificate => {
                    terminal.out_line(format_args!("install public root certificate"))
                }
                Contents::TrustBundle => terminal.out_line(format_args!(
                    "combine system public roots and Broxy public root"
                )),
            };
        }
    }
    if let Some(trust) = plan.trust {
        terminal.out_line(format_args!(
            "If a Level 2 service owns port 8787, stop it with systemctl --user disable --now broxy-proxy first. Configure clients for the system trust bundle after upgrading."
        ));
        terminal.out_line(format_args!(
            "Install: create broxy system account; {}; systemctl daemon-reload; enable --now broxy-proxy and broxy-egress. Egress applies to all local users.",
            trust.refresh()
        ));
        terminal.out_line(format_args!(
            "Uninstall: stop and disable broxy-egress (nft delete table inet broxy_egress) and broxy-proxy; remove recorded files; {}; daemon-reload; delete managed account.",
            trust.refresh()
        ));
    } else if !cfg!(target_os = "linux") {
        terminal.out_line(format_args!("Start manually: broxy proxy --config '{}' (on macOS this command can be run by a launchd LaunchAgent). Stop that process before uninstall.", plan.config.join("broxy.toml").display()));
    } else {
        terminal.out_line(format_args!(
            "systemctl --user daemon-reload; enable --now broxy-proxy (uninstall: disable --now, remove recorded files, daemon-reload)"
        ));
    }
}
