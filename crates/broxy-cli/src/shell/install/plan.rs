use super::{Contents, InstallArgs, Layout, Level, Operation, Outcome, RECEIPT, Target, Terminal};
use crate::domain::{
    config::BroxyConfig,
    hardening::{COMPARISON, Level2Plan, Level3HardenedPlan},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(super) fn layout(spec: &InstallArgs, target: &Target) -> Outcome<Layout> {
    if spec.level == Level::Hardened {
        if target.live() && !cfg!(target_os = "linux") {
            return Err("hardened installation requires Linux".into());
        }
        let ca = spec.ca_dir.as_deref().unwrap_or(Path::new("/etc/broxy/ca"));
        return Ok(Level3HardenedPlan::generate(target.trust()?, ca)?);
    }
    let config = if !target.live() {
        PathBuf::from("/home/broxy/.config/broxy")
    } else {
        let path = crate::shell::runner::user_config_policy_path()
            .ok_or("missing user config directory")?;
        path.parent().ok_or("invalid config path")?.to_owned()
    };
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
