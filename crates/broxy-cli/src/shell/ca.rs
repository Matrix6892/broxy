use super::{Outcome, io::Terminal};
use crate::domain::{args::CaAction, config::BroxyConfig};
use broxy_proxy::{
    CA_CERT_FILENAME, CaAuthority, ProxyRuntimeOptions, ToolGuardPolicy, WatchHostsPolicy,
    parse_single_certificate_pem,
};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

fn ensure_parent_dirs(parent: &Path) -> Outcome {
    let mut ancestors: Vec<&Path> = parent
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    ancestors.reverse();
    for dir in ancestors {
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub fn directory(value: Option<&Path>) -> Outcome<PathBuf> {
    if let Some(dir) = value.filter(|v| !v.as_os_str().is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let config = super::runner::user_config_policy_path().ok_or("no user config directory")?;
    Ok(config.with_file_name("ca"))
}
pub fn initialize(dir: &Path) -> Outcome<CaAuthority> {
    if let Some(parent) = dir.parent() {
        ensure_parent_dirs(parent)?;
    }
    Ok(CaAuthority::load_or_create(dir)?)
}
pub fn run(terminal: &mut dyn Terminal, action: CaAction, value: Option<&Path>) -> Outcome {
    let dir = directory(value)?;
    let path = dir.join(CA_CERT_FILENAME);
    let cert = match action {
        CaAction::Init => initialize(&dir)?.certificate(),
        CaAction::Info => parse_single_certificate_pem(&fs::read(&path)?)?,
        CaAction::Path => {
            terminal.out_line(format_args!("{}", path.display()));
            return Ok(());
        }
    };
    let fingerprint = broxy_ops::domain::compare::sha256_hex(cert.as_ref());
    terminal.out_line(format_args!("cert={} sha256={fingerprint}", path.display()));
    Ok(())
}
pub fn options(cfg: &BroxyConfig) -> Outcome<(ProxyRuntimeOptions, String)> {
    let settings = &cfg.proxy.mitm;
    let mut watch_hosts = WatchHostsPolicy::default();
    if !settings.watch_hosts.is_empty() {
        watch_hosts.watch_hosts = settings.watch_hosts.clone();
    }
    watch_hosts.bypass_hosts = settings.bypass_hosts.clone();
    let routes = cfg
        .proxy
        .routes
        .iter()
        .map(|r| r.compile())
        .collect::<Result<Vec<_>, _>>()?;
    let (ca, label) = if cfg.modules.mitm_proxy.is_on() {
        let dir = directory(Some(Path::new(&settings.ca_dir)))?;
        let ca = initialize(&dir)?;
        (
            Some(Arc::new(ca)),
            dir.join(CA_CERT_FILENAME).display().to_string(),
        )
    } else {
        (None, "disabled".into())
    };
    Ok((
        ProxyRuntimeOptions {
            ca,
            watch_hosts,
            routes,
            tool_guard: ToolGuardPolicy {
                enabled: cfg.modules.tool_guard.is_on(),
                max_tool_call_bytes: settings.max_tool_call_bytes,
            },
            ru_egress: cfg.compliance.ru_152fz.to_proxy_egress(),
            wire_micro_tokens: cfg.compliance.ru_152fz.to_wire_micro_tokens(),
            ru_guard: cfg.compliance.ru_152fz.to_ru_guard_config(),
            vault_cfg: broxy_vault::VaultConfig {
                ttl_ms: cfg.vault.ttl_seconds.saturating_mul(1000),
                max_entries: cfg.vault.max_entries,
                ..broxy_vault::VaultConfig::default()
            },
            ..Default::default()
        },
        label,
    ))
}
