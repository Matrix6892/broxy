use crate::domain::config::{BroxyConfig, Profile};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Loads the system baseline first, then falls back to the user baseline (optionally tightened by
/// `BROXY_POLICY_PATH`) before merging the project/CLI overlay (INV-7).
pub(in crate::shell) fn load_config(
    path: Option<&Path>,
    cli_profile: Option<Profile>,
) -> Result<BroxyConfig, String> {
    let baseline = load_policy_owner_baseline()?;
    let overlay = match path {
        Some(p) => {
            let text =
                fs::read_to_string(p).map_err(|err| format!("read {}: {err}", p.display()))?;
            Some(BroxyConfig::parse_toml(&text).map_err(|err| err.to_string())?)
        }
        None if Path::new("broxy.toml").exists() => {
            let text = fs::read_to_string("broxy.toml")
                .map_err(|err| format!("read broxy.toml: {err}"))?;
            Some(BroxyConfig::parse_toml(&text).map_err(|err| err.to_string())?)
        }
        None => None,
    };

    let merged = match (&baseline, overlay) {
        (Some(base), Some(ov)) => base.merge_overlay_tightening(&ov),
        (Some(base), None) => base.clone(),
        (None, ov) => {
            // Preserve the v0.1 implicit strict floor for existing modules.
            let mut candidate = ov.unwrap_or_default();
            let mut floor = BroxyConfig::default();
            floor.modules.mitm_proxy = candidate.modules.mitm_proxy;
            floor.modules.tool_guard = candidate.modules.tool_guard;
            candidate.modules = floor.modules.tighten(candidate.modules);
            candidate.anti_spin.trip_threshold = floor
                .anti_spin
                .trip_threshold
                .min(candidate.anti_spin.trip_threshold);
            candidate
        }
    };
    let effective = match cli_profile {
        Some(profile) => merged.apply_cli_profile(profile),
        None => merged,
    };
    if let Some(base) = baseline {
        base.verify_no_downgrade(&effective)
            .map_err(|err| err.to_string())?;
    }
    Ok(effective)
}

fn read_policy(path: &Path) -> Result<BroxyConfig, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    BroxyConfig::parse_toml(&text).map_err(|e| e.to_string())
}

fn load_policy_owner_baseline() -> Result<Option<BroxyConfig>, String> {
    let system = Path::new("/etc/broxy/broxy.toml");
    if system.try_exists().map_err(|e| e.to_string())? {
        return read_policy(system).map(Some);
    }
    let user = match user_config_policy_path() {
        Some(p) if p.try_exists().map_err(|e| e.to_string())? => Some(read_policy(&p)?),
        _ => None,
    };
    let explicit = std::env::var_os("BROXY_POLICY_PATH").filter(|v| !v.is_empty());
    if let Some(path) = explicit {
        let extra = read_policy(Path::new(&path))?;
        return Ok(Some(match user {
            Some(owner) => owner.merge_overlay_tightening(&extra),
            None => extra,
        }));
    }
    Ok(user)
}

pub(in crate::shell) fn user_config_policy_path() -> Option<PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let base = config.or_else(|| {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".config"))
    })?;
    Some(base.join("broxy/broxy.toml"))
}
