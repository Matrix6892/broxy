use super::{
    AntiSpinSettings, BroxyConfig, ConfigError, ExperimentalConfig, MitmSettings, ModulesConfig,
    Profile, ProxySettings, RouteConfig, Toggle, VaultSettings,
};
use serde::Deserialize;

impl BroxyConfig {
    /// Parses `broxy.toml` text into a validated [`BroxyConfig`].
    pub fn parse_toml(toml_text: &str) -> Result<Self, ConfigError> {
        let raw: RawBroxyConfig =
            toml::from_str(toml_text).map_err(|err| ConfigError::Toml(err.to_string()))?;
        Self::try_from(raw)
    }
}

#[derive(Debug, Default, Deserialize)]
struct RawBroxyConfig {
    profile: Option<Profile>,
    modules: Option<RawModules>,
    proxy: Option<RawProxy>,
    vault: Option<RawVault>,
    anti_spin: Option<RawAntiSpin>,
    experimental: Option<RawExperimental>,
}

#[derive(Debug, Default, Deserialize)]
struct RawModules {
    vault: Option<bool>,
    scanner: Option<bool>,
    pass_by_ref: Option<bool>,
    fingerprint_scrubber: Option<bool>,
    logzoom: Option<bool>,
    ast_guard: Option<bool>,
    anti_spin: Option<bool>,
    rollback: Option<bool>,
    tool_guard: Option<bool>,
    mitm_proxy: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct RawProxy {
    listen: Option<String>,
    upstream: Option<String>,
    ipc_socket: Option<String>,
    max_body_bytes: Option<usize>,
    #[serde(default)]
    mitm: MitmSettings,
    #[serde(default)]
    routes: Vec<RouteConfig>,
}

#[derive(Debug, Default, Deserialize)]
struct RawVault {
    ttl_seconds: Option<u64>,
    max_entries: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct RawAntiSpin {
    trip_threshold: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
struct RawExperimental {
    persona: Option<RawExpToggle>,
    voice: Option<RawExpToggle>,
}

#[derive(Debug, Default, Deserialize)]
struct RawExpToggle {
    enabled: Option<bool>,
}

impl TryFrom<RawBroxyConfig> for BroxyConfig {
    type Error = ConfigError;

    fn try_from(raw: RawBroxyConfig) -> Result<Self, Self::Error> {
        let defaults = Self::default();
        let profile = raw.profile.unwrap_or(defaults.profile);
        let base_mods = ModulesConfig::for_profile(profile);
        let rm = raw.modules.unwrap_or_default();

        let modules = ModulesConfig {
            vault: Toggle::from_opt_bool(rm.vault, base_mods.vault),
            scanner: Toggle::from_opt_bool(rm.scanner, base_mods.scanner),
            pass_by_ref: Toggle::from_opt_bool(rm.pass_by_ref, base_mods.pass_by_ref),
            fingerprint_scrubber: Toggle::from_opt_bool(
                rm.fingerprint_scrubber,
                base_mods.fingerprint_scrubber,
            ),
            logzoom: Toggle::from_opt_bool(rm.logzoom, base_mods.logzoom),
            ast_guard: Toggle::from_opt_bool(rm.ast_guard, base_mods.ast_guard),
            anti_spin: Toggle::from_opt_bool(rm.anti_spin, base_mods.anti_spin),
            rollback: Toggle::from_opt_bool(rm.rollback, base_mods.rollback),
            tool_guard: Toggle::from_opt_bool(rm.tool_guard, base_mods.tool_guard),
            mitm_proxy: Toggle::from_opt_bool(rm.mitm_proxy, base_mods.mitm_proxy),
        };

        let rp = raw.proxy.unwrap_or_default();
        let proxy = ProxySettings {
            listen: rp.listen.unwrap_or(defaults.proxy.listen),
            upstream: rp.upstream.unwrap_or(defaults.proxy.upstream),
            ipc_socket: rp.ipc_socket.unwrap_or(defaults.proxy.ipc_socket),
            mitm: rp.mitm,
            routes: rp.routes,
            max_body_bytes: rp.max_body_bytes.unwrap_or(defaults.proxy.max_body_bytes),
        };
        if proxy.mitm.max_tool_call_bytes == 0 {
            return Err(ConfigError::InvalidValue(
                "max_tool_call_bytes must be positive".into(),
            ));
        }
        if proxy.max_body_bytes == 0 {
            return Err(ConfigError::InvalidValue(
                "proxy.max_body_bytes must be > 0".to_string(),
            ));
        }

        let rv = raw.vault.unwrap_or_default();
        let vault = VaultSettings {
            ttl_seconds: rv.ttl_seconds.unwrap_or(defaults.vault.ttl_seconds),
            max_entries: rv.max_entries.unwrap_or(defaults.vault.max_entries),
        };
        if vault.ttl_seconds == 0 || vault.max_entries == 0 {
            return Err(ConfigError::InvalidValue(
                "vault.ttl_seconds and vault.max_entries must be > 0".to_string(),
            ));
        }

        let rs = raw.anti_spin.unwrap_or_default();
        let anti_spin = AntiSpinSettings {
            trip_threshold: rs
                .trip_threshold
                .unwrap_or(defaults.anti_spin.trip_threshold),
        };
        if anti_spin.trip_threshold < 2 {
            return Err(ConfigError::InvalidValue(
                "anti_spin.trip_threshold must be >= 2".to_string(),
            ));
        }

        let re = raw.experimental.unwrap_or_default();
        let experimental = ExperimentalConfig {
            persona: Toggle::from_opt_bool(re.persona.and_then(|p| p.enabled), Toggle::Off),
            voice: Toggle::from_opt_bool(re.voice.and_then(|v| v.enabled), Toggle::Off),
        };

        Ok(Self {
            profile,
            modules,
            proxy,
            vault,
            anti_spin,
            experimental,
        })
    }
}
