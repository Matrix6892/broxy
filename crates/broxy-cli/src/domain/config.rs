//! Configuration schema (`broxy.toml`), profiles (`strict`/`dev`/`minimal`),
//! and Armored Lock monotonic enforcement (INV-7).

use std::fmt;

use broxy_proxy::{SessionId, SessionScope};
use broxy_scanner::{ScanPolicy, ScanToggle};
use serde::{Deserialize, Serialize};

mod policy;
mod raw;
mod ru_compliance;

pub use ru_compliance::{ComplianceConfig, FreeTextPolicy};

/// Built-in preset profiles for Broxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Strict,
    Dev,
    Minimal,
}

/// Explicit module toggle replacing raw booleans (P3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(into = "bool")]
pub enum Toggle {
    On,
    Off,
}

impl From<Toggle> for bool {
    fn from(value: Toggle) -> Self {
        value.is_on()
    }
}

impl Toggle {
    /// Returns true if enabled.
    #[must_use]
    pub const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }

    /// Monotonic armored-lock merge: once enabled by human config, cannot be weakened.
    #[must_use]
    pub const fn or_tighter(self, other: Self) -> Self {
        match (self, other) {
            (Self::On, _) | (_, Self::On) => Self::On,
            (Self::Off, Self::Off) => Self::Off,
        }
    }

    /// Converts to [`ScanToggle`].
    #[must_use]
    pub const fn to_scan_toggle(self) -> ScanToggle {
        match self {
            Self::On => ScanToggle::Enabled,
            Self::Off => ScanToggle::Disabled,
        }
    }

    const fn from_opt_bool(opt: Option<bool>, default: Self) -> Self {
        match opt {
            Some(true) => Self::On,
            Some(false) => Self::Off,
            None => default,
        }
    }
}

// One list defines the configuration schema, presets, parser and downgrade check.
// Adding a protection cannot leave it outside the policy owner's lock.
macro_rules! modules {
    ($($name:ident: $minimal:ident),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
        pub struct ModulesConfig { $(pub $name: Toggle,)+ }

        #[derive(Debug, Default, Deserialize)]
        struct RawModules { $($name: Option<bool>,)+ }

        impl ModulesConfig {
            #[must_use]
            pub const fn for_profile(profile: Profile) -> Self {
                match profile {
                    Profile::Strict | Profile::Dev => Self { $($name: Toggle::On,)+ },
                    Profile::Minimal => Self { $($name: Toggle::$minimal,)+ },
                }
            }

            fn configure(self, raw: RawModules) -> Self {
                Self { $($name: Toggle::from_opt_bool(raw.$name, self.$name),)+ }
            }

            #[must_use]
            pub const fn tighten(self, other: Self) -> Self {
                Self { $($name: self.$name.or_tighter(other.$name),)+ }
            }

            fn first_downgrade(self, next: Self) -> Option<&'static str> {
                $(if self.$name.is_on() && !next.$name.is_on() { return Some(stringify!($name)); })+
                None
            }
        }
    };
}

modules! {
    vault: On, scanner: On, pass_by_ref: On, fingerprint_scrubber: Off,
    logzoom: On, ast_guard: On, anti_spin: Off, rollback: Off, tool_guard: Off, mitm_proxy: Off,
}

impl ModulesConfig {
    /// Converts scanner-relevant toggles into a [`ScanPolicy`].
    #[must_use]
    pub fn to_scan_policy(self) -> ScanPolicy {
        ScanPolicy {
            secrets: self.scanner.to_scan_toggle(),
            pass_by_ref: self.pass_by_ref.to_scan_toggle(),
            fingerprint: self.fingerprint_scrubber.to_scan_toggle(),
            ..ScanPolicy::default()
        }
    }
}

/// Experimental feature flags (always OFF by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExperimentalConfig {
    #[serde(serialize_with = "raw::serialize_exp_toggle")]
    pub persona: Toggle,
    #[serde(serialize_with = "raw::serialize_exp_toggle")]
    pub voice: Toggle,
}

impl Default for ExperimentalConfig {
    fn default() -> Self {
        Self {
            persona: Toggle::Off,
            voice: Toggle::Off,
        }
    }
}

/// Proxy listener and upstream settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxySettings {
    pub listen: String,
    pub upstream: String,
    pub ipc_socket: String,
    #[serde(
        skip_serializing_if = "raw::is_default_scope",
        serialize_with = "raw::serialize_session_scope"
    )]
    pub session_scope: SessionScope,
    pub max_body_bytes: usize,
    pub mitm: MitmSettings,
    pub routes: Vec<RouteConfig>,
}

impl ProxySettings {
    /// Resolves the active session scope: explicit CLI `--session-scope` overrides
    /// `[proxy].session_scope`; when neither is set, default legacy behavior is preserved.
    #[must_use]
    pub fn resolve_session_scope(&self, cli_override: Option<SessionId>) -> SessionScope {
        match cli_override {
            Some(id) => SessionScope::Scoped(id),
            None => self.session_scope.clone(),
        }
    }
}

/// Non-secret diagnostic label describing whether a proxy listener runs in default or scoped mode.
#[must_use]
pub const fn scope_label(scope: &SessionScope) -> &'static str {
    match scope {
        SessionScope::DefaultLegacy => "default",
        SessionScope::Scoped(_) => "scoped",
    }
}

/// Vault memory limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VaultSettings {
    pub ttl_seconds: u64,
    pub max_entries: usize,
}

/// Anti-Spin limits (O(1) consecutive streak detector).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AntiSpinSettings {
    pub trip_threshold: usize,
}

/// Validated runtime configuration loaded from `broxy.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "raw::RawBroxyConfig")]
pub struct BroxyConfig {
    pub profile: Profile,
    pub modules: ModulesConfig,
    pub proxy: ProxySettings,
    pub vault: VaultSettings,
    pub anti_spin: AntiSpinSettings,
    pub compliance: ComplianceConfig,
    pub experimental: ExperimentalConfig,
}

impl Default for BroxyConfig {
    fn default() -> Self {
        Self {
            profile: Profile::Strict,
            modules: ModulesConfig::for_profile(Profile::Strict),
            proxy: ProxySettings {
                listen: "127.0.0.1:8787".to_string(),
                upstream: "https://api.openai.com".to_string(),
                ipc_socket: String::new(),
                session_scope: SessionScope::DefaultLegacy,
                mitm: MitmSettings::default(),
                routes: Vec::new(),
                max_body_bytes: 16 * 1024 * 1024,
            },
            vault: VaultSettings {
                ttl_seconds: 1800,
                max_entries: 4096,
            },
            anti_spin: AntiSpinSettings { trip_threshold: 3 },
            compliance: ComplianceConfig::default(),
            experimental: ExperimentalConfig::default(),
        }
    }
}

/// Configuration parsing and Armored Lock validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Toml(String),
    InvalidValue(String),
    ArmoredLock(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml(msg) => write!(f, "invalid broxy.toml: {msg}"),
            Self::InvalidValue(msg) => write!(f, "invalid config value: {msg}"),
            Self::ArmoredLock(msg) => write!(f, "armored lock violation: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "raw::RawMitmSettings")]
pub struct MitmSettings {
    pub ca_dir: String,
    pub watch_hosts: Vec<String>,
    pub bypass_hosts: Vec<String>,
    pub max_tool_call_bytes: usize,
}

impl Default for MitmSettings {
    fn default() -> Self {
        Self {
            ca_dir: String::new(),
            watch_hosts: Vec::new(),
            bypass_hosts: Vec::new(),
            max_tool_call_bytes: raw::default_tool_limit(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, try_from = "raw::RawRoute")]
pub enum RouteConfig {
    Prefix { prefix: String, upstream: String },
    Host { host: String, upstream: String },
}

impl RouteConfig {
    pub fn compile(&self) -> Result<broxy_proxy::UpstreamRoute, String> {
        use broxy_proxy::{ParsedUpstream, UpstreamRoute};
        let parse = |url: &str| ParsedUpstream::parse(url).map_err(|e| e.to_string());
        match self {
            Self::Prefix { prefix, upstream } if prefix.starts_with('/') => {
                Ok(UpstreamRoute::Prefix {
                    prefix: prefix.clone(),
                    upstream: parse(upstream)?,
                })
            }
            Self::Host { host, upstream } if !host.is_empty() => Ok(UpstreamRoute::Host {
                host: host.clone(),
                upstream: parse(upstream)?,
            }),
            Self::Prefix { .. } | Self::Host { .. } => {
                Err("route requires absolute prefix or nonempty host".into())
            }
        }
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn inspection_modules_only_tighten(a in any::<bool>(), b in any::<bool>(), c in any::<bool>(), d in any::<bool>(), limit in 1usize..100_000) {
            let parse=|m,g,n| BroxyConfig::parse_toml(&format!("[modules]\nmitm_proxy={m}\ntool_guard={g}\n[proxy.mitm]\nmax_tool_call_bytes={n}"));
            let base=parse(a,b,65536)?;
            let overlay=parse(c,d,limit)?;
            let merged=base.merge_overlay_tightening(&overlay);
            prop_assert_eq!(merged.modules.mitm_proxy.is_on(),a || c);
            prop_assert_eq!(merged.modules.tool_guard.is_on(),b || d);
            prop_assert_eq!(merged.proxy.mitm.max_tool_call_bytes,limit.min(65536));
            prop_assert!(base.verify_no_downgrade(&merged).is_ok());
        }
    }
    #[test]
    fn policy_lock_covers_every_serialized_toggle() -> Result<(), Box<dyn std::error::Error>> {
        let owner = BroxyConfig::parse_toml("profile='strict'")?;
        let keys: std::collections::BTreeMap<String, bool> = toml::from_str(&toml::to_string(&owner.modules)?)?;
        assert_eq!(keys.len(), 10);
        for (name, enabled) in keys {
            assert!(enabled);
            let weaker = BroxyConfig::parse_toml(&format!("profile='strict'\n[modules]\n{name}=false"))?;
            let err = owner.verify_no_downgrade(&weaker).expect_err("individual downgrade");
            assert!(err.to_string().contains(&name));
            assert_eq!(owner.merge_overlay_tightening(&weaker).modules, owner.modules);
        }
        Ok(())
    }

    #[test]
    fn legacy_profile_and_ordered_routes() -> Result<(), Box<dyn std::error::Error>> {
        for name in ["dev", "strict"] {
            let cfg = BroxyConfig::parse_toml(&format!("profile = '{name}'"))?;
            assert!(cfg.modules.mitm_proxy.is_on() && cfg.modules.tool_guard.is_on());
        }
        let cfg = BroxyConfig::parse_toml(
            "[[proxy.routes]]\nprefix='/model'\nupstream='https://one.test'\n[[proxy.routes]]\nhost='model.test'\nupstream='https://two.test'",
        )?;
        assert_eq!(cfg.proxy.routes.len(), 2);
        for r in cfg.proxy.routes {
            assert!(r.compile().is_ok());
        }
        Ok(())
    }
}
