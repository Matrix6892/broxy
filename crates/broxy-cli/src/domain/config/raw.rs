use super::ru_compliance::{ComplianceConfig, RawCompliance, Ru152FzConfig};
use super::{
    AntiSpinSettings, BroxyConfig, ConfigError, ExperimentalConfig, MitmSettings, ModulesConfig,
    Profile, ProxySettings, RouteConfig, Toggle, VaultSettings,
};
use broxy_proxy::{SessionId, SessionScope};
use serde::{Deserialize, Serialize, Serializer};

impl BroxyConfig {
    /// Parses `broxy.toml` text into a validated [`BroxyConfig`].
    pub fn parse_toml(toml_text: &str) -> Result<Self, ConfigError> {
        let raw: RawBroxyConfig =
            toml::from_str(toml_text).map_err(|err| sanitize_toml_error(toml_text, &err))?;
        Self::try_from(raw)
    }
}

fn sanitize_toml_error(toml_text: &str, err: &toml::de::Error) -> ConfigError {
    let Some(span) = err.span() else {
        return ConfigError::Toml("invalid TOML config".into());
    };
    let start = span.start.min(toml_text.len());
    let Some(prefix) = toml_text.as_bytes().get(..start) else {
        return ConfigError::Toml("invalid TOML config".into());
    };
    let line = prefix
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        .saturating_add(1);
    let col = prefix
        .rsplit(|&b| b == b'\n')
        .next()
        .map_or(1, |row| row.len().saturating_add(1));
    ConfigError::Toml(format!("invalid TOML config at line {line}, column {col}"))
}

#[derive(Default, Deserialize)]
pub(super) struct RawBroxyConfig {
    profile: Option<Profile>,
    modules: Option<super::RawModules>,
    proxy: Option<RawProxy>,
    vault: Option<RawVault>,
    anti_spin: Option<RawAntiSpin>,
    compliance: Option<RawCompliance>,
    experimental: Option<RawExperimental>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProxy {
    listen: Option<String>,
    upstream: Option<String>,
    ipc_socket: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present_session_scope")]
    session_scope: Option<broxy_vault::Zeroizing<String>>,
    max_body_bytes: Option<usize>,
    #[serde(default)]
    mitm: MitmSettings,
    #[serde(default)]
    routes: Vec<RouteConfig>,
}

const SCOPE_TYPE_ERR: &str = "invalid proxy.session_scope: expected a non-empty string";

struct ScopeVisitor;

impl<'de> serde::de::Visitor<'de> for ScopeVisitor {
    type Value = broxy_vault::Zeroizing<String>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a non-empty session scope string")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(broxy_vault::Zeroizing::new(value.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(broxy_vault::Zeroizing::new(value))
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_char<E: serde::de::Error>(self, _: char) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_bytes<E: serde::de::Error>(self, _: &[u8]) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_byte_buf<E: serde::de::Error>(self, _: Vec<u8>) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_some<D: serde::Deserializer<'de>>(self, _: D) -> Result<Self::Value, D::Error> {
        Err(serde::de::Error::custom(SCOPE_TYPE_ERR))
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Err(E::custom(SCOPE_TYPE_ERR))
    }
    fn visit_newtype_struct<D: serde::Deserializer<'de>>(
        self,
        _: D,
    ) -> Result<Self::Value, D::Error> {
        Err(serde::de::Error::custom(SCOPE_TYPE_ERR))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
        Err(serde::de::Error::custom(SCOPE_TYPE_ERR))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
        Err(serde::de::Error::custom(SCOPE_TYPE_ERR))
    }
    fn visit_enum<A: serde::de::EnumAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
        Err(serde::de::Error::custom(SCOPE_TYPE_ERR))
    }
}

fn deserialize_present_session_scope<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<broxy_vault::Zeroizing<String>>, D::Error> {
    deserializer.deserialize_any(ScopeVisitor).map(Some)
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

#[derive(Debug, Default, Serialize, Deserialize)]
struct RawExpToggle {
    enabled: Option<bool>,
}

impl TryFrom<RawBroxyConfig> for BroxyConfig {
    type Error = ConfigError;

    fn try_from(raw: RawBroxyConfig) -> Result<Self, Self::Error> {
        let defaults = Self::default();
        let profile = raw.profile.unwrap_or(defaults.profile);
        let modules = ModulesConfig::for_profile(profile).configure(raw.modules.unwrap_or_default());
        let proxy = parse_proxy_settings(raw.proxy.unwrap_or_default(), defaults.proxy)?;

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

        let compliance = ComplianceConfig {
            ru_152fz: Ru152FzConfig::from_raw(raw.compliance.and_then(|c| c.ru_152fz))?,
        };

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
            compliance,
            experimental,
        })
    }
}

fn parse_proxy_settings(
    rp: RawProxy,
    defaults: ProxySettings,
) -> Result<ProxySettings, ConfigError> {
    let session_scope = match rp.session_scope {
        Some(raw_scope) => SessionScope::Scoped(SessionId::parse(&raw_scope).map_err(|err| {
            ConfigError::InvalidValue(format!("invalid proxy.session_scope: {err}"))
        })?),
        None => defaults.session_scope,
    };
    let proxy = ProxySettings {
        listen: rp.listen.unwrap_or(defaults.listen),
        upstream: rp.upstream.unwrap_or(defaults.upstream),
        ipc_socket: rp.ipc_socket.unwrap_or(defaults.ipc_socket),
        session_scope,
        mitm: rp.mitm,
        routes: rp.routes,
        max_body_bytes: rp.max_body_bytes.unwrap_or(defaults.max_body_bytes),
    };
    proxy
        .listen
        .parse::<core::net::SocketAddr>()
        .map_err(|err| ConfigError::InvalidValue(format!("invalid proxy.listen: {err}")))?;
    broxy_proxy::ParsedUpstream::parse(&proxy.upstream)
        .map_err(|error| ConfigError::InvalidValue(error.to_string()))?;
    if proxy.max_body_bytes == 0 {
        return Err(ConfigError::InvalidValue(
            "proxy.max_body_bytes must be > 0".to_string(),
        ));
    }
    Ok(proxy)
}

pub(super) const fn is_default_scope(scope: &SessionScope) -> bool {
    matches!(scope, SessionScope::DefaultLegacy)
}

pub(super) fn serialize_session_scope<S: Serializer>(
    scope: &SessionScope,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match scope {
        SessionScope::DefaultLegacy => serializer.serialize_none(),
        SessionScope::Scoped(id) => serializer.serialize_str(id.as_str()),
    }
}

pub(super) fn serialize_exp_toggle<S: Serializer>(
    toggle: &Toggle,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    RawExpToggle {
        enabled: Some(toggle.is_on()),
    }
    .serialize(serializer)
}

pub(super) const fn default_tool_limit() -> usize {
    65536
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawMitmSettings {
    #[serde(default)]
    ca_dir: String,
    #[serde(default)]
    watch_hosts: Vec<String>,
    #[serde(default)]
    bypass_hosts: Vec<String>,
    #[serde(default = "default_tool_limit")]
    max_tool_call_bytes: usize,
}

impl TryFrom<RawMitmSettings> for MitmSettings {
    type Error = ConfigError;
    fn try_from(raw: RawMitmSettings) -> Result<Self, Self::Error> {
        if raw.max_tool_call_bytes == 0 {
            return Err(ConfigError::InvalidValue(
                "max_tool_call_bytes must be positive".into(),
            ));
        }
        Ok(Self {
            ca_dir: raw.ca_dir,
            watch_hosts: raw.watch_hosts,
            bypass_hosts: raw.bypass_hosts,
            max_tool_call_bytes: raw.max_tool_call_bytes,
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum RawRoute {
    Prefix { prefix: String, upstream: String },
    Host { host: String, upstream: String },
}

impl TryFrom<RawRoute> for RouteConfig {
    type Error = String;
    fn try_from(raw: RawRoute) -> Result<Self, Self::Error> {
        let route = match raw {
            RawRoute::Prefix { prefix, upstream } => Self::Prefix { prefix, upstream },
            RawRoute::Host { host, upstream } => Self::Host { host, upstream },
        };
        route.compile()?;
        Ok(route)
    }
}
