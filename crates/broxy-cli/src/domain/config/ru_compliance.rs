//! RU-152FZ compliance policy (`[compliance.ru_152fz]` in `broxy.toml`), Armored Lock
//! effective-policy monotonicity (`P0-11`), explicit liability gate, and Gate-2 / Visual UX.

mod lock;
mod modes;

use broxy_proxy::{RuEgressPolicy, WireMicroTokens};
use modes::free_text_liability_warning;
pub use modes::{FreeTextPolicy, RuEgressMode};
use serde::{Deserialize, Serialize};

use super::{ConfigError, Toggle};

/// Validated `[compliance.ru_152fz]` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ru152FzConfig {
    pub enabled: Toggle,
    pub egress: RuEgressMode,
    pub sovereign_allow_hosts: Vec<String>,
    pub free_text: FreeTextPolicy,
    pub acknowledge_free_text_leak_liability: Toggle,
    pub gate2_socket: String,
    pub visual_socket: String,
    pub visual_timeout_ms: u64,
    pub wire_micro_tokens: Toggle,
    pub draft_only_guard: Toggle,
    pub clinical: Toggle,
    pub contour_read_only: Toggle,
    pub contour_max_rows: u32,
    pub authorized_sinks: Vec<String>,
    pub audit_log_path: String,
}

impl Default for Ru152FzConfig {
    fn default() -> Self {
        Self {
            enabled: Toggle::Off,
            egress: RuEgressMode::RuSovereign,
            sovereign_allow_hosts: Vec::new(),
            free_text: FreeTextPolicy::StrictDrop,
            acknowledge_free_text_leak_liability: Toggle::Off,
            gate2_socket: String::new(),
            visual_socket: String::new(),
            visual_timeout_ms: 15_000,
            wire_micro_tokens: Toggle::Off,
            draft_only_guard: Toggle::On,
            clinical: Toggle::Off,
            contour_read_only: Toggle::Off,
            contour_max_rows: 500,
            authorized_sinks: vec!["1c-odata-local".to_owned()],
            audit_log_path: String::new(),
        }
    }
}

/// Top-level `[compliance]` configuration container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct ComplianceConfig {
    pub ru_152fz: Ru152FzConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawCompliance {
    pub(super) ru_152fz: Option<RawRu152Fz>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawRu152Fz {
    enabled: Option<bool>,
    egress: Option<RuEgressMode>,
    #[serde(default)]
    sovereign_allow_hosts: Vec<String>,
    free_text: Option<FreeTextPolicy>,
    acknowledge_free_text_leak_liability: Option<bool>,
    gate2_socket: Option<String>,
    visual_socket: Option<String>,
    visual_timeout_ms: Option<u64>,
    wire_micro_tokens: Option<bool>,
    draft_only_guard: Option<bool>,
    clinical: Option<bool>,
    contour_read_only: Option<bool>,
    contour_max_rows: Option<u32>,
    authorized_sinks: Option<Vec<String>>,
    audit_log_path: Option<String>,
}

impl Ru152FzConfig {
    pub(super) fn from_raw(raw: Option<RawRu152Fz>) -> Result<Self, ConfigError> {
        let Some(r) = raw else {
            return Ok(Self::default());
        };
        let enabled = Toggle::from_opt_bool(r.enabled, Toggle::Off);
        let egress = r.egress.unwrap_or(RuEgressMode::RuSovereign);
        let free_text = r.free_text.unwrap_or(FreeTextPolicy::StrictDrop);
        let ack = Toggle::from_opt_bool(r.acknowledge_free_text_leak_liability, Toggle::Off);
        let gate2_socket = r.gate2_socket.unwrap_or_default().trim().to_owned();
        let visual_socket = r.visual_socket.unwrap_or_default().trim().to_owned();
        let visual_timeout_ms = r.visual_timeout_ms.unwrap_or(15_000);
        if !(500..=120_000).contains(&visual_timeout_ms) {
            return Err(ConfigError::InvalidValue(
                "compliance.ru_152fz.visual_timeout_ms must be in 500..=120000".into(),
            ));
        }
        let default_micro = if enabled.is_on() {
            Toggle::On
        } else {
            Toggle::Off
        };
        let wire_micro_tokens = Toggle::from_opt_bool(r.wire_micro_tokens, default_micro);
        let draft_only_guard = Toggle::from_opt_bool(r.draft_only_guard, Toggle::On);
        let clinical = Toggle::from_opt_bool(r.clinical, Toggle::Off);
        let contour_read_only = Toggle::from_opt_bool(r.contour_read_only, Toggle::Off);
        let contour_max_rows = r.contour_max_rows.unwrap_or(500);
        if contour_max_rows == 0 || contour_max_rows > 10_000 {
            return Err(ConfigError::InvalidValue(
                "compliance.ru_152fz.contour_max_rows must be in 1..=10000".into(),
            ));
        }
        let authorized_sinks = r
            .authorized_sinks
            .unwrap_or_else(|| vec!["1c-odata-local".to_owned()]);
        for sink in &authorized_sinks {
            broxy_vault::SinkId::parse(sink).map_err(|_| {
                ConfigError::InvalidValue(format!("invalid authorized_sinks entry: `{sink}`"))
            })?;
        }
        let audit_log_path = r.audit_log_path.unwrap_or_default().trim().to_owned();
        if free_text == FreeTextPolicy::AllowAfterGate1 && !ack.is_on() {
            return Err(ConfigError::InvalidValue(free_text_liability_warning(
                &gate2_socket,
            )));
        }
        for host in &r.sovereign_allow_hosts {
            if host.trim().is_empty() || host.contains(char::is_whitespace) {
                return Err(ConfigError::InvalidValue(format!(
                    "invalid sovereign_allow_hosts: `{host}`"
                )));
            }
        }
        Ok(Self {
            enabled,
            egress,
            sovereign_allow_hosts: r.sovereign_allow_hosts,
            free_text,
            acknowledge_free_text_leak_liability: ack,
            gate2_socket,
            visual_socket,
            visual_timeout_ms,
            wire_micro_tokens,
            draft_only_guard,
            clinical,
            contour_read_only,
            contour_max_rows,
            authorized_sinks,
            audit_log_path,
        })
    }

    #[must_use]
    pub fn to_proxy_egress(&self) -> RuEgressPolicy {
        if !self.enabled.is_on() {
            return RuEgressPolicy::Standard;
        }
        match self.egress {
            RuEgressMode::RuSovereign => RuEgressPolicy::RuSovereign {
                allow_hosts: self.sovereign_allow_hosts.clone(),
            },
            RuEgressMode::RuDeidentifiedCloud => RuEgressPolicy::RuDeidentifiedCloud,
        }
    }

    #[must_use]
    pub const fn to_wire_micro_tokens(&self) -> WireMicroTokens {
        if self.wire_micro_tokens.is_on() {
            WireMicroTokens::On
        } else {
            WireMicroTokens::Off
        }
    }

    #[must_use]
    pub fn to_ru_guard_config(&self) -> broxy_proxy::RuGuardConfig {
        use broxy_proxy::{ContourToggle, FreeTextGuardMode, RuGuardConfig};
        let free_text = if !self.gate2_socket.is_empty() {
            FreeTextGuardMode::Gate2UnixSocket(std::path::PathBuf::from(&self.gate2_socket))
        } else {
            match self.free_text {
                FreeTextPolicy::StrictDrop => FreeTextGuardMode::StrictDrop,
                FreeTextPolicy::AllowAfterGate1 => FreeTextGuardMode::AllowAfterGate1Ack,
            }
        };
        RuGuardConfig {
            enabled: if self.enabled.is_on() {
                ContourToggle::On
            } else {
                ContourToggle::Off
            },
            free_text,
            clinical_mode: if self.clinical.is_on() {
                ContourToggle::On
            } else {
                ContourToggle::Off
            },
            wire_micro_tokens: if self.wire_micro_tokens.is_on() {
                ContourToggle::On
            } else {
                ContourToggle::Off
            },
            visual_socket: (!self.visual_socket.is_empty())
                .then(|| std::path::PathBuf::from(&self.visual_socket)),
            visual_timeout_ms: self.visual_timeout_ms,
            authorized_sinks: self.authorized_sinks.clone(),
            audit_log_path: (!self.audit_log_path.is_empty())
                .then(|| std::path::PathBuf::from(&self.audit_log_path)),
            ..RuGuardConfig::default()
        }
    }
}
