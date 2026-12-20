//! RU-152FZ compliance policy (`[compliance.ru_152fz]` in `broxy.toml`), Armored Lock
//! effective-policy monotonicity (`P0-11`), explicit liability gate, and Gate-2 UX guidance.

use broxy_proxy::{RuEgressPolicy, WireMicroTokens};
use serde::{Deserialize, Serialize};

use super::{ConfigError, Toggle};

/// Outbound LLM egress posture under RU-152FZ compliance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuEgressMode {
    /// Default out of the box (1B): RF LLM providers and local/LAN models only.
    #[default]
    RuSovereign,
    /// Admin-unlocked 1-line switch: foreign frontier clouds strictly through Dual-Boundary.
    RuDeidentifiedCloud,
}

impl RuEgressMode {
    #[must_use]
    pub const fn tighten(self, other: Self) -> Self {
        match (self, other) {
            (Self::RuSovereign, _) | (_, Self::RuSovereign) => Self::RuSovereign,
            (Self::RuDeidentifiedCloud, Self::RuDeidentifiedCloud) => Self::RuDeidentifiedCloud,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuSovereign => "ru_sovereign",
            Self::RuDeidentifiedCloud => "ru_deidentified_cloud",
        }
    }
}

/// Handling of unstructured free-text fields when a local Gate-2 verifier is not installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FreeTextPolicy {
    /// Default (3A): drop/fold unstructured free-text fields fail-closed (0% leaks without GPU).
    #[default]
    StrictDrop,
    /// Opt-in (3B): pass free-text after Gate 1+ with explicit legal liability acknowledgement.
    AllowAfterGate1,
}

impl FreeTextPolicy {
    #[must_use]
    pub const fn tighten(self, other: Self) -> Self {
        match (self, other) {
            (Self::StrictDrop, _) | (_, Self::StrictDrop) => Self::StrictDrop,
            (Self::AllowAfterGate1, Self::AllowAfterGate1) => Self::AllowAfterGate1,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictDrop => "strict_drop",
            Self::AllowAfterGate1 => "allow_after_gate1",
        }
    }
}

/// Validated `[compliance.ru_152fz]` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ru152FzConfig {
    pub enabled: Toggle,
    pub egress: RuEgressMode,
    pub sovereign_allow_hosts: Vec<String>,
    pub free_text: FreeTextPolicy,
    pub acknowledge_free_text_leak_liability: Toggle,
    pub gate2_socket: String,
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
        let default_micro = if enabled.is_on() { Toggle::On } else { Toggle::Off };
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
        let authorized_sinks = r.authorized_sinks.unwrap_or_else(|| vec!["1c-odata-local".to_owned()]);
        for sink in &authorized_sinks {
            broxy_vault::SinkId::parse(sink).map_err(|_| {
                ConfigError::InvalidValue(format!("invalid authorized_sinks entry: `{sink}`"))
            })?;
        }
        let audit_log_path = r.audit_log_path.unwrap_or_default().trim().to_owned();
        if free_text == FreeTextPolicy::AllowAfterGate1 && !ack.is_on() {
            return Err(ConfigError::InvalidValue(free_text_liability_warning(&gate2_socket)));
        }
        for host in &r.sovereign_allow_hosts {
            if host.trim().is_empty() || host.contains(char::is_whitespace) {
                return Err(ConfigError::InvalidValue(format!("invalid sovereign_allow_hosts: `{host}`")));
            }
        }
        Ok(Self {
            enabled, egress, sovereign_allow_hosts: r.sovereign_allow_hosts, free_text,
            acknowledge_free_text_leak_liability: ack, gate2_socket, wire_micro_tokens,
            draft_only_guard, clinical, contour_read_only, contour_max_rows,
            authorized_sinks, audit_log_path,
        })
    }

    /// Monotonic Armored Lock merge (`P0-11`): an overlay can ONLY tighten effective RU controls.
    /// An owner's `StrictDrop` (no `gate2_socket`) can NEVER have a caller `gate2_socket` injected.
    #[must_use]
    pub fn tighten(&self, overlay: &Self) -> Self {
        let enabled = self.enabled.or_tighter(overlay.enabled);
        let egress = if self.enabled.is_on() {
            self.egress.tighten(overlay.egress)
        } else {
            overlay.egress
        };
        let free_text = if self.enabled.is_on() {
            self.free_text.tighten(overlay.free_text)
        } else {
            overlay.free_text
        };
        // P0-11: Only policy owner may authorize a Gate-2 socket when RU compliance is active.
        // An overlay may clear a socket (tightening to StrictDrop), never introduce or swap one.
        let gate2_socket = if self.enabled.is_on() {
            if overlay.gate2_socket.is_empty() && overlay.free_text == FreeTextPolicy::StrictDrop && !self.gate2_socket.is_empty() {
                String::new()
            } else {
                self.gate2_socket.clone()
            }
        } else {
            overlay.gate2_socket.clone()
        };
        let sovereign_allow_hosts = if self.enabled.is_on() {
            self.sovereign_allow_hosts.clone()
        } else {
            overlay.sovereign_allow_hosts.clone()
        };
        let authorized_sinks = if self.enabled.is_on() {
            self.authorized_sinks
                .iter()
                .filter(|s| overlay.authorized_sinks.contains(s))
                .cloned()
                .collect()
        } else {
            overlay.authorized_sinks.clone()
        };
        let audit_log_path = if !self.audit_log_path.is_empty() {
            self.audit_log_path.clone()
        } else {
            overlay.audit_log_path.clone()
        };
        Self {
            enabled,
            egress,
            sovereign_allow_hosts,
            free_text,
            acknowledge_free_text_leak_liability: if free_text == FreeTextPolicy::StrictDrop {
                Toggle::Off
            } else {
                self.acknowledge_free_text_leak_liability
                    .or_tighter(overlay.acknowledge_free_text_leak_liability)
            },
            gate2_socket,
            wire_micro_tokens: self.wire_micro_tokens.or_tighter(overlay.wire_micro_tokens),
            draft_only_guard: self.draft_only_guard.or_tighter(overlay.draft_only_guard),
            clinical: self.clinical.or_tighter(overlay.clinical),
            contour_read_only: self.contour_read_only.or_tighter(overlay.contour_read_only),
            contour_max_rows: self.contour_max_rows.min(overlay.contour_max_rows),
            authorized_sinks,
            audit_log_path,
        }
    }

    /// Rejects any attempt by a caller config to weaken the policy owner's effective RU controls.
    pub fn verify_no_downgrade(&self, candidate: &Self) -> Result<(), ConfigError> {
        if self.enabled.is_on() && !candidate.enabled.is_on() {
            return Err(ConfigError::ArmoredLock("compliance.ru_152fz.enabled is locked".into()));
        }
        if !self.enabled.is_on() { return Ok(()); }
        if self.egress == RuEgressMode::RuSovereign && candidate.egress != RuEgressMode::RuSovereign {
            return Err(ConfigError::ArmoredLock("compliance.ru_152fz.egress is locked to `ru_sovereign`".into()));
        }
        // P0-11: Compare effective free-text execution policy (StrictDrop > Gate2(owner) > 3B).
        if self.free_text == FreeTextPolicy::StrictDrop && self.gate2_socket.is_empty()
            && (candidate.free_text != FreeTextPolicy::StrictDrop || !candidate.gate2_socket.is_empty())
        {
            return Err(ConfigError::ArmoredLock("compliance.ru_152fz effective free-text policy is locked to `strict_drop`".into()));
        }
        if !self.gate2_socket.is_empty() && !candidate.gate2_socket.is_empty() && candidate.gate2_socket != self.gate2_socket {
            return Err(ConfigError::ArmoredLock("compliance.ru_152fz.gate2_socket is owner-pinned".into()));
        }
        if self.draft_only_guard.is_on() && !candidate.draft_only_guard.is_on() {
            return Err(ConfigError::ArmoredLock("compliance.ru_152fz.draft_only_guard is locked".into()));
        }
        if self.clinical.is_on() && !candidate.clinical.is_on() {
            return Err(ConfigError::ArmoredLock("compliance.ru_152fz.clinical is locked".into()));
        }
        if self.contour_read_only.is_on() && !candidate.contour_read_only.is_on() {
            return Err(ConfigError::ArmoredLock("compliance.ru_152fz.contour_read_only is locked".into()));
        }
        if candidate.contour_max_rows > self.contour_max_rows {
            return Err(ConfigError::ArmoredLock("compliance.ru_152fz.contour_max_rows cannot exceed owner limit".into()));
        }
        Ok(())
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
        if self.wire_micro_tokens.is_on() { WireMicroTokens::On } else { WireMicroTokens::Off }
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
            enabled: if self.enabled.is_on() { ContourToggle::On } else { ContourToggle::Off },
            free_text,
            clinical_mode: if self.clinical.is_on() { ContourToggle::On } else { ContourToggle::Off },
            wire_micro_tokens: if self.wire_micro_tokens.is_on() { ContourToggle::On } else { ContourToggle::Off },
            authorized_sinks: self.authorized_sinks.clone(),
            audit_log_path: (!self.audit_log_path.is_empty()).then(|| std::path::PathBuf::from(&self.audit_log_path)),
            ..RuGuardConfig::default()
        }
    }
}

fn free_text_liability_warning(gate2_socket: &str) -> String {
    let gate2_hint = if gate2_socket.is_empty() {
        "Установите локальный модуль Gate 2 (ONNX NER + Qwen3-1.7B/4B по Unix-сокету, см. docs/rfc/003-gate2-slm-second-opinion.md и стенд tools/gate2_eval/eval_gate2.py) и задайте `gate2_socket = \"/run/broxy/gate2.sock\"`"
    } else {
        "Проверьте готовность локального Gate 2 через `broxy doctor` и оставьте `free_text = \"strict_drop\"` до подтверждения готовности сокета"
    };
    format!(
        "compliance.ru_152fz.free_text = \"allow_after_gate1\" отклонено (fail-closed): \
         пропуск свободных текстовых полей (Комментарий, НазначениеПлатежа, Анамнез) без локального Gate 2 \
         несёт риск утечки неизвестных базе ФИО и косвенных квази-идентификаторов по 152-ФЗ / 323-ФЗ. \
         Рекомендуемый безопасный путь: {gate2_hint}. \
         Если администратор политики осознанно принимает юридическую ответственность за возможную утечку на себя, \
         явно добавьте в [compliance.ru_152fz]: acknowledge_free_text_leak_liability = true"
    )
}
