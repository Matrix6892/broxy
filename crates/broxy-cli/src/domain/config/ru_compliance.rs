//! RU-152FZ compliance policy (`[compliance.ru_152fz]` in `broxy.toml`), Armored Lock
//! monotonicity, explicit free-text liability acknowledgement, and Gate-2 UX guidance.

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
    /// Monotonic tightening: `RuSovereign` is strictly tighter than `RuDeidentifiedCloud`.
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

/// Handling of unstructured free-text fields (`Комментарий`, `НазначениеПлатежа`, `Анамнез`)
/// when a local Gate-2 verifier is not installed.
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
    /// Monotonic tightening: `StrictDrop` is strictly tighter than `AllowAfterGate1`.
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
        let default_micro = if enabled.is_on() {
            Toggle::On
        } else {
            Toggle::Off
        };
        let wire_micro_tokens = Toggle::from_opt_bool(r.wire_micro_tokens, default_micro);
        let draft_only_guard = Toggle::from_opt_bool(r.draft_only_guard, Toggle::On);

        if free_text == FreeTextPolicy::AllowAfterGate1 && !ack.is_on() {
            return Err(ConfigError::InvalidValue(
                free_text_liability_warning(&gate2_socket),
            ));
        }

        for host in &r.sovereign_allow_hosts {
            if host.trim().is_empty() || host.contains(char::is_whitespace) {
                return Err(ConfigError::InvalidValue(format!(
                    "invalid compliance.ru_152fz.sovereign_allow_hosts entry: `{host}`"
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
            wire_micro_tokens,
            draft_only_guard,
        })
    }

    /// Monotonic Armored Lock merge: an overlay/agent can ONLY tighten RU-152FZ controls.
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
        let sovereign_allow_hosts = if self.enabled.is_on() {
            self.sovereign_allow_hosts.clone()
        } else {
            overlay.sovereign_allow_hosts.clone()
        };
        let gate2_socket = if !self.gate2_socket.is_empty() {
            self.gate2_socket.clone()
        } else {
            overlay.gate2_socket.clone()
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
        }
    }

    /// Checks whether `candidate` attempts to weaken any policy-owner RU-152FZ control.
    pub fn verify_no_downgrade(&self, candidate: &Self) -> Result<(), ConfigError> {
        if self.enabled.is_on() && !candidate.enabled.is_on() {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.enabled is locked by policy and cannot be disabled".into(),
            ));
        }
        if self.enabled.is_on()
            && self.egress == RuEgressMode::RuSovereign
            && candidate.egress != RuEgressMode::RuSovereign
        {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.egress is locked to `ru_sovereign` and cannot be weakened to foreign cloud".into(),
            ));
        }
        if self.enabled.is_on()
            && self.free_text == FreeTextPolicy::StrictDrop
            && candidate.free_text != FreeTextPolicy::StrictDrop
        {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.free_text is locked to `strict_drop`; install local Gate 2 instead of weakening policy".into(),
            ));
        }
        if self.enabled.is_on()
            && self.draft_only_guard.is_on()
            && !candidate.draft_only_guard.is_on()
        {
            return Err(ConfigError::ArmoredLock(
                "compliance.ru_152fz.draft_only_guard is locked by policy and cannot be disabled".into(),
            ));
        }
        Ok(())
    }

    /// Converts config into the proxy's [`RuEgressPolicy`].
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

    /// Converts config into the proxy's [`WireMicroTokens`] switch.
    #[must_use]
    pub const fn to_wire_micro_tokens(&self) -> WireMicroTokens {
        if self.wire_micro_tokens.is_on() {
            WireMicroTokens::On
        } else {
            WireMicroTokens::Off
        }
    }

    /// Converts config into a live [`broxy_proxy::RuGuardConfig`] for proxy & contour gateway.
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
            clinical_mode: ContourToggle::Off,
            wire_micro_tokens: if self.wire_micro_tokens.is_on() {
                ContourToggle::On
            } else {
                ContourToggle::Off
            },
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

#[cfg(test)]
#[path = "ru_compliance_tests.rs"]
mod tests;
