//! RU-152FZ egress boundary policy (`ru-sovereign` default vs admin-unlocked
//! `ru-deidentified-cloud`) and wire micro-token classification (pure Sans-I/O).

use core::fmt;
use core::net::IpAddr;

use broxy_vault::{RefHandle, RefKind};
use broxy_wire_opt::AliasKind;

/// Built-in sovereign Russian LLM and local/LAN host patterns permitted under `RuSovereign`.
pub const DEFAULT_RU_SOVEREIGN_HOSTS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "::1",
    "*.local",
    "*.internal",
    "*.corp",
    "gigachat.devices.sberbank.ru",
    "ngw.devices.sberbank.ru",
    "llm.api.cloud.yandex.net",
    "foundation-models.api.cloud.yandex.net",
    "api.cloud.ru",
    "*.sbercloud.ru",
    "*.yandexcloud.net",
];

/// Outbound LLM egress posture for the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RuEgressPolicy {
    /// Standard Broxy proxy behavior (RU-152FZ compliance disabled).
    #[default]
    Standard,
    /// Sovereign RF/local contour (default when RU-152FZ compliance is enabled):
    /// blocks all foreign cloud LLM endpoints before dialing TCP/TLS.
    RuSovereign { allow_hosts: Vec<String> },
    /// Admin-unlocked foreign cloud egress strictly through Dual-Boundary redaction.
    RuDeidentifiedCloud,
}

/// Toggle for strictly append-only prompt-cache-stable wire micro-tokens (`@O1`, `@P1`, `@H1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WireMicroTokens {
    #[default]
    Off,
    On,
}

impl WireMicroTokens {
    #[must_use]
    pub const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }
}

/// Reason an outbound host was rejected by [`RuEgressPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressDenial {
    pub host: String,
    pub reason: &'static str,
}

impl fmt::Display for EgressDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "egress to `{}` blocked by {}: switch compliance.ru_152fz.egress to `ru_deidentified_cloud` or add to `sovereign_allow_hosts` in policy config",
            self.host, self.reason
        )
    }
}

impl std::error::Error for EgressDenial {}

impl RuEgressPolicy {
    /// Returns true when RU-152FZ compliance enforcement is active on the proxy.
    #[must_use]
    pub const fn is_ru_compliance_active(&self) -> bool {
        match self {
            Self::Standard => false,
            Self::RuSovereign { .. } | Self::RuDeidentifiedCloud => true,
        }
    }

    /// Evaluates whether dialing `host` is permitted by the active egress posture.
    pub fn check_egress_host(&self, host: &str) -> Result<(), EgressDenial> {
        match self {
            Self::Standard | Self::RuDeidentifiedCloud => Ok(()),
            Self::RuSovereign { allow_hosts } => {
                let normalized = normalize_host(host);
                if normalized.is_empty() {
                    return Err(EgressDenial {
                        host: host.to_owned(),
                        reason: "ru-sovereign egress policy (empty host)",
                    });
                }
                if is_local_or_private_ip(&normalized)
                    || DEFAULT_RU_SOVEREIGN_HOSTS
                        .iter()
                        .any(|pat| host_matches_pattern(&normalized, pat))
                    || allow_hosts
                        .iter()
                        .any(|pat| host_matches_pattern(&normalized, pat))
                {
                    return Ok(());
                }
                Err(EgressDenial {
                    host: normalized,
                    reason: "ru-sovereign egress policy (152-FZ)",
                })
            }
        }
    }
}

/// Maps any canonical Broxy [`RefHandle`] to its prompt-cache-stable [`AliasKind`] prefix.
#[must_use]
pub const fn alias_kind_for_ref(handle: &RefHandle) -> AliasKind {
    match handle.kind() {
        RefKind::Org => AliasKind::Company,
        RefKind::Pii => AliasKind::Person,
        RefKind::Patient => AliasKind::Patient,
        RefKind::Account => AliasKind::BankAccount,
        RefKind::Sha256
        | RefKind::Hash
        | RefKind::Uuid
        | RefKind::Secret
        | RefKind::Pem
        | RefKind::Jwt
        | RefKind::Env
        | RefKind::Log => AliasKind::Hash,
    }
}

/// Immutable 4-line System-Prompt Primer re-exported for proxy/client integration.
#[must_use]
pub const fn wire_system_prompt_primer() -> &'static str {
    broxy_wire_opt::SYSTEM_PROMPT_PRIMER
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.to_ascii_lowercase()
}

fn is_local_or_private_ip(host: &str) -> bool {
    let Ok(ip) = host.parse::<IpAddr>() else {
        return false;
    };
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let pat = normalize_host(pattern);
    if pat.is_empty() {
        return false;
    }
    match pat.strip_prefix('*') {
        Some(suffix) => suffix.starts_with('.') && host.len() > suffix.len() && host.ends_with(suffix),
        None => host == pat,
    }
}
