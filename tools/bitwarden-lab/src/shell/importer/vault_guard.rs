//! Strict `MlockPolicy::Strict` vault guard and offline site reachability probe.

use crate::domain::types::SiteStatus;
use crate::shell::importer::ImportError;
use broxy_vault::{MlockPolicy, SinkPolicy, Vault, VaultConfig, VaultStats};
use std::collections::BTreeMap;

/// Offline site reachability probe (never touches live network).
pub trait SiteProbe {
    fn probe(&self, exact_origin: Option<&str>, etld_plus_one: Option<&str>) -> SiteStatus;
}

/// Deterministic offline lookup table for `SiteStatus`.
#[derive(Debug, Clone, Default)]
pub struct MockSiteProbe {
    by_origin: BTreeMap<String, SiteStatus>,
}

impl MockSiteProbe {
    #[must_use]
    pub const fn from_map(by_origin: BTreeMap<String, SiteStatus>) -> Self {
        Self { by_origin }
    }
}

impl SiteProbe for MockSiteProbe {
    fn probe(&self, exact_origin: Option<&str>, _etld_plus_one: Option<&str>) -> SiteStatus {
        exact_origin
            .and_then(|orig| self.by_origin.get(orig).copied())
            .unwrap_or(SiteStatus::Unknown)
    }
}

/// Type-enforced `broxy_vault::Vault` guaranteed to operate strictly under `MlockPolicy::Strict`.
///
/// External callers cannot obtain `&mut Vault` to swap in a `BestEffort` vault:
///
/// ```compile_fail,E0624
/// use bitwarden_lab::shell::importer::StrictVault;
/// fn forge(v: &mut StrictVault) { let _ = v.vault_mut(); }
/// ```
pub struct StrictVault(Vault);

impl StrictVault {
    /// Creates a new `Vault` under mandatory `MlockPolicy::Strict` with the given `SinkPolicy`.
    pub fn new(sink_policy: SinkPolicy) -> Result<Self, ImportError> {
        let cfg = VaultConfig {
            mlock_policy: MlockPolicy::Strict,
            ..VaultConfig::default()
        };
        Self::from_config(cfg, sink_policy)
    }

    /// Creates a `StrictVault` from `VaultConfig`, rejecting non-`Strict` policies (`BestEffort`).
    pub fn from_config(cfg: VaultConfig, sink_policy: SinkPolicy) -> Result<Self, ImportError> {
        if cfg.mlock_policy != MlockPolicy::Strict {
            return Err(ImportError::StrictMlockRequired);
        }
        let vault = Vault::new(cfg)
            .map_err(ImportError::Vault)?
            .with_sink_policy(sink_policy);
        Ok(Self(vault))
    }

    #[must_use]
    pub const fn vault(&self) -> &Vault {
        &self.0
    }

    pub(crate) const fn vault_mut(&mut self) -> &mut Vault {
        &mut self.0
    }

    /// Authorizes a `Pending` origin binding against this `StrictVault` without exposing mutable vault replacement.
    pub fn authorize_pending(
        &mut self,
        pending: broxy_gate2d::domain::vault::Pending,
        observed_origin: &str,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        pending.authorize(observed_origin, &mut self.0, now_ms)
    }

    #[must_use]
    pub fn stats(&self) -> VaultStats {
        self.0.stats()
    }

    pub fn burn(&mut self) -> usize {
        self.0.burn()
    }
}
