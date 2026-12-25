//! Strict `MlockPolicy::Strict` vault guard, atomic per-item vault admission, and offline site probe.

use crate::domain::types::{OriginHandle, SecretHandle, SiteStatus};
use crate::shell::importer::ImportError;
use broxy_vault::{
    MlockPolicy, MlockedBuffer, RefHandle, RefKind, SinkPolicy, Vault, VaultConfig, VaultError,
    VaultStats,
};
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

/// Atomic output of inserting one Bitwarden login item's secret material into [`StrictVault`].
pub(crate) struct VaultedItemHandles {
    pub secret: SecretHandle,
    pub has_totp: bool,
    pub origin: Option<OriginHandle>,
}

/// Type-enforced `broxy_vault::Vault` guaranteed to operate strictly under `MlockPolicy::Strict`.
///
/// External callers cannot obtain `&mut Vault` to swap in a `BestEffort` vault:
///
/// ```compile_fail,E0624
/// use bitwarden_lab::shell::importer::StrictVault;
/// fn forge(v: &mut StrictVault) { let _ = v.vault_mut(); }
/// ```
pub struct StrictVault {
    inner: Vault,
    max_entries: usize,
}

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
        let max_entries = cfg.max_entries;
        let vault = Vault::new(cfg)
            .map_err(ImportError::Vault)?
            .with_sink_policy(sink_policy);
        Ok(Self {
            inner: vault,
            max_entries,
        })
    }

    #[must_use]
    pub const fn vault(&self) -> &Vault {
        &self.inner
    }

    pub(crate) const fn vault_mut(&mut self) -> &mut Vault {
        &mut self.inner
    }

    /// Atomically admits an entire login item's `(password, optional totp, optional exact_origin)`
    /// into the vault. Validates non-emptiness, computes the exact count of new non-duplicate
    /// entries, enforces `max_entries`, and pre-verifies `MlockPolicy::Strict` page-locking for
    /// EVERY new entry BEFORE mutating the vault so a secondary write failure (e.g. TOTP after
    /// password at capacity 1) leaves zero partial entries from the failed item while keeping all
    /// previously imported entries intact.
    pub(crate) fn put_item_atomic(
        &mut self,
        password: &[u8],
        totp: Option<&[u8]>,
        exact_origin: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<VaultedItemHandles, ImportError> {
        self.inner.ensure_active().map_err(ImportError::Vault)?;
        let mut group: Vec<(RefKind, &[u8])> = Vec::with_capacity(3);
        group.push((RefKind::Secret, password));
        if let Some(t) = totp {
            group.push((RefKind::Secret, t));
        }
        if let Some(o) = exact_origin {
            group.push((RefKind::Pii, o));
        }
        for &(_, raw) in &group {
            if raw.is_empty() {
                return Err(ImportError::Vault(VaultError::EmptyValue));
            }
        }

        // Evict any expired entries first, then count strictly new (non-duplicate) entries needed.
        let _evicted = self.inner.evict_expired(now_ms);
        let mut unique_new: Vec<(RefKind, &[u8])> = Vec::with_capacity(group.len());
        for &(kind, raw) in &group {
            let dup_in_item = unique_new
                .iter()
                .any(|&(k, b)| k == kind && b == raw);
            if dup_in_item || is_entry_live(&mut self.inner, kind, raw, now_ms) {
                continue;
            }
            unique_new.push((kind, raw));
        }

        let needed = unique_new.len();
        if self.inner.entry_count().saturating_add(needed) > self.max_entries {
            return Err(ImportError::Vault(VaultError::CapacityExceeded {
                limit: self.max_entries,
            }));
        }

        // Pre-probe strict mlock allocation for ALL new entries simultaneously before mutating vault.
        let mut probes: Vec<MlockedBuffer> = Vec::with_capacity(needed);
        for &(_, raw) in &unique_new {
            let buf =
                MlockedBuffer::try_new(raw, MlockPolicy::Strict).map_err(ImportError::Vault)?;
            probes.push(buf);
        }
        drop(probes);

        let sec_raw = self
            .inner
            .put(RefKind::Secret, password, now_ms)
            .map_err(ImportError::Vault)?;
        let secret = SecretHandle::from_ref_handle(sec_raw).map_err(ImportError::Type)?;
        let has_totp = match totp {
            Some(seed) => {
                let _totp_h = self
                    .inner
                    .put(RefKind::Secret, seed, now_ms)
                    .map_err(ImportError::Vault)?;
                true
            }
            None => false,
        };
        let origin = match exact_origin {
            Some(orig) => {
                let pii_raw = self
                    .inner
                    .put(RefKind::Pii, orig, now_ms)
                    .map_err(ImportError::Vault)?;
                Some(OriginHandle::from_ref_handle(pii_raw).map_err(ImportError::Type)?)
            }
            None => None,
        };

        Ok(VaultedItemHandles {
            secret,
            has_totp,
            origin,
        })
    }

    /// Authorizes a `Pending` origin binding against this `StrictVault` without exposing mutable vault replacement.
    pub fn authorize_pending(
        &mut self,
        pending: broxy_gate2d::domain::vault::Pending,
        observed_origin: &str,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        pending.authorize(observed_origin, &mut self.inner, now_ms)
    }

    #[must_use]
    pub fn stats(&self) -> VaultStats {
        self.inner.stats()
    }

    pub fn burn(&mut self) -> usize {
        self.inner.burn()
    }
}

fn is_entry_live(vault: &mut Vault, kind: RefKind, raw: &[u8], now_ms: u64) -> bool {
    let hex_id = vault.derive_handle_id(kind, raw, 0);
    RefHandle::build(kind, &hex_id, raw).is_ok_and(|h| vault.contains_live(&h, now_ms))
}
