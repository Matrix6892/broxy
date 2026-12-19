//! Single-owner in-memory session vault with monotonic TTL expiration, deduplication,
//! dedicated page-locked storage, and atomic burn-and-reseed transitions.

use std::collections::HashMap;
use std::fmt;
mod clock;
mod leak_check;
mod scoped;
pub use clock::{Millis, MonotonicClock};
pub use leak_check::MIN_VAULT_CHECK_SECRET_LEN;
use sha2::{Digest, Sha256};
use crate::domain::error::VaultError;
use crate::domain::handle::{RefHandle, RefKind};
use crate::domain::salt::SessionSalt;
use crate::domain::scoped::SinkPolicy;
use crate::shell::mlock::{LockStatus, MlockPolicy, MlockedBuffer};

/// Configuration limits for a session vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultConfig {
    /// Entry time-to-live in milliseconds (default 30 minutes).
    pub ttl_ms: u64,
    /// Maximum number of concurrent live entries in RAM.
    pub max_entries: usize,
    /// Whether `mlock` failure rejects insertions ([`MlockPolicy::Strict`]) or falls back.
    pub mlock_policy: MlockPolicy,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            ttl_ms: 30 * 60 * 1000,
            max_entries: 4096,
            mlock_policy: MlockPolicy::BestEffort,
        }
    }
}

/// Non-secret telemetry snapshot of the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultStats {
    pub live_entries: usize,
    pub tainted_entries: usize,
    pub mlocked_entries: usize,
    pub burned_total: usize,
    pub sealed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultLifecycle {
    Active,
    Sealed,
}

struct VaultEntry {
    handle: RefHandle,
    buffer: MlockedBuffer,
    expires_at_ms: Millis,
    dedup_key: [u8; 32],
}

/// Zero-trace single-owner in-memory vault.
pub struct Vault {
    config: VaultConfig,
    sink_policy: SinkPolicy,
    byte_limit: usize,
    retained_bytes: usize,
    lifecycle: VaultLifecycle,
    namespace: Option<std::num::NonZeroU32>,
    generation: u16,
    salt: SessionSalt,
    entries: HashMap<String, VaultEntry>,
    dedup_index: HashMap<[u8; 32], String>,
    burned_total: usize,
}

const MAX_GENERATION: u16 = 0x0fff;

impl Vault {
    /// Checks that a salted write can proceed, including when issuing external log handles.
    pub fn ensure_active(&self) -> Result<(), VaultError> {
        match self.lifecycle {
            VaultLifecycle::Active => Ok(()),
            VaultLifecycle::Sealed => Err(VaultError::Sealed),
        }
    }

    /// Burns before requesting new entropy. A failed source leaves the vault sealed.
    pub fn burn_and_reseed_with(&mut self, fresh_salt: impl FnOnce() -> Result<SessionSalt, VaultError>) -> Result<usize, VaultError> {
        let burned = self.burn();
        let Some(next) = self.generation.checked_add(1).filter(|&g| g <= MAX_GENERATION) else {
            return Err(VaultError::Sealed);
        };
        self.salt = fresh_salt()?;
        self.generation = next;
        self.lifecycle = VaultLifecycle::Active;
        Ok(burned)
    }

    pub fn new(config: VaultConfig) -> Result<Self, VaultError> {
        Ok(Self::with_salt(config, fresh_session_salt()?))
    }

    /// Scoped IDs embed namespace + generation (15/19/23 hex chars, disjoint from legacy 4/8/16).
    pub fn new_scoped(config: VaultConfig, ns: std::num::NonZeroU32) -> Result<Self, VaultError> {
        let mut vault = Self::new(config)?;
        vault.namespace = Some(ns);
        Ok(vault)
    }

    pub fn derive_handle_id(&self, kind: RefKind, value: &[u8], disambiguator: u32) -> String {
        let id = self.salt.derive_hex_id(kind, value, disambiguator);
        match (self.namespace, self.generation, kind) {
            (Some(ns), g, RefKind::Log) => format!("{ns:08x}{g:03x}{disambiguator:08x}{id:.4}"),
            (Some(ns), g, RefKind::Secret | RefKind::Pem | RefKind::Jwt | RefKind::Pii | RefKind::Org | RefKind::Patient | RefKind::Account) => {
                format!("{ns:08x}{g:03x}{id:.8}")
            }
            (Some(ns), g, _) => format!("{ns:08x}{g:03x}{id:.4}"),
            (None, 0, RefKind::Log) => format!("{disambiguator:08x}{id:.8}"),
            (None, 0, _) => id,
            (None, g, RefKind::Log) => format!("{g:03x}{disambiguator:08x}{id:.8}"),
            (None, g, _) => format!("{g:03x}{id:.10}"),
        }
    }

    #[must_use]
    pub fn with_salt(config: VaultConfig, salt: SessionSalt) -> Self {
        Self {
            config,
            sink_policy: SinkPolicy::deny_all(),
            byte_limit: usize::MAX,
            retained_bytes: 0,
            lifecycle: VaultLifecycle::Active,
            namespace: None,
            generation: 0,
            salt,
            entries: HashMap::new(),
            dedup_index: HashMap::new(),
            burned_total: 0,
        }
    }

    /// The daemon assigns each scope the capacity left after accounting for its siblings.
    pub fn set_storage_limits(&mut self, entries: usize, bytes: usize) {
        self.config.max_entries = entries;
        self.byte_limit = bytes;
    }

    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Stores `raw` under a session-salted typed handle, deduplicating identical `(kind, raw)`.
    pub fn put(&mut self, kind: RefKind, raw: &[u8], now_ms: u64) -> Result<RefHandle, VaultError> {
        self.ensure_active()?;
        if raw.is_empty() {
            return Err(VaultError::EmptyValue);
        }
        let dedup_key = compute_dedup_key(kind, raw);
        let prior = self
            .dedup_index
            .get(&dedup_key)
            .and_then(|key| self.entries.get_mut(key));
        let had_prior = prior.is_some();
        let expires_at_ms = Millis::from(now_ms.saturating_add(self.config.ttl_ms));
        if let Some(entry) = prior
            && entry.expires_at_ms > Millis::from(now_ms)
        {
            entry.expires_at_ms = expires_at_ms;
            return Ok(entry.handle.clone());
        }

        let fits_bytes = raw.len() <= self.byte_limit.saturating_sub(self.retained_bytes);
        if had_prior || !fits_bytes || self.entries.len() >= self.config.max_entries {
            self.evict_expired(now_ms);
        }
        if self.entries.len() >= self.config.max_entries {
            return Err(VaultError::CapacityExceeded {
                limit: self.config.max_entries,
            });
        }
        if raw.len() > self.byte_limit.saturating_sub(self.retained_bytes) {
            return Err(VaultError::CapacityExceeded {
                limit: self.byte_limit,
            });
        }
        let handle = self.allocate_unique_handle(kind, raw)?;
        let lookup_key = handle.lookup_key();
        let buffer = MlockedBuffer::try_new(raw, self.config.mlock_policy)?;
        let entry = VaultEntry {
            handle: handle.clone(),
            buffer,
            expires_at_ms,
            dedup_key,
        };
        self.dedup_index.insert(dedup_key, lookup_key.clone());
        self.retained_bytes += raw.len();
        self.entries.insert(lookup_key, entry);
        Ok(handle)
    }

    /// Returns true if `handle` matches a live, unexpired entry actually stored in this vault
    /// with an identical wire string (prevents forged handles or smuggled preview metadata).
    pub fn contains_live(&mut self, handle: &RefHandle, now_ms: u64) -> bool {
        self.live_entry(&handle.lookup_key(), now_ms)
            .is_some_and(|entry| entry.handle == *handle)
    }

    /// Resolves a parsed handle into its exact stored bytes if live and unexpired.
    pub fn resolve(&mut self, handle: &RefHandle, now_ms: u64) -> Result<&[u8], VaultError> {
        let key = handle.lookup_key();
        self.resolve_by_key(&key, now_ms)
    }

    /// Consumes a single-use authorization and checks the current vault lifetime.
    pub fn resolve_clean(&mut self, cap: crate::CleanResolveCap, now_ms: u64) -> Result<&[u8], VaultError> {
        self.resolve(&cap.into_handle(), now_ms)
    }

    /// Parses a raw `{{ref:...}}` handle string and resolves its stored bytes.
    pub fn resolve_str(&mut self, raw_handle: &str, now_ms: u64) -> Result<&[u8], VaultError> {
        let parsed = RefHandle::parse(raw_handle)?;
        self.resolve(&parsed, now_ms)
    }

    /// Resolves by canonical lookup key (`<tag>_<hex_id>`).
    pub fn resolve_by_key(&mut self, lookup_key: &str, now_ms: u64) -> Result<&[u8], VaultError> {
        self.live_entry(lookup_key, now_ms)
            .map(|entry| entry.buffer.as_bytes())
            .ok_or_else(|| VaultError::NotFound(lookup_key.to_string()))
    }

    fn live_entry(&mut self, key: &str, now_ms: u64) -> Option<&VaultEntry> {
        if self
            .entries
            .get(key)
            .is_some_and(|e| e.expires_at_ms <= Millis::from(now_ms))
        {
            self.evict_expired(now_ms);
        }
        self.entries.get(key)
    }

    /// Evicts and zeroizes all entries whose TTL has elapsed at `now_ms`.
    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        for (_, entry) in self
            .entries
            .extract_if(|_, entry| entry.expires_at_ms <= Millis::from(now_ms))
        {
            self.retained_bytes -= entry.buffer.len();
            self.dedup_index.remove(&entry.dedup_key);
            // Dropping the removed entry burns its page-owned buffer.
        }
        let count = before - self.entries.len();
        self.burned_total = self.burned_total.saturating_add(count);
        count
    }

    /// Immediately zeroizes every stored entry, destroys the session salt, and seals the vault.
    pub fn burn(&mut self) -> usize {
        let count = self.entries.len();
        self.entries.clear(); // Dropping each MlockedBuffer burns and releases its own pages.
        self.retained_bytes = 0;
        self.dedup_index.clear();
        self.salt.burn();
        self.lifecycle = VaultLifecycle::Sealed;
        self.burned_total = self.burned_total.saturating_add(count);
        count
    }

    /// Atomic single-transition burn + fresh session reseed.
    /// If fresh OS entropy fails, the vault stays [`VaultLifecycle::Sealed`] and returns `Err`.
    pub fn burn_and_reseed(&mut self) -> Result<usize, VaultError> {
        self.burn_and_reseed_with(fresh_session_salt)
    }

    /// Returns the active session salt (read-only borrow for optional experimental modules).
    #[must_use]
    pub const fn session_salt(&self) -> &SessionSalt {
        &self.salt
    }

    /// Returns non-secret vault statistics.
    #[must_use]
    pub fn stats(&self) -> VaultStats {
        let mut tainted_entries = 0usize;
        let mut mlocked_entries = 0usize;
        for entry in self.entries.values() {
            if entry.handle.is_tainted() {
                tainted_entries += 1;
            }
            if matches!(entry.buffer.lock_status(), LockStatus::Locked) {
                mlocked_entries += 1;
            }
        }
        VaultStats {
            live_entries: self.entries.len(),
            tainted_entries,
            mlocked_entries,
            burned_total: self.burned_total,
            sealed: matches!(self.lifecycle, VaultLifecycle::Sealed),
        }
    }

    fn allocate_unique_handle(&self, kind: RefKind, raw: &[u8]) -> Result<RefHandle, VaultError> {
        for disambiguator in 0u32..256u32 {
            let hex_id = self.derive_handle_id(kind, raw, disambiguator);
            let candidate = RefHandle::build(kind, &hex_id, raw)?;
            if !self.entries.contains_key(&candidate.lookup_key()) {
                return Ok(candidate);
            }
        }
        Err(VaultError::CapacityExceeded {
            limit: self.config.max_entries,
        })
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _burned = self.burn();
    }
}
impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault").field("stats", &self.stats()).finish()
    }
}
fn fresh_session_salt() -> Result<SessionSalt, VaultError> {
    let mut bytes = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut())
        .map_err(|err| VaultError::EntropyUnavailable(err.to_string()))?;
    Ok(SessionSalt::from_bytes(*bytes))
}
fn compute_dedup_key(kind: RefKind, raw: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(kind.tag().as_bytes());
    hasher.update(b":");
    hasher.update(raw);
    hasher.finalize().into()
}
