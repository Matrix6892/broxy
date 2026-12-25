//! Local sink identifiers, Armored-Lock sink policy, and linear sink-bound PII capability.

use std::collections::BTreeSet;
use std::fmt;

use zeroize::Zeroize;

use super::error::VaultError;
use super::handle::{RefHandle, TaintLevel};
use super::salt::SessionSalt;

/// Maximum ASCII byte length of a validated local [`SinkId`].
pub const MAX_SINK_ID_BYTES: usize = 64;

/// Validated identifier for an authorized local sink (e.g. `1c-odata-local`, `local-user-ui`).
///
/// The validated inner string is private and cannot be constructed without validation.
///
/// ```compile_fail,E0423
/// use broxy_vault::SinkId;
/// let _ = SinkId(String::new());
/// ```
///
/// A validated sink ID cannot be mutated in place.
///
/// ```compile_fail,E0616
/// fn alter(mut sink: broxy_vault::SinkId) { sink.0.clear(); }
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SinkId(String);

impl SinkId {
    /// Parses and validates a local sink identifier (`[a-z0-9][a-z0-9._-]{0,63}`, no `..`).
    pub fn parse(raw: &str) -> Result<Self, VaultError> {
        let bytes = raw.as_bytes();
        let valid_len = !bytes.is_empty() && bytes.len() <= MAX_SINK_ID_BYTES;
        let first_ok = bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let body_ok = bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        });
        if !valid_len || !first_ok || !body_ok || raw.contains("..") {
            return Err(VaultError::InvalidSinkId(raw.to_owned()));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the canonical ASCII sink identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SinkId {
    type Error = VaultError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl AsRef<str> for SinkId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for SinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for SinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SinkId({})", self.0)
    }
}

/// Armored-Lock allowlist of local sinks permitted to resolve [`TaintLevel::ScopedPii`] handles.
///
/// Fail-closed by default: [`SinkPolicy::default`] authorizes zero sinks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SinkPolicy {
    allowed: BTreeSet<SinkId>,
}

impl SinkPolicy {
    /// Creates a fail-closed policy that authorizes no local sinks.
    #[must_use]
    pub const fn deny_all() -> Self {
        Self {
            allowed: BTreeSet::new(),
        }
    }

    /// Builds a policy from an explicit host-configured set of authorized local sinks.
    #[must_use]
    pub fn from_allowed(sinks: impl IntoIterator<Item = SinkId>) -> Self {
        Self {
            allowed: sinks.into_iter().collect(),
        }
    }

    /// Returns true if `sink` is explicitly authorized by this policy.
    #[must_use]
    pub fn allows(&self, sink: &SinkId) -> bool {
        self.allowed.contains(sink)
    }

    /// Monotonically narrows this policy to the intersection with `other` (Armored Lock:
    /// a running session may revoke sinks, never add new ones).
    pub fn restrict_to(&mut self, other: &Self) {
        self.allowed.retain(|sink| other.allowed.contains(sink));
    }

    /// Number of authorized local sinks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.allowed.len()
    }

    /// Returns true when no local sink is authorized.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty()
    }
}

/// Single-use linear capability authorizing resolution of one [`TaintLevel::ScopedPii`] handle
/// exclusively for one bound [`SinkId`] within the active vault salt and generation.
///
/// Only the vault issuer can mint this capability.
///
/// ```compile_fail,E0451
/// use broxy_vault::{RefHandle, ScopedResolveCap, SinkId};
/// fn forge(handle: RefHandle, sink: SinkId) {
///     let _ = ScopedResolveCap { handle, sink, binding_mac: [0; 32] };
/// }
/// ```
///
/// Callers cannot mutate the bound handle or sink.
///
/// ```compile_fail,E0616
/// use broxy_vault::{ScopedResolveCap, SinkId};
/// fn retarget(mut cap: ScopedResolveCap, other: SinkId) { cap.sink = other; }
/// ```
///
/// Capability cannot be cloned or duplicated.
///
/// ```compile_fail,E0599
/// use broxy_vault::ScopedResolveCap;
/// fn duplicate(cap: ScopedResolveCap) { let _ = cap.clone(); }
/// ```
///
/// Linear single-use: a second consumption fails to compile (use of moved value).
///
/// ```compile_fail,E0382
/// use broxy_vault::{ScopedResolveCap, SinkId, Vault};
/// fn twice(cap: ScopedResolveCap, sink: &SinkId, vault: &mut Vault) {
///     let _ = vault.resolve_scoped(cap, sink, 0);
///     let _ = vault.resolve_scoped(cap, sink, 0);
/// }
/// ```
///
/// A `CleanResolveCap` cannot be substituted for a `ScopedResolveCap`.
///
/// ```compile_fail,E0308
/// use broxy_vault::{CleanResolveCap, SinkId, Vault};
/// fn wrong_cap(cap: CleanResolveCap, sink: &SinkId, vault: &mut Vault) {
///     let _ = vault.resolve_scoped(cap, sink, 0);
/// }
/// ```
///
/// A `ScopedResolveCap` cannot be passed to `resolve_clean`.
///
/// ```compile_fail,E0308
/// use broxy_vault::{ScopedResolveCap, Vault};
/// fn leak_via_clean(cap: ScopedResolveCap, vault: &mut Vault) {
///     let _ = vault.resolve_clean(cap, 0);
/// }
/// ```
///
/// A raw `RefHandle` cannot authorize scoped resolution directly.
///
/// ```compile_fail,E0308
/// use broxy_vault::{RefHandle, SinkId, Vault};
/// fn bypass(handle: RefHandle, sink: &SinkId, vault: &mut Vault) {
///     let _ = vault.resolve_scoped(handle, sink, 0);
/// }
/// ```
///
/// Unrestricted raw plaintext resolution does not exist on [`Vault`] (sealed API).
///
/// ```compile_fail,E0599
/// use broxy_vault::{RefHandle, Vault};
/// fn raw_extract(handle: &RefHandle, vault: &mut Vault) {
///     let _ = vault.resolve(handle, 0);
/// }
/// ```
///
/// String-handle plaintext extraction does not exist on [`Vault`].
///
/// ```compile_fail,E0599
/// use broxy_vault::Vault;
/// fn raw_str_extract(vault: &mut Vault) {
///     let _ = vault.resolve_str("{{ref:pii_deadbeef}}", 0);
/// }
/// ```
pub struct ScopedResolveCap {
    handle: RefHandle,
    sink: SinkId,
    binding_mac: [u8; 32],
}

impl ScopedResolveCap {
    /// Pure domain check + cryptographic binding to `(salt, generation, handle, sink)`.
    pub(crate) fn try_mint(
        handle: RefHandle,
        sink: SinkId,
        policy: &SinkPolicy,
        salt: &SessionSalt,
        generation: u16,
    ) -> Result<Self, VaultError> {
        match handle.taint() {
            TaintLevel::Tainted => return Err(VaultError::TaintedHandle),
            TaintLevel::Clean => return Err(VaultError::NotScopedPii),
            TaintLevel::ScopedPii => {}
        }
        if !policy.allows(&sink) {
            return Err(VaultError::SinkNotAuthorized);
        }
        let lookup_key = handle.lookup_key();
        let binding_mac = salt.derive_scoped_cap_mac(generation, &lookup_key, sink.as_str());
        Ok(Self {
            handle,
            sink,
            binding_mac,
        })
    }

    /// Returns the local sink identifier to which this capability is bound.
    #[must_use]
    pub const fn sink(&self) -> &SinkId {
        &self.sink
    }

    /// Verifies sink binding and session-generation MAC in constant time, consuming `self`.
    pub(crate) fn verify_and_into_handle(
        self,
        expected_sink: &SinkId,
        policy: &SinkPolicy,
        salt: &SessionSalt,
        generation: u16,
    ) -> Result<RefHandle, VaultError> {
        if !policy.allows(expected_sink) {
            return Err(VaultError::SinkNotAuthorized);
        }
        if self.sink != *expected_sink {
            return Err(VaultError::SinkMismatch);
        }
        let lookup_key = self.handle.lookup_key();
        let expected_mac =
            salt.derive_scoped_cap_mac(generation, &lookup_key, expected_sink.as_str());
        if !ct_eq_32(&self.binding_mac, &expected_mac) {
            return Err(VaultError::SinkMismatch);
        }
        Ok(self.handle.clone())
    }
}

impl Drop for ScopedResolveCap {
    fn drop(&mut self) {
        self.binding_mac.zeroize();
    }
}

impl fmt::Debug for ScopedResolveCap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedResolveCap")
            .field("kind", &self.handle.kind())
            .field("sink", &self.sink)
            .finish_non_exhaustive()
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
