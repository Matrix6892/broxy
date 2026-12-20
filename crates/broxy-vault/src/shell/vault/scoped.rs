//! Scoped PII resolution and Armored-Lock sink policy methods on [`Vault`].

use super::Vault;
use crate::domain::error::VaultError;
use crate::domain::handle::RefHandle;
use crate::domain::scoped::{ScopedResolveCap, SinkId, SinkPolicy};

impl Vault {
    /// Configures the initial host-owned [`SinkPolicy`] before entering active operation.
    #[must_use]
    pub fn with_sink_policy(mut self, policy: SinkPolicy) -> Self {
        self.sink_policy = policy;
        self
    }

    /// Monotonically restricts the active sink policy (Armored Lock: can only revoke sinks).
    pub fn restrict_sink_policy(&mut self, allowed: &SinkPolicy) {
        self.sink_policy.restrict_to(allowed);
    }

    /// Returns the vault's current sink allowlist.
    #[must_use]
    pub const fn sink_policy(&self) -> &SinkPolicy {
        &self.sink_policy
    }

    /// Constant-time liveness and equality check without returning plaintext bytes.
    pub fn verify_stored_eq(
        &mut self,
        handle: &RefHandle,
        expected: &[u8],
        now_ms: u64,
    ) -> Result<bool, VaultError> {
        let raw = self.resolve_raw(handle, now_ms)?;
        if raw.len() != expected.len() {
            return Ok(false);
        }
        let mut diff = 0u8;
        for (a, b) in raw.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        Ok(diff == 0)
    }

    /// Mints a single-use linear [`ScopedResolveCap`] bound to this vault's active session salt,
    /// generation, `handle` (`ScopedPii` only), and authorized local `sink`.
    pub fn mint_scoped_cap(
        &self,
        handle: RefHandle,
        sink: SinkId,
    ) -> Result<ScopedResolveCap, VaultError> {
        self.ensure_active()?;
        ScopedResolveCap::try_mint(handle, sink, &self.sink_policy, &self.salt, self.generation)
    }

    /// Consumes a single-use [`ScopedResolveCap`], verifies sink authorization, sink match,
    /// cryptographic salt/generation binding, and entry liveness, then returns raw bytes.
    pub fn resolve_scoped(
        &mut self,
        cap: ScopedResolveCap,
        expected_sink: &SinkId,
        now_ms: u64,
    ) -> Result<&[u8], VaultError> {
        self.ensure_active()?;
        let handle = cap.verify_and_into_handle(
            expected_sink,
            &self.sink_policy,
            &self.salt,
            self.generation,
        )?;
        self.resolve_raw(&handle, now_ms)
    }
}
