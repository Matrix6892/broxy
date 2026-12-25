//! Session salt and deterministic salted handle ID derivation (pure domain logic).

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use super::handle::RefKind;

/// 256-bit per-session cryptographic salt zeroized on drop.
#[derive(Clone)]
pub struct SessionSalt {
    bytes: [u8; 32],
}

impl SessionSalt {
    /// Creates a session salt from caller-supplied random bytes (P6: no RNG in domain).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Derives a lowercase hex handle ID for `(kind, value)` scoped to this session.
    /// Secrets get 8 hex chars (32 bits of salted tag); non-secret refs get 4 hex chars
    /// (with collision suffix handled by the vault if needed).
    #[must_use]
    pub fn derive_hex_id(&self, kind: RefKind, value: &[u8], disambiguator: u32) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.bytes);
        hasher.update(kind.tag().as_bytes());
        hasher.update(b":");
        hasher.update(disambiguator.to_le_bytes());
        hasher.update(b":");
        hasher.update(value);
        let digest = hasher.finalize();

        let byte_count = match kind {
            RefKind::Log => 8usize,
            RefKind::Secret
            | RefKind::Pem
            | RefKind::Jwt
            | RefKind::Pii
            | RefKind::Org
            | RefKind::Patient
            | RefKind::Account => 4usize,
            RefKind::Sha256 | RefKind::Hash | RefKind::Uuid | RefKind::Env => 2usize,
        };
        encode_lower_hex(digest.get(..byte_count).unwrap_or(&[]))
    }

    /// Derives a 4-hex ephemeral persona token suffix for `exp-persona`.
    #[must_use]
    pub fn derive_persona_hex(&self, namespace: &str, normalized_entity: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.bytes);
        hasher.update(b"persona:");
        hasher.update(namespace.as_bytes());
        hasher.update(b":");
        hasher.update(normalized_entity.as_bytes());
        let digest = hasher.finalize();
        encode_lower_hex(digest.get(..2).unwrap_or(&[]))
    }

    /// Derives a 256-bit binding MAC tying a [`crate::ScopedResolveCap`] to this session salt,
    /// vault generation, canonical handle lookup key, and target local sink ID.
    #[must_use]
    pub(crate) fn derive_scoped_cap_mac(
        &self,
        generation: u16,
        lookup_key: &str,
        sink_id: &str,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.bytes);
        hasher.update(b"broxy-scoped-cap-v1:");
        hasher.update(generation.to_le_bytes());
        hasher.update(b":");
        hasher.update(lookup_key.as_bytes());
        hasher.update(b":");
        hasher.update(sink_id.as_bytes());
        hasher.finalize().into()
    }

    /// Explicitly overwrites salt bytes with zeroes.
    pub fn burn(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for SessionSalt {
    fn drop(&mut self) {
        self.burn();
    }
}

impl std::fmt::Debug for SessionSalt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionSalt([REDACTED])")
    }
}

/// Encodes bytes as lowercase hexadecimal without `as` casts (P4).
#[must_use]
pub fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let Some(&c) = HEX.get(hi) {
            out.push(char::from(c));
        }
        if let Some(&c) = HEX.get(lo) {
            out.push(char::from(c));
        }
    }
    out
}
