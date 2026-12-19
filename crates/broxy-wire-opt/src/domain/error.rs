//! Typed errors for `broxy-wire-opt`.

use std::fmt;

use broxy_vault::VaultError;

/// Errors produced by alias parsing, canonical handle binding, or cache metric computation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireOptError {
    /// Micro-token syntax did not match `@<O|I|P|M|A|H><positive-integer>`.
    InvalidMicroToken(String),
    /// Unknown single-character alias kind prefix.
    UnknownAliasPrefix(char),
    /// Canonical Broxy `{{ref:...}}` handle failed validation.
    InvalidCanonicalRef(VaultError),
    /// Attempted to rebind an already-aliased canonical handle under a different [`AliasKind`](super::cache_alias::AliasKind).
    KindConflict {
        lookup_key: String,
        existing_prefix: char,
        requested_prefix: char,
    },
    /// Monotonic alias counter overflowed `u32::MAX`.
    CounterExhausted(char),
    /// Prefix-cache metrics require at least one turn.
    EmptyTranscript,
}

impl fmt::Display for WireOptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMicroToken(raw) => write!(f, "invalid micro-token: {raw}"),
            Self::UnknownAliasPrefix(ch) => write!(f, "unknown alias prefix: @{ch}"),
            Self::InvalidCanonicalRef(err) => write!(f, "invalid canonical ref handle: {err}"),
            Self::KindConflict {
                lookup_key,
                existing_prefix,
                requested_prefix,
            } => write!(
                f,
                "canonical ref {lookup_key} already bound as @{existing_prefix}, cannot rebind as @{requested_prefix}"
            ),
            Self::CounterExhausted(ch) => write!(f, "alias counter exhausted for @{ch}"),
            Self::EmptyTranscript => f.write_str("cannot compute prefix-cache metrics for empty transcript"),
        }
    }
}

impl std::error::Error for WireOptError {}

impl From<VaultError> for WireOptError {
    fn from(value: VaultError) -> Self {
        Self::InvalidCanonicalRef(value)
    }
}
