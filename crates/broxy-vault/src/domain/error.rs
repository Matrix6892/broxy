//! Vault error definitions.

use std::fmt;

/// Errors returned by vault operations and handle parsing.
#[derive(Clone, PartialEq, Eq)]
pub enum VaultError {
    /// Handle text did not match the `{{ref:...}}` grammar.
    InvalidHandleFormat(String),
    /// Unknown handle type tag.
    UnknownKind(String),
    /// A tainted handle cannot authorize clean resolution.
    TaintedHandle,
    /// A non-`ScopedPii` handle cannot authorize scoped PII resolution.
    NotScopedPii,
    /// Sink identifier did not match the strict ASCII local-sink grammar.
    InvalidSinkId(String),
    /// Target local sink is not permitted by the vault's Armored Lock sink policy.
    SinkNotAuthorized,
    /// Capability was bound to a different sink, vault salt, or retired generation.
    SinkMismatch,
    /// Handle was not found or expired in the vault.
    NotFound(String),
    /// Vault entry limit reached.
    CapacityExceeded { limit: usize },
    /// Attempted to store an empty secret or value.
    EmptyValue,
    /// OS cryptographic randomness source failed.
    EntropyUnavailable(String),
    /// Strict `mlock` policy refused insertion because pages could not be pinned.
    MlockFailed { errno: i32 },
    /// Vault was sealed after a failed burn/reseed transition and cannot accept writes.
    Sealed,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHandleFormat(raw) => write!(f, "invalid ref handle format: {raw}"),
            Self::UnknownKind(tag) => write!(f, "unknown ref handle kind: {tag}"),
            Self::TaintedHandle => f.write_str("tainted handle cannot authorize clean resolution"),
            Self::NotScopedPii => {
                f.write_str("only ScopedPii handles can authorize scoped local resolution")
            }
            Self::InvalidSinkId(raw) => write!(f, "invalid local sink id: {raw}"),
            Self::SinkNotAuthorized => f.write_str("local sink is not authorized by sink policy"),
            Self::SinkMismatch => {
                f.write_str("scoped capability does not match target sink or active generation")
            }
            Self::NotFound(id) => write!(f, "ref handle not found or expired: {id}"),
            Self::CapacityExceeded { limit } => {
                write!(f, "vault capacity exceeded (limit={limit})")
            }
            Self::EmptyValue => write!(f, "cannot store empty value in vault"),
            Self::EntropyUnavailable(msg) => write!(f, "entropy source unavailable: {msg}"),
            Self::MlockFailed { errno } => {
                write!(f, "strict mlock required but OS returned errno={errno}")
            }
            Self::Sealed => f.write_str("vault is sealed due to entropy failure"),
        }
    }
}

impl std::error::Error for VaultError {}

impl fmt::Debug for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHandleFormat(_) => f.write_str("InvalidHandleFormat([REDACTED])"),
            Self::UnknownKind(_) => f.write_str("UnknownKind([REDACTED])"),
            Self::InvalidSinkId(_) => f.write_str("InvalidSinkId([REDACTED])"),
            Self::NotFound(_) => f.write_str("NotFound([REDACTED])"),
            Self::EntropyUnavailable(_) => f.write_str("EntropyUnavailable([REDACTED])"),
            Self::CapacityExceeded { .. }
            | Self::MlockFailed { .. }
            | Self::TaintedHandle
            | Self::NotScopedPii
            | Self::SinkNotAuthorized
            | Self::SinkMismatch
            | Self::EmptyValue
            | Self::Sealed => fmt::Display::fmt(self, f),
        }
    }
}
