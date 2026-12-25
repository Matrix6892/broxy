//! Error types for the Russian 152-FZ deterministic PII engine (Zero-Trace Debug).

use std::fmt;

use broxy_vault::VaultError;

/// Errors returned by `broxy-ru-pii` domain parsing, dictionary building, and session operations.
#[derive(Clone, PartialEq, Eq)]
pub enum RuPiiError {
    /// Underlying `broxy-vault` error.
    Vault(VaultError),
    /// Invalid semantic-preserving token wire syntax or mismatched handle kind.
    InvalidSemanticToken,
    /// Dictionary entry was empty or contained no indexable terms.
    EmptyDictionaryEntity,
    /// `Aho-Corasick` automaton failed to compile.
    AutomatonBuildFailed,
    /// Audit day coordinate did not match `YYYYMMDD` bounds.
    InvalidAuditDay(u32),
    /// Local sink target did not match the compile-time sink type `S::SINK_ID`.
    SinkTypeMismatch,
}

impl From<VaultError> for RuPiiError {
    fn from(value: VaultError) -> Self {
        Self::Vault(value)
    }
}

impl fmt::Display for RuPiiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault(err) => write!(f, "vault error: {err}"),
            Self::InvalidSemanticToken => {
                f.write_str("invalid semantic-preserving PII token syntax or mismatched RefKind")
            }
            Self::EmptyDictionaryEntity => f.write_str("session dictionary entity cannot be empty"),
            Self::AutomatonBuildFailed => {
                f.write_str("failed to build Aho-Corasick session dictionary automaton")
            }
            Self::InvalidAuditDay(day) => {
                write!(f, "invalid UTC audit day coordinate (expected YYYYMMDD): {day}")
            }
            Self::SinkTypeMismatch => {
                f.write_str("runtime SinkId does not match compile-time LocalSink binding")
            }
        }
    }
}

impl fmt::Debug for RuPiiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault(err) => f.debug_tuple("Vault").field(err).finish(),
            Self::InvalidSemanticToken => f.write_str("InvalidSemanticToken"),
            Self::EmptyDictionaryEntity => f.write_str("EmptyDictionaryEntity"),
            Self::AutomatonBuildFailed => f.write_str("AutomatonBuildFailed"),
            Self::InvalidAuditDay(day) => f.debug_tuple("InvalidAuditDay").field(day).finish(),
            Self::SinkTypeMismatch => f.write_str("SinkTypeMismatch"),
        }
    }
}

impl std::error::Error for RuPiiError {}
