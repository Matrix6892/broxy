//! Scanner errors.

use std::fmt;

use broxy_vault::VaultError;

/// Errors produced during scanner compilation or streaming redaction/rehydration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScannerError {
    /// Failed to compile a DFA/Aho-Corasick pattern table.
    PatternCompile(String),
    /// A detector returned a range outside the UTF-8 input.
    InvalidSpan,
    /// Underlying vault operation failed.
    Vault(VaultError),
    /// Resolved vaulted bytes were not valid UTF-8 for a text stream.
    NonUtf8Replacement(String),
}

impl fmt::Display for ScannerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PatternCompile(msg) => write!(f, "scanner pattern compile error: {msg}"),
            Self::InvalidSpan => f.write_str("scanner produced an invalid UTF-8 span"),
            Self::Vault(err) => write!(f, "scanner vault error: {err}"),
            Self::NonUtf8Replacement(handle) => {
                write!(f, "vaulted bytes for {handle} are not valid UTF-8")
            }
        }
    }
}

impl std::error::Error for ScannerError {}

impl From<VaultError> for ScannerError {
    fn from(value: VaultError) -> Self {
        Self::Vault(value)
    }
}
