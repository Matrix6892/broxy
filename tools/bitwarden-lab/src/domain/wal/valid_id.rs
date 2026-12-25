//! Validated ASCII WAL identifier (`[A-Za-z0-9._-]`, no `|`, `/`, or `..`).

use super::{MAX_WAL_ID_BYTES, WalError};
use serde::{Deserialize, Serialize};

/// Validated non-empty ASCII identifier (`[A-Za-z0-9._-]`, no `|`, no `/`, no `..`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ValidId(String);

impl ValidId {
    /// Parses and validates a WAL operation or item identifier.
    pub fn parse(raw: &str) -> Result<Self, WalError> {
        let len_ok = !raw.is_empty() && raw.len() <= MAX_WAL_ID_BYTES;
        let chars_ok = raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !len_ok || !chars_ok || raw.contains("..") {
            return Err(WalError::InvalidIdentifier);
        }
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ValidId {
    type Error = WalError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<ValidId> for String {
    fn from(value: ValidId) -> Self {
        value.0
    }
}
