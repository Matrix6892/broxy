//! Errors for deterministic coprocessor and transactional rollback.

use std::fmt;

/// Errors returned by `broxy-ops` pure predicates and filesystem transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpsError {
    /// Expected SHA-256 string was not 64 valid hex characters.
    InvalidSha256(String),
    /// Unknown validation format name.
    UnknownFormat(String),
    /// Snapshot ID or latest transaction not found.
    SnapshotNotFound(String),
    /// Filesystem I/O failed during snapshot, restore, or file verification.
    Io { path: String, message: String },
    /// Corrupted transaction manifest JSON.
    CorruptManifest(String),
    /// Snapshot blob failed SHA-256 integrity verification before rollback.
    CorruptSnapshot {
        tx_id: String,
        expected_sha256: String,
        actual_sha256: String,
    },
}

impl fmt::Display for OpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSha256(raw) => write!(f, "invalid 64-char hex SHA-256: {raw}"),
            Self::UnknownFormat(fmt_name) => {
                write!(f, "unknown validation format `{fmt_name}` (expected json|yaml|toml|sql)")
            }
            Self::SnapshotNotFound(id) => write!(f, "rollback snapshot not found: {id}"),
            Self::Io { path, message } => write!(f, "I/O error on `{path}`: {message}"),
            Self::CorruptManifest(msg) => write!(f, "corrupt transaction manifest: {msg}"),
            Self::CorruptSnapshot {
                tx_id,
                expected_sha256,
                actual_sha256,
            } => write!(
                f,
                "corrupt snapshot `{tx_id}`: expected sha256={expected_sha256}, actual={actual_sha256}; target untouched"
            ),
        }
    }
}

impl std::error::Error for OpsError {}
