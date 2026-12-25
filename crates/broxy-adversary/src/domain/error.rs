//! Typed error values for `broxy-adversary` (P2: failure as value).

use std::fmt;

/// Domain and simulation errors emitted by `broxy-adversary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdversaryError {
    /// A requested `CaseId` is outside the exact combinatorial space `[0, TOTAL_CASES)`.
    CaseIdOutOfRange { case_id: u128, space_size: u128 },
    /// An axis index is outside the valid variant count of that axis.
    AxisIndexOutOfRange {
        axis: &'static str,
        index: usize,
        cardinality: usize,
    },
    /// Invalid environment variable value in shell runner.
    InvalidEnvVar { name: &'static str, detail: String },
    /// Underlying `broxy-scanner` engine initialization or scanning error.
    ScannerFailure(String),
    /// Underlying `broxy-vault` handle construction error.
    VaultFailure(String),
    /// Serialization error while formatting a report.
    SerializationFailure(String),
}

impl fmt::Display for AdversaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CaseIdOutOfRange {
                case_id,
                space_size,
            } => write!(
                f,
                "case_id {case_id} is out of range for factor space of size {space_size}"
            ),
            Self::AxisIndexOutOfRange {
                axis,
                index,
                cardinality,
            } => write!(
                f,
                "axis {axis} index {index} out of range (cardinality {cardinality})"
            ),
            Self::InvalidEnvVar { name, detail } => {
                write!(f, "invalid environment variable {name}: {detail}")
            }
            Self::ScannerFailure(msg) => write!(f, "scanner failure: {msg}"),
            Self::VaultFailure(msg) => write!(f, "vault failure: {msg}"),
            Self::SerializationFailure(msg) => write!(f, "serialization failure: {msg}"),
        }
    }
}

impl std::error::Error for AdversaryError {}
