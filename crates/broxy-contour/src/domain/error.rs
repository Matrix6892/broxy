//! Explicit error values for the `broxy-contour` domain and shell layers.
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContourError {
    /// Invalid or malformed EDMX / OData `$metadata` document.
    MalformedMetadata(String),
    /// Invalid field or entity descriptor (empty name, NUL byte, invalid budget).
    InvalidDescriptor(String),
    /// Invalid raw OData HTTP request structure or JSON body.
    MalformedRequest(String),
    /// Integer arithmetic overflow during kopeck or VAT calculation.
    ArithmeticOverflow(&'static str),
    /// Invalid monetary amount or reconciliation configuration.
    InvalidReconcileInput(String),
    /// Bounded I/O or serialization failure in the shell adapter.
    Io(String),
}

impl fmt::Display for ContourError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedMetadata(msg) => write!(f, "malformed metadata: {msg}"),
            Self::InvalidDescriptor(msg) => write!(f, "invalid descriptor: {msg}"),
            Self::MalformedRequest(msg) => write!(f, "malformed request: {msg}"),
            Self::ArithmeticOverflow(ctx) => write!(f, "arithmetic overflow in {ctx}"),
            Self::InvalidReconcileInput(msg) => write!(f, "invalid reconciliation input: {msg}"),
            Self::Io(msg) => write!(f, "contour I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ContourError {}
