//! LogZoom error definitions.

use std::fmt;

/// Errors returned by LogZoom storage, slicing, and grep operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogZoomError {
    /// Referenced log handle was not found.
    NotFound(String),
    /// Requested line range was invalid (e.g., 0 or start > end).
    InvalidRange { start: usize, end: usize },
    /// Invalid regex pattern supplied to `log grep`.
    InvalidPattern(String),
}

impl fmt::Display for LogZoomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "log reference not found: {id}"),
            Self::InvalidRange { start, end } => {
                write!(f, "invalid 1-based line range {start}..{end}")
            }
            Self::InvalidPattern(msg) => write!(f, "invalid grep pattern: {msg}"),
        }
    }
}

impl std::error::Error for LogZoomError {}
