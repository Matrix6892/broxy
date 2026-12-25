//! Typed error values for clinical timeline, scrubbing, risk gating, and lab digests.

use std::fmt;

/// Error returned by pure domain operations in `broxy-medical`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MedicalError {
    /// Calendar date string does not conform to a supported ISO or Russian format.
    InvalidDate(String),
    /// Calendar date has an out-of-range month or day for its year.
    CalendarOutOfRange { year: i32, month: u8, day: u8 },
    /// Date offset exceeds the supported integer range for relative day markers.
    DateOverflow,
    /// Relative timeline marker (`T+Nd` / `T-Nd`) could not be parsed.
    InvalidRelativeMarker(String),
    /// JSON input could not be parsed.
    InvalidJson(String),
    /// JSON payload does not contain a laboratory observation array.
    MissingObservations,
    /// Numeric lab value or reference bound is missing or non-finite.
    InvalidLabValue(String),
    /// Clinical payload contains an unclosed XML element where a structured header was expected.
    MalformedXml(String),
    /// External cloud egress is blocked by the quasi-identifier risk gate.
    EgressBlocked { score: u16, reason: String },
}

impl fmt::Display for MedicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDate(raw) => write!(f, "invalid clinical date: {raw}"),
            Self::CalendarOutOfRange { year, month, day } => {
                write!(f, "calendar date out of range: {year:04}-{month:02}-{day:02}")
            }
            Self::DateOverflow => write!(f, "relative day offset overflow"),
            Self::InvalidRelativeMarker(raw) => write!(f, "invalid relative marker: {raw}"),
            Self::InvalidJson(msg) => write!(f, "invalid clinical JSON: {msg}"),
            Self::MissingObservations => write!(f, "missing laboratory observations array"),
            Self::InvalidLabValue(msg) => write!(f, "invalid laboratory value: {msg}"),
            Self::MalformedXml(msg) => write!(f, "malformed SEMD XML: {msg}"),
            Self::EgressBlocked { score, reason } => {
                write!(f, "cloud egress blocked (risk={score}): {reason}")
            }
        }
    }
}

impl std::error::Error for MedicalError {}
