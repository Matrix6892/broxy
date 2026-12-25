//! Pure Sans-I/O domain logic for deterministic Russian 152-FZ PII protection.

pub mod audit;
pub mod checksum;
pub mod detectors;
pub mod dictionary;
pub mod encoding;
pub mod error;
pub mod fields;
pub mod homoglyph;
pub mod orthography;
pub mod scoped_sink;
pub mod session_risk;
pub mod tokens;
pub mod types;
