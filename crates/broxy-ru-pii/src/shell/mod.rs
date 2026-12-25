//! Shell adapters connecting pure `broxy-ru-pii` domain engines with `broxy-vault` RAM storage.

pub mod session;
pub mod wire_bytes;

pub use session::{PseudonymizeOutput, RuPiiSession};
pub use wire_bytes::RawBytesOutcome;
