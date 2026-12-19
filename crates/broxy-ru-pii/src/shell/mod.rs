//! Shell adapters connecting pure `broxy-ru-pii` domain engines with `broxy-vault` RAM storage.

pub mod session;

pub use session::{PseudonymizeOutput, RuPiiSession};
