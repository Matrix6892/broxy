//! Pure domain modules for LogZoom (zero I/O, clocks, or RNG).

pub mod ansi;
pub mod command;
mod diagnostics;
mod progress;
mod sections;
pub mod digest;
pub mod error;
pub mod json;
pub mod store;
pub mod triage;
pub mod window;
pub use diagnostics::fold_diagnostics;
