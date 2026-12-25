//! Library entry point for `visual-lab` (shared by the CLI binary and integration tests).

pub mod domain;
pub mod shell;

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Usage,
    Export,
    Ocr,
    Oracle,
    Guard,
    Gate2,
    Unverified,
    Vault,
    Reply,
    Restore,
    CanvasOverflow,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Failure {}

pub type Result<T> = std::result::Result<T, Failure>;

#[cfg(test)]
#[path = "../tests/units/mod.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/w3_units/mod.rs"]
mod w3_tests;
