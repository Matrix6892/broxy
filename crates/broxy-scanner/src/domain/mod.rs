//! Pure domain modules for Broxy scanner (zero I/O, clocks, or RNG).

pub mod check;
pub mod config;
pub mod diff;
pub mod entropy;
pub mod error;
pub mod fingerprint;
mod lex;
pub mod patterns;
mod pem;
mod runs;
pub mod stream;
mod syntax;
