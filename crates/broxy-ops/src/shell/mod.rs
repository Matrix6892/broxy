//! Effectful filesystem adapters for `broxy-ops` (`verify-file`, transactional rollback).

mod entry;
mod file_diff;
pub mod fs_ops;
pub mod store;
mod stream;
pub mod tx;
