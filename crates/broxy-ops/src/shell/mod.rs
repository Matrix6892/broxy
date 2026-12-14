//! Effectful filesystem adapters for `broxy-ops` (`verify-file`, transactional rollback).

mod entry;
mod file_diff;
pub mod fs_ops;
pub mod store;
mod stream;
pub mod tx;

/// Effective owner used for private stores, session files and runtime directories.
pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}
