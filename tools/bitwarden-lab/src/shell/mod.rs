//! Side-effecting shell modules (Vault importer, offline HIBP mock, FsJournalStore, WAL rotation, CLI).

pub mod bench;
pub mod cli;
pub mod hibp_mock;
pub mod importer;
pub mod rotation;
pub mod rotation_mocks;
pub mod wal_matrix;
mod wal_matrix_helpers;
mod wal_matrix_tail;
pub mod wal_recover;
pub mod wal_store;
