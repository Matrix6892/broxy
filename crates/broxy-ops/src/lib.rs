//! Deterministic precision coprocessor (`eq`, `verify-file`, `diff`, `validate`),
//! transactional file rollback, and Anti-Spin loop breaker.

pub mod domain;
pub mod shell;

pub use domain::antispin::{
    AntiSpinConfig, AntiSpinDetector, SpinObservation, SpinState, SpinVerdict,
};
pub use domain::compare::{
    DiffKind, DigestDifference, EqVerdict, HashVerdict, compare_bytes, verify_sha256_bytes,
};
pub use domain::diff::{DiffOutcome, DiffReport, diff_bytes, unified_diff};
pub use domain::error::OpsError;
pub use domain::node::{FsNodeState, RollbackResult, SnapshotMeta};
pub use domain::struct_diff::{Tree, structural_diff_summary};
pub use domain::validate::{FormatKind, ValidationReport, validate_syntax};
pub use shell::fs_ops::{diff_files, read_bounded, verify_file_sha256};
pub use shell::store::{StoreSource, TxStoreLocation, TxStoreResolver};
pub use shell::tx::TxStore;
