//! File verification, comparison, and bounded input adapters.

use std::fs::File;
use std::io;
use std::path::Path;

use super::entry::io_error;
pub use super::file_diff::diff_files;
use super::stream::copy_sha256;
pub use super::stream::read_bounded;
use crate::domain::compare::{decode_sha256_hex, verify_sha256_digest};
use crate::{HashVerdict, OpsError};

/// Reads `path` and verifies its SHA-256 digest against `expected_hex`.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<HashVerdict, OpsError> {
    let file = File::open(path).map_err(|e| io_error(path, e))?;
    let digest = copy_sha256(file, io::sink()).map_err(|e| io_error(path, e))?;
    Ok(verify_sha256_digest(
        digest,
        decode_sha256_hex(expected_hex)?,
    ))
}
