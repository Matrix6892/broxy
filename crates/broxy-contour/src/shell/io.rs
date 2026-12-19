//! Thin Sans-I/O shell adapter for bounded reading of metadata/ledger files and JSON output.
use crate::domain::error::ContourError;
use crate::domain::reconcile::{LedgerEntry, ReconcileConfig, ReconciliationDigest, reconcile_ledgers};
use crate::domain::schema::{
    ClassificationPolicy, SchemaReport, classify_schema, parse_odata_metadata,
};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024;

/// Reads a UTF-8 file up to `MAX_INPUT_BYTES` fail-closed.
pub fn read_bounded_utf8(path: &Path) -> Result<String, ContourError> {
    let file = File::open(path).map_err(|err| ContourError::Io(err.to_string()))?;
    let mut buf = Vec::new();
    file.take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| ContourError::Io(err.to_string()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_INPUT_BYTES {
        return Err(ContourError::Io(format!(
            "file {} exceeds 4 MiB safety cap",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|err| ContourError::Io(err.to_string()))
}

/// Loads a 1C OData `$metadata` XML file and classifies all entities under `policy`.
pub fn inspect_odata_metadata_file(
    path: &Path,
    policy: ClassificationPolicy,
) -> Result<SchemaReport, ContourError> {
    let xml = read_bounded_utf8(path)?;
    let entities = parse_odata_metadata(&xml)?;
    Ok(classify_schema(&entities, policy))
}

/// Loads two JSON ledger files and runs exact local reconciliation.
pub fn reconcile_ledger_files(
    internal_path: &Path,
    external_path: &Path,
    config: ReconcileConfig,
) -> Result<ReconciliationDigest, ContourError> {
    let internal_raw = read_bounded_utf8(internal_path)?;
    let external_raw = read_bounded_utf8(external_path)?;
    let internal: Vec<LedgerEntry> = serde_json::from_str(&internal_raw)
        .map_err(|err| ContourError::Io(format!("internal ledger JSON: {err}")))?;
    let external: Vec<LedgerEntry> = serde_json::from_str(&external_raw)
        .map_err(|err| ContourError::Io(format!("external ledger JSON: {err}")))?;
    reconcile_ledgers(&internal, &external, config)
}
