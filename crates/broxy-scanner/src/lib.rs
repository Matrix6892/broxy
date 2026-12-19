//! Zero-copy streaming secret, hash/UUID, and anti-fingerprint scanner + rehydrator.

pub mod domain;

use broxy_vault::{RefHandle, RefKind, Vault, VaultError};

pub use domain::check::{
    CheckFinding, CheckReport, FindingKind, PrivacyMode, check_commit_message, check_diff,
    check_parsed_diff, check_text, strip_git_commit_comments,
};
pub use domain::config::{RehydratePolicy, ScanPolicy, ScanToggle};
pub use domain::diff::{AddedLine, DiffHunk, ParsedDiff, parse_unified_diff};
pub use domain::error::ScannerError;
pub use domain::fingerprint::scrub_http_headers;
pub use domain::patterns::{DetectedSpan, ScannerEngine};
pub use domain::stream::{StreamRehydrator, StreamScanner};

/// Scans `text` as a whole and replaces detected spans with vaulted handles.
pub fn redact_text(
    engine: &ScannerEngine,
    policy: &ScanPolicy,
    vault: &mut Vault,
    text: &str,
    now_ms: u64,
) -> Result<String, ScannerError> {
    // Every successful put refreshes expiry to the same (now + session TTL).
    // At this fixed timestamp a live entry cannot be evicted by a later put.
    // Probe on the first reuse to preserve sequential puts for immediate expiry.
    let mut recent = std::collections::HashMap::new();
    let mut reusable = None;
    domain::stream::redact_with(engine, policy, text, |kind: RefKind, bytes, out| {
        let key = (kind, bytes);
        if let Some(handle) = recent.get(&key)
            && *reusable.get_or_insert_with(|| vault.contains_live(handle, now_ms))
        {
            out.push_str(handle.as_str());
            return Ok(());
        }
        let handle = vault.put(kind, bytes, now_ms)?;
        out.push_str(handle.as_str());
        if reusable != Some(false) && recent.len() < 32 {
            recent.insert(key, handle);
        }
        Ok(())
    })
}

/// Rehydrates handles in `text` according to `policy` using `vault`.
pub fn rehydrate_text(
    policy: RehydratePolicy,
    vault: &mut Vault,
    text: &str,
    now_ms: u64,
) -> Result<String, ScannerError> {
    let mut stream = StreamRehydrator::new(policy);
    let mut resolver = |handle: &RefHandle| -> Result<Vec<u8>, VaultError> {
        vault.resolve(handle, now_ms).map(<[u8]>::to_vec)
    };
    let mut out = stream.push_bytes(text.as_bytes(), &mut resolver)?;
    out.push_str(&stream.flush(&mut resolver)?);
    Ok(out)
}
