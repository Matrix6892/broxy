//! Each case names the exact libtest witness used on both the baseline and changed source.
#[macro_use]
mod catalog_ru;
mod catalog;

pub use catalog::CATALOG;

pub struct Mutant {
    pub id: &'static str,
    pub expected_failure: &'static str,
    pub path: &'static str,
    pub before: &'static str,
    pub after: &'static str,
    pub package: &'static str,
    pub target: &'static str,
    pub witness: &'static str,
}

pub const REQUIRED_MUTANT_IDS: &[&str] = &[
    "clean-taint",
    "ttl-expiry",
    "passport-tail",
    "utf8-replacement",
    "clean-rehydration",
    "protected-location",
    "git-clean",
    "sha-match",
    "hex-coordinate",
    "sql-validation",
    "yaml-validation",
    "truncated-end",
    "partial-end",
    "line-number",
    "chunk-budget",
    "chunk-done",
    "receipt-ownership",
    "receipt-complete",
    "staged-receipt",
    "clean-cap",
    "script-approval",
    "snapshot-link",
    "session-capacity",
    "git-no-verify",
    "diff-added-span",
    "vault-min-len",
    "token-generation",
    "vault-oversized-line",
    "env-only-git",
    "ru-connect-no-passthrough",
    "ru-strict-drop-chat",
    "ru-attachment-reject",
    "ru-url-validate",
    "ru-burn-atomic",
    "ru-alias-boundary",
    "contour-perimeter-pin",
    "contour-response-rowcap",
    "gate2-request-id",
    "armored-lock-socket",
    "clinical-semd-ns",
    "contour-odata-forbidden",
    "ru-pii-json-number",
];

pub fn validate(catalog: &[Mutant]) -> Result<(), String> {
    let required: std::collections::BTreeSet<_> = REQUIRED_MUTANT_IDS.iter().copied().collect();
    let present: std::collections::BTreeSet<_> = catalog.iter().map(|m| m.id).collect();
    if catalog.is_empty()
        || present.len() != catalog.len()
        || present != required
        || required.len() != REQUIRED_MUTANT_IDS.len()
    {
        return Err(format!(
            "invalid mutant inventory: missing {:?}, unexpected {:?}, {} rows, {} unique",
            required.difference(&present),
            present.difference(&required),
            catalog.len(),
            present.len()
        ));
    }
    Ok(())
}

pub fn patch(source: &str, mutant: &Mutant) -> Result<String, String> {
    let original = format!("{}\n", mutant.before);
    let changed = format!("{}\n", mutant.after);
    if source
        .split_inclusive('\n')
        .filter(|line| *line == original)
        .count()
        != 1
    {
        return Err(format!(
            "expected exactly one matching line in {}",
            mutant.path
        ));
    }
    Ok(source
        .split_inclusive('\n')
        .map(|line| {
            if line == original {
                changed.as_str()
            } else {
                line
            }
        })
        .collect())
}
