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

pub fn filter_mutants(
    catalog: &'static [Mutant],
    packages: Option<&std::collections::BTreeSet<String>>,
) -> Vec<&'static Mutant> {
    match packages {
        None => catalog.iter().collect(),
        Some(allowed) => catalog
            .iter()
            .filter(|m| allowed.contains(m.package))
            .collect(),
    }
}

/// Groups mutants by crate using Longest-Processing-Time-First bin-packing across `slots`
/// logical shards so crate-level incremental artifacts stay maximally warm per shard.
pub fn shard_by_crate(mutants: &[&'static Mutant], slots: usize) -> Vec<Vec<&'static Mutant>> {
    let slot_count = slots.max(1);
    let mut by_pkg: std::collections::BTreeMap<&'static str, Vec<&'static Mutant>> =
        std::collections::BTreeMap::new();
    for &m in mutants {
        by_pkg.entry(m.package).or_default().push(m);
    }
    let mut groups: Vec<(&'static str, Vec<&'static Mutant>)> = by_pkg.into_iter().collect();
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));

    let mut shards: Vec<Vec<&'static Mutant>> = (0..slot_count).map(|_| Vec::new()).collect();
    for (_, group) in groups {
        if let Some(target_shard) = shards.iter_mut().min_by_key(|s| s.len()) {
            target_shard.extend(group);
        }
    }
    shards.retain(|s| !s.is_empty());
    shards
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_sharding_preserves_all_42_mutants_without_splitting_crates() {
        let all: Vec<_> = CATALOG.iter().collect();
        let shards = shard_by_crate(&all, 4);
        assert_eq!(shards.len(), 4);
        let mut seen = std::collections::BTreeSet::new();
        let mut pkg_owner = std::collections::BTreeMap::new();
        for (idx, shard) in shards.iter().enumerate() {
            for m in shard {
                assert!(seen.insert(m.id));
                if let Some(&owner) = pkg_owner.get(m.package) {
                    assert_eq!(owner, idx, "crate {} split across shards", m.package);
                } else {
                    pkg_owner.insert(m.package, idx);
                }
            }
        }
        assert_eq!(seen.len(), CATALOG.len());
    }
}
