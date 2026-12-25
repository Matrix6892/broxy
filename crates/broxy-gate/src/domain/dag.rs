use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageNode {
    pub name: String,
    pub manifest_rel_dir: String,
    pub local_deps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AffectedScope {
    All,
    Packages(BTreeSet<String>),
}

/// Parses NUL-delimited paths from `git diff --name-only -z` / `git ls-files -z`
/// without quote/escape corruption on spaces, quotes, or non-ASCII filenames.
pub fn parse_nul_paths(raw: &str) -> Vec<String> {
    raw.split('\0')
        .filter(|entry| !entry.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub fn affected_packages(nodes: &[PackageNode], changed_files: &[String]) -> AffectedScope {
    if changed_files.is_empty() {
        return AffectedScope::Packages(BTreeSet::new());
    }

    let mut direct = BTreeSet::new();
    for raw in changed_files {
        let norm = raw.trim_start_matches("./");
        let mut matched_crate = false;
        for node in nodes {
            let prefix = node.manifest_rel_dir.trim_end_matches('/');
            if norm == prefix
                || norm
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                direct.insert(node.name.clone());
                matched_crate = true;
            }
        }
        // Conservative fail-safe: ANY changed file outside known workspace crate subdirectories
        // (shared fixtures, root manifests, scripts, configs) triggers ALL workspace crates & mutants.
        if !matched_crate {
            return AffectedScope::All;
        }
    }

    let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in nodes {
        for dep in &node.local_deps {
            rev.entry(dep.as_str())
                .or_default()
                .push(node.name.as_str());
        }
    }

    let mut closure = direct.clone();
    let mut queue: VecDeque<String> = direct.into_iter().collect();
    while let Some(pkg) = queue.pop_front() {
        if let Some(dependents) = rev.get(pkg.as_str()) {
            for &dep in dependents {
                if closure.insert(dep.to_owned()) {
                    queue.push_back(dep.to_owned());
                }
            }
        }
    }
    AffectedScope::Packages(closure)
}

/// Higher value = scheduled earlier (Longest-Job-First) for parallel direct binary execution.
pub fn longest_job_priority(target: &str) -> u8 {
    match target {
        "scanner_props" => 100,
        "proxy_e2e" => 95,
        "checksum_props" => 90,
        "logzoom_props" => 88,
        "astra_cloud_envelope_props"
        | "astra_contour_gate2_props"
        | "astra_session_burn_props" => 85,
        "vault_props" | "ops_props" | "contour_props" => 80,
        "armored_lock_props" | "session_props" | "clinical_isolation_props" => 78,
        "timeline_properties" | "ast_guard_tests" | "command_boundaries" => 74,
        "ru_compliance_e2e" | "check_git_e2e" | "cli_e2e" | "contour_gateway_e2e" => 70,
        "bmc_install" | "bmc_tx" | "bmc_vault_sessions" => 65,
        name if name.ends_with("_props") => 60,
        name if name.starts_with("dst_") => 55,
        _ => 20,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph() -> Vec<PackageNode> {
        vec![
            PackageNode {
                name: "broxy-vault".into(),
                manifest_rel_dir: "crates/broxy-vault".into(),
                local_deps: vec![],
            },
            PackageNode {
                name: "broxy-ru-pii".into(),
                manifest_rel_dir: "crates/broxy-ru-pii".into(),
                local_deps: vec!["broxy-vault".into()],
            },
            PackageNode {
                name: "broxy-proxy".into(),
                manifest_rel_dir: "crates/broxy-proxy".into(),
                local_deps: vec!["broxy-vault".into(), "broxy-ru-pii".into()],
            },
            PackageNode {
                name: "broxy-gate".into(),
                manifest_rel_dir: "crates/broxy-gate".into(),
                local_deps: vec![],
            },
        ]
    }

    #[test]
    fn computes_reverse_transitive_closure() {
        let out = affected_packages(
            &graph(),
            &["crates/broxy-vault/src/domain/handle.rs".into()],
        );
        assert_eq!(
            out,
            AffectedScope::Packages(BTreeSet::from([
                "broxy-vault".into(),
                "broxy-ru-pii".into(),
                "broxy-proxy".into(),
            ]))
        );
    }

    #[test]
    fn leaf_crate_stays_isolated() {
        let out = affected_packages(&graph(), &["crates/broxy-gate/src/shell/mod.rs".into()]);
        assert_eq!(
            out,
            AffectedScope::Packages(BTreeSet::from(["broxy-gate".into()]))
        );
    }

    #[test]
    fn workspace_root_manifest_triggers_full_scope() {
        assert_eq!(
            affected_packages(&graph(), &["Cargo.lock".into()]),
            AffectedScope::All
        );
    }

    #[test]
    fn shared_fixture_or_non_crate_path_falls_back_to_all() {
        assert_eq!(
            affected_packages(&graph(), &["tools/bench_v2/eval_v2.py".into()]),
            AffectedScope::All
        );
        assert_eq!(
            affected_packages(
                &graph(),
                &[
                    "crates/broxy-gate/src/shell/mod.rs".into(),
                    "fixtures/shared_policy.json".into(),
                ]
            ),
            AffectedScope::All
        );
    }

    #[test]
    fn nul_delimited_quoted_and_utf8_paths_match_crates_without_escaping() {
        let raw = "crates/broxy-gate/src/\"quoted\" тест.rs\0crates/broxy-vault/src/a b.rs\0";
        let paths = parse_nul_paths(raw);
        assert_eq!(paths.len(), 2);
        assert_eq!(
            affected_packages(&graph(), &paths),
            AffectedScope::Packages(BTreeSet::from([
                "broxy-gate".into(),
                "broxy-vault".into(),
                "broxy-ru-pii".into(),
                "broxy-proxy".into(),
            ]))
        );
        let non_crate = parse_nul_paths("docs/\"quoted\" fixture.md\0");
        assert_eq!(affected_packages(&graph(), &non_crate), AffectedScope::All);
    }

    #[test]
    fn empty_changed_list_yields_empty_scope() {
        assert_eq!(
            affected_packages(&graph(), &[]),
            AffectedScope::Packages(BTreeSet::new())
        );
    }
}
