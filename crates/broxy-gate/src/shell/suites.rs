mod exec;

use super::{
    RunSettings,
    build_graph::{CompiledSuite, WorkspaceGraph},
    inventory::{self, INVENTORY_VERSION},
    process::{Result, cargo_with_target, checked},
};
use crate::domain::{cli::Options, dag::longest_job_priority, report::Status};
use exec::{SuiteJob, passed_only, run_jobs, run_unit_bins};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

const RELATIONS: &[(&str, &str, &str)] = &[
    (
        "broxy-scanner",
        "scanner_props",
        "streaming_one_byte_splits_match_whole_scan_and_zero_leak",
    ),
    (
        "broxy-ast",
        "git_armored_lock",
        "metamorphic_shell_and_argv_parity_for_git_policy",
    ),
    ("broxy-ast", "semantic_effects", "labeled_file_effects"),
    (
        "broxy-ops",
        "tx_nodes",
        "removes_a_new_dangling_link_exactly_once",
    ),
    (
        "broxy-vault",
        "vault_props",
        "prop_built_passport_handles_always_round_trip_through_parse_and_extract",
    ),
    (
        "broxy-medical",
        "clinical_isolation_props",
        "prop_fhir_references_stripped_and_multi_patient_bundle_risk_is_order_invariant",
    ),
];

fn record(checks: &mut Vec<Value>, name: &str, result: Result<Value>) {
    checks.push(match result {
        Ok(detail) => json!({"name": name, "status": "pass", "detail": detail}),
        Err(e) => json!({"name": name, "status": "fail", "error": e.to_string()}),
    });
}
fn run_layer_a_extras(
    root: &Path,
    opts: &Options,
    graph: &WorkspaceGraph,
    cfg: &RunSettings,
    checks: &mut Vec<Value>,
) -> Result<()> {
    let scope = cfg.affected.as_ref();
    if scope.is_some_and(BTreeSet::is_empty) {
        return Ok(());
    }
    let mut cmd = cargo_with_target(root, &cfg.target_dir, "test", cfg.linker_flag);
    cmd.args(["--doc", "--message-format=json"])
        .env("PROPTEST_CASES", opts.cases.to_string())
        .env("BROXY_GATE_CASES", opts.cases.to_string())
        .env("PROPTEST_RNG_SEED", opts.seed.to_string())
        .env("BROXY_DST_SEED", opts.seed.to_string());
    match scope {
        None => {
            cmd.arg("--workspace");
        }
        Some(pkgs) => {
            for pkg in pkgs {
                cmd.args(["-p", pkg]);
            }
        }
    }
    let out = checked(&mut cmd)?;
    let min_doc = if scope.is_none() { 40 } else { 0 };
    let doc_res = passed_only(&out.stdout, min_doc)
        .map(|n| json!({"passed": n, "budget_mode": "gate_cases"}));
    record(checks, "workspace_doctests", doc_res);

    let member_srcs = graph.member_srcs(scope);
    record(
        checks,
        "diagnostic_codes",
        super::probes::verify(
            root,
            &graph.members,
            &member_srcs,
            &out.stdout,
            scope.is_none(),
            cfg.jobs,
        ),
    );
    Ok(())
}

fn check_inventory_completeness(
    all_targets: &BTreeSet<(String, String)>,
    scope: Option<&BTreeSet<String>>,
) -> Result<Value> {
    let scoped: Vec<&(String, String)> = all_targets
        .iter()
        .filter(|(pkg, _)| scope.is_none_or(|s| s.contains(pkg)))
        .collect();
    let mut missing_required = Vec::new();
    for layer in ['A', 'B', 'C', 'D', 'E'] {
        for &(pkg, target) in inventory::required(layer)? {
            if scope.is_none_or(|s| s.contains(pkg))
                && !all_targets.contains(&(pkg.to_owned(), target.to_owned()))
            {
                missing_required.push(format!("{pkg}/{target}"));
            }
        }
    }
    if !missing_required.is_empty() {
        return Err(format!("missing required workspace test targets: {missing_required:?}").into());
    }
    let uncovered: Vec<String> = scoped
        .iter()
        .filter(|(pkg, target)| !inventory::is_covered(pkg, target))
        .map(|(pkg, target)| format!("{pkg}/{target}"))
        .collect();
    if !uncovered.is_empty() {
        return Err(format!("uncovered workspace test targets: {uncovered:?}").into());
    }
    let dynamic_targets: Vec<String> = scoped
        .iter()
        .filter(|(pkg, target)| !inventory::is_registered(pkg, target))
        .map(|(pkg, target)| format!("{pkg}/{target}"))
        .collect();
    Ok(json!({
        "scoped_test_targets": scoped.len(),
        "uncovered": 0,
        "dynamic_targets": dynamic_targets,
        "mode": if scope.is_some() { "incremental" } else { "full" },
    }))
}

fn collect_jobs(
    layer: char,
    graph: &WorkspaceGraph,
    compiled: &CompiledSuite,
    scope: Option<&BTreeSet<String>>,
) -> Result<Vec<SuiteJob>> {
    let mut jobs = Vec::new();
    let make_job = |pkg: &str, target: &str, filter: Option<&'static str>| -> Result<SuiteJob> {
        let exe = compiled
            .integration_bins
            .get(&(pkg.to_owned(), target.to_owned()))
            .ok_or_else(|| format!("missing compiled test binary for {pkg}/{target}"))?
            .clone();
        let pkg_dir = graph
            .packages
            .get(pkg)
            .ok_or_else(|| format!("missing package metadata for {pkg}"))?
            .manifest_dir
            .clone();
        Ok(SuiteJob {
            package: pkg.to_owned(),
            target: target.to_owned(),
            filter,
            exe,
            pkg_dir,
            priority: longest_job_priority(target),
        })
    };

    for (pkg, target) in &graph.all_test_targets {
        if scope.is_some_and(|s| !s.contains(pkg)) {
            continue;
        }
        if inventory::runs_in_layer(layer, pkg, target) {
            jobs.push(make_job(pkg, target, None)?);
        }
    }
    if layer == 'E' {
        for &(pkg, target, filter) in RELATIONS {
            if scope.is_some_and(|s| !s.contains(pkg)) {
                continue;
            }
            if graph
                .all_test_targets
                .contains(&(pkg.to_owned(), target.to_owned()))
            {
                jobs.push(make_job(pkg, target, Some(filter))?);
            }
        }
    }
    jobs.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.target.cmp(&b.target))
    });
    Ok(jobs)
}

pub fn run(
    layer: char,
    root: &Path,
    opts: &Options,
    graph: &WorkspaceGraph,
    compiled: &CompiledSuite,
    cfg: &RunSettings,
) -> Result<(Status, Value)> {
    let scope = cfg.affected.as_ref();
    let mut checks = Vec::new();
    let required = inventory::required(layer)?;
    if layer == 'A' {
        run_layer_a_extras(root, opts, graph, cfg, &mut checks)?;
    }
    if layer == 'B' && !scope.is_some_and(BTreeSet::is_empty) {
        record(
            &mut checks,
            "inventory_completeness",
            check_inventory_completeness(&graph.all_test_targets, scope),
        );
        record(
            &mut checks,
            "workspace_unit_tests",
            run_unit_bins(&compiled.unit_bins, opts, scope, &cfg.repo, cfg.jobs),
        );
    }

    let jobs = collect_jobs(layer, graph, compiled, scope)?;
    let mut done = run_jobs(jobs, opts, &cfg.repo, cfg.jobs)?;
    done.sort_by(|a, b| a.label.cmp(&b.label));
    let mut passed_pairs = BTreeSet::new();
    for item in done {
        if item.result.is_ok() {
            passed_pairs.insert((item.package, item.target));
        }
        record(&mut checks, &item.label, item.result);
    }

    let missing: Vec<_> = required
        .iter()
        .filter(|(p, _)| scope.is_none_or(|s| s.contains(*p)))
        .filter(|(p, t)| !passed_pairs.contains(&((*p).to_owned(), (*t).to_owned())))
        .map(|(p, t)| format!("{p}/{t}"))
        .collect();

    let status = if checks.is_empty() && missing.is_empty() {
        Status::Skipped
    } else if !missing.is_empty()
        || checks
            .iter()
            .any(|v| v.get("status").is_some_and(|s| s == "fail"))
    {
        Status::Fail
    } else {
        Status::Pass
    };
    Ok((
        status,
        json!({
            "checks": checks,
            "missing_targets": missing,
            "inventory_version": INVENTORY_VERSION,
            "workers": cfg.jobs.clamp(1, 8),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_integration_target_runs_in_full() -> Result<()> {
        // A filtered witness alone must not stand in for an entire test binary.
        assert!(!inventory::runs_in_layer('E', "broxy-ast", "git_armored_lock"));
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(|| root.join("target"), std::path::PathBuf::from);
        let graph = WorkspaceGraph::load(&root, &target)?;
        let omitted: Vec<String> = graph
            .all_test_targets
            .iter()
            .filter(|(pkg, target)| {
                !['A', 'B', 'C', 'D']
                    .iter()
                    .any(|&layer| inventory::runs_in_layer(layer, pkg, target))
            })
            .map(|(pkg, target)| format!("{pkg}/{target}"))
            .collect();
        assert!(omitted.is_empty(), "unassigned integration tests: {omitted:?}");
        Ok(())
    }
    #[test]
    fn counts_passed_tests_across_harnesses() -> Result<()> {
        let stdout = b"test result: ok. 0 passed; 10 ignored\ntest result: ok. 3 passed; 0 failed\ntest result: ok. 2 passed; 0 failed\n";
        assert_eq!(passed_only(stdout, 5)?, 5);
        assert!(passed_only(stdout, 6).is_err());
        assert!(passed_only(b"test result: ok. 0 passed; 10 ignored", 1).is_err());
        Ok(())
    }

    #[test]
    fn parses_explicit_ignored_test_names() -> Result<()> {
        let stdout = b"test alpha ... ignored, live socket\ntest beta ... ok\ntest result: ok. 1 passed; 0 failed; 1 ignored\n";
        let (count, ignored) = exec::parse_libtest(stdout, 1)?;
        assert_eq!(count, 1);
        assert_eq!(ignored, BTreeSet::from(["alpha".to_owned()]));
        Ok(())
    }

    #[test]
    fn inventory_completeness_checks_full_and_incremental_with_dynamic_targets() -> Result<()> {
        let mut all = BTreeSet::new();
        for layer in ['A', 'B', 'C', 'D', 'E'] {
            for &(pkg, target) in inventory::required(layer)? {
                all.insert((pkg.to_owned(), target.to_owned()));
            }
        }
        all.insert(("broxy-cli".to_owned(), "brand_new_e2e".to_owned()));
        assert!(inventory::runs_in_layer('B', "broxy-cli", "brand_new_e2e"));
        assert!(!inventory::runs_in_layer('A', "broxy-cli", "brand_new_e2e"));

        let full = check_inventory_completeness(&all, None)?;
        assert_eq!(full["mode"], "full");
        assert_eq!(full["dynamic_targets"], json!(["broxy-cli/brand_new_e2e"]));

        let scope = BTreeSet::from(["broxy-cli".to_owned()]);
        let inc = check_inventory_completeness(&all, Some(&scope))?;
        assert_eq!(inc["mode"], "incremental");
        assert_eq!(inc["dynamic_targets"], json!(["broxy-cli/brand_new_e2e"]));

        all.remove(&("broxy-cli".to_owned(), "terminal_output".to_owned()));
        assert!(check_inventory_completeness(&all, Some(&scope)).is_err());
        Ok(())
    }
}
