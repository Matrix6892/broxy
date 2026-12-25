use super::process::{Result, cargo, checked};
use crate::domain::{cli::Options, report::Status};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{path::Path, process::Command};

#[derive(Deserialize)]
struct Workspace {
    packages: Vec<Package>,
    workspace_members: std::collections::BTreeSet<String>,
}
#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    manifest_path: std::path::PathBuf,
    targets: Vec<Target>,
}
#[derive(Deserialize)]
struct Target {
    name: String,
    kind: Vec<String>,
}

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
];
fn test_command(root: &Path, opts: &Options, mode: &str) -> Command {
    let mut cmd = cargo(root, "test");
    cmd.env_remove("PROPTEST_CASES");
    if mode == "gate_cases" {
        cmd.env("PROPTEST_CASES", opts.cases.to_string());
    }
    cmd.env("BROXY_GATE_CASES", opts.cases.to_string())
        .env("PROPTEST_RNG_SEED", opts.seed.to_string())
        .env("BROXY_DST_SEED", opts.seed.to_string());
    cmd
}
fn target(
    root: &Path,
    opts: &Options,
    package: &str,
    name: &str,
    filter: Option<&str>,
) -> Result<Value> {
    let mode = super::inventory::budget(name);
    let mut cmd = test_command(root, opts, mode);
    cmd.args(["-p", package, "--test", name]);
    if package == "broxy-exp" {
        cmd.arg("--all-features");
    }
    if let Some(test) = filter {
        cmd.args(["--", test, "--exact"]);
    }
    let out = checked(&mut cmd)?;
    let count = passed(&out.stdout, 1)?;
    Ok(json!({"package":package,"target":name,"filter":filter,"passed":count,"budget_mode":mode}))
}
fn passed(stdout: &[u8], minimum: usize) -> Result<usize> {
    let mut total = 0;
    for line in std::str::from_utf8(stdout)?.lines() {
        if let Some(summary) = line.trim_start().strip_prefix("test result: ok. ") {
            let (count, _) = summary
                .split_once(" passed;")
                .ok_or("malformed libtest result")?;
            total += count.parse::<usize>()?;
        }
    }
    if total < minimum {
        return Err(format!("libtest passed {total}, required {minimum}").into());
    }
    Ok(total)
}
fn aggregate(root: &Path, opts: &Options, args: &[&str], min: usize) -> Result<Value> {
    let out = checked(test_command(root, opts, "gate_cases").args(args))?;
    Ok(json!({"passed":passed(&out.stdout,min)?,"budget_mode":"gate_cases"}))
}
fn record(checks: &mut Vec<Value>, name: &str, result: Result<Value>) {
    checks.push(match result {
        Ok(detail) => json!({"name":name,"status":"pass","detail":detail}),
        Err(e) => json!({"name":name,"status":"fail","error":e.to_string()}),
    });
}
fn workspace(root: &Path) -> Result<Workspace> {
    let metadata = checked(cargo(root, "metadata").args(["--format-version", "1", "--no-deps"]))?;
    Ok(serde_json::from_slice(&metadata.stdout)?)
}
fn runs_whole_target(layer: char, package: &str, name: &str) -> Result<bool> {
    let required = super::inventory::required(layer)?;
    Ok((layer != 'E' && required.contains(&(package, name)))
        || super::inventory::additional(layer, name))
}
pub fn run(layer: char, root: &Path, opts: &Options) -> Result<(Status, Value)> {
    let workspace = workspace(root)?;
    let mut checks = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    let required = super::inventory::required(layer)?;
    if layer == 'A' {
        let out = checked(test_command(root, opts, "gate_cases").args([
            "--doc",
            "--workspace",
            "--message-format=json",
        ]))?;
        record(
            &mut checks,
            "workspace_doctests",
            passed(&out.stdout, 19).map(|n| json!({"passed":n,"budget_mode":"gate_cases"})),
        );
        let member_srcs: Vec<std::path::PathBuf> = workspace
            .packages
            .iter()
            .filter(|p| workspace.workspace_members.contains(&p.id))
            .filter_map(|p| p.manifest_path.parent().map(|d| d.join("src")))
            .collect();
        record(
            &mut checks,
            "diagnostic_codes",
            super::probes::verify(root, &workspace.workspace_members, &member_srcs, &out.stdout),
        );
    }
    if layer == 'B' {
        record(
            &mut checks,
            "workspace_unit_tests",
            aggregate(root, opts, &["--workspace", "--lib", "--bins"], 1),
        );
    }
    let available: std::collections::BTreeSet<_> = workspace
        .packages
        .iter()
        .flat_map(|p| {
            p.targets
                .iter()
                .filter(|t| t.kind.iter().any(|k| k == "test"))
                .map(|t| (p.name.as_str(), t.name.as_str()))
        })
        .collect();
    let mut execute = |package, name, filter| {
        let result = target(root, opts, package, name, filter);
        if result.is_ok() {
            names.insert((package, name));
        }
        let label = filter.map_or_else(|| format!("{package}/{name}"), str::to_owned);
        record(&mut checks, &label, result);
    };
    for &(package, name) in &available {
        if runs_whole_target(layer, package, name)? {
            execute(package, name, None);
        }
    }
    if layer == 'E' {
        for &(package, name, filter) in RELATIONS {
            if available.contains(&(package, name)) {
                execute(package, name, Some(filter));
            }
        }
    }
    let missing: Vec<_> = required
        .iter()
        .filter(|pair| !names.contains(*pair))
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
        json!({"checks":checks,"missing_targets":missing,"inventory_version":2}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_integration_target_runs_in_full() -> Result<()> {
        // A filtered witness alone must not stand in for an entire test binary.
        assert!(!runs_whole_target('E', "broxy-ast", "git_armored_lock")?);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut omitted = Vec::new();
        for package in workspace(&root)?.packages {
            for target in package.targets {
                if !target.kind.iter().any(|kind| kind == "test") {
                    continue;
                }
                let mut covered = false;
                for layer in 'A'..='E' {
                    covered |= runs_whole_target(layer, &package.name, &target.name)?;
                }
                if !covered {
                    omitted.push(format!("{}/{}", package.name, target.name));
                }
            }
        }
        assert!(omitted.is_empty(), "unassigned integration tests: {omitted:?}");
        Ok(())
    }
    #[test]
    fn counts_passed_tests_across_harnesses() -> Result<()> {
        let stdout = b"test result: ok. 0 passed; 10 ignored\ntest result: ok. 3 passed; 0 failed\ntest result: ok. 2 passed; 0 failed\n";
        assert_eq!(passed(stdout, 5)?, 5);
        assert!(passed(stdout, 6).is_err());
        assert!(passed(b"test result: ok. 0 passed; 10 ignored", 1).is_err());
        Ok(())
    }
}
