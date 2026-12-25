mod arena;
mod build_graph;
mod build_slot;
mod inventory;
mod metrics;
mod mutation;
mod oracles;
mod probes;
mod process;
mod scratch;
mod standalone;
mod static_checks;
mod suites;

use crate::domain::{
    cli::{Action, Options, Scope, parse},
    dag::{AffectedScope, affected_packages, parse_nul_paths},
    report::{Layer, Report, Status},
};
use build_graph::{CompiledSuite, WorkspaceGraph};
use process::{Result, detect_mold, git, output_file, worker_count};
use scratch::Scratch;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Instant,
};

pub struct RunSettings {
    pub repo: PathBuf,
    pub affected: Option<BTreeSet<String>>,
    pub changed_since: Option<String>,
    pub linker_flag: Option<&'static str>,
    pub target_dir: PathBuf,
    pub jobs: usize,
}

struct PreparedRun {
    graph: WorkspaceGraph,
    compiled: CompiledSuite,
    settings: RunSettings,
}

fn changed_files(repo: &Path, rev: Option<&str>) -> Result<(String, Vec<String>)> {
    let mut files = BTreeSet::new();
    let base = match rev {
        Some(r) => {
            git(
                repo,
                &[
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    &format!("{r}^{{commit}}"),
                ],
            )?;
            r.to_owned()
        }
        None => {
            let dirty = git(repo, &["status", "--porcelain"])?;
            if dirty.trim().is_empty() {
                "HEAD~1".to_owned()
            } else {
                "HEAD".to_owned()
            }
        }
    };
    let diff = git(repo, &["diff", "--name-only", "-z", "--no-renames", &base])?;
    for path in parse_nul_paths(&diff) {
        files.insert(path);
    }
    let untracked = git(repo, &["ls-files", "-z", "--others", "--exclude-standard"])?;
    for path in parse_nul_paths(&untracked) {
        files.insert(path);
    }
    Ok((base, files.into_iter().collect()))
}

fn prepare_run(
    repo: &Path,
    copy: &Scratch,
    opts: &Options,
    linker_flag: Option<&'static str>,
    jobs: usize,
) -> std::result::Result<PreparedRun, String> {
    let (scratch_root, target_dir) = (copy.root(), copy.target_dir());
    let graph = WorkspaceGraph::load(scratch_root, target_dir).map_err(|e| format!("metadata: {e}"))?;
    let (changed_since, affected) = if opts.incremental {
        let (base, changed) = changed_files(repo, opts.changed_since.as_deref())
            .map_err(|e| format!("changed files: {e}"))?;
        let scope = match affected_packages(&graph.dag_nodes(), &changed) {
            AffectedScope::All => None,
            AffectedScope::Packages(set) => Some(set),
        };
        (Some(base), scope)
    } else {
        (None, None)
    };
    let compiled = CompiledSuite::build(scratch_root, target_dir, &graph, affected.as_ref(), linker_flag)
        .map_err(|e| format!("prebuild --no-run: {e}"))?;
    let settings = RunSettings { repo: repo.to_path_buf(), affected, changed_since, linker_flag, target_dir: target_dir.to_path_buf(), jobs };
    Ok(PreparedRun { graph, compiled, settings })
}

fn run_layer(
    id: char,
    root: &Path,
    opts: &Options,
    prep: &PreparedRun,
) -> Result<(Status, Value)> {
    if (id == 'F' && opts.scope == Scope::WithoutMutants)
        || (id != 'F' && opts.scope == Scope::OnlyMutants)
    {
        return Ok((
            Status::Skipped,
            json!({"reason": "excluded by command line"}),
        ));
    }
    match id {
        'A'..='E' => suites::run(id, root, opts, &prep.graph, &prep.compiled, &prep.settings),
        'F' => mutation::run(root, &prep.graph, &prep.compiled, &prep.settings),
        'G' => static_checks::run(root, &prep.settings.target_dir, prep.settings.affected.as_ref(), prep.settings.linker_flag),
        other => Err(format!("unknown layer {other}").into()),
    }
}

fn execute_layers(
    opts: &Options,
    scratch: &Result<Scratch>,
    prepared: &std::result::Result<PreparedRun, String>,
) -> BTreeMap<char, Layer<Value>> {
    let mut layers = BTreeMap::new();
    let mut poisoned = false;
    // Execute A, B, C, D, E, G on clean compiled binaries before Layer F mutates source mtimes.
    for id in ['A', 'B', 'C', 'D', 'E', 'G', 'F'] {
        let start = Instant::now();
        let result = match (scratch, prepared) {
            (_, Err(msg)) => Err(msg.clone().into()),
            (Ok(_), Ok(_)) if poisoned => Err("scratch poisoned by mutation run".into()),
            (Ok(copy), Ok(prep)) => run_layer(id, copy.root(), opts, prep),
            (Err(e), _) => Err(format!("scratch setup: {e}").into()),
        };
        let (status, details) =
            result.unwrap_or_else(|e| (Status::Fail, json!({"error": e.to_string()})));
        poisoned |= details.get("scratch_poisoned") == Some(&Value::Bool(true));
        layers.insert(
            id,
            Layer {
                status,
                elapsed_ms: start.elapsed().as_millis(),
                details,
            },
        );
    }
    layers
}

fn run(repo: &Path, opts: Options, git_head: String) -> Result<Value> {
    let linker_flag = detect_mold(opts.linker)?;
    let jobs = worker_count(opts.jobs);
    let scratch = Scratch::new(repo);
    let prepared = scratch
        .as_ref()
        .map_err(|e| format!("scratch setup: {e}"))
        .and_then(|copy| prepare_run(repo, copy, &opts, linker_flag, jobs));
    let layers = execute_layers(&opts, &scratch, &prepared);

    let cleanup_error = scratch
        .ok()
        .and_then(|copy| copy.clean().err())
        .map(|e| e.to_string());
    let incremental = opts.incremental;
    let mut report = Report {
        cleanup_error,
        schema_version: 1,
        verdict: "FAIL",
        git_head,
        profile: opts.profile,
        seed: opts.seed,
        cases: opts.cases,
        layers,
    };
    if report.passed() {
        report.verdict = "PASS";
    }
    let mut value = serde_json::to_value(report)?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("inventory_version".into(), json!(inventory::INVENTORY_VERSION));
        obj.insert(
            "linker".into(),
            json!(if linker_flag.is_some() { "mold" } else { "default" }),
        );
        obj.insert("workers".into(), json!(jobs));
        obj.insert("incremental".into(), json!(incremental));
        if let Ok(prep) = prepared {
            obj.insert(
                "prebuild_elapsed_ms".into(),
                json!(prep.compiled.build_elapsed_ms),
            );
            if let Some(base) = prep.settings.changed_since {
                obj.insert("changed_since".into(), json!(base));
            }
            if let Some(aff) = prep.settings.affected {
                obj.insert(
                    "affected_packages".into(),
                    json!(aff.into_iter().collect::<Vec<_>>()),
                );
            }
        }
    }
    Ok(value)
}

pub fn execute() -> Result<bool> {
    let cli = parse(std::env::args().skip(1).collect())?;
    let toplevel = git(Path::new("."), &["rev-parse", "--show-toplevel"])?;
    let repo = PathBuf::from(toplevel.strip_suffix('\n').unwrap_or(&toplevel));
    let stamp = standalone::GitStamp::capture(&repo)?;
    let (mut value, passed) = match cli.action {
        Action::Run(opts) => {
            let value = run(&repo, opts, stamp.commit_sha.clone())?;
            let passed = value.get("verdict").and_then(Value::as_str) == Some("PASS");
            (value, passed)
        }
        Action::Ratchet(baseline) => (metrics::measure(&repo, baseline.as_deref())?, true),
        Action::Standalone(mode) => {
            let (passed, value) = standalone::verify_standalone_manifests(&repo, mode);
            (value, passed)
        }
    };
    stamp.stamp_into(&mut value);
    let bytes = if cli.json {
        serde_json::to_vec(&value)?
    } else {
        serde_json::to_vec_pretty(&value)?
    };
    if let Some(path) = cli.output {
        output_file(&repo, &path, &bytes)?;
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(&bytes)?;
    writeln!(stdout)?;
    Ok(passed)
}

#[cfg(test)]
mod tests {
    use super::changed_files;
    use crate::domain::dag::{AffectedScope, PackageNode, affected_packages};
    use std::{fs, process::Command};

    fn run_git(repo: &std::path::Path, args: &[&str]) -> super::Result<()> {
        let out = Command::new("git").args(args).current_dir(repo).output()?;
        if !out.status.success() {
            return Err(format!("git {args:?}: {}", String::from_utf8_lossy(&out.stderr)).into());
        }
        Ok(())
    }

    #[test]
    fn r100_rename_out_of_shared_dir_preserves_source_and_forces_full_scope() -> super::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "broxy-gate-r100-rename-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("fixtures"))?;
        fs::create_dir_all(dir.join("crates/broxy-gate/src"))?;
        let outcome = (|| -> super::Result<()> {
            run_git(&dir, &["init", "-q"])?;
            fs::write(dir.join("fixtures/shared.txt"), "shared-fixture-v1\n")?;
            fs::write(dir.join("crates/broxy-gate/src/lib.rs"), "pub fn ok() {}\n")?;
            run_git(&dir, &["add", "."])?;
            run_git(
                &dir,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@localhost",
                    "commit",
                    "-qm",
                    "init",
                ],
            )?;

            // Pure 100% rename (R100) from shared non-crate directory into a single crate.
            run_git(
                &dir,
                &["mv", "fixtures/shared.txt", "crates/broxy-gate/shared.txt"],
            )?;
            let nodes = vec![PackageNode {
                name: "broxy-gate".into(),
                manifest_rel_dir: "crates/broxy-gate".into(),
                local_deps: Vec::new(),
            }];

            // 1. Staged R100 move (diff vs HEAD).
            let (_, staged_paths) = changed_files(&dir, Some("HEAD"))?;
            assert!(staged_paths.iter().any(|p| p == "fixtures/shared.txt"));
            assert!(
                staged_paths
                    .iter()
                    .any(|p| p == "crates/broxy-gate/shared.txt")
            );
            assert_eq!(affected_packages(&nodes, &staged_paths), AffectedScope::All);

            // 2. Committed R100 move (diff vs HEAD~1).
            run_git(
                &dir,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@localhost",
                    "commit",
                    "-qm",
                    "move shared fixture",
                ],
            )?;
            let (_, committed_paths) = changed_files(&dir, Some("HEAD~1"))?;
            assert!(committed_paths.iter().any(|p| p == "fixtures/shared.txt"));
            assert!(
                committed_paths
                    .iter()
                    .any(|p| p == "crates/broxy-gate/shared.txt")
            );
            assert_eq!(
                affected_packages(&nodes, &committed_paths),
                AffectedScope::All
            );
            Ok(())
        })();
        fs::remove_dir_all(&dir)?;
        outcome
    }
}
