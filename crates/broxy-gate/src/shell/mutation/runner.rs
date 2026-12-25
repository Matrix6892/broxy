use super::super::{
    build_graph::{CompiledSuite, WorkspaceGraph},
    process::{Result, cargo_with_target, diagnostic, run_parallel},
};
use crate::domain::mutants::{Mutant, patch};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::Path,
    process::{Command, Output},
};

pub struct MutantRow {
    pub mutant: &'static Mutant,
    pub status: &'static str,
    pub detail: String,
}

pub struct PoisonFailure {
    pub id: String,
    pub error: String,
}

fn test_via_cargo(
    root: &Path,
    target_dir: &Path,
    m: &Mutant,
    linker_flag: Option<&str>,
) -> Result<Output> {
    let mut cmd = cargo_with_target(root, target_dir, "test", linker_flag);
    cmd.arg("-p").arg(m.package);
    if m.target == "bin" {
        cmd.args(["--bin", "broxy"]);
    } else {
        cmd.args(["--test", m.target]);
    }
    Ok(cmd
        .args(["--", m.witness, "--exact"])
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("PROPTEST_CASES")
        .env_remove("BROXY_GATE_CASES")
        .env("PROPTEST_RNG_SEED", "1")
        .env("PROPTEST_DISABLE_FAILURE_PERSISTENCE", "1")
        .output()?)
}

fn baseline_direct(
    m: &Mutant,
    graph: &WorkspaceGraph,
    compiled: &CompiledSuite,
) -> Result<Output> {
    let exe = if m.target == "bin" {
        compiled
            .bin_test_bins
            .get(&(m.package.to_owned(), "broxy".to_owned()))
    } else {
        compiled
            .integration_bins
            .get(&(m.package.to_owned(), m.target.to_owned()))
    }
    .ok_or_else(|| format!("missing compiled baseline binary for {}/{}", m.package, m.target))?;
    let pkg_dir = &graph
        .packages
        .get(m.package)
        .ok_or_else(|| format!("missing package metadata for {}", m.package))?
        .manifest_dir;
    Ok(Command::new(exe)
        .current_dir(pkg_dir)
        .env("CARGO_MANIFEST_DIR", pkg_dir)
        .env("CARGO_PKG_NAME", m.package)
        .args([m.witness, "--exact"])
        .env("CARGO_TERM_COLOR", "never")
        .env_remove("PROPTEST_CASES")
        .env_remove("BROXY_GATE_CASES")
        .env("PROPTEST_RNG_SEED", "1")
        .env("PROPTEST_DISABLE_FAILURE_PERSISTENCE", "1")
        .output()?)
}

fn witness(output: &Output, name: &str, outcome: &str) -> bool {
    let expected = format!("test {name} ... {outcome}");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line == expected)
}

pub fn run_baselines(
    selected: &[&'static Mutant],
    graph: &WorkspaceGraph,
    compiled: &CompiledSuite,
    jobs: usize,
) -> Result<usize> {
    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for &m in selected {
        if seen.insert((m.package, m.target, m.witness)) {
            unique.push(m);
        }
    }
    let count = unique.len();
    let results = run_parallel(unique, jobs.clamp(1, 8), |&m| -> Result<()> {
        let out = baseline_direct(m, graph, compiled)?;
        if !out.status.success() || !witness(&out, m.witness, "ok") {
            return Err(format!("baseline {}: {}", m.witness, diagnostic(&out)).into());
        }
        Ok(())
    })?;
    for item in results {
        item?;
    }
    Ok(count)
}

fn replace(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("broxy-gate-tmp");
    let mut file = fs::File::create_new(&tmp)?;
    file.write_all(data)?;
    file.set_permissions(fs::metadata(path)?.permissions())?;
    fs::rename(tmp, path)?;
    Ok(())
}

#[derive(Debug)]
struct RestoreError(String);
impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for RestoreError {}

fn restore(path: &Path, original: &[u8]) -> Result<()> {
    replace(path, original)?;
    if fs::read(path)? != original {
        return Err("restored bytes differ".into());
    }
    Ok(())
}

pub fn failure_reason(stdout: &str, stderr: &str, witness: &str, expected: &str) -> Option<String> {
    let infrastructure = [
        "os error",
        "Os { code:",
        "No such file or directory",
        "Permission denied",
        "could not compile",
    ];
    let (_, capture) = stdout.split_once(&format!("---- {witness} stdout ----"))?;
    let body = capture.split("\nfailures:").next()?;
    let reason = body.lines().find(|line| line.contains(expected))?;
    // O_NOFOLLOW on the snapshot witness's target link has a specific expected OS error.
    // Remove only that signature before checking the rest of the transcript for I/O failures.
    let remaining = stdout.replacen(expected, "", 1);
    if infrastructure
        .iter()
        .any(|e| remaining.contains(e) || stderr.contains(e))
    {
        return None;
    }
    Some(reason.to_owned())
}

fn exercise(
    root: &Path,
    target_dir: &Path,
    m: &Mutant,
    linker_flag: Option<&str>,
) -> Result<(&'static str, String)> {
    let path = root.join(m.path);
    let original = fs::read_to_string(&path)?;
    replace(&path, patch(&original, m)?.as_bytes())?;
    let result = test_via_cargo(root, target_dir, m, linker_flag);
    restore(&path, original.as_bytes())
        .map_err(|e| RestoreError(format!("could not restore {}: {e}", m.path)))?;
    let output = result?;
    if output.status.success() && witness(&output, m.witness, "ok") {
        return Ok(("survived", m.witness.into()));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if output.status.code() == Some(101)
        && witness(&output, m.witness, "FAILED")
        && let Some(reason) = failure_reason(&stdout, &stderr, m.witness, m.expected_failure)
    {
        return Ok(("killed", reason));
    }
    let detail = diagnostic(&output);
    if stderr.contains("could not compile") {
        return Ok(("compile_error", detail));
    }
    Ok(("error", detail))
}

pub fn run_shard_list(
    slot_root: &Path,
    target_dir: &Path,
    shards: &[Vec<&'static Mutant>],
    linker_flag: Option<&str>,
) -> std::result::Result<Vec<MutantRow>, PoisonFailure> {
    let mut rows = Vec::new();
    for shard in shards {
        for &m in shard {
            match exercise(slot_root, target_dir, m, linker_flag) {
                Ok((status, detail)) => rows.push(MutantRow {
                    mutant: m,
                    status,
                    detail,
                }),
                Err(error) if error.is::<RestoreError>() => {
                    return Err(PoisonFailure {
                        id: m.id.to_owned(),
                        error: error.to_string(),
                    });
                }
                Err(error) => rows.push(MutantRow {
                    mutant: m,
                    status: "error",
                    detail: error.to_string(),
                }),
            }
        }
    }
    Ok(rows)
}
