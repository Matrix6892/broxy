mod runner;

use super::{
    RunSettings, arena,
    build_graph::{CompiledSuite, WorkspaceGraph},
    process::Result,
    scratch,
};
use crate::domain::{
    arena::{AdmissionDecision, ArenaTelemetry},
    mutants::{CATALOG, Mutant, filter_mutants, shard_by_crate, validate},
    report::Status,
};
use runner::{MutantRow, PoisonFailure, run_baselines, run_shard_list};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn execute_shards(
    frozen_snapshot: &Path,
    target_dir: &Path,
    shards: &[Vec<&'static Mutant>],
    admitted_workers: usize,
    linker_flag: Option<&str>,
) -> Result<std::result::Result<Vec<MutantRow>, PoisonFailure>> {
    if admitted_workers == 2 && shards.len() >= 2 {
        let mid = shards.len() / 2;
        let (left, right) = shards.split_at(mid);
        // Clone worker 2 strictly from the immutable base snapshot created before baseline
        // (never re-reading the live working tree), before worker 1 applies any mutations.
        let slot2 = scratch::PrivateSlot::clone_from_snapshot(frozen_snapshot)?;
        let slot2_root: PathBuf = slot2.root().to_path_buf();
        let slot2_target = slot2_root.join("target");
        let (res_a, res_b) = std::thread::scope(|s| {
            let h = s.spawn(|| run_shard_list(&slot2_root, &slot2_target, right, linker_flag));
            let a = run_shard_list(frozen_snapshot, target_dir, left, linker_flag);
            let b = h.join().unwrap_or_else(|_| {
                Err(PoisonFailure {
                    id: "worker-2".into(),
                    error: "panic".into(),
                })
            });
            (a, b)
        });
        slot2.clean()?;
        return Ok(match (res_a, res_b) {
            (Ok(mut a), Ok(b)) => {
                a.extend(b);
                Ok(a)
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        });
    }
    Ok(run_shard_list(frozen_snapshot, target_dir, shards, linker_flag))
}

fn summarize_outcomes(
    selected_len: usize,
    baseline_tests: usize,
    shard_counts: &[usize],
    telemetry: &ArenaTelemetry,
    admission: &AdmissionDecision,
    outcomes: Vec<MutantRow>,
) -> (Status, Value) {
    let mut rows = Vec::with_capacity(outcomes.len());
    let mut killed = 0usize;
    let mut survived = 0usize;
    let mut compile_errors = 0usize;
    for row in outcomes {
        match row.status {
            "killed" => killed += 1,
            "survived" => survived += 1,
            "compile_error" => compile_errors += 1,
            _ => (),
        }
        rows.push(json!({
            "id": row.mutant.id,
            "expected_failure": row.mutant.expected_failure,
            "failure_reason": row.detail,
            "path": row.mutant.path,
            "line": row.mutant.before,
            "witness": row.mutant.witness,
            "status": row.status,
            "detail": row.detail,
        }));
    }
    let status = if killed == selected_len {
        Status::Pass
    } else {
        Status::Fail
    };
    (
        status,
        json!({
            "catalog": selected_len,
            "clean_baseline_passed": true,
            "baseline_tests": baseline_tests,
            "killed": killed,
            "survived": survived,
            "compile_errors": compile_errors,
            "shards": shard_counts,
            "arena_telemetry": telemetry,
            "arena_admission": admission,
            "mutants": rows,
        }),
    )
}

pub fn run(
    root: &Path,
    graph: &WorkspaceGraph,
    compiled: &CompiledSuite,
    cfg: &RunSettings,
) -> Result<(Status, Value)> {
    validate(CATALOG)?;
    let selected = filter_mutants(CATALOG, cfg.affected.as_ref());
    if selected.is_empty() {
        return Ok((
            Status::Skipped,
            json!({"reason": "no mutants affected by incremental scope", "catalog": CATALOG.len()}),
        ));
    }

    let requested_workers = if selected.len() >= 8 && cfg.jobs >= 2 {
        2
    } else {
        1
    };
    let (telemetry, admission) = arena::probe_and_admit(root, &cfg.target_dir, requested_workers)?;
    if admission.refused || admission.admitted_workers == 0 {
        return Ok((
            Status::Fail,
            json!({
                "catalog": selected.len(),
                "arena_telemetry": telemetry,
                "arena_admission": admission,
                "error": admission.reason,
            }),
        ));
    }

    let baseline_tests = match run_baselines(&selected, graph, compiled, cfg.jobs) {
        Ok(n) => n,
        Err(e) => {
            return Ok((
                Status::Fail,
                json!({
                    "clean_baseline_passed": false,
                    "catalog": selected.len(),
                    "arena_admission": admission,
                    "error": e.to_string(),
                }),
            ));
        }
    };

    let shards = shard_by_crate(&selected, 4);
    let shard_counts: Vec<usize> = shards.iter().map(Vec::len).collect();
    let outcomes = match execute_shards(
        root,
        &cfg.target_dir,
        &shards,
        admission.admitted_workers,
        cfg.linker_flag,
    )? {
        Ok(list) => list,
        Err(poison) => {
            return Ok((
                Status::Fail,
                json!({"scratch_poisoned": true, "id": poison.id, "error": poison.error}),
            ));
        }
    };
    Ok(summarize_outcomes(
        selected.len(),
        baseline_tests,
        &shard_counts,
        &telemetry,
        &admission,
        outcomes,
    ))
}

#[cfg(test)]
mod tests {
    use super::runner::failure_reason;
    use crate::domain::mutants::CATALOG;
    #[test]
    fn infrastructure_and_other_witnesses_cannot_kill_a_mutant() {
        let output = "---- policy stdout ----\nassertion failed: rejected";
        assert!(failure_reason(output, "", "policy", "assertion failed").is_some());
        assert!(
            failure_reason(output, "could not compile", "policy", "assertion failed").is_none()
        );
        assert!(failure_reason(output, "", "other", "assertion failed").is_none());
        let fixture = format!("{output}: No such file or directory");
        assert!(failure_reason(&fixture, "", "policy", "assertion failed").is_none());
    }

    #[test]
    fn sibling_assertions_cannot_kill_distinct_catalog_mutants() {
        let sibling_cases = [
            ("hex-coordinate", "assertion `left == right` failed: wrong bit position"),
            ("truncated-end", "assertion `left == right` failed: spanning slice line number and boundary notice"),
            ("line-number", "assertion `left == right` failed: exact retained end line must omit truncation notice"),
            ("partial-end", "assertion failed: digest.digest.contains(\"last line partial\")"),
            ("receipt-complete", "assertion `left == right` failed"),
            ("staged-receipt", "assertion failed: verify(&target, &receipt).is_err(): pending publication must fail verify"),
            ("script-approval", "called `Option::unwrap()` on a `None` value: argv approval must be blocked"),
            ("protected-location", "protected-location rejected: [rm -rf /etc]"),
            ("git-clean", "destructive-script rejected: [git clean -fd]"),
            ("sql-validation", "assertion failed: validate_syntax(FormatKind::Sql, \"CREATE TABLE...\").is_valid()"),
            ("yaml-validation", "assertion failed: !validate_syntax(FormatKind::Yaml, \"bad\").is_valid()"),
            ("receipt-ownership", "Error: \"preserving modified file /other\""),
            ("snapshot-link", "Error: \"link rollback failed: I/O error at /tmp/x/entry: Too many levels of symbolic links (os error 40)\""),
            ("session-capacity", "Error: \"scoped vault_resolve_clean failed: vault capacity exceeded (limit=256)\""),
        ];
        for (id, sibling_msg) in sibling_cases {
            let m = CATALOG.iter().find(|m| m.id == id).expect("catalog entry");
            let sibling_out = format!("---- {} stdout ----\n{sibling_msg}\nfailures:", m.witness);
            assert!(
                failure_reason(&sibling_out, "", m.witness, m.expected_failure).is_none(),
                "{id} must reject sibling failure: {sibling_msg}"
            );
            let target_out = format!("---- {} stdout ----\n{}\nfailures:", m.witness, m.expected_failure);
            assert!(
                failure_reason(&target_out, "", m.witness, m.expected_failure).is_some(),
                "{id} must accept its designated failure"
            );
        }
    }
}
