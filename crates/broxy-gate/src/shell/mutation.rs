use super::process::{Result, cargo, diagnostic};
use crate::domain::{
    mutants::{CATALOG, Mutant, patch, validate},
    report::Status,
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, io::Write, path::Path, process::Output};

fn test(root: &Path, m: &Mutant) -> Result<Output> {
    let mut cmd = cargo(root, "test");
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
fn witness(output: &Output, name: &str, outcome: &str) -> bool {
    let expected = format!("test {name} ... {outcome}");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line == expected)
}
fn baseline(root: &Path) -> Result<usize> {
    let mut tested = BTreeSet::new();
    for m in CATALOG {
        if tested.insert((m.package, m.target, m.witness)) {
            let out = test(root, m)?;
            if !out.status.success() || !witness(&out, m.witness, "ok") {
                return Err(format!("baseline {}: {}", m.witness, diagnostic(&out)).into());
            }
        }
    }
    Ok(tested.len())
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
fn exercise(root: &Path, m: &Mutant) -> Result<(&'static str, String)> {
    let path = root.join(m.path);
    let original = fs::read_to_string(&path)?;
    replace(&path, patch(&original, m)?.as_bytes())?;
    let result = test(root, m);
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
fn failure_reason(stdout: &str, stderr: &str, witness: &str, expected: &str) -> Option<String> {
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
pub fn run(root: &Path) -> Result<(Status, Value)> {
    validate(CATALOG)?;
    let baseline_tests = match baseline(root) {
        Ok(n) => n,
        Err(e) => {
            return Ok((
                Status::Fail,
                json!({"clean_baseline_passed":false,"catalog":CATALOG.len(),"error":e.to_string()}),
            ));
        }
    };
    let mut rows = Vec::new();
    let mut killed = 0;
    let mut survived = 0;
    let mut compile_errors = 0;
    for m in CATALOG {
        let (status, detail) = match exercise(root, m) {
            Ok(row) => row,
            Err(error) if error.is::<RestoreError>() => {
                return Ok((
                    Status::Fail,
                    json!({"scratch_poisoned":true,"id":m.id,"error":error.to_string(),"mutants":rows}),
                ));
            }
            Err(error) => ("error", error.to_string()),
        };
        match status {
            "killed" => killed += 1,
            "survived" => survived += 1,
            "compile_error" => compile_errors += 1,
            _ => (),
        }
        rows.push(json!({"id":m.id,"expected_failure":m.expected_failure,"failure_reason":detail,"path":m.path,"line":m.before,"witness":m.witness,"status":status,"detail":detail}));
    }
    let status = if killed == CATALOG.len() {
        Status::Pass
    } else {
        Status::Fail
    };
    Ok((
        status,
        json!({"catalog":CATALOG.len(),"clean_baseline_passed":true,"baseline_tests":baseline_tests,
        "killed":killed,"survived":survived,"compile_errors":compile_errors,"mutants":rows}),
    ))
}

#[cfg(test)]
mod tests {
    use super::failure_reason;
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
