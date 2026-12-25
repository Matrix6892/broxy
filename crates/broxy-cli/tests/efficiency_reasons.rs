//! Backward-compatibility and bounds tests for companion `efficiency1-reasons` counters:
//! - `old -> new -> old -> new` round-trip on one private state directory without breaking
//!   `deny_unknown_fields` in the legacy `0.2.7-efficiency1` schema.
//! - Explicit `reasons_status` (`complete` / `partial` / `unavailable`) and `child_zero_unattributed`.
//! - 30-day saturation bounds (`<= 48 KiB` archive, `<= 4 KiB` active), duplicate-key & symlink
//!   rejection, independent failure isolation, and double opt-in enforcement.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Exact mirror of the `f64a194` `0.2.7-efficiency1` `Day` schema with `deny_unknown_fields`.
/// Any extra field written into `0.2.7-efficiency1.json` immediately fails deserialization here.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyF64Day {
    operations: BTreeMap<String, Value>,
    #[serde(default)]
    retry_reasons: BTreeMap<String, BTreeMap<String, u64>>,
    #[serde(default)]
    drill_reasons: BTreeMap<String, BTreeMap<String, u64>>,
    child: BTreeMap<String, u64>,
    stage: BTreeMap<String, u64>,
    delivery: BTreeMap<String, u64>,
    measurement: BTreeMap<String, u64>,
    purpose: BTreeMap<String, Value>,
    reason: BTreeMap<String, Value>,
    mode_switch: BTreeMap<String, Value>,
    log_purpose: BTreeMap<String, Value>,
    log_drill: BTreeMap<String, Value>,
    steps: BTreeMap<String, u64>,
    raw_input: Value,
    raw_output: Value,
    failed_before_spawn: u64,
    failed_after_spawn: u64,
    child_zero_and_output_failed: u64,
    capture_abort_requested: u64,
    late_flush_failed: u64,
}

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .env("BROXY_AGENT", "1")
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_EFFICIENCY", "1")
        .current_dir(dir);
    cmd
}

fn feedback_dir(dir: &Path) -> PathBuf {
    dir.join(".local/state/broxy/feedback")
}

fn legacy_active(dir: &Path) -> PathBuf {
    feedback_dir(dir).join(concat!(env!("CARGO_PKG_VERSION"), "-efficiency1.json"))
}

fn reasons_active(dir: &Path) -> PathBuf {
    feedback_dir(dir).join(concat!(
        env!("CARGO_PKG_VERSION"),
        "-efficiency1-reasons.json"
    ))
}

fn reasons_archive(dir: &Path) -> PathBuf {
    feedback_dir(dir).join(concat!(
        env!("CARGO_PKG_VERSION"),
        "-efficiency1-reasons.archive.json"
    ))
}

fn report(dir: &Path) -> Result<Value> {
    let out = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn parse_strict_legacy(path: &Path) -> Result<BTreeMap<u64, LegacyF64Day>> {
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[test]
fn old_new_old_new_transition_preserves_legacy_schema_and_reports_reason_coverage() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let broken = serde_json::json!({"token": Value::Null})
        .to_string()
        .replace("null", "NaN");
    let mixed = format!(
        "src/lib.rs:42:13: error[E0308]: mismatched types\nexample {broken}\n"
    );
    fs::write(dir.join("broken"), &broken)?;
    fs::write(dir.join("mixed"), &mixed)?;

    // Discover current UTC day cleanly without writing any files yet.
    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    assert!(!legacy_active(dir).exists() && !reasons_active(dir).exists());

    // Step 1 (OLD f64a194 build): seeds legacy 0.2.7-efficiency1.json with 1 child-zero failure,
    // leaving no companion reasons file.
    fs::create_dir_all(feedback_dir(dir))?;
    fs::set_permissions(dir.join(".local/state/broxy"), fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(feedback_dir(dir), fs::Permissions::from_mode(0o700))?;
    let old_day = json!({
        "operations": {"run": {"calls": 1, "complete": 0, "input_bytes": 0, "output_bytes": 0, "expanded_bytes": 0}},
        "retry_reasons": {},
        "drill_reasons": {},
        "child": {"exit_zero": 1},
        "stage": {"redaction": 1},
        "delivery": {"complete": 1},
        "measurement": {"partial": 1},
        "purpose": {"unknown": {"calls": 1, "output_bytes": 0}},
        "reason": {"unknown": {"calls": 1, "output_bytes": 0}},
        "mode_switch": {"unknown": {"calls": 1, "output_bytes": 0}},
        "log_purpose": {},
        "log_drill": {},
        "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0},
        "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0,
        "failed_after_spawn": 1,
        "child_zero_and_output_failed": 1,
        "capture_abort_requested": 0,
        "late_flush_failed": 0
    });
    let seeded = BTreeMap::from([(now, old_day)]);
    fs::write(legacy_active(dir), serde_json::to_vec(&seeded)?)?;
    fs::set_permissions(legacy_active(dir), fs::Permissions::from_mode(0o600))?;

    // New build reads old state: explicitly reports unavailable reasons & 1 unattributed failure.
    let after_old = report(dir)?;
    assert_eq!(
        after_old["last_7_days"]["counts"]["child_zero_and_output_failed"],
        1
    );
    assert_eq!(after_old["last_7_days"]["metrics"]["reasons_status"], "unavailable");
    assert_eq!(after_old["last_7_days"]["metrics"]["child_zero_unattributed"], 1);

    // Step 2 (NEW build): records 1 child-zero refusal + 1 mixed partial recovery.
    assert_eq!(
        cli(dir).args(["run", "--", "cat", "broken"]).output()?.status.code(),
        Some(2)
    );
    assert!(cli(dir).args(["run", "--", "cat", "mixed"]).output()?.status.success());

    // Strict f64a194 parser MUST still parse 0.2.7-efficiency1.json with ZERO unknown fields!
    let mut legacy_map = parse_strict_legacy(&legacy_active(dir))?;
    assert_eq!(legacy_map[&now].child_zero_and_output_failed, 2);
    assert_eq!(fs::metadata(reasons_active(dir))?.mode() & 0o077, 0);

    let after_new = report(dir)?;
    assert_eq!(after_new["last_7_days"]["counts"]["child_zero_and_output_failed"], 2);
    assert_eq!(
        after_new["last_7_days"]["reasons"]["child_zero_failure_reasons"]["malformed_json"],
        1
    );
    assert_eq!(after_new["last_7_days"]["reasons"]["partial_redaction_omissions"], 1);
    assert_eq!(after_new["last_7_days"]["metrics"]["reasons_status"], "partial");
    assert_eq!(after_new["last_7_days"]["metrics"]["child_zero_unattributed"], 1);

    // Step 3 (OLD f64a194 build again): reads, increments 1 more exit-0 failure, and writes back
    // ONLY 0.2.7-efficiency1.json without touching 0.2.7-efficiency1-reasons.json.
    let row = legacy_map.get_mut(&now).ok_or("missing today")?;
    *row.child.entry("exit_zero".into()).or_default() += 1;
    *row.stage.entry("redaction".into()).or_default() += 1;
    *row.delivery.entry("complete".into()).or_default() += 1;
    *row.measurement.entry("partial".into()).or_default() += 1;
    row.failed_after_spawn += 1;
    row.child_zero_and_output_failed += 1;
    fs::write(legacy_active(dir), serde_json::to_vec(&legacy_map)?)?;

    // Step 4 (NEW build again): records 1 more child-zero refusal, merges cleanly with zero loss/dups.
    assert_eq!(
        cli(dir).args(["run", "--", "cat", "broken"]).output()?.status.code(),
        Some(2)
    );
    let final_legacy = parse_strict_legacy(&legacy_active(dir))?;
    assert_eq!(final_legacy[&now].child_zero_and_output_failed, 4);

    let final_rep = report(dir)?;
    assert_eq!(final_rep["last_7_days"]["counts"]["child_zero_and_output_failed"], 4);
    assert_eq!(
        final_rep["last_7_days"]["reasons"]["child_zero_failure_reasons"]["malformed_json"],
        2
    );
    assert_eq!(final_rep["last_7_days"]["reasons"]["child_zero_calls"], 2);
    assert_eq!(final_rep["last_7_days"]["reasons"]["partial_redaction_omissions"], 1);
    assert_eq!(final_rep["last_7_days"]["metrics"]["child_zero_protection_refusals"], 2);
    assert_eq!(final_rep["last_7_days"]["metrics"]["child_zero_unattributed"], 2);
    assert_eq!(final_rep["last_7_days"]["metrics"]["reasons_status"], "partial");
    Ok(())
}

#[test]
fn companion_reasons_store_saturates_within_bounds_rejects_duplicates_and_stays_opt_in() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let broken = serde_json::json!({"token": Value::Null})
        .to_string()
        .replace("null", "NaN");
    fs::write(dir.join("broken"), &broken)?;

    // Double opt-in: disabling either flag writes neither legacy nor companion files.
    for flag in ["BROXY_FEEDBACK", "BROXY_EFFICIENCY"] {
        assert_eq!(
            cli(dir)
                .env(flag, "0")
                .args(["run", "--", "cat", "broken"])
                .output()?
                .status
                .code(),
            Some(2)
        );
        assert!(!legacy_active(dir).exists() && !reasons_active(dir).exists());
    }

    // Seed once so directory exists, then verify 30 saturated companion days fit within limits.
    assert_eq!(
        cli(dir).args(["run", "--", "cat", "broken"]).output()?.status.code(),
        Some(2)
    );
    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    let n = u64::MAX;
    let mut full = json!({
        "failed_calls": n,
        "child_zero_calls": n,
        "partial_redaction_omissions": n
    });
    for field in ["failure_reasons", "child_zero_failure_reasons"] {
        for key in [
            "malformed_json",
            "invalid_utf8",
            "size_limit",
            "log_capacity",
            "redaction_error",
            "ipc_error",
            "unsupported_daemon",
            "delivery_reader_closed",
            "delivery_write_fault",
            "policy_blocked",
            "spawn_failed",
            "capture_error",
            "unknown",
        ] {
            full[field][key] = json!(n);
        }
    }
    let days: BTreeMap<_, _> = (0..30).map(|age| (now - age, &full)).collect();
    let packed = serde_json::to_vec(&days)?;
    assert!(packed.len() <= 48 * 1024, "saturated reasons size {}", packed.len());
    fs::write(reasons_active(dir), &packed)?;
    fs::set_permissions(reasons_active(dir), fs::Permissions::from_mode(0o600))?;

    // Next refusal rolls companion history into archive and writes bounded single-day active file.
    assert_eq!(
        cli(dir).args(["run", "--", "cat", "broken"]).output()?.status.code(),
        Some(2)
    );
    assert!(fs::metadata(reasons_active(dir))?.len() <= 4 * 1024);
    assert!(fs::metadata(reasons_archive(dir))?.len() <= 48 * 1024);
    let rep = report(dir)?;
    assert_eq!(rep["last_30_days"]["reasons"], full);

    // Duplicate key in companion file is rejected on report without breaking or replaying commands.
    let dup = format!(
        r#"{{"{now}":{{"failure_reasons":{{"malformed_json":1,"malformed_json":2}},"child_zero_failure_reasons":{{}},"failed_calls":1,"child_zero_calls":0,"partial_redaction_omissions":0}}}}"#
    );
    fs::write(reasons_active(dir), &dup)?;
    let bad_rep = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert_eq!(bad_rep.status.code(), Some(2));
    assert!(bad_rep.stdout.is_empty());

    // Symlink in companion path is never followed and never alters command business results.
    let decoy = dir.join("decoy");
    fs::write(&decoy, b"untouched")?;
    fs::remove_file(reasons_active(dir))?;
    symlink(&decoy, reasons_active(dir))?;
    let run = cli(dir)
        .args(["run", "--", "sh", "-c", "printf x >> once; exit 19"])
        .output()?;
    assert_eq!(run.status.code(), Some(19));
    assert_eq!(fs::read(dir.join("once"))?, b"x");
    assert_eq!(fs::read(&decoy)?, b"untouched");
    Ok(())
}
