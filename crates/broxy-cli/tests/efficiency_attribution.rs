//! End-to-end tests for Direction 3: rework attribution (forced vs planned vs task_fix),
//! Manski uncertainty bounds for `retry` and `first_pass`, legacy partial-data honesty,
//! zero denominators, strict backward schema compatibility, and privacy guarantees.

use broxy_proxy::{IpcServer, SessionDaemon};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Strict `f64a194` `0.2.7-efficiency1` schema: any extra on-disk field fails deserialization.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyDay {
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

fn state(dir: &Path) -> PathBuf {
    dir.join(concat!(
        ".local/state/broxy/feedback/",
        env!("CARGO_PKG_VERSION"),
        "-efficiency1.json"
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

fn approx(value: &Value, expected: f64) -> Result {
    let actual = value.as_f64().ok_or("expected f64")?;
    assert!(
        (actual - expected).abs() < 1e-12,
        "actual={actual} expected={expected}"
    );
    Ok(())
}

#[test]
fn e2e_distinguishes_forced_planned_task_fix_and_preserves_legacy_schema() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let source = "alpha-line\nbeta-line\n".repeat(4000);
    fs::write(dir.join("input"), &source)?;

    // 1. Initial run creating a log handle.
    let initial = cli(dir)
        .env("BROXY_EFFICIENCY_PURPOSE", "initial")
        .env("BROXY_EFFICIENCY_REASON", "planned")
        .env("BROXY_EFFICIENCY_SWITCH", "unchanged")
        .args(["run", "--socket", "live", "--", "cat", "input"])
        .output()?;
    assert!(initial.status.success());
    let text = String::from_utf8(initial.stdout)?;
    let start = text.find("{{ref:log_").ok_or("missing log")?;
    let end = text[start..].find("}}").ok_or("unterminated")? + 2;
    let handle = &text[start..start + end];

    // 2. Retry after filter_failure (forced) + retry after wrong_request (task_fix) + unknown.
    for (purpose, reason, switch) in [
        ("retry", "filter_failure", "to_raw"),
        ("retry", "wrong_request", "unchanged"),
        ("verify", "planned", "unchanged"),
        ("private-unknown-marker", "private-reason-marker", "unchanged"),
    ] {
        let out = cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", purpose)
            .env("BROXY_EFFICIENCY_REASON", reason)
            .env("BROXY_EFFICIENCY_SWITCH", switch)
            .args(["run", "--", "printf", "ok"])
            .output()?;
        assert!(out.status.success());
    }

    // 3. Log calls covering all 4 forced drill causes (including filter_failure), planned, task_fix, unknown.
    for (purpose, reason) in [
        ("drill", "missing_detail"),
        ("drill", "capture_gap"),
        ("drill", "reference_unavailable"),
        ("drill", "filter_failure"),
        ("verify", "planned"),
        ("retry", "child_failure"),
        ("drill", "other"),
    ] {
        let out = cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", purpose)
            .env("BROXY_EFFICIENCY_REASON", reason)
            .env("BROXY_EFFICIENCY_SWITCH", "unchanged")
            .args(["log", "slice", handle, "1..2", "--socket", "live"])
            .output()?;
        assert!(out.status.success());
    }

    // 4. Steps including abandoned and unknown.
    for case in ["first_pass", "recovered", "abandoned", "unknown"] {
        let step = cli(dir).args(["feedback", "step", "--case", case]).output()?;
        assert!(step.status.success());
    }

    ipc.shutdown();
    daemon.shutdown();

    // Verify strict legacy on-disk schema compatibility (zero extra disk fields) and zero leaks.
    let disk_bytes = fs::read_to_string(state(dir))?;
    let parsed_legacy: BTreeMap<u64, LegacyDay> = serde_json::from_str(&disk_bytes)?;
    assert_eq!(parsed_legacy.len(), 1);
    assert!(!disk_bytes.contains("private-"));
    assert!(!disk_bytes.contains("alpha-line"));
    assert!(!disk_bytes.contains(handle));

    let rep = report(dir)?;
    let metrics = &rep["last_7_days"]["metrics"];
    let attr = &metrics["attribution"];
    assert_eq!(attr["status"], "complete");
    // Total calls = 1 initial + 4 runs + 7 logs = 12.
    assert_eq!(attr["all"]["total_calls"], 12);
    assert_eq!(attr["all"]["initial_calls"], 1);
    assert_eq!(attr["all"]["verify_calls"], 2);
    assert_eq!(attr["all"]["unknown_purpose_calls"], 1);
    assert_eq!(attr["all"]["retry"]["calls"], 3);
    assert_eq!(attr["all"]["retry"]["forced"], 1);
    assert_eq!(attr["all"]["retry"]["task_fix"], 2);
    assert_eq!(attr["all"]["drill"]["calls"], 5);
    assert_eq!(attr["all"]["drill"]["forced"], 4);
    assert_eq!(attr["all"]["drill"]["unknown_reason"], 1);
    assert_eq!(attr["all"]["forced_rework_calls"], 5);
    assert_eq!(attr["all"]["planned_check_calls"], 2);
    assert_eq!(attr["all"]["task_fix_calls"], 2);
    assert_eq!(attr["all"]["unknown_rework_calls"], 1);
    assert_eq!(attr["all"]["unattributed_rework_calls"], 0);

    // Log scope: 7 calls (4 forced drill, 1 verify, 1 task_fix retry, 1 unknown drill).
    assert_eq!(attr["logs"]["total_calls"], 7);
    assert_eq!(attr["logs"]["forced_rework_calls"], 4);
    assert_eq!(attr["logs"]["planned_check_calls"], 1);
    assert_eq!(attr["logs"]["task_fix_calls"], 1);
    assert_eq!(attr["logs"]["unknown_rework_calls"], 1);

    // Bounds checks: retry_rate = 3/11 lies inside [3/12, 4/12].
    approx(&metrics["retry_rate"], 3.0 / 11.0)?;
    approx(&metrics["retry_bounds"]["lower"], 3.0 / 12.0)?;
    approx(&metrics["retry_bounds"]["upper"], 4.0 / 12.0)?;
    // Forced rework: 5 guaranteed, 2 uncertain (1 unknown_purpose + 1 drill unknown_reason).
    approx(&metrics["forced_rework_bounds"]["lower"], 5.0 / 12.0)?;
    approx(&metrics["forced_rework_bounds"]["upper"], 7.0 / 12.0)?;
    // Log forced rework: 4 guaranteed (including filter_failure!), 1 uncertain (drill other).
    approx(&metrics["log_forced_rework_bounds"]["lower"], 4.0 / 7.0)?;
    approx(&metrics["log_forced_rework_bounds"]["upper"], 5.0 / 7.0)?;
    // Legacy 3-reason log_drill remains untouched: 3 forced (without filter_failure).
    assert_eq!(rep["last_7_days"]["counts"]["log_drill"]["forced"]["calls"], 3);

    // Steps: first_pass=1, recovered=1, abandoned=1, unknown=1 -> rate=0.5, bounds=[0.25, 0.75].
    approx(&metrics["first_pass_rate"], 0.5)?;
    assert_eq!(metrics["steps"]["total"], 4);
    assert_eq!(metrics["steps"]["evaluable"], 2);
    assert_eq!(metrics["steps"]["abandoned"], 1);
    assert_eq!(metrics["steps"]["unknown"], 1);
    approx(&metrics["steps"]["coverage"], 0.5)?;
    approx(&metrics["steps"]["abandoned_share"], 0.25)?;
    approx(&metrics["steps"]["unknown_share"], 0.25)?;
    approx(&metrics["steps"]["first_pass_bounds"]["lower"], 0.25)?;
    approx(&metrics["steps"]["first_pass_bounds"]["upper"], 0.75)?;
    Ok(())
}

#[test]
fn e2e_legacy_partial_data_and_abandoned_only_steps_stay_honest() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();

    // Empty state: zero denominators produce null bounds without creating files.
    let empty = report(dir)?;
    let empty_m = &empty["last_7_days"]["metrics"];
    assert_eq!(empty_m["attribution"]["status"], "complete");
    assert!(empty_m["retry_bounds"]["lower"].is_null());
    assert!(empty_m["forced_rework_bounds"]["upper"].is_null());
    assert!(empty_m["steps"]["first_pass_bounds"]["lower"].is_null());
    assert!(!state(dir).exists());

    // Seed a legacy prior-day file without retry_reasons / drill_reasons and with only abandoned+unknown steps.
    let now = empty["utc_day"].as_u64().ok_or("utc_day")?;
    let fb_dir = state(dir).parent().ok_or("parent")?.to_path_buf();
    fs::create_dir_all(&fb_dir)?;
    fs::set_permissions(dir.join(".local/state/broxy"), fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&fb_dir, fs::Permissions::from_mode(0o700))?;
    let legacy_row = json!({
        "operations": {"run": {"calls": 3, "complete": 3, "input_bytes": 30, "output_bytes": 15, "expanded_bytes": 0}},
        "child": {"exit_zero": 3},
        "stage": {"ok": 3},
        "delivery": {"complete": 3},
        "measurement": {"complete": 3},
        "purpose": {
            "initial": {"calls": 1, "output_bytes": 5},
            "retry": {"calls": 2, "output_bytes": 10}
        },
        "reason": {"unknown": {"calls": 3, "output_bytes": 15}},
        "mode_switch": {"unchanged": {"calls": 3, "output_bytes": 15}},
        "log_purpose": {},
        "log_drill": {},
        "steps": {"abandoned": 2, "unknown": 1},
        "raw_input": {"stdout": 0, "stderr": 0},
        "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0,
        "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0,
        "capture_abort_requested": 0,
        "late_flush_failed": 0
    });
    fs::write(state(dir), serde_json::to_vec(&BTreeMap::from([(now - 1, legacy_row)]))?)?;
    fs::set_permissions(state(dir), fs::Permissions::from_mode(0o600))?;

    // Pure legacy window: attribution unavailable, forced_retry_bounds = [0, 2/3], first_pass_bounds = [0, 1].
    let before = report(dir)?;
    let bm = &before["last_7_days"]["metrics"];
    assert_eq!(bm["attribution"]["status"], "unavailable");
    assert_eq!(bm["attribution"]["all"]["retry"]["unattributed"], 2);
    approx(&bm["forced_retry_bounds"]["lower"], 0.0)?;
    approx(&bm["forced_retry_bounds"]["upper"], 2.0 / 3.0)?;
    assert!(bm["first_pass_rate"].is_null());
    approx(&bm["steps"]["coverage"], 0.0)?;
    approx(&bm["steps"]["first_pass_bounds"]["lower"], 0.0)?;
    approx(&bm["steps"]["first_pass_bounds"]["upper"], 1.0)?;

    // Record one attributed retry today -> mixed window becomes `partial` with 2 legacy unattributed + 1 forced.
    let run = cli(dir)
        .env("BROXY_EFFICIENCY_PURPOSE", "retry")
        .env("BROXY_EFFICIENCY_REASON", "filter_failure")
        .args(["run", "--", "printf", "ok"])
        .output()?;
    assert!(run.status.success());

    let after = report(dir)?;
    let am = &after["last_7_days"]["metrics"];
    assert_eq!(am["attribution"]["status"], "partial");
    assert_eq!(am["attribution"]["all"]["retry"]["calls"], 3);
    assert_eq!(am["attribution"]["all"]["retry"]["forced"], 1);
    assert_eq!(am["attribution"]["all"]["retry"]["unattributed"], 2);
    approx(&am["forced_retry_bounds"]["lower"], 1.0 / 4.0)?;
    approx(&am["forced_retry_bounds"]["upper"], 3.0 / 4.0)?;
    Ok(())
}
