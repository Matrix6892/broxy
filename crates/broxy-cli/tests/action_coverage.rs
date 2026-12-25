//! End-to-end tests for automatic factual action classes and strict missing-purpose bounds
//! (`metrics.actions`) in `broxy feedback efficiency` across both 7d and 30d windows, primary and
//! overflow shards, strict legacy on-disk compatibility, synthetic snapshots, and u128 overflow.

use broxy_proxy::{IpcServer, SessionDaemon};
use serde::Serialize;
mod efficiency_v1;
use efficiency_v1::LegacyDay;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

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

fn fb_dir(dir: &Path) -> PathBuf {
    dir.join(".local/state/broxy/feedback")
}

fn primary_file(dir: &Path) -> PathBuf {
    fb_dir(dir).join(concat!(env!("CARGO_PKG_VERSION"), "-efficiency1.json"))
}

fn overflow_file(dir: &Path) -> PathBuf {
    fb_dir(dir).join(concat!(
        env!("CARGO_PKG_VERSION"),
        "-efficiency1-overflow.json"
    ))
}

fn prepare_state_dir(dir: &Path) -> Result {
    let feedback = fb_dir(dir);
    fs::create_dir_all(&feedback)?;
    fs::set_permissions(
        dir.join(".local/state/broxy"),
        fs::Permissions::from_mode(0o700),
    )?;
    fs::set_permissions(&feedback, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn write_private(path: &Path, value: &impl Serialize) -> Result {
    fs::write(path, serde_json::to_vec(value)?)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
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

fn raw_day(operations: Value, purpose: Value, log_purpose: Value, retry_reasons: Value) -> Value {
    json!({
        "operations": operations,
        "retry_reasons": retry_reasons,
        "drill_reasons": {},
        "child": {},
        "stage": {},
        "delivery": {},
        "measurement": {},
        "purpose": purpose,
        "reason": {},
        "mode_switch": {},
        "log_purpose": log_purpose,
        "log_drill": {},
        "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0},
        "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0,
        "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0,
        "capture_abort_requested": 0,
        "late_flush_failed": 0
    })
}

fn tot(calls: u64, complete: u64) -> Value {
    json!({"calls": calls, "complete": complete, "input_bytes": 0, "output_bytes": 0, "expanded_bytes": 0})
}

fn vol(calls: u64) -> Value {
    json!({"calls": calls, "output_bytes": 0})
}

#[test]
fn e2e_ordinary_actions_cover_all_four_classes_in_both_windows_and_keep_v1_schema() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    fs::write(dir.join("input"), "alpha-line\nbeta-line\n".repeat(4000))?;
    fs::write(dir.join("a"), br#"[{"node":"one","state":"old"}]"#)?;
    fs::write(dir.join("b"), br#"[{"node":"one","state":"new"}]"#)?;
    fs::write(dir.join("c"), br#"{"host":"one","status":"ok"}"#)?;

    // 1. CommandRun (4 calls: 3 unlabeled including raw+nonzero exit, 1 labeled verify).
    let seeded = cli(dir)
        .args(["run", "--socket", "live", "--", "cat", "input"])
        .output()?;
    assert!(seeded.status.success());
    let text = String::from_utf8(seeded.stdout)?;
    let start = text.find("{{ref:log_").ok_or("missing log handle")?;
    let end = text[start..].find("}}").ok_or("unterminated handle")? + 2;
    let handle = &text[start..start + end];

    assert!(
        cli(dir)
            .args(["run", "--", "printf", "ok"])
            .output()?
            .status
            .success()
    );
    let raw_nonzero = cli(dir)
        .args(["run", "--raw", "--", "sh", "-c", "printf raw; exit 7"])
        .output()?;
    assert_eq!(raw_nonzero.status.code(), Some(7));
    assert!(
        cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", "verify")
            .env("BROXY_EFFICIENCY_REASON", "planned")
            .args(["run", "--triage", "--", "printf", "ok"])
            .output()?
            .status
            .success()
    );

    // 2. LogRead (2 calls: 1 unlabeled slice, 1 labeled drill grep).
    assert!(
        cli(dir)
            .args(["log", "slice", handle, "1..2", "--socket", "live"])
            .output()?
            .status
            .success()
    );
    assert!(
        cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", "drill")
            .env("BROXY_EFFICIENCY_REASON", "missing_detail")
            .args(["log", "grep", handle, "alpha", "--socket", "live"])
            .output()?
            .status
            .success()
    );

    // 3. Scan (1 unlabeled call).
    assert!(
        cli(dir)
            .arg("scan")
            .stdin(Stdio::null())
            .output()?
            .status
            .success()
    );

    // 4. LocalCompute (2 unlabeled calls: handoff + reconcile).
    assert!(
        cli(dir)
            .args(["scan", "--handoff"])
            .stdin(fs::File::open(dir.join("c"))?)
            .output()?
            .status
            .success()
    );
    let rec = cli(dir)
        .args(["reconcile", "--key", "node", "a", "b"])
        .output()?;
    assert_eq!(rec.status.code(), Some(1));

    ipc.shutdown();
    daemon.shutdown();

    // Disk format stays strictly v1 `LegacyDay` without extra fields.
    let disk: BTreeMap<u64, LegacyDay> =
        serde_json::from_str(&fs::read_to_string(primary_file(dir))?)?;
    assert_eq!(disk.len(), 1);

    let rep = report(dir)?;
    assert_eq!(
        rep.as_object().ok_or("root")?.len(),
        4,
        "strict v1 root keys"
    );

    // Both windows must expose identical, exact `metrics.actions`.
    for period in ["last_7_days", "last_30_days"] {
        let act = &rep[period]["metrics"]["actions"];
        assert_eq!(act["total_calls"], 9);
        assert_eq!(act["command_run"]["calls"], 4);
        assert_eq!(act["command_run"]["complete"], 4);
        assert_eq!(act["log_read"]["calls"], 2);
        assert_eq!(act["scan"]["calls"], 1);
        assert_eq!(act["local_compute"]["calls"], 2);
        approx(&act["command_run"]["share"], 4.0 / 9.0)?;
        approx(&act["log_read"]["share"], 2.0 / 9.0)?;
        approx(&act["scan"]["share"], 1.0 / 9.0)?;
        approx(&act["local_compute"]["share"], 2.0 / 9.0)?;

        let mp = &act["missing_purpose"];
        assert_eq!(mp["status"], "complete");
        // Total: 9 calls (2 labeled: 1 verify run + 1 drill grep; 7 missing: 1 log + 6 non_log).
        assert_eq!(mp["all"]["calls"], 9);
        assert_eq!(mp["all"]["labeled_calls"], 2);
        assert_eq!(mp["all"]["missing_calls"], 7);
        assert_eq!(mp["logs"]["calls"], 2);
        assert_eq!(mp["logs"]["labeled_calls"], 1);
        assert_eq!(mp["logs"]["missing_calls"], 1);
        approx(&mp["logs"]["missing_share"], 0.5)?;
        approx(&mp["logs"]["share_of_missing"], 1.0 / 7.0)?;
        assert_eq!(mp["non_logs"]["calls"], 7);
        assert_eq!(mp["non_logs"]["labeled_calls"], 1);
        assert_eq!(mp["non_logs"]["missing_calls"], 6);
        approx(&mp["non_logs"]["missing_share"], 6.0 / 7.0)?;
        approx(&mp["non_logs"]["share_of_missing"], 6.0 / 7.0)?;

        // Sharp marginal bounds for non-log classes (run=4, scan=1, local=2; non_log_miss=6):
        assert_eq!(
            act["command_run"]["missing_purpose_calls"],
            json!({"lower": 3, "upper": 4})
        );
        assert_eq!(
            act["log_read"]["missing_purpose_calls"],
            json!({"lower": 1, "upper": 1})
        );
        assert_eq!(
            act["scan"]["missing_purpose_calls"],
            json!({"lower": 0, "upper": 1})
        );
        assert_eq!(
            act["local_compute"]["missing_purpose_calls"],
            json!({"lower": 1, "upper": 2})
        );
    }
    Ok(())
}

#[test]
fn e2e_merges_primary_and_overflow_shards_across_windows_with_u128_precision() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    prepare_state_dir(dir)?;

    let max = u64::MAX;
    // Same date (`now`) split across primary + overflow shards, plus `now - 10` (30d only) and `now - 30` (excluded).
    let primary = BTreeMap::from([
        (
            now - 30,
            raw_day(
                json!({"scan": tot(max, max)}),
                json!({"unknown": vol(max)}),
                json!({}),
                json!({}),
            ),
        ),
        (
            now - 10,
            raw_day(
                json!({"scan": tot(max, max)}),
                json!({"initial": vol(max)}),
                json!({}),
                json!({}),
            ),
        ),
        (
            now,
            raw_day(
                json!({"run": tot(max, max)}),
                json!({"unknown": vol(max)}),
                json!({}),
                json!({}),
            ),
        ),
    ]);
    let overflow = BTreeMap::from([(
        now,
        raw_day(
            json!({"run": tot(max, max), "slice": tot(max, max)}),
            json!({"unknown": vol(max), "verify": vol(max)}),
            json!({"unknown": vol(max)}),
            json!({}),
        ),
    )]);
    write_private(&primary_file(dir), &primary)?;
    write_private(&overflow_file(dir), &overflow)?;

    let rep = report(dir)?;
    assert_eq!(rep.as_object().ok_or("root")?.len(), 4);

    // 7d window: command_run = 2*max (non_log_miss = max, non_log_labeled = max), log_read = max (all missing).
    let a7 = &rep["last_7_days"]["metrics"]["actions"];
    assert!(a7["total_calls"].is_null());
    assert_eq!(a7["missing_purpose"]["status"], "complete");
    assert!(a7["command_run"]["calls"].is_null());
    assert_eq!(a7["log_read"]["calls"], max);
    approx(&a7["command_run"]["share"], 2.0 / 3.0)?;
    approx(&a7["log_read"]["share"], 1.0 / 3.0)?;
    assert_eq!(
        a7["command_run"]["missing_purpose_calls"],
        json!({"lower": max, "upper": max})
    );
    approx(&a7["command_run"]["missing_purpose_share"]["lower"], 0.5)?;
    approx(&a7["command_run"]["missing_purpose_share"]["upper"], 0.5)?;
    approx(&a7["missing_purpose"]["logs"]["share_of_missing"], 0.5)?;
    approx(&a7["missing_purpose"]["non_logs"]["share_of_missing"], 0.5)?;

    // 30d window adds `now - 10` (`scan = max`, labeled `initial`) -> command_run share = 2/4 = 0.5, scan = 1/4.
    let a30 = &rep["last_30_days"]["metrics"]["actions"];
    assert_eq!(a30["missing_purpose"]["status"], "complete");
    approx(&a30["command_run"]["share"], 0.5)?;
    approx(&a30["log_read"]["share"], 0.25)?;
    approx(&a30["scan"]["share"], 0.25)?;
    assert_eq!(
        a30["command_run"]["missing_purpose_calls"],
        json!({"lower": 0, "upper": max})
    );
    assert_eq!(
        a30["scan"]["missing_purpose_calls"],
        json!({"lower": 0, "upper": max})
    );
    approx(&a30["command_run"]["missing_purpose_share"]["upper"], 0.5)?;
    approx(&a30["scan"]["missing_purpose_share"]["upper"], 1.0)?;
    Ok(())
}

#[test]
fn contradictory_evidence_cannot_assign_a_missing_label_to_an_operation() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    prepare_state_dir(dir)?;
    let mut day = raw_day(
        json!({"run": tot(1, 1), "scan": tot(1, 1)}),
        json!({"retry": vol(1), "unknown": vol(1)}),
        json!({}),
        json!({"run": {"child_failure": 1}}),
    );
    day["reason"] = json!({"unknown": vol(2)});
    write_private(&primary_file(dir), &BTreeMap::from([(now, &day)]))?;
    let report1 = report(dir)?;
    for class in ["command_run", "scan"] {
        let a = &report1["last_7_days"]["metrics"]["actions"][class];
        assert_eq!(a["missing_purpose_calls"], json!({"lower": 0, "upper": 1}));
    }

    // A forced log read already consumed the only missing_detail reason.
    day["operations"]["slice"] = tot(1, 1);
    day["purpose"]["drill"] = vol(1);
    day["log_purpose"]["drill"] = vol(1);
    day["log_drill"]["forced"] = vol(1);
    day["reason"] = json!({"unknown": vol(2), "missing_detail": vol(1)});
    day["retry_reasons"]["run"] = json!({"missing_detail": 1});
    write_private(&primary_file(dir), &BTreeMap::from([(now, &day)]))?;
    let report2 = report(dir)?;
    let a = &report2["last_7_days"]["metrics"]["actions"];
    assert_eq!(
        a["scan"]["missing_purpose_calls"],
        json!({"lower": 0, "upper": 1})
    );

    day["reason"] = json!({"unknown": vol(1), "missing_detail": vol(2)});
    write_private(&primary_file(dir), &BTreeMap::from([(now, day)]))?;
    let report3 = report(dir)?;
    let a = &report3["last_7_days"]["metrics"]["actions"];
    assert_eq!(
        a["scan"]["missing_purpose_calls"],
        json!({"lower": 1, "upper": 1})
    );
    Ok(())
}

#[test]
fn e2e_empty_synthetic_snapshot_and_incomplete_or_inconsistent_files_stay_honest() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();

    // Empty state: zero files created, null ratios, complete status.
    let empty = report(dir)?;
    assert!(!primary_file(dir).exists());
    for period in ["last_7_days", "last_30_days"] {
        let act = &empty[period]["metrics"]["actions"];
        assert_eq!(act["total_calls"], 0);
        assert_eq!(act["missing_purpose"]["status"], "complete");
        assert!(act["command_run"]["share"].is_null());
        assert!(act["missing_purpose"]["all"]["missing_share"].is_null());
    }

    let now = empty["utc_day"].as_u64().ok_or("utc_day")?;
    prepare_state_dir(dir)?;

    // 1. Synthetic 7-day snapshot shape: 3200 calls, 2400 missing, 200 logs (100% missing).
    let synthetic_row = raw_day(
        json!({"run": tot(3000, 3000), "slice": tot(200, 200)}),
        json!({"initial": vol(17), "verify": vol(783), "unknown": vol(2400)}),
        json!({"unknown": vol(200)}),
        json!({}),
    );
    write_private(&primary_file(dir), &BTreeMap::from([(now, synthetic_row)]))?;
    let synthetic = report(dir)?;
    let va = &synthetic["last_7_days"]["metrics"]["actions"];
    assert_eq!(va["missing_purpose"]["status"], "complete");
    assert_eq!(
        va["command_run"]["missing_purpose_calls"],
        json!({"lower": 2200, "upper": 2200})
    );
    assert_eq!(
        va["log_read"]["missing_purpose_calls"],
        json!({"lower": 200, "upper": 200})
    );
    assert_eq!(va["missing_purpose"]["non_logs"]["missing_calls"], 2200);
    approx(
        &va["missing_purpose"]["non_logs"]["share_of_missing"],
        2200.0 / 2400.0,
    )?;

    // 2. Unavailable purpose counters: never fabricate zero missing calls.
    let unavail = raw_day(
        json!({"run": tot(5, 5), "slice": tot(2, 2)}),
        json!({}),
        json!({}),
        json!({}),
    );
    write_private(&primary_file(dir), &BTreeMap::from([(now, unavail)]))?;
    let ua = &report(dir)?["last_7_days"]["metrics"]["actions"];
    assert_eq!(ua["missing_purpose"]["status"], "unavailable");
    assert!(ua["missing_purpose"]["all"]["missing_calls"].is_null());
    assert!(ua["command_run"]["missing_purpose_calls"]["lower"].is_null());

    // 3. Partial: `purpose` complete while `log_purpose` missing -> `all` exact, `logs`/`non_logs` null.
    let partial = raw_day(
        json!({"run": tot(5, 5), "slice": tot(5, 5)}),
        json!({"initial": vol(4), "unknown": vol(6)}),
        json!({}),
        json!({}),
    );
    write_private(&primary_file(dir), &BTreeMap::from([(now, partial)]))?;
    let pa = &report(dir)?["last_7_days"]["metrics"]["actions"];
    assert_eq!(pa["missing_purpose"]["status"], "partial");
    assert_eq!(pa["missing_purpose"]["all"]["missing_calls"], 6);
    assert!(pa["missing_purpose"]["logs"]["missing_calls"].is_null());
    assert!(pa["missing_purpose"]["non_logs"]["missing_calls"].is_null());
    assert!(pa["command_run"]["missing_purpose_calls"]["upper"].is_null());

    // 4. Inconsistent (`log_purpose > purpose`): all derived purpose fields null.
    let bad = raw_day(
        json!({"run": tot(5, 5), "slice": tot(5, 5)}),
        json!({"unknown": vol(10)}),
        json!({"initial": vol(5)}),
        json!({}),
    );
    write_private(&primary_file(dir), &BTreeMap::from([(now, bad)]))?;
    let ba = &report(dir)?["last_7_days"]["metrics"]["actions"];
    assert_eq!(ba["missing_purpose"]["status"], "inconsistent");
    assert!(ba["missing_purpose"]["all"]["missing_calls"].is_null());
    assert!(ba["log_read"]["missing_purpose_calls"]["lower"].is_null());
    Ok(())
}
