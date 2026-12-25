//! Storage contention, shared reads, bounded spill, observable loss, UTC rollover,
//! corruption isolation, and legacy rollback tests for feedback/efficiency counters.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const IMPACT_ACTIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-impact1.json");
const EFF_ACTIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1.json");
const EFF_ARCHIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1.archive.json");
const STORAGE_ACTIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1.json");
const STORAGE_ARCHIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1.archive.json");
const STORAGE_LOCK: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1.lock");
const DELTA_PREFIX: &str = concat!(env!("CARGO_PKG_VERSION"), "-delta1.");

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

fn state_dir(dir: &Path) -> PathBuf {
    dir.join(".local/state/broxy/feedback")
}

fn open_dir(dir: &Path) -> Result<File> {
    Ok(File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?)
}

fn feedback_report(dir: &Path) -> Result<Value> {
    let out = cli(dir).args(["feedback", "report"]).output()?;
    assert!(
        out.status.success(),
        "report failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn efficiency_report(dir: &Path) -> Result<Value> {
    let out = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert!(
        out.status.success(),
        "efficiency report failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn delta_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.starts_with(DELTA_PREFIX) && name.ends_with(".json"))
        {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn held_lock_spills_fast_without_loss_or_output_change() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let seed = cli(dir).args(["run", "--", "printf", "seed"]).output()?;
    assert!(seed.status.success() && seed.stdout == b"seed");
    let state = state_dir(dir);

    let baseline = cli(dir)
        .env("BROXY_FEEDBACK", "0")
        .args(["run", "--", "sh", "-c", "printf ok; exit 17"])
        .output()?;
    assert_eq!(baseline.status.code(), Some(17));

    let lock = open_dir(&state)?;
    lock.try_lock()?;
    let mut elapsed_ms = Vec::new();
    for _ in 0..6 {
        let started = Instant::now();
        let out = cli(dir)
            .args(["run", "--", "sh", "-c", "printf ok; exit 17"])
            .output()?;
        elapsed_ms.push(started.elapsed().as_millis());
        assert_eq!(out.status.code(), baseline.status.code());
        assert_eq!(out.stdout, baseline.stdout);
        assert_eq!(out.stderr, baseline.stderr);
    }
    let pending = delta_files(&state)?;
    assert_eq!(pending.len(), 6, "expected 6 spilled deltas while locked");
    for path in &pending {
        assert_eq!(fs::metadata(path)?.mode() & 0o077, 0);
        let text = fs::read_to_string(path)?;
        assert!(!text.contains(dir.to_str().ok_or("dir")?));
    }
    drop(lock);

    elapsed_ms.sort_unstable();
    let median = elapsed_ms[elapsed_ms.len() / 2];
    assert!(
        median < 40,
        "expected fast spill well below 50ms lock wait, got median {median}ms ({elapsed_ms:?})"
    );

    // Read-only reports see all 7 calls immediately without mutating disk.
    let rep = feedback_report(dir)?;
    assert_eq!(rep["last_7_days"]["usage"]["run"]["calls"], 7);
    assert_eq!(rep["storage"]["status"], "complete");
    assert_eq!(rep["storage"]["pending_deltas"], 6);
    assert_eq!(rep["storage"]["last_7_days"]["spilled"], 6);
    assert_eq!(rep["storage"]["last_7_days"]["dropped"], 0);

    let eff = efficiency_report(dir)?;
    assert_eq!(eff["last_7_days"]["counts"]["operations"]["run"]["calls"], 7);
    assert_eq!(eff["storage"]["status"], "complete");
    assert_eq!(eff["storage"]["pending_deltas"], 6);
    assert_eq!(eff["storage"]["last_7_days"]["efficiency"]["spilled"], 6);
    assert_eq!(eff["storage"]["last_7_days"]["efficiency"]["dropped"], 0);
    assert_eq!(delta_files(&state)?.len(), 6, "reports must be read-only");

    // Next uncontended write compacts all deltas once and removes them.
    let compact = cli(dir).args(["run", "--", "printf", "done"]).output()?;
    assert!(compact.status.success() && compact.stdout == b"done");
    assert!(delta_files(&state)?.is_empty());

    let rep_after = feedback_report(dir)?;
    assert_eq!(rep_after["last_7_days"]["usage"]["run"]["calls"], 8);
    assert_eq!(rep_after["storage"]["status"], "complete");
    assert_eq!(rep_after["storage"]["pending_deltas"], 0);
    assert_eq!(rep_after["storage"]["last_7_days"]["spilled"], 6);
    assert_eq!(rep_after["storage"]["last_7_days"]["dropped"], 0);

    let eff_after = efficiency_report(dir)?;
    assert_eq!(
        eff_after["last_7_days"]["counts"]["operations"]["run"]["calls"],
        8
    );
    assert_eq!(eff_after["storage"]["pending_deltas"], 0);
    assert_eq!(
        eff_after["storage"]["last_7_days"]["efficiency"]["spilled"],
        6
    );
    assert_eq!(
        eff_after["storage"]["last_7_days"]["efficiency"]["dropped"],
        0
    );
    Ok(())
}

#[test]
fn shared_readers_run_concurrently_without_blocking_each_other() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(cli(dir).args(["run", "--", "printf", "ok"]).output()?.status.success());
    let state = state_dir(dir);

    let shared = open_dir(&state)?;
    shared.try_lock_shared()?;
    let mut readers = Vec::new();
    for args in [
        ["feedback", "report"],
        ["feedback", "efficiency"],
        ["feedback", "report"],
        ["feedback", "efficiency"],
    ] {
        readers.push(
            cli(dir)
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        );
    }
    for reader in readers {
        let out = reader.wait_with_output()?;
        assert!(
            out.status.success(),
            "shared reader blocked by LOCK_SH: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(json["storage"]["status"], "complete");
    }
    drop(shared);
    Ok(())
}

#[test]
fn spill_overflow_under_held_lock_records_observable_drops_within_bounds() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(cli(dir).args(["run", "--", "printf", "seed"]).output()?.status.success());
    let state = state_dir(dir);

    // Capture one real delta sample to pre-populate 62 slots cleanly.
    let lock = open_dir(&state)?;
    lock.try_lock()?;
    assert!(cli(dir).args(["run", "--", "printf", "one"]).output()?.status.success());
    let first_deltas = delta_files(&state)?;
    assert_eq!(first_deltas.len(), 1);
    let template = fs::read(&first_deltas[0])?;
    fs::remove_file(&first_deltas[0])?;
    for slot in 0..62usize {
        let path = state.join(format!("{DELTA_PREFIX}{slot:02}.json"));
        write_private(&path, &template)?;
    }

    let baseline = cli(dir)
        .env("BROXY_FEEDBACK", "0")
        .args(["run", "--", "sh", "-c", "printf payload_secret_word; exit 23"])
        .output()?;
    assert_eq!(baseline.status.code(), Some(23));

    // Slots 62 and 63 succeed; remaining 4 overflow the 64-slot bound and record drops.
    for _ in 0..6 {
        let out = cli(dir)
            .args(["run", "--", "sh", "-c", "printf payload_secret_word; exit 23"])
            .output()?;
        assert_eq!(out.status.code(), baseline.status.code());
        assert_eq!(out.stdout, baseline.stdout);
        assert_eq!(out.stderr, baseline.stderr);
    }
    assert_eq!(delta_files(&state)?.len(), 64, "hard cap of 64 spill slots");
    drop(lock);

    let rep = feedback_report(dir)?;
    assert_eq!(rep["last_7_days"]["usage"]["run"]["calls"], 1 + 62 + 2);
    assert_eq!(rep["storage"]["status"], "degraded");
    assert_eq!(rep["storage"]["pending_deltas"], 64);
    assert_eq!(rep["storage"]["last_7_days"]["spilled"], 64);
    assert_eq!(rep["storage"]["last_7_days"]["dropped"], 4);
    assert_eq!(
        rep["storage"]["last_7_days"]["dropped_by_reason"]["spill_full"],
        4
    );

    let eff = efficiency_report(dir)?;
    assert_eq!(
        eff["last_7_days"]["counts"]["operations"]["run"]["calls"],
        1 + 62 + 2
    );
    assert_eq!(eff["storage"]["status"], "degraded");
    assert_eq!(eff["storage"]["pending_deltas"], 64);
    assert_eq!(eff["storage"]["last_7_days"]["efficiency"]["dropped"], 4);
    assert_eq!(
        eff["storage"]["last_7_days"]["efficiency"]["dropped_by_reason"]["spill_full"],
        4
    );

    // Zero-Trace and permissions check across all files in feedback/.
    for entry in fs::read_dir(&state)? {
        let path = entry?.path();
        assert_eq!(fs::metadata(&path)?.mode() & 0o077, 0);
        let text = fs::read_to_string(&path)?;
        assert!(!text.contains("payload_secret_word"));
        assert!(!text.contains(dir.to_str().ok_or("dir")?));
    }

    // Compaction clears all 64 slots and preserves the exact drop counts.
    assert!(cli(dir).args(["run", "--", "printf", "flush"]).output()?.status.success());
    assert!(delta_files(&state)?.is_empty());
    let rep_after = feedback_report(dir)?;
    assert_eq!(rep_after["last_7_days"]["usage"]["run"]["calls"], 1 + 62 + 2 + 1);
    assert_eq!(rep_after["storage"]["pending_deltas"], 0);
    assert_eq!(rep_after["storage"]["last_7_days"]["spilled"], 64);
    assert_eq!(rep_after["storage"]["last_7_days"]["dropped"], 4);
    assert_eq!(rep_after["storage"]["status"], "degraded");
    Ok(())
}

#[test]
fn write_burst_with_concurrent_readers_never_loses_increments_or_tears_snapshot() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let broken = json!({"token": Value::Null}).to_string().replace("null", "NaN");
    fs::write(dir.join("broken"), &broken)?;
    assert!(cli(dir).args(["run", "--", "printf", "seed"]).output()?.status.success());

    let mut writers = Vec::new();
    for idx in 0..20usize {
        let mut cmd = cli(dir);
        if idx % 2 == 0 {
            cmd.args(["run", "--", "printf", "ok"]);
        } else {
            cmd.args(["run", "--", "cat", "broken"]);
        }
        writers.push(cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?);
    }

    let mut readers = Vec::new();
    for _ in 0..8 {
        readers.push(
            cli(dir)
                .args(["feedback", "efficiency"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        );
    }

    for (idx, mut w) in writers.into_iter().enumerate() {
        let expected = if idx % 2 == 0 { 0 } else { 2 };
        assert_eq!(w.wait()?.code(), Some(expected));
    }
    for r in readers {
        let out = r.wait_with_output()?;
        assert!(
            out.status.success(),
            "reader failed under burst: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let snap: Value = serde_json::from_slice(&out.stdout)?;
        let c0 = snap["last_7_days"]["counts"]["child_zero_and_output_failed"]
            .as_u64()
            .ok_or("child_zero_and_output_failed")?;
        let r0 = snap["last_7_days"]["reasons"]["child_zero_calls"]
            .as_u64()
            .ok_or("child_zero_calls")?;
        assert_eq!(c0, r0, "torn snapshot between efficiency1 and reasons");
        assert_eq!(snap["last_7_days"]["metrics"]["reasons_status"], "complete");
        assert_eq!(snap["last_7_days"]["metrics"]["child_zero_unattributed"], 0);
    }

    // Final compacting run ensures everything is folded cleanly.
    assert!(cli(dir).args(["run", "--", "printf", "end"]).output()?.status.success());
    let rep = feedback_report(dir)?;
    let eff = efficiency_report(dir)?;
    assert_eq!(rep["last_7_days"]["usage"]["run"]["calls"], 22);
    assert_eq!(eff["last_7_days"]["counts"]["operations"]["run"]["calls"], 22);
    assert_eq!(eff["last_7_days"]["counts"]["child_zero_and_output_failed"], 10);
    assert_eq!(eff["last_7_days"]["reasons"]["child_zero_calls"], 10);
    assert_eq!(eff["last_7_days"]["metrics"]["reasons_status"], "complete");
    assert_eq!(rep["storage"]["last_7_days"]["dropped"], 0);
    assert_eq!(eff["storage"]["last_7_days"]["efficiency"]["dropped"], 0);
    assert_eq!(eff["storage"]["last_7_days"]["reasons"]["dropped"], 0);
    Ok(())
}

#[test]
fn utc_day_rollover_merges_prior_day_deltas_into_archive_and_rejects_future_skew() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(cli(dir).args(["run", "--", "printf", "seed"]).output()?.status.success());
    let state = state_dir(dir);
    let now = efficiency_report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;

    // Capture one real delta for today, then retarget copies to now - 1 and now - 30.
    let lock = open_dir(&state)?;
    lock.try_lock()?;
    assert!(cli(dir).args(["run", "--", "printf", "one"]).output()?.status.success());
    let sample_path = delta_files(&state)?.into_iter().next().ok_or("delta")?;
    let mut delta_val: Value = serde_json::from_slice(&fs::read(&sample_path)?)?;
    fs::remove_file(&sample_path)?;
    drop(lock);

    // Seed archive with yesterday (1 call) and active with today (1 call).
    let active_eff: Value = serde_json::from_slice(&fs::read(state.join(EFF_ACTIVE))?)?;
    let today_eff_row = active_eff[now.to_string()].clone();
    write_private(
        &state.join(EFF_ARCHIVE),
        &serde_json::to_vec(&json!({ (now - 1).to_string(): today_eff_row }))?,
    )?;
    let active_imp: Value = serde_json::from_slice(&fs::read(state.join(IMPACT_ACTIVE))?)?;
    let today_imp_row = active_imp[now.to_string()].clone();
    write_private(
        &state.join(concat!(env!("CARGO_PKG_VERSION"), "-impact1.archive.json")),
        &serde_json::to_vec(&json!({ (now - 1).to_string(): today_imp_row }))?,
    )?;

    // Place a midnight-race delta for now - 1 and an expired delta for now - 30.
    delta_val["utc_day"] = json!(now - 1);
    write_private(&state.join(format!("{DELTA_PREFIX}00.json")), &serde_json::to_vec(&delta_val)?)?;
    delta_val["utc_day"] = json!(now - 30);
    write_private(&state.join(format!("{DELTA_PREFIX}01.json")), &serde_json::to_vec(&delta_val)?)?;

    // Read-only reports add yesterday's delta into yesterday and exclude expired now - 30.
    let rep_before = feedback_report(dir)?;
    assert_eq!(rep_before["days"][(now - 1).to_string()]["usage"]["run"]["calls"], 2);
    assert_eq!(rep_before["last_7_days"]["usage"]["run"]["calls"], 3);
    assert!(rep_before["days"].get((now - 30).to_string()).is_none());

    let eff_before = efficiency_report(dir)?;
    assert_eq!(eff_before["last_30_days"]["counts"]["operations"]["run"]["calls"], 3);

    // Next write compacts yesterday's delta into archive and prunes expired delta.
    assert!(cli(dir).args(["run", "--", "printf", "today"]).output()?.status.success());
    assert!(delta_files(&state)?.is_empty());
    let eff_arc: Value = serde_json::from_slice(&fs::read(state.join(EFF_ARCHIVE))?)?;
    assert_eq!(eff_arc[(now - 1).to_string()]["operations"]["run"]["calls"], 2);
    assert!(eff_arc.get((now - 30).to_string()).is_none());

    let eff_after = efficiency_report(dir)?;
    assert_eq!(eff_after["last_30_days"]["counts"]["operations"]["run"]["calls"], 4);

    // Future-day delta: report excludes future day; explicit write fails closed without deleting it.
    delta_val["utc_day"] = json!(now + 1);
    let future_delta = state.join(format!("{DELTA_PREFIX}02.json"));
    write_private(&future_delta, &serde_json::to_vec(&delta_val)?)?;
    assert_eq!(
        efficiency_report(dir)?["last_30_days"]["counts"]["operations"]["run"]["calls"],
        4
    );
    let step_fail = cli(dir).args(["feedback", "step", "--case", "first_pass"]).output()?;
    assert_eq!(step_fail.status.code(), Some(2));
    assert!(future_delta.exists());
    Ok(())
}

#[test]
fn corrupt_delta_and_health_files_fail_closed_without_breaking_commands() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(cli(dir).args(["run", "--", "printf", "seed"]).output()?.status.success());
    let state = state_dir(dir);

    // 1) Corrupt delta files (bad JSON, duplicate key, bad mode, hardlink, oversized) fail closed.
    let bad_delta = state.join(format!("{DELTA_PREFIX}00.json"));
    write_private(&bad_delta, br#"{"utc_day":1,"private_delta_fixture":true}"#)?;
    for args in [["feedback", "report"], ["feedback", "efficiency"]] {
        let out = cli(dir).args(args).output()?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8(out.stderr)?.contains("private_delta_fixture"));
    }
    // Business command still succeeds and preserves its own observation without deleting bad delta.
    let baseline = cli(dir)
        .env("BROXY_FEEDBACK", "0")
        .args(["run", "--", "sh", "-c", "printf ok; exit 19"])
        .output()?;
    let run = cli(dir).args(["run", "--", "sh", "-c", "printf ok; exit 19"]).output()?;
    assert_eq!(run.status.code(), baseline.status.code());
    assert_eq!(run.stdout, baseline.stdout);
    assert_eq!(run.stderr, baseline.stderr);
    assert!(bad_delta.exists());

    // Duplicate key, world-readable permissions, hardlink, and oversized delta all fail closed.
    write_private(&bad_delta, br#"{"utc_day":1,"utc_day":2}"#)?;
    assert_eq!(cli(dir).args(["feedback", "report"]).output()?.status.code(), Some(2));
    write_private(&bad_delta, &vec![b' '; 4 * 1024 + 1])?;
    assert_eq!(cli(dir).args(["feedback", "report"]).output()?.status.code(), Some(2));
    let valid_min = br#"{"utc_day":1,"reasons":{"failed_calls":0,"child_zero_calls":0,"partial_redaction_omissions":0}}"#;
    write_private(&bad_delta, valid_min)?;
    fs::set_permissions(&bad_delta, fs::Permissions::from_mode(0o644))?;
    assert_eq!(cli(dir).args(["feedback", "report"]).output()?.status.code(), Some(2));
    fs::set_permissions(&bad_delta, fs::Permissions::from_mode(0o600))?;
    let linked = dir.join("delta-hardlink");
    fs::hard_link(&bad_delta, &linked)?;
    assert_eq!(cli(dir).args(["feedback", "report"]).output()?.status.code(), Some(2));
    fs::remove_file(&linked)?;
    fs::remove_file(&bad_delta)?;
    assert_eq!(feedback_report(dir)?["last_7_days"]["usage"]["run"]["calls"], 2);

    // 2) Symlink delta is never followed or deleted, fails reports closed.
    let decoy = dir.join("decoy");
    fs::write(&decoy, b"untouched")?;
    symlink(&decoy, &bad_delta)?;
    assert_eq!(cli(dir).args(["feedback", "report"]).output()?.status.code(), Some(2));
    assert_eq!(cli(dir).args(["run", "--", "printf", "x"]).output()?.stdout, b"x");
    assert_eq!(fs::read(&decoy)?, b"untouched");
    fs::remove_file(&bad_delta)?;

    // 3) Corrupt storage1.json fails reports closed without leaking text or breaking run.
    let health = state.join(STORAGE_ACTIVE);
    write_private(&health, br#"{"1":{"private_health_fixture":true}}"#)?;
    for args in [["feedback", "report"], ["feedback", "efficiency"]] {
        let out = cli(dir).args(args).output()?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8(out.stderr)?.contains("private_health_fixture"));
    }
    assert_eq!(cli(dir).args(["run", "--", "printf", "ok"]).output()?.stdout, b"ok");
    fs::remove_file(&health)?;

    // 4) Symlink at storage1.lock is never followed and fails closed.
    let lock_path = state.join(STORAGE_LOCK);
    if lock_path.exists() {
        fs::remove_file(&lock_path)?;
    }
    symlink(&decoy, &lock_path)?;
    assert_eq!(cli(dir).args(["feedback", "report"]).output()?.status.code(), Some(2));
    assert_eq!(cli(dir).args(["run", "--", "printf", "ok"]).output()?.stdout, b"ok");
    assert_eq!(fs::read(&decoy)?, b"untouched");
    fs::remove_file(&lock_path)?;

    // 5) Corrupt canonical impact1.json records observable store_invalid drop while peer succeeds.
    let impact_path = state.join(IMPACT_ACTIVE);
    let saved_impact = fs::read(&impact_path)?;
    write_private(&impact_path, b"corrupt impact")?;
    assert!(cli(dir).args(["run", "--", "printf", "peer"]).output()?.status.success());
    assert_eq!(fs::read(&impact_path)?, b"corrupt impact");
    // Restore canonical impact1.json: report now surfaces the recorded store_invalid loss!
    write_private(&impact_path, &saved_impact)?;
    let recovered = feedback_report(dir)?;
    assert_eq!(recovered["storage"]["status"], "degraded");
    assert!(
        recovered["storage"]["last_7_days"]["dropped_by_reason"]["store_invalid"]
            .as_u64()
            .is_some_and(|n| n >= 1)
    );
    Ok(())
}

#[test]
fn explicit_writes_and_reports_fail_closed_on_lock_timeout() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(cli(dir).args(["run", "--", "printf", "seed"]).output()?.status.success());
    let state = state_dir(dir);

    let lock = open_dir(&state)?;
    lock.try_lock()?;
    let mut children = Vec::new();
    for args in [
        &["feedback", "report"][..],
        &["feedback", "efficiency"][..],
        &["feedback", "bug", "--case", "pipeline"][..],
        &["feedback", "step", "--case", "first_pass"][..],
    ] {
        children.push((
            args,
            cli(dir)
                .args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        ));
    }
    for (args, child) in children {
        let out = child.wait_with_output()?;
        assert_eq!(out.status.code(), Some(2), "{args:?} must fail on timeout");
        assert!(out.stdout.is_empty(), "{args:?} must not emit stdout on timeout");
    }
    drop(lock);
    Ok(())
}

#[test]
fn old_format_compatibility_rollback_and_health_bounds() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let now = efficiency_report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    let state = state_dir(dir);
    fs::create_dir_all(&state)?;
    fs::set_permissions(dir.join(".local/state/broxy"), fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;

    // Seed old f64a194 single-file efficiency1.json and old object-format impact1.json.
    let old_eff = json!({
        "operations": {"run": {"calls": 1, "complete": 1, "input_bytes": 2, "output_bytes": 2, "expanded_bytes": 0}},
        "retry_reasons": {}, "drill_reasons": {},
        "child": {"exit_zero": 1}, "stage": {"ok": 1}, "delivery": {"complete": 1}, "measurement": {"complete": 1},
        "purpose": {"unknown": {"calls": 1, "output_bytes": 2}},
        "reason": {"unknown": {"calls": 1, "output_bytes": 2}},
        "mode_switch": {"unknown": {"calls": 1, "output_bytes": 2}},
        "log_purpose": {}, "log_drill": {}, "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0}, "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0, "failed_after_spawn": 0, "child_zero_and_output_failed": 0,
        "capture_abort_requested": 0, "late_flush_failed": 0
    });
    let old_imp = json!({
        "impact": {"pairs": 1, "input_bytes": 2, "output_bytes": 2, "log_read_bytes": 0, "expanded": 0, "truncated": 0, "privacy_marks": 0, "identifier_marks": 0},
        "bugs": {}, "suggestions": {},
        "usage": {"run": {"calls": 1, "errors": 0, "elapsed_ms": 5}}
    });
    write_private(
        &state.join(EFF_ACTIVE),
        &serde_json::to_vec(&json!({ (now - 1).to_string(): old_eff, now.to_string(): old_eff }))?,
    )?;
    write_private(
        &state.join(IMPACT_ACTIVE),
        &serde_json::to_vec(&json!({ (now - 1).to_string(): old_imp, now.to_string(): old_imp }))?,
    )?;

    // Read-only reports work without mutating legacy files.
    assert_eq!(efficiency_report(dir)?["last_7_days"]["counts"]["operations"]["run"]["calls"], 2);
    assert_eq!(feedback_report(dir)?["last_7_days"]["usage"]["run"]["calls"], 2);
    assert!(!state.join(EFF_ARCHIVE).exists());

    // Spill 2 runs under lock, then compact with 1 run.
    let lock = open_dir(&state)?;
    lock.try_lock()?;
    for _ in 0..2 {
        assert!(cli(dir).args(["run", "--", "printf", "ok"]).output()?.status.success());
    }
    drop(lock);
    assert!(cli(dir).args(["run", "--", "printf", "ok"]).output()?.status.success());

    // Strict f64a194 parser must still parse both active and archive with zero unknown fields!
    let active_parsed: BTreeMap<u64, LegacyF64Day> =
        serde_json::from_slice(&fs::read(state.join(EFF_ACTIVE))?)?;
    let archive_parsed: BTreeMap<u64, LegacyF64Day> =
        serde_json::from_slice(&fs::read(state.join(EFF_ARCHIVE))?)?;
    assert_eq!(active_parsed[&now].operations["run"]["calls"], 4);
    assert_eq!(archive_parsed[&(now - 1)].operations["run"]["calls"], 1);

    // 30 saturated storage1 health days must stay strictly within 4 KiB active / 48 KiB archive.
    let n = u64::MAX;
    let schema = json!({
        "spilled": n, "dropped": n,
        "dropped_by_reason": {
            "lock_timeout": n, "spill_full": n, "spill_io": n,
            "store_invalid": n, "clock_skew": n, "size_limit": n, "io_error": n
        }
    });
    let full_day = json!({"schemas": {"impact": schema, "efficiency": schema, "reasons": schema}});
    let days: BTreeMap<_, _> = (0..30).map(|age| (now - age, &full_day)).collect();
    let packed = serde_json::to_vec(&days)?;
    assert!(packed.len() <= 48 * 1024, "saturated storage1 size {}", packed.len());
    write_private(&state.join(STORAGE_ACTIVE), &packed)?;
    let lock = open_dir(&state)?;
    lock.try_lock()?;
    // Trigger one spill + compact to roll storage1 into archive + active.
    assert!(cli(dir).args(["run", "--", "printf", "ok"]).output()?.status.success());
    drop(lock);
    assert!(cli(dir).args(["run", "--", "printf", "ok"]).output()?.status.success());
    assert!(fs::metadata(state.join(STORAGE_ACTIVE))?.len() <= 4 * 1024);
    assert!(fs::metadata(state.join(STORAGE_ARCHIVE))?.len() <= 48 * 1024);
    Ok(())
}

#[test]
fn impact_only_mode_spills_under_held_lock_and_compacts_on_explicit_bug() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let run_impact_only = || {
        cli(dir)
            .env("BROXY_EFFICIENCY", "0")
            .args(["run", "--", "printf", "ok"])
            .output()
    };
    assert!(run_impact_only()?.status.success());
    let state = state_dir(dir);
    assert!(!state.join(EFF_ACTIVE).exists());

    let lock = open_dir(&state)?;
    lock.try_lock()?;
    for _ in 0..3 {
        let out = run_impact_only()?;
        assert!(out.status.success() && out.stdout == b"ok" && out.stderr.is_empty());
    }
    assert_eq!(delta_files(&state)?.len(), 3);
    drop(lock);

    let before = feedback_report(dir)?;
    assert_eq!(before["last_7_days"]["usage"]["run"]["calls"], 4);
    assert_eq!(before["storage"]["pending_deltas"], 3);
    assert_eq!(before["storage"]["last_7_days"]["spilled"], 3);

    // Explicit `feedback bug` compacts pending impact deltas and records the bug in one pass.
    let bug = cli(dir)
        .env("BROXY_EFFICIENCY", "0")
        .args(["feedback", "bug", "--case", "slow-command"])
        .output()?;
    assert!(bug.status.success());
    assert!(delta_files(&state)?.is_empty());
    assert!(!state.join(EFF_ACTIVE).exists());

    let after = feedback_report(dir)?;
    assert_eq!(after["last_7_days"]["usage"]["run"]["calls"], 4);
    assert_eq!(after["last_7_days"]["bugs"]["slow-command"], 1);
    assert_eq!(after["storage"]["pending_deltas"], 0);
    assert_eq!(after["storage"]["last_7_days"]["spilled"], 3);
    assert_eq!(after["storage"]["status"], "complete");
    Ok(())
}
