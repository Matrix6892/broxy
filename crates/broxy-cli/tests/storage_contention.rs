//! Storage contention, shared reads, independent daily-aggregate fallback shard,
//! honest observability (`best_effort` / `degraded`), crash-safe rollover, UTC windows,
//! corruption isolation, and legacy rollback tests.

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
const IMPACT_ARCHIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-impact1.archive.json");
const IMPACT_OVERFLOW: &str = concat!(env!("CARGO_PKG_VERSION"), "-impact1-overflow.json");
const EFF_ACTIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1.json");
const EFF_ARCHIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1.archive.json");
const EFF_OVERFLOW: &str = concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-overflow.json");
const EFF_OVERFLOW_ARCHIVE: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "-efficiency1-overflow.archive.json"
);
const STORAGE_ACTIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1.json");
const STORAGE_ARCHIVE: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1.archive.json");
const STORAGE_LOCK: &str = concat!(env!("CARGO_PKG_VERSION"), "-storage1.lock");
const LOSSES: &str = concat!(env!("CARGO_PKG_VERSION"), "-losses1.json");
const LOSSES_LOCK: &str = concat!(env!("CARGO_PKG_VERSION"), "-losses1.lock");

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

fn open_lock_file(path: &Path) -> Result<File> {
    Ok(File::options()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?)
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

fn write_private(path: &Path, bytes: &[u8]) -> Result {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn held_lock_uses_daily_fallback_aggregate_without_loss_or_per_call_files() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let seed = cli(dir).args(["run", "--", "printf", "seed"]).output()?;
    assert!(seed.status.success() && seed.stdout == b"seed");
    let state = state_dir(dir);

    let mut baseline_ms = Vec::new();
    let mut baseline = None;
    for _ in 0..3 {
        let started = Instant::now();
        let out = cli(dir)
            .env("BROXY_FEEDBACK", "0")
            .args(["run", "--", "sh", "-c", "printf ok; exit 17"])
            .output()?;
        baseline_ms.push(started.elapsed().as_millis());
        assert_eq!(out.status.code(), Some(17));
        baseline = Some(out);
    }
    let baseline = baseline.ok_or("missing baseline output")?;
    baseline_ms.sort_unstable();
    let baseline_median = baseline_ms[baseline_ms.len() / 2];

    let lock = open_dir(&state)?;
    lock.try_lock()?;
    let mut elapsed_ms = Vec::new();
    for _ in 0..10 {
        let started = Instant::now();
        let out = cli(dir)
            .args(["run", "--", "sh", "-c", "printf ok; exit 17"])
            .output()?;
        elapsed_ms.push(started.elapsed().as_millis());
        assert_eq!(out.status.code(), baseline.status.code());
        assert_eq!(out.stdout, baseline.stdout);
        assert_eq!(out.stderr, baseline.stderr);
    }
    drop(lock);

    elapsed_ms.sort_unstable();
    let median = elapsed_ms[elapsed_ms.len() / 2];
    let overhead = median.saturating_sub(baseline_median);
    assert!(
        overhead < 50 && median < 180,
        "expected fast fallback well below 250ms lock wait, got median {median}ms (baseline {baseline_median}ms, overhead {overhead}ms, samples {elapsed_ms:?})"
    );

    // Strictly O(1) daily-aggregate files on disk: no per-call delta files exist.
    let mut entries = Vec::new();
    for entry in fs::read_dir(&state)? {
        let path = entry?.path();
        assert_eq!(fs::metadata(&path)?.mode() & 0o077, 0);
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("filename")?
            .to_owned();
        assert!(!name.contains("delta"), "unexpected per-call file: {name}");
        let text = fs::read_to_string(&path)?;
        assert!(!text.contains(dir.to_str().ok_or("dir")?));
        entries.push(name);
    }
    assert!(entries.len() <= 6, "bounded daily files only: {entries:?}");

    // Read-only reports sum primary + fallback in memory without modifying disk.
    let before_overflow = fs::read(state.join(EFF_OVERFLOW))?;
    let rep = feedback_report(dir)?;
    assert_eq!(rep["last_7_days"]["usage"]["run"]["calls"], 11);
    assert_eq!(rep["storage"]["status"], "best_effort");
    assert_eq!(rep["storage"]["last_7_days"]["fallback_writes"], 10);
    assert_eq!(rep["storage"]["last_7_days"]["dropped"], 0);

    let eff = efficiency_report(dir)?;
    assert_eq!(
        eff["last_7_days"]["counts"]["operations"]["run"]["calls"],
        11
    );
    assert_eq!(eff["last_7_days"]["storage"]["status"], "best_effort");
    assert_eq!(
        eff["last_7_days"]["storage"]["efficiency"]["fallback_writes"],
        10
    );
    assert_eq!(eff["last_7_days"]["storage"]["efficiency"]["dropped"], 0);
    assert_eq!(fs::read(state.join(EFF_OVERFLOW))?, before_overflow);

    // Next uncontended write updates primary only: no compaction, no double counting.
    let next = cli(dir).args(["run", "--", "printf", "done"]).output()?;
    assert!(next.status.success() && next.stdout == b"done");
    let rep_after = feedback_report(dir)?;
    let eff_after = efficiency_report(dir)?;
    assert_eq!(rep_after["last_7_days"]["usage"]["run"]["calls"], 12);
    assert_eq!(
        eff_after["last_7_days"]["counts"]["operations"]["run"]["calls"],
        12
    );
    assert_eq!(rep_after["storage"]["last_7_days"]["fallback_writes"], 10);
    assert_eq!(
        eff_after["last_7_days"]["storage"]["efficiency"]["fallback_writes"],
        10
    );
    Ok(())
}

#[test]
fn shared_readers_run_concurrently_without_blocking_each_other() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "ok"])
            .output()?
            .status
            .success()
    );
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
        let quality = if json.get("days").is_some() {
            &json["storage"]
        } else {
            &json["last_7_days"]["storage"]
        };
        assert_eq!(quality["status"], "best_effort");
    }
    drop(shared);
    Ok(())
}

#[test]
fn reader_releases_primary_lock_before_waiting_on_busy_fallback_lock() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "seed"])
            .output()?
            .status
            .success()
    );
    let state = state_dir(dir);

    // Trigger one fallback write so storage1.lock exists.
    let dir_lock = open_dir(&state)?;
    dir_lock.try_lock()?;
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "fb"])
            .output()?
            .status
            .success()
    );
    drop(dir_lock);

    // Hold ONLY the fallback lock (Level 2); primary dir lock (Level 1) is free.
    let fb_lock = open_lock_file(&state.join(STORAGE_LOCK))?;
    fb_lock.try_lock()?;

    let reader = cli(dir)
        .args(["feedback", "report"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // While the reader waits up to 250ms on FallbackLock, primary writes must not be blocked!
    let start = Instant::now();
    let bug = cli(dir)
        .args(["feedback", "bug", "--case", "pipeline"])
        .output()?;
    let bug_ms = start.elapsed().as_millis();
    assert!(bug.status.success());
    assert!(
        bug_ms < 150,
        "primary explicit write was blocked by reader waiting on fallback lock ({bug_ms}ms)"
    );

    let reader_out = reader.wait_with_output()?;
    assert_eq!(reader_out.status.code(), Some(2));
    assert!(reader_out.stdout.is_empty());
    drop(fb_lock);

    let rep = feedback_report(dir)?;
    assert_eq!(rep["last_7_days"]["usage"]["run"]["calls"], 2);
    assert_eq!(rep["last_7_days"]["bugs"]["pipeline"], 1);
    Ok(())
}

#[test]
fn both_locks_held_stays_fast_and_counts_missed_writes() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "seed"])
            .output()?
            .status
            .success()
    );
    let state = state_dir(dir);

    let mut base_times = Vec::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        let out = cli(dir)
            .env("BROXY_FEEDBACK", "0")
            .args(["run", "--", "printf", "ok"])
            .output()?;
        base_times.push(t0.elapsed().as_millis());
        assert!(out.status.success() && out.stdout == b"ok" && out.stderr.is_empty());
    }
    base_times.sort_unstable();
    let base_median = base_times[base_times.len() / 2];

    let dir_lock = open_dir(&state)?;
    dir_lock.try_lock()?;
    let fb_lock = open_lock_file(&state.join(STORAGE_LOCK))?;
    fb_lock.try_lock()?;

    let mut times = Vec::new();
    for _ in 0..3 {
        let t0 = Instant::now();
        let out = cli(dir).args(["run", "--", "printf", "ok"]).output()?;
        times.push(t0.elapsed().as_millis());
        assert!(out.status.success() && out.stdout == b"ok" && out.stderr.is_empty());
    }
    drop(fb_lock);
    drop(dir_lock);

    times.sort_unstable();
    let contended_median = times[times.len() / 2];
    let overhead = contended_median.saturating_sub(base_median);
    assert!(
        overhead < 50 && contended_median < 180,
        "both-locked overhead too high: median {contended_median}ms (baseline {base_median}ms, overhead {overhead}ms, samples {times:?})"
    );
    // Each missing automatic write counts once, with no synthetic step.
    let rep = feedback_report(dir)?;
    let eff = efficiency_report(dir)?;
    assert_eq!(rep["storage"]["status"], "degraded");
    for key in ["last_7_days", "last_30_days"] {
        assert_eq!(rep["storage"][key]["dropped_by_reason"]["lock_timeout"], 3);
        assert_eq!(eff[key]["storage"]["status"], "degraded");
        let schema = &eff[key]["storage"]["efficiency"];
        assert_eq!(schema["dropped"], 3);
        assert_eq!(schema["dropped_by_reason"]["lock_timeout"], 3);
        assert_eq!(eff[key]["storage"]["reasons"]["dropped"], 0);
        assert_eq!(eff[key]["rejected_steps_by_reason"], json!({}));
    }
    assert_eq!(rep["last_7_days"]["usage"]["run"]["calls"], 1);
    assert_eq!(
        eff["last_7_days"]["counts"]["operations"]["run"]["calls"],
        1
    );
    Ok(())
}

#[test]
fn rejected_step_and_busy_snapshot_have_distinct_receipts_and_no_phantom_success() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let state = state_dir(dir);
    assert!(cli(dir).args(["run", "--", "true"]).status()?.success());
    let primary = open_dir(&state)?;
    primary.try_lock()?;
    let fallback = open_lock_file(&state.join(STORAGE_LOCK))?;
    fallback.try_lock()?;
    let rejected = cli(dir)
        .args(["feedback", "step", "--case", "first_pass"])
        .output()?;
    assert_eq!(rejected.status.code(), Some(2));
    assert!(rejected.stdout.is_empty());
    assert_eq!(
        rejected.stderr,
        b"broxy: could not record local step (lock_timeout)\n"
    );
    let busy = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert_eq!(busy.status.code(), Some(2));
    assert!(busy.stdout.is_empty());
    assert_eq!(
        busy.stderr,
        b"broxy: efficiency snapshot unavailable (lock_timeout)\n"
    );
    drop(fallback);
    drop(primary);
    let report = efficiency_report(dir)?;
    for key in ["last_7_days", "last_30_days"] {
        assert_eq!(report[key]["metrics"]["steps"]["total"], 0);
        assert_eq!(
            report[key]["rejected_steps_by_reason"],
            json!({"lock_timeout":1})
        );
        assert_eq!(report[key]["storage"]["status"], "degraded");
        assert_eq!(report[key]["storage"]["efficiency"]["dropped"], 1);
    }
    assert_eq!(feedback_report(dir)?["storage"]["status"], "best_effort");
    Ok(())
}

#[test]
fn loss_history_is_private_strict_bounded_and_independent_of_event_writes() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let state = state_dir(dir);
    assert!(cli(dir).args(["run", "--", "true"]).status()?.success());
    let now = efficiency_report(dir)?["utc_day"]
        .as_u64()
        .ok_or("utc_day")?;
    let path = state.join(LOSSES);
    assert!(!path.exists());
    let row = json!({"steps":{"io_error":1}, "automatic":{"impact":{"lock_timeout":2}}});
    let history: BTreeMap<_, _> = [0, 6, 7, 29, 30].map(|age| (now - age, &row)).into();
    write_private(&path, &serde_json::to_vec(&history)?)?;
    let efficiency = efficiency_report(dir)?;
    assert_eq!(
        efficiency["last_7_days"]["rejected_steps_by_reason"]["io_error"],
        2
    );
    assert_eq!(
        efficiency["last_30_days"]["storage"]["efficiency"]["dropped"],
        4
    );
    assert_eq!(
        feedback_report(dir)?["storage"]["last_30_days"]["dropped"],
        8
    );
    assert_eq!(fs::read(&path)?, serde_json::to_vec(&history)?);
    for invalid in [
        br#"{"1":{"steps":{"lock_timeout":1,"lock_timeout":2},"automatic":{}}}"#.as_slice(),
        br#"{"1":{"steps":{},"automatic":{"impact":{"private_fixture":2}}}}"#,
        br#"{"1":{"steps":{},"automatic":{}},"1":{"steps":{},"automatic":{}}}"#,
    ] {
        write_private(&path, invalid)?;
        let out = cli(dir).args(["feedback", "efficiency"]).output()?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            out.stderr,
            b"broxy: efficiency snapshot unavailable (store_invalid)\n"
        );
        assert!(
            cli(dir)
                .args(["feedback", "step", "--case", "unknown"])
                .output()?
                .status
                .success()
        );
        assert_eq!(fs::read(&path)?, invalid);
    }
    fs::remove_file(&path)?;
    let target = dir.join("marker");
    write_private(&target, b"{}")?;
    symlink(&target, &path)?;
    let invalid = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert_eq!(
        invalid.stderr,
        b"broxy: efficiency snapshot unavailable (store_invalid)\n"
    );
    assert_eq!(fs::read(&target)?, b"{}");
    Ok(())
}

#[test]
fn primary_rejection_is_observable_with_the_health_lock_busy() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let state = state_dir(dir);
    assert!(cli(dir).args(["run", "--", "true"]).status()?.success());
    let day = efficiency_report(dir)?["utc_day"].as_u64().ok_or("day")?;
    let active = state.join(EFF_ACTIVE);
    let original: Value = serde_json::from_slice(&fs::read(&active)?)?;
    let future = json!({ (day + 2).to_string(): original[day.to_string()] });
    write_private(&active, &serde_json::to_vec(&future)?)?;
    let backup = open_lock_file(&state.join(STORAGE_LOCK))?;
    backup.try_lock()?;
    assert!(cli(dir).args(["run", "--", "true"]).status()?.success());
    drop(backup);
    let report = efficiency_report(dir)?;
    for key in ["last_7_days", "last_30_days"] {
        let storage = &report[key]["storage"];
        assert_eq!(storage["status"], "degraded");
        assert_eq!(storage["efficiency"]["dropped_by_reason"]["clock_skew"], 1);
        assert_eq!(storage["efficiency"]["dropped"], 1);
        assert_eq!(report[key]["rejected_steps_by_reason"], json!({}));
    }
    Ok(())
}

#[test]
fn loss_counter_failure_preserves_command_result_without_guessing_a_loss() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let state = state_dir(dir);
    assert!(cli(dir).args(["run", "--", "true"]).status()?.success());
    let primary = open_dir(&state)?;
    let fallback = open_lock_file(&state.join(STORAGE_LOCK))?;
    let losses = open_lock_file(&state.join(LOSSES_LOCK))?;
    primary.try_lock()?;
    fallback.try_lock()?;
    losses.try_lock()?;
    let out = cli(dir).args(["run", "--", "printf", "ok"]).output()?;
    assert!(out.status.success() && out.stdout == b"ok" && out.stderr.is_empty());
    drop(primary);
    drop(fallback);
    drop(losses);
    assert!(!state.join(LOSSES).exists());
    let report = efficiency_report(dir)?;
    assert_eq!(report["last_7_days"]["storage"]["status"], "best_effort");
    assert_eq!(
        report["last_7_days"]["counts"]["operations"]["run"]["calls"],
        1
    );
    Ok(())
}

#[test]
fn write_burst_with_concurrent_readers_never_loses_increments_or_tears_snapshot() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let broken = json!({"token": Value::Null})
        .to_string()
        .replace("null", "NaN");
    fs::write(dir.join("broken"), &broken)?;
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "seed"])
            .output()?
            .status
            .success()
    );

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

    let rep = feedback_report(dir)?;
    let eff = efficiency_report(dir)?;
    assert_eq!(rep["last_7_days"]["usage"]["run"]["calls"], 21);
    assert_eq!(
        eff["last_7_days"]["counts"]["operations"]["run"]["calls"],
        21
    );
    assert_eq!(
        eff["last_7_days"]["counts"]["child_zero_and_output_failed"],
        10
    );
    assert_eq!(eff["last_7_days"]["reasons"]["child_zero_calls"], 10);
    assert_eq!(eff["last_7_days"]["metrics"]["reasons_status"], "complete");
    assert_eq!(rep["storage"]["last_7_days"]["dropped"], 0);
    assert_eq!(eff["last_7_days"]["storage"]["efficiency"]["dropped"], 0);
    assert_eq!(eff["last_7_days"]["storage"]["reasons"]["dropped"], 0);
    Ok(())
}

#[test]
fn utc_day_rollover_on_fallback_shard_retains_30_days_and_rejects_future_skew() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "seed"])
            .output()?
            .status
            .success()
    );
    let state = state_dir(dir);
    let now = efficiency_report(dir)?["utc_day"]
        .as_u64()
        .ok_or("utc_day")?;

    // Copy one valid day row from primary active files to seed fallback prior/expired days.
    let active_eff: Value = serde_json::from_slice(&fs::read(state.join(EFF_ACTIVE))?)?;
    let eff_row = active_eff[now.to_string()].clone();
    let active_imp: Value = serde_json::from_slice(&fs::read(state.join(IMPACT_ACTIVE))?)?;
    let imp_row = active_imp[now.to_string()].clone();

    write_private(
        &state.join(EFF_ARCHIVE),
        &serde_json::to_vec(&json!({ (now - 1).to_string(): eff_row }))?,
    )?;
    write_private(
        &state.join(IMPACT_ARCHIVE),
        &serde_json::to_vec(&json!({ (now - 1).to_string(): imp_row }))?,
    )?;
    write_private(
        &state.join(EFF_OVERFLOW),
        &serde_json::to_vec(&json!({
            (now - 1).to_string(): eff_row,
            (now - 30).to_string(): eff_row
        }))?,
    )?;
    write_private(
        &state.join(IMPACT_OVERFLOW),
        &serde_json::to_vec(&json!({
            (now - 1).to_string(): imp_row,
            (now - 30).to_string(): imp_row
        }))?,
    )?;

    // Read-only reports sum primary[now-1] + fallback[now-1] and exclude expired now-30.
    let rep_before = feedback_report(dir)?;
    assert_eq!(
        rep_before["days"][(now - 1).to_string()]["usage"]["run"]["calls"],
        2
    );
    assert_eq!(rep_before["last_7_days"]["usage"]["run"]["calls"], 3);
    assert!(rep_before["days"].get((now - 30).to_string()).is_none());
    assert!(!state.join(EFF_OVERFLOW_ARCHIVE).exists());

    // Fallback write under held dir lock rolls now-1 to overflow archive and drops now-30.
    let lock = open_dir(&state)?;
    lock.try_lock()?;
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "fb"])
            .output()?
            .status
            .success()
    );
    drop(lock);

    let fb_arc: Value = serde_json::from_slice(&fs::read(state.join(EFF_OVERFLOW_ARCHIVE))?)?;
    assert_eq!(
        fb_arc[(now - 1).to_string()]["operations"]["run"]["calls"],
        1
    );
    assert!(fb_arc.get((now - 30).to_string()).is_none());
    let eff_after = efficiency_report(dir)?;
    assert_eq!(
        eff_after["last_30_days"]["counts"]["operations"]["run"]["calls"],
        4
    );

    // Future date in fallback: excluded from report; fallback write refuses and records clock_skew.
    let future_bytes = serde_json::to_vec(&json!({ (now + 1).to_string(): eff_row }))?;
    write_private(&state.join(EFF_OVERFLOW), &future_bytes)?;
    assert_eq!(
        efficiency_report(dir)?["last_30_days"]["counts"]["operations"]["run"]["calls"],
        3
    );
    let lock = open_dir(&state)?;
    lock.try_lock()?;
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "skew"])
            .output()?
            .status
            .success()
    );
    drop(lock);
    assert_eq!(fs::read(state.join(EFF_OVERFLOW))?, future_bytes);
    let skew_rep = efficiency_report(dir)?;
    assert_eq!(skew_rep["last_7_days"]["storage"]["status"], "degraded");
    assert_eq!(
        skew_rep["last_7_days"]["storage"]["efficiency"]["dropped_by_reason"]["clock_skew"],
        1
    );
    Ok(())
}

#[test]
fn corrupt_stores_record_degraded_drops_and_corrupt_archive_keeps_hot_today_working() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "seed"])
            .output()?
            .status
            .success()
    );
    let state = state_dir(dir);
    let now = efficiency_report(dir)?["utc_day"]
        .as_u64()
        .ok_or("utc_day")?;

    // 1) Corrupt archive must not impair automatic today writes on the hot active file.
    write_private(&state.join(EFF_ARCHIVE), b"corrupt_archive_fixture")?;
    write_private(&state.join(IMPACT_ARCHIVE), b"corrupt_archive_fixture")?;
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "hot"])
            .output()?
            .status
            .success()
    );
    let eff_active: Value = serde_json::from_slice(&fs::read(state.join(EFF_ACTIVE))?)?;
    assert_eq!(eff_active[now.to_string()]["operations"]["run"]["calls"], 2);
    fs::remove_file(state.join(EFF_ARCHIVE))?;
    fs::remove_file(state.join(IMPACT_ARCHIVE))?;

    // 2) Corrupt primary impact1.json records store_invalid drop while efficiency1 succeeds.
    let saved_impact = fs::read(state.join(IMPACT_ACTIVE))?;
    write_private(&state.join(IMPACT_ACTIVE), b"corrupt primary impact")?;
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "peer"])
            .output()?
            .status
            .success()
    );
    assert_eq!(
        fs::read(state.join(IMPACT_ACTIVE))?,
        b"corrupt primary impact"
    );
    write_private(&state.join(IMPACT_ACTIVE), &saved_impact)?;
    let recovered = feedback_report(dir)?;
    assert_eq!(recovered["storage"]["status"], "degraded");
    assert_eq!(
        recovered["storage"]["last_7_days"]["dropped_by_reason"]["store_invalid"],
        1
    );

    // 3) Corrupt fallback efficiency1-overflow.json fails efficiency report closed without leak
    //    and records store_invalid drop on fallback write while impact fallback still succeeds.
    let eff_ov = state.join(EFF_OVERFLOW);
    write_private(&eff_ov, br#"{"1":{"private_overflow_fixture":true}}"#)?;
    let bad_eff = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert_eq!(bad_eff.status.code(), Some(2));
    assert!(bad_eff.stdout.is_empty());
    assert!(!String::from_utf8(bad_eff.stderr)?.contains("private_overflow_fixture"));

    let lock = open_dir(&state)?;
    lock.try_lock()?;
    let baseline = cli(dir)
        .env("BROXY_FEEDBACK", "0")
        .args(["run", "--", "sh", "-c", "printf ok; exit 19"])
        .output()?;
    let run = cli(dir)
        .args(["run", "--", "sh", "-c", "printf ok; exit 19"])
        .output()?;
    assert_eq!(run.status.code(), baseline.status.code());
    assert_eq!(run.stdout, baseline.stdout);
    assert_eq!(run.stderr, baseline.stderr);
    drop(lock);
    assert_eq!(
        fs::read(&eff_ov)?,
        br#"{"1":{"private_overflow_fixture":true}}"#
    );
    fs::remove_file(&eff_ov)?;
    let eff_after = efficiency_report(dir)?;
    assert_eq!(eff_after["last_7_days"]["storage"]["status"], "degraded");
    assert_eq!(
        eff_after["last_7_days"]["storage"]["efficiency"]["dropped_by_reason"]["store_invalid"],
        1
    );
    assert_eq!(
        feedback_report(dir)?["storage"]["last_7_days"]["fallback_writes"],
        1
    );

    // 4) Bad permissions, hardlink, oversized, duplicate keys, and symlinks fail closed.
    let decoy = dir.join("decoy");
    fs::write(&decoy, b"untouched")?;
    write_private(&eff_ov, br#"{"1":{},"1":{}}"#)?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    write_private(&eff_ov, &vec![b' '; 560 * 1024 + 1])?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    write_private(&eff_ov, b"{}")?;
    fs::set_permissions(&eff_ov, fs::Permissions::from_mode(0o644))?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    fs::set_permissions(&eff_ov, fs::Permissions::from_mode(0o600))?;
    let linked = dir.join("ov-hardlink");
    fs::hard_link(&eff_ov, &linked)?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    fs::remove_file(&linked)?;
    fs::remove_file(&eff_ov)?;
    symlink(&decoy, &eff_ov)?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(fs::read(&decoy)?, b"untouched");
    fs::remove_file(&eff_ov)?;

    // 5) Corrupt storage1.json and symlink at storage1.lock fail closed without leaking.
    let health_path = state.join(STORAGE_ACTIVE);
    write_private(&health_path, br#"{"1":{"private_health_fixture":true}}"#)?;
    for args in [["feedback", "report"], ["feedback", "efficiency"]] {
        let out = cli(dir).args(args).output()?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8(out.stderr)?.contains("private_health_fixture"));
    }
    fs::remove_file(&health_path)?;
    let lock_path = state.join(STORAGE_LOCK);
    if lock_path.exists() {
        fs::remove_file(&lock_path)?;
    }
    symlink(&decoy, &lock_path)?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "report"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        cli(dir)
            .args(["run", "--", "printf", "ok"])
            .output()?
            .stdout,
        b"ok"
    );
    assert_eq!(fs::read(&decoy)?, b"untouched");
    Ok(())
}

#[test]
fn explicit_writes_and_reports_fail_closed_on_lock_timeout() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "seed"])
            .output()?
            .status
            .success()
    );
    let state = state_dir(dir);

    let lock = open_dir(&state)?;
    lock.try_lock()?;
    // Steps now have a second route. A single busy lock no longer rejects them.
    let backup = open_lock_file(&state.join(STORAGE_LOCK))?;
    backup.try_lock()?;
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
        assert!(
            out.stdout.is_empty(),
            "{args:?} must not emit stdout on timeout"
        );
    }
    drop(backup);
    drop(lock);
    Ok(())
}

#[test]
fn old_format_compatibility_rollback_and_health_bounds() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let now = efficiency_report(dir)?["utc_day"]
        .as_u64()
        .ok_or("utc_day")?;
    let state = state_dir(dir);
    fs::create_dir_all(&state)?;
    fs::set_permissions(
        dir.join(".local/state/broxy"),
        fs::Permissions::from_mode(0o700),
    )?;
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;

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
    assert_eq!(
        efficiency_report(dir)?["last_7_days"]["counts"]["operations"]["run"]["calls"],
        2
    );
    assert_eq!(
        feedback_report(dir)?["last_7_days"]["usage"]["run"]["calls"],
        2
    );
    assert!(!state.join(EFF_ARCHIVE).exists());

    // Fallback writes under held lock stay in overflow; primary remains strict f64a194 schema.
    let lock = open_dir(&state)?;
    lock.try_lock()?;
    for _ in 0..2 {
        assert!(
            cli(dir)
                .args(["run", "--", "printf", "ok"])
                .output()?
                .status
                .success()
        );
    }
    drop(lock);
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "ok"])
            .output()?
            .status
            .success()
    );

    let mut active_parsed: BTreeMap<u64, LegacyF64Day> =
        serde_json::from_slice(&fs::read(state.join(EFF_ACTIVE))?)?;
    let archive_parsed: BTreeMap<u64, LegacyF64Day> =
        serde_json::from_slice(&fs::read(state.join(EFF_ARCHIVE))?)?;
    assert_eq!(active_parsed[&now].operations["run"]["calls"], 2);
    assert_eq!(archive_parsed[&(now - 1)].operations["run"]["calls"], 1);
    assert_eq!(
        efficiency_report(dir)?["last_7_days"]["counts"]["operations"]["run"]["calls"],
        5
    );

    // Simulate rollback to old build incrementing primary only: new report still sums accurately.
    let row = active_parsed.get_mut(&now).ok_or("today")?;
    row.operations.get_mut("run").ok_or("run")?["calls"] = json!(3);
    write_private(
        &state.join(EFF_ACTIVE),
        &serde_json::to_vec(&active_parsed)?,
    )?;
    assert_eq!(
        efficiency_report(dir)?["last_7_days"]["counts"]["operations"]["run"]["calls"],
        6
    );

    // 30 saturated storage1 health days fit strictly within 4 KiB active and 48 KiB archive.
    let n = u64::MAX;
    let schema = json!({
        "fallback_writes": n, "dropped": n,
        "dropped_by_reason": {
            "lock_timeout": n, "store_invalid": n, "clock_skew": n,
            "size_limit": n, "io_error": n
        }
    });
    let full_day = json!({"schemas": {"impact": schema, "efficiency": schema, "reasons": schema}});
    let days: BTreeMap<_, _> = (0..30).map(|age| (now - age, &full_day)).collect();
    let packed = serde_json::to_vec(&days)?;
    assert!(
        packed.len() <= 48 * 1024,
        "saturated storage1 size {}",
        packed.len()
    );
    write_private(&state.join(STORAGE_ACTIVE), &packed)?;
    let lock = open_dir(&state)?;
    lock.try_lock()?;
    assert!(
        cli(dir)
            .args(["run", "--", "printf", "ok"])
            .output()?
            .status
            .success()
    );
    drop(lock);
    assert!(fs::metadata(state.join(STORAGE_ACTIVE))?.len() <= 4 * 1024);
    assert!(fs::metadata(state.join(STORAGE_ARCHIVE))?.len() <= 48 * 1024);
    Ok(())
}

#[test]
fn impact_only_mode_uses_fallback_under_held_lock_without_creating_efficiency_files() -> Result {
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
    drop(lock);
    assert!(!state.join(EFF_ACTIVE).exists());
    assert!(!state.join(EFF_OVERFLOW).exists());
    assert!(state.join(IMPACT_OVERFLOW).exists());

    let before = feedback_report(dir)?;
    assert_eq!(before["last_7_days"]["usage"]["run"]["calls"], 4);
    assert_eq!(before["storage"]["last_7_days"]["fallback_writes"], 3);
    assert_eq!(before["storage"]["status"], "best_effort");

    let bug = cli(dir)
        .env("BROXY_EFFICIENCY", "0")
        .args(["feedback", "bug", "--case", "slow-command"])
        .output()?;
    assert!(bug.status.success());
    let after = feedback_report(dir)?;
    assert_eq!(after["last_7_days"]["usage"]["run"]["calls"], 4);
    assert_eq!(after["last_7_days"]["bugs"]["slow-command"], 1);
    assert_eq!(after["storage"]["last_7_days"]["fallback_writes"], 3);
    assert_eq!(after["storage"]["status"], "best_effort");
    Ok(())
}
