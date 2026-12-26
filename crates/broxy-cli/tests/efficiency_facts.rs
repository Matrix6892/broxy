//! End-to-end tests for separate `log facts` vs `grep_view` companion accounting:
//! - Distinct tracking of `log facts --field`, `log facts` (key-only), and `log grep -C`.
//! - `old -> new -> old -> new` rollback/upgrade round-trip keeping strict `LegacyDay` schema
//!   and reporting honest `unavailable` / `partial` bounds without false historical attribution.
//! - Fallback shard under held primary lock + concurrent burst/readers with zero torn snapshots.
//! - 30-day saturation bounds (`<= 96 KiB` archive, `<= 4 KiB` active), duplicate-key rejection,
//!   symlink isolation, double opt-in enforcement, and zero key/field/text leakage.

use broxy_proxy::{IpcRequest, IpcResponse, IpcServer, SessionDaemon};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

mod efficiency_v1;
use efficiency_v1::LegacyDay;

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

fn legacy_active(dir: &Path) -> PathBuf {
    fb_dir(dir).join(concat!(env!("CARGO_PKG_VERSION"), "-efficiency1.json"))
}

fn facts_active(dir: &Path) -> PathBuf {
    fb_dir(dir).join(concat!(
        env!("CARGO_PKG_VERSION"),
        "-efficiency1-facts.json"
    ))
}

fn facts_archive(dir: &Path) -> PathBuf {
    fb_dir(dir).join(concat!(
        env!("CARGO_PKG_VERSION"),
        "-efficiency1-facts.archive.json"
    ))
}

fn facts_overflow(dir: &Path) -> PathBuf {
    fb_dir(dir).join(concat!(
        env!("CARGO_PKG_VERSION"),
        "-efficiency1-facts-overflow.json"
    ))
}

fn report(dir: &Path) -> Result<Value> {
    let out = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert!(
        out.status.success(),
        "report failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn ingest(socket: &Path, raw: String) -> Result<String> {
    let IpcResponse::LogDigest { handle, .. } =
        broxy_proxy::send_ipc_request(socket, &IpcRequest::LogIngest { raw })?
    else {
        return Err("ingest failed".into());
    };
    Ok(handle)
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
fn separates_facts_and_grep_view_with_exact_bytes_reasons_and_zero_leaks() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let socket = dir.path_socket();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;

    let canary_key = "canary_key_991";
    let canary_field = "canary_status";
    let pad = "payload_filler_column=".repeat(20);
    let raw = format!(
        "event {canary_key} {canary_field}=accepted {pad}\n\
         noise alpha line\n\
         proof {canary_key} amount=420 {pad}\n"
    );
    let handle = ingest(&socket, raw)?;

    // 1. Projected `log facts --field`
    let f_proj = cli(dir)
        .env("BROXY_EFFICIENCY_ACTION", "check")
        .args([
            "log",
            "facts",
            "--socket",
            "live",
            "--field",
            canary_field,
            "--field",
            "amount",
            &handle,
            canary_key,
        ])
        .output()?;
    assert!(
        f_proj.status.success(),
        "{:?}",
        String::from_utf8_lossy(&f_proj.stderr)
    );
    let proj_bytes = f_proj.stdout.len() + f_proj.stderr.len();

    // 2. Key-only `log facts`
    let f_raw = cli(dir)
        .env("BROXY_EFFICIENCY_ACTION", "read:missing_detail")
        .args(["log", "facts", "--socket", "live", &handle, canary_key])
        .output()?;
    assert!(
        f_raw.status.success(),
        "{:?}",
        String::from_utf8_lossy(&f_raw.stderr)
    );
    let raw_bytes = f_raw.stdout.len() + f_raw.stderr.len();

    // 3. Numbered `log grep -C 1`
    let g_view = cli(dir)
        .env("BROXY_EFFICIENCY_ACTION", "repeat:wrong_request")
        .args([
            "log",
            "grep",
            "-C",
            "1",
            "--socket",
            "live",
            &handle,
            "noise alpha",
        ])
        .output()?;
    assert!(
        g_view.status.success(),
        "{:?}",
        String::from_utf8_lossy(&g_view.stderr)
    );
    let grep_bytes = g_view.stdout.len() + g_view.stderr.len();

    // 4. Ordinary `log slice` (must NOT touch companion facts counts, only total logs)
    let slice = cli(dir)
        .args(["log", "slice", "--socket", "live", &handle, "1..1"])
        .output()?;
    assert!(slice.status.success());
    let slice_bytes = slice.stdout.len() + slice.stderr.len();

    ipc.shutdown();
    daemon.shutdown();

    // Strict legacy v1 compatibility on disk and zero leaks.
    let legacy_raw = fs::read_to_string(legacy_active(dir))?;
    let facts_raw = fs::read_to_string(facts_active(dir))?;
    let parsed_legacy: BTreeMap<u64, LegacyDay> = serde_json::from_str(&legacy_raw)?;
    assert_eq!(parsed_legacy.len(), 1);
    assert_eq!(fs::metadata(facts_active(dir))?.mode() & 0o077, 0);
    for text in [&legacy_raw, &facts_raw] {
        assert!(!text.contains(canary_key));
        assert!(!text.contains(canary_field));
        assert!(!text.contains(&handle));
        assert!(!text.contains("noise alpha"));
    }

    let rep = report(dir)?;
    assert_eq!(
        rep.as_object().ok_or("root")?.len(),
        4,
        "strict v1 root keys"
    );
    for period in ["last_7_days", "last_30_days"] {
        let counts = &rep[period]["counts"];
        assert_eq!(counts["operations"]["grep_view"]["calls"], 3);
        assert_eq!(
            counts["operations"]["grep_view"]["output_bytes"],
            proj_bytes + raw_bytes + grep_bytes
        );

        let lv = &rep[period]["metrics"]["log_views"];
        assert_eq!(lv["status"], "complete");
        assert_eq!(
            lv["unattributed"],
            json!({"calls": 0, "complete": 0, "output_bytes": 0})
        );
        assert_eq!(lv["total_views"]["calls"], 3);
        assert_eq!(lv["log_facts_projected"]["calls"], 1);
        assert_eq!(lv["log_facts_projected"]["output_bytes"], proj_bytes);
        assert_eq!(lv["log_facts_key_only"]["calls"], 1);
        assert_eq!(lv["log_facts_key_only"]["output_bytes"], raw_bytes);
        assert_eq!(lv["log_facts_key_only"]["forced_rework_calls"], 1);
        assert_eq!(lv["log_facts"]["calls"], 2);
        assert_eq!(lv["log_facts"]["output_bytes"], proj_bytes + raw_bytes);
        assert_eq!(lv["grep_view"]["calls"], 1);
        assert_eq!(lv["grep_view"]["output_bytes"], grep_bytes);
        assert_eq!(lv["grep_view"]["task_fix_calls"], 1);
        approx(&lv["log_facts"]["share_of_views"]["lower"], 2.0 / 3.0)?;
        approx(&lv["log_facts"]["share_of_views"]["upper"], 2.0 / 3.0)?;
        approx(&lv["grep_view"]["share_of_views"]["lower"], 1.0 / 3.0)?;
        let total_log_bytes = f64::from(u32::try_from(
            proj_bytes + raw_bytes + grep_bytes + slice_bytes,
        )?);
        approx(
            &lv["log_facts_projected"]["byte_share_of_logs"]["lower"],
            f64::from(u32::try_from(proj_bytes)?) / total_log_bytes,
        )?;
        assert!(
            proj_bytes * 4 < raw_bytes,
            "projected facts should shrink wide rows"
        );
    }
    Ok(())
}

#[test]
fn old_new_old_new_rollback_keeps_legacy_schema_and_never_misattributes_history() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let socket = dir.path_socket();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    let handle = ingest(&socket, "event k01 status=ok\nproof k01 amount=10\n".into())?;

    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    assert!(!legacy_active(dir).exists() && !facts_active(dir).exists());

    // Step 1 (OLD build): records 2 legacy `grep_view` calls (500 B), no companion facts file.
    fs::create_dir_all(fb_dir(dir))?;
    fs::set_permissions(
        dir.join(".local/state/broxy"),
        fs::Permissions::from_mode(0o700),
    )?;
    fs::set_permissions(fb_dir(dir), fs::Permissions::from_mode(0o700))?;
    let old_day = json!({
        "operations": {
            "grep_view": {
                "calls": 2,
                "complete": 2,
                "input_bytes": 0,
                "output_bytes": 500,
                "expanded_bytes": 0
            }
        },
        "retry_reasons": {},
        "drill_reasons": {},
        "child": {"not_applicable": 2},
        "stage": {"ok": 2},
        "delivery": {"complete": 2},
        "measurement": {"complete": 2},
        "purpose": {"unknown": {"calls": 2, "output_bytes": 500}},
        "reason": {"unknown": {"calls": 2, "output_bytes": 500}},
        "mode_switch": {"unknown": {"calls": 2, "output_bytes": 500}},
        "log_purpose": {"unknown": {"calls": 2, "output_bytes": 500}},
        "log_drill": {"unknown": {"calls": 2, "output_bytes": 500}},
        "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0},
        "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0,
        "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0,
        "capture_abort_requested": 0,
        "late_flush_failed": 0
    });
    fs::write(
        legacy_active(dir),
        serde_json::to_vec(&BTreeMap::from([(now, old_day)]))?,
    )?;
    fs::set_permissions(legacy_active(dir), fs::Permissions::from_mode(0o600))?;

    let after_old = report(dir)?;
    let lv_old = &after_old["last_7_days"]["metrics"]["log_views"];
    assert_eq!(lv_old["status"], "unavailable");
    assert_eq!(lv_old["log_facts"]["calls"], 0);
    assert_eq!(lv_old["grep_view"]["calls"], 0);
    assert_eq!(
        lv_old["unattributed"],
        json!({"calls": 2, "complete": 2, "output_bytes": 500})
    );
    approx(&lv_old["log_facts"]["share_of_views"]["lower"], 0.0)?;
    approx(&lv_old["log_facts"]["share_of_views"]["upper"], 1.0)?;

    // Step 2 (NEW build): runs 1 `log facts --field` + 1 `log grep -C 0 --max-bytes 4096`.
    let f1 = cli(dir)
        .args([
            "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
        ])
        .output()?;
    assert!(f1.status.success());
    let g1 = cli(dir)
        .args([
            "log",
            "grep",
            "-C",
            "0",
            "--max-bytes",
            "4096",
            "--socket",
            "live",
            &handle,
            "proof",
        ])
        .output()?;
    assert!(g1.status.success());

    // Strict legacy reader MUST still parse `0.2.7-efficiency1.json` without error!
    let mut legacy_map: BTreeMap<u64, LegacyDay> =
        serde_json::from_slice(&fs::read(legacy_active(dir))?)?;
    assert_eq!(legacy_map[&now].operations["grep_view"]["calls"], 4);

    // Step 3 (ROLLBACK to old build): increments 1 more `grep_view` (200 B) in legacy file only.
    let row = legacy_map.get_mut(&now).ok_or("missing today")?;
    let gv = row.operations.get_mut("grep_view").ok_or("grep_view")?;
    gv["calls"] = json!(5);
    gv["complete"] = json!(5);
    let prev_bytes = gv["output_bytes"].as_u64().ok_or("output_bytes")?;
    gv["output_bytes"] = json!(prev_bytes + 200);
    *row.child.entry("not_applicable".into()).or_default() += 1;
    *row.stage.entry("ok".into()).or_default() += 1;
    *row.delivery.entry("complete".into()).or_default() += 1;
    *row.measurement.entry("complete".into()).or_default() += 1;
    fs::write(legacy_active(dir), serde_json::to_vec(&legacy_map)?)?;

    // Step 4 (NEW build again): runs 1 more `log facts --field`.
    let f2 = cli(dir)
        .args([
            "log", "facts", "--socket", "live", "--field", "amount", &handle, "k01",
        ])
        .output()?;
    assert!(f2.status.success());

    ipc.shutdown();
    daemon.shutdown();

    let final_rep = report(dir)?;
    let lv = &final_rep["last_7_days"]["metrics"]["log_views"];
    // Total = 6 (3 old unattributed = 700 B; 2 new facts_projected; 1 new grep_view).
    assert_eq!(lv["status"], "partial");
    assert_eq!(lv["total_views"]["calls"], 6);
    assert_eq!(lv["log_facts"]["calls"], 2);
    assert_eq!(lv["grep_view"]["calls"], 1);
    assert_eq!(
        lv["unattributed"],
        json!({"calls": 3, "complete": 3, "output_bytes": 700})
    );
    approx(&lv["log_facts"]["share_of_views"]["lower"], 2.0 / 6.0)?;
    approx(&lv["log_facts"]["share_of_views"]["upper"], 5.0 / 6.0)?;
    approx(&lv["grep_view"]["share_of_views"]["lower"], 1.0 / 6.0)?;
    approx(&lv["grep_view"]["share_of_views"]["upper"], 4.0 / 6.0)?;
    Ok(())
}

#[test]
fn overflow_fallback_and_concurrent_readers_never_lose_or_tear_facts_snapshot() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let socket = dir.path_socket();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    let handle = ingest(&socket, "event k01 status=ok\nproof k01 amount=42\n".into())?;

    // Seed once so feedback dir exists.
    assert!(
        cli(dir)
            .args([
                "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
            ])
            .output()?
            .status
            .success()
    );

    // Hold primary directory lock -> writes must go cleanly to overflow shard without loss.
    let dir_lock = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(fb_dir(dir))?;
    dir_lock.try_lock()?;
    for _ in 0..3 {
        let out = cli(dir)
            .args([
                "log", "facts", "--socket", "live", "--field", "amount", &handle, "k01",
            ])
            .output()?;
        assert!(out.status.success());
    }
    drop(dir_lock);
    assert!(facts_overflow(dir).is_file());
    assert_eq!(fs::metadata(facts_overflow(dir))?.mode() & 0o077, 0);

    // Concurrent writers (facts + grep -C) and readers must never observe a torn snapshot.
    let mut writers = Vec::new();
    for idx in 0..12usize {
        let mut cmd = cli(dir);
        if idx % 2 == 0 {
            cmd.args([
                "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
            ]);
        } else {
            cmd.args([
                "log", "grep", "-C", "1", "--socket", "live", &handle, "proof",
            ]);
        }
        writers.push(cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?);
    }
    let mut readers = Vec::new();
    for _ in 0..6 {
        readers.push(
            cli(dir)
                .args(["feedback", "efficiency"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        );
    }
    for mut w in writers {
        assert!(w.wait()?.success());
    }
    for r in readers {
        let out = r.wait_with_output()?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let snap: Value = serde_json::from_slice(&out.stdout)?;
        let lv = &snap["last_7_days"]["metrics"]["log_views"];
        assert_eq!(lv["status"], "complete", "torn snapshot: {lv}");
        assert_eq!(lv["unattributed"]["calls"], 0, "torn snapshot: {lv}");
    }

    ipc.shutdown();
    daemon.shutdown();

    let final_rep = report(dir)?;
    let lv = &final_rep["last_7_days"]["metrics"]["log_views"];
    assert_eq!(lv["status"], "complete");
    assert_eq!(lv["log_facts_projected"]["calls"], 10);
    assert_eq!(lv["grep_view"]["calls"], 6);
    assert_eq!(lv["total_views"]["calls"], 16);
    assert_eq!(lv["unattributed"]["calls"], 0);
    Ok(())
}

#[test]
fn companion_facts_store_bounds_duplicates_symlinks_and_opt_in() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let socket = dir.path_socket();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    let handle = ingest(&socket, "event k01 status=ok\n".into())?;

    // 1. Double opt-in enforcement.
    for flag in ["BROXY_FEEDBACK", "BROXY_EFFICIENCY"] {
        assert!(
            cli(dir)
                .env(flag, "0")
                .args([
                    "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
                ])
                .output()?
                .status
                .success()
        );
        assert!(!legacy_active(dir).exists() && !facts_active(dir).exists());
    }

    // 2. Seed and verify 30 saturated days fit cleanly within archive (96 KiB) & active (4 KiB).
    assert!(
        cli(dir)
            .args([
                "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
            ])
            .output()?
            .status
            .success()
    );
    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    let n = u64::MAX;
    let reasons: BTreeMap<_, _> = [
        "planned",
        "missing_detail",
        "capture_gap",
        "reference_unavailable",
        "filter_failure",
        "child_failure",
        "wrong_request",
        "changed_input",
        "other",
        "unknown",
    ]
    .into_iter()
    .map(|r| (r, n))
    .collect();
    let mut full = json!({"views": {}, "retry_reasons": {}, "drill_reasons": {}});
    for kind in ["grep_view", "log_facts_key_only", "log_facts_projected"] {
        full["views"][kind] = json!({"calls": n, "complete": n, "output_bytes": n});
        full["retry_reasons"][kind] = json!(reasons);
        full["drill_reasons"][kind] = json!(reasons);
    }
    let days: BTreeMap<_, _> = (0..30).map(|age| (now - age, &full)).collect();
    let packed = serde_json::to_vec(&days)?;
    assert!(
        packed.len() <= 96 * 1024,
        "saturated facts size {}",
        packed.len()
    );
    fs::write(facts_active(dir), &packed)?;
    fs::set_permissions(facts_active(dir), fs::Permissions::from_mode(0o600))?;

    // Next write rolls history into archive and writes bounded single-day active file.
    assert!(
        cli(dir)
            .args([
                "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
            ])
            .output()?
            .status
            .success()
    );
    assert!(fs::metadata(facts_active(dir))?.len() <= 4 * 1024);
    assert!(fs::metadata(facts_archive(dir))?.len() <= 96 * 1024);

    // 3. Duplicate key in companion file fails report closed without altering business command.
    let dup = format!(
        r#"{{"{now}":{{"views":{{"log_facts_projected":{{"calls":1,"complete":1,"output_bytes":10}},"log_facts_projected":{{"calls":2,"complete":2,"output_bytes":20}}}}}}}}"#
    );
    fs::write(facts_active(dir), &dup)?;
    let bad = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(bad.stdout.is_empty());

    // 4. Symlink at companion path is never followed and never affects `log facts` output.
    let decoy = dir.join("decoy");
    fs::write(&decoy, b"untouched")?;
    fs::remove_file(facts_active(dir))?;
    symlink(&decoy, facts_active(dir))?;
    let ok = cli(dir)
        .args([
            "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
        ])
        .output()?;
    assert!(ok.status.success());
    assert!(String::from_utf8(ok.stdout)?.contains("status=ok"));
    assert_eq!(fs::read(&decoy)?, b"untouched");

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

trait PathExt {
    fn path_socket(&self) -> PathBuf;
}

impl PathExt for Path {
    fn path_socket(&self) -> PathBuf {
        self.join("live")
    }
}
