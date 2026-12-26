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

fn legacy_overflow(dir: &Path) -> PathBuf {
    fb_dir(dir).join(concat!(
        env!("CARGO_PKG_VERSION"),
        "-efficiency1-overflow.json"
    ))
}

fn facts_overflow(dir: &Path) -> PathBuf {
    fb_dir(dir).join(concat!(
        env!("CARGO_PKG_VERSION"),
        "-efficiency1-facts-overflow.json"
    ))
}

fn write_private(path: &Path, data: &[u8]) -> Result {
    fs::write(path, data)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn legacy_day_json(calls: u64, complete: u64, output_bytes: u64, verify_calls: u64) -> Value {
    let verify_map = if verify_calls > 0 {
        json!({"verify": {"calls": verify_calls, "output_bytes": output_bytes}})
    } else {
        json!({})
    };
    json!({
        "operations": {
            "grep_view": {
                "calls": calls,
                "complete": complete,
                "input_bytes": 0,
                "output_bytes": output_bytes,
                "expanded_bytes": 0
            }
        },
        "retry_reasons": {},
        "drill_reasons": {},
        "child": {"not_applicable": calls},
        "stage": {"ok": complete},
        "delivery": {"complete": complete},
        "measurement": {"complete": complete},
        "purpose": verify_map,
        "reason": {},
        "mode_switch": {},
        "log_purpose": verify_map,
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
        assert_eq!(lv["log_facts_projected"]["planned_check_calls"], 1);
        assert_eq!(lv["log_facts_key_only"]["calls"], 1);
        assert_eq!(lv["log_facts_key_only"]["output_bytes"], raw_bytes);
        assert_eq!(lv["log_facts_key_only"]["forced_rework_calls"], 1);
        assert_eq!(lv["log_facts_key_only"]["planned_check_calls"], 0);
        assert_eq!(lv["log_facts"]["calls"], 2);
        assert_eq!(lv["log_facts"]["output_bytes"], proj_bytes + raw_bytes);
        assert_eq!(lv["log_facts"]["planned_check_calls"], 1);
        assert_eq!(lv["grep_view"]["calls"], 1);
        assert_eq!(lv["grep_view"]["output_bytes"], grep_bytes);
        assert_eq!(lv["grep_view"]["task_fix_calls"], 1);
        assert_eq!(lv["grep_view"]["planned_check_calls"], 0);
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

    // 2. Seed and verify 30 conservation-valid saturated days fit archive (96 KiB) & active (4 KiB).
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
    let share = n / 21;
    let verify_share = n - share * 20;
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
    .map(|r| (r, share))
    .collect();
    let mut full = json!({
        "views": {},
        "verify_calls": {},
        "retry_reasons": {},
        "drill_reasons": {}
    });
    for kind in ["grep_view", "log_facts_key_only", "log_facts_projected"] {
        full["views"][kind] = json!({"calls": n, "complete": n, "output_bytes": n});
        full["verify_calls"][kind] = json!(verify_share);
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
    write_private(&facts_active(dir), &packed)?;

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
    assert!(fs::metadata(facts_archive(dir))?.len() > 30 * 1024);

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

#[test]
fn corrupted_facts_rejected_before_mutation_in_both_queues_preserving_valid_neighbors() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let socket = dir.path_socket();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    let handle = ingest(&socket, "event k01 status=ok\n".into())?;

    // Seed valid primary store and a neighboring valid archive entry for yesterday.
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
    let valid_yesterday = serde_json::to_vec(&BTreeMap::from([(
        now - 1,
        json!({"views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 28}}}),
    )]))?;
    write_private(&facts_archive(dir), &valid_yesterday)?;

    // 1. Primary queue: (0,0,28) and impossible reason sum must fail BEFORE mutation and stay intact.
    for corrupt in [
        format!(
            r#"{{"{now}":{{"views":{{"log_facts_projected":{{"calls":0,"complete":0,"output_bytes":28}}}}}}}}"#
        ),
        format!(
            r#"{{"{now}":{{"views":{{"log_facts_projected":{{"calls":1,"complete":1,"output_bytes":28}}}},"verify_calls":{{"log_facts_projected":1}},"retry_reasons":{{"log_facts_projected":{{"planned":1}}}}}}}}"#
        ),
    ] {
        write_private(&facts_active(dir), corrupt.as_bytes())?;
        let next = cli(dir)
            .args([
                "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
            ])
            .output()?;
        assert!(next.status.success());
        assert!(String::from_utf8(next.stdout)?.contains("status=ok"));
        assert_eq!(
            fs::read_to_string(facts_active(dir))?,
            corrupt,
            "corrupted primary facts record must never be healed by subsequent write"
        );
        assert_eq!(fs::read(facts_archive(dir))?, valid_yesterday);
        let bad = cli(dir).args(["feedback", "efficiency"]).output()?;
        assert_eq!(bad.status.code(), Some(2));
        assert!(bad.stdout.is_empty());
        assert_eq!(
            bad.stderr,
            b"broxy: efficiency snapshot unavailable (store_invalid)\n"
        );
    }

    // Restore valid neighboring primary record (1,1,28) + matching legacy, verify clean read.
    let valid_primary = serde_json::to_vec(&BTreeMap::from([(
        now,
        json!({"views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 28}}}),
    )]))?;
    write_private(
        &legacy_active(dir),
        &serde_json::to_vec(&BTreeMap::from([
            (now - 1, legacy_day_json(1, 1, 28, 0)),
            (now, legacy_day_json(1, 1, 28, 0)),
        ]))?,
    )?;
    write_private(&facts_active(dir), &valid_primary)?;
    let restored = report(dir)?;
    assert_eq!(
        restored["last_7_days"]["metrics"]["log_views"]["status"],
        "complete"
    );

    // 2. Overflow queue under held primary lock: (0,0,28) stays byte-for-byte unchanged while
    //    neighboring valid primary file remains untouched and report fails closed.
    let corrupt_ov = format!(
        r#"{{"{now}":{{"views":{{"log_facts_projected":{{"calls":0,"complete":0,"output_bytes":28}}}}}}}}"#
    );
    write_private(&facts_overflow(dir), corrupt_ov.as_bytes())?;
    let dir_lock = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(fb_dir(dir))?;
    dir_lock.try_lock()?;
    let ov_write = cli(dir)
        .args([
            "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
        ])
        .output()?;
    drop(dir_lock);
    assert!(ov_write.status.success());
    assert!(String::from_utf8(ov_write.stdout)?.contains("status=ok"));
    assert_eq!(
        fs::read_to_string(facts_overflow(dir))?,
        corrupt_ov,
        "corrupted overflow facts record must never be healed by subsequent write"
    );
    assert_eq!(fs::read(facts_active(dir))?, valid_primary);
    let bad_ov = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert_eq!(bad_ov.status.code(), Some(2));
    assert!(bad_ov.stdout.is_empty());
    assert_eq!(
        bad_ov.stderr,
        b"broxy: efficiency snapshot unavailable (store_invalid)\n"
    );

    // Nearest valid neighbor in overflow queue succeeds cleanly alongside valid primary.
    let valid_ov = serde_json::to_vec(&BTreeMap::from([(
        now,
        json!({"views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 28}}}),
    )]))?;
    write_private(
        &legacy_overflow(dir),
        &serde_json::to_vec(&BTreeMap::from([(now, legacy_day_json(1, 1, 28, 0))]))?,
    )?;
    write_private(&facts_overflow(dir), &valid_ov)?;
    let ok_both = report(dir)?;
    assert_eq!(
        ok_both["last_7_days"]["metrics"]["log_views"]["status"],
        "complete"
    );
    assert_eq!(
        ok_both["last_7_days"]["metrics"]["log_views"]["total_views"]["calls"],
        3
    );

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn planned_check_actions_accounted_across_all_three_log_view_kinds() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let socket = dir.path_socket();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    let handle = ingest(&socket, "event k01 status=ok\nproof k01 amount=42\n".into())?;

    let proj_args = [
        "log", "facts", "--socket", "live", "--field", "status", &handle, "k01",
    ];
    let key_args = ["log", "facts", "--socket", "live", &handle, "k01"];
    let grep_args = [
        "log", "grep", "-C", "1", "--socket", "live", &handle, "proof",
    ];
    let queries: [(&str, &[&str]); 3] = [
        ("log_facts_projected", &proj_args),
        ("log_facts_key_only", &key_args),
        ("grep_view", &grep_args),
    ];
    for &(_, argv) in &queries {
        for action in ["check", "read:planned", "repeat:planned"] {
            let out = cli(dir)
                .env("BROXY_EFFICIENCY_ACTION", action)
                .args(argv)
                .output()?;
            assert!(
                out.status.success(),
                "{action} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    ipc.shutdown();
    daemon.shutdown();

    // Legacy disk schema stays strictly compatible.
    let parsed_legacy: BTreeMap<u64, LegacyDay> =
        serde_json::from_slice(&fs::read(legacy_active(dir))?)?;
    assert_eq!(parsed_legacy.len(), 1);

    let rep = report(dir)?;
    for period in ["last_7_days", "last_30_days"] {
        let lv = &rep[period]["metrics"]["log_views"];
        let attr_logs = &rep[period]["metrics"]["attribution"]["logs"];
        let raw = &rep[period]["log_views"];
        assert_eq!(lv["status"], "complete");
        assert_eq!(lv["unattributed"]["calls"], 0);
        for &(kind, _) in &queries {
            assert_eq!(lv[kind]["calls"], 3, "{kind}");
            assert_eq!(lv[kind]["planned_check_calls"], 3, "{kind}");
            assert_eq!(lv[kind]["forced_rework_calls"], 0, "{kind}");
            assert_eq!(lv[kind]["task_fix_calls"], 0, "{kind}");
            assert_eq!(lv[kind]["unknown_rework_calls"], 0, "{kind}");
            assert_eq!(raw["verify_calls"][kind], 1, "{kind}");
            assert_eq!(raw["drill_reasons"][kind]["planned"], 1, "{kind}");
            assert_eq!(raw["retry_reasons"][kind]["planned"], 1, "{kind}");
        }
        assert_eq!(lv["log_facts"]["planned_check_calls"], 6);
        assert_eq!(attr_logs["planned_check_calls"], 9);
    }
    Ok(())
}

#[test]
fn e2e_closure_inconsistency_per_axis_saturation_and_two_queue_u128() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    fs::create_dir_all(fb_dir(dir))?;
    fs::set_permissions(
        dir.join(".local/state/broxy"),
        fs::Permissions::from_mode(0o700),
    )?;
    fs::set_permissions(fb_dir(dir), fs::Permissions::from_mode(0o700))?;

    // 1. Legacy (2,3,30) + companion (1,1,10) -> Inconsistent with null derived values.
    let comp_1110 = serde_json::to_vec(&BTreeMap::from([(
        now,
        json!({"views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 10}}}),
    )]))?;
    write_private(
        &legacy_active(dir),
        &serde_json::to_vec(&BTreeMap::from([(now, legacy_day_json(2, 3, 30, 0))]))?,
    )?;
    write_private(&facts_active(dir), &comp_1110)?;
    let bad = &report(dir)?["last_7_days"]["metrics"]["log_views"];
    assert_eq!(bad["status"], "inconsistent");
    assert!(bad["total_views"]["calls"].is_null());
    assert!(bad["unattributed"]["calls"].is_null());
    assert!(bad["log_facts"]["calls"].is_null());
    assert!(bad["log_facts"]["share_of_views"]["lower"].is_null());

    // Nearest valid legacy (2,2,30) -> Partial with exact remainder (1,1,20).
    write_private(
        &legacy_active(dir),
        &serde_json::to_vec(&BTreeMap::from([(now, legacy_day_json(2, 2, 30, 0))]))?,
    )?;
    let ok = &report(dir)?["last_7_days"]["metrics"]["log_views"];
    assert_eq!(ok["status"], "partial");
    assert_eq!(
        ok["unattributed"],
        json!({"calls": 1, "complete": 1, "output_bytes": 20})
    );

    // 2. Single-axis byte saturation: (3,3,MAX) with (1,1,MAX) + (1,1,1).
    let max = u64::MAX;
    write_private(
        &legacy_active(dir),
        &serde_json::to_vec(&BTreeMap::from([(now, legacy_day_json(3, 3, max, 0))]))?,
    )?;
    write_private(
        &facts_active(dir),
        &serde_json::to_vec(&BTreeMap::from([(
            now,
            json!({
                "views": {
                    "log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": max},
                    "grep_view": {"calls": 1, "complete": 1, "output_bytes": 1}
                }
            }),
        )]))?,
    )?;
    let sat = &report(dir)?["last_7_days"]["metrics"]["log_views"];
    assert_eq!(sat["status"], "partial");
    assert_eq!(
        sat["total_views"],
        json!({"calls": 3, "complete": 3, "output_bytes": null})
    );
    assert_eq!(
        sat["unattributed"],
        json!({"calls": 1, "complete": 1, "output_bytes": null})
    );
    approx(&sat["log_facts"]["share_of_views"]["lower"], 1.0 / 3.0)?;
    approx(&sat["log_facts"]["share_of_views"]["upper"], 2.0 / 3.0)?;
    assert!(sat["log_facts"]["byte_share_of_views"]["lower"].is_null());
    assert!(sat["grep_view"]["byte_share_of_views"]["upper"].is_null());

    // 3. Separate two-queue u128 addition: unsaturated primary + overflow summing > u64::MAX.
    let n = max - 1;
    write_private(
        &legacy_active(dir),
        &serde_json::to_vec(&BTreeMap::from([(now, legacy_day_json(n, n, n, n))]))?,
    )?;
    write_private(
        &facts_active(dir),
        &serde_json::to_vec(&BTreeMap::from([(
            now,
            json!({
                "views": {"log_facts_projected": {"calls": n, "complete": n, "output_bytes": n}},
                "verify_calls": {"log_facts_projected": n}
            }),
        )]))?,
    )?;
    write_private(
        &legacy_overflow(dir),
        &serde_json::to_vec(&BTreeMap::from([(now, legacy_day_json(n, n, n, n))]))?,
    )?;
    write_private(
        &facts_overflow(dir),
        &serde_json::to_vec(&BTreeMap::from([(
            now,
            json!({
                "views": {"grep_view": {"calls": n, "complete": n, "output_bytes": n}},
                "verify_calls": {"grep_view": n}
            }),
        )]))?,
    )?;
    let q = &report(dir)?["last_7_days"]["metrics"]["log_views"];
    assert_eq!(q["status"], "complete");
    assert_eq!(
        q["total_views"],
        json!({"calls": null, "complete": null, "output_bytes": null})
    );
    assert_eq!(
        q["unattributed"],
        json!({"calls": 0, "complete": 0, "output_bytes": 0})
    );
    assert_eq!(q["log_facts"]["planned_check_calls"], n);
    assert_eq!(q["grep_view"]["planned_check_calls"], n);
    approx(&q["log_facts"]["share_of_views"]["lower"], 0.5)?;
    approx(&q["grep_view"]["byte_share_of_views"]["upper"], 0.5)?;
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
