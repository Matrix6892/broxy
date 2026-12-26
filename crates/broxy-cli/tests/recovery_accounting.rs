//! End-to-end verification of post-attempt recovery accounting (`0.2.7-efficiency1-recovery`),
//! offline/unstored delivery-loss triage fallback, live daemon `LogCapacity` salvage,
//! strict rollback compatibility with `40d33fcb1d21`/`f64a194`, and zero raw leaks.

use std::{
    collections::BTreeMap,
    error::Error,
    fs::{self, File},
    io::{self, BufRead, BufReader, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt, symlink},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use broxy_proxy::{IpcRequest, send_ipc_request};
use serde::{Deserialize, Serialize};
use serde_json::Value;

mod efficiency_v1;
mod support;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const FACT: &str = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
const MARKER: &str = "SYNTHETIC_RECOVERY_ACCT_MARKER_731";
const SECRET_TOKEN: &str = concat!("sk_live_", "0123456789abcdefghijklmnop");
const TOK_KEY: &str = "token";
const SEC_KEY: &str = "secret";

/// Strict `40d33fcb1d21` companion reasons schema (`deny_unknown_fields`).
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompatReasonDay {
    #[serde(default)]
    failure_reasons: BTreeMap<String, u64>,
    #[serde(default)]
    child_zero_failure_reasons: BTreeMap<String, u64>,
    #[serde(default)]
    failed_calls: u64,
    #[serde(default)]
    child_zero_calls: u64,
    #[serde(default)]
    partial_redaction_omissions: u64,
}

struct AutoDaemonGuard<'a>(&'a Path);

impl Drop for AutoDaemonGuard<'_> {
    fn drop(&mut self) {
        let Ok(entries) = fs::read_dir(self.0) else {
            return;
        };
        for entry in entries.flatten() {
            let sock = entry.path().join("ipc");
            if sock.exists() {
                let _ = send_ipc_request(&sock, &IpcRequest::Shutdown);
                let until = Instant::now() + Duration::from_secs(5);
                while sock.exists() && Instant::now() < until {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }
}

fn setup_dirs(base: &Path) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf)> {
    let root = base.join("repo");
    let home = base.join("home");
    let runtime = base.join("run");
    let state = base.join("state");
    fs::create_dir_all(root.join(".git"))?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    Ok((root, home, runtime, state))
}

fn cli(cwd: &Path, home: &Path, runtime: &Path, state: &Path, agent: bool) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("XDG_STATE_HOME", state)
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_EFFICIENCY", "1")
        .env("BROXY_CHAT_ID", "recovery-accounting-test");
    if agent {
        cmd.env("BROXY_AGENT", "1");
    }
    cmd
}

fn preclosed_writer() -> io::Result<Stdio> {
    let (reader, writer) = io::pipe()?;
    drop(reader);
    Ok(writer.into())
}

fn extract_safe_summary(stderr: &str) -> Result<Option<Value>> {
    let Some(line) = stderr.lines().find(|l| l.starts_with("broxy: safe_summary=")) else {
        return Ok(None);
    };
    let json_text = line
        .strip_prefix("broxy: safe_summary=")
        .ok_or("missing prefix")?;
    Ok(Some(serde_json::from_str(json_text)?))
}

fn efficiency_report(cwd: &Path, home: &Path, runtime: &Path, state: &Path) -> Result<Value> {
    let out = cli(cwd, home, runtime, state, true)
        .args(["feedback", "efficiency"])
        .output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn feedback_file(state: &Path, suffix: &str) -> PathBuf {
    state
        .join("broxy/feedback")
        .join(format!("{}{suffix}", env!("CARGO_PKG_VERSION")))
}

#[test]
fn offline_and_log_capacity_salvage_recover_diagnostics_without_rerunning_child() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    let plain_err = format!("{FACT}INFO {TOK_KEY}={SECRET_TOKEN}\nINFO step complete\n");
    fs::write(root.join("plain_err"), &plain_err)?;
    let no_logzoom_cfg = root.join("no-logzoom.toml");
    fs::write(&no_logzoom_cfg, "profile = \"minimal\"\n[modules]\nlogzoom = false\n")?;

    // 1) Offline delivery loss (stdout preclosed in agent mode, and /dev/full) recovers E0308!
    let marker_ep = root.join("offline-ep-once");
    let script_ep = format!("echo x >> '{}'; cat plain_err", marker_ep.display());
    let out_ep = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &script_ep])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(out_ep.status.success());
    assert_eq!(fs::read_to_string(&marker_ep)?, "x\n");
    let err_ep = String::from_utf8(out_ep.stderr)?;
    assert!(!err_ep.contains(SECRET_TOKEN), "leaked secret: {err_ep}");
    assert!(!err_ep.contains("log_ref="), "offline leaked log_ref: {err_ep}");
    assert!(err_ep.contains("safe_summary=triage_fallback"), "{err_ep}");
    let doc_ep = extract_safe_summary(&err_ep)?.ok_or("expected offline delivery summary")?;
    assert_eq!(doc_ep["schema"], "broxy.triage.v2");
    assert_eq!(doc_ep["outcome"], "ok");
    assert_eq!(doc_ep["frames"][0]["code"], "E0308");
    assert_eq!(doc_ep["frames"][0]["file"], "src/lib.rs");
    assert_eq!(doc_ep["frames"][0]["line"], 42);

    #[cfg(target_os = "linux")]
    {
        for (label, extra_cfg) in [("offline-full", None), ("offline-nologzoom-full", Some(&no_logzoom_cfg))] {
            let marker = root.join(format!("{label}-once"));
            let script = format!("echo x >> '{}'; cat plain_err", marker.display());
            let mut cmd = cli(&root, &home, &runtime, &state, true);
            cmd.env("BROXY_SESSION_MODE", "manual");
            if let Some(cfg) = extra_cfg {
                cmd.env("BROXY_POLICY_PATH", cfg);
            }
            let out = cmd
                .args(["run", "--shell", "--", &script])
                .stdout(File::options().write(true).open("/dev/full")?)
                .stderr(Stdio::piped())
                .output()?;
            assert_eq!(out.status.code(), Some(2), "{label}");
            assert_eq!(fs::read_to_string(&marker)?, "x\n");
            let err = String::from_utf8(out.stderr)?;
            assert!(!err.contains(SECRET_TOKEN), "leaked secret: {err}");
            assert!(err.contains("output=write_fault"), "{err}");
            assert!(err.contains("safe_summary=triage_fallback"), "{err}");
            let doc = extract_safe_summary(&err)?.ok_or("expected write_fault delivery summary")?;
            assert_eq!(doc["frames"][0]["code"], "E0308");
        }
    }

    // 2) Live daemon `LogCapacity` refusal NEVER re-transmits raw output for a second scan:
    //    both `capture_window.v1` and older daemons receive exactly 1 diagnose request and keep
    //    honest `safe_summary=none` (`no_artifact_written`).
    for (label, with_window) in [("logcap-new", true), ("logcap-old", false)] {
        let sock = runtime.join(format!("{label}.sock"));
        let listener = UnixListener::bind(&sock)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let diagnose_calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&diagnose_calls);
        let caps = if with_window {
            r#"{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6","failure_reason.v1","capture_window.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}"#
        } else {
            r#"{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6","failure_reason.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}"#
        };
        let srv = thread::spawn(move || -> io::Result<()> {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !stop_flag.load(Ordering::Relaxed) && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                        let mut line = String::new();
                        BufReader::new(&stream).read_line(&mut line)?;
                        if line.contains("\"query\"") {
                            writeln!(stream, "{caps}")?;
                            continue;
                        }
                        calls_ref.fetch_add(1, Ordering::Relaxed);
                        writeln!(
                            stream,
                            r#"{{"status":"error","code":"log_capacity","message":"daemon log capacity exceeded"}}"#
                        )?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        });

        let marker = root.join(format!("{label}-once"));
        let script = format!("echo x >> '{}'; cat plain_err", marker.display());
        let out = cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_ID", format!("sess_{label}"))
            .args(["run", "--socket", sock.to_str().ok_or("sock")?, "--shell", "--", &script])
            .output()?;
        stop.store(true, Ordering::Relaxed);
        srv.join().map_err(|_| "mock panicked")??;

        assert_eq!(out.status.code(), Some(2), "{label}");
        assert!(out.stdout.is_empty(), "{label}");
        assert_eq!(fs::read_to_string(&marker)?, "x\n");
        assert_eq!(
            diagnose_calls.load(Ordering::Relaxed),
            1,
            "{label} must never transmit raw output for a second scan"
        );
        let err = String::from_utf8(out.stderr)?;
        assert!(err.contains("reason=log_capacity"), "{err}");
        assert!(err.contains("safe_summary=none"), "{err}");
        assert!(extract_safe_summary(&err)?.is_none(), "{err}");
    }

    // 3) Closed stdout + stderr `/dev/full` preserves completed child exit code (0 and 47, never 2),
    //    and `--raw` refusal + stdout `/dev/full` emits exactly ONE receipt (no duplicate).
    #[cfg(target_os = "linux")]
    {
        for code in [0i32, 47] {
            let status = cli(&root, &home, &runtime, &state, true)
                .env("BROXY_SESSION_MODE", "manual")
                .args(["run", "--shell", "--", &format!("cat plain_err; exit {code}")])
                .stdout(preclosed_writer()?)
                .stderr(File::options().write(true).open("/dev/full")?)
                .status()?;
            assert_eq!(
                status.code(),
                Some(code),
                "secondary stderr ENOSPC after closed stdout must keep exit code {code}"
            );
        }
        let raw_bad = format!(
            "{}{{\"{TOK_KEY}\":\"{SECRET_TOKEN}\",\"bad\":NaN}}\n",
            "safe row\n".repeat(2_000)
        );
        fs::write(root.join("raw_bad_full"), &raw_bad)?;
        let raw_out = cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "manual")
            .args(["run", "--raw", "--", "cat", "raw_bad_full"])
            .stdout(File::options().write(true).open("/dev/full")?)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(raw_out.status.code(), Some(2));
        let raw_err = String::from_utf8(raw_out.stderr)?;
        assert!(raw_err.contains("protection=refused"), "{raw_err}");
        assert!(!raw_err.contains("stdout output failed"), "duplicate io diagnostic: {raw_err}");
    }

    let rep = efficiency_report(&root, &home, &runtime, &state)?;
    let rec = &rep["last_7_days"]["recovery"];
    assert_eq!(rec["status"], "complete");
    assert_eq!(rec["scope_limit"], "cli_write_only_client_read_and_answer_unobserved");
    assert_eq!(rec["metrics"]["unattributed_events"], 0);
    assert!(rec["metrics"]["safe_summary_written"].as_u64().unwrap_or(0) >= 1);
    assert!(rec["metrics"]["no_artifact_written"].as_u64().unwrap_or(0) >= 2);
    Ok(())
}

#[test]
fn recovery_telemetry_distinguishes_prepared_written_lost_and_preserves_rollback() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    let mixed_bad = format!(
        "{FACT}INFO {TOK_KEY}={SECRET_TOKEN}\nINFO {{\n  \"{TOK_KEY}\": \"{MARKER}\",\n  \"bad\": NaN\n}}\n"
    );
    let pure_bad = format!("{{\"{TOK_KEY}\": NaN, \"{SEC_KEY}\": \"{MARKER}\"}}\n");
    let big_log = format!("{FACT}{}", "ordinary row\n".repeat(1_500));
    fs::write(root.join("mixed_bad"), &mixed_bad)?;
    fs::write(root.join("pure_bad"), &pure_bad)?;
    fs::write(root.join("big_log"), &big_log)?;

    // 1) Refusal with safe_summary -> written.
    assert_eq!(
        cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "manual")
            .args(["run", "--", "cat", "mixed_bad"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    // 2) Refusal with safe_summary -> stderr preclosed (`reader_closed`).
    assert_eq!(
        cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "manual")
            .args(["run", "--", "cat", "mixed_bad"])
            .stderr(preclosed_writer()?)
            .output()?
            .status
            .code(),
        Some(2)
    );
    // 3) Refusal with safe_summary=none -> written.
    assert_eq!(
        cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "manual")
            .args(["run", "--", "cat", "pure_bad"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    // 4) Auto daemon delivery loss with log_ref -> written (agent).
    assert!(
        cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "auto")
            .args(["run", "--", "cat", "big_log"])
            .stdout(preclosed_writer()?)
            .stderr(Stdio::piped())
            .output()?
            .status
            .success()
    );
    // 5) Auto daemon delivery loss with log_ref -> stderr preclosed (`reader_closed`).
    assert!(
        cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "auto")
            .args(["run", "--", "cat", "big_log"])
            .stdout(preclosed_writer()?)
            .stderr(preclosed_writer()?)
            .status()?
            .success()
    );
    // 6) Auto daemon delivery loss with log_ref -> non-agent suppressed.
    let quiet = cli(&root, &home, &runtime, &state, false)
        .env("BROXY_SESSION_MODE", "auto")
        .args(["run", "--", "cat", "big_log"])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(quiet.status.success());
    assert!(quiet.stderr.is_empty());

    #[cfg(target_os = "linux")]
    {
        // 7) Refusal with safe_summary -> stderr `/dev/full` (`write_fault`).
        assert_eq!(
            cli(&root, &home, &runtime, &state, true)
                .env("BROXY_SESSION_MODE", "manual")
                .args(["run", "--", "cat", "mixed_bad"])
                .stderr(File::options().write(true).open("/dev/full")?)
                .output()?
                .status
                .code(),
            Some(2)
        );
        // 8) Auto daemon delivery loss -> both `/dev/full` (`log_ref` prepared, `write_fault`!).
        assert_eq!(
            cli(&root, &home, &runtime, &state, true)
                .env("BROXY_SESSION_MODE", "auto")
                .args(["run", "--", "cat", "big_log"])
                .stdout(File::options().write(true).open("/dev/full")?)
                .stderr(File::options().write(true).open("/dev/full")?)
                .status()?
                .code(),
            Some(2)
        );
    }

    let rep = efficiency_report(&root, &home, &runtime, &state)?;
    let rec = &rep["last_7_days"]["recovery"];
    let m = &rec["metrics"];
    assert_eq!(rec["status"], "complete");
    assert_eq!(m["unattributed_events"], 0);
    assert_eq!(m["child_zero_unattributed_events"], 0);
    assert_eq!(m["safe_summary_written"], 1);
    assert_eq!(m["log_ref_written"], 1);
    assert_eq!(m["log_ref_suppressed_non_agent"], 1);
    assert_eq!(m["no_artifact_prepared"], 1);
    assert_eq!(m["no_artifact_written"], 1);
    #[cfg(target_os = "linux")]
    {
        assert_eq!(m["safe_summary_prepared"], 3);
        assert_eq!(m["safe_summary_write_lost"], 2);
        assert_eq!(m["log_ref_prepared"], 4);
        assert_eq!(m["log_ref_write_lost"], 2);
        assert_eq!(m["notice_reader_closed_total"], 2);
        assert_eq!(m["notice_write_fault_total"], 2);
        assert_eq!(m["notice_write_lost_total"], 4);
    }

    // Strict rollback check: legacy `efficiency1.json` and `efficiency1-reasons.json` still
    // deserialize cleanly under `deny_unknown_fields` schemas from prior commits, and zero raw
    // secrets/handles/paths appear in the companion recovery store.
    let eff_path = feedback_file(&state, "-efficiency1.json");
    let rsn_path = feedback_file(&state, "-efficiency1-reasons.json");
    let rec_path = feedback_file(&state, "-efficiency1-recovery.json");
    let mut legacy_map: BTreeMap<u64, efficiency_v1::LegacyDay> =
        serde_json::from_slice(&fs::read(&eff_path)?)?;
    let _compat_reasons: BTreeMap<u64, CompatReasonDay> =
        serde_json::from_slice(&fs::read(&rsn_path)?)?;
    assert_eq!(fs::metadata(&rec_path)?.mode() & 0o077, 0);
    let rec_raw = fs::read_to_string(&rec_path)?;
    for forbidden in [MARKER, SECRET_TOKEN, "{{ref:", "mixed_bad", "big_log"] {
        assert!(!rec_raw.contains(forbidden), "leaked {forbidden} in recovery store");
    }

    // Simulate rollback to 40d33fcb1d21: increment legacy failed_after_spawn without touching recovery store.
    let now = rep["utc_day"].as_u64().ok_or("utc_day")?;
    let row = legacy_map.get_mut(&now).ok_or("missing today")?;
    row.failed_after_spawn += 1;
    row.child_zero_and_output_failed += 1;
    fs::write(&eff_path, serde_json::to_vec(&legacy_map)?)?;

    let partial = efficiency_report(&root, &home, &runtime, &state)?;
    assert_eq!(partial["last_7_days"]["recovery"]["status"], "partial");
    assert_eq!(partial["last_7_days"]["recovery"]["metrics"]["unattributed_events"], 1);
    assert_eq!(
        partial["last_7_days"]["recovery"]["metrics"]["child_zero_unattributed_events"],
        1
    );

    // Corrupt empty-matrix day (`events=1` with empty matrices) and duplicate keys MUST fail closed.
    for bad_json in [
        format!(r#"{{"{now}":{{"events":1}}}}"#),
        format!(
            r#"{{"{now}":{{"events":1,"child_zero_events":1,"by_trigger":{{"delivery_loss":1,"delivery_loss":2}},"by_artifact_write":{{"log_ref":{{"written":1}}}},"child_zero_by_artifact_write":{{"log_ref":{{"written":1}}}}}}}}"#
        ),
    ] {
        fs::write(&rec_path, bad_json)?;
        let bad = cli(&root, &home, &runtime, &state, true)
            .args(["feedback", "efficiency"])
            .output()?;
        assert_eq!(bad.status.code(), Some(2));
        assert!(bad.stdout.is_empty());
    }

    // Symlink in recovery path is never followed and never alters child execution.
    let decoy = root.join("decoy");
    fs::write(&decoy, b"untouched")?;
    fs::remove_file(&rec_path)?;
    symlink(&decoy, &rec_path)?;
    let run = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--", "sh", "-c", "printf x >> once; printf '\\377'"])
        .output()?;
    assert_eq!(run.status.code(), Some(2));
    assert_eq!(fs::read(root.join("once"))?, b"x");
    assert_eq!(fs::read(&decoy)?, b"untouched");
    Ok(())
}

#[test]
fn raw_closed_stderr_records_not_attempted_while_both_closed_notice_records_reader_closed() -> Result
{
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;

    // 1) --raw child writes ONLY to preclosed stderr and exits 47: no recovery notice is attempted,
    //    so exit 47 is preserved and notice_reader_closed_total stays 0!
    let only_err = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--raw", "--shell", "--", "printf 'child err\\n' >&2; exit 47"])
        .stdout(Stdio::piped())
        .stderr(preclosed_writer()?)
        .output()?;
    assert_eq!(only_err.status.code(), Some(47));
    assert!(only_err.stdout.is_empty());

    let rep1 = efficiency_report(&root, &home, &runtime, &state)?;
    let rec1 = &rep1["last_7_days"]["recovery"];
    assert_eq!(rec1["status"], "complete");
    assert_eq!(rec1["metrics"]["unattributed_events"], 0);
    assert_eq!(rec1["metrics"]["notice_reader_closed_total"], 0);
    assert_eq!(rec1["metrics"]["notice_write_lost_total"], 0);
    assert_eq!(rec1["counts"]["by_artifact_write"]["none"]["not_attempted"], 1);

    // 2) --raw child writes ONLY to preclosed stdout with preclosed stderr (agent mode, exit 47):
    //    stderr had NOT failed before finish, so notice attempt runs and observes ReaderClosed.
    let both_closed = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--raw", "--shell", "--", "printf 'child out\\n'; exit 47"])
        .stdout(preclosed_writer()?)
        .stderr(preclosed_writer()?)
        .status()?;
    assert_eq!(both_closed.code(), Some(47));

    let rep2 = efficiency_report(&root, &home, &runtime, &state)?;
    let rec2 = &rep2["last_7_days"]["recovery"];
    assert_eq!(rec2["status"], "complete");
    assert_eq!(rec2["metrics"]["unattributed_events"], 0);
    assert_eq!(rec2["metrics"]["notice_reader_closed_total"], 1);
    assert_eq!(rec2["metrics"]["notice_write_lost_total"], 1);
    assert_eq!(rec2["counts"]["by_artifact_write"]["none"]["not_attempted"], 1);
    assert_eq!(rec2["counts"]["by_artifact_write"]["none"]["reader_closed"], 1);

    // 3) Linux /dev/full on stderr only in --raw: no notice attempted -> notice_write_fault_total == 0.
    #[cfg(target_os = "linux")]
    {
        let full_err = cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "manual")
            .args(["run", "--raw", "--shell", "--", "printf 'child err\\n' >&2; exit 47"])
            .stdout(Stdio::piped())
            .stderr(File::options().write(true).open("/dev/full")?)
            .output()?;
        assert_eq!(full_err.status.code(), Some(2));
        let rep3 = efficiency_report(&root, &home, &runtime, &state)?;
        let rec3 = &rep3["last_7_days"]["recovery"];
        assert_eq!(rec3["status"], "complete");
        assert_eq!(rec3["metrics"]["notice_write_fault_total"], 0);
        assert_eq!(rec3["counts"]["by_artifact_write"]["none"]["not_attempted"], 2);
    }
    Ok(())
}
