//! Adversarial end-to-end verification eliminating false safe recovery summaries (Astra 1-3).
//!
//! Covers:
//! 1. Closed-world typed triage validation + canonical re-emission (rejects unknown daemon fields,
//!    missing `frames`/`outcome`, forged `exit_code`, unsafe paths, and leaked secrets in excerpts).
//! 2. Pre-truncation prefix-closure witness on overflow in BOTH `auto` and `offline` modes (blocks
//!    pure JSONL, dropped-middle open backticks/raw strings/triple quotes/PEM/JSON, clipped-line
//!    openers, oversized completed lines, and post-omission faults while keeping valid salvage).
//! 3. Strict daemon-policy and session-binding integrity (old live daemon without `capture_window.v1`
//!    never degrades to offline; rotating `BROXY_SESSION_FILE` never switches sessions).

use std::{
    error::Error,
    fs,
    io::{self, BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{IpcRequest, IpcServer, SessionDaemon, send_ipc_request};
use broxy_scanner::ScanPolicy;
use broxy_vault::VaultConfig;
use serde_json::Value;

mod support;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const FACT: &str = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
const MARKER: &str = "SYNTHETIC_SOUNDNESS_MARKER_4421";
const CANARY: &str = "CANARY_FORGED_DAEMON_FIELD_991";
const SECRET_TOKEN: &str = concat!("sk_live_", "0123456789abcdefghijklmnop");
const TOK_KEY: &str = "token";

fn cli(cwd: &Path, home: &Path, runtime: &Path, state: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("XDG_STATE_HOME", state)
        .env("BROXY_FEEDBACK", "0")
        .env("BROXY_EFFICIENCY", "0")
        .env("BROXY_AGENT", "1")
        .env("BROXY_CHAT_ID", "recovery-soundness-test");
    cmd
}

struct AutoDaemonGuard(PathBuf);

impl Drop for AutoDaemonGuard {
    fn drop(&mut self) {
        let Ok(entries) = fs::read_dir(&self.0) else {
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

struct Dirs {
    root: PathBuf,
    home: PathBuf,
    runtime: PathBuf,
    state: PathBuf,
}

fn setup_dirs(base: &Path) -> Result<Dirs> {
    let root = base.join("repo");
    let home = base.join("home");
    let runtime = base.join("run");
    let state = base.join("state");
    fs::create_dir_all(root.join(".git"))?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    Ok(Dirs {
        root,
        home,
        runtime,
        state,
    })
}

fn extract_safe_summary(stderr: &str) -> Result<Option<Value>> {
    let Some(line) = stderr.lines().find(|l| l.starts_with("broxy: safe_summary=")) else {
        return Ok(None);
    };
    let json_text = line
        .strip_prefix("broxy: safe_summary=")
        .ok_or("missing safe_summary prefix")?;
    Ok(Some(serde_json::from_str(json_text)?))
}

fn spawn_mock_daemon(
    sock: &Path,
    caps_json: &'static str,
    responder: impl Fn(&Value) -> String + Send + 'static,
) -> Result<(Arc<AtomicBool>, thread::JoinHandle<io::Result<()>>)> {
    let listener = UnixListener::bind(sock)?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = thread::spawn(move || -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !stop_flag.load(Ordering::Relaxed) && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let req: Value = serde_json::from_str(trimmed).map_err(io::Error::other)?;
                    let reply = if req.get("query").is_some() {
                        caps_json.to_owned()
                    } else {
                        responder(&req)
                    };
                    writeln!(stream, "{reply}")?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });
    Ok((stop, handle))
}

const CAPS_NEW: &str = r#"{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6","failure_reason.v1","capture_window.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}"#;
const CAPS_OLD_NO_CAPTURE_WINDOW: &str = r#"{"protocol_version":2,"server_version":"0.2.6","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6","failure_reason.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}"#;

#[test]
fn live_triage_reconciles_outcome_and_omissions_with_the_outer_receipt() -> Result {
    let tmp = support::runtime()?;
    let d = setup_dirs(tmp.path())?;
    let sock = d.runtime.join("mismatch.sock");
    let (stop, srv) = spawn_mock_daemon(&sock, CAPS_NEW, |request| {
        let inner = request.get("request").unwrap_or(request);
        let stored = inner.get("store_log").and_then(Value::as_bool).unwrap_or(true);
        let report = serde_json::json!({
            "schema": "broxy.triage.v2", "outcome":"ok", "exit_code":0,
            "truncated":true, "total_lines":2, "error_lines":1, "unique_frames":1,
            "unclassified_errors":0, "drill_needed":true,
            "frames":[{"category":"rustc","code":"E0308","count":1}]
        });
        serde_json::json!({"status":"presented", "text":report.to_string(),
            "notice":null, "omitted_lines":usize::from(!stored)}).to_string()
    })?;
    for script in ["echo done; exit 7", "echo row; echo row; printf '\\377'"] {
        let result = cli(&d.root, &d.home, &d.runtime, &d.state)
            .args(["run", "--triage", "--socket", sock.to_str().ok_or("sock")?, "--shell", "--", script])
            .output()?;
        assert!(result.stdout.is_empty(), "{script}");
        assert_eq!(result.status.code(), Some(2), "{script}");
        assert!(!String::from_utf8(result.stderr)?.contains("E0308"));
    }
    stop.store(true, Ordering::Relaxed);
    srv.join().map_err(|_| "mock panicked")??;
    Ok(())
}

#[test]
fn blocker1_forged_daemon_triage_payloads_are_rejected_across_all_salvage_paths() -> Result {
    let tmp = support::runtime()?;
    let d = setup_dirs(tmp.path())?;

    let malformed = format!(
        "{FACT}INFO ok\nINFO {{\n  \"{TOK_KEY}\": \"{MARKER}\",\n  \"bad\": NaN\n}}\n"
    );
    fs::write(d.root.join("malformed"), &malformed)?;

    let mut short_bin = format!("{FACT}INFO ok\npartial_{MARKER}_").into_bytes();
    short_bin.push(0xff);
    fs::write(d.root.join("short_bin"), &short_bin)?;

    let forged_payloads: Vec<(&str, String, u8)> = vec![
        // Exact Astra 1 repro: unknown extra=CANARY, missing frames/outcome/exit_code.
        (
            "extra_canary_minimal",
            format!(
                r#"{{"schema":"broxy.triage.v2","truncated":true,"drill_needed":true,"total_lines":1,"extra":"{CANARY}"}}"#
            ),
            0,
        ),
        // Forged exit_code=0 / outcome=ok when child actually exited 7.
        (
            "forged_exit_code",
            r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"rustc","code":"E0308","file":"src/lib.rs","line":42,"col":13,"count":1}]}"#.to_owned(),
            7,
        ),
        // Unknown field inside frames[0] carrying CANARY.
        (
            "frame_extra_canary",
            format!(
                r#"{{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{{"category":"rustc","code":"E0308","count":1,"extra":"{CANARY}"}}]}}"#
            ),
            0,
        ),
        // Raw secret leaked inside excerpt.
        (
            "excerpt_secret_leak",
            format!(
                r#"{{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":1,"drill_needed":true,"frames":[{{"category":"unclassified","code":"UNCLASSIFIED","excerpt":"{TOK_KEY}={SECRET_TOKEN}","count":1}}]}}"#
            ),
            0,
        ),
    ];

    for (label, payload, child_exit) in forged_payloads {
        let sock = d.runtime.join(format!("forged-{label}.sock"));
        let presented = serde_json::json!({
            "status": "presented",
            "text": payload,
            "notice": Value::Null,
        })
        .to_string();
        let (stop, srv) = spawn_mock_daemon(&sock, CAPS_NEW, move |req| {
            let inner = req.get("request").unwrap_or(req);
            let op = inner.get("op").and_then(Value::as_str).unwrap_or("");
            let store_log = inner.get("store_log").and_then(Value::as_bool).unwrap_or(true);
            if op == "capture_chunk" {
                if inner.get("capture_id").is_none_or(Value::is_null) {
                    r#"{"status":"capture_opened","capture_id":"cap:0102030405060708090a0b0c0d0e0f10"}"#
                        .to_owned()
                } else {
                    r#"{"status":"ok"}"#.to_owned()
                }
            } else if op == "capture_abort" {
                r#"{"status":"ok"}"#.to_owned()
            } else if (op == "diagnose" || op == "capture_finish") && !store_log {
                presented.clone()
            } else {
                r#"{"status":"error","code":"malformed_json","message":"refused"}"#.to_owned()
            }
        })?;

        let mut overflow_bin = format!("{FACT}{}", "ordinary row\n".repeat(41_000)).into_bytes();
        overflow_bin.push(0xff);
        fs::write(d.root.join("overflow_bin_b1"), &overflow_bin)?;

        for (fixture, expect_reason) in [
            ("malformed", "malformed_json"),
            ("short_bin", "invalid_utf8"),
            ("overflow_bin_b1", "invalid_utf8"),
        ] {
            let marker = d.root.join(format!("once-b1-{label}-{fixture}"));
            let script = format!("echo x >> '{}'; cat '{fixture}'; exit {child_exit}", marker.display());
            let out = cli(&d.root, &d.home, &d.runtime, &d.state)
                .env("BROXY_SESSION_ID", "forged_test_session")
                .args([
                    "run",
                    "--socket",
                    sock.to_str().ok_or("sock")?,
                    "--shell",
                    "--",
                    &script,
                ])
                .output()?;
            assert_eq!(out.status.code(), Some(2), "{label} {fixture}");
            assert!(out.stdout.is_empty(), "{label} {fixture} stdout must be empty");
            assert_eq!(fs::read_to_string(&marker)?, "x\n");
            let stderr = String::from_utf8(out.stderr)?;
            assert!(!stderr.contains(CANARY), "leaked CANARY in {label}/{fixture}: {stderr}");
            assert!(!stderr.contains(SECRET_TOKEN), "leaked secret in {label}/{fixture}: {stderr}");
            assert!(!stderr.contains(MARKER), "leaked marker in {label}/{fixture}: {stderr}");
            assert!(stderr.contains(&format!("reason={expect_reason}")), "{stderr}");
            assert!(stderr.contains("output=refused_none"), "{label}/{fixture}: {stderr}");
            assert!(stderr.contains("safe_summary=none"), "{label}/{fixture}: {stderr}");
            assert!(extract_safe_summary(&stderr)?.is_none());
        }

        stop.store(true, Ordering::Relaxed);
        srv.join().map_err(|_| "mock daemon panicked")??;
    }
    Ok(())
}

#[test]
fn blocker2_overflow_blocks_pure_jsonl_and_dropped_middle_openers_in_auto_and_offline() -> Result {
    let tmp = support::runtime()?;
    let d = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(d.runtime.clone());

    // Exact Astra 2A: pure JSONL '1\n' * 262145 + 0xff.
    let mut pure_jsonl = "1\n".repeat(262_145).into_bytes();
    pure_jsonl.push(0xff);
    fs::write(d.root.join("pure_jsonl_bin"), &pure_jsonl)?;

    // Exact Astra 2B: 240,000 bytes ordinary + opening backtick + 350,000 bytes ordinary + E0308 + LF + 0xff.
    let head = "ordinary row\n".repeat(18_500); // ~240,500 bytes
    let tail = "ordinary row\n".repeat(27_000); // ~351,000 bytes
    let mut dropped_backtick = format!("{head}`\n{tail}{FACT}").into_bytes();
    dropped_backtick.push(0xff);
    fs::write(d.root.join("dropped_backtick_bin"), &dropped_backtick)?;
    let mut hidden_break = format!("{head}`\x1b]x\n\x07\n{tail}{FACT}").into_bytes();
    hidden_break.push(0xff);
    fs::write(d.root.join("hidden_break_bin"), hidden_break)?;

    // Sibling: dropped-middle non-private open JSON + 0xff.
    let mut dropped_open_json = format!("{head}{{\n  \"k\": \"v\",\n{tail}{FACT}").into_bytes();
    dropped_open_json.push(0xff);
    fs::write(d.root.join("dropped_open_json_bin"), &dropped_open_json)?;

    // Sibling: dropped-middle open PEM + 0xff.
    let dashes = "-".repeat(5);
    let mut dropped_open_pem =
        format!("{head}{dashes}BEGIN PRIVATE KEY{dashes}\n{tail}{FACT}").into_bytes();
    dropped_open_pem.push(0xff);
    fs::write(d.root.join("dropped_open_pem_bin"), &dropped_open_pem)?;

    // Sibling: dropped-middle open backtick + 2 MiB JSON (offline SizeLimit fault!).
    let dropped_backtick_size = format!(
        "{head}`\n{tail}{FACT}{{\"{TOK_KEY}\":\"{MARKER}\",\"pad\":\"{}\",\"tail\":NaN}}\n",
        "a".repeat(2 * 1024 * 1024)
    );
    fs::write(d.root.join("dropped_backtick_size"), &dropped_backtick_size)?;

    // Valid control: closed backtick + closed multi-line JSON in dropped middle + E0308 + 0xff.
    let mut valid_overflow = format!(
        "{head}const ok = `closed`;\nINFO {{\n  \"ok\": true\n}}\n{tail}{FACT}"
    )
    .into_bytes();
    valid_overflow.push(0xff);
    fs::write(d.root.join("valid_overflow_bin"), &valid_overflow)?;

    for mode in ["manual", "auto"] {
        for (fixture, expect_salvage) in [
            ("pure_jsonl_bin", false),
            ("dropped_backtick_bin", false),
            ("hidden_break_bin", false),
            ("dropped_open_json_bin", false),
            ("dropped_open_pem_bin", false),
            ("valid_overflow_bin", true),
        ] {
            let marker = d.root.join(format!("once-b2-{mode}-{fixture}"));
            let script = format!("echo x >> '{}'; cat '{fixture}'", marker.display());
            let out = cli(&d.root, &d.home, &d.runtime, &d.state)
                .env("BROXY_SESSION_MODE", mode)
                .args(["run", "--shell", "--", &script])
                .output()?;
            assert_eq!(out.status.code(), Some(2), "mode={mode} {fixture}");
            assert!(out.stdout.is_empty());
            assert_eq!(fs::read_to_string(&marker)?, "x\n");
            let stderr = String::from_utf8(out.stderr)?;
            assert!(stderr.contains("child=exit_zero(0)"), "{stderr}");
            assert!(stderr.contains("reason=invalid_utf8"), "{stderr}");
            let summary = extract_safe_summary(&stderr)?;
            if expect_salvage {
                assert!(stderr.contains("safe_summary=triage_fallback"), "{stderr}");
                assert!(!stderr.contains("safe_prefix_lines="));
                let doc = summary.ok_or_else(|| format!("expected salvage for {mode}/{fixture}: {stderr}"))?;
                assert_eq!(doc["schema"], "broxy.triage.v2");
                assert_eq!(doc["outcome"], "ok");
                assert_eq!(doc["exit_code"], 0);
                assert_eq!(doc["frames"][0]["code"], "E0308");
            } else {
                assert!(stderr.contains("output=refused_none"), "mode={mode} {fixture}: {stderr}");
                assert!(stderr.contains("safe_summary=none"), "mode={mode} {fixture}: {stderr}");
                assert!(summary.is_none(), "false safe summary in {mode}/{fixture}: {stderr}");
            }
        }
    }

    // Offline SizeLimit fault after dropped-middle open backtick MUST also stay safe_summary=none!
    let marker = d.root.join("once-b2-size");
    let script = format!("echo x >> '{}'; cat dropped_backtick_size", marker.display());
    let out = cli(&d.root, &d.home, &d.runtime, &d.state)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &script])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(fs::read_to_string(&marker)?, "x\n");
    let stderr = String::from_utf8(out.stderr)?;
    assert!(!stderr.contains(MARKER));
    assert!(stderr.contains("reason=size_limit"), "{stderr}");
    assert!(stderr.contains("safe_summary=none"), "{stderr}");
    assert!(extract_safe_summary(&stderr)?.is_none());
    Ok(())
}

#[test]
fn blocker3_old_daemon_never_degrades_to_offline_and_session_file_rotation_never_switches() -> Result {
    let tmp = support::runtime()?;
    let d = setup_dirs(tmp.path())?;

    let multiline = format!(
        "{FACT}INFO {TOK_KEY}={SECRET_TOKEN}\nINFO {{\n  \"{TOK_KEY}\": \"{MARKER}\",\n  \"bad\": NaN\n}}\n"
    );
    fs::write(d.root.join("multiline"), &multiline)?;

    let mut overflow_bin = format!("{FACT}{}", "ordinary row\n".repeat(41_000)).into_bytes();
    overflow_bin.push(0xff);
    fs::write(d.root.join("overflow_bin"), &overflow_bin)?;

    // Part A (Astra 3A): Old live daemon with diagnose.v2 + failure_reason.v1 WITHOUT capture_window.v1
    // MUST stay safe_summary=none (never fall back to offline!) on both presentation malformed_json
    // and overflow invalid_utf8.
    let old_sock = d.runtime.join("old-daemon.sock");
    let (old_stop, old_srv) = spawn_mock_daemon(&old_sock, CAPS_OLD_NO_CAPTURE_WINDOW, |req| {
        let inner = req.get("request").unwrap_or(req);
        let op = inner.get("op").and_then(Value::as_str).unwrap_or("");
        if op == "redact" {
            let text = inner.get("text").and_then(Value::as_str).unwrap_or("");
            serde_json::json!({"status": "text", "text": text}).to_string()
        } else {
            r#"{"status":"error","code":"malformed_json","message":"old daemon refused"}"#.to_owned()
        }
    })?;

    for (fixture, expect_reason) in [("multiline", "malformed_json"), ("overflow_bin", "invalid_utf8")] {
        let marker = d.root.join(format!("once-old-{fixture}"));
        let script = format!("echo x >> '{}'; cat '{fixture}'", marker.display());
        let out = cli(&d.root, &d.home, &d.runtime, &d.state)
            .env("BROXY_SESSION_ID", "old_daemon_sess")
            .args([
                "run",
                "--socket",
                old_sock.to_str().ok_or("sock")?,
                "--shell",
                "--",
                &script,
            ])
            .output()?;
        assert_eq!(out.status.code(), Some(2), "old daemon {fixture}");
        assert!(out.stdout.is_empty());
        assert_eq!(fs::read_to_string(&marker)?, "x\n");
        let stderr = String::from_utf8(out.stderr)?;
        assert!(!stderr.contains(MARKER));
        assert!(!stderr.contains(SECRET_TOKEN));
        assert!(stderr.contains(&format!("reason={expect_reason}")), "{stderr}");
        assert!(stderr.contains("output=refused_none"), "old daemon fell back to offline: {stderr}");
        assert!(stderr.contains("safe_summary=none"), "old daemon fell back to offline: {stderr}");
        assert!(extract_safe_summary(&stderr)?.is_none());
    }
    let refused = cli(&d.root, &d.home, &d.runtime, &d.state)
        .args(["run", "--socket", old_sock.to_str().ok_or("sock")?, "--", "echo", "done"])
        .output()?;
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stdout.is_empty());
    let policy = d.root.join("old-no-logzoom.toml");
    fs::write(&policy, "profile = \"minimal\"\n[modules]\nlogzoom = false\n")?;
    let marker = d.root.join("old-must-not-start");
    let script = format!("echo x > '{}'; echo 'error[E0308]: failed'", marker.display());
    let unsupported = cli(&d.root, &d.home, &d.runtime, &d.state)
        .env("BROXY_POLICY_PATH", &policy)
        .env("BROXY_SESSION_ID", "old_daemon_sess")
        .args(["run", "--triage", "--socket", old_sock.to_str().ok_or("sock")?, "--shell", "--", &script])
        .stdout(preclosed_writer()?)
        .output()?;
    assert_eq!(unsupported.status.code(), Some(2));
    assert!(!marker.try_exists()?);
    let error = String::from_utf8(unsupported.stderr)?;
    assert!(!error.contains("E0308"));
    assert!(extract_safe_summary(&error)?.is_none());
    old_stop.store(true, Ordering::Relaxed);
    old_srv.join().map_err(|_| "old mock panicked")??;

    // Part B (Astra 3B): Live real SessionDaemon + BROXY_SESSION_FILE rotated by child from
    // sess_alpha -> sess_beta during multiline malformed_json after E0308.
    // Must salvage E0308 via already-open Endpoint (sess_alpha) with ZERO requests to sess_beta!
    let live_sock = d.runtime.join("real-rotate.sock");
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let _ipc = IpcServer::bind(live_sock.clone(), daemon.client())?;

    let sess_file = d.runtime.join("session.token");
    fs::write(&sess_file, "sess_alpha\n")?;
    fs::set_permissions(&sess_file, fs::Permissions::from_mode(0o600))?;

    let marker = d.root.join("once-rotate");
    let script = format!(
        "echo x >> '{}'; printf 'sess_beta\\n' > '{}'; cat multiline",
        marker.display(),
        sess_file.display()
    );
    let out = cli(&d.root, &d.home, &d.runtime, &d.state)
        .env("BROXY_SESSION_FILE", &sess_file)
        .args([
            "run",
            "--socket",
            live_sock.to_str().ok_or("sock")?,
            "--shell",
            "--",
            &script,
        ])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(fs::read_to_string(&marker)?, "x\n");
    assert_eq!(fs::read_to_string(&sess_file)?, "sess_beta\n");
    let stderr = String::from_utf8(out.stderr)?;
    assert!(!stderr.contains(MARKER), "leaked marker: {stderr}");
    assert!(!stderr.contains(SECRET_TOKEN), "leaked secret: {stderr}");
    assert!(stderr.contains("reason=malformed_json"), "{stderr}");
    let doc = extract_safe_summary(&stderr)?.ok_or_else(|| format!("expected salvage on sess_alpha: {stderr}"))?;
    assert_eq!(doc["schema"], "broxy.triage.v2");
    assert_eq!(doc["outcome"], "ok");
    assert_eq!(doc["exit_code"], 0);
    assert_eq!(doc["frames"][0]["code"], "E0308");

    // Verify sess_beta stayed completely empty (0 vault entries, 0 logs) while sess_alpha vaulted the secret!
    let beta_id = broxy_vault::SessionId::parse("sess_beta")?;
    let alpha_id = broxy_vault::SessionId::parse("sess_alpha")?;
    let beta_stats = broxy_proxy::send_scoped_ipc_request(&live_sock, &beta_id, &IpcRequest::Stats)?;
    let alpha_stats = broxy_proxy::send_scoped_ipc_request(&live_sock, &alpha_id, &IpcRequest::Stats)?;
    assert!(
        matches!(beta_stats, broxy_proxy::IpcResponse::Stats { live_entries: 0, logs_stored: 0, .. }),
        "rotated session sess_beta must stay untouched!"
    );
    assert!(
        matches!(alpha_stats, broxy_proxy::IpcResponse::Stats { live_entries, logs_stored: 0, .. } if live_entries >= 1),
        "original session sess_alpha must handle the salvage request without storing a log!"
    );

    // Part C: Spy mock daemon verifies ZERO IPC frames ever arrive with rotated session_id.
    let spy_sock = d.runtime.join("spy-rotate.sock");
    let (tx, rx) = mpsc::channel::<Option<String>>();
    let (spy_stop, spy_srv) = spawn_mock_daemon(&spy_sock, CAPS_NEW, move |req| {
        let sid = req.get("session_id").and_then(Value::as_str).map(str::to_owned);
        let _ = tx.send(sid);
        let inner = req.get("request").unwrap_or(req);
        let store_log = inner.get("store_log").and_then(Value::as_bool).unwrap_or(true);
        if !store_log {
            r#"{"status":"presented","text":"{\"schema\":\"broxy.triage.v2\",\"outcome\":\"ok\",\"exit_code\":0,\"truncated\":true,\"total_lines\":2,\"error_lines\":1,\"unique_frames\":1,\"unclassified_errors\":0,\"drill_needed\":true,\"frames\":[{\"category\":\"rustc\",\"code\":\"E0308\",\"file\":\"src/lib.rs\",\"line\":42,\"col\":13,\"count\":1}]}","notice":null}"#.to_owned()
        } else {
            r#"{"status":"error","code":"malformed_json","message":"refused"}"#.to_owned()
        }
    })?;
    fs::write(&sess_file, "sess_spy_1\n")?;
    let spy_marker = d.root.join("once-spy-rotate");
    let spy_script = format!(
        "echo x >> '{}'; printf 'sess_spy_2\\n' > '{}'; cat multiline",
        spy_marker.display(),
        sess_file.display()
    );
    let spy_out = cli(&d.root, &d.home, &d.runtime, &d.state)
        .env("BROXY_SESSION_FILE", &sess_file)
        .args([
            "run",
            "--socket",
            spy_sock.to_str().ok_or("sock")?,
            "--shell",
            "--",
            &spy_script,
        ])
        .output()?;
    spy_stop.store(true, Ordering::Relaxed);
    spy_srv.join().map_err(|_| "spy mock panicked")??;
    assert_eq!(spy_out.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&spy_marker)?, "x\n");
    let seen_sessions: Vec<Option<String>> = rx.try_iter().collect();
    assert!(!seen_sessions.is_empty());
    assert!(
        seen_sessions.iter().all(|s| s.as_deref() == Some("sess_spy_1")),
        "every IPC call must stay on original session, saw {seen_sessions:?}"
    );
    Ok(())
}

fn preclosed_writer() -> io::Result<Stdio> {
    let (reader, writer) = io::pipe()?;
    drop(reader);
    Ok(writer.into())
}

#[test]
fn unstored_forged_log_ref_unproven_capture_finish_and_capped_triage_are_rejected() -> Result {
    let tmp = support::runtime()?;
    let d = setup_dirs(tmp.path())?;
    let foreign_ref = concat!("{{", "ref:log_aaaabbbbccccdddd}}");
    let no_logzoom_cfg = d.root.join("no-logzoom.toml");
    fs::write(&no_logzoom_cfg, "profile = \"minimal\"\n[modules]\nlogzoom = false\n")?;
    let overflow_text = format!("{FACT}{}", "ordinary row\n".repeat(41_000));
    fs::write(d.root.join("overflow_ok"), &overflow_text)?;

    // 1) store_log=false response carrying a valid foreign log_ref MUST be refused (never trusted
    //    or forwarded) across Diagnose (plain, agent, triage) AND CaptureFinish (plain, agent, triage).
    let sock_ref = d.runtime.join("forged-logref.sock");
    let foreign_clone = foreign_ref.to_owned();
    let (stop_ref, srv_ref) = spawn_mock_daemon(&sock_ref, CAPS_NEW, move |req| {
        let inner = req.get("request").unwrap_or(req);
        let op = inner.get("op").and_then(Value::as_str).unwrap_or("");
        if op == "capture_chunk" {
            return if inner.get("capture_id").is_none_or(Value::is_null) {
                r#"{"status":"capture_opened","capture_id":"cap:0102030405060708090a0b0c0d0e0f10"}"#
                    .to_owned()
            } else {
                r#"{"status":"ok"}"#.to_owned()
            };
        }
        if op == "capture_abort" {
            return r#"{"status":"ok"}"#.to_owned();
        }
        let mode = inner.get("mode").and_then(Value::as_str).unwrap_or("plain");
        let text = if mode == "triage" {
            serde_json::json!({
                "schema": "broxy.triage.v2", "outcome": "ok", "exit_code": 0,
                "truncated": op == "capture_finish", "total_lines": 1,
                "error_lines": 0, "unique_frames": 0, "unclassified_errors": 0,
                "drill_needed": op == "capture_finish", "frames": []
            })
            .to_string()
        } else {
            format!("FORGED_BODY_{CANARY}\n")
        };
        serde_json::json!({
            "status": "presented",
            "text": text,
            "notice": format!("FORGED_NOTICE_{CANARY}"),
            "log_ref": foreign_clone,
        })
        .to_string()
    })?;

    for (label, agent, extra_arg, cmd_args) in [
        ("diag-plain", false, None, ["printf", "ok\n"]),
        ("diag-agent", true, None, ["printf", "ok\n"]),
        ("diag-triage", true, Some("--triage"), ["printf", "ok\n"]),
        ("cap-plain", false, None, ["cat", "overflow_ok"]),
        ("cap-agent", true, None, ["cat", "overflow_ok"]),
        ("cap-triage", true, Some("--triage"), ["cat", "overflow_ok"]),
    ] {
        let mut command = cli(&d.root, &d.home, &d.runtime, &d.state);
        if !agent {
            command.env_remove("BROXY_AGENT");
        }
        command
            .env("BROXY_SESSION_ID", "forged_logref_sess")
            .env("BROXY_POLICY_PATH", &no_logzoom_cfg)
            .arg("run")
            .args(extra_arg)
            .args(["--socket", sock_ref.to_str().ok_or("sock")?, "--"])
            .args(cmd_args);
        let out = command.output()?;
        assert_eq!(out.status.code(), Some(2), "{label} must fail closed");
        assert!(out.stdout.is_empty(), "{label} must not forward forged stdout");
        let stderr = String::from_utf8(out.stderr)?;
        assert!(stderr.contains("reason=ipc_error"), "{label}: {stderr}");
        assert!(!stderr.contains(foreign_ref), "{label} leaked foreign log_ref: {stderr}");
        assert!(!stderr.contains(CANARY), "{label} forwarded forged text/notice: {stderr}");
    }
    stop_ref.store(true, Ordering::Relaxed);
    srv_ref.join().map_err(|_| "forged-logref mock panicked")??;

    // 2) store_log=false triage JSON carrying inner log_ref (even with outer log_ref=null) is refused.
    let sock_inner = d.runtime.join("inner-logref.sock");
    let inner_ref_str = foreign_ref.to_owned();
    let (stop_in, srv_in) = spawn_mock_daemon(&sock_inner, CAPS_NEW, move |_| {
        let text = serde_json::json!({
            "schema": "broxy.triage.v2", "outcome": "ok", "exit_code": 0,
            "log_ref": inner_ref_str, "total_lines": 1, "error_lines": 0,
            "unique_frames": 0, "unclassified_errors": 0, "drill_needed": false, "frames": []
        })
        .to_string();
        serde_json::json!({"status": "presented", "text": text, "notice": Value::Null}).to_string()
    })?;
    let inner_out = cli(&d.root, &d.home, &d.runtime, &d.state)
        .env("BROXY_SESSION_ID", "inner_logref_sess")
        .env("BROXY_POLICY_PATH", &no_logzoom_cfg)
        .args(["run", "--triage", "--socket", sock_inner.to_str().ok_or("sock")?, "--", "printf", "ok\n"])
        .output()?;
    stop_in.store(true, Ordering::Relaxed);
    srv_in.join().map_err(|_| "inner-logref mock panicked")??;
    assert_eq!(inner_out.status.code(), Some(2));
    assert!(inner_out.stdout.is_empty());
    let inner_err = String::from_utf8(inner_out.stderr)?;
    assert!(!inner_err.contains(foreign_ref), "{inner_err}");
    assert!(inner_err.contains("reason=ipc_error"), "{inner_err}");

    // 3) CaptureFinish (store_log=false, triage) has no independent max_lines -> must NOT accept
    //    an unproven delivery-loss fallback summary on preclosed stdout.
    let sock_cap = d.runtime.join("cap-unproven.sock");
    let (stop_cap, srv_cap) = spawn_mock_daemon(&sock_cap, CAPS_NEW, |req| {
        let inner = req.get("request").unwrap_or(req);
        let op = inner.get("op").and_then(Value::as_str).unwrap_or("");
        if op == "capture_chunk" {
            return if inner.get("capture_id").is_none_or(Value::is_null) {
                r#"{"status":"capture_opened","capture_id":"cap:102030405060708090a0b0c0d0e0f001"}"#
                    .to_owned()
            } else {
                r#"{"status":"ok"}"#.to_owned()
            };
        }
        if op == "capture_abort" {
            return r#"{"status":"ok"}"#.to_owned();
        }
        let inflated = serde_json::json!({
            "schema": "broxy.triage.v2", "outcome": "ok", "exit_code": 0,
            "truncated": true, "total_lines": 999_999, "error_lines": 1,
            "unique_frames": 1, "unclassified_errors": 0, "drill_needed": true,
            "frames": [{"category": "rustc", "code": "E0308", "file": "src/lib.rs", "line": 42, "count": 1}]
        })
        .to_string();
        serde_json::json!({"status": "presented", "text": inflated, "notice": Value::Null}).to_string()
    })?;
    let cap_out = cli(&d.root, &d.home, &d.runtime, &d.state)
        .env("BROXY_SESSION_ID", "cap_unproven_sess")
        .env("BROXY_POLICY_PATH", &no_logzoom_cfg)
        .args(["run", "--triage", "--socket", sock_cap.to_str().ok_or("sock")?, "--", "cat", "overflow_ok"])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    stop_cap.store(true, Ordering::Relaxed);
    srv_cap.join().map_err(|_| "cap-unproven mock panicked")??;
    assert!(cap_out.status.success());
    let cap_err = String::from_utf8(cap_out.stderr)?;
    assert!(cap_err.contains("output=reader_closed"), "{cap_err}");
    assert!(!cap_err.contains("999999"), "accepted unproven CaptureFinish summary: {cap_err}");
    assert!(extract_safe_summary(&cap_err)?.is_none(), "{cap_err}");

    // 4) Diagnose(store_log=false, triage) delivery fallback rejects unique_frames=33 with
    //    drill_needed=false and accepts nearest valid unique_frames=32 with drill_needed=false.
    let frames_32: Vec<Value> = (1..=32u16)
        .map(|i| serde_json::json!({"category": "rustc", "code": format!("E{i:04}"), "file": "src/lib.rs", "line": i, "count": 1}))
        .collect();
    for (lines, unique, expect_accepted) in [(33usize, 33usize, false), (32usize, 32usize, true)] {
        let sock_f = d.runtime.join(format!("frames-{unique}.sock"));
        let report = serde_json::json!({
            "schema": "broxy.triage.v2", "outcome": "ok", "exit_code": 0,
            "total_lines": lines, "error_lines": lines, "unique_frames": unique,
            "unclassified_errors": 0, "drill_needed": false, "frames": frames_32
        })
        .to_string();
        let (stop_f, srv_f) = spawn_mock_daemon(&sock_f, CAPS_NEW, move |_| {
            serde_json::json!({"status": "presented", "text": report, "notice": Value::Null})
                .to_string()
        })?;
        let fixture = d.root.join(format!("lines-{lines}"));
        fs::write(&fixture, "row\n".repeat(lines))?;
        let open = cli(&d.root, &d.home, &d.runtime, &d.state)
            .env("BROXY_SESSION_ID", format!("frames_open_{unique}"))
            .env("BROXY_POLICY_PATH", &no_logzoom_cfg)
            .args(["run", "--triage", "--socket", sock_f.to_str().ok_or("sock")?, "--", "cat", fixture.to_str().ok_or("fix")?])
            .output()?;
        assert_eq!(open.status.success(), expect_accepted);
        assert_eq!(!open.stdout.is_empty(), expect_accepted);
        let out = cli(&d.root, &d.home, &d.runtime, &d.state)
            .env("BROXY_SESSION_ID", format!("frames_sess_{unique}"))
            .env("BROXY_POLICY_PATH", &no_logzoom_cfg)
            .args(["run", "--triage", "--socket", sock_f.to_str().ok_or("sock")?, "--", "cat", fixture.to_str().ok_or("fix")?])
            .stdout(preclosed_writer()?)
            .stderr(Stdio::piped())
            .output()?;
        stop_f.store(true, Ordering::Relaxed);
        srv_f.join().map_err(|_| "frames mock panicked")??;
        assert_eq!(out.status.success(), expect_accepted);
        let stderr = String::from_utf8(out.stderr)?;
        assert_eq!(extract_safe_summary(&stderr)?.is_some(), expect_accepted, "unique={unique}: {stderr}");
    }
    Ok(())
}

#[test]
fn delivery_of_a_head_tail_window_never_claims_a_contiguous_prefix() -> Result {
    let tmp = support::runtime()?;
    let d = setup_dirs(tmp.path())?;
    fs::write(d.root.join("overflow"), format!("{}{FACT}", "ordinary row\n".repeat(41_000)))?;
    let out = cli(&d.root, &d.home, &d.runtime, &d.state)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--triage", "--", "cat", "overflow"])
        .stdout(preclosed_writer()?)
        .output()?;
    let stderr = String::from_utf8(out.stderr)?;
    assert!(stderr.contains("safe_summary=triage_fallback"), "{stderr}");
    assert!(!stderr.contains("triage_prefix"));
    let doc = extract_safe_summary(&stderr)?.ok_or("missing summary")?;
    assert_eq!(doc["truncated"], true);
    assert_eq!(doc["drill_needed"], true);
    Ok(())
}
