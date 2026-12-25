//! End-to-end tests for mixed local output recovery, large valid JSON in auto vs manual,
//! fixed failure reason classification, joint exit-0 accounting, and old-daemon compatibility.

use std::{
    error::Error,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use broxy_proxy::{IpcRequest, IpcServer, SessionDaemon, send_ipc_request};
use serde_json::Value;

mod support;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const FACT: &str = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
const MARKER: &str = "SYNTHETIC_BROXY_FIXTURE";

fn cli(cwd: &Path, home: &Path, runtime: &Path, state: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("XDG_STATE_HOME", state)
        .env("BROXY_AGENT", "1")
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_EFFICIENCY", "1")
        .env("BROXY_CHAT_ID", "mixed-recovery-test");
    cmd
}

struct AutoDaemonGuard<'a>(&'a Path);

impl Drop for AutoDaemonGuard<'_> {
    fn drop(&mut self) {
        shutdown_auto_daemons(self.0);
    }
}

fn shutdown_auto_daemons(runtime: &Path) {
    let Ok(entries) = fs::read_dir(runtime) else {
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

fn efficiency_report(cwd: &Path, home: &Path, runtime: &Path, state: &Path) -> Result<Value> {
    let out = cli(cwd, home, runtime, state)
        .args(["feedback", "efficiency"])
        .output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn extract_log_ref(text: &str) -> Option<String> {
    let start = text.find("{{ref:log_")?;
    let tail = text.get(start..)?;
    let end = tail.find("}}")? + 2;
    tail.get(..end).map(str::to_owned)
}

#[test]
fn compatibility_matrix_preserves_e0308_and_enforces_strict_document_refusal() -> Result {
    let tmp = support::runtime()?;
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let state = tmp.path().join("state");
    fs::create_dir_all(root.join(".git"))?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    let _guard = AutoDaemonGuard(&runtime);

    let valid = serde_json::json!({"token": MARKER, "line": 1}).to_string();
    let broken = serde_json::json!({"token": serde_json::Value::Null, "secret": MARKER})
        .to_string()
        .replace("null", "NaN");
    let public = r#"{"row": NaN}"#;
    let large = serde_json::json!({
        "token": MARKER,
        "pad": "ordinary text ".repeat(1440),
    })
    .to_string();

    let fixtures = [
        ("plain", format!("{FACT}ordinary row\n"), true, false),
        ("valid_mixed", format!("{FACT}example {valid}\n"), true, false),
        ("ordinary_malformed", format!("{FACT}example {public}\n"), true, false),
        ("private_malformed", format!("{FACT}example {broken}\n"), true, true),
        ("source_literal", format!("{FACT}let stub = r#\"{broken}\"#;\n"), true, true),
        ("document_refusal", format!("{broken}\n"), false, false),
        (
            "clipped_valid",
            format!("{FACT}{large}\n{}", "ordinary row\n".repeat(41_000)),
            true,
            false,
        ),
    ];
    for (name, content, _, _) in &fixtures {
        fs::write(root.join(name), content)?;
    }

    for mode in ["manual", "auto"] {
        for triage in [false, true] {
            for (name, _, expect_ok, expect_partial) in &fixtures {
                let mut cmd = cli(&root, &home, &runtime, &state);
                cmd.env("BROXY_SESSION_MODE", mode);
                let marker_file = root.join(format!("ran-{mode}-{triage}-{name}"));
                let script = format!("echo x >> '{}'; cat '{name}'", marker_file.display());
                if triage {
                    cmd.args(["run", "--triage", "--shell", "--", &script]);
                } else {
                    cmd.args(["run", "--shell", "--", &script]);
                }
                let out = cmd.output()?;
                let stdout = String::from_utf8(out.stdout)?;
                let stderr = String::from_utf8(out.stderr)?;

                // Never rerun the child command!
                assert_eq!(
                    fs::read_to_string(&marker_file)?,
                    "x\n",
                    "child rerun detected for mode={mode} triage={triage} fixture={name}"
                );
                // Secret marker MUST NEVER leak into stdout or stderr!
                assert!(
                    !stdout.contains(MARKER) && !stderr.contains(MARKER),
                    "leaked marker for mode={mode} triage={triage} fixture={name}"
                );

                if *expect_ok {
                    assert!(
                        out.status.success(),
                        "expected success for mode={mode} triage={triage} fixture={name}, stderr={stderr}"
                    );
                    assert!(
                        stdout.contains("E0308"),
                        "lost E0308 for mode={mode} triage={triage} fixture={name}, stdout={stdout}"
                    );
                    if *expect_partial {
                        if triage {
                            let doc: Value = serde_json::from_str(&stdout)?;
                            assert_eq!(doc["partial"], true);
                            assert_eq!(doc["omitted_lines"], 1);
                            assert_eq!(doc["incomplete_reason"], "malformed_private_json");
                            assert_eq!(doc["drill_needed"], true);
                        } else {
                            assert!(
                                stdout.contains("partial output: omitted 1 malformed private JSON line"),
                                "missing partial notice for mode={mode} fixture={name}: {stdout}"
                            );
                            assert!(stdout.contains("[broxy: omitted malformed private JSON line]"));
                        }
                        if mode == "auto"
                            && let Some(handle) = extract_log_ref(&stdout)
                        {
                            // Drill-down on safe line 1 still preserves incompleteness and never leaks raw text.
                            let sliced = cli(&root, &home, &runtime, &state)
                                .env("BROXY_SESSION_MODE", "auto")
                                .args(["log", "slice", &handle, "1..2"])
                                .output()?;
                            assert!(sliced.status.success());
                            let slice_out = String::from_utf8(sliced.stdout)?;
                            assert!(!slice_out.contains(MARKER));
                            assert!(slice_out.contains("[broxy: omitted malformed private JSON line]"));
                            assert!(slice_out.contains("[broxy log incomplete: omitted 1 malformed private JSON line]"));

                            let raw_sliced = cli(&root, &home, &runtime, &state)
                                .env("BROXY_SESSION_MODE", "auto")
                                .args(["log", "slice", "--raw", &handle, "1..1"])
                                .output()?;
                            assert!(raw_sliced.status.success());
                            assert!(!String::from_utf8(raw_sliced.stdout)?.contains(MARKER));
                            assert!(
                                String::from_utf8(raw_sliced.stderr)?
                                    .contains("omitted 1 malformed private JSON line")
                            );

                            let budgeted = cli(&root, &home, &runtime, &state)
                                .env("BROXY_SESSION_MODE", "auto")
                                .args(["log", "slice", "--max-bytes", "256", &handle, "1..1"])
                                .output()?;
                            assert!(budgeted.status.success());
                            assert!(
                                String::from_utf8(budgeted.stderr)?
                                    .contains("omitted 1 malformed private JSON line")
                            );

                            let grepped = cli(&root, &home, &runtime, &state)
                                .env("BROXY_SESSION_MODE", "auto")
                                .args(["log", "grep", &handle, "E0308"])
                                .output()?;
                            assert!(grepped.status.success());
                            assert!(String::from_utf8(grepped.stderr)?.contains("omitted 1 malformed private JSON line"));

                            let replayed = cli(&root, &home, &runtime, &state)
                                .env("BROXY_SESSION_MODE", "auto")
                                .args(["log", "triage", &handle])
                                .output()?;
                            assert!(replayed.status.success());
                            let replay_doc: Value = serde_json::from_slice(&replayed.stdout)?;
                            assert_eq!(replay_doc["partial"], true);
                            assert_eq!(replay_doc["omitted_lines"], 1);
                            assert_eq!(replay_doc["drill_needed"], true);
                        }
                    }
                } else {
                    assert_eq!(
                        out.status.code(),
                        Some(2),
                        "expected refusal for mode={mode} triage={triage} fixture={name}"
                    );
                    assert!(stdout.is_empty(), "refusal must have empty stdout");
                    assert!(stderr.contains("child status 0"));
                    assert!(stderr.contains("reason=malformed_json"));
                    assert!(stderr.contains("safe_summary=none"));
                    assert!(!stderr.contains("ref:log_"));
                }
            }
        }
    }

    let before_strict = efficiency_report(&root, &home, &runtime, &state)?;
    let reasons = &before_strict["last_7_days"]["reasons"];
    let metrics = &before_strict["last_7_days"]["metrics"];
    // 4 document_refusal runs (manual/auto x plain/triage) failed at child status 0 with malformed_json.
    assert_eq!(reasons["child_zero_failure_reasons"]["malformed_json"], 4);
    assert_eq!(metrics["child_zero_protection_refusals"], 4);
    assert_eq!(metrics["child_zero_delivery_losses"], 0);
    assert_eq!(metrics["reasons_status"], "complete");
    // 8 partial recoveries (private_malformed & source_literal x manual/auto x plain/triage).
    assert_eq!(reasons["partial_redaction_omissions"], 8);

    // Strict local modes (--raw and scan) MUST still refuse private_malformed fail-closed.
    let raw_refusal = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--raw", "--", "cat", "private_malformed"])
        .output()?;
    assert_eq!(raw_refusal.status.code(), Some(2));
    assert!(!String::from_utf8(raw_refusal.stdout)?.contains(MARKER));

    let mut scan_proc = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_MODE", "manual")
        .arg("scan")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    scan_proc
        .stdin
        .take()
        .ok_or("stdin")?
        .write_all(fs::read(root.join("private_malformed"))?.as_slice())?;
    let scan_out = scan_proc.wait_with_output()?;
    assert_eq!(scan_out.status.code(), Some(2));
    assert!(scan_out.stdout.is_empty());

    let after_strict = efficiency_report(&root, &home, &runtime, &state)?;
    assert_eq!(
        after_strict["last_7_days"]["reasons"]["failure_reasons"]["malformed_json"],
        6
    );

    Ok(())
}

#[test]
fn failure_reasons_distinguish_old_daemon_unsupported_ipc_and_delivery_loss() -> Result {
    let tmp = support::runtime()?;
    let root = tmp.path().join("work");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;

    // 1) Mock old daemon lacking report capabilities: fails pre-spawn as unsupported_daemon.
    let old_cap_sock = runtime.join("old-cap.sock");
    let old_cap_listener = UnixListener::bind(&old_cap_sock)?;
    old_cap_listener.set_nonblocking(true)?;
    let stop_old_cap = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = std::sync::Arc::clone(&stop_old_cap);
    let old_cap_srv = thread::spawn(move || -> std::io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < deadline {
            match old_cap_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    writeln!(
                        stream,
                        r#"{{"protocol_version":2,"server_version":"0.2.6","capabilities":["session_isolation"],"session_isolation":true,"mitm_supported":false,"tool_guard_supported":false,"command_ingest_supported":false}}"#
                    )?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });
    let blocked = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_ID", "oldcap")
        .args([
            "run",
            "--socket",
            old_cap_sock.to_str().ok_or("sock")?,
            "--",
            "touch",
            "should-not-run",
        ])
        .output()?;
    stop_old_cap.store(true, std::sync::atomic::Ordering::Relaxed);
    old_cap_srv.join().map_err(|_| "old_cap_srv panicked")??;
    assert_eq!(blocked.status.code(), Some(2));
    assert!(!root.join("should-not-run").exists());

    // 2) Mock f64a194-style old daemon: advertises reports without failure_reason.v1,
    // returns an error WITHOUT `code` -> MUST be recorded as `unknown` at child status 0!
    let old_err_sock = runtime.join("old-err.sock");
    let old_err_listener = UnixListener::bind(&old_err_sock)?;
    old_err_listener.set_nonblocking(true)?;
    let stop_old_err = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = std::sync::Arc::clone(&stop_old_err);
    let old_err_srv = thread::spawn(move || -> std::io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < deadline {
            match old_err_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    if line.contains("capabilities") {
                        writeln!(
                            stream,
                            r#"{{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}}"#
                        )?;
                    } else {
                        // Intentionally mentions "JSON" in message to prove CLI does NOT guess from text!
                        writeln!(
                            stream,
                            r#"{{"status":"error","message":"broken JSON with a private field"}}"#
                        )?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });
    let old_refusal = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_ID", "olderr")
        .args([
            "run",
            "--socket",
            old_err_sock.to_str().ok_or("sock")?,
            "--",
            "printf",
            "ok\n",
        ])
        .output()?;
    stop_old_err.store(true, std::sync::atomic::Ordering::Relaxed);
    old_err_srv.join().map_err(|_| "old_err_srv panicked")??;
    assert_eq!(old_refusal.status.code(), Some(2));
    assert!(old_refusal.stdout.is_empty());
    let old_stderr = String::from_utf8(old_refusal.stderr)?;
    assert!(old_stderr.contains("child status 0"));
    assert!(old_stderr.contains("reason=unknown"));
    assert!(old_stderr.contains("safe_summary=none"));

    // 3) Delivery loss (reader closes stdout pipe early) at child status 0 -> delivery_reader_closed!
    let mut pipe_child = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--", "sh", "-c", "printf '%04000d\\n' 1; printf '%04000d\\n' 2"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(pipe_child.stdout.take());
    let pipe_out = pipe_child.wait_with_output()?;
    assert!(pipe_out.status.success());

    // 4) Structured `log_capacity` over IPC (child status 0 -> protection refusal, not ipc_error).
    let cap_sock = runtime.join("cap-err.sock");
    let cap_listener = UnixListener::bind(&cap_sock)?;
    cap_listener.set_nonblocking(true)?;
    let stop_cap = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = std::sync::Arc::clone(&stop_cap);
    let cap_srv = thread::spawn(move || -> std::io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < deadline {
            match cap_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    if line.contains("capabilities") {
                        writeln!(
                            stream,
                            r#"{{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6","failure_reason.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}}"#
                        )?;
                    } else {
                        writeln!(
                            stream,
                            r#"{{"status":"error","code":"log_capacity","message":"daemon log capacity exceeded"}}"#
                        )?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });
    let cap_refusal = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_ID", "caperr")
        .args([
            "run",
            "--socket",
            cap_sock.to_str().ok_or("sock")?,
            "--",
            "printf",
            "ok\n",
        ])
        .output()?;
    stop_cap.store(true, std::sync::atomic::Ordering::Relaxed);
    cap_srv.join().map_err(|_| "cap_srv panicked")??;
    assert_eq!(cap_refusal.status.code(), Some(2));
    assert!(cap_refusal.stdout.is_empty());
    let cap_stderr = String::from_utf8(cap_refusal.stderr)?;
    assert!(cap_stderr.contains("child status 0"));
    assert!(cap_stderr.contains("reason=log_capacity"));
    assert!(cap_stderr.contains("safe_summary=none"));

    // 5) Real daemon sanity check: normal IPC run succeeds cleanly.
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let live_sock = runtime.join("live.sock");
    let ipc = IpcServer::bind(live_sock.clone(), daemon.client())?;
    let ok_run = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_ID", "livecap")
        .args([
            "run",
            "--socket",
            live_sock.to_str().ok_or("sock")?,
            "--",
            "printf",
            "hello\n",
        ])
        .output()?;
    assert!(ok_run.status.success());
    ipc.shutdown();
    daemon.shutdown();

    let report = efficiency_report(&root, &home, &runtime, &state)?;
    let reasons = &report["last_7_days"]["reasons"];
    let metrics = &report["last_7_days"]["metrics"];
    assert_eq!(reasons["failure_reasons"]["unsupported_daemon"], 1);
    assert_eq!(reasons["child_zero_failure_reasons"]["unknown"], 1);
    assert_eq!(reasons["child_zero_failure_reasons"]["log_capacity"], 1);
    assert_eq!(reasons["child_zero_failure_reasons"]["delivery_reader_closed"], 1);
    assert_eq!(metrics["child_zero_delivery_losses"], 1);
    assert_eq!(metrics["child_zero_protection_refusals"], 1);
    assert_eq!(metrics["reasons_status"], "complete");
    // Ensure telemetry never leaks raw identifiers or session tokens in either legacy or companion files.
    for file_name in [
        concat!(env!("CARGO_PKG_VERSION"), "-efficiency1.json"),
        concat!(env!("CARGO_PKG_VERSION"), "-efficiency1-reasons.json"),
    ] {
        let raw_state = fs::read_to_string(state.join("broxy/feedback").join(file_name))?;
        for forbidden in ["oldcap", "olderr", "caperr", "livecap", "should-not-run", "broken JSON"] {
            assert!(!raw_state.contains(forbidden), "leaked {forbidden} in {file_name}");
        }
    }
    Ok(())
}

#[test]
fn streaming_overflow_preserves_order_and_enforces_jsonl_and_size_limits() -> Result {
    let tmp = support::runtime()?;
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let state = tmp.path().join("state");
    fs::create_dir_all(root.join(".git"))?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    let _guard = AutoDaemonGuard(&runtime);

    let valid = serde_json::json!({"token": MARKER, "ok": 1}).to_string();
    let broken = serde_json::json!({"token": serde_json::Value::Null, "secret": MARKER})
        .to_string()
        .replace("null", "NaN");

    // 1) >512 KiB mixed output starting with E0308 (L1) + valid+broken on L2.
    let overflow_mixed = format!(
        "{FACT}prefix_before {valid} mid {broken}\n{}",
        "ordinary row\n".repeat(41_000)
    );
    fs::write(root.join("overflow_mixed"), &overflow_mixed)?;

    // 2) >512 KiB pure JSONL primitives + broken private JSON -> MUST fail closed.
    let overflow_jsonl = format!(
        "{}42\ntrue\nnull\n{broken}\n",
        "\"item\"\n".repeat(80_000)
    );
    fs::write(root.join("overflow_jsonl"), &overflow_jsonl)?;

    // 3) Synthetic >1 MiB JSON document with protected field at start, 2 MiB pad, and NaN at end.
    let tok_key = "token";
    let huge_json = format!(
        "{{\"{tok_key}\":\"{MARKER}\",\"pad\":\"{}\",\"tail\":NaN}}\n",
        "a".repeat(2 * 1024 * 1024)
    );
    fs::write(root.join("huge_json"), &huge_json)?;

    // 4) Ordinary 2 MiB non-JSON line without LF after E0308 -> MUST succeed cleanly.
    let long_plain = format!("{FACT}{}\n", "ordinary ".repeat(240_000));
    fs::write(root.join("long_plain"), &long_plain)?;

    for mode in ["manual", "auto"] {
        // Overflow mixed: E0308 on L1, omission marker on L2, zero prefix/secret leak!
        let mixed = cli(&root, &home, &runtime, &state)
            .env("BROXY_SESSION_MODE", mode)
            .args(["run", "--", "cat", "overflow_mixed"])
            .output()?;
        let out = String::from_utf8(mixed.stdout)?;
        let err = String::from_utf8(mixed.stderr)?;
        assert!(mixed.status.success(), "mode={mode} stderr={err}");
        assert!(out.contains("E0308"), "mode={mode} out={out}");
        assert!(out.contains("partial output: omitted 1 malformed private JSON line"));
        assert!(!out.contains("prefix_before") && !out.contains(MARKER) && !err.contains(MARKER));
        if mode == "auto" {
            let handle = extract_log_ref(&out).ok_or("missing log handle on overflow_mixed")?;
            let slice = cli(&root, &home, &runtime, &state)
                .env("BROXY_SESSION_MODE", "auto")
                .args(["log", "slice", &handle, "1..2"])
                .output()?;
            assert!(slice.status.success());
            let slice_out = String::from_utf8(slice.stdout)?;
            let mut lines = slice_out.lines();
            assert_eq!(lines.next(), Some("1: src/lib.rs:42:13: error[E0308]: mismatched types"));
            assert_eq!(lines.next(), Some("2: [broxy: omitted malformed private JSON line]"));
            assert_eq!(
                lines.next(),
                Some("[broxy log incomplete: omitted 1 malformed private JSON line]")
            );
            let grep = cli(&root, &home, &runtime, &state)
                .env("BROXY_SESSION_MODE", "auto")
                .args(["log", "grep", &handle, "E0308"])
                .output()?;
            assert!(grep.status.success());
            assert_eq!(
                String::from_utf8(grep.stdout)?,
                "1: src/lib.rs:42:13: error[E0308]: mismatched types\n"
            );
            assert!(
                String::from_utf8(grep.stderr)?
                    .contains("omitted 1 malformed private JSON line")
            );
        }

        // Pure JSONL primitives (>512 KiB): MUST fail closed with empty stdout!
        let jsonl = cli(&root, &home, &runtime, &state)
            .env("BROXY_SESSION_MODE", mode)
            .args(["run", "--", "cat", "overflow_jsonl"])
            .output()?;
        assert_eq!(jsonl.status.code(), Some(2), "mode={mode}");
        assert!(jsonl.stdout.is_empty());
        assert!(!String::from_utf8(jsonl.stderr)?.contains(MARKER));

        // 2 MiB JSON doc with protected field + NaN: MUST refuse with empty stdout and size_limit!
        for triage in [false, true] {
            let mut cmd = cli(&root, &home, &runtime, &state);
            cmd.env("BROXY_SESSION_MODE", mode);
            if triage {
                cmd.args(["run", "--triage", "--", "cat", "huge_json"]);
            } else {
                cmd.args(["run", "--", "cat", "huge_json"]);
            }
            let huge = cmd.output()?;
            assert_eq!(huge.status.code(), Some(2), "mode={mode} triage={triage}");
            assert!(huge.stdout.is_empty(), "huge_json stdout not empty");
            let huge_err = String::from_utf8(huge.stderr)?;
            assert!(huge_err.contains("reason=size_limit"), "stderr={huge_err}");
            assert!(huge_err.contains("safe_summary=none"), "stderr={huge_err}");
            assert!(!huge_err.contains(MARKER));
        }

        // Ordinary 2 MiB non-JSON line: MUST succeed cleanly and preserve E0308!
        let plain = cli(&root, &home, &runtime, &state)
            .env("BROXY_SESSION_MODE", mode)
            .args(["run", "--", "cat", "long_plain"])
            .output()?;
        assert!(
            plain.status.success(),
            "long_plain failed in mode={mode}: {}",
            String::from_utf8_lossy(&plain.stderr)
        );
        assert!(String::from_utf8(plain.stdout)?.contains("E0308"));
    }
    Ok(())
}

#[test]
fn refusal_never_leaks_ipc_message_raw_deposit_keeps_reason_and_capture_aborts_on_failure() -> Result
{
    let tmp = support::runtime()?;
    let root = tmp.path().join("work");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let state = tmp.path().join("state");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;

    const CANARY: &str = "CANARY_DAEMON_MSG_99";
    let cap_all = r#"{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6","failure_reason.v1","capture_window.v1","log_grep_notice.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}"#;

    // 1) Mock daemon embedding CANARY in error messages (both old without code and new with code)
    // plus CaptureFinish failure triggering CaptureAbort.
    let sock = runtime.join("canary.sock");
    let listener = UnixListener::bind(&sock)?;
    listener.set_nonblocking(true)?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = std::sync::Arc::clone(&stop);
    let mode_flag = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
    let mode_srv = std::sync::Arc::clone(&mode_flag);
    let aborts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let aborts_srv = std::sync::Arc::clone(&aborts);
    let srv = thread::spawn(move || -> std::io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    if line.contains("\"query\"") {
                        writeln!(stream, "{cap_all}")?;
                        continue;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let op = req["request"]["op"]
                        .as_str()
                        .or_else(|| req["op"].as_str())
                        .unwrap_or("");
                    match (mode_srv.load(std::sync::atomic::Ordering::Relaxed), op) {
                        (_, "capture_abort") => {
                            aborts_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            writeln!(stream, r#"{{"status":"ok"}}"#)?;
                        }
                        // Mode 0: old-style error without `code` containing CANARY.
                        (0, _) => {
                            writeln!(stream, r#"{{"status":"error","message":"{CANARY}"}}"#)?;
                        }
                        // Mode 1: new coded error containing CANARY.
                        (1, _) => {
                            writeln!(
                                stream,
                                r#"{{"status":"error","code":"malformed_json","message":"{CANARY}"}}"#
                            )?;
                        }
                        // Mode 2: CaptureOpened on first chunk, fail CaptureFinish with CANARY.
                        (2, "capture_chunk") => {
                            let has_id = req["request"]["capture_id"].is_string()
                                || req["capture_id"].is_string();
                            if has_id {
                                writeln!(stream, r#"{{"status":"ok"}}"#)?;
                            } else {
                                writeln!(
                                    stream,
                                    r#"{{"status":"capture_opened","capture_id":"cap:0123456789abcdef0123456789abcdef"}}"#
                                )?;
                            }
                        }
                        (2, "capture_finish") => {
                            writeln!(
                                stream,
                                r#"{{"status":"error","code":"ipc_error","message":"{CANARY}"}}"#
                            )?;
                        }
                        // Mode 3: abruptly close connection on --raw deposit (ipc_error).
                        (3, _) => {}
                        // Mode 4: CaptureOpened on first chunk, fail on subsequent chunk (triggers CaptureAbort).
                        (4, "capture_chunk") => {
                            let has_id = req["request"]["capture_id"].is_string()
                                || req["capture_id"].is_string();
                            if has_id {
                                writeln!(
                                    stream,
                                    r#"{{"status":"error","code":"ipc_error","message":"{CANARY}"}}"#
                                )?;
                            } else {
                                writeln!(
                                    stream,
                                    r#"{{"status":"capture_opened","capture_id":"cap:fedcba9876543210fedcba9876543210"}}"#
                                )?;
                            }
                        }
                        _ => {
                            writeln!(stream, r#"{{"status":"error","message":"{CANARY}"}}"#)?;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });

    let sock_str = sock.to_str().ok_or("sock")?;
    for (mode, expected_reason) in [(0u8, "unknown"), (1u8, "malformed_json")] {
        mode_flag.store(mode, std::sync::atomic::Ordering::SeqCst);
        let out = cli(&root, &home, &runtime, &state)
            .env("BROXY_SESSION_ID", "canary_s")
            .args(["run", "--socket", sock_str, "--", "printf", "ok\n"])
            .output()?;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        let err = String::from_utf8(out.stderr)?;
        assert!(err.contains("child status 0") && err.contains("safe_summary=none"));
        assert!(err.contains(&format!("reason={expected_reason}")), "err={err}");
        assert!(!err.contains(CANARY), "leaked daemon message: {err}");
    }

    // Mode 2: failed CaptureFinish must send CaptureAbort and never leak CANARY or rerun child!
    mode_flag.store(2, std::sync::atomic::Ordering::SeqCst);
    fs::write(root.join("big_over"), "ordinary row\n".repeat(45_000))?;
    let ran = root.join("ran_once");
    let script = format!("echo x >> '{}'; cat big_over", ran.display());
    let finish_err = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_ID", "canary_s")
        .args(["run", "--socket", sock_str, "--shell", "--", &script])
        .output()?;
    assert_eq!(finish_err.status.code(), Some(2));
    assert!(finish_err.stdout.is_empty());
    let ferr = String::from_utf8(finish_err.stderr)?;
    assert!(!ferr.contains(CANARY), "leaked daemon message on finish: {ferr}");
    assert!(ferr.contains("reason=ipc_error"), "ferr={ferr}");
    assert_eq!(fs::read_to_string(&ran)?, "x\n");
    assert_eq!(aborts.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Mode 4: failure on a later/final CaptureChunk must also emit CaptureAbort and not rerun!
    mode_flag.store(4, std::sync::atomic::Ordering::SeqCst);
    let ran_chunk = root.join("ran_chunk_once");
    let script_chunk = format!("echo x >> '{}'; cat big_over", ran_chunk.display());
    let chunk_err = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_ID", "canary_s")
        .args(["run", "--socket", sock_str, "--shell", "--", &script_chunk])
        .output()?;
    assert_eq!(chunk_err.status.code(), Some(2));
    assert!(chunk_err.stdout.is_empty());
    let cerr = String::from_utf8(chunk_err.stderr)?;
    assert!(!cerr.contains(CANARY), "leaked daemon message on chunk: {cerr}");
    assert_eq!(fs::read_to_string(&ran_chunk)?, "x\n");
    assert_eq!(aborts.load(std::sync::atomic::Ordering::SeqCst), 2);

    // --raw deposit errors preserve `unknown` (old error without code) and `ipc_error` (disconnect).
    let raw_secret = format!("{}0123456789abcdefghijklmnop\n", "sk_live_");
    fs::write(root.join("raw_secret"), &raw_secret)?;
    for (mode, expected_reason) in [(0u8, "unknown"), (3u8, "ipc_error")] {
        mode_flag.store(mode, std::sync::atomic::Ordering::SeqCst);
        let raw_out = cli(&root, &home, &runtime, &state)
            .env("BROXY_SESSION_ID", "canary_s")
            .args(["run", "--raw", "--socket", sock_str, "--", "cat", "raw_secret"])
            .output()?;
        assert_eq!(raw_out.status.code(), Some(2));
        let rerr = String::from_utf8(raw_out.stderr)?;
        assert!(rerr.contains(&format!("reason={expected_reason}")), "mode={mode} rerr={rerr}");
        assert!(!rerr.contains(CANARY), "leaked canary in raw: {rerr}");
    }

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    srv.join().map_err(|_| "canary srv panicked")??;
    Ok(())
}

#[test]
fn logzoom_disabled_and_disclosed_log_grep_work_across_manual_auto_and_old_daemons() -> Result {
    let tmp = support::runtime()?;
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    let state = tmp.path().join("state");
    fs::create_dir_all(root.join(".git"))?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    let _guard = AutoDaemonGuard(&runtime);

    let owner_cfg = home.join(".config/broxy/broxy.toml");
    fs::create_dir_all(owner_cfg.parent().ok_or("cfg parent")?)?;
    fs::write(&owner_cfg, "[modules]\nlogzoom = false\n")?;
    let broken = serde_json::json!({"token": serde_json::Value::Null, "secret": MARKER})
        .to_string()
        .replace("null", "NaN");
    fs::write(root.join("mixed"), format!("{FACT}example {broken}\n"))?;
    fs::write(root.join("doc"), format!("{broken}\n"))?;

    // 1) With logzoom=off (via owner policy baseline): mixed recovery preserves E0308 for plain
    // & --triage in manual & auto; pure broken document and --raw/scan still fail closed.
    for mode in ["manual", "auto"] {
        for triage in [false, true] {
            let mut cmd = cli(&root, &home, &runtime, &state);
            cmd.env("BROXY_SESSION_MODE", mode).arg("run");
            if triage {
                cmd.arg("--triage");
            }
            let out = cmd.args(["--", "cat", "mixed"]).output()?;
            let stdout = String::from_utf8(out.stdout)?;
            let stderr = String::from_utf8(out.stderr)?;
            assert!(out.status.success(), "logzoom=off {mode} triage={triage} err={stderr}");
            assert!(stdout.contains("E0308"), "lost E0308 {mode} triage={triage} out={stdout}");
            assert!(!stdout.contains(MARKER) && !stderr.contains(MARKER));
            assert!(!stdout.contains("ref:log_"), "logzoom=off must not store log: {stdout}");
            if triage {
                let doc: Value = serde_json::from_str(&stdout)?;
                assert_eq!(doc["partial"], true);
                assert_eq!(doc["omitted_lines"], 1);
                assert_eq!(doc["drill_needed"], true);
            } else {
                assert!(stdout.contains("partial output: omitted 1 malformed private JSON line"));
            }

            let mut ref_cmd = cli(&root, &home, &runtime, &state);
            ref_cmd.env("BROXY_SESSION_MODE", mode).arg("run");
            if triage {
                ref_cmd.arg("--triage");
            }
            let refused = ref_cmd.args(["--", "cat", "doc"]).output()?;
            assert_eq!(refused.status.code(), Some(2));
            assert!(refused.stdout.is_empty());
        }
        // --raw still refuses mixed broken JSON strictly when logzoom=off.
        let raw_ref = cli(&root, &home, &runtime, &state)
            .env("BROXY_SESSION_MODE", mode)
            .args(["run", "--raw", "--", "cat", "mixed"])
            .output()?;
        assert_eq!(raw_ref.status.code(), Some(2));
    }

    // Remove logzoom=off owner baseline before testing stored partial log grep below.
    fs::remove_file(&owner_cfg)?;

    // 2) Partial log on live auto daemon: new CLI log grep discloses omission even with 0 matches!
    let triage_out = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_MODE", "auto")
        .args(["run", "--triage", "--", "cat", "mixed"])
        .output()?;
    assert!(triage_out.status.success());
    let handle = extract_log_ref(&String::from_utf8(triage_out.stdout)?)
        .ok_or("missing partial log_ref")?;
    let zero_grep = cli(&root, &home, &runtime, &state)
        .env("BROXY_SESSION_MODE", "auto")
        .args(["log", "grep", &handle, "ZERO_MATCH_NEEDLE"])
        .output()?;
    assert!(zero_grep.status.success());
    assert!(zero_grep.stdout.is_empty());
    assert!(
        String::from_utf8(zero_grep.stderr)?
            .contains("omitted 1 malformed private JSON line")
    );

    // 3) New CLI log grep against an old daemon (without log_grep_notice.v1) falls back to log_grep!
    let old_sock = runtime.join("old-grep.sock");
    let old_listener = UnixListener::bind(&old_sock)?;
    old_listener.set_nonblocking(true)?;
    let stop_old = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = std::sync::Arc::clone(&stop_old);
    let old_srv = thread::spawn(move || -> std::io::Result<Vec<String>> {
        let mut ops = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < deadline {
            match old_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    if line.contains("\"query\"") {
                        ops.push("query".into());
                        writeln!(
                            stream,
                            r#"{{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}}"#
                        )?;
                    } else {
                        let v: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                        let op = v["op"].as_str().unwrap_or("").to_owned();
                        ops.push(op);
                        writeln!(
                            stream,
                            r#"{{"status":"grep_hits","hits":[{{"line_number":1,"text":"old hit"}}]}}"#
                        )?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(ops)
    });
    let old_grep = cli(&root, &home, &runtime, &state)
        .args([
            "log",
            "grep",
            "--socket",
            old_sock.to_str().ok_or("old_sock")?,
            "log_0123456789abcdef",
            "hit",
        ])
        .output()?;
    stop_old.store(true, std::sync::atomic::Ordering::Relaxed);
    let seen_ops = old_srv.join().map_err(|_| "old_srv panicked")??;
    assert!(old_grep.status.success(), "{}", String::from_utf8_lossy(&old_grep.stderr));
    assert_eq!(String::from_utf8(old_grep.stdout)?, "1: old hit\n");
    assert_eq!(seen_ops, vec!["query".to_owned(), "log_grep".to_owned()]);
    Ok(())
}
