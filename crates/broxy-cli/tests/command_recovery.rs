//! End-to-end verification of 3-axis command recovery, fail-closed safe prefix salvage,
//! delivery-loss log_ref recovery, physical channel unavailability, and mandatory single-execution.

use std::{
    error::Error,
    fs::{self, File},
    io::{self, BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use broxy_proxy::{IpcRequest, send_ipc_request};
use serde_json::Value;

mod support;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const FACT: &str = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
const MARKER: &str = "SYNTHETIC_RECOVERY_FIXTURE_98765";
const SECRET_TOKEN: &str = concat!("sk_live_", "0123456789abcdefghijklmnop");
const TOK_KEY: &str = "token";
const SEC_KEY: &str = "secret";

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
        .env("BROXY_CHAT_ID", "command-recovery-test");
    if agent {
        cmd.env("BROXY_AGENT", "1");
    }
    cmd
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

fn setup_dirs(base: &Path) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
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
        .ok_or("missing safe_summary prefix")?;
    Ok(Some(serde_json::from_str(json_text)?))
}

fn extract_log_ref(text: &str) -> Option<String> {
    let start = text.find("{{ref:log_")?;
    let tail = text.get(start..)?;
    let end = tail.find("}}")? + 2;
    tail.get(..end).map(str::to_owned)
}

#[test]
fn malformed_json_multiline_and_overflow_salvage_safe_triage_once_only() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    let multiline_mixed = format!(
        "{FACT}INFO {TOK_KEY}={SECRET_TOKEN}\nINFO {{\n  \"{TOK_KEY}\": \"{MARKER}\",\n  \"bad\": NaN\n}}\n"
    );
    let backtick_mixed = format!("{FACT}const tpl = `\n  {{\"{TOK_KEY}\": NaN}}\n  {MARKER}\n`;\n");
    let pure_doc = format!("{{\"{TOK_KEY}\": NaN, \"{SEC_KEY}\": \"{MARKER}\"}}\n");
    let overflow_multiline = format!(
        "{FACT}{}INFO {{\n  \"{TOK_KEY}\": \"{MARKER}\",\n  \"bad\": NaN\n}}\n",
        "ordinary row\n".repeat(41_000)
    );
    let overflow_huge_mixed = format!(
        "{FACT}{}{{\"{TOK_KEY}\":\"{MARKER}\",\"pad\":\"{}\",\"tail\":NaN}}\n",
        "ordinary row\n".repeat(41_000),
        "a".repeat(2 * 1024 * 1024)
    );
    let pure_huge = format!(
        "{{\"{TOK_KEY}\":\"{MARKER}\",\"pad\":\"{}\",\"tail\":NaN}}\n",
        "a".repeat(2 * 1024 * 1024)
    );

    fs::write(root.join("multiline_mixed"), &multiline_mixed)?;
    fs::write(root.join("backtick_mixed"), &backtick_mixed)?;
    fs::write(root.join("pure_doc"), &pure_doc)?;
    fs::write(root.join("overflow_multiline"), &overflow_multiline)?;
    fs::write(root.join("overflow_huge_mixed"), &overflow_huge_mixed)?;
    fs::write(root.join("pure_huge"), &pure_huge)?;

    // 1) Short multi-line mixed & JS backtick: fail-closed (exit 2, empty stdout) + triage salvage
    // in BOTH manual and auto modes, plain and --triage, with single execution proof.
    for mode in ["manual", "auto"] {
        for triage in [false, true] {
            for (fixture, expect_salvage) in [
                ("multiline_mixed", true),
                ("backtick_mixed", true),
                ("pure_doc", false),
            ] {
                let marker_file = root.join(format!("once-{mode}-{triage}-{fixture}"));
                let script = format!("echo x >> '{}'; cat '{fixture}'", marker_file.display());
                let mut cmd = cli(&root, &home, &runtime, &state, true);
                cmd.env("BROXY_SESSION_MODE", mode).arg("run");
                if triage {
                    cmd.arg("--triage");
                }
                let out = cmd.args(["--shell", "--", &script]).output()?;
                assert_eq!(out.status.code(), Some(2), "mode={mode} triage={triage} {fixture}");
                assert!(out.stdout.is_empty(), "refusal stdout must be empty");
                assert_eq!(fs::read_to_string(&marker_file)?, "x\n", "child ran more than once!");

                let stderr = String::from_utf8(out.stderr)?;
                assert!(!stderr.contains(MARKER), "leaked MARKER: {stderr}");
                assert!(!stderr.contains(SECRET_TOKEN), "leaked SECRET_TOKEN: {stderr}");
                assert!(!stderr.contains("{{ref:log_"), "refusal leaked log handle: {stderr}");
                assert!(stderr.contains("child=exit_zero(0)"), "missing child axis: {stderr}");
                assert!(stderr.contains("protection=refused"), "missing protection axis: {stderr}");
                assert!(stderr.contains("reason=malformed_json"), "missing reason: {stderr}");
                assert!(stderr.contains("next=do_not_rerun_side_effects"), "missing next: {stderr}");

                let summary = extract_safe_summary(&stderr)?;
                if expect_salvage {
                    assert!(stderr.contains("output=partial_safe_summary"), "{stderr}");
                    assert!(stderr.contains("safe_summary=triage_prefix"), "{stderr}");
                    let doc = summary.ok_or("expected safe_summary triage JSON")?;
                    assert_eq!(doc["schema"], "broxy.triage.v2");
                    assert_eq!(doc["outcome"], "ok");
                    assert_eq!(doc["exit_code"], 0);
                    assert_eq!(doc["truncated"], true);
                    assert_eq!(doc["drill_needed"], true);
                    assert!(doc["log_ref"].is_null());
                    assert_eq!(doc["frames"][0]["code"], "E0308");
                    assert_eq!(doc["frames"][0]["file"], "src/lib.rs");
                    assert_eq!(doc["frames"][0]["line"], 42);
                } else {
                    assert!(stderr.contains("output=refused_none"), "{stderr}");
                    assert!(stderr.contains("safe_summary=none"), "{stderr}");
                    assert!(summary.is_none());
                }
            }
        }
    }

    // 2) Overflow (>512 KiB) mixed + multi-line broken JSON or 2 MiB JSON rescues E0308 in manual
    // mode, while pure 2 MiB JSON stays safe_summary=none.
    for (fixture, expected_reason, expect_salvage) in [
        ("overflow_multiline", "malformed_json", true),
        ("overflow_huge_mixed", "size_limit", true),
        ("pure_huge", "size_limit", false),
    ] {
        let marker_file = root.join(format!("once-over-{fixture}"));
        let script = format!("echo x >> '{}'; cat '{fixture}'", marker_file.display());
        let out = cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "manual")
            .args(["run", "--shell", "--", &script])
            .output()?;
        assert_eq!(out.status.code(), Some(2), "{fixture}");
        assert!(out.stdout.is_empty());
        assert_eq!(fs::read_to_string(&marker_file)?, "x\n");
        let stderr = String::from_utf8(out.stderr)?;
        assert!(!stderr.contains(MARKER), "leaked marker in {fixture}: {stderr}");
        assert!(stderr.contains(&format!("reason={expected_reason}")), "{stderr}");
        let summary = extract_safe_summary(&stderr)?;
        if expect_salvage {
            let doc = summary.ok_or("expected overflow triage salvage")?;
            assert_eq!(doc["frames"][0]["code"], "E0308");
            assert_eq!(doc["truncated"], true);
        } else {
            assert!(stderr.contains("safe_summary=none"), "{stderr}");
            assert!(summary.is_none());
        }
    }
    Ok(())
}

#[test]
fn invalid_utf8_salvages_closed_prefixes_blocks_open_contexts_and_distinguishes_raw() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    // 1) Valid mixed diagnostic lines + secret BEFORE corrupt line (short + overflow, manual + auto).
    let mut short_bin = format!("{FACT}INFO {TOK_KEY}={SECRET_TOKEN}\npartial_{MARKER}_").into_bytes();
    short_bin.extend_from_slice(&[0xff, 0xfe, b'\n']);
    fs::write(root.join("short_bin"), &short_bin)?;

    let mut overflow_bin = format!(
        "{FACT}{}INFO {TOK_KEY}={SECRET_TOKEN}\npartial_{MARKER}_",
        "ordinary row\n".repeat(41_000)
    )
    .into_bytes();
    overflow_bin.push(0xff);
    fs::write(root.join("overflow_bin"), &overflow_bin)?;

    // Truncated multi-byte UTF-8 at EOF after valid diagnostic line.
    let mut trunc_utf8 = format!("{FACT}hello 猫\n").into_bytes();
    trunc_utf8.push(0xe7);
    fs::write(root.join("trunc_utf8"), &trunc_utf8)?;

    // Adversarial open JSON and open PEM spanning invalid UTF-8 -> MUST stay safe_summary=none!
    let mut open_json_bin =
        format!("{FACT}{{\n  \"{TOK_KEY}\": \"{MARKER}\",\n  \"x\": \"").into_bytes();
    open_json_bin.extend_from_slice(&[0xff, b'"', b'}', b'\n']);
    fs::write(root.join("open_json_bin"), &open_json_bin)?;

    let dashes = "-".repeat(5);
    let mut open_pem_bin = format!("{FACT}{dashes}BEGIN PRIVATE KEY{dashes}\nMIIE\n").into_bytes();
    open_pem_bin.push(0xff);
    fs::write(root.join("open_pem_bin"), &open_pem_bin)?;

    for mode in ["manual", "auto"] {
        for (fixture, expect_salvage) in [
            ("short_bin", true),
            ("overflow_bin", true),
            ("trunc_utf8", true),
            ("open_json_bin", false),
            ("open_pem_bin", false),
        ] {
            let marker_file = root.join(format!("utf8-{mode}-{fixture}"));
            let script = format!("echo x >> '{}'; cat '{fixture}'", marker_file.display());
            let out = cli(&root, &home, &runtime, &state, true)
                .env("BROXY_SESSION_MODE", mode)
                .args(["run", "--shell", "--", &script])
                .output()?;
            assert_eq!(out.status.code(), Some(2), "mode={mode} {fixture}");
            assert!(out.stdout.is_empty(), "invalid UTF-8 stdout must be empty");
            assert_eq!(fs::read_to_string(&marker_file)?, "x\n");
            let stderr = String::from_utf8(out.stderr)?;
            assert!(!stderr.contains(MARKER), "leaked marker: {stderr}");
            assert!(!stderr.contains(SECRET_TOKEN), "leaked secret: {stderr}");
            assert!(!stderr.contains("{{ref:log_"), "leaked log ref: {stderr}");
            assert!(stderr.contains("child=exit_zero(0)"), "{stderr}");
            assert!(stderr.contains("stage=invalid_utf8"), "{stderr}");
            assert!(stderr.contains("reason=invalid_utf8"), "{stderr}");
            let summary = extract_safe_summary(&stderr)?;
            if expect_salvage {
                if fixture == "overflow_bin" {
                    assert!(stderr.contains("safe_summary=triage_fallback"), "{stderr}");
                    assert!(!stderr.contains("safe_prefix_lines="));
                } else {
                    assert!(stderr.contains("safe_summary=triage_prefix"), "mode={mode} {fixture}: {stderr}");
                }
                let doc = summary.ok_or("expected triage salvage")?;
                assert_eq!(doc["frames"][0]["code"], "E0308");
                assert_eq!(doc["truncated"], true);
                assert_eq!(doc["drill_needed"], true);
            } else {
                assert!(stderr.contains("safe_summary=none"), "mode={mode} {fixture}: {stderr}");
                assert!(summary.is_none());
            }
        }
    }

    // 2) Child nonzero + child external signal + --raw mid-stream abort vs completed EOF child.
    let marker_nz = root.join("utf8-nonzero");
    let script_nz = format!("echo x >> '{}'; cat short_bin; exit 7", marker_nz.display());
    let nz = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &script_nz])
        .output()?;
    assert_eq!(nz.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&marker_nz)?, "x\n");
    let nz_err = String::from_utf8(nz.stderr)?;
    assert!(nz_err.contains("child=exit_nonzero(7)"), "{nz_err}");
    assert!(nz_err.contains("safe_summary=triage_prefix"), "{nz_err}");

    let raw_eof_marker = root.join("raw-eof-once");
    let raw_eof_script = format!(
        "echo x >> '{}'; printf 'ok\\n'; printf '{{\"token\":NaN}}' >&2",
        raw_eof_marker.display()
    );
    let raw_eof = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--raw", "--shell", "--", &raw_eof_script])
        .output()?;
    assert_eq!(raw_eof.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&raw_eof_marker)?, "x\n");
    let raw_eof_err = String::from_utf8(raw_eof.stderr)?;
    assert!(raw_eof_err.contains("child=exit_zero(0)"), "EOF child must not be marked aborted: {raw_eof_err}");
    assert!(raw_eof_err.contains("reason=malformed_json"), "{raw_eof_err}");
    assert!(raw_eof_err.contains("safe_summary=none"), "{raw_eof_err}");

    // The stop request and the observed signal are separate facts.
    let huge_stream = format!("{{\"msg\":\"{}\"}}", "a".repeat(2 * 1024 * 1024));
    fs::write(root.join("huge_raw"), &huge_stream)?;
    let raw_abort = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--raw", "--shell", "--", "cat huge_raw; exec sleep 5"])
        .output()?;
    assert_eq!(raw_abort.status.code(), Some(2));
    let raw_abort_err = String::from_utf8(raw_abort.stderr)?;
    assert!(raw_abort_err.contains("child=signal(9)"), "{raw_abort_err}");
    assert!(raw_abort_err.contains("stop_requested=true"), "{raw_abort_err}");
    assert!(raw_abort_err.contains("reason=size_limit"), "{raw_abort_err}");
    assert!(raw_abort_err.contains("next=child_stop_requested"), "{raw_abort_err}");
    Ok(())
}

#[test]
fn delivery_losses_recover_log_ref_preserve_non_agent_and_never_promise_dead_channels() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    let big_log = format!("{FACT}{}", "ordinary build row\n".repeat(2_000));
    fs::write(root.join("big_log"), &big_log)?;

    // 1) Agent mode + Auto daemon + ReaderClosed (stdout dropped early):
    //    - Child runs ONCE, exit code stays 0, stderr surfaces valid log_ref,
    //      and `broxy log triage <log_ref>` recovers E0308 with ZERO re-execution!
    let ep_marker = root.join("epipe-auto-once");
    let ep_script = format!("echo x >> '{}'; cat big_log", ep_marker.display());
    let child = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "auto")
        .args(["run", "--shell", "--", &ep_script])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .spawn()?;
    let ep_out = child.wait_with_output()?;
    assert!(ep_out.status.success(), "ReaderClosed must preserve exit 0");
    assert_eq!(fs::read_to_string(&ep_marker)?, "x\n");
    let ep_err = String::from_utf8(ep_out.stderr)?;
    assert!(ep_err.contains("child=exit_zero(0)"), "{ep_err}");
    assert!(ep_err.contains("protection=ok"), "{ep_err}");
    assert!(ep_err.contains("output=reader_closed"), "{ep_err}");
    let log_ref = extract_log_ref(&ep_err).ok_or_else(|| format!("missing log_ref in {ep_err}"))?;

    let recovered = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "auto")
        .args(["log", "triage", &log_ref])
        .output()?;
    assert!(recovered.status.success(), "{}", String::from_utf8_lossy(&recovered.stderr));
    let triage_doc: Value = serde_json::from_slice(&recovered.stdout)?;
    assert_eq!(triage_doc["frames"][0]["code"], "E0308");
    assert_eq!(fs::read_to_string(&ep_marker)?, "x\n", "recovery must NEVER rerun child!");

    // 2) Agent mode + Offline (manual) + ReaderClosed: NEVER promotes spoofed literal log handle!
    let spoof_marker = root.join("epipe-offline-once");
    let fake_handle = concat!("{{", "ref:log_0123456789abcdef}}");
    fs::write(root.join("spoof_file"), format!("{fake_handle} ok\n"))?;
    let spoof_script = format!("echo x >> '{}'; cat spoof_file", spoof_marker.display());
    let spoof_out = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &spoof_script])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(spoof_out.status.success());
    assert_eq!(fs::read_to_string(&spoof_marker)?, "x\n");
    let spoof_err = String::from_utf8(spoof_out.stderr)?;
    assert!(spoof_err.contains("child=exit_zero(0)"), "{spoof_err}");
    assert!(spoof_err.contains("output=reader_closed"), "{spoof_err}");
    assert!(!spoof_err.contains("log_ref="), "offline mode must never promise log_ref: {spoof_err}");

    // 3) Non-agent mode + ReaderClosed: strict POSIX quiet stderr preserved!
    let quiet_marker = root.join("epipe-nonagent-once");
    let quiet_script = format!("echo x >> '{}'; cat big_log", quiet_marker.display());
    let quiet_out = cli(&root, &home, &runtime, &state, false)
        .env("BROXY_SESSION_MODE", "auto")
        .args(["run", "--shell", "--", &quiet_script])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(quiet_out.status.success());
    assert_eq!(fs::read_to_string(&quiet_marker)?, "x\n");
    assert!(quiet_out.stderr.is_empty(), "non-agent ReaderClosed must keep stderr empty");

    // 4) Linux WriteFault (/dev/full) on stdout with live daemon -> exit 2 + child=exit_zero(0) +
    //    log_ref recovery without rerun, AND physically unavailable dual channels never promise!
    #[cfg(target_os = "linux")]
    {
        let full_marker = root.join("enospc-auto-once");
        let full_script = format!("echo x >> '{}'; cat big_log", full_marker.display());
        let full_out = cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "auto")
            .args(["run", "--shell", "--", &full_script])
            .stdout(File::options().write(true).open("/dev/full")?)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(full_out.status.code(), Some(2));
        assert_eq!(fs::read_to_string(&full_marker)?, "x\n");
        let full_err = String::from_utf8(full_out.stderr)?;
        assert!(full_err.contains("broxy: stdout output failed:"), "{full_err}");
        assert!(full_err.contains("os error 28"), "{full_err}");
        assert!(full_err.contains("child=exit_zero(0)"), "{full_err}");
        assert!(full_err.contains("protection=ok"), "{full_err}");
        assert!(full_err.contains("output=write_fault"), "{full_err}");
        let full_ref = extract_log_ref(&full_err).ok_or_else(|| format!("missing log_ref: {full_err}"))?;
        let full_rec = cli(&root, &home, &runtime, &state, true)
            .env("BROXY_SESSION_MODE", "auto")
            .args(["log", "slice", &full_ref, "1..1"])
            .output()?;
        assert!(full_rec.status.success());
        assert!(String::from_utf8(full_rec.stdout)?.contains("E0308"));
        assert_eq!(fs::read_to_string(&full_marker)?, "x\n");

        // Physically unavailable channels (stdout=/dev/full + stderr=/dev/full, and both preclosed):
        // must finish once, never hang, never panic, never lie.
        for (label, use_full, expected_code) in [
            ("both-preclosed", false, 0),
            ("both-enospc", true, 2),
        ] {
            let dead_marker = root.join(format!("dead-{label}"));
            let dead_script = format!("echo x >> '{}'; cat big_log", dead_marker.display());
            let (out_fd, err_fd) = if use_full {
                (
                    Stdio::from(File::options().write(true).open("/dev/full")?),
                    Stdio::from(File::options().write(true).open("/dev/full")?),
                )
            } else {
                (preclosed_writer()?, preclosed_writer()?)
            };
            let status = cli(&root, &home, &runtime, &state, true)
                .env("BROXY_SESSION_MODE", "manual")
                .args(["run", "--shell", "--", &dead_script])
                .stdout(out_fd)
                .stderr(err_fd)
                .status()?;
            assert_eq!(status.code(), Some(expected_code), "{label}");
            assert_eq!(fs::read_to_string(&dead_marker)?, "x\n", "{label}");
        }
    }

    // Verify efficiency1-reasons telemetry still reports delivery_reader_closed cleanly.
    let eff = cli(&root, &home, &runtime, &state, true)
        .args(["feedback", "efficiency"])
        .output()?;
    assert!(eff.status.success());
    let report: Value = serde_json::from_slice(&eff.stdout)?;
    assert_eq!(report["last_7_days"]["metrics"]["reasons_status"], "complete");
    assert!(
        report["last_7_days"]["reasons"]["child_zero_failure_reasons"]["delivery_reader_closed"]
            .as_u64()
            .unwrap_or(0)
            >= 3
    );
    Ok(())
}

#[test]
fn scan_ipc_refusal_never_leaks_arbitrary_daemon_error_text() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let sock = runtime.join("scan-canary.sock");
    let listener = UnixListener::bind(&sock)?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    const CANARY: &str = "CANARY_SCAN_DAEMON_TEXT_77";
    let srv = thread::spawn(move || -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stop_flag.load(Ordering::Relaxed) && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    if line.contains("\"query\"") {
                        writeln!(
                            stream,
                            r#"{{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6","failure_reason.v1"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}}"#
                        )?;
                    } else {
                        writeln!(
                            stream,
                            r#"{{"status":"error","code":"malformed_json","message":"{CANARY}"}}"#
                        )?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });

    let mut proc = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_ID", "scan_canary")
        .args(["scan", "--socket", sock.to_str().ok_or("sock")?])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    proc.stdin.take().ok_or("stdin")?.write_all(b"hello\n")?;
    let out = proc.wait_with_output()?;
    stop.store(true, Ordering::Relaxed);
    srv.join().map_err(|_| "scan mock panicked")??;

    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr)?;
    assert!(!stderr.contains(CANARY), "scan leaked daemon error: {stderr}");
    assert!(stderr.contains("reason=malformed_json"), "{stderr}");
    assert!(stderr.contains("safe_summary=none"), "{stderr}");
    Ok(())
}

#[test]
fn split_multibyte_utf8_signal_distinction_and_raw_partial_stream_axes() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;

    // 1) Split 3-byte UTF-8 char ('猫' = \xe7\x8c\xab) across the 16384-byte read buffer boundary,
    //    followed by '\n' and invalid 0xff on the next line.
    let mut split_buf = FACT.as_bytes().to_vec();
    let pad_len = 16_383usize.saturating_sub(split_buf.len());
    split_buf.extend(std::iter::repeat_n(b'a', pad_len));
    split_buf.extend_from_slice("猫\n".as_bytes());
    let expected_offset = split_buf.len();
    split_buf.push(0xff);
    fs::write(root.join("split_utf8"), &split_buf)?;
    let split_marker = root.join("split-once");
    let split_script = format!("echo x >> '{}'; cat split_utf8", split_marker.display());
    let split_out = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &split_script])
        .output()?;
    assert_eq!(split_out.status.code(), Some(2));
    assert!(split_out.stdout.is_empty());
    assert_eq!(fs::read_to_string(&split_marker)?, "x\n");
    let split_err = String::from_utf8(split_out.stderr)?;
    assert!(
        split_err.contains(&format!("byte offset {expected_offset}")),
        "wrong offset: {split_err}"
    );
    assert!(split_err.contains("child=exit_zero(0)"), "{split_err}");
    let doc = extract_safe_summary(&split_err)?.ok_or("expected split UTF-8 triage salvage")?;
    assert_eq!(doc["total_lines"], 2);
    assert_eq!(doc["frames"][0]["code"], "E0308");

    // 2) Child external signal (SIGTERM) + invalid UTF-8 -> child=signal(15), never aborted_by_broxy!
    let sig_marker = root.join("sig-once");
    let sig_script = format!(
        "echo x >> '{}'; printf '%s\\377' '{FACT}'; kill -TERM $$",
        sig_marker.display()
    );
    let sig_out = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--shell", "--", &sig_script])
        .output()?;
    assert_eq!(sig_out.status.code(), Some(2));
    assert!(sig_out.stdout.is_empty());
    assert_eq!(fs::read_to_string(&sig_marker)?, "x\n");
    let sig_err = String::from_utf8(sig_out.stderr)?;
    assert!(sig_err.contains("child=signal(15)"), "{sig_err}");
    assert!(!sig_err.contains("aborted_by_broxy"), "{sig_err}");

    // 3) --raw emits safe prefix on stdout, then hits malformed private JSON on stdout:
    //    must report stream=stdout, output=partial_stream, emitted_bytes>0, zero secret leak,
    //    and child=exit_zero(0) when child already finished.
    let raw_partial_marker = root.join("raw-partial-once");
    let raw_partial_file = root.join("raw_partial");
    fs::write(
        &raw_partial_file,
        format!(
            "{}INFO ok\n{{\"{TOK_KEY}\": NaN, \"{SEC_KEY}\": \"{MARKER}\"}}\n",
            "safe row\n".repeat(2_500)
        ),
    )?;
    let raw_partial_script = format!(
        "echo x >> '{}'; cat '{}'",
        raw_partial_marker.display(),
        raw_partial_file.display()
    );
    let raw_partial = cli(&root, &home, &runtime, &state, true)
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--raw", "--shell", "--", &raw_partial_script])
        .output()?;
    assert_eq!(raw_partial.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&raw_partial_marker)?, "x\n");
    let raw_stdout = String::from_utf8(raw_partial.stdout)?;
    let raw_stderr = String::from_utf8(raw_partial.stderr)?;
    assert!(!raw_stdout.contains(MARKER) && !raw_stderr.contains(MARKER));
    assert!(raw_stderr.contains("output=partial_stream"), "{raw_stderr}");
    assert!(raw_stderr.contains("stream=stdout"), "{raw_stderr}");
    assert!(raw_stderr.contains("emitted_bytes="), "{raw_stderr}");
    assert!(raw_stderr.contains("reason=malformed_json"), "{raw_stderr}");
    assert!(raw_stderr.contains("safe_summary=none"), "{raw_stderr}");
    Ok(())
}
