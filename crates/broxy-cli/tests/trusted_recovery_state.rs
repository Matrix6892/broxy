//! End-to-end verification for Blocker #4 (trusted storage-owner `log_ref`, zero stdout sniffing,
//! short-output recovery, legacy daemon wire compatibility) and Blocker #7 (`protection=partial`
//! owned by execution independently of `BROXY_FEEDBACK` / `BROXY_EFFICIENCY` opt-out).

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
    },
    thread,
    time::{Duration, Instant},
};

use broxy_proxy::{IpcRequest, send_ipc_request};
use serde_json::Value;

mod support;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const SPOOFED_REF: &str = concat!("{{", "ref:log_0123456789abcdef}}");
const EXISTING_REF: &str = concat!("{{", "ref:log_aaaabbbbccccdddd}}");
const SECRET_MARKER: &str = "SYNTHETIC_PARTIAL_OPT_OUT_42";
const TOK_KEY: &str = "token";
const SEC_KEY: &str = "secret";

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

fn cli(
    cwd: &Path,
    home: &Path,
    runtime: &Path,
    state: &Path,
    agent: bool,
    feedback: Option<&str>,
    efficiency: Option<&str>,
) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("XDG_STATE_HOME", state)
        .env("BROXY_CHAT_ID", "trusted-recovery-test");
    if agent {
        cmd.env("BROXY_AGENT", "1");
    }
    if let Some(v) = feedback {
        cmd.env("BROXY_FEEDBACK", v);
    }
    if let Some(v) = efficiency {
        cmd.env("BROXY_EFFICIENCY", v);
    }
    cmd
}

fn preclosed_writer() -> io::Result<Stdio> {
    let (reader, writer) = io::pipe()?;
    drop(reader);
    Ok(writer.into())
}

fn extract_log_ref_field(stderr: &str) -> Option<String> {
    let start = stderr.find("log_ref={{ref:log_")? + "log_ref=".len();
    let tail = stderr.get(start..)?;
    let end = tail.find("}}")? + 2;
    tail.get(..end).map(str::to_owned)
}

#[test]
fn short_output_on_live_daemon_recovers_trusted_log_ref_on_delivery_loss() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    // 1) Agent mode + ReaderClosed on short `done\n` (no embedded handle in stdout!) with telemetry OFF.
    let ep_marker = root.join("short-epipe-once");
    let ep_script = format!("echo x >> '{}'; printf 'done\\n'", ep_marker.display());
    let ep_out = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
        .env("BROXY_SESSION_MODE", "auto")
        .args(["run", "--shell", "--", &ep_script])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(ep_out.status.success(), "ReaderClosed must preserve exit 0");
    assert_eq!(fs::read_to_string(&ep_marker)?, "x\n");
    let ep_err = String::from_utf8(ep_out.stderr)?;
    assert!(ep_err.contains("child=exit_zero(0)"), "{ep_err}");
    assert!(ep_err.contains("protection=ok"), "{ep_err}");
    assert!(ep_err.contains("output=reader_closed"), "{ep_err}");
    let ep_ref = extract_log_ref_field(&ep_err)
        .ok_or_else(|| format!("short done\\n must expose stored log_ref: {ep_err}"))?;

    let sliced = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
        .env("BROXY_SESSION_MODE", "auto")
        .args(["log", "slice", &ep_ref, "1..1"])
        .output()?;
    assert!(sliced.status.success(), "{}", String::from_utf8_lossy(&sliced.stderr));
    assert_eq!(String::from_utf8(sliced.stdout)?, "1: done\n");
    assert_eq!(fs::read_to_string(&ep_marker)?, "x\n", "recovery must not rerun child");

    // 2) Linux /dev/full WriteFault on short `done\n` in BOTH agent and non-agent modes.
    #[cfg(target_os = "linux")]
    for agent in [true, false] {
        let marker = root.join(format!("short-full-{agent}"));
        let script = format!("echo x >> '{}'; printf 'done\\n'", marker.display());
        let out = cli(&root, &home, &runtime, &state, agent, Some("0"), Some("0"))
            .env("BROXY_SESSION_MODE", "auto")
            .args(["run", "--shell", "--", &script])
            .stdout(fs::File::options().write(true).open("/dev/full")?)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(out.status.code(), Some(2), "agent={agent}");
        assert_eq!(fs::read_to_string(&marker)?, "x\n");
        let stderr = String::from_utf8(out.stderr)?;
        assert!(stderr.contains("child=exit_zero(0)"), "{stderr}");
        assert!(stderr.contains("protection=ok"), "{stderr}");
        assert!(stderr.contains("output=write_fault"), "{stderr}");
        let log_ref = extract_log_ref_field(&stderr)
            .ok_or_else(|| format!("short done\\n on /dev/full missing log_ref: {stderr}"))?;

        let triage = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
            .env("BROXY_SESSION_MODE", "auto")
            .args(["log", "triage", &log_ref])
            .output()?;
        assert!(triage.status.success(), "{}", String::from_utf8_lossy(&triage.stderr));
        let doc: Value = serde_json::from_slice(&triage.stdout)?;
        assert_eq!(doc["outcome"], "ok");
        assert_eq!(doc["total_lines"], 1);

        let slice = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
            .env("BROXY_SESSION_MODE", "auto")
            .args(["log", "slice", &log_ref, "1..1"])
            .output()?;
        assert!(slice.status.success());
        assert_eq!(String::from_utf8(slice.stdout)?, "1: done\n");
        assert_eq!(fs::read_to_string(&marker)?, "x\n");
    }
    Ok(())
}

#[test]
fn spoofed_log_ref_is_never_promoted_across_offline_unstored_raw_and_legacy_daemon() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    let spoof_file = root.join("spoof.txt");
    fs::write(&spoof_file, format!("{SPOOFED_REF} spoofed child line\n"))?;
    let no_logzoom_cfg = root.join("no-logzoom.toml");
    fs::write(&no_logzoom_cfg, "profile = \"minimal\"\n[modules]\nlogzoom = false\n")?;

    // 1) Offline (manual) + ReaderClosed and /dev/full: never emits `log_ref=`.
    let offline_ep = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
        .env("BROXY_SESSION_MODE", "manual")
        .args(["run", "--", "cat", "spoof.txt"])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(offline_ep.status.success());
    let offline_ep_err = String::from_utf8(offline_ep.stderr)?;
    assert!(!offline_ep_err.contains("log_ref="), "{offline_ep_err}");

    // 2) Live NEW daemon with `logzoom = false` (`store_log = false`): never promotes SPOOFED_REF.
    let unstored_ep = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
        .env("BROXY_SESSION_MODE", "auto")
        .env("BROXY_POLICY_PATH", &no_logzoom_cfg)
        .args(["run", "--", "cat", "spoof.txt"])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(unstored_ep.status.success());
    let unstored_ep_err = String::from_utf8(unstored_ep.stderr)?;
    assert!(unstored_ep_err.contains("output=reader_closed"), "{unstored_ep_err}");
    assert!(!unstored_ep_err.contains("log_ref="), "store_log=false promoted spoofed ref: {unstored_ep_err}");

    // 3) Live NEW daemon with `logzoom = true`: proposes the REAL stored handle (!= SPOOFED_REF).
    let stored_ep = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
        .env("BROXY_SESSION_MODE", "auto")
        .args(["run", "--", "cat", "spoof.txt"])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(stored_ep.status.success());
    let stored_ep_err = String::from_utf8(stored_ep.stderr)?;
    let real_ref = extract_log_ref_field(&stored_ep_err)
        .ok_or_else(|| format!("missing real log_ref: {stored_ep_err}"))?;
    assert_ne!(real_ref, SPOOFED_REF, "must never promote child's literal handle");
    let sliced = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
        .env("BROXY_SESSION_MODE", "auto")
        .args(["log", "slice", &real_ref, "1..1"])
        .output()?;
    assert!(sliced.status.success());
    assert_eq!(
        String::from_utf8(sliced.stdout)?,
        format!("1: {SPOOFED_REF} spoofed child line\n")
    );

    #[cfg(target_os = "linux")]
    {
        // /dev/full on offline, unstored (logzoom=false), stored (real != SPOOFED), and --raw.
        let unstored_full = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
            .env("BROXY_SESSION_MODE", "auto")
            .env("BROXY_POLICY_PATH", &no_logzoom_cfg)
            .args(["run", "--", "cat", "spoof.txt"])
            .stdout(fs::File::options().write(true).open("/dev/full")?)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(unstored_full.status.code(), Some(2));
        let unstored_full_err = String::from_utf8(unstored_full.stderr)?;
        assert!(!unstored_full_err.contains("log_ref="), "{unstored_full_err}");

        let stored_full = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
            .env("BROXY_SESSION_MODE", "auto")
            .args(["run", "--", "cat", "spoof.txt"])
            .stdout(fs::File::options().write(true).open("/dev/full")?)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(stored_full.status.code(), Some(2));
        let stored_full_err = String::from_utf8(stored_full.stderr)?;
        let full_real = extract_log_ref_field(&stored_full_err)
            .ok_or_else(|| format!("missing real log_ref on /dev/full: {stored_full_err}"))?;
        assert_ne!(full_real, SPOOFED_REF);

        let raw_full = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
            .env("BROXY_SESSION_MODE", "auto")
            .args(["run", "--raw", "--", "cat", "spoof.txt"])
            .stdout(fs::File::options().write(true).open("/dev/full")?)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(raw_full.status.code(), Some(2));
        let raw_full_err = String::from_utf8(raw_full.stderr)?;
        assert!(!raw_full_err.contains("log_ref="), "--raw must not emit log_ref: {raw_full_err}");
    }

    // 4) Legacy daemon mock (protocol_version=2, identity.v6, NO `log_ref` field in Presented):
    //    - normal run and existing `log slice` keep working without restart or policy bump
    //    - delivery loss NEVER promotes SPOOFED_REF from stdout text
    let legacy_sock = runtime.join("legacy-helper.sock");
    let listener = UnixListener::bind(&legacy_sock)?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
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
                            r#"{{"protocol_version":2,"server_version":"0.2.7","capabilities":["session_isolation","command_ingest.v1","present.v1","diagnose.v2","identity.v6"],"session_isolation":true,"mitm_supported":true,"tool_guard_supported":true,"command_ingest_supported":true}}"#
                        )?;
                    } else if line.contains("\"log_slice\"") {
                        writeln!(stream, r#"{{"status":"text","text":"1: existing-legacy-line\n"}}"#)?;
                    } else {
                        writeln!(
                            stream,
                            r#"{{"status":"presented","text":"{SPOOFED_REF} legacy text\n","notice":null}}"#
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

    let sock_arg = legacy_sock.to_str().ok_or("legacy sock")?;
    let normal = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
        .env("BROXY_SESSION_ID", "legacy_compat_session")
        .args(["run", "--socket", sock_arg, "--", "cat", "spoof.txt"])
        .output()?;
    assert!(normal.status.success(), "{}", String::from_utf8_lossy(&normal.stderr));
    assert_eq!(
        String::from_utf8(normal.stdout)?,
        format!("{SPOOFED_REF} legacy text\n")
    );

    let existing_slice = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
        .env("BROXY_SESSION_ID", "legacy_compat_session")
        .args(["log", "slice", "--socket", sock_arg, EXISTING_REF, "1..1"])
        .output()?;
    assert!(
        existing_slice.status.success(),
        "{}",
        String::from_utf8_lossy(&existing_slice.stderr)
    );
    assert_eq!(String::from_utf8(existing_slice.stdout)?, "1: existing-legacy-line\n");

    let legacy_ep = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
        .env("BROXY_SESSION_ID", "legacy_compat_session")
        .args(["run", "--socket", sock_arg, "--", "cat", "spoof.txt"])
        .stdout(preclosed_writer()?)
        .stderr(Stdio::piped())
        .output()?;
    assert!(legacy_ep.status.success());
    let legacy_ep_err = String::from_utf8(legacy_ep.stderr)?;
    assert!(legacy_ep_err.contains("output=reader_closed"), "{legacy_ep_err}");
    assert!(
        !legacy_ep_err.contains("log_ref="),
        "legacy daemon without trusted log_ref must not promote stdout handle: {legacy_ep_err}"
    );

    #[cfg(target_os = "linux")]
    {
        let legacy_full = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
            .env("BROXY_SESSION_ID", "legacy_compat_session")
            .args(["run", "--socket", sock_arg, "--", "cat", "spoof.txt"])
            .stdout(fs::File::options().write(true).open("/dev/full")?)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(legacy_full.status.code(), Some(2));
        let legacy_full_err = String::from_utf8(legacy_full.stderr)?;
        assert!(legacy_full_err.contains("output=write_fault"), "{legacy_full_err}");
        assert!(
            !legacy_full_err.contains("log_ref="),
            "legacy daemon on /dev/full must not promote stdout handle: {legacy_full_err}"
        );
    }

    stop.store(true, Ordering::Relaxed);
    srv.join().map_err(|_| "legacy mock panicked")??;
    Ok(())
}

#[test]
fn partial_protection_is_independent_of_telemetry_opt_out() -> Result {
    let tmp = support::runtime()?;
    let (root, home, runtime, state) = setup_dirs(tmp.path())?;
    let _guard = AutoDaemonGuard(&runtime);

    let partial_payload = format!(
        "ok\nexample {{\"{TOK_KEY}\": NaN, \"{SEC_KEY}\": \"{SECRET_MARKER}\"}}\n"
    );
    fs::write(root.join("partial.txt"), &partial_payload)?;

    let overflow_partial = format!(
        "ok\n{}example {{\"{TOK_KEY}\": NaN, \"{SEC_KEY}\": \"{SECRET_MARKER}\"}}\n",
        "ordinary line\n".repeat(41_000)
    );
    fs::write(root.join("overflow_partial.txt"), &overflow_partial)?;

    let no_logzoom_cfg = root.join("no-logzoom.toml");
    fs::write(&no_logzoom_cfg, "profile = \"minimal\"\n[modules]\nlogzoom = false\n")?;

    // 1) ReaderClosed in agent mode with BROXY_FEEDBACK=0 / BROXY_EFFICIENCY=0 (offline + auto).
    for mode in ["manual", "auto"] {
        let marker = root.join(format!("partial-ep-{mode}"));
        let script = format!("echo x >> '{}'; cat partial.txt", marker.display());
        let out = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
            .env("BROXY_SESSION_MODE", mode)
            .args(["run", "--shell", "--", &script])
            .stdout(preclosed_writer()?)
            .stderr(Stdio::piped())
            .output()?;
        assert!(out.status.success(), "mode={mode}");
        assert_eq!(fs::read_to_string(&marker)?, "x\n");
        let stderr = String::from_utf8(out.stderr)?;
        assert!(!stderr.contains(SECRET_MARKER), "leaked secret: {stderr}");
        assert!(stderr.contains("child=exit_zero(0)"), "mode={mode}: {stderr}");
        assert!(
            stderr.contains("protection=partial"),
            "mode={mode} must report protection=partial under BROXY_FEEDBACK=0: {stderr}"
        );
        assert!(stderr.contains("output=reader_closed"), "mode={mode}: {stderr}");
        if mode == "auto" {
            let log_ref = extract_log_ref_field(&stderr)
                .ok_or_else(|| format!("auto partial missing log_ref: {stderr}"))?;
            let triage = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
                .env("BROXY_SESSION_MODE", "auto")
                .args(["log", "triage", &log_ref])
                .output()?;
            assert!(triage.status.success());
            let doc: Value = serde_json::from_slice(&triage.stdout)?;
            assert_eq!(doc["partial"], true);
            assert_eq!(doc["omitted_lines"], 1);
        } else {
            assert!(!stderr.contains("log_ref="), "{stderr}");
        }
    }

    // 2) Linux /dev/full matrix across EVERY telemetry opt-in/opt-out combination,
    //    both agent and non-agent, offline, auto (store_log=true/false), and >512 KiB overflow.
    #[cfg(target_os = "linux")]
    {
        for (fb, eff) in [
            (Some("0"), Some("0")),
            (Some("1"), Some("0")),
            (Some("0"), Some("1")),
            (Some("1"), Some("1")),
            (None, None),
        ] {
            for mode in ["manual", "auto"] {
                for agent in [true, false] {
                    let out = cli(&root, &home, &runtime, &state, agent, fb, eff)
                        .env("BROXY_SESSION_MODE", mode)
                        .args(["run", "--", "cat", "partial.txt"])
                        .stdout(fs::File::options().write(true).open("/dev/full")?)
                        .stderr(Stdio::piped())
                        .output()?;
                    assert_eq!(
                        out.status.code(),
                        Some(2),
                        "fb={fb:?} eff={eff:?} mode={mode} agent={agent}"
                    );
                    let stderr = String::from_utf8(out.stderr)?;
                    assert!(!stderr.contains(SECRET_MARKER), "leaked secret: {stderr}");
                    assert!(stderr.contains("child=exit_zero(0)"), "{stderr}");
                    assert!(
                        stderr.contains("protection=partial"),
                        "fb={fb:?} eff={eff:?} mode={mode} agent={agent} reported wrong protection: {stderr}"
                    );
                    assert!(stderr.contains("output=write_fault"), "{stderr}");
                    if mode == "auto" {
                        assert!(extract_log_ref_field(&stderr).is_some(), "{stderr}");
                    } else {
                        assert!(!stderr.contains("log_ref="), "{stderr}");
                    }
                }
            }
        }

        // Unstored daemon (`logzoom = false`) + BROXY_FEEDBACK=0 + /dev/full -> protection=partial, no log_ref.
        let unstored = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
            .env("BROXY_SESSION_MODE", "auto")
            .env("BROXY_POLICY_PATH", &no_logzoom_cfg)
            .args(["run", "--", "cat", "partial.txt"])
            .stdout(fs::File::options().write(true).open("/dev/full")?)
            .stderr(Stdio::piped())
            .output()?;
        assert_eq!(unstored.status.code(), Some(2));
        let unstored_err = String::from_utf8(unstored.stderr)?;
        assert!(!unstored_err.contains(SECRET_MARKER));
        assert!(unstored_err.contains("protection=partial"), "{unstored_err}");
        assert!(!unstored_err.contains("log_ref="), "{unstored_err}");

        // Overflow (>512 KiB) local + daemon with BROXY_FEEDBACK=0 + /dev/full -> protection=partial.
        for mode in ["manual", "auto"] {
            let marker = root.join(format!("overflow-partial-{mode}"));
            let script = format!("echo x >> '{}'; cat overflow_partial.txt", marker.display());
            let out = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
                .env("BROXY_SESSION_MODE", mode)
                .args(["run", "--shell", "--", &script])
                .stdout(fs::File::options().write(true).open("/dev/full")?)
                .stderr(Stdio::piped())
                .output()?;
            assert_eq!(out.status.code(), Some(2), "overflow mode={mode}");
            assert_eq!(fs::read_to_string(&marker)?, "x\n");
            let stderr = String::from_utf8(out.stderr)?;
            assert!(!stderr.contains(SECRET_MARKER), "{stderr}");
            assert!(stderr.contains("protection=partial"), "overflow mode={mode}: {stderr}");
            assert!(stderr.contains("output=write_fault"), "{stderr}");
            if mode == "auto" {
                let log_ref = extract_log_ref_field(&stderr)
                    .ok_or_else(|| format!("overflow auto missing log_ref: {stderr}"))?;
                let triage = cli(&root, &home, &runtime, &state, true, Some("0"), Some("0"))
                    .env("BROXY_SESSION_MODE", "auto")
                    .args(["log", "triage", &log_ref])
                    .output()?;
                assert!(triage.status.success());
                let doc: Value = serde_json::from_slice(&triage.stdout)?;
                assert_eq!(doc["partial"], true);
                assert_eq!(doc["omitted_lines"], 1);
            } else {
                assert!(!stderr.contains("log_ref="), "{stderr}");
            }
        }
    }
    Ok(())
}
