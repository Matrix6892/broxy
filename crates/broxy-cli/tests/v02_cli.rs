//! Exercise the CLI at the process boundary with private state and native arguments.
use std::{
    error::Error,
    ffi::OsString,
    fs,
    os::unix::{ffi::OsStringExt, fs::PermissionsExt},
    path::Path,
    process::{Command, Output},
};

use proptest::prelude::*;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .current_dir(dir);
    cmd
}

fn success(out: Output) -> Result<String> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

const COMMANDS: &[&str] = &[
    "run",
    "log",
    "ast",
    "scan",
    "proxy",
    "session",
    "feedback",
    "ca",
    "install",
    "uninstall",
    "doctor",
    "demo",
    "bench",
    "eq",
    "diff",
    "verify-file",
    "validate",
    "snapshot",
    "rollback",
    "burn",
    "stats",
];

#[test]
fn help_and_usage_errors_do_not_start_work() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    for &verb in COMMANDS {
        for help in ["--help", "-h"] {
            let out = cli(dir)
                .args([verb, help])
                .env("BROXY_POLICY_PATH", "missing")
                .output()?;
            let usage = success(out)?;
            assert!(usage.contains(verb), "{verb} {help}");
            if verb == "validate" {
                for scope in [
                    "syntax",
                    "JSON",
                    "YAML 1.2",
                    "duplicate keys",
                    "TOML",
                    "SQLite",
                    "PostgreSQL",
                    "without executing SQL",
                    "checking live database schemas or constraints",
                ] {
                    assert!(usage.contains(scope), "missing {scope:?} in {usage}");
                }
            }
        }
    }
    for args in [
        &["--version", "extra"][..],
        &["diff", "a", "a", "extra"],
        &["validate", "json", "a", "extra"],
        &["eq", "a", "a", "extra"],
        &["verify-file", "a", "digest", "extra"],
        &["log", "slice", "h", "1..2", "extra"],
        &["snapshot", "a", "extra"],
        &["rollback", "id", "extra"],
        &["ca", "init", "extra"],
        &["run", "--snapshot", "new", "--tx-dir", "tx"],
        &[
            "run",
            "--snapshot",
            "new",
            "--tx-dir",
            "tx",
            "--unknown",
            "--",
            "true",
        ],
        &[
            "run",
            "--snapshot",
            "new",
            "--tx-dir",
            "tx",
            "--shell",
            "--exec",
            "--",
            "true",
        ],
        &["proxy", "--upstream", "bogus"],
        &["proxy", "--listen", "bad-port"],
        &[
            "run",
            "--snapshot",
            "first",
            "--snapshot",
            ".",
            "--tx-dir",
            "tx",
            "--",
            "true",
        ],
        &[
            "run",
            "--shell",
            "--snapshot",
            "first",
            "--tx-dir",
            "tx",
            "--",
            "one",
            "two",
        ],
    ] {
        let out = cli(dir).args(args).output()?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(dir.read_dir()?.next().is_none(), "{args:?} created files");
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn argv_matches_the_native_process(words in prop::collection::vec(prop_oneof![
        prop::sample::select(vec!["", " ", "a b", "\n", "é猫", ";", "|", ">", "--unsafe", "--help", "'", "\""])
            .prop_map(str::to_owned),
        "[a-z]{0,12}",
    ], 0..=12)) {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let recorder = dir.join("recorder");
        let script = "#!/bin/sh\n{ printf '%s\\0' \"$#\"; for word do printf '%s\\0' \"$word\"; done; } > \"$RECORD\"\nexit \"$(($# % 3))\"\n";
        // Create executable in a short-lived child so no thread in this test process holds a write fd (prevents ETXTBSY).
        let mk = Command::new("/bin/sh")
            .args(["-c", "printf '%s' \"$2\" > \"$1\" && chmod 700 \"$1\"", "mk"])
            .arg(&recorder)
            .arg(script)
            .status()?;
        prop_assert!(mk.success());
        let direct = Command::new(&recorder).args(&words).env("RECORD", dir.join("direct")).output()?;
        let wrapped = cli(dir).args(["run", "--"]).arg(&recorder).args(&words)
            .env("RECORD", dir.join("wrapped")).output()?;
        prop_assert_eq!(wrapped.status, direct.status, "{}", String::from_utf8_lossy(&wrapped.stderr));
        prop_assert_eq!(fs::read(dir.join("wrapped"))?, fs::read(dir.join("direct"))?);
    }
}

#[test]
fn native_paths_and_rejected_non_utf8_command() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let name = OsString::from_vec(vec![b'f', 0xff]);
    fs::write(dir.join(&name), b"{}")?;
    assert!(success(cli(dir).args(["validate", "json"]).arg(&name).output()?)?.contains("VALID"));
    for head in [
        &["run", "--snapshot", "absent", "--tx-dir", "tx", "--"][..],
        &["ast", "check", "--"],
    ] {
        let out = cli(dir).args(head).arg("echo").arg(&name).output()?;
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8(out.stderr)?.contains("UTF-8"));
        assert!(!dir.join("tx").exists());
    }
    Ok(())
}

#[test]
fn ordered_capture_outcomes_and_byte_cost() -> Result {
    use broxy_proxy::{IpcServer, SessionDaemon};
    let tmp = tempfile::tempdir_in("/tmp")?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    for socket in ["absent", "live"] {
        let run = |words: &[&str]| {
            cli(dir)
                .args(["run", "--socket", socket, "--"])
                .args(words)
                .output()
        };
        assert_eq!(success(run(&["printf A; printf B >&2; printf C"])?)?, "ABC");
        assert_eq!(success(run(&["echo", "--unsafe"])?)?, "--unsafe\n");
        let numbers = run(&["seq", "1", "21"])?;
        assert_eq!(
            numbers.stdout,
            Command::new("seq").args(["1", "21"]).output()?.stdout
        );
        assert_eq!(numbers.stdout.len(), 54);
        for (script, status, reason) in [
            ("kill -TERM $$", 143, "signal 15"),
            ("exit 7", 7, "exit code 7"),
            (
                "i=0; while [ $i -lt 200 ]; do echo diagnostic; i=$((i+1)); done; exit 7",
                7,
                "exit code 7",
            ),
        ] {
            let out = run(&[script])?;
            assert_eq!(out.status.code(), Some(status));
            assert!(String::from_utf8(out.stdout)?.contains(reason));
        }
        let clipped = success(run(&["yes row | head -n 150000"])?)?;
        assert!(clipped.contains("capture truncated") && clipped.len() < 4096);
        let binary = run(&["printf 'ok\\377'; exit 9"])?;
        assert_eq!(binary.status.code(), Some(2));
        assert!(binary.stdout.is_empty());
        let error = String::from_utf8(binary.stderr)?;
        assert!(
            error.contains("non-UTF-8") && error.contains("offset 2") && error.contains("status 9")
        );
    }
    fs::write(dir.join("noexec"), "#!/bin/sh\n")?;
    for (program, code) in [("./noexec", 126), ("./missing", 127)] {
        assert_eq!(
            cli(dir)
                .args(["run", "--exec", "--", program])
                .status()?
                .code(),
            Some(code)
        );
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn file_coordinates_and_private_transactions() -> Result {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("checkout");
    let state = tmp.path().join("state");
    fs::create_dir(&dir)?;
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dir)
            .status()?
            .success()
    );
    let invoke = |args: &[&str]| cli(&dir)
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("XDG_STATE_HOME", &state).args(args).output();
    let snapshot = invoke(&["run", "--snapshot", "file", "--", "true"])?;
    assert!(
        snapshot.status.success(),
        "{}",
        String::from_utf8_lossy(&snapshot.stderr)
    );
    assert!(String::from_utf8(snapshot.stderr)?.contains(&format!("tx_dir={}", state.display())));
    assert!(!dir.join(".broxy").exists());
    assert!(
        Command::new("git")
            .args(["status", "--porcelain"])
            .current_dir(&dir)
            .output()?
            .stdout
            .is_empty()
    );
    fs::write(dir.join("file"), "created")?;
    assert!(success(invoke(&["rollback"])?)?.contains("node=absent"));
    assert!(!dir.join("file").exists());
    assert_eq!(invoke(&["rollback", "--legacy"])?.status.code(), Some(2));
    assert!(!dir.join(".broxy").exists());
    success(invoke(&["snapshot", "file", "--tx-dir", ".broxy/tx"])?)?;
    fs::write(dir.join("file"), "new")?;
    assert!(success(invoke(&["rollback", "--legacy"])?)?.contains(".broxy/tx"));
    assert!(!dir.join("file").exists());
    symlink("missing target", dir.join("link"))?;
    success(invoke(&["snapshot", "link", "--tx-dir", "tx"])?)?;
    fs::remove_file(dir.join("link"))?;
    let link = success(invoke(&["rollback", "--tx-dir", "tx"])?)?;
    assert!(
        link.contains("node=symlink")
            && link.contains("missing target")
            && !link.contains("mode=0")
    );
    assert_eq!(
        fs::read_link(dir.join("link"))?,
        Path::new("missing target")
    );
    for (name, bytes) in [("a", [0xff, 0x00]), ("b", [0xff, 0x01])] {
        fs::write(dir.join(name), bytes)?;
    }
    assert!(success(invoke(&["diff", "a", "a"])?)?.contains("IDENTICAL"));
    let diff = invoke(&["diff", "a", "b"])?;
    assert_eq!(diff.status.code(), Some(1));
    assert!(String::from_utf8(diff.stdout)?.contains("byte_index=1 bit_in_byte=7 global_bit=15"));
    let eq = invoke(&["eq", "ab", "abc"])?;
    assert_eq!(eq.status.code(), Some(1));
    assert!(String::from_utf8(eq.stdout)?.contains("LengthOnly common_prefix_bytes=2"));
    fs::write(dir.join("a"), "a\nb\n")?;
    fs::write(dir.join("b"), "a\nnew\nb\n")?;
    assert!(String::from_utf8(invoke(&["diff", "a", "b"])?.stdout)?.contains("@@ -1,0 +2,1 @@"));
    Ok(())
}

#[test]
fn scoped_handles_burn_and_child_environment() -> Result {
    use broxy_proxy::{IpcServer, SessionDaemon};
    use broxy_vault::{RefKind, SessionId, SessionScope};
    let tmp = tempfile::tempdir_in("/tmp")?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("broxy.sock"), daemon.client())?;
    let namespace = |id| SessionScope::Scoped(SessionId::parse(id).expect("valid test namespace"));
    let handle = |id, bytes: &[u8]| {
        daemon
            .client()
            .with_scope(namespace(id))
            .vault_put(RefKind::Env, bytes)
    };
    let a = handle("alpha", b"literal ; | >\nvalue")?;
    let b = handle("beta", b"survives")?;
    let blocked = handle("alpha", b"broxy.toml")?;
    let invoke = |id: &str, args: &[&str]| cli(dir).env("BROXY_SESSION_ID", id).args(args).output();
    let literal = success(invoke("alpha", &["run", "--", "printf", "%s", a.as_str()])?)?;
    assert_eq!(literal, "literal ; | >\nvalue");
    fs::write(dir.join("broxy.toml"), "")?;
    assert_eq!(
        success(invoke(
            "alpha",
            &["ast", "check", "--", "rm", blocked.as_str()]
        )?)?,
        "ALLOW\n"
    );
    let guarded = invoke(
        "alpha",
        &[
            "run",
            "--snapshot",
            "a",
            "--tx-dir",
            "tx",
            "--",
            "rm",
            blocked.as_str(),
        ],
    )?;
    assert_eq!(guarded.status.code(), Some(2));
    assert!(dir.join("broxy.toml").is_file() && !dir.join("tx").exists());
    assert!(success(invoke("alpha", &["burn"])?)?.contains("BURNED"));
    assert_eq!(
        invoke("alpha", &["eq", a.as_str(), "anything"])?
            .status
            .code(),
        Some(2)
    );
    assert!(success(invoke("beta", &["eq", b.as_str(), "survives"])?)?.contains("EQUAL"));
    fs::write(dir.join("session"), "beta\n")?;
    fs::set_permissions(dir.join("session"), fs::Permissions::from_mode(0o600))?;
    for (key, value) in [
        ("BROXY_SESSION_ID", "beta"),
        ("BROXY_SESSION_FILE", "session"),
    ] {
        let child = success(
            cli(dir)
                .env(key, value)
                .env("BROXY_DEBUG_TOKEN", "fixture")
                .args(["run", "--exec", "--", "env"])
                .output()?,
        )?;
        assert!(!child.contains("BROXY_SESSION") && !child.contains("BROXY_DEBUG"));
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn stale_daemon_is_reported_and_scoped_execution_stops_before_snapshot() -> Result {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixListener,
        thread,
        time::{Duration, Instant},
    };
    let tmp = tempfile::tempdir_in("/tmp")?;
    let dir = tmp.path();
    let listener = UnixListener::bind(dir.join("broxy.sock"))?;
    listener.set_nonblocking(true)?;
    let server = thread::spawn(move || -> std::io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut replies = 0;
        while replies < 3 && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line)?;
                    let response = if line.contains("stats") {
                        r#"{"status":"stats","live_entries":0,"tainted_entries":0,"mlocked_entries":0,"burned_total":0,"logs_stored":0}"#
                    } else {
                        r#"{"status":"error","message":"unknown operation"}"#
                    };
                    writeln!(stream, "{response}")?;
                    replies += 1;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });
    let report = success(cli(dir).arg("doctor").output()?)?;
    assert!(
        report.contains(concat!("CLI ", env!("CARGO_PKG_VERSION"), " proto=2"))
            && report.contains("stale/incompatible daemon")
            && report.contains("stats=true")
    );
    let out = cli(dir)
        .env("BROXY_SESSION_ID", "fixture")
        .args([
            "run",
            "--snapshot",
            "marker",
            "--tx-dir",
            "tx",
            "--",
            "touch",
            "marker",
        ])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stderr)?.contains("daemon does not advertise support"));
    assert!(!dir.join("tx").exists() && !dir.join("marker").exists());
    server.join().map_err(|_| "fake daemon panicked")??;
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn extra_operands_fail_before_file_io(
        base in prop::sample::select(vec![vec!["--version"], vec!["diff","a","a"],
            vec!["validate","json","a"], vec!["eq","x","x"], vec!["ca","init"], vec!["snapshot","a"],
            vec!["rollback", "id"], vec!["verify-file","a","hash"], vec!["log","grep","ref","pattern"]]),
        excess in prop::collection::vec("[a-z]{1,5}", 1..5),
    ) {
        let tmp = tempfile::tempdir()?;
        let out = cli(tmp.path()).args(&base).args(&excess).output()?;
        prop_assert_eq!(out.status.code(), Some(2));
        prop_assert!(String::from_utf8(out.stderr)?.contains("usage:"));
        prop_assert!(tmp.path().read_dir()?.next().is_none());
    }
}

#[test]
fn version_advertises_compiled_capabilities() -> Result {
    let tmp = tempfile::tempdir()?;
    let suffix = if cfg!(any(feature = "exp-persona", feature = "exp-voice")) {
        ",experimental"
    } else {
        ""
    };
    let out = success(cli(tmp.path()).arg("--version").output()?)?;
    assert_eq!(
        out,
        format!(
            "broxy {} (proto=2, caps=mitm,tool_guard,sessions,cmd_ingest{suffix})\n",
            env!("CARGO_PKG_VERSION")
        )
    );
    Ok(())
}

#[test]
fn handoff_keeps_only_diagnostic_facts_without_a_session() -> Result {
    let tmp = tempfile::tempdir()?;
    let read = |raw: &str, flags: &[&str]| -> Result<Output> {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = cli(tmp.path()).env("BROXY_AGENT", "1")
            .arg("scan").args(flags).stdin(Stdio::piped())
            .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let _ = child.stdin.take().ok_or("stdin")?.write_all(raw.as_bytes());
        Ok(child.wait_with_output()?)
    };
    let first = "a".repeat(64);
    let second = "b".repeat(64);
    let payload = serde_json::json!([
        {"hostname":"Build-A","ip":"203.0.113.9","port":443,"status":"offline","sha256":first,
         "username":"private","file":"/home/private/file","api_key":"private","private":"private"},
        {"host":"build-a","ip":"2001:db8::10","sha256":second,"status":"private","error":"ETIMEDOUT"},
        {"label":"Desk","status":"reachable","ip":"203.0.113.9","sha256":first,"http":502}
    ]);
    let rendered = success(read(&payload.to_string(), &["--handoff"])?)?;
    assert_eq!(serde_json::from_str::<serde_json::Value>(&rendered)?, serde_json::json!([
        {"node":"host-1","address":"v4-1","port":443,"status":"offline","digest":"sha256-1"},
        {"node":"host-1","address":"v6-2","digest":"sha256-2","error":"ETIMEDOUT"},
        {"node":"host-2","address":"v4-1","status":"reachable","digest":"sha256-1","http":502}
    ]));
    for raw in [r#"{"secret":"private"}"#, r#"{"host":"private","port":70000}"#,
                r#"{"host":"private","host":"b"}"#, r#"[{"host":"ok"},{"status":"private"}]"#] {
        let failed = read(raw, &["--handoff"])?;
        assert!(!failed.status.success() && failed.stdout.is_empty());
        assert!(!String::from_utf8(failed.stderr)?.contains("private"));
    }
    for flags in [&["--handoff","--rehydrate"][..], &["--handoff","--socket","no"], &["--rehydrate"]] {
        assert!(!read("", flags)?.status.success());
    }
    assert!(tmp.path().read_dir()?.next().is_none());
    Ok(())
}

#[test]
fn agent_diff_keeps_coordinates_without_echoing_credentials() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    fs::write(dir.join("a"), "host=alpha-8:443\nX-API-Key: k23\n")?;
    fs::write(dir.join("b"), "host=beta-9:8080\nX-API-Key: k55\n")?;
    let run = |agent:&str| cli(dir).env("BROXY_AGENT",agent).args(["diff","a","b"]).output();
    let output=run("1")?;
    assert_eq!(output.status.code(), Some(1));
    let text=String::from_utf8(output.stdout)?;
    for word in ["alpha-8","beta-9","k23","k55"] { assert!(!text.contains(word)); }
    for part in ["@@",":443",":8080","{{ref:sec_"] { assert!(text.contains(part)); }
    assert!(String::from_utf8(run("0")?.stdout)?.contains("alpha-8"));
    fs::write(dir.join("broken.toml"), "username = 'private' ???")?;
    let invalid=cli(dir).env("BROXY_AGENT","1").args(["validate","toml","broken.toml"]).output()?;
    let text=String::from_utf8(invalid.stdout)?;
    assert_eq!(invalid.status.code(),Some(1));
    assert!(text.contains("line=1") && !text.contains("private"));
    Ok(())
}
