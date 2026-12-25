//! Synthetic, isolated IPC. No external services or inherited session.
use broxy_proxy::{
    IpcRequest, IpcResponse, IpcServer, SessionDaemon, SessionId, send_scoped_ipc_request,
};
use std::{
    path::Path,
    process::{Command, Output},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
fn old_daemon_only_receives_requests_it_can_decode() -> Result {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixListener,
        time::Duration,
    };
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("s");
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    let old = serde_json::json!({
        "protocol_version": 2, "server_version": env!("CARGO_PKG_VERSION"),
        "capabilities": ["session_isolation", "command_ingest.v1", "present.v1",
                         "diagnose.v2", "identity.v6"],
        "session_isolation": true, "mitm_supported": true,
        "tool_guard_supported": true, "command_ingest_supported": true
    });
    let server = std::thread::spawn(move || -> std::io::Result<Vec<String>> {
        let mut messages = Vec::new();
        let ok = serde_json::json!({"status":"text","text":"1: hit\n"});
        let unexpected = serde_json::json!({"status":"error","message":"unsupported"});
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            let mut conn = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(e) => return Err(e),
            };
            conn.set_read_timeout(Some(Duration::from_secs(2)))?;
            let mut line = String::new();
            BufReader::new(&conn).read_line(&mut line)?;
            if line.trim() == "done" {
                break;
            }
            let frame: serde_json::Value = serde_json::from_str(&line)?;
            let (name, reply) = if frame == serde_json::json!({"query":"capabilities"}) {
                ("query", &old)
            } else if frame["op"] == "log_slice" || frame["request"]["op"] == "log_slice" {
                ("slice", &ok)
            } else {
                ("unexpected", &unexpected)
            };
            messages.push(name.to_owned());
            writeln!(conn, "{reply}")?;
        }
        Ok(messages)
    });
    let run = |scoped, arguments: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_broxy"));
        command.env_clear().current_dir(dir.path()).env("HOME", dir.path());
        if scoped {
            command.env("BROXY_SESSION_ID", "nav_old");
        }
        command.args(["log", "slice", "--socket", "s"]).args(arguments)
            .args(["log_abcd", "1..2"]).output()
    };
    let plain = run(false, &[])?;
    let view = run(false, &["--max-bytes", "64"])?;
    let scoped_view = run(true, &["--max-bytes", "64"])?;
    let scoped_plain = run(true, &[])?;
    std::os::unix::net::UnixStream::connect(socket)?.write_all(b"done\n")?;
    let seen = server.join().map_err(|_| "mock daemon failed")??;
    assert_eq!(seen, ["slice", "query", "query", "query", "query", "query", "slice"]);
    for response in [plain, scoped_plain] {
        assert!(response.status.success());
        assert_eq!(response.stdout, b"1: hit\n");
    }
    for response in [view, scoped_view] {
        assert_eq!(response.status.code(), Some(2));
        assert!(response.stdout.is_empty());
        let message = String::from_utf8(response.stderr)?;
        assert!(message.contains("log_view") && message.contains("support"));
        assert!(!message.contains("log_abcd") && !message.contains("invalid IPC JSON"));
    }
    Ok(())
}

#[test]
fn agent_alias_expansion_keeps_the_numbered_stdout_budget() -> Result {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("s");
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    let scope = SessionId::parse("nav_budget")?;
    let raw = "/h/x\n/h/y\nhit\n".to_owned();
    let IpcResponse::LogDigest { handle, .. } =
        send_scoped_ipc_request(&socket, &scope, &IpcRequest::LogIngest { raw })?
    else {
        return Err("ingest failed".into());
    };
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_broxy")).env_clear()
            .env("HOME", "/h").env("BROXY_SESSION_ID", scope.as_str())
            .env("BROXY_AGENT", "1").env("BROXY_FEEDBACK", "0")
            .current_dir(dir.path()).arg("log").args(args).args(["--socket", "s"]).output()
    };
    let first = run(&["slice", "--max-bytes", "8", &handle, "1..1"])?;
    assert!(first.status.success() && first.stdout.is_empty());
    let note = String::from_utf8(first.stderr)?;
    assert!(note.contains("--raw") && note.contains("1..1"));
    for page in [
        run(&["slice", "--max-bytes", "16", &handle, "1..3"])?,
        run(&["grep", "-C", "2", "--max-bytes", "16", &handle, "hit"])?,
    ] {
        assert!(page.status.success());
        assert_eq!(page.stdout, b"1: $HOME/x\n");
        let hint = String::from_utf8(page.stderr)?;
        assert!(hint.contains("line 2") && hint.contains("line 3"));
    }
    let full = run(&["slice", "--max-bytes", "11", &handle, "1..1"])?;
    assert!(full.status.success() && full.stderr.is_empty());
    assert_eq!(full.stdout, b"1: $HOME/x\n");
    let raw = run(&["grep", "--raw", "-C", "2", &handle, "hit"])?;
    assert_eq!(raw.stdout, b"$HOME/x\n$HOME/y\nhit\n");
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

fn cli(dir: &Path, id: &str, args: &[&str]) -> Result<Output> {
    let (command, rest) = args.split_first().ok_or("missing log command")?;
    Ok(Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("HOME", dir)
        .env("BROXY_SESSION_ID", id)
        .env("BROXY_FEEDBACK", "0")
        .current_dir(dir)
        .arg("log")
        .arg(command)
        .args(["--socket", "s"])
        .args(rest)
        .output()?)
}

#[test]
fn opt_in_views_use_only_the_scoped_redacted_store() -> Result {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("s");
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    let scope = SessionId::parse("nav_a")?;
    let private = "abc012345678";
    let raw = format!("outside\ntoken={private}\nhit\nrepeat\nrepeat\nhit\nanswer\n");
    let IpcResponse::LogDigest { handle, .. } =
        send_scoped_ipc_request(&socket, &scope, &IpcRequest::LogIngest { raw })?
    else {
        return Err("ingest failed".into());
    };
    let run = |args: &[&str]| cli(dir.path(), scope.as_str(), args);
    let IpcResponse::LogDigest { handle: option, .. } = send_scoped_ipc_request(
        &socket,
        &scope,
        &IpcRequest::LogIngest {
            raw: "--help one\n--help two\n".into(),
        },
    )?
    else {
        return Err("second ingest failed".into());
    };
    let first = run(&[
        "grep", "-C", "0", "--limit", "1", "--raw", "--", &option, "--help",
    ])?;
    assert_eq!(first.stdout, b"--help one\n");
    let hint = String::from_utf8(first.stderr)?;
    assert!(hint.contains("--from 2") && hint.contains("--limit 1 -- '"));
    let next = run(&[
        "grep", "--from", "2", "-C", "0", "--raw", "--limit", "1", "--", &option, "--help",
    ])?;
    assert_eq!(next.stdout, b"--help two\n");
    let old = run(&["grep", &handle, "hit"])?;
    assert_eq!(old.status.code(), Some(0));
    assert_eq!(old.stdout, b"3: hit\n6: hit\n");
    for flag in ["-C", "--context"] {
        let out = run(&["grep", flag, "3", &handle, "hit"])?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rows = String::from_utf8(out.stdout)?;
        assert!(!rows.contains(private));
        let masked = rows
            .lines()
            .nth(1)
            .and_then(|s| s.strip_prefix("2: token="))
            .ok_or("missing masked neighbor")?;
        assert!(rows.starts_with("1: outside\n"));
        assert_eq!(
            broxy_vault::RefHandle::parse(masked)?.kind(),
            broxy_vault::RefKind::Secret
        );
        assert!(rows.ends_with("3: hit\n4: repeat\n5: repeat\n6: hit\n7: answer\n"));
        assert!(out.stderr.is_empty());
    }
    let exact = run(&["grep", "--raw", "-C", "3", &handle, "hit"])?;
    let slice = run(&["slice", "--raw", &handle, "1..7"])?;
    assert_eq!(exact.status.code(), Some(0));
    assert_eq!(exact.stdout, slice.stdout);
    assert!(!String::from_utf8(exact.stdout)?.contains(private));
    let paged = run(&["slice", "--max-bytes", "13", &handle, "4..7"])?;
    assert_eq!(paged.status.code(), Some(0));
    assert_eq!(paged.stdout, b"4..5: repeat\n");
    assert!(String::from_utf8(paged.stderr)?.contains("6..7"));
    let next = run(&["grep", "--limit", "1", "-C", "1", &handle, "hit"])?;
    assert!(String::from_utf8(next.stderr)?.contains("--from 6"));
    let resumed = run(&["grep", "--from", "6", "-C", "1", &handle, "hit"])?;
    assert_eq!(resumed.stdout, b"5: repeat\n6: hit\n7: answer\n");
    let foreign = cli(dir.path(), "nav_b", &["grep", "-C", "3", &handle, "hit"])?;
    assert_eq!(foreign.status.code(), Some(2));
    assert!(foreign.stdout.is_empty());
    assert!(!String::from_utf8(foreign.stderr)?.contains(&handle));
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn invalid_options_stop_before_connect_and_do_not_echo_input() -> Result {
    let dir = tempfile::tempdir()?;
    for options in [
        &["grep", "-C", "33"][..],
        &["grep", "-C", "1", "--context", "1"],
        &["grep", "--from", "0"],
        &["grep", "--max-bytes", "0"],
        &["slice", "--raw", "--max-bytes", "99"],
        &["slice", "-C", "1"],
        &["grep", "--raw", "--max-bytes", "32"],
        &["grep", "--context", "-1"],
    ] {
        let mut args = options.to_vec();
        args.extend(["private-placeholder", "1..3"]);
        let out = cli(dir.path(), "nav_a", &args)?;
        assert_eq!(out.status.code(), Some(2));
        let err = String::from_utf8(out.stderr)?;
        assert!(
            !err.contains("connect") && !err.contains("private-placeholder"),
            "{err}"
        );
    }
    Ok(())
}
