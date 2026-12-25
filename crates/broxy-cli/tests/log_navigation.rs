//! Synthetic, isolated IPC. No external services or inherited session.
use broxy_proxy::{
    IpcRequest, IpcResponse, IpcServer, SessionDaemon, SessionId, send_scoped_ipc_request,
};
use std::{
    path::Path,
    process::{Command, Output},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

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
