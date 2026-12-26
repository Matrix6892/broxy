//! End-to-end synthetic CLI tests for `broxy log facts` over existing `log_view.v1` IPC.
use broxy_proxy::{
    IpcRequest, IpcResponse, IpcServer, SessionDaemon, SessionId, send_scoped_ipc_request,
};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::Path,
    process::{Command, Output},
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn cli(dir: &Path, id: &str, args: &[&str]) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("HOME", dir)
        .env("BROXY_SESSION_ID", id)
        .env("BROXY_FEEDBACK", "0")
        .current_dir(dir)
        .arg("log")
        .args(args)
        .output()?)
}

fn ingest(socket: &Path, scope: &SessionId, raw: String) -> Result<String> {
    let IpcResponse::LogDigest { handle, .. } =
        send_scoped_ipc_request(socket, scope, &IpcRequest::LogIngest { raw })?
    else {
        return Err("ingest failed".into());
    };
    Ok(handle)
}

#[test]
fn single_read_event_and_proof_e2e_over_existing_log_view_v1() -> Result {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("s");
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    let scope = SessionId::parse("facts_a")?;

    let private = "abc012345678";
    let field_tok = format!("{}en", "tok");
    let pad = "payload=filler_column_value_for_realistic_wide_log_line";
    let mut rows = vec![
        format!("2026-01-15T10:01:00Z event 010 status=wrong_010 {pad}"),
        format!("2026-01-15T10:01:01Z proof 010 amount=9999 {pad}"),
        format!("2026-01-15T10:01:02Z event 01 status=accepted {field_tok}={private} {pad}"),
    ];
    for i in 0..24 {
        rows.push(format!(
            "2026-01-15T10:01:05Z worker=w{i:02} event_01 path=/api/01/v1.01 {pad}"
        ));
    }
    rows.push(format!("2026-01-15T10:01:09Z proof 01 {pad}"));
    rows.push("  amount=420".into());
    rows.push(format!("event a+b[1].*(x) status=spec_ok {pad}"));
    rows.push(format!("proof a+b[1].*(x) amount=777 {pad}"));
    rows.push(format!("event --flag-key status=dash_ok {pad}"));
    rows.push(format!("proof --flag-key amount=888 {pad}"));

    let handle = ingest(&socket, &scope, format!("{}\n", rows.join("\n")))?;

    // 1. Single protected read for key 01 (same-line event + separate-line proof, distance 24).
    let facts = cli(
        dir.path(),
        scope.as_str(),
        &[
            "facts", "--socket", "s", "--field", "status", "--field", "amount", "--field",
            &field_tok, &handle, "01",
        ],
    )?;
    assert_eq!(facts.status.code(), Some(0), "{:?}", String::from_utf8_lossy(&facts.stderr));
    let out = String::from_utf8(facts.stdout)?;
    assert!(out.contains("status=accepted"), "{out}");
    assert!(out.contains("amount=420 (@29)"), "{out}");
    assert!(!out.contains(private), "private value leaked: {out}");
    assert!(!out.contains("wrong_010") && !out.contains("9999"), "{out}");
    let tok_prefix = format!("{field_tok}=");
    let masked = out
        .lines()
        .next()
        .and_then(|l| l.split(&tok_prefix).nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .ok_or("missing redacted field")?;
    assert_eq!(
        broxy_vault::RefHandle::parse(masked)?.kind(),
        broxy_vault::RefKind::Secret
    );
    assert!(facts.stderr.is_empty(), "{:?}", String::from_utf8_lossy(&facts.stderr));

    // 2. Paired comparison against real CLI `log slice` spanning the same event..proof lines.
    let slice = cli(dir.path(), scope.as_str(), &["slice", "--socket", "s", &handle, "3..29"])?;
    assert_eq!(slice.status.code(), Some(0));
    let slice_out = String::from_utf8(slice.stdout)?;
    assert!(slice_out.contains("status=accepted") && slice_out.contains("amount=420"));
    assert!(
        slice_out.len() >= out.len() * 10,
        "expected >=10x reduction over real CLI slice: slice={}B facts={}B",
        slice_out.len(),
        out.len()
    );

    // 3. Special regex chars and `--`-prefixed keys after `--`.
    let spec = cli(
        dir.path(),
        scope.as_str(),
        &[
            "facts", "--socket", "s", "--field", "status", "--field", "amount", &handle,
            "a+b[1].*(x)",
        ],
    )?;
    assert_eq!(spec.status.code(), Some(0));
    let spec_out = String::from_utf8(spec.stdout)?;
    assert!(spec_out.contains("status=spec_ok") && spec_out.contains("amount=777"));

    let dash = cli(
        dir.path(),
        scope.as_str(),
        &[
            "facts", "--socket", "s", "--field", "status", "--field", "amount", "--", &handle,
            "--flag-key",
        ],
    )?;
    assert_eq!(dash.status.code(), Some(0));
    let dash_out = String::from_utf8(dash.stdout)?;
    assert!(dash_out.contains("status=dash_ok") && dash_out.contains("amount=888"));

    // 4. Scoped session isolation hides both handle and key on foreign session.
    let foreign = cli(
        dir.path(),
        "facts_b",
        &["facts", "--socket", "s", "--field", "status", &handle, "SECRET_KEY_TAG"],
    )?;
    assert_eq!(foreign.status.code(), Some(2));
    assert!(foreign.stdout.is_empty());
    let foreign_err = String::from_utf8(foreign.stderr)?;
    assert!(!foreign_err.contains(&handle) && !foreign_err.contains("SECRET_KEY_TAG"), "{foreign_err}");

    // 5. Legacy `log slice` keeps unbounded ordinary reading.
    let big_line = format!("plain {}\n", "z".repeat(40_000));
    let big_handle = ingest(&socket, &scope, big_line.clone())?;
    let plain_slice = cli(
        dir.path(),
        scope.as_str(),
        &["slice", "--raw", "--socket", "s", &big_handle, "1..1"],
    )?;
    assert_eq!(plain_slice.status.code(), Some(0));
    assert_eq!(plain_slice.stdout, big_line.as_bytes());

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn old_daemon_without_log_view_fails_closed_before_sending_facts_request() -> Result {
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
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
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
            if frame == serde_json::json!({"query":"capabilities"}) {
                seen.push("query".into());
                writeln!(conn, "{old}")?;
            } else {
                seen.push("unexpected".into());
                writeln!(conn, "{{\"status\":\"error\",\"message\":\"unexpected\"}}")?;
            }
        }
        Ok(seen)
    });

    let out = cli(
        dir.path(),
        "facts_old",
        &[
            "facts", "--socket", "s", "--field", "status", "log_abcd", "PRIVATE_KEY_42",
        ],
    )?;
    UnixStream::connect(socket)?.write_all(b"done\n")?;
    let seen = server.join().map_err(|_| "mock server failed")??;
    assert!(seen.iter().all(|m| m == "query"), "sent unsupported frame: {seen:?}");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr)?;
    assert!(err.contains("log_view") && err.contains("support"), "{err}");
    assert!(!err.contains("PRIVATE_KEY_42") && !err.contains("log_abcd"), "{err}");
    Ok(())
}

#[test]
fn cli_ambiguity_paging_agent_budget_and_invalid_options() -> Result {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("s");
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;
    let scope = SessionId::parse("facts_edge")?;

    let raw = concat!(
        "event KEY_9988 status=pending path=/h/alpha\n",
        "event KEY_9988 status=accepted path=/h/beta\n",
        "proof KEY_9988 amount=420\n",
    )
    .to_owned();
    let handle = ingest(&socket, &scope, raw)?;

    // 1. Conflicting duplicate + paging with --limit 1 and --from resume (never echoes key).
    let page1 = cli(
        dir.path(),
        scope.as_str(),
        &[
            "facts", "--socket", "s", "--limit", "1", "--field", "status", "--field", "amount",
            &handle, "KEY_9988",
        ],
    )?;
    assert_eq!(page1.status.code(), Some(0));
    let n1 = String::from_utf8(page1.stderr)?;
    assert!(n1.contains("match limit") && n1.contains("--from 2") && n1.contains("\"$key\""), "{n1}");
    assert!(n1.contains("--field \"$field1\"") && n1.contains("--field \"$field2\""), "{n1}");
    assert!(!n1.contains("status") && !n1.contains("amount"), "{n1}");
    assert!(!n1.contains("KEY_9988"), "key leaked: {n1}");

    let full = cli(
        dir.path(),
        scope.as_str(),
        &[
            "facts", "--socket", "s", "--field", "status", "--field", "amount", &handle, "KEY_9988",
        ],
    )?;
    assert_eq!(full.status.code(), Some(0));
    let err = String::from_utf8(full.stderr)?;
    assert!(err.contains("ambiguous: conflicting field #1 at lines 1, 2"), "{err}");

    // 2. Agent mode `$HOME` alias expansion still enforces `--max-bytes`.
    let agent = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("HOME", "/h")
        .env("BROXY_SESSION_ID", scope.as_str())
        .env("BROXY_AGENT", "1")
        .env("BROXY_FEEDBACK", "0")
        .current_dir(dir.path())
        .args([
            "log", "facts", "--socket", "s", "--max-bytes", "44", "--field", "path", &handle,
            "KEY_9988",
        ])
        .output()?;
    assert_eq!(agent.status.code(), Some(0));
    assert!(agent.stdout.len() <= 44, "agent budget exceeded: {}", agent.stdout.len());
    let agent_out = String::from_utf8(agent.stdout)?;
    assert!(agent_out.contains("$HOME/alpha"), "{agent_out}");
    let agent_err = String::from_utf8(agent.stderr)?;
    assert!(agent_err.contains("byte limit") && agent_err.contains("line 2"), "{agent_err}");

    // 3. Help output documents `log facts`.
    let help = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .args(["log", "--help"])
        .output()?;
    assert!(help.status.success());
    assert!(String::from_utf8(help.stdout)?.contains("broxy log facts"));

    // 4. Invalid arguments fail before connect and never echo private inputs.
    for args in [
        &["facts", "--limit", "0", "log_abcd", "PRIVATE_KEY"][..],
        &["facts", "--limit", "501", "log_abcd", "PRIVATE_KEY"],
        &["facts", "--from", "0", "log_abcd", "PRIVATE_KEY"],
        &["facts", "-C", "33", "log_abcd", "PRIVATE_KEY"],
        &["facts", "-C", "1", "--context", "2", "log_abcd", "PRIVATE_KEY"],
        &["facts", "--max-bytes", "0", "log_abcd", "PRIVATE_KEY"],
        &["facts", "--raw", "log_abcd", "PRIVATE_KEY"],
        &["facts", "--field", "PRIVATE_FIELD", "--field", "PRIVATE_FIELD", "log_abcd", "PRIVATE_KEY"],
        &["facts", "--field", " ", "log_abcd", "PRIVATE_KEY"],
        &["facts", "log_abcd", ""],
        &["facts", "log_abcd", "PRIVATE_KEY\nnewline"],
    ] {
        let out = cli(dir.path(), scope.as_str(), args)?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let msg = String::from_utf8(out.stderr)?;
        assert!(
            !msg.contains("connect")
                && !msg.contains("PRIVATE_KEY")
                && !msg.contains("PRIVATE_FIELD")
                && !msg.contains("log_abcd"),
            "{args:?} -> {msg}"
        );
    }

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn cli_efficiency_accounting_tracks_log_facts_under_v1_schema() -> Result {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("live");
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(socket.clone(), daemon.client())?;

    let IpcResponse::LogDigest { handle, .. } = broxy_proxy::send_ipc_request(
        &socket,
        &IpcRequest::LogIngest {
            raw: "event 01 status=ok\nproof 01 amount=420\n".into(),
        },
    )?
    else {
        return Err("ingest failed".into());
    };

    let run = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir.path())
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("BROXY_AGENT", "1")
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_EFFICIENCY", "1")
        .current_dir(dir.path())
        .args([
            "log", "facts", "--socket", "live", "--field", "status", "--field", "amount", &handle,
            "01",
        ])
        .output()?;
    assert!(run.status.success(), "{:?}", String::from_utf8_lossy(&run.stderr));

    let rep = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir.path())
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("BROXY_AGENT", "1")
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_EFFICIENCY", "1")
        .current_dir(dir.path())
        .args(["feedback", "efficiency"])
        .output()?;
    assert!(rep.status.success(), "{:?}", String::from_utf8_lossy(&rep.stderr));
    let doc: serde_json::Value = serde_json::from_slice(&rep.stdout)?;
    assert_eq!(doc["last_7_days"]["metrics"]["actions"]["log_read"]["calls"], 1);
    assert_eq!(doc["last_7_days"]["counts"]["operations"]["grep_view"]["calls"], 1);
    let lv = &doc["last_7_days"]["metrics"]["log_views"];
    assert_eq!(lv["status"], "complete");
    assert_eq!(lv["log_facts"]["calls"], 1);
    assert_eq!(lv["log_facts_projected"]["calls"], 1);
    assert_eq!(lv["log_facts_key_only"]["calls"], 0);
    assert_eq!(lv["grep_view"]["calls"], 0);
    assert_eq!(lv["unattributed"]["calls"], 0);

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}
