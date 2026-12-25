use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    IpcRequest, IpcResponse, IpcServer, SessionDaemon, SessionId, SessionScope,
    send_ipc_capabilities, send_ipc_request, send_scoped_ipc_request,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::{RefKind, VaultConfig};

struct RuntimeDir(std::path::PathBuf);

impl RuntimeDir {
    fn new() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let env_tmp = std::env::temp_dir();
        let base = if env_tmp.as_os_str().len() > 64 && std::path::Path::new("/tmp").is_dir() {
            std::path::PathBuf::from("/tmp")
        } else {
            env_tmp
        };
        loop {
            let seq = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("bx-sc-{}-{seq}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn socket(&self) -> std::path::PathBuf {
        self.0.join("daemon.sock")
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        for name in ["daemon.sock", "session", "linked-session"] {
            let _removed = std::fs::remove_file(self.0.join(name));
        }
        let _removed = std::fs::remove_dir(&self.0);
    }
}

#[test]
fn simultaneous_scoped_and_legacy_clients() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let a = SessionId::mint()?;
    let b = SessionId::mint()?;
    let runtime = RuntimeDir::new()?;
    let socket = runtime.socket();
    let _server = IpcServer::bind(socket.clone(), daemon.client())?;
    let capabilities = send_ipc_capabilities(&socket)?;
    assert_eq!(capabilities.protocol_version, 2);
    assert!(capabilities.supports_log_view());
    assert_eq!(capabilities.server_version, env!("CARGO_PKG_VERSION"));
    assert!(
        capabilities.session_isolation
            && capabilities.mitm_supported
            && capabilities.tool_guard_supported
    );
    // An invalid envelope with an extra legacy op must never become an unscoped burn.
    let legacy_handle = daemon
        .client()
        .vault_put(RefKind::Sha256, b"legacy fixture")?;
    {
        use std::io::{BufRead, BufReader, Write};
        let mut stream = std::os::unix::net::UnixStream::connect(&socket)?;
        writeln!(stream, r#"{{"session_id":"bad id","op":"burn"}}"#)?;
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line)?;
        assert!(matches!(
            serde_json::from_str::<IpcResponse>(&line)?,
            IpcResponse::Error { .. }
        ));
        assert_eq!(
            daemon.client().vault_resolve_clean(&legacy_handle)?,
            b"legacy fixture"
        );
    }
    let client_b = daemon.client().with_scope(SessionScope::Scoped(b.clone()));
    let handle = client_b
        .vault_put(RefKind::Sha256, b"fixture")
        .map_err(|e| format!("scoped vault_put failed: {e}"))?;
    let request = IpcRequest::ResolveCleanHandle {
        handle: handle.as_str().into(),
    };
    daemon.client().stop();
    assert!(matches!(
        send_ipc_request(&socket, &IpcRequest::Shutdown)?,
        IpcResponse::Error { .. }
    ));
    let legacy = send_ipc_request(&socket, &request)?;
    assert!(matches!(legacy, IpcResponse::Error { .. }));
    assert_eq!(send_scoped_ipc_request(&socket, &a, &request)?, legacy);
    std::thread::scope(|s| {
        let left = s.spawn(|| send_ipc_request(&socket, &IpcRequest::Burn));
        let right = s.spawn(|| send_scoped_ipc_request(&socket, &a, &IpcRequest::Burn));
        for worker in [left, right] {
            assert!(matches!(
                worker.join().expect("worker").expect("burn"),
                IpcResponse::Burned { .. }
            ));
        }
    });
    assert_eq!(
        send_scoped_ipc_request(&socket, &b, &request)?,
        IpcResponse::Text {
            text: "fixture".into()
        }
    );
    assert_eq!(
        client_b
            .vault_resolve_clean(&handle)
            .map_err(|e| format!("scoped vault_resolve_clean failed: {e}"))?,
        b"fixture"
    );
    Ok(())
}

#[test]
fn diagnostics_hide_ipc_payloads_and_bearers() -> Result<(), Box<dyn std::error::Error>> {
    use broxy_proxy::{
        CommandIngestResult, DaemonCapabilities, IpcEnvelope, IpcGrepHit, SessionBinding,
    };
    const SECRET: &str = "SyntheticCanarySecret_z8Y";
    const TOKEN: &str = "SyntheticBearer_43Q";
    let s = || format!("{SECRET}{TOKEN}");
    let requests = [
        IpcRequest::Redact { text: s() },
        IpcRequest::RehydrateClean { text: s() },
        IpcRequest::ResolveCleanHandle { handle: s() },
        IpcRequest::LogIngest { raw: s() },
        IpcRequest::LogSlice {
            handle: s(),
            start: 1,
            end: 2,
        },
        IpcRequest::LogGrep {
            handle: s(),
            pattern: s(),
            max_matches: 1,
        },
        IpcRequest::SpinObserve {
            command: s(),
            exit_code: 7,
            stderr_sample: s(),
        },
        IpcRequest::Burn,
        IpcRequest::Stats,
        IpcRequest::Shutdown,
    ];
    let check = |s: &dyn std::fmt::Debug| {
        assert!(
            !format!("{s:?} {s:#?}").contains(SECRET),
            "Debug exposed payload"
        );
        assert!(
            !format!("{s:?} {s:#?}").contains(TOKEN),
            "Debug exposed token"
        );
    };
    for request in requests {
        check(&request);
        let envelope = IpcEnvelope {
            session_id: Some(TOKEN.into()),
            request,
        };
        check(&envelope);
        // Pin the wire contract separately from what diagnostics reveal.
        assert!(serde_json::to_string(&envelope)?.contains(TOKEN));
    }
    let hit = IpcGrepHit {
        line_number: 1,
        text: s(),
    };
    check(&hit);
    for response in [
        IpcResponse::Text { text: s() },
        IpcResponse::LogDigest {
            handle: s(),
            digest: s(),
            total_lines: 1,
            unique_errors: 1,
            reduction_percent: 0,
        },
        IpcResponse::GrepHits { hits: vec![hit], notice: Some(s()) },
        IpcResponse::SpinOutcome {
            action: s(),
            count: 1,
            signature: s(),
            hint: s(),
        },
        IpcResponse::Error { message: s(), code: Some(broxy_proxy::IpcErrorCode::MalformedJson) },
        IpcResponse::Burned {
            vault_entries: 0,
            log_entries: 0,
        },
        IpcResponse::Stats {
            live_entries: 0,
            tainted_entries: 0,
            mlocked_entries: 0,
            burned_total: 0,
            logs_stored: 0,
        },
        IpcResponse::Ok,
    ] {
        check(&response);
    }
    check(&CommandIngestResult {
        handle: s(),
        digest: s(),
        raw_bytes: 1,
        rendered_bytes: 10,
        should_use_digest: false,
        lines: 1,
        unique_errors: 0,
        truncated: true,
    });
    let token = SessionId::parse(TOKEN)?;
    check(&token);
    check(&SessionScope::Scoped(token.clone()));
    check(&SessionBinding::Scoped { session_id: token });
    check(&DaemonCapabilities {
        protocol_version: 2,
        server_version: s(),
        capabilities: vec![s()],
        session_isolation: true,
        mitm_supported: false,
        tool_guard_supported: false,
        command_ingest_supported: true,
    });
    Ok(())
}

#[test]
fn command_ingest_preserves_termination_scope_bytes_and_legacy_shape()
-> Result<(), Box<dyn std::error::Error>> {
    use broxy_proxy::{IpcTermination, SessionBinding, send_ipc_command_ingest};
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let runtime = RuntimeDir::new()?;
    let socket = runtime.socket();
    let server = IpcServer::bind(socket, daemon.client())?;
    let socket = server.socket_path();
    assert!(send_ipc_capabilities(socket)?.command_ingest_supported);
    let id = SessionId::mint()?;
    let scope = SessionBinding::Scoped {
        session_id: id.clone(),
    }
    .negotiate(socket)?;
    let raw = "running\néchec\n";
    let result = send_ipc_command_ingest(
        socket,
        &scope,
        raw.into(),
        IpcTermination::ExitCode(7),
        true,
    )?;
    assert!(result.digest.contains("FAILED (exit code 7)"));
    assert_eq!(
        (result.lines, result.unique_errors, result.truncated),
        (2, 0, true)
    );
    assert_eq!(result.raw_bytes, raw.len());
    assert_eq!(result.rendered_bytes, result.digest.len());
    assert!(!result.should_use_digest);
    let slice = IpcRequest::LogSlice {
        handle: result.handle,
        start: 1,
        end: 2,
    };
    assert_eq!(
        send_scoped_ipc_request(socket, &id, &slice)?,
        IpcResponse::Text {
            text: "1: running\n2: échec\n".into()
        }
    );
    assert!(matches!(
        send_ipc_request(socket, &slice)?,
        IpcResponse::Error { .. }
    ));
    let long = "building\n".repeat(1000) + "ERROR: build stopped\n";
    let result = daemon
        .client()
        .ingest_command_output(long, IpcTermination::Signal(15), false)?;
    assert!(result.digest.contains("FAILED (signal 15)"));
    assert_eq!((result.lines, result.unique_errors), (1001, 1));
    assert!(result.should_use_digest);
    assert!(!result.truncated);
    let result = send_ipc_command_ingest(
        socket,
        &SessionScope::DefaultLegacy,
        String::new(),
        IpcTermination::SpawnFailed,
        false,
    )?;
    assert!(result.digest.contains("FAILED (spawn failed)"));
    assert_eq!(result.raw_bytes, 0);
    assert!(!result.should_use_digest);
    let legacy = send_ipc_request(
        socket,
        &IpcRequest::LogIngest {
            raw: "legacy".into(),
        },
    )?;
    assert!(matches!(
        legacy,
        IpcResponse::LogDigest { total_lines: 1, .. }
    ));
    Ok(())
}

#[test]
fn old_daemon_receives_only_capability_probes() -> Result<(), Box<dyn std::error::Error>> {
    use broxy_proxy::{IpcTermination, SessionBinding, send_ipc_command_ingest};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    let runtime = RuntimeDir::new()?;
    let socket = runtime.socket();
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    // An old daemon returns its legacy protocol error for the unrecognized query.
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        for _ in 0..4 {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => return Err(e),
                }
            };
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line)?;
            assert_eq!(line.trim(), r#"{"query":"capabilities"}"#);
            writeln!(stream, r#"{{"status":"error","message":"unknown op"}}"#)?;
        }
        Ok(())
    });
    let token = SessionId::parse("TestBearer_NoLegacyRetry")?;
    let binding = SessionBinding::Scoped {
        session_id: token.clone(),
    };
    let negotiation = binding.negotiate(&socket);
    let page = send_ipc_request(&socket, &log_page()?);
    let scoped = send_scoped_ipc_request(&socket, &token, &IpcRequest::Burn);
    let ingest = send_ipc_command_ingest(
        &socket,
        &SessionScope::Scoped(token),
        "private".into(),
        IpcTermination::Success,
        false,
    );
    server.join().expect("listener finished")?;
    std::fs::remove_file(socket)?;
    for error in [negotiation.err(), scoped.err(), ingest.err(), page.err()] {
        assert!(
            matches!(error, Some(broxy_proxy::ProxyError::IpcProtocol(reason)) if reason.contains("support"))
        );
    }
    Ok(())
}

#[test]
fn token_file_is_private_regular_bounded_and_validated() -> Result<(), Box<dyn std::error::Error>> {
    use broxy_proxy::SessionBinding;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
    let dir = RuntimeDir::new()?;
    let file = dir.0.join("session");
    let link = dir.0.join("linked-session");
    let mut token = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&file)?;
    writeln!(token, "FixtureBearer_One")?;
    assert_eq!(
        SessionBinding::from_file(&file)?,
        SessionBinding::Scoped {
            session_id: SessionId::parse("FixtureBearer_One")?
        }
    );
    symlink(&file, &link)?;
    assert!(SessionBinding::from_file(&link).is_err());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))?;
    assert!(SessionBinding::from_file(&file).is_err());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
    for invalid in ["wrong token", "first\nsecond", "", &"a".repeat(129)] {
        std::fs::write(&file, invalid)?;
        assert!(SessionBinding::from_file(&file).is_err());
    }
    assert!(SessionBinding::from_file(&dir.0).is_err());
    Ok(())
}

#[test]
fn command_pipe_keeps_stream_order_and_scrubs_secrets_before_retention()
-> Result<(), Box<dyn std::error::Error>> {
    use broxy_proxy::IpcTermination;
    use std::io::Read;
    let (mut read, write) = std::io::pipe()?;
    // The synthetic credential is split across an ANSI color transition.
    let mut child = std::process::Command::new("sh")
        .args(["-c", r"printf 'first\n'; printf 'sk-\033[31mproj-FixtureCanary1234567890AbCd\033[0m\n' >&2; printf 'last\n'; exit 7"])
        .stdout(write.try_clone()?).stderr(write).spawn()?;
    let mut raw = String::new();
    read.read_to_string(&mut raw)?;
    let status = child.wait()?;
    assert_eq!(status.code(), Some(7));
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let client = daemon
        .client()
        .with_scope(SessionScope::Scoped(SessionId::parse(
            "FixtureCanary_Bearer",
        )?));
    assert!(!format!("{client:?}").contains("FixtureCanary"));
    let digest = client.ingest_command_output(raw, IpcTermination::ExitCode(7), false)?;
    assert!(digest.digest.contains("FAILED (exit code 7)"));
    assert!(!digest.digest.contains("FixtureCanary"));
    let IpcResponse::Text { text } = client.handle_ipc(IpcRequest::LogSlice {
        handle: digest.handle,
        start: 1,
        end: 3,
    })?
    else {
        return Err("missing captured output".into());
    };
    assert!(text.starts_with("1: first\n2: {{ref:sec_"));
    assert!(text.ends_with("}}\n3: last\n"));
    assert!(!text.contains("FixtureCanary"));
    Ok(())
}

#[test]
fn versioned_frames_require_an_explicit_valid_scope() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let runtime = RuntimeDir::new()?;
    let socket = runtime.socket();
    let server = IpcServer::bind(socket, daemon.client())?;
    let capture = serde_json::json!({ "raw_output": "fixture", "termination": "success", "truncated": false });
    let marker = "FixtureCanary";
    for bad in [
        serde_json::json!({"rpc": "command_ingest.v1", "capture": capture}),
        serde_json::json!({"op": "burn", "capture": capture}),
        serde_json::json!({"rpc": "command_ingest.v1", "op":"log_ingest", "raw":"fixture"}),
        serde_json::json!({"rpc": "command_ingest.v1", "session_id":"invalid token", "capture": capture}),
        serde_json::json!({"rpc": marker, "session_id":null, "capture":capture, "op":"burn"}),
    ] {
        let mut stream = UnixStream::connect(server.socket_path())?;
        writeln!(stream, "{bad}")?;
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply)?;
        assert!(!reply.contains(marker));
        assert!(matches!(
            serde_json::from_str::<IpcResponse>(&reply)?,
            IpcResponse::Error { .. }
        ));
    }
    assert!(matches!(
        daemon.client().handle_ipc(IpcRequest::Stats)?,
        IpcResponse::Stats { logs_stored: 0, .. }
    ));
    Ok(())
}

#[test]
fn resolves_explicit_binding_sources_without_downgrade() -> Result<(), Box<dyn std::error::Error>> {
    use broxy_proxy::SessionBinding;
    // A child process owns its environment; parallel tests never mutate process-wide env.
    const CHILD: &str = "BROXY_TEST_BINDING_CASE";
    const TOKEN: &str = "SyntheticSessionCanary";
    if let Some(case) = std::env::var_os(CHILD) {
        let binding = SessionBinding::from_env();
        match case.to_str() {
            Some("legacy") => assert_eq!(binding?, SessionBinding::Legacy),
            Some("scoped") => assert_eq!(
                binding?,
                SessionBinding::Scoped {
                    session_id: SessionId::parse(TOKEN)?
                }
            ),
            Some("error") => assert!(binding.is_err()),
            _ => return Err("unknown binding fixture".into()),
        }
        return Ok(());
    }
    for (case, token, file) in [
        ("legacy", None, None),
        ("scoped", Some(TOKEN), None),
        ("error", Some(""), None),
        ("error", Some("bad token"), None),
        ("error", None, Some("")),
        ("error", Some(TOKEN), Some("")),
    ] {
        let mut child = std::process::Command::new(std::env::current_exe()?);
        child
            .args([
                "--exact",
                "resolves_explicit_binding_sources_without_downgrade",
            ])
            .env(CHILD, case)
            .env_remove("BROXY_SESSION_ID")
            .env_remove("BROXY_SESSION_FILE");
        if let Some(t) = token {
            child.env("BROXY_SESSION_ID", t);
        }
        if let Some(f) = file {
            child.env("BROXY_SESSION_FILE", f);
        }
        assert!(child.output()?.status.success());
    }
    Ok(())
}

#[test]
fn pre_command_v2_capabilities_remain_decodable() -> Result<(), serde_json::Error> {
    let old = serde_json::json!({
        "protocol_version": 2, "server_version": "0.1.0", "capabilities": ["session_isolation"],
        "session_isolation": true, "mitm_supported": false, "tool_guard_supported": false
    });
    let mut caps: broxy_proxy::DaemonCapabilities = serde_json::from_value(old)?;
    assert!(caps.session_isolation);
    assert!(!caps.command_ingest_supported);
    caps.command_ingest_supported = true;
    caps.capabilities.push("present.v1".into());
    assert!(!caps.supports_reports());
    caps.capabilities.push("diagnose.v1".into());
    assert!(!caps.supports_reports());
    caps.capabilities.push("diagnose.v2".into());
    assert!(!caps.supports_reports());
    caps.capabilities.push("identity.v6".into());
    assert!(caps.supports_reports());
    assert!(!caps.supports_log_view());
    caps.capabilities.push("log_view.v1".to_owned());
    assert!(caps.supports_log_view());
    caps.protocol_version = 3;
    assert!(!caps.supports_log_view());
    Ok(())
}

fn log_page() -> Result<IpcRequest, Box<dyn std::error::Error>> {
    Ok(IpcRequest::LogView {
        handle: "log_abcd".into(),
        view: broxy_logzoom::LogView::Slice {
            lines: broxy_logzoom::LineRange::try_from((1, 2))?,
            budget: broxy_logzoom::ByteBudget::try_from(64)?,
        },
    })
}

#[test]
fn view_distinguishes_missing_socket_from_an_old_protocol() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = RuntimeDir::new()?;
    let missing = send_ipc_request(&runtime.socket(), &log_page()?);
    assert!(matches!(missing, Err(broxy_proxy::ProxyError::Io(_))));
    Ok(())
}

#[test]
fn stream_deposit_never_grants_clean_resolution_and_rejects_bad_coordinates() -> Result<(), Box<dyn std::error::Error>> {
    use broxy_proxy::IpcTermination;
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let client = daemon.client();
    for tag in ["env", "log", "hash", "sha", "unknown"] {
        assert!(matches!(client.handle_ipc(IpcRequest::Seal {
            tag: tag.into(), value: "fixture".into(),
        })?, IpcResponse::Error { .. }));
    }
    let IpcResponse::Text { text } = client.handle_ipc(IpcRequest::Seal {
        tag: "sec".into(), value: "fixture".into(),
    })? else { return Err("expected opaque reference".into()) };
    assert!(text.starts_with("{{ref:sec_"));
    assert!(matches!(client.handle_ipc(IpcRequest::ResolveCleanHandle {handle: text})?, IpcResponse::Error { .. }));
    assert!(matches!(client.handle_ipc(IpcRequest::Present {
        text: "one".into(), termination: IpcTermination::Success, jumps: vec![(2, 1)], truncated: true, spin: None
    })?, IpcResponse::Error { .. }));
    Ok(())
}
