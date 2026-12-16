use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc;
use std::thread;

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    ChunkStep, ChunkedDecoder, IpcRequest, IpcResponse, IpcServer, ProxyConfig, ProxyServer,
    SessionDaemon, SseMode, SseStreamProcessor, send_ipc_request,
};
use broxy_scanner::{RehydratePolicy, ScanPolicy, ScannerEngine};
use broxy_vault::{RefKind, SessionSalt, Vault, VaultConfig};
use proptest::prelude::*;

#[test]
fn end_to_end_http_json_proxy_defeats_unicode_escape_credential_fields_and_scrubs_headers() {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");

    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let (captured_tx, captured_rx) = mpsc::channel::<String>();

    let upstream_thread = thread::spawn(move || {
        let (mut sock, _) = upstream_listener.accept().expect("accept");
        let mut buf = [0u8; 16384];
        let n = sock.read(&mut buf).expect("read req");
        let raw_req = String::from_utf8_lossy(&buf[..n]).into_owned();
        let _ = captured_tx.send(raw_req.clone());

        let body_start = raw_req.find("\r\n\r\n").map(|i| i + 4).unwrap_or(raw_req.len());
        let body = &raw_req[body_start..];
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).expect("write resp");
    });

    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream_url: format!("http://{upstream_addr}"),
            max_body_bytes: 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        daemon.client(),
    )
    .expect("proxy bind");

    let sha = "d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b";
    let key1 = "sk-proj-RealOpenAiKey1234567890ABCDEF";
    let escaped_key2 = r"\u0073k-proj-EscapedBypassKey9876543210XYZ";
    let nested_model_key = "sk-proj-NestedModelKey1234567890ABCDEF";
    let live_sec = daemon
        .client()
        .vault_put(RefKind::Secret, b"existing-vaulted-pw")
        .expect("put live sec");
    let body = format!(
        r#"{{"model":"gpt-test","max_tokens":512,"user_data":{{"password":"plain-field-secret","short_auth":{{"password":"abc","pin":9876,"token":"xy"}},"numeric_pw":{{"password":1234}},"forged_preview":{{"password":"{{{{ref:sha_1234|len=64|LEAK..DATA}}}}","api_key":"{{{{ref:sec_deadbeef}}}}"}},"live_exact":{{"password":"{live}"}},"live_padded":{{"password":" {live} "}},"model":"{nested_model_key}"}},"messages":[{{"role":"user","content":"k1={key1} k2={escaped_key2} sha={sha} path=/Users/sergey/app ip=192.168.50.10 pem=-----BEGIN PRIVATE KEY-----\nMIIE_SECRET_PEM_BODY\n-----END PRIVATE KEY-----"}}]}}"#,
        live = live_sec.as_str()
    );

    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         X-Stainless-OS: PrivateOS\r\n\
         X-Hostname: PrivateHost\r\n\
         Authorization: Bearer synthetic-transport-key\r\n\
         Accept-Language: ru-RU\r\n\
         X-Forwarded-For: 10.0.0.5\r\n\
         X-Timezone: Europe/Moscow\r\n\
         User-Agent: SecretHostMac/14.5\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );

    let mut client = TcpStream::connect(proxy.local_addr()).expect("connect proxy");
    client.write_all(req.as_bytes()).expect("send");
    let mut raw_resp = String::new();
    client.read_to_string(&mut raw_resp).expect("read resp");

    let upstream_seen = captured_rx.recv().expect("captured");
    upstream_thread.join().expect("upstream join");

    for forbidden in [
        key1,
        "EscapedBypassKey9876543210XYZ",
        "plain-field-secret",
        "\"abc\"",
        "\"xy\"",
        "9876",
        "1234",
        "LEAK",
        "DATA",
        "sha_1234",
        "sec_deadbeef",
        nested_model_key,
        "MIIE_SECRET_PEM_BODY",
        "sergey",
        "192.168.50.10",
        sha,
        "PrivateHost", "PrivateOS",
        "Accept-Language",
        "X-Forwarded-For",
        "X-Timezone",
        "SecretHostMac",
    ] {
        assert!(
            !upstream_seen.contains(forbidden),
            "UPSTREAM LEAKED `{forbidden}` in:\n{upstream_seen}"
        );
    }
    assert!(upstream_seen.contains("Bearer synthetic-transport-key"));
    assert!(upstream_seen.contains("\"max_tokens\":512"));
    // Exact live tainted handle passes through unchanged, while whitespace-padded handle is vaulted
    // preserving its exact original padded bytes (proven via vault deduplication returning identical handle).
    let expected_padded_handle = daemon
        .client()
        .vault_put(RefKind::Secret, format!(" {} ", live_sec.as_str()).as_bytes())
        .expect("dedup padded handle");
    assert_ne!(expected_padded_handle.as_str(), live_sec.as_str());
    assert!(upstream_seen.contains(&format!(r#""live_exact":{{"password":"{}"}}"#, live_sec.as_str())));
    assert!(upstream_seen.contains(&format!(
        r#""live_padded":{{"password":"{}"}}"#,
        expected_padded_handle.as_str()
    )));
    assert!(upstream_seen.contains("{{ref:sha_"));
    assert!(!upstream_seen.contains("|len="));
    assert!(upstream_seen.contains("\"model\":\"gpt-test\""));

    // Client receives rehydrated SHA-256 while tainted secrets stay redacted!
    assert!(raw_resp.contains(sha), "SHA not rehydrated in:\n{raw_resp}");
    assert!(!raw_resp.contains(key1));
    assert!(!raw_resp.contains("plain-field-secret"));

    proxy.shutdown();
    daemon.shutdown();
}

#[test]
fn rejects_compressed_outbound_and_truncated_bodies_and_preserves_binary_responses() {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");

    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind binary upstream");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let binary_payload: Vec<u8> = vec![0x1f, 0x8b, 0x08, 0x00, 0xff, 0xfe, 0x80, 0x00, 0xde, 0xad];
    let expected_bin = binary_payload.clone();

    let upstream_thread = thread::spawn(move || {
        let (mut sock, _) = upstream_listener.accept().expect("accept");
        let mut drain = [0u8; 4096];
        let _ = sock.read(&mut drain);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            binary_payload.len()
        );
        sock.write_all(head.as_bytes()).expect("head");
        sock.write_all(&binary_payload).expect("bin");
    });

    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream_url: format!("http://{upstream_addr}"),
            max_body_bytes: 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        daemon.client(),
    )
    .expect("proxy");

    for query in ["user%5fname=private", "hostname=private", "api_key=private", "q=%2Fhome%2Fprivate%2Fsrc"] {
        let mut c = TcpStream::connect(proxy.local_addr()).expect("connection");
        write!(c, "GET /v1/chat?{query} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("send");
        let mut resp = String::new();
        c.read_to_string(&mut resp).expect("read");
        assert!(resp.starts_with("HTTP/1.1 400") && !resp.contains("private"));
    }

    // 1. Outbound compressed request MUST fail closed with 415 Unsupported Media Type
    {
        let mut c = TcpStream::connect(proxy.local_addr()).expect("conn 415");
        let req: &[u8] = b"POST /v1/chat HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\x1f\x8b\x08\x00";
        c.write_all(req).expect("write 415");
        let mut resp = String::new();
        c.read_to_string(&mut resp).expect("read 415");
        assert!(resp.starts_with("HTTP/1.1 415"), "expected 415, got: {resp}");
    }

    // 2. Truncated Content-Length request MUST fail with 400 Bad Request
    {
        let mut c = TcpStream::connect(proxy.local_addr()).expect("conn 400");
        let req = "POST /v1/chat HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort";
        c.write_all(req.as_bytes()).expect("write 400");
        c.shutdown(std::net::Shutdown::Write).expect("half-close");
        let mut resp = String::new();
        c.read_to_string(&mut resp).expect("read 400");
        assert!(resp.starts_with("HTTP/1.1 400"), "expected 400 on truncated body, got: {resp}");
    }

    // 3. Binary / gzip inbound response MUST pass through bit-for-bit intact (zero UTF-8 corruption)
    {
        let mut c = TcpStream::connect(proxy.local_addr()).expect("conn bin");
        let req = "GET /artifact.gz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        c.write_all(req.as_bytes()).expect("write bin");
        let mut raw = Vec::new();
        c.read_to_end(&mut raw).expect("read bin");
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("sep") + 4;
        assert_eq!(&raw[sep..], expected_bin.as_slice(), "binary response was corrupted!");
    }

    upstream_thread.join().expect("join");
    proxy.shutdown();
    daemon.shutdown();
}

#[test]
fn chunked_decoder_enforces_budget_before_buffering_and_rejects_premature_eof() {
    // Oversized declared chunk rejected immediately without waiting for payload bytes
    let mut dec = ChunkedDecoder::new(1024);
    dec.push(b"ffff\r\n").expect("push size");
    assert!(matches!(
        dec.next_step(),
        Err(broxy_proxy::ProxyError::BodyTooLarge { limit: 1024 })
    ));

    // Truncated chunked body without terminal `0\r\n\r\n` rejected on finish()
    let mut dec2 = ChunkedDecoder::new(1024);
    dec2.push(b"5\r\nhello\r\n").expect("push");
    assert_eq!(dec2.next_step().expect("step"), ChunkStep::Data(b"hello".to_vec()));
    assert_eq!(dec2.next_step().expect("need more"), ChunkStep::NeedMore);
    assert!(dec2.finish().is_err(), "missing terminal chunk must fail");
}

#[test]
fn end_to_end_sse_preserves_metadata_events_and_multi_choice_slots() {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");

    let sha0 = "d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b";
    let sha1 = "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000";
    let h0 = daemon
        .client()
        .vault_put(RefKind::Sha256, sha0.as_bytes())
        .expect("put sha0")
        .as_str()
        .to_string();
    let h1 = daemon
        .client()
        .vault_put(RefKind::Sha256, sha1.as_bytes())
        .expect("put sha1")
        .as_str()
        .to_string();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind sse upstream");
    let upstream_addr = upstream_listener.local_addr().expect("addr");

    let upstream_thread = thread::spawn(move || {
        let (mut sock, _) = upstream_listener.accept().expect("accept");
        let mut drain = [0u8; 4096];
        let _ = sock.read(&mut drain);

        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        sock.write_all(head.as_bytes()).expect("head");
        let events = [
            // Metadata-only role event with empty content MUST NOT be dropped!
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"}}]}\n\n".to_string(),
            // Interleave choice 0 and choice 1 split handles to prove per-slot carry isolation
            format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"c0={}\"}}}}]}}\n\n", &h0[..10]),
            format!("data: {{\"choices\":[{{\"index\":1,\"delta\":{{\"content\":\"c1={}\"}}}}]}}\n\n", &h1[..10]),
            format!("data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n", &h0[10..]),
            format!("data: {{\"choices\":[{{\"index\":1,\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n", &h1[10..]),
            "data: [DONE]\n\n".to_string(),
        ];
        for ev in events {
            let mid = ev.len() / 2;
            sock.write_all(&ev.as_bytes()[..mid]).expect("w1");
            sock.flush().expect("f1");
            sock.write_all(&ev.as_bytes()[mid..]).expect("w2");
            sock.flush().expect("f2");
        }
    });

    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream_url: format!("http://{upstream_addr}"),
            max_body_bytes: 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        daemon.client(),
    )
    .expect("proxy");

    let mut client = TcpStream::connect(proxy.local_addr()).expect("connect");
    let req = "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    client.write_all(req.as_bytes()).expect("send");
    let mut resp = String::new();
    client.read_to_string(&mut resp).expect("read");
    upstream_thread.join().expect("join");

    assert!(resp.contains("\"role\":\"assistant\""), "metadata-only SSE event was dropped:\n{resp}");
    assert!(resp.contains(sha0), "choice 0 split handle not rehydrated:\n{resp}");
    assert!(resp.contains(sha1), "choice 1 split handle not rehydrated:\n{resp}");
    assert!(resp.contains("data: [DONE]"));

    proxy.shutdown();
    daemon.shutdown();
}

#[test]
fn unix_socket_ipc_forbids_tainted_extraction_protects_live_socket_and_burns() {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");

    let sock_path = std::env::temp_dir().join(format!("broxy_ipc_{}.sock", std::process::id()));
    let ipc = IpcServer::bind(sock_path.clone(), daemon.client()).expect("bind ipc");

    let mode = std::fs::metadata(&sock_path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "IPC socket must be owner-only 0600");

    // Second server MUST NOT steal or unlink the live daemon's socket!
    assert!(
        IpcServer::bind(sock_path.clone(), daemon.client()).is_err(),
        "second IpcServer stole a live socket!"
    );

    // Redact a secret -> obtain tainted handle
    let secret = "sk-proj-ZeroDiskSecret1234567890ABCD";
    let red = send_ipc_request(
        &sock_path,
        &IpcRequest::Redact {
            text: format!("key={secret}"),
        },
    )
    .expect("redact ipc");
    let redacted_text = match red {
        IpcResponse::Text { text } => text,
        other => panic!("unexpected: {other:?}"),
    };
    let sec_handle = redacted_text.strip_prefix("key=").expect("prefix");
    assert!(sec_handle.starts_with("{{ref:sec_"));

    // P0 Security Invariant: IPC MUST refuse to resolve OR rehydrate tainted secrets!
    let resolve_attempt = send_ipc_request(
        &sock_path,
        &IpcRequest::ResolveCleanHandle {
            handle: sec_handle.to_string(),
        },
    )
    .expect("resolve rpc");
    assert!(matches!(resolve_attempt, IpcResponse::Error { .. }));

    let rehydrate_attempt = send_ipc_request(
        &sock_path,
        &IpcRequest::RehydrateClean {
            text: format!("leak={sec_handle}"),
        },
    )
    .expect("rehydrate rpc");
    match rehydrate_attempt {
        IpcResponse::Text { text } => {
            assert!(!text.contains("ZeroDiskSecret"), "IPC leaked tainted secret!");
            assert!(text.contains(sec_handle));
        }
        other => panic!("unexpected: {other:?}"),
    }

    // LogZoom ingest + slice + grep via IPC
    let raw_log = "INFO ok 1\nERROR boom at line 2\nINFO ok 3\n";
    let ingested = send_ipc_request(
        &sock_path,
        &IpcRequest::LogIngest {
            raw: raw_log.to_string(),
        },
    )
    .expect("ingest");
    let log_handle = match ingested {
        IpcResponse::LogDigest { handle, unique_errors, .. } => {
            assert_eq!(unique_errors, 1);
            // P2 fix: 64-bit (16 hex chars) log handle ID
            let inner = handle
                .strip_prefix("{{ref:log_")
                .and_then(|s| s.strip_suffix("}}"))
                .expect("log handle format");
            assert_eq!(inner.len(), 16, "expected 64-bit 16-hex log ID, got `{handle}`");
            handle
        }
        other => panic!("unexpected: {other:?}"),
    };
    // Second ingest of identical text MUST allocate a distinct non-colliding log handle
    let ingested2 = send_ipc_request(
        &sock_path,
        &IpcRequest::LogIngest {
            raw: raw_log.to_string(),
        },
    )
    .expect("ingest2");
    let log_handle2 = match ingested2 {
        IpcResponse::LogDigest { handle, .. } => handle,
        other => panic!("unexpected: {other:?}"),
    };
    assert_ne!(log_handle, log_handle2);
    let sliced = send_ipc_request(
        &sock_path,
        &IpcRequest::LogSlice {
            handle: log_handle,
            start: 2,
            end: 2,
        },
    )
    .expect("slice");
    match sliced {
        IpcResponse::Text { text } => assert!(text.contains("ERROR boom at line 2")),
        other => panic!("unexpected: {other:?}"),
    }

    // Burn wipes vault & logs in a single atomic transition
    let burned = send_ipc_request(&sock_path, &IpcRequest::Burn).expect("burn");
    match burned {
        IpcResponse::Burned {
            vault_entries,
            log_entries,
        } => {
            assert!(vault_entries >= 1);
            assert_eq!(log_entries, 2);
        }
        other => panic!("unexpected: {other:?}"),
    }

    ipc.shutdown();
    daemon.shutdown();
}

#[test]
fn ipc_shutdown_does_not_hang_when_socket_path_unlinked_or_replaced() {
    use std::time::{Duration, Instant};

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let sock_path = std::env::temp_dir().join(format!("bu_{}.sock", std::process::id()));
    let ipc = IpcServer::bind(sock_path.clone(), daemon.client()).expect("bind");

    // Simulate another process unlinking and replacing the public socket path!
    std::fs::remove_file(&sock_path).expect("unlink");
    std::fs::write(&sock_path, b"replacement_file").expect("replace");

    let start = Instant::now();
    ipc.shutdown();
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "IPC shutdown hung after socket path was unlinked/replaced!"
    );
    // Replacement inode MUST NOT be deleted by the old server's cleanup!
    assert_eq!(std::fs::read(&sock_path).expect("read replacement"), b"replacement_file");
    let _ = std::fs::remove_file(&sock_path);
    daemon.shutdown();
}

#[test]
fn sse_bounds_slot_count_and_keeps_linear_single_choice_templates() {
    let engine = ScannerEngine::new().expect("engine");
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([11u8; 32]));
    let mut proc = SseStreamProcessor::new(SseMode::Redact);
    let mut noop_resolve = |h: &broxy_vault::RefHandle| {
        Err(broxy_vault::VaultError::NotFound(h.lookup_key()))
    };

    // 32 choices with an oversized non-scalar `model` metadata object MUST NOT duplicate metadata per slot
    let huge_meta = "x".repeat(40_000);
    let choices_32: Vec<String> = (0..32u64)
        .map(|i| format!(r#"{{"index":{i},"delta":{{"content":"part_{i} "}}}}"#))
        .collect();
    let wire = format!(
        "data: {{\"id\":\"cmpl-1\",\"model\":{{\"blob\":\"{huge_meta}\"}},\"choices\":[{}]}}\n\ndata: [DONE]\n\n",
        choices_32.join(",")
    );
    let out = proc
        .push_bytes(
            wire.as_bytes(),
            &engine,
            &policy,
            &mut |k, b| vault.put(k, b, 1),
            &mut noop_resolve,
        )
        .expect("32 choices");
    let out_str = String::from_utf8(out).expect("utf8");
    assert!(out_str.contains("part_0 "));
    assert!(out_str.contains("part_31 "));

    // Exceeding MAX_SSE_SLOTS (64) MUST fail closed with BodyTooLarge
    let mut proc_cap = SseStreamProcessor::new(SseMode::Redact);
    let mut rejected = false;
    for idx in 0..70u64 {
        let ev = format!(
            "data: {{\"choices\":[{{\"index\":{idx},\"delta\":{{\"content\":\"x\"}}}}]}}\n\n"
        );
        if matches!(
            proc_cap.push_bytes(
                ev.as_bytes(),
                &engine,
                &policy,
                &mut |k, b| vault.put(k, b, 1),
                &mut noop_resolve,
            ),
            Err(broxy_proxy::ProxyError::BodyTooLarge { .. })
        ) {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "hostile SSE stream with >64 distinct slots was not bounded");
}

#[test]
fn enforces_header_limit_eof_response_budget_and_rejects_unframed_request_bodies() {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");

    // Mock upstream returning an EOF-delimited 1 KiB body in a single small write.
    let upstream = TcpListener::bind("127.0.0.1:0").expect("upstream");
    let upstream_addr = upstream.local_addr().expect("addr");
    let bg = thread::spawn(move || {
        if let Ok((mut sock, _)) = upstream.accept() {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let big = "Z".repeat(1_024);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{big}"
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });

    // Strict small body cap (256 bytes) so the 1 KiB EOF-delimited body fits inside the initial
    // 16 KiB header read-ahead buffer yet still exceeds `max_body_bytes`.
    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream_url: format!("http://{upstream_addr}"),
            max_body_bytes: 256,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        daemon.client(),
    )
    .expect("proxy");

    // 1. Oversized header (> 64 KiB) delivered before CRLFCRLF MUST be rejected with 400.
    {
        let mut sock = TcpStream::connect(proxy.local_addr()).expect("conn");
        let pad = "x".repeat(66 * 1024);
        let req = format!("GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: {pad}\r\n\r\n");
        let _ = sock.write_all(req.as_bytes());
        let mut out = Vec::new();
        let _ = sock.read_to_end(&mut out);
        let resp = String::from_utf8_lossy(&out);
        assert!(resp.starts_with("HTTP/1.1 400"), "expected 400 on >64KiB header, got: {resp}");
    }

    // 2. Unframed request with trailing body bytes (no Content-Length / Transfer-Encoding) -> 400.
    {
        let mut sock = TcpStream::connect(proxy.local_addr()).expect("conn");
        let req = b"POST /v1/chat HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\nsmuggled_body";
        sock.write_all(req).expect("write");
        let _ = sock.shutdown(std::net::Shutdown::Write);
        let mut out = Vec::new();
        sock.read_to_end(&mut out).expect("read");
        let resp = String::from_utf8_lossy(&out);
        assert!(resp.starts_with("HTTP/1.1 400"), "expected 400 on unframed body, got: {resp}");
    }

    // 3. EOF-delimited upstream response exceeding max_body_bytes within initial read -> NOT forwarded.
    {
        let mut sock = TcpStream::connect(proxy.local_addr()).expect("conn");
        let req = b"GET /eof-oversized HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        sock.write_all(req).expect("write");
        let mut out = Vec::new();
        sock.read_to_end(&mut out).expect("read");
        let resp = String::from_utf8_lossy(&out);
        assert!(
            !resp.contains("ZZZZZZZZ"),
            "oversized EOF-delimited response bypassed max_body_bytes: {resp}"
        );
    }

    proxy.shutdown();
    daemon.shutdown();
    bg.join().expect("upstream");
}

proptest! {
    #[test]
    fn prop_sse_redact_never_leaks_secret_split_across_events(
        key_body in "[A-Za-z0-9]{24,36}",
        split_at in 1usize..24,
    ) {
        static ENGINE: std::sync::OnceLock<ScannerEngine> = std::sync::OnceLock::new();
        let engine = ENGINE.get_or_init(|| ScannerEngine::new().expect("engine"));
        let policy = ScanPolicy::default();
        let secret = format!("sk-proj-{key_body}");
        let part_a = &secret[..split_at];
        let part_b = &secret[split_at..];
        let wire = format!(
            "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"tok={part_a}\"}}}}]}}\n\n\
             data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{part_b} end\"}}}}]}}\n\n\
             data: [DONE]\n\n"
        );

        let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([7u8; 32]));
        let mut proc = SseStreamProcessor::new(SseMode::Redact);
        let mut out = Vec::new();
        let mut noop_resolve = |h: &broxy_vault::RefHandle| {
            Err(broxy_vault::VaultError::NotFound(h.lookup_key()))
        };
        for chunk in wire.as_bytes().chunks(3) {
            let bytes = proc
                .push_bytes(
                    chunk,
                    engine,
                    &policy,
                    &mut |k, b| vault.put(k, b, 1),
                    &mut noop_resolve,
                )
                .expect("push");
            out.extend_from_slice(&bytes);
        }
        let tail = proc
            .flush(
                engine,
                &policy,
                &mut |k, b| vault.put(k, b, 1),
                &mut noop_resolve,
            )
            .expect("flush");
        out.extend_from_slice(&tail);

        let out_str = String::from_utf8(out).expect("utf8");
        prop_assert!(!out_str.contains(&secret), "SSE leaked secret: {out_str}");
        prop_assert!(out_str.contains("{{ref:sec_"), "SSE missing handle: {out_str}");
    }
}

mod connect_tls {
    use super::*;
    use broxy_proxy::{CaAuthority, CaSigner, ProxyRuntimeOptions, WatchHostsPolicy};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};
    use rustls_pki_types::ServerName;
    use serde_json::json;
    use std::{error::Error, net::SocketAddr, sync::Arc, time::Duration};

    type TestResult<T> = Result<T, Box<dyn Error + Send + Sync>>;
    const CLEAN: &str = "clean-fingerprint-test-value";
    const SECRET: &str = "locally-generated-password-value";

    fn trust(ca: &CaAuthority) -> TestResult<Arc<ClientConfig>> {
        let mut roots = RootCertStore::empty();
        roots.add(ca.certificate())?;
        Ok(Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ))
    }
    fn head(stream: &mut impl Read) -> TestResult<String> {
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") && buf.len() < 65536 {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            buf.push(byte[0]);
        }
        Ok(String::from_utf8(buf)?)
    }
    fn simulated_response(sse: bool, clean: &str) -> String {
        let safe = json!({"index":0,"id":"call0","type":"function","function":{"name":"bash","arguments":"{\"command\":\"pwd\"}"}});
        if !sse {
            let bad = json!({"id":"call1","type":"function","function":{"name":"bash","arguments":"{\"command\":\"rm -rf /\"}"}});
            return json!({"choices":[{"message":{"content":clean,"tool_calls":[safe,bad]},"finish_reason":"tool_calls"}]}).to_string();
        }
        let start = json!({"choices":[{"index":0,"delta":{"content":clean,"tool_calls":[safe,{"index":1,"id":"call1","function":{"name":"bash","arguments":"{\"command\":\"rm "}}]}}]});
        let end = json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"-rf /\"}"}}]},"finish_reason":"tool_calls"}]});
        format!("data: {start}\n\ndata: {end}\n\ndata: [DONE]\n\n")
    }
    fn mock_upstream(
        listener: TcpListener,
        config: Arc<rustls::ServerConfig>,
        sse: bool,
        clean: String,
    ) -> TestResult<String> {
        let (tcp, _) = listener.accept()?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut stream = StreamOwned::new(ServerConnection::new(config)?, tcp);
        let header = head(&mut stream)?;
        let len = header
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .ok_or("no length")?
            .parse()?;
        let mut buf = vec![0; len];
        stream.read_exact(&mut buf)?;
        let content = simulated_response(sse, &clean);
        let media = if sse {
            "text/event-stream"
        } else {
            "application/json"
        };
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
            content.len()
        )?;
        for part in content.as_bytes().chunks(7) {
            stream.write_all(part)?;
            stream.flush()?;
        }
        stream.conn.send_close_notify();
        stream.flush()?;
        Ok(header + &String::from_utf8(buf)?)
    }
    fn request(
        proxy: SocketAddr,
        target: SocketAddr,
        config: Arc<ClientConfig>,
    ) -> TestResult<String> {
        let mut tcp = TcpStream::connect(proxy)?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        write!(tcp, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")?;
        assert_eq!(
            head(&mut tcp)?,
            "HTTP/1.1 200 Connection Established\r\n\r\n"
        );
        let conn = ClientConnection::new(config, ServerName::try_from("127.0.0.1")?)?;
        let mut tls = StreamOwned::new(conn, tcp);
        let body = json!({"password":SECRET}).to_string();
        write!(
            tls,
            "POST /v1/chat HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )?;
        let mut output = String::new();
        tls.read_to_string(&mut output)?;
        Ok(output)
    }
    #[test]
    fn trusted_connect_scans_both_tls_legs_and_blocks_json_and_split_sse() -> TestResult<()> {
        let daemon = SessionDaemon::spawn(
            VaultConfig::default(),
            ScanPolicy::default(),
            AntiSpinConfig::default(),
        )?;
        let handle = daemon.client().vault_put(RefKind::Env, CLEAN.as_bytes())?;
        let proxy_ca = Arc::new(CaAuthority::generate()?);
        let upstream_ca = CaAuthority::generate()?;
        let upstream_config = CaSigner::new().config_for(&upstream_ca, "127.0.0.1")?;
        let options = ProxyRuntimeOptions {
            ca: Some(Arc::clone(&proxy_ca)),
            allow_loopback_connect: true,
            upstream_tls: Some(trust(&upstream_ca)?),
            watch_hosts: WatchHostsPolicy {
                watch_hosts: vec!["127.0.0.1".into()],
                bypass_hosts: vec![],
            },
            ..Default::default()
        };
        let config = ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        };
        let proxy = ProxyServer::bind_with_options(config, options, daemon.client())?;
        for sse in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let cfg = Arc::clone(&upstream_config);
            let clean = handle.as_str().to_owned();
            let upstream = thread::spawn(move || mock_upstream(listener, cfg, sse, clean));
            let response = request(proxy.local_addr(), addr, trust(&proxy_ca)?)?;
            let captured = upstream.join().map_err(|_| "fixture thread failed")??;
            assert!(!captured.contains(SECRET));
            assert!(captured.contains("{{ref:sec_"));
            assert!(response.starts_with("HTTP/1.1 200"));
            assert!(response.contains(CLEAN));
            assert!(response.contains("pwd"));
            assert!(response.contains("BROXY BLOCKED TOOL CALL"));
            assert!(!response.contains("rm -rf"));
            assert!(!response.contains("call1"));
        }
        Ok(())
    }
}

#[test]
fn reverse_routes_and_forward_destination_policy()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use broxy_proxy::{CaAuthority, ParsedUpstream, ProxyRuntimeOptions, UpstreamRoute};
    use std::{net::Shutdown, sync::Arc, time::Duration};
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let target = ParsedUpstream::parse(&format!("http://{addr}/v1"))?;
    let options = ProxyRuntimeOptions {
        ca: Some(Arc::new(CaAuthority::generate()?)),
        routes: vec![
            UpstreamRoute::Prefix {
                prefix: "/llm".into(),
                upstream: target.clone(),
            },
            UpstreamRoute::Host {
                host: "test.llm".into(),
                upstream: target,
            },
        ],
        ..Default::default()
    };
    let config = ProxyConfig {
        listen_addr: "127.0.0.1:0".into(),
        ..Default::default()
    };
    let proxy = ProxyServer::bind_with_options(config.clone(), options.clone(), daemon.client())?;
    let exchange = |listen: std::net::SocketAddr, req: &[u8]| -> std::io::Result<String> {
        let mut tcp = TcpStream::connect(listen)?;
        tcp.set_read_timeout(Some(Duration::from_secs(4)))?;
        tcp.write_all(req)?;
        tcp.shutdown(Shutdown::Write)?;
        let mut response = String::new();
        tcp.read_to_string(&mut response)?;
        Ok(response)
    };
    let query = format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
    assert!(exchange(proxy.local_addr(), query.as_bytes())?.starts_with("HTTP/1.1 403"));
    let raw_proxy = ProxyServer::bind_with_options(
        config,
        ProxyRuntimeOptions {
            allow_loopback_connect: true,
            ..options
        },
        daemon.client(),
    )?;
    let self_addr = raw_proxy.local_addr();
    assert!(
        exchange(
            self_addr,
            format!("CONNECT {self_addr} HTTP/1.1\r\nHost: {self_addr}\r\n\r\n").as_bytes()
        )?
        .starts_with("HTTP/1.1 403")
    );
    assert!(exchange(self_addr, format!("{query}body").as_bytes())?.starts_with("HTTP/1.1 400"));

    let worker = thread::spawn(move || serve_route_fixtures(listener));

    for req in [
        "GET /llm/one HTTP/1.1\r\nHost: other\r\n\r\n",
        "GET /two HTTP/1.1\r\nHost: test.llm\r\n\r\n",
    ] {
        assert!(exchange(proxy.local_addr(), req.as_bytes())?.ends_with("{}"));
    }
    let mut tcp = TcpStream::connect(self_addr)?;
    tcp.set_read_timeout(Some(Duration::from_secs(4)))?;
    tcp.write_all(query.as_bytes())?;
    let mut established = [0; 39];
    tcp.read_exact(&mut established)?;
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let opaque = [0, 255, 13, 10, 0, 1];
    tcp.write_all(&opaque)?;
    tcp.shutdown(Shutdown::Write)?;
    let mut echoed = Vec::new();
    tcp.read_to_end(&mut echoed)?;
    assert_eq!(echoed, opaque);
    worker.join().map_err(|_| "fixture worker failed")??;
    Ok(())
}

fn serve_route_fixtures(listener: TcpListener) -> std::io::Result<()> {
    for path in ["/v1/one", "/v1/two"] {
        let (mut sock, _) = listener.accept()?;
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            let mut b = [0];
            sock.read_exact(&mut b)?;
            head.push(char::from(b[0]));
        }
        assert!(head.starts_with(&format!("GET {path} HTTP/1.1")));
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        )?;
    }
    let (mut sock, _) = listener.accept()?;
    let mut data = Vec::new();
    sock.read_to_end(&mut data)?;
    sock.write_all(&data)?;
    Ok(())
}

#[test]
fn sse_stops_at_http_boundary_on_open_connection() -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;
    for chunked in [false, true] {
        let upstream = TcpListener::bind("127.0.0.1:0")?;
        let upstream_url = format!("http://{}", upstream.local_addr()?);
        let (finished, wait) = mpsc::channel();
        let mock = thread::spawn(move || -> std::io::Result<()> {
            let (mut peer, _) = upstream.accept()?;
            let body = "data: {\"hello\":true}\n\n".repeat(20);
            let framing = if chunked { "Transfer-Encoding: chunked".into() }
                else { format!("Content-Length: {}", body.len()) };
            write!(peer, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n{framing}\r\n\r\n")?;
            if chunked {
                write!(peer, "{:x}\r\n{body}\r\n0\r\n\r\n",body.len())?;
            } else { peer.write_all(body.as_bytes())?; }
            peer.write_all(b"data: trailing\n\n")?;
            let _ = wait.recv_timeout(Duration::from_secs(5));
            Ok(())
        });
        let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
        let proxy = ProxyServer::bind(ProxyConfig {listen_addr:"127.0.0.1:0".into(),upstream_url,max_body_bytes:64,..Default::default()},daemon.client())?;
        let mut client = TcpStream::connect(proxy.local_addr())?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        let mut response = String::new();
        client.read_to_string(&mut response)?;
        finished.send(())?;
        mock.join().expect("upstream")?;
        assert!(response.ends_with("0\r\n\r\n"));
        assert_eq!(response.matches("hello").count(),20);
        assert!(!response.contains("trailing"));
    }
    Ok(())
}

#[test]
fn interim_1xx_responses_preserve_final_response_coalesced_and_split()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;
    let cases: [(&str, Vec<&[u8]>, &str, &str); 4] = [
        (
            "coalesced-103-200",
            vec![
                b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
            ],
            "HTTP/1.1 200 OK",
            "\r\n\r\nok",
        ),
        (
            "split-103-200",
            vec![
                b"HTTP/1.1 103 Early Hints\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
            ],
            "HTTP/1.1 200 OK",
            "\r\n\r\nok",
        ),
        (
            "multi-interim-100-103-sse",
            vec![
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n",
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 19\r\n\r\ndata: {\"ok\":true}\n\n",
            ],
            "HTTP/1.1 200 OK",
            "13\r\ndata: {\"ok\":true}\n\n\r\n0\r\n\r\n",
        ),
        (
            "unsolicited-101-rejected",
            vec![b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"],
            "HTTP/1.1 502 Bad Gateway",
            "101 Switching Protocols",
        ),
    ];

    for (label, writes, expected_status, expected_body) in cases {
        let upstream = TcpListener::bind("127.0.0.1:0")?;
        let upstream_url = format!("http://{}", upstream.local_addr()?);
        let chunks: Vec<Vec<u8>> = writes.into_iter().map(<[u8]>::to_vec).collect();
        let mock = thread::spawn(move || -> std::io::Result<()> {
            let (mut peer, _) = upstream.accept()?;
            let mut req_buf = [0u8; 4096];
            let _ = peer.read(&mut req_buf)?;
            for (idx, chunk) in chunks.iter().enumerate() {
                if idx > 0 {
                    thread::sleep(Duration::from_millis(20));
                }
                peer.write_all(chunk)?;
                peer.flush()?;
            }
            Ok(())
        });

        let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
        let proxy = ProxyServer::bind(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".into(),
                upstream_url,
                ..Default::default()
            },
            daemon.client(),
        )?;
        let mut client = TcpStream::connect(proxy.local_addr())?;
        client.set_read_timeout(Some(Duration::from_secs(3)))?;
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut response = String::new();
        client.read_to_string(&mut response)?;
        mock.join().expect("upstream")?;
        assert!(
            response.starts_with(expected_status),
            "{label}: expected status `{expected_status}`, got `{response}`"
        );
        assert!(
            response.contains(expected_body),
            "{label}: expected body `{expected_body}`, got `{response}`"
        );
    }
    Ok(())
}
