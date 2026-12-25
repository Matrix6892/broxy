use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    IpcRequest, IpcResponse, IpcServer, SessionDaemon, SessionId, SessionScope,
    send_check_token_request, send_scoped_ipc_request,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::{RefKind, VaultConfig};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

#[test]
fn ipc_vault_leak_check_returns_lines_only_and_enforces_rate_and_size_limits() {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let client = daemon.client();

    let secret = "MyCorp-Private-Vault-Token-7741!";
    let handle = client
        .vault_put(RefKind::Secret, secret.as_bytes())
        .expect("vault put");

    // Exact match returns line number only, never secret bytes or handle ID.
    let doc = format!("clean line\nlet k = \"{secret}\";\n");
    let resp = client
        .handle_ipc(IpcRequest::CheckVaultLeaks { text: doc })
        .expect("ipc check");
    assert_eq!(resp, IpcResponse::VaultLeaks { lines: vec![2] });
    let wire = serde_json::to_string(&resp).expect("serialize");
    assert!(!wire.contains(secret));
    assert!(!wire.contains(handle.as_str()));
    assert!(!format!("{resp:?}").contains(secret));

    // Prefix probe returns empty lines (anti-oracle).
    let probe = client
        .handle_ipc(IpcRequest::CheckVaultLeaks {
            text: "MyCorp-Private-Vault-Token-7741".into(),
        })
        .expect("ipc probe");
    assert_eq!(probe, IpcResponse::VaultLeaks { lines: vec![] });

    // Oversized payload is rejected before hitting the vault.
    let huge = client
        .handle_ipc(IpcRequest::CheckVaultLeaks {
            text: "a".repeat(2 * 1024 * 1024 + 1),
        })
        .expect("ipc huge");
    assert!(matches!(huge, IpcResponse::Error { .. }));

    // Rate limit trips after 60 requests within the 60s window (2 already consumed above).
    let mut tripped = false;
    for _ in 0..65 {
        let r = client
            .handle_ipc(IpcRequest::CheckVaultLeaks {
                text: "benign line".into(),
            })
            .expect("ipc rate");
        if matches!(r, IpcResponse::Error { ref message, .. } if message.contains("rate limit")) {
            tripped = true;
            break;
        }
    }
    assert!(tripped, "expected vault leak check rate limit to trip");
}

#[test]
fn check_only_token_checks_scoped_vault_cannot_escalate_and_revokes_on_burn() {
    let dir = std::env::temp_dir().join(format!("broxy-check-tok-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let sock = dir.join("broxy.sock");
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let sid = SessionId::parse("bxs_0123456789abcdef0123456789abcdef").expect("sid");
    let scoped = daemon.client().with_scope(SessionScope::Scoped(sid.clone()));
    let secret = "Scoped-Only-Secret-Token-4412!";
    let _ = scoped
        .vault_put(RefKind::Secret, secret.as_bytes())
        .expect("put");
    let _ipc = IpcServer::bind(sock.clone(), daemon.client()).expect("bind");

    let IpcResponse::CheckToken { token } =
        send_scoped_ipc_request(&sock, &sid, &IpcRequest::MintCheckToken).expect("mint")
    else {
        panic!("expected CheckToken response");
    };
    assert!(token.as_str().starts_with("bxc:"));
    assert_eq!(format!("{token:?}"), "CheckToken([REDACTED])");

    // Works for CheckVaultLeaks on the scoped session (including .env unquoted!).
    let hit = send_check_token_request(&sock, &token, format!("SECRET={secret}\n"))
        .expect("check token");
    assert_eq!(hit, IpcResponse::VaultLeaks { lines: vec![1] });

    // Attempting to smuggle any other op with `check_token` is rejected by schema.
    let mut stream = UnixStream::connect(&sock).expect("connect");
    let forged = format!("{{\"check_token\":\"{}\",\"op\":\"stats\"}}\n", token.as_str());
    stream.write_all(forged.as_bytes()).expect("write");
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).expect("read");
    assert!(reply.contains("\"error\""), "forged op must be rejected: {reply}");

    // Using `check_token` as a `session_id` is also rejected.
    let mut stream2 = UnixStream::connect(&sock).expect("connect");
    let forged2 = format!(
        "{{\"session_id\":\"{}\",\"request\":{{\"op\":\"stats\"}}}}\n",
        token.as_str()
    );
    stream2.write_all(forged2.as_bytes()).expect("write");
    let mut reply2 = String::new();
    BufReader::new(stream2).read_line(&mut reply2).expect("read");
    assert!(reply2.contains("\"error\""), "check_token as session_id must fail: {reply2}");

    // Burning the scoped session immediately revokes its check tokens.
    let burned = send_scoped_ipc_request(&sock, &sid, &IpcRequest::Burn).expect("burn");
    assert!(matches!(burned, IpcResponse::Burned { .. }));
    let after_burn = send_check_token_request(&sock, &token, format!("SECRET={secret}\n"))
        .expect("check after burn");
    assert!(matches!(after_burn, IpcResponse::Error { .. }));
    drop(_ipc);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expired_scoped_session_revokes_check_token_even_after_same_id_recreation() {
    let daemon = SessionDaemon::spawn(
        VaultConfig {
            ttl_ms: 40,
            ..VaultConfig::default()
        },
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let sid = SessionId::parse("bxs_fedcba9876543210fedcba9876543210").expect("sid");
    let scoped = daemon.client().with_scope(SessionScope::Scoped(sid));
    let _ = scoped
        .vault_put(RefKind::Secret, b"Old-Namespace-Secret-1111!")
        .expect("put old");
    let IpcResponse::CheckToken { token } = scoped
        .handle_ipc(IpcRequest::MintCheckToken)
        .expect("mint")
    else {
        panic!("expected CheckToken");
    };

    // Wait past the 40ms scoped session TTL; token must NOT recreate the session or match a new one.
    std::thread::sleep(std::time::Duration::from_millis(80));
    let k = concat!("SEC", "RET");
    let after_expiry = daemon
        .client()
        .check_with_token(token.clone(), format!("{k}=Old-Namespace-Secret-1111!\n"))
        .expect("check after expiry");
    assert!(matches!(after_expiry, IpcResponse::Error { .. }));

    // Recreate a new namespace under the exact same SessionId with a new fixture value.
    let new_val = concat!("New-Namespace-", "Secret-2222!");
    let _ = scoped
        .vault_put(RefKind::Secret, new_val.as_bytes())
        .expect("put new");
    let stale_probe = daemon
        .client()
        .check_with_token(token, format!("{k}={new_val}\n"))
        .expect("stale check");
    assert!(
        matches!(stale_probe, IpcResponse::Error { .. }),
        "old namespace token must never authorize checks on recreated session: {stale_probe:?}"
    );
}
