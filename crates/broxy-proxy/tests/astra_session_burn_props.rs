//! Class-level property & live E2E tests closing Astra P0-07, P0-10, P2-01, and P2-03:
//! - Strict token boundaries prevent `abc@P1.example` alias collisions.
//! - Bounded alias capacity and checked counters never collide or grow unbounded.
//! - Proxy, ContourGateway (via DaemonIpc), and `IpcRequest::Burn` share ONE authoritative
//!   session ledger: contour `@O1`/`@P1` passes cleanly through proxy (never `@@O1`), and
//!   `broxy burn` atomically invalidates every pre-burn alias before returning.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use broxy_contour::GuardProfile;
use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    ContourBackend, ContourGateway, ContourGatewayConfig, ContourGuardConfig, ContourToggle,
    FreeTextGuardMode, IpcRequest, IpcResponse, IpcServer, ProxyConfig, ProxyRuntimeOptions,
    ProxyServer, RuEgressPolicy, RuGuardConfig, SessionDaemon, SessionTokenAliaser,
    WireMicroTokens, read_contour_key_file, send_ipc_request, write_contour_key_file,
};
use broxy_scanner::{RehydratePolicy, ScanPolicy};
use broxy_vault::{RefHandle, RefKind, SinkId, VaultConfig};
use proptest::prelude::*;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]

    #[test]
    fn prop_alias_never_expands_inside_emails_paths_or_identifiers_and_enforces_capacity(
        local_part in "[a-z]{2,8}",
        domain in "[a-z]{2,8}",
        hex_a in "[0-9a-f]{8}",
    ) {
        let mut aliaser = SessionTokenAliaser::with_capacity(4);
        let h = RefHandle::build(RefKind::Pii, &hex_a, b"Ivanov").expect("handle");
        let canonical = format!("[ФизЛицо:{}]", h.as_str());
        let encoded = aliaser.encode(&canonical).expect("encode");
        prop_assert_eq!(&encoded, "@P1");

        // P0-10: Email-like, left-attached, or right-attached identifiers MUST NOT expand @P1!
        for attached in [
            format!("{local_part}@P1.{domain}"),
            format!("{local_part}@P1"),
            format!("@P1.{domain}"),
        ] {
            prop_assert_eq!(aliaser.decode(&attached), attached.clone(), "email alias expanded");
            prop_assert_eq!(
                aliaser.decode_strict_for_sink(&attached).expect("attached safe"),
                attached
            );
        }

        // Escaped literal @@P1 decodes to literal @P1, never to canonical PII!
        prop_assert_eq!(aliaser.decode("@@P1"), "@P1");

        // Bounded standalone @P1 decodes back to canonical token.
        prop_assert_eq!(aliaser.decode("client @P1 ok"), format!("client {canonical} ok"));

        // Already-live @P1 re-encoded in same session stays @P1 (never @@P1!).
        prop_assert_eq!(aliaser.encode("ref @P1 ok").expect("re-encode"), "ref @P1 ok");

        // Burn clears everything and strict sink decode rejects pre-burn @P1 fail-closed!
        aliaser.clear_and_zeroize();
        prop_assert!(aliaser.is_empty());
        prop_assert!(aliaser.decode_strict_for_sink("@P1").is_err());

        // P2-01: Exceeding capacity fails closed instead of wrapping/colliding.
        for i in 0u32..4 {
            let hi = RefHandle::build(RefKind::Pii, &format!("{i:08x}"), b"x").expect("h");
            let tok = format!("[ФизЛицо:{}]", hi.as_str());
            prop_assert!(aliaser.encode(&tok).is_ok());
        }
        let overflow_h = RefHandle::build(RefKind::Pii, "deadbeef", b"y").expect("h");
        let overflow_tok = format!("[ФизЛицо:{}]", overflow_h.as_str());
        prop_assert!(aliaser.encode(&overflow_tok).is_err());
    }
}

#[test]
fn live_shared_daemon_contour_proxy_continuity_and_atomic_burn()
-> Result<(), Box<dyn std::error::Error>> {
    // Reproduces & proves closed Astra's exact P0-07 two-component workflow:
    // 1C mock <-> ContourGateway (DaemonIpc) <-> Shared SessionDaemon/ProxyServer <-> Cloud mock
    let dir = std::env::temp_dir().join(format!("broxy-p007-burn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let sock_path = dir.join("proxy.sock");

    let mock_1c = TcpListener::bind("127.0.0.1:0")?;
    let mock_1c_addr = mock_1c.local_addr()?;
    let srv_1c = thread::spawn(move || -> Vec<String> {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let Ok((mut c, _)) = mock_1c.accept() else { break };
            let mut buf = [0u8; 8192];
            let n = c.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            seen.push(req.clone());
            let body = if req.starts_with("GET ") {
                r#"{"value":[{"Контрагент":"ООО «Полюс»","ФизЛицо":"Соколов Петр Сергеевич"}]}"#
            } else {
                r#"{"Posted":false,"status":"saved"}"#
            };
            let w = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = c.write_all(w.as_bytes());
        }
        seen
    });

    let mock_cloud = TcpListener::bind("127.0.0.1:0")?;
    let mock_cloud_addr = mock_cloud.local_addr()?;
    let srv_cloud = thread::spawn(move || -> String {
        let Ok((mut c, _)) = mock_cloud.accept() else { return String::new() };
        let mut buf = [0u8; 8192];
        let n = c.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let body = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
        let w = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = c.write_all(w.as_bytes());
        req
    });

    let daemon = SessionDaemon::spawn(VaultConfig::default(), ScanPolicy::default(), AntiSpinConfig::default())?;
    let ipc = IpcServer::bind(sock_path.clone(), daemon.client())?;
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{mock_cloud_addr}"),
            max_body_bytes: 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            wire_micro_tokens: WireMicroTokens::On,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::StrictDrop,
                wire_micro_tokens: ContourToggle::On,
                authorized_sinks: vec!["1c-odata-local".into()],
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        daemon.client(),
    )?;
    let contour_key = proxy.contour_token().ok_or("missing contour token")?.clone();
    write_contour_key_file(&sock_path, &contour_key)?;
    let loaded = read_contour_key_file(&sock_path)?;

    let contour = ContourGateway::bind_with_backend(
        ContourGatewayConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{mock_1c_addr}"),
            sink_id: SinkId::parse("1c-odata-local")?,
            guard: ContourGuardConfig {
                profile: GuardProfile::DraftOnly,
                ..ContourGuardConfig::default()
            },
            max_body_bytes: 1024 * 1024,
            caller_token: None,
        },
        ContourBackend::DaemonIpc {
            socket: sock_path.clone(),
            token: loaded,
        },
    )?;

    // Step 1: Agent reads 1C via ContourGateway -> gets @O1 and @P1.
    let read = send_http(
        contour.local_addr(),
        "GET /Catalog_Контрагенты?$top=5 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )?;
    let body = read.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let parsed: serde_json::Value = serde_json::from_str(body)?;
    let org_tok = parsed["value"][0]["Контрагент"].as_str().ok_or("org_tok")?;
    let fio_tok = parsed["value"][0]["ФизЛицо"].as_str().ok_or("fio_tok")?;
    assert_eq!(org_tok, "@O1");
    assert_eq!(fio_tok, "@P1");

    // Step 2: Agent sends @O1 @P1 through ProxyServer -> cloud receives @O1 @P1 (NOT @@O1 @@P1!).
    let cloud_body = format!(r#"{{"model":"gpt-5","messages":[{{"role":"user","content":"{org_tok} {fio_tok} 60.01"}}]}}"#);
    let _cloud_resp = send_http(proxy.local_addr(), &post_wire("/v1/chat/completions", &cloud_body))?;

    // Step 3: Agent posts draft BEFORE burn -> 1C receives real Russian names.
    let draft = format!(r#"{{"Posted":false,"Контрагент":"{org_tok}","ФизЛицо":"{fio_tok}"}}"#);
    let pre_burn = send_http(contour.local_addr(), &post_wire("/Document_АктСверки", &draft))?;
    assert!(pre_burn.starts_with("HTTP/1.1 200 OK"), "pre_burn: {pre_burn}");

    // Step 4: User runs `broxy burn` over IPC -> atomically burns Vault + RU Guard + AliasLedger!
    let burn_reply = send_ipc_request(&sock_path, &IpcRequest::Burn)?;
    assert!(matches!(burn_reply, IpcResponse::Burned { .. }), "burn failed: {burn_reply:?}");

    // Step 5: Agent resubmits the exact same draft AFTER burn -> MUST fail closed with 403!
    let post_burn = send_http(contour.local_addr(), &post_wire("/Document_АктСверки", &draft))?;
    assert!(post_burn.starts_with("HTTP/1.1 403 Forbidden"), "P0-07 post-burn resolved!: {post_burn}");

    contour.shutdown();
    proxy.shutdown();
    ipc.shutdown();
    daemon.shutdown();
    let _ = std::fs::remove_dir_all(&dir);

    let cloud_seen = srv_cloud.join().map_err(|_| "cloud panicked")?;
    assert!(cloud_seen.contains("@O1 @P1") && !cloud_seen.contains("@@O1"), "cloud saw escaped tokens: {cloud_seen}");
    let one_c_seen = srv_1c.join().map_err(|_| "1c panicked")?;
    assert_eq!(one_c_seen.len(), 2, "post-burn request must never reach 1C");
    assert!(one_c_seen[1].contains("ООО «Полюс»") && one_c_seen[1].contains("Соколов Петр Сергеевич"));
    Ok(())
}

fn post_wire(path: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn send_http(addr: SocketAddr, wire: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.write_all(wire.as_bytes())?;
    s.flush()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).to_string())
}
