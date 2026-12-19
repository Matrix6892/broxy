//! End-to-end proxy tests for RU-152FZ sovereign egress enforcement, fail-closed binary
//! PHI rejection, and strictly append-only wire micro-token round-trips (`@H1` <-> `{{ref:...}}`).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    ProxyConfig, ProxyRuntimeOptions, ProxyServer, RuEgressPolicy, SessionDaemon, WireMicroTokens,
    wire_system_prompt_primer,
};
use broxy_scanner::{RehydratePolicy, ScanPolicy};
use broxy_vault::VaultConfig;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn ru_sovereign_policy_allows_rf_and_local_hosts_and_blocks_foreign_clouds() {
    let policy = RuEgressPolicy::RuSovereign {
        allow_hosts: vec!["medgemma.clinic.ru".to_string(), "*.lan.bank".to_string()],
    };
    for allowed in [
        "127.0.0.1",
        "::1",
        "localhost",
        "10.0.12.4",
        "192.168.1.55",
        "vllm.local",
        "gigachat.devices.sberbank.ru",
        "llm.api.cloud.yandex.net",
        "foundation-models.api.cloud.yandex.net",
        "api.cloud.ru",
        "medgemma.clinic.ru",
        "llm.lan.bank",
    ] {
        assert!(
            policy.check_egress_host(allowed).is_ok(),
            "expected sovereign allow for {allowed}"
        );
    }

    for blocked in [
        "api.openai.com",
        "api.openai.com.",
        "API.ANTHROPIC.COM",
        "generativelanguage.googleapis.com",
        "openrouter.ai",
        "api.deepseek.com",
        "evil-medgemma.clinic.ru",
        "",
    ] {
        assert!(
            policy.check_egress_host(blocked).is_err(),
            "expected sovereign block for {blocked}"
        );
    }
    assert!(wire_system_prompt_primer().contains("@O=ООО"));
}

#[test]
fn ru_sovereign_blocks_foreign_upstream_and_connect_with_403_before_dial() -> TestResult {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: "https://api.openai.com".into(),
            max_body_bytes: 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuSovereign {
                allow_hosts: Vec::new(),
            },
            ..Default::default()
        },
        daemon.client(),
    )?;

    // 1. Direct reverse-proxy request to foreign upstream MUST fail closed with 403.
    let resp = send_raw(
        proxy.local_addr(),
        "POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )?;
    assert!(
        resp.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 Forbidden, got: {resp}"
    );
    assert!(resp.contains("ru-sovereign"));

    // 2. CONNECT tunnel to foreign LLM host MUST also fail closed with 403 before dialing.
    let connect_resp = send_raw(
        proxy.local_addr(),
        "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
    )?;
    assert!(
        connect_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 Forbidden on CONNECT, got: {connect_resp}"
    );

    proxy.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn ru_compliance_blocks_pdf_binary_and_roundtrips_append_only_micro_tokens() -> TestResult {
    // Echo mock upstream capturing outbound wire JSON and returning the same JSON body.
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let mock = thread::spawn(move || -> Vec<String> {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let Ok((mut conn, _)) = upstream.accept() else {
                break;
            };
            let _t = conn.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = vec![0u8; 8192];
            let n = conn.read(&mut buf).unwrap_or(0);
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = raw
                .split_once("\r\n\r\n")
                .map_or_else(String::new, |(_, b)| b.to_string());
            seen.push(body.clone());
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _w = conn.write_all(reply.as_bytes());
        }
        seen
    });

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{upstream_addr}"),
            max_body_bytes: 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuSovereign {
                allow_hosts: Vec::new(),
            },
            wire_micro_tokens: WireMicroTokens::On,
            ..Default::default()
        },
        daemon.client(),
    )?;

    // 1. Outbound PDF disguised as text/plain MUST be rejected 415 fail-closed!
    let pdf_body = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n";
    let pdf_req = format!(
        "POST /v1/files HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        pdf_body.len(),
        pdf_body
    );
    let pdf_resp = send_raw(proxy.local_addr(), &pdf_req)?;
    assert!(
        pdf_resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "expected 415 for PDF payload, got: {pdf_resp}"
    );

    // 2. Turn 1 & Turn 2 with a 64-hex SHA-256 hash: upstream sees `@H1` (NOT raw hash or verbose handle),
    //    both turns reuse the exact same `@H1` (Prompt-Cache stable!), and client receives canonical handle.
    let hash = "d7b9209a1725087d5e3840ef0b4004638f587bfa0c978e54dc10316e22b40046";
    let body_t1 = format!(r#"{{"prompt":"check {hash}"}}"#);
    let req_t1 = format!(
        "POST /v1/chat HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body_t1.len(),
        body_t1
    );
    let resp_t1 = send_raw(proxy.local_addr(), &req_t1)?;
    assert!(resp_t1.starts_with("HTTP/1.1 200 OK"), "t1 failed: {resp_t1}");
    assert!(
        resp_t1.contains(hash),
        "clean sha handle should rehydrate back to client after wire decode: {resp_t1}"
    );

    let body_t2 = format!(r#"{{"prompt":"turn2 still {hash}"}}"#);
    let req_t2 = format!(
        "POST /v1/chat HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body_t2.len(),
        body_t2
    );
    let resp_t2 = send_raw(proxy.local_addr(), &req_t2)?;
    assert!(resp_t2.starts_with("HTTP/1.1 200 OK"), "t2 failed: {resp_t2}");

    proxy.shutdown();
    daemon.shutdown();

    let seen = mock.join().map_err(|_| "mock upstream panicked")?;
    assert_eq!(seen.len(), 2);
    assert!(seen[0].contains("@H1"), "upstream T1 must see @H1: {}", seen[0]);
    assert!(seen[1].contains("@H1"), "upstream T2 must reuse @H1: {}", seen[1]);
    assert!(!seen[0].contains(hash), "raw hash leaked to upstream");
    assert!(!seen[0].contains("ref:sha_"), "verbose handle was not compacted");
    Ok(())
}

fn send_raw(addr: std::net::SocketAddr, request: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let mut buf = Vec::new();
    let _n = stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}
