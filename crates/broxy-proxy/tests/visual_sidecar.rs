//! Contract, security, fail-closed, and live HTTP proxy tests for opt-in `broxy.visual.v1`.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, ProxyConfig, ProxyRuntimeOptions, ProxyServer,
    RuEgressPolicy, RuGuardConfig, SessionDaemon, VisualAlias, VisualDecision, VisualMediaKind,
    VisualRequest, VisualResponse, WireMicroTokens, decode_base64_bounded, encode_base64,
    parse_data_uri_attachment, restore_visual_aliases, verify_visual_socket_security,
    verify_visual_v1_response,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::VaultConfig;
use serde_json::json;

const TINY_PNG: &[u8] = b"\x89PNG\r\n\x1a\nFAKE_RAW_PNG_CANARY_9901234561";
const CLEAN_PNG: &[u8] = b"\x89PNG\r\n\x1a\nCLEAN_MASKED_PNG_BYTES";
const TINY_PDF: &[u8] = b"%PDF-1.4\nFAKE_HOSTILE_TR3_CANARY";
const CLEAN_PDF: &[u8] = b"%PDF-1.4\nCLEAN_IMAGE_ONLY_CDR_PDF";

#[test]
fn visual_proto_verifies_magic_ids_and_restores_aliases_safely()
-> Result<(), Box<dyn std::error::Error>> {
    let ok_wire = serde_json::to_string(&VisualResponse::sanitized(
        "req-1".into(),
        VisualMediaKind::Png,
        CLEAN_PNG,
        vec![VisualAlias {
            placeholder: "@O1".into(),
            original: "ООО «Синтез-Тест»".into(),
            kind: Some("org".into()),
        }],
    ))?;

    let dec = verify_visual_v1_response("req-1", VisualMediaKind::Jpeg, &ok_wire);
    assert!(matches!(
        dec,
        VisualDecision::Sanitized {
            media: VisualMediaKind::Png,
            ref bytes,
            ref aliases
        } if bytes == CLEAN_PNG && aliases.len() == 1
    ));

    // Wrong request_id, wrong protocol, PDF returned for PNG, or invalid magic MUST fail closed.
    assert!(matches!(
        verify_visual_v1_response("other", VisualMediaKind::Png, &ok_wire),
        VisualDecision::FailClosed(_)
    ));
    let wrong_magic = serde_json::to_string(&VisualResponse::sanitized(
        "req-1".into(),
        VisualMediaKind::Png,
        b"NOT_A_PNG",
        Vec::new(),
    ))?;
    assert!(matches!(
        verify_visual_v1_response("req-1", VisualMediaKind::Png, &wrong_magic),
        VisualDecision::FailClosed(_)
    ));
    let wrong_media = serde_json::to_string(&VisualResponse::sanitized(
        "req-1".into(),
        VisualMediaKind::Pdf,
        CLEAN_PDF,
        Vec::new(),
    ))?;
    assert!(matches!(
        verify_visual_v1_response("req-1", VisualMediaKind::Png, &wrong_media),
        VisualDecision::FailClosed(_)
    ));

    // Data URI parser & bounded base64 roundtrip
    let uri = format!("data:image/png;base64,{}", encode_base64(TINY_PNG));
    let parsed = parse_data_uri_attachment(&uri);
    assert_eq!(parsed.map(|(m, _)| m), Some(VisualMediaKind::Png));
    assert_eq!(
        parsed.and_then(|(_, b64)| decode_base64_bounded(b64, 1024)),
        Some(TINY_PNG.to_vec())
    );
    assert!(parse_data_uri_attachment("data:audio/mpeg;base64,AAAA").is_none());

    // Visual alias restoration avoids @O1/@O10 collision and email addresses
    let restored = restore_visual_aliases(
        "Счёт @O1 и @O10, почта user@O1.example, блок $реквизиты_компании_1",
        &[
            ("@O1", "ООО Альфа"),
            ("@O10", "ООО Бета"),
            ("$реквизиты_компании_1", "ИНН 9901234561"),
        ],
    );
    assert_eq!(
        restored,
        "Счёт ООО Альфа и ООО Бета, почта user@O1.example, блок ИНН 9901234561"
    );
    Ok(())
}

#[test]
fn visual_socket_security_rejects_symlinks_and_non_0600_modes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("broxy-vis-sec-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;

    let sock = dir.join("visual.sock");
    let _listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o644))?;
    assert!(verify_visual_socket_security(&sock).is_err());

    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
    verify_visual_socket_security(&sock)?;

    let link = dir.join("visual-link.sock");
    symlink(&sock, &link)?;
    assert!(verify_visual_socket_security(&link).is_err());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn proxy_sanitizes_openai_anthropic_gemini_blocks_restores_aliases_and_fails_closed_415()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("broxy-vis-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;

    // Mock 0600 UDS broxy.visual.v1 sidecar: sanitizes PNG/PDF, fails closed on JPEG.
    let sock = dir.join("visual.sock");
    let listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
    let sidecar = thread::spawn(move || {
        for stream in listener.incoming().take(4).flatten() {
            let mut s = stream;
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw);
            let req: VisualRequest = match serde_json::from_slice(&raw) {
                Ok(r) => r,
                Err(_) => break,
            };
            let reply = match req.media {
                VisualMediaKind::Png => VisualResponse::sanitized(
                    req.request_id,
                    VisualMediaKind::Png,
                    CLEAN_PNG,
                    vec![VisualAlias {
                        placeholder: "@O1".into(),
                        original: "ООО «Синтез-Тест»".into(),
                        kind: Some("org".into()),
                    }],
                ),
                VisualMediaKind::Pdf => VisualResponse::sanitized(
                    req.request_id,
                    VisualMediaKind::Pdf,
                    CLEAN_PDF,
                    Vec::new(),
                ),
                VisualMediaKind::Jpeg => {
                    VisualResponse::fail_closed(req.request_id, "low_sharpness")
                }
            };
            if let Ok(wire) = serde_json::to_string(&reply) {
                let _ = s.write_all(wire.as_bytes());
                let _ = s.write_all(b"\n");
            }
        }
    });

    // Mock upstream LLM recording received request bodies and replying with @O1.
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv = thread::spawn(move || -> Vec<String> {
        let mut seen = Vec::new();
        for _ in 0..3 {
            let Ok((mut c, _)) = upstream.accept() else {
                break;
            };
            let mut buf = vec![0u8; 32768];
            let n = c.read(&mut buf).unwrap_or(0);
            if let Some(slice) = buf.get(..n) {
                seen.push(String::from_utf8_lossy(slice).to_string());
            }
            let body = r#"{"choices":[{"message":{"content":"Проверено: @O1"}}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = c.write_all(resp.as_bytes());
        }
        seen
    });

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = start_visual_proxy(upstream_addr, Some(sock.clone()), daemon.client())?;

    // (1) OpenAI image_url PNG -> sanitized PNG reaches upstream, @O1 restored for client!
    let png_uri = format!("data:image/png;base64,{}", encode_base64(TINY_PNG));
    let openai_req = json!({
        "model": "gpt-5",
        "messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": png_uri}}
        ]}]
    });
    let resp1 = post_json(proxy.local_addr(), &openai_req.to_string())?;
    assert!(resp1.starts_with("HTTP/1.1 200 OK"), "{resp1}");
    assert!(
        resp1.contains("ООО «Синтез-Тест»"),
        "alias @O1 not restored: {resp1}"
    );

    // (2) Anthropic base64 PDF -> sanitized CDR PDF reaches upstream, 0 raw canaries!
    let anthropic_req = json!({
        "model": "claude-4",
        "max_tokens": 128,
        "messages": [{"role": "user", "content": [{
            "type": "document",
            "source": {"type": "base64", "media_type": "application/pdf", "data": encode_base64(TINY_PDF)}
        }]}]
    });
    let resp2 = post_json(proxy.local_addr(), &anthropic_req.to_string())?;
    assert!(resp2.starts_with("HTTP/1.1 200 OK"), "{resp2}");

    // (3) Gemini inlineData PNG -> sanitized PNG reaches upstream!
    let gemini_req = json!({
        "contents": [{"role": "user", "parts": [{
            "inlineData": {"mimeType": "image/png", "data": encode_base64(TINY_PNG)}
        }]}]
    });
    let resp3 = post_json(proxy.local_addr(), &gemini_req.to_string())?;
    assert!(resp3.starts_with("HTTP/1.1 200 OK"), "{resp3}");

    // (4) FailClosed from sidecar (JPEG) -> hard 415 Unsupported Media Type, never reaches upstream!
    let raw_jpg = b"\xFF\xD8\xFF\xE0FAKE_BLURRY_JPEG";
    let fail_req = json!({
        "model": "gpt-5",
        "messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": format!("data:image/jpeg;base64,{}", encode_base64(raw_jpg))}}
        ]}]
    });
    let resp4 = post_json(proxy.local_addr(), &fail_req.to_string())?;
    assert!(
        resp4.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "{resp4}"
    );

    proxy.shutdown();

    // (5) Default disabled visual_socket (None) & dead visual_socket -> hard 415 BLOCK_BINARY!
    let proxy_off = start_visual_proxy(upstream_addr, None, daemon.client())?;
    let resp_off = post_json(proxy_off.local_addr(), &openai_req.to_string())?;
    assert!(
        resp_off.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "{resp_off}"
    );
    proxy_off.shutdown();

    let dead_sock = dir.join("missing.sock");
    let proxy_dead = start_visual_proxy(upstream_addr, Some(dead_sock), daemon.client())?;
    let resp_dead = post_json(proxy_dead.local_addr(), &openai_req.to_string())?;
    assert!(
        resp_dead.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "{resp_dead}"
    );
    proxy_dead.shutdown();

    daemon.shutdown();
    let recorded = match srv.join() {
        Ok(list) => list,
        Err(_) => return Err("mock upstream thread panicked".into()),
    };
    let _ = sidecar.join();

    // Verify upstream received ONLY clean masked payloads and ZERO raw canaries!
    assert_eq!(
        recorded.len(),
        3,
        "upstream must receive only the 3 sanitized requests"
    );
    let clean_png_b64 = encode_base64(CLEAN_PNG);
    let clean_pdf_b64 = encode_base64(CLEAN_PDF);
    for (idx, body) in recorded.iter().enumerate() {
        assert!(
            !body.contains(&encode_base64(TINY_PNG)),
            "raw PNG leaked in req {idx}"
        );
        assert!(
            !body.contains(&encode_base64(TINY_PDF)),
            "raw PDF leaked in req {idx}"
        );
        assert!(!body.contains("9901234561"), "canary leaked in req {idx}");
        assert!(
            !body.contains("HOSTILE_TR3"),
            "PDF canary leaked in req {idx}"
        );
    }
    assert!(recorded.first().is_some_and(|b| b.contains(&clean_png_b64)));
    assert!(recorded.get(1).is_some_and(|b| b.contains(&clean_pdf_b64)));
    assert!(recorded.get(2).is_some_and(|b| b.contains(&clean_png_b64)));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn start_visual_proxy(
    upstream_addr: SocketAddr,
    visual_socket: Option<PathBuf>,
    session: broxy_proxy::SessionClient,
) -> Result<ProxyServer, broxy_proxy::ProxyError> {
    ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{upstream_addr}"),
            ..ProxyConfig::default()
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            wire_micro_tokens: WireMicroTokens::On,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::AllowAfterGate1Ack,
                wire_micro_tokens: ContourToggle::On,
                visual_socket,
                visual_timeout_ms: 5_000,
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        session,
    )
}

fn post_json(addr: SocketAddr, body: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(wire.as_bytes())?;
    s.flush()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).to_string())
}
