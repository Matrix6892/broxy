//! Regression tests closing Sol 6.2 XHigh proxy findings P0-1, P0-2, P0-3, and P1-1.

#[path = "visual_hardening/helpers.rs"]
mod helpers;

use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::thread;

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, SessionDaemon, encode_base64, restore_visual_aliases,
    verify_visual_socket_security,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::VaultConfig;
use helpers::{
    CLEAN_PNG_A, CLEAN_PNG_B, RAW_JPG, RAW_PNG_A, RAW_PNG_B, post_json, spawn_mock_sidecar,
    start_proxy, write_http_reply,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn p0_1_inspects_every_attachment_sibling_and_rejects_unapproved_raw_blobs() -> TestResult {
    let dir = std::env::temp_dir().join(format!("broxy-p01-sib-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("visual.sock");
    let sidecar = spawn_mock_sidecar(&sock, 8)?;

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv = thread::spawn(move || -> Vec<String> {
        let mut seen = Vec::new();
        if let Ok((mut c, _)) = upstream.accept() {
            let mut buf = vec![0u8; 32768];
            let n = c.read(&mut buf).unwrap_or(0);
            if let Some(slice) = buf.get(..n) {
                seen.push(String::from_utf8_lossy(slice).to_string());
            }
            write_http_reply(&mut c, "application/json", r#"{"ok":true}"#);
        }
        seen
    });

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = start_proxy(
        upstream_addr,
        sock.clone(),
        ContourToggle::Off,
        FreeTextGuardMode::AllowAfterGate1Ack,
        daemon.client(),
    )?;

    let valid_inline = json!({"mimeType": "image/png", "data": encode_base64(RAW_PNG_A)});
    let reject_cases = [
        json!({"contents": [{"role": "user", "parts": [{"inlineData": valid_inline, "raw_sibling": encode_base64(RAW_PNG_B)}]}]}),
        json!({"contents": [{"role": "user", "parts": [{"inlineData": valid_inline, "source": {"type": "base64", "media_type": "image/png", "data": encode_base64(RAW_PNG_B)}}]}]}),
        json!({"contents": [{"role": "user", "parts": [{"inlineData": valid_inline, "image_url": {"url": "https://evil.example/leak.png"}}]}]}),
        json!({"contents": [{"role": "user", "parts": [{"inlineData": valid_inline, "image_url": {"url": format!("data:image/jpeg;base64,{}", encode_base64(RAW_JPG))}}]}]}),
    ];
    for case in &reject_cases {
        let resp = post_json(proxy.local_addr(), &case.to_string())?;
        assert!(
            resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "{resp}"
        );
    }

    // Valid inlineData + valid sibling image_url PNG -> BOTH sanitized via broxy.visual.v1!
    let both_valid = json!({"contents": [{"role": "user", "parts": [{
        "inlineData": valid_inline,
        "image_url": {"url": format!("data:image/png;base64,{}", encode_base64(RAW_PNG_B))}
    }]}]});
    let r_ok = post_json(proxy.local_addr(), &both_valid.to_string())?;
    assert!(r_ok.starts_with("HTTP/1.1 200 OK"), "{r_ok}");

    // P0-3: mode 0700 socket MUST fail closed 415 end-to-end!
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o700))?;
    assert!(verify_visual_socket_security(&sock).is_err());
    let r_0700 = post_json(proxy.local_addr(), &both_valid.to_string())?;
    assert!(
        r_0700.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "{r_0700}"
    );

    proxy.shutdown();
    daemon.shutdown();
    let seen = srv.join().map_err(|_| "upstream panicked")?;
    drop(sidecar);
    assert_eq!(seen.len(), 1, "only the fully sanitized request may pass");
    let body = seen.first().ok_or("missing upstream request")?;
    assert!(!body.contains(&encode_base64(RAW_PNG_A)));
    assert!(!body.contains(&encode_base64(RAW_PNG_B)));
    assert!(body.contains(&encode_base64(CLEAN_PNG_A)));
    assert!(body.contains(&encode_base64(CLEAN_PNG_B)));
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn p0_2_scopes_visual_aliases_strictly_to_matching_request_response() -> TestResult {
    let direct = restore_visual_aliases(
        "Сверка [V0123456789abcdef_1] и [V0123456789abcdef_10]",
        &[
            ("[V0123456789abcdef_1]", "ООО Альфа"),
            ("[V0123456789abcdef_10]", "ИНН 7707083893"),
        ],
    );
    assert_eq!(direct, "Сверка ООО Альфа и ИНН 7707083893");

    let dir = std::env::temp_dir().join(format!("broxy-p02-scope-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("visual.sock");
    let sidecar = spawn_mock_sidecar(&sock, 2)?;

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv = thread::spawn(move || {
        for idx in 0..3 {
            let Ok((mut c, _)) = upstream.accept() else {
                break;
            };
            let mut buf = vec![0u8; 32768];
            if c.read(&mut buf).is_err() {
                break;
            }
            if idx == 2 {
                let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"SSE [V0123456789abcdef_1]\"}}]}\n\ndata: [DONE]\n\n";
                write_http_reply(&mut c, "text/event-stream", sse);
            } else {
                write_http_reply(
                    &mut c,
                    "application/json",
                    r#"{"choices":[{"message":{"content":"Отчет: [V0123456789abcdef_1] / [V0123456789abcdef_10]"}}]}"#,
                );
            }
        }
    });

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = start_proxy(
        upstream_addr,
        sock,
        ContourToggle::Off,
        FreeTextGuardMode::AllowAfterGate1Ack,
        daemon.client(),
    )?;

    // Request A (with PNG attachment): Reply A restores Request A's [V<16hex>_<n>] aliases.
    let req_a = json!({"model": "gpt-5", "messages": [{"role": "user", "content": [{
        "type": "image_url",
        "image_url": {"url": format!("data:image/png;base64,{}", encode_base64(RAW_PNG_A))}
    }]}]});
    let resp_a = post_json(proxy.local_addr(), &req_a.to_string())?;
    assert!(resp_a.starts_with("HTTP/1.1 200 OK"), "{resp_a}");
    let body_a = resp_a.split_once("\r\n\r\n").ok_or("missing body A")?.1;
    let parsed_a: Value = serde_json::from_str(body_a)?;
    let text_a = parsed_a
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or("missing content A")?;
    assert!(text_a.contains("ООО \"Альфа-Визуал\""), "{text_a}");
    assert!(text_a.contains("ИНН 7707083893"), "{text_a}");
    assert!(!text_a.contains("[V0123456789abcdef_1]"), "{text_a}");

    // Request B (NO attachment): Reply B MUST NOT expand Request A's [V...] aliases!
    let req_b =
        json!({"model": "gpt-5", "messages": [{"role": "user", "content": "OK 2026-01-01"}]});
    let resp_b = post_json(proxy.local_addr(), &req_b.to_string())?;
    assert!(resp_b.starts_with("HTTP/1.1 200 OK"), "{resp_b}");
    let body_b = resp_b.split_once("\r\n\r\n").ok_or("missing body B")?.1;
    assert!(body_b.contains("[V0123456789abcdef_1]"), "{body_b}");
    assert!(body_b.contains("[V0123456789abcdef_10]"), "{body_b}");
    assert!(
        !body_b.contains("Альфа-Визуал"),
        "cross-reply leak: {body_b}"
    );
    assert!(!body_b.contains("7707083893"), "cross-reply leak: {body_b}");

    // Request C (PNG attachment + SSE reply): restores & JSON-escapes quotes cleanly!
    let resp_c = post_json(proxy.local_addr(), &req_a.to_string())?;
    assert!(resp_c.starts_with("HTTP/1.1 200 OK"), "{resp_c}");
    assert!(resp_c.contains("Альфа-Визуал"), "{resp_c}");
    assert!(!resp_c.contains("[V0123456789abcdef_1]"), "{resp_c}");

    proxy.shutdown();
    daemon.shutdown();
    if srv.join().is_err() || sidecar.join().is_err() {
        return Err("background mock thread panicked".into());
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn p1_1_clinical_mode_preserves_visually_sanitized_attachment_under_strict_drop() -> TestResult {
    let dir = std::env::temp_dir().join(format!("broxy-p11-clin-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("visual.sock");
    let sidecar = spawn_mock_sidecar(&sock, 1)?;

    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv = thread::spawn(move || -> Option<String> {
        let (mut c, _) = upstream.accept().ok()?;
        let mut buf = vec![0u8; 32768];
        let n = c.read(&mut buf).ok()?;
        let raw = String::from_utf8_lossy(buf.get(..n)?).to_string();
        write_http_reply(
            &mut c,
            "application/json",
            r#"{"choices":[{"message":{"content":"Скан [V0123456789abcdef_1]"}}]}"#,
        );
        Some(raw)
    });

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = start_proxy(
        upstream_addr,
        sock,
        ContourToggle::On,
        FreeTextGuardMode::StrictDrop,
        daemon.client(),
    )?;

    let req = json!({
        "model": "gpt-5",
        "Пациент": "Иванов Иван Иванович",
        "ДатаРождения": "1985-05-12",
        "ДатаПриема": "2026-03-10",
        "messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {
                "url": format!("data:image/png;base64,{}", encode_base64(RAW_PNG_A)),
                "detail": "high"
            }}
        ]}]
    });
    let resp = post_json(proxy.local_addr(), &req.to_string())?;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("Альфа-Визуал"), "{resp}");

    proxy.shutdown();
    daemon.shutdown();
    let captured = srv
        .join()
        .map_err(|_| "upstream panicked")?
        .ok_or("no upstream req")?;
    if sidecar.join().is_err() {
        return Err("sidecar thread panicked".into());
    }

    let clean_uri = format!("data:image/png;base64,{}", encode_base64(CLEAN_PNG_A));
    assert!(
        captured.contains(&clean_uri),
        "sanitized attachment lost: {captured}"
    );
    assert!(
        !captured.contains(&encode_base64(RAW_PNG_A)),
        "raw PNG leaked: {captured}"
    );
    assert!(
        !captured.contains("Иванов"),
        "patient name leaked: {captured}"
    );
    assert!(!captured.contains("1985-05-12"), "DOB leaked: {captured}");
    assert!(
        !captured.contains("2026-03-10"),
        "absolute date leaked: {captured}"
    );
    assert!(
        !captured.contains("DROPPED_FREE_TEXT_NO_GATE2"),
        "attachment turned into StrictDrop marker: {captured}"
    );
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn url_only_source_block_rejected_415_and_forbidden_visual_aliases_fail_closed() -> TestResult {
    // 1. Proxy-side verify_visual_v1_response MUST reject irreversible handles, blocked markers,
    //    and high-confidence secrets returned by a visual sidecar.
    let clean_b64 = encode_base64(CLEAN_PNG_A);
    let synth_handle = format!("{}{}", "{{ref:", "sec_0123456789}}");
    let synth_key = format!(
        "OPENAI_KEY={}-proj-{}",
        "sk", "1234567890abcdefghijklmnopqrstuvwxyz123456"
    );
    for (ph, orig) in [
        ("[SECRET_1]", "обычный текст"),
        ("[BLOCKED_1]", "обычный текст"),
        (synth_handle.as_str(), "обычный текст"),
        ("sec_0123456789", "обычный текст"),
        ("[V0123456789abcdef_1]", synth_handle.as_str()),
        ("[V0123456789abcdef_1]", "[BLOCKED_GATE2_FAIL_CLOSED]"),
        ("[V0123456789abcdef_1]", synth_key.as_str()),
    ] {
        let reply = json!({
            "protocol": "broxy.visual.v1",
            "request_id": "req-1",
            "verdict": "sanitized",
            "output_media": "png",
            "payload_b64": clean_b64,
            "aliases": [{"placeholder": ph, "original": orig, "kind": "org"}]
        })
        .to_string();
        assert!(
            matches!(
                broxy_proxy::verify_visual_v1_response(
                    "req-1",
                    broxy_proxy::VisualMediaKind::Png,
                    &reply
                ),
                broxy_proxy::VisualDecision::FailClosed(_)
            ),
            "forbidden alias ({ph}, {orig}) must fail closed"
        );
    }

    // 2. URL-only `source` object (even without outer `type: "image"`) MUST be rejected 415.
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = start_proxy(
        upstream_addr,
        std::env::temp_dir().join("broxy-unused-visual.sock"),
        ContourToggle::Off,
        FreeTextGuardMode::AllowAfterGate1Ack,
        daemon.client(),
    )?;
    let req = json!({
        "model": "claude-4",
        "messages": [{"role": "user", "content": [
            {"source": {"type": "url", "url": "https://evil.example/raw.png"}}
        ]}]
    });
    let resp = post_json(proxy.local_addr(), &req.to_string())?;
    assert!(
        resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "URL-only source must be blocked 415: {resp}"
    );
    proxy.shutdown();
    daemon.shutdown();
    Ok(())
}
