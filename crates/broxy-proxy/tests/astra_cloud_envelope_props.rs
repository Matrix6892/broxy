//! Class-level property & live black-box tests closing Astra P0-01, P0-02, P0-03, P0-04,
//! P0-05, P1-03, P1-06, and P1-08 across OpenAI Chat/Responses, Anthropic, Gemini, and DeepSeek.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use broxy_ops::AntiSpinConfig;
use broxy_proxy::domain::cloud_wire::{
    detect_encoded_binary_str, filter_ru_cloud_request_headers, validate_ru_cloud_url,
};
use broxy_proxy::{
    CaAuthority, ContourToggle, DROPPED_FREE_TEXT_MARKER, FreeTextGuardMode, ProxyConfig,
    ProxyRuntimeOptions, ProxyServer, RuEgressPolicy, RuGuardActor, RuGuardConfig, SessionDaemon,
    ToolGuardPolicy, WatchHostsPolicy, WireMicroTokens,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::VaultConfig;
use proptest::prelude::*;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

fn valid_inn10(prefix: [u8; 9]) -> String {
    let weights = [2u32, 4, 10, 3, 5, 9, 4, 6, 8];
    let mut digits = [0u8; 10];
    let mut sum = 0u32;
    for i in 0..9 {
        digits[i] = prefix[i] % 10;
        if i == 0 && digits[i] == 0 {
            digits[i] = 7;
        }
        sum += u32::from(digits[i]) * weights[i];
    }
    digits[9] = u8::try_from((sum % 11) % 10).unwrap_or(0);
    digits.iter().map(|d| char::from(b'0' + *d)).collect()
}

fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(char::from(TABLE[usize::from(b0 >> 2)]));
        out.push(char::from(TABLE[usize::from(((b0 & 3) << 4) | (b1 >> 4))]));
        out.push(if chunk.len() > 1 { char::from(TABLE[usize::from(((b1 & 15) << 2) | (b2 >> 6))]) } else { '=' });
        out.push(if chunk.len() > 2 { char::from(TABLE[usize::from(b2 & 63)]) } else { '=' });
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(128)))]

    #[test]
    fn prop_strict_drop_closes_all_frontier_chat_schemas_and_stringified_tool_args(
        surname in "[А-Я][а-я]{4,9}",
        project in "[А-Я][а-я]{4,9}",
        margin in 10u8..95u8,
    ) {
        let mut actor = RuGuardActor::spawn(
            RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::StrictDrop,
                wire_micro_tokens: ContourToggle::On,
                ..RuGuardConfig::default()
            },
            VaultConfig::default(),
        ).expect("actor");
        let client = actor.client();
        let secret = format!("{surname} согласовал {project} с маржой {margin}%");

        let payloads = [
            // OpenAI Chat Completions & DeepSeek
            serde_json::json!({"model":"gpt-5","messages":[{"role":"user","content": secret}]}),
            // OpenAI Responses API
            serde_json::json!({"model":"gpt-5","input":[{"role":"user","content":[{"type":"input_text","text": secret}]}]}),
            // Anthropic Messages API
            serde_json::json!({"model":"claude-4","max_tokens":128,"messages":[{"role":"user","content":[{"type":"text","text": secret}]}]}),
            // Google Gemini generateContent
            serde_json::json!({"contents":[{"role":"user","parts":[{"text": secret}]}]}),
            // Stringified tool arguments containing Комментарий
            serde_json::json!({"model":"gpt-5","messages":[{"role":"assistant","tool_calls":[{"function":{"name":"post","arguments": serde_json::json!({"Комментарий": secret}).to_string()}}]}]}),
        ];

        for payload in payloads {
            let wire = serde_json::to_vec(&payload).expect("json");
            let out = String::from_utf8(client.redact_outbound_json(wire).expect("redact")).expect("utf8");
            prop_assert!(!out.contains(&surname), "surname leaked: {out}");
            prop_assert!(!out.contains(&project), "project leaked: {out}");
            prop_assert!(out.contains(DROPPED_FREE_TEXT_MARKER), "missing StrictDrop marker: {out}");
        }
        actor.shutdown();
    }

    #[test]
    fn prop_base64_multimodal_attachments_always_rejected(
        magic_idx in 0u8..4u8,
        tail in proptest::collection::vec(any::<u8>(), 16..48),
    ) {
        let header: &[u8] = match magic_idx {
            0 => b"%PDF-1.7\n",
            1 => b"\x89PNG\r\n\x1a\n",
            2 => b"\xFF\xD8\xFF\xE0",
            _ => b"PK\x03\x04",
        };
        let mut raw = header.to_vec();
        raw.extend_from_slice(&tail);
        let b64 = b64_encode(&raw);
        prop_assert!(detect_encoded_binary_str(&b64).is_some());

        let mut actor = RuGuardActor::spawn(
            RuGuardConfig {
                enabled: ContourToggle::On,
                ..RuGuardConfig::default()
            },
            VaultConfig::default(),
        ).expect("actor");
        let client = actor.client();

        for payload in [
            serde_json::json!({"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url": format!("data:image/png;base64,{b64}")}}]}]}),
            serde_json::json!({"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data": b64}}]}]}),
            serde_json::json!({"contents":[{"parts":[{"inlineData":{"mimeType":"application/pdf","data": b64}}]}]}),
            serde_json::json!({"custom_blob": b64}),
        ] {
            let res = client.redact_outbound_json(serde_json::to_vec(&payload).expect("json"));
            prop_assert!(res.is_err(), "attachment must be rejected: {payload}");
        }
        actor.shutdown();
    }

    #[test]
    fn prop_numeric_inn_dynamic_keys_and_spoofed_safe_or_model_fields_never_leak(
        inn_seed in any::<[u8; 9]>(),
        person_key in "[А-Я][а-я]{4,9}",
    ) {
        let inn_str = valid_inn10(inn_seed);
        let inn_num: u64 = inn_str.parse().expect("u64 inn");
        let mut actor = RuGuardActor::spawn(
            RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::StrictDrop,
                wire_micro_tokens: ContourToggle::On,
                dictionary_entities: vec![(broxy_ru_pii::RuEntityKind::EmployeeName, format!("{person_key} Иван"))],
                ..RuGuardConfig::default()
            },
            VaultConfig::default(),
        ).expect("actor");
        let client = actor.client();

        let payload = serde_json::json!({
            "model": format!("Иван ИНН {inn_str}"),
            "ИНН": inn_num,
            "СтавкаНДС": format!("ИНН {inn_str}"),
            "СчетДт": "60.01",
            format!("ключ_{inn_str}"): 42,
        });
        let out = String::from_utf8(
            client.redact_outbound_json(serde_json::to_vec(&payload).expect("json")).expect("redact")
        ).expect("utf8");
        prop_assert!(!out.contains(&inn_str), "INN leaked through number/key/spoofed field: {out}");
        prop_assert!(out.contains("60.01"), "valid chart-of-accounts lost: {out}");
        actor.shutdown();
    }

    #[test]
    fn prop_url_and_header_allowlist_strip_custom_headers_and_reject_pii_urls(
        inn_seed in any::<[u8; 9]>(),
        custom_val in "[A-Za-z0-9]{4,16}",
    ) {
        let inn = valid_inn10(inn_seed);
        let bad_url = format!("/v1/chat?inn={inn}");
        prop_assert!(validate_ru_cloud_url(&bad_url).is_err());
        prop_assert!(validate_ru_cloud_url("/v1/chat?note=%2520").is_err());
        prop_assert!(validate_ru_cloud_url("/v1/chat/completions").is_ok());

        let filtered = filter_ru_cloud_request_headers(&[
            ("Host".into(), "api.openai.com".into()),
            ("Content-Type".into(), "application/json".into()),
            ("X-Customer-Note".into(), custom_val.clone()),
            ("Cookie".into(), "session=secret".into()),
        ]);
        prop_assert!(filtered.iter().all(|(k, _)| !k.eq_ignore_ascii_case("x-customer-note")));
        prop_assert!(filtered.iter().all(|(k, _)| !k.eq_ignore_ascii_case("cookie")));
    }
}

#[test]
fn live_connect_blocks_unwatched_host_and_sse_matches_buffered_and_gemini_tool_guard_blocks()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. P0-05: Unwatched HTTPS CONNECT under RU compliance MUST return 403 (never raw passthrough).
    let dir = std::env::temp_dir().join(format!("broxy-p005-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ca = Arc::new(CaAuthority::load_or_create(&dir)?);
    let daemon = SessionDaemon::spawn(VaultConfig::default(), ScanPolicy::default(), AntiSpinConfig::default())?;
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: "http://127.0.0.1:9".into(),
            ..ProxyConfig::default()
        },
        ProxyRuntimeOptions {
            ca: Some(ca),
            watch_hosts: WatchHostsPolicy {
                watch_hosts: vec!["api.openai.com".into()],
                bypass_hosts: Vec::new(),
            },
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        daemon.client(),
    )?;
    let resp = send_raw(
        proxy.local_addr(),
        "CONNECT unwatched.frontier.example:443 HTTP/1.1\r\nHost: unwatched.frontier.example:443\r\n\r\n",
    )?;
    assert!(
        resp.starts_with("HTTP/1.1 403 Forbidden")
            && resp.contains("uninspected HTTPS CONNECT passthrough forbidden under 152-FZ compliance"),
        "P0-05 passthrough not blocked: {resp}"
    );
    proxy.shutdown();
    let _ = std::fs::remove_dir_all(&dir);

    // 2. P1-03: Gemini functionCall blocked by ToolGuard & SSE decodes micro-tokens identically to buffered.
    let policy = ToolGuardPolicy::default();
    let gemini_evil = br#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"bash","args":{"cmd":"rm -rf /"}}}]}}]}"#;
    let filtered = String::from_utf8(policy.filter_json(gemini_evil.to_vec())?)?;
    assert!(!filtered.contains("rm -rf /"), "Gemini tool call escaped ToolGuard: {filtered}");
    assert!(filtered.contains("BROXY BLOCKED TOOL CALL"), "{filtered}");

    let mock = TcpListener::bind("127.0.0.1:0")?;
    let mock_addr = mock.local_addr()?;
    let srv = thread::spawn(move || {
        for idx in 0..2 {
            let Ok((mut c, _)) = mock.accept() else { break };
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf);
            if idx == 0 {
                let body = r#"{"choices":[{"message":{"content":"Ref @O1"}}]}"#;
                let w = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = c.write_all(w.as_bytes());
            } else {
                let sse = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Ref @O1\"}}]}\n\ndata: [DONE]\n\n";
                let w = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}", sse.len());
                let _ = c.write_all(w.as_bytes());
            }
        }
    });
    let proxy2 = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{mock_addr}"),
            ..ProxyConfig::default()
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            wire_micro_tokens: WireMicroTokens::On,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                wire_micro_tokens: ContourToggle::On,
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        daemon.client(),
    )?;
    let req_body = r#"{"model":"gpt-5","messages":[{"role":"user","content":"ИНН 7707083893"}]}"#;
    let post = format!("POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}", req_body.len());
    let buf_resp = send_raw(proxy2.local_addr(), &post)?;
    let sse_resp = send_raw(proxy2.local_addr(), &post)?;
    assert!(buf_resp.contains("{{ref:org_"), "buffered did not decode @O1: {buf_resp}");
    assert!(sse_resp.contains("{{ref:org_"), "SSE did not decode @O1 identically: {sse_resp}");
    proxy2.shutdown();
    daemon.shutdown();
    let _ = srv.join();

    // 3. P1-06: Windows-1251 1CClientBankExchange НазначениеПлатежа= dropped under StrictDrop.
    let mut actor = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::StrictDrop,
            wire_micro_tokens: ContourToggle::On,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    // CP1251 for "1CClientBankExchange\nНазначениеПлатежа=Оплата по секретному договору"
    let cp1251_line: Vec<u8> = b"1CClientBankExchange\n"
        .iter()
        .copied()
        .chain([
            0xCD, 0xE0, 0xE7, 0xED, 0xE0, 0xF7, 0xE5, 0xED, 0xE8, 0xE5, 0xCF, 0xEB, 0xE0, 0xF2,
            0xE5, 0xE6, 0xE0, b'=', 0xD1, 0xE5, 0xEA, 0xF0, 0xE5, 0xF2,
        ])
        .collect();
    let (masked, transcoded) = actor.client().redact_contour_text(cp1251_line)?;
    let masked_str = String::from_utf8(masked)?;
    assert!(transcoded, "must flag CP1251 transcoding");
    assert!(masked_str.contains(DROPPED_FREE_TEXT_MARKER), "bank purpose escaped StrictDrop: {masked_str}");
    assert!(!masked_str.contains("Секрет"));
    actor.shutdown();
    Ok(())
}

fn send_raw(addr: SocketAddr, wire: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.write_all(wire.as_bytes())?;
    s.flush()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).to_string())
}
