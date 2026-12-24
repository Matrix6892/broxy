//! Track 1A regression suite covering:
//! - A1 + C4: unified JSON credential & duplicate-key protection with `visual_socket` ON vs OFF,
//!   plus unified attachment rejection (`source.url` / `source.file_id` at every depth & string JSON).
//! - A5-SSE: delta-split `[V<16hex>_1]` at every split boundary, multi-choice, multi-line `data:`,
//!   safe EOF flush of incomplete prefixes, and strict tool-call argument exclusion.
//! - A8/B4: scope authorization before burning shared `RuGuardClient` dictionaries/aliases.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    ContourToggle, ContourToken, FreeTextGuardMode, IpcRequest, IpcResponse, ProxyConfig,
    ProxyRuntimeOptions, ProxyServer, RuEgressPolicy, RuGuardActor, RuGuardConfig, SessionClient,
    SessionDaemon, SessionId, SessionScope, VisualAlias, VisualMediaKind, VisualReplyContext,
    VisualRequest, VisualResponse, VisualSseRestorer, WireMicroTokens, encode_base64,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::{RefKind, SinkId, VaultConfig};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const RAW_PNG_A: &[u8] = b"\x89PNG\r\n\x1a\nRAW_CANARY_ALPHA_7707083893";
const CLEAN_PNG_A: &[u8] = b"\x89PNG\r\n\x1a\nCLEAN_MASKED_ALPHA";

fn spawn_mock_sidecar(
    sock: &Path,
    max_requests: usize,
) -> Result<thread::JoinHandle<()>, std::io::Error> {
    let listener = UnixListener::bind(sock)?;
    fs::set_permissions(sock, fs::Permissions::from_mode(0o600))?;
    Ok(thread::spawn(move || {
        for mut s in listener.incoming().take(max_requests).flatten() {
            let mut raw = Vec::new();
            if s.read_to_end(&mut raw).is_err() {
                break;
            }
            let Ok(req) = serde_json::from_slice::<VisualRequest>(&raw) else {
                break;
            };
            let reply = VisualResponse::sanitized(
                req.request_id,
                VisualMediaKind::Png,
                CLEAN_PNG_A,
                vec![
                    VisualAlias {
                        placeholder: "[V0123456789abcdef_1]".into(),
                        original: "ООО \"Альфа-Визуал\"".into(),
                        kind: Some("org".into()),
                    },
                    VisualAlias {
                        placeholder: "[V0123456789abcdef_10]".into(),
                        original: "ИНН 7707083893".into(),
                        kind: Some("org".into()),
                    },
                ],
            );
            if let Ok(wire) = serde_json::to_string(&reply)
                && s.write_all(wire.as_bytes()).is_ok()
            {
                drop(s.write_all(b"\n"));
            }
        }
    }))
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

fn write_http_reply(c: &mut TcpStream, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    drop(c.write_all(resp.as_bytes()));
}

fn bind_proxy(
    upstream_addr: SocketAddr,
    visual_socket: Option<PathBuf>,
    wire_micro_tokens: WireMicroTokens,
    session: SessionClient,
) -> Result<ProxyServer, broxy_proxy::ProxyError> {
    let guard_micro = if wire_micro_tokens.is_on() {
        ContourToggle::On
    } else {
        ContourToggle::Off
    };
    ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{upstream_addr}"),
            ..ProxyConfig::default()
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            wire_micro_tokens,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::AllowAfterGate1Ack,
                wire_micro_tokens: guard_micro,
                visual_socket,
                visual_timeout_ms: 5_000,
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        session,
    )
}

fn spawn_capture_upstream(expected: usize) -> Result<(SocketAddr, thread::JoinHandle<Vec<String>>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let handle = thread::spawn(move || {
        let mut bodies = Vec::new();
        for _ in 0..expected {
            let Ok((mut c, _)) = listener.accept() else {
                break;
            };
            let mut buf = vec![0u8; 65536];
            let n = c.read(&mut buf).unwrap_or(0);
            if let Some(slice) = buf.get(..n) {
                let raw = String::from_utf8_lossy(slice);
                if let Some((_, body)) = raw.split_once("\r\n\r\n") {
                    bodies.push(body.to_owned());
                }
            }
            write_http_reply(&mut c, "application/json", r#"{"ok":true}"#);
        }
        bodies
    });
    Ok((addr, handle))
}

#[test]
fn a1_visual_on_and_off_enforce_identical_credential_and_duplicate_key_protection() -> TestResult {
    let dir = std::env::temp_dir().join(format!("broxy-t1a-a1-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("visual.sock");
    let sidecar = spawn_mock_sidecar(&sock, 4)?;
    let (upstream_addr, upstream) = spawn_capture_upstream(3)?;

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy_off = bind_proxy(upstream_addr, None, WireMicroTokens::Off, daemon.client())?;
    let proxy_on = bind_proxy(
        upstream_addr,
        Some(sock.clone()),
        WireMicroTokens::Off,
        daemon.client(),
    )?;

    // 1. Without an image: visual OFF vs ON MUST produce byte-for-byte identical upstream JSON,
    //    sealing numeric credentials (`password: 42`, nested `api_key.pin: 1234`) while keeping `count: 7`.
    let no_img = r#"{"model":"gpt-5","password":42,"count":7,"creds":{"api_key":{"pin":1234}},"messages":[{"role":"user","content":"OK 2026-01-01"}]}"#;
    let r_off = post_json(proxy_off.local_addr(), no_img)?;
    let r_on = post_json(proxy_on.local_addr(), no_img)?;
    assert!(r_off.starts_with("HTTP/1.1 200 OK"), "{r_off}");
    assert!(r_on.starts_with("HTTP/1.1 200 OK"), "{r_on}");

    // 2. Duplicate JSON keys (including escaped alias & with an image): MUST be rejected 400 in BOTH modes!
    let img_uri = format!("data:image/png;base64,{}", encode_base64(RAW_PNG_A));
    let dup_plain = concat!(r#"{"pass"#, r#"word":"safe","pass"#, r#"word":42}"#);
    let dup_escaped = r#"{"a":1,"\u0061":2}"#;
    let dup_with_img = format!(
        r#"{{"password":42,"password":43,"messages":[{{"role":"user","content":[{{"type":"image_url","image_url":{{"url":"{img_uri}"}}}}]}}]}}"#
    );
    for payload in [dup_plain, dup_escaped, dup_with_img.as_str()] {
        let off_resp = post_json(proxy_off.local_addr(), payload)?;
        let on_resp = post_json(proxy_on.local_addr(), payload)?;
        assert!(
            off_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "visual OFF must reject duplicate keys 400: {off_resp}"
        );
        assert!(
            on_resp.starts_with("HTTP/1.1 400 Bad Request"),
            "visual ON must reject duplicate keys 400: {on_resp}"
        );
    }

    // 3. WITH a valid PNG attachment + credentials + nested credentials + attachment sibling credential:
    let with_img = json!({
        "model": "gpt-5",
        "password": 42,
        "count": 7,
        "creds": {"api_key": {"pin": 1234}},
        "messages": [{"role": "user", "content": [{
            "type": "image_url",
            "image_url": {"url": img_uri, "detail": "high"},
            "password": 99
        }]}]
    })
    .to_string();
    let r_img = post_json(proxy_on.local_addr(), &with_img)?;
    assert!(r_img.starts_with("HTTP/1.1 200 OK"), "{r_img}");

    // 4. Attachment nested inside a credential key MUST fail closed (415) and never leak!
    let img_under_cred = json!({
        "password": {
            "type": "image_url",
            "image_url": {"url": format!("data:image/png;base64,{}", encode_base64(RAW_PNG_A))}
        }
    })
    .to_string();
    let r_cred_img = post_json(proxy_on.local_addr(), &img_under_cred)?;
    assert!(
        r_cred_img.starts_with("HTTP/1.1 415 Unsupported Media Type"),
        "attachment inside credential scope must fail closed: {r_cred_img}"
    );

    proxy_on.shutdown();
    proxy_off.shutdown();
    daemon.shutdown();
    let bodies = upstream.join().map_err(|_| "upstream panicked")?;
    drop(sidecar);
    assert_eq!(bodies.len(), 3, "only the 3 valid requests may pass");

    let body_off = bodies.first().ok_or("missing body off")?;
    let body_on = bodies.get(1).ok_or("missing body on")?;
    let body_img = bodies.get(2).ok_or("missing body img")?;

    // Exact byte-for-byte parity between visual OFF and visual ON when no image is present!
    assert_eq!(body_off, body_on, "visual ON vs OFF diverged without image");
    let ref_prefix = concat!("{{", "ref:sec_");
    let parsed_off: Value = serde_json::from_str(body_off)?;
    assert!(
        parsed_off
            .get("password")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with(ref_prefix)),
        "password:42 was not sealed: {body_off}"
    );
    assert!(
        parsed_off
            .pointer("/creds/api_key/pin")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with(ref_prefix)),
        "nested credential pin:1234 was not sealed: {body_off}"
    );
    assert_eq!(parsed_off.get("count").and_then(Value::as_u64), Some(7));

    // With image: image sanitized, all 3 numeric credentials sealed, ordinary fields preserved!
    let parsed_img: Value = serde_json::from_str(body_img)?;
    assert!(
        parsed_img
            .get("password")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with(ref_prefix)),
        "top-level password:42 not sealed with image: {body_img}"
    );
    assert!(
        parsed_img
            .pointer("/creds/api_key/pin")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with(ref_prefix)),
        "nested api_key.pin not sealed with image: {body_img}"
    );
    assert_eq!(parsed_img.get("count").and_then(Value::as_u64), Some(7));
    let clean_uri = format!("data:image/png;base64,{}", encode_base64(CLEAN_PNG_A));
    assert!(body_img.contains(&clean_uri), "clean PNG lost: {body_img}");
    assert!(!body_img.contains(&encode_base64(RAW_PNG_A)));
    let messages = parsed_img
        .get("messages")
        .and_then(Value::as_array)
        .ok_or("missing messages")?;
    let user_msg = messages.last().ok_or("missing user msg")?;
    let sibling_pw = user_msg
        .pointer("/content/0/password")
        .and_then(Value::as_str);
    assert!(
        sibling_pw.is_some_and(|s| s.starts_with(ref_prefix)),
        "attachment sibling password:99 not sealed: {body_img}"
    );
    assert_eq!(
        user_msg.pointer("/content/0/image_url/detail").and_then(Value::as_str),
        Some("high")
    );
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn c4_unified_attachment_walker_rejects_source_url_and_file_id_nested_and_stringified()
-> TestResult {
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy_off = bind_proxy(upstream_addr, None, WireMicroTokens::On, daemon.client())?;
    let proxy_on = bind_proxy(
        upstream_addr,
        Some(std::env::temp_dir().join("broxy-t1a-c4-unused.sock")),
        WireMicroTokens::On,
        daemon.client(),
    )?;

    let cases = [
        json!({"outer": {"nested": {"source": {"url": "https://evil.example/a.png"}}}}),
        json!({"outer": {"nested": {"source": {"file_id": "file_abc123"}}}}),
        json!({"messages": [{"role": "user", "content": r#"{"source":{"url":"https://evil.example/b.png"}}"#}]}),
        json!({"messages": [{"role": "user", "content": r#"{"source":{"file_id":"file_xyz789"}}"#}]}),
    ];
    for case in &cases {
        let body = case.to_string();
        let off_resp = post_json(proxy_off.local_addr(), &body)?;
        let on_resp = post_json(proxy_on.local_addr(), &body)?;
        assert!(
            off_resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "visual OFF must reject 415 for {body}: {off_resp}"
        );
        assert!(
            on_resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "visual ON must reject 415 for {body}: {on_resp}"
        );
    }
    proxy_on.shutdown();
    proxy_off.shutdown();
    daemon.shutdown();
    Ok(())
}

fn visual_test_ctx() -> VisualReplyContext {
    VisualReplyContext::from_aliases(vec![
        VisualAlias {
            placeholder: "[V0123456789abcdef_1]".into(),
            original: "ООО \"Альфа-Визуал\"".into(),
            kind: Some("org".into()),
        },
        VisualAlias {
            placeholder: "[V0123456789abcdef_10]".into(),
            original: "ИНН 7707083893".into(),
            kind: Some("org".into()),
        },
    ])
}

fn extract_openai_sse_text(wire: &[u8], choice_idx: u64) -> Result<String, Box<dyn std::error::Error>> {
    let text = String::from_utf8(wire.to_vec())?;
    let mut out = String::new();
    for block in text.split("\n\n") {
        let mut data_lines = Vec::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        let joined = data_lines.join("\n");
        if joined.is_empty() || joined == "[DONE]" {
            continue;
        }
        let val: Value = serde_json::from_str(&joined)?;
        if let Some(choices) = val.get("choices").and_then(Value::as_array) {
            for ch in choices {
                if ch.get("index").and_then(Value::as_u64).unwrap_or(0) == choice_idx
                    && let Some(s) = ch.pointer("/delta/content").and_then(Value::as_str)
                {
                    out.push_str(s);
                }
            }
        }
    }
    Ok(out)
}

#[test]
fn a5_sse_restores_delta_split_visual_token_at_every_boundary_and_flushes_incomplete() -> TestResult
{
    let ctx = visual_test_ctx();
    let placeholder = "[V0123456789abcdef_1]";

    // Every single 2-way split boundary 1..placeholder.len(), PLUS 1-byte TCP chunking!
    for split in 1..placeholder.len() {
        let (left, right) = placeholder.split_at(split);
        let sse = format!(
            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            json!({"id":"c1","choices":[{"index":0,"delta":{"content":format!("A {left}")}}]}),
            json!({"id":"c1","choices":[{"index":0,"delta":{"content":format!("{right} B")}}]}),
        );
        let mut restorer = VisualSseRestorer::new(64 * 1024);
        let mut out = Vec::new();
        for byte in sse.as_bytes() {
            out.extend_from_slice(&restorer.push_bytes(&[*byte], &ctx)?);
        }
        out.extend_from_slice(&restorer.flush(&ctx)?);
        let content = extract_openai_sse_text(&out, 0)?;
        assert_eq!(
            content, "A ООО \"Альфа-Визуал\" B",
            "failed at split boundary {split}"
        );
    }

    // 3-way split + multi-choice interleaving (choices 0 and 1 must not collide!)
    let interleaved = format!(
        "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: {}\n\ndata: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"index":0,"delta":{"content":"[V012345"}}]}),
        json!({"choices":[{"index":1,"delta":{"content":"[V012345"}}]}),
        json!({"choices":[{"index":0,"delta":{"content":"6789abcdef"}}]}),
        json!({"choices":[{"index":1,"delta":{"content":"6789abcdef"}}]}),
        json!({"choices":[{"index":0,"delta":{"content":"_1]"}}]}),
        json!({"choices":[{"index":1,"delta":{"content":"_10]"}}]}),
    );
    let restored_multi = ctx.restore_sse_bytes(interleaved.as_bytes())?;
    assert_eq!(extract_openai_sse_text(&restored_multi, 0)?, "ООО \"Альфа-Визуал\"");
    assert_eq!(extract_openai_sse_text(&restored_multi, 1)?, "ИНН 7707083893");

    // Incomplete prefix at stream end ([DONE] & raw EOF) MUST flush safely without data loss.
    let incomplete = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"index":0,"delta":{"content":"Tail [V0123"}}]}),
        json!({"choices":[{"index":0,"delta":{"content":"456"}}]}),
    );
    let flushed = ctx.restore_sse_bytes(incomplete.as_bytes())?;
    assert_eq!(extract_openai_sse_text(&flushed, 0)?, "Tail [V0123456");

    // False prefix followed by ordinary text MUST pass through verbatim.
    let false_prefix = format!(
        "data: {}\n\ndata: {}\n\n",
        json!({"choices":[{"index":0,"delta":{"content":"Check [V0123"}}]}),
        json!({"choices":[{"index":0,"delta":{"content":" world"}}]}),
    );
    let false_out = ctx.restore_sse_bytes(false_prefix.as_bytes())?;
    assert_eq!(extract_openai_sse_text(&false_out, 0)?, "Check [V0123 world");

    // Multi-line W3C `data:` JSON frame MUST be assembled and restored cleanly.
    let multiline = "data: {\ndata:   \"choices\": [{\"index\": 0, \"delta\": {\"content\": \"МЛ [V0123456789abcdef_1]\"}}]\ndata: }\n\ndata: [DONE]\n\n";
    let ml_out = ctx.restore_sse_bytes(multiline.as_bytes())?;
    assert_eq!(extract_openai_sse_text(&ml_out, 0)?, "МЛ ООО \"Альфа-Визуал\"");

    // Anthropic `delta.text` split across deltas + incomplete prefix flushed before `content_block_stop`.
    let anthropic_sse = concat!(
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"A [V0123456789\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"abcdef_1] [V012\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    );
    let anth_out = String::from_utf8(ctx.restore_sse_bytes(anthropic_sse.as_bytes())?)?;
    assert!(anth_out.contains("Альфа-Визуал"), "{anth_out}");
    assert!(anth_out.contains("[V012"), "incomplete prefix lost: {anth_out}");
    let stop_pos = anth_out.find("content_block_stop").ok_or("missing stop")?;
    let tail_pos = anth_out.find("[V012").ok_or("missing tail")?;
    assert!(tail_pos < stop_pos, "tail must flush before content_block_stop");
    Ok(())
}

#[test]
fn a5_visual_restoration_never_rewrites_tool_call_arguments_in_sse_or_buffered_json() -> TestResult {
    let ctx = visual_test_ctx();
    let placeholder = "[V0123456789abcdef_1]";

    // 1. OpenAI SSE: sibling `delta.content` IS restored, `tool_calls` & `function_call` arguments NEVER rewritten.
    let openai_sse = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"index":0,"delta":{
            "content": format!("Display {placeholder}"),
            "tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"lookup","arguments":format!("{{\"q\":\"{placeholder}\"}}")}}]
        }}]}),
        json!({"choices":[{"index":0,"delta":{
            "function_call":{"name":"lookup","arguments":format!("{{\"q\":\"{placeholder}\"}}")}
        }}]}),
    );
    let out_openai = String::from_utf8(ctx.restore_sse_bytes(openai_sse.as_bytes())?)?;
    assert!(out_openai.contains("Display ООО \\\"Альфа-Визуал\\\""), "{out_openai}");
    assert_eq!(
        out_openai.matches(placeholder).count(),
        2,
        "both tool_calls and function_call arguments must retain raw placeholder: {out_openai}"
    );

    // 2. Anthropic SSE `tool_use` + `input_json_delta` NEVER rewritten.
    let anth_tool = format!(
        "event: content_block_start\ndata: {}\n\nevent: content_block_delta\ndata: {}\n\nevent: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n",
        json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"lookup","input":{"q":placeholder}}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":format!("{{\"q\":\"{placeholder}\"}}")}}),
    );
    let out_anth = String::from_utf8(ctx.restore_sse_bytes(anth_tool.as_bytes())?)?;
    assert!(!out_anth.contains("Альфа-Визуал"), "Anthropic tool args mutated: {out_anth}");
    assert_eq!(out_anth.matches(placeholder).count(), 2);

    // 3. OpenAI Responses SSE: `response.function_call_arguments.delta` NEVER rewritten; `output_text.delta` IS restored.
    let resp_sse = format!(
        "data: {}\n\ndata: {}\n\ndata: {}\n\n",
        json!({"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":format!("Note {placeholder}")}),
        json!({"type":"response.function_call_arguments.delta","output_index":1,"delta":format!("{{\"q\":\"{placeholder}\"}}")}),
        json!({"type":"response.completed"}),
    );
    let out_resp = String::from_utf8(ctx.restore_sse_bytes(resp_sse.as_bytes())?)?;
    assert!(out_resp.contains("Note ООО \\\"Альфа-Визуал\\\""), "{out_resp}");
    assert_eq!(out_resp.matches(placeholder).count(), 1, "{out_resp}");

    // 4. Buffered JSON responses across OpenAI, Anthropic, Responses, Gemini: display text restored, tool args untouched!
    let buf_openai = json!({"choices":[{"message":{
        "content": format!("Msg {placeholder}"),
        "tool_calls":[{"id":"c1","type":"function","function":{"name":"lookup","arguments":format!("{{\"q\":\"{placeholder}\"}}")}}]
    }}]});
    let res_openai: Value = serde_json::from_slice(&ctx.restore_json_bytes(buf_openai.to_string().as_bytes())?)?;
    assert_eq!(
        res_openai.pointer("/choices/0/message/content").and_then(Value::as_str),
        Some("Msg ООО \"Альфа-Визуал\"")
    );
    assert_eq!(
        res_openai.pointer("/choices/0/message/tool_calls/0/function/arguments").and_then(Value::as_str),
        Some("{\"q\":\"[V0123456789abcdef_1]\"}")
    );

    let buf_gemini = json!({"candidates":[{"content":{"parts":[
        {"text": format!("Gem {placeholder}")},
        {"functionCall": {"name": "lookup", "args": {"q": placeholder}}}
    ]}}]});
    let res_gemini: Value = serde_json::from_slice(&ctx.restore_json_bytes(buf_gemini.to_string().as_bytes())?)?;
    assert_eq!(
        res_gemini.pointer("/candidates/0/content/parts/0/text").and_then(Value::as_str),
        Some("Gem ООО \"Альфа-Визуал\"")
    );
    assert_eq!(
        res_gemini.pointer("/candidates/0/content/parts/1/functionCall/args/q").and_then(Value::as_str),
        Some(placeholder)
    );

    // 5. Live HTTP ProxyServer SSE E2E: delta-split `[V...]` restored in content, untouched in tool_calls!
    let dir = std::env::temp_dir().join(format!("broxy-t1a-a5-e2e-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("visual.sock");
    let sidecar = spawn_mock_sidecar(&sock, 1)?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let srv = thread::spawn(move || {
        if let Ok((mut c, _)) = upstream.accept() {
            let mut buf = vec![0u8; 32768];
            let _ = c.read(&mut buf);
            let sse = concat!(
                "data: {\"id\":\"c9\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Итог: [V012345\"}}]}\n\n",
                "data: {\"id\":\"c9\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"6789abcdef\"}}]}\n\n",
                "data: {\"id\":\"c9\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"_1]\"}}]}\n\n",
                "data: {\"id\":\"c9\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_9\",\"type\":\"function\",\"function\":{\"name\":\"lookup\",\"arguments\":\"{\\\"q\\\":\\\"[V0123456789abcdef_1]\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n",
            );
            write_http_reply(&mut c, "text/event-stream", sse);
        }
    });
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy = bind_proxy(upstream_addr, Some(sock), WireMicroTokens::Off, daemon.client())?;
    let req = json!({"model":"gpt-5","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":format!("data:image/png;base64,{}", encode_base64(RAW_PNG_A))}}]}]});
    let resp = post_json(proxy.local_addr(), &req.to_string())?;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("Альфа-Визуал"), "delta-split visual alias not restored in live SSE: {resp}");
    assert!(
        resp.contains("[V0123456789abcdef_1]"),
        "tool_calls argument must retain literal placeholder in live SSE: {resp}"
    );
    proxy.shutdown();
    daemon.shutdown();
    if srv.join().is_err() || sidecar.join().is_err() {
        return Err("background mock thread panicked".into());
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn sessions_burn_authorizes_scope_before_touching_shared_ru_guard() -> TestResult {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let guard = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            wire_micro_tokens: ContourToggle::On,
            authorized_sinks: vec!["local_1c".to_owned()],
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let owner = daemon.client();
    let token = ContourToken::from_entropy([0x5A; 16]);
    owner.attach_ru_guard(guard.client(), token)?;

    // Seed RU guard dictionary/alias ledger via owning scope (`DefaultLegacy`).
    let redacted = String::from_utf8(
        guard
            .client()
            .redact_outbound_json(r#"{"ИНН":"7707083893"}"#.as_bytes().to_vec())?,
    )?;
    assert!(!redacted.contains("7707083893"), "{redacted}");
    let sink = SinkId::parse("local_1c")?;
    assert!(
        guard
            .client()
            .rehydrate_for_sink(redacted.clone(), sink.clone())?
            .contains("7707083893")
    );

    // 1. An independent scoped session calling Burn MUST NOT burn the owner's attached RU guard!
    let other_id = SessionId::parse("other_scope")?;
    let other = owner.with_scope(SessionScope::Scoped(other_id));
    let _other_h = other.vault_put(RefKind::Secret, b"other-scope-secret")?;
    let other_burn = other.handle_ipc(IpcRequest::Burn)?;
    assert!(
        matches!(other_burn, IpcResponse::Burned { vault_entries: 1, .. }),
        "other scope should burn only its own 1 entry, got {other_burn:?}"
    );
    assert!(
        guard
            .client()
            .rehydrate_for_sink(redacted.clone(), sink.clone())?
            .contains("7707083893"),
        "other scope burn MUST NOT wipe owning scope's RU guard aliases/vault"
    );

    // 2. An unauthorized over-capacity scope (257th) calling Burn MUST fail BEFORE any side effect!
    for i in 0..255usize {
        let sid = SessionId::parse(&format!("cap_{i:03}"))?;
        let _ = owner
            .with_scope(SessionScope::Scoped(sid))
            .vault_put(RefKind::Secret, b"fill")?;
    }
    let excess_id = SessionId::parse("cap_excess")?;
    let excess = owner.with_scope(SessionScope::Scoped(excess_id));
    let rejected = excess.handle_ipc(IpcRequest::Burn)?;
    assert!(
        matches!(rejected, IpcResponse::Error { .. }),
        "over-capacity burn must be rejected: {rejected:?}"
    );
    assert!(
        guard
            .client()
            .rehydrate_for_sink(redacted.clone(), sink.clone())?
            .contains("7707083893"),
        "rejected burn MUST NOT burn RU guard state"
    );

    // 3. The owning scope (`DefaultLegacy`) calling Burn atomically wipes BOTH its vault AND RU guard!
    let owner_burn = owner.handle_ipc(IpcRequest::Burn)?;
    assert!(
        matches!(owner_burn, IpcResponse::Burned { vault_entries, .. } if vault_entries >= 1),
        "owning scope burn must succeed atomically: {owner_burn:?}"
    );
    assert!(
        guard.client().rehydrate_for_sink(redacted, sink).is_err(),
        "owning scope burn must wipe attached RU guard aliases"
    );
    daemon.shutdown();
    Ok(())
}

#[test]
fn p0_1_numeric_credential_repeat_in_count_fails_closed_400_with_and_without_png() -> TestResult {
    let dir = std::env::temp_dir().join(format!("broxy-t1a-p01-num-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("visual.sock");
    let sidecar = spawn_mock_sidecar(&sock, 6)?;
    let (upstream_addr, upstream) = spawn_capture_upstream(2)?;

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy_off = bind_proxy(upstream_addr, None, WireMicroTokens::Off, daemon.client())?;
    let proxy_on = bind_proxy(
        upstream_addr,
        Some(sock.clone()),
        WireMicroTokens::Off,
        daemon.client(),
    )?;
    let img_uri = format!("data:image/png;base64,{}", encode_base64(RAW_PNG_A));

    // Identical 12- and 14-digit numbers in `password` + `count` MUST fail closed (400)
    // BOTH without an image and with an approved PNG!
    for secret_num in [123_456_789_012_u64, 12_345_678_901_234_u64] {
        let plain_repeat = json!({
            "model": "gpt-5",
            "password": secret_num,
            "count": secret_num,
            "messages": [{"role": "user", "content": "OK 2026-01-01"}]
        })
        .to_string();
        let with_png_repeat = json!({
            "model": "gpt-5",
            "password": secret_num,
            "count": secret_num,
            "messages": [{"role": "user", "content": [{
                "type": "image_url",
                "image_url": {"url": img_uri}
            }]}]
        })
        .to_string();
        let r_off = post_json(proxy_off.local_addr(), &plain_repeat)?;
        let r_on = post_json(proxy_on.local_addr(), &with_png_repeat)?;
        assert!(
            r_off.starts_with("HTTP/1.1 400 Bad Request"),
            "without PNG repeat {secret_num} must fail 400: {r_off}"
        );
        assert!(
            r_on.starts_with("HTTP/1.1 400 Bad Request"),
            "with approved PNG repeat {secret_num} must fail 400: {r_on}"
        );
    }

    // Distinct non-secret `count` alongside a 14-digit `password` still passes cleanly (200).
    let distinct_plain = json!({
        "model": "gpt-5",
        "password": 98_765_432_109_876_u64,
        "count": 7,
        "messages": [{"role": "user", "content": "OK 2026-01-01"}]
    })
    .to_string();
    let distinct_png = json!({
        "model": "gpt-5",
        "password": 87_654_321_098_765_u64,
        "count": 7,
        "messages": [{"role": "user", "content": [{
            "type": "image_url",
            "image_url": {"url": img_uri}
        }]}]
    })
    .to_string();
    assert!(post_json(proxy_off.local_addr(), &distinct_plain)?.starts_with("HTTP/1.1 200 OK"));
    assert!(post_json(proxy_on.local_addr(), &distinct_png)?.starts_with("HTTP/1.1 200 OK"));

    proxy_on.shutdown();
    proxy_off.shutdown();
    daemon.shutdown();
    let bodies = upstream.join().map_err(|_| "upstream panicked")?;
    drop(sidecar);
    assert_eq!(bodies.len(), 2);
    for body in &bodies {
        assert!(!body.contains("123456789012"));
        assert!(!body.contains("12345678901234"));
        assert!(!body.contains("98765432109876"));
        assert!(!body.contains("87654321098765"));
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn p0_2_embedded_json_source_url_and_file_id_fail_closed_415_at_depths_7_8_and_10() -> TestResult {
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy_off = bind_proxy(upstream_addr, None, WireMicroTokens::On, daemon.client())?;
    let proxy_on = bind_proxy(
        upstream_addr,
        Some(std::env::temp_dir().join("broxy-t1a-p02-unused.sock")),
        WireMicroTokens::On,
        daemon.client(),
    )?;

    let direct_guard = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            wire_micro_tokens: ContourToggle::On,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;

    let leaves = [
        r#"{"source":{"url":"https://evil.example/deep.png"}}"#,
        r#"{"source":{"file_id":"file_deep_999"}}"#,
    ];
    for leaf in leaves {
        for depth in [7usize, 8, 10] {
            // (a) Outer JSON object nesting of exact depth 7, 8, 10 holding stringified payload:
            //     MUST return 415 on BOTH visual OFF and visual ON!
            let mut obj_nested = Value::String(leaf.to_owned());
            for _ in 0..depth {
                obj_nested = json!({"wrap": obj_nested});
            }
            let obj_body = obj_nested.to_string();
            let off_obj = post_json(proxy_off.local_addr(), &obj_body)?;
            let on_obj = post_json(proxy_on.local_addr(), &obj_body)?;
            assert!(
                off_obj.starts_with("HTTP/1.1 415 Unsupported Media Type"),
                "visual OFF must reject 415 (object-depth={depth}): {off_obj}"
            );
            assert!(
                on_obj.starts_with("HTTP/1.1 415 Unsupported Media Type"),
                "visual ON must reject 415 (object-depth={depth}): {on_obj}"
            );

            // (b) Repeated JSON-stringification nesting of depth 7, 8, 10:
            //     RuGuard fails closed with UNSUPPORTED_MEDIA (415) directly and under visual ON,
            //     and visual OFF fails closed (400/415, never 200) via the embedded-JSON depth guard.
            let mut str_nested = leaf.to_owned();
            for _ in 1..depth {
                str_nested = json!({"s": str_nested}).to_string();
            }
            let str_body = json!({"payload": str_nested}).to_string();
            let off_str = post_json(proxy_off.local_addr(), &str_body)?;
            let on_str = post_json(proxy_on.local_addr(), &str_body)?;
            assert!(
                off_str.starts_with("HTTP/1.1 400 Bad Request")
                    || off_str.starts_with("HTTP/1.1 415 Unsupported Media Type"),
                "visual OFF must fail closed (string-depth={depth}): {off_str}"
            );
            assert!(
                on_str.starts_with("HTTP/1.1 415 Unsupported Media Type"),
                "visual ON must reject 415 (string-depth={depth}): {on_str}"
            );
            let direct_err = direct_guard
                .client()
                .redact_outbound_json(str_body.into_bytes());
            assert!(
                matches!(
                    direct_err,
                    Err(broxy_proxy::ProxyError::InvalidHttp(ref m))
                        if m.starts_with("UNSUPPORTED_MEDIA:")
                ),
                "RuGuard must fail closed UNSUPPORTED_MEDIA (string-depth={depth}): {direct_err:?}"
            );
        }
    }
    proxy_on.shutdown();
    proxy_off.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn p1_1_comment_and_password_holding_matching_sanitized_uri_are_never_exempted() -> TestResult {
    let dir = std::env::temp_dir().join(format!("broxy-t1a-p11-pos-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    let sock = dir.join("visual.sock");
    let sidecar = spawn_mock_sidecar(&sock, 4)?;
    let upstream = TcpListener::bind("127.0.0.1:0")?;
    let upstream_addr = upstream.local_addr()?;
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy_on = bind_proxy(
        upstream_addr,
        Some(sock.clone()),
        WireMicroTokens::Off,
        daemon.client(),
    )?;

    let raw_uri = format!("data:image/png;base64,{}", encode_base64(RAW_PNG_A));
    let clean_uri = format!("data:image/png;base64,{}", encode_base64(CLEAN_PNG_A));
    for field in ["comment", "password"] {
        let req = json!({
            "model": "gpt-5",
            field: clean_uri,
            "messages": [{"role": "user", "content": [{
                "type": "image_url",
                "image_url": {"url": raw_uri}
            }]}]
        })
        .to_string();
        let resp = post_json(proxy_on.local_addr(), &req)?;
        assert!(
            resp.starts_with("HTTP/1.1 415 Unsupported Media Type"),
            "{field} holding matching sanitized URI must NOT be stashed/exempted: {resp}"
        );
    }

    proxy_on.shutdown();
    daemon.shutdown();
    drop(sidecar);
    fs::remove_dir_all(&dir)?;
    Ok(())
}

fn extract_gemini_part_texts(wire: &[u8]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let text = String::from_utf8(wire.to_vec())?;
    let mut parts_out: Vec<String> = Vec::new();
    for block in text.split("\n\n") {
        let mut data_lines = Vec::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("data:") {
                data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        let joined = data_lines.join("\n");
        if joined.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(&joined)?;
        if let Some(parts) = val.pointer("/candidates/0/content/parts").and_then(Value::as_array) {
            for (idx, part) in parts.iter().enumerate() {
                if parts_out.len() <= idx {
                    parts_out.resize(idx + 1, String::new());
                }
                if let Some(s) = part.get("text").and_then(Value::as_str)
                    && let Some(slot) = parts_out.get_mut(idx)
                {
                    slot.push_str(s);
                }
            }
        }
    }
    Ok(parts_out)
}

#[test]
fn p1_2_and_p2_sse_terminal_ordering_allowlist_and_closed_slot_cleanup() -> TestResult {
    let ctx = visual_test_ctx();
    let placeholder = "[V0123456789abcdef_1]";

    // 1. OpenAI single event with BOTH display text `"p [V012"` AND `finish_reason`:
    //    MUST preserve exact `"p [V012"` order (never emit `[V012` before `p `!).
    let single_finish = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({"id":"c1","choices":[{"index":0,"delta":{"content":"p [V012"},"finish_reason":"stop"}]}),
    );
    let out_finish = ctx.restore_sse_bytes(single_finish.as_bytes())?;
    assert_eq!(extract_openai_sse_text(&out_finish, 0)?, "p [V012");

    let single_restore_finish = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({"id":"c1","choices":[{"index":0,"delta":{"content":format!("{placeholder} p [V012")},"finish_reason":"stop"}]}),
    );
    let out_rf = ctx.restore_sse_bytes(single_restore_finish.as_bytes())?;
    assert_eq!(
        extract_openai_sse_text(&out_rf, 0)?,
        "ООО \"Альфа-Визуал\" p [V012"
    );

    // 2. Gemini single terminal event ordering + `parts` index preservation across flush!
    let gemini_single = format!(
        "data: {}\n\n",
        json!({"candidates":[{"index":0,"content":{"parts":[{"text":"p0"},{"text":"p [V012"}]},"finishReason":"STOP"}]}),
    );
    let gem_single_out = ctx.restore_sse_bytes(gemini_single.as_bytes())?;
    assert_eq!(
        extract_gemini_part_texts(&gem_single_out)?,
        vec!["p0".to_owned(), "p [V012".to_owned()]
    );

    let gemini_split_flush = format!(
        "data: {}\n\ndata: {}\n\n",
        json!({"candidates":[{"index":0,"content":{"parts":[{"text":"zero"},{"text":"one [V012"}]}}]}),
        json!({"candidates":[{"index":0,"finishReason":"STOP"}]}),
    );
    let gem_flush_out = ctx.restore_sse_bytes(gemini_split_flush.as_bytes())?;
    assert_eq!(
        extract_gemini_part_texts(&gem_flush_out)?,
        vec!["zero".to_owned(), "one [V012".to_owned()]
    );

    // 3. Unknown metadata `delta.text` MUST remain untouched in BOTH buffered JSON and SSE,
    //    while valid Anthropic `content_block_delta` + `text_delta` IS restored.
    let unknown_meta = json!({"type":"custom_meta","delta":{"type":"meta","text":placeholder}});
    let untyped_delta = json!({"delta":{"text":placeholder}});
    let thinking_delta = json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","text":placeholder}});
    for payload in [&unknown_meta, &untyped_delta, &thinking_delta] {
        let raw = payload.to_string();
        let buf_out = String::from_utf8(ctx.restore_json_bytes(raw.as_bytes())?)?;
        assert_eq!(buf_out, raw, "buffered unknown delta.text mutated: {buf_out}");
        let sse_in = format!("data: {raw}\n\n");
        let sse_out = String::from_utf8(ctx.restore_sse_bytes(sse_in.as_bytes())?)?;
        assert_eq!(sse_out, sse_in, "SSE unknown delta.text mutated: {sse_out}");
    }
    let valid_anth = json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":format!("OK {placeholder}")}});
    let valid_buf = String::from_utf8(ctx.restore_json_bytes(valid_anth.to_string().as_bytes())?)?;
    assert!(valid_buf.contains("Альфа-Визуал"), "{valid_buf}");

    // 4. `event: response.function_call_arguments.delta` (raw unstructured AND JSON) untouched!
    let raw_tool_sse = format!(
        "event: response.function_call_arguments.delta\ndata: raw_arg={placeholder}\n\n"
    );
    let raw_tool_out = String::from_utf8(ctx.restore_sse_bytes(raw_tool_sse.as_bytes())?)?;
    assert_eq!(raw_tool_out, raw_tool_sse);

    let spoofed_header_sse = format!(
        "event: response.function_call_arguments.delta\ndata: {}\n\n",
        json!({"choices":[{"index":0,"delta":{"content":placeholder}}]})
    );
    let spoofed_out = String::from_utf8(ctx.restore_sse_bytes(spoofed_header_sse.as_bytes())?)?;
    assert_eq!(spoofed_out, spoofed_header_sse);

    // 5. `content_block_start` with incomplete prefix followed by `content_block_stop`
    //    MUST NOT emit a duplicate `content_block_start` containing `"delta"`.
    let start_incomplete = concat!(
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"Hi [V012\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    );
    let start_out = String::from_utf8(ctx.restore_sse_bytes(start_incomplete.as_bytes())?)?;
    let mut parsed_frames = Vec::new();
    for block in start_out.split("\n\n") {
        let data: Vec<&str> = block
            .lines()
            .filter_map(|l| l.strip_prefix("data:").map(|r| r.strip_prefix(' ').unwrap_or(r)))
            .collect();
        if !data.is_empty() {
            parsed_frames.push(serde_json::from_str::<Value>(&data.join("\n"))?);
        }
    }
    assert_eq!(parsed_frames.len(), 3, "expected start + delta + stop: {start_out}");
    let f0 = parsed_frames.first().ok_or("missing frame 0")?;
    let f1 = parsed_frames.get(1).ok_or("missing frame 1")?;
    let f2 = parsed_frames.get(2).ok_or("missing frame 2")?;
    assert_eq!(f0.get("type").and_then(Value::as_str), Some("content_block_start"));
    assert!(f0.get("delta").is_none(), "start frame must not carry delta: {f0}");
    assert_eq!(f0.pointer("/content_block/text").and_then(Value::as_str), Some("Hi "));
    assert_eq!(f1.get("type").and_then(Value::as_str), Some("content_block_delta"));
    assert_eq!(f1.pointer("/delta/type").and_then(Value::as_str), Some("text_delta"));
    assert_eq!(f1.pointer("/delta/text").and_then(Value::as_str), Some("[V012"));
    assert_eq!(f2.get("type").and_then(Value::as_str), Some("content_block_stop"));

    // 6. Sequential block 65+ (70 sequential Anthropic blocks & 70 OpenAI choices) MUST succeed!
    let mut seq_anth = String::new();
    for idx in 0..70u64 {
        seq_anth.push_str(&format!(
            "event: content_block_start\ndata: {}\n\nevent: content_block_delta\ndata: {}\n\nevent: content_block_stop\ndata: {}\n\n",
            json!({"type":"content_block_start","index":idx,"content_block":{"type":"text","text":""}}),
            json!({"type":"content_block_delta","index":idx,"delta":{"type":"text_delta","text":format!("B{idx} {placeholder}")}}),
            json!({"type":"content_block_stop","index":idx}),
        ));
    }
    let seq_anth_out = String::from_utf8(ctx.restore_sse_bytes(seq_anth.as_bytes())?)?;
    assert!(seq_anth_out.contains("B64 ООО \\\"Альфа-Визуал\\\""), "{seq_anth_out}");
    assert!(seq_anth_out.contains("B69 ООО \\\"Альфа-Визуал\\\""), "{seq_anth_out}");

    let mut seq_openai = String::new();
    for idx in 0..70u64 {
        seq_openai.push_str(&format!(
            "data: {}\n\n",
            json!({"id":"c70","choices":[{"index":idx,"delta":{"content":format!("C{idx} {placeholder}")},"finish_reason":"stop"}]}),
        ));
    }
    seq_openai.push_str("data: [DONE]\n\n");
    let seq_openai_out = ctx.restore_sse_bytes(seq_openai.as_bytes())?;
    assert_eq!(extract_openai_sse_text(&seq_openai_out, 64)?, "C64 ООО \"Альфа-Визуал\"");
    assert_eq!(extract_openai_sse_text(&seq_openai_out, 69)?, "C69 ООО \"Альфа-Визуал\"");
    Ok(())
}
