//! Exercise the last step before build_upstream_wire, without opening a socket.
use super::*;
use crate::{FreeTextGuardMode, SessionDaemon};
use broxy_ops::AntiSpinConfig;
use broxy_vault::{RefKind, VaultConfig};

fn context(session: SessionClient, guard: RuGuardClient) -> Result<SharedProxyCtx, ProxyError> {
    Ok(SharedProxyCtx {
        options: ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            ..ProxyRuntimeOptions::default()
        },
        local_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        upstream: Arc::new(ParsedUpstream::parse("http://localhost")?),
        engine: Arc::new(ScannerEngine::for_short_input()?),
        tls_cfg: build_tls_client_config(),
        session,
        ru_guard: Some(guard),
        max_body_bytes: 4096,
        response_rehydrate: RehydratePolicy::CleanOnly,
        scan_policy: ScanPolicy::default(),
    })
}

fn request(media: &str, body: &str) -> HttpRequest {
    HttpRequest {
        method: "POST".into(),
        path: "/v1/chat/completions".into(),
        version: "HTTP/1.1".into(),
        headers: vec![("Content-Type".into(), media.to_owned())],
        body: body.as_bytes().to_vec(),
    }
}

#[test]
fn residual_check_runs_after_both_scanners_and_only_for_ru() -> Result<(), ProxyError> {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let guard = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let mut ctx = context(daemon.client(), guard.client())?;
    let phrase = "sample alpha";
    let handle = ctx.session.vault_put(RefKind::Secret, phrase.as_bytes())?;
    // The generic scanner removes terminal formatting *after* RU text redaction.
    let joined = "ИНН 7707\x1b[31m083893";
    assert!(
        guard
            .client()
            .redact_outbound_text(joined.as_bytes().to_vec())?
            == joined.as_bytes()
    );
    for mut req in [
        request("text/plain", joined),
        request("text/event-stream", joined),
        request("text/plain", phrase),
        request("application/json", r#"{"message":"sample alpha"}"#),
        request("application/json", r#"{"content":["sample ","alpha"]}"#),
    ] {
        let result = transform_outbound_body(&mut req, &ctx);
        assert!(matches!(result, Err(OutboundReject::BadPayload(m))
            if m == ProxyError::ResidualPii.to_string()));
    }
    for text in ["НДС 20%, счет 60.01", handle.as_str()] {
        let result = transform_outbound_body(&mut request("text/plain", text), &ctx);
        assert!(matches!(result, Ok((wire, _)) if wire == text.as_bytes()));
    }
    ctx.ru_guard = None;
    assert!(transform_outbound_body(&mut request("text/plain", phrase), &ctx).is_err());
    ctx.options.ru_egress = RuEgressPolicy::Standard;
    let standard = transform_outbound_body(&mut request("text/plain", phrase), &ctx);
    assert!(matches!(standard, Ok((wire, _)) if wire == phrase.as_bytes()));
    Ok(())
}

#[test]
fn ru_queue_overflow_returns_http_503_and_recovers() -> Result<(), ProxyError> {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let (saturated, hold) = RuGuardClient::saturated_for_test();
    assert!(matches!(
        saturated.redact_outbound_json(b"{}".to_vec()),
        Err(ProxyError::ServiceUnavailable(_))
    ));

    let ctx = context(daemon.client(), saturated)?;
    let req = request("application/json", r#"{"messages":[{"role":"user","content":"OK"}]}"#);
    let target = ParsedUpstream::parse("http://127.0.0.1:1")?;
    let mut client = Vec::new();
    forward(req, &mut client, &target, None, &ctx)?;
    let wire = String::from_utf8_lossy(&client);
    assert!(
        wire.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "queue overflow must map to HTTP 503, got: {wire}"
    );

    // Draining the 64 queued items releases the channel cleanly.
    assert_eq!(hold.drain_count(), 64);
    drop(hold);
    let live_guard = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let live_ctx = context(daemon.client(), live_guard.client())?;
    let ok = transform_outbound_body(
        &mut request("application/json", r#"{"count":7}"#),
        &live_ctx,
    );
    assert!(ok.is_ok(), "fresh capacity must succeed after saturation");
    Ok(())
}

#[test]
fn ru_compressed_request_returns_explicit_415_before_header_filtering() -> Result<(), ProxyError> {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let guard = RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?;
    let ctx = context(daemon.client(), guard.client())?;
    let target = ParsedUpstream::parse("http://127.0.0.1:1")?;

    let cases: [Vec<(String, String)>; 4] = [
        vec![
            ("Content-Type".into(), "application/json".into()),
            ("Content-Encoding".into(), "deflate".into()),
        ],
        vec![
            ("Content-Type".into(), "application/json".into()),
            ("Content-Encoding".into(), "br".into()),
        ],
        vec![
            ("Content-Type".into(), "application/json".into()),
            ("Content-Encoding".into(), "identity".into()),
            ("Content-Encoding".into(), "gzip".into()),
        ],
        vec![
            ("Content-Type".into(), "text/plain".into()),
            ("Content-Encoding".into(), "identity, zstd".into()),
        ],
    ];
    for headers in cases {
        let req = HttpRequest {
            method: "POST".into(),
            path: "/v1/chat/completions".into(),
            version: "HTTP/1.1".into(),
            headers,
            // Non-gzip bytes so detect_binary does NOT mask a broken Content-Encoding check.
            body: b"compressed-non-json-bytes".to_vec(),
        };
        let mut client = Vec::new();
        forward(req, &mut client, &target, None, &ctx)?;
        let wire = String::from_utf8_lossy(&client);
        assert!(
            wire.starts_with("HTTP/1.1 415 Unsupported Media Type\r\n"),
            "compressed RU request must fail closed with 415, got: {wire}"
        );
    }

    // Explicit `Content-Encoding: identity` remains allowed.
    let mut identity_req = HttpRequest {
        method: "POST".into(),
        path: "/v1/chat/completions".into(),
        version: "HTTP/1.1".into(),
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Content-Encoding".into(), "identity".into()),
        ],
        body: br#"{"count":7}"#.to_vec(),
    };
    assert!(transform_outbound_body(&mut identity_req, &ctx).is_ok());
    Ok(())
}
