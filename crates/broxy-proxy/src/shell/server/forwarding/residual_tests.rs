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
