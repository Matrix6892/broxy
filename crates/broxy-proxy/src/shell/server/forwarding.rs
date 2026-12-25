use std::collections::HashSet;

use super::*;
use crate::domain::cloud_wire::{filter_ru_cloud_request_headers, validate_ru_cloud_url};
use crate::domain::visual_proto::VisualReplyContext;
use crate::shell::actor::RuFinalStep;
use crate::shell::ru_guard::redact_json_with_visual_sidecar;
use crate::shell::ru_guard::residual::CloudFormat;

mod buffered;
#[cfg(test)]
mod residual_tests;
mod risk;
mod sse;
use buffered::forward_buffered_response;
use sse::stream_sse_response;

pub(super) fn forward(
    mut req: HttpRequest,
    client: &mut impl Write,
    target: &ParsedUpstream,
    pinned: Option<TcpStream>,
    ctx: &SharedProxyCtx,
) -> Result<(), ProxyError> {
    if let Err(denial) = ctx.options.ru_egress.check_egress_host(&target.host) {
        client
            .write_all(&error_response_wire(403, "Forbidden", &denial.to_string()))
            .map_err(|err| ProxyError::Io(err.to_string()))?;
        return Ok(());
    }
    let (outbound_body, visual_ctx) = match prepare(&mut req, target, ctx) {
        Ok(pair) => pair,
        Err(OutboundReject::SessionRisk) => {
            return client
                .write_all(&error_response_wire(
                    403,
                    "Forbidden",
                    "[BLOCKED_SESSION_RISK]",
                ))
                .map_err(|err| ProxyError::Io(err.to_string()));
        }
        Err(OutboundReject::UnsupportedMedia(msg)) => {
            let _w = client.write_all(&error_response_wire(415, "Unsupported Media Type", &msg));
            return Ok(());
        }
        Err(OutboundReject::BadPayload(msg)) => {
            let _w = client.write_all(&error_response_wire(400, "Bad Request", &msg));
            return Ok(());
        }
        Err(OutboundReject::ServiceUnavailable(msg)) => {
            let _w = client.write_all(&error_response_wire(503, "Service Unavailable", &msg));
            return Ok(());
        }
        Err(OutboundReject::Internal(err)) => return Err(err),
    };
    if ctx.options.ru_egress.is_ru_compliance_active() {
        req.headers = filter_ru_cloud_request_headers(&req.headers);
    }

    let wire = req.build_upstream_wire(target, &outbound_body);
    let mut upstream = match pinned {
        Some(tcp) => UpstreamStream::from_tcp(target, &ctx.tls_cfg, tcp)?,
        None => UpstreamStream::connect(target, &ctx.tls_cfg)?,
    };
    upstream
        .write_all(&wire)
        .map_err(|err| ProxyError::Io(err.to_string()))?;
    upstream
        .flush()
        .map_err(|err| ProxyError::Io(err.to_string()))?;

    relay_upstream_response(&req.method, &mut upstream, client, ctx, &visual_ctx)
}

fn relay_upstream_response(
    method: &str,
    upstream: &mut UpstreamStream,
    client: &mut impl Write,
    ctx: &SharedProxyCtx,
    visual_ctx: &VisualReplyContext,
) -> Result<(), ProxyError> {
    let (resp_head, plan, initial_body) = match framing::read_response_head(upstream) {
        Ok(parts) => parts,
        Err(ProxyError::InvalidHttp(msg)) => {
            return client
                .write_all(&error_response_wire(502, "Bad Gateway", &msg))
                .map_err(|e| ProxyError::Io(e.to_string()));
        }
        Err(err) => return Err(err),
    };
    if method == "HEAD" || matches!(resp_head.status_code, 204 | 304) {
        return client
            .write_all(&resp_head.bodyless_head(plan))
            .map_err(|e| ProxyError::Io(e.to_string()));
    }
    if matches!(resp_head.body_media(), BodyMedia::Compressed(_)) {
        let content_type = crate::domain::http::header_value(&resp_head.headers, "content-type")
            .unwrap_or("application/json")
            .to_ascii_lowercase();
        if content_type.contains("json") || content_type.contains("text/event-stream") {
            return client
                .write_all(&error_response_wire(
                    502,
                    "Bad Gateway",
                    "cannot inspect compressed model response",
                ))
                .map_err(|e| ProxyError::Io(e.to_string()));
        }
    }
    if resp_head.is_sse() {
        stream_sse_response(
            resp_head,
            plan,
            initial_body,
            upstream,
            client,
            ctx,
            visual_ctx,
        )
    } else {
        forward_buffered_response(
            resp_head,
            plan,
            initial_body,
            upstream,
            client,
            ctx,
            visual_ctx,
        )
    }
}

enum OutboundReject {
    SessionRisk,
    UnsupportedMedia(String),
    BadPayload(String),
    ServiceUnavailable(String),
    Internal(ProxyError),
}

fn transform_outbound_body(
    req: &mut HttpRequest,
    ctx: &SharedProxyCtx,
) -> Result<(Vec<u8>, VisualReplyContext), OutboundReject> {
    if req.body.is_empty() {
        return Ok((Vec::new(), VisualReplyContext::default()));
    }
    let ru_active = ctx.options.ru_egress.is_ru_compliance_active();
    let protected = ru_active || ctx.options.ru_guard.enabled.is_on();
    if protected && ctx.ru_guard.is_none() {
        return Err(OutboundReject::Internal(ProxyError::ActorClosed));
    }
    let media = req.body_media();
    if let BodyMedia::Compressed(enc) = &media {
        return Err(OutboundReject::UnsupportedMedia(format!(
            "refusing compressed outbound request body (`Content-Encoding: {enc}`) to guarantee zero-leak scanning"
        )));
    }
    if ru_active && let Some(bin_kind) = broxy_ru_pii::detect_binary(&req.body) {
        return Err(OutboundReject::UnsupportedMedia(format!(
            "refusing binary container ({}) with potential burned-in PHI/PII under 152-FZ",
            bin_kind.as_str()
        )));
    }
    if protected {
        risk::inspect(ctx, &media, req)?;
    }
    if ru_active
        && matches!(media, BodyMedia::Text | BodyMedia::Sse)
        && let Some(ru_guard) = ctx.ru_guard.as_ref()
    {
        let ru_done = ru_guard
            .redact_outbound_text(std::mem::take(&mut req.body))
            .map_err(classify_outbound_err)?;
        let final_wire = ctx
            .session
            .finish_ru_outbound(ru_done, RuFinalStep::ScanText(ru_guard.clone()))
            .map_err(classify_outbound_err)?;
        return Ok((final_wire, VisualReplyContext::default()));
    }
    if matches!(media, BodyMedia::Json)
        && let Some(visual_sock) = ctx.options.ru_guard.visual_socket.as_deref()
        && let Some(ru_guard) = ctx.ru_guard.as_ref()
    {
        return transform_visual_json_outbound(
            std::mem::take(&mut req.body),
            visual_sock,
            ru_guard,
            ctx,
            protected,
        );
    }

    let redacted = match &media {
        BodyMedia::Compressed(_) | BodyMedia::OpaqueBinary => {
            Err(OutboundReject::UnsupportedMedia(
                "refusing unscannable binary outbound request body".to_string(),
            ))
        }
        BodyMedia::Json => ctx
            .session
            .redact_json_body(std::mem::take(&mut req.body))
            .map_err(classify_outbound_err),
        BodyMedia::Text | BodyMedia::Sse => ctx
            .session
            .redact_text_body(std::mem::take(&mut req.body))
            .map_err(classify_outbound_err),
    }?;
    if let Some(ru_guard) = ctx.ru_guard.as_ref() {
        return finish_ru_guarded_body(redacted, media, ru_guard, ctx, protected);
    }
    Ok((redacted, VisualReplyContext::default()))
}

fn transform_visual_json_outbound(
    raw_body: Vec<u8>,
    visual_sock: &std::path::Path,
    ru_guard: &RuGuardClient,
    ctx: &SharedProxyCtx,
    protected: bool,
) -> Result<(Vec<u8>, VisualReplyContext), OutboundReject> {
    let prepared = redact_json_with_visual_sidecar(
        raw_body,
        ctx.options.ru_guard.visual_timeout_ms,
        visual_sock,
        |body| ctx.session.redact_json_body(body),
    )
    .map_err(classify_outbound_err)?;
    if protected {
        risk::admit(ctx, prepared.turns)?;
    }
    let wire = ru_guard
        .redact_outbound_json_pre_sanitized(prepared.body, prepared.approved.clone())
        .map_err(classify_outbound_err)?;
    if protected {
        let final_wire = ctx
            .session
            .finish_ru_outbound(
                wire,
                RuFinalStep::AlreadyScanned(CloudFormat::Json, prepared.approved),
            )
            .map_err(classify_outbound_err)?;
        return Ok((final_wire, prepared.visual_ctx));
    }
    Ok((wire, prepared.visual_ctx))
}

fn finish_ru_guarded_body(
    redacted: Vec<u8>,
    media: BodyMedia,
    ru_guard: &RuGuardClient,
    ctx: &SharedProxyCtx,
    protected: bool,
) -> Result<(Vec<u8>, VisualReplyContext), OutboundReject> {
    let (wire, visual_ctx, format) = match media {
        BodyMedia::Json => {
            let (w, vctx) = ru_guard
                .redact_outbound_json_scoped(redacted)
                .map_err(classify_outbound_err)?;
            (w, vctx, CloudFormat::Json)
        }
        BodyMedia::Text | BodyMedia::Sse => {
            let w = ru_guard
                .redact_outbound_text(redacted)
                .map_err(classify_outbound_err)?;
            (w, VisualReplyContext::default(), CloudFormat::Text)
        }
        BodyMedia::Compressed(_) | BodyMedia::OpaqueBinary => {
            return Err(OutboundReject::UnsupportedMedia(
                "unscannable RU body".into(),
            ));
        }
    };
    if protected {
        let final_wire = ctx
            .session
            .finish_ru_outbound(wire, RuFinalStep::AlreadyScanned(format, HashSet::new()))
            .map_err(classify_outbound_err)?;
        return Ok((final_wire, visual_ctx));
    }
    Ok((wire, visual_ctx))
}

fn classify_outbound_err(err: ProxyError) -> OutboundReject {
    match err {
        ProxyError::ResidualPii => OutboundReject::BadPayload(err.to_string()),
        ProxyError::ServiceUnavailable(msg) => OutboundReject::ServiceUnavailable(msg),
        ProxyError::InvalidHttp(msg) => match msg.strip_prefix("UNSUPPORTED_MEDIA:") {
            Some(rest) => OutboundReject::UnsupportedMedia(rest.to_owned()),
            None => OutboundReject::BadPayload(msg),
        },
        ProxyError::InvalidUpstream(_)
        | ProxyError::BodyTooLarge { .. }
        | ProxyError::Scanner(_)
        | ProxyError::Vault(_)
        | ProxyError::ActorClosed
        | ProxyError::Io(_)
        | ProxyError::IpcProtocol(_) => OutboundReject::Internal(err),
    }
}

fn prepare(
    req: &mut HttpRequest,
    target: &ParsedUpstream,
    ctx: &SharedProxyCtx,
) -> Result<(Vec<u8>, VisualReplyContext), OutboundReject> {
    risk::preflight(ctx)?;
    let reject = || OutboundReject::BadPayload("unsafe request target".into());
    let path = req.inspect_target(target).map_err(|_| reject())?;
    let scanned = ctx
        .session
        .redact_text_body(path.as_bytes().to_vec())
        .map_err(OutboundReject::Internal)?;
    if scanned != path.as_bytes()
        || (ctx.options.ru_egress.is_ru_compliance_active()
            && validate_ru_cloud_url(&path).is_err())
    {
        return Err(reject());
    }
    transform_outbound_body(req, ctx)
}
