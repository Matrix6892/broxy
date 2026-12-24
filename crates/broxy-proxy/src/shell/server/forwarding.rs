use super::*;
use crate::domain::cloud_wire::{filter_ru_cloud_request_headers, validate_ru_cloud_url};
use crate::domain::visual_proto::VisualReplyContext;
use crate::shell::actor::RuFinalStep;
use crate::shell::ru_guard::residual::CloudFormat;

#[cfg(test)]
mod residual_tests;
mod sse;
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
    let route = req.inspect_target(target);
    let allowed = match route {
        Ok(path) => {
            let scanner_ok =
                ctx.session.redact_text_body(path.as_bytes().to_vec())? == path.as_bytes();
            let ru_url_ok = if ctx.options.ru_egress.is_ru_compliance_active() {
                validate_ru_cloud_url(&path).is_ok()
            } else {
                true
            };
            scanner_ok && ru_url_ok
        }
        Err(_) => false,
    };
    if !allowed {
        client
            .write_all(&error_response_wire(
                400,
                "Bad Request",
                "unsafe request target",
            ))
            .map_err(|err| ProxyError::Io(err.to_string()))?;
        return Ok(());
    }
    if ctx.options.ru_egress.is_ru_compliance_active() {
        req.headers = filter_ru_cloud_request_headers(&req.headers);
    }
    let (outbound_body, visual_ctx) = match transform_outbound_body(&mut req, ctx) {
        Ok(pair) => pair,
        Err(OutboundReject::UnsupportedMedia(msg)) => {
            let _w = client.write_all(&error_response_wire(415, "Unsupported Media Type", &msg));
            return Ok(());
        }
        Err(OutboundReject::BadPayload(msg)) => {
            let _w = client.write_all(&error_response_wire(400, "Bad Request", &msg));
            return Ok(());
        }
        Err(OutboundReject::Internal(err)) => return Err(err),
    };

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
    UnsupportedMedia(String),
    BadPayload(String),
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
    if ru_active && let Some(bin_kind) = broxy_ru_pii::detect_binary(&req.body) {
        return Err(OutboundReject::UnsupportedMedia(format!(
            "refusing binary container ({}) with potential burned-in PHI/PII under 152-FZ",
            bin_kind.as_str()
        )));
    }
    let media = req.body_media();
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
    if protected
        && matches!(media, BodyMedia::Json)
        && ctx.options.ru_guard.visual_socket.is_some()
        && let Some(ru_guard) = ctx.ru_guard.as_ref()
    {
        let (wire, visual_ctx) = ru_guard
            .redact_outbound_json_scoped(std::mem::take(&mut req.body))
            .map_err(classify_outbound_err)?;
        let final_wire = ctx
            .session
            .finish_ru_outbound(wire, RuFinalStep::AlreadyScanned(CloudFormat::Json))
            .map_err(classify_outbound_err)?;
        return Ok((final_wire, visual_ctx));
    }

    let redacted = match &media {
        BodyMedia::Compressed(enc) => Err(OutboundReject::UnsupportedMedia(format!(
            "refusing compressed outbound request body (`Content-Encoding: {enc}`) to guarantee zero-leak scanning"
        ))),
        BodyMedia::OpaqueBinary => Err(OutboundReject::UnsupportedMedia(
            "refusing unscannable binary outbound request body".to_string(),
        )),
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
                .finish_ru_outbound(wire, RuFinalStep::AlreadyScanned(format))
                .map_err(classify_outbound_err)?;
            return Ok((final_wire, visual_ctx));
        }
        return Ok((wire, visual_ctx));
    }
    Ok((redacted, VisualReplyContext::default()))
}

fn classify_outbound_err(err: ProxyError) -> OutboundReject {
    match err {
        ProxyError::ResidualPii => OutboundReject::BadPayload(err.to_string()),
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

fn forward_buffered_response(
    resp_head: HttpResponseHead,
    plan: BodyPlan,
    initial_body: Vec<u8>,
    upstream: &mut UpstreamStream,
    client: &mut impl Write,
    ctx: &SharedProxyCtx,
    visual_ctx: &VisualReplyContext,
) -> Result<(), ProxyError> {
    let raw_body = framing::collect(plan, initial_body, upstream, ctx.max_body_bytes)?;

    let final_body = match resp_head.body_media() {
        BodyMedia::Json => {
            let unaliased = if let Some(ru_guard) = ctx.ru_guard.as_ref() {
                ru_guard.decode_inbound_json(raw_body)?
            } else {
                raw_body
            };
            let guarded = ctx.options.tool_guard.filter_json(unaliased)?;
            let rehydrated = if contains_ref_marker(&guarded) {
                let expanded = ctx.session.rehydrate_json_clean(guarded)?;
                ctx.options.tool_guard.filter_json(expanded)?
            } else {
                guarded
            };
            if visual_ctx.is_empty() {
                rehydrated
            } else {
                let restored = visual_ctx.restore_json_bytes(&rehydrated)?;
                ctx.options.tool_guard.filter_json(restored)?
            }
        }
        BodyMedia::Text | BodyMedia::Sse => {
            let unaliased = if let Some(ru_guard) = ctx.ru_guard.as_ref() {
                ru_guard.decode_inbound_text(raw_body)?
            } else {
                raw_body
            };
            let rehydrated = if contains_ref_marker(&unaliased) {
                ctx.session.rehydrate_text_clean(unaliased)?
            } else {
                unaliased
            };
            visual_ctx.restore_text_bytes(&rehydrated)
        }
        BodyMedia::OpaqueBinary | BodyMedia::Compressed(_) => raw_body,
    };
    let mut wire = resp_head.serialize_head(Some(final_body.len()));
    wire.extend_from_slice(&final_body);
    client
        .write_all(&wire)
        .and_then(|()| client.flush())
        .map_err(|err| ProxyError::Io(err.to_string()))
}

fn contains_ref_marker(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|w| w == b"ref:" || w == b"\\u00")
}
