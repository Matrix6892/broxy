use super::*;
use crate::domain::cloud_wire::{filter_ru_cloud_request_headers, validate_ru_cloud_url};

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
            .write_all(&error_response_wire(400, "Bad Request", "unsafe request target"))
            .map_err(|err| ProxyError::Io(err.to_string()))?;
        return Ok(());
    }
    if ctx.options.ru_egress.is_ru_compliance_active() {
        req.headers = filter_ru_cloud_request_headers(&req.headers);
    }
    let outbound_body = match transform_outbound_body(&mut req, ctx) {
        Ok(b) => b,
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

    let (resp_head, plan, initial_body) = match framing::read_response_head(&mut upstream) {
        Ok(parts) => parts,
        Err(ProxyError::InvalidHttp(msg)) => {
            return client
                .write_all(&error_response_wire(502, "Bad Gateway", &msg))
                .map_err(|e| ProxyError::Io(e.to_string()));
        }
        Err(err) => return Err(err),
    };
    if req.method == "HEAD" || matches!(resp_head.status_code, 204 | 304) {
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
        stream_sse_response(resp_head, plan, initial_body, &mut upstream, client, ctx)
    } else {
        forward_buffered_response(resp_head, plan, initial_body, &mut upstream, client, ctx)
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
) -> Result<Vec<u8>, OutboundReject> {
    if req.body.is_empty() {
        return Ok(Vec::new());
    }
    let ru_active = ctx.options.ru_egress.is_ru_compliance_active();
    if ru_active && let Some(bin_kind) = broxy_ru_pii::detect_binary(&req.body) {
        return Err(OutboundReject::UnsupportedMedia(format!(
            "refusing binary container ({}) with potential burned-in PHI/PII under 152-FZ",
            bin_kind.as_str()
        )));
    }
    let media = req.body_media();
    // P1-06: For RU-protected text/bank-exchange payloads, decode CP1251/UTF-8 first before
    // running generic UTF-8 scanner so legacy 1C/bank encodings never fail before transcoding.
    if ru_active
        && matches!(media, BodyMedia::Text | BodyMedia::Sse)
        && let Some(ru_guard) = ctx.ru_guard.as_ref()
    {
        let ru_done = ru_guard
            .redact_outbound_text(std::mem::take(&mut req.body))
            .map_err(classify_outbound_err)?;
        return ctx
            .session
            .redact_text_body(ru_done)
            .map_err(classify_outbound_err);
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
        return match media {
            BodyMedia::Json => ru_guard
                .redact_outbound_json(redacted)
                .map_err(classify_outbound_err),
            BodyMedia::Text | BodyMedia::Sse => ru_guard
                .redact_outbound_text(redacted)
                .map_err(classify_outbound_err),
            BodyMedia::Compressed(_) | BodyMedia::OpaqueBinary => Ok(redacted),
        };
    }
    Ok(redacted)
}

fn classify_outbound_err(err: ProxyError) -> OutboundReject {
    match err {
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

fn stream_sse_response(
    resp_head: HttpResponseHead,
    plan: BodyPlan,
    initial_body: Vec<u8>,
    upstream: &mut UpstreamStream,
    client: &mut impl Write,
    ctx: &SharedProxyCtx,
) -> Result<(), ProxyError> {
    let head_wire = resp_head.serialize_head(None);
    client
        .write_all(&head_wire)
        .map_err(|err| ProxyError::Io(err.to_string()))?;

    let mut sse = SseStreamProcessor::with_tool_guard(
        SseMode::Rehydrate(ctx.response_rehydrate),
        ctx.options.tool_guard.clone(),
    );
    let mut store = |kind, bytes: &[u8]| ctx.session.vault_put(kind, bytes);
    let mut resolve = |handle: &broxy_vault::RefHandle| ctx.session.vault_resolve_clean(handle);
    let mut pending_line = Vec::<u8>::new();

    sse.limit_event_bytes(ctx.max_body_bytes);
    framing::consume(plan, initial_body, upstream, usize::MAX, |bytes| {
        // P1-03: Decode RU micro-tokens per complete SSE line before ToolGuard & CleanOnly
        // rehydration so streaming and buffered responses share identical identity semantics.
        if let Some(ru_guard) = ctx.ru_guard.as_ref() {
            pending_line.extend_from_slice(bytes);
            if pending_line.len() > ctx.max_body_bytes {
                return Err(ProxyError::BodyTooLarge {
                    limit: ctx.max_body_bytes,
                });
            }
            while let Some(nl) = pending_line.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = pending_line.drain(..=nl).collect();
                let decoded = ru_guard.decode_inbound_text(line)?;
                let out = sse.push_bytes(
                    &decoded,
                    &ctx.engine,
                    &ctx.scan_policy,
                    &mut store,
                    &mut resolve,
                )?;
                write_sse_chunk(client, &out)?;
            }
            return Ok(());
        }
        let out = sse.push_bytes(
            bytes,
            &ctx.engine,
            &ctx.scan_policy,
            &mut store,
            &mut resolve,
        )?;
        write_sse_chunk(client, &out)
    })?;

    if !pending_line.is_empty()
        && let Some(ru_guard) = ctx.ru_guard.as_ref()
    {
        let decoded = ru_guard.decode_inbound_text(std::mem::take(&mut pending_line))?;
        let out = sse.push_bytes(
            &decoded,
            &ctx.engine,
            &ctx.scan_policy,
            &mut store,
            &mut resolve,
        )?;
        write_sse_chunk(client, &out)?;
    }
    let tail = sse.flush(&ctx.engine, &ctx.scan_policy, &mut store, &mut resolve)?;
    if !tail.is_empty() {
        client
            .write_all(&encode_http_chunk(&tail))
            .map_err(|err| ProxyError::Io(err.to_string()))?;
    }
    client
        .write_all(b"0\r\n\r\n")
        .and_then(|()| client.flush())
        .map_err(|err| ProxyError::Io(err.to_string()))
}

fn write_sse_chunk(client: &mut impl Write, bytes: &[u8]) -> Result<(), ProxyError> {
    if bytes.is_empty() {
        return Ok(());
    }
    client
        .write_all(&encode_http_chunk(bytes))
        .and_then(|()| client.flush())
        .map_err(|err| ProxyError::Io(err.to_string()))
}

fn forward_buffered_response(
    resp_head: HttpResponseHead,
    plan: BodyPlan,
    initial_body: Vec<u8>,
    upstream: &mut UpstreamStream,
    client: &mut impl Write,
    ctx: &SharedProxyCtx,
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
            if contains_ref_marker(&guarded) {
                let expanded = ctx.session.rehydrate_json_clean(guarded)?;
                ctx.options.tool_guard.filter_json(expanded)?
            } else {
                guarded
            }
        }
        BodyMedia::Text | BodyMedia::Sse => {
            let unaliased = if let Some(ru_guard) = ctx.ru_guard.as_ref() {
                ru_guard.decode_inbound_text(raw_body)?
            } else {
                raw_body
            };
            if contains_ref_marker(&unaliased) {
                ctx.session.rehydrate_text_clean(unaliased)?
            } else {
                unaliased
            }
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
