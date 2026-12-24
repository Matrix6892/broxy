use super::*;
use crate::domain::visual_proto::{VisualReplyContext, VisualSseRestorer};

pub(super) fn stream_sse_response(
    resp_head: HttpResponseHead,
    plan: BodyPlan,
    initial_body: Vec<u8>,
    upstream: &mut UpstreamStream,
    client: &mut impl Write,
    ctx: &SharedProxyCtx,
    visual_ctx: &VisualReplyContext,
) -> Result<(), ProxyError> {
    let head_wire = resp_head.serialize_head(None);
    client
        .write_all(&head_wire)
        .map_err(|err| ProxyError::Io(err.to_string()))?;

    let mut sse = SseStreamProcessor::with_tool_guard(
        SseMode::Rehydrate(ctx.response_rehydrate),
        ctx.options.tool_guard.clone(),
    );
    let mut visual_sse = VisualSseRestorer::new(ctx.max_body_bytes);
    let mut store = |kind, bytes: &[u8]| ctx.session.vault_put(kind, bytes);
    let mut resolve = |handle: &broxy_vault::RefHandle| ctx.session.vault_resolve_clean(handle);
    let mut pending_line = Vec::<u8>::new();

    sse.limit_event_bytes(ctx.max_body_bytes);
    framing::consume(plan, initial_body, upstream, usize::MAX, |bytes| {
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
                let final_out = visual_sse.push_bytes(&out, visual_ctx)?;
                write_sse_chunk(client, &final_out)?;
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
        let final_out = visual_sse.push_bytes(&out, visual_ctx)?;
        write_sse_chunk(client, &final_out)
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
        let final_out = visual_sse.push_bytes(&out, visual_ctx)?;
        write_sse_chunk(client, &final_out)?;
    }
    let tail = sse.flush(&ctx.engine, &ctx.scan_policy, &mut store, &mut resolve)?;
    let mut final_tail = visual_sse.push_bytes(&tail, visual_ctx)?;
    final_tail.extend_from_slice(&visual_sse.flush(visual_ctx)?);
    if !final_tail.is_empty() {
        client
            .write_all(&encode_http_chunk(&final_tail))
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
