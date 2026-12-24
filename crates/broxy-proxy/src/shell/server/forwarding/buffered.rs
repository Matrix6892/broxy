use super::*;
use crate::domain::visual_proto::VisualReplyContext;

pub(super) fn forward_buffered_response(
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
