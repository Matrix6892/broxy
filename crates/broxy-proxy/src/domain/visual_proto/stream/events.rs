use super::{EventOutcome, VisualReplyContext, VisualSlotKey, VisualSseRestorer};
use crate::domain::error::ProxyError;
use crate::domain::json_node::{JsonNode, JsonObject};
use crate::domain::sse::{choice_frame, write_event_frame, write_provider_event};
use crate::domain::tool_guard::malformed;
use crate::domain::visual_proto::text::restore_content_node;

const MAX_META_SCALAR_BYTES: usize = 128;
const MAX_GEMINI_PART_INDEX: usize = 1024;

impl VisualSseRestorer {
    pub(super) fn transform_json_event(
        &mut self,
        event: &mut JsonNode,
        ctx: &VisualReplyContext,
        out: &mut Vec<u8>,
    ) -> Result<EventOutcome, ProxyError> {
        if event.get("choices").is_some() {
            return self.transform_openai(event, ctx, out);
        }
        if event.get("candidates").is_some() {
            return self.transform_gemini(event, ctx, out);
        }
        match event.get("type").and_then(JsonNode::as_str) {
            Some("content_block_stop") => {
                if let Some(idx) = event.get("index").and_then(JsonNode::as_u64) {
                    self.flush_slot(VisualSlotKey::AnthropicBlock(idx), ctx, out)?;
                }
                return Ok(EventOutcome::passthrough());
            }
            Some("content_block_start")
                if event
                    .pointer("/content_block/type")
                    .and_then(JsonNode::as_str)
                    == Some("text") =>
            {
                return self.transform_anthropic_field(event, "/content_block/text", ctx);
            }
            Some("content_block_delta")
                if event.pointer("/delta/type").and_then(JsonNode::as_str)
                    == Some("text_delta")
                    && event.pointer("/delta/partial_json").is_none() =>
            {
                return self.transform_anthropic_field(event, "/delta/text", ctx);
            }
            Some("response.output_text.delta") => {
                return self.transform_responses_delta(event, ctx);
            }
            Some("response.output_text.done" | "response.content_part.done") => {
                let oi = event
                    .get("output_index")
                    .and_then(JsonNode::as_u64)
                    .unwrap_or(0);
                let ci = event
                    .get("content_index")
                    .and_then(JsonNode::as_u64)
                    .unwrap_or(0);
                self.flush_slot(VisualSlotKey::ResponsesText(oi, ci), ctx, out)?;
                return Ok(EventOutcome::passthrough());
            }
            Some("response.completed") => {
                self.flush_all_slots(ctx, out)?;
                return Ok(EventOutcome::passthrough());
            }
            _ => {}
        }
        Ok(EventOutcome::passthrough())
    }

    fn transform_openai(
        &mut self,
        event: &mut JsonNode,
        ctx: &VisualReplyContext,
        out: &mut Vec<u8>,
    ) -> Result<EventOutcome, ProxyError> {
        update_openai_meta(&mut self.openai_meta, event);
        let mut changed = false;
        let mut delayed = false;
        let mut ready = event.get("usage").is_some();
        let mut finished = Vec::new();
        if let Some(choices) = event.get_mut("choices").and_then(JsonNode::as_array_mut) {
            for (pos, choice) in choices.iter_mut().enumerate() {
                let idx = choice
                    .get("index")
                    .and_then(JsonNode::as_u64)
                    .unwrap_or(u64::try_from(pos).unwrap_or(0));
                let has_finish = choice.get("finish_reason").is_some_and(|v| !v.is_null());
                let has_delta_meta = choice
                    .get("delta")
                    .and_then(JsonNode::as_object)
                    .is_some_and(|d| d.keys().any(|k| k != "content"));
                ready |= has_finish || has_delta_meta || choice.get("message").is_some();
                let mut flushed_inline = false;
                if let Some(JsonNode::String(text)) = choice.pointer_mut("/delta/content") {
                    let original = text.clone();
                    if text.is_empty() {
                        ready = true;
                    } else {
                        *text = self.push_slot(VisualSlotKey::OpenAiChoice(idx), text, ctx)?;
                    }
                    if has_finish {
                        let tail = self.take_slot_tail(VisualSlotKey::OpenAiChoice(idx), ctx);
                        text.push_str(&tail);
                        flushed_inline = true;
                    }
                    changed |= *text != original;
                    delayed |= text.is_empty() && !original.is_empty();
                    ready |= !text.is_empty();
                }
                if let Some(msg_content) = choice.pointer_mut("/message/content") {
                    changed |= restore_content_node(msg_content, ctx);
                }
                if has_finish && !flushed_inline {
                    finished.push(idx);
                }
            }
        }
        for idx in finished {
            self.flush_slot(VisualSlotKey::OpenAiChoice(idx), ctx, out)?;
        }
        Ok(EventOutcome {
            emit: ready || !delayed,
            changed,
        })
    }

    fn transform_anthropic_field(
        &mut self,
        event: &mut JsonNode,
        pointer: &str,
        ctx: &VisualReplyContext,
    ) -> Result<EventOutcome, ProxyError> {
        let idx = event.get("index").and_then(JsonNode::as_u64).unwrap_or(0);
        if let Some(JsonNode::String(text)) = event.pointer_mut(pointer)
            && !text.is_empty()
        {
            let next = self.push_slot(VisualSlotKey::AnthropicBlock(idx), text, ctx)?;
            let changed = next != *text;
            *text = next;
            return Ok(EventOutcome {
                emit: !text.is_empty() || pointer == "/content_block/text",
                changed,
            });
        }
        Ok(EventOutcome::passthrough())
    }

    fn transform_responses_delta(
        &mut self,
        event: &mut JsonNode,
        ctx: &VisualReplyContext,
    ) -> Result<EventOutcome, ProxyError> {
        let oi = event
            .get("output_index")
            .and_then(JsonNode::as_u64)
            .unwrap_or(0);
        let ci = event
            .get("content_index")
            .and_then(JsonNode::as_u64)
            .unwrap_or(0);
        if let Some(JsonNode::String(text)) = event.get_mut("delta")
            && !text.is_empty()
        {
            let next = self.push_slot(VisualSlotKey::ResponsesText(oi, ci), text, ctx)?;
            let changed = next != *text;
            *text = next;
            return Ok(EventOutcome {
                emit: !text.is_empty(),
                changed,
            });
        }
        Ok(EventOutcome::passthrough())
    }

    fn transform_gemini(
        &mut self,
        event: &mut JsonNode,
        ctx: &VisualReplyContext,
        out: &mut Vec<u8>,
    ) -> Result<EventOutcome, ProxyError> {
        let mut changed = false;
        let mut delayed = false;
        let mut ready = false;
        let mut finish_cands = Vec::new();
        if let Some(cands) = event.get_mut("candidates").and_then(JsonNode::as_array_mut) {
            for (ci, cand) in cands.iter_mut().enumerate() {
                let cidx = cand
                    .get("index")
                    .and_then(JsonNode::as_u64)
                    .unwrap_or(u64::try_from(ci).unwrap_or(0));
                let has_finish = cand.get("finishReason").is_some_and(|v| !v.is_null());
                ready |= has_finish;
                if let Some(parts) = cand
                    .pointer_mut("/content/parts")
                    .and_then(JsonNode::as_array_mut)
                {
                    for (pi, part) in parts.iter_mut().enumerate() {
                        if part.get("functionCall").is_some() {
                            ready = true;
                            continue;
                        }
                        if let Some(JsonNode::String(text)) = part.get_mut("text") {
                            let key =
                                VisualSlotKey::GeminiPart(cidx, u64::try_from(pi).unwrap_or(0));
                            let original = text.clone();
                            if !text.is_empty() {
                                *text = self.push_slot(key, text, ctx)?;
                            }
                            if has_finish {
                                let tail = self.take_slot_tail(key, ctx);
                                text.push_str(&tail);
                            }
                            changed |= *text != original;
                            delayed |= text.is_empty() && !original.is_empty();
                            ready |= !text.is_empty();
                        }
                    }
                }
                if has_finish {
                    finish_cands.push(cidx);
                }
            }
        }
        for cidx in finish_cands {
            let keys: Vec<VisualSlotKey> = self
                .slots
                .keys()
                .copied()
                .filter(|k| matches!(k, VisualSlotKey::GeminiPart(c, _) if *c == cidx))
                .collect();
            for key in keys {
                self.flush_slot(key, ctx, out)?;
            }
        }
        Ok(EventOutcome {
            emit: ready || !delayed,
            changed,
        })
    }
}

pub(super) fn emit_flushed_slot(
    key: VisualSlotKey,
    tail: String,
    openai_meta: &JsonObject,
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    match key {
        VisualSlotKey::OpenAiChoice(index) => {
            let frame = choice_frame(openai_meta, index, &tail);
            let encoded = serde_json::to_string(&frame).map_err(|_| malformed())?;
            write_event_frame(&[], Some(&encoded), out);
        }
        VisualSlotKey::AnthropicBlock(index) => {
            let delta = JsonNode::obj([
                ("type", JsonNode::from("text_delta")),
                ("text", JsonNode::from(tail)),
            ]);
            let frame = JsonNode::obj([
                ("type", JsonNode::from("content_block_delta")),
                ("index", JsonNode::from(index)),
                ("delta", delta),
            ]);
            let encoded = serde_json::to_string(&frame).map_err(|_| malformed())?;
            write_provider_event(Some("content_block_delta"), &encoded, out);
        }
        VisualSlotKey::ResponsesText(oi, ci) => {
            let frame = JsonNode::obj([
                ("type", JsonNode::from("response.output_text.delta")),
                ("output_index", JsonNode::from(oi)),
                ("content_index", JsonNode::from(ci)),
                ("delta", JsonNode::from(tail)),
            ]);
            let encoded = serde_json::to_string(&frame).map_err(|_| malformed())?;
            write_event_frame(&[], Some(&encoded), out);
        }
        VisualSlotKey::GeminiPart(ci, pi) => {
            let idx = usize::try_from(pi).unwrap_or(usize::MAX);
            if idx > MAX_GEMINI_PART_INDEX {
                return Err(ProxyError::BodyTooLarge {
                    limit: MAX_GEMINI_PART_INDEX,
                });
            }
            let mut parts = Vec::with_capacity(idx + 1);
            for _ in 0..idx {
                parts.push(JsonNode::obj([("text", JsonNode::from(""))]));
            }
            parts.push(JsonNode::obj([("text", JsonNode::from(tail))]));
            let content = JsonNode::obj([("parts", JsonNode::Array(parts))]);
            let cand = JsonNode::obj([("index", JsonNode::from(ci)), ("content", content)]);
            let frame = JsonNode::obj([("candidates", JsonNode::Array(vec![cand]))]);
            let encoded = serde_json::to_string(&frame).map_err(|_| malformed())?;
            write_event_frame(&[], Some(&encoded), out);
        }
    }
    Ok(())
}

fn update_openai_meta(meta: &mut JsonObject, event: &JsonNode) {
    for key in ["id", "object", "model", "system_fingerprint"] {
        if let Some(text) = bounded_scalar(event.get(key)) {
            meta.insert(key.into(), text.into());
        }
    }
    if let Some(created) = event.get("created").and_then(JsonNode::as_u64) {
        meta.insert("created".into(), created.into());
    }
}

fn bounded_scalar(val: Option<&JsonNode>) -> Option<String> {
    let s = val?.as_str()?;
    s.get(..s.floor_char_boundary(MAX_META_SCALAR_BYTES))
        .map(str::to_owned)
}
