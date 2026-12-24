//! Pure Sans-I/O W3C SSE streaming visual alias restorer strictly limited to display text.
//!
//! Never rewrites tool-call arguments (`tool_calls`, `function_call`, `tool_use`, `partial_json`,
//! `input_json_delta`, `response.function_call_arguments.delta`, `functionCall`) and buffers
//! partial `[V...]` / `@O...` prefixes per logical choice/block slot across consecutive deltas.

mod events;

use std::collections::BTreeMap;

use crate::domain::error::ProxyError;
use crate::domain::guard_json;
use crate::domain::json_node::{JsonNode, JsonObject};
use crate::domain::sse::write_event_frame;
use crate::domain::tool_guard::malformed;

use super::VisualReplyContext;
use super::text::VisualTextStream;

const MAX_SSE_EVENT_BYTES: usize = 256 * 1024;
const MAX_SSE_SLOTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum VisualSlotKey {
    OpenAiChoice(u64),
    AnthropicBlock(u64),
    ResponsesText(u64, u64),
    GeminiPart(u64, u64),
}

struct EventOutcome {
    emit: bool,
    changed: bool,
}

impl EventOutcome {
    const fn passthrough() -> Self {
        Self {
            emit: true,
            changed: false,
        }
    }
}

/// Chunk- and delta-boundary-safe W3C SSE visual alias restorer strictly limited to display text.
pub struct VisualSseRestorer {
    line_buf: Vec<u8>,
    event_meta: Vec<String>,
    event_data: Vec<String>,
    event_limit: usize,
    event_bytes: usize,
    openai_meta: JsonObject,
    slots: BTreeMap<VisualSlotKey, VisualTextStream>,
}

impl VisualSseRestorer {
    #[must_use]
    pub fn new(max_event_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            event_meta: Vec::new(),
            event_data: Vec::new(),
            event_limit: MAX_SSE_EVENT_BYTES.min(max_event_bytes),
            event_bytes: 0,
            openai_meta: JsonObject::new(),
            slots: BTreeMap::new(),
        }
    }

    /// Feeds arbitrary SSE wire bytes and returns ready restored SSE bytes.
    pub fn push_bytes(
        &mut self,
        chunk: &[u8],
        ctx: &VisualReplyContext,
    ) -> Result<Vec<u8>, ProxyError> {
        if ctx.is_empty() || chunk.is_empty() {
            return Ok(chunk.to_vec());
        }
        let mut out = Vec::with_capacity(chunk.len());
        for piece in chunk.split_inclusive(|b| *b == b'\n') {
            if self.line_buf.len().saturating_add(piece.len()) > self.event_limit {
                return Err(ProxyError::BodyTooLarge {
                    limit: self.event_limit,
                });
            }
            self.line_buf.extend_from_slice(piece);
            if piece.ends_with(b"\n") {
                let line = std::mem::take(&mut self.line_buf);
                self.ingest_line(&String::from_utf8_lossy(&line), ctx, &mut out)?;
            }
        }
        Ok(out)
    }

    /// Flushes any trailing partial SSE line/event and all buffered slot prefixes at stream EOF.
    pub fn flush(&mut self, ctx: &VisualReplyContext) -> Result<Vec<u8>, ProxyError> {
        if ctx.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            let rest = std::mem::take(&mut self.line_buf);
            self.ingest_line(&String::from_utf8_lossy(&rest), ctx, &mut out)?;
        }
        self.dispatch_event(ctx, &mut out)?;
        self.flush_all_slots(ctx, &mut out)?;
        Ok(out)
    }

    fn ingest_line(
        &mut self,
        raw_line: &str,
        ctx: &VisualReplyContext,
        out: &mut Vec<u8>,
    ) -> Result<(), ProxyError> {
        let trimmed = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = trimmed.strip_prefix('\u{feff}').unwrap_or(trimmed);
        if trimmed.contains('\r') {
            return Err(malformed());
        }
        if trimmed.is_empty() {
            return self.dispatch_event(ctx, out);
        }
        self.event_bytes = self.event_bytes.saturating_add(raw_line.len());
        if self.event_bytes > self.event_limit {
            return Err(ProxyError::BodyTooLarge {
                limit: self.event_limit,
            });
        }
        if let Some(payload) = trimmed.strip_prefix("data:") {
            let data = payload.strip_prefix(' ').unwrap_or(payload);
            self.event_data.push(data.to_owned());
        } else {
            self.event_meta.push(trimmed.to_owned());
        }
        Ok(())
    }

    fn dispatch_event(
        &mut self,
        ctx: &VisualReplyContext,
        out: &mut Vec<u8>,
    ) -> Result<(), ProxyError> {
        let meta = std::mem::take(&mut self.event_meta);
        let data = std::mem::take(&mut self.event_data);
        self.event_bytes = 0;
        if meta.is_empty() && data.is_empty() {
            return Ok(());
        }
        if data.is_empty() {
            write_event_frame(&meta, None, out);
            return Ok(());
        }
        let joined = data.join("\n");
        if joined == "[DONE]" && matches!(single_sse_event_name(&meta), Ok(None | Some("message")))
        {
            self.flush_all_slots(ctx, out)?;
            write_event_frame(&meta, Some("[DONE]"), out);
            return Ok(());
        }
        if let Ok(mut json_val) = guard_json::parse(joined.as_bytes()) {
            if !is_allowed_json_sse_event_header(&meta, &json_val) {
                write_event_frame(&meta, Some(&joined), out);
                return Ok(());
            }
            let outcome = self.transform_json_event(&mut json_val, ctx, out)?;
            if outcome.emit {
                let payload = if outcome.changed {
                    let bytes = guard_json::rewrite(joined.as_bytes(), &json_val)?;
                    String::from_utf8(bytes).map_err(|_| malformed())?
                } else {
                    joined
                };
                write_event_frame(&meta, Some(&payload), out);
            }
            return Ok(());
        }
        if joined.trim_start().starts_with(['{', '[']) {
            return Err(malformed());
        }
        // Strict display-only allowlist: never rewrite raw/unstructured SSE events.
        write_event_frame(&meta, Some(&joined), out);
        Ok(())
    }

    fn push_slot(
        &mut self,
        key: VisualSlotKey,
        text: &str,
        ctx: &VisualReplyContext,
    ) -> Result<String, ProxyError> {
        if !self.slots.contains_key(&key) && self.slots.len() >= MAX_SSE_SLOTS {
            return Err(ProxyError::BodyTooLarge {
                limit: MAX_SSE_SLOTS,
            });
        }
        Ok(self.slots.entry(key).or_default().push(text, ctx))
    }

    fn take_slot_tail(&mut self, key: VisualSlotKey, ctx: &VisualReplyContext) -> String {
        let Some(mut slot) = self.slots.remove(&key) else {
            return String::new();
        };
        slot.flush(ctx)
    }

    fn flush_slot(
        &mut self,
        key: VisualSlotKey,
        ctx: &VisualReplyContext,
        out: &mut Vec<u8>,
    ) -> Result<(), ProxyError> {
        let tail = self.take_slot_tail(key, ctx);
        if tail.is_empty() {
            return Ok(());
        }
        events::emit_flushed_slot(key, tail, &self.openai_meta, out)
    }

    fn flush_all_slots(
        &mut self,
        ctx: &VisualReplyContext,
        out: &mut Vec<u8>,
    ) -> Result<(), ProxyError> {
        let keys: Vec<VisualSlotKey> = self.slots.keys().copied().collect();
        for key in keys {
            self.flush_slot(key, ctx, out)?;
        }
        Ok(())
    }
}

fn single_sse_event_name(meta: &[String]) -> Result<Option<&str>, ()> {
    let mut found = None;
    for line in meta {
        if let Some(rest) = line.strip_prefix("event:") {
            if found.is_some() {
                return Err(());
            }
            found = Some(rest.trim());
        }
    }
    Ok(found)
}

fn is_allowed_json_sse_event_header(meta: &[String], event: &JsonNode) -> bool {
    match single_sse_event_name(meta) {
        Ok(None | Some("message")) => true,
        Ok(Some(
            ev @ ("content_block_start"
            | "content_block_delta"
            | "content_block_stop"
            | "response.output_text.delta"
            | "response.output_text.done"
            | "response.content_part.done"
            | "response.completed"),
        )) => event.get("type").and_then(JsonNode::as_str) == Some(ev),
        Ok(Some(_)) | Err(()) => false,
    }
}
