//! Pure SSE (`text/event-stream`) streaming state machine (INV-2):
//! - Assembles complete events at blank-line delimiters (supporting multi-line `data:` per W3C SSE).
//! - Retains metadata-only events (role, finish_reason, usage) without dropping sibling fields.
//! - Keys carry buffers per logical choice / content-block index (capped at `MAX_SSE_SLOTS`) so
//!   multi-choice streams never collide.
//! - Shares ONE bounded scalar envelope metadata struct across all slots (O(1) <= 512 B metadata
//!   memory, zero per-slot JSON value cloning).

use std::collections::BTreeMap;

use broxy_scanner::{RehydratePolicy, ScanPolicy, ScannerEngine, StreamRehydrator, StreamScanner};
use broxy_vault::{RefHandle, RefKind, VaultError};

use super::error::ProxyError;
use super::json_node::{JsonNode, JsonObject};
mod slots;
const MAX_SSE_EVENT_BYTES: usize = 256 * 1024;
const MAX_SSE_SLOTS: usize = 64;
const MAX_ENVELOPE_SCALAR_BYTES: usize = 128;

/// Operating direction/mode of [`SseStreamProcessor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseMode {
    /// Scan and redact secrets/hashes/fingerprints across SSE chunks.
    Redact,
    /// Rehydrate handles split across SSE delta chunks according to [`RehydratePolicy`].
    Rehydrate(RehydratePolicy),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SlotKind {
    OpenAiChoice(u64),
    AnthropicBlock(u64),
    PlainData,
}

/// Copy only bounded scalar metadata used to reconstruct delayed text and calls.
fn update_choice_meta(meta: &mut JsonObject, event: &JsonNode) {
    for key in ["id", "object", "model", "system_fingerprint"] {
        if let Some(text) = bounded_scalar_str(event.get(key)) {
            meta.insert(key.into(), text.into());
        }
    }
    if let Some(created) = event.get("created").and_then(JsonNode::as_u64) {
        meta.insert("created".into(), created.into());
    }
}

enum SlotState {
    Redact(StreamScanner),
    Rehydrate(StreamRehydrator),
}
impl SlotState {
    fn new(mode: SseMode) -> Self {
        match mode {
            SseMode::Redact => Self::Redact(StreamScanner::new()),
            SseMode::Rehydrate(p) => Self::Rehydrate(StreamRehydrator::new(p)),
        }
    }
}

/// Chunk-boundary-safe SSE event framer and per-slot incremental delta transformer.
pub struct SseStreamProcessor {
    mode: SseMode,
    tools: Option<super::stream_tools::StreamTools>,
    line_buf: Vec<u8>,
    event_non_data_lines: Vec<String>,
    event_data_lines: Vec<String>,
    event_limit: usize,
    event_bytes: usize,
    openai_meta: JsonObject,
    anthropic_type: Option<String>,
    anthropic_delta_type: Option<String>,
    slots: BTreeMap<SlotKind, SlotState>,
}

impl SseStreamProcessor {
    /// Creates an SSE stream processor in `mode`.
    #[must_use]
    pub fn new(mode: SseMode) -> Self {
        Self::with_tool_guard(mode, Default::default())
    }
    pub fn with_tool_guard(mode: SseMode, policy: super::tool_guard::ToolGuardPolicy) -> Self {
        let tools = super::stream_tools::StreamTools::new(policy.mode());
        Self {
            mode,
            tools,
            line_buf: Vec::new(),
            event_non_data_lines: Vec::new(),
            event_data_lines: Vec::new(),
            event_limit: MAX_SSE_EVENT_BYTES,
            event_bytes: 0,
            openai_meta: JsonObject::new(),
            anthropic_type: None,
            anthropic_delta_type: None,
            slots: BTreeMap::new(),
        }
    }

    pub(crate) fn limit_event_bytes(&mut self, limit: usize) {
        self.event_limit = MAX_SSE_EVENT_BYTES.min(limit);
    }

    /// Feeds arbitrary incoming TCP bytes of an SSE stream and returns ready SSE wire bytes.
    pub fn push_bytes<S, R>(
        &mut self,
        chunk: &[u8],
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        store: &mut S,
        resolve: &mut R,
    ) -> Result<Vec<u8>, ProxyError>
    where
        S: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
    {
        let mut out = Vec::new();
        for piece in chunk.split_inclusive(|b| *b == b'\n') {
            if self.line_buf.len().saturating_add(piece.len()) > self.event_limit {
                return Err(ProxyError::BodyTooLarge {
                    limit: self.event_limit,
                });
            }
            self.line_buf.extend_from_slice(piece);
            if piece.ends_with(b"\n") {
                let line = std::mem::take(&mut self.line_buf);
                self.ingest_line(
                    &String::from_utf8_lossy(&line),
                    engine,
                    policy,
                    store,
                    resolve,
                    &mut out,
                )?;
            }
        }
        Ok(out)
    }

    /// Flushes any buffered partial SSE event and all per-slot streaming tails at EOF.
    pub fn flush<S, R>(
        &mut self,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        store: &mut S,
        resolve: &mut R,
    ) -> Result<Vec<u8>, ProxyError>
    where
        S: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
    {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            let rest = std::mem::take(&mut self.line_buf);
            let line = String::from_utf8_lossy(&rest);
            self.ingest_line(&line, engine, policy, store, resolve, &mut out)?;
        }
        self.dispatch_assembled_event(engine, policy, store, resolve, &mut out)?;
        if self.tools.as_ref().is_some_and(|t| t.pending()) {
            return Err(super::tool_guard::malformed());
        }
        self.flush_all_slots(engine, policy, store, resolve, &mut out)?;
        Ok(out)
    }

    fn ingest_line<S, R>(
        &mut self,
        raw_line: &str,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        store: &mut S,
        resolve: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<(), ProxyError>
    where
        S: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
    {
        let trimmed = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = trimmed.strip_prefix('\u{feff}').unwrap_or(trimmed);
        if trimmed.contains('\r') {
            return Err(super::tool_guard::malformed());
        }
        if trimmed.is_empty() {
            return self.dispatch_assembled_event(engine, policy, store, resolve, out);
        }
        self.event_bytes = self.event_bytes.saturating_add(raw_line.len());
        if self.event_bytes > self.event_limit {
            return Err(ProxyError::BodyTooLarge {
                limit: self.event_limit,
            });
        }
        if let Some(payload) = trimmed.strip_prefix("data:") {
            let data = payload.strip_prefix(' ').unwrap_or(payload);
            self.event_data_lines.push(data.to_string());
        } else {
            self.event_non_data_lines.push(trimmed.to_string());
        }
        Ok(())
    }

    fn dispatch_assembled_event<S, R>(
        &mut self,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        store: &mut S,
        resolve: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<(), ProxyError>
    where
        S: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&RefHandle) -> Result<Vec<u8>, VaultError>,
    {
        let meta_lines = std::mem::take(&mut self.event_non_data_lines);
        let data_lines = std::mem::take(&mut self.event_data_lines);
        self.event_bytes = 0;

        if meta_lines.is_empty() && data_lines.is_empty() {
            return Ok(());
        }
        if data_lines.is_empty() {
            write_event_frame(&meta_lines, None, out);
            return Ok(());
        }

        let joined_data = data_lines.join("\n");
        if joined_data == "[DONE]" {
            if let Some(tools) = &mut self.tools {
                let mut replay = Vec::new();
                tools.done(&self.openai_meta, &mut replay)?;
                out.extend(replay);
            }
            self.flush_all_slots(engine, policy, store, resolve, out)?;
            write_event_frame(&meta_lines, Some("[DONE]"), out);
            return Ok(());
        }

        if let Ok(mut json_val) = super::guard_json::parse(joined_data.as_bytes()) {
            if json_val.get("choices").is_some() {
                update_choice_meta(&mut self.openai_meta, &json_val);
            }
            if matches!(self.mode, SseMode::Rehydrate(_))
                && let Some(tools) = &mut self.tools
            {
                for line in &meta_lines {
                    if let Some(label) = line.strip_prefix("event:") {
                        let label = label.trim();
                        if label.starts_with("content_block_")
                            && json_val.get("type").and_then(JsonNode::as_str) != Some(label)
                        {
                            return Err(super::tool_guard::malformed());
                        }
                    }
                }
                let mut replay = Vec::new();
                let consumed =
                    tools.filter(&mut json_val, &joined_data, &self.openai_meta, &mut replay)?;
                out.extend(replay);
                if consumed {
                    return Ok(());
                }
            }
            let emit =
                self.transform_json_event(&mut json_val, (engine, policy), (store, resolve))?;
            if emit || !meta_lines.is_empty() {
                let data = if self.tools.is_none() {
                    super::guard_json::rewrite(joined_data.as_bytes(), &json_val)?
                } else {
                    serde_json::to_vec(&json_val).map_err(|_| super::tool_guard::malformed())?
                };
                write_event_frame(
                    &meta_lines,
                    Some(std::str::from_utf8(&data).map_err(|_| super::tool_guard::malformed())?),
                    out,
                );
            }
            return Ok(());
        }

        if joined_data.trim_start().starts_with('{') && matches!(self.mode, SseMode::Rehydrate(_)) {
            return Err(super::tool_guard::malformed());
        }
        let transformed = self.push_slot_text(
            SlotKind::PlainData,
            &joined_data,
            (engine, policy),
            (store, resolve),
        )?;
        if !transformed.is_empty() || !meta_lines.is_empty() {
            let data_opt = (!transformed.is_empty()).then_some(transformed.as_str());
            write_event_frame(&meta_lines, data_opt, out);
        }
        Ok(())
    }
}

fn bounded_scalar_str(val: Option<&JsonNode>) -> Option<String> {
    let s = val?.as_str()?;
    s.get(..s.floor_char_boundary(MAX_ENVELOPE_SCALAR_BYTES))
        .map(str::to_owned)
}

fn choice_has_metadata(choice: &JsonNode) -> bool {
    choice.get("finish_reason").is_some_and(|v| !v.is_null())
        || choice
            .get("delta")
            .and_then(JsonNode::as_object)
            .is_some_and(|delta| delta.keys().any(|k| k != "content"))
}

pub(super) fn write_provider_event(label: Option<&str>, payload: &str, out: &mut Vec<u8>) {
    if let Some(label) = label {
        out.extend_from_slice(b"event: ");
        out.extend_from_slice(label.as_bytes());
        out.push(b'\n');
    }
    write_event_frame(&[], Some(payload), out);
}

pub(super) fn write_event_frame(meta_lines: &[String], data: Option<&str>, out: &mut Vec<u8>) {
    for line in meta_lines {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    if let Some(payload) = data {
        for subline in payload.split('\n') {
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(subline.as_bytes());
            out.push(b'\n');
        }
    }
    out.push(b'\n');
}

pub(super) fn choice_frame(meta: &JsonObject, index: u64, content: &str) -> JsonNode {
    let mut frame = meta.clone();
    let item = JsonNode::obj([
        ("index", JsonNode::from(index)),
        ("delta", JsonNode::obj([("content", JsonNode::from(content))])),
        ("finish_reason", JsonNode::Null),
    ]);
    frame.insert("choices".into(), JsonNode::Array(vec![item]));
    JsonNode::Object(frame)
}
