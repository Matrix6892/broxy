//! Hold provider fragments until the completed call passes the argument policy.
use super::json_node::{JsonNode, JsonObject};
use super::raw_delta::{self, RawDelta};
use super::tool_guard::{Authorized, Limits, NOTICE, ToolGuardMode, malformed};
use crate::ProxyError;
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet};
mod transitions;
const CAP: usize = 64 * 1024;
// Raw envelopes are separately bounded by CAP bytes per slot and SLOTS live slots.
const SLOTS: usize = 64;
fn string_part(v: Option<&JsonNode>) -> Result<&str, ProxyError> {
    v.map_or(Ok(""), |v| v.as_str().ok_or_else(malformed))
}
fn limit() -> ProxyError {
    ProxyError::BodyTooLarge { limit: CAP }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub(super) enum SlotKey {
    OpenAi(u64, Option<u64>),
    Anthropic(u64),
}
impl SlotKey {
    fn group(self) -> Self {
        match self {
            Self::OpenAi(i, _) => Self::OpenAi(i, None),
            Self::Anthropic(i) => Self::Anthropic(i),
        }
    }
}

#[derive(Default)]
struct Call {
    name: String,
    initial_input: Option<JsonNode>,
    arguments: String,
    fragments: Vec<Box<RawValue>>,
    bytes: usize,
    initial_bytes: usize,
}

enum CallEvent {
    Start(Call),
    Append(JsonNode, Box<RawValue>),
    End,
}

pub(crate) struct StreamTools {
    limits: Limits,
    calls: BTreeMap<SlotKey, Call>,
    closed: BTreeSet<SlotKey>,
    argument_bytes: usize,
}
impl StreamTools {
    pub fn new(mode: ToolGuardMode) -> Option<Self> {
        let ToolGuardMode::Enforce(limits) = mode else {
            return None;
        };
        Some(Self {
            limits,
            calls: BTreeMap::new(),
            closed: BTreeSet::new(),
            argument_bytes: 0,
        })
    }
    pub fn pending(&self) -> bool {
        !self.calls.is_empty()
    }

    fn fragment(
        &mut self,
        index: u64,
        slot: Option<u64>,
        raw: &mut JsonNode,
        source: Box<RawValue>,
    ) -> Result<(), ProxyError> {
        if raw.get("id").is_some_and(|id| !id.is_string()) {
            return Err(malformed());
        }
        let function = if slot.is_some() {
            super::tool_guard::function_fragment(raw)?;
            raw.get_mut("function").map(JsonNode::take).unwrap_or(JsonNode::Null)
        } else if raw.is_object() {
            raw.take()
        } else {
            return Err(malformed());
        };
        let key = SlotKey::OpenAi(index, slot);
        if !self.calls.contains_key(&key) {
            self.transition(key, CallEvent::Start(Call::default()))?;
        }
        self.transition(key, CallEvent::Append(function, source))?;
        Ok(())
    }
    fn choice(&mut self, choice: &mut JsonNode, raw: RawDelta) -> Result<(), ProxyError> {
        let index = choice
            .get("index")
            .map_or(Some(0), JsonNode::as_u64)
            .ok_or_else(malformed)?;
        let Some(delta) = choice.get_mut("delta").and_then(JsonNode::as_object_mut) else {
            return Ok(());
        };
        if let Some(mut calls) = delta.remove("tool_calls").filter(|v| !v.is_null()) {
            let sources = raw.tool_calls.ok_or_else(malformed)?;
            for (c, source) in calls
                .as_array_mut()
                .ok_or_else(malformed)?
                .iter_mut()
                .zip(sources)
            {
                let slot = c.get("index").and_then(JsonNode::as_u64).ok_or_else(malformed)?;
                self.fragment(index, Some(slot), c, source)?;
            }
        }
        if let Some(mut f) = delta.remove("function_call").filter(|v| !v.is_null()) {
            self.fragment(index, None, &mut f, raw.function_call.ok_or_else(malformed)?)?;
        }
        Ok(())
    }
    fn close(&mut self, group: SlotKey) -> Result<(), ProxyError> {
        self.closed.insert(group);
        if self.closed.len() > SLOTS {
            return Err(limit());
        }
        Ok(())
    }

    fn finish_choice(
        &mut self,
        index: u64,
        meta: &JsonObject,
        out: &mut Vec<u8>,
    ) -> Result<(usize, usize), ProxyError> {
        let mut allowed = 0;
        let mut blocked = 0;
        let group = SlotKey::OpenAi(index, None);
        while let Some((&key, _)) = self
            .calls
            .range(group..=SlotKey::OpenAi(index, Some(u64::MAX)))
            .next()
        {
            if let Some(call) = self.transition(key, CallEvent::End)? {
                allowed += 1;
                raw_delta::emit(key, call, meta, out)?;
            } else {
                blocked += 1;
                let event = super::sse::choice_frame(meta, index, NOTICE);
                let encoded = serde_json::to_string(&event).map_err(|_| malformed())?;
                super::sse::write_provider_event(None, &encoded, out);
            }
        }
        self.close(group)?;
        Ok((allowed, blocked))
    }
    pub fn done(&mut self, meta: &JsonObject, out: &mut Vec<u8>) -> Result<(), ProxyError> {
        while let Some((&key, _)) = self.calls.first_key_value() {
            let SlotKey::OpenAi(i, _) = key else {
                return Err(malformed());
            };
            self.finish_choice(i, meta, out)?;
        }
        Ok(())
    }
    fn openai(
        &mut self,
        event: &mut JsonNode,
        raw: &str,
        meta: &JsonObject,
        out: &mut Vec<u8>,
    ) -> Result<bool, ProxyError> {
        if event.get("content_block").is_some() || event.get("delta").is_some() {
            return Err(malformed());
        }
        let choices = event
            .get_mut("choices")
            .and_then(JsonNode::as_array_mut)
            .ok_or_else(malformed)?;
        let has_tools = choices.iter().any(|choice| {
            choice.get("delta").is_some_and(|delta| {
                delta.get("tool_calls").is_some() || delta.get("function_call").is_some()
            })
        });
        let mut sources = if has_tools { raw_delta::deltas(raw)? } else { Vec::new() }.into_iter();
        for choice in choices {
            if has_tools {
                self.choice(choice, sources.next().ok_or_else(malformed)?)?;
            }
            if choice.get("finish_reason").is_some_and(|v| !v.is_null()) {
                let index = choice.get("index").and_then(JsonNode::as_u64).unwrap_or(0);
                let (allowed, blocked) = self.finish_choice(index, meta, out)?;
                if allowed == 0 && blocked > 0 {
                    choice.set_field("finish_reason", JsonNode::from("stop"));
                }
            }
        }
        Ok(false)
    }
    /// Returns true when the original event was completely consumed.
    pub fn filter(
        &mut self,
        event: &mut JsonNode,
        raw: &str,
        meta: &JsonObject,
        out: &mut Vec<u8>,
    ) -> Result<bool, ProxyError> {
        if event.get("choices").is_some() {
            return self.openai(event, raw, meta, out);
        }
        let kind = event.get("type").and_then(JsonNode::as_str);
        let start = kind == Some("content_block_start");
        let stop = kind == Some("content_block_stop");
        let is_delta = kind == Some("content_block_delta");
        let partial = event.pointer("/delta/partial_json").is_some()
            || event.pointer("/delta/type").and_then(JsonNode::as_str) == Some("input_json_delta");
        if !start && !stop && !partial {
            return Ok(false);
        }
        let i = event.get("index").and_then(JsonNode::as_u64).ok_or_else(malformed)?;
        let key = SlotKey::Anthropic(i);
        if start {
            if self.calls.contains_key(&key) || self.closed.contains(&key) {
                return Err(malformed());
            }
            let Some(tool) = event.get_mut("content_block") else {
                return Ok(false);
            };
            if tool.get("type").and_then(JsonNode::as_str) != Some("tool_use") {
                return Ok(false);
            }
            let input = tool.get_mut("input").map(JsonNode::take).unwrap_or(JsonNode::Null);
            let initial_bytes = if input.as_object().is_some_and(|o| o.is_empty()) {
                0
            } else {
                serde_json::to_vec(&input).map_err(|_| malformed())?.len()
            };
            let call = Call {
                initial_bytes,
                name: tool.get("name").and_then(JsonNode::as_str).unwrap_or("").into(),
                initial_input: Some(input),
                ..Call::default()
            };
            self.transition(key, CallEvent::Start(call))?;
        }
        if start || partial {
            if partial && !is_delta {
                return Err(malformed());
            }
            let source = serde_json::from_str(raw).map_err(|_| malformed())?;
            if partial
                && event
                    .pointer("/delta/partial_json")
                    .is_none_or(|part| !part.is_string())
            {
                return Err(malformed());
            }
            let delta = event.get_mut("delta").map(JsonNode::take).unwrap_or(JsonNode::Null);
            self.transition(key, CallEvent::Append(delta, source))?;
            return Ok(true);
        }
        if !self.calls.contains_key(&key) {
            return Ok(false);
        }
        if let Some(call) = self.transition(key, CallEvent::End)? {
            raw_delta::emit(key, call, meta, out)?;
        } else {
            blocked_block(i, out)?;
        }
        self.close(key)?;
        Ok(false)
    }
}

fn blocked_block(i: u64, out: &mut Vec<u8>) -> Result<(), ProxyError> {
    let start = JsonNode::obj([
        ("type", JsonNode::from("content_block_start")),
        ("index", JsonNode::from(i)),
        ("content_block", JsonNode::obj([("type", JsonNode::from("text")), ("text", JsonNode::from(""))])),
    ]);
    let delta = JsonNode::obj([
        ("type", JsonNode::from("content_block_delta")),
        ("index", JsonNode::from(i)),
        ("delta", JsonNode::obj([("type", JsonNode::from("text_delta")), ("text", JsonNode::from(NOTICE))])),
    ]);
    super::sse::write_provider_event(
        Some("content_block_start"),
        &serde_json::to_string(&start).map_err(|_| malformed())?,
        out,
    );
    super::sse::write_provider_event(
        Some("content_block_delta"),
        &serde_json::to_string(&delta).map_err(|_| malformed())?,
        out,
    );
    Ok(())
}
