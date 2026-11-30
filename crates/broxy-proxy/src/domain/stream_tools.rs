//! Hold provider fragments until the completed call passes the argument policy.
use super::raw_delta::{self, RawDelta};
use super::tool_guard::{Authorized, Limits, NOTICE, ToolGuardMode, malformed};
use crate::ProxyError;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
mod transitions;
const CAP: usize = 64 * 1024;
// Raw envelopes are separately bounded by CAP bytes per slot and SLOTS live slots.
const SLOTS: usize = 64;
fn string_part(v: Option<&Value>) -> Result<&str, ProxyError> {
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
    initial_input: Option<Value>,
    arguments: String,
    fragments: Vec<Box<RawValue>>,
    bytes: usize,
    initial_bytes: usize,
}

enum CallEvent {
    Start(Call),
    Append(Value, Box<RawValue>),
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
        raw: &mut Value,
        source: Box<RawValue>,
    ) -> Result<(), ProxyError> {
        if raw.get("id").is_some_and(|id| !id.is_string()) {
            return Err(malformed());
        }
        let function = if slot.is_some() {
            super::tool_guard::function_fragment(raw)?;
            raw.get_mut("function")
                .map(Value::take)
                .unwrap_or(Value::Null)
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
    fn choice(&mut self, choice: &mut Value, raw: RawDelta) -> Result<(), ProxyError> {
        let index = choice
            .get("index")
            .map_or(Some(0), Value::as_u64)
            .ok_or_else(malformed)?;
        let Some(delta) = choice.get_mut("delta").and_then(Value::as_object_mut) else {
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
                let slot = c["index"].as_u64().ok_or_else(malformed)?;
                self.fragment(index, Some(slot), c, source)?;
            }
        }
        if let Some(mut f) = delta.remove("function_call").filter(|v| !v.is_null()) {
            self.fragment(
                index,
                None,
                &mut f,
                raw.function_call.ok_or_else(malformed)?,
            )?;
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
        meta: &serde_json::Map<String, Value>,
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
                super::sse::write_provider_event(None, &event.to_string(), out);
            }
        }
        self.close(group)?;
        Ok((allowed, blocked))
    }
    pub fn done(
        &mut self,
        meta: &serde_json::Map<String, Value>,
        out: &mut Vec<u8>,
    ) -> Result<(), ProxyError> {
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
        event: &mut Value,
        raw: &str,
        meta: &serde_json::Map<String, Value>,
        out: &mut Vec<u8>,
    ) -> Result<bool, ProxyError> {
        if event.get("content_block").is_some() || event.get("delta").is_some() {
            return Err(malformed());
        }
        let choices = event
            .get_mut("choices")
            .and_then(Value::as_array_mut)
            .ok_or_else(malformed)?;
        let has_tools = choices.iter().any(|choice| {
            let delta = &choice["delta"];
            delta.get("tool_calls").is_some() || delta.get("function_call").is_some()
        });
        let mut sources = if has_tools {
            raw_delta::deltas(raw)?
        } else {
            Vec::new()
        }
        .into_iter();
        for choice in choices {
            if has_tools {
                self.choice(choice, sources.next().ok_or_else(malformed)?)?;
            }
            if !choice["finish_reason"].is_null() {
                let index = choice["index"].as_u64().unwrap_or(0);
                let (allowed, blocked) = self.finish_choice(index, meta, out)?;
                if allowed == 0 && blocked > 0 {
                    choice["finish_reason"] = json!("stop")
                }
            }
        }

        Ok(false)
    }
    /// Returns true when the original event was completely consumed.
    pub fn filter(
        &mut self,
        event: &mut Value,
        raw: &str,
        meta: &serde_json::Map<String, Value>,
        out: &mut Vec<u8>,
    ) -> Result<bool, ProxyError> {
        if event.get("choices").is_some() {
            return self.openai(event, raw, meta, out);
        }
        let start = event["type"] == "content_block_start";
        let stop = event["type"] == "content_block_stop";
        let partial = event["delta"].get("partial_json").is_some()
            || event.pointer("/delta/type").and_then(Value::as_str) == Some("input_json_delta");
        if !start && !stop && !partial {
            return Ok(false);
        }
        let i = event["index"].as_u64().ok_or_else(malformed)?;
        let key = SlotKey::Anthropic(i);
        if start {
            if self.calls.contains_key(&key) || self.closed.contains(&key) {
                return Err(malformed());
            }
            let tool = &mut event["content_block"];
            if tool["type"] != "tool_use" {
                return Ok(false);
            }
            let input = tool
                .get_mut("input")
                .map(Value::take)
                .unwrap_or(Value::Null);
            let initial_bytes = if input.as_object().is_some_and(|o| o.is_empty()) {
                0
            } else {
                serde_json::to_vec(&input).map_err(|_| malformed())?.len()
            };
            let call = Call {
                initial_bytes,
                name: tool["name"].as_str().unwrap_or("").into(),
                initial_input: Some(input),
                ..Call::default()
            };
            self.transition(key, CallEvent::Start(call))?;
        }
        if start || partial {
            if partial && event["type"] != "content_block_delta" {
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
            let delta = event
                .get_mut("delta")
                .map(Value::take)
                .unwrap_or(Value::Null);
            self.transition(key, CallEvent::Append(delta, source))?;
            return Ok(true);
        }
        if !self.calls.contains_key(&key) {
            return Ok(false);
        }
        if let Some(call) = self.transition(key, CallEvent::End)? {
            raw_delta::emit(key, call, meta, out)?;
        } else {
            blocked_block(i, out);
        }
        self.close(key)?;
        Ok(false)
    }
}

fn blocked_block(i: u64, out: &mut Vec<u8>) {
    super::sse::write_provider_event(
        Some("content_block_start"),
        &json!({"type":"content_block_start","index":i,"content_block":{"type":"text","text":""}})
            .to_string(),
        out,
    );
    super::sse::write_provider_event(
        Some("content_block_delta"),
        &json!({"type":"content_block_delta","index":i,"delta":{"type":"text_delta","text":NOTICE}}).to_string(),
        out,
    );
}
