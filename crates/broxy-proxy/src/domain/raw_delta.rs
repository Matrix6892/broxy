//! Keep the original JSON spelling of inspected tool fragments when replaying allowed calls.
use super::stream_tools::SlotKey;
use super::tool_guard::{Authorized, malformed};
use crate::ProxyError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};

#[derive(Deserialize)]
struct RawChoices {
    choices: Vec<RawChoice>,
}
#[derive(Deserialize)]
struct RawChoice {
    delta: Option<RawDelta>,
}
#[derive(Deserialize, Default)]
pub(super) struct RawDelta {
    pub tool_calls: Option<Vec<Box<RawValue>>>,
    pub function_call: Option<Box<RawValue>>,
}
pub(super) fn deltas(raw: &str) -> Result<Vec<RawDelta>, ProxyError> {
    let root: RawChoices = serde_json::from_str(raw).map_err(|_| malformed())?;
    Ok(root
        .choices
        .into_iter()
        .map(|c| c.delta.unwrap_or_default())
        .collect())
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ReplayDelta {
    ToolCalls([Box<RawValue>; 1]),
    FunctionCall(Box<RawValue>),
}
#[derive(Serialize)]
struct ReplayChoice {
    index: u64,
    delta: ReplayDelta,
    finish_reason: Option<()>,
}
#[derive(Serialize)]
struct Envelope<M> {
    #[serde(flatten)]
    metadata: M,
    choices: [ReplayChoice; 1],
}
fn replay(
    meta: &serde_json::Map<String, Value>,
    index: u64,
    delta: ReplayDelta,
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    let payload = Envelope {
        metadata: meta,
        choices: [ReplayChoice {
            index,
            delta,
            finish_reason: None,
        }],
    };
    let data = serde_json::to_string(&payload).map_err(|_| malformed())?;
    super::sse::write_event_frame(&[], Some(&data), out);
    Ok(())
}
pub(super) fn emit(
    key: SlotKey,
    call: Authorized<Vec<Box<RawValue>>>,
    meta: &serde_json::Map<String, Value>,
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    for (part, fragment) in call.into_inner().into_iter().enumerate() {
        match key {
            SlotKey::OpenAi(index, slot) => {
                let delta = match slot {
                    Some(_) => ReplayDelta::ToolCalls([fragment]),
                    None => ReplayDelta::FunctionCall(fragment),
                };
                replay(meta, index, delta, out)?;
            }
            SlotKey::Anthropic(_) => {
                let label = if part == 0 {
                    "content_block_start"
                } else {
                    "content_block_delta"
                };
                super::sse::write_provider_event(Some(label), fragment.get(), out);
            }
        }
        if out.len() > 4 * 1024 * 1024 {
            return Err(ProxyError::BodyTooLarge {
                limit: 4 * 1024 * 1024,
            });
        }
    }
    Ok(())
}
