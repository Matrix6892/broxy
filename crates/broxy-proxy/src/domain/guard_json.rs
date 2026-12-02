//! Reject ambiguous object members (including escaped aliases) before checking tool arguments.
//! When removing a call, copy every unchanged sibling directly from the provider's JSON.
use super::json_node::{JsonNode, UniqueJson};
use super::tool_guard::malformed;
use crate::ProxyError;
use serde_json::value::RawValue;
use std::collections::BTreeMap;

pub(super) fn parse(bytes: &[u8]) -> Result<JsonNode, ProxyError> {
    serde_json::from_slice::<UniqueJson>(bytes)
        .map(|c| c.0)
        .map_err(|_| malformed())
}

fn encode(out: &mut Vec<u8>, value: &impl serde::Serialize) -> Result<(), ProxyError> {
    serde_json::to_writer(out, value).map_err(|_| malformed())
}

pub(super) fn rewrite(bytes: &[u8], after: &JsonNode) -> Result<Vec<u8>, ProxyError> {
    let before: JsonNode = serde_json::from_slice(bytes).map_err(|_| malformed())?;
    let raw: &RawValue = serde_json::from_slice(bytes).map_err(|_| malformed())?;
    let mut out = Vec::with_capacity(bytes.len());
    overlay(raw, &before, after, &mut out)?;
    Ok(out)
}

// Arrays either keep their positions or lose blocked Chat tool calls, an ordered subsequence.
fn overlay(
    raw: &RawValue,
    before: &JsonNode,
    after: &JsonNode,
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    if before == after {
        out.extend_from_slice(raw.get().as_bytes());
        return Ok(());
    }
    if let (Some(old), Some(new)) = (before.as_object(), after.as_object()) {
        let fields: BTreeMap<String, &RawValue> =
            serde_json::from_str(raw.get()).map_err(|_| malformed())?;
        out.push(b'{');
        for (i, (key, v)) in new.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            encode(out, key)?;
            out.push(b':');
            if let Some((source, prior)) = fields.get(key).zip(old.get(key)) {
                overlay(source, prior, v, out)?;
            } else {
                encode(out, v)?;
            }
        }
        out.push(b'}');
        return Ok(());
    }
    if let (Some(old), Some(new)) = (before.as_array(), after.as_array()) {
        let elements: Vec<&RawValue> = serde_json::from_str(raw.get()).map_err(|_| malformed())?;
        let mut source = old.iter().zip(elements);
        out.push(b'[');
        for (i, v) in new.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            let next = if old.len() <= new.len() {
                source.next()
            } else {
                source.find(|(prior, _)| *prior == v)
            };
            if let Some((prior, raw)) = next {
                overlay(raw, prior, v, out)?;
            } else if i >= old.len() {
                encode(out, v)?;
            } else {
                return Err(malformed());
            }
        }
        out.push(b']');
        return Ok(());
    }
    encode(out, after)
}
