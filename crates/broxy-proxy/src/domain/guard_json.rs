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

// Only single-value substitutions are permitted on this path. Keep the original
// bytes between edits so a numbered log can still be searched and sliced.
pub(super) fn scalars(bytes: &[u8], after: &JsonNode) -> Result<Vec<u8>, ProxyError> {
    let raw = serde_json::from_slice::<&RawValue>(bytes).map_err(|_| malformed())?;
    let mut out = Vec::with_capacity(bytes.len());
    let mut cursor = 0;
    visit_strings(raw, after, &mut |source, value| {
        if source.starts_with('"') && serde_json::from_str::<String>(source).is_ok_and(|s| s == value) {
            return Ok(());
        }
        // RawValue borrows a contiguous source span. Reject overlap or an unrelated buffer.
        let start = source.as_ptr().addr().checked_sub(bytes.as_ptr().addr()).ok_or_else(malformed)?;
        out.extend_from_slice(bytes.get(cursor..start).ok_or_else(malformed)?);
        encode(&mut out, &value)?;
        cursor = start.checked_add(source.len()).ok_or_else(malformed)?;
        Ok(())
    })?;
    out.extend_from_slice(bytes.get(cursor..).ok_or_else(malformed)?);
    Ok(out)
}

fn visit_strings(
    raw: &RawValue,
    after: &JsonNode,
    edit: &mut impl FnMut(&str, &str) -> Result<(), ProxyError>,
) -> Result<(), ProxyError> {
    match after {
        JsonNode::Object(map) => {
            let fields: BTreeMap<String, &RawValue> =
                serde_json::from_str(raw.get()).map_err(|_| malformed())?;
            let mut fields: Vec<_> = fields.into_iter().collect();
            fields.sort_unstable_by_key(|(_, v)| v.get().as_ptr());
            for (key, child) in fields {
                visit_strings(child, map.get(&key).ok_or_else(malformed)?, edit)?;
            }
        }
        JsonNode::Array(items) => {
            let sources: Vec<&RawValue> = serde_json::from_str(raw.get()).map_err(|_| malformed())?;
            for (child, item) in sources.into_iter().zip(items) {
                visit_strings(child, item, edit)?;
            }
        }
        JsonNode::String(value) => edit(raw.get(), value)?,
        JsonNode::Number(_) | JsonNode::Null | JsonNode::Bool(_) => {}
    }
    Ok(())
}
