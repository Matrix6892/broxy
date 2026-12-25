//! Inspect the original JSON before either scanner replaces text. In visual
//! mode wait for attachment validation so only verified leaves are excluded.
use super::envelope_walk::parse_unique_json_value;
use super::residual::text_part;
use super::visual_policy::{
    MAX_EMBEDDED_JSON_DEPTH, is_approved_visual_field, is_approved_visual_type_for_object,
    is_embedded_json_container,
};
use crate::domain::cloud_envelope::is_valid_llm_protocol_value;
use crate::domain::error::ProxyError;
use crate::domain::session_risk::turns::Turn;
use crate::domain::visual_proto::{VisualAlias, VisualReplyContext};
use broxy_vault::Zeroizing;
use serde_json::{Map, Value};
use std::collections::HashSet;

pub(super) fn history(key: &str, value: &Value) -> bool {
    let Some(items) = value.as_array() else {
        return false;
    };
    match key {
        "messages" | "contents" => true,
        "input" => items
            .iter()
            .any(|item| item.get("role").is_some() || item.get("content").is_some()),
        _ => false,
    }
}

fn role(value: &Value) -> &str {
    value
        .get("role")
        .and_then(Value::as_str)
        .filter(|s| is_valid_llm_protocol_value("role", s))
        .unwrap_or("user")
}

// Protocol keys themselves would pollute turn hashes across equivalent
// provider envelopes. Dynamic labels can carry the same signals as values.
fn schema_key(key: &str) -> bool {
    key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn fields(
    turn: &mut Turn,
    map: &Map<String, Value>,
    depth: usize,
    approved: &HashSet<String>,
) -> Result<(), ProxyError> {
    for (key, value) in map {
        if depth == 0 && history(key, value) {
            continue;
        }
        if !schema_key(key) {
            turn.append(key);
        }
        if value
            .as_str()
            .is_some_and(|s| is_valid_llm_protocol_value(key, s))
            || (key == "type" && is_approved_visual_type_for_object(map, approved))
        {
            continue;
        }
        if is_approved_visual_field(map, key, value, approved) {
            // Only the URL is a binary leaf. Its detail sibling can contain prose.
            if key == "image_url"
                && let Some(detail) = value.get("detail")
            {
                append_text(turn, detail, depth + 2, approved)?;
            }
            continue;
        }
        append_text(turn, value, depth + 1, approved)?;
    }
    Ok(())
}

fn append_string(turn: &mut Turn, text: &str, depth: usize) -> Result<(), ProxyError> {
    let trimmed = text.trim();
    if is_embedded_json_container(trimmed)
        && let Ok(nested) = parse_unique_json_value(trimmed.as_bytes())
    {
        if depth >= MAX_EMBEDDED_JSON_DEPTH {
            return Err(ProxyError::InvalidHttp(
                "UNSUPPORTED_MEDIA:embedded JSON nesting exceeds safety limit".into(),
            ));
        }
        // An embedded document has no visual approvals of its own.
        return append_text(turn, &nested, depth + 1, &HashSet::new());
    }
    turn.append(text);
    Ok(())
}

fn append_text(
    turn: &mut Turn,
    value: &Value,
    depth: usize,
    approved: &HashSet<String>,
) -> Result<(), ProxyError> {
    if depth > 48 {
        return Err(ProxyError::InvalidHttp(
            "JSON nesting exceeds safety limit".into(),
        ));
    }
    match value {
        Value::Object(map) => fields(turn, map, depth, approved)?,
        Value::Array(items) => {
            for v in items {
                append_text(turn, v, depth + 1, approved)?;
            }
            // A second reading of the same turn, not a second observation.
            // Preserve internal whitespace exactly as the provider would.
            for run in items
                .split(|item| text_part(item).is_none())
                .filter(|run| run.len() > 1)
            {
                let mut joined = Zeroizing::new(String::new());
                for part in run.iter().filter_map(text_part) {
                    joined.push_str(part);
                }
                turn.append(&joined);
            }
        }
        Value::String(s) => append_string(turn, s, depth)?,
        Value::Number(n) => turn.append(&n.to_string()),
        Value::Null | Value::Bool(_) => (),
    }
    Ok(())
}

pub(in crate::shell) fn json_turns(body: &[u8]) -> Result<Vec<Turn>, ProxyError> {
    let value = parse_unique_json_value(body)?;
    let approved = HashSet::new();
    let mut root = Turn::new(role(&value));
    append_text(&mut root, &value, 0, &approved)?;
    let mut turns = vec![root];
    if let Some(map) = value.as_object() {
        for (key, child) in map {
            if history(key, child)
                && let Value::Array(items) = child
            {
                for item in items {
                    let mut turn = Turn::new(role(item));
                    append_text(&mut turn, item, 2, &approved)?;
                    turns.push(turn);
                }
            }
        }
    }
    Ok(turns)
}

/// Visual v1 supplies validated alias originals. Bind them to their
/// enclosing message without inserting any OCR material into the wire.
#[derive(Default)]
pub(super) struct Evidence {
    pub aliases: VisualReplyContext,
    pub turns: Vec<Turn>,
    current: Option<Turn>,
}

impl Evidence {
    pub fn for_request(value: &Value) -> Self {
        Self {
            current: Some(Turn::new(role(value))),
            ..Self::default()
        }
    }

    pub fn enter(&mut self, value: &Value) -> Option<Turn> {
        self.current
            .as_mut()
            .map(|turn| std::mem::replace(turn, Turn::new(role(value))))
    }

    pub fn finish(
        &mut self,
        previous: Option<Turn>,
        value: &Value,
        approved: &HashSet<String>,
        depth: usize,
    ) -> Result<(), ProxyError> {
        if let Some(mut turn) = std::mem::replace(&mut self.current, previous) {
            append_text(&mut turn, value, depth, approved)?;
            self.turns.push(turn);
        }
        Ok(())
    }

    pub fn extend_checked(&mut self, incoming: Vec<VisualAlias>) -> Result<(), &'static str> {
        if let Some(turn) = self.current.as_mut() {
            for alias in &incoming {
                turn.append(&alias.original);
            }
        }
        self.aliases.extend_checked(incoming)
    }
}
