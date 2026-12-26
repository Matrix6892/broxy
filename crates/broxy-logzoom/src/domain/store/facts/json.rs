//! Duplicate-preserving JSON object parser for exact key matching and field projection.
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::fmt;

use super::FieldName;

const MAX_DEPTH: usize = 16;
const MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum JsonNode {
    Scalar(String),
    Object(Vec<(String, JsonNode)>),
    Array(Vec<JsonNode>),
}

pub(super) fn parse_object(raw: &str) -> Option<Vec<(String, JsonNode)>> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    let mut de = serde_json::Deserializer::from_str(trimmed);
    let node = BoundedNode { depth: 0 }.deserialize(&mut de).ok()?;
    de.end().ok()?;
    match node {
        JsonNode::Object(entries) => Some(entries),
        JsonNode::Scalar(_) | JsonNode::Array(_) => None,
    }
}

pub(super) fn extract_fields(
    entries: &[(String, JsonNode)],
    fields: &[FieldName],
) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (field_index, field) in fields.iter().enumerate() {
        let name = field.as_str();
        if name.contains('.') {
            let parts: Vec<&str> = name.split('.').collect();
            collect_path(entries, &parts, field_index, &mut found);
        } else {
            let before = found.len();
            collect_direct(entries, name, field_index, &mut found);
            if found.len() == before {
                collect_nested(entries, name, field_index, &mut found);
            }
        }
    }
    found
}

fn collect_direct(
    entries: &[(String, JsonNode)],
    name: &str,
    field_index: usize,
    out: &mut Vec<(usize, String)>,
) {
    for (key, value) in entries {
        if key == name {
            out.push((field_index, render_node(value)));
        }
    }
}

fn collect_nested(
    entries: &[(String, JsonNode)],
    name: &str,
    field_index: usize,
    out: &mut Vec<(usize, String)>,
) {
    for (_, value) in entries {
        if let JsonNode::Object(child) = value {
            collect_direct(child, name, field_index, out);
            collect_nested(child, name, field_index, out);
        }
    }
}

fn collect_path(
    entries: &[(String, JsonNode)],
    parts: &[&str],
    field_index: usize,
    out: &mut Vec<(usize, String)>,
) {
    let Some((&head, tail)) = parts.split_first() else {
        return;
    };
    for (key, value) in entries {
        if key != head {
            continue;
        }
        if tail.is_empty() {
            out.push((field_index, render_node(value)));
        } else if let JsonNode::Object(child) = value {
            collect_path(child, tail, field_index, out);
        }
    }
}

fn render_node(node: &JsonNode) -> String {
    match node {
        JsonNode::Scalar(text) => text.clone(),
        JsonNode::Array(items) => {
            let inner: Vec<String> = items.iter().map(render_node).collect();
            format!("[{}]", inner.join(","))
        }
        JsonNode::Object(entries) => {
            let inner: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{k}:{}", render_node(v)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    }
}

struct BoundedNode {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedNode {
    type Value = JsonNode;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        if self.depth > MAX_DEPTH {
            return Err(D::Error::custom("json depth bound exceeded"));
        }
        deserializer.deserialize_any(NodeVisitor { depth: self.depth })
    }
}

struct NodeVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = JsonNode;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(JsonNode::Scalar(if v { "true" } else { "false" }.to_owned()))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(JsonNode::Scalar(v.to_string()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(JsonNode::Scalar(v.to_string()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        Ok(JsonNode::Scalar(v.to_string()))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(JsonNode::Scalar(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(JsonNode::Scalar(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(JsonNode::Scalar("null".to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(BoundedNode {
            depth: self.depth + 1,
        })? {
            if items.len() >= MAX_ENTRIES {
                return Err(A::Error::custom("json array bound exceeded"));
            }
            items.push(item);
        }
        Ok(JsonNode::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.len() >= MAX_ENTRIES {
                return Err(A::Error::custom("json object bound exceeded"));
            }
            let value = map.next_value_seed(BoundedNode {
                depth: self.depth + 1,
            })?;
            entries.push((key, value));
        }
        Ok(JsonNode::Object(entries))
    }
}
