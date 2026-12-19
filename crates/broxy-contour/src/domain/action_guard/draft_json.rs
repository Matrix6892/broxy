//! Typed JSON draft payload tree parsed with duplicate-key preservation (defeating both
//! Unicode-escape and duplicate-key JSON smuggling without untyped `serde_json::Value`).
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::fmt;

/// Typed structural node of a JSON draft payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DraftNode {
    Bool(bool),
    Scalar,
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl<'de> Deserialize<'de> for DraftNode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(DraftNodeVisitor)
    }
}

struct DraftNodeVisitor;

impl<'de> Visitor<'de> for DraftNodeVisitor {
    type Value = DraftNode;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valid JSON draft node")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(DraftNode::Bool(value))
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(DraftNode::Scalar)
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(DraftNode::Scalar)
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(DraftNode::Scalar)
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(DraftNode::Scalar)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(DraftNode::Scalar)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(DraftNode::Scalar)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element()? {
            items.push(elem);
        }
        Ok(DraftNode::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut entries = Vec::new();
        while let Some((key, value)) = map.next_entry()? {
            entries.push((key, value));
        }
        Ok(DraftNode::Object(entries))
    }
}
