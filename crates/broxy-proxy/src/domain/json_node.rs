//! Typed domain JSON AST (`JsonNode`) for duplicate-key-checked firewall inspection and span-preserving rewrites.

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error as DeError, MapAccess, SeqAccess, Visitor},
    ser::{SerializeMap, SerializeSeq},
};
use std::{collections::BTreeMap, fmt};

pub(crate) type JsonObject = BTreeMap<String, JsonNode>;

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) enum JsonNode {
    #[default]
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<JsonNode>),
    Object(JsonObject),
}

impl JsonNode {
    pub(crate) fn obj<const N: usize>(pairs: [(&str, JsonNode); N]) -> Self {
        Self::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }
    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
    pub(crate) fn is_string(&self) -> bool {
        matches!(self, Self::String(_))
    }
    pub(crate) fn is_object(&self) -> bool {
        matches!(self, Self::Object(_))
    }
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::Array(_) | Self::Object(_) => None,
        }
    }
    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => n.as_u64(),
            Self::Null | Self::Bool(_) | Self::String(_) | Self::Array(_) | Self::Object(_) => None,
        }
    }
    pub(crate) fn as_array(&self) -> Option<&Vec<JsonNode>> {
        match self {
            Self::Array(items) => Some(items),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::String(_) | Self::Object(_) => None,
        }
    }
    pub(crate) fn as_array_mut(&mut self) -> Option<&mut Vec<JsonNode>> {
        match self {
            Self::Array(items) => Some(items),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::String(_) | Self::Object(_) => None,
        }
    }
    pub(crate) fn as_object(&self) -> Option<&JsonObject> {
        match self {
            Self::Object(map) => Some(map),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::String(_) | Self::Array(_) => None,
        }
    }
    pub(crate) fn as_object_mut(&mut self) -> Option<&mut JsonObject> {
        match self {
            Self::Object(map) => Some(map),
            Self::Null | Self::Bool(_) | Self::Number(_) | Self::String(_) | Self::Array(_) => None,
        }
    }
    pub(crate) fn get(&self, key: &str) -> Option<&JsonNode> {
        self.as_object()?.get(key)
    }
    pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut JsonNode> {
        self.as_object_mut()?.get_mut(key)
    }
    pub(crate) fn set_field(&mut self, key: &str, value: JsonNode) {
        if let Some(map) = self.as_object_mut() {
            map.insert(key.to_owned(), value);
        }
    }
    pub(crate) fn take(&mut self) -> Self {
        core::mem::take(self)
    }
    pub(crate) fn pointer(&self, ptr: &str) -> Option<&JsonNode> {
        if ptr.is_empty() {
            return Some(self);
        }
        let rest = ptr.strip_prefix('/')?;
        let mut cur = self;
        for seg in rest.split('/') {
            cur = match cur {
                Self::Object(map) => map.get(seg)?,
                Self::Array(items) => items.get(seg.parse::<usize>().ok()?)?,
                Self::Null | Self::Bool(_) | Self::Number(_) | Self::String(_) => return None,
            };
        }
        Some(cur)
    }
    pub(crate) fn pointer_mut(&mut self, ptr: &str) -> Option<&mut JsonNode> {
        if ptr.is_empty() {
            return Some(self);
        }
        let rest = ptr.strip_prefix('/')?;
        let mut cur = self;
        for seg in rest.split('/') {
            cur = match cur {
                Self::Object(map) => map.get_mut(seg)?,
                Self::Array(items) => items.get_mut(seg.parse::<usize>().ok()?)?,
                Self::Null | Self::Bool(_) | Self::Number(_) | Self::String(_) => return None,
            };
        }
        Some(cur)
    }
}

impl PartialEq<&str> for JsonNode {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == Some(*other)
    }
}
impl From<&str> for JsonNode {
    fn from(s: &str) -> Self {
        Self::String(s.to_owned())
    }
}
impl From<String> for JsonNode {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}
impl From<u64> for JsonNode {
    fn from(n: u64) -> Self {
        Self::Number(serde_json::Number::from(n))
    }
}
impl From<JsonObject> for JsonNode {
    fn from(map: JsonObject) -> Self {
        Self::Object(map)
    }
}
impl From<Vec<JsonNode>> for JsonNode {
    fn from(items: Vec<JsonNode>) -> Self {
        Self::Array(items)
    }
}

impl Serialize for JsonNode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Number(n) => n.serialize(serializer),
            Self::String(s) => serializer.serialize_str(s),
            Self::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Object(map) => {
                let mut m = serializer.serialize_map(Some(map.len()))?;
                for (k, v) in map {
                    m.serialize_entry(k, v)?;
                }
                m.end()
            }
        }
    }
}

struct JsonVisitor {
    reject_duplicates: bool,
}

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = JsonNode;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<JsonNode, E> {
        Ok(JsonNode::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<JsonNode, E> {
        Ok(JsonNode::Number(serde_json::Number::from(v)))
    }
    fn visit_u64<E>(self, v: u64) -> Result<JsonNode, E> {
        Ok(JsonNode::Number(serde_json::Number::from(v)))
    }
    fn visit_f64<E: DeError>(self, v: f64) -> Result<JsonNode, E> {
        serde_json::Number::from_f64(v)
            .map(JsonNode::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }
    fn visit_str<E>(self, v: &str) -> Result<JsonNode, E> {
        Ok(JsonNode::String(v.into()))
    }
    fn visit_string<E>(self, v: String) -> Result<JsonNode, E> {
        Ok(JsonNode::String(v))
    }
    fn visit_unit<E>(self) -> Result<JsonNode, E> {
        Ok(JsonNode::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<JsonNode, A::Error> {
        let mut items = Vec::new();
        if self.reject_duplicates {
            while let Some(UniqueJson(v)) = seq.next_element()? {
                items.push(v);
            }
        } else {
            while let Some(v) = seq.next_element()? {
                items.push(v);
            }
        }
        Ok(JsonNode::Array(items))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<JsonNode, A::Error> {
        let mut obj = JsonObject::new();
        if self.reject_duplicates {
            while let Some((key, UniqueJson(v))) = map.next_entry()? {
                if obj.insert(key, v).is_some() {
                    return Err(A::Error::custom("duplicate JSON member"));
                }
            }
        } else {
            while let Some((key, v)) = map.next_entry()? {
                obj.insert(key, v);
            }
        }
        Ok(JsonNode::Object(obj))
    }
}

impl<'de> Deserialize<'de> for JsonNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor { reject_duplicates: false })
    }
}

pub(crate) struct UniqueJson(pub(crate) JsonNode);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(JsonVisitor { reject_duplicates: true })
            .map(Self)
    }
}
