//! Reject ambiguous object members (including escaped aliases) before checking tool arguments.
//! When removing a call, copy every unchanged sibling directly from the provider's JSON.
use super::tool_guard::malformed;
use crate::ProxyError;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value, value::RawValue};
use std::{collections::BTreeMap, fmt};

struct Checked(Value);
struct CheckMembers;
impl<'de> Deserialize<'de> for Checked {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(CheckMembers).map(Self)
    }
}
impl<'de> Visitor<'de> for CheckMembers {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unambiguous JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid number"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.into()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(Checked(v)) = seq.next_element()? {
            values.push(v)
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some((key, Checked(v))) = map.next_entry()? {
            if values.insert(key, v).is_some() {
                return Err(A::Error::custom("duplicate JSON member"));
            }
        }
        Ok(Value::Object(values))
    }
}
pub(super) fn parse(bytes: &[u8]) -> Result<Value, ProxyError> {
    serde_json::from_slice::<Checked>(bytes)
        .map(|c| c.0)
        .map_err(|_| malformed())
}
fn encode(out: &mut Vec<u8>, value: &impl serde::Serialize) -> Result<(), ProxyError> {
    serde_json::to_writer(out, value).map_err(|_| malformed())
}
pub(super) fn rewrite(bytes: &[u8], after: &Value) -> Result<Vec<u8>, ProxyError> {
    let before: Value = serde_json::from_slice(bytes).map_err(|_| malformed())?;
    let raw: &RawValue = serde_json::from_slice(bytes).map_err(|_| malformed())?;
    let mut out = Vec::with_capacity(bytes.len());
    overlay(raw, &before, after, &mut out)?;
    Ok(out)
}
// Arrays either keep their positions or lose blocked Chat tool calls, an ordered subsequence.
fn overlay(
    raw: &RawValue,
    before: &Value,
    after: &Value,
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
                out.push(b',')
            }
            encode(out, key)?;
            out.push(b':');
            if let Some((source, prior)) = fields.get(key).zip(old.get(key)) {
                overlay(source, prior, v, out)?
            } else {
                encode(out, v)?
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
                out.push(b',')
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
