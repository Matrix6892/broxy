//! Bounded, flat JSON. Reject duplicate decoded names and any lossy number conversion.
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, Error, MapAccess, SeqAccess, Visitor},
};
use std::{collections::BTreeMap, fmt};

const MAX_ROWS: usize = 8192;
pub(super) const MAX_FIELDS: usize = 32;
const INVALID: &str =
    "reconcile expects 1..8192 JSON array or JSONL rows with at most 32 unique scalar fields";

#[derive(PartialEq, Eq)]
pub(super) enum Cell {
    Text(String),
    Integer(i64),
    Bool(bool),
    Null,
}

struct Scalar;

impl<'de> Visitor<'de> for Scalar {
    type Value = Cell;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an exact scalar")
    }

    fn visit_str<E>(self, value: &str) -> Result<Cell, E> {
        Ok(Cell::Text(value.to_owned()))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Cell, E> {
        Ok(Cell::Integer(value))
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<Cell, E> {
        i64::try_from(value).map(Cell::Integer).map_err(E::custom)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Cell, E> {
        Ok(Cell::Bool(value))
    }

    fn visit_unit<E>(self) -> Result<Cell, E> {
        Ok(Cell::Null)
    }
}

impl<'de> Deserialize<'de> for Cell {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Scalar)
    }
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Fields(pub(super) BTreeMap<String, Cell>);

impl<'de> Visitor<'de> for Fields {
    type Value = Self;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a flat record")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Self, A::Error> {
        while let Some((name, value)) = map.next_entry()? {
            if self.0.len() >= MAX_FIELDS || self.0.insert(name, value).is_some() {
                return Err(A::Error::custom(INVALID));
            }
        }
        Ok(self)
    }
}

impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(Self::default())
    }
}

struct Batch<T>(Vec<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for Batch<T> {
    type Value = Self;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded array")
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<Self, A::Error> {
        while let Some(row) = seq.next_element()? {
            if self.0.len() >= MAX_ROWS {
                return Err(A::Error::custom(INVALID));
            }
            self.0.push(row);
        }
        Ok(self)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Batch<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(Self(Vec::new()))
    }
}

pub(super) fn rows<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?;
    // Commit to one framing. Never retry a broken array as JSONL or skip a bad line.
    let rows = if text.trim_start().starts_with('[') {
        serde_json::from_str::<Batch<T>>(text)
            .map_err(|_| INVALID)?
            .0
    } else {
        let mut lines = Vec::new();
        for line in text.lines() {
            if lines.len() >= MAX_ROWS {
                return Err(INVALID);
            }
            lines.push(serde_json::from_str(line).map_err(|_| INVALID)?);
        }
        lines
    };
    if rows.is_empty() {
        return Err(INVALID);
    }
    Ok(rows)
}
