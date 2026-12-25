//! Reject duplicate decoded counter keys instead of silently replacing the first value.
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use std::{collections::BTreeMap, fmt};

#[derive(Deserialize)]
#[serde(
    transparent,
    bound(deserialize = "K: Deserialize<'de> + Ord, V: Deserialize<'de>")
)]
pub struct Unique<K, V>(#[serde(deserialize_with = "unique")] pub BTreeMap<K, V>);

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Unique<K, V> {
    type Value = BTreeMap<K, V>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a counter map with distinct keys")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut input: A) -> Result<Self::Value, A::Error> {
        while let Some((key, value)) = input.next_entry()? {
            if self.0.insert(key, value).is_some() {
                return Err(serde::de::Error::custom("duplicate counter key"));
            }
        }
        Ok(self.0)
    }
}

pub fn unique<'de, K, V, D>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
where
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
    D: Deserializer<'de>,
{
    deserializer.deserialize_map(Unique(BTreeMap::new()))
}

type Matrix<K, R> = BTreeMap<K, BTreeMap<R, u64>>;

pub fn reasons<'de, K, R, D>(input: D) -> Result<Matrix<K, R>, D::Error>
where
    K: Deserialize<'de> + Ord,
    R: Deserialize<'de> + Ord,
    D: Deserializer<'de>,
{
    let rows: BTreeMap<K, Unique<R, u64>> = unique(input)?;
    Ok(rows
        .into_iter()
        .map(|(op, counts)| (op, counts.0))
        .collect())
}
