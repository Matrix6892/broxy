//! Typed JSON draft payload AST preserving exact leaf values and rejecting duplicate keys,
//! enabling safe typed rehydration and single-pass canonical JSON serialization.
use crate::domain::action_guard::ActionViolation;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fmt;

const MAX_JSON_DEPTH: usize = 32;

const FORBIDDEN_TRUTHY_KEYS: &[&str] = &[
    "posted",
    "проведен",
    "deletionmark",
    "пометкаудаления",
    "approved",
    "утвержден",
    "signed",
    "подписан",
    "executepayment",
    "квыполнению",
];

/// Typed structural node of a validated JSON draft payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftNode {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(String),
    Str(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl DraftNode {
    /// Rewrites string leaves in place via `f` without ever altering object keys, booleans,
    /// or structural JSON grammar (e.g. quotes inside a resolved person name are safely escaped).
    pub fn map_strings<E>(&mut self, f: &mut impl FnMut(&str) -> Result<String, E>) -> Result<(), E> {
        match self {
            Self::Str(s) => {
                *s = f(s)?;
                Ok(())
            }
            Self::Array(items) => {
                for item in items {
                    item.map_strings(f)?;
                }
                Ok(())
            }
            Self::Object(entries) => {
                for (_, val) in entries {
                    val.map_strings(f)?;
                }
                Ok(())
            }
            Self::Null | Self::Bool(_) | Self::Int(_) | Self::UInt(_) | Self::Float(_) => Ok(()),
        }
    }

    /// Serializes this typed draft AST into canonical JSON with strict string escaping.
    pub fn to_canonical_json(&self) -> Result<String, String> {
        let mut out = String::new();
        self.write_json(&mut out)?;
        Ok(out)
    }

    fn write_json(&self, out: &mut String) -> Result<(), String> {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => out.push_str(&n.to_string()),
            Self::UInt(n) => out.push_str(&n.to_string()),
            Self::Float(s) => out.push_str(s),
            Self::Str(s) => {
                let escaped = serde_json::to_string(s).map_err(|e| e.to_string())?;
                out.push_str(&escaped);
            }
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out)?;
                }
                out.push(']');
            }
            Self::Object(entries) => {
                out.push('{');
                for (i, (key, val)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let escaped_key = serde_json::to_string(key).map_err(|e| e.to_string())?;
                    out.push_str(&escaped_key);
                    out.push(':');
                    val.write_json(out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
}

/// Validates a parsed [`DraftNode`] tree: no duplicate keys, bounded depth, no forbidden truthy flags,
/// and mandatory `Posted=false` for 1C `Document_*` entities when required.
pub(super) fn validate_draft_tree(
    node: &DraftNode,
    entity: &str,
    require_explicit_posted_false: bool,
    violations: &mut Vec<ActionViolation>,
) {
    let DraftNode::Object(root_entries) = node else {
        violations.push(ActionViolation::InvalidDraftPayload(
            "draft JSON root must be an object".into(),
        ));
        return;
    };
    if require_explicit_posted_false && entity.starts_with("Document_") {
        let has_explicit_false = root_entries.iter().any(|(k, v)| {
            let lk = k.to_lowercase();
            (lk == "posted" || lk == "проведен") && matches!(v, DraftNode::Bool(false))
        });
        if !has_explicit_false {
            violations.push(ActionViolation::PostedFlagForbidden(
                "1C Document_* draft must explicitly set Posted=false".into(),
            ));
        }
    }
    inspect_draft_node(node, 0, violations);
}

fn inspect_draft_node(node: &DraftNode, depth: usize, violations: &mut Vec<ActionViolation>) {
    if depth > MAX_JSON_DEPTH {
        violations.push(ActionViolation::InvalidDraftPayload(
            "draft JSON exceeds nesting depth limit".into(),
        ));
        return;
    }
    match node {
        DraftNode::Object(entries) => {
            let mut seen_keys: HashSet<String> = HashSet::with_capacity(entries.len());
            for (key, child) in entries {
                let compact: String = key
                    .to_lowercase()
                    .chars()
                    .filter(|c| c.is_alphanumeric())
                    .collect();
                if !seen_keys.insert(compact.clone()) {
                    violations.push(ActionViolation::InvalidDraftPayload(format!(
                        "duplicate key `{key}` forbidden in draft JSON"
                    )));
                }
                if FORBIDDEN_TRUTHY_KEYS.contains(&compact.as_str())
                    && !matches!(child, DraftNode::Bool(false))
                {
                    violations.push(ActionViolation::PostedFlagForbidden(format!(
                        "forbidden flag `{key}` must be boolean false"
                    )));
                }
                inspect_draft_node(child, depth + 1, violations);
            }
        }
        DraftNode::Array(items) => {
            for item in items {
                inspect_draft_node(item, depth + 1, violations);
            }
        }
        DraftNode::Null
        | DraftNode::Bool(_)
        | DraftNode::Int(_)
        | DraftNode::UInt(_)
        | DraftNode::Float(_)
        | DraftNode::Str(_) => {}
    }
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

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(DraftNode::Int(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(DraftNode::UInt(value))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
        if !value.is_finite() {
            return Err(E::custom("non-finite JSON float"));
        }
        Ok(DraftNode::Float(value.to_string()))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(DraftNode::Str(value.to_owned()))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(DraftNode::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(DraftNode::Null)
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
