//! Spanned duplicate-preserving JSON AST, line-coordinate map, and scoped extraction facade.
use std::collections::BTreeMap;

use super::FieldName;
use super::extract::ExtractedField;
use super::kv::roles::{FieldRole, classify_field_role};

mod parse;
mod scope;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LineIndex {
    starts: Vec<(usize, usize)>,
}

impl LineIndex {
    pub(super) fn single(line_no: usize) -> Self {
        Self {
            starts: vec![(0, line_no)],
        }
    }

    pub(super) fn from_contiguous_rows(rows: &[(usize, &str)]) -> Option<(String, Self)> {
        let first = rows.first()?;
        let mut prev_line = first.0;
        let mut joined = String::new();
        let mut starts = Vec::with_capacity(rows.len());
        for (idx, &(line_no, text)) in rows.iter().enumerate() {
            if idx > 0 {
                if line_no != prev_line.saturating_add(1) {
                    return None;
                }
                joined.push('\n');
                prev_line = line_no;
            }
            starts.push((joined.len(), line_no));
            joined.push_str(text);
        }
        Some((joined, Self { starts }))
    }

    pub(super) fn line_at(&self, byte_offset: usize) -> usize {
        let pos = self.starts.partition_point(|&(off, _)| off <= byte_offset);
        self.starts
            .get(pos.saturating_sub(1))
            .map_or(1, |&(_, line_no)| line_no)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SpannedNode {
    pub(super) line: usize,
    pub(super) kind: JsonKind,
}

impl SpannedNode {
    pub(super) fn is_structured_record(&self) -> bool {
        match &self.kind {
            JsonKind::Object(_) => true,
            JsonKind::Array(items) => items
                .iter()
                .any(|item| matches!(item.kind, JsonKind::Object(_))),
            JsonKind::String(_) | JsonKind::Primitive(_) => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct JsonMember {
    pub(super) key: String,
    pub(super) key_offset: usize,
    pub(super) value: SpannedNode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum JsonKind {
    String(String),
    Primitive(String),
    Object(Vec<JsonMember>),
    Array(Vec<SpannedNode>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JsonMatchStatus {
    Clean,
    AmbiguousIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum JsonMatchOutcome {
    NoMatch,
    Matched {
        anchor: String,
        fields: Vec<ExtractedField>,
        status: JsonMatchStatus,
    },
}

pub(super) fn parse_single_line(raw: &str, line_no: usize) -> Option<SpannedNode> {
    let lines = LineIndex::single(line_no);
    parse::parse_root(raw, &lines)
}

pub(super) fn parse_multiline(rows: &[(usize, &str)]) -> Option<SpannedNode> {
    let (joined, lines) = LineIndex::from_contiguous_rows(rows)?;
    parse::parse_root(&joined, &lines)
}

pub(super) fn match_and_extract(
    node: &SpannedNode,
    key: &str,
    fields: &[FieldName],
) -> JsonMatchOutcome {
    scope::evaluate_tree(node, key, fields)
}

pub(super) fn render_node(node: &SpannedNode) -> String {
    match &node.kind {
        JsonKind::String(text) | JsonKind::Primitive(text) => text.clone(),
        JsonKind::Array(items) => {
            let inner: Vec<String> = items.iter().map(render_node).collect();
            format!("[{}]", inner.join(","))
        }
        JsonKind::Object(members) => {
            let inner: Vec<String> = members
                .iter()
                .map(|m| format!("{}:{}", m.key, render_node(&m.value)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    }
}

pub(super) fn member_key_counts(members: &[JsonMember]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for m in members {
        *counts.entry(m.key.as_str()).or_insert(0) += 1;
    }
    counts
}

pub(super) fn has_duplicate_role_key(
    members: &[JsonMember],
    counts: &BTreeMap<&str, usize>,
    role: FieldRole,
) -> bool {
    members.iter().any(|m| {
        classify_field_role(&m.key) == role
            && counts.get(m.key.as_str()).copied().unwrap_or(0) > 1
    })
}

pub(super) fn has_foreign_primary_id(members: &[JsonMember], key: &str) -> bool {
    !has_role_match(members, FieldRole::PrimaryId, key)
        && has_role_foreign(members, FieldRole::PrimaryId, key)
}

pub(super) fn has_role_match(members: &[JsonMember], role: FieldRole, key: &str) -> bool {
    members
        .iter()
        .any(|m| classify_field_role(&m.key) == role && scalar_eq(&m.value, key))
}

pub(super) fn has_role_foreign(members: &[JsonMember], role: FieldRole, key: &str) -> bool {
    members
        .iter()
        .any(|m| classify_field_role(&m.key) == role && is_non_null_foreign_scalar(&m.value, key))
}

fn is_non_null_foreign_scalar(node: &SpannedNode, key: &str) -> bool {
    match &node.kind {
        JsonKind::String(s) => !s.is_empty() && s != key,
        JsonKind::Primitive(s) => !s.is_empty() && s != "null" && s != key,
        JsonKind::Object(_) | JsonKind::Array(_) => false,
    }
}

pub(super) fn object_anchor(members: &[JsonMember], matched_field: &str, key: &str) -> String {
    let kind_hint = members.iter().find_map(|m| {
        if matches!(m.key.as_str(), "kind" | "type") {
            scalar_text(&m.value).filter(|s| s.len() <= 24)
        } else {
            None
        }
    });
    match kind_hint {
        Some(kind) if kind != matched_field => format!("{kind} {matched_field}={key}"),
        Some(_) | None => format!("{matched_field}={key}"),
    }
}

pub(super) fn path_starts_with(parts: &[&str], prefix: &[String]) -> bool {
    parts.len() > prefix.len()
        && parts
            .iter()
            .zip(prefix.iter())
            .all(|(part, seg)| *part == seg.as_str())
}

pub(super) fn scalar_eq(node: &SpannedNode, key: &str) -> bool {
    scalar_text(node) == Some(key)
}

fn scalar_text(node: &SpannedNode) -> Option<&str> {
    match &node.kind {
        JsonKind::String(s) | JsonKind::Primitive(s) => Some(s.as_str()),
        JsonKind::Object(_) | JsonKind::Array(_) => None,
    }
}
