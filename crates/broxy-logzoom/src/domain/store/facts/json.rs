//! Spanned duplicate-preserving JSON AST, line-coordinate map, and scoped extraction facade.

use super::FieldName;
use super::extract::ExtractedField;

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
