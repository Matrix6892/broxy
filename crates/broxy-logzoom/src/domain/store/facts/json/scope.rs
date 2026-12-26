//! Scoped JSON identity matching, duplicate-key conflict detection, and non-sibling extraction.
use std::collections::{BTreeMap, BTreeSet};

use super::super::FieldName;
use super::super::extract::ExtractedField;
use super::super::kv::roles::{FieldRole, classify_field_role, is_foreign_ref_field};
use super::{JsonKind, JsonMatchOutcome, JsonMatchStatus, JsonMember, SpannedNode, render_node};

#[derive(Default)]
struct ScopeCollector {
    anchor: Option<String>,
    ambiguous: bool,
    fields: Vec<ExtractedField>,
    seen_members: BTreeSet<(usize, usize)>,
}

enum DirectMatch {
    None,
    Clean(String),
    Ambiguous(String),
}

pub(super) fn evaluate_tree(
    root: &SpannedNode,
    key: &str,
    fields: &[FieldName],
) -> JsonMatchOutcome {
    let mut collector = ScopeCollector::default();
    let mut path = Vec::new();
    visit_node(root, key, fields, &mut path, false, &mut collector);
    let Some(anchor) = collector.anchor else {
        return JsonMatchOutcome::NoMatch;
    };
    let status = if collector.ambiguous {
        JsonMatchStatus::AmbiguousIdentity
    } else {
        JsonMatchStatus::Clean
    };
    JsonMatchOutcome::Matched {
        anchor,
        fields: collector.fields,
        status,
    }
}

fn visit_node(
    node: &SpannedNode,
    key: &str,
    fields: &[FieldName],
    path: &mut Vec<String>,
    ancestor_dup: bool,
    out: &mut ScopeCollector,
) {
    match &node.kind {
        JsonKind::Object(members) => {
            visit_object(members, key, fields, path, ancestor_dup, out);
        }
        JsonKind::Array(items) => {
            for item in items {
                match item.kind {
                    JsonKind::Object(_) | JsonKind::Array(_) => {
                        visit_node(item, key, fields, path, ancestor_dup, out);
                    }
                    JsonKind::String(_) | JsonKind::Primitive(_) => {}
                }
            }
        }
        JsonKind::String(_) | JsonKind::Primitive(_) => {}
    }
}

fn visit_object(
    members: &[JsonMember],
    key: &str,
    fields: &[FieldName],
    path: &mut Vec<String>,
    ancestor_dup: bool,
    out: &mut ScopeCollector,
) {
    let counts = member_key_counts(members);
    let foreign_primary = has_foreign_primary_id(members, key);

    match match_object_directly(members, &counts, key, ancestor_dup, foreign_primary) {
        DirectMatch::Clean(label) => {
            if out.anchor.is_none() {
                out.anchor = Some(label);
            }
            extract_scoped_fields(members, path, fields, key, out);
        }
        DirectMatch::Ambiguous(label) => {
            if out.anchor.is_none() {
                out.anchor = Some(label);
            }
            out.ambiguous = true;
        }
        DirectMatch::None => {}
    }

    for member in members {
        if foreign_primary && is_foreign_ref_field(&member.key) {
            continue;
        }
        match member.value.kind {
            JsonKind::Object(_) | JsonKind::Array(_) => {
                let child_dup = ancestor_dup || counts.get(member.key.as_str()).copied().unwrap_or(0) > 1;
                path.push(member.key.clone());
                visit_node(&member.value, key, fields, path, child_dup, out);
                path.pop();
            }
            JsonKind::String(_) | JsonKind::Primitive(_) => {}
        }
    }
}

fn match_object_directly(
    members: &[JsonMember],
    counts: &BTreeMap<&str, usize>,
    key: &str,
    ancestor_dup: bool,
    foreign_primary: bool,
) -> DirectMatch {
    if let Some(m) = members.iter().find(|m| {
        classify_field_role(&m.key) == FieldRole::PrimaryId && scalar_eq(&m.value, key)
    }) {
        let dup_key = counts.get(m.key.as_str()).copied().unwrap_or(0) > 1;
        let dup_any_primary = has_duplicate_primary_key(members, counts);
        if dup_key || dup_any_primary || ancestor_dup {
            return DirectMatch::Ambiguous(format!("{}={key} [duplicate key]", m.key));
        }
        return DirectMatch::Clean(object_anchor(members, &m.key, key));
    }
    if !foreign_primary
        && let Some(m) = members.iter().find(|m| {
            classify_field_role(&m.key) == FieldRole::Neutral && scalar_eq(&m.value, key)
        })
    {
        let dup_key = counts.get(m.key.as_str()).copied().unwrap_or(0) > 1;
        if dup_key || ancestor_dup {
            return DirectMatch::Ambiguous(format!("{}={key} [duplicate key]", m.key));
        }
        return DirectMatch::Clean(object_anchor(members, &m.key, key));
    }
    if !foreign_primary
        && let Some((field, singleton)) = find_scalar_array_match(members, key)
    {
        let dup_key = counts.get(field).copied().unwrap_or(0) > 1;
        if singleton && !dup_key && !ancestor_dup {
            return DirectMatch::Clean(object_anchor(members, field, key));
        }
        return DirectMatch::Ambiguous(format!("{field}={key} [multi-id]"));
    }
    DirectMatch::None
}

fn extract_scoped_fields(
    members: &[JsonMember],
    obj_path: &[String],
    fields: &[FieldName],
    key: &str,
    out: &mut ScopeCollector,
) {
    for (field_index, field) in fields.iter().enumerate() {
        let name = field.as_str();
        if name.contains('.') {
            let parts: Vec<&str> = name.split('.').collect();
            if !obj_path.is_empty() && path_starts_with(&parts, obj_path) {
                let tail = parts.get(obj_path.len()..).unwrap_or(&[]);
                if !tail.is_empty() {
                    collect_path_scoped(members, tail, field_index, key, out);
                }
            }
            collect_path_scoped(members, &parts, field_index, key, out);
        } else {
            let before = out.fields.len();
            collect_direct_scoped(members, name, field_index, out);
            if out.fields.len() == before {
                collect_nested_scoped(members, name, field_index, key, out);
            }
        }
    }
}

fn collect_direct_scoped(
    members: &[JsonMember],
    name: &str,
    field_index: usize,
    out: &mut ScopeCollector,
) {
    for member in members {
        if member.key == name && out.seen_members.insert((field_index, member.key_offset)) {
            out.fields.push(ExtractedField {
                field_index,
                value: render_node(&member.value),
                line_no: member.value.line,
            });
        }
    }
}

fn collect_nested_scoped(
    members: &[JsonMember],
    name: &str,
    field_index: usize,
    key: &str,
    out: &mut ScopeCollector,
) {
    for member in members {
        if is_foreign_ref_field(&member.key) {
            continue;
        }
        if let JsonKind::Object(child) = &member.value.kind {
            if !can_descend_into_child(child, key) {
                continue;
            }
            collect_direct_scoped(child, name, field_index, out);
            collect_nested_scoped(child, name, field_index, key, out);
        }
    }
}

fn collect_path_scoped(
    members: &[JsonMember],
    parts: &[&str],
    field_index: usize,
    key: &str,
    out: &mut ScopeCollector,
) {
    let Some((&head, tail)) = parts.split_first() else {
        return;
    };
    for member in members {
        if member.key != head {
            continue;
        }
        if tail.is_empty() {
            if out.seen_members.insert((field_index, member.key_offset)) {
                out.fields.push(ExtractedField {
                    field_index,
                    value: render_node(&member.value),
                    line_no: member.value.line,
                });
            }
        } else if let JsonKind::Object(child) = &member.value.kind
            && !has_foreign_primary_id(child, key)
        {
            collect_path_scoped(child, tail, field_index, key, out);
        }
    }
}

fn can_descend_into_child(child: &[JsonMember], key: &str) -> bool {
    if has_foreign_primary_id(child, key) {
        return false;
    }
    !child.iter().any(|m| {
        classify_field_role(&m.key) != FieldRole::NonIdentity && scalar_eq(&m.value, key)
    })
}

fn member_key_counts(members: &[JsonMember]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for m in members {
        *counts.entry(m.key.as_str()).or_insert(0) += 1;
    }
    counts
}

fn has_duplicate_primary_key(members: &[JsonMember], counts: &BTreeMap<&str, usize>) -> bool {
    members.iter().any(|m| {
        classify_field_role(&m.key) == FieldRole::PrimaryId
            && counts.get(m.key.as_str()).copied().unwrap_or(0) > 1
    })
}

fn has_foreign_primary_id(members: &[JsonMember], key: &str) -> bool {
    let has_matching = members.iter().any(|m| {
        classify_field_role(&m.key) == FieldRole::PrimaryId && scalar_eq(&m.value, key)
    });
    if has_matching {
        return false;
    }
    members.iter().any(|m| {
        classify_field_role(&m.key) == FieldRole::PrimaryId
            && scalar_text(&m.value).is_some_and(|s| !s.is_empty() && s != key)
    })
}

fn find_scalar_array_match<'a>(members: &'a [JsonMember], key: &str) -> Option<(&'a str, bool)> {
    for member in members {
        if classify_field_role(&member.key) == FieldRole::NonIdentity {
            continue;
        }
        if let JsonKind::Array(items) = &member.value.kind
            && items.iter().any(|item| scalar_eq(item, key))
        {
            let singleton = items.len() == 1;
            return Some((member.key.as_str(), singleton));
        }
    }
    None
}

fn object_anchor(members: &[JsonMember], matched_field: &str, key: &str) -> String {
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

fn path_starts_with(parts: &[&str], prefix: &[String]) -> bool {
    parts.len() > prefix.len()
        && parts
            .iter()
            .zip(prefix.iter())
            .all(|(part, seg)| *part == seg.as_str())
}

fn scalar_eq(node: &SpannedNode, key: &str) -> bool {
    scalar_text(node) == Some(key)
}

fn scalar_text(node: &SpannedNode) -> Option<&str> {
    match &node.kind {
        JsonKind::String(s) | JsonKind::Primitive(s) => Some(s.as_str()),
        JsonKind::Object(_) | JsonKind::Array(_) => None,
    }
}
