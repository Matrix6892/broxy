//! Scoped JSON identity matching, duplicate-key conflict detection, and non-sibling extraction.
use std::collections::{BTreeMap, BTreeSet};

use super::super::FieldName;
use super::super::extract::ExtractedField;
use super::super::kv::roles::{FieldRole, classify_field_role, is_foreign_ref_field};
use super::{
    JsonKind, JsonMatchOutcome, JsonMatchStatus, JsonMember, SpannedNode, has_duplicate_role_key,
    has_foreign_primary_id, has_role_foreign, has_role_match, member_key_counts, object_anchor,
    path_starts_with, render_node, scalar_eq,
};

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

#[derive(Clone, Copy, Default)]
struct VisitCtx {
    ancestor_dup: bool,
    ancestor_foreign_primary: bool,
}

#[derive(Clone, Copy)]
struct ScopeFlags {
    ancestor_dup: bool,
    foreign_primary: bool,
    foreign_meta: bool,
}

pub(super) fn evaluate_tree(
    root: &SpannedNode,
    key: &str,
    fields: &[FieldName],
) -> JsonMatchOutcome {
    let mut collector = ScopeCollector::default();
    let mut path = Vec::new();
    visit_node(root, key, fields, &mut path, VisitCtx::default(), &mut collector);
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
    ctx: VisitCtx,
    out: &mut ScopeCollector,
) {
    match &node.kind {
        JsonKind::Object(members) => {
            visit_object(members, key, fields, path, ctx, out);
        }
        JsonKind::Array(items) => {
            for item in items {
                match item.kind {
                    JsonKind::Object(_) | JsonKind::Array(_) => {
                        visit_node(item, key, fields, path, ctx, out);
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
    ctx: VisitCtx,
    out: &mut ScopeCollector,
) {
    let counts = member_key_counts(members);
    let own_primary = has_role_match(members, FieldRole::PrimaryId, key);
    let foreign_primary = !own_primary && has_role_foreign(members, FieldRole::PrimaryId, key);
    let effective_foreign_primary =
        foreign_primary || (ctx.ancestor_foreign_primary && !own_primary);
    let foreign_meta = !has_role_match(members, FieldRole::MetaId, key)
        && has_role_foreign(members, FieldRole::MetaId, key);
    let flags = ScopeFlags {
        ancestor_dup: ctx.ancestor_dup,
        foreign_primary: effective_foreign_primary,
        foreign_meta,
    };

    match match_object_directly(members, &counts, key, flags) {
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
        if effective_foreign_primary && is_foreign_ref_field(&member.key) {
            continue;
        }
        match member.value.kind {
            JsonKind::Object(_) | JsonKind::Array(_) => {
                let child_ctx = VisitCtx {
                    ancestor_dup: ctx.ancestor_dup
                        || counts.get(member.key.as_str()).copied().unwrap_or(0) > 1,
                    ancestor_foreign_primary: effective_foreign_primary,
                };
                path.push(member.key.clone());
                visit_node(&member.value, key, fields, path, child_ctx, out);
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
    flags: ScopeFlags,
) -> DirectMatch {
    if let Some(m) = match_role_member(
        members,
        counts,
        FieldRole::PrimaryId,
        key,
        flags.ancestor_dup,
    ) {
        return m;
    }
    if !flags.foreign_primary
        && let Some(m) = match_role_member(
            members,
            counts,
            FieldRole::MetaId,
            key,
            flags.ancestor_dup,
        )
    {
        return m;
    }
    if flags.foreign_primary || flags.foreign_meta {
        return DirectMatch::None;
    }
    if let Some(m) = match_role_member(
        members,
        counts,
        FieldRole::Neutral,
        key,
        flags.ancestor_dup,
    ) {
        return m;
    }
    if let Some((field, singleton)) = find_scalar_array_match(members, key) {
        let dup_key = counts.get(field).copied().unwrap_or(0) > 1;
        if singleton && !dup_key && !flags.ancestor_dup {
            return DirectMatch::Clean(object_anchor(members, field, key));
        }
        return DirectMatch::Ambiguous(format!("{field}={key} [multi-id]"));
    }
    DirectMatch::None
}

fn match_role_member(
    members: &[JsonMember],
    counts: &BTreeMap<&str, usize>,
    role: FieldRole,
    key: &str,
    ancestor_dup: bool,
) -> Option<DirectMatch> {
    let m = members
        .iter()
        .find(|m| classify_field_role(&m.key) == role && scalar_eq(&m.value, key))?;
    let dup_key = counts.get(m.key.as_str()).copied().unwrap_or(0) > 1;
    let dup_role = matches!(role, FieldRole::PrimaryId | FieldRole::MetaId)
        && has_duplicate_role_key(members, counts, role);
    if dup_key || dup_role || ancestor_dup {
        Some(DirectMatch::Ambiguous(format!(
            "{}={key} [duplicate key]",
            m.key
        )))
    } else {
        Some(DirectMatch::Clean(object_anchor(members, &m.key, key)))
    }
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
