//! Per-field visual attachment approval predicates (`P0-1`) and inert alphabetic placeholder
//! stash/restore helpers preserving sanitized visual attachments across clinical scrubbing (`P1-1`).

use std::collections::HashSet;

use serde_json::Value;

use crate::domain::cloud_envelope::{is_attachment_key, is_attachment_type};
use crate::domain::cloud_wire::detect_encoded_binary_str;
use crate::domain::visual_proto::VisualMediaKind;

use super::envelope_walk::parse_unique_json_value;

pub(super) const MAX_EMBEDDED_JSON_DEPTH: usize = 8;

/// Returns `true` when `trimmed` has balanced outer JSON object or array delimiters.
#[must_use]
pub(super) fn is_embedded_json_container(trimmed: &str) -> bool {
    (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
}

/// Rejects any multimodal/binary attachment when no visual sidecar outputs are approved.
#[must_use]
pub(super) fn detect_embedded_attachment(value: &Value) -> Option<&'static str> {
    detect_unapproved_attachment(value, &HashSet::new())
}

/// Verifies that no unapproved attachment, external media URL, or raw binary blob remains in `value`.
/// Approves ONLY exact sanitized field values in verified attachment positions, never globally.
pub(super) fn detect_unapproved_attachment(
    value: &Value,
    approved: &HashSet<String>,
) -> Option<&'static str> {
    detect_unapproved_attachment_at(value, approved, 0)
}

fn detect_unapproved_attachment_at(
    value: &Value,
    approved: &HashSet<String>,
    depth: usize,
) -> Option<&'static str> {
    if depth > 48 {
        return Some("JSON nesting exceeds safety limit");
    }
    match value {
        Value::Object(map) => detect_unapproved_object(map, approved, depth),
        Value::Array(items) => items
            .iter()
            .find_map(|v| detect_unapproved_attachment_at(v, approved, depth + 1)),
        Value::String(s) => detect_string_attachment(s, depth),
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}

fn detect_string_attachment(s: &str, depth: usize) -> Option<&'static str> {
    if let Some(reason) = detect_encoded_binary_str(s) {
        return Some(reason);
    }
    let trimmed = s.trim();
    if is_embedded_json_container(trimmed) && serde_json::from_str::<Value>(trimmed).is_ok() {
        if depth >= MAX_EMBEDDED_JSON_DEPTH {
            return Some("embedded JSON nesting exceeds safety limit");
        }
        let Ok(nested) = parse_unique_json_value(trimmed.as_bytes()) else {
            return Some("duplicate or malformed embedded JSON forbidden");
        };
        return detect_unapproved_attachment_at(&nested, &HashSet::new(), depth + 1);
    }
    None
}

fn detect_unapproved_object(
    map: &serde_json::Map<String, Value>,
    approved: &HashSet<String>,
    depth: usize,
) -> Option<&'static str> {
    if let Some(ty) = map.get("type").and_then(Value::as_str)
        && is_attachment_type(ty)
        && !is_approved_visual_type_for_object(map, approved)
    {
        return Some("multimodal attachment block forbidden under 152-FZ strict mode");
    }
    for (k, v) in map {
        if is_approved_visual_field(map, k, v, approved) {
            continue;
        }
        if is_attachment_key(k) {
            return Some("embedded media/file reference forbidden under 152-FZ strict mode");
        }
        if k.eq_ignore_ascii_case("source")
            && let Some(src) = v.as_object()
            && (src.contains_key("data")
                || src.contains_key("media_type")
                || src.contains_key("url")
                || src.contains_key("file_id"))
        {
            return Some("embedded document/image source forbidden under 152-FZ strict mode");
        }
        if let Some(reason) = detect_unapproved_attachment_at(v, approved, depth + 1) {
            return Some(reason);
        }
    }
    None
}

/// Returns `true` only when `map["type"]` names an attachment discriminator whose matching
/// sanitized payload field is present and approved in `map`.
pub(super) fn is_approved_visual_type_for_object(
    map: &serde_json::Map<String, Value>,
    approved: &HashSet<String>,
) -> bool {
    if approved.is_empty() {
        return false;
    }
    match map.get("type").and_then(Value::as_str) {
        Some("image_url" | "input_image") => {
            is_approved_image_url_field(map.get("image_url"), approved)
        }
        Some("input_file") => is_approved_file_data_field(map.get("file_data"), approved),
        Some("image" | "document") => {
            is_approved_anthropic_source_field(map.get("source"), approved)
        }
        _ => false,
    }
}

/// Returns `true` only when the specific field `(key, val)` inside `map` is an exact sanitized
/// attachment field approved by `broxy.visual.v1` for this request.
pub(super) fn is_approved_visual_field(
    map: &serde_json::Map<String, Value>,
    key: &str,
    val: &Value,
    approved: &HashSet<String>,
) -> bool {
    if approved.is_empty() {
        return false;
    }
    match key {
        "image_url" => is_approved_image_url_field(Some(val), approved),
        "file_data" => is_approved_file_data_field(Some(val), approved),
        "source" => {
            matches!(
                map.get("type").and_then(Value::as_str),
                Some("image" | "document")
            ) && is_approved_anthropic_source_field(Some(val), approved)
        }
        "inline_data" | "inlineData" => is_approved_gemini_inline_field(Some(val), approved),
        _ => false,
    }
}

fn is_approved_image_url_field(val: Option<&Value>, approved: &HashSet<String>) -> bool {
    match val {
        Some(Value::String(s)) => s.starts_with("data:") && approved.contains(s),
        Some(Value::Object(obj)) => {
            obj.keys().all(|k| matches!(k.as_str(), "url" | "detail"))
                && obj
                    .get("url")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.starts_with("data:") && approved.contains(s))
                && obj.get("detail").is_none_or(|d| {
                    d.as_str()
                        .is_some_and(|s| detect_string_attachment(s, 0).is_none())
                })
        }
        _ => false,
    }
}

fn is_approved_file_data_field(val: Option<&Value>, approved: &HashSet<String>) -> bool {
    val.and_then(Value::as_str)
        .is_some_and(|s| s.starts_with("data:") && approved.contains(s))
}

fn is_approved_anthropic_source_field(val: Option<&Value>, approved: &HashSet<String>) -> bool {
    val.and_then(Value::as_object).is_some_and(|src| {
        src.keys()
            .all(|k| matches!(k.as_str(), "type" | "media_type" | "data"))
            && src.get("type").and_then(Value::as_str) == Some("base64")
            && src
                .get("media_type")
                .and_then(Value::as_str)
                .and_then(VisualMediaKind::from_mime)
                .is_some()
            && src
                .get("data")
                .and_then(Value::as_str)
                .is_some_and(|d| !d.starts_with("data:") && approved.contains(d))
    })
}

fn is_approved_gemini_inline_field(val: Option<&Value>, approved: &HashSet<String>) -> bool {
    val.and_then(Value::as_object).is_some_and(|inner| {
        inner
            .keys()
            .all(|k| matches!(k.as_str(), "mime_type" | "mimeType" | "data"))
            && !(inner.contains_key("mime_type") && inner.contains_key("mimeType"))
            && inner
                .get("mime_type")
                .or_else(|| inner.get("mimeType"))
                .and_then(Value::as_str)
                .and_then(VisualMediaKind::from_mime)
                .is_some()
            && inner
                .get("data")
                .and_then(Value::as_str)
                .is_some_and(|d| !d.starts_with("data:") && approved.contains(d))
    })
}

/// Replaces approved visual payload strings in verified attachment positions with unique
/// pure-alphabetic inert placeholders so clinical/generic scrubbing cannot mutate base64 payloads.
pub(super) fn stash_approved_visual_strings(
    root: &mut Value,
    approved: &HashSet<String>,
) -> Vec<(String, String)> {
    let mut prefix = String::from("broxyvisplaceholder");
    while json_contains_substring(root, &prefix) {
        prefix.push('x');
    }
    let mut stashed = Vec::new();
    walk_approved_visual_leaves(root, approved, &mut |s| {
        stash_string(s, &prefix, &mut stashed);
    });
    stashed
}

/// Clears ONLY exact approved visual payload strings in verified attachment positions so residual
/// verification inspects every other key, string, and numeric scalar identically to plain JSON.
pub(super) fn clear_approved_visual_strings(root: &mut Value, approved: &HashSet<String>) {
    walk_approved_visual_leaves(root, approved, &mut String::clear);
}

/// Restores stashed approved visual payload strings after clinical scrubbing completes.
pub(super) fn restore_stashed_strings(val: &mut Value, stashed: &[(String, String)]) {
    match val {
        Value::Object(map) => {
            for v in map.values_mut() {
                restore_stashed_strings(v, stashed);
            }
        }
        Value::Array(items) => {
            for item in items {
                restore_stashed_strings(item, stashed);
            }
        }
        Value::String(s) => {
            if let Some((_, original)) = stashed.iter().find(|(tok, _)| tok == s) {
                *s = original.clone();
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn walk_approved_visual_leaves(
    val: &mut Value,
    approved: &HashSet<String>,
    visit: &mut impl FnMut(&mut String),
) {
    match val {
        Value::Object(map) => {
            let is_anthropic = matches!(
                map.get("type").and_then(Value::as_str),
                Some("image" | "document")
            );
            for (k, v) in map.iter_mut() {
                match k.as_str() {
                    "image_url" if is_approved_image_url_field(Some(v), approved) => {
                        visit_leaf_field(v, Some("url"), visit);
                    }
                    "file_data" if is_approved_file_data_field(Some(v), approved) => {
                        visit_leaf_field(v, None, visit);
                    }
                    "source"
                        if is_anthropic && is_approved_anthropic_source_field(Some(v), approved) =>
                    {
                        visit_leaf_field(v, Some("data"), visit);
                    }
                    "inline_data" | "inlineData"
                        if is_approved_gemini_inline_field(Some(v), approved) =>
                    {
                        visit_leaf_field(v, Some("data"), visit);
                    }
                    _ => walk_approved_visual_leaves(v, approved, visit),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_approved_visual_leaves(item, approved, visit);
            }
        }
        Value::String(_) | Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn visit_leaf_field(
    val: &mut Value,
    child_key: Option<&str>,
    visit: &mut impl FnMut(&mut String),
) {
    match (child_key, val) {
        (_, Value::String(s)) => visit(s),
        (Some(key), Value::Object(obj)) => {
            if let Some(Value::String(s)) = obj.get_mut(key) {
                visit(s);
            }
        }
        _ => {}
    }
}

fn stash_string(s: &mut String, prefix: &str, stashed: &mut Vec<(String, String)>) {
    let token = format!("{prefix}{}", alpha_index(stashed.len()));
    let original = std::mem::replace(s, token.clone());
    stashed.push((token, original));
}

fn json_contains_substring(val: &Value, needle: &str) -> bool {
    match val {
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains(needle) || json_contains_substring(v, needle)),
        Value::Array(items) => items.iter().any(|v| json_contains_substring(v, needle)),
        Value::String(s) => s.contains(needle),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn alpha_index(mut idx: usize) -> String {
    let mut chars = [b'a'; 6];
    for slot in chars.iter_mut().rev() {
        let rem = u8::try_from(idx % 26).unwrap_or(0);
        *slot = b'a' + rem;
        idx /= 26;
    }
    String::from_utf8(chars.to_vec()).unwrap_or_else(|_| "aaaaaa".to_owned())
}
