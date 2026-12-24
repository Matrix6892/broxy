//! Opt-in `broxy.visual.v1` JSON attachment sanitizer for OpenAI, Anthropic, Gemini, and data-URI
//! PNG/JPEG/PDF blocks. When disabled or on any failure, fails closed with `UNSUPPORTED_MEDIA` (415).

use std::collections::HashSet;
use std::path::Path;

use serde_json::Value;

use crate::domain::cloud_envelope::{is_attachment_key, is_attachment_type};
use crate::domain::cloud_wire::detect_encoded_binary_str;
use crate::domain::error::ProxyError;
use crate::domain::session_alias::MAX_SESSION_ALIASES;
use crate::domain::visual_proto::{
    MAX_VISUAL_INPUT_BYTES, VisualAlias, VisualDecision, VisualMediaKind, decode_base64_bounded,
    encode_base64, parse_data_uri_attachment,
};

use super::pipeline::ActorState;
use super::visual_io::query_visual_v1;

fn reject_media(reason: &str) -> ProxyError {
    ProxyError::InvalidHttp(format!("UNSUPPORTED_MEDIA:{reason}"))
}

/// Sanitizes supported PNG/JPEG/PDF attachments inside `root` via `socket` (`broxy.visual.v1`),
/// records approved sanitized payload strings and reversible aliases, and returns the exact set
/// of approved sanitized wire strings for this request.
pub(super) fn sanitize_json_visual_attachments(
    state: &mut ActorState,
    socket: &Path,
    root: &mut Value,
) -> Result<HashSet<String>, ProxyError> {
    let mut approved = HashSet::new();
    walk_and_sanitize(state, socket, root, &mut approved, 0)?;
    if let Some(reason) = detect_unapproved_attachment(root, &approved) {
        return Err(reject_media(reason));
    }
    Ok(approved)
}

fn walk_and_sanitize(
    state: &mut ActorState,
    socket: &Path,
    value: &mut Value,
    approved: &mut HashSet<String>,
    depth: usize,
) -> Result<(), ProxyError> {
    if depth > 48 {
        return Err(ProxyError::InvalidHttp(
            "JSON nesting exceeds safety limit".into(),
        ));
    }
    match value {
        Value::Object(map) => {
            if try_sanitize_anthropic_block(state, socket, map, approved)?
                || try_sanitize_gemini_block(state, socket, map, approved)?
            {
                return Ok(());
            }
            for v in map.values_mut() {
                walk_and_sanitize(state, socket, v, approved, depth + 1)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                walk_and_sanitize(state, socket, item, approved, depth + 1)?;
            }
            Ok(())
        }
        Value::String(s) => {
            if let Some((media, b64)) = parse_data_uri_attachment(s) {
                let (out_media, out_b64) = run_visual_sidecar(state, socket, media, b64)?;
                let sanitized = format!("data:{};base64,{out_b64}", out_media.as_mime());
                approved.insert(sanitized.clone());
                *s = sanitized;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn try_sanitize_anthropic_block(
    state: &mut ActorState,
    socket: &Path,
    map: &mut serde_json::Map<String, Value>,
    approved: &mut HashSet<String>,
) -> Result<bool, ProxyError> {
    let is_block = map
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| matches!(t, "image" | "document"));
    if !is_block {
        return Ok(false);
    }
    let Some(src) = map.get_mut("source").and_then(Value::as_object_mut) else {
        return Ok(false);
    };
    if src.get("type").and_then(Value::as_str) != Some("base64") {
        return Ok(false);
    }
    let media_str = src
        .get("media_type")
        .and_then(Value::as_str)
        .ok_or_else(|| reject_media("missing Anthropic attachment media_type"))?;
    let media = VisualMediaKind::from_mime(media_str)
        .ok_or_else(|| reject_media("unsupported Anthropic attachment media_type"))?;
    let b64 = src
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| reject_media("missing Anthropic attachment base64 data"))?;
    let (out_media, out_b64) = run_visual_sidecar(state, socket, media, b64)?;
    approved.insert(out_b64.clone());
    src.insert(
        "media_type".to_owned(),
        Value::String(out_media.as_mime().to_owned()),
    );
    src.insert("data".to_owned(), Value::String(out_b64));
    Ok(true)
}

fn try_sanitize_gemini_block(
    state: &mut ActorState,
    socket: &Path,
    map: &mut serde_json::Map<String, Value>,
    approved: &mut HashSet<String>,
) -> Result<bool, ProxyError> {
    let key = if map.contains_key("inline_data") {
        "inline_data"
    } else if map.contains_key("inlineData") {
        "inlineData"
    } else {
        return Ok(false);
    };
    let Some(inner) = map.get_mut(key).and_then(Value::as_object_mut) else {
        return Err(reject_media("invalid Gemini inline_data object"));
    };
    let mime_key = if inner.contains_key("mime_type") {
        "mime_type"
    } else {
        "mimeType"
    };
    let media_str = inner
        .get(mime_key)
        .and_then(Value::as_str)
        .ok_or_else(|| reject_media("missing Gemini inline_data mime type"))?;
    let media = VisualMediaKind::from_mime(media_str)
        .ok_or_else(|| reject_media("unsupported Gemini inline_data mime type"))?;
    let b64 = inner
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| reject_media("missing Gemini inline_data base64 data"))?;
    let (out_media, out_b64) = run_visual_sidecar(state, socket, media, b64)?;
    approved.insert(out_b64.clone());
    inner.insert(
        mime_key.to_owned(),
        Value::String(out_media.as_mime().to_owned()),
    );
    inner.insert("data".to_owned(), Value::String(out_b64));
    Ok(true)
}

fn run_visual_sidecar(
    state: &mut ActorState,
    socket: &Path,
    media: VisualMediaKind,
    b64: &str,
) -> Result<(VisualMediaKind, String), ProxyError> {
    let raw = decode_base64_bounded(b64, MAX_VISUAL_INPUT_BYTES)
        .ok_or_else(|| reject_media("invalid or oversized base64 visual attachment"))?;
    if !media.validate_magic(&raw) {
        return Err(reject_media(
            "visual attachment magic bytes do not match MIME type",
        ));
    }
    let decision = query_visual_v1(socket, media, &raw, state.cfg.visual_timeout_ms)
        .map_err(|_| reject_media("visual sidecar unavailable or timed out (BLOCK_BINARY)"))?;
    match decision {
        VisualDecision::Sanitized {
            media: out_media,
            bytes,
            aliases,
        } => {
            register_visual_aliases(state, aliases)?;
            Ok((out_media, encode_base64(&bytes)))
        }
        VisualDecision::FailClosed(reason) => Err(reject_media(reason)),
    }
}

fn register_visual_aliases(
    state: &mut ActorState,
    aliases: Vec<VisualAlias>,
) -> Result<(), ProxyError> {
    for alias in aliases {
        if state.visual_aliases.len() >= MAX_SESSION_ALIASES
            && !state.visual_aliases.contains_key(&alias.placeholder)
        {
            return Err(reject_media("visual alias session capacity exceeded"));
        }
        state
            .visual_aliases
            .insert(alias.placeholder, alias.original);
    }
    Ok(())
}

/// Verifies that no unapproved attachment, external media URL, or raw binary blob remains in `value`.
pub(super) fn detect_unapproved_attachment(
    value: &Value,
    approved: &HashSet<String>,
) -> Option<&'static str> {
    match value {
        Value::Object(map) => detect_unapproved_object(map, approved),
        Value::Array(items) => items
            .iter()
            .find_map(|v| detect_unapproved_attachment(v, approved)),
        Value::String(s) => {
            if approved.contains(s) {
                None
            } else {
                detect_encoded_binary_str(s)
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}

fn detect_unapproved_object(
    map: &serde_json::Map<String, Value>,
    approved: &HashSet<String>,
) -> Option<&'static str> {
    if is_approved_visual_block(map, approved) {
        for (k, v) in map {
            if matches!(
                k.as_str(),
                "type" | "image_url" | "file_data" | "source" | "inline_data" | "inlineData"
            ) {
                continue;
            }
            if let Some(reason) = detect_unapproved_attachment(v, approved) {
                return Some(reason);
            }
        }
        return None;
    }
    if let Some(ty) = map.get("type").and_then(Value::as_str)
        && is_attachment_type(ty)
    {
        return Some("multimodal attachment block forbidden under 152-FZ strict mode");
    }
    for (k, v) in map {
        if is_attachment_key(k) {
            return Some("embedded media/file reference forbidden under 152-FZ strict mode");
        }
        if k.eq_ignore_ascii_case("source")
            && let Some(src) = v.as_object()
            && (src.contains_key("data") || src.contains_key("media_type"))
        {
            return Some("embedded document/image source forbidden under 152-FZ strict mode");
        }
        if let Some(reason) = detect_unapproved_attachment(v, approved) {
            return Some(reason);
        }
    }
    None
}

/// Returns `true` when `map` is a recognized visual attachment container whose payload was
/// sanitized and approved by `broxy.visual.v1` in this request (with no smuggled inner keys).
pub(super) fn is_approved_visual_block(
    map: &serde_json::Map<String, Value>,
    approved: &HashSet<String>,
) -> bool {
    if approved.is_empty() {
        return false;
    }
    let ty = map.get("type").and_then(Value::as_str);
    if matches!(ty, Some("image_url" | "input_image")) {
        return match map.get("image_url") {
            Some(Value::String(s)) => approved.contains(s),
            Some(Value::Object(obj)) => {
                obj.keys().all(|k| matches!(k.as_str(), "url" | "detail"))
                    && obj
                        .get("url")
                        .and_then(Value::as_str)
                        .is_some_and(|s| approved.contains(s))
            }
            _ => false,
        };
    }
    if ty == Some("input_file") {
        return map
            .get("file_data")
            .and_then(Value::as_str)
            .is_some_and(|s| approved.contains(s));
    }
    if matches!(ty, Some("image" | "document")) {
        return map
            .get("source")
            .and_then(Value::as_object)
            .is_some_and(|src| {
                src.keys()
                    .all(|k| matches!(k.as_str(), "type" | "media_type" | "data"))
                    && src.get("type").and_then(Value::as_str) == Some("base64")
                    && src
                        .get("data")
                        .and_then(Value::as_str)
                        .is_some_and(|d| approved.contains(d))
            });
    }
    for key in ["inline_data", "inlineData"] {
        if let Some(inner) = map.get(key).and_then(Value::as_object)
            && inner
                .keys()
                .all(|k| matches!(k.as_str(), "mime_type" | "mimeType" | "data"))
            && inner
                .get("data")
                .and_then(Value::as_str)
                .is_some_and(|d| approved.contains(d))
        {
            return true;
        }
    }
    false
}
