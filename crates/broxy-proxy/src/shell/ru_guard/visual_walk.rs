//! Opt-in `broxy.visual.v1` JSON attachment sanitizer for OpenAI, Anthropic, Gemini, and data-URI
//! PNG/JPEG/PDF blocks. Inspects EVERY sibling field in every object, approves only exact
//! sanitized field values, and fails closed with `UNSUPPORTED_MEDIA` (415) on any violation.

use std::collections::HashSet;
use std::path::Path;

use serde_json::Value;

use crate::domain::error::ProxyError;
use crate::domain::visual_proto::{
    MAX_VISUAL_INPUT_BYTES, VisualDecision, VisualMediaKind, VisualReplyContext,
    decode_base64_bounded, encode_base64, parse_data_uri_attachment,
};

use super::visual_io::query_visual_v1;
use super::visual_policy::detect_unapproved_attachment;

fn reject_media(reason: &str) -> ProxyError {
    ProxyError::InvalidHttp(format!("UNSUPPORTED_MEDIA:{reason}"))
}

/// Sanitizes every supported PNG/JPEG/PDF attachment inside `root` via `socket` (`broxy.visual.v1`),
/// validates that zero unapproved attachments or encoded binary strings remain anywhere in `root`,
/// and returns `(approved_sanitized_strings, request_scoped_visual_aliases)`.
pub(super) fn sanitize_json_visual_attachments(
    timeout_ms: u64,
    socket: &Path,
    root: &mut Value,
) -> Result<(HashSet<String>, VisualReplyContext), ProxyError> {
    let mut approved = HashSet::new();
    let mut aliases = VisualReplyContext::default();
    walk_and_sanitize(timeout_ms, socket, root, &mut approved, &mut aliases, 0)?;
    if let Some(reason) = detect_unapproved_attachment(root, &approved) {
        return Err(reject_media(reason));
    }
    Ok((approved, aliases))
}

fn walk_and_sanitize(
    timeout_ms: u64,
    socket: &Path,
    value: &mut Value,
    approved: &mut HashSet<String>,
    aliases: &mut VisualReplyContext,
    depth: usize,
) -> Result<(), ProxyError> {
    if depth > 48 {
        return Err(ProxyError::InvalidHttp(
            "JSON nesting exceeds safety limit".into(),
        ));
    }
    match value {
        Value::Object(map) => {
            let is_anthropic_block = map
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| matches!(t, "image" | "document"));
            for (k, v) in map.iter_mut() {
                if matches!(k.as_str(), "inline_data" | "inlineData") {
                    sanitize_gemini_inline_value(timeout_ms, socket, v, approved, aliases)?;
                } else if is_anthropic_block
                    && k == "source"
                    && v.as_object()
                        .and_then(|s| s.get("type"))
                        .and_then(Value::as_str)
                        == Some("base64")
                {
                    sanitize_anthropic_source_value(timeout_ms, socket, v, approved, aliases)?;
                } else {
                    walk_and_sanitize(timeout_ms, socket, v, approved, aliases, depth + 1)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                walk_and_sanitize(timeout_ms, socket, item, approved, aliases, depth + 1)?;
            }
            Ok(())
        }
        Value::String(s) => {
            if let Some((media, b64)) = parse_data_uri_attachment(s) {
                let (out_media, out_b64) =
                    run_visual_sidecar(timeout_ms, socket, media, b64, aliases)?;
                let sanitized = format!("data:{};base64,{out_b64}", out_media.as_mime());
                approved.insert(sanitized.clone());
                *s = sanitized;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn sanitize_anthropic_source_value(
    timeout_ms: u64,
    socket: &Path,
    source_val: &mut Value,
    approved: &mut HashSet<String>,
    aliases: &mut VisualReplyContext,
) -> Result<(), ProxyError> {
    let Some(src) = source_val.as_object_mut() else {
        return Err(reject_media("invalid Anthropic attachment source object"));
    };
    if !src
        .keys()
        .all(|k| matches!(k.as_str(), "type" | "media_type" | "data"))
    {
        return Err(reject_media(
            "unexpected field in Anthropic attachment source",
        ));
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
    let (out_media, out_b64) = run_visual_sidecar(timeout_ms, socket, media, b64, aliases)?;
    approved.insert(out_b64.clone());
    src.insert(
        "media_type".to_owned(),
        Value::String(out_media.as_mime().to_owned()),
    );
    src.insert("data".to_owned(), Value::String(out_b64));
    Ok(())
}

fn sanitize_gemini_inline_value(
    timeout_ms: u64,
    socket: &Path,
    inline_val: &mut Value,
    approved: &mut HashSet<String>,
    aliases: &mut VisualReplyContext,
) -> Result<(), ProxyError> {
    let Some(inner) = inline_val.as_object_mut() else {
        return Err(reject_media("invalid Gemini inline_data object"));
    };
    if !inner
        .keys()
        .all(|k| matches!(k.as_str(), "mime_type" | "mimeType" | "data"))
    {
        return Err(reject_media(
            "unexpected field in Gemini inline_data object",
        ));
    }
    if inner.contains_key("mime_type") && inner.contains_key("mimeType") {
        return Err(reject_media("ambiguous mime keys in Gemini inline_data"));
    }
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
    let (out_media, out_b64) = run_visual_sidecar(timeout_ms, socket, media, b64, aliases)?;
    approved.insert(out_b64.clone());
    inner.insert(
        mime_key.to_owned(),
        Value::String(out_media.as_mime().to_owned()),
    );
    inner.insert("data".to_owned(), Value::String(out_b64));
    Ok(())
}

fn run_visual_sidecar(
    timeout_ms: u64,
    socket: &Path,
    media: VisualMediaKind,
    b64: &str,
    aliases: &mut VisualReplyContext,
) -> Result<(VisualMediaKind, String), ProxyError> {
    let raw = decode_base64_bounded(b64, MAX_VISUAL_INPUT_BYTES)
        .ok_or_else(|| reject_media("invalid or oversized base64 visual attachment"))?;
    if !media.validate_magic(&raw) {
        return Err(reject_media(
            "visual attachment magic bytes do not match MIME type",
        ));
    }
    let decision = query_visual_v1(socket, media, &raw, timeout_ms)
        .map_err(|_| reject_media("visual sidecar unavailable or timed out (BLOCK_BINARY)"))?;
    match decision {
        VisualDecision::Sanitized {
            media: out_media,
            bytes,
            aliases: incoming,
        } => {
            aliases.extend_checked(incoming).map_err(reject_media)?;
            Ok((out_media, encode_base64(&bytes)))
        }
        VisualDecision::FailClosed(reason) => Err(reject_media(reason)),
    }
}
