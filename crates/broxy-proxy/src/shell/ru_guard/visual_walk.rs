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

use super::envelope_walk::parse_unique_json_value;
use super::visual_io::query_visual_v1;
use super::visual_policy::{
    detect_unapproved_attachment, restore_stashed_strings, stash_approved_visual_strings,
};

pub(in crate::shell) struct PreparedVisualJson {
    pub(in crate::shell) body: Vec<u8>,
    pub(in crate::shell) approved: HashSet<String>,
    pub(in crate::shell) visual_ctx: VisualReplyContext,
}

/// Parses JSON rejecting duplicate keys, sanitizes visual attachments via `broxy.visual.v1`,
/// stashes ONLY approved sanitized visual leaf strings, runs generic `redact_generic` (full
/// credential/identity/scalar protection), and restores ONLY surviving visual placeholders.
pub(in crate::shell) fn redact_json_with_visual_sidecar(
    raw_body: Vec<u8>,
    timeout_ms: u64,
    visual_sock: &Path,
    redact_generic: impl FnOnce(Vec<u8>) -> Result<Vec<u8>, ProxyError>,
) -> Result<PreparedVisualJson, ProxyError> {
    let mut value = parse_unique_json_value(&raw_body)?;
    let (approved, visual_ctx) =
        sanitize_json_visual_attachments(timeout_ms, visual_sock, &mut value)?;
    if approved.is_empty() {
        let body = redact_generic(raw_body)?;
        return Ok(PreparedVisualJson {
            body,
            approved,
            visual_ctx,
        });
    }
    let stashed = stash_approved_visual_strings(&mut value, &approved);
    let stashed_bytes =
        serde_json::to_vec(&value).map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
    let redacted_stashed = redact_generic(stashed_bytes)?;
    let mut redacted_val = parse_unique_json_value(&redacted_stashed)?;
    restore_stashed_strings(&mut redacted_val, &stashed);
    let body =
        serde_json::to_vec(&redacted_val).map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
    Ok(PreparedVisualJson {
        body,
        approved,
        visual_ctx,
    })
}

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
                } else if k == "image_url" {
                    sanitize_image_url_value(timeout_ms, socket, v, approved, aliases)?;
                } else if k == "file_data" {
                    if let Value::String(s) = v {
                        sanitize_data_uri_string(timeout_ms, socket, s, approved, aliases)?;
                    }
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
        Value::String(_) | Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn sanitize_image_url_value(
    timeout_ms: u64,
    socket: &Path,
    val: &mut Value,
    approved: &mut HashSet<String>,
    aliases: &mut VisualReplyContext,
) -> Result<(), ProxyError> {
    match val {
        Value::String(s) => sanitize_data_uri_string(timeout_ms, socket, s, approved, aliases),
        Value::Object(obj) => {
            if let Some(Value::String(s)) = obj.get_mut("url") {
                sanitize_data_uri_string(timeout_ms, socket, s, approved, aliases)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) => Ok(()),
    }
}

fn sanitize_data_uri_string(
    timeout_ms: u64,
    socket: &Path,
    s: &mut String,
    approved: &mut HashSet<String>,
    aliases: &mut VisualReplyContext,
) -> Result<(), ProxyError> {
    if let Some((media, b64)) = parse_data_uri_attachment(s) {
        let (out_media, out_b64) = run_visual_sidecar(timeout_ms, socket, media, b64, aliases)?;
        let sanitized = format!("data:{};base64,{out_b64}", out_media.as_mime());
        approved.insert(sanitized.clone());
        *s = sanitized;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stash_only_touches_verified_attachment_positions_never_comment_or_password() {
        let uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==";
        let b64 = "iVBORw0KGgoAAAANSUhEUg==";
        let approved: HashSet<String> = [uri.to_owned(), b64.to_owned()].into_iter().collect();
        let mut val = json!({
            "comment": uri,
            "password": uri,
            "items": [uri],
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": uri, "detail": "high"}},
                {"type": "input_image", "image_url": uri},
                {"type": "input_file", "file_data": uri},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64}},
                {"type": "other", "source": {"type": "base64", "media_type": "image/png", "data": b64}}
            ]}],
            "contents": [{"parts": [
                {"inline_data": {"mime_type": "image/png", "data": b64}},
                {"inlineData": {"mimeType": "image/png", "data": b64}}
            ]}]
        });

        let stashed = stash_approved_visual_strings(&mut val, &approved);
        assert_eq!(stashed.len(), 6);
        assert_eq!(val.get("comment").and_then(Value::as_str), Some(uri));
        assert_eq!(val.get("password").and_then(Value::as_str), Some(uri));
        assert_eq!(val.pointer("/items/0").and_then(Value::as_str), Some(uri));
        assert_eq!(
            val.pointer("/messages/0/content/4/source/data").and_then(Value::as_str),
            Some(b64)
        );
        for ptr in [
            "/messages/0/content/0/image_url/url",
            "/messages/0/content/1/image_url",
            "/messages/0/content/2/file_data",
            "/messages/0/content/3/source/data",
            "/contents/0/parts/0/inline_data/data",
            "/contents/0/parts/1/inlineData/data",
        ] {
            assert!(
                val.pointer(ptr)
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.starts_with("broxyvisplaceholder")),
                "expected stashed placeholder at {ptr}"
            );
        }
    }
}
