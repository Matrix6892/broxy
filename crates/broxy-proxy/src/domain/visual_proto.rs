//! Pure Sans-I/O `broxy.visual.v1` local UDS sidecar protocol contract, media magic-byte
//! verification, and fail-closed response validation.

mod codec;
mod stream;
mod text;

use std::collections::BTreeSet;

use broxy_scanner::{PrivacyMode, ScannerEngine, check_text};
use serde::{Deserialize, Serialize};

pub use codec::{VisualReplyContext, decode_base64_bounded, encode_base64, restore_visual_aliases};
pub use stream::VisualSseRestorer;
pub use text::VisualTextStream;

/// Canonical version identifier for the local visual sanitizer Unix-socket protocol.
pub const VISUAL_PROTOCOL_VERSION: &str = "broxy.visual.v1";

/// Maximum accepted raw visual attachment size sent to the sidecar (8 MiB).
pub const MAX_VISUAL_INPUT_BYTES: usize = 8 * 1024 * 1024;

/// Maximum accepted sanitized visual attachment size returned by the sidecar (12 MiB).
pub const MAX_VISUAL_OUTPUT_BYTES: usize = 12 * 1024 * 1024;

/// Maximum wire reply frame size accepted from the local visual sidecar (~18 MiB JSON + base64).
pub const MAX_VISUAL_REPLY_WIRE_BYTES: u64 = 18 * 1024 * 1024;

/// Maximum number of reversible text aliases accepted per sanitized visual attachment.
pub const MAX_VISUAL_ALIASES: usize = 256;

/// Maximum UTF-8 byte length of one alias placeholder.
pub const MAX_VISUAL_ALIAS_LEN: usize = 128;

/// Maximum UTF-8 byte length of one original text value associated with an alias.
pub const MAX_VISUAL_ORIGINAL_LEN: usize = 4096;

/// Supported visual attachment container kinds for `broxy.visual.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisualMediaKind {
    Png,
    Jpeg,
    Pdf,
}

impl VisualMediaKind {
    #[must_use]
    pub const fn as_mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Pdf => "application/pdf",
        }
    }

    #[must_use]
    pub fn from_mime(mime: &str) -> Option<Self> {
        let base = mime.split(';').next()?.trim().to_ascii_lowercase();
        match base.as_str() {
            "image/png" => Some(Self::Png),
            "image/jpeg" | "image/jpg" => Some(Self::Jpeg),
            "application/pdf" => Some(Self::Pdf),
            _ => None,
        }
    }

    /// Strict container magic-byte verification (rejects mismatched or spoofed MIME types).
    #[must_use]
    pub fn validate_magic(self, bytes: &[u8]) -> bool {
        match self {
            Self::Png => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            Self::Jpeg => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
            Self::Pdf => bytes.starts_with(b"%PDF-"),
        }
    }

    /// Required sanitized output media type: rasters normalize to clean metadata-free PNG;
    /// PDFs rebuild to image-only CDR PDF.
    #[must_use]
    pub const fn expected_sanitized_media(self) -> Self {
        match self {
            Self::Png | Self::Jpeg => Self::Png,
            Self::Pdf => Self::Pdf,
        }
    }
}

/// Request payload sent over `0600` UDS to the local `broxy-visuald` sidecar.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisualRequest {
    pub protocol: String,
    pub request_id: String,
    pub media: VisualMediaKind,
    pub payload_b64: String,
}

impl std::fmt::Debug for VisualRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisualRequest")
            .field("media", &self.media)
            .field("payload_b64_len", &self.payload_b64.len())
            .finish_non_exhaustive()
    }
}

impl VisualRequest {
    #[must_use]
    pub fn new(request_id: String, media: VisualMediaKind, raw_bytes: &[u8]) -> Self {
        Self {
            protocol: VISUAL_PROTOCOL_VERSION.to_owned(),
            request_id,
            media,
            payload_b64: encode_base64(raw_bytes),
        }
    }
}

/// One reversible visual placeholder alias emitted by the local visual sanitizer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisualAlias {
    pub placeholder: String,
    pub original: String,
    #[serde(default)]
    pub kind: Option<String>,
}

impl std::fmt::Debug for VisualAlias {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisualAlias")
            .field("placeholder", &self.placeholder)
            .field("original_len", &self.original.len())
            .field("kind", &self.kind)
            .finish()
    }
}

/// Wire reply frame produced by `broxy-visuald` (`visual-lab serve-visual`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VisualResponse {
    pub protocol: String,
    pub request_id: String,
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_media: Option<VisualMediaKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_b64: Option<String>,
    #[serde(default)]
    pub aliases: Vec<VisualAlias>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl VisualResponse {
    #[must_use]
    pub fn sanitized(
        request_id: String,
        output_media: VisualMediaKind,
        clean_bytes: &[u8],
        aliases: Vec<VisualAlias>,
    ) -> Self {
        Self {
            protocol: VISUAL_PROTOCOL_VERSION.to_owned(),
            request_id,
            verdict: "sanitized".to_owned(),
            output_media: Some(output_media),
            payload_b64: Some(encode_base64(clean_bytes)),
            aliases,
            reason: None,
        }
    }

    #[must_use]
    pub fn fail_closed(request_id: String, reason: impl Into<String>) -> Self {
        Self {
            protocol: VISUAL_PROTOCOL_VERSION.to_owned(),
            request_id,
            verdict: "fail_closed".to_owned(),
            output_media: None,
            payload_b64: None,
            aliases: Vec::new(),
            reason: Some(reason.into()),
        }
    }
}

/// Fail-closed verified decision returned by [`verify_visual_v1_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisualDecision {
    Sanitized {
        media: VisualMediaKind,
        bytes: Vec<u8>,
        aliases: Vec<VisualAlias>,
    },
    FailClosed(&'static str),
}

/// Verifies a `broxy.visual.v1` JSON reply strictly fail-closed.
#[must_use]
pub fn verify_visual_v1_response(
    expected_request_id: &str,
    input_media: VisualMediaKind,
    response_json: &str,
) -> VisualDecision {
    let Ok(parsed) = serde_json::from_str::<VisualResponse>(response_json) else {
        return VisualDecision::FailClosed("malformed visual v1 json");
    };
    if parsed.protocol != VISUAL_PROTOCOL_VERSION {
        return VisualDecision::FailClosed("mismatched visual protocol version");
    }
    if parsed.request_id != expected_request_id {
        return VisualDecision::FailClosed("mismatched visual request_id");
    }
    match parsed.verdict.as_str() {
        "fail_closed" => VisualDecision::FailClosed("visual sidecar failed closed"),
        "sanitized" => verify_sanitized_payload(input_media, parsed),
        _ => VisualDecision::FailClosed("unknown visual verdict"),
    }
}

fn verify_sanitized_payload(
    input_media: VisualMediaKind,
    parsed: VisualResponse,
) -> VisualDecision {
    let expected_media = input_media.expected_sanitized_media();
    let Some(output_media) = parsed.output_media else {
        return VisualDecision::FailClosed("missing visual output_media");
    };
    if output_media != expected_media {
        return VisualDecision::FailClosed("unexpected visual output_media");
    }
    let Some(payload_b64) = parsed.payload_b64 else {
        return VisualDecision::FailClosed("missing visual payload_b64");
    };
    let Some(bytes) = decode_base64_bounded(&payload_b64, MAX_VISUAL_OUTPUT_BYTES) else {
        return VisualDecision::FailClosed("invalid or oversized visual payload_b64");
    };
    if bytes.is_empty() || !output_media.validate_magic(&bytes) {
        return VisualDecision::FailClosed("invalid sanitized visual container magic");
    }
    if parsed.aliases.len() > MAX_VISUAL_ALIASES {
        return VisualDecision::FailClosed("too many visual aliases");
    }
    let mut seen = BTreeSet::new();
    for alias in &parsed.aliases {
        if alias.placeholder.is_empty()
            || alias.placeholder.len() > MAX_VISUAL_ALIAS_LEN
            || alias.placeholder.chars().any(char::is_control)
            || alias.original.is_empty()
            || alias.original.len() > MAX_VISUAL_ORIGINAL_LEN
            || !seen.insert(alias.placeholder.as_str())
        {
            return VisualDecision::FailClosed("invalid or duplicate visual alias");
        }
    }
    if !parsed.aliases.is_empty() {
        let Ok(engine) = ScannerEngine::new() else {
            return VisualDecision::FailClosed("visual alias secret scanner unavailable");
        };
        for alias in &parsed.aliases {
            if is_forbidden_visual_alias(&engine, alias) {
                return VisualDecision::FailClosed("forbidden secret or blocked visual alias");
            }
        }
    }
    VisualDecision::Sanitized {
        media: output_media,
        bytes,
        aliases: parsed.aliases,
    }
}

/// Rejects visual aliases whose placeholder or original carries irreversible vault handles,
/// Gate-2 fail-closed / secret block markers, or high-confidence secrets (`PrivacyMode::Off`).
fn is_forbidden_visual_alias(engine: &ScannerEngine, alias: &VisualAlias) -> bool {
    const FORBIDDEN_MARKERS: [&str; 7] = [
        "{{ref:",
        "[SECRET_",
        "[BLOCKED_",
        "[DROPPED_",
        "BLOCKED_GATE2_FAIL_CLOSED",
        "DROPPED_FREE_TEXT_NO_GATE2",
        "-----BEGIN ",
    ];
    let has_marker = |s: &str| FORBIDDEN_MARKERS.iter().any(|m| s.contains(m));
    let ph_lower = alias.placeholder.to_ascii_lowercase();
    if has_marker(&alias.placeholder)
        || has_marker(&alias.original)
        || ph_lower.contains("sec_")
        || ph_lower.contains("pem_")
        || ph_lower.contains("jwt_")
        || !broxy_vault::extract_handles(&alias.placeholder).is_empty()
        || !broxy_vault::extract_handles(&alias.original).is_empty()
    {
        return true;
    }
    !check_text(engine, &alias.placeholder, None, PrivacyMode::Off)
        .findings
        .is_empty()
        || !check_text(engine, &alias.original, None, PrivacyMode::Off)
            .findings
            .is_empty()
}

/// Parses a supported `data:image/{png,jpeg};base64,...` or `data:application/pdf;base64,...` URI.
#[must_use]
pub fn parse_data_uri_attachment(s: &str) -> Option<(VisualMediaKind, &str)> {
    let trimmed = s.trim();
    let rest = trimmed
        .strip_prefix("data:")
        .or_else(|| trimmed.strip_prefix("DATA:"))?;
    let (header, b64) = rest.split_once(";base64,")?;
    let media = VisualMediaKind::from_mime(header)?;
    Some((media, b64))
}
