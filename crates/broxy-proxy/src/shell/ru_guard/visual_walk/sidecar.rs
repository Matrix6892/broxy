use super::super::visual_io::query_visual_v1;
use super::{Evidence, reject_media};
use crate::domain::error::ProxyError;
use crate::domain::visual_proto::{
    MAX_VISUAL_INPUT_BYTES, VisualDecision, VisualMediaKind, decode_base64_bounded, encode_base64,
};
use std::path::Path;

pub(super) fn run_visual_sidecar(
    timeout_ms: u64,
    socket: &Path,
    media: VisualMediaKind,
    b64: &str,
    aliases: &mut Evidence,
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
