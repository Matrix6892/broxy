//! Local `0600` owner-verified Unix-socket transport for the opt-in `broxy.visual.v1`
//! visual PII sanitizer sidecar (`visual-lab serve-visual`).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::domain::error::ProxyError;
use crate::domain::visual_proto::{
    MAX_VISUAL_INPUT_BYTES, VisualDecision, VisualMediaKind, VisualRequest,
    verify_visual_v1_response,
};

use super::envelope_walk::fresh_request_id;

/// Maximum wire reply size accepted from the local visual sidecar (~18 MiB JSON + base64).
const MAX_VISUAL_REPLY_BYTES: u64 = 18 * 1024 * 1024;

/// Strictly verifies that `socket` is a non-symlink `0600` Unix domain socket owned by the
/// current user UID (zero-`unsafe` ownership check via `/proc/self` metadata on Linux).
pub fn verify_visual_socket_security(socket: &Path) -> Result<(), ProxyError> {
    let meta = fs::symlink_metadata(socket)
        .map_err(|e| ProxyError::Io(format!("visual socket metadata: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(ProxyError::InvalidHttp(
            "visual path is not a regular Unix domain socket".into(),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(ProxyError::InvalidHttp(
            "visual socket permissions must be 0600 (owner-only)".into(),
        ));
    }
    let self_meta = fs::metadata("/proc/self")
        .map_err(|e| ProxyError::Io(format!("process UID lookup failed: {e}")))?;
    if meta.uid() != self_meta.uid() {
        return Err(ProxyError::InvalidHttp(
            "visual socket owner UID does not match current user".into(),
        ));
    }
    Ok(())
}

/// Sends one `broxy.visual.v1` request with strict size/magic checks and returns the verified
/// fail-closed [`VisualDecision`]. Any transport, timeout, or protocol error fails closed.
pub(super) fn query_visual_v1(
    socket: &Path,
    media: VisualMediaKind,
    raw_bytes: &[u8],
    timeout_ms: u64,
) -> Result<VisualDecision, ProxyError> {
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_VISUAL_INPUT_BYTES {
        return Ok(VisualDecision::FailClosed(
            "visual input exceeds size limit",
        ));
    }
    if !media.validate_magic(raw_bytes) {
        return Ok(VisualDecision::FailClosed("visual input magic mismatch"));
    }
    verify_visual_socket_security(socket)?;

    let request_id = fresh_request_id()?;
    let req = VisualRequest::new(request_id.clone(), media, raw_bytes);
    let wire = serde_json::to_string(&req).map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;

    let mut stream = UnixStream::connect(socket)
        .map_err(|e| ProxyError::Io(format!("visual socket connect: {e}")))?;
    let timeout = Duration::from_millis(timeout_ms.max(500));
    let _rt = stream.set_read_timeout(Some(timeout));
    let _wt = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(wire.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| ProxyError::Io(format!("visual socket write: {e}")))?;
    let _sh = stream.shutdown(std::net::Shutdown::Write);

    let mut reply = Vec::new();
    stream
        .take(MAX_VISUAL_REPLY_BYTES)
        .read_to_end(&mut reply)
        .map_err(|e| ProxyError::Io(format!("visual socket read: {e}")))?;
    let reply_str = String::from_utf8(reply)
        .map_err(|_| ProxyError::InvalidHttp("non-utf8 visual sidecar reply".into()))?;
    Ok(verify_visual_v1_response(
        &request_id,
        media,
        reply_str.trim(),
    ))
}
