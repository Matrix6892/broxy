//! Local `0600` owner-verified Unix-socket transport for the canonical `broxy.gate2.v1`
//! second-opinion verifier (`P1-01`, `P0-11`).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::domain::error::ProxyError;
use crate::domain::gate2_proto::{Gate2Decision, Gate2Request, verify_gate2_v1_response};
use super::envelope_walk::fresh_request_id;

const MAX_GATE2_REPLY_BYTES: u64 = 64 * 1024;

/// Verifies that `socket` is a regular `0600` Unix socket owned by the current user or root
/// (zero-`unsafe` ownership check via `/proc/self` metadata on Linux).
pub fn verify_gate2_socket_security(socket: &Path) -> Result<(), ProxyError> {
    let meta = fs::symlink_metadata(socket)
        .map_err(|e| ProxyError::Io(format!("gate2 socket metadata: {e}")))?;
    if !meta.file_type().is_socket() {
        return Err(ProxyError::InvalidHttp(
            "gate2 path is not a Unix domain socket".into(),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(ProxyError::InvalidHttp(
            "gate2 socket permissions must be 0600 (owner-only)".into(),
        ));
    }
    if let Ok(self_meta) = fs::metadata("/proc/self") {
        let my_uid = self_meta.uid();
        let sock_uid = meta.uid();
        if sock_uid != my_uid && sock_uid != 0 {
            return Err(ProxyError::InvalidHttp(
                "gate2 socket owner UID does not match current user or root".into(),
            ));
        }
    }
    Ok(())
}

/// Sends one `broxy.gate2.v1` request with a fresh OS-random `request_id` and returns the
/// verified fail-closed [`Gate2Decision`].
pub(super) fn query_gate2_v1(
    socket: &Path,
    text: &str,
    timeout_ms: u64,
) -> Result<Gate2Decision, ProxyError> {
    verify_gate2_socket_security(socket)?;
    let request_id = fresh_request_id()?;
    let req = Gate2Request::new(request_id.clone(), text.to_owned());
    let wire = serde_json::to_string(&req).map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;

    let mut stream = UnixStream::connect(socket)
        .map_err(|e| ProxyError::Io(format!("gate2 connect: {e}")))?;
    let timeout = Duration::from_millis(timeout_ms.max(100));
    let _rt = stream.set_read_timeout(Some(timeout));
    let _wt = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(wire.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| ProxyError::Io(e.to_string()))?;
    let _sh = stream.shutdown(std::net::Shutdown::Write);

    let mut reply = Vec::new();
    stream
        .take(MAX_GATE2_REPLY_BYTES)
        .read_to_end(&mut reply)
        .map_err(|e| ProxyError::Io(e.to_string()))?;
    let reply_str = String::from_utf8(reply)
        .map_err(|_| ProxyError::InvalidHttp("non-utf8 gate2 reply".into()))?;
    Ok(verify_gate2_v1_response(&request_id, text, reply_str.trim()))
}

/// Performs a live synthetic `broxy.gate2.v1` readiness challenge (used by `broxy doctor` so
/// readiness proves actual protocol compatibility, not merely socket existence) (`P1-01`).
pub fn probe_gate2_v1_socket(socket: &Path, timeout_ms: u64) -> Result<(), ProxyError> {
    match query_gate2_v1(socket, "OK 2026-01-01 60.01 22%", timeout_ms)? {
        Gate2Decision::Safe => Ok(()),
        Gate2Decision::RedactSpans(_) => Err(ProxyError::InvalidHttp(
            "gate2 readiness probe flagged benign synthetic fixture".into(),
        )),
        Gate2Decision::FailClosed(reason) => Err(ProxyError::InvalidHttp(format!(
            "gate2 readiness probe failed protocol check: {reason}"
        ))),
    }
}
