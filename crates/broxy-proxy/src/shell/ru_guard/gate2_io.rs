//! Local exact-`0600` + `SO_PEERCRED`-verified Unix-socket transport for the canonical
//! `broxy.gate2.v1` second-opinion verifier (`P1-01`, `P0-11`, `D2`).

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use broxy_vault::Zeroizing;

use crate::domain::error::ProxyError;
use crate::domain::gate2_proto::{Gate2Decision, Gate2Request, verify_gate2_v1_response};

use super::envelope_walk::fresh_request_id;
use super::visual_io::{
    read_bounded_reply_deadline, remaining_until, shutdown_write_checked,
    verify_exact_0600_owner_socket, verify_owner_peer_credentials, write_all_deadline,
};

const MAX_GATE2_REPLY_BYTES: u64 = 64 * 1024;

/// Strictly verifies that `socket` is a non-symlink Unix domain socket with exact `0600`
/// permissions owned by the current effective UID.
pub fn verify_gate2_socket_security(socket: &Path) -> Result<(), ProxyError> {
    verify_exact_0600_owner_socket(socket, "gate2")
}

/// Sends one `broxy.gate2.v1` request with a fresh OS-random `request_id`, exact `0600` +
/// post-connect `SO_PEERCRED` verification, single monotonic deadline across write/shutdown/read,
/// and strict `take(MAX_GATE2_REPLY_BYTES + 1)` overflow rejection.
pub(super) fn query_gate2_v1(
    socket: &Path,
    text: &str,
    timeout_ms: u64,
) -> Result<Gate2Decision, ProxyError> {
    query_gate2_v1_with_limits(
        socket,
        text,
        Duration::from_millis(timeout_ms),
        MAX_GATE2_REPLY_BYTES,
    )
}

fn query_gate2_v1_with_limits(
    socket: &Path,
    text: &str,
    total_timeout: Duration,
    max_reply_bytes: u64,
) -> Result<Gate2Decision, ProxyError> {
    let deadline = Instant::now()
        .checked_add(total_timeout)
        .ok_or_else(|| ProxyError::InvalidHttp("gate2 timeout overflow".into()))?;
    let _ = remaining_until(deadline, "gate2")?;
    verify_gate2_socket_security(socket)?;

    let request_id = fresh_request_id()?;
    let req = Gate2Request::new(request_id.clone(), text.to_owned());
    let mut wire = Zeroizing::new(
        serde_json::to_vec(&req).map_err(|e| ProxyError::InvalidHttp(e.to_string()))?,
    );
    wire.push(b'\n');

    let _ = remaining_until(deadline, "gate2")?;
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| ProxyError::Io(format!("gate2 connect: {e}")))?;
    // Authenticate connected peer UID via kernel SO_PEERCRED before writing a single byte.
    verify_owner_peer_credentials(&stream, "gate2")?;

    write_all_deadline(&mut stream, &wire, deadline, "gate2")?;
    shutdown_write_checked(&stream, "gate2")?;

    let reply = read_bounded_reply_deadline(&mut stream, max_reply_bytes, deadline, "gate2")?;
    let reply_str = std::str::from_utf8(&reply)
        .map_err(|_| ProxyError::InvalidHttp("non-utf8 gate2 reply".into()))?;
    Ok(verify_gate2_v1_response(
        &request_id,
        text,
        reply_str.trim(),
    ))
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

#[cfg(test)]
mod tests;
