//! Local exact-`0600` + `SO_PEERCRED`-verified Unix-socket transport for the opt-in
//! `broxy.visual.v1` visual PII sanitizer sidecar (`visual-lab serve-visual`).

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use broxy_vault::Zeroizing;

use crate::domain::error::ProxyError;
use crate::domain::visual_proto::{
    MAX_VISUAL_INPUT_BYTES, MAX_VISUAL_REPLY_WIRE_BYTES, VisualDecision, VisualMediaKind,
    VisualRequest, verify_visual_v1_response,
};

use super::envelope_walk::fresh_request_id;

/// Strictly verifies that `socket` is a non-symlink Unix domain socket with exact `0600`
/// permissions owned by the current effective UID.
pub fn verify_visual_socket_security(socket: &Path) -> Result<(), ProxyError> {
    verify_exact_0600_owner_socket(socket, "visual")
}

/// Shared exact-`0600` + non-symlink + effective-UID owner check for local sidecar Unix sockets.
pub(super) fn verify_exact_0600_owner_socket(socket: &Path, label: &str) -> Result<(), ProxyError> {
    let meta = fs::symlink_metadata(socket)
        .map_err(|e| ProxyError::Io(format!("{label} socket metadata: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(ProxyError::InvalidHttp(format!(
            "{label} path is not a regular Unix domain socket"
        )));
    }
    if (meta.mode() & 0o7777) != 0o600 {
        return Err(ProxyError::InvalidHttp(format!(
            "{label} socket permissions must be exact 0600 (owner rw only)"
        )));
    }
    let expected_uid = broxy_ops::shell::effective_uid();
    if meta.uid() != expected_uid {
        return Err(ProxyError::InvalidHttp(format!(
            "{label} socket owner UID does not match current effective user"
        )));
    }
    Ok(())
}

/// Queries kernel peer credentials (`SO_PEERCRED`) on an already-connected `UnixStream` and
/// fails closed unless the remote peer's UID equals the current effective UID.
pub fn verify_visual_peer_credentials(stream: &UnixStream) -> Result<(), ProxyError> {
    verify_owner_peer_credentials(stream, "visual")
}

/// Shared post-connect `SO_PEERCRED` peer UID verification (single `unsafe` site across sidecars).
pub(super) fn verify_owner_peer_credentials(
    stream: &UnixStream,
    label: &str,
) -> Result<(), ProxyError> {
    verify_peer_uid_labeled(stream, broxy_ops::shell::effective_uid(), label)
}

#[cfg(test)]
fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> Result<(), ProxyError> {
    verify_peer_uid_labeled(stream, expected_uid, "visual")
}

#[expect(
    unsafe_code,
    reason = "libc::getsockopt(SO_PEERCRED) authenticates the connected UDS peer UID via the kernel before any raw bytes are written"
)]
fn verify_peer_uid_labeled(
    stream: &UnixStream,
    expected_uid: u32,
    label: &str,
) -> Result<(), ProxyError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let expected_len = u32::try_from(std::mem::size_of::<libc::ucred>())
        .map_err(|_| ProxyError::Io("ucred size overflow".into()))?;
    let mut len = expected_len;
    // SAFETY: `stream` is a live connected UnixStream FD; `cred` is an initialized `libc::ucred`
    // and `len` is initialized to `size_of::<libc::ucred>()`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(ProxyError::Io(format!(
            "{label} socket SO_PEERCRED failed: {err}"
        )));
    }
    if len != expected_len {
        return Err(ProxyError::InvalidHttp(format!(
            "{label} socket SO_PEERCRED returned truncated credentials"
        )));
    }
    if cred.uid != expected_uid {
        return Err(ProxyError::InvalidHttp(format!(
            "{label} socket peer UID does not match current effective user"
        )));
    }
    Ok(())
}

/// Sends one `broxy.visual.v1` request with strict size/magic checks, exact `0600` +
/// `SO_PEERCRED` verification before writing any byte, single monotonic exchange deadline, and
/// strict `take(MAX_VISUAL_REPLY_WIRE_BYTES + 1)` overflow rejection.
pub(super) fn query_visual_v1(
    socket: &Path,
    media: VisualMediaKind,
    raw_bytes: &[u8],
    timeout_ms: u64,
) -> Result<VisualDecision, ProxyError> {
    query_visual_v1_with_limits(
        socket,
        media,
        raw_bytes,
        Duration::from_millis(timeout_ms),
        MAX_VISUAL_REPLY_WIRE_BYTES,
    )
}

fn query_visual_v1_with_limits(
    socket: &Path,
    media: VisualMediaKind,
    raw_bytes: &[u8],
    total_timeout: Duration,
    max_reply_bytes: u64,
) -> Result<VisualDecision, ProxyError> {
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_VISUAL_INPUT_BYTES {
        return Ok(VisualDecision::FailClosed(
            "visual input exceeds size limit",
        ));
    }
    if !media.validate_magic(raw_bytes) {
        return Ok(VisualDecision::FailClosed("visual input magic mismatch"));
    }
    let deadline = Instant::now()
        .checked_add(total_timeout)
        .ok_or_else(|| ProxyError::InvalidHttp("visual timeout overflow".into()))?;
    let _ = remaining_until(deadline, "visual")?;
    verify_visual_socket_security(socket)?;

    let request_id = fresh_request_id()?;
    let req = VisualRequest::new(request_id.clone(), media, raw_bytes);
    let mut wire = Zeroizing::new(
        serde_json::to_vec(&req).map_err(|e| ProxyError::InvalidHttp(e.to_string()))?,
    );
    wire.push(b'\n');

    let _ = remaining_until(deadline, "visual")?;
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| ProxyError::Io(format!("visual socket connect: {e}")))?;
    // Authenticate connected peer UID via kernel SO_PEERCRED before sending a single raw byte.
    verify_visual_peer_credentials(&stream)?;

    write_all_deadline(&mut stream, &wire, deadline, "visual")?;
    shutdown_write_checked(&stream, "visual")?;

    let reply = read_bounded_reply_deadline(&mut stream, max_reply_bytes, deadline, "visual")?;
    let reply_str = std::str::from_utf8(&reply)
        .map_err(|_| ProxyError::InvalidHttp("non-utf8 visual sidecar reply".into()))?;
    Ok(verify_visual_v1_response(
        &request_id,
        media,
        reply_str.trim(),
    ))
}

pub(super) fn remaining_until(deadline: Instant, label: &str) -> Result<Duration, ProxyError> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(ProxyError::Io(format!(
            "{label} sidecar total exchange deadline expired"
        )));
    }
    Ok(rem)
}

pub(super) fn shutdown_write_checked(stream: &UnixStream, label: &str) -> Result<(), ProxyError> {
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|e| ProxyError::Io(format!("{label} socket shutdown: {e}")))
}

pub(super) fn write_all_deadline(
    stream: &mut UnixStream,
    buf: &[u8],
    deadline: Instant,
    label: &str,
) -> Result<(), ProxyError> {
    let mut written = 0usize;
    while written < buf.len() {
        let rem = remaining_until(deadline, label)?;
        stream
            .set_write_timeout(Some(rem))
            .map_err(|e| ProxyError::Io(format!("{label} socket write timeout: {e}")))?;
        let slice = buf.get(written..).unwrap_or(&[]);
        match stream.write(slice) {
            Ok(0) => {
                return Err(ProxyError::Io(format!(
                    "{label} socket closed during request write"
                )));
            }
            Ok(n) => written = written.saturating_add(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProxyError::Io(format!("{label} socket write: {e}"))),
        }
    }
    let rem = remaining_until(deadline, label)?;
    stream
        .set_write_timeout(Some(rem))
        .map_err(|e| ProxyError::Io(format!("{label} socket flush timeout: {e}")))?;
    stream
        .flush()
        .map_err(|e| ProxyError::Io(format!("{label} socket flush: {e}")))
}

/// Reads at most `max_reply_bytes + 1` bytes under a single monotonic total deadline and fails
/// closed immediately if the peer sends more than `max_reply_bytes` bytes (never truncating).
pub(super) fn read_bounded_reply_deadline(
    stream: &mut UnixStream,
    max_reply_bytes: u64,
    deadline: Instant,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, ProxyError> {
    let cap_plus_one = max_reply_bytes.saturating_add(1);
    let mut reply = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 8192];
    loop {
        let rem = remaining_until(deadline, label)?;
        stream
            .set_read_timeout(Some(rem))
            .map_err(|e| ProxyError::Io(format!("{label} socket read timeout: {e}")))?;
        let read_so_far = u64::try_from(reply.len()).unwrap_or(u64::MAX);
        if read_so_far > max_reply_bytes {
            return Err(ProxyError::InvalidHttp(format!(
                "{label} sidecar reply exceeded wire byte limit"
            )));
        }
        let budget = cap_plus_one.saturating_sub(read_so_far);
        match Read::by_ref(stream).take(budget).read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(slice) = chunk.get(..n) {
                    reply.extend_from_slice(slice);
                }
                if u64::try_from(reply.len()).unwrap_or(u64::MAX) > max_reply_bytes {
                    return Err(ProxyError::InvalidHttp(format!(
                        "{label} sidecar reply exceeded wire byte limit"
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProxyError::Io(format!("{label} socket read: {e}"))),
        }
    }
    Ok(reply)
}

#[cfg(test)]
mod tests;
