//! Live `broxy.gate2.v1` readiness probe and fail-closed compliance verdict types.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use broxy_proxy::{ProxyError, probe_gate2_v1_socket, verify_gate2_socket_security};

use super::egress::EgressRouteStatus;
use crate::shell::Outcome;

const GATE2_PROBE_TIMEOUT_MS: u64 = 1_500;

/// Specific cause when a configured Gate-2 Unix socket cannot be probed cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreachableReason {
    SocketMissing,
    ConnectFailed,
    ProbeTimeout,
    IoError,
}

impl UnreachableReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SocketMissing => "socket_missing",
            Self::ConnectFailed => "connect_failed",
            Self::ProbeTimeout => "probe_timeout",
            Self::IoError => "io_error",
        }
    }

    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::SocketMissing => {
                "socket missing; fail-closed protection stays active; start local Gate 2 sidecar."
            }
            Self::ConnectFailed => "socket exists, but no daemon accepted connection.",
            Self::ProbeTimeout => {
                "daemon accepted connection, but broxy.gate2.v1 readiness probe timed out."
            }
            Self::IoError => {
                "socket metadata, peer-credential, or post-connect I/O error during broxy.gate2.v1 probe."
            }
        }
    }
}

/// Observed readiness state of the local Gate-2 Unix-socket sidecar (`broxy.gate2.v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate2Readiness {
    Disabled,
    Unreachable(UnreachableReason),
    UnsafePermissions,
    ProtocolMismatch,
    Ready,
}

impl Gate2Readiness {
    #[must_use]
    pub const fn status_code(self) -> &'static str {
        match self {
            Self::Disabled => "DISABLED",
            Self::Unreachable(_) => "UNREACHABLE",
            Self::UnsafePermissions => "UNSAFE_PERMISSIONS",
            Self::ProtocolMismatch => "PROTOCOL_MISMATCH",
            Self::Ready => "READY",
        }
    }

    /// Returns true when Gate 2 is ready or intentionally unconfigured (disabled).
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ready | Self::Disabled)
    }
}

/// Combined independent verdicts for `gate2_socket` and `egress_route`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuDoctorVerdict {
    pub gate2: Gate2Readiness,
    pub egress: EgressRouteStatus,
}

impl RuDoctorVerdict {
    /// Converts independent `gate2_socket` and `egress_route` verdicts into a fail-closed outcome.
    pub fn into_outcome(self) -> Outcome {
        match (self.gate2.is_ok(), self.egress.is_allowed()) {
            (true, true) => Ok(()),
            (false, true) => Err(format!(
                "doctor compliance check failed: gate2_socket={} (egress_route={})",
                self.gate2.status_code(),
                self.egress.as_str()
            )
            .into()),
            (true, false) => Err(format!(
                "doctor compliance check failed: egress_route={} (gate2_socket={})",
                self.egress.as_str(),
                self.gate2.status_code()
            )
            .into()),
            (false, false) => Err(format!(
                "doctor compliance check failed: gate2_socket={}, egress_route={}",
                self.gate2.status_code(),
                self.egress.as_str()
            )
            .into()),
        }
    }
}

/// Inspects a configured Gate-2 Unix socket path with a live synthetic `broxy.gate2.v1`
/// challenge without silently falling open (`P1-01`).
#[must_use]
pub fn probe_gate2_socket(socket_path: &str) -> Gate2Readiness {
    let trimmed = socket_path.trim();
    if trimmed.is_empty() {
        return Gate2Readiness::Disabled;
    }
    let path = Path::new(trimmed);
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Gate2Readiness::Unreachable(UnreachableReason::SocketMissing);
        }
        Err(_) => return Gate2Readiness::Unreachable(UnreachableReason::IoError),
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_socket()
        || (meta.mode() & 0o7777) != 0o600
        || verify_gate2_socket_security(path).is_err()
    {
        return Gate2Readiness::UnsafePermissions;
    }
    match probe_gate2_v1_socket(path, GATE2_PROBE_TIMEOUT_MS) {
        Ok(()) => Gate2Readiness::Ready,
        Err(ProxyError::InvalidHttp(msg)) => classify_invalid_http(&msg),
        Err(ProxyError::Io(msg)) => Gate2Readiness::Unreachable(classify_io_error(&msg)),
        Err(
            ProxyError::IpcProtocol(_)
            | ProxyError::ServiceUnavailable(_)
            | ProxyError::ResidualPii
            | ProxyError::InvalidUpstream(_)
            | ProxyError::BodyTooLarge { .. }
            | ProxyError::Scanner(_)
            | ProxyError::Vault(_)
            | ProxyError::ActorClosed,
        ) => Gate2Readiness::Unreachable(UnreachableReason::IoError),
    }
}

fn classify_invalid_http(msg: &str) -> Gate2Readiness {
    if msg.contains("permissions")
        || msg.contains("owner UID")
        || msg.contains("peer UID")
        || msg.contains("SO_PEERCRED")
        || msg.contains("not a regular Unix domain socket")
    {
        Gate2Readiness::UnsafePermissions
    } else {
        Gate2Readiness::ProtocolMismatch
    }
}

pub(super) fn classify_io_error(msg: &str) -> UnreachableReason {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("deadline expired")
        || lower.contains("timed out")
        || lower.contains("would block")
        || lower.contains("resource temporarily unavailable")
    {
        return UnreachableReason::ProbeTimeout;
    }
    if lower.contains("gate2 connect:") {
        if lower.contains("no such file or directory") {
            return UnreachableReason::SocketMissing;
        }
        return UnreachableReason::ConnectFailed;
    }
    UnreachableReason::IoError
}
