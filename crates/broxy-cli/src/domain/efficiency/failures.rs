//! Fixed, non-leaking failure reason categories for `efficiency1` joint accounting.

use broxy_proxy::IpcErrorCode;
use serde::{Deserialize, Serialize};

/// Closed set of safe failure causes without commands, paths, field names, or raw data.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    MalformedJson,
    InvalidUtf8,
    SizeLimit,
    LogCapacity,
    RedactionError,
    IpcError,
    UnsupportedDaemon,
    DeliveryReaderClosed,
    DeliveryWriteFault,
    PolicyBlocked,
    SpawnFailed,
    CaptureError,
    Unknown,
}

impl FailureReason {
    /// Maps an optional structured daemon IPC error code without guessing from message text.
    #[must_use]
    pub const fn from_ipc_code(code: Option<IpcErrorCode>) -> Self {
        match code {
            Some(IpcErrorCode::MalformedJson) => Self::MalformedJson,
            Some(IpcErrorCode::SizeLimit) => Self::SizeLimit,
            Some(IpcErrorCode::LogCapacity) => Self::LogCapacity,
            Some(IpcErrorCode::RedactionError) => Self::RedactionError,
            Some(IpcErrorCode::IpcError) => Self::IpcError,
            Some(IpcErrorCode::UnsupportedDaemon) => Self::UnsupportedDaemon,
            Some(IpcErrorCode::NotFound | IpcErrorCode::InvalidRequest | IpcErrorCode::Unknown)
            | None => Self::Unknown,
        }
    }

    #[must_use]
    pub const fn is_protection_refusal(self) -> bool {
        matches!(
            self,
            Self::MalformedJson
                | Self::InvalidUtf8
                | Self::SizeLimit
                | Self::LogCapacity
                | Self::RedactionError
        )
    }

    #[must_use]
    pub const fn is_delivery_loss(self) -> bool {
        matches!(self, Self::DeliveryReaderClosed | Self::DeliveryWriteFault)
    }

    #[must_use]
    pub const fn is_ipc_failure(self) -> bool {
        matches!(self, Self::IpcError | Self::UnsupportedDaemon)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MalformedJson => "malformed_json",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::SizeLimit => "size_limit",
            Self::LogCapacity => "log_capacity",
            Self::RedactionError => "redaction_error",
            Self::IpcError => "ipc_error",
            Self::UnsupportedDaemon => "unsupported_daemon",
            Self::DeliveryReaderClosed => "delivery_reader_closed",
            Self::DeliveryWriteFault => "delivery_write_fault",
            Self::PolicyBlocked => "policy_blocked",
            Self::SpawnFailed => "spawn_failed",
            Self::CaptureError => "capture_error",
            Self::Unknown => "unknown",
        }
    }
}
