//! Fixed IPC failure categories and validated daemon capture session identifiers.

use std::fmt;

use broxy_logzoom::ReportMode;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use super::IpcTermination;
use crate::domain::error::ProxyError;

pub const CAPTURE_ID_PREFIX: &str = "cap:";
pub const CAPTURE_ID_HEX_LEN: usize = 32;

/// Closed, non-leaking category of a daemon-side refusal or fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    MalformedJson,
    SizeLimit,
    LogCapacity,
    RedactionError,
    IpcError,
    UnsupportedDaemon,
    NotFound,
    InvalidRequest,
    #[serde(other)]
    Unknown,
}

impl IpcErrorCode {
    /// Classifies a daemon-side [`ProxyError`] into a fixed non-leaking category.
    #[must_use]
    pub const fn from_proxy_error(error: &ProxyError) -> Self {
        match error {
            ProxyError::InvalidHttp(_) => Self::MalformedJson,
            ProxyError::BodyTooLarge { .. } => Self::SizeLimit,
            ProxyError::ResidualPii | ProxyError::Scanner(_) | ProxyError::Vault(_) => {
                Self::RedactionError
            }
            ProxyError::ActorClosed
            | ProxyError::Io(_)
            | ProxyError::IpcProtocol(_)
            | ProxyError::InvalidUpstream(_)
            | ProxyError::ServiceUnavailable(_) => Self::IpcError,
        }
    }
}

/// Validated, zeroizing handle for an active daemon-side overflow capture window.
#[derive(Clone, PartialEq, Eq)]
pub struct CaptureId(Zeroizing<String>);

impl std::hash::Hash for CaptureId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.as_bytes().hash(state);
    }
}

impl CaptureId {
    /// Parses and validates a `cap:<32 lowercase hex>` capture session identifier.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let valid = raw.strip_prefix(CAPTURE_ID_PREFIX).is_some_and(|hex| {
            hex.len() == CAPTURE_ID_HEX_LEN
                && hex
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        if valid {
            Ok(Self(Zeroizing::new(raw.to_owned())))
        } else {
            Err("invalid capture id format")
        }
    }

    /// Formats 16 CSPRNG bytes into a validated [`CaptureId`].
    #[must_use]
    pub fn from_entropy(raw: [u8; 16]) -> Self {
        let mut out = String::with_capacity(CAPTURE_ID_PREFIX.len() + CAPTURE_ID_HEX_LEN);
        out.push_str(CAPTURE_ID_PREFIX);
        for byte in raw {
            out.push(hex_nibble(byte >> 4));
            out.push(hex_nibble(byte & 0x0f));
        }
        Self(Zeroizing::new(out))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        10..=15 => char::from(b'a' + (n - 10)),
        _ => '0',
    }
}

impl fmt::Debug for CaptureId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaptureId([REDACTED])")
    }
}

impl Serialize for CaptureId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for CaptureId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Zeroizing::new(String::deserialize(deserializer)?);
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Finalization payload for a daemon-owned overflow capture window.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureFinish {
    pub capture_id: CaptureId,
    pub termination: IpcTermination,
    pub spin: Option<(String, i32)>,
    pub mode: ReportMode,
    pub store_log: bool,
}

impl fmt::Debug for CaptureFinish {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaptureFinish([REDACTED])")
    }
}
