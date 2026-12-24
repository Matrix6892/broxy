//! Proxy error types.

use std::fmt;

use broxy_scanner::ScannerError;
use broxy_vault::VaultError;

/// Errors returned by HTTP/SSE parsing, JSON walking, TLS upstream, or session IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyError {
    /// Invalid HTTP/1.1 request, status line, header, or chunk framing.
    InvalidHttp(String),
    /// Outbound body failed the RU residual check. Carries no input or match data.
    ResidualPii,
    /// Guard actor queue reached backpressure capacity (HTTP 503 Service Unavailable).
    ServiceUnavailable(String),
    /// Invalid upstream URL (`http://...` or `https://...`).
    InvalidUpstream(String),
    /// Payload exceeded configured safety limit.
    BodyTooLarge { limit: usize },
    /// Scanner or vault error during redaction/rehydration.
    Scanner(ScannerError),
    /// Vault error.
    Vault(VaultError),
    /// Session actor channel disconnected.
    ActorClosed,
    /// Network, TLS, or Unix socket I/O failure.
    Io(String),
    /// IPC protocol serialization/deserialization error.
    IpcProtocol(String),
}

impl ProxyError {
    /// Stable classification for local audit counters, independent of the HTTP wording.
    #[must_use]
    pub const fn is_residual_pii(&self) -> bool {
        matches!(self, Self::ResidualPii)
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHttp(msg) => write!(f, "invalid HTTP framing: {msg}"),
            Self::ResidualPii => f.write_str("RU outbound body blocked by residual check"),
            Self::ServiceUnavailable(msg) => write!(f, "service unavailable: {msg}"),
            Self::InvalidUpstream(url) => write!(f, "invalid upstream URL: {url}"),
            Self::BodyTooLarge { limit } => write!(f, "HTTP body exceeded limit ({limit} bytes)"),
            Self::Scanner(err) => write!(f, "proxy scanner error: {err}"),
            Self::Vault(err) => write!(f, "proxy vault error: {err}"),
            Self::ActorClosed => f.write_str("session vault actor is no longer running"),
            Self::Io(msg) => write!(f, "proxy I/O error: {msg}"),
            Self::IpcProtocol(msg) => write!(f, "IPC protocol error: {msg}"),
        }
    }
}

impl std::error::Error for ProxyError {}

impl From<ScannerError> for ProxyError {
    fn from(value: ScannerError) -> Self {
        Self::Scanner(value)
    }
}

impl From<VaultError> for ProxyError {
    fn from(value: VaultError) -> Self {
        Self::Vault(value)
    }
}
