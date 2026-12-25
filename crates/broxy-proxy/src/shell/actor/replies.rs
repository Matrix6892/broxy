//! Normalize owner errors before constructing responses for IPC clients.
use super::{
    AntiSpinConfig, IpcErrorCode, IpcResponse, LogZoomError, ProxyError, ScanPolicy, SessionDaemon,
    VaultConfig, VaultError,
};

impl SessionDaemon {
    /// Spawns a single-owner session actor with default vault, scanner, and anti-spin settings.
    pub fn spawn_default() -> Result<Self, ProxyError> {
        Self::spawn(
            VaultConfig::default(),
            ScanPolicy::default(),
            AntiSpinConfig::default(),
        )
    }
}

pub(super) fn closed_vault(_: ProxyError) -> VaultError {
    VaultError::NotFound("session actor closed".into())
}
pub(super) fn ipc_error(err: impl std::fmt::Display) -> IpcResponse {
    ipc_error_coded(IpcErrorCode::Unknown, err)
}
pub(super) fn ipc_error_coded(code: IpcErrorCode, err: impl std::fmt::Display) -> IpcResponse {
    IpcResponse::error(code, err.to_string())
}
pub(super) fn text_reply_coded(
    result: Result<String, impl std::fmt::Display>,
    code: IpcErrorCode,
) -> IpcResponse {
    match result {
        Ok(text) => IpcResponse::Text { text },
        Err(err) => ipc_error_coded(code, err),
    }
}
pub(super) fn text_reply(result: Result<String, impl std::fmt::Display>) -> IpcResponse {
    text_reply_coded(result, IpcErrorCode::Unknown)
}
pub(super) fn normalize_missing(error: VaultError) -> VaultError {
    if matches!(error, VaultError::NotFound(_)) {
        VaultError::NotFound("unknown handle".into())
    } else {
        error
    }
}
pub(super) fn log_error(error: LogZoomError) -> LogZoomError {
    if matches!(error, LogZoomError::NotFound(_)) {
        LogZoomError::NotFound("unknown handle".into())
    } else {
        error
    }
}
