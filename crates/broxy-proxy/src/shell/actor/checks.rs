//! Rate-limited anti-oracle vault leak checks for the session actor.

use broxy_vault::Zeroizing;

use super::{ActorState, IpcResponse, ipc_error_coded};
use crate::domain::ipc::IpcErrorCode;

#[derive(Default)]
pub(super) struct LeakCheckBudget {
    window_start_ms: u64,
    count: u32,
    bytes: usize,
}

impl LeakCheckBudget {
    const WINDOW_MS: u64 = 60_000;
    const MAX_PER_WINDOW: u32 = 60;
    const MAX_BYTES_PER_WINDOW: usize = 16 * 1024 * 1024;

    fn admit(&mut self, now_ms: u64, incoming_bytes: usize) -> bool {
        if self.count == 0 || now_ms.saturating_sub(self.window_start_ms) >= Self::WINDOW_MS {
            if incoming_bytes > Self::MAX_BYTES_PER_WINDOW {
                return false;
            }
            self.window_start_ms = now_ms;
            self.count = 1;
            self.bytes = incoming_bytes;
            return true;
        }
        let next_bytes = self.bytes.saturating_add(incoming_bytes);
        if self.count >= Self::MAX_PER_WINDOW || next_bytes > Self::MAX_BYTES_PER_WINDOW {
            return false;
        }
        self.count += 1;
        self.bytes = next_bytes;
        true
    }
}

impl ActorState {
    pub(super) fn check_vault_leaks(&mut self, text: String, now: u64) -> IpcResponse {
        const MAX_VAULT_CHECK_BYTES: usize = 2 * 1024 * 1024;
        let raw = Zeroizing::new(text);
        if raw.len() > MAX_VAULT_CHECK_BYTES {
            return ipc_error_coded(
                IpcErrorCode::SizeLimit,
                "vault leak check input exceeds maximum allowed size",
            );
        }
        if !self.leak_check.admit(now, raw.len()) {
            return ipc_error_coded(
                IpcErrorCode::IpcError,
                "vault leak check rate limit exceeded",
            );
        }
        if let Err(err) = self.vault.ensure_active() {
            return ipc_error_coded(IpcErrorCode::RedactionError, err);
        }
        let lines = self.vault.detect_tainted_leak_lines(&raw, now);
        IpcResponse::VaultLeaks { lines }
    }
}
