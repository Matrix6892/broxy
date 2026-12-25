//! Zero-trace in-memory vault: page-isolated mlock + zeroize, monotonic TTL, typed handles, taint tags.

pub mod domain;
pub mod shell;

pub use domain::capability::CleanResolveCap;
pub use domain::error::VaultError;
pub use domain::handle::{
    HANDLE_PREFIX, HANDLE_SUFFIX, HandleSpan, MAX_HANDLE_BYTES, RefHandle, RefKind, TaintLevel,
    compact_handles, extract_handles, is_tainted_text, iter_handles,
};
pub use domain::salt::SessionSalt;
pub use domain::scoped::{MAX_SINK_ID_BYTES, ScopedResolveCap, SinkId, SinkPolicy};
pub use domain::session::{InvalidSessionId, SessionId, SessionScope};
pub use shell::mlock::{LockStatus, MlockPolicy, MlockedBuffer};
pub use shell::vault::{
    MIN_VAULT_CHECK_SECRET_LEN, Millis, MonotonicClock, Vault, VaultConfig, VaultStats,
};
pub use zeroize::Zeroizing;
