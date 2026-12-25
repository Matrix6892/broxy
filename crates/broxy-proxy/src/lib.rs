//! Zero-copy HTTP/1.1 + SSE streaming proxy, structural JSON walker, single-owner RAM session
//! actor, and local Unix socket IPC.

pub mod domain;
pub mod shell;

pub use domain::error::ProxyError;
pub use domain::http::{BodyMedia, ChunkStep, ChunkedDecoder, HttpRequest, HttpResponseHead, ParsedUpstream, Scheme};
pub use domain::ipc::{
    CaptureFinish, CaptureId, CheckToken, IpcErrorCode, IpcGrepHit, IpcRequest, IpcResponse,
};
pub use domain::json_walk::{redact_json_body, rehydrate_json_body};
pub use domain::mixed_json::{OMITTED_MALFORMED_JSON_LINE, plan_mixed_isolation};
pub use domain::stream_redactor::{
    JsonRecovery, OversizedJsonPolicy, STREAM_DOCUMENT_LIMIT, StreamRedactor,
};
pub use domain::sse::{SseMode, SseStreamProcessor};
pub use shell::actor::{SessionClient, SessionDaemon};
pub use shell::ipc_server::{IpcServer, send_ipc_request};
pub use shell::server::{ProxyConfig, ProxyServer};
pub use domain::mitm::{UpstreamRoute, WatchHostsPolicy};
pub use domain::tool_guard::ToolGuardPolicy;
pub use domain::pem::{
    canonicalize_roots_pem, parse_single_certificate_pem, verify_roots_pem, verify_trust_bundle_pem,
};
pub use shell::ca::{CA_CERT_FILENAME, CaAuthority, CaSigner};
pub use shell::server::ProxyRuntimeOptions;
pub use broxy_vault::{SessionId, SessionScope};
pub use domain::ipc::{DaemonCapabilities, IpcEnvelope};
pub use domain::ipc::{CommandIngestResult, IpcTermination};
pub use shell::ipc_server::{SessionBinding, send_ipc_command_ingest};
pub use shell::ipc_server::{
    send_check_token_request, send_ipc_capabilities, send_scoped_ipc_request,
};
