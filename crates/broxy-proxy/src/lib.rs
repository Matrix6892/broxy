//! Zero-copy HTTP/1.1 + SSE streaming proxy, structural JSON walker, single-owner RAM session
//! actor, and local Unix socket IPC.

pub mod domain;
pub mod shell;

pub use broxy_vault::{SessionId, SessionScope};
pub use domain::contour_http::{AuthorizedContourCall, ContourGuardConfig, ContourRejection};
pub use domain::error::ProxyError;
pub use domain::gate2_proto::{
    GATE2_PROTOCOL_VERSION, Gate2Decision, Gate2Request, ValidatedGate2Span,
    verify_gate2_v1_response,
};
pub use domain::http::{
    BodyMedia, ChunkStep, ChunkedDecoder, HttpRequest, HttpResponseHead, ParsedUpstream, Scheme,
};
pub use domain::ipc::{
    CaptureFinish, CaptureId, CheckToken, CommandIngestResult, ContourRpcFrame, ContourRpcOp,
    ContourRpcReply, ContourToken, DaemonCapabilities, IpcEnvelope, IpcErrorCode, IpcGrepHit,
    IpcRequest, IpcResponse, IpcTermination,
};
pub use domain::json_walk::{redact_json_body, rehydrate_json_body};
pub use domain::mixed_json::{OMITTED_MALFORMED_JSON_LINE, plan_mixed_isolation};
pub use domain::stream_redactor::{
    JsonRecovery, OversizedJsonPolicy, STREAM_DOCUMENT_LIMIT, StreamRedactor,
};
pub use domain::mitm::{UpstreamRoute, WatchHostsPolicy};
pub use domain::pem::{
    canonicalize_roots_pem, parse_single_certificate_pem, verify_roots_pem, verify_trust_bundle_pem,
};
pub use domain::ru_egress::{
    DEFAULT_RU_SOVEREIGN_HOSTS, EgressDenial, RuEgressPolicy, WireMicroTokens,
    wire_system_prompt_primer,
};
pub use domain::ru_guard::{
    BLOCKED_GATE2_MARKER, ContourToggle, DROPPED_FREE_TEXT_MARKER, FreeTextGuardMode, RuGuardConfig,
};
pub use domain::session_alias::{MAX_SESSION_ALIASES, SessionTokenAliaser};
pub use domain::sse::{SseMode, SseStreamProcessor};
pub use domain::tool_guard::ToolGuardPolicy;
pub use domain::visual_proto::{
    MAX_VISUAL_ALIASES, MAX_VISUAL_INPUT_BYTES, MAX_VISUAL_OUTPUT_BYTES,
    MAX_VISUAL_REPLY_WIRE_BYTES, VISUAL_PROTOCOL_VERSION, VisualAlias, VisualDecision,
    VisualMediaKind, VisualReplyContext, VisualRequest, VisualResponse, VisualSseRestorer,
    VisualTextStream, decode_base64_bounded, encode_base64, parse_data_uri_attachment,
    restore_visual_aliases, verify_visual_v1_response,
};
pub use shell::actor::{SessionClient, SessionDaemon};
pub use shell::ca::{CA_CERT_FILENAME, CaAuthority, CaSigner};
pub use shell::contour_gateway::is_local_perimeter_addr;
pub use shell::contour_gateway::{ContourBackend, ContourGateway, ContourGatewayConfig};
pub use shell::ipc_server::{IpcServer, send_ipc_request};
pub use shell::ipc_server::{SessionBinding, send_ipc_command_ingest};
pub use shell::ipc_server::{
    contour_key_path_for_socket, mint_contour_token, read_contour_key_file, send_contour_rpc,
    write_contour_key_file,
};
pub use shell::ipc_server::{
    send_check_token_request, send_ipc_capabilities, send_scoped_ipc_request,
};
pub use shell::ru_guard::{
    RuGuardActor, RuGuardClient, probe_gate2_v1_socket, verify_gate2_socket_security,
    verify_visual_peer_credentials, verify_visual_socket_security,
};
pub use shell::server::ProxyRuntimeOptions;
pub use shell::server::{ProxyConfig, ProxyServer};
