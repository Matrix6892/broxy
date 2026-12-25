//! A command negotiates its namespace before doing work. Every request uses that same namespace.
use std::{fmt, path::{Path, PathBuf}};

use broxy_proxy::{
    CaptureId, DaemonCapabilities, IpcRequest, IpcResponse, ProxyError, SessionBinding,
    SessionScope, send_ipc_capabilities, send_ipc_request, send_scoped_ipc_request,
};
use broxy_vault::SessionId;

use super::session::{Access, Workspace};
use crate::domain::efficiency::FailureReason;

#[derive(Debug)]
pub struct EndpointError {
    pub reason: FailureReason,
    pub message: String,
}

impl EndpointError {
    pub(super) fn new(reason: FailureReason, message: impl Into<String>) -> Self {
        Self { reason, message: message.into() }
    }
}

impl fmt::Display for EndpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.message) }
}

impl From<EndpointError> for String {
    fn from(error: EndpointError) -> Self { error.message }
}

enum Route {
    Offline,
    Manual(SessionScope),
    Workspace(Option<std::fs::File>),
}

/// Owned IPC route target used by command-scoped capture keepalive and abort cleanup.
#[derive(Clone)]
pub struct KeepaliveTarget {
    socket: PathBuf,
    session_id: Option<SessionId>,
}

impl KeepaliveTarget {
    #[must_use]
    pub(super) fn new(socket: PathBuf, session_id: Option<SessionId>) -> Self {
        Self { socket, session_id }
    }

    pub(super) fn ping(&self, capture_id: &CaptureId) -> bool {
        let req = IpcRequest::CaptureChunk {
            capture_id: Some(capture_id.clone()),
            chunk: String::new(),
        };
        matches!(self.send(&req), Ok(IpcResponse::Ok))
    }

    pub(super) fn abort(&self, capture_id: CaptureId) {
        let _ignored = self.send(&IpcRequest::CaptureAbort { capture_id });
    }

    fn send(&self, req: &IpcRequest) -> Result<IpcResponse, ProxyError> {
        match &self.session_id {
            Some(id) => send_scoped_ipc_request(&self.socket, id, req),
            None => send_ipc_request(&self.socket, req),
        }
    }
}

pub struct Endpoint {
    socket: PathBuf,
    route: Route,
    caps: Option<DaemonCapabilities>,
}

pub fn socket_path(config: &str, explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if !config.is_empty() {
        return PathBuf::from(config);
    }
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        let path = Path::new(&dir).join("broxy.sock");
        if path.is_absolute() && path.as_os_str().as_encoded_bytes().len() < 100 {
            return path;
        }
    }
    let uid = super::effective_uid();
    PathBuf::from(format!("/tmp/broxy-{uid}.sock"))
}

impl Endpoint {
    pub fn open(explicit: Option<PathBuf>) -> Result<Self, EndpointError> {
        Self::select("", explicit, Access::Read)
    }

    pub fn scan(explicit: Option<PathBuf>, rehydrate: bool) -> Result<Self, EndpointError> {
        let access = if rehydrate { Access::Read } else { Access::Scan };
        Self::select("", explicit, access)
    }

    pub fn for_run(
        config: &str,
        explicit: Option<PathBuf>,
        path: Option<PathBuf>,
    ) -> Result<Self, EndpointError> {
        Self::select(config, explicit, Access::Run(path))
    }

    fn select(config: &str, explicit: Option<PathBuf>, access: Access) -> Result<Self, EndpointError> {
        let binding = SessionBinding::from_env()
            .map_err(|e| EndpointError::new(FailureReason::IpcError, e.to_string()))?;
        let fetch_caps = matches!(access, Access::Run(_));
        if explicit.is_none()
            && config.is_empty()
            && binding == SessionBinding::Legacy
        {
            if let Some(ws) = Workspace::automatic()
                .map_err(|e| EndpointError::new(FailureReason::IpcError, e.to_string()))?
            {
                let lease = ws.lease(access).map_err(|e| {
                    let msg = e.to_string();
                    let reason = if msg.contains("incompatible workspace session") {
                        FailureReason::UnsupportedDaemon
                    } else {
                        FailureReason::IpcError
                    };
                    EndpointError::new(reason, format!("workspace session: {msg}"))
                })?;
                let socket = ws.socket();
                let caps = if fetch_caps && lease.is_some() {
                    send_ipc_capabilities(&socket).ok()
                } else {
                    None
                };
                return Ok(Self { socket, route: Route::Workspace(lease), caps });
            }
            // Agent output must not silently enter a machine-wide legacy namespace.
            if crate::shell::io::agent_mode() {
                return Ok(Self { socket: PathBuf::new(), route: Route::Offline, caps: None });
            }
        }
        let socket = socket_path(config, explicit);
        let scope = match access {
            Access::Run(_) => binding.negotiate_run(&socket),
            Access::Read | Access::Scan => binding.negotiate(&socket),
        }
        .map_err(classify_negotiation_error)?;
        let caps = if !fetch_caps {
            None
        } else {
            match &scope {
                SessionScope::Scoped(_) => send_ipc_capabilities(&socket).ok(),
                SessionScope::DefaultLegacy => {
                    if socket.try_exists().unwrap_or(false) {
                        send_ipc_capabilities(&socket).ok()
                    } else {
                        None
                    }
                }
            }
        };
        Ok(Self { socket, route: Route::Manual(scope), caps })
    }

    pub fn require_reports(&self) -> Result<(), EndpointError> {
        // Automatic sessions already checked the capability when acquiring the lease.
        if matches!(self.route, Route::Manual(_)) {
            let caps = match &self.caps {
                Some(caps) => caps.clone(),
                None => send_ipc_capabilities(&self.socket).map_err(classify_negotiation_error)?,
            };
            if !caps.supports_reports() {
                return Err(EndpointError::new(
                    FailureReason::UnsupportedDaemon,
                    "diagnostics require a matching Broxy daemon",
                ));
            }
        }
        Ok(())
    }

    pub fn required(&self) -> bool {
        !matches!(self.route, Route::Manual(SessionScope::DefaultLegacy))
    }

    pub fn online(&self) -> Result<bool, EndpointError> {
        match &self.route {
            Route::Offline => Ok(false),
            Route::Workspace(lease) => Ok(lease.is_some()),
            Route::Manual(SessionScope::Scoped(_)) => Ok(true),
            Route::Manual(SessionScope::DefaultLegacy) => self
                .socket
                .try_exists()
                .map_err(|e| EndpointError::new(FailureReason::IpcError, e.to_string())),
        }
    }

    pub fn socket_path(&self) -> Option<&Path> {
        (!self.socket.as_os_str().is_empty()).then_some(self.socket.as_path())
    }

    pub fn supports_vault_check(&self) -> bool {
        if let Some(caps) = &self.caps {
            return caps.capabilities.iter().any(|c| c == "vault_check.v1");
        }
        let Ok(true) = self.online() else {
            return false;
        };
        send_ipc_capabilities(&self.socket)
            .is_ok_and(|caps| caps.capabilities.iter().any(|c| c == "vault_check.v1"))
    }

    pub fn supports_capture_window(&self) -> bool {
        self.caps
            .as_ref()
            .is_some_and(DaemonCapabilities::supports_capture_window)
    }

    pub fn supports_log_grep_notice(&self) -> Result<bool, EndpointError> {
        if let Some(caps) = &self.caps {
            return Ok(caps.supports_log_grep_notice());
        }
        match &self.route {
            Route::Offline => Err(EndpointError::new(
                FailureReason::IpcError, "offline agent needs a Git worktree or explicit session",
            )),
            Route::Workspace(None) => Err(EndpointError::new(
                FailureReason::IpcError, "no active workspace session; run or scan again to create fresh references",
            )),
            Route::Workspace(Some(_))
            | Route::Manual(SessionScope::DefaultLegacy | SessionScope::Scoped(_)) => {
                match send_ipc_capabilities(&self.socket) {
                    Ok(caps) => Ok(caps.supports_log_grep_notice()),
                    Err(ProxyError::IpcProtocol(_)) => Ok(false),
                    Err(err) => Err(classify_transport_error(err)),
                }
            }
        }
    }

    pub fn keepalive_target(&self) -> Option<KeepaliveTarget> {
        match &self.route {
            Route::Offline | Route::Workspace(None) => None,
            Route::Workspace(Some(_)) | Route::Manual(SessionScope::DefaultLegacy) => {
                Some(KeepaliveTarget::new(self.socket.clone(), None))
            }
            Route::Manual(SessionScope::Scoped(id)) => {
                Some(KeepaliveTarget::new(self.socket.clone(), Some(id.clone())))
            }
        }
    }

    pub fn request(&self, req: &IpcRequest) -> Result<IpcResponse, EndpointError> {
        let response = match &self.route {
            Route::Offline => {
                return Err(EndpointError::new(
                    FailureReason::IpcError,
                    "offline agent needs a Git worktree or explicit session",
                ));
            }
            Route::Workspace(None) => {
                return Err(EndpointError::new(
                    FailureReason::IpcError,
                    "no active workspace session; run or scan again to create fresh references",
                ));
            }
            Route::Workspace(Some(_)) | Route::Manual(SessionScope::DefaultLegacy) => {
                send_ipc_request(&self.socket, req)
            }
            Route::Manual(SessionScope::Scoped(id)) => {
                send_scoped_ipc_request(&self.socket, id, req)
            }
        };
        let reply = response.map_err(classify_transport_error)?;
        if let IpcResponse::Error { message, code } = reply {
            Err(EndpointError::new(
                FailureReason::from_ipc_code(code),
                message,
            ))
        } else {
            Ok(reply)
        }
    }

    pub fn text(&self, req: &IpcRequest) -> Result<String, EndpointError> {
        if let IpcResponse::Text { text } = self.request(req)? {
            Ok(text)
        } else {
            Err(EndpointError::new(
                FailureReason::IpcError,
                "expected text from daemon",
            ))
        }
    }

    pub fn resolve(&self, handle: &broxy_vault::RefHandle) -> Result<String, EndpointError> {
        if handle.is_tainted() || handle.kind() == broxy_vault::RefKind::Log {
            return Err(EndpointError::new(
                FailureReason::PolicyBlocked,
                "only clean precision handles may be resolved",
            ));
        }
        self.text(&IpcRequest::ResolveCleanHandle { handle: handle.as_str().into() })
    }
}

fn classify_negotiation_error(error: ProxyError) -> EndpointError {
    let reason = match &error {
        ProxyError::IpcProtocol(msg) if msg.contains("advertise") && msg.contains("support") => {
            FailureReason::UnsupportedDaemon
        }
        ProxyError::IpcProtocol(_)
        | ProxyError::Io(_)
        | ProxyError::ActorClosed
        | ProxyError::InvalidHttp(_)
        | ProxyError::InvalidUpstream(_)
        | ProxyError::BodyTooLarge { .. }
        | ProxyError::Scanner(_)
        | ProxyError::Vault(_)
        | ProxyError::ResidualPii
        | ProxyError::ServiceUnavailable(_) => FailureReason::IpcError,
    };
    EndpointError::new(reason, error.to_string())
}

fn classify_transport_error(error: ProxyError) -> EndpointError {
    let reason = match &error {
        ProxyError::IpcProtocol(msg) if msg.contains("advertise") && msg.contains("support") => {
            FailureReason::UnsupportedDaemon
        }
        ProxyError::BodyTooLarge { .. } => FailureReason::SizeLimit,
        ProxyError::InvalidHttp(_) => FailureReason::MalformedJson,
        ProxyError::ResidualPii | ProxyError::Scanner(_) | ProxyError::Vault(_) => {
            FailureReason::RedactionError
        }
        ProxyError::Io(_)
        | ProxyError::ActorClosed
        | ProxyError::IpcProtocol(_)
        | ProxyError::InvalidUpstream(_)
        | ProxyError::ServiceUnavailable(_) => FailureReason::IpcError,
    };
    EndpointError::new(reason, error.to_string())
}
