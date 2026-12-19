//! A command negotiates its namespace before doing work. Every request uses that same namespace.
use std::path::{Path, PathBuf};

use broxy_proxy::{
    IpcRequest, IpcResponse, SessionBinding, SessionScope, send_ipc_request,
    send_scoped_ipc_request,
};

use super::session::{Access, Workspace};

enum Route {
    Offline,
    Manual(SessionScope),
    Workspace(Option<std::fs::File>),
}

pub struct Endpoint {
    socket: PathBuf,
    route: Route,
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
    pub fn open(explicit: Option<PathBuf>) -> Result<Self, String> {
        Self::select("", explicit, Access::Read)
    }

    pub fn scan(explicit: Option<PathBuf>, rehydrate: bool) -> Result<Self, String> {
        let access = if rehydrate { Access::Read } else { Access::Scan };
        Self::select("", explicit, access)
    }

    pub fn for_run(
        config: &str,
        explicit: Option<PathBuf>,
        path: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::select(config, explicit, Access::Run(path))
    }

    fn select(config: &str, explicit: Option<PathBuf>, access: Access) -> Result<Self, String> {
        let binding = SessionBinding::from_env().map_err(|e| e.to_string())?;
        if explicit.is_none()
            && config.is_empty()
            && binding == SessionBinding::Legacy
        {
            if let Some(ws) = Workspace::automatic().map_err(|e| e.to_string())? {
                let lease = ws.lease(access).map_err(|e| format!("workspace session: {e}"))?;
                return Ok(Self { socket: ws.socket(), route: Route::Workspace(lease) });
            }
            // Agent output must not silently enter a machine-wide legacy namespace.
            if crate::shell::io::agent_mode() {
                return Ok(Self { socket: PathBuf::new(), route: Route::Offline });
            }
        }
        let socket = socket_path(config, explicit);
        let scope = match access {
            Access::Run(_) => binding.negotiate_run(&socket),
            Access::Read | Access::Scan => binding.negotiate(&socket),
        }
        .map_err(|e| e.to_string())?;
        Ok(Self { socket, route: Route::Manual(scope) })
    }

    pub fn require_reports(&self) -> Result<(), String> {
        // Automatic sessions already checked the capability when acquiring the lease.
        if matches!(self.route, Route::Manual(_))
            && !broxy_proxy::send_ipc_capabilities(&self.socket).map_err(|e| e.to_string())?.supports_reports()
        {
            return Err("diagnostics require a matching Broxy daemon".into());
        }
        Ok(())
    }

    pub fn required(&self) -> bool {
        !matches!(self.route, Route::Manual(SessionScope::DefaultLegacy))
    }

    pub fn online(&self) -> Result<bool, String> {
        match &self.route {
            Route::Offline => Ok(false),
            Route::Workspace(lease) => Ok(lease.is_some()),
            Route::Manual(SessionScope::Scoped(_)) => Ok(true),
            Route::Manual(SessionScope::DefaultLegacy) => self.socket.try_exists().map_err(|e| e.to_string()),
        }
    }

    pub fn socket_path(&self) -> Option<&Path> {
        (!self.socket.as_os_str().is_empty()).then_some(self.socket.as_path())
    }

    pub fn supports_vault_check(&self) -> bool {
        self.socket_path()
            .and_then(|sock| broxy_proxy::send_ipc_capabilities(sock).ok())
            .is_some_and(|caps| caps.capabilities.iter().any(|c| c == "vault_check.v1"))
    }

    pub fn request(&self, req: &IpcRequest) -> Result<IpcResponse, String> {
        let response = match &self.route {
            Route::Offline => return Err("offline agent needs a Git worktree or explicit session".into()),
            Route::Workspace(None) => return Err(
                "no active workspace session; run or scan again to create fresh references".into(),
            ),
            Route::Workspace(Some(_)) | Route::Manual(SessionScope::DefaultLegacy) =>
                send_ipc_request(&self.socket, req),
            Route::Manual(SessionScope::Scoped(id)) => send_scoped_ipc_request(&self.socket, id, req),
        };
        let reply = response.map_err(|e| e.to_string())?;
        if let IpcResponse::Error { message } = reply { Err(message) } else { Ok(reply) }
    }

    pub fn text(&self, req: &IpcRequest) -> Result<String, String> {
        if let IpcResponse::Text { text } = self.request(req)? {
            Ok(text)
        } else {
            Err("expected text from daemon".into())
        }
    }

    pub fn resolve(&self, handle: &broxy_vault::RefHandle) -> Result<String, String> {
        if handle.is_tainted() || handle.kind() == broxy_vault::RefKind::Log {
            return Err("only clean precision handles may be resolved".into());
        }
        self.text(&IpcRequest::ResolveCleanHandle { handle: handle.as_str().into() })
    }
}
