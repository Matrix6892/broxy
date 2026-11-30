//! A command negotiates its namespace before doing work. Every request uses that same namespace.
use std::path::{Path, PathBuf};

use broxy_proxy::{
    IpcRequest, IpcResponse, SessionBinding, SessionScope, send_ipc_request,
    send_scoped_ipc_request,
};

pub struct Endpoint {
    pub socket: PathBuf,
    pub scope: SessionScope,
}

pub fn socket_path(config: &str, explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    if !config.is_empty() {
        return Ok(PathBuf::from(config));
    }
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        let path = Path::new(&dir).join("broxy.sock");
        if path.is_absolute() && path.as_os_str().as_encoded_bytes().len() < 100 {
            return Ok(path);
        }
    }
    let uid = super::effective_uid().map_err(|e| e.to_string())?;
    Ok(PathBuf::from(format!("/tmp/broxy-{uid}.sock")))
}

impl Endpoint {
    pub fn open(config: &str, explicit: Option<PathBuf>) -> Result<Self, String> {
        let socket = socket_path(config, explicit)?;
        let binding = SessionBinding::from_env().map_err(|e| e.to_string())?;
        let scope = binding.negotiate(&socket).map_err(|e| e.to_string())?;
        Ok(Self { socket, scope })
    }

    pub fn require_command_ingest(&self) -> Result<(), String> {
        if matches!(self.scope, SessionScope::Scoped(_)) {
            let caps =
                broxy_proxy::send_ipc_capabilities(&self.socket).map_err(|e| e.to_string())?;
            if !caps.command_ingest_supported {
                return Err("daemon lacks scoped command ingest".into());
            }
        }
        Ok(())
    }

    pub fn online(&self) -> Result<bool, String> {
        if matches!(self.scope, SessionScope::Scoped(_)) {
            return Ok(true);
        }
        self.socket.try_exists().map_err(|e| e.to_string())
    }

    pub fn request(&self, req: &IpcRequest) -> Result<IpcResponse, String> {
        let response = match &self.scope {
            SessionScope::DefaultLegacy => send_ipc_request(&self.socket, req),
            SessionScope::Scoped(id) => send_scoped_ipc_request(&self.socket, id, req),
        };
        let reply = response.map_err(|e| e.to_string())?;
        if let IpcResponse::Error { message } = reply {
            Err(message)
        } else {
            Ok(reply)
        }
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
        self.text(&IpcRequest::ResolveCleanHandle {
            handle: handle.as_str().into(),
        })
    }
}
