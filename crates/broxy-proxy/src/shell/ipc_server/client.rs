use super::*;

/// Client-selected namespace. Only private runtime inputs supply the scoped bearer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionBinding {
    Legacy,
    Scoped { session_id: SessionId },
}

impl SessionBinding {
    /// Reads BROXY_SESSION_ID or BROXY_SESSION_FILE. An explicit invalid source fails closed.
    pub fn from_env() -> Result<Self, ProxyError> {
        match (
            std::env::var_os("BROXY_SESSION_ID"),
            std::env::var_os("BROXY_SESSION_FILE"),
        ) {
            (None, None) => Ok(Self::Legacy),
            (Some(token), None) => {
                let token = token
                    .into_string()
                    .map_err(|_| ProxyError::IpcProtocol("session ID must be ASCII".into()))?;
                Self::from_token(&Zeroizing::new(token))
            }
            (None, Some(path)) => Self::from_file(Path::new(&path)),
            (Some(_), Some(_)) => Err(ProxyError::IpcProtocol(
                "select only one session token source".into(),
            )),
        }
    }

    fn from_token(token: &str) -> Result<Self, ProxyError> {
        let session_id =
            SessionId::parse(token).map_err(|err| ProxyError::IpcProtocol(err.to_string()))?;
        Ok(Self::Scoped { session_id })
    }

    /// Opens an owner-private regular file without following its final symlink.
    /// Accepts one validated token and an optional LF or CRLF from a line-oriented writer.
    pub fn from_file(path: &Path) -> Result<Self, ProxyError> {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(ipc_io)?;
        let meta = file.metadata().map_err(ipc_io)?;
        if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.uid() != broxy_ops::shell::effective_uid() {
            return Err(ProxyError::IpcProtocol(
                "session file must be a private regular file owned by the current user".into(),
            ));
        }
        // One byte beyond the longest valid token plus CRLF also detects a growing file.
        let mut token = Zeroizing::new(String::new());
        file.take(131).read_to_string(&mut token).map_err(ipc_io)?;
        let token = token
            .strip_suffix("\r\n")
            .or_else(|| token.strip_suffix('\n'))
            .unwrap_or(&token);
        Self::from_token(token)
    }

    pub fn negotiate_run(self, socket: &Path) -> Result<SessionScope, ProxyError> {
        self.bind(socket, Operation::Present)
    }

    /// Checks daemon support before returning an explicitly requested scoped namespace.
    pub fn negotiate(self, socket: &Path) -> Result<SessionScope, ProxyError> {
        self.bind(socket, Operation::ScopedRequest)
    }

    fn bind(self, socket: &Path, operation: Operation) -> Result<SessionScope, ProxyError> {
        match self {
            Self::Legacy => Ok(SessionScope::DefaultLegacy),
            Self::Scoped { session_id } => {
                require_support(socket, true, operation)?;
                Ok(SessionScope::Scoped(session_id))
            }
        }
    }
}

pub(super) fn ipc_io(err: io::Error) -> ProxyError {
    ProxyError::Io(err.to_string())
}

enum Operation {
    ScopedRequest,
    LogView,
    LogGrepDisclosed,
    CommandIngest,
    Present,
}

fn require_support(socket: &Path, scoped: bool, operation: Operation) -> Result<(), ProxyError> {
    let unsupported = || ProxyError::IpcProtocol(match operation {
        Operation::LogView => "daemon does not advertise log_view.v1 support; use plain log grep or log slice in this session".into(),
        Operation::LogGrepDisclosed => "daemon does not advertise log_grep_notice.v1 support".into(),
        Operation::ScopedRequest | Operation::CommandIngest | Operation::Present =>
            "daemon does not advertise support for the requested session operation".into(),
    });
    let capabilities = send_ipc_capabilities(socket).map_err(|error| {
        if matches!(error, ProxyError::IpcProtocol(_)) {
            unsupported()
        } else {
            error
        }
    })?;
    if capabilities.protocol_version < 2
        || (scoped && !capabilities.session_isolation)
        || (matches!(operation, Operation::LogView) && !capabilities.supports_log_view())
        || (matches!(operation, Operation::LogGrepDisclosed)
            && !capabilities.supports_log_grep_notice())
        || (matches!(operation, Operation::Present)
            && (!capabilities.command_ingest_supported || !capabilities.capabilities.iter().any(|c| c == "present.v1")))
        || (matches!(operation, Operation::CommandIngest) && !capabilities.command_ingest_supported)
    {
        return Err(unsupported());
    }
    Ok(())
}

/// Versioned command ingest. The capture is already in chronological order.
pub fn send_ipc_command_ingest(
    socket: &Path,
    scope: &SessionScope,
    raw_output: String,
    termination: IpcTermination,
    truncated: bool,
) -> Result<CommandIngestResult, ProxyError> {
    let capture = CommandCapture {
        raw_output,
        termination,
        truncated,
    };
    require_support(
        socket,
        matches!(scope, SessionScope::Scoped(_)),
        Operation::CommandIngest,
    )?;
    let session_id = match scope {
        SessionScope::DefaultLegacy => None,
        SessionScope::Scoped(id) => Some(id.as_str().to_owned()),
    };
    match exchange(
        socket,
        &CommandFrame::Ingest {
            session_id,
            capture,
        },
    )? {
        CommandReply::CommandIngested(result) => Ok(result),
        CommandReply::Error { message } => Err(ProxyError::IpcProtocol(message)),
    }
}

/// Sends a single JSON-line [`IpcRequest`] over `socket_path` and reads its [`IpcResponse`].
pub fn send_ipc_request(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse, ProxyError> {
    if matches!(req, IpcRequest::LogView { .. }) {
        require_support(socket_path, false, Operation::LogView)?;
    } else if matches!(req, IpcRequest::LogGrepDisclosed { .. }) {
        require_support(socket_path, false, Operation::LogGrepDisclosed)?;
    }
    exchange(socket_path, req)
}

pub fn send_scoped_ipc_request(
    socket_path: &Path,
    session_id: &SessionId,
    req: &IpcRequest,
) -> Result<IpcResponse, ProxyError> {
    let operation = if matches!(req, IpcRequest::LogView { .. }) {
        Operation::LogView
    } else if matches!(req, IpcRequest::LogGrepDisclosed { .. }) {
        Operation::LogGrepDisclosed
    } else {
        Operation::ScopedRequest
    };
    require_support(socket_path, true, operation)?;
    exchange(
        socket_path,
        &IpcEnvelope {
            session_id: Some(session_id.as_str().to_owned()),
            request: req.clone(),
        },
    )
}

pub fn send_ipc_capabilities(socket_path: &Path) -> Result<DaemonCapabilities, ProxyError> {
    exchange(socket_path, &DaemonQuery::Capabilities)
}

/// Sends a narrow `check-only` leak check authenticated by a validated `bxc:` token.
pub fn send_check_token_request(
    socket_path: &Path,
    token: &crate::domain::ipc::CheckToken,
    text: String,
) -> Result<IpcResponse, ProxyError> {
    let frame = crate::domain::ipc::CheckTokenFrame {
        check_token: token.clone(),
        text,
    };
    exchange(socket_path, &frame)
}

fn exchange<T: DeserializeOwned>(
    socket_path: &Path,
    req: &impl Serialize,
) -> Result<T, ProxyError> {
    let stream = UnixStream::connect(socket_path)
        .map_err(|err| ProxyError::Io(format!("connect IPC {}: {err}", socket_path.display())))?;
    exchange_on(stream, req)
}

/// Only an absent or refused listener can be replaced. Protocol and timeout errors propagate.
pub fn probe(socket: &Path) -> Result<Option<DaemonCapabilities>, ProxyError> {
    match UnixStream::connect(socket) {
        Ok(stream) => exchange_on(stream, &DaemonQuery::Capabilities).map(Some),
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => Ok(None),
        Err(e) => Err(ipc_io(e)),
    }
}

fn exchange_on<T: DeserializeOwned>(mut stream: UnixStream, req: &impl Serialize) -> Result<T, ProxyError> {
    let _rt = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
    let _wt = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));

    let mut line = Zeroizing::new(
        serde_json::to_string(req).map_err(|err| ProxyError::IpcProtocol(err.to_string()))?,
    );
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .map_err(|err| ProxyError::Io(err.to_string()))?;
    stream
        .flush()
        .map_err(|err| ProxyError::Io(err.to_string()))?;

    let mut reader = BufReader::new(stream.take(MAX_IPC_LINE_BYTES));
    let mut resp_line = Zeroizing::new(String::new());
    let _n = reader
        .read_line(&mut resp_line)
        .map_err(|err| ProxyError::Io(err.to_string()))?;
    serde_json::from_str(resp_line.trim()).map_err(|err| {
        ProxyError::IpcProtocol(format!(
            "invalid IPC response at line {}, column {}",
            err.line(),
            err.column()
        ))
    })
}

/// Mints a fresh 128-bit OS-entropy [`crate::domain::ipc::ContourToken`].
pub fn mint_contour_token() -> Result<crate::domain::ipc::ContourToken, ProxyError> {
    let mut raw = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw)
        .map_err(|_| ProxyError::Io("OS entropy unavailable for contour token".into()))?;
    Ok(crate::domain::ipc::ContourToken::from_entropy(raw))
}

/// Returns the conventional `0600` owner-only contour key path paired with a daemon socket.
#[must_use]
pub fn contour_key_path_for_socket(socket_path: &Path) -> PathBuf {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".contour.key");
    PathBuf::from(os)
}

/// Persists the daemon's owner-only `ContourToken` to a `0600` file (never exposed to agents).
pub fn write_contour_key_file(
    socket_path: &Path,
    token: &crate::domain::ipc::ContourToken,
) -> Result<PathBuf, ProxyError> {
    let path = contour_key_path_for_socket(socket_path);
    let mut file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .map_err(ipc_io)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(ipc_io)?;
    file.write_all(token.as_str().as_bytes()).map_err(ipc_io)?;
    file.write_all(b"\n").map_err(ipc_io)?;
    file.flush().map_err(ipc_io)?;
    Ok(path)
}

/// Loads and validates the owner-only `0600` `ContourToken` for cross-process contour sharing.
pub fn read_contour_key_file(
    socket_path: &Path,
) -> Result<crate::domain::ipc::ContourToken, ProxyError> {
    let path = contour_key_path_for_socket(socket_path);
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(ipc_io)?;
    let meta = file.metadata().map_err(ipc_io)?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.uid() != broxy_ops::shell::effective_uid() {
        return Err(ProxyError::IpcProtocol(
            "contour key file must be a 0600 regular file owned by current user".into(),
        ));
    }
    let mut raw = Zeroizing::new(String::new());
    file.take(64).read_to_string(&mut raw).map_err(ipc_io)?;
    crate::domain::ipc::ContourToken::parse(&raw)
        .map_err(|e| ProxyError::IpcProtocol(e.to_owned()))
}

/// Sends an owner-authenticated [`crate::domain::ipc::ContourRpcFrame`] to the running daemon.
pub fn send_contour_rpc(
    socket_path: &Path,
    token: &crate::domain::ipc::ContourToken,
    call: crate::domain::ipc::ContourRpcOp,
) -> Result<String, ProxyError> {
    let frame = crate::domain::ipc::ContourRpcFrame {
        contour_token: token.clone(),
        call,
    };
    match exchange::<crate::domain::ipc::ContourRpcReply>(socket_path, &frame)? {
        crate::domain::ipc::ContourRpcReply::Ok { payload } => Ok(payload),
        crate::domain::ipc::ContourRpcReply::Error { message } => {
            Err(ProxyError::InvalidHttp(message))
        }
    }
}
