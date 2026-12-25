use super::*;

pub(super) fn handle_ipc_connection(
    stream: UnixStream,
    session: &SessionClient,
) -> Result<(), ProxyError> {
    let _rt = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
    let _wt = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));
    let reader_sock = stream
        .try_clone()
        .map_err(|e| ProxyError::Io(e.to_string()))?;
    let mut reader = BufReader::new(reader_sock.take(MAX_IPC_LINE_BYTES));
    let mut writer = stream;

    let mut line = Zeroizing::new(String::new());
    let read = reader
        .read_line(&mut line)
        .map_err(|err| ProxyError::Io(err.to_string()))?;
    if read == 0 {
        return Ok(());
    }
    if !line.ends_with('\n') && u64::try_from(read).unwrap_or(u64::MAX) >= MAX_IPC_LINE_BYTES {
        let resp = IpcResponse::error(
            IpcErrorCode::SizeLimit,
            "IPC request exceeded maximum line limit",
        );
        return write_ipc_response(&mut writer, &resp);
    }
    dispatch_frame(&mut writer, session, line.trim())
}

enum Incoming {
    Capabilities,
    Request(SessionScope, IpcRequest),
    Command(SessionScope, CommandCapture),
    CheckOnly(crate::domain::ipc::CheckTokenFrame),
    ContourRpc(crate::domain::ipc::ContourRpcFrame),
}

fn validated_scope(id: Option<String>) -> Result<SessionScope, serde_json::Error> {
    match id {
        Some(token) => SessionId::parse(&Zeroizing::new(token))
            .map(SessionScope::Scoped)
            .map_err(serde::de::Error::custom),
        None => Ok(SessionScope::DefaultLegacy),
    }
}

fn decode_frame(line: &str) -> Result<Incoming, serde_json::Error> {
    // Reserved keys select a strict schema. A malformed or future scoped operation must
    // never be retried as a permissive legacy request with a top-level "op".
    let keys: std::collections::HashMap<String, &serde_json::value::RawValue> =
        serde_json::from_str(line)?;
    if keys.contains_key("rpc") || keys.contains_key("capture") {
        let CommandFrame::Ingest {
            session_id,
            capture,
        } = serde_json::from_str(line)?;
        return Ok(Incoming::Command(validated_scope(session_id)?, capture));
    }
    if keys.contains_key("contour_token") {
        let frame: crate::domain::ipc::ContourRpcFrame = serde_json::from_str(line)?;
        return Ok(Incoming::ContourRpc(frame));
    }
    if keys.contains_key("check_token") {
        let frame: crate::domain::ipc::CheckTokenFrame = serde_json::from_str(line)?;
        return Ok(Incoming::CheckOnly(frame));
    }
    if keys.contains_key("query") {
        let DaemonQuery::Capabilities = serde_json::from_str(line)?;
        return Ok(Incoming::Capabilities);
    }
    if keys.contains_key("session_id") || keys.contains_key("request") {
        let envelope: IpcEnvelope = serde_json::from_str(line)?;
        return Ok(Incoming::Request(
            validated_scope(envelope.session_id)?,
            envelope.request,
        ));
    }
    Ok(Incoming::Request(
        SessionScope::DefaultLegacy,
        serde_json::from_str(line)?,
    ))
}

fn dispatch_frame(
    writer: &mut UnixStream,
    session: &SessionClient,
    line: &str,
) -> Result<(), ProxyError> {
    let response = match decode_frame(line) {
        Ok(Incoming::Capabilities) => {
            return write_ipc_response(writer, &DaemonCapabilities::current());
        }
        Ok(Incoming::Command(scope, capture)) => {
            let reply = match session.with_scope(scope).ingest_capture(capture) {
                Ok(value) => CommandReply::CommandIngested(value),
                Err(ProxyError::IpcProtocol(message)) => CommandReply::Error { message },
                Err(err) => CommandReply::Error {
                    message: err.to_string(),
                },
            };
            return write_ipc_response(writer, &reply);
        }
        Ok(Incoming::Request(scope, req)) => session
            .with_scope(scope)
            .handle_ipc(req)
            .unwrap_or_else(|err| {
                IpcResponse::error(IpcErrorCode::from_proxy_error(&err), err.to_string())
            }),
        Ok(Incoming::ContourRpc(frame)) => {
            let reply = session
                .dispatch_contour_rpc(frame.contour_token, frame.call)
                .unwrap_or_else(|err| crate::domain::ipc::ContourRpcReply::Error {
                    message: err.to_string(),
                });
            return write_ipc_response(writer, &reply);
        }
        Ok(Incoming::CheckOnly(mut frame)) => session
            .check_with_token(frame.check_token.clone(), std::mem::take(&mut frame.text))
            .unwrap_or_else(|err| {
                IpcResponse::error(IpcErrorCode::from_proxy_error(&err), err.to_string())
            }),
        Err(err) => IpcResponse::error(
            IpcErrorCode::IpcError,
            // Serde diagnostics may include an unrecognized operation or field verbatim.
            format!(
                "invalid IPC JSON at line {}, column {}",
                err.line(),
                err.column()
            ),
        ),
    };
    write_ipc_response(writer, &response)
}

pub(super) fn write_ipc_response(
    writer: &mut UnixStream,
    response: &impl Serialize,
) -> Result<(), ProxyError> {
    let mut encoded = Zeroizing::new(
        serde_json::to_string(response).map_err(|err| ProxyError::IpcProtocol(err.to_string()))?,
    );
    encoded.push('\n');
    writer
        .write_all(encoded.as_bytes())
        .map_err(|err| ProxyError::Io(err.to_string()))?;
    writer
        .flush()
        .map_err(|err| ProxyError::Io(err.to_string()))?;
    Ok(())
}
