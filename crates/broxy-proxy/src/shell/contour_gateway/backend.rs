//! Unified session backend for [`super::ContourGateway`]: either in-process [`RuGuardClient`]
//! or cross-process owner-authenticated `ContourToken` IPC sharing one `SessionDaemon` vault.

use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;

use broxy_vault::SinkId;

use crate::domain::contour_http::{is_local_perimeter_ipv4, is_local_perimeter_ipv6};
use crate::domain::error::ProxyError;
use crate::domain::http::{HttpRequest, ParsedUpstream, error_response_wire, header_value};
use crate::domain::ipc::{ContourRpcOp, ContourToken};
use crate::shell::ipc_server::send_contour_rpc;
use crate::shell::ru_guard::RuGuardClient;

/// Returns true ONLY when `addr` is inside the organization's local network perimeter (`P0-06`).
#[must_use]
pub fn is_local_perimeter_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => is_local_perimeter_ipv4(v4.octets()),
        IpAddr::V6(v6) => is_local_perimeter_ipv6(v6.segments()),
    }
}

pub(super) fn resolve_and_verify_local_perimeter(
    upstream: &ParsedUpstream,
) -> Result<SocketAddr, ProxyError> {
    let addrs: Vec<SocketAddr> = (upstream.host.as_str(), upstream.port)
        .to_socket_addrs()
        .map_err(|e| ProxyError::InvalidUpstream(format!("resolve local sink host: {e}")))?
        .collect();
    let Some(&first) = addrs.first() else {
        return Err(ProxyError::InvalidUpstream("upstream host resolved to no addresses".into()));
    };
    if !addrs.iter().all(|a| is_local_perimeter_addr(*a)) {
        return Err(ProxyError::InvalidHttp(
            "refusing non-local upstream destination for plaintext sink rehydration (perimeter violation)"
                .into(),
        ));
    }
    Ok(first)
}

pub(super) fn check_caller_bearer(req: &HttpRequest, expected: &ContourToken) -> bool {
    header_value(&req.headers, "authorization")
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .and_then(|raw| ContourToken::parse(raw).ok())
        .is_some_and(|tok| tok.ct_eq(expected))
}

pub(super) fn write_err(
    client: &mut impl Write,
    status: u16,
    reason: &str,
    msg: &str,
) -> Result<(), ProxyError> {
    client
        .write_all(&error_response_wire(status, reason, msg))
        .and_then(|()| client.flush())
        .map_err(|e| ProxyError::Io(e.to_string()))
}

pub(super) fn write_ok(
    client: &mut impl Write,
    content_type: &str,
    body: &[u8],
) -> Result<(), ProxyError> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client
        .write_all(head.as_bytes())
        .and_then(|()| client.write_all(body))
        .and_then(|()| client.flush())
        .map_err(|e| ProxyError::Io(e.to_string()))
}

/// Unified session backend for [`super::ContourGateway`].
#[derive(Clone)]
pub enum ContourBackend {
    InProcess(RuGuardClient),
    DaemonIpc { socket: PathBuf, token: ContourToken },
}

impl ContourBackend {
    pub(super) fn redact_contour_json(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        match self {
            Self::InProcess(c) => c.redact_contour_json(body),
            Self::DaemonIpc { socket, token } => {
                let raw = String::from_utf8(body)
                    .map_err(|_| ProxyError::InvalidHttp("non-utf8 JSON".into()))?;
                send_contour_rpc(socket, token, ContourRpcOp::RedactJson { body: raw })
                    .map(String::into_bytes)
            }
        }
    }

    pub(super) fn redact_contour_text(&self, body: Vec<u8>) -> Result<(Vec<u8>, bool), ProxyError> {
        match self {
            Self::InProcess(c) => c.redact_contour_text(body),
            Self::DaemonIpc { socket, token } => {
                let decoded = match broxy_ru_pii::decode_bytes(&body) {
                    broxy_ru_pii::DecodedInput::BinaryBlocked(k) => {
                        return Err(ProxyError::InvalidHttp(format!(
                            "UNSUPPORTED_MEDIA:binary container ({})",
                            k.as_str()
                        )));
                    }
                    broxy_ru_pii::DecodedInput::Text(t) => t,
                };
                let transcoded =
                    decoded.source_encoding == broxy_ru_pii::SourceEncoding::Windows1251;
                let masked = send_contour_rpc(
                    socket,
                    token,
                    ContourRpcOp::RedactText { body: decoded.text },
                )?;
                Ok((masked.into_bytes(), transcoded))
            }
        }
    }

    pub(super) fn rehydrate_for_sink(&self, text: &str, sink: &SinkId) -> Result<String, ProxyError> {
        match self {
            Self::InProcess(c) => c.rehydrate_for_sink(text.to_owned(), sink.clone()),
            Self::DaemonIpc { socket, token } => send_contour_rpc(
                socket,
                token,
                ContourRpcOp::RehydrateForSink {
                    sink: sink.as_str().to_owned(),
                    text: text.to_owned(),
                },
            ),
        }
    }

    pub(super) fn audit_report_json(&self) -> Result<String, ProxyError> {
        match self {
            Self::InProcess(c) => c.audit_report_json(),
            Self::DaemonIpc { socket, token } => {
                send_contour_rpc(socket, token, ContourRpcOp::AuditJson)
            }
        }
    }
}
