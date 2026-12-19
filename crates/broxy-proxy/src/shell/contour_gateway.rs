//! Live bidirectional local Data-Plane Contour Gateway for 1C OData, MIS, and SQL HTTP backends.
//!
//! Enforces Pre-Agent Boundary 1:
//! - Agent -> 1C/MIS/DB: `ActionGuard` (`ReadOnly`/`DraftOnly` + `RowBudget`) + strictly sink-bound
//!   `ScopedResolveCap` rehydration ONLY toward the configured local sink.
//! - 1C/MIS/DB -> Agent: fail-closed binary block (PDF/DICOM/images/archives), `cp1251`/`+2000`
//!   date normalization, `RuPiiSession` + `StrictDrop`/Gate-2 + optional clinical scrub + append-only
//!   `@O1`/`@P1`/`@M1`/`@A1` micro-tokens — 0 bytes of raw PII touch agent RAM, disk, or cloud LLM.

use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use broxy_vault::SinkId;

use crate::domain::contour_http::{
    AuthorizedContourCall, ContourGuardConfig, authorize_http_request,
};
use crate::domain::error::ProxyError;
use crate::domain::http::{BodyMedia, BodyPlan, HttpRequest, ParsedUpstream, error_response_wire};
use crate::domain::ru_egress::wire_system_prompt_primer;
use crate::shell::ru_guard::RuGuardClient;
use crate::shell::server::framing;
use crate::shell::upstream::{UpstreamStream, build_tls_client_config};

/// Runtime settings for [`ContourGateway`].
#[derive(Debug, Clone)]
pub struct ContourGatewayConfig {
    pub listen_addr: String,
    pub upstream_url: String,
    pub sink_id: SinkId,
    pub guard: ContourGuardConfig,
    pub max_body_bytes: usize,
}

/// Running loopback Data-Plane Contour Gateway.
pub struct ContourGateway {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

struct SharedGatewayCtx {
    upstream: ParsedUpstream,
    sink_id: SinkId,
    guard: ContourGuardConfig,
    ru_guard: RuGuardClient,
    tls_cfg: Arc<rustls::ClientConfig>,
    max_body_bytes: usize,
}

impl ContourGateway {
    /// Binds a loopback-only contour gateway forwarding authorized calls to a local 1C/MIS/DB host.
    pub fn bind(cfg: ContourGatewayConfig, ru_guard: RuGuardClient) -> Result<Self, ProxyError> {
        let upstream = ParsedUpstream::parse(&cfg.upstream_url)?;
        let listener = TcpListener::bind(&cfg.listen_addr)
            .map_err(|e| ProxyError::Io(format!("contour bind {}: {e}", cfg.listen_addr)))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| ProxyError::Io(e.to_string()))?;
        if !local_addr.ip().is_loopback() {
            return Err(ProxyError::InvalidHttp(
                "contour gateway must bind to loopback (127.0.0.1 / ::1)".into(),
            ));
        }
        let ctx = Arc::new(SharedGatewayCtx {
            upstream,
            sink_id: cfg.sink_id,
            guard: cfg.guard,
            ru_guard,
            tls_cfg: build_tls_client_config(),
            max_body_bytes: cfg.max_body_bytes,
        });
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("broxy-contour-gateway".to_string())
            .spawn(move || accept_loop(listener, ctx, stop_flag))
            .map_err(|e| ProxyError::Io(e.to_string()))?;
        Ok(Self {
            local_addr,
            stop,
            join: Some(join),
        })
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(sock) = TcpStream::connect(self.local_addr) {
            drop(sock);
        }
        if let Some(handle) = self.join.take() {
            let _joined = handle.join();
        }
    }
}

impl Drop for ContourGateway {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn accept_loop(listener: TcpListener, ctx: Arc<SharedGatewayCtx>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let _nd = stream.set_nodelay(true);
                let _res = handle_connection(stream, &ctx);
            }
            Err(_) if stop.load(Ordering::Relaxed) => break,
            Err(_) => {}
        }
    }
}

fn handle_connection(mut client: TcpStream, ctx: &SharedGatewayCtx) -> Result<(), ProxyError> {
    let _rt = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _wt = client.set_write_timeout(Some(Duration::from_secs(60)));
    let (head_bytes, leftover) = framing::read_until_header_end(&mut client)?;
    let (mut req, plan) = HttpRequest::parse_framed_head(&head_bytes)?;
    if plan == BodyPlan::Empty && !leftover.is_empty() {
        return write_err(&mut client, 400, "Bad Request", "unframed HTTP body");
    }
    req.body = framing::collect(plan, leftover, &mut client, ctx.max_body_bytes)?;

    let auth = match authorize_http_request(&req, &ctx.guard) {
        Ok(call) => call,
        Err(rej) => {
            let phrase = if rej.status == 403 {
                "Forbidden"
            } else {
                "Bad Request"
            };
            return write_err(&mut client, rej.status, phrase, &rej.reason);
        }
    };

    match auth {
        AuthorizedContourCall::AuditStatus => {
            let body = ctx.ru_guard.audit_report_json()?;
            return write_ok(&mut client, "application/json", body.as_bytes());
        }
        AuthorizedContourCall::Primer => {
            return write_ok(&mut client, "text/plain; charset=utf-8", wire_system_prompt_primer().as_bytes());
        }
        AuthorizedContourCall::OData(approved) => {
            // Linear capability consumed strictly at authorization boundary.
            let _op = approved.into_operation();
        }
        AuthorizedContourCall::Sql { approved, .. } => {
            let _sql = approved.into_sql();
        }
        AuthorizedContourCall::Metadata => {}
    }

    // Rehydrate micro-tokens / SemanticTokens ONLY for the authorized local 1C/MIS/DB sink.
    let rehydrated_path = match ctx
        .ru_guard
        .rehydrate_for_sink(req.path.clone(), ctx.sink_id.clone())
    {
        Ok(p) => p,
        Err(err) => return write_err(&mut client, 403, "Forbidden", &err.to_string()),
    };
    req.path = rehydrated_path;

    let outbound_body = if req.body.is_empty() {
        Vec::new()
    } else {
        let raw_str = match std::str::from_utf8(&req.body) {
            Ok(s) => s.to_owned(),
            Err(_) => return write_err(&mut client, 400, "Bad Request", "request body must be UTF-8"),
        };
        match ctx.ru_guard.rehydrate_for_sink(raw_str, ctx.sink_id.clone()) {
            Ok(s) => s.into_bytes(),
            Err(err) => return write_err(&mut client, 403, "Forbidden", &err.to_string()),
        }
    };

    let wire = req.build_upstream_wire(&ctx.upstream, &outbound_body);
    let mut upstream = UpstreamStream::connect(&ctx.upstream, &ctx.tls_cfg)?;
    upstream
        .write_all(&wire)
        .and_then(|()| upstream.flush())
        .map_err(|e| ProxyError::Io(e.to_string()))?;

    let (resp_head, resp_plan, initial) = framing::read_response_head(&mut upstream)?;
    let raw_resp = framing::collect(resp_plan, initial, &mut upstream, ctx.max_body_bytes)?;
    if let Some(bin_kind) = broxy_ru_pii::detect_binary(&raw_resp) {
        return write_err(
            &mut client,
            415,
            "Unsupported Media Type",
            &format!(
                "blocked binary response ({}) from local contour with potential burned-in PHI/PII",
                bin_kind.as_str()
            ),
        );
    }

    let safe_body = match resp_head.body_media() {
        BodyMedia::Json => match ctx.ru_guard.redact_outbound_json(raw_resp) {
            Ok(b) => b,
            Err(e) => return write_err(&mut client, 422, "Unprocessable Entity", &e.to_string()),
        },
        BodyMedia::Text | BodyMedia::Sse => match ctx.ru_guard.redact_outbound_text(raw_resp) {
            Ok(b) => b,
            Err(e) => return write_err(&mut client, 422, "Unprocessable Entity", &e.to_string()),
        },
        BodyMedia::Compressed(_) | BodyMedia::OpaqueBinary => {
            return write_err(
                &mut client,
                415,
                "Unsupported Media Type",
                "refusing compressed or binary contour response",
            );
        }
    };

    let mut resp_wire = resp_head.serialize_head(Some(safe_body.len()));
    resp_wire.extend_from_slice(&safe_body);
    client
        .write_all(&resp_wire)
        .and_then(|()| client.flush())
        .map_err(|e| ProxyError::Io(e.to_string()))
}

fn write_err(client: &mut impl Write, status: u16, reason: &str, msg: &str) -> Result<(), ProxyError> {
    client
        .write_all(&error_response_wire(status, reason, msg))
        .and_then(|()| client.flush())
        .map_err(|e| ProxyError::Io(e.to_string()))
}

fn write_ok(client: &mut impl Write, content_type: &str, body: &[u8]) -> Result<(), ProxyError> {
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
