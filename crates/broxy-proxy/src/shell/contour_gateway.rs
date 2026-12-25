//! Live bidirectional local Data-Plane Contour Gateway for 1C OData, MIS, and SQL HTTP backends.
//!
//! Structural guarantees (Ironclad++):
//! - Linear authorized execution (`P0-08`): consumes `ApprovedODataAction::synthesize_call` and
//!   `ApprovedSqlQuery::into_parts`; raw unparsed HTTP strings are never forwarded.
//! - Perimeter-bound sinks + DNS pinning (`P0-06`): resolves upstream once and rejects any
//!   non-local/public IP address before binding.
//! - Shared single-vault backend (`P0-07`): connects either in-process (`RuGuardClient`) or
//!   cross-process via owner-authenticated `ContourToken` IPC so `broxy burn` is atomic.
//! - Response `RowBudget` enforcement (`P0-09`), strict response header allowlist (`P0-04`),
//!   and bounded worker concurrency (`P2-02`).

use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use broxy_vault::SinkId;
use serde_json::json;

use crate::domain::contour_http::{
    AuthorizedContourCall, ContourGuardConfig, authorize_http_request,
};
use crate::domain::error::ProxyError;
use crate::domain::http::{BodyMedia, BodyPlan, HttpRequest, ParsedUpstream, header_value};
use crate::domain::ipc::ContourToken;
use crate::domain::ru_egress::wire_system_prompt_primer;
use crate::shell::ru_guard::RuGuardClient;
use crate::shell::server::framing;
use crate::shell::upstream::{UpstreamStream, build_tls_client_config};

mod backend;
mod response;
pub use backend::{ContourBackend, is_local_perimeter_addr};
use backend::{check_caller_bearer, resolve_and_verify_local_perimeter, write_err, write_ok};
use response::{
    build_safe_contour_response, classify_odata_metadata_xml, enforce_response_row_budget,
    project_json_to_tsv, run_local_reconcile,
};

const MAX_CONTOUR_WORKERS: usize = 16;

/// Runtime settings for [`ContourGateway`].
#[derive(Debug, Clone)]
pub struct ContourGatewayConfig {
    pub listen_addr: String,
    pub upstream_url: String,
    pub sink_id: SinkId,
    pub guard: ContourGuardConfig,
    pub max_body_bytes: usize,
    pub caller_token: Option<ContourToken>,
}

/// Running loopback Data-Plane Contour Gateway.
pub struct ContourGateway {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

struct SharedGatewayCtx {
    upstream: ParsedUpstream,
    pinned_addr: SocketAddr,
    sink_id: SinkId,
    guard: ContourGuardConfig,
    backend: ContourBackend,
    caller_token: Option<ContourToken>,
    tls_cfg: Arc<rustls::ClientConfig>,
    max_body_bytes: usize,
    active_workers: AtomicUsize,
}

impl ContourGateway {
    /// Binds a loopback-only contour gateway backed by an in-process [`RuGuardClient`].
    pub fn bind(cfg: ContourGatewayConfig, ru_guard: RuGuardClient) -> Result<Self, ProxyError> {
        Self::bind_with_backend(cfg, ContourBackend::InProcess(ru_guard))
    }

    /// Binds a loopback-only contour gateway backed by either an in-process guard or shared daemon IPC.
    pub fn bind_with_backend(
        cfg: ContourGatewayConfig,
        backend: ContourBackend,
    ) -> Result<Self, ProxyError> {
        let upstream = ParsedUpstream::parse(&cfg.upstream_url)?;
        let pinned_addr = resolve_and_verify_local_perimeter(&upstream)?;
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
            pinned_addr,
            sink_id: cfg.sink_id,
            guard: cfg.guard,
            backend,
            caller_token: cfg.caller_token,
            tls_cfg: build_tls_client_config(),
            max_body_bytes: cfg.max_body_bytes,
            active_workers: AtomicUsize::new(0),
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
        let Ok((mut stream, _peer)) = listener.accept() else {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            continue;
        };
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let prev = ctx.active_workers.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONTOUR_WORKERS {
            ctx.active_workers.fetch_sub(1, Ordering::AcqRel);
            if write_err(&mut stream, 503, "Service Unavailable", "contour busy").is_err() {
                continue;
            }
            continue;
        }
        let _nd = stream.set_nodelay(true);
        let worker_ctx = Arc::clone(&ctx);
        let spawned = thread::Builder::new()
            .name("broxy-contour-worker".into())
            .spawn(move || {
                let _res = handle_connection(stream, &worker_ctx);
                worker_ctx.active_workers.fetch_sub(1, Ordering::AcqRel);
            });
        if spawned.is_err() {
            ctx.active_workers.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

struct UpstreamCall {
    method: String,
    path: String,
    body: Vec<u8>,
    row_cap: Option<u32>,
    is_metadata: bool,
    wants_tsv: bool,
}

fn handle_connection(mut client: TcpStream, ctx: &SharedGatewayCtx) -> Result<(), ProxyError> {
    let _rt = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _wt = client.set_write_timeout(Some(Duration::from_secs(30)));
    let (head_bytes, leftover) = framing::read_until_header_end(&mut client)?;
    let (mut req, plan) = HttpRequest::parse_framed_head(&head_bytes)?;
    if let Some(expected) = ctx.caller_token.as_ref()
        && !check_caller_bearer(&req, expected)
    {
        return write_err(&mut client, 401, "Unauthorized", "missing or invalid contour bearer");
    }
    if plan == BodyPlan::Empty && !leftover.is_empty() {
        return write_err(&mut client, 400, "Bad Request", "unframed HTTP body");
    }
    req.body = framing::collect(plan, leftover, &mut client, ctx.max_body_bytes)?;
    let wants_tsv = header_value(&req.headers, "accept")
        .is_some_and(|a| a.to_ascii_lowercase().contains("text/tab-separated-values"));

    let auth = match authorize_http_request(&req, &ctx.guard) {
        Ok(call) => call,
        Err(rej) => {
            let phrase = if rej.status == 403 { "Forbidden" } else { "Bad Request" };
            return write_err(&mut client, rej.status, phrase, &rej.reason);
        }
    };

    let call = match auth {
        AuthorizedContourCall::AuditStatus => {
            let body = ctx.backend.audit_report_json()?;
            return write_ok(&mut client, "application/json", body.as_bytes());
        }
        AuthorizedContourCall::Primer => {
            return write_ok(&mut client, "text/plain; charset=utf-8", wire_system_prompt_primer().as_bytes());
        }
        AuthorizedContourCall::Reconcile { body } => match run_local_reconcile(&body) {
            Ok(out) => return write_ok(&mut client, "application/json", &out),
            Err(msg) => return write_err(&mut client, 400, "Bad Request", &msg),
        },
        AuthorizedContourCall::Metadata => UpstreamCall {
            method: "GET".to_owned(),
            path: "/odata/standard.odata/$metadata".to_owned(),
            body: Vec::new(),
            row_cap: None,
            is_metadata: true,
            wants_tsv,
        },
        AuthorizedContourCall::OData(approved) => {
            // Linear execution: consume approved AST, rehydrate leaves safely, serialize once (`P0-08`).
            let syn = match approved.synthesize_call(
                |leaf| ctx.backend.rehydrate_for_sink(leaf, &ctx.sink_id),
                ProxyError::InvalidHttp,
            ) {
                Ok(c) => c,
                Err(e) => return write_err(&mut client, 403, "Forbidden", &e.to_string()),
            };
            UpstreamCall {
                method: syn.method,
                path: syn.path,
                body: syn.body.unwrap_or_default().into_bytes(),
                row_cap: syn.max_rows,
                is_metadata: false,
                wants_tsv,
            }
        }
        AuthorizedContourCall::Sql(approved) => {
            let (sql, limit) = approved.into_parts();
            let resolved = match ctx.backend.rehydrate_for_sink(&sql, &ctx.sink_id) {
                Ok(s) => s,
                Err(e) => return write_err(&mut client, 403, "Forbidden", &e.to_string()),
            };
            UpstreamCall {
                method: "POST".to_owned(),
                path: "/_sql".to_owned(),
                body: json!({ "sql": resolved }).to_string().into_bytes(),
                row_cap: Some(limit),
                is_metadata: false,
                wants_tsv,
            }
        }
    };
    forward_and_redact(&mut client, ctx, call)
}

fn forward_and_redact(
    client: &mut TcpStream,
    ctx: &SharedGatewayCtx,
    call: UpstreamCall,
) -> Result<(), ProxyError> {
    let forward_req = HttpRequest {
        method: call.method,
        path: call.path,
        version: "HTTP/1.1".to_owned(),
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: Vec::new(),
    };
    let wire = forward_req.build_upstream_wire(&ctx.upstream, &call.body);
    let tcp = TcpStream::connect_timeout(&ctx.pinned_addr, Duration::from_secs(10))
        .map_err(|e| ProxyError::Io(format!("pinned local sink connect: {e}")))?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| ProxyError::Io(e.to_string()))?;
    tcp.set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| ProxyError::Io(e.to_string()))?;
    let mut upstream = UpstreamStream::from_tcp(&ctx.upstream, &ctx.tls_cfg, tcp)?;
    upstream.write_all(&wire).and_then(|()| upstream.flush()).map_err(|e| ProxyError::Io(e.to_string()))?;

    let (resp_head, resp_plan, initial) = framing::read_response_head(&mut upstream)?;
    if resp_head.status_code == 204 {
        return client
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .map_err(|e| ProxyError::Io(e.to_string()));
    }
    if resp_head.status_code >= 400 {
        let safe = json!({"error": "upstream_backend_error", "upstream_status": resp_head.status_code});
        return write_err(client, 502, "Bad Gateway", &safe.to_string());
    }
    let raw_resp = framing::collect(resp_plan, initial, &mut upstream, ctx.max_body_bytes)?;
    if call.is_metadata {
        let classified = classify_odata_metadata_xml(&raw_resp)?;
        return write_ok(client, "application/json", &classified);
    }
    if let Some(bin_kind) = broxy_ru_pii::detect_binary(&raw_resp) {
        return write_err(client, 415, "Unsupported Media Type", &format!("blocked binary response ({})", bin_kind.as_str()));
    }
    if let Some(limit) = call.row_cap
        && let Err(msg) = enforce_response_row_budget(&raw_resp, limit)
    {
        return write_err(client, 502, "Bad Gateway", &msg);
    }
    let (safe_body, override_ct, transcoded) = match resp_head.body_media() {
        BodyMedia::Json => match ctx.backend.redact_contour_json(raw_resp) {
            Ok(b) if call.wants_tsv => match project_json_to_tsv(&b) {
                Some(tsv) => (tsv.into_bytes(), Some("text/tab-separated-values; charset=utf-8"), false),
                None => (b, None, false),
            },
            Ok(b) => (b, None, false),
            Err(e) => return write_err(client, 422, "Unprocessable Entity", &e.to_string()),
        },
        BodyMedia::Text | BodyMedia::Sse => match ctx.backend.redact_contour_text(raw_resp) {
            Ok((b, t)) => (b, None, t),
            Err(e) => return write_err(client, 422, "Unprocessable Entity", &e.to_string()),
        },
        BodyMedia::Compressed(_) | BodyMedia::OpaqueBinary => {
            return write_err(client, 415, "Unsupported Media Type", "refusing compressed or binary contour response");
        }
    };
    let wire_resp = build_safe_contour_response(&resp_head, &safe_body, override_ct, transcoded);
    client.write_all(&wire_resp).and_then(|()| client.flush()).map_err(|e| ProxyError::Io(e.to_string()))
}
