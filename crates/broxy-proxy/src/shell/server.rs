//! Lean synchronous HTTP/1.1 + SSE streaming proxy server (sub-millisecond local overhead).
//!
//! Architecture & hardening:
//! - Blocking `TcpListener::accept()` with instant self-connect wake-up on shutdown (zero sleep jitter).
//! - Single unified [`ChunkedDecoder`] enforcing body caps upfront and rejecting premature EOF.
//! - Media-type & Content-Encoding dispatch: rejects unscannable compressed outbound requests (415)
//!   and preserves binary/compressed responses bit-for-bit verbatim.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const HTTP_WORKER_COUNT: usize = 8;
const HTTP_WORKER_QUEUE_DEPTH: usize = 16;

use broxy_scanner::{RehydratePolicy, ScanPolicy, ScannerEngine};

use super::ca::{CaAuthority, CaSigner};
use crate::domain::ipc::ContourToken;
use crate::domain::mitm::{UpstreamRoute, WatchHostsPolicy};
use crate::domain::ru_egress::{RuEgressPolicy, WireMicroTokens};
use crate::domain::ru_guard::{ContourToggle, RuGuardConfig};
use crate::domain::tool_guard::ToolGuardPolicy;
pub(crate) mod framing;
#[cfg(test)]
mod framing_tests;
mod tunnel;
use crate::domain::error::ProxyError;
use crate::domain::http::BodyPlan;
use crate::domain::http::{
    BodyMedia, ChunkStep, ChunkedDecoder, HttpRequest, HttpResponseHead, ParsedUpstream,
    encode_http_chunk, error_response_wire, find_header_end,
};
use crate::domain::sse::{SseMode, SseStreamProcessor};
use crate::shell::actor::SessionClient;
use crate::shell::ru_guard::{RuGuardActor, RuGuardClient};
use crate::shell::upstream::{UpstreamStream, build_tls_client_config};

mod forwarding;
use forwarding::forward;

/// Runtime settings for [`ProxyServer`].
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub upstream_url: String,
    pub max_body_bytes: usize,
    pub response_rehydrate: RehydratePolicy,
    pub scan_policy: ScanPolicy,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8787".to_string(),
            upstream_url: "https://api.openai.com".to_string(),
            max_body_bytes: 16 * 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProxyRuntimeOptions {
    /// Supplying a local CA enables CONNECT on this listener.
    pub ca: Option<Arc<CaAuthority>>,
    pub watch_hosts: WatchHostsPolicy,
    pub allow_loopback_connect: bool,
    pub routes: Vec<UpstreamRoute>,
    pub upstream_tls: Option<Arc<rustls::ClientConfig>>,
    pub tool_guard: ToolGuardPolicy,
    pub ru_egress: RuEgressPolicy,
    pub wire_micro_tokens: WireMicroTokens,
    pub ru_guard: RuGuardConfig,
    pub vault_cfg: broxy_vault::VaultConfig,
}

/// Running local HTTP/1.1 + SSE proxy listener.
pub struct ProxyServer {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    ru_guard: Option<RuGuardActor>,
    contour_token: Option<ContourToken>,
}

impl ProxyServer {
    /// Binds a blocking TCP proxy listener and starts serving incoming requests immediately.
    pub fn bind(config: ProxyConfig, session: SessionClient) -> Result<Self, ProxyError> {
        Self::bind_with_options(config, ProxyRuntimeOptions::default(), session)
    }
    pub fn bind_with_options(
        config: ProxyConfig,
        options: ProxyRuntimeOptions,
        session: SessionClient,
    ) -> Result<Self, ProxyError> {
        let upstream = Arc::new(ParsedUpstream::parse(&config.upstream_url)?);
        let engine = Arc::new(ScannerEngine::new()?);
        let tls_cfg = options
            .upstream_tls
            .clone()
            .unwrap_or_else(build_tls_client_config);
        let listener = TcpListener::bind(&config.listen_addr)
            .map_err(|err| ProxyError::Io(format!("bind {}: {err}", config.listen_addr)))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| ProxyError::Io(err.to_string()))?;

        let need_ru_actor = options.ru_guard.enabled.is_on()
            || options.ru_egress.is_ru_compliance_active()
            || options.wire_micro_tokens.is_on();
        let (ru_guard_actor, contour_token) = if need_ru_actor {
            let mut guard_cfg = options.ru_guard.clone();
            if options.ru_egress.is_ru_compliance_active() {
                guard_cfg.enabled = ContourToggle::On;
            }
            if options.wire_micro_tokens.is_on() {
                guard_cfg.wire_micro_tokens = ContourToggle::On;
            }
            let actor = RuGuardActor::spawn(guard_cfg, options.vault_cfg)?;
            let mut raw = [0u8; 16];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut raw)
                .map_err(|_| ProxyError::Io("OS entropy unavailable for contour token".into()))?;
            let token = ContourToken::from_entropy(raw);
            session.attach_ru_guard(actor.client(), token.clone())?;
            (Some(actor), Some(token))
        } else {
            (None, None)
        };
        let ru_guard_client = ru_guard_actor.as_ref().map(RuGuardActor::client);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let shared = Arc::new(SharedProxyCtx {
            options,
            local_addr,
            upstream,
            engine,
            tls_cfg,
            session,
            ru_guard: ru_guard_client,
            max_body_bytes: config.max_body_bytes,
            response_rehydrate: config.response_rehydrate,
            scan_policy: config.scan_policy,
        });

        let join = thread::Builder::new()
            .name("broxy-http-listener".to_string())
            .spawn(move || accept_http_loop(listener, shared, stop_flag))
            .map_err(|err| ProxyError::Io(err.to_string()))?;

        Ok(Self {
            local_addr,
            stop,
            join: Some(join),
            ru_guard: ru_guard_actor,
            contour_token,
        })
    }

    /// Returns the owner-only [`ContourToken`] for sharing this daemon's RU vault with
    /// a local `broxy contour serve` process (never exposed to agents).
    #[must_use]
    pub const fn contour_token(&self) -> Option<&ContourToken> {
        self.contour_token.as_ref()
    }

    /// Returns a cloneable client to this proxy's single authoritative [`RuGuardActor`].
    #[must_use]
    pub fn ru_guard_client(&self) -> Option<RuGuardClient> {
        self.ru_guard.as_ref().map(RuGuardActor::client)
    }

    /// Returns the actual bound local socket address (useful when binding `:0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully stops the listener thread immediately via self-connect wake-up.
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
        if let Some(mut guard) = self.ru_guard.take() {
            guard.shutdown();
        }
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

struct SharedProxyCtx {
    options: ProxyRuntimeOptions,
    local_addr: SocketAddr,
    upstream: Arc<ParsedUpstream>,
    engine: Arc<ScannerEngine>,
    tls_cfg: Arc<rustls::ClientConfig>,
    session: SessionClient,
    ru_guard: Option<RuGuardClient>,
    max_body_bytes: usize,
    response_rehydrate: RehydratePolicy,
    scan_policy: ScanPolicy,
}

fn accept_http_loop(listener: TcpListener, ctx: Arc<SharedProxyCtx>, stop: Arc<AtomicBool>) {
    let mut senders: Vec<SyncSender<TcpStream>> = Vec::with_capacity(HTTP_WORKER_COUNT);
    let mut workers: Vec<JoinHandle<()>> = Vec::with_capacity(HTTP_WORKER_COUNT);
    for worker_idx in 0..HTTP_WORKER_COUNT {
        let (tx, rx) = mpsc::sync_channel::<TcpStream>(HTTP_WORKER_QUEUE_DEPTH);
        let worker_ctx = Arc::clone(&ctx);
        if let Ok(handle) = thread::Builder::new()
            .name(format!("broxy-http-worker-{worker_idx}"))
            .spawn(move || {
                let mut signer = CaSigner::new();
                while let Ok(stream) = rx.recv() {
                    if let Err(err) = handle_http_connection(stream, &worker_ctx, &mut signer) {
                        let _ignored = err;
                    }
                }
            })
        {
            senders.push(tx);
            workers.push(handle);
        }
    }

    let mut next_worker = 0usize;
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let _nd = stream.set_nodelay(true);
                if !senders.is_empty() {
                    let count = senders.len();
                    let mut pending = Some(stream);
                    for (idx, sender) in senders
                        .iter()
                        .enumerate()
                        .cycle()
                        .skip(next_worker)
                        .take(count)
                    {
                        if let Some(conn) = pending.take() {
                            match sender.try_send(conn) {
                                Ok(()) => {
                                    next_worker = (idx + 1) % count;
                                    break;
                                }
                                Err(mpsc::TrySendError::Full(returned)) => {
                                    pending = Some(returned);
                                }
                                Err(mpsc::TrySendError::Disconnected(_)) => break,
                            }
                        }
                    }
                    if let Some(conn) = pending
                        && let Some(sender) = senders.get(next_worker)
                    {
                        let idx = next_worker;
                        next_worker = (idx + 1) % count;
                        let _sent = sender.send(conn);
                    }
                }
            }
            Err(_) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
    }
    drop(senders);
    for worker in workers {
        let _joined = worker.join();
    }
}

fn handle_http_connection(
    mut client: TcpStream,
    ctx: &SharedProxyCtx,
    signer: &mut CaSigner,
) -> Result<(), ProxyError> {
    let _rt = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _wt = client.set_write_timeout(Some(Duration::from_secs(60)));

    let req = match read_http_request(&mut client, ctx.max_body_bytes) {
        Ok(r) => r,
        Err(ProxyError::BodyTooLarge { limit }) => {
            let _w = client.write_all(&error_response_wire(
                413,
                "Payload Too Large",
                &format!("request body exceeded {limit} bytes"),
            ));
            return Ok(());
        }
        Err(ProxyError::InvalidHttp(msg)) => {
            let _w = client.write_all(&error_response_wire(400, "Bad Request", &msg));
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    if req.method == "CONNECT" {
        return tunnel::serve(client, req, ctx, signer);
    }
    let mut req = req;
    let host = crate::domain::http::header_value(&req.headers, "host");
    let target = ctx
        .options
        .routes
        .iter()
        .find_map(|r| r.select(&req.path, host));
    let upstream = if let Some((target, path)) = target {
        req.path = path;
        target
    } else {
        &ctx.upstream
    };
    forward(req, &mut client, upstream, None, ctx)
}

fn read_http_request(stream: &mut impl Read, max_body: usize) -> Result<HttpRequest, ProxyError> {
    let (head_bytes, leftover) = framing::read_until_header_end(stream)?;
    let (mut req, plan) = HttpRequest::parse_framed_head(&head_bytes)?;
    if plan == BodyPlan::Empty && !leftover.is_empty() {
        return Err(ProxyError::InvalidHttp("unframed HTTP request body".into()));
    }
    req.body = framing::collect(plan, leftover, stream, max_body)?;
    Ok(req)
}
