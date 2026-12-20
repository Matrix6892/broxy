//! Single-owner RAM session actor owning Vault, LogStore, AntiSpin, and ScannerEngine (P5: zero Mutex).
//!
//! Security & lifecycle guarantees:
//! - Uses [`MonotonicClock`] + periodic `recv_timeout` sweep so idle expired secrets & logs are evicted automatically.
//! - Uses [`Zeroizing<Vec<u8>>`] for secret-bearing payloads crossing channel boundaries.
//! - Enforces strictly `CleanOnly` on all agent-facing IPC operations (P0 fix).
//! - Single-owner log storage with unified TTL + byte budget and single ANSI strip (Simplification #2).
//! - Single fallible `burn_and_reseed` transition (Simplification #4).

use std::collections::{HashMap, hash_map::Entry};
use std::sync::{Arc, atomic::{AtomicU64, Ordering}};
use std::sync::mpsc::{self, RecvTimeoutError, Sender, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use broxy_logzoom::{
    CommandLogInput, DigestConfig, ExitOutcome, LogStore, LogStoreConfig, LogZoomError,
    should_compress_output,
};
use broxy_ops::{AntiSpinConfig, AntiSpinDetector, SpinObservation, SpinVerdict};
use broxy_scanner::{RehydratePolicy, ScanPolicy, ScannerEngine, rehydrate_text};
use broxy_vault::{
    MonotonicClock, RefHandle, RefKind, SessionScope, Vault, VaultConfig, VaultError, Zeroizing,
};

use crate::domain::error::ProxyError;
use crate::domain::ipc::{
    CheckToken, CommandCapture, CommandIngestResult, ContourRpcOp, ContourRpcReply, ContourToken,
    IpcGrepHit, IpcRequest, IpcResponse, IpcTermination,
};
use crate::domain::json_walk::rehydrate_json_body;
use crate::shell::ru_guard::RuGuardClient;

mod ru_bridge;
mod sessions;
mod state;
const IDLE_SWEEP_INTERVAL: Duration = Duration::from_millis(500);

// An operation and its typed reply travel together. Scope admission can fail before the
// operation runs, so each caller gets the same admission result on its own reply channel.
type ScopedCall = Box<dyn FnOnce(Result<&mut ActorState, VaultError>, u64) + Send>;

enum ActorCommand {
    Run(ScopedCall),
    Ipc {
        request: IpcRequest,
        reply: SyncSender<IpcResponse>,
    },
    CheckWithToken { token: CheckToken, text: Zeroizing<String>, reply: SyncSender<IpcResponse> },
    AttachRuGuard { guard: RuGuardClient, token: ContourToken },
    ContourRpc { token: ContourToken, op: ContourRpcOp, reply: SyncSender<ContourRpcReply> },
    Stop,
}

impl ActorCommand {
    fn run<T: Send + 'static>(
        reply: SyncSender<T>,
        op: impl FnOnce(Result<&mut ActorState, VaultError>, u64) -> T + Send + 'static,
    ) -> Self {
        Self::Run(Box::new(move |state, now| {
            let _sent = reply.send(op(state, now));
        }))
    }
}

/// Cloneable message-passing client to the single-owner RAM session actor.
#[derive(Debug, Clone)]
pub struct SessionClient {
    tx: Sender<(SessionScope, ActorCommand)>,
    scope: SessionScope,
}

impl SessionClient {
    /// Ingests one chronological capture with its observed child termination.
    pub fn ingest_command_output(
        &self,
        raw_output: String,
        termination: IpcTermination,
        truncated: bool,
    ) -> Result<CommandIngestResult, ProxyError> {
        self.ingest_capture(CommandCapture {
            raw_output,
            termination,
            truncated,
        })
    }

    pub(super) fn ingest_capture(
        &self,
        capture: CommandCapture,
    ) -> Result<CommandIngestResult, ProxyError> {
        self.call(move |state, now| state?.ingest_command(&capture, now))?
    }

    /// Bind all vault, HTTP and IPC operations on this client to one namespace.
    pub fn with_scope(&self, scope: SessionScope) -> Self {
        Self {
            tx: self.tx.clone(),
            scope,
        }
    }

    fn send(&self, cmd: ActorCommand) -> Result<(), ProxyError> {
        self.tx
            .send((self.scope.clone(), cmd))
            .map_err(|_| ProxyError::ActorClosed)
    }

    fn request<T>(
        &self,
        command: impl FnOnce(SyncSender<T>) -> ActorCommand,
    ) -> Result<T, ProxyError> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.send(command(reply))?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)
    }

    fn call<T: Send + 'static>(
        &self,
        op: impl FnOnce(Result<&mut ActorState, VaultError>, u64) -> T + Send + 'static,
    ) -> Result<T, ProxyError> {
        self.request(|reply| ActorCommand::run(reply, op))
    }

    /// Stores raw bytes in the single-owner vault (zeroized transit buffer) and returns its handle.
    pub fn vault_put(&self, kind: RefKind, raw: &[u8]) -> Result<RefHandle, VaultError> {
        let raw = Zeroizing::new(raw.to_vec());
        self.call(move |state, now| state?.vault.put(kind, &raw, now))
            .map_err(closed_vault)?
    }

    /// Resolves ONLY clean non-secret handles from the single-owner vault.
    pub fn vault_resolve_clean(&self, handle: &RefHandle) -> Result<Vec<u8>, VaultError> {
        let handle = handle.clone();
        self.call(move |state, now| state?.resolve_clean(&handle, now).map(<[u8]>::to_vec))
            .map_err(closed_vault)?
    }

    /// Structurally redacts an outbound JSON HTTP body.
    pub fn redact_json_body(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let body = Zeroizing::new(body);
        self.call(move |state, now| state?.redact_json(&body, now))?
    }

    /// Redacts a plain UTF-8 text outbound HTTP body.
    pub fn redact_text_body(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let body = Zeroizing::new(body);
        self.call(move |state, now| {
            let state = state?;
            let text = std::str::from_utf8(&body)
                .map_err(|_| ProxyError::InvalidHttp("non-UTF8 text request body".into()))?;
            Ok(state.outbound(text, now)?.into_bytes())
        })?
    }

    /// Structurally rehydrates clean handles in a JSON response body.
    pub fn rehydrate_json_clean(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        self.call(move |state, now| {
            let state = state?;
            rehydrate_json_body(&body, &mut |text| Ok(state.rehydrate(text, now)?))
        })?
    }

    /// Rehydrates clean handles in a plain UTF-8 text response body.
    pub fn rehydrate_text_clean(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        self.call(move |state, now| {
            let state = state?;
            match std::str::from_utf8(&body) {
                Ok(text) => Ok(state.rehydrate(text, now)?.into_bytes()),
                Err(_) => Ok(body),
            }
        })?
    }

    /// Dispatches a typed local IPC request to the session actor.
    pub fn handle_ipc(&self, request: IpcRequest) -> Result<IpcResponse, ProxyError> {
        self.request(|reply| ActorCommand::Ipc { request, reply })
    }

    /// Runs a narrow `CheckVaultLeaks` check authenticated by a validated `check-only` token.
    pub fn check_with_token(&self, token: CheckToken, text: String) -> Result<IpcResponse, ProxyError> {
        let text = Zeroizing::new(text);
        self.request(|reply| ActorCommand::CheckWithToken { token, text, reply })
    }

    /// Requests legacy shutdown when this client is the sole namespace.
    pub fn stop(&self) {
        let _ignored = self.handle_ipc(IpcRequest::Shutdown);
    }
}

/// Owns the dedicated session actor thread and joins/burns cleanly on drop.
pub struct SessionDaemon {
    clock: MonotonicClock,
    last_activity: Arc<AtomicU64>,
    client: SessionClient,
    join: Option<JoinHandle<()>>,
}

impl SessionDaemon {
    /// Spawns a new single-owner RAM session actor thread with idle monotonic TTL sweeps.
    pub fn spawn(
        vault_cfg: VaultConfig,
        scan_policy: ScanPolicy,
        spin_cfg: AntiSpinConfig,
    ) -> Result<Self, ProxyError> {
        let mut sessions = Sessions::new(vault_cfg, scan_policy, spin_cfg)?;
        let (tx, rx) = mpsc::channel();
        let clock = MonotonicClock::new();
        let last_activity = Arc::new(AtomicU64::new(clock.now_ms()));
        let activity = Arc::clone(&last_activity);
        let join = thread::Builder::new()
            .name("broxy-session-actor".to_string())
            .spawn(move || {
                loop {
                    let incoming = rx.recv_timeout(IDLE_SWEEP_INTERVAL);
                    let now = clock.now_ms();
                    sessions.sweep(now);
                    match incoming {
                        Ok((scope, cmd)) => {
                            activity.store(now, Ordering::Relaxed);
                            if !sessions.dispatch(scope, cmd, now) {
                                break;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => (),
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .map_err(|err| ProxyError::Io(err.to_string()))?;

        Ok(Self {
            client: SessionClient {
                tx,
                scope: SessionScope::DefaultLegacy,
            },
            join: Some(join),
            clock,
            last_activity,
        })
    }

    /// Monotonic activity age, or None when the actor has stopped. Polling leaves it idle.
    #[must_use]
    pub fn idle_ms(&self) -> Option<u64> {
        let join = self.join.as_ref()?;
        if join.is_finished() { return None; }
        Some(self.clock.now_ms().saturating_sub(self.last_activity.load(Ordering::Relaxed)))
    }

    /// Returns a cloneable client handle to this session actor.
    #[must_use]
    pub fn client(&self) -> SessionClient {
        self.client.clone()
    }

    /// Stops the actor thread, burning all vaulted memory before returning.
    pub fn shutdown(self) {
        drop(self);
    }
}

impl Drop for SessionDaemon {
    fn drop(&mut self) {
        let _stop = self.client.send(ActorCommand::Stop);
        if let Some(handle) = self.join.take() {
            let _joined = handle.join();
        }
    }
}

struct ActorState {
    idle_until: u64,
    log_budget: LogBudget,
    vault: Vault,
    logs: LogStore,
    log_seq: u32,
    spin: AntiSpinDetector,
    leak_check: state::LeakCheckBudget,
    engine: Arc<ScannerEngine>,
    policy: ScanPolicy,
    digest_cfg: DigestConfig,
}

/// One actor owns all namespaces. The scanner tables are immutable and shared.
struct Sessions {
    last_namespace: u32,
    states: HashMap<SessionScope, ActorState>,
    check_tokens: HashMap<CheckToken, sessions::IssuedCheckToken>,
    attached_ru: Option<ru_bridge::AttachedRuGuard>,
    settings: SessionSettings,
}

struct SessionSettings {
    vault_cfg: VaultConfig,
    log_cfg: LogStoreConfig,
    policy: ScanPolicy,
    spin_cfg: AntiSpinConfig,
    engine: Arc<ScannerEngine>,
}

const MAX_SCOPED_SESSIONS: usize = 256;

/// Within a single owner, LogStore evicts FIFO. Siblings' entries and bytes are reserved.
struct LogBudget {
    limits: LogStoreConfig,
    sibling_entries: usize,
    sibling_bytes: usize,
}

fn closed_vault(_: ProxyError) -> VaultError { VaultError::NotFound("session actor closed".into()) }
fn ipc_error(err: impl std::fmt::Display) -> IpcResponse { IpcResponse::Error { message: err.to_string() } }
fn text_reply(result: Result<String, impl std::fmt::Display>) -> IpcResponse {
    match result { Ok(text) => IpcResponse::Text { text }, Err(err) => ipc_error(err) }
}
fn normalize_missing(error: VaultError) -> VaultError {
    if matches!(error, VaultError::NotFound(_)) { VaultError::NotFound("unknown handle".into()) } else { error }
}
fn log_error(error: LogZoomError) -> LogZoomError {
    if matches!(error, LogZoomError::NotFound(_)) { LogZoomError::NotFound("unknown handle".into()) } else { error }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod model_tests;
