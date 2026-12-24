//! Single-owner, zero-Mutex, bounded-backpressure actor executing live RU-152FZ / 323-ФЗ
//! closed-world cloud redaction, `broxy.gate2.v1` verification, append-only micro-tokenization,
//! atomic `burn_and_reseed`, and strictly sink-bound local rehydration (`ScopedResolveCap`).

use std::collections::HashSet;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};

use broxy_ru_pii::RuPiiSession;
use broxy_vault::{MonotonicClock, SinkId, SinkPolicy, Vault, VaultConfig, Zeroizing};

use crate::domain::error::ProxyError;
use crate::domain::ru_guard::RuGuardConfig;
use crate::domain::session_alias::SessionTokenAliaser;
use crate::domain::visual_proto::VisualReplyContext;

mod envelope_walk;
mod gate2_io;
mod json_pipeline;
mod pipeline;
pub(super) mod residual;
mod visual_io;
mod visual_policy;
mod visual_walk;
pub use gate2_io::{probe_gate2_v1_socket, verify_gate2_socket_security};
use pipeline::{ActorState, RedactSurface};
use residual::CloudFormat;
pub use visual_io::{verify_visual_peer_credentials, verify_visual_socket_security};
pub(in crate::shell) use visual_walk::redact_json_with_visual_sidecar;

const GUARD_QUEUE_CAPACITY: usize = 64;

enum RuGuardCmd {
    RedactJson {
        body: Zeroizing<Vec<u8>>,
        surface: RedactSurface,
        pre_approved: Option<HashSet<String>>,
        reply: SyncSender<Result<(Vec<u8>, VisualReplyContext), ProxyError>>,
    },
    RedactText {
        body: Zeroizing<Vec<u8>>,
        surface: RedactSurface,
        reply: SyncSender<Result<(Vec<u8>, bool), ProxyError>>,
    },
    CheckText {
        body: Zeroizing<Vec<u8>>,
        reply: SyncSender<Result<Vec<u8>, ProxyError>>,
    },
    DecodeJson {
        body: Vec<u8>,
        reply: SyncSender<Result<Vec<u8>, ProxyError>>,
    },
    DecodeText {
        body: Vec<u8>,
        reply: SyncSender<Result<Vec<u8>, ProxyError>>,
    },
    RehydrateForSink {
        text: String,
        sink: SinkId,
        reply: SyncSender<Result<String, ProxyError>>,
    },
    BurnAndReseed {
        reply: SyncSender<Result<usize, ProxyError>>,
    },
    AuditJson {
        reply: SyncSender<Result<String, ProxyError>>,
    },
    Shutdown,
}

/// Cloneable client handle to the bounded, single-owner RU-152FZ / 323-ФЗ guard actor.
#[derive(Clone)]
pub struct RuGuardClient {
    tx: SyncSender<RuGuardCmd>,
}

/// Owns the dedicated RU-152FZ guard thread, RAM Vault, declension dict, and alias ledger.
pub struct RuGuardActor {
    client: RuGuardClient,
    join: Option<JoinHandle<()>>,
}

impl RuGuardActor {
    /// Spawns a single-owner RU-152FZ guard actor with its `mlock`+`zeroize` Vault and bounded queue.
    pub fn spawn(cfg: RuGuardConfig, vault_cfg: VaultConfig) -> Result<Self, ProxyError> {
        let mut sinks = Vec::with_capacity(cfg.authorized_sinks.len());
        for raw in &cfg.authorized_sinks {
            let sink = SinkId::parse(raw)
                .map_err(|e| ProxyError::InvalidHttp(format!("invalid sink id `{raw}`: {e}")))?;
            sinks.push(sink);
        }
        let vault = Vault::new(vault_cfg)?.with_sink_policy(SinkPolicy::from_allowed(sinks));
        let dict = envelope_walk::build_dictionary(&cfg.dictionary_entities)?;
        let clinical_seed = envelope_walk::fresh_random_seed()?;
        let state = ActorState {
            session: RuPiiSession::new(vault, dict),
            aliaser: SessionTokenAliaser::new(),
            cfg,
            clock: MonotonicClock::new(),
            clinical_seed,
            episode_seq: 0,
        };

        let (tx, rx) = mpsc::sync_channel::<RuGuardCmd>(GUARD_QUEUE_CAPACITY);
        let join = thread::Builder::new()
            .name("broxy-ru-guard".to_string())
            .spawn(move || run_actor(rx, state))
            .map_err(|e| ProxyError::Io(e.to_string()))?;
        Ok(Self {
            client: RuGuardClient { tx },
            join: Some(join),
        })
    }

    #[must_use]
    pub fn client(&self) -> RuGuardClient {
        self.client.clone()
    }

    pub fn shutdown(&mut self) {
        let _sent = self.client.tx.send(RuGuardCmd::Shutdown);
        if let Some(handle) = self.join.take() {
            let _joined = handle.join();
        }
    }
}

impl Drop for RuGuardActor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl RuGuardClient {
    fn dispatch<T>(
        &self,
        build: impl FnOnce(SyncSender<Result<T, ProxyError>>) -> RuGuardCmd,
    ) -> Result<T, ProxyError> {
        let (reply, rx) = mpsc::sync_channel(1);
        match self.tx.try_send(build(reply)) {
            Ok(()) => rx.recv().map_err(|_| ProxyError::ActorClosed)?,
            Err(TrySendError::Full(_)) => Err(ProxyError::ServiceUnavailable(
                "RU guard backpressure limit reached".into(),
            )),
            Err(TrySendError::Disconnected(_)) => Err(ProxyError::ActorClosed),
        }
    }

    /// Outbound cloud JSON redaction returning `(wire_bytes, per_request_visual_ctx)`.
    pub fn redact_outbound_json_scoped(
        &self,
        body: Vec<u8>,
    ) -> Result<(Vec<u8>, VisualReplyContext), ProxyError> {
        self.dispatch(|reply| RuGuardCmd::RedactJson {
            body: Zeroizing::new(body),
            surface: RedactSurface::CloudEgress,
            pre_approved: None,
            reply,
        })
    }

    /// Outbound cloud JSON redaction using visual attachments already sanitized & approved.
    pub(in crate::shell) fn redact_outbound_json_pre_sanitized(
        &self,
        body: Vec<u8>,
        approved: HashSet<String>,
    ) -> Result<Vec<u8>, ProxyError> {
        self.dispatch(|reply| RuGuardCmd::RedactJson {
            body: Zeroizing::new(body),
            surface: RedactSurface::CloudEgress,
            pre_approved: Some(approved),
            reply,
        })
        .map(|(wire, _ctx)| wire)
    }

    /// Outbound cloud JSON redaction (blocks multimodal attachments, enforces StrictDrop on chat,
    /// injects cached primer). Drops any per-request visual alias context immediately.
    pub fn redact_outbound_json(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        self.redact_outbound_json_scoped(body)
            .map(|(wire, _ctx)| wire)
    }

    /// Outbound cloud text redaction (CP1251/UTF-8, bank exchange, StrictDrop/Gate2).
    pub fn redact_outbound_text(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        self.dispatch(|reply| RuGuardCmd::RedactText {
            body: Zeroizing::new(body),
            surface: RedactSurface::CloudEgress,
            reply,
        })
        .map(|(bytes, _)| bytes)
    }

    /// Recheck only when the generic scanner changed an already guarded text body.
    pub(super) fn check_final_text(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        self.dispatch(|reply| RuGuardCmd::CheckText {
            body: Zeroizing::new(body),
            reply,
        })
    }

    /// Local contour JSON response redaction (1C/MIS/SQL -> agent, without LLM primer injection).
    pub fn redact_contour_json(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        self.dispatch(|reply| RuGuardCmd::RedactJson {
            body: Zeroizing::new(body),
            surface: RedactSurface::ContourResponse,
            pre_approved: None,
            reply,
        })
        .map(|(wire, _ctx)| wire)
    }

    /// Local contour text response redaction returning `(utf8_bytes, transcoded_from_cp1251)`.
    pub fn redact_contour_text(&self, body: Vec<u8>) -> Result<(Vec<u8>, bool), ProxyError> {
        self.dispatch(|reply| RuGuardCmd::RedactText {
            body: Zeroizing::new(body),
            surface: RedactSurface::ContourResponse,
            reply,
        })
    }

    pub fn decode_inbound_json(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        self.dispatch(|reply| RuGuardCmd::DecodeJson { body, reply })
    }

    pub fn decode_inbound_text(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        self.dispatch(|reply| RuGuardCmd::DecodeText { body, reply })
    }

    pub fn rehydrate_for_sink(&self, text: String, sink: SinkId) -> Result<String, ProxyError> {
        self.dispatch(|reply| RuGuardCmd::RehydrateForSink { text, sink, reply })
    }

    /// Synchronously burns vaulted PII, dictionary, alias ledger, and clinical seed.
    pub fn burn_and_reseed(&self) -> Result<usize, ProxyError> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(RuGuardCmd::BurnAndReseed { reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }

    pub fn audit_report_json(&self) -> Result<String, ProxyError> {
        self.dispatch(|reply| RuGuardCmd::AuditJson { reply })
    }

    #[cfg(test)]
    pub(in crate::shell) fn saturated_for_test() -> (Self, SaturatedGuardHold) {
        let (tx, rx) = mpsc::sync_channel::<RuGuardCmd>(GUARD_QUEUE_CAPACITY);
        for _ in 0..GUARD_QUEUE_CAPACITY {
            let (reply, _r) = mpsc::sync_channel(1);
            let _ = tx.try_send(RuGuardCmd::AuditJson { reply });
        }
        (Self { tx }, SaturatedGuardHold(rx))
    }
}

#[cfg(test)]
pub(in crate::shell) struct SaturatedGuardHold(mpsc::Receiver<RuGuardCmd>);

#[cfg(test)]
impl SaturatedGuardHold {
    pub(in crate::shell) fn drain_count(&self) -> usize {
        self.0.try_iter().count()
    }
}

fn run_actor(rx: mpsc::Receiver<RuGuardCmd>, mut state: ActorState) {
    let no_visual = HashSet::new();
    while let Ok(cmd) = rx.recv() {
        match cmd {
            RuGuardCmd::RedactJson {
                body,
                surface,
                pre_approved,
                reply,
            } => {
                let result =
                    state
                        .redact_json(&body, surface, pre_approved)
                        .and_then(|(wire, approved, visual_ctx)| {
                            let checked =
                                state.finish_body(wire, surface, CloudFormat::Json, &approved)?;
                            Ok((checked, visual_ctx))
                        });
                let _sent = reply.send(result);
            }
            RuGuardCmd::RedactText {
                body,
                surface,
                reply,
            } => {
                let result = state
                    .redact_text(&body, surface)
                    .and_then(|(wire, transcoded)| {
                        let checked =
                            state.finish_body(wire, surface, CloudFormat::Text, &no_visual)?;
                        Ok((checked, transcoded))
                    });
                let _sent = reply.send(result);
            }
            RuGuardCmd::CheckText { mut body, reply } => {
                let result = state.check_wire(&body, CloudFormat::Text, &no_visual);
                let _sent = reply.send(result.map(|()| std::mem::take(&mut *body)));
            }
            RuGuardCmd::DecodeJson { body, reply } => {
                let _sent = reply.send(state.decode_json(&body));
            }
            RuGuardCmd::DecodeText { body, reply } => {
                let _sent = reply.send(state.decode_text(&body));
            }
            RuGuardCmd::RehydrateForSink { text, sink, reply } => {
                let _sent = reply.send(state.rehydrate_for_sink(&text, &sink));
            }
            RuGuardCmd::BurnAndReseed { reply } => {
                let _sent = reply.send(state.burn_and_reseed());
            }
            RuGuardCmd::AuditJson { reply } => {
                let _sent = reply.send(state.audit_json());
            }
            RuGuardCmd::Shutdown => break,
        }
    }
}
