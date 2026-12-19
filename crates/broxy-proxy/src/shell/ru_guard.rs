//! Single-owner, zero-Mutex actor executing live RU-152FZ / 323-ФЗ outbound redaction,
//! Gate-2 Unix-socket fail-closed verification, append-only `SemanticToken` micro-tokenization,
//! and strictly sink-bound local rehydration (`ScopedResolveCap`).

use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};

use broxy_medical::{ClinicalDate, TimelineAnchor};
use broxy_ru_pii::{AuditDay, RuEntityKind, RuPiiSession, SessionDictionaryBuilder};
use broxy_vault::{MonotonicClock, SinkId, SinkPolicy, Vault, VaultConfig};

use crate::domain::error::ProxyError;
use crate::domain::ru_guard::{RuGuardConfig, SessionTokenAliaser};

mod pipeline;
use pipeline::ActorState;

enum RuGuardCmd {
    RedactJson {
        body: Vec<u8>,
        reply: Sender<Result<Vec<u8>, ProxyError>>,
    },
    RedactText {
        body: Vec<u8>,
        reply: Sender<Result<Vec<u8>, ProxyError>>,
    },
    DecodeJson {
        body: Vec<u8>,
        reply: Sender<Result<Vec<u8>, ProxyError>>,
    },
    DecodeText {
        body: Vec<u8>,
        reply: Sender<Result<Vec<u8>, ProxyError>>,
    },
    RehydrateForSink {
        text: String,
        sink: SinkId,
        reply: Sender<Result<String, ProxyError>>,
    },
    AuditJson {
        reply: Sender<Result<String, ProxyError>>,
    },
    Shutdown,
}

/// Cloneable client handle to the single-owner RU-152FZ / 323-ФЗ guard actor.
#[derive(Clone)]
pub struct RuGuardClient {
    tx: Sender<RuGuardCmd>,
}

/// Owns the dedicated RU-152FZ guard thread, RAM Vault, declension dict, and alias ledger.
pub struct RuGuardActor {
    client: RuGuardClient,
    join: Option<JoinHandle<()>>,
}

impl RuGuardActor {
    /// Spawns a new single-owner RU-152FZ guard actor with its own `mlock`+`zeroize` Vault.
    pub fn spawn(cfg: RuGuardConfig, vault_cfg: VaultConfig) -> Result<Self, ProxyError> {
        let mut sinks = Vec::with_capacity(cfg.authorized_sinks.len());
        for raw in &cfg.authorized_sinks {
            let sink = SinkId::parse(raw)
                .map_err(|e| ProxyError::InvalidHttp(format!("invalid sink id `{raw}`: {e}")))?;
            sinks.push(sink);
        }
        let vault = Vault::new(vault_cfg)?.with_sink_policy(SinkPolicy::from_allowed(sinks));
        let mut dict_builder = SessionDictionaryBuilder::new();
        for (kind, text) in &cfg.dictionary_entities {
            match kind {
                RuEntityKind::OrgOoo
                | RuEntityKind::OrgAo
                | RuEntityKind::OrgIp
                | RuEntityKind::OrgOther => {
                    let _b = dict_builder
                        .add_organization(text)
                        .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
                }
                RuEntityKind::PersonName
                | RuEntityKind::EmployeeName
                | RuEntityKind::PatientName
                | RuEntityKind::InnPerson
                | RuEntityKind::InnOrg
                | RuEntityKind::Snils
                | RuEntityKind::Ogrn
                | RuEntityKind::Ogrnip
                | RuEntityKind::Kpp
                | RuEntityKind::Bik
                | RuEntityKind::BankAccountSettlement
                | RuEntityKind::BankAccountCorrespondent
                | RuEntityKind::BankCardMir
                | RuEntityKind::BankCardVisa
                | RuEntityKind::BankCardMastercard
                | RuEntityKind::PassportRf
                | RuEntityKind::PassportDeptCode
                | RuEntityKind::PhoneRf
                | RuEntityKind::OmsPolicy
                | RuEntityKind::CadastralNumber
                | RuEntityKind::AddressRf
                | RuEntityKind::BirthDate => {
                    let _b = dict_builder
                        .add_person(*kind, text)
                        .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
                }
            }
        }
        let dict = dict_builder
            .build()
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        let day = AuditDay::from_ymd(2026, 12, 19)
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        let anchor_date = ClinicalDate::new(2026, 1, 1)
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        let state = ActorState {
            session: RuPiiSession::new(vault, dict),
            aliaser: SessionTokenAliaser::new(),
            cfg,
            clock: MonotonicClock::new(),
            day,
            anchor: TimelineAnchor::new(anchor_date),
        };

        let (tx, rx) = mpsc::channel::<RuGuardCmd>();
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
    pub fn redact_outbound_json(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(RuGuardCmd::RedactJson { body, reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }

    pub fn redact_outbound_text(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(RuGuardCmd::RedactText { body, reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }

    pub fn decode_inbound_json(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(RuGuardCmd::DecodeJson { body, reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }

    pub fn decode_inbound_text(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(RuGuardCmd::DecodeText { body, reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }

    pub fn rehydrate_for_sink(&self, text: String, sink: SinkId) -> Result<String, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(RuGuardCmd::RehydrateForSink { text, sink, reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }

    pub fn audit_report_json(&self) -> Result<String, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(RuGuardCmd::AuditJson { reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }
}

fn run_actor(rx: mpsc::Receiver<RuGuardCmd>, mut state: ActorState) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            RuGuardCmd::RedactJson { body, reply } => {
                let _sent = reply.send(state.redact_json(&body));
            }
            RuGuardCmd::RedactText { body, reply } => {
                let _sent = reply.send(state.redact_text(&body));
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
            RuGuardCmd::AuditJson { reply } => {
                let _sent = reply.send(state.audit_json());
            }
            RuGuardCmd::Shutdown => break,
        }
    }
}
