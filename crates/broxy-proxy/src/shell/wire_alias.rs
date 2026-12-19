//! Single-owner, zero-Mutex actor managing strictly append-only prompt-cache-stable
//! wire micro-tokens (`@O1`, `@P1`, `@H1`, ...) across a live proxy session.

use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};

use broxy_wire_opt::AppendOnlyAliaser;

use crate::domain::error::ProxyError;
use crate::domain::json_walk::rehydrate_json_body;
use crate::domain::ru_egress::alias_kind_for_ref;

enum WireCmd {
    EncodeJson {
        body: Vec<u8>,
        reply: Sender<Result<Vec<u8>, ProxyError>>,
    },
    EncodeText {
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
    Shutdown,
}

/// Cloneable client handle to the single-owner append-only wire alias actor.
#[derive(Clone)]
pub(crate) struct WireAliasClient {
    tx: Sender<WireCmd>,
}

/// Owns the dedicated append-only alias actor thread for the lifetime of a proxy server.
pub(crate) struct WireAliasActor {
    client: WireAliasClient,
    join: Option<JoinHandle<()>>,
}

impl WireAliasActor {
    pub(crate) fn spawn() -> Result<Self, ProxyError> {
        let (tx, rx) = mpsc::channel::<WireCmd>();
        let join = thread::Builder::new()
            .name("broxy-wire-alias".to_string())
            .spawn(move || run_actor(rx))
            .map_err(|err| ProxyError::Io(err.to_string()))?;
        Ok(Self {
            client: WireAliasClient { tx },
            join: Some(join),
        })
    }

    pub(crate) fn client(&self) -> WireAliasClient {
        self.client.clone()
    }

    pub(crate) fn shutdown(&mut self) {
        let _sent = self.client.tx.send(WireCmd::Shutdown);
        if let Some(handle) = self.join.take() {
            let _joined = handle.join();
        }
    }
}

impl Drop for WireAliasActor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl WireAliasClient {
    pub(crate) fn encode_json(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(WireCmd::EncodeJson { body, reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }

    pub(crate) fn encode_text(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(WireCmd::EncodeText { body, reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }

    pub(crate) fn decode_json(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(WireCmd::DecodeJson { body, reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }

    pub(crate) fn decode_text(&self, body: Vec<u8>) -> Result<Vec<u8>, ProxyError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(WireCmd::DecodeText { body, reply })
            .map_err(|_| ProxyError::ActorClosed)?;
        rx.recv().map_err(|_| ProxyError::ActorClosed)?
    }
}

fn run_actor(rx: mpsc::Receiver<WireCmd>) {
    let mut aliaser = AppendOnlyAliaser::new();
    let mut turn: u32 = 0;

    while let Ok(cmd) = rx.recv() {
        match cmd {
            WireCmd::EncodeJson { body, reply } => {
                turn = turn.saturating_add(1);
                let result = rehydrate_json_body(&body, &mut |text| {
                    aliaser
                        .encode_text(text, alias_kind_for_ref, turn)
                        .map_err(|e| ProxyError::InvalidHttp(e.to_string()))
                });
                let _sent = reply.send(result);
            }
            WireCmd::EncodeText { body, reply } => {
                turn = turn.saturating_add(1);
                let result = match std::str::from_utf8(&body) {
                    Ok(text) => aliaser
                        .encode_text(text, alias_kind_for_ref, turn)
                        .map(String::into_bytes)
                        .map_err(|e| ProxyError::InvalidHttp(e.to_string())),
                    Err(_) => Ok(body),
                };
                let _sent = reply.send(result);
            }
            WireCmd::DecodeJson { body, reply } => {
                let result = rehydrate_json_body(&body, &mut |text| Ok(aliaser.decode_text(text)));
                let _sent = reply.send(result);
            }
            WireCmd::DecodeText { body, reply } => {
                let result = match std::str::from_utf8(&body) {
                    Ok(text) => Ok(aliaser.decode_text(text).into_bytes()),
                    Err(_) => Ok(body),
                };
                let _sent = reply.send(result);
            }
            WireCmd::Shutdown => break,
        }
    }
}
