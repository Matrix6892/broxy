//! Bridges [`super::SessionClient`] to an attached [`RuGuardClient`] under one atomic
//! `burn` lifecycle and owner-only `ContourToken` RPC authentication (`P0-07`).

use broxy_vault::SinkId;

use crate::domain::error::ProxyError;
use crate::domain::ipc::{ContourRpcOp, ContourRpcReply, ContourToken};
use crate::shell::ru_guard::RuGuardClient;

use super::{ActorCommand, SessionClient};

pub(super) struct AttachedRuGuard {
    pub(super) guard: RuGuardClient,
    pub(super) token: ContourToken,
}

impl SessionClient {
    /// Attaches the authoritative [`RuGuardClient`] and its owner-only [`ContourToken`] to this
    /// session daemon so `IpcRequest::Burn` atomically wipes both vaults and aliases together.
    pub fn attach_ru_guard(
        &self,
        guard: RuGuardClient,
        token: ContourToken,
    ) -> Result<(), ProxyError> {
        self.send(ActorCommand::AttachRuGuard { guard, token })
    }

    /// Executes an owner-only contour RPC frame verified against the daemon's [`ContourToken`].
    pub fn dispatch_contour_rpc(
        &self,
        token: ContourToken,
        op: ContourRpcOp,
    ) -> Result<ContourRpcReply, ProxyError> {
        self.request(|reply| ActorCommand::ContourRpc { token, op, reply })
    }
}

pub(super) fn execute_contour_rpc(
    attached: Option<&AttachedRuGuard>,
    token: &ContourToken,
    op: ContourRpcOp,
) -> ContourRpcReply {
    let Some(bound) = attached else {
        return ContourRpcReply::Error {
            message: "no RU contour guard attached to this daemon".into(),
        };
    };
    if !bound.token.ct_eq(token) {
        return ContourRpcReply::Error {
            message: "invalid contour bearer token".into(),
        };
    }
    let result: Result<String, ProxyError> = match op {
        ContourRpcOp::RedactJson { body } => bound
            .guard
            .redact_contour_json(body.into_bytes())
            .and_then(|b| String::from_utf8(b).map_err(|_| ProxyError::InvalidHttp("non-utf8".into()))),
        ContourRpcOp::RedactText { body } => bound
            .guard
            .redact_contour_text(body.into_bytes())
            .and_then(|(b, _)| String::from_utf8(b).map_err(|_| ProxyError::InvalidHttp("non-utf8".into()))),
        ContourRpcOp::RehydrateForSink { sink, text } => match SinkId::parse(&sink) {
            Ok(sink_id) => bound.guard.rehydrate_for_sink(text, sink_id),
            Err(e) => Err(ProxyError::InvalidHttp(e.to_string())),
        },
        ContourRpcOp::AuditJson => bound.guard.audit_report_json(),
    };
    match result {
        Ok(payload) => ContourRpcReply::Ok { payload },
        Err(err) => ContourRpcReply::Error {
            message: err.to_string(),
        },
    }
}
