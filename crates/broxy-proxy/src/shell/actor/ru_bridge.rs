//! Bridges [`super::SessionClient`] to an attached [`RuGuardClient`] under one atomic
//! `burn` lifecycle and owner-only `ContourToken` RPC authentication (`P0-07`).

use std::collections::HashSet;

use broxy_vault::{SessionScope, SinkId, Zeroizing};

use crate::domain::error::ProxyError;
use crate::domain::ipc::{ContourRpcOp, ContourRpcReply, ContourToken};
use crate::shell::ru_guard::RuGuardClient;
use crate::shell::ru_guard::residual::CloudFormat;

use super::{ActorCommand, SessionClient};

pub(in crate::shell) enum RuFinalStep {
    ScanText(RuGuardClient),
    AlreadyScanned(CloudFormat, HashSet<String>),
}

pub(super) struct AttachedRuGuard {
    pub(super) scope: SessionScope,
    pub(super) guard: RuGuardClient,
    pub(super) token: ContourToken,
}

impl SessionClient {
    /// Check the separate, scope-bound scanner vault on the actual outbound bytes.
    pub(in crate::shell) fn finish_ru_outbound(
        &self,
        body: Vec<u8>,
        step: RuFinalStep,
    ) -> Result<Vec<u8>, ProxyError> {
        let mut wire = Zeroizing::new(body);
        self.call(move |state, now| {
            let state = state?;
            let (format, approved_visual) = match step {
                RuFinalStep::AlreadyScanned(format, approved) => (format, approved),
                RuFinalStep::ScanText(guard) => {
                    let text = std::str::from_utf8(&wire)
                        .map_err(|_| ProxyError::InvalidHttp("invalid RU text encoding".into()))?;
                    let output = state.outbound(text, now)?;
                    if output != text {
                        wire = Zeroizing::new(guard.check_final_text(output.into_bytes())?);
                    }
                    (CloudFormat::Text, HashSet::new())
                }
            };
            state.vault.ensure_active()?;
            format.inspect_with_exclusions(&wire, &approved_visual, |text| {
                if state.vault.detect_tainted_leak_lines(text, now).is_empty() {
                    Ok(())
                } else {
                    Err(ProxyError::ResidualPii)
                }
            })?;
            Ok(std::mem::take(&mut *wire))
        })?
    }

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
            .and_then(|b| {
                String::from_utf8(b).map_err(|_| ProxyError::InvalidHttp("non-utf8".into()))
            }),
        ContourRpcOp::RedactText { body } => bound
            .guard
            .redact_contour_text(body.into_bytes())
            .and_then(|(b, _)| {
                String::from_utf8(b).map_err(|_| ProxyError::InvalidHttp("non-utf8".into()))
            }),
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
