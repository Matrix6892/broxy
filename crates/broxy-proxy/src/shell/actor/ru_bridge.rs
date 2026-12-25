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
    scope: SessionScope,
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
        self.request(|reply| ActorCommand::AttachRuGuard {
            guard,
            token,
            reply,
        })?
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
    attached: &[AttachedRuGuard],
    scope: &SessionScope,
    token: &ContourToken,
    op: ContourRpcOp,
) -> ContourRpcReply {
    let Some(bound) = attached
        .iter()
        .find(|b| &b.scope == scope && b.token.ct_eq(token))
    else {
        return ContourRpcReply::Error {
            message: "invalid contour bearer token".into(),
        };
    };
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

// A listener outlives idle vault entries. Keep the binding until the guard
// thread exits, so even the first burn after TTL still reaches that guard.
impl super::Sessions {
    pub(super) fn attach(
        &mut self,
        scope: SessionScope,
        guard: RuGuardClient,
        token: ContourToken,
    ) -> Result<(), ProxyError> {
        if let Some(binding) = self
            .attached_ru
            .iter_mut()
            .find(|b| b.guard.same_actor(&guard))
        {
            if binding.scope != scope {
                return Err(ProxyError::IpcProtocol("RU guard already bound".into()));
            }
            binding.token = token;
            return Ok(());
        }
        if self.attached_ru.len() > super::MAX_SCOPED_SESSIONS {
            return Err(ProxyError::ServiceUnavailable(
                "RU guard capacity reached".into(),
            ));
        }
        self.attached_ru.push(AttachedRuGuard {
            scope,
            guard,
            token,
        });
        Ok(())
    }

    // Multiple listeners can deliberately share one namespace. Reset every
    // attached guard in that namespace before releasing its linkage state.
    pub(super) fn burn_ru(&self, scope: &SessionScope) -> Result<usize, ProxyError> {
        let mut total = 0usize;
        for binding in &self.attached_ru {
            if &binding.scope == scope {
                total = total.saturating_add(binding.guard.burn_and_reseed()?);
            }
        }
        Ok(total)
    }
}
