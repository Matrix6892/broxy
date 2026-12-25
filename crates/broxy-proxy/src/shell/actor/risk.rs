//! Only the actor can turn an admitted SessionScope into a vault namespace.
//! The listener cannot select a scope from a header, cookie, or JSON field.
use super::{
    ActorCommand, ProxyError, SessionClient, SessionScope, Sessions, SyncSender, Zeroizing,
};
use crate::domain::session_risk::{RiskSummary, Verdict, turns::Turn};
use ring::rand::{SecureRandom, SystemRandom};

pub(super) enum Request {
    Observe(Vec<Turn>, SyncSender<Result<Verdict, ProxyError>>),
    Summary(SyncSender<Option<RiskSummary>>),
}

impl SessionClient {
    pub(in crate::shell) fn observe_risk(&self, turns: Vec<Turn>) -> Result<Verdict, ProxyError> {
        self.request(|tx| ActorCommand::Risk(Request::Observe(turns, tx)))?
    }

    /// Scope-local diagnostics for the trusted caller. Never exposed on the HTTP wire.
    pub fn session_risk_summary(&self) -> Result<Option<RiskSummary>, ProxyError> {
        self.request(|tx| ActorCommand::Risk(Request::Summary(tx)))
    }
}

impl Sessions {
    pub(super) fn dispatch_risk(&mut self, scope: SessionScope, req: Request, now: u64) {
        match req {
            Request::Summary(reply) => {
                let summary = self
                    .states
                    .get(&scope)
                    .and_then(|state| self.risk.summary(state.vault.namespace_id(), now));
                let _sent = reply.send(summary);
            }
            Request::Observe(turns, reply) => {
                let namespace = self
                    .access(scope, now)
                    .map(|state| state.vault.namespace_id())
                    .map_err(ProxyError::from);
                let _sent = reply.send(namespace.and_then(|id| self.observe(id, now, turns)));
            }
        }
    }

    fn observe(
        &mut self,
        namespace: u32,
        now: u64,
        turns: Vec<Turn>,
    ) -> Result<Verdict, ProxyError> {
        let mut salt = Zeroizing::new([0; 32]);
        SystemRandom::new().fill(salt.as_mut()).map_err(|_| {
            ProxyError::ServiceUnavailable("session risk entropy unavailable".into())
        })?;
        let acc = self
            .risk
            .access(namespace, now, *salt)
            .map_err(|reason| ProxyError::ServiceUnavailable(reason.into()))?;
        for turn in turns {
            let verdict = acc.observe_turn(&turn.role, &turn.text);
            if verdict != Verdict::Normal {
                return Ok(verdict);
            }
        }
        Ok(acc.summary().verdict)
    }
}
