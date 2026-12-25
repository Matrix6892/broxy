use super::*;

pub(super) struct IssuedCheckToken {
    scope: SessionScope,
    namespace: u32,
    generation: u16,
    expires_at_ms: u64,
}

impl Sessions {
    pub(super) fn new(
        vault_cfg: VaultConfig,
        policy: ScanPolicy,
        spin_cfg: AntiSpinConfig,
    ) -> Result<Self, ProxyError> {
        let log_cfg = LogStoreConfig {
            ttl_ms: vault_cfg.ttl_ms,
            ..LogStoreConfig::default()
        };
        Self::with_limits(vault_cfg, log_cfg, policy, spin_cfg)
    }

    pub(super) fn with_limits(
        vault_cfg: VaultConfig,
        log_cfg: LogStoreConfig,
        policy: ScanPolicy,
        spin_cfg: AntiSpinConfig,
    ) -> Result<Self, ProxyError> {
        let settings = SessionSettings {
            vault_cfg,
            log_cfg,
            policy,
            spin_cfg,
            engine: Arc::new(ScannerEngine::new()?),
        };
        let legacy = settings.state(0, Vault::new(vault_cfg)?);
        Ok(Self {
            last_namespace: 0,
            risk: crate::domain::session_risk::SessionRiskTable::new(
                std::num::NonZeroUsize::new(MAX_SCOPED_SESSIONS + 1)
                    .ok_or_else(|| ProxyError::Io("invalid session limit".into()))?,
                vault_cfg.ttl_ms,
                Default::default(),
            ),
            states: HashMap::from([(SessionScope::DefaultLegacy, legacy)]),
            check_tokens: HashMap::new(),
            attached_ru: Vec::new(),
            settings,
        })
    }

    fn state_for(&mut self, scope: SessionScope, now: u64) -> Result<&mut ActorState, VaultError> {
        let full = self.states.len() > MAX_SCOPED_SESSIONS;
        match self.states.entry(scope) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(_) if full => Err(VaultError::CapacityExceeded {
                limit: MAX_SCOPED_SESSIONS,
            }),
            Entry::Vacant(entry) => {
                let namespace = self
                    .last_namespace
                    .checked_add(1)
                    .and_then(std::num::NonZeroU32::new)
                    .ok_or(VaultError::CapacityExceeded {
                        limit: MAX_SCOPED_SESSIONS,
                    })?;
                let vault = Vault::new_scoped(self.settings.vault_cfg, namespace)?;
                self.last_namespace = namespace.get();
                Ok(entry.insert(self.settings.state(now, vault)))
            }
        }
    }

    pub(super) fn sweep(&mut self, now: u64) {
        self.risk.sweep(now);
        self.attached_ru.retain(|binding| binding.guard.is_live());
        let mut evicted_scopes = Vec::new();
        self.states
            .extract_if(|scope, state| {
                state.vault.evict_expired(now);
                state.logs.evict_expired(now);
                state.evict_expired_captures(now);
                matches!(scope, SessionScope::Scoped(_)) && state.idle_until <= now
            })
            .for_each(|(scope, _)| evicted_scopes.push(scope));
        self.check_tokens.retain(|_, issued| {
            issued.expires_at_ms > now && !evicted_scopes.contains(&issued.scope)
        });
    }

    pub(super) fn dispatch(&mut self, scope: SessionScope, cmd: ActorCommand, now: u64) -> bool {
        match cmd {
            ActorCommand::Stop => false,
            ActorCommand::Risk(request) => {
                self.dispatch_risk(scope, request, now);
                true
            }
            ActorCommand::Ipc {
                request: IpcRequest::Shutdown,
                reply,
            } => {
                let allowed =
                    matches!(scope, SessionScope::DefaultLegacy) && self.states.len() == 1;
                let response = if allowed {
                    IpcResponse::Ok
                } else {
                    ipc_error("shutdown unavailable for shared sessions")
                };
                let _sent = reply.send(response);
                !allowed
            }
            ActorCommand::Ipc {
                request: IpcRequest::MintCheckToken,
                reply,
            } => {
                let response = self.mint_check_token(scope, now);
                let _sent = reply.send(response);
                true
            }
            ActorCommand::Ipc {
                request: IpcRequest::Burn,
                reply,
            } => {
                if let Err(err) = self.access(scope.clone(), now) {
                    let _sent = reply.send(ipc_error(err));
                    return true;
                }
                self.check_tokens.retain(|_, issued| issued.scope != scope);
                let ru_burn = self.burn_ru(&scope);
                let response = match (ru_burn, self.access(scope, now)) {
                    (Err(err), _) => ipc_error_coded(
                        IpcErrorCode::RedactionError,
                        format!("RU guard burn failed: {err}"),
                    ),
                    (Ok(ru_burned), Ok(state)) => {
                        let namespace = state.vault.namespace_id();
                        let mut resp = state.process_ipc(IpcRequest::Burn, now);
                        if let IpcResponse::Burned { vault_entries, .. } = &mut resp {
                            self.risk.burn(namespace);
                            *vault_entries = vault_entries.saturating_add(ru_burned);
                        }
                        resp
                    }
                    (Ok(_), Err(err)) => ipc_error_coded(IpcErrorCode::RedactionError, err),
                };
                let _sent = reply.send(response);
                true
            }
            ActorCommand::Ipc { request, reply } => {
                let response = match self.access(scope, now) {
                    Ok(state) => state.process_ipc(request, now),
                    Err(err) => ipc_error_coded(IpcErrorCode::RedactionError, err),
                };
                let _sent = reply.send(response);
                true
            }
            ActorCommand::CheckWithToken {
                token,
                mut text,
                reply,
            } => {
                let response = self.check_with_token(&token, std::mem::take(&mut *text), now);
                let _sent = reply.send(response);
                true
            }
            ActorCommand::AttachRuGuard {
                guard,
                token,
                reply,
            } => {
                let _sent = reply.send(self.attach(scope, guard, token));
                true
            }
            ActorCommand::ContourRpc { token, op, reply } => {
                let resp = ru_bridge::execute_contour_rpc(&self.attached_ru, &scope, &token, op);
                let _sent = reply.send(resp);
                true
            }
            ActorCommand::Run(op) => {
                op(self.access(scope, now), now);
                true
            }
        }
    }

    fn mint_check_token(&mut self, scope: SessionScope, now: u64) -> IpcResponse {
        const CHECK_TOKEN_TTL_MS: u64 = 120_000;
        const MAX_CHECK_TOKENS: usize = 128;
        self.check_tokens
            .retain(|_, issued| issued.expires_at_ms > now);
        if self.check_tokens.len() >= MAX_CHECK_TOKENS {
            return ipc_error("check token capacity exceeded");
        }
        let (namespace, generation) = match self.access(scope.clone(), now) {
            Ok(state) => (state.vault.namespace_id(), state.vault.generation()),
            Err(err) => return ipc_error(err),
        };
        let mut raw = Zeroizing::new([0u8; 16]);
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), raw.as_mut()).is_err() {
            return ipc_error("OS entropy unavailable for check token");
        }
        let token = CheckToken::from_entropy(*raw);
        let expires_at_ms = now.saturating_add(CHECK_TOKEN_TTL_MS);
        self.check_tokens.insert(
            token.clone(),
            IssuedCheckToken {
                scope,
                namespace,
                generation,
                expires_at_ms,
            },
        );
        IpcResponse::CheckToken { token }
    }

    fn check_with_token(&mut self, token: &CheckToken, text: String, now: u64) -> IpcResponse {
        let Some(issued) = self.check_tokens.get(token) else {
            return ipc_error("unknown or expired check token");
        };
        if issued.expires_at_ms <= now {
            let _removed = self.check_tokens.remove(token);
            return ipc_error("unknown or expired check token");
        }
        let scope = issued.scope.clone();
        let expected_ns = issued.namespace;
        let expected_gen = issued.generation;
        let Some(state) = self.states.get_mut(&scope) else {
            let _removed = self.check_tokens.remove(token);
            return ipc_error("unknown or expired check token");
        };
        if state.vault.namespace_id() != expected_ns || state.vault.generation() != expected_gen {
            let _removed = self.check_tokens.remove(token);
            return ipc_error("unknown or expired check token");
        }
        state.process_ipc(IpcRequest::CheckVaultLeaks { text }, now)
    }

    pub(super) fn access(
        &mut self,
        scope: SessionScope,
        now: u64,
    ) -> Result<&mut ActorState, VaultError> {
        let mut log_budget = LogBudget::new(self.settings.log_cfg);
        let mut vault_bytes = self.settings.log_cfg.max_total_bytes;
        let mut vault_entries = self.settings.vault_cfg.max_entries;
        for (other, state) in &self.states {
            if other != &scope {
                vault_bytes -= state.vault.retained_bytes();
                vault_entries -= state.vault.entry_count();
                log_budget.sibling_entries += state.logs.len();
                log_budget.sibling_bytes += state.logs.total_bytes();
            }
        }
        let idle_until = now.saturating_add(self.settings.vault_cfg.ttl_ms);
        let state = self.state_for(scope, now)?;
        state.vault.set_storage_limits(vault_entries, vault_bytes);
        state.log_budget = log_budget;
        state.idle_until = idle_until;
        Ok(state)
    }
}

/// Within a single owner, LogStore evicts FIFO. Siblings' entries and bytes are reserved.
pub(super) struct LogBudget {
    pub(super) limits: LogStoreConfig,
    sibling_entries: usize,
    sibling_bytes: usize,
}

impl LogBudget {
    fn new(limits: LogStoreConfig) -> Self {
        Self {
            limits,
            sibling_entries: 0,
            sibling_bytes: 0,
        }
    }

    pub(super) fn admits(&self, own: &LogStore, incoming: usize) -> bool {
        let entries = self.sibling_entries + own.len();
        let used = self.sibling_bytes + own.total_bytes();
        (self.sibling_entries == 0 || entries < self.limits.max_entries)
            && (self.sibling_bytes == 0
                || incoming <= self.limits.max_total_bytes.saturating_sub(used))
    }
}

impl SessionSettings {
    fn state(&self, now: u64, vault: Vault) -> ActorState {
        ActorState {
            idle_until: now.saturating_add(self.vault_cfg.ttl_ms),
            vault,
            logs: LogStore::with_config(self.log_cfg),
            captures: capture::CaptureMap::new(),
            log_budget: LogBudget::new(self.log_cfg),
            log_seq: 0,
            spin: AntiSpinDetector::new(self.spin_cfg),
            leak_check: checks::LeakCheckBudget::default(),
            engine: Arc::clone(&self.engine),
            policy: self.policy,
            digest_cfg: DigestConfig::default(),
        }
    }
}
