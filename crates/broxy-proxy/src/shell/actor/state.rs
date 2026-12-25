use super::*;
use crate::domain::ipc::Diagnostic;
use broxy_logzoom::ReportMode;
use crate::shell::redaction::Surface;

fn presented(result: Result<broxy_logzoom::RawSlice, LogZoomError>) -> IpcResponse {
    match result {
        Ok(slice) => IpcResponse::Presented { text: slice.text, notice: slice.truncation_notice },
        Err(error) => ipc_error(log_error(error)),
    }
}

impl ActorState {
    fn redact(&mut self, text: &str, now: u64) -> Result<String, ProxyError> {
        Surface::Local.content(&self.engine, &self.policy, &mut self.vault, text, now)
    }

    pub(super) fn outbound(&mut self, text: &str, now: u64) -> Result<String, ProxyError> {
        Surface::Provider.content(&self.engine, &self.policy, &mut self.vault, text, now)
    }

    pub(super) fn redact_json(&mut self, body: &[u8], now: u64) -> Result<Vec<u8>, ProxyError> {
        Surface::Provider.document(&self.engine, &self.policy, &mut self.vault, body, now, 0)
    }

    pub(super) fn rehydrate(
        &mut self,
        text: &str,
        now: u64,
    ) -> Result<String, broxy_scanner::ScannerError> {
        rehydrate_text(RehydratePolicy::CleanOnly, &mut self.vault, text, now)
    }

    pub(super) fn resolve_clean(
        &mut self,
        handle: &RefHandle,
        now: u64,
    ) -> Result<&[u8], VaultError> {
        self.resolve_owned(handle.clone(), now)
    }

    fn resolve_owned(&mut self, handle: RefHandle, now: u64) -> Result<&[u8], VaultError> {
        let cap = broxy_vault::CleanResolveCap::try_new(handle)
            .map_err(|_| VaultError::NotFound("unknown handle".into()))?;
        self.vault
            .resolve_clean(cap, now)
            .map_err(normalize_missing)
    }

    pub(super) fn process_ipc(&mut self, request: IpcRequest, now: u64) -> IpcResponse {
        match request {
            IpcRequest::Redact { text } => text_reply(self.redact(&text, now)),
            IpcRequest::RehydrateClean { text } => text_reply(self.rehydrate(&text, now)),
            IpcRequest::ResolveCleanHandle { handle } => self.resolve_clean_handle(&handle, now),
            IpcRequest::Burn => self.burn_with(Vault::burn_and_reseed),
            IpcRequest::Stats => {
                let s = self.vault.stats();
                IpcResponse::Stats {
                    live_entries: s.live_entries,
                    tainted_entries: s.tainted_entries,
                    mlocked_entries: s.mlocked_entries,
                    burned_total: s.burned_total,
                    logs_stored: self.logs.len(),
                }
            }
            IpcRequest::LogIngest { raw } => self.ingest_log(&raw, now).unwrap_or_else(ipc_error),
            IpcRequest::LogSlice { handle, start, end } => text_reply(
                self.logs
                    .slice_at(&handle, start, end, now)
                    .map_err(log_error),
            ),
            IpcRequest::LogSliceRaw { handle, start, end } =>
                presented(self.logs.slice_raw_at(&handle, start, end, now)),
            IpcRequest::LogView { handle, view } =>
                presented(self.logs.view_at(&handle, view, now)),
            IpcRequest::Seal { tag, value } => {
                let value = Zeroizing::new(value);
                let kind = RefKind::from_tag(&tag);
                match kind {
                    Ok(kind) if kind.taint() == broxy_vault::TaintLevel::Tainted =>
                        text_reply(self.vault.put(kind, value.as_bytes(), now).map(|h| h.as_str().to_owned())),
                    _ => ipc_error("stream deposit requires a tainted kind"),
                }
            }
            IpcRequest::Present { text, termination, jumps, truncated, spin } =>
                self.present(Diagnostic { text, termination, jumps, truncated, spin, mode: ReportMode::Plain }, now)
                    .unwrap_or_else(ipc_error),
            IpcRequest::Diagnose(input) => self.present(input, now).unwrap_or_else(ipc_error),
            IpcRequest::LogTriage { handle } => text_reply(self.logs.triage_at(&handle, now).map_err(log_error)),
            IpcRequest::LogGrep {
                handle,
                pattern,
                max_matches,
            } => match self
                .logs
                .grep_at(&handle, &pattern, max_matches, now)
                .map_err(log_error)
            {
                Ok(hits) => IpcResponse::GrepHits {
                    hits: hits
                        .into_iter()
                        .map(|h| IpcGrepHit {
                            line_number: h.line_number,
                            text: h.text,
                        })
                        .collect(),
                },
                Err(err) => ipc_error(err),
            },
            IpcRequest::SpinObserve {
                command,
                exit_code,
                stderr_sample,
            } => self.observe_spin(command, exit_code, stderr_sample),
            IpcRequest::CheckVaultLeaks { text } => self.check_vault_leaks(text, now),
            IpcRequest::MintCheckToken => ipc_error("mint_check_token requires session router"),
            IpcRequest::Shutdown => IpcResponse::Ok,
        }
    }

    pub(super) fn burn_with(
        &mut self,
        reseed: impl FnOnce(&mut Vault) -> Result<usize, VaultError>,
    ) -> IpcResponse {
        let log_entries = self.logs.clear();
        self.spin.reset();
        match reseed(&mut self.vault) {
            Ok(vault_entries) => IpcResponse::Burned {
                vault_entries,
                log_entries,
            },
            Err(err) => ipc_error(format!("vault burned and sealed; reseed failed: {err}")),
        }
    }

    fn resolve_clean_handle(&mut self, raw: &str, now: u64) -> IpcResponse {
        let Ok(handle) = RefHandle::parse(raw) else {
            return ipc_error("invalid ref handle format");
        };
        if matches!(handle.kind(), RefKind::Log) {
            return ipc_error(VaultError::NotFound("unknown handle".into()));
        }
        text_reply(
            self.resolve_owned(handle, now)
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned()),
        )
    }

    fn prepare_log(&mut self, raw: &str, now: u64) -> Result<(RefHandle, String), String> {
        self.vault.ensure_active().map_err(|err| err.to_string())?;
        // Scan the visible text that LogStore will retain. A color change can split a credential.
        let cleaned;
        let visible = if raw.as_bytes().contains(&0x1b) {
            cleaned = Zeroizing::new(broxy_logzoom::strip_ansi(raw));
            cleaned.as_str()
        } else {
            raw
        };
        let redacted = self.redact(visible, now).map_err(|err| err.to_string())?;
        if !self.log_budget.admits(&self.logs, redacted.len()) {
            return Err("daemon log capacity exceeded".into());
        }
        let handle = self
            .allocate_unique_log_handle(redacted.as_bytes())
            .map_err(|err| err.to_string())?;
        Ok((handle, redacted))
    }

    fn ingest_log(&mut self, raw: &str, now: u64) -> Result<IpcResponse, String> {
        let (handle, redacted) = self.prepare_log(raw, now)?;
        let wire_handle = handle.as_str().to_owned();
        let digest = self
            .logs
            .ingest_at(handle, &redacted, &self.digest_cfg, now);
        Ok(IpcResponse::LogDigest {
            handle: wire_handle,
            digest: digest.digest,
            total_lines: digest.total_lines,
            unique_errors: digest.unique_errors,
            reduction_percent: digest.reduction_percent,
        })
    }

    pub(super) fn ingest_command(
        &mut self,
        capture: &CommandCapture,
        now: u64,
    ) -> Result<CommandIngestResult, ProxyError> {
        let (handle, stdout) = self
            .prepare_log(&capture.raw_output, now)
            .map_err(ProxyError::IpcProtocol)?;
        let outcome: ExitOutcome = capture.termination.into();
        let input = CommandLogInput {
            stdout,
            stderr: String::new(),
            outcome,
        };
        let wire_handle = handle.as_str().to_owned();
        let result = self.logs.ingest_captured_command_at(
            handle,
            &input,
            capture.truncated,
            &self.digest_cfg,
            now,
        );
        let truncated =
            capture.truncated || result.raw_chars > self.log_budget.limits.max_total_bytes;
        Ok(CommandIngestResult {
            handle: wire_handle,
            raw_bytes: result.raw_chars,
            rendered_bytes: result.digest_chars,
            should_use_digest: should_compress_output(
                &input.stdout,
                result.raw_chars,
                result.digest_chars,
                outcome,
                truncated,
            ),
            lines: result.total_lines,
            unique_errors: result.unique_errors,
            truncated,
            digest: result.digest,
        })
    }

    fn allocate_unique_log_handle(&mut self, bytes: &[u8]) -> Result<RefHandle, VaultError> {
        for _ in 0..64u32 {
            self.log_seq = self
                .log_seq
                .checked_add(1)
                .ok_or(VaultError::CapacityExceeded { limit: usize::MAX })?;
            let hex_id = self
                .vault
                .derive_handle_id(RefKind::Log, bytes, self.log_seq);
            let candidate = RefHandle::build(RefKind::Log, &hex_id, b"log")?;
            if !self.logs.contains_handle(&candidate) {
                return Ok(candidate);
            }
        }
        Err(VaultError::CapacityExceeded { limit: 64 })
    }

    fn present(&mut self, input: Diagnostic, now: u64) -> Result<IpcResponse, String> {
        let Diagnostic { text, termination, jumps, truncated, spin, mode } = input;
        let raw = Zeroizing::new(text);
        use broxy_logzoom::{RedactedTranscript, TranscriptCapture, domain::window::LineMap};
        if !truncated && !jumps.is_empty() { return Err("complete transcript has gaps".into()); }
        let map = LineMap::new(jumps, raw.lines().count())?;
        let (handle, text) = self.prepare_log(&raw, now)?;
        let mut notice = None;
        if let Some((command, code)) = spin {
            let start = text.char_indices().rev().nth(511).map_or(0, |(index, _)| index);
            let sample = text.split_at(start).1.to_owned();
            if let IpcResponse::SpinOutcome { action, count, signature, hint } =
                self.observe_spin(command, code, sample)
                && action != "continue"
            {
                notice = Some(format!("anti-spin [{action} x{count} sig={signature}]: {hint}"));
            }
        }
        let transcript = RedactedTranscript {
            capture: TranscriptCapture::Combined(text),
            outcome: termination.into(),
            truncated,
        };
        let text = transcript.report(map, Some((&mut self.logs, handle, now)), mode);
        Ok(IpcResponse::Presented { text, notice })
    }

    fn observe_spin(
        &mut self,
        command: String,
        exit_code: i32,
        stderr_sample: String,
    ) -> IpcResponse {
        let obs = SpinObservation {
            command,
            exit_code,
            stderr_sample,
        };
        let (action, count, signature, hint) = match self.spin.observe(&obs) {
            SpinVerdict::Continue => ("continue", 0, String::new(), String::new()),
            SpinVerdict::Warn {
                count,
                signature,
                hint,
            } => ("warn", count, signature, hint),
            SpinVerdict::BreakLoop {
                count,
                signature,
                hint,
            } => ("break_loop", count, signature, hint),
        };
        IpcResponse::SpinOutcome {
            action: action.into(),
            count,
            signature,
            hint,
        }
    }

    fn check_vault_leaks(&mut self, text: String, now: u64) -> IpcResponse {
        const MAX_VAULT_CHECK_BYTES: usize = 2 * 1024 * 1024;
        let raw = Zeroizing::new(text);
        if raw.len() > MAX_VAULT_CHECK_BYTES {
            return ipc_error("vault leak check input exceeds maximum allowed size");
        }
        if !self.leak_check.admit(now, raw.len()) {
            return ipc_error("vault leak check rate limit exceeded");
        }
        if let Err(err) = self.vault.ensure_active() {
            return ipc_error(err);
        }
        let lines = self.vault.detect_tainted_leak_lines(&raw, now);
        IpcResponse::VaultLeaks { lines }
    }
}

#[derive(Default)]
pub(super) struct LeakCheckBudget {
    window_start_ms: u64,
    count: u32,
    bytes: usize,
}

impl LeakCheckBudget {
    const WINDOW_MS: u64 = 60_000;
    const MAX_PER_WINDOW: u32 = 60;
    const MAX_BYTES_PER_WINDOW: usize = 16 * 1024 * 1024;

    fn admit(&mut self, now_ms: u64, incoming_bytes: usize) -> bool {
        if self.count == 0 || now_ms.saturating_sub(self.window_start_ms) >= Self::WINDOW_MS {
            if incoming_bytes > Self::MAX_BYTES_PER_WINDOW {
                return false;
            }
            self.window_start_ms = now_ms;
            self.count = 1;
            self.bytes = incoming_bytes;
            return true;
        }
        let next_bytes = self.bytes.saturating_add(incoming_bytes);
        if self.count >= Self::MAX_PER_WINDOW || next_bytes > Self::MAX_BYTES_PER_WINDOW {
            return false;
        }
        self.count += 1;
        self.bytes = next_bytes;
        true
    }
}
