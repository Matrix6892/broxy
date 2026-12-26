use super::*;
use crate::domain::ipc::Diagnostic;
use broxy_logzoom::ReportMode;
use crate::shell::redaction::Surface;

fn presented(result: Result<broxy_logzoom::RawSlice, LogZoomError>) -> IpcResponse {
    match result {
        Ok(slice) => IpcResponse::Presented {
            text: slice.text,
            notice: slice.truncation_notice,
            omitted_lines: 0,
            log_ref: None,
        },
        Err(error) => ipc_error_coded(log_error_code(&error), log_error(error)),
    }
}

fn log_error_code(error: &LogZoomError) -> IpcErrorCode {
    match error {
        LogZoomError::NotFound(_) => IpcErrorCode::NotFound,
        LogZoomError::InvalidRange { .. }
        | LogZoomError::InvalidPattern(_)
        | LogZoomError::InvalidSliceFormat => IpcErrorCode::InvalidRequest,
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
            IpcRequest::Redact { text } => match self.redact(&text, now) {
                Ok(text) => IpcResponse::Text { text },
                Err(err) => ipc_error_coded(IpcErrorCode::from_proxy_error(&err), err),
            },
            IpcRequest::RehydrateClean { text } => {
                text_reply_coded(self.rehydrate(&text, now), IpcErrorCode::RedactionError)
            }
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
            IpcRequest::LogIngest { raw } => self
                .ingest_log(&raw, now)
                .unwrap_or_else(|(code, err)| ipc_error_coded(code, err)),
            IpcRequest::LogSlice { handle, start, end } => match self
                .logs
                .slice_at(&handle, start, end, now)
            {
                Ok(text) => IpcResponse::Text { text },
                Err(error) => ipc_error_coded(log_error_code(&error), log_error(error)),
            },
            IpcRequest::LogSliceRaw { handle, start, end } =>
                presented(self.logs.slice_raw_at(&handle, start, end, now)),
            IpcRequest::LogView { handle, view } =>
                presented(self.logs.view_at(&handle, view, now)),
            IpcRequest::Seal { tag, value } => {
                let value = Zeroizing::new(value);
                let kind = RefKind::from_tag(&tag);
                match kind {
                    Ok(kind)
                        if matches!(
                            kind.taint(),
                            broxy_vault::TaintLevel::Tainted | broxy_vault::TaintLevel::ScopedPii
                        ) =>
                    {
                        text_reply_coded(
                            self.vault
                                .put(kind, value.as_bytes(), now)
                                .map(|h| h.as_str().to_owned()),
                            IpcErrorCode::RedactionError,
                        )
                    }
                    _ => ipc_error_coded(
                        IpcErrorCode::InvalidRequest,
                        "stream deposit requires a tainted kind",
                    ),
                }
            }
            IpcRequest::Present { text, termination, jumps, truncated, spin } =>
                self.present(Diagnostic { text, termination, jumps, truncated, spin, mode: ReportMode::Plain, store_log: true }, now),
            IpcRequest::Diagnose(input) => self.present(input, now),
            IpcRequest::CaptureChunk { capture_id, chunk } => {
                self.capture_chunk(capture_id, chunk, now)
            }
            IpcRequest::CaptureFinish(finish) => self.capture_finish(finish, now),
            IpcRequest::CaptureAbort { capture_id } => self.capture_abort(&capture_id),
            IpcRequest::LogTriage { handle } => match self.logs.triage_at(&handle, now) {
                Ok(text) => IpcResponse::Text { text },
                Err(error) => ipc_error_coded(log_error_code(&error), log_error(error)),
            },
            IpcRequest::LogGrep { handle, pattern, max_matches } => {
                self.grep_log(&handle, &pattern, max_matches, now, false)
            }
            IpcRequest::LogGrepDisclosed { handle, pattern, max_matches } => {
                self.grep_log(&handle, &pattern, max_matches, now, true)
            }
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

    fn grep_log(&mut self, handle: &str, pattern: &str, max_matches: usize, now: u64, disclosed: bool) -> IpcResponse {
        match self.logs.grep_with_notice_at(handle, pattern, max_matches, now) {
            Ok((_, Some(_))) if !disclosed => ipc_error_coded(
                IpcErrorCode::InvalidRequest,
                "partial log requires log_grep_notice.v1 or log grep with --from/-C/--max-bytes",
            ),
            Ok((hits, notice)) => IpcResponse::GrepHits {
                hits: hits.into_iter().map(|h| IpcGrepHit { line_number: h.line_number, text: h.text }).collect(),
                notice,
            },
            Err(error) => ipc_error_coded(log_error_code(&error), log_error(error)),
        }
    }

    pub(super) fn burn_with(
        &mut self,
        reseed: impl FnOnce(&mut Vault) -> Result<usize, VaultError>,
    ) -> IpcResponse {
        let log_entries = self.logs.clear();
        self.clear_captures();
        self.spin.reset();
        match reseed(&mut self.vault) {
            Ok(vault_entries) => IpcResponse::Burned {
                vault_entries,
                log_entries,
            },
            Err(err) => ipc_error_coded(
                IpcErrorCode::RedactionError,
                format!("vault burned and sealed; reseed failed: {err}"),
            ),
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

    fn prepare_log(&mut self, raw: &str, now: u64) -> Result<(RefHandle, String), (IpcErrorCode, String)> {
        self.vault
            .ensure_active()
            .map_err(|err| (IpcErrorCode::RedactionError, err.to_string()))?;
        // Scan the visible text that LogStore will retain. A color change can split a credential.
        let cleaned;
        let visible = if raw.as_bytes().contains(&0x1b) {
            cleaned = Zeroizing::new(broxy_logzoom::strip_ansi(raw));
            cleaned.as_str()
        } else {
            raw
        };
        let redacted = self
            .redact(visible, now)
            .map_err(|err| (IpcErrorCode::from_proxy_error(&err), err.to_string()))?;
        let handle = self.reserve_log_handle(redacted.as_bytes())?;
        Ok((handle, redacted))
    }

    pub(super) fn reserve_log_handle(
        &mut self,
        redacted: &[u8],
    ) -> Result<RefHandle, (IpcErrorCode, String)> {
        self.vault
            .ensure_active()
            .map_err(|err| (IpcErrorCode::RedactionError, err.to_string()))?;
        if !self.log_budget.admits(&self.logs, redacted.len()) {
            return Err((IpcErrorCode::LogCapacity, "daemon log capacity exceeded".into()));
        }
        self.allocate_unique_log_handle(redacted).map_err(|err| {
            let code = if matches!(err, VaultError::CapacityExceeded { .. }) {
                IpcErrorCode::LogCapacity
            } else {
                IpcErrorCode::RedactionError
            };
            (code, err.to_string())
        })
    }

    fn ingest_log(&mut self, raw: &str, now: u64) -> Result<IpcResponse, (IpcErrorCode, String)> {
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
            .map_err(|(_, msg)| ProxyError::IpcProtocol(msg))?;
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

    pub(super) fn observe_spin(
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
            SpinVerdict::Warn { count, signature, hint } => ("warn", count, signature, hint),
            SpinVerdict::BreakLoop { count, signature, hint } => ("break_loop", count, signature, hint),
        };
        IpcResponse::SpinOutcome {
            action: action.into(),
            count,
            signature,
            hint,
        }
    }
}
