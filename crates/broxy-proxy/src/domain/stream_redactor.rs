//! Sans-I/O streaming ANSI + JSON + secret redactor shared by local and daemon captures.

use broxy_logzoom::domain::ansi::Ansi;
use broxy_scanner::{ScanPolicy, ScannerEngine, StreamScanner};
use broxy_vault::{RefHandle, RefKind, VaultError};
use zeroize::{Zeroize, Zeroizing};

use super::error::ProxyError;
use super::mixed_json::MultilineQuoteState;

mod mixed;
mod strict;

/// Maximum buffered bytes for a pending streamed JSON document before fail-closed or pass-through.
pub const STREAM_DOCUMENT_LIMIT: usize = 1024 * 1024;

/// Maximum physical line length buffered for conservative mixed-output recovery.
/// Longer lines transition linearly to strict streaming (or fail closed right after an omission).
pub const MAX_RECOVERY_LINE_BYTES: usize = 64 * 1024;

/// Controls whether self-contained malformed private JSON lines may be isolated in mixed output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonRecovery {
    /// Fail closed on any malformed private JSON (used for `--raw` and strict streams).
    Strict,
    /// Allow conservative single-line isolation in mixed local command transcripts.
    IsolateMixedLines,
}

/// Controls handling of streamed JSON documents exceeding [`STREAM_DOCUMENT_LIMIT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OversizedJsonPolicy {
    /// Fall back to plain streaming scanner when a pending candidate exceeds the limit.
    ScanAsText,
    /// Fail closed with [`ProxyError::BodyTooLarge`].
    FailClosed,
}

pub(super) enum RedactMode {
    Strict {
        pending: String,
        probe: usize,
        return_to_mixed_at_nl: bool,
    },
    MixedLine {
        line_buf: String,
    },
}

/// Pure stateful redactor for chunked UTF-8 streams.
pub struct StreamRedactor {
    ansi: Ansi,
    scan: StreamScanner,
    mode: RedactMode,
    oversized: OversizedJsonPolicy,
    omitted_lines: usize,
    saw_non_json_kept_line: bool,
    just_omitted: bool,
    quotes: MultilineQuoteState,
}

impl Drop for StreamRedactor {
    fn drop(&mut self) {
        match &mut self.mode {
            RedactMode::Strict { pending, .. } => pending.zeroize(),
            RedactMode::MixedLine { line_buf } => line_buf.zeroize(),
        }
    }
}

pub(super) fn broken_json_error() -> ProxyError {
    ProxyError::InvalidHttp("broken JSON with a private field".into())
}

impl StreamRedactor {
    #[must_use]
    pub fn new(oversized: OversizedJsonPolicy, recovery: JsonRecovery) -> Self {
        let mode = match recovery {
            JsonRecovery::Strict => RedactMode::Strict {
                pending: String::new(),
                probe: 0,
                return_to_mixed_at_nl: false,
            },
            JsonRecovery::IsolateMixedLines => RedactMode::MixedLine {
                line_buf: String::new(),
            },
        };
        Self {
            ansi: Ansi::default(),
            scan: StreamScanner::new(),
            mode,
            oversized,
            omitted_lines: 0,
            saw_non_json_kept_line: false,
            just_omitted: false,
            quotes: MultilineQuoteState::default(),
        }
    }

    #[must_use]
    pub const fn omitted_lines(&self) -> usize {
        self.omitted_lines
    }

    /// Processes `Some(chunk)` or flushes EOF on `None`.
    pub fn push<C>(
        &mut self,
        chunk: Option<&str>,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        ctx: &mut C,
        store: &mut impl FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        redact_doc: &mut impl FnMut(&mut C, &str) -> Result<String, ProxyError>,
    ) -> Result<String, ProxyError> {
        let mut out = String::new();
        let rules = (engine, policy);
        let hooks = (store, redact_doc);
        if let Some(bytes) = chunk {
            let visible = self.ansi.push(bytes);
            self.push_visible(&visible, rules, ctx, hooks, &mut out)?;
        } else {
            self.finish_eof(rules, ctx, hooks, &mut out)?;
        }
        Ok(out)
    }

    pub(super) fn push_visible<C, S, R>(
        &mut self,
        mut input: &str,
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        hooks: (&mut S, &mut R),
        out: &mut String,
    ) -> Result<(), ProxyError>
    where
        S: FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&mut C, &str) -> Result<String, ProxyError>,
    {
        let (store, redact_doc) = hooks;
        // A delayed probe can contain bytes following the closing line. Drain
        // these bounded tails before the untouched input, without recursion.
        let mut replay: Vec<(Zeroizing<String>, usize)> = Vec::new();
        while !input.is_empty() || !replay.is_empty() {
            let next = match replay.last() {
                Some((bytes, offset)) => bytes.get(*offset..).ok_or_else(broken_json_error)?,
                None => input,
            };
            let (consumed, tail) = match self.mode {
                RedactMode::MixedLine { .. } => {
                    self.push_mixed_step(next, rules, ctx, (store, redact_doc), out)?
                }
                RedactMode::Strict { .. } => {
                    self.push_strict_step(next, rules, ctx, (store, redact_doc), out)?
                }
            };
            if consumed == 0 || consumed > next.len() {
                return Err(broken_json_error());
            }
            if let Some((bytes, offset)) = replay.last_mut() {
                *offset += consumed;
                if *offset == bytes.len() {
                    replay.pop();
                }
            } else {
                input = input.get(consumed..).ok_or_else(broken_json_error)?;
            }
            if !tail.is_empty() {
                replay.push((Zeroizing::new(tail), 0));
            }
        }
        Ok(())
    }

    fn finish_eof<C, S, R>(
        &mut self,
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        hooks: (&mut S, &mut R),
        out: &mut String,
    ) -> Result<(), ProxyError>
    where
        S: FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&mut C, &str) -> Result<String, ProxyError>,
    {
        let (store, redact_doc) = hooks;
        // Finishing one record can leave a second pending record, even when
        // there are no subsequent lines to hand back. Flush only at rest.
        loop {
            match &mut self.mode {
                RedactMode::MixedLine { line_buf } => {
                    if line_buf.is_empty() { break; }
                    let tail = Zeroizing::new(std::mem::take(line_buf));
                    self.process_complete_mixed_line(
                        (&tail, false), rules, ctx, (store, redact_doc), out,
                    )?;
                }
                RedactMode::Strict { pending, .. } => {
                    if pending.is_empty() { break; }
                    let tail = Zeroizing::new(
                        self.push_strict_slice(("", true), rules, ctx, (store, redact_doc), out)?
                    );
                    self.push_visible(&tail, rules, ctx, (store, redact_doc), out)?;
                }
            }
        }
        let (engine, policy) = rules;
        let mut put = |kind, bytes: &[u8]| store(ctx, kind, bytes);
        out.push_str(&self.scan.flush(engine, policy, &mut put)?);
        if self.omitted_lines > 0 && !self.saw_non_json_kept_line {
            return Err(broken_json_error());
        }
        Ok(())
    }

    pub(super) fn check_size(&self, json: &str) -> Result<(), ProxyError> {
        if self.oversized == OversizedJsonPolicy::FailClosed && json.len() > STREAM_DOCUMENT_LIMIT {
            return Err(ProxyError::BodyTooLarge {
                limit: STREAM_DOCUMENT_LIMIT,
            });
        }
        Ok(())
    }

    pub(super) fn scan_into<C>(
        &mut self,
        text: &str,
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        store: &mut impl FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        out: &mut String,
    ) -> Result<(), ProxyError> {
        if text.is_empty() {
            return Ok(());
        }
        let (engine, policy) = rules;
        let mut put = |kind, bytes: &[u8]| store(ctx, kind, bytes);
        out.push_str(&self.scan.push_bytes(text.as_bytes(), engine, policy, &mut put)?);
        Ok(())
    }
}
