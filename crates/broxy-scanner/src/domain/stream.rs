//! Streaming contracts (for a fixed policy and a store that returns the same handle for the same value).
//!
//! * S-INV-1. Transport partitions cannot change the wire output. Decisions run at multiples of
//!   FRAME input bytes and once at EOF. Induction on frame number gives identical state and store calls.
//! * S-INV-2. UTF-8 is atomic. Only a potentially valid incomplete suffix (up to three bytes) is
//!   carried forward. Each invalid sequence or truncated final scalar produces one replacement.
//! * S-INV-3. Normal output copies gaps between disjoint matches. A cut retains match context,
//!   enclosing quotes, protected handles and pending triggers. At overflow a tainted value enters
//!   suppression. Protected handles pass through, a nested PEM uses its own footer, and only a
//!   terminator returns the remaining bytes to normal detection.
//! * S-INV-4. Quote progress depends on its delimiter and escape parity. A PEM owns its body
//!   through its matching footer. Consumed PEM bytes advance the outer quote, including a newline
//!   or quote in the body. A URI authority can outlive the apostrophe ending an outer single quote.
//! * S-INV-5. Persistent input is bounded. Text spills at 4096 bytes, PEM at 16384. A read adds
//!   at most one 256-byte frame (at most 768 decoded bytes on invalid UTF-8) plus a partial scalar.
//!   Token suppression retains bounded lookbehind; PEM suppression retains a partial footer.
//! * S-INV-6. Streaming work is O(input + output) for fixed limits, excluding store/resolve cost.
//!   Each framed transition consumes input, changes phase, or waits for another frame. All detector
//!   searches, including malformed headers and whitespace lookback, operate on bounded windows.
//! * S-INV-7. The dispatch table includes Unicode simple folds of credential keywords. The same
//!   lexical evidence identifies a value and retains its introduction during a framed cut.
//! * S-INV-8. Debug exposes lengths and phase only. A store failure terminates the redactor,
//!   so a later flush cannot reinterpret an uncommitted credential suffix as public text.
//!
//! Oversized streaming handles identify buffered prefixes. Whole-input redaction can vault the
//! complete value; byte-for-byte rehydration of a suppressed continuation is intentionally impossible.

mod drain;
mod normal;
mod rehydrate;
mod render;
mod utf8;

use broxy_vault::{HANDLE_PREFIX, HANDLE_SUFFIX, MAX_HANDLE_BYTES, RefHandle, RefKind, VaultError};
pub use rehydrate::{StreamRehydrator, rehydrate_whole};
pub use render::redact_whole;
pub(crate) use render::redact_with;
use render::{render, render_protected, write_handles};
use utf8::Utf8Carry;

use super::config::ScanPolicy;
use super::error::ScannerError;
use super::lex::{Body, Ends, FRAME, Lead, Left, Lexeme, NORMAL_LIMIT, Rules, Token};
use super::patterns::{DetectedSpan, ScannerEngine, extract_handles_if_present, resolve_overlaps};
use super::pem::{Header, header_from, open_header};
use super::syntax::Resume;

/// Maximum bytes buffered while awaiting a closing `-----END ...-----` PEM footer.
const MAX_PEM_CARRY: usize = 16_384;
/// Explicit FSM state of [`StreamScanner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamMode {
    Normal,
    InPemBlock,
    /// Oversized PEM exceeded `MAX_PEM_CARRY`: initial prefix was redacted into a PEM handle and
    /// all remaining body bytes are suppressed fail-closed until the matching footer or EOF.
    DrainingOversizedPem,
    /// Oversized non-delimited credential exceeded `NORMAL_LIMIT`: buffered prefix was
    /// redacted into a handle and all remaining token bytes are suppressed fail-closed until the
    /// terminating delimiter or EOF.
    DrainingOversizedToken,
}

/// Streaming redaction state machine guaranteeing zero secret leakage and chunk invariance.
/// Implements a redacted [`std::fmt::Debug`] so buffered plaintext can never leak to diagnostics.
pub struct StreamScanner {
    phase: Phase,
    reported: StreamMode,
    utf8: Utf8Carry,
    pending: String,
    frame_used: usize,
    // Original bytes already covered by a prefix handle, retained only as lexical context.
    covered: usize,
    left: Left,
    syntax: Resume,
    heads: Vec<Lead>,
}

enum Phase {
    Failed(ScannerError),
    Text,
    Token(Token),
    Pem {
        footer: String,
        outer: Option<Token>,
        body: PemBody,
    },
}

enum PemBody {
    Buffered(usize),
    Suppressed,
}

type Store<'a> = dyn FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError> + 'a;

impl std::fmt::Debug for StreamScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamScanner")
            .field("mode", &self.mode())
            .field("pending_len", &self.pending.len())
            .finish()
    }
}

impl Default for StreamScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamScanner {
    #[must_use]
    pub fn new() -> Self {
        Self {
            phase: Phase::Text,
            reported: StreamMode::Normal,
            pending: String::new(),
            utf8: Utf8Carry::default(),
            frame_used: 0,
            covered: 0,
            left: Left::Boundary,
            syntax: Resume::Plain,
            heads: Vec::new(),
        }
    }

    #[must_use]
    pub const fn mode(&self) -> StreamMode {
        self.reported
    }

    fn report_mode(&self, policy: &ScanPolicy) -> StreamMode {
        match self.phase {
            Phase::Failed(_) => self.reported,
            Phase::Text
                if policy.secrets.is_enabled()
                    && matches!(open_header(&self.pending), Some(Header::Confirmed { .. })) =>
            {
                StreamMode::InPemBlock
            }
            Phase::Text => StreamMode::Normal,
            Phase::Token(_) => StreamMode::DrainingOversizedToken,
            Phase::Pem {
                body: PemBody::Buffered(_),
                ..
            } => StreamMode::InPemBlock,
            Phase::Pem {
                body: PemBody::Suppressed,
                ..
            } => StreamMode::DrainingOversizedPem,
        }
    }

    /// Accepts arbitrary bytes; irrevocable decisions run at deterministic frame boundaries.
    pub fn push_bytes<F>(
        &mut self,
        mut chunk: &[u8],
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        store: &mut F,
    ) -> Result<String, ScannerError>
    where
        F: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
    {
        self.check_live()?;
        let mut out = String::new();
        while !chunk.is_empty() {
            let n = chunk.len().min(FRAME - self.frame_used);
            let (frame, next) = chunk.split_at(n);
            self.utf8.push_into(frame, &mut self.pending);
            chunk = next;
            self.frame_used += n;
            if self.frame_used == FRAME {
                self.frame_used = 0;
                self.advance(false, engine, policy, store, &mut out)?;
            }
        }
        self.reported = self.report_mode(policy);
        Ok(out)
    }

    /// Finishes decoding, resolves remaining matches, and starts a fresh stream on success.
    pub fn flush<F>(
        &mut self,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        store: &mut F,
    ) -> Result<String, ScannerError>
    where
        F: FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError>,
    {
        self.check_live()?;
        self.utf8.flush_into(&mut self.pending);
        let mut out = String::new();
        self.advance(true, engine, policy, store, &mut out)?;
        *self = Self::new();
        Ok(out)
    }

    fn check_live(&self) -> Result<(), ScannerError> {
        if let Phase::Failed(error) = &self.phase {
            return Err(error.clone());
        }
        Ok(())
    }

    fn advance(
        &mut self,
        eof: bool,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        store: &mut Store<'_>,
        out: &mut String,
    ) -> Result<(), ScannerError> {
        while !self.pending.is_empty() {
            let step = match self.phase {
                Phase::Failed(ref error) => return Err(error.clone()),
                Phase::Text => self.text_step(eof, engine, policy, store, out),
                Phase::Token(kind) => Ok(self.token_step(kind, eof, &engine.rules, out)),
                Phase::Pem { .. } => self.pem_step(eof, &engine.rules, store, out),
            };
            match step {
                Ok(true) => {}
                Ok(false) => break,
                Err(error) => {
                    self.phase = Phase::Failed(error.clone());
                    self.pending.clear();
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

fn consume(text: &mut String, left: &mut Left, end: usize) {
    if end > 0 {
        *left = Left::after(&text[..end]);
    }
    text.drain(..end);
}

/// Move a proposed byte boundary to the left edge of every interval crossing it.
fn retreat(mut cut: usize, ranges: impl Iterator<Item = (usize, usize)> + Clone) -> usize {
    loop {
        let next = ranges
            .clone()
            .filter(|&(s, e)| s < cut && cut < e)
            .fold(cut, |acc, (s, _)| acc.min(s));
        if next == cut {
            return cut;
        }
        cut = next;
    }
}

fn is_hard_separator(b: u8) -> bool {
    matches!(
        b,
        b'\n' | b'\r' | b' ' | b'\t' | b',' | b';' | b'{' | b'}' | b'[' | b']'
    )
}

fn find_partial_handle_start(text: &str) -> usize {
    let window_start = text.floor_char_boundary(text.len().saturating_sub(MAX_HANDLE_BYTES));
    let tail = text.get(window_start..).unwrap_or(text);
    // Look for the last `{{` in tail that has no matching `}}` after it.
    if let Some(rel) = tail.rfind("{{") {
        let abs = window_start + rel;
        let candidate = text.get(abs..).unwrap_or("");
        if !candidate.contains(HANDLE_SUFFIX) && is_handle_prefix_compatible(candidate) {
            return abs;
        }
    }
    // Single trailing `{` might be the first byte of `{{ref:...}}`.
    if text.ends_with('{') {
        return text.len().saturating_sub(1);
    }
    text.len()
}

fn is_handle_prefix_compatible(candidate: &str) -> bool {
    if candidate.len() <= HANDLE_PREFIX.len() {
        return HANDLE_PREFIX.starts_with(candidate);
    }
    if candidate.len() >= MAX_HANDLE_BYTES {
        return false;
    }
    let Some(rest) = candidate.strip_prefix(HANDLE_PREFIX) else {
        return false;
    };
    // Allow at most one single trailing `}` (a handle split right between its two closing braces).
    let body = rest.strip_suffix('}').unwrap_or(rest);
    body.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'|' | b'=' | b'.' | b'-'))
}
