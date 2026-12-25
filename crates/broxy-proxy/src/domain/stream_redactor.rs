//! Sans-I/O streaming ANSI + JSON + secret redactor shared by local and daemon captures.

use broxy_logzoom::domain::ansi::Ansi;
use broxy_scanner::{ScanPolicy, ScannerEngine, StreamScanner, domain::stream::StreamMode};
use broxy_vault::{RefHandle, RefKind, VaultError};
use zeroize::Zeroize;

use super::error::ProxyError;
use super::mixed_json::{
    JsonFrame, MultilineQuoteState, OMITTED_MALFORMED_JSON_LINE, block_ends_with_open_context,
    is_non_json_text_line, is_self_contained_problem_line, json_frame, line_has_json_error,
    line_starts_with_closing_fragment, split_line_ending,
};

/// Maximum buffered bytes for a pending streamed JSON document before fail-closed or pass-through.
pub const STREAM_DOCUMENT_LIMIT: usize = 1024 * 1024;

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
    /// Fail closed with [`ProxyError::BodyTooLarge`] (agent `--raw` mode).
    FailClosed,
}

/// Pure stateful redactor for chunked UTF-8 streams.
pub struct StreamRedactor {
    ansi: Ansi,
    scan: StreamScanner,
    pending: String,
    probe: usize,
    oversized: OversizedJsonPolicy,
    recovery: JsonRecovery,
    omitted_lines: usize,
    saw_non_json_kept_line: bool,
    just_omitted: bool,
    quotes: MultilineQuoteState,
}

impl Drop for StreamRedactor {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

enum LineIsolate {
    WaitForNewline,
    Isolated {
        prefix_end: usize,
        line_ending: &'static str,
        next_start: usize,
    },
    Reject,
}

impl StreamRedactor {
    #[must_use]
    pub fn new(oversized: OversizedJsonPolicy, recovery: JsonRecovery) -> Self {
        Self {
            ansi: Ansi::default(),
            scan: StreamScanner::new(),
            pending: String::new(),
            probe: 0,
            oversized,
            recovery,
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
        if let Some(bytes) = chunk {
            self.pending.push_str(&self.ansi.push(bytes));
            // A byte at a time must not force a full reparse at every newline.
            if self.pending.len() < self.probe {
                return Ok(out);
            }
        }
        self.probe = 0;
        let eof = chunk.is_none();
        let buf = std::mem::take(&mut self.pending);
        let mut rest = buf.as_str();
        while !rest.is_empty() {
            if self.just_omitted && !self.verify_after_omission(&mut rest, eof)? {
                break;
            }
            match json_frame(rest, eof) {
                Ok(JsonFrame::Text) => break,
                Ok(JsonFrame::Pending(start)) => {
                    rest = self.handle_pending(rest, start, |this, s| {
                        this.scan_into(s, engine, policy, ctx, store, &mut out)
                    })?;
                }
                Ok(JsonFrame::Complete(span)) => {
                    let (prefix, tail) = rest.split_at(span.start);
                    let (json, suffix) = tail.split_at(span.len());
                    let line_start = prefix.rfind('\n').map_or(0, |idx| idx + 1);
                    let (before_line, same_line_prefix) = prefix.split_at(line_start);
                    self.scan_into(before_line, engine, policy, ctx, store, &mut out)?;
                    self.check_size(json)?;
                    if self.scan.mode() != StreamMode::Normal {
                        self.scan_into(same_line_prefix, engine, policy, ctx, store, &mut out)?;
                        self.scan_into(json, engine, policy, ctx, store, &mut out)?;
                        rest = suffix;
                    } else {
                        match redact_doc(ctx, json) {
                            Ok(redacted) => {
                                self.scan_into(same_line_prefix, engine, policy, ctx, store, &mut out)?;
                                self.scan_into(&redacted, engine, policy, ctx, store, &mut out)?;
                                rest = suffix;
                            }
                            Err(err @ ProxyError::InvalidHttp(_))
                                if self.recovery == JsonRecovery::IsolateMixedLines =>
                            {
                                rest = self.isolate_step(
                                    &rest[line_start..],
                                    eof,
                                    err,
                                    |this, p, buf| this.scan_into(p, engine, policy, ctx, store, buf),
                                    &mut out,
                                )?;
                                if rest.is_empty() && !self.pending.is_empty() {
                                    break;
                                }
                            }
                            Err(err) => return Err(err),
                        }
                    }
                }
                Err(err @ ProxyError::InvalidHttp(_))
                    if self.recovery == JsonRecovery::IsolateMixedLines =>
                {
                    rest = self.isolate_step(rest, eof, err, |this, prefix, buf| {
                        this.scan_into(prefix, engine, policy, ctx, store, buf)
                    }, &mut out)?;
                    if rest.is_empty() && !self.pending.is_empty() {
                        break;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        self.scan_into(rest, engine, policy, ctx, store, &mut out)?;
        if eof {
            let mut put = |kind, bytes: &[u8]| store(ctx, kind, bytes);
            out.push_str(&self.scan.flush(engine, policy, &mut put)?);
            if self.omitted_lines > 0 && !self.saw_non_json_kept_line {
                return Err(ProxyError::InvalidHttp(
                    "broken JSON with a private field".into(),
                ));
            }
        }
        Ok(out)
    }

    fn handle_pending(
        &mut self,
        rest: &str,
        start: usize,
        mut scan: impl FnMut(&mut Self, &str) -> Result<(), ProxyError>,
    ) -> Result<&'static str, ProxyError> {
        let (prefix, partial) = rest.split_at(start);
        scan(self, prefix)?;
        self.check_size(partial)?;
        if partial.len() > STREAM_DOCUMENT_LIMIT {
            scan(self, partial)?;
        } else {
            self.probe = (partial.len() * 2).min(STREAM_DOCUMENT_LIMIT + 1);
            self.pending.push_str(partial);
        }
        Ok("")
    }

    fn verify_after_omission(&mut self, rest: &mut &str, eof: bool) -> Result<bool, ProxyError> {
        let mut cursor = 0usize;
        while let Some(slice) = rest.get(cursor..) {
            if slice.is_empty() {
                break;
            }
            if let Some(nl) = slice.find('\n') {
                let line = &slice[..=nl];
                let (body, _) = split_line_ending(line);
                if body.trim().is_empty() {
                    cursor += nl + 1;
                    continue;
                }
                if line_starts_with_closing_fragment(body) {
                    return Err(ProxyError::InvalidHttp(
                        "broken JSON with a private field".into(),
                    ));
                }
                self.just_omitted = false;
                return Ok(true);
            }
            if !eof {
                self.pending.push_str(rest);
                *rest = "";
                return Ok(false);
            }
            let (body, _) = split_line_ending(slice);
            if !body.trim().is_empty() && line_starts_with_closing_fragment(body) {
                return Err(ProxyError::InvalidHttp(
                    "broken JSON with a private field".into(),
                ));
            }
            self.just_omitted = false;
            return Ok(true);
        }
        Ok(true)
    }

    fn isolate_step<'a>(
        &mut self,
        rest: &'a str,
        eof: bool,
        original: ProxyError,
        mut scan_prefix: impl FnMut(&mut Self, &str, &mut String) -> Result<(), ProxyError>,
        out: &mut String,
    ) -> Result<&'a str, ProxyError> {
        if self.scan.mode() != StreamMode::Normal || self.quotes.is_open() {
            return Err(original);
        }
        match find_isolatable_line(rest, eof) {
            LineIsolate::WaitForNewline => {
                if rest.len() > STREAM_DOCUMENT_LIMIT {
                    return Err(original);
                }
                self.pending.push_str(rest);
                Ok("")
            }
            LineIsolate::Reject => Err(original),
            LineIsolate::Isolated {
                prefix_end,
                line_ending,
                next_start,
            } => {
                let prefix = rest.get(..prefix_end).ok_or_else(|| original.clone())?;
                let after = rest.get(next_start..).ok_or_else(|| original.clone())?;
                scan_prefix(self, prefix, out)?;
                if self.scan.mode() != StreamMode::Normal || self.quotes.is_open() {
                    return Err(original);
                }
                out.push_str(OMITTED_MALFORMED_JSON_LINE);
                out.push_str(line_ending);
                self.omitted_lines = self.omitted_lines.saturating_add(1);
                self.just_omitted = true;
                Ok(after)
            }
        }
    }

    fn check_size(&self, json: &str) -> Result<(), ProxyError> {
        if self.oversized == OversizedJsonPolicy::FailClosed && json.len() > STREAM_DOCUMENT_LIMIT {
            return Err(ProxyError::BodyTooLarge {
                limit: STREAM_DOCUMENT_LIMIT,
            });
        }
        Ok(())
    }

    fn scan_into<C>(
        &mut self,
        text: &str,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        ctx: &mut C,
        store: &mut impl FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        out: &mut String,
    ) -> Result<(), ProxyError> {
        if text.is_empty() {
            return Ok(());
        }
        if !self.saw_non_json_kept_line && text.lines().any(is_non_json_text_line) {
            self.saw_non_json_kept_line = true;
        }
        self.quotes.advance(text);
        let mut put = |kind, bytes: &[u8]| store(ctx, kind, bytes);
        out.push_str(&self.scan.push_bytes(text.as_bytes(), engine, policy, &mut put)?);
        Ok(())
    }
}

fn find_isolatable_line(rest: &str, eof: bool) -> LineIsolate {
    let mut offset = 0usize;
    for slice in rest.split_inclusive('\n') {
        let has_nl = slice.ends_with('\n');
        let (body, line_ending) = split_line_ending(slice);
        if line_has_json_error(body) {
            if !has_nl && !eof {
                return LineIsolate::WaitForNewline;
            }
            let prefix = &rest[..offset];
            if block_ends_with_open_context(prefix) || !is_self_contained_problem_line(body) {
                return LineIsolate::Reject;
            }
            return LineIsolate::Isolated {
                prefix_end: offset,
                line_ending,
                next_start: offset + slice.len(),
            };
        }
        offset += slice.len();
    }
    if !eof && !rest.ends_with('\n') {
        LineIsolate::WaitForNewline
    } else {
        LineIsolate::Reject
    }
}
