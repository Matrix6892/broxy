//! Physical-line buffering and conservative mixed-output isolation for [`StreamRedactor`].
//!
//! Guarantees:
//! - Complete physical lines (`<= MAX_RECOVERY_LINE_BYTES`) are classified before ANY byte of a
//!   problem line reaches [`StreamScanner`].
//! - Omission markers flow through [`StreamScanner`] in exact FIFO line order.
//! - Post-omission blank lines consume O(1) memory; non-LF lines exceeding the cap fail closed.

use broxy_scanner::{ScanPolicy, ScannerEngine, domain::stream::StreamMode};
use broxy_vault::{RefHandle, RefKind, VaultError};

use super::{
    MAX_RECOVERY_LINE_BYTES, RedactMode, STREAM_DOCUMENT_LIMIT, StreamRedactor, broken_json_error,
};
use crate::domain::error::ProxyError;
use crate::domain::mixed_json::{
    JsonFrame, OMITTED_MALFORMED_JSON_LINE, is_non_json_text_line, is_self_contained_problem_line,
    json_frame, line_has_json_error, line_starts_with_closing_fragment, split_line_ending,
};

enum LineOutcome {
    Plain,
    Clean {
        redacted_line: String,
        non_json_gaps: String,
    },
    Pending {
        redacted_prefix: String,
        non_json_gaps: String,
        pending_tail: String,
    },
    Broken(ProxyError),
}

impl StreamRedactor {
    pub(super) fn push_mixed_step<C, S, R>(
        &mut self,
        input: &str,
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        hooks: (&mut S, &mut R),
        out: &mut String,
    ) -> Result<usize, ProxyError>
    where
        S: FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&mut C, &str) -> Result<String, ProxyError>,
    {
        let (store, redact_doc) = hooks;
        let RedactMode::MixedLine { line_buf } = &mut self.mode else {
            return Ok(0);
        };
        if let Some(nl) = input.find('\n') {
            let head = input.get(..=nl).unwrap_or(input);
            if line_buf.len().saturating_add(head.len()) > MAX_RECOVERY_LINE_BYTES {
                if self.just_omitted {
                    return Err(broken_json_error());
                }
                let mut oversized = std::mem::take(line_buf);
                oversized.push_str(head);
                self.mode = RedactMode::Strict {
                    pending: String::new(),
                    probe: 0,
                    return_to_mixed_at_nl: true,
                };
                let tail = self.push_strict_slice(
                    (&oversized, false),
                    rules,
                    ctx,
                    (store, redact_doc),
                    out,
                )?;
                if matches!(
                    &self.mode,
                    RedactMode::Strict {
                        pending,
                        return_to_mixed_at_nl: true,
                        ..
                    } if pending.is_empty()
                ) {
                    self.mode = RedactMode::MixedLine {
                        line_buf: String::new(),
                    };
                }
                if !tail.is_empty() {
                    self.push_visible(&tail, rules, ctx, (store, redact_doc), out)?;
                }
                return Ok(nl + 1);
            }
            if line_buf.is_empty() {
                self.process_complete_mixed_line(
                    (head, true),
                    rules,
                    ctx,
                    (store, redact_doc),
                    out,
                )?;
            } else {
                let mut full = std::mem::take(line_buf);
                full.push_str(head);
                self.process_complete_mixed_line(
                    (&full, true),
                    rules,
                    ctx,
                    (store, redact_doc),
                    out,
                )?;
            }
            return Ok(nl + 1);
        }

        if line_buf.len().saturating_add(input.len()) > MAX_RECOVERY_LINE_BYTES {
            if self.just_omitted {
                return Err(broken_json_error());
            }
            let mut oversized = std::mem::take(line_buf);
            oversized.push_str(input);
            self.mode = RedactMode::Strict {
                pending: String::new(),
                probe: 0,
                return_to_mixed_at_nl: true,
            };
            let tail = self.push_strict_slice(
                (&oversized, false),
                rules,
                ctx,
                (store, redact_doc),
                out,
            )?;
            if !tail.is_empty() {
                self.push_visible(&tail, rules, ctx, (store, redact_doc), out)?;
            }
            return Ok(input.len());
        }
        line_buf.push_str(input);
        Ok(input.len())
    }

    pub(super) fn process_complete_mixed_line<C, S, R>(
        &mut self,
        input: (&str, bool),
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        hooks: (&mut S, &mut R),
        out: &mut String,
    ) -> Result<(), ProxyError>
    where
        S: FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&mut C, &str) -> Result<String, ProxyError>,
    {
        let (line, has_nl) = input;
        let (store, redact_doc) = hooks;
        let (body, line_ending) = split_line_ending(line);
        if self.just_omitted {
            if body.trim().is_empty() {
                return self.scan_into(line, rules, ctx, store, out);
            }
            if line_starts_with_closing_fragment(body) {
                return Err(broken_json_error());
            }
            self.just_omitted = false;
        }
        if self.scan.mode() != StreamMode::Normal {
            if self.quotes.is_open() && line_has_json_error(body) {
                return Err(broken_json_error());
            }
            self.quotes.advance(line);
            return self.scan_into(line, rules, ctx, store, out);
        }

        match self.classify_mixed_line(body, line_ending, has_nl, ctx, redact_doc)? {
            LineOutcome::Plain => {
                if !self.saw_non_json_kept_line && is_non_json_text_line(body) {
                    self.saw_non_json_kept_line = true;
                }
                self.quotes.advance(line);
                self.scan_into(line, rules, ctx, store, out)
            }
            LineOutcome::Clean {
                redacted_line,
                non_json_gaps,
            } => {
                if !self.saw_non_json_kept_line && is_non_json_text_line(body) {
                    self.saw_non_json_kept_line = true;
                }
                self.quotes.advance(&non_json_gaps);
                self.scan_into(&redacted_line, rules, ctx, store, out)
            }
            LineOutcome::Pending {
                redacted_prefix,
                non_json_gaps,
                pending_tail,
            } => {
                self.quotes.advance(&non_json_gaps);
                self.scan_into(&redacted_prefix, rules, ctx, store, out)?;
                self.check_size(&pending_tail)?;
                self.mode = RedactMode::Strict {
                    probe: (pending_tail.len() * 2).min(STREAM_DOCUMENT_LIMIT + 1),
                    pending: pending_tail,
                    return_to_mixed_at_nl: true,
                };
                Ok(())
            }
            LineOutcome::Broken(err) => {
                if self.quotes.is_open() || !is_self_contained_problem_line(body) {
                    return Err(err);
                }
                // Route the fixed marker through StreamScanner so FIFO line order is preserved.
                let mut marker = String::with_capacity(
                    OMITTED_MALFORMED_JSON_LINE.len() + line_ending.len(),
                );
                marker.push_str(OMITTED_MALFORMED_JSON_LINE);
                marker.push_str(line_ending);
                self.scan_into(&marker, rules, ctx, store, out)?;
                self.omitted_lines = self.omitted_lines.saturating_add(1);
                self.just_omitted = true;
                Ok(())
            }
        }
    }

    fn classify_mixed_line<C>(
        &self,
        body: &str,
        line_ending: &'static str,
        has_nl: bool,
        ctx: &mut C,
        redact_doc: &mut impl FnMut(&mut C, &str) -> Result<String, ProxyError>,
    ) -> Result<LineOutcome, ProxyError> {
        let mut rest = body;
        let mut redacted = String::new();
        let mut gaps = String::new();
        let mut saw_json = false;
        while !rest.is_empty() {
            match json_frame(rest, !has_nl) {
                Ok(JsonFrame::Text) => {
                    if saw_json {
                        redacted.push_str(rest);
                        gaps.push_str(rest);
                    }
                    break;
                }
                Ok(JsonFrame::Pending(start)) => {
                    let (prefix, partial) = rest.split_at(start);
                    redacted.push_str(prefix);
                    gaps.push_str(prefix);
                    let mut pending_tail = String::with_capacity(partial.len() + line_ending.len());
                    pending_tail.push_str(partial);
                    pending_tail.push_str(line_ending);
                    return Ok(LineOutcome::Pending {
                        redacted_prefix: redacted,
                        non_json_gaps: gaps,
                        pending_tail,
                    });
                }
                Ok(JsonFrame::Complete(span)) => {
                    saw_json = true;
                    let (prefix, tail) = rest.split_at(span.start);
                    let (json, suffix) = tail.split_at(span.len());
                    self.check_size(json)?;
                    match redact_doc(ctx, json) {
                        Ok(masked) => {
                            redacted.push_str(prefix);
                            redacted.push_str(&masked);
                            gaps.push_str(prefix);
                            rest = suffix;
                        }
                        Err(err @ ProxyError::InvalidHttp(_)) => {
                            return Ok(LineOutcome::Broken(err));
                        }
                        Err(err) => return Err(err),
                    }
                }
                Err(err @ ProxyError::InvalidHttp(_)) => return Ok(LineOutcome::Broken(err)),
                Err(err) => return Err(err),
            }
        }
        if !saw_json {
            return Ok(LineOutcome::Plain);
        }
        redacted.push_str(line_ending);
        gaps.push_str(line_ending);
        Ok(LineOutcome::Clean {
            redacted_line: redacted,
            non_json_gaps: gaps,
        })
    }

    pub(super) fn finish_strict_line_tail<C, S, R>(
        &mut self,
        mut rest: &str,
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        hooks: (&mut S, &mut R),
        out: &mut String,
    ) -> Result<bool, ProxyError>
    where
        S: FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&mut C, &str) -> Result<String, ProxyError>,
    {
        let (store, redact_doc) = hooks;
        while !rest.is_empty() {
            match json_frame(rest, false)? {
                JsonFrame::Text => {
                    self.quotes.advance(rest);
                    self.scan_into(rest, rules, ctx, store, out)?;
                    return Ok(true);
                }
                JsonFrame::Pending(start) => {
                    let (prefix, partial) = rest.split_at(start);
                    self.quotes.advance(prefix);
                    self.scan_into(prefix, rules, ctx, store, out)?;
                    self.check_size(partial)?;
                    if let RedactMode::Strict { pending, probe, .. } = &mut self.mode {
                        *probe = (partial.len() * 2).min(STREAM_DOCUMENT_LIMIT + 1);
                        pending.push_str(partial);
                    }
                    return Ok(false);
                }
                JsonFrame::Complete(span) => {
                    let (prefix, tail) = rest.split_at(span.start);
                    let (json, suffix) = tail.split_at(span.len());
                    self.quotes.advance(prefix);
                    self.scan_into(prefix, rules, ctx, store, out)?;
                    self.check_size(json)?;
                    let masked = redact_doc(ctx, json)?;
                    self.scan_into(&masked, rules, ctx, store, out)?;
                    rest = suffix;
                }
            }
        }
        Ok(true)
    }
}
