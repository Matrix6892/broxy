//! Strict streaming JSON framing and bounded transition back to mixed-line recovery.

use broxy_scanner::{ScanPolicy, ScannerEngine, domain::stream::StreamMode};
use broxy_vault::{RefHandle, RefKind, VaultError};
use zeroize::Zeroize;

use super::{RedactMode, STREAM_DOCUMENT_LIMIT, StreamRedactor};
use crate::domain::error::ProxyError;
use crate::domain::mixed_json::{JsonFrame, json_frame};

impl StreamRedactor {
    pub(super) fn push_strict_step<C, S, R>(
        &mut self,
        input: &str,
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        hooks: (&mut S, &mut R),
        out: &mut String,
    ) -> Result<(usize, String), ProxyError>
    where
        S: FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&mut C, &str) -> Result<String, ProxyError>,
    {
        let (store, redact_doc) = hooks;
        let split_at_nl = matches!(
            &self.mode,
            RedactMode::Strict {
                pending,
                return_to_mixed_at_nl: true,
                ..
            } if pending.is_empty()
        );
        // A pending frame only needs bytes up to the next geometric probe.
        // Taking the whole block here copied its suffix once per document.
        let (piece, consumed) = if let RedactMode::Strict {
            pending, probe, return_to_mixed_at_nl: true,
        } = &self.mode && !pending.is_empty() {
            let needed = probe.saturating_sub(pending.len()).max(1);
            let end = input.ceil_char_boundary(needed.min(input.len()));
            (input.get(..end).ok_or_else(super::broken_json_error)?, end)
        } else if split_at_nl && let Some(nl) = input.find('\n') {
            (input.get(..=nl).unwrap_or(input), nl + 1)
        } else {
            (input, input.len())
        };
        let leftover =
            self.push_strict_slice((piece, false), rules, ctx, (store, redact_doc), out)?;
        if split_at_nl
            && piece.ends_with('\n')
            && matches!(
                &self.mode,
                RedactMode::Strict {
                    pending,
                    return_to_mixed_at_nl: true,
                    ..
                } if pending.is_empty()
            )
        {
            self.mode = RedactMode::MixedLine {
                line_buf: String::new(),
            };
        }
        Ok((consumed, leftover))
    }

    pub(super) fn push_strict_slice<C, S, R>(
        &mut self,
        slice: (&str, bool),
        rules: (&ScannerEngine, &ScanPolicy),
        ctx: &mut C,
        hooks: (&mut S, &mut R),
        out: &mut String,
    ) -> Result<String, ProxyError>
    where
        S: FnMut(&mut C, RefKind, &[u8]) -> Result<RefHandle, VaultError>,
        R: FnMut(&mut C, &str) -> Result<String, ProxyError>,
    {
        let (chunk, eof) = slice;
        let (store, redact_doc) = hooks;
        let (mut buf, mut return_to_mixed) = match &mut self.mode {
            RedactMode::Strict {
                pending,
                probe,
                return_to_mixed_at_nl,
            } => {
                if !chunk.is_empty() {
                    pending.push_str(chunk);
                    if !eof && pending.len() < *probe {
                        return Ok(String::new());
                    }
                }
                *probe = 0;
                (std::mem::take(pending), *return_to_mixed_at_nl)
            }
            RedactMode::MixedLine { .. } => return Ok(String::new()),
        };
        let mut rest = buf.as_str();
        let mut hand_back = String::new();
        while !rest.is_empty() {
            match json_frame(rest, eof)? {
                JsonFrame::Text => break,
                JsonFrame::Pending(start) => {
                    let (prefix, partial) = rest.split_at(start);
                    self.quotes.advance(prefix);
                    self.scan_into(prefix, rules, ctx, store, out)?;
                    self.check_size(partial)?;
                    if partial.len() > STREAM_DOCUMENT_LIMIT {
                        self.quotes.advance(partial);
                        self.scan_into(partial, rules, ctx, store, out)?;
                        return_to_mixed = false;
                    } else if let RedactMode::Strict { pending, probe, .. } = &mut self.mode {
                        *probe = (partial.len() * 2).min(STREAM_DOCUMENT_LIMIT + 1);
                        pending.push_str(partial);
                    }
                    rest = "";
                    break;
                }
                JsonFrame::Complete(span) => {
                    let (prefix, tail) = rest.split_at(span.start);
                    let (json, suffix) = tail.split_at(span.len());
                    self.quotes.advance(prefix);
                    self.scan_into(prefix, rules, ctx, store, out)?;
                    self.check_size(json)?;
                    if self.scan.mode() != StreamMode::Normal {
                        self.scan_into(json, rules, ctx, store, out)?;
                    } else {
                        let redacted = redact_doc(ctx, json)?;
                        self.scan_into(&redacted, rules, ctx, store, out)?;
                    }
                    rest = suffix;
                    if return_to_mixed && let Some(nl) = rest.find('\n') {
                        let (line_tail, next_lines) = rest.split_at(nl + 1);
                        hand_back = next_lines.to_owned();
                        if self.finish_strict_line_tail(
                            line_tail,
                            rules,
                            ctx,
                            (store, redact_doc),
                            out,
                        )? {
                            self.mode = RedactMode::MixedLine {
                                line_buf: String::new(),
                            };
                        }
                        rest = "";
                        break;
                    }
                }
            }
        }
        if !rest.is_empty() {
            self.quotes.advance(rest);
            self.scan_into(rest, rules, ctx, store, out)?;
        }
        if let RedactMode::Strict {
            return_to_mixed_at_nl,
            ..
        } = &mut self.mode
        {
            *return_to_mixed_at_nl = return_to_mixed;
        }
        buf.zeroize();
        Ok(hand_back)
    }
}
