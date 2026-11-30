use super::{
    Body, DetectedSpan, FRAME, Header, Lexeme, MAX_HANDLE_BYTES, NORMAL_LIMIT, PemBody, Phase, Resume, Rules,
    ScanPolicy, ScannerEngine, ScannerError, Store, StreamScanner, Token, consume,
    extract_handles_if_present, find_partial_handle_start, header_from, is_hard_separator, open_header,
    render, resolve_overlaps, retreat, write_handles,
};

impl StreamScanner {
    pub(super) fn text_step(
        &mut self,
        eof: bool,
        engine: &ScannerEngine,
        policy: &ScanPolicy,
        store: &mut Store<'_>,
        out: &mut String,
    ) -> Result<bool, ScannerError> {
        let text = &self.pending;
        if !eof && text.len() <= FRAME {
            return Ok(false);
        }
        let handles = extract_handles_if_present(text);
        let mut facts = Vec::new();
        let (spans, syntax) = engine.region(
            text,
            policy,
            &handles,
            &self.heads,
            (self.left, self.syntax),
            |hit| facts.push(hit),
        );
        if eof {
            self.emit(text.len(), &spans, store, out)?;
            return Ok(true);
        }
        let mut target = text.floor_char_boundary(text.len() - FRAME);
        match policy.secrets.is_enabled().then(|| open_header(text)).flatten() {
            Some(Header::Partial { start }) => target = target.min(start),
            Some(Header::Confirmed { start, body, footer }) => {
                if text.len() < NORMAL_LIMIT {
                    return Ok(false);
                }
                let outer = facts.iter().find_map(|f| match f.body {
                    Body::Value(t) if t.quoted() && f.evidence.value_range.contains(&start) => {
                        Some(t.after(&text[f.evidence.value_range.start..start]))
                    }
                    Body::Expression | Body::Waiting(_) | Body::Value(_) => None,
                });
                self.emit(start, &spans, store, out)?;
                self.phase = Phase::Pem {
                    footer,
                    outer,
                    body: PemBody::Buffered(body - start),
                };
                return Ok(true);
            }
            None => {}
        }

        let ranges = || {
            spans
                .iter()
                .map(|s| (s.context_start, s.end))
                .chain(
                    facts
                        .iter()
                        .map(|f| (f.evidence.context, f.evidence.value_range.end)),
                )
                .chain(handles.iter().copied())
                .chain(syntax.contexts.iter().copied())
        };
        let cut = safe_cut(text, target, ranges());
        if cut > 0 {
            self.emit(cut, &spans, store, out)?;
            self.syntax = syntax.resume_at(cut);
            self.heads.extend(syntax.field_tails_at(cut));
            return Ok(true);
        }
        if text.len() < NORMAL_LIMIT {
            return Ok(false);
        }

        // The forced cut is inside a connected component of lexical intervals. Commit a
        // complete component, or carry its outermost still-open grammar through the next frame.
        let mut end = target;
        loop {
            let next = ranges()
                .filter(|&(s, _)| s < end)
                .fold(end, |acc, (_, e)| acc.max(e));
            if next == end {
                break;
            }
            end = next;
        }
        let partial = find_partial_handle_start(text);
        let open = facts
            .iter()
            .filter(|f| f.evidence.context < end && f.evidence.value_range.end >= partial)
            .min_by_key(|f| f.evidence.context);
        if let Some(hit) = open {
            if let Body::Waiting(head) = hit.body {
                self.emit(hit.evidence.value_range.end, &spans, store, out)?;
                self.heads.push(head);
            } else if let Some((at, head)) = hit.checkpoint
                && at >= FRAME
            {
                self.emit(at, &spans, store, out)?;
                self.heads.push(head);
            } else if let Body::Value(token) = hit.body {
                self.open_token(hit, token, &spans, &engine.rules, store, out)?;
            }
        } else {
            self.emit(end, &spans, store, out)?;
            self.syntax = syntax.resume_at(end);
            self.heads.extend(syntax.field_tails_at(end));
        }
        Ok(true)
    }

    fn emit(
        &mut self,
        end: usize,
        spans: &[DetectedSpan],
        store: &mut Store<'_>,
        out: &mut String,
    ) -> Result<(), ScannerError> {
        render(
            &self.pending,
            spans,
            self.covered.min(end)..end,
            write_handles(store),
            out,
        )?;
        self.covered = self.covered.saturating_sub(end);
        consume(&mut self.pending, &mut self.left, end);
        self.phase = Phase::Text;
        self.syntax = Resume::Plain;
        self.heads.clear();
        Ok(())
    }

    fn open_token(
        &mut self,
        hit: &Lexeme,
        token: Token,
        spans: &[DetectedSpan],
        rules: &Rules,
        store: &mut Store<'_>,
        out: &mut String,
    ) -> Result<(), ScannerError> {
        let value = hit.evidence.value_range.start;
        if hit.evidence.context >= FRAME {
            self.emit(hit.evidence.context, spans, store, out)?;
            return Ok(());
        }
        let text = &self.pending[value..];
        let mut end = text.floor_char_boundary(text.len().saturating_sub(MAX_HANDLE_BYTES));
        if let Some(Header::Confirmed { start, .. } | Header::Partial { start }) = header_from(text, 0) {
            end = end.min(start);
        }
        end = rules.keep_intro(text, end);
        end = retreat(end, extract_handles_if_present(text).into_iter());
        let from = hit.body_start.unwrap_or(value) - value;
        let continuation = token.after(&text[from.min(end)..end]);
        let heads = rules.tails(&self.pending[..value + end], &self.heads, self.left);
        if hit.accepted {
            self.emit(value + end, spans, store, out)?;
        } else {
            // A viable unconfirmed URI/JWT becomes fail-closed evidence at the cap.
            // Arbitrate it alongside the original claims, including higher-priority pieces.
            let mut prefix = spans.to_vec();
            prefix.push(DetectedSpan {
                start: value,
                end: value + end,
                context_start: hit.evidence.context,
                kind: hit.evidence.kind,
            });
            let claims = resolve_overlaps(prefix, &extract_handles_if_present(&self.pending));
            self.emit(value + end, &claims, store, out)?;
        }
        self.heads = heads;
        self.phase = Phase::Token(continuation);
        Ok(())
    }
}

/// Prefer a public separator. At the carry limit a grammar boundary or a saved
/// structural checkpoint is sufficient to reproduce the next decision.
fn safe_cut(text: &str, target: usize, ranges: impl Iterator<Item = (usize, usize)> + Clone) -> usize {
    let mut cut = target;
    loop {
        cut = text[..cut]
            .bytes()
            .rposition(is_hard_separator)
            .map_or(0, |i| i + 1);
        let safe = retreat(cut, ranges.clone());
        if safe == cut {
            break;
        }
        cut = safe;
    }
    if cut == 0 && text.len() >= NORMAL_LIMIT {
        cut = retreat(target, ranges);
    }
    cut
}
