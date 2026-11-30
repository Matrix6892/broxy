use super::{
    Ends, Header, MAX_HANDLE_BYTES, MAX_PEM_CARRY, PemBody, Phase, RefKind, Rules, ScannerError, Store,
    StreamScanner, Token, consume, extract_handles_if_present, find_partial_handle_start, header_from,
    render_protected, retreat,
};

impl StreamScanner {
    pub(super) fn token_step(&mut self, kind: Token, eof: bool, rules: &Rules, out: &mut String) -> bool {
        let text = &self.pending;
        let limit = if eof {
            text.len()
        } else {
            find_partial_handle_start(text)
        };
        let header = header_from(&text[..limit], 0);
        let pem_start = match &header {
            Some(Header::Confirmed { start, .. }) => *start,
            Some(Header::Partial { start }) if !eof => *start,
            Some(Header::Partial { .. }) | None => limit,
        };
        let probe = &text[..pem_start];
        let handles = extract_handles_if_present(probe);
        let mut stop = kind.extent(probe, 0, &handles, &mut Ends::default()).0;
        let next = if stop < probe.len() {
            let crossing = rules
                .tails(&probe[..stop], &self.heads, self.left)
                .into_iter()
                .find_map(|head| head.crossing_authority(probe, stop, &handles));
            Some(crossing.map_or(Phase::Text, Phase::Token))
        } else if let Some(Header::Confirmed { start, body, footer }) = header {
            let outer = kind.quoted().then(|| kind.after(probe));
            Some(Phase::Pem {
                footer,
                outer,
                body: PemBody::Buffered(body - start),
            })
        } else {
            None
        };
        if next.is_none() && !eof {
            let keep = text.floor_char_boundary(text.len().saturating_sub(MAX_HANDLE_BYTES));
            stop = rules.keep_intro(text, stop.min(keep));
        }
        stop = retreat(stop, handles.iter().copied());
        for (hs, he) in handles {
            if he <= stop {
                out.push_str(&text[hs..he]);
            }
        }
        if matches!(next, Some(Phase::Text)) {
            self.covered = stop;
        } else {
            self.heads = rules.tails(&text[..stop], &self.heads, self.left);
            self.phase = Phase::Token(kind.after(&text[..stop]));
            consume(&mut self.pending, &mut self.left, stop);
        }
        if let Some(phase) = next {
            self.phase = phase;
            return true;
        }
        false
    }
    pub(super) fn pem_step(
        &mut self,
        eof: bool,
        rules: &Rules,
        store: &mut Store<'_>,
        out: &mut String,
    ) -> Result<bool, ScannerError> {
        let Phase::Pem { footer, outer, body } = &mut self.phase else {
            return Ok(false);
        };
        let text = &self.pending;
        let search_from = match body {
            PemBody::Buffered(cursor) => *cursor,
            PemBody::Suppressed => 0,
        };
        let end = text[search_from..]
            .find(footer.as_str())
            .map(|i| search_from + i + footer.len());
        let keep_from = text.floor_char_boundary(text.len().saturating_sub(footer.len() - 1));
        if end.is_none() && !eof && matches!(body, PemBody::Buffered(_)) && text.len() < MAX_PEM_CARRY {
            *body = PemBody::Buffered(search_from.max(keep_from));
            return Ok(false);
        }
        let mut consumed = end.unwrap_or(if eof {
            text.len()
        } else {
            keep_from.min(find_partial_handle_start(text))
        });
        let handles = extract_handles_if_present(text);
        consumed = retreat(consumed, handles.iter().copied());
        let (holes, _) = handles.split_at(handles.partition_point(|&(_, e)| e <= consumed));
        if matches!(body, PemBody::Buffered(_)) {
            render_protected(&text[..consumed], holes, RefKind::Pem, store, out)?;
            *body = PemBody::Suppressed;
        } else {
            for &(s, e) in &handles {
                if e <= consumed {
                    out.push_str(&text[s..e]);
                }
            }
        }
        if let Some(quote) = *outer {
            let chunk = &text[..consumed];
            *outer = (quote.end(chunk, 0, holes) == consumed).then(|| quote.after(chunk));
        }
        self.heads = rules.tails(&text[..consumed], &self.heads, self.left);
        consume(&mut self.pending, &mut self.left, consumed);
        if end.is_none() {
            return Ok(false);
        }
        self.phase = outer.map_or(Phase::Text, Phase::Token);
        Ok(true)
    }
}
