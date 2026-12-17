//! Places where syntax determines the owner or boundary of a value before entropy is scored.
mod base64;
mod data;
pub(super) use data::extent as data_extent;
mod web;

use super::lex::{Body, Lead, Left, Lexeme, Rules, Token};
use super::patterns::DetectedSpan;
use broxy_vault::RefKind;
use std::ops::Range;

// Far enough below the normal streaming carry limit to commit a complete unit with lookahead.
const BLOCK: usize = 1024;

#[derive(Clone, Copy, Default)]
pub(super) enum Resume {
    #[default]
    Plain,
    Data(data::Media),
    Web(web::Position),
}

#[derive(Default)]
pub(super) struct Syntax {
    /// Remove these disjoint intervals before building entropy candidates.
    pub breaks: Vec<(usize, usize)>,
    /// A public digest or asset owns even incidental hash-shaped substrings.
    public: Vec<(usize, usize)>,
    /// The URL parser already knows where each of these parameter names' values ends.
    parameters: Vec<(usize, usize)>,
    digests: Vec<(usize, usize)>,
    /// A stream must retain enough context to decide the complete form.
    pub contexts: Vec<(usize, usize)>,
    cuts: Vec<(usize, Resume)>,
    // The checkpoints for each data URI, indexed by the start of its assigned value.
    data_units: Vec<(usize, Range<usize>)>,
    field_tails: Vec<(usize, Lead)>,
    pub claims: Vec<DetectedSpan>,
}

impl Syntax {
    pub fn read(text: &str, left: Left, rules: &Rules, resume: Resume, handles: &[(usize, usize)]) -> Self {
        let mut syntax = Self::default();
        let mut uri_end = match resume {
            Resume::Plain => 0,
            Resume::Web(position) => web::scan(text, 0, 0, position, rules, handles, &mut syntax),
            Resume::Data(media) => data::payload(text, 0, 0, media, rules, handles, &mut syntax),
        };
        for (colon, _) in text.match_indices(':') {
            if colon < uri_end {
                continue;
            }
            if let Some(start) = scheme_start(text, colon, "data", left) {
                if let Some(end) = data::recognize(text, start, colon + 1, rules, handles, &mut syntax) {
                    uri_end = end;
                }
            } else if text[colon + 1..].starts_with("//")
                && let Some(start) = scheme_start(text, colon, "https", left)
                    .or_else(|| scheme_start(text, colon, "http", left))
                    .or_else(|| scheme_start(text, colon, "wss", left))
                    .or_else(|| scheme_start(text, colon, "ws", left))
            {
                uri_end = web::scan(
                    text,
                    start,
                    colon + 3,
                    web::Position::Authority,
                    rules,
                    handles,
                    &mut syntax,
                );
            }
        }
        for (start, _) in text.match_indices("sha") {
            syntax.integrity(text, start, left, rules);
        }
        syntax
    }

    pub fn finish(&mut self) {
        if !self.public.is_empty() {
            self.public.sort_unstable();
        }
        if !self.breaks.is_empty() {
            self.breaks.sort_unstable();
            self.breaks.dedup_by(|next, prev| {
                if next.0 > prev.1 {
                    return false;
                }
                prev.1 = prev.1.max(next.1);
                true
            });
        }
    }

    fn unit(&mut self, start: usize, end: usize, next: Resume) {
        if start < end {
            self.contexts.push((start, end));
            self.cuts.push((end, next));
        }
    }

    pub fn resume_at(&self, at: usize) -> Resume {
        self.cuts
            .binary_search_by_key(&at, |&(end, _)| end)
            .ok()
            .and_then(|i| self.cuts.get(i))
            .map_or(Resume::Plain, |&(_, state)| state)
    }

    pub fn assigned_data(&self, hit: &Lexeme) -> Option<Range<usize>> {
        if !hit.accepted
            || !matches!(
                hit.body,
                Body::Value(Token::Bare | Token::Single { .. } | Token::Double { .. } | Token::EscapedDouble { .. })
            )
        {
            return None;
        }
        let start = hit.evidence.value_range.start;
        let i = self.data_units.binary_search_by_key(&start, |(at, _)| *at).ok()?;
        self.data_units.get(i).map(|(_, cuts)| cuts.clone())
    }

    /// A labeled binary literal may outgrow the streaming buffer. Vault complete, aligned
    /// pieces in both modes, carrying the outer quote through a cut and into any trailing text.
    pub fn claim_data_field(&mut self, text: &str, hit: &mut Lexeme, units: Range<usize>) {
        let Body::Value(mut token) = hit.body else { return };
        let e = &mut hit.evidence;
        let Some(cuts) = self.cuts.get(units) else { return };
        let Some((_, full)) = cuts.split_last() else {
            return;
        };
        for &(cut, _) in full.iter().skip(2).step_by(3) {
            if cut >= e.value_range.end {
                break;
            }
            self.claims.push(DetectedSpan {
                context_start: e.context,
                start: e.value_range.start,
                end: cut,
                kind: e.kind,
            });
            token = token.after(&text[e.value_range.start..cut]);
            self.field_tails.push((cut, Lead::Inside(token, e.kind, 0)));
            e.context = cut;
            e.value_range.start = cut;
            hit.body_start = Some(cut);
            hit.checkpoint = None;
        }
        hit.body = Body::Value(token);
        self.claim(e.context, e.value_range.clone(), e.kind);
    }

    pub fn field_tails_at(&self, cut: usize) -> impl Iterator<Item = Lead> + '_ {
        self.field_tails
            .iter()
            .filter_map(move |&(at, lead)| (at == cut).then_some(lead))
    }

    fn integrity(&mut self, text: &str, start: usize, left: Left, rules: &Rules) {
        let tail = &text[start..];
        let Some((prefix, size)) = [("sha256-", 32usize), ("sha384-", 48), ("sha512-", 64)]
            .into_iter()
            .find(|(prefix, _)| tail.starts_with(prefix))
        else {
            return;
        };
        let after = &tail[prefix.len()..];
        let before = left.before(text, start);
        if before.word() || matches!(before, Left::Punctuation(b'+' | b'-' | b'/' | b'.')) {
            return;
        }
        let len = after.bytes().take(257).take_while(|&b| token_byte(b)).count();
        if len > 256 {
            return;
        }
        let end = start + prefix.len() + len;
        let value = &after[..len];
        if len == size.div_ceil(3) * 4 && base64::decode(value.as_bytes(), |_| {}) == Some(size) {
            self.public.push((start, end));
            self.digests.push((start, end));
            self.breaks.push((start, end));
            self.claim(start, start..end, RefKind::Sha256);
        } else if !value.is_empty()
            && (rules.credential_before(value.as_bytes(), value.len())
                || value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')))
        {
            self.claim(start, start..end, RefKind::Secret);
        }
    }

    pub fn owns_public(&self, span: &DetectedSpan) -> bool {
        contains(&self.public, span.context_start..span.end)
            || span.kind == RefKind::Secret && self.digests.binary_search(&(span.start, span.end)).is_ok()
    }

    pub fn owns_parameter(&self, at: usize) -> bool {
        contains(&self.parameters, at..at + 1)
    }

    fn claim(&mut self, context_start: usize, range: Range<usize>, kind: RefKind) {
        if !range.is_empty() {
            self.claims.push(DetectedSpan {
                start: range.start,
                end: range.end,
                context_start,
                kind,
            });
        }
    }
}

fn contains(ranges: &[(usize, usize)], span: Range<usize>) -> bool {
    let after = ranges.partition_point(|&(start, _)| start <= span.start);
    after
        .checked_sub(1)
        .and_then(|i| ranges.get(i))
        .is_some_and(|&(_, end)| span.end <= end)
}

/// Protected handles are indivisible, including their passport punctuation.
fn delimiter_at(
    text: &str,
    at: usize,
    handles: &[(usize, usize)],
    is_delimiter: impl Fn(char) -> bool,
) -> usize {
    for gap in crate::domain::patterns::gaps(at..text.len(), handles) {
        if let Some(n) = text[gap.clone()].find(&is_delimiter) {
            return gap.start + n;
        }
    }
    text.len()
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-' | b'.')
}

fn scheme_start(text: &str, colon: usize, scheme: &str, left: Left) -> Option<usize> {
    let start = colon.checked_sub(scheme.len())?;
    if !text.get(start..colon)?.eq_ignore_ascii_case(scheme) {
        return None;
    }
    let before = left.before(text, start);
    if before.word() || matches!(before, Left::Punctuation(b'.' | b'-' | b'+')) {
        return None;
    }
    Some(start)
}
