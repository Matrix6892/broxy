//! Secret, hash/UUID, and fingerprint detection. Priority arbitration works on byte intervals.
//! At each candidate, the occupied union contains protected handles and all higher-priority
//! choices. Subtracting it preserves both sides of a fragmented credential. A clean candidate
//! must be disjoint in its entirety. Stable sorting preserves detector order for exact ties.
//! Whole-input arbitration takes O(m log m) for m candidates and handles.

mod hash;
mod intervals;
use hash::find_hashes_and_uuids;
pub(super) use intervals::{gaps, resolve_overlaps};

use super::lex::{Body, Lead, Left, Lexeme, Rules, is_field_name};
use super::syntax::{Resume, Syntax};
use broxy_vault::{HANDLE_PREFIX, RefKind, TaintLevel, extract_handles};

use super::config::ScanPolicy;
use super::entropy::collect_entropy_spans;
use super::error::ScannerError;
use super::fingerprint::find_fingerprint_spans_with_left;

/// A detected byte span in an input string together with its classified [`RefKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectedSpan {
    pub start: usize,
    pub end: usize,
    /// Earliest byte required to re-detect this span on its own (e.g. the `password=` or
    /// `Bearer ` trigger preceding a captured value; equals `start` for self-contained spans).
    pub context_start: usize,
    pub kind: RefKind,
}

/// The compiled grammar is shared by whole-input and framed detection.
pub struct ScannerEngine {
    pub(super) rules: Rules,
}

impl ScannerEngine {
    /// A single small CLI input cannot amortize construction of the full DFA.
    pub fn for_short_input() -> Result<Self, ScannerError> {
        Ok(Self { rules: Rules::short_input()? })
    }

    pub fn new() -> Result<Self, ScannerError> {
        Ok(Self { rules: Rules::new()? })
    }

    /// Detects all non-overlapping spans in `text` according to `policy`, sorted ascending.
    #[must_use]
    pub fn find_spans(&self, text: &str, policy: &ScanPolicy) -> Vec<DetectedSpan> {
        // Only these grammars can carry context over LF. Keep their entire input together.
        if !text.contains('\n')
            || text.as_bytes().contains(&b'"')
            || text.as_bytes().contains(&b'\'')
            || text.as_bytes().contains(&b'{')
            || self.has_pem_marker(text)
        {
            return self.scan_region(text, policy);
        }
        let mut lines = text.split_inclusive('\n').peekable();
        let mut out = Vec::new();
        let mut offset = 0;
        let mut unique_start = 0;
        while let Some(line) = lines.next() {
            let start = offset;
            offset += line.len();
            if lines.peek() != Some(&line) {
                continue;
            }
            append_shifted(
                &mut out,
                &self.scan_region(&text[unique_start..start], policy),
                unique_start,
            );
            let hits = self.scan_region(line, policy);
            append_shifted(&mut out, &hits, start);
            while lines.next_if_eq(&line).is_some() {
                append_shifted(&mut out, &hits, offset);
                offset += line.len();
            }
            unique_start = offset;
        }
        if unique_start == 0 {
            return self.scan_region(text, policy);
        }
        append_shifted(
            &mut out,
            &self.scan_region(&text[unique_start..], policy),
            unique_start,
        );
        out
    }

    fn scan_region(&self, text: &str, policy: &ScanPolicy) -> Vec<DetectedSpan> {
        self.region(
            text,
            policy,
            &extract_handles_if_present(text),
            &[],
            (Left::Boundary, Resume::Plain),
            |_| {},
        )
        .0
    }

    pub(super) fn region(
        &self,
        text: &str,
        policy: &ScanPolicy,
        protected: &[(usize, usize)],
        heads: &[Lead],
        (left, resume): (Left, Resume),
        mut witness: impl FnMut(Lexeme),
    ) -> (Vec<DetectedSpan>, Syntax) {
        if text.is_empty() {
            return (Vec::new(), Syntax::default());
        }
        let mut syntax = Syntax::read(text, left, &self.rules, resume, protected);
        let mut candidates = Vec::new();
        if policy.secrets.is_enabled() {
            if self.has_pem_marker(text) {
                find_pem_blocks(text, &mut candidates);
            }
            let mut expressions = Vec::new();
            let mut data_fields = Vec::new();
            self.rules.visit(
                text,
                protected,
                heads,
                left,
                |at| syntax.owns_parameter(at),
                |lexeme| {
                    let e = &lexeme.evidence;
                    if lexeme.body == Body::Expression {
                        expressions.push((e.context, e.value_range.clone()));
                        return;
                    }
                    if let Some(units) = syntax.assigned_data(&lexeme) {
                        data_fields.push((lexeme, units));
                        return;
                    }
                    if lexeme.accepted {
                        candidates.push(DetectedSpan {
                            context_start: e.context,
                            start: e.value_range.start,
                            end: e.value_range.end,
                            kind: e.kind,
                        });
                    }
                    witness(lexeme);
                },
            );
            for (mut field, units) in data_fields {
                syntax.claim_data_field(text, &mut field, units);
                witness(field);
            }
            for (context, range) in expressions {
                syntax.breaks.push((range.start, range.end));
                syntax.contexts.push((context, range.end));
            }
        }
        if policy.pass_by_ref.is_enabled() {
            find_hashes_and_uuids(text, policy, left, &mut candidates);
        }
        if policy.fingerprint.is_enabled() {
            candidates.extend(find_fingerprint_spans_with_left(text, left));
        }
        if policy.fingerprint.is_enabled() || policy.secrets.is_enabled() {
            super::lex::identities(text, protected, policy.secrets.is_enabled(), policy.fingerprint.is_enabled(), |hit| {
                if hit.accepted {
                    candidates.push(DetectedSpan { context_start: hit.evidence.context, start: hit.evidence.value_range.start, end: hit.evidence.value_range.end, kind: hit.evidence.kind });
                }
                witness(hit);
            });
        }

        syntax.finish();
        if !syntax.claims.is_empty() || !syntax.breaks.is_empty() {
            candidates.retain(|s| !syntax.owns_public(s));
            candidates.extend(syntax.claims.drain(..).filter(|s| {
                if s.kind == RefKind::Sha256 {
                    policy.pass_by_ref.is_enabled()
                } else {
                    policy.secrets.is_enabled()
                }
            }));
        }
        let mut resolved = resolve_overlaps(candidates, protected);

        if policy.secrets.is_enabled() {
            let mut excluded = protected.to_vec();
            for span in &resolved {
                excluded.push((span.start, span.end));
            }
            excluded.sort_by_key(|&(start, _)| start);
            let mut padded = Vec::new();
            let entropy_hits = collect_entropy_spans(
                text,
                policy.entropy_min_len,
                policy.entropy_threshold_milli,
                &excluded,
                &syntax.breaks,
                |span| padded.push(span),
            );
            if !padded.is_empty() {
                resolved.extend(padded);
                resolved = resolve_overlaps(resolved, protected);
            }
            if !entropy_hits.is_empty() {
                resolved.extend(entropy_hits);
                resolved.sort_by_key(|s| s.start);
            }
        }
        (resolved, syntax)
    }

    /// Returns true if `text` contains a PEM begin marker.
    #[must_use]
    pub fn has_pem_marker(&self, text: &str) -> bool {
        text.contains(super::pem::BEGIN)
    }
}

pub(super) fn extract_handles_if_present(text: &str) -> Vec<(usize, usize)> {
    if !text.contains(HANDLE_PREFIX) {
        return Vec::new();
    }
    extract_handles(text)
        .into_iter()
        .map(|h| (h.start, h.end))
        .collect()
}

fn append_shifted(out: &mut Vec<DetectedSpan>, spans: &[DetectedSpan], offset: usize) {
    out.extend(spans.iter().map(|s| DetectedSpan {
        start: s.start + offset,
        end: s.end + offset,
        context_start: s.context_start + offset,
        kind: s.kind,
    }));
}

/// Linear-time deterministic detector for PEM private key blocks (zero regex NFA blowup).
/// Fail-closed: scans to the matching `-----END ... PRIVATE KEY-----` footer regardless of key size,
/// and redacts unclosed blocks all the way to EOF so truncated or oversized PEM keys never leak.
fn find_pem_blocks(text: &str, out: &mut Vec<DetectedSpan>) {
    use super::pem::{Header, header_from};
    let mut cursor = 0;
    while let Some(Header::Confirmed { start, body, footer }) = header_from(text, cursor) {
        let end = text[body..]
            .find(&footer)
            .map_or(text.len(), |n| body + n + footer.len());
        out.push(DetectedSpan {
            start,
            end,
            context_start: start,
            kind: RefKind::Pem,
        });
        cursor = end;
    }
}

#[cfg(test)]
#[path = "../../tests/fixtures/prefilter_compatibility.rs"]
mod tests;
