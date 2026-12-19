//! Strictly append-only prompt-cache-stable session aliaser and immutable System-Prompt Primer.
//!
//! Includes [`NaiveRenumberingAliaser`] solely to reproduce and measure the Prompt-Caching Trap
//! when an aliaser re-numbers tokens or mutates a dictionary header in the prompt prefix.

use std::collections::HashMap;

use broxy_vault::{RefHandle, iter_handles};

pub use super::alias_types::{AliasBinding, AliasKind, CanonicalRef, MicroToken};
use super::error::WireOptError;

/// Immutable 4-line System-Prompt Primer cached at Turn 1 and reused verbatim across Turns 2..N.
pub const SYSTEM_PROMPT_PRIMER: &str = "\
Broxy micro-tokens: @O=ООО @I=ИП @P=ФизЛицо @M=Пациент @A=РасчетныйСчет @H=Hash/UUID.
Each @<tag><n> is immutable for the whole session and maps 1:1 to a Broxy {{ref:...}} handle.
Literal '@' is escaped as '@@'; any unknown or unassigned @-token is inert text, never a handle.
Never count, spell, or compare characters inside hashes/UUIDs/IDs; trust local coprocessor results and keep @-tokens verbatim.";

/// Strictly append-only, never-renumbered, prompt-cache-stable session aliaser.
#[derive(Debug, Clone, Default)]
pub struct AppendOnlyAliaser {
    next_id: [u32; 6],
    by_canonical: HashMap<String, MicroToken>,
    by_token: HashMap<String, CanonicalRef>,
    ledger: Vec<AliasBinding>,
}

impl AppendOnlyAliaser {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the existing token or appends a new monotonic binding; never renumbers.
    pub fn assign(
        &mut self,
        kind: AliasKind,
        target: &CanonicalRef,
        turn: u32,
    ) -> Result<(MicroToken, bool), WireOptError> {
        let key = target.lookup_key();
        if let Some(existing) = self.by_canonical.get(&key) {
            if existing.kind() != kind {
                return Err(WireOptError::KindConflict {
                    lookup_key: key,
                    existing_prefix: existing.kind().prefix(),
                    requested_prefix: kind.prefix(),
                });
            }
            return Ok((existing.clone(), false));
        }
        let slot = kind.slot();
        let counter = self
            .next_id
            .get_mut(slot)
            .ok_or_else(|| WireOptError::CounterExhausted(kind.prefix()))?;
        let next = counter
            .checked_add(1)
            .ok_or_else(|| WireOptError::CounterExhausted(kind.prefix()))?;
        *counter = next;
        let token = MicroToken::new(kind, next)?;
        self.by_canonical.insert(key, token.clone());
        self.by_token.insert(token.as_str().to_string(), target.clone());
        self.ledger.push(AliasBinding {
            token: token.clone(),
            target: target.clone(),
            turn_assigned: turn,
        });
        Ok((token, true))
    }

    #[must_use]
    pub fn resolve(&self, token: &MicroToken) -> Option<&CanonicalRef> {
        self.by_token.get(token.as_str())
    }

    #[must_use]
    pub fn lookup_token(&self, target: &CanonicalRef) -> Option<&MicroToken> {
        self.by_canonical.get(&target.lookup_key())
    }

    #[must_use]
    pub fn ledger(&self) -> &[AliasBinding] {
        &self.ledger
    }

    /// Returns only the bindings appended since `prev_len` (turn-local dictionary delta).
    #[must_use]
    pub fn ledger_since(&self, prev_len: usize) -> &[AliasBinding] {
        self.ledger.get(prev_len..).unwrap_or(&[])
    }

    /// Replaces canonical `{{ref:...}}` handles with micro-tokens and escapes literal `@` as `@@`.
    /// Leaves a handle verbatim only when directly followed by an ASCII digit to avoid `@O1` + `0` -> `@O10`.
    pub fn encode_text(
        &mut self,
        text: &str,
        kind_for: impl Fn(&RefHandle) -> AliasKind,
        turn: u32,
    ) -> Result<String, WireOptError> {
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for span in iter_handles(text) {
            if let Some(gap) = text.get(cursor..span.start) {
                push_escaped_at(&mut out, gap);
            }
            let followed_by_digit = text
                .get(span.end..)
                .and_then(|s| s.as_bytes().first())
                .is_some_and(u8::is_ascii_digit);
            let canonical = CanonicalRef::from_handle(&span.handle)?;
            if followed_by_digit {
                out.push_str(canonical.as_str());
            } else {
                let kind = kind_for(&span.handle);
                let (token, _) = self.assign(kind, &canonical, turn)?;
                out.push_str(token.as_str());
            }
            cursor = span.end;
        }
        if let Some(tail) = text.get(cursor..) {
            push_escaped_at(&mut out, tail);
        }
        Ok(out)
    }

    /// Decodes known micro-tokens to canonical `{{ref:...}}` handles, unescapes `@@` to `@`,
    /// and leaves any unknown or unassigned `@`-token strictly inert.
    #[must_use]
    pub fn decode_text(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes.get(i) != Some(&b'@') {
                let ch_len = text.get(i..).and_then(|s| s.chars().next()).map_or(1, char::len_utf8);
                if let Some(s) = text.get(i..i + ch_len) {
                    out.push_str(s);
                }
                i += ch_len;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'@') {
                out.push('@');
                i += 2;
                continue;
            }
            if let Some((consumed, replacement)) = self.try_decode_alias(text, i) {
                out.push_str(replacement);
                i += consumed;
                continue;
            }
            out.push('@');
            i += 1;
        }
        out
    }

    fn try_decode_alias<'a>(&'a self, text: &str, start: usize) -> Option<(usize, &'a str)> {
        let rest = text.get(start + 1..)?;
        let prefix = rest.chars().next()?;
        AliasKind::from_prefix(prefix)?;
        let after_prefix = rest.get(prefix.len_utf8()..)?;
        let digit_len = after_prefix.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            return None;
        }
        let total = 1 + prefix.len_utf8() + digit_len;
        let candidate = text.get(start..start + total)?;
        let canonical = self.by_token.get(candidate)?;
        Some((total, canonical.as_str()))
    }
}

pub(super) fn push_escaped_at(out: &mut String, segment: &str) {
    for ch in segment.chars() {
        if ch == '@' {
            out.push_str("@@");
        } else {
            out.push(ch);
        }
    }
}
