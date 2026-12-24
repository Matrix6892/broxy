//! Bounded RFC 4648 base64 codec, single-pass visual alias restoration, and per-request
//! zeroizing [`VisualReplyContext`] for `broxy.visual.v1`.

use zeroize::Zeroize;

use crate::domain::error::ProxyError;
use crate::domain::json_walk::rehydrate_json_body;
use crate::domain::session_alias::{MAX_SESSION_ALIASES, parse_bounded_alias_at};

use super::VisualAlias;

/// Standard RFC 4648 base64 encoder (zero dependencies).
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3).saturating_mul(4));
    for chunk in bytes.chunks(3) {
        let [b0, b1, b2] = match chunk {
            [a] => [*a, 0, 0],
            [a, b] => [*a, *b, 0],
            [a, b, c, ..] => [*a, *b, *c],
            [] => continue,
        };
        let i0 = usize::from(b0 >> 2);
        let i1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let i2 = usize::from(((b1 & 0x0f) << 2) | (b2 >> 6));
        let i3 = usize::from(b2 & 0x3f);
        if let Some(&c) = TABLE.get(i0) {
            out.push(char::from(c));
        }
        if let Some(&c) = TABLE.get(i1) {
            out.push(char::from(c));
        }
        if chunk.len() > 1 {
            if let Some(&c) = TABLE.get(i2) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            if let Some(&c) = TABLE.get(i3) {
                out.push(char::from(c));
            }
        } else {
            out.push('=');
        }
    }
    out
}

/// Strict bounded RFC 4648 base64 decoder (ignores ASCII whitespace; rejects invalid chars,
/// malformed padding, and payloads exceeding `max_bytes`).
#[must_use]
pub fn decode_base64_bounded(input: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() / 4).saturating_mul(3).min(max_bytes));
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;
    let mut saw_pad = false;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            if qlen < 2 || pad >= 2 {
                return None;
            }
            saw_pad = true;
            pad += 1;
            qlen += 1;
        } else {
            if saw_pad {
                return None;
            }
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            *quad.get_mut(qlen)? = val;
            qlen += 1;
        }
        if qlen == 4 {
            let emit = 3usize.checked_sub(pad)?;
            if out.len().saturating_add(emit) > max_bytes {
                return None;
            }
            let [a, b0, c, d] = quad;
            out.push((a << 2) | (b0 >> 4));
            if emit >= 2 {
                out.push((b0 << 4) | (c >> 2));
            }
            if emit == 3 {
                out.push((c << 6) | d);
            }
            quad = [0; 4];
            qlen = 0;
            pad = 0;
        }
    }
    if qlen != 0 {
        return None;
    }
    Some(out)
}

/// Restores visual placeholders (`@O1`, `$реквизиты_компании_1`, etc.) in a single longest-match
/// pass without double-expanding restored values or matching `@O1` inside `abc@O1.example`.
#[must_use]
pub fn restore_visual_aliases(text: &str, aliases: &[(&str, &str)]) -> String {
    if aliases.is_empty() || text.is_empty() {
        return text.to_owned();
    }
    let mut ordered: Vec<(&str, &str)> = aliases.to_vec();
    ordered.sort_by_key(|(ph, _)| std::cmp::Reverse(ph.len()));

    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    while let Some(rest) = text.get(pos..) {
        if rest.is_empty() {
            break;
        }
        let matched = ordered.iter().find(|&&(ph, _)| {
            if ph.is_empty() || !rest.starts_with(ph) {
                return false;
            }
            if ph.starts_with('@') {
                parse_bounded_alias_at(text, pos).is_some_and(|(len, _, _)| len == ph.len())
            } else {
                true
            }
        });
        if let Some(&(ph, orig)) = matched {
            out.push_str(orig);
            pos += ph.len();
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Strictly request-scoped visual alias table paired to ONE outbound HTTP request and its single
/// paired HTTP/SSE response. Never stored in global/session state; zeroized immediately on drop.
#[derive(Default)]
pub struct VisualReplyContext {
    aliases: Vec<VisualAlias>,
}

impl std::fmt::Debug for VisualReplyContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VisualReplyContext")
            .field("aliases_len", &self.aliases.len())
            .finish()
    }
}

impl Drop for VisualReplyContext {
    fn drop(&mut self) {
        for alias in &mut self.aliases {
            alias.placeholder.zeroize();
            alias.original.zeroize();
            if let Some(kind) = alias.kind.as_mut() {
                kind.zeroize();
            }
        }
        self.aliases.clear();
    }
}

impl VisualReplyContext {
    /// Creates a request-scoped reply context from validated aliases.
    #[must_use]
    pub fn from_aliases(aliases: Vec<VisualAlias>) -> Self {
        Self { aliases }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.aliases.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.aliases.len()
    }

    /// Merges validated visual aliases for a single outbound request, enforcing capacity and
    /// rejecting conflicting mappings for the same placeholder fail-closed.
    pub fn extend_checked(&mut self, incoming: Vec<VisualAlias>) -> Result<(), &'static str> {
        for alias in incoming {
            if let Some(existing) = self
                .aliases
                .iter()
                .find(|a| a.placeholder == alias.placeholder)
            {
                if existing.original != alias.original {
                    return Err("conflicting visual alias placeholder within request");
                }
                continue;
            }
            if self.aliases.len() >= MAX_SESSION_ALIASES {
                return Err("visual alias request capacity exceeded");
            }
            self.aliases.push(alias);
        }
        Ok(())
    }

    /// Restores visual placeholders (`[V<16hex>_<n>]`, etc.) inside one UTF-8 string.
    #[must_use]
    pub fn restore_text(&self, text: &str) -> String {
        if self.aliases.is_empty() || text.is_empty() {
            return text.to_owned();
        }
        let pairs: Vec<(&str, &str)> = self
            .aliases
            .iter()
            .map(|a| (a.placeholder.as_str(), a.original.as_str()))
            .collect();
        restore_visual_aliases(text, &pairs)
    }

    /// Restores visual placeholders inside JSON string values with proper JSON escaping.
    pub fn restore_json_bytes(&self, body: &[u8]) -> Result<Vec<u8>, ProxyError> {
        if self.aliases.is_empty() || body.is_empty() {
            return Ok(body.to_vec());
        }
        rehydrate_json_body(body, &mut |text| Ok(self.restore_text(text)))
    }

    /// Restores visual placeholders inside plain UTF-8 text response bytes.
    #[must_use]
    pub fn restore_text_bytes(&self, body: &[u8]) -> Vec<u8> {
        if self.aliases.is_empty() || body.is_empty() {
            return body.to_vec();
        }
        match std::str::from_utf8(body) {
            Ok(text) => self.restore_text(text).into_bytes(),
            Err(_) => body.to_vec(),
        }
    }

    /// Restores visual placeholders inside emitted SSE bytes, JSON-escaping `data: {...}` lines.
    pub fn restore_sse_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, ProxyError> {
        if self.aliases.is_empty() || bytes.is_empty() {
            return Ok(bytes.to_vec());
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Ok(bytes.to_vec());
        };
        let mut out = Vec::with_capacity(bytes.len());
        for line in text.split_inclusive('\n') {
            let (body, eol) = if let Some(stripped) = line.strip_suffix("\r\n") {
                (stripped, "\r\n")
            } else if let Some(stripped) = line.strip_suffix('\n') {
                (stripped, "\n")
            } else {
                (line, "")
            };
            if let Some(rest) = body.strip_prefix("data:") {
                let lead = rest.len().saturating_sub(rest.trim_start().len());
                let (spaces, payload) = rest.split_at(lead);
                if payload.starts_with(['{', '[']) {
                    let restored = self.restore_json_bytes(payload.as_bytes())?;
                    out.extend_from_slice(b"data:");
                    out.extend_from_slice(spaces.as_bytes());
                    out.extend_from_slice(&restored);
                    out.extend_from_slice(eol.as_bytes());
                    continue;
                }
            }
            out.extend_from_slice(self.restore_text(body).as_bytes());
            out.extend_from_slice(eol.as_bytes());
        }
        Ok(out)
    }
}
