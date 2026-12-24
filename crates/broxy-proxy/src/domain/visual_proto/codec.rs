//! Bounded RFC 4648 base64 codec and single-pass visual alias restoration for `broxy.visual.v1`.

use crate::domain::session_alias::parse_bounded_alias_at;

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
