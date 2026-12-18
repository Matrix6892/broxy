//! Preserve diagnostic loopback and wildcard binds, not arbitrary peer addresses.
use super::{DetectedSpan, RefKind};
use crate::domain::lex::Left;
use crate::domain::runs::candidates;
use core::net::{Ipv4Addr, Ipv6Addr};

pub(super) fn find(text: &str, left: Left, out: &mut Vec<DetectedSpan>) {
    let bytes = text.as_bytes();
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    if text.contains('.') {
        find_ipv4(text, bytes, left, word, out);
    }
    if text.contains(':') {
        find_ipv6(text, bytes, left, word, out);
    }
}

fn find_ipv4(
    text: &str,
    bytes: &[u8],
    left: Left,
    word: impl Fn(&u8) -> bool,
    out: &mut Vec<DetectedSpan>,
) {
    for range in candidates(bytes, 7, |b| b.is_ascii_digit() || b == b'.') {
        let Some(run) = text.get(range.clone()) else { continue };
        let mut cursor = range.start;
        for seg in run.split("..") {
            let lead = if cursor > range.start {
                seg.bytes().take_while(|&b| b == b'.').count()
            } else {
                0
            };
            let start = cursor + lead;
            let raw = seg.get(lead..).unwrap_or("").trim_end_matches('.');
            cursor += seg.len() + 2;
            let Ok(ip) = raw.parse::<Ipv4Addr>() else { continue };
            let end = start + raw.len();
            // Exempt only an explicit adjacent version/OID label, never a bare IP or a host value.
            let version = text[..start].strip_suffix(['=', ':']).is_some_and(|prefix| {
                let key = prefix.rsplit(|ch: char| !ch.is_alphanumeric() && ch != '_').next();
                matches!(key, Some("version" | "oid" | "release"))
            });
            if version || ip.is_loopback()
                || ip.is_unspecified()
                || bytes.get(end).is_some_and(&word)
                || (start == 0 && left.word())
                || bytes.get(..start).and_then(|s| s.last()).is_some_and(&word)
            {
                continue;
            }
            let [a, b, ..] = ip.octets();
            let kind =
                if ip.is_private() || ip.is_link_local() || a == 100 && (64..=127).contains(&b) {
                    RefKind::Env
                } else {
                    RefKind::Secret
                };
            out.push(DetectedSpan { start, end, context_start: start, kind });
        }
    }
}

fn find_ipv6(
    text: &str,
    bytes: &[u8],
    left: Left,
    word: impl Fn(&u8) -> bool,
    out: &mut Vec<DetectedSpan>,
) {
    for range in candidates(bytes, 3, |b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.')) {
        let mut start = range.start;
        let mut end = range.end;
        while end > start && bytes.get(end - 1) == Some(&b'.') {
            end -= 1;
        }
        // Strip a stray single trailing or leading ':' while preserving `::` compression.
        if end > start
            && bytes.get(end - 1) == Some(&b':')
            && (end.checked_sub(2).and_then(|i| bytes.get(i)) != Some(&b':')
                || end.checked_sub(3).is_some_and(|i| i >= start && bytes.get(i) == Some(&b':')))
        {
            end -= 1;
        }
        if start < end && bytes.get(start) == Some(&b':') && bytes.get(start + 1) != Some(&b':') {
            start += 1;
        }
        let left_word = start == 0 && left.word()
            || start.checked_sub(1).and_then(|i| bytes.get(i)).is_some_and(&word);
        if left_word {
            let Some(rel) = text.get(start..end).and_then(|s| s.find(':')) else { continue };
            if bytes.get(start + rel + 1) == Some(&b':') {
                continue;
            }
            start += rel + 1;
        }
        if bytes.get(end).is_some_and(&word) {
            let Some(rel) = text.get(start..end).and_then(|s| s.rfind(':')) else { continue };
            if rel > 0 && bytes.get(start + rel - 1) == Some(&b':') {
                continue;
            }
            end = start + rel;
        }
        let Some(raw) = text.get(start..end) else { continue };
        if !raw.contains(':') {
            continue;
        }
        let Ok(ip) = raw.parse::<Ipv6Addr>() else { continue };
        if ip.is_loopback() || ip.is_unspecified() || is_scoped_ident(raw, ip) {
            continue;
        }
        if let Some(zone) = text.get(end..).and_then(|s| s.strip_prefix('%')) {
            let rest = zone
                .trim_start_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'));
            end += 1 + zone.len() - rest.len();
        }
        out.push(DetectedSpan { start, end, context_start: start, kind: RefKind::Secret });
    }
}

fn is_scoped_ident(raw: &str, ip: Ipv6Addr) -> bool {
    if raw.bytes().any(|b| b.is_ascii_digit()) || raw.bytes().filter(|&b| b == b':').count() >= 3 {
        return false;
    }
    let [hi, lo, ..] = ip.octets();
    !(matches!(hi, 0xfc | 0xfd | 0xff) || (hi == 0xfe && lo & 0xc0 == 0x80))
}
