//! Preserve diagnostic loopback and wildcard binds, not arbitrary peer addresses.
use super::{DetectedSpan, RefKind};
use crate::domain::runs::candidates;
use core::net::{Ipv4Addr, Ipv6Addr};

pub(super) fn find(text: &str, out: &mut Vec<DetectedSpan>) {
    if text.contains('.') {
        for range in candidates(text.as_bytes(), 7, |b| b.is_ascii_digit() || b == b'.') {
            let raw = text[range.clone()].trim_end_matches('.');
            let Ok(ip) = raw.parse::<Ipv4Addr>() else {
                continue;
            };
            let start = range.start;
            let end = start + raw.len();
            let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
            if ip.is_loopback()
                || ip.is_unspecified()
                || text.as_bytes().get(end).is_some_and(word)
                || text.as_bytes().get(..start).and_then(|s| s.last()).is_some_and(word)
            {
                continue;
            }
            let [a, b, ..] = ip.octets();
            // Keep the existing local env handle contract. New address classes cannot
            // be expanded as command arguments or by clean response rehydration.
            let kind =
                if ip.is_private() || ip.is_link_local() || a == 100 && (64..=127).contains(&b) {
                    RefKind::Env
                } else {
                    RefKind::Secret
                };
            out.push(DetectedSpan {
                start,
                end,
                context_start: start,
                kind,
            });
        }
    }
    if !text.contains(':') {
        return;
    }
    for range in candidates(text.as_bytes(), 3, |b| {
        b.is_ascii_hexdigit() || matches!(b, b':' | b'.')
    }) {
        let raw = text[range.clone()].trim_end_matches('.');
        if !raw.contains(':') {
            continue;
        }
        let Ok(ip) = raw.parse::<Ipv6Addr>() else {
            continue;
        };
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        let start = range.start;
        let mut end = start + raw.len();
        if let Some(zone) = text[end..].strip_prefix('%') {
            let rest = zone
                .trim_start_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'));
            end += 1 + zone.len() - rest.len();
        }
        out.push(DetectedSpan {
            start,
            end,
            context_start: start,
            kind: RefKind::Secret,
        });
    }
}
