//! Deterministic RFC-lite email scanner. Skips URLs (`://`) and armored handles.

use crate::domain::detectors::context::{is_left_boundary, is_right_boundary};
use crate::domain::types::{DetectedRuSpan, DetectionBasis, RuEntityKind};

/// Scans `text` for email addresses (`local@domain.tld`) with strict ASCII domain and TLD checks.
pub(super) fn scan(text: &str, out: &mut Vec<DetectedRuSpan>) {
    if !text.contains('@') {
        return;
    }
    let bytes = text.as_bytes();
    for (at, _) in text.match_indices('@') {
        let Some(start) = scan_local_start(bytes, at) else {
            continue;
        };
        let Some(end) = scan_domain_end(bytes, at + 1) else {
            continue;
        };
        if !is_left_email_boundary(text, start) || !is_right_boundary(text, end) {
            continue;
        }
        if inside_url_authority(text, start) {
            continue;
        }
        let Some(local) = text.get(start..at) else {
            continue;
        };
        let Some(domain) = text.get(at + 1..end) else {
            continue;
        };
        if valid_local(local) && valid_domain(domain) {
            out.push(DetectedRuSpan {
                start,
                end,
                kind: RuEntityKind::NetworkAddress,
                basis: DetectionBasis::ContextVerified,
                canonical_key: None,
            });
        }
    }
}

fn scan_local_start(bytes: &[u8], at: usize) -> Option<usize> {
    let mut start = at;
    while start > 0 && bytes.get(start - 1).is_some_and(|&b| is_local_byte(b)) {
        start -= 1;
    }
    let len = at.checked_sub(start)?;
    (1..=64).contains(&len).then_some(start)
}

fn scan_domain_end(bytes: &[u8], after_at: usize) -> Option<usize> {
    let mut end = after_at;
    while bytes.get(end).is_some_and(|&b| is_domain_byte(b)) {
        end += 1;
    }
    while end > after_at && bytes.get(end - 1) == Some(&b'.') {
        end -= 1;
    }
    let len = end.checked_sub(after_at)?;
    (4..=253).contains(&len).then_some(end)
}

fn is_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_left_email_boundary(text: &str, pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    if text.get(..pos).is_some_and(|s| s.ends_with("mailto:")) {
        return true;
    }
    is_left_boundary(text, pos)
        && text
            .get(..pos)
            .and_then(|s| s.chars().next_back())
            .is_some_and(|ch| !matches!(ch, '/' | '@'))
}

fn inside_url_authority(text: &str, start: usize) -> bool {
    let Some(before) = text.get(..start) else {
        return false;
    };
    let token_head = before
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '<' | '[' | ','))
        .next()
        .unwrap_or("");
    let Some((_, after_scheme)) = token_head.rsplit_once("://") else {
        return false;
    };
    !after_scheme.contains(['/', '?', '#'])
}

fn valid_local(local: &str) -> bool {
    !local.starts_with('.') && !local.ends_with('.') && !local.contains("..")
}

fn valid_domain(domain: &str) -> bool {
    let mut labels = domain.split('.');
    let mut count = 0usize;
    let mut last = "";
    for label in &mut labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        count += 1;
        last = label;
    }
    count >= 2 && valid_tld(last)
}

fn valid_tld(label: &str) -> bool {
    if !(2..=63).contains(&label.len()) {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_alphabetic()) {
        return true;
    }
    label.len() >= 5
        && label
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("xn--"))
        && label
            .get(4..)
            .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}
