//! Anti-fingerprint scrubber: masks home usernames, private IPs, internal hostnames,
//! and privacy-leaking HTTP headers while preserving software versions, loopback, and error codes.

use broxy_vault::RefKind;

use super::patterns::DetectedSpan;

const PRIVACY_HEADERS: &[&str] = &[
    "accept-language",
    "x-forwarded-for",
    "x-real-ip",
    "x-timezone",
    "x-client-timezone",
    "cf-connecting-ip",
    "true-client-ip",
    "forwarded",
    "via",
    "x-client-ip",
];

const INTERNAL_SUFFIXES: &[&str] = &[".internal", ".local", ".lan", ".corp", ".home.arpa"];

/// Finds all fingerprint-leaking spans in `text` (home usernames, RFC1918/CGNAT/link-local IPs,
/// internal hostnames). Preserves `127.0.0.1`, `0.0.0.0`, and 3-part semver versions.
#[must_use]
pub fn find_fingerprint_spans(text: &str) -> Vec<DetectedSpan> {
    let mut spans = Vec::new();
    find_home_usernames(text, "/Users/", &mut spans);
    find_home_usernames(text, "/home/", &mut spans);
    find_home_usernames(text, "C:\\Users\\", &mut spans);
    find_workspace_roots(text, &mut spans);
    find_prompts(text, &mut spans);
    find_private_ipv4s(text, &mut spans);
    find_internal_hosts(text, &mut spans);
    spans
}

/// Scrubs privacy-leaking headers and normalizes `User-Agent` to remove OS/host fingerprints.
#[must_use]
pub fn scrub_http_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut cleaned = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if PRIVACY_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if lower == "user-agent" {
            cleaned.push((name.clone(), "broxy/0.1".to_string()));
            continue;
        }
        cleaned.push((name.clone(), value.clone()));
    }
    cleaned
}

fn find_home_usernames(text: &str, prefix: &str, out: &mut Vec<DetectedSpan>) {
    let mut cursor = 0usize;
    while let Some(rel) = text.get(cursor..).and_then(|s| s.find(prefix)) {
        let prefix_start = cursor + rel;
        let user_start = prefix_start + prefix.len();
        let rest = text.get(user_start..).unwrap_or("");
        // Skip already redacted handles such as `/Users/{{ref:env_abcd}}`.
        if rest.starts_with("{{ref:") {
            cursor = user_start;
            continue;
        }
        let user_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            .count();
        if (2..=64).contains(&user_len) {
            out.push(DetectedSpan {
                start: user_start,
                end: user_start + user_len,
                context_start: prefix_start,
                kind: RefKind::Env,
            });
            cursor = user_start + user_len;
        } else {
            cursor = user_start;
        }
    }
}

const AGENT_ROOT: &str = "/srv/agents/";

fn find_workspace_roots(text: &str, out: &mut Vec<DetectedSpan>) {
    for (start, prefix) in text.match_indices(AGENT_ROOT) {
        let rest = &text[start + prefix.len()..];
        let component = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.');
        let home = rest.trim_start_matches(component);
        if home.len() == rest.len() { continue; }
        let mut tail = home;
        if let Some(space) = home.strip_prefix("/.t3")
            && let Some(path) = space.trim_start_matches(component).strip_prefix("/projects/")
        {
            let quoted = text[..start].ends_with(['"', '\'']);
            let suffix = path.trim_start_matches(|c| {
                component(c) || matches!(c, '+' | '@' | '%' | '=') || (quoted && c == ' ')
            });
            if suffix.len() < path.len() { tail = suffix; }
        }
        let end = start + prefix.len() + (rest.len() - tail.len());
        out.push(DetectedSpan { start, end, context_start: start, kind: RefKind::Env });
    }
}

fn find_prompts(text: &str, out: &mut Vec<DetectedSpan>) {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    for (at, _) in text.match_indices('@') {
        let left = text[..at].trim_end_matches(part);
        let right = text[at + 1..].trim_start_matches(part);
        let start = left.len();
        let end = text.len() - right.len();
        if start < at && end > at + 1 && end - start <= 240
            && (right.starts_with(":~") || right.starts_with(":/"))
            && !left.ends_with('/')
        {
            out.push(DetectedSpan { start, end, context_start: start, kind: RefKind::Env });
        }
    }
}

/// Local path and prompt labels are display text, never resolvable vault keys.
pub(super) fn alias(value: &str) -> Option<&'static str> {
    if value.starts_with(AGENT_ROOT) {
        return Some(if value.contains("/projects/") { "$REPO" } else { "$HOME" });
    }
    value.contains('@').then_some("$USER@$HOST")
}

fn find_private_ipv4s(text: &str, out: &mut Vec<DetectedSpan>) {
    let bytes = text.as_bytes();
    for (dot, _) in text.match_indices('.') {
        let before = &text[..dot];
        let first = before
            .bytes()
            .rev()
            .take(3)
            .take_while(u8::is_ascii_digit)
            .count();
        let start = dot - first;
        if !matches!(&before[start..], "10" | "172" | "192" | "100" | "169") {
            continue;
        }
        if before[..start].bytes().next_back().is_some_and(is_ip_neighbor) {
            continue;
        }
        if let Some((end, octets)) = parse_ipv4_at(bytes, start)
            && bytes.get(end).is_none_or(|&b| !is_ip_neighbor(b))
            && is_private_ipv4(octets)
        {
            out.push(DetectedSpan {
                start,
                end,
                context_start: start,
                kind: RefKind::Env,
            });
        }
    }
}

fn parse_ipv4_at(bytes: &[u8], start: usize) -> Option<(usize, [u8; 4])> {
    let mut pos = start;
    let mut octets = [0u8; 4];
    for (slot_idx, slot) in octets.iter_mut().enumerate() {
        let (next_pos, octet) = parse_octet(bytes, pos)?;
        *slot = octet;
        pos = next_pos;
        if slot_idx < 3 {
            if bytes.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    Some((pos, octets))
}

fn parse_octet(bytes: &[u8], start: usize) -> Option<(usize, u8)> {
    let mut pos = start;
    let mut val = 0u16;
    let mut digits = 0usize;
    while let Some(&b) = bytes.get(pos) {
        if !b.is_ascii_digit() {
            break;
        }
        digits += 1;
        if digits > 3 {
            return None;
        }
        val = val * 10 + u16::from(b - b'0');
        pos += 1;
    }
    if digits == 0 || val > 255 {
        return None;
    }
    // Reject leading zeroes like `01` so version identifiers aren't misread.
    if digits > 1 && bytes.get(start) == Some(&b'0') {
        return None;
    }
    u8::try_from(val).ok().map(|v| (pos, v))
}

fn is_private_ipv4(octets: [u8; 4]) -> bool {
    match octets {
        [10, _, _, _] => true,
        [172, b, _, _] if (16..=31).contains(&b) => true,
        [192, 168, _, _] => true,
        [100, b, _, _] if (64..=127).contains(&b) => true,
        [169, 254, _, _] => true,
        _ => false,
    }
}

fn is_ip_neighbor(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'_'
}

fn find_internal_hosts(text: &str, out: &mut Vec<DetectedSpan>) {
    let bytes = text.as_bytes();
    for (idx, _) in text.match_indices('.') {
        let rest = bytes.get(idx..).unwrap_or(&[]);
        let matched_len = INTERNAL_SUFFIXES
            .iter()
            .find(|s| {
                let sb = s.as_bytes();
                rest.len() >= sb.len() && rest.get(..sb.len()).is_some_and(|w| w.eq_ignore_ascii_case(sb))
            })
            .map(|s| s.len());
        if let Some(slen) = matched_len {
            let suffix_end = idx + slen;
            let after_ok = bytes
                .get(suffix_end)
                .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'-' || *b == b'.'));
            if after_ok {
                let host_start = scan_hostname_left(bytes, idx);
                if host_start < idx {
                    let prev = host_start.checked_sub(1).and_then(|i| bytes.get(i)).copied();
                    let host_prefix = text.get(host_start..idx).unwrap_or("");
                    let preceded_by_host_marker = matches!(prev, Some(b'/' | b'@'));
                    let is_code_attr = !host_prefix.contains('.')
                        && !preceded_by_host_marker
                        && super::lex::is_code_receiver(host_prefix);
                    if !is_code_attr {
                        let context_start = if preceded_by_host_marker {
                            host_start.saturating_sub(1)
                        } else {
                            host_start
                        };
                        out.push(DetectedSpan {
                            start: host_start,
                            end: suffix_end,
                            context_start,
                            kind: RefKind::Env,
                        });
                    }
                }
            }
        }
    }
}

fn scan_hostname_left(bytes: &[u8], suffix_start: usize) -> usize {
    let mut pos = suffix_start;
    while let Some(&b) = pos.checked_sub(1).and_then(|i| bytes.get(i)) {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' {
            pos -= 1;
        } else {
            break;
        }
    }
    while pos < suffix_start && bytes.get(pos) == Some(&b'.') {
        pos += 1;
    }
    pos
}
