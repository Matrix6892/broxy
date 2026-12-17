//! Anti-fingerprint scrubber: masks home usernames, private IPs, internal hostnames,
//! and privacy-leaking HTTP headers while preserving software versions, loopback, and error codes.

use broxy_vault::RefKind;

use super::patterns::DetectedSpan;

mod address;
mod fields;
pub(super) use fields::{CREDENTIALS, bare_colon_identity, field_name, query_sensitive_key};
pub use fields::{host_key, identity_key, sensitive_key};

/// Keep the port and brackets useful. The exception only applies to host fields.
pub fn host_range(value: &str) -> Option<std::ops::Range<usize>> {
    let host = value.rsplit_once(':').filter(|(name, port)| {
        (!name.contains(':') || name.ends_with(']') || name.ends_with("}}"))
            && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
    }).map_or(value, |(name, _)| name);
    let start = usize::from(host.starts_with('['));
    let host = &host[start..];
    let name = if start == 1 { host.strip_suffix(']').unwrap_or(host) } else { host };
    if name.eq_ignore_ascii_case("localhost") || name.parse::<core::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified()) {
        return None;
    }
    Some(start..start + name.len())
}

/// A sibling field that identifies a device record even with a free-form label.
pub fn environment_marker(key: &str, value: Option<&str>) -> bool {
    matches!(key, "lastReachedAt" | "environmentId" | "deviceId" | "machineId")
        || key == "status" && matches!(value,
            Some("reachable" | "unreachable" | "offline" | "online" | "disconnected"))
}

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
    "x-forwarded-host",
    "x-original-forwarded-for",
    "x-client-hostname",
    "x-device-id",
    "x-machine-id",
    "x-hostname",
    "x-user-email",
    "x-user-name",
    "x-forwarded-user",
    "x-device-name",
    "referer",
    "x-client-ip",
];

const INTERNAL_SUFFIXES: &[&str] = &[".internal", ".local", ".lan", ".corp", ".home.arpa"];

/// Finds all fingerprint-leaking spans in `text` (home usernames, non-loopback IP addresses,
/// internal hostnames). Preserves `127.0.0.1`, `0.0.0.0`, and 3-part semver versions.
#[must_use]
pub fn find_fingerprint_spans(text: &str) -> Vec<DetectedSpan> {
    find_fingerprint_spans_with_left(text, super::lex::Left::Boundary)
}

pub(super) fn find_fingerprint_spans_with_left(
    text: &str,
    left: super::lex::Left,
) -> Vec<DetectedSpan> {
    let mut spans = Vec::new();
    find_home_usernames(text, "/Users/", &mut spans);
    find_home_usernames(text, "/home/", &mut spans);
    if text.as_bytes().contains(&b'\\') {
        find_windows_home_usernames(text, &mut spans);
    }
    find_workspace_roots(text, &mut spans);
    find_prompts(text, &mut spans);
    address::find(text, left, &mut spans);
    find_internal_hosts(text, &mut spans);
    spans
}

/// Scrubs privacy-leaking headers and normalizes `User-Agent` to remove OS/host fingerprints.
#[must_use]
pub fn scrub_http_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut cleaned = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if PRIVACY_HEADERS.contains(&lower.as_str()) || lower.starts_with("x-stainless-") || lower.starts_with("sec-ch-ua") {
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
        let quoted = text[..prefix_start].ends_with(['"', '\'']);
        let suffix = rest.trim_start_matches(|c: char| {
            c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '%') || (quoted && c == ' ')
        });
        let raw_len = rest.len() - suffix.len();
        let user_len = rest.get(..raw_len).map_or(0, |s| s.trim_end_matches('.').len());
        if user_len > 0 {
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

fn find_windows_home_usernames(text: &str, out: &mut Vec<DetectedSpan>) {
    let bytes = text.as_bytes();
    for (idx, _) in text.match_indices('\\') {
        let drive = idx >= 2
            && bytes.get(idx - 1) == Some(&b':')
            && bytes.get(idx - 2).is_some_and(u8::is_ascii_alphabetic);
        let unc = bytes.get(idx + 1) == Some(&b'\\');
        let (prefix_start, rest_start, double) = if unc {
            (idx, idx + 2, true)
        } else if drive {
            (idx - 2, idx + 1, false)
        } else {
            continue;
        };
        let sep = if double { r"\\" } else { r"\" };
        let Some(after) = text.get(rest_start..) else { continue };
        if !after.get(..5).is_some_and(|s| s.eq_ignore_ascii_case("users"))
            || !after.get(5..).is_some_and(|s| s.starts_with(sep))
        {
            continue;
        }
        let user_start = rest_start + 5 + sep.len();
        let Some(rest) = text.get(user_start..) else { continue };
        if rest.starts_with("{{ref:") { continue; }
        let quoted = text.get(..prefix_start).is_some_and(|s| s.ends_with(['"', '\'']));
        let suffix = rest.trim_start_matches(|c: char| {
            c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '%') || (quoted && c == ' ')
        });
        let user_len = rest.get(..rest.len() - suffix.len()).map_or(0, |s| s.trim_end_matches('.').len());
        if user_len > 0 {
            out.push(DetectedSpan {
                start: user_start,
                end: user_start + user_len,
                context_start: prefix_start,
                kind: RefKind::Env,
            });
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
            let after_ok = match bytes.get(suffix_end) {
                None => true,
                Some(b'.') => bytes
                    .get(suffix_end + 1)
                    .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'-')),
                Some(b) => !(b.is_ascii_alphanumeric() || *b == b'-'),
            };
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
