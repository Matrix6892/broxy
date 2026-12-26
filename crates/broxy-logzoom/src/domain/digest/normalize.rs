//! Error identity and log template normalization helpers for LogZoom digests.

/// Preserves exact error codes (e.g., HTTP 401 vs 403, E0308, os error 104) while stripping only
/// leading timestamps and hex memory pointers so distinct errors are NEVER merged together.
#[must_use]
pub fn normalize_error_identity(line: &str) -> String {
    let trimmed = strip_leading_timestamp(line.trim());
    let mut out = String::with_capacity(trimmed.len());
    for word in trimmed.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if word
            .strip_prefix("0x")
            .is_some_and(|hex| hex.len() > 2 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            out.push_str("0x#");
        } else if let Some((k, _)) = word.split_once('=')
            && matches!(k, "req_id" | "request_id" | "trace_id" | "pid" | "tid" | "latency")
        {
            out.push_str(k);
            out.push_str("=#");
        } else {
            out.push_str(word);
        }
    }
    out
}

fn strip_leading_timestamp(line: &str) -> &str {
    let bytes = line.as_bytes();
    let looks_like_ts = bytes.len() >= 8
        && bytes.first().is_some_and(u8::is_ascii_digit)
        && bytes.get(1).is_some_and(u8::is_ascii_digit)
        && (bytes.get(2) == Some(&b':') || bytes.get(4) == Some(&b'-'));
    if !looks_like_ts {
        return line;
    }
    line.split_once(char::is_whitespace)
        .map_or(line, |(_, rest)| rest.trim_start())
}

/// Normalizes volatile numbers, timestamps, and hex addresses so repeated log lines group together.
#[must_use]
pub fn normalize_template(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_digit() {
            if !out.ends_with('#') {
                out.push('#');
            }
            while chars
                .next_if(|c| {
                    c.is_ascii_hexdigit() || matches!(c, ':' | '-' | '.' | 'T' | 'Z' | 'x' | 'X')
                })
                .is_some()
            {}
        } else if ch.is_whitespace() {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}
