//! Pure Sans-I/O URL, header allowlist, and base64-binary detection rules for RU-protected
//! cloud egress and local contour responses (`P0-02`, `P0-04`, `P1-06`).

use broxy_ru_pii::{detect_binary, scan_ru_pii};

const ALLOWED_CLOUD_REQ_HEADERS: &[&str] = &[
    "host",
    "content-type",
    "content-length",
    "accept",
    "authorization",
    "x-api-key",
    "anthropic-version",
    "anthropic-beta",
    "x-goog-api-key",
    "openai-organization",
    "openai-project",
    "transfer-encoding",
    "connection",
];

const ALLOWED_CONTOUR_RESP_HEADERS: &[&str] = &[
    "content-type",
    "cache-control",
    "etag",
    "vary",
    "x-broxy-contour",
];

/// Inspects a string for `data:` media URIs or base64-encoded binary magic bytes (`P0-02`).
#[must_use]
pub fn detect_encoded_binary_str(s: &str) -> Option<&'static str> {
    let trimmed = s.trim();
    let lower_prefix: String = trimmed.chars().take(40).flat_map(char::to_lowercase).collect();
    if lower_prefix.starts_with("data:image/")
        || lower_prefix.starts_with("data:application/pdf")
        || lower_prefix.starts_with("data:application/dicom")
        || lower_prefix.starts_with("data:application/octet-stream")
        || lower_prefix.starts_with("data:audio/")
        || lower_prefix.starts_with("data:video/")
    {
        return Some("data-URI binary attachment forbidden under 152-FZ");
    }
    let payload = trimmed
        .split_once(";base64,")
        .map_or(trimmed, |(_, after)| after);
    if payload.len() >= 24 && is_base64_prefix(payload) {
        let decoded = decode_base64_prefix(payload, 256);
        if detect_binary(&decoded).is_some() {
            return Some("base64-encoded binary container forbidden under 152-FZ");
        }
    }
    None
}

/// Validates an outbound cloud URL path+query under RU compliance (`P0-04`).
pub fn validate_ru_cloud_url(path_and_query: &str) -> Result<(), &'static str> {
    if path_and_query.to_ascii_lowercase().contains("%25") {
        return Err("double-encoded URL forbidden under 152-FZ");
    }
    let decoded = decode_url_once(path_and_query).ok_or("malformed URL encoding")?;
    if decoded.chars().any(|c| c.is_control() || ('\u{0400}'..='\u{04FF}').contains(&c)) {
        return Err("non-ASCII or Cyrillic data in cloud URL forbidden under 152-FZ");
    }
    if !scan_ru_pii(&decoded).is_empty() {
        return Err("Russian PII detected in cloud URL query");
    }
    Ok(())
}

/// Filters outbound cloud HTTP request headers to an explicit protocol allowlist (`P0-04`).
#[must_use]
pub fn filter_ru_cloud_request_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len() + 1);
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if !ALLOWED_CLOUD_REQ_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        let is_auth = matches!(lower.as_str(), "authorization" | "x-api-key" | "x-goog-api-key");
        if !is_auth
            && (v.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
                || !scan_ru_pii(v).is_empty())
        {
            continue;
        }
        out.push((k.clone(), v.clone()));
    }
    out.push(("User-Agent".to_owned(), "broxy/0.2".to_owned()));
    out
}

/// Filters upstream local-contour HTTP response headers to an explicit safe allowlist (`P0-04`)
/// and normalizes `charset=utf-8` when `windows-1251` bytes were transcoded (`P1-06`).
#[must_use]
pub fn filter_contour_response_headers(
    headers: &[(String, String)],
    transcoded_utf8: bool,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if !ALLOWED_CONTOUR_RESP_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if lower == "content-type" && transcoded_utf8 {
            let base = v.split(';').next().unwrap_or("text/plain").trim();
            out.push(("Content-Type".to_owned(), format!("{base}; charset=utf-8")));
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

fn decode_url_once(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(byte);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_base64_prefix(s: &str) -> bool {
    let sample: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).take(64).collect();
    sample.len() >= 16
        && sample
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

fn decode_base64_prefix(s: &str, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_bytes);
    let mut buf = [0u8; 4];
    let mut len = 0usize;
    for b in s.bytes().filter(|b| !b.is_ascii_whitespace()) {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return Vec::new(),
        };
        if let Some(slot) = buf.get_mut(len) {
            *slot = val;
        }
        len += 1;
        if len == 4 {
            let [b0, b1, b2, b3] = buf;
            out.push((b0 << 2) | (b1 >> 4));
            out.push((b1 << 4) | (b2 >> 2));
            out.push((b2 << 6) | b3);
            len = 0;
            if out.len() >= max_bytes {
                break;
            }
        }
    }
    let [b0, b1, b2, _] = buf;
    if len >= 2 && out.len() < max_bytes {
        out.push((b0 << 2) | (b1 >> 4));
    }
    if len == 3 && out.len() < max_bytes {
        out.push((b1 << 4) | (b2 >> 2));
    }
    out
}
