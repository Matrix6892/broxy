//! Pure HTTP/1.1 framing, media-type dispatch, unified incremental chunked decoder,
//! upstream URL parsing, and header serialization (no I/O).

use broxy_scanner::scrub_http_headers;

use super::error::ProxyError;
mod chunks;
mod headers;
mod upstream;
pub use chunks::{ChunkStep, ChunkedDecoder, encode_http_chunk};
pub(crate) use headers::BodyPlan;
pub use headers::header_value;
use headers::{classify_media, has_chunked, parse_content_length, parse_header_lines};
pub use upstream::{ParsedUpstream, Scheme};

/// Content classification guiding safe scanning vs opaque forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyMedia {
    Json,
    Text,
    Sse,
    OpaqueBinary,
    Compressed(String),
}

/// Parsed HTTP/1.1 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Parsed HTTP/1.1 response head (before streaming body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseHead {
    pub version: String,
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

impl HttpRequest {
    /// Inspect a decoded copy only. Never send rewritten routing or authentication bytes.
    pub(crate) fn inspect_target(&self, upstream: &ParsedUpstream) -> Result<String, ProxyError> {
        let invalid = || ProxyError::InvalidHttp("private or malformed request target".into());
        let path = upstream.join_path(&self.path);
        let mut bytes = path.bytes();
        let mut decoded = Vec::with_capacity(path.len());
        while let Some(b) = bytes.next() {
            if b == b'%' {
                let mut nibble = || bytes.next().and_then(|c| char::from(c).to_digit(16)).ok_or_else(invalid);
                let code = nibble()? * 16 + nibble()?;
                decoded.push(u8::try_from(code).map_err(|_| invalid())?);
            } else {
                decoded.push(b);
            }
        }
        let decoded = String::from_utf8(decoded).map_err(|_| invalid())?;
        if let Some((_, query)) = decoded.split_once('?') {
            for pair in query.split(['&', ';']) {
                if let Some((name, value)) = pair.split_once('=')
                    && !value.is_empty()
                    && (broxy_scanner::domain::fingerprint::identity_key(name)
                        || super::json_walk::is_sensitive_field(name))
                {
                    return Err(invalid());
                }
            }
        }
        Ok(decoded)
    }

    /// Parses the HTTP/1.1 request head (`METHOD PATH VERSION\r\nHeaders...`).
    pub fn parse_head(head_bytes: &[u8]) -> Result<Self, ProxyError> {
        Self::parse_framed_head(head_bytes).map(|(req, _)| req)
    }

    pub(crate) fn parse_framed_head(head_bytes: &[u8]) -> Result<(Self, BodyPlan), ProxyError> {
        let text = std::str::from_utf8(head_bytes)
            .map_err(|_| ProxyError::InvalidHttp("non-UTF8 request headers".to_string()))?;
        let mut lines = text.split("\r\n");
        let start_line = lines
            .next()
            .ok_or_else(|| ProxyError::InvalidHttp("empty request".to_string()))?;
        let mut parts = start_line.split_whitespace();
        let method = parts
            .next()
            .ok_or_else(|| ProxyError::InvalidHttp("missing HTTP method".to_string()))?
            .to_string();
        let path = parts
            .next()
            .ok_or_else(|| ProxyError::InvalidHttp("missing HTTP path".to_string()))?
            .to_string();
        let version = parts.next().unwrap_or("HTTP/1.1").to_string();

        if method.eq_ignore_ascii_case("CONNECT") {
            let expected = format!("CONNECT {path} HTTP/1.1");
            if start_line != expected
                || find_header_end(head_bytes).is_some_and(|end| end != head_bytes.len())
            {
                return Err(super::mitm::invalid());
            }
            super::mitm::connect_authority(&path)?;
        }
        let headers = parse_header_lines(lines)?;
        if method == "CONNECT" {
            let mut hosts = headers
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("host"));
            if hosts
                .next()
                .is_none_or(|(_, h)| !h.eq_ignore_ascii_case(&path))
                || hosts.next().is_some()
                || headers.iter().any(|(k, _)| {
                    k.eq_ignore_ascii_case("content-length")
                        || k.eq_ignore_ascii_case("transfer-encoding")
                })
            {
                return Err(super::mitm::invalid());
            }
        }
        let plan = BodyPlan::from_headers(&headers, BodyPlan::Empty)?;
        Ok((
            Self {
                method,
                path,
                version,
                headers,
                body: Vec::new(),
            },
            plan,
        ))
    }

    /// Returns true if the request carries `Transfer-Encoding: chunked`.
    #[must_use]
    pub fn is_chunked(&self) -> bool {
        has_chunked(&self.headers)
    }

    /// Returns parsed `Content-Length` if present.
    pub fn content_length(&self) -> Result<Option<usize>, ProxyError> {
        parse_content_length(&self.headers)
    }

    /// Classifies request media type and compression encoding.
    #[must_use]
    pub fn body_media(&self) -> BodyMedia {
        classify_media(&self.headers)
    }

    /// Builds scrubbed HTTP/1.1 wire bytes targeting `upstream` with `new_body`.
    #[must_use]
    pub fn build_upstream_wire(&self, upstream: &ParsedUpstream, new_body: &[u8]) -> Vec<u8> {
        let scrubbed = scrub_http_headers(&self.headers);
        let full_path = upstream.join_path(&self.path);
        let mut head = format!("{} {full_path} HTTP/1.1\r\n", self.method);
        head.push_str(&format!("Host: {}\r\n", upstream.host_header()));
        head.push_str("Connection: close\r\n");
        head.push_str("Accept-Encoding: identity\r\n");

        for (name, val) in &scrubbed {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host"
                    | "connection"
                    | "content-length"
                    | "transfer-encoding"
                    | "accept-encoding"
                    | "proxy-connection"
                    | "proxy-authorization"
            ) {
                continue;
            }
            head.push_str(&format!("{name}: {val}\r\n"));
        }
        if !new_body.is_empty() || header_value(&self.headers, "content-length").is_some() {
            head.push_str(&format!("Content-Length: {}\r\n", new_body.len()));
        }
        head.push_str("\r\n");

        let mut wire = Vec::with_capacity(head.len() + new_body.len());
        wire.extend_from_slice(head.as_bytes());
        wire.extend_from_slice(new_body);
        wire
    }
}

impl HttpResponseHead {
    /// Parses an HTTP/1.1 status line and response headers.
    pub fn parse_head(head_bytes: &[u8]) -> Result<Self, ProxyError> {
        let text = std::str::from_utf8(head_bytes)
            .map_err(|_| ProxyError::InvalidHttp("non-UTF8 response headers".to_string()))?;
        let mut lines = text.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| ProxyError::InvalidHttp("empty response".to_string()))?;
        let mut parts = status_line.splitn(3, ' ');
        let version = parts
            .next()
            .ok_or_else(|| ProxyError::InvalidHttp("missing response version".to_string()))?
            .to_string();
        let code_str = parts
            .next()
            .ok_or_else(|| ProxyError::InvalidHttp("missing status code".to_string()))?;
        let status_code = code_str
            .parse::<u16>()
            .map_err(|_| ProxyError::InvalidHttp(format!("invalid status code `{code_str}`")))?;
        let reason = parts.next().unwrap_or("OK").to_string();

        let headers = parse_header_lines(lines)?;
        Ok(Self {
            version,
            status_code,
            reason,
            headers,
        })
    }

    /// Classifies response media type and compression encoding.
    #[must_use]
    pub fn body_media(&self) -> BodyMedia {
        classify_media(&self.headers)
    }

    /// Returns true if `Content-Type` indicates Server-Sent Events (`text/event-stream`).
    #[must_use]
    pub fn is_sse(&self) -> bool {
        matches!(self.body_media(), BodyMedia::Sse)
    }

    /// Returns true if response uses `Transfer-Encoding: chunked`.
    #[must_use]
    pub fn is_chunked(&self) -> bool {
        has_chunked(&self.headers)
    }

    /// Returns parsed `Content-Length` if present.
    pub fn content_length(&self) -> Result<Option<usize>, ProxyError> {
        parse_content_length(&self.headers)
    }

    /// Serializes a response head for either fixed-length or chunked streaming mode.
    #[must_use]
    pub fn serialize_head(&self, fixed_content_length: Option<usize>) -> Vec<u8> {
        let framing = match fixed_content_length {
            Some(len) => format!("Content-Length: {len}\r\n"),
            None => "Transfer-Encoding: chunked\r\n".into(),
        };
        self.serialize_with_framing(&framing)
    }

    pub(crate) fn bodyless_head(&self, plan: BodyPlan) -> Vec<u8> {
        if let BodyPlan::Fixed(len) = plan
            && !matches!(self.status_code, 100..=199 | 204)
        {
            return self.serialize_with_framing(&format!("Content-Length: {len}\r\n"));
        }
        self.serialize_with_framing("")
    }

    fn serialize_with_framing(&self, framing: &str) -> Vec<u8> {
        let mut out = format!("{} {} {}\r\n", self.version, self.status_code, self.reason);
        for (name, val) in &self.headers {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "content-length" | "transfer-encoding" | "connection"
            ) {
                continue;
            }
            out.push_str(&format!("{name}: {val}\r\n"));
        }
        out.push_str("Connection: close\r\n");
        out.push_str(framing);
        out.push_str("\r\n");
        out.into_bytes()
    }
}

/// Builds a concise plain-text HTTP error response (e.g. 400, 413, 415, 502).
#[must_use]
pub fn error_response_wire(status: u16, reason: &str, message: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{message}",
        message.len()
    )
    .into_bytes()
}

/// Finds the byte index right after `\r\n\r\n` separating HTTP headers from body.
#[must_use]
pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}
