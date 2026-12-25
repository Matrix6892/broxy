use super::{BodyMedia, ProxyError};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyPlan {
    Empty,
    Fixed(u64),
    Chunked,
    UntilEof,
}

impl BodyPlan {
    pub(crate) fn from_headers(
        headers: &[(String, String)],
        fallback: Self,
    ) -> Result<Self, ProxyError> {
        let mut result = None;
        for (key, value) in headers {
            let plan = if key.eq_ignore_ascii_case("content-length") {
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ProxyError::InvalidHttp("invalid Content-Length".into()));
                }
                Self::Fixed(
                    value
                        .parse()
                        .map_err(|_| ProxyError::InvalidHttp("invalid Content-Length".into()))?,
                )
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err(ProxyError::InvalidHttp(
                        "unsupported Transfer-Encoding".into(),
                    ));
                }
                Self::Chunked
            } else {
                continue;
            };
            if result.replace(plan).is_some() {
                return Err(ProxyError::InvalidHttp(
                    "ambiguous HTTP body framing".into(),
                ));
            }
        }
        Ok(result.unwrap_or(fallback))
    }
}

/// Case-insensitive header lookup.
#[must_use]
pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(super) fn has_chunked(headers: &[(String, String)]) -> bool {
    header_value(headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

pub(super) fn classify_media(headers: &[(String, String)]) -> BodyMedia {
    for (name, val) in headers {
        if name.eq_ignore_ascii_case("content-encoding") {
            for token in val.split(',') {
                let lower = token.trim().to_ascii_lowercase();
                if !lower.is_empty() && lower != "identity" {
                    return BodyMedia::Compressed(lower);
                }
            }
        }
    }
    let Some(ct) = header_value(headers, "content-type") else {
        return BodyMedia::Json;
    };
    let lower = ct.to_ascii_lowercase();
    if lower.contains("text/event-stream") {
        BodyMedia::Sse
    } else if lower.contains("json") {
        BodyMedia::Json
    } else if lower.starts_with("text/") || lower.contains("application/x-www-form-urlencoded") {
        BodyMedia::Text
    } else {
        BodyMedia::OpaqueBinary
    }
}

pub(super) fn parse_header_lines<'a, I>(lines: I) -> Result<Vec<(String, String)>, ProxyError>
where
    I: Iterator<Item = &'a str>,
{
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, val) = line
            .split_once(':')
            .ok_or_else(|| ProxyError::InvalidHttp("malformed HTTP header".into()))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || val.bytes().any(|b| b < 32 && b != b'\t' || b == 127)
        {
            return Err(ProxyError::InvalidHttp("invalid HTTP header".into()));
        }
        headers.push((name.to_string(), val.trim().to_string()));
    }
    Ok(headers)
}

pub(super) fn parse_content_length(
    headers: &[(String, String)],
) -> Result<Option<usize>, ProxyError> {
    match header_value(headers, "content-length") {
        None => Ok(None),
        Some(raw) => raw
            .trim()
            .parse::<usize>()
            .map(Some)
            .map_err(|_| ProxyError::InvalidHttp(format!("invalid Content-Length `{raw}`"))),
    }
}
