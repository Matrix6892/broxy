use super::ProxyError;

/// Upstream transport scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// Validated upstream base URL (`http://host:port/base` or `https://host:port/base`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUpstream {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

impl ParsedUpstream {
    /// Parses an upstream base URL such as `https://api.openai.com` or `http://127.0.0.1:9000`.
    pub fn parse(raw: &str) -> Result<Self, ProxyError> {
        let trimmed = raw.trim().trim_end_matches('/');
        let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
            (Scheme::Https, r, 443u16)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (Scheme::Http, r, 80u16)
        } else {
            return Err(ProxyError::InvalidUpstream(raw.to_string()));
        };

        let (authority, base_path) = match rest.find('/') {
            Some(slash) => (
                rest.get(..slash).unwrap_or(""),
                rest.get(slash..).unwrap_or("").to_string(),
            ),
            None => (rest, String::new()),
        };

        if authority.is_empty() {
            return Err(ProxyError::InvalidUpstream(raw.to_string()));
        }
        let (host, port) = parse_host_port(authority, default_port)
            .ok_or_else(|| ProxyError::InvalidUpstream(raw.to_string()))?;

        Ok(Self {
            scheme,
            host,
            port,
            base_path,
        })
    }

    /// Formats `host` or `host:port` for the HTTP/1.1 `Host` header.
    #[must_use]
    pub fn host_header(&self) -> String {
        let is_default = matches!(
            (self.scheme, self.port),
            (Scheme::Http, 80) | (Scheme::Https, 443)
        );
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if is_default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Combines upstream `base_path` with incoming request `path`.
    #[must_use]
    pub fn join_path(&self, req_path: &str) -> String {
        if self.base_path.is_empty() {
            req_path.to_string()
        } else if req_path.starts_with('/') {
            format!("{}{req_path}", self.base_path)
        } else {
            format!("{}/{req_path}", self.base_path)
        }
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        host.parse::<core::net::Ipv6Addr>().ok()?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok()?,
            None if tail.is_empty() => default_port,
            None => return None,
        };
        return Some((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let port = port_str.parse::<u16>().ok()?;
            Some((host.to_string(), port))
        }
        _ => Some((authority.to_string(), default_port)),
    }
}
