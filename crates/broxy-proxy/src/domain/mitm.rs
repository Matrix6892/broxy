use crate::{ParsedUpstream, ProxyError};
use core::net::{IpAddr, Ipv6Addr, SocketAddr};

#[derive(Clone, Debug)]
pub struct WatchHostsPolicy {
    pub watch_hosts: Vec<String>,
    pub bypass_hosts: Vec<String>,
}
impl Default for WatchHostsPolicy {
    fn default() -> Self {
        let hosts = [
            "api.openai.com",
            "api.anthropic.com",
            "generativelanguage.googleapis.com",
            "api.x.ai",
            "openrouter.ai",
            "api.deepseek.com",
            "opencode.ai",
            "*.opencode.ai",
        ];
        Self {
            watch_hosts: hosts.map(String::from).into(),
            bypass_hosts: Vec::new(),
        }
    }
}
impl WatchHostsPolicy {
    pub fn watches(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let matches = |pattern: &String| {
            let lower = pattern.to_ascii_lowercase();
            match lower.strip_prefix('*') {
                Some(suffix) => {
                    suffix.starts_with('.') && host.len() > suffix.len() && host.ends_with(suffix)
                }
                None => host == lower,
            }
        };
        !self.bypass_hosts.iter().any(matches) && self.watch_hosts.iter().any(matches)
    }
}
pub(crate) fn invalid() -> ProxyError {
    ProxyError::InvalidHttp("invalid CONNECT request".into())
}

pub(crate) fn valid_dns(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub fn connect_authority(authority: &str) -> Result<(String, u16), ProxyError> {
    let (name, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(invalid)?;
    if let Some(ip) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        return Ok((
            ip.parse::<Ipv6Addr>().map_err(|_| invalid())?.to_string(),
            port,
        ));
    }
    if !valid_dns(name) {
        return Err(invalid());
    }
    Ok((name.to_ascii_lowercase(), port))
}

pub(crate) fn permitted(addr: SocketAddr, local: SocketAddr, allow_private: bool) -> bool {
    let ip = addr.ip().to_canonical();
    if addr.port() == local.port()
        && (local.ip().is_unspecified() || ip == local.ip().to_canonical() || ip.is_loopback())
    {
        return false;
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    allow_private
        || match ip {
            IpAddr::V4(v) => {
                !v.is_private()
                    && !v.is_loopback()
                    && !v.is_link_local()
                    && v.octets()[0] != 0
                    && v.octets()[0] < 224
                    && !(v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]))
            }
            IpAddr::V6(v) => (v.segments()[0] & 0xe000) == 0x2000 && v.segments()[0] != 0x2002,
        }
}

/// Routes are evaluated in configured order, with complete path-segment matching.
#[derive(Debug, Clone)]
pub enum UpstreamRoute {
    Prefix {
        prefix: String,
        upstream: ParsedUpstream,
    },
    Host {
        host: String,
        upstream: ParsedUpstream,
    },
}
impl UpstreamRoute {
    pub(crate) fn select(
        &self,
        path: &str,
        host_header: Option<&str>,
    ) -> Option<(&ParsedUpstream, String)> {
        match self {
            Self::Host { host, upstream } => host_header
                .filter(|h| h.eq_ignore_ascii_case(host))
                .map(|_| (upstream, path.into())),
            Self::Prefix { prefix, upstream } => {
                let suffix = path.strip_prefix(prefix.trim_end_matches('/'))?;
                if suffix.starts_with('/') {
                    Some((upstream, suffix.into()))
                } else if suffix.is_empty() || suffix.starts_with('?') {
                    Some((upstream, format!("/{suffix}")))
                } else {
                    None
                }
            }
        }
    }
}
