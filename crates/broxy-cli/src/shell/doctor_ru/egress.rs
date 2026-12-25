//! Pure `egress_route` policy evaluation for `broxy doctor` (no network calls, Zero-Trace URL hygiene).

use core::net::Ipv6Addr;

use broxy_proxy::{ParsedUpstream, RuEgressPolicy, Scheme};

use crate::domain::config::{BroxyConfig, RouteConfig};

/// Built-in default `[proxy] upstream` used when omitted from `broxy.toml`.
pub(super) const DEFAULT_PROXY_UPSTREAM: &str = "https://api.openai.com";

/// Placeholder emitted when a configured upstream URL cannot be parsed cleanly.
pub(super) const INVALID_URL_LABEL: &str = "<invalid-url>";

/// Sanitized endpoint (`scheme://host[:port]`) with userinfo, path, query, and fragment removed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SanitizedEndpoint {
    scheme: Scheme,
    host: String,
    port: u16,
}

impl SanitizedEndpoint {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
            (Scheme::Https, r, 443u16)
        } else {
            let r = trimmed.strip_prefix("http://")?;
            (Scheme::Http, r, 80u16)
        };
        let authority = match rest.find(['/', '?', '#']) {
            Some(idx) => rest.get(..idx)?,
            None => rest,
        };
        let host_port = match authority.rsplit_once('@') {
            Some((_, after_at)) => after_at,
            None => authority,
        };
        if host_port.is_empty()
            || host_port
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return None;
        }
        let (host, port) = parse_sanitized_host_port(host_port, default_port)?;
        Some(Self { scheme, host, port })
    }

    fn display_label(&self) -> String {
        let scheme = match self.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        let is_default_port = matches!(
            (self.scheme, self.port),
            (Scheme::Http, 80) | (Scheme::Https, 443)
        );
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if is_default_port {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{}", self.port)
        }
    }
}

fn parse_sanitized_host_port(host_port: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']')?;
        let parsed = addr.parse::<Ipv6Addr>().ok()?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok()?,
            None if tail.is_empty() => default_port,
            None => return None,
        };
        return Some((parsed.to_string(), port));
    }
    if host_port.contains(['[', ']', '@']) {
        return None;
    }
    match host_port.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() && !host.contains(':') => {
            let port = port_str.parse::<u16>().ok()?;
            Some((host.to_owned(), port))
        }
        Some(_) => None,
        None => Some((host_port.to_owned(), default_port)),
    }
}

/// Whether `[proxy] upstream` came explicitly from config or fell back to the built-in default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamOrigin {
    Explicit,
    ImplicitDefault,
}

impl UpstreamOrigin {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::ImplicitDefault => "default",
        }
    }
}

/// Config slot that produced an effective upstream target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTargetKind {
    Primary(UpstreamOrigin),
    PrefixRoute(String),
    HostRoute(String),
}

/// Per-target egress evaluation decision (never stores raw unparsed URLs or raw hosts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetDecision {
    Allowed,
    Refused { reason: &'static str },
    InvalidUpstream,
}

/// One effective upstream evaluated against the active [`RuEgressPolicy`].
/// `endpoint` is ALWAYS sanitized to `scheme://host[:port]` or `<invalid-url>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedTarget {
    pub kind: RouteTargetKind,
    pub endpoint: String,
    pub decision: TargetDecision,
}

impl EvaluatedTarget {
    fn display_label(&self) -> String {
        match &self.kind {
            RouteTargetKind::Primary(origin) => {
                format!("proxy.upstream={} ({})", self.endpoint, origin.as_str())
            }
            RouteTargetKind::PrefixRoute(prefix) => {
                format!("route[prefix={prefix}]={}", self.endpoint)
            }
            RouteTargetKind::HostRoute(host) => {
                format!("route[host={host}]={}", self.endpoint)
            }
        }
    }

    fn short_label(&self) -> String {
        match &self.kind {
            RouteTargetKind::Primary(_) => format!("proxy.upstream={}", self.endpoint),
            RouteTargetKind::PrefixRoute(prefix) => {
                format!("route[prefix={prefix}]={}", self.endpoint)
            }
            RouteTargetKind::HostRoute(host) => {
                format!("route[host={host}]={}", self.endpoint)
            }
        }
    }

    fn is_refused_implicit_default(&self) -> bool {
        matches!(
            (&self.kind, &self.decision),
            (
                RouteTargetKind::Primary(UpstreamOrigin::ImplicitDefault),
                TargetDecision::Refused { .. }
            )
        )
    }
}

/// Overall `egress_route` diagnostic status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressRouteStatus {
    Allowed,
    Refused,
}

impl EgressRouteStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "ALLOWED",
            Self::Refused => "REFUSED",
        }
    }

    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// Pure `egress_route` diagnostic report for `broxy doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRouteReport {
    pub mode: &'static str,
    pub status: EgressRouteStatus,
    pub targets: Vec<EvaluatedTarget>,
}

impl EgressRouteReport {
    /// Renders the structured `egress_route` check line for human-readable `broxy doctor` output.
    #[must_use]
    pub fn format_summary_line(&self) -> String {
        let upstreams = self
            .targets
            .iter()
            .map(EvaluatedTarget::display_label)
            .collect::<Vec<_>>()
            .join(", ");
        match self.status {
            EgressRouteStatus::Allowed => format!(
                "Check egress_route (Egress policy & upstream route): ALLOWED | mode={} | upstreams={upstreams}",
                self.mode
            ),
            EgressRouteStatus::Refused => {
                let refused = self
                    .targets
                    .iter()
                    .filter_map(format_refusal)
                    .collect::<Vec<_>>()
                    .join("; ");
                format!(
                    "Check egress_route (Egress policy & upstream route): REFUSED | mode={} | upstreams={upstreams} | refused={refused}",
                    self.mode
                )
            }
        }
    }

    /// Returns actionable remediation guidance when any effective upstream is refused.
    #[must_use]
    pub fn remediation_line(&self) -> Option<String> {
        match self.status {
            EgressRouteStatus::Allowed => None,
            EgressRouteStatus::Refused => {
                let implicit_default_refused = self
                    .targets
                    .iter()
                    .any(EvaluatedTarget::is_refused_implicit_default);
                if implicit_default_refused {
                    Some(format!(
                        "Remediation (egress_route): implicit default [proxy] upstream `{DEFAULT_PROXY_UPSTREAM}` \
                         is refused under `{}`. Set a sovereign [proxy] upstream (e.g. `http://127.0.0.1:8000`, \
                         `https://llm.api.cloud.yandex.net`, or `https://gigachat.devices.sberbank.ru`), \
                         add the host to `sovereign_allow_hosts`, or explicitly set `egress = \"ru_deidentified_cloud\"` \
                         in `[compliance.ru_152fz]`.",
                        self.mode
                    ))
                } else {
                    Some(format!(
                        "Remediation (egress_route): configured upstream route is refused under `{}`. \
                         Point `[proxy] upstream` / `[[proxy.routes]]` to a sovereign endpoint \
                         (e.g. `http://127.0.0.1:8000`), add the host to `sovereign_allow_hosts`, \
                         or explicitly set `egress = \"ru_deidentified_cloud\"` in `[compliance.ru_152fz]`.",
                        self.mode
                    ))
                }
            }
        }
    }
}

/// Evaluates `[proxy] upstream` and all `[[proxy.routes]]` against the effective egress policy
/// purely in memory (zero DNS lookups, zero external network connections).
#[must_use]
pub fn evaluate_egress_route(
    cfg: &BroxyConfig,
    primary_origin: UpstreamOrigin,
) -> EgressRouteReport {
    let ru = &cfg.compliance.ru_152fz;
    let mode = if ru.enabled.is_on() {
        ru.egress.as_str()
    } else {
        "standard"
    };
    let policy = ru.to_proxy_egress();
    let mut targets = Vec::with_capacity(cfg.proxy.routes.len().saturating_add(1));
    let (primary_endpoint, primary_decision) = evaluate_url(&policy, &cfg.proxy.upstream);
    targets.push(EvaluatedTarget {
        kind: RouteTargetKind::Primary(primary_origin),
        endpoint: primary_endpoint,
        decision: primary_decision,
    });
    for route in &cfg.proxy.routes {
        let (kind, raw_upstream) = match route {
            RouteConfig::Prefix { prefix, upstream } => {
                (RouteTargetKind::PrefixRoute(prefix.clone()), upstream.as_str())
            }
            RouteConfig::Host { host, upstream } => {
                (RouteTargetKind::HostRoute(host.clone()), upstream.as_str())
            }
        };
        let (endpoint, decision) = evaluate_url(&policy, raw_upstream);
        targets.push(EvaluatedTarget {
            kind,
            endpoint,
            decision,
        });
    }
    let all_allowed = targets
        .iter()
        .all(|t| matches!(t.decision, TargetDecision::Allowed));
    let status = if all_allowed {
        EgressRouteStatus::Allowed
    } else {
        EgressRouteStatus::Refused
    };
    EgressRouteReport {
        mode,
        status,
        targets,
    }
}

fn evaluate_url(policy: &RuEgressPolicy, raw_url: &str) -> (String, TargetDecision) {
    // Display label uses sanitized scheme://host[:port] only (Zero-Trace).
    // Policy evaluation ALWAYS uses the exact runtime parser on raw_url (100% runtime parity).
    let display_endpoint = SanitizedEndpoint::parse(raw_url)
        .map_or_else(|| INVALID_URL_LABEL.to_owned(), |ep| ep.display_label());
    let decision = match ParsedUpstream::parse(raw_url) {
        Ok(parsed) => match policy.check_egress_host(&parsed.host) {
            Ok(()) => TargetDecision::Allowed,
            Err(denial) => TargetDecision::Refused {
                reason: denial.reason,
            },
        },
        Err(_) => TargetDecision::InvalidUpstream,
    };
    (display_endpoint, decision)
}

fn format_refusal(target: &EvaluatedTarget) -> Option<String> {
    match &target.decision {
        TargetDecision::Allowed => None,
        TargetDecision::Refused { reason } => {
            Some(format!("{} (blocked by {reason})", target.short_label()))
        }
        TargetDecision::InvalidUpstream => {
            Some(format!("{} (invalid upstream URL)", target.short_label()))
        }
    }
}
