//! Pure `egress_route` policy evaluation for `broxy doctor` (no network calls).

use broxy_proxy::{EgressDenial, ParsedUpstream, RuEgressPolicy};

use crate::domain::config::{BroxyConfig, RouteConfig};

/// Built-in default `[proxy] upstream` used when omitted from `broxy.toml`.
pub(super) const DEFAULT_PROXY_UPSTREAM: &str = "https://api.openai.com";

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

/// Per-target egress evaluation decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetDecision {
    Allowed { host: String },
    Refused(EgressDenial),
    InvalidUpstream(String),
}

/// One effective upstream evaluated against the active [`RuEgressPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedTarget {
    pub kind: RouteTargetKind,
    pub upstream: String,
    pub decision: TargetDecision,
}

impl EvaluatedTarget {
    fn display_label(&self) -> String {
        match &self.kind {
            RouteTargetKind::Primary(origin) => {
                format!("proxy.upstream={} ({})", self.upstream, origin.as_str())
            }
            RouteTargetKind::PrefixRoute(prefix) => {
                format!("route[prefix={prefix}]={}", self.upstream)
            }
            RouteTargetKind::HostRoute(host) => {
                format!("route[host={host}]={}", self.upstream)
            }
        }
    }

    fn short_label(&self) -> String {
        match &self.kind {
            RouteTargetKind::Primary(_) => format!("proxy.upstream={}", self.upstream),
            RouteTargetKind::PrefixRoute(prefix) => {
                format!("route[prefix={prefix}]={}", self.upstream)
            }
            RouteTargetKind::HostRoute(host) => {
                format!("route[host={host}]={}", self.upstream)
            }
        }
    }

    fn is_refused_implicit_default(&self) -> bool {
        matches!(
            (&self.kind, &self.decision),
            (
                RouteTargetKind::Primary(UpstreamOrigin::ImplicitDefault),
                TargetDecision::Refused(_)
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
    targets.push(EvaluatedTarget {
        kind: RouteTargetKind::Primary(primary_origin),
        upstream: cfg.proxy.upstream.clone(),
        decision: evaluate_url(&policy, &cfg.proxy.upstream),
    });
    for route in &cfg.proxy.routes {
        let (kind, upstream) = match route {
            RouteConfig::Prefix { prefix, upstream } => {
                (RouteTargetKind::PrefixRoute(prefix.clone()), upstream.clone())
            }
            RouteConfig::Host { host, upstream } => {
                (RouteTargetKind::HostRoute(host.clone()), upstream.clone())
            }
        };
        let decision = evaluate_url(&policy, &upstream);
        targets.push(EvaluatedTarget {
            kind,
            upstream,
            decision,
        });
    }
    let all_allowed = targets
        .iter()
        .all(|t| matches!(t.decision, TargetDecision::Allowed { .. }));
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

fn evaluate_url(policy: &RuEgressPolicy, raw_url: &str) -> TargetDecision {
    match ParsedUpstream::parse(raw_url) {
        Ok(parsed) => match policy.check_egress_host(&parsed.host) {
            Ok(()) => TargetDecision::Allowed { host: parsed.host },
            Err(denial) => TargetDecision::Refused(denial),
        },
        Err(err) => TargetDecision::InvalidUpstream(err.to_string()),
    }
}

fn format_refusal(target: &EvaluatedTarget) -> Option<String> {
    match &target.decision {
        TargetDecision::Allowed { .. } => None,
        TargetDecision::Refused(denial) => Some(format!(
            "{} (host `{}` blocked by {})",
            target.short_label(),
            denial.host,
            denial.reason
        )),
        TargetDecision::InvalidUpstream(msg) => {
            Some(format!("{} (invalid upstream: {msg})", target.short_label()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sovereign_refuses_implicit_default_openai_with_remediation() -> Result<(), Box<dyn std::error::Error>> {
        let cfg = BroxyConfig::parse_toml("[compliance.ru_152fz]\nenabled = true\n")?;
        let report = evaluate_egress_route(&cfg, UpstreamOrigin::ImplicitDefault);
        assert_eq!(report.mode, "ru_sovereign");
        assert_eq!(report.status, EgressRouteStatus::Refused);
        let summary = report.format_summary_line();
        assert!(summary.contains("REFUSED") && summary.contains("https://api.openai.com (default)"), "{summary}");
        let remediation = report.remediation_line().ok_or("expected remediation")?;
        assert!(remediation.contains("http://127.0.0.1:8000") && remediation.contains("ru_deidentified_cloud"), "{remediation}");
        Ok(())
    }

    #[test]
    fn sovereign_allows_local_and_refuses_foreign_route() -> Result<(), Box<dyn std::error::Error>> {
        let ok_cfg = BroxyConfig::parse_toml(
            "[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\n",
        )?;
        let ok_report = evaluate_egress_route(&ok_cfg, UpstreamOrigin::Explicit);
        assert_eq!(ok_report.status, EgressRouteStatus::Allowed);
        assert!(ok_report.remediation_line().is_none());

        let bad_route_cfg = BroxyConfig::parse_toml(
            "[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[[proxy.routes]]\nprefix = \"/cloud\"\nupstream = \"https://api.anthropic.com\"\n[compliance.ru_152fz]\nenabled = true\n",
        )?;
        let bad_report = evaluate_egress_route(&bad_route_cfg, UpstreamOrigin::Explicit);
        assert_eq!(bad_report.status, EgressRouteStatus::Refused);
        assert!(bad_report.format_summary_line().contains("route[prefix=/cloud]=https://api.anthropic.com"));
        Ok(())
    }

    #[test]
    fn deidentified_cloud_and_standard_allow_openai() -> Result<(), Box<dyn std::error::Error>> {
        let cloud = BroxyConfig::parse_toml(
            "[proxy]\nupstream = \"https://api.openai.com\"\n[compliance.ru_152fz]\nenabled = true\negress = \"ru_deidentified_cloud\"\n",
        )?;
        let cloud_report = evaluate_egress_route(&cloud, UpstreamOrigin::Explicit);
        assert_eq!(cloud_report.mode, "ru_deidentified_cloud");
        assert_eq!(cloud_report.status, EgressRouteStatus::Allowed);

        let std_cfg = BroxyConfig::default();
        let std_report = evaluate_egress_route(&std_cfg, UpstreamOrigin::ImplicitDefault);
        assert_eq!(std_report.mode, "standard");
        assert_eq!(std_report.status, EgressRouteStatus::Allowed);
        Ok(())
    }
}
