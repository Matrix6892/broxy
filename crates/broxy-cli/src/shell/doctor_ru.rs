//! RU-152FZ compliance, live `broxy.gate2.v1` readiness, and `egress_route` policy checks
//! for `broxy doctor`.

mod egress;

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use broxy_proxy::{
    GATE2_PROTOCOL_VERSION, ProxyError, probe_gate2_v1_socket, verify_gate2_socket_security,
};

use super::{Outcome, io::Terminal, runner};
use crate::domain::config::{BroxyConfig, FreeTextPolicy};

use egress::{EgressRouteReport, UpstreamOrigin, evaluate_egress_route};
pub use egress::EgressRouteStatus;

const GATE2_PROBE_TIMEOUT_MS: u64 = 1_500;

/// Specific cause when a configured Gate-2 Unix socket cannot be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreachableReason {
    SocketMissing,
    ConnectFailed,
}

impl UnreachableReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SocketMissing => "socket_missing",
            Self::ConnectFailed => "connect_failed",
        }
    }
}

/// Observed readiness state of the local Gate-2 Unix-socket sidecar (`broxy.gate2.v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate2Readiness {
    Disabled,
    Unreachable(UnreachableReason),
    UnsafePermissions,
    ProtocolMismatch,
    Ready,
}

impl Gate2Readiness {
    #[must_use]
    pub const fn status_code(self) -> &'static str {
        match self {
            Self::Disabled => "DISABLED",
            Self::Unreachable(_) => "UNREACHABLE",
            Self::UnsafePermissions => "UNSAFE_PERMISSIONS",
            Self::ProtocolMismatch => "PROTOCOL_MISMATCH",
            Self::Ready => "READY",
        }
    }

    /// Returns true when Gate 2 is ready or intentionally unconfigured (disabled).
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ready | Self::Disabled)
    }
}

/// Combined independent verdicts for `gate2_socket` and `egress_route`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuDoctorVerdict {
    pub gate2: Gate2Readiness,
    pub egress: EgressRouteStatus,
}

impl RuDoctorVerdict {
    /// Converts independent `gate2_socket` and `egress_route` verdicts into a fail-closed outcome.
    pub fn into_outcome(self) -> Outcome {
        match (self.gate2.is_ok(), self.egress.is_allowed()) {
            (true, true) => Ok(()),
            (false, true) => Err(format!(
                "doctor compliance check failed: gate2_socket={} (egress_route={})",
                self.gate2.status_code(),
                self.egress.as_str()
            )
            .into()),
            (true, false) => Err(format!(
                "doctor compliance check failed: egress_route={} (gate2_socket={})",
                self.egress.as_str(),
                self.gate2.status_code()
            )
            .into()),
            (false, false) => Err(format!(
                "doctor compliance check failed: gate2_socket={}, egress_route={}",
                self.gate2.status_code(),
                self.egress.as_str()
            )
            .into()),
        }
    }
}

/// Inspects a configured Gate-2 Unix socket path with a live synthetic `broxy.gate2.v1`
/// challenge without silently falling open (`P1-01`).
#[must_use]
pub fn probe_gate2_socket(socket_path: &str) -> Gate2Readiness {
    let trimmed = socket_path.trim();
    if trimmed.is_empty() {
        return Gate2Readiness::Disabled;
    }
    let path = Path::new(trimmed);
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Gate2Readiness::Unreachable(UnreachableReason::SocketMissing);
        }
        Err(_) => return Gate2Readiness::Unreachable(UnreachableReason::ConnectFailed),
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_socket()
        || (meta.mode() & 0o7777) != 0o600
        || verify_gate2_socket_security(path).is_err()
    {
        return Gate2Readiness::UnsafePermissions;
    }
    match probe_gate2_v1_socket(path, GATE2_PROBE_TIMEOUT_MS) {
        Ok(()) => Gate2Readiness::Ready,
        Err(ProxyError::InvalidHttp(msg)) => classify_invalid_http(&msg),
        Err(
            ProxyError::Io(_)
            | ProxyError::IpcProtocol(_)
            | ProxyError::ServiceUnavailable(_)
            | ProxyError::ResidualPii
            | ProxyError::InvalidUpstream(_)
            | ProxyError::BodyTooLarge { .. }
            | ProxyError::Scanner(_)
            | ProxyError::Vault(_)
            | ProxyError::ActorClosed,
        ) => Gate2Readiness::Unreachable(UnreachableReason::ConnectFailed),
    }
}

/// Evaluates and prints RU-152FZ contour status plus BOTH independent `gate2_socket` and
/// `egress_route` checks without short-circuiting either diagnostic.
pub fn report(
    terminal: &mut dyn Terminal,
    cfg: &BroxyConfig,
    cli_config: Option<&Path>,
) -> RuDoctorVerdict {
    let ru = &cfg.compliance.ru_152fz;
    let origin = detect_upstream_origin(cfg, cli_config);
    let egress_report = evaluate_egress_route(cfg, origin);
    if !ru.enabled.is_on() {
        terminal.out_line(format_args!(
            "RU-152FZ contour: disabled (enable [compliance.ru_152fz] in broxy.toml; default egress=ru_sovereign, free_text=strict_drop)"
        ));
        terminal.out_line(format_args!(
            "Check gate2_socket: DISABLED | reason=ru_152fz_disabled"
        ));
        emit_egress_report(terminal, &egress_report);
        return RuDoctorVerdict {
            gate2: Gate2Readiness::Disabled,
            egress: egress_report.status,
        };
    }

    let contour_profile = if ru.contour_read_only.is_on() {
        "read-only"
    } else {
        "draft-only"
    };
    terminal.out_line(format_args!(
        "RU-152FZ contour: active | egress={} | free_text={} | wire_micro_tokens={} | contour_profile={} | max_rows={} | clinical={}",
        ru.egress.as_str(),
        ru.free_text.as_str(),
        ru.wire_micro_tokens.is_on(),
        contour_profile,
        ru.contour_max_rows,
        ru.clinical.is_on(),
    ));

    let gate2 = probe_gate2_socket(&ru.gate2_socket);
    emit_gate2_report(terminal, gate2, &ru.gate2_socket, ru.free_text);
    emit_egress_report(terminal, &egress_report);

    RuDoctorVerdict {
        gate2,
        egress: egress_report.status,
    }
}

fn emit_gate2_report(
    terminal: &mut dyn Terminal,
    readiness: Gate2Readiness,
    socket: &str,
    free_text: FreeTextPolicy,
) {
    match readiness {
        Gate2Readiness::Ready => {
            terminal.out_line(format_args!(
                "Gate 2 local verifier: READY ({GATE2_PROTOCOL_VERSION} verified on {socket})"
            ));
            terminal.out_line(format_args!(
                "Check gate2_socket: READY | protocol={GATE2_PROTOCOL_VERSION} | socket={socket}"
            ));
        }
        Gate2Readiness::Disabled => {
            terminal.out_line(format_args!(
                "Gate 2 local verifier: NOT INSTALLED — safe mode `{}` active. \
                 Чтобы безопасно читать свободные поля (Комментарий/Анамнез), установите локальный Gate 2 \
                 (см. docs/rfc/003-gate2-slm-second-opinion.md и tools/gate2_eval/eval_gate2.py) \
                 и укажите compliance.ru_152fz.gate2_socket = \"/run/broxy/gate2.sock\".",
                free_text.as_str()
            ));
            terminal.out_line(format_args!(
                "Check gate2_socket: DISABLED | socket=<unset> | free_text={}",
                free_text.as_str()
            ));
        }
        Gate2Readiness::Unreachable(reason) => {
            let detail = match reason {
                UnreachableReason::SocketMissing => {
                    "socket missing; fail-closed protection stays active; start local Gate 2 sidecar."
                }
                UnreachableReason::ConnectFailed => {
                    "socket exists or path is inaccessible, but no daemon accepted connection."
                }
            };
            terminal.out_line(format_args!(
                "Gate 2 local verifier: UNREACHABLE ({socket}) — {detail}"
            ));
            terminal.out_line(format_args!(
                "Check gate2_socket: UNREACHABLE | reason={} | socket={socket}",
                reason.as_str()
            ));
        }
        Gate2Readiness::UnsafePermissions => {
            terminal.out_line(format_args!(
                "Gate 2 local verifier: UNSAFE_PERMISSIONS ({socket}) — socket must be a non-symlink Unix socket with exact 0600 permissions owned by current effective user."
            ));
            terminal.out_line(format_args!(
                "Check gate2_socket: UNSAFE_PERMISSIONS | socket={socket}"
            ));
        }
        Gate2Readiness::ProtocolMismatch => {
            terminal.out_line(format_args!(
                "Gate 2 local verifier: PROTOCOL_MISMATCH ({socket}) — socket failed synthetic {GATE2_PROTOCOL_VERSION} challenge."
            ));
            terminal.out_line(format_args!(
                "Check gate2_socket: PROTOCOL_MISMATCH | protocol={GATE2_PROTOCOL_VERSION} | socket={socket}"
            ));
        }
    }
    if free_text == FreeTextPolicy::AllowAfterGate1 && readiness != Gate2Readiness::Ready {
        terminal.out_line(format_args!(
            "WARNING [152-ФЗ]: free_text=allow_after_gate1 active WITHOUT live Gate 2 (policy admin accepted leak liability)."
        ));
    }
}

fn emit_egress_report(terminal: &mut dyn Terminal, report: &EgressRouteReport) {
    terminal.out_line(format_args!("{}", report.format_summary_line()));
    if let Some(remediation) = report.remediation_line() {
        terminal.out_line(format_args!("{remediation}"));
    }
}

fn classify_invalid_http(msg: &str) -> Gate2Readiness {
    if msg.contains("permissions")
        || msg.contains("owner UID")
        || msg.contains("peer UID")
        || msg.contains("SO_PEERCRED")
        || msg.contains("not a regular Unix domain socket")
    {
        Gate2Readiness::UnsafePermissions
    } else {
        Gate2Readiness::ProtocolMismatch
    }
}

fn detect_upstream_origin(cfg: &BroxyConfig, cli_config: Option<&Path>) -> UpstreamOrigin {
    if cfg.proxy.upstream != egress::DEFAULT_PROXY_UPSTREAM {
        return UpstreamOrigin::Explicit;
    }
    match effective_proxy_config_path(cli_config)
        .and_then(|path| toml_has_explicit_proxy_upstream(&path))
    {
        Some(true) => UpstreamOrigin::Explicit,
        Some(false) | None => UpstreamOrigin::ImplicitDefault,
    }
}

fn effective_proxy_config_path(cli_config: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = cli_config {
        return Some(path.to_path_buf());
    }
    let local = Path::new("broxy.toml");
    if local.exists() {
        return Some(local.to_path_buf());
    }
    let system = Path::new("/etc/broxy/broxy.toml");
    if system.exists() {
        return Some(system.to_path_buf());
    }
    if let Some(policy_env) = std::env::var_os("BROXY_POLICY_PATH").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(policy_env));
    }
    runner::user_config_policy_path().filter(|path| path.exists())
}

fn toml_has_explicit_proxy_upstream(path: &Path) -> Option<bool> {
    let text = fs::read_to_string(path).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    let present = value
        .get("proxy")
        .and_then(toml::Value::as_table)
        .and_then(|proxy| proxy.get("upstream"))
        .is_some();
    Some(present)
}
