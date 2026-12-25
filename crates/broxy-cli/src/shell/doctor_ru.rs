//! RU-152FZ compliance, live `broxy.gate2.v1` readiness, and `egress_route` policy checks
//! for `broxy doctor`.

mod egress;
mod gate2;
#[cfg(test)]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};

use broxy_proxy::GATE2_PROTOCOL_VERSION;

use super::{io::Terminal, runner};
use crate::domain::config::{BroxyConfig, FreeTextPolicy};

use egress::{EgressRouteReport, UpstreamOrigin, evaluate_egress_route};
pub use gate2::{Gate2Readiness, RuDoctorVerdict, probe_gate2_socket};

/// Maps config-loading failures to fixed static messages (`&'static str`), making it
/// structurally impossible for `broxy doctor` to echo raw TOML, URLs, or credentials to stderr.
#[must_use]
pub fn sanitize_config_load_error(err: &str) -> &'static str {
    if err.starts_with("armored lock violation:") {
        return "armored lock violation: policy baseline cannot be downgraded";
    }
    if err.starts_with("invalid broxy.toml:") {
        if err.contains("invalid upstream URL:") {
            return "invalid broxy.toml: invalid upstream URL (<invalid-url>)";
        }
        return "invalid broxy.toml: TOML syntax or schema error (raw config text omitted)";
    }
    if err.starts_with("invalid config value:") {
        return sanitize_invalid_config_value(err);
    }
    if err.contains("No such file or directory") || err.contains("(os error 2)") {
        return "failed to load config: file not found";
    }
    if err.contains("Permission denied") || err.contains("(os error 13)") {
        return "failed to load config: permission denied";
    }
    if err.contains("Is a directory") || err.contains("(os error 21)") {
        return "failed to load config: path is a directory";
    }
    if err.contains("valid UTF-8") {
        return "failed to load config: file is not valid UTF-8";
    }
    "failed to load config (details omitted to avoid echoing raw config text)"
}

fn sanitize_invalid_config_value(err: &str) -> &'static str {
    if err.contains("acknowledge_free_text_leak_liability = true") {
        return "invalid config value: compliance.ru_152fz.free_text = \"allow_after_gate1\" \
                rejected (fail-closed) without live Gate 2; configure Gate 2 or explicitly set \
                `acknowledge_free_text_leak_liability = true` under [compliance.ru_152fz] (152-ФЗ)";
    }
    if err.contains("invalid upstream URL:") {
        return "invalid config value: invalid upstream URL (<invalid-url>)";
    }
    if err.contains("invalid proxy.listen:") {
        return "invalid config value: invalid proxy.listen address";
    }
    if err.contains("proxy.max_body_bytes") {
        return "invalid config value: proxy.max_body_bytes must be > 0";
    }
    if err.contains("vault.ttl_seconds") {
        return "invalid config value: vault.ttl_seconds and vault.max_entries must be > 0";
    }
    if err.contains("anti_spin.trip_threshold") {
        return "invalid config value: anti_spin.trip_threshold must be >= 2";
    }
    if err.contains("max_tool_call_bytes") {
        return "invalid config value: max_tool_call_bytes must be positive";
    }
    if err.contains("visual_timeout_ms") {
        return "invalid config value: compliance.ru_152fz.visual_timeout_ms must be in 500..=120000";
    }
    if err.contains("contour_max_rows") {
        return "invalid config value: compliance.ru_152fz.contour_max_rows must be in 1..=10000";
    }
    if err.contains("authorized_sinks") {
        return "invalid config value: invalid compliance.ru_152fz.authorized_sinks entry";
    }
    if err.contains("sovereign_allow_hosts") {
        return "invalid config value: invalid compliance.ru_152fz.sovereign_allow_hosts entry";
    }
    "invalid config value (raw config text omitted)"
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
            terminal.out_line(format_args!(
                "Gate 2 local verifier: UNREACHABLE ({socket}) — {}",
                reason.detail()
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
