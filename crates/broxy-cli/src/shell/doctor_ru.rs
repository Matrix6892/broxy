//! RU-152FZ compliance & local Gate-2 readiness probe for `broxy doctor`.

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;

use super::io::Terminal;
use crate::domain::config::{BroxyConfig, FreeTextPolicy};

/// Observed readiness state of the local Gate-2 Unix-socket sidecar (`broxy.gate2.v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate2Readiness {
    NotConfigured,
    SocketMissing,
    InsecurePermissions,
    Unreachable,
    Ready,
}

/// Inspects a configured Gate-2 Unix socket path without silently falling open.
#[must_use]
pub fn probe_gate2_socket(socket_path: &str) -> Gate2Readiness {
    let trimmed = socket_path.trim();
    if trimmed.is_empty() {
        return Gate2Readiness::NotConfigured;
    }
    let path = Path::new(trimmed);
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Gate2Readiness::SocketMissing;
    };
    if !meta.file_type().is_socket() {
        return Gate2Readiness::SocketMissing;
    }
    if (meta.mode() & 0o077) != 0 {
        return Gate2Readiness::InsecurePermissions;
    }
    match UnixStream::connect(path) {
        Ok(_) => Gate2Readiness::Ready,
        Err(_) => Gate2Readiness::Unreachable,
    }
}

/// Prints RU-152FZ contour status, Gate-2 readiness, and actionable onboarding guidance.
pub fn report(terminal: &mut dyn Terminal, cfg: &BroxyConfig) {
    let ru = &cfg.compliance.ru_152fz;
    if !ru.enabled.is_on() {
        terminal.out_line(format_args!(
            "RU-152FZ contour: disabled (enable [compliance.ru_152fz] in broxy.toml; default egress=ru_sovereign, free_text=strict_drop)"
        ));
        return;
    }
    terminal.out_line(format_args!(
        "RU-152FZ contour: active | egress={} | free_text={} | wire_micro_tokens={} | draft_only_guard={}",
        ru.egress.as_str(),
        ru.free_text.as_str(),
        ru.wire_micro_tokens.is_on(),
        ru.draft_only_guard.is_on(),
    ));
    let readiness = probe_gate2_socket(&ru.gate2_socket);
    match readiness {
        Gate2Readiness::Ready => {
            terminal.out_line(format_args!(
                "Gate 2 local verifier: READY ({})",
                ru.gate2_socket
            ));
        }
        Gate2Readiness::NotConfigured => {
            terminal.out_line(format_args!(
                "Gate 2 local verifier: NOT INSTALLED — safe mode `{}` active. \
                 Чтобы безопасно читать свободные поля (Комментарий/Анамнез), установите локальный Gate 2 \
                 (см. docs/rfc/003-gate2-slm-second-opinion.md и tools/gate2_eval/eval_gate2.py) \
                 и укажите compliance.ru_152fz.gate2_socket = \"/run/broxy/gate2.sock\".",
                ru.free_text.as_str()
            ));
        }
        Gate2Readiness::SocketMissing => {
            terminal.out_line(format_args!(
                "Gate 2 local verifier: SOCKET MISSING ({}) — fail-closed protection stays active; start local Gate 2 sidecar.",
                ru.gate2_socket
            ));
        }
        Gate2Readiness::InsecurePermissions => {
            terminal.out_line(format_args!(
                "Gate 2 local verifier: REJECTED ({}) — socket mode must be 0600 (owner-only).",
                ru.gate2_socket
            ));
        }
        Gate2Readiness::Unreachable => {
            terminal.out_line(format_args!(
                "Gate 2 local verifier: UNREACHABLE ({}) — fail-closed protection stays active; check sidecar process.",
                ru.gate2_socket
            ));
        }
    }
    if ru.free_text == FreeTextPolicy::AllowAfterGate1 && readiness != Gate2Readiness::Ready {
        terminal.out_line(format_args!(
            "WARNING [152-ФЗ]: free_text=allow_after_gate1 active WITHOUT live Gate 2 (liability acknowledged by policy owner). Install local Gate 2 or return to free_text=\"strict_drop\"."
        ));
    }
}
