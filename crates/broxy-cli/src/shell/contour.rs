//! CLI entrypoint for `broxy contour serve`: live bidirectional local Data-Plane Gateway
//! sharing a running `broxy proxy` daemon vault over owner-authenticated IPC (`--socket`),
//! or owning a standalone burnable `SessionDaemon` + `RuGuardActor`.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use broxy_contour::{GuardProfile, RowBudget};
use broxy_proxy::{
    ContourBackend, ContourGateway, ContourGatewayConfig, ContourGuardConfig, ContourToggle,
    IpcServer, RuGuardActor, mint_contour_token, read_contour_key_file,
};
use broxy_ru_pii::RuEntityKind;
use broxy_vault::{SinkId, VaultConfig};

use super::Outcome;
use super::io::Terminal;
use super::runner::{load_config, session_daemon};
use crate::domain::args::ContourArgs;

/// Runs `broxy contour serve` on loopback under owner-constrained policy until shutdown.
pub fn run(terminal: &mut dyn Terminal, args: ContourArgs) -> Outcome {
    let cfg = load_config(args.config_path.as_deref(), None)?;
    let ru_cfg = &cfg.compliance.ru_152fz;
    let sink_id = SinkId::parse(&args.sink)?;
    // P0-06: Validate CLI --sink against policy-owner authorized_sinks allowlist.
    if ru_cfg.enabled.is_on() && !ru_cfg.authorized_sinks.iter().any(|s| s == &args.sink) {
        return Err(format!(
            "sink `{}` is not authorized in compliance.ru_152fz.authorized_sinks",
            args.sink
        )
        .into());
    }
    // P2-06: Owner-constrained effective profile & row budget (CLI can only tighten).
    let profile = if ru_cfg.contour_read_only.is_on() {
        GuardProfile::ReadOnly
    } else {
        args.profile
    };
    let effective_max_rows = args.max_rows.min(ru_cfg.contour_max_rows);
    let clinical = args.clinical || ru_cfg.clinical.is_on();
    let guard = ContourGuardConfig {
        profile,
        max_rows: RowBudget::new(effective_max_rows)?,
    };

    let (backend, owned_actor, owned_daemon, dict_entries) =
        build_backend(&cfg, &args, clinical)?;
    let shared_mode = owned_actor.is_none();
    let gateway = ContourGateway::bind_with_backend(
        ContourGatewayConfig {
            listen_addr: args.listen,
            upstream_url: args.upstream,
            sink_id,
            guard,
            max_body_bytes: cfg.proxy.max_body_bytes,
            caller_token: None,
        },
        backend,
    )?;

    let mode_label = match profile {
        GuardProfile::ReadOnly => "read-only",
        GuardProfile::DraftOnly => "draft-only",
    };
    // P2-05: Never echo raw upstream URLs/credentials in startup diagnostics.
    let announced = terminal.out_line(format_args!(
        "broxy contour listening={} sink={} mode={} max_rows={} clinical={} shared_daemon={} dict_entries={}",
        gateway.local_addr(),
        args.sink,
        mode_label,
        effective_max_rows,
        clinical,
        shared_mode,
        dict_entries
    ));
    if announced {
        if let Some((ref daemon, _)) = owned_daemon {
            while daemon.idle_ms().is_some() {
                thread::sleep(Duration::from_millis(250));
            }
        } else {
            thread::park();
        }
    }
    gateway.shutdown();
    if let Some((daemon, ipc)) = owned_daemon {
        if let Some(s) = ipc {
            s.shutdown();
        }
        daemon.shutdown();
    }
    if let Some(mut actor) = owned_actor {
        actor.shutdown();
    }
    Ok(())
}

type OwnedContourRuntime = (
    ContourBackend,
    Option<RuGuardActor>,
    Option<(broxy_proxy::SessionDaemon, Option<IpcServer>)>,
    usize,
);

fn build_backend(
    cfg: &crate::domain::config::BroxyConfig,
    args: &ContourArgs,
    clinical: bool,
) -> Outcome<OwnedContourRuntime> {
    // P0-07: If --socket points to an already-running proxy daemon with a 0600 contour key,
    // share its single authoritative Vault, alias ledger, and atomic `broxy burn` lifecycle.
    let shared_daemon = args
        .socket
        .as_deref()
        .and_then(|sock| read_contour_key_file(sock).ok().map(|tok| (sock.to_path_buf(), tok)));
    if let Some((socket, token)) = shared_daemon {
        return Ok((ContourBackend::DaemonIpc { socket, token }, None, None, 0));
    }
    let mut ru_guard_cfg = cfg.compliance.ru_152fz.to_ru_guard_config();
    ru_guard_cfg.enabled = ContourToggle::On;
    ru_guard_cfg.wire_micro_tokens = ContourToggle::On;
    if clinical {
        ru_guard_cfg.clinical_mode = ContourToggle::On;
    }
    if !ru_guard_cfg.authorized_sinks.iter().any(|s| s == &args.sink) {
        ru_guard_cfg.authorized_sinks.push(args.sink.clone());
    }
    let mut dict_entries = 0usize;
    if let Some(dict_path) = args.dict_path.as_deref() {
        ru_guard_cfg.dictionary_entities = load_dictionary_tsv(dict_path)?;
        dict_entries = ru_guard_cfg.dictionary_entities.len();
    }
    let vault_cfg = VaultConfig {
        ttl_ms: cfg.vault.ttl_seconds.saturating_mul(1000),
        max_entries: cfg.vault.max_entries,
        ..VaultConfig::default()
    };
    let actor = RuGuardActor::spawn(ru_guard_cfg, vault_cfg)?;
    let client = actor.client();
    let owned_daemon = if let Some(sock_path) = args.socket.clone() {
        let daemon = session_daemon(cfg)?;
        let token = mint_contour_token()?;
        daemon.client().attach_ru_guard(client.clone(), token)?;
        let ipc = IpcServer::bind(sock_path, daemon.client())?;
        Some((daemon, Some(ipc)))
    } else {
        None
    };
    Ok((
        ContourBackend::InProcess(client),
        Some(actor),
        owned_daemon,
        dict_entries,
    ))
}

fn load_dictionary_tsv(path: &Path) -> Outcome<Vec<(RuEntityKind, String)>> {
    let raw = fs::read_to_string(path)?;
    let mut entries = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_no = idx + 1;
        // P2-05: Report line number & category only — never print raw PII lines in errors.
        let Some((tag, value)) = line.split_once('\t') else {
            return Err(format!("invalid dict TSV format at line {line_no} (expected `<kind>\\t<value>`)").into());
        };
        let kind = match tag.trim() {
            "person" | "employee" => RuEntityKind::EmployeeName,
            "patient" => RuEntityKind::PatientName,
            "org" | "ooo" => RuEntityKind::OrgOoo,
            "ip" => RuEntityKind::OrgIp,
            _ => return Err(format!("unknown dict entity kind at line {line_no}").into()),
        };
        entries.push((kind, value.trim().to_owned()));
    }
    Ok(entries)
}
