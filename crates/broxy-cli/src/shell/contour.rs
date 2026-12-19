//! CLI entrypoint for `broxy contour serve`: live bidirectional local Data-Plane Gateway
//! connecting an AI agent safely to 1C OData, MIS, or SQL HTTP backends.

use std::fs;
use std::path::Path;
use std::thread;

use broxy_contour::{GuardProfile, RowBudget};
use broxy_proxy::{
    ContourGateway, ContourGatewayConfig, ContourGuardConfig, ContourToggle, RuGuardActor,
};
use broxy_ru_pii::RuEntityKind;
use broxy_vault::{SinkId, VaultConfig};

use super::Outcome;
use super::io::Terminal;
use super::runner::load_config;
use crate::domain::args::ContourArgs;

/// Runs `broxy contour serve` on loopback until output closes or the process exits.
pub fn run(terminal: &mut dyn Terminal, args: ContourArgs) -> Outcome {
    let cfg = load_config(args.config_path.as_deref(), None)?;
    let sink_id = SinkId::parse(&args.sink)?;
    let mut ru_guard_cfg = cfg.compliance.ru_152fz.to_ru_guard_config();
    ru_guard_cfg.enabled = ContourToggle::On;
    ru_guard_cfg.wire_micro_tokens = ContourToggle::On;
    if args.clinical {
        ru_guard_cfg.clinical_mode = ContourToggle::On;
    }
    ru_guard_cfg.authorized_sinks = vec![args.sink.clone()];
    if let Some(dict_path) = args.dict_path.as_deref() {
        ru_guard_cfg.dictionary_entities = load_dictionary_tsv(dict_path)?;
    }

    let vault_cfg = VaultConfig {
        ttl_ms: cfg.vault.ttl_seconds.saturating_mul(1000),
        max_entries: cfg.vault.max_entries,
        ..VaultConfig::default()
    };
    let mut actor = RuGuardActor::spawn(ru_guard_cfg.clone(), vault_cfg)?;
    let profile = args.profile;
    let guard = ContourGuardConfig {
        profile,
        max_rows: RowBudget::new(args.max_rows)?,
    };
    let gateway = ContourGateway::bind(
        ContourGatewayConfig {
            listen_addr: args.listen,
            upstream_url: args.upstream.clone(),
            sink_id,
            guard,
            max_body_bytes: cfg.proxy.max_body_bytes,
        },
        actor.client(),
    )?;

    let mode_label = match profile {
        GuardProfile::ReadOnly => "read-only",
        GuardProfile::DraftOnly => "draft-only",
    };
    let announced = terminal.out_line(format_args!(
        "broxy contour listening={} upstream={} sink={} mode={} clinical={} free_text={:?} dict_entries={}",
        gateway.local_addr(),
        args.upstream,
        args.sink,
        mode_label,
        args.clinical,
        ru_guard_cfg.free_text,
        ru_guard_cfg.dictionary_entities.len()
    ));
    if announced {
        thread::park();
    }
    gateway.shutdown();
    actor.shutdown();
    Ok(())
}

fn load_dictionary_tsv(path: &Path) -> Outcome<Vec<(RuEntityKind, String)>> {
    let raw = fs::read_to_string(path)?;
    let mut entries = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let Some((tag, value)) = line.split_once('\t') else {
            return Err(format!("invalid dict TSV line (expected `<kind>\\t<value>`): {line}").into());
        };
        let kind = match tag.trim() {
            "person" | "employee" => RuEntityKind::EmployeeName,
            "patient" => RuEntityKind::PatientName,
            "org" | "ooo" => RuEntityKind::OrgOoo,
            "ip" => RuEntityKind::OrgIp,
            other => return Err(format!("unknown dict entity kind `{other}`").into()),
        };
        entries.push((kind, value.trim().to_owned()));
    }
    Ok(entries)
}
