//! Dispatch parsed commands with process output owned by ShellIo.
use super::{efficiency::stage, io::Terminal};
use std::{io, path::PathBuf, process::ExitCode, thread, time::Duration};

use super::{
    endpoint::{Endpoint, socket_path},
    transactions,
};
use crate::domain::{
    efficiency::Stage,
    feedback::{Feature, ObserveStatus},
    impact::Impact,
    invocation::Invocation,
};
use broxy_ops::{AntiSpinConfig, read_bounded};
use broxy_proxy::{IpcRequest, IpcServer, ProxyConfig, ProxyServer, SessionDaemon};
use broxy_scanner::{RehydratePolicy, ScanPolicy, ScannerEngine};
use broxy_vault::{MonotonicClock, Vault, VaultConfig};

use crate::domain::{args::{Command, GRAMMAR}, config::Profile};
use crate::shell::bench;

mod ipc;
mod policy;
mod precision;
mod reconcile;
use ipc::{run_ipc, run_log_grep};
pub(super) use policy::{load_config, user_config_policy_path};
use precision::{run_diff, run_eq, run_project, run_validate, run_verify_file};

const MAX_TEXT_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Dispatches a parsed command and returns its independent business status.
pub fn execute(terminal: &mut dyn Terminal, cmd: Command) -> Result<ExitCode, String> {
    let feature = Feature::of(&cmd)
        .filter(|_| std::env::var_os("BROXY_FEEDBACK").as_deref() == Some("1".as_ref()));
    if matches!(feature, Some(Feature::Run | Feature::Scan | Feature::Log)) {
        terminal.measure();
    }
    let start = std::time::Instant::now();
    let result = dispatch(terminal, cmd);
    if let Some(feature) = feature {
        let impact = match (result.is_ok(), terminal.meter()) {
            (true, Some(meter)) => meter.sample(feature == Feature::Log),
            (false, _) | (true, None) => Impact::default(),
        };
        // A nonzero child status is a successful observation, never a Broxy defect.
        let status = match &result {
            Err(_) => ObserveStatus::Error,
            Ok(code) if feature == Feature::Check && *code != ExitCode::SUCCESS => {
                ObserveStatus::Blocked
            }
            Ok(_) => ObserveStatus::Ok,
        };
        let _recorded = super::feedback::observe(terminal, feature, start, status, impact);
    }
    result
}

fn dispatch(terminal: &mut dyn Terminal, cmd: Command) -> Result<ExitCode, String> {
    match cmd {
        Command::Feedback(action) => complete(super::feedback::run(terminal, action)),
        Command::Help(filter) => {
            print_help(terminal, filter.as_deref());
            Ok(ExitCode::SUCCESS)
        }
        Command::Version => {
            terminal.out_line(format_args!(
                "broxy {} (proto={PROTOCOL}, caps=mitm,tool_guard,sessions,cmd_ingest{})",
                env!("CARGO_PKG_VERSION"),
                compiled_features_label()
            ));
            Ok(ExitCode::SUCCESS)
        }
        Command::Session(path) => complete(super::session::Workspace::serve(path.as_deref())),
        Command::Proxy {
            config_path,
            listen,
            upstream,
            socket,
            profile,
        } => run_proxy(terminal, config_path, listen, upstream, socket, profile),
        Command::Contour(args) => complete(super::contour::run(terminal, args)),
        Command::Run {
            config_path,
            socket,
            snapshots,
            store,
            output,
            command,
        } => {
            super::guarded::run(terminal, config_path, socket, &snapshots, &store, output, command)
        }
        Command::AstCheck { command } => run_ast_check(terminal, &command),
        Command::Handoff => {
            let input = read_bounded(io::stdin(), 256 * 1024).map_err(|_| "handoff input unavailable or too large")?;
            super::efficiency::local_input(terminal, input.len());
            let output = crate::domain::handoff::project(&input)?;
            terminal.out_line(format_args!("{output}"));
            Ok(ExitCode::SUCCESS)
        }
        Command::Project { mode, compare } => run_project(terminal, mode, compare.as_deref()),
        Command::Scan { rehydrate, socket } => run_scan(terminal, rehydrate, socket),
        Command::Check(args) => super::check::run(terminal, args),
        Command::Ipc { socket, request } => run_ipc(terminal, socket, request),
        Command::LogGrep {
            socket,
            handle,
            pattern,
            max_matches,
            format,
        } => run_log_grep(terminal, socket, handle, pattern, max_matches, format),
        Command::Eq {
            left,
            right,
            socket,
        } => run_eq(terminal, &left, &right, socket),
        Command::VerifyFile {
            path,
            expected,
            socket,
        } => run_verify_file(terminal, &path, &expected, socket),
        Command::Diff {
            path_a,
            path_b,
            summary,
        } => run_diff(terminal, &path_a, &path_b, summary),
        Command::Reconcile { before, after, spec } => reconcile::run(terminal, &before, &after, &spec),
        Command::Validate { format, path } => run_validate(terminal, &format, path.as_deref()),
        Command::Snapshot { path, store } => {
            transactions::validate(std::slice::from_ref(&path))?;
            let loc = transactions::location(&store)?;
            let receipt = transactions::snapshot(&loc, &path)?;
            terminal.out_line(format_args!("{receipt}"));
            Ok(ExitCode::SUCCESS)
        }
        Command::Rollback { tx_id, store } => {
            let receipt = transactions::rollback(&store, tx_id.as_deref())?;
            terminal.out_line(format_args!("{receipt}"));
            Ok(ExitCode::SUCCESS)
        }
        Command::Ca { action, dir } => complete(super::ca::run(terminal, action, dir.as_deref())),
        Command::Install(spec) => complete(super::install::run(terminal, &spec)),
        Command::Doctor { config, socket } => {
            complete(super::doctor::run(terminal, config.as_deref(), socket))
        }
        Command::Demo => complete(super::demo::run(terminal)),
        Command::Bench => {
            bench::run_all_benchmarks(terminal)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_help(terminal: &mut dyn Terminal, filter: Option<&str>) {
    terminal.out_line(format_args!(
        "Broxy — guarded execution, proxy and precision tools\nUsage:"
    ));
    for syntax in GRAMMAR {
        if filter.is_none_or(|name| {
            syntax.name == name
                || syntax
                    .name
                    .split_once(' ')
                    .is_some_and(|(group, _)| group == name)
        }) {
            terminal.out_line(format_args!("  {syntax}"));
        }
    }
    if filter == Some("scan") {
        terminal.out_line(format_args!("--handoff reads a JSON object or array from stdin (256 KiB, 1024 rows). Emits batch-local aliases plus allowed diagnostic facts only. No daemon or rehydration."));
    }
    if filter == Some("reconcile") {
        terminal.out_line(format_args!("Compare JSON/JSONL IDs or flat records by --key. --amount compares signed integer minor units for unique pairs. Positions start at 1. Exit 0 equal, 1 different or ambiguous, 2 invalid."));
    }
    if filter == Some("validate") {
        terminal.out_line(format_args!("Checks syntax and structure for JSON, YAML 1.2 (including duplicate keys), TOML, and core SQLite/PostgreSQL statements without executing SQL or checking live database schemas or constraints."));
    }
    if filter == Some("feedback") {
        terminal.out_line(format_args!("BROXY_FEEDBACK=1 BROXY_EFFICIENCY=1 enables local efficiency1. Read with feedback efficiency. Submit feedback step --case first_pass|recovered|unresolved|abandoned|unknown once per step."));
        terminal.out_line(format_args!("Local codes only: vint-path-visible, prompt-visible, privacy-miss, false-block, lost-reference, missing-lines, excessive-log-output, wrong-result, slow-command, pipeline, usability."));
        terminal.out_line(format_args!("BROXY_FEEDBACK=1 counts usage locally. Report keys are UTC days since the Unix epoch, retained for 30 days on update. With BROXY_AGENT=1, report includes local byte counts and a rough 4-byte/token scenario, not billed usage."));
    }
    if filter == Some("session") {
        terminal.out_line(format_args!("Serve this Git worktree in the foreground over private local IPC. Run and scan start it automatically. BROXY_SESSION_MODE=manual disables automatic selection."));
    }
    if filter == Some("run") {
        terminal.out_line(format_args!("--raw streams redacted UTF-8 stdout and stderr separately. Add --stdin to pass input to the child. Default capture keeps bounded excerpts of long logs."));
    }
    if matches!(filter, Some("run" | "ast" | "ast check")) {
        terminal.out_line(format_args!("One operand selects a shell script. Use --exec for a lone executable or --shell for one explicit script."));
    }
}

fn complete(result: super::Outcome) -> Result<ExitCode, String> {
    result
        .map(|()| ExitCode::SUCCESS)
        .map_err(|e| e.to_string())
}

pub(super) const PROTOCOL: u32 = 2;

fn compiled_features_label() -> &'static str {
    if cfg!(any(feature = "exp-persona", feature = "exp-voice")) {
        ",experimental"
    } else {
        ""
    }
}

pub(super) fn session_daemon(cfg: &crate::domain::config::BroxyConfig) -> Result<SessionDaemon, String> {
    let vault_cfg = VaultConfig {
        ttl_ms: cfg.vault.ttl_seconds.saturating_mul(1000),
        max_entries: cfg.vault.max_entries,
        ..VaultConfig::default()
    };
    let scan_policy = cfg.modules.to_scan_policy();
    let spin_cfg = AntiSpinConfig {
        trip_threshold: cfg.anti_spin.trip_threshold,
    };
    SessionDaemon::spawn(vault_cfg, scan_policy, spin_cfg).map_err(|e| e.to_string())
}

fn run_proxy(
    terminal: &mut dyn Terminal,
    config_path: Option<PathBuf>,
    listen: Option<String>,
    upstream: Option<String>,
    socket: Option<PathBuf>,
    profile: Option<Profile>,
) -> Result<ExitCode, String> {
    let cfg = load_config(config_path.as_deref(), profile)?;
    let sock_path = socket_path(&cfg.proxy.ipc_socket, socket);
    let listen = listen.as_deref().unwrap_or(&cfg.proxy.listen);
    let upstream = upstream.as_deref().unwrap_or(&cfg.proxy.upstream);
    broxy_proxy::ParsedUpstream::parse(upstream).map_err(|e| e.to_string())?;
    std::net::ToSocketAddrs::to_socket_addrs(listen)
        .map_err(|e| format!("listen address: {e}"))?
        .next()
        .ok_or("listen address did not resolve")?;
    let scan_policy = cfg.modules.to_scan_policy();
    let (options, cert) = super::ca::options(&cfg).map_err(|e| e.to_string())?;
    let daemon = session_daemon(&cfg)?;
    let ipc = IpcServer::bind(sock_path, daemon.client()).map_err(|err| err.to_string())?;
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: listen.into(), upstream_url: upstream.into(),
            max_body_bytes: cfg.proxy.max_body_bytes,
            response_rehydrate: RehydratePolicy::CleanOnly, scan_policy,
        },
        options,
        daemon.client(),
    ).map_err(|err| err.to_string())?;
    let contour_key = proxy
        .contour_token()
        .map(|tok| broxy_proxy::write_contour_key_file(ipc.socket_path(), tok))
        .transpose()
        .map_err(|err| err.to_string())?;
    let announced = terminal.out_line(format_args!(
        "broxy proxy listening={} ipc={} ca={} mitm={} tool_guard={} profile={:?}",
        proxy.local_addr(), ipc.socket_path().display(), cert,
        cfg.modules.mitm_proxy.is_on(), cfg.modules.tool_guard.is_on(), cfg.profile
    ));
    if announced {
        while daemon.idle_ms().is_some() { thread::sleep(Duration::from_millis(250)); }
    }
    if let Some(key_path) = contour_key
        && let Err(err) = std::fs::remove_file(&key_path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        terminal.err_line(format_args!("broxy: failed to remove contour key file: {err}"));
    }
    proxy.shutdown();
    ipc.shutdown();
    daemon.shutdown();
    Ok(ExitCode::SUCCESS)
}

fn run_ast_check(terminal: &mut dyn Terminal, command: &Invocation) -> Result<ExitCode, String> {
    match super::guarded::Approval::check(command, Vec::new()) {
        Ok(_) => {
            terminal.out_line(format_args!("ALLOW"));
            Ok(ExitCode::SUCCESS)
        }
        Err(violations) => {
            for v in violations {
                if crate::shell::io::agent_mode() {
                    terminal.out_line(format_args!("BLOCK [{:?}]: {}", v.kind, v.reason));
                } else {
                    terminal.out_line(format_args!("BLOCK [{:?}]: {} | {}", v.kind, v.reason, v.snippet));
                }
            }
            Ok(ExitCode::from(2))
        }
    }
}

fn run_scan(
    terminal: &mut dyn Terminal,
    rehydrate: bool,
    socket: Option<PathBuf>,
) -> Result<ExitCode, String> {
    if rehydrate && crate::shell::io::agent_mode() {
        return Err("agent output cannot rehydrate local values".into());
    }
    let ep = Endpoint::scan(socket, rehydrate)?;
    let online = ep.online()?;
    if online && crate::shell::io::agent_mode() { ep.require_reports()?; }
    if rehydrate && !online {
        return Err("rehydrate requires a live session or a running `broxy proxy` daemon".into());
    }
    stage(terminal, Stage::Capture);
    let bytes =
        read_bounded(io::stdin(), MAX_TEXT_INPUT_BYTES).map_err(|e| format!("read stdin: {e}"))?;
    stage(terminal, Stage::InvalidUtf8);
    let input = String::from_utf8(bytes).map_err(|e| format!("stdin is not valid UTF-8: {e}"))?;
    if !rehydrate && let Ok(bytes) = u64::try_from(input.len()) {
        if let Some(call) = terminal.observation() { call.input.stdout = bytes; }
        if let Some(meter) = terminal.meter() { meter.input(bytes, Some(&input)); }
    }
    let agent = crate::shell::io::agent_mode();
    let input = if agent && input.contains('\x1b') { broxy_logzoom::strip_ansi(&input) } else { input };
    stage(terminal, if online { Stage::Ipc } else { Stage::Redaction });
    let out = if online {
        let req = if rehydrate {
            IpcRequest::RehydrateClean { text: input }
        } else {
            IpcRequest::Redact { text: input }
        };
        ep.text(&req)?
    } else {
        local_redact(&input, &ScanPolicy::default())?
    };
    let out = if agent { broxy_logzoom::fold_diagnostics(&out).unwrap_or(out) } else { out };
    terminal.out(format_args!("{out}"));
    Ok(ExitCode::SUCCESS)
}

pub(super) fn local_redact(input: &str, policy: &ScanPolicy) -> Result<String, String> {
    let clock = MonotonicClock::new();
    // Build the full DFA only when one local scan can repay the construction cost.
    let engine = if input.len() <= 512 * 1024 {
        ScannerEngine::for_short_input()
    } else {
        ScannerEngine::new()
    }.map_err(|e| e.to_string())?;
    let mut vault = Vault::new(VaultConfig::default()).map_err(|e| e.to_string())?;
    broxy_proxy::shell::redaction::Surface::Local
        .content(&engine, policy, &mut vault, input, clock.now_ms()).map_err(|e| e.to_string())
}
