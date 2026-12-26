//! Prepare and recheck the command before snapshots or child creation.
use super::{
    capture,
    efficiency::{fail, stage},
    endpoint::Endpoint,
    io::Terminal,
    runner::load_config,
    transactions,
};
use crate::domain::{
    args::{OutputMode, Store},
    config::Toggle,
    efficiency::{FailureReason, Stage},
    invocation::Invocation,
};
use broxy_ast::{
    ApprovedArgv, ApprovedScript, AstGuard, GitCommitIntent, inspect_git_argv,
    inspect_git_script_with_env,
};
use broxy_proxy::{IpcRequest, IpcResponse};
use std::{
    ffi::OsStr,
    path::PathBuf,
    process::{Command, ExitCode},
};

mod bindings;
mod present;
mod salvage;
use bindings::{Bindings, bind_clean_refs_as_env, resolve_arg};
use present::present;

pub(super) enum Approval {
    Script(ApprovedScript),
    Argv(ApprovedArgv),
}

impl Approval {
    pub(super) fn check(source: &Invocation, bindings: Bindings) -> Result<Self, Vec<broxy_ast::Violation>> {
        let guard = AstGuard::default();
        match source {
            Invocation::Script(s) => guard.authorize_script_with_env(s, bindings).map(Self::Script),
            Invocation::Argv { program, args } => guard.authorize_argv(program, args).map(Self::Argv),
        }
    }

    fn inspect(source: &Invocation, bindings: Bindings) -> Result<Self, String> {
        Self::check(source, bindings).map_err(|violations| {
            violations
                .iter()
                .map(|v| format!("BLOCKED [{:?}]: {}", v.kind, v.reason))
                .collect::<Vec<_>>()
                .join("\n")
        })
    }
}

enum ExecutionPlan {
    Approved(Approval),
    PolicyOptOut(Invocation, Bindings),
}

pub(super) fn sanitize_child_env(proc: &mut Command) {
    for (name, _) in std::env::vars_os() {
        let key = name.as_encoded_bytes();
        if key.starts_with(b"BROXY_SESSION_")
            || key == b"BROXY_EFFICIENCY"
            || key.starts_with(b"BROXY_EFFICIENCY_")
            || key.starts_with(b"BROXY_CHECK_")
            || matches!(
                key,
                b"BROXY_FEEDBACK" | b"BROXY_AGENT" | b"BROXY_CHAT_ID" | b"CODEX_THREAD_ID"
            )
            || key.starts_with(b"BROXY_REF_")
            || key.starts_with(b"BROXY_DEBUG")
            || key.ends_with(b"DEBUG_TOKEN")
        {
            proc.env_remove(name);
        }
    }
}

impl ExecutionPlan {
    fn command(self) -> Command {
        let (mut proc, bindings) = match self {
            Self::Approved(Approval::Script(script)) => {
                let (source, bindings) = script.into_parts();
                (command("sh", ["-c", &source]), bindings)
            }
            Self::Approved(Approval::Argv(argv)) => {
                let (program, args) = argv.into_parts();
                (command(program, args), Vec::new())
            }
            Self::PolicyOptOut(Invocation::Script(script), bindings) => {
                (command("sh", ["-c", &script]), bindings)
            }
            Self::PolicyOptOut(Invocation::Argv { program, args }, bindings) => {
                (command(program, args), bindings)
            }
        };
        sanitize_child_env(&mut proc);
        proc.envs(bindings);
        proc
    }
}

fn command(
    program: impl AsRef<OsStr>,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
) -> Command {
    let mut child = Command::new(program);
    child.args(args);
    child
}

fn prepare(
    mut source: Invocation,
    ep: &Endpoint,
    prior: Option<Approval>,
) -> Result<(ExecutionPlan, GitCommitIntent), String> {
    let mut env = Vec::new();
    let changed = match &mut source {
        Invocation::Script(script) if script.contains("{{ref:") => {
            let (bound, bindings) = bind_clean_refs_as_env(script, ep)?;
            *script = bound;
            env = bindings;
            !env.is_empty()
        }
        Invocation::Script(_) => false,
        Invocation::Argv { program, args } => {
            let mut changed = resolve_arg(program, ep)?;
            for word in args {
                changed |= resolve_arg(word, ep)?;
            }
            if program.is_empty() {
                return Err("resolved program name is empty".into());
            }
            changed
        }
    };
    let intent = inspect_git_invocation(&source, &env);
    let plan = match prior {
        Some(_) if changed => ExecutionPlan::Approved(Approval::inspect(&source, env)?),
        Some(approval) => ExecutionPlan::Approved(approval),
        None => ExecutionPlan::PolicyOptOut(source, env),
    };
    Ok((plan, intent))
}

pub fn run(
    terminal: &mut dyn Terminal,
    config: Option<PathBuf>,
    socket: Option<PathBuf>,
    paths: &[PathBuf],
    store: &Store,
    output_mode: OutputMode,
    source: Invocation,
) -> Result<ExitCode, String> {
    transactions::validate(paths).inspect_err(|_| {
        fail(terminal, Stage::Policy, FailureReason::PolicyBlocked);
    })?;
    fail(terminal, Stage::Configuration, FailureReason::PolicyBlocked);
    let cfg = load_config(config.as_deref(), None)?;
    fail(terminal, Stage::Policy, FailureReason::PolicyBlocked);
    let prior = match cfg.modules.ast_guard {
        Toggle::On => Some(Approval::inspect(&source, Vec::new())?),
        Toggle::Off => None,
    };
    if !paths.is_empty() && !cfg.modules.rollback.is_on() {
        return Err("snapshots disabled by owner policy".into());
    }
    stage(terminal, Stage::Ipc);
    let ep = Endpoint::for_run(&cfg.proxy.ipc_socket, socket, config).map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    let live = ep
        .online()
        .map_err(|err| {
            fail(terminal, Stage::Ipc, err.reason);
            err.message
        })?
        .then_some(&ep);
    // With log storage off, only a daemon supporting capture windows can
    // apply the active session's policy to triage and its recovery copy.
    if live.is_some()
        && output_mode == OutputMode::Triage
        && !cfg.modules.logzoom.is_on()
        && !ep.supports_capture_window()
    {
        fail(terminal, Stage::Ipc, FailureReason::UnsupportedDaemon);
        return Err("active daemon cannot present unstored triage safely".into());
    }
    if live.is_some()
        && (super::io::agent_mode()
            || (cfg.modules.logzoom.is_on() && output_mode == OutputMode::Triage))
    {
        ep.require_reports().map_err(|err| {
            fail(terminal, Stage::Ipc, err.reason);
            err.message
        })?;
    }
    let key = match &source {
        Invocation::Script(s) => s.to_owned(),
        Invocation::Argv { program, args } => format!("{program:?} {args:?}"),
    };
    let key = broxy_ops::domain::compare::sha256_hex(key.as_bytes());
    fail(terminal, Stage::Reference, FailureReason::PolicyBlocked);
    let (plan, git_intent) = prepare(source, &ep, prior)?;
    fail(terminal, Stage::Policy, FailureReason::PolicyBlocked);
    if cfg.modules.ast_guard.is_on() && !git_intent.commits.is_empty() {
        super::check::pre_exec_git_commit_check(&git_intent, live)?;
    }
    if !paths.is_empty() {
        fail(terminal, Stage::Unknown, FailureReason::Unknown);
        let loc = transactions::location(store)?;
        for path in paths {
            let receipt = transactions::snapshot(&loc, path)?;
            terminal.err_line(format_args!("broxy: {receipt}"));
        }
    }
    let mut child = plan.command();
    stage(terminal, Stage::Ipc);
    if git_intent.only_git
        && let Some(active) = live
        && let Some(sock) = active.socket_path()
    {
        match active.request(&IpcRequest::MintCheckToken) {
            Ok(IpcResponse::CheckToken { token }) => {
                child.env("BROXY_CHECK_TOKEN", token.as_str());
                child.env("BROXY_CHECK_SOCKET", sock);
            }
            Ok(_) => {
                fail(terminal, Stage::Ipc, FailureReason::IpcError);
                return Err("unexpected daemon response while minting git check token".into());
            }
            Err(err) => {
                if !git_intent.commits.is_empty() {
                    fail(terminal, Stage::Ipc, err.reason);
                    return Err(format!("failed to mint git check token: {err}"));
                }
            }
        }
    }
    stage(terminal, Stage::Capture);
    let output = capture::run(child, live, terminal, output_mode)?;
    let code = output.code;
    stage(terminal, Stage::Presentation);
    let spin = cfg.modules.anti_spin.is_on().then_some((key, i32::from(code)));
    present(terminal, &cfg, live, spin, output_mode, output).map_err(|(err_stage, reason)| {
        fail(terminal, err_stage, reason);
        format!(
            "child status {code}, output presentation refused (stage={}, reason={}, safe_summary=none): {}",
            err_stage.as_str(),
            reason.as_str(),
            reason.safe_description()
        )
    })?;
    Ok(ExitCode::from(code))
}

fn inspect_git_invocation(
    source: &Invocation,
    bindings: &[(String, String)],
) -> GitCommitIntent {
    match source {
        Invocation::Script(script) => inspect_git_script_with_env(script, bindings),
        Invocation::Argv { program, args } => {
            let mut argv = Vec::with_capacity(args.len() + 1);
            argv.push(program.clone());
            argv.extend(args.iter().cloned());
            inspect_git_argv(&argv)
        }
    }
}
