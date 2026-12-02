//! Prepare and recheck the command before snapshots or child creation.
use super::{
    capture,
    endpoint::Endpoint,
    io::Terminal,
    runner::{load_config, local_redact},
    transactions,
};
use crate::domain::{
    args::{OutputMode, Store},
    config::{BroxyConfig, Toggle},
    invocation::Invocation,
};
use broxy_ast::{ApprovedArgv, ApprovedScript, AstGuard};
use broxy_logzoom::{
    DigestConfig, Presentation, RedactedTranscript, TranscriptCapture, select_presentation,
    strip_ansi,
};
use broxy_proxy::{IpcRequest, IpcResponse, SessionScope, send_ipc_command_ingest};
use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
    process::{Command, ExitCode},
};

mod bindings;
use bindings::{Bindings, bind_clean_refs_as_env, resolve_arg};

enum Approval {
    Script(ApprovedScript),
    Argv(ApprovedArgv),
}

impl Approval {
    fn inspect(source: &Invocation, bindings: Bindings) -> Result<Self, String> {
        let guard = AstGuard::default();
        let result = match source {
            Invocation::Script(s) => guard
                .authorize_script_with_env(s, bindings)
                .map(Self::Script),
            Invocation::Argv { program, args } => {
                let utf8 = |s: &OsString| {
                    s.to_str()
                        .map(str::to_owned)
                        .ok_or("command operands must be UTF-8 for AST inspection")
                };
                let args = args.iter().map(utf8).collect::<Result<Vec<_>, _>>()?;
                guard.authorize_argv(&utf8(program)?, &args).map(Self::Argv)
            }
        };
        result.map_err(|violations| {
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

impl ExecutionPlan {
    fn run(self) -> Result<capture::Output, String> {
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
        for (name, _) in std::env::vars_os() {
            let key = name.as_encoded_bytes();
            if key.starts_with(b"BROXY_SESSION_")
                || key.starts_with(b"BROXY_REF_")
                || key.starts_with(b"BROXY_DEBUG")
                || key.ends_with(b"DEBUG_TOKEN")
            {
                proc.env_remove(name);
            }
        }
        proc.envs(bindings);
        capture::run(proc)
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
) -> Result<ExecutionPlan, String> {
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
    let plan = match prior {
        Some(_) if changed => ExecutionPlan::Approved(Approval::inspect(&source, env)?),
        Some(approval) => ExecutionPlan::Approved(approval),
        None => ExecutionPlan::PolicyOptOut(source, env),
    };
    Ok(plan)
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
    transactions::validate(paths)?;
    let cfg = load_config(config.as_deref(), None)?;
    let prior = match cfg.modules.ast_guard {
        Toggle::On => Some(Approval::inspect(&source, Vec::new())?),
        Toggle::Off => None,
    };
    if !paths.is_empty() && !cfg.modules.rollback.is_on() {
        return Err("snapshots disabled by owner policy".into());
    }
    let ep = Endpoint::open(&cfg.proxy.ipc_socket, socket)?;
    if cfg.modules.logzoom.is_on() {
        ep.require_command_ingest()?;
    }
    let key = match &source {
        Invocation::Script(s) => s.to_owned(),
        Invocation::Argv { program, args } => format!("{program:?} {args:?}"),
    };
    let plan = prepare(source, &ep, prior)?;
    if !paths.is_empty() {
        let loc = transactions::location(store)?;
        for path in paths {
            let receipt = transactions::snapshot(&loc, path)?;
            terminal.err_line(format_args!("broxy: {receipt}"));
        }
    }
    let output = plan.run()?;
    let code = output.code;
    let rendered = present(terminal, &cfg, &ep, key, output_mode, output)
        .map_err(|e| format!("child status {code}, output presentation: {e}"))?;
    terminal.out(format_args!("{rendered}"));
    Ok(ExitCode::from(code))
}

fn present(
    terminal: &mut dyn Terminal,
    cfg: &BroxyConfig,
    ep: &Endpoint,
    command: String,
    output_mode: OutputMode,
    output: capture::Output,
) -> Result<String, String> {
    let visible = strip_ansi(&output.text);
    let digest = cfg.modules.logzoom.is_on() && output_mode == OutputMode::Default;
    let mut handle = None;
    let mut truncated = output.truncated;
    let mut redacted = None;
    if ep.online()? {
        if cfg.modules.anti_spin.is_on() {
            let req = IpcRequest::SpinObserve {
                command,
                exit_code: i32::from(output.code),
                stderr_sample: visible.chars().take(512).collect(),
            };
            if let Ok(IpcResponse::SpinOutcome {
                action,
                count,
                signature,
                hint,
            }) = ep.request(&req)
                && action != "continue"
            {
                terminal.err_line(format_args!(
                    "broxy anti-spin [{action} x{count} sig={signature}]: {hint}"
                ));
            }
        }
        if digest {
            match send_ipc_command_ingest(
                &ep.socket,
                &ep.scope,
                visible.clone(),
                output.termination,
                truncated,
            ) {
                Ok(result) if result.should_use_digest && !result.truncated => {
                    return Ok(result.digest);
                }
                Ok(result) => {
                    handle = Some(result.handle);
                    truncated = result.truncated;
                }
                Err(e) if matches!(ep.scope, SessionScope::Scoped(_)) => return Err(e.to_string()),
                Err(_) => (),
            }
        }
        match ep.text(&IpcRequest::Redact {
            text: visible.clone(),
        }) {
            Ok(text) => redacted = Some(text),
            Err(e) if matches!(ep.scope, SessionScope::Scoped(_)) => return Err(e),
            Err(_) => handle = None,
        }
    }
    let text = match redacted {
        Some(text) => text,
        None => local_redact(&visible, &cfg.modules.to_scan_policy())?,
    };
    if output_mode == OutputMode::Raw {
        if truncated {
            terminal.err_line(format_args!("broxy: capture truncated"));
        }
        return Ok(text);
    }
    // With compression disabled only the status header is rendered by LogZoom.
    let (body, verbatim) = if digest {
        (text, String::new())
    } else {
        (String::new(), text)
    };
    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Combined(body),
        outcome: output.termination.into(),
        truncated,
    };
    let mut rendered =
        match select_presentation(&transcript, handle.as_deref(), &DigestConfig::default()) {
            Presentation::Plain(s) => s,
            Presentation::Digest(d) => d.digest,
        };
    rendered.push_str(&verbatim);
    Ok(rendered)
}
