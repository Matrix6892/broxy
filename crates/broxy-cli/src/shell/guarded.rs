//! Prepare and recheck the command before snapshots or child creation.
use super::{
    capture,
    endpoint::Endpoint,
    io::Terminal,
    runner::{load_config, local_redact},
    transactions,
};
use crate::domain::{
    args::Store,
    config::{BroxyConfig, Toggle},
    invocation::Invocation,
};
use broxy_ast::{ApprovedArgv, ApprovedScript, AstGuard, ShellSpanContext, classify_shell_spans};
use broxy_logzoom::{
    DigestConfig, Presentation, RedactedTranscript, TranscriptCapture, select_presentation,
    strip_ansi,
};
use broxy_proxy::{IpcRequest, IpcResponse, SessionScope, send_ipc_command_ingest};
use broxy_vault::extract_handles;
use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
    process::{Command, ExitCode},
};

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

fn resolve_arg(word: &mut OsString, ep: &Endpoint) -> Result<bool, String> {
    let raw = word
        .to_str()
        .ok_or("command operands must be UTF-8 for AST inspection")?;
    let spans = extract_handles(raw);
    if spans.is_empty() {
        return Ok(false);
    }
    let mut out = String::new();
    let mut cursor = 0;
    for span in spans {
        out.push_str(raw.get(cursor..span.start).ok_or("invalid handle span")?);
        let resolved = ep.resolve(&span.handle)?;
        if resolved.contains('\0') {
            return Err("resolved argument contains NUL".into());
        }
        out.push_str(&resolved);
        cursor = span.end;
    }
    out.push_str(raw.get(cursor..).ok_or("invalid handle end")?);
    *word = out.into();
    Ok(true)
}

type Bindings = Vec<(String, String)>;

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
    let rendered = present(terminal, &cfg, &ep, key, output)
        .map_err(|e| format!("child status {code}, output presentation: {e}"))?;
    terminal.out(format_args!("{rendered}"));
    Ok(ExitCode::from(code))
}

fn present(
    terminal: &mut dyn Terminal,
    cfg: &BroxyConfig,
    ep: &Endpoint,
    command: String,
    output: capture::Output,
) -> Result<String, String> {
    let visible = strip_ansi(&output.text);
    let digest = cfg.modules.logzoom.is_on();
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
/// Resolves clean precision handles (`sha`, `hash`, `uuid`, `env`) via IPC into child `envp`
/// variables (`BROXY_REF_0`, ...) and substitutes POSIX-safe quoted expansions determined via the
/// real `tree-sitter-bash` AST so resolved bytes ALWAYS arrive as literal data with exact argument
/// boundaries and NEVER become shell syntax (P0/P1 fix).
fn bind_clean_refs_as_env(command: &str, ep: &Endpoint) -> Result<(String, Bindings), String> {
    let spans = extract_handles(command);
    if spans.is_empty() {
        return Ok((command.to_string(), Vec::new()));
    }

    let raw_ranges: Vec<(usize, usize)> = spans.iter().map(|s| (s.start, s.end)).collect();
    let contexts = classify_shell_spans(command, &raw_ranges);

    let mut env_bindings: Vec<(String, String)> = Vec::new();
    let mut out = String::with_capacity(command.len());
    let mut cursor = 0usize;

    for (span, ctx) in spans.into_iter().zip(contexts) {
        if let Some(prefix) = command.get(cursor..span.start) {
            out.push_str(prefix);
        }
        match ctx {
            ShellSpanContext::Comment => {
                // Comment text is never executed by the shell; preserve verbatim without vault lookup.
                if let Some(raw) = command.get(span.start..span.end) {
                    out.push_str(raw);
                }
                cursor = span.end;
                continue;
            }
            ShellSpanContext::Unsupported => {
                return Err(format!(
                    "refusing to expand handle `{}` in unsupported or ambiguous shell syntax context",
                    span.handle.as_str()
                ));
            }
            ShellSpanContext::UnquotedWord
            | ShellSpanContext::DoubleQuoted
            | ShellSpanContext::SingleQuoted => {}
        }

        let resolved = ep.resolve(&span.handle)?;
        if resolved.bytes().any(|b| b == 0) {
            return Err(
                "resolved handle contains NUL byte incompatible with POSIX argv/env".to_string(),
            );
        }
        let var_name = format!("BROXY_REF_{}", env_bindings.len());
        env_bindings.push((var_name.clone(), resolved));

        match ctx {
            ShellSpanContext::UnquotedWord => out.push_str(&format!("\"${{{var_name}}}\"")),
            ShellSpanContext::DoubleQuoted => out.push_str(&format!("${{{var_name}}}")),
            ShellSpanContext::SingleQuoted => out.push_str(&format!("'\"${{{var_name}}}\"'")),
            ShellSpanContext::Comment | ShellSpanContext::Unsupported => {}
        }
        cursor = span.end;
    }
    if let Some(tail) = command.get(cursor..) {
        out.push_str(tail);
    }
    Ok((out, env_bindings))
}
