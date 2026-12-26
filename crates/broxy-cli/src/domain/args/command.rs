use crate::domain::{config::Profile, invocation::Invocation};
use broxy_logzoom::SliceFormat;
use broxy_proxy::{IpcRequest, SessionId};
use broxy_scanner::PrivacyMode;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Store {
    Default,
    Explicit(PathBuf),
    Legacy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputMode {
    Default,
    Raw,
    RawWithStdin,
    Triage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help(Option<String>),
    Version,
    Feedback(crate::domain::feedback::Feedback),
    Session(Option<PathBuf>),
    Proxy(ProxyArgs),
    Contour(ContourArgs),
    Run {
        config_path: Option<PathBuf>,
        socket: Option<PathBuf>,
        snapshots: Vec<PathBuf>,
        store: Store,
        output: OutputMode,
        command: Invocation,
    },
    AstCheck {
        command: Invocation,
    },
    Handoff,
    Project {
        mode: crate::domain::project::ProjectMode,
        compare: Option<PathBuf>,
    },
    Scan {
        rehydrate: bool,
        socket: Option<PathBuf>,
    },
    Check(CheckArgs),
    Ipc {
        socket: Option<PathBuf>,
        request: IpcRequest,
    },
    LogGrep {
        socket: Option<PathBuf>,
        handle: String,
        pattern: String,
        max_matches: usize,
        format: SliceFormat,
    },
    LogFacts(super::log::LogFactsArgs),
    Eq {
        left: String,
        right: String,
        socket: Option<PathBuf>,
    },
    VerifyFile {
        path: PathBuf,
        expected: String,
        socket: Option<PathBuf>,
    },
    Diff {
        path_a: PathBuf,
        path_b: PathBuf,
        summary: bool,
    },
    Reconcile {
        before: PathBuf,
        after: PathBuf,
        spec: crate::domain::reconcile::Spec,
    },
    Validate {
        format: String,
        path: Option<PathBuf>,
    },
    Snapshot {
        path: PathBuf,
        store: Store,
    },
    Rollback {
        tx_id: Option<String>,
        store: Store,
    },
    Ca {
        action: CaAction,
        dir: Option<PathBuf>,
    },
    Install(InstallArgs),
    Doctor {
        config: Option<PathBuf>,
        socket: Option<PathBuf>,
    },
    Demo,
    Bench,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaAction {
    Init,
    Info,
    Path,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Install,
    Uninstall,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    User,
    Hardened,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Execution {
    Apply,
    Preview,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallArgs {
    pub operation: Operation,
    pub level: Level,
    pub execution: Execution,
    pub root: Option<PathBuf>,
    pub ca_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckSource {
    StdinOrFiles(Vec<PathBuf>),
    UnifiedDiff(Option<PathBuf>),
    StagedGit,
    CommitMsg(PathBuf),
    HookSnippet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyArgs {
    pub config_path: Option<PathBuf>,
    pub listen: Option<String>,
    pub upstream: Option<String>,
    pub socket: Option<PathBuf>,
    pub profile: Option<Profile>,
    pub session_scope: Option<SessionId>,
}

pub(super) struct RawProxyOpts {
    pub config_path: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub listen: Option<String>,
    pub upstream: Option<String>,
    pub profile: Option<String>,
    pub session_scope: Option<broxy_vault::Zeroizing<String>>,
}

pub(super) fn parse_proxy(raw: RawProxyOpts) -> Result<Command, String> {
    Ok(Command::Proxy(ProxyArgs {
        config_path: raw.config_path,
        socket: raw.socket,
        listen: raw.listen,
        upstream: raw.upstream,
        profile: raw.profile.map(parse_profile).transpose()?,
        session_scope: raw.session_scope.map(parse_session_scope).transpose()?,
    }))
}

fn parse_session_scope(raw: broxy_vault::Zeroizing<String>) -> Result<SessionId, String> {
    SessionId::parse(&raw).map_err(|err| format!("invalid --session-scope: {err}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContourArgs {
    pub config_path: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub listen: String,
    pub upstream: String,
    pub sink: String,
    pub profile: broxy_contour::GuardProfile,
    pub max_rows: u32,
    pub dict_path: Option<PathBuf>,
    pub clinical: bool,
}

pub(super) struct RawContourOpts {
    pub config_path: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub listen: Option<String>,
    pub upstream: Option<String>,
    pub sink: Option<String>,
    pub mode: Option<String>,
    pub max_rows: Option<String>,
    pub dict_path: Option<PathBuf>,
    pub clinical: bool,
}

pub(super) fn parse_contour(raw: RawContourOpts) -> Result<Command, String> {
    let upstream = raw.upstream.ok_or("broxy contour serve requires --upstream URL")?;
    let profile = match raw.mode.as_deref().unwrap_or("draft-only") {
        "draft-only" => broxy_contour::GuardProfile::DraftOnly,
        "read-only" => broxy_contour::GuardProfile::ReadOnly,
        other => return Err(format!("unknown --mode `{other}` (expected draft-only|read-only)")),
    };
    let max_rows = match raw.max_rows {
        Some(v) => v.parse::<u32>().map_err(|_| "invalid --max-rows integer")?,
        None => 500,
    };
    Ok(Command::Contour(ContourArgs {
        config_path: raw.config_path,
        socket: raw.socket,
        listen: raw.listen.unwrap_or_else(|| "127.0.0.1:8788".into()),
        upstream,
        sink: raw.sink.unwrap_or_else(|| "1c-odata-local".into()),
        profile,
        max_rows,
        dict_path: raw.dict_path,
        clinical: raw.clinical,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckArgs {
    pub source: CheckSource,
    pub privacy: PrivacyMode,
    pub format: CheckFormat,
    pub socket: Option<PathBuf>,
}

pub(super) fn parse_check(
    flags: &[&str],
    commit_msg: Option<PathBuf>,
    socket: Option<PathBuf>,
    files: Vec<PathBuf>,
) -> Result<Command, String> {
    let has = |f: &str| flags.contains(&f);
    let source = match (
        has("--staged"),
        has("--diff"),
        commit_msg,
        has("--hook-snippet"),
    ) {
        (false, false, None, true) => {
            if !files.is_empty() || socket.is_some() || has("--privacy") || has("--json") {
                return Err("--hook-snippet cannot combine with other options or files".into());
            }
            CheckSource::HookSnippet
        }
        (true, false, None, false) => {
            if !files.is_empty() {
                return Err("--staged reads git index and does not accept file operands".into());
            }
            CheckSource::StagedGit
        }
        (false, true, None, false) => {
            if files.len() > 1 {
                return Err("--diff accepts at most one diff file".into());
            }
            CheckSource::UnifiedDiff(files.into_iter().next())
        }
        (false, false, Some(path), false) => {
            if !files.is_empty() {
                return Err("--commit-msg does not accept extra file operands".into());
            }
            CheckSource::CommitMsg(path)
        }
        (false, false, None, false) => CheckSource::StdinOrFiles(files),
        _ => {
            return Err(
                "choose at most one of --staged, --diff, --commit-msg, or --hook-snippet".into(),
            );
        }
    };
    Ok(Command::Check(CheckArgs {
        source,
        privacy: if has("--privacy") {
            PrivacyMode::PublicRepo
        } else {
            PrivacyMode::Off
        },
        format: if has("--json") {
            CheckFormat::Json
        } else {
            CheckFormat::Text
        },
        socket,
    }))
}

pub(super) fn parse_scan(flags: &[&str], compare: Option<PathBuf>, socket: Option<PathBuf>) -> Result<Command, String> {
    let has = |f: &str| flags.contains(&f);
    match (has("--project"), has("--handoff")) {
        (true, true) => Err("project is local and cannot combine with --handoff, --rehydrate, or --socket".into()),
        (true, false) if socket.is_some() || has("--rehydrate") => {
            Err("project is local and cannot combine with --handoff, --rehydrate, or --socket".into())
        }
        (true, false) if compare.is_some() && has("--records") => Err("choose --records or --compare".into()),
        (true, false) => Ok(Command::Project {
            mode: if has("--records") { crate::domain::project::ProjectMode::Records }
                  else { crate::domain::project::ProjectMode::Summary },
            compare,
        }),
        (false, true) if socket.is_some() || has("--rehydrate") || has("--records") || compare.is_some() => {
            Err("handoff is local and cannot use a socket or rehydrate".into())
        }
        (false, true) => Ok(Command::Handoff),
        (false, false) if has("--records") || compare.is_some() => Err("--records and --compare require --project".into()),
        (false, false) => Ok(Command::Scan { rehydrate: has("--rehydrate"), socket }),
    }
}

pub(super) fn parse_profile(raw: String) -> Result<Profile, String> {
    match raw.to_ascii_lowercase().as_str() {
        "strict" => Ok(Profile::Strict),
        "dev" => Ok(Profile::Dev),
        "minimal" => Ok(Profile::Minimal),
        _ => Err(format!(
            "unknown profile {raw} (expected strict|dev|minimal)"
        )),
    }
}

pub(super) fn parse_range(raw: &str) -> Result<(usize, usize), String> {
    let (a, b) = raw.split_once("..").ok_or("expected <start>..<end>")?;
    let start = a.parse().map_err(|_| "invalid start line")?;
    let end = b
        .strip_prefix('=')
        .unwrap_or(b)
        .parse()
        .map_err(|_| "invalid end line")?;
    if start == 0 || end < start {
        return Err("expected 1 <= start <= end".into());
    }
    Ok((start, end))
}
