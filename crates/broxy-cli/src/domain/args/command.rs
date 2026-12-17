use crate::domain::{config::Profile, invocation::Invocation};
use broxy_logzoom::SliceFormat;
use broxy_proxy::IpcRequest;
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
    Proxy {
        config_path: Option<PathBuf>,
        listen: Option<String>,
        upstream: Option<String>,
        socket: Option<PathBuf>,
        profile: Option<Profile>,
    },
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
