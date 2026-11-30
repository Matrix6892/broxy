use crate::domain::{config::Profile, invocation::Invocation};
use broxy_proxy::IpcRequest;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Store {
    Default,
    Explicit(PathBuf),
    Legacy,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help(Option<String>),
    Version,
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
        command: Invocation,
    },
    AstCheck {
        command: Invocation,
    },
    Scan {
        rehydrate: bool,
        socket: Option<PathBuf>,
    },
    Ipc {
        socket: Option<PathBuf>,
        request: IpcRequest,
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
