//! Each command owns its options. The same grammar supplies help and validates arity.
use super::{
    config::Profile,
    invocation::{Invocation, Mode},
};
use broxy_proxy::IpcRequest;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    path::PathBuf,
};

mod command;
pub use command::{CaAction, Command, Execution, InstallArgs, Level, Operation, Store};
mod syntax;
pub use syntax::GRAMMAR;
use syntax::Syntax;

const FORBIDDEN: &[&str] = &[
    "--no-mitm",
    "--no-tool-guard",
    "--no-ast",
    "--disable-ast",
    "--skip-ast",
    "--disable-guard",
    "--no-redact",
    "--disable-scanner",
    "--no-scanner",
    "--no-vault",
    "--disable-vault",
    "--no-fingerprint",
    "--disable-security",
    "--unsafe",
    "--bypass",
];

fn text(value: &OsStr) -> Result<String, String> {
    value
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| "expected UTF-8 text".into())
}

fn option_error(word: &OsStr) -> String {
    if word.to_str().is_some_and(|s| FORBIDDEN.contains(&s)) {
        format!("armored lock: forbidden option {word:?}")
    } else {
        format!("unknown option or command {word:?}; see broxy --help")
    }
}

fn help(word: &OsStr) -> bool {
    word == "--help" || word == "-h"
}

pub fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let Some(first) = args.next() else {
        return Ok(Command::Help(None));
    };
    let mut name = text(&first)?;
    match name.as_str() {
        "ast" | "log" | "ca" => {
            let action = args
                .next()
                .ok_or_else(|| format!("see broxy {name} --help"))?;
            if help(&action) {
                if args.next().is_some() {
                    return Err(format!("usage: broxy {name} --help"));
                }
                return Ok(Command::Help(Some(name)));
            }
            if action.as_encoded_bytes().starts_with(b"-") {
                return Err(option_error(&action));
            }
            name = format!("{name} {}", text(&action)?);
        }
        "version" | "-V" => name = "--version".into(),
        "help" | "-h" => name = "--help".into(),
        _ => (),
    }
    let spec = GRAMMAR
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| option_error(OsStr::new(&name)))?;
    let mut opts = Options::default();
    let mut operands = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--" {
            if matches!(spec.name, "--help" | "--version") {
                return Err(format!("usage: {spec}"));
            }
            operands.extend(args);
            break;
        }
        if help(&arg) {
            if matches!(spec.name, "--version" | "--help") || args.next().is_some() {
                return Err(format!("usage: {spec}"));
            }
            return Ok(Command::Help(Some(spec.name.to_owned())));
        }
        if arg.as_encoded_bytes().starts_with(b"-") && arg != "-" {
            opts.take_option(spec, &arg, &mut args)?;
        } else {
            operands.push(arg);
            if matches!(spec.name, "run" | "ast check") {
                operands.extend(args);
                break;
            }
        }
    }
    opts.finish(spec, operands)
}

#[derive(Default)]
struct Options(BTreeMap<&'static str, Vec<OsString>>);

impl Options {
    fn take_option(
        &mut self,
        spec: &Syntax,
        arg: &OsStr,
        args: &mut impl Iterator<Item = OsString>,
    ) -> Result<(), String> {
        let (key, value) = spec
            .options
            .iter()
            .map(|option| option.split_once(' ').unwrap_or((option, "")))
            .find(|(key, _)| arg == *key)
            .ok_or_else(|| option_error(arg))?;
        if self.0.contains_key(key) && key != "--snapshot" {
            return Err(format!("duplicate {key}"));
        }
        let values = self.0.entry(key).or_default();
        if !value.is_empty() {
            let next = args
                .next()
                .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"--"))
                .ok_or_else(|| format!("missing {value} after {key}"))?;
            values.push(next);
        }
        Ok(())
    }

    fn path(&mut self, key: &str) -> Option<PathBuf> {
        self.0.remove(key)?.pop().map(PathBuf::from)
    }

    fn string(&mut self, key: &str) -> Result<Option<String>, String> {
        self.0
            .remove(key)
            .and_then(|mut v| v.pop())
            .map(|v| text(&v))
            .transpose()
    }

    fn store(&mut self) -> Result<Store, String> {
        match (self.path("--tx-dir"), self.0.contains_key("--legacy")) {
            (None, false) => Ok(Store::Default),
            (None, true) => Ok(Store::Legacy),
            (Some(dir), false) => Ok(Store::Explicit(dir)),
            (Some(_), true) => Err("choose --tx-dir or --legacy".into()),
        }
    }

    fn invocation(&self, words: Vec<OsString>) -> Result<Invocation, String> {
        let mode = match (
            self.0.contains_key("--exec"),
            self.0.contains_key("--shell"),
        ) {
            (false, false) => Mode::Auto,
            (true, false) => Mode::Exec,
            (false, true) => Mode::Shell,
            (true, true) => return Err("choose --exec or --shell".into()),
        };
        Invocation::parse(mode, words).map_err(|err| err.to_string())
    }

    fn run(
        mut self,
        config_path: Option<PathBuf>,
        socket: Option<PathBuf>,
        store: Store,
        words: Vec<OsString>,
    ) -> Result<Command, String> {
        let paths = self.0.remove("--snapshot").unwrap_or_default();
        if paths.is_empty() && store != Store::Default {
            return Err("--tx-dir and --legacy require --snapshot on run".into());
        }
        Ok(Command::Run {
            config_path,
            socket,
            store,
            snapshots: paths.into_iter().map(PathBuf::from).collect(),
            command: self.invocation(words)?,
        })
    }

    fn install(&mut self, operation: Operation) -> Command {
        let level = if self.0.contains_key("--hardened") {
            Level::Hardened
        } else {
            Level::User
        };
        let execution = if self.0.contains_key("--dry-run") {
            Execution::Preview
        } else {
            Execution::Apply
        };
        Command::Install(InstallArgs {
            operation,
            level,
            execution,
            root: self.path("--root"),
            ca_dir: self.path("--ca-dir"),
        })
    }

    fn finish(mut self, spec: &Syntax, words: Vec<OsString>) -> Result<Command, String> {
        let socket = self.path("--socket");
        let config_path = self.path("--config");
        let store = self.store()?;
        let cmd = match (spec.name, words.as_slice()) {
            ("--version", []) => Command::Version,
            ("--help", []) => Command::Help(None),
            ("proxy", []) => Command::Proxy {
                config_path,
                socket,
                listen: self.string("--listen")?,
                upstream: self.string("--upstream")?,
                profile: self.string("--profile")?.map(parse_profile).transpose()?,
            },
            ("run", _) => return self.run(config_path, socket, store, words),
            ("ast check", _) => Command::AstCheck {
                command: self.invocation(words)?,
            },
            ("scan", []) => Command::Scan {
                rehydrate: self.0.contains_key("--rehydrate"),
                socket,
            },
            ("burn", []) => Command::Ipc {
                socket,
                request: IpcRequest::Burn,
            },
            ("stats", []) => Command::Ipc {
                socket,
                request: IpcRequest::Stats,
            },
            ("log slice", [handle, range]) => {
                let (start, end) = parse_range(&text(range)?)?;
                let request = IpcRequest::LogSlice {
                    handle: text(handle)?,
                    start,
                    end,
                };
                Command::Ipc { socket, request }
            }
            ("log grep", [handle, pattern]) => {
                let limit = self
                    .string("--limit")?
                    .map(|s| s.parse())
                    .transpose()
                    .map_err(|_| "invalid --limit")?
                    .unwrap_or(50);
                let request = IpcRequest::LogGrep {
                    handle: text(handle)?,
                    pattern: text(pattern)?,
                    max_matches: limit,
                };
                Command::Ipc { socket, request }
            }
            ("eq", [a, b]) => Command::Eq {
                left: text(a)?,
                right: text(b)?,
                socket,
            },
            ("verify-file", [p, e]) => Command::VerifyFile {
                path: p.into(),
                expected: text(e)?,
                socket,
            },
            ("diff", [a, b]) => Command::Diff {
                path_a: a.into(),
                path_b: b.into(),
            },
            ("validate", [f, rest @ ..]) if rest.len() <= 1 => Command::Validate {
                format: text(f)?,
                path: rest.first().map(PathBuf::from),
            },
            ("snapshot", [p]) => Command::Snapshot {
                path: p.into(),
                store,
            },
            ("rollback", rest) if rest.len() <= 1 => Command::Rollback {
                tx_id: rest.first().map(|w| text(w)).transpose()?,
                store,
            },
            ("ca init" | "ca info" | "ca path", []) => {
                let action = match spec.name {
                    "ca init" => CaAction::Init,
                    "ca info" => CaAction::Info,
                    _ => CaAction::Path,
                };
                Command::Ca {
                    action,
                    dir: self.path("--dir"),
                }
            }
            ("install", []) => self.install(Operation::Install),
            ("uninstall", []) => self.install(Operation::Uninstall),
            ("doctor", []) => Command::Doctor {
                config: config_path,
                socket,
            },
            ("demo", []) => Command::Demo,
            ("bench", []) => Command::Bench,
            _ => return Err(format!("usage: {spec}")),
        };
        Ok(cmd)
    }
}

fn parse_profile(raw: String) -> Result<Profile, String> {
    match raw.to_ascii_lowercase().as_str() {
        "strict" => Ok(Profile::Strict),
        "dev" => Ok(Profile::Dev),
        "minimal" => Ok(Profile::Minimal),
        _ => Err(format!(
            "unknown profile {raw} (expected strict|dev|minimal)"
        )),
    }
}

fn parse_range(raw: &str) -> Result<(usize, usize), String> {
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
