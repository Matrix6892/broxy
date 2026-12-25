//! Each command owns its options. The same grammar supplies help and validates arity.
use super::invocation::{Invocation, Mode};
use broxy_logzoom::SliceFormat;
use broxy_proxy::IpcRequest;
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    path::PathBuf,
};

mod command;
pub use command::{
    CaAction, CheckArgs, CheckFormat, CheckSource, Command, ContourArgs, Execution, InstallArgs,
    Level, Operation, OutputMode, ProxyArgs, Store,
};
use command::{
    RawContourOpts, RawProxyOpts, parse_check, parse_contour, parse_proxy, parse_range, parse_scan,
};
mod syntax;
pub use syntax::GRAMMAR;
use syntax::{Syntax, option_error};

fn text(value: &OsStr) -> Result<String, String> {
    value
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| "expected UTF-8 text".into())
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
        "ast" | "log" | "ca" | "contour" => {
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

    fn slice_format(&self) -> SliceFormat {
        if self.0.contains_key("--raw") {
            SliceFormat::Raw
        } else {
            SliceFormat::Numbered
        }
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
            output: match (
                self.0.contains_key("--raw"),
                self.0.contains_key("--stdin"),
                self.0.contains_key("--triage"),
            ) {
                (false, false, false) => OutputMode::Default,
                (false, false, true) => OutputMode::Triage,
                (true, false, false) => OutputMode::Raw,
                (true, true, false) => OutputMode::RawWithStdin,
                (false, true, _) => return Err("--stdin requires --raw".into()),
                (true, _, true) => return Err("choose --raw or --triage".into()),
            },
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

    fn log_command(
        mut self,
        name: &str,
        socket: Option<PathBuf>,
        words: &[OsString],
    ) -> Result<Option<Command>, String> {
        let cmd = match (name, words) {
            ("log slice", [handle, range]) => {
                let (start, end) = parse_range(&text(range)?)?;
                let handle = text(handle)?;
                let request = match self.slice_format() {
                    SliceFormat::Raw => IpcRequest::LogSliceRaw { handle, start, end },
                    SliceFormat::Numbered => IpcRequest::LogSlice { handle, start, end },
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
                Command::LogGrep {
                    socket,
                    handle: text(handle)?,
                    pattern: text(pattern)?,
                    max_matches: limit,
                    format: self.slice_format(),
                }
            }
            ("log triage", [handle]) => Command::Ipc {
                socket, request: IpcRequest::LogTriage { handle: text(handle)? },
            },
            _ => return Ok(None),
        };
        Ok(Some(cmd))
    }

    fn finish(mut self, spec: &Syntax, words: Vec<OsString>) -> Result<Command, String> {
        let socket = self.path("--socket");
        let config_path = self.path("--config");
        let store = self.store()?;
        if matches!(spec.name, "log slice" | "log grep" | "log triage") {
            return self
                .log_command(spec.name, socket, &words)?
                .ok_or_else(|| format!("usage: {spec}"));
        }
        let cmd = match (spec.name, words.as_slice()) {
            ("feedback", [action]) => Command::Feedback(super::feedback::Feedback::parse(
                &text(action)?, self.string("--case")?,
            )?),
            ("--version", []) => Command::Version,
            ("--help", []) => Command::Help(None),
            ("session", []) => Command::Session(config_path),
            ("proxy", []) => parse_proxy(RawProxyOpts {
                config_path, socket, listen: self.string("--listen")?,
                upstream: self.string("--upstream")?, profile: self.string("--profile")?,
                session_scope: self.string("--session-scope")?.map(broxy_vault::Zeroizing::new),
            })?,
            ("contour serve", []) => parse_contour(RawContourOpts { config_path, socket, listen: self.string("--listen")?, upstream: self.string("--upstream")?, sink: self.string("--sink")?, mode: self.string("--mode")?, max_rows: self.string("--max-rows")?, dict_path: self.path("--dict"), clinical: self.0.contains_key("--clinical") })?,
            ("run", _) => return self.run(config_path, socket, store, words),
            ("ast check", _) => Command::AstCheck {
                command: self.invocation(words)?,
            },
            ("scan", []) => {
                let flags: Vec<&str> = self.0.keys().copied().collect();
                parse_scan(&flags, self.path("--compare"), socket)?
            }
            ("check", _) => {
                let commit_msg = self.path("--commit-msg");
                let flags: Vec<&str> = self.0.keys().copied().collect();
                let files = words.into_iter().map(PathBuf::from).collect();
                parse_check(&flags, commit_msg, socket, files)?
            }
            ("burn", []) => Command::Ipc {
                socket,
                request: IpcRequest::Burn,
            },
            ("stats", []) => Command::Ipc {
                socket,
                request: IpcRequest::Stats,
            },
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
                summary: self.0.contains_key("--summary"),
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
