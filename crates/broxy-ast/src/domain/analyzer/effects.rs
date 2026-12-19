//! Lower an evaluated invocation to effects, independently of the configured protected paths.

use super::options::Options;
use super::{
    ALWAYS_DESTRUCTIVE, EXFIL_SINKS, Word, WordKind, command_basename, is_shell_interpreter,
};
use super::{destructive, git_policy, sed};

pub(super) enum Effect {
    Read(WordKind),
    /// Alternative destinations of one write (cp may copy *into* an existing directory).
    Write(Vec<WordKind>),
    DeleteTree(Vec<WordKind>),
    RewriteRef,
    Destructive(&'static str),
    Dynamic(&'static str),
    UnverifiedWrite(&'static str),
    Unset(String),
    InvokeInterpreter(usize),
    ExfiltrateSink,
    NetworkOpen,
}

impl Effect {
    pub fn write(target: WordKind) -> Self {
        Self::Write(vec![target])
    }
}

pub(super) fn lower(command: &str, args: &[Word]) -> Vec<Effect> {
    let opts = Options::parse(command, args);
    let operands: Vec<_> = opts.operands.iter().filter_map(|&i| args.get(i)).collect();
    let mut effects = match command {
        "cp" | "ln" | "install" => copy(&opts, args, &operands),
        "sed" => sed::effects(&opts, args, &operands),
        "git" => {
            let mut out: Vec<Effect> = destructive::git(&opts, args).into_iter().collect();
            out.extend(git_policy::effects(&opts, args));
            out
        }
        "rsync" => destructive::rsync(&opts, args).into_iter().collect(),
        "find" => destructive::find(&opts, args).into_iter().collect(),
        "dd" => args.iter().flat_map(destructive::dd).collect(),
        "rm" | "chmod" | "chown" => destructive::recursive(command, &opts, &operands),
        "tee" | "truncate" | "mv" => {
            let mut writes: Vec<_> = operands
                .iter()
                .map(|w| Effect::write(w.value.kind.clone()))
                .collect();
            for target in opts
                .flags
                .iter()
                .filter(|f| matches!(f.name.as_str(), "-t" | "--target-directory"))
            {
                writes.push(Effect::write(target.target(args)));
            }
            writes
        }
        "ed" | "ex" | "perl" | "python" | "python3" | "ruby" | "node" => {
            // These languages have no statically known write position. Preserve the
            // guard on explicitly named policy files without treating all data as paths.
            args.iter()
                .map(|w| Effect::write(WordKind::Literal(w.spelling().to_owned())))
                .collect()
        }
        "cat" => operands
            .iter()
            .map(|w| Effect::Read(w.value.kind.clone()))
            .collect(),
        "unset" => operands
            .iter()
            .map(|w| Effect::Unset(w.spelling().to_owned()))
            .collect(),
        "eval" => vec![Effect::Dynamic("dynamic execution is forbidden")],
        "source" | "." if args.iter().any(|w| w.has_process_sub) => vec![Effect::Dynamic(
            "sourcing a process substitution is forbidden",
        )],
        name if is_shell_interpreter(name) && opts.has(&["-c"]) => opts
            .operands
            .first()
            .copied()
            .map(Effect::InvokeInterpreter)
            .into_iter()
            .collect(),
        name if ALWAYS_DESTRUCTIVE.contains(&name) || name.starts_with("mkfs.") => {
            vec![Effect::Destructive("is a destructive system command")]
        }
        _ => Vec::new(),
    };
    if EXFIL_SINKS.contains(&command) {
        effects.push(Effect::ExfiltrateSink);
    }
    effects
}

fn copy(opts: &Options, args: &[Word], operands: &[&Word]) -> Vec<Effect> {
    let target_dir = opts
        .flags
        .iter()
        .rfind(|f| matches!(f.name.as_str(), "-t" | "--target-directory"));
    let mut targets = Vec::new();
    if opts.unknown() {
        targets.extend(operands.iter().map(|w| w.value.kind.clone()));
        for flag in &opts.flags {
            if flag.arity == super::options::Arity::Unknown
                && let Some(arg) = args.get(flag.index)
                && let Some((_, value)) = arg.spelling().split_once('=')
            {
                targets.push(WordKind::Literal(value.to_owned()));
            }
        }
    }
    let (sources, dest) = if let Some(flag) = target_dir {
        (operands, flag.target(args))
    } else if let Some((last, sources)) = operands.split_last()
        && !sources.is_empty()
    {
        (sources, last.value.kind.clone())
    } else {
        return vec![Effect::Write(targets)];
    };
    let mut effects: Vec<_> = sources
        .iter()
        .map(|w| Effect::Read(w.value.kind.clone()))
        .collect();
    let file_only =
        target_dir.is_none() && opts.has(&["-T", "--no-target-directory"]) && sources.len() == 1;
    if !file_only {
        for source in sources {
            let nested = source
                .value
                .kind
                .path_suffix()
                .filter(|s| !s.is_empty())
                .map(|src| {
                    let name = command_basename(src.trim_end_matches('/'));
                    dest.path_suffix()
                        .map_or_else(|| name.to_owned(), |dir| format!("{dir}/{name}"))
                });
            targets.push(nested.map_or(WordKind::Unknown, WordKind::Literal));
        }
    }
    targets.push(dest);
    effects.push(Effect::Write(targets));
    effects
}
