//! Target-dependent effects for filesystem and version-control commands.

use super::effects::Effect;
use super::options::{Arity, Options};
use super::{Word, WordKind};
use std::path::{Component, Path};

pub(super) fn target_risk(target: &WordKind) -> Option<&'static str> {
    let literal = match target {
        WordKind::Literal(path) => path,
        WordKind::Symbolic(_) => return Some("targets a protected location"),
        WordKind::Unknown => return Some("has an indeterminate target"),
    };
    let mut parts = Path::new(literal).components();
    let first = parts.next();
    if parts.clone().any(|part| part == Component::ParentDir) {
        return Some("has an indeterminate target");
    }
    let next = parts.next().and_then(|p| p.as_os_str().to_str());
    let protected = match first {
        Some(Component::RootDir) => matches!(
            next,
            None | Some(
                "*" | "etc"
                    | "usr"
                    | "var"
                    | "boot"
                    | "root"
                    | "home"
                    | "dev"
                    | "proc"
                    | "sys"
                    | "bin"
                    | "sbin"
                    | "lib"
                    | "lib64"
            )
        ),
        Some(Component::CurDir) => next.is_none(),
        Some(Component::ParentDir) => true,
        Some(Component::Normal(head)) => {
            let symbolic = head.to_str().is_some_and(|s| {
                s.starts_with('~') || matches!(s, "$HOME" | "${HOME}" | "$PWD" | "${PWD}")
            });
            symbolic && matches!(next, None | Some("*"))
        }
        _ => false,
    };
    protected.then_some("targets a protected location")
}

pub(super) fn recursive(command: &str, opts: &Options, operands: &[&Word]) -> Vec<Effect> {
    let skip_mode = command != "rm" && !opts.has(&["--reference"]);
    let paths = operands.iter().skip(usize::from(skip_mode));
    let mut effects: Vec<_> = paths
        .clone()
        .map(|w| Effect::write(WordKind::Literal(w.spelling().to_owned())))
        .collect();
    if opts.has(&["-R", "-r", "--recursive"]) {
        effects.push(Effect::DeleteTree(
            paths.map(|w| w.value.kind.clone()).collect(),
        ));
    }
    effects
}

pub(super) fn dd(word: &Word) -> Vec<Effect> {
    match word.literal() {
        Some(s) if let Some(dest) = s.strip_prefix("of=") => vec![
            Effect::DeleteTree(vec![WordKind::from_literal(Some(dest))]),
            Effect::write(WordKind::from_literal(Some(dest))),
        ],
        Some(s) if let Some(src) = s.strip_prefix("if=") => {
            vec![Effect::Read(WordKind::from_literal(Some(src)))]
        }
        None if word.raw.starts_with("of=") => vec![
            Effect::DeleteTree(vec![WordKind::Unknown]),
            Effect::write(WordKind::Unknown),
        ],
        None if !word.raw.starts_with("if=") => vec![Effect::DeleteTree(vec![WordKind::Unknown])],
        _ => Vec::new(),
    }
}

pub(super) fn find(opts: &Options, args: &[Word]) -> Option<Effect> {
    if !opts.has(&["-delete"]) {
        return None;
    }
    let mut roots = Vec::new();
    for arg in args
        .iter()
        .skip_while(|w| matches!(w.literal(), Some("-H" | "-L" | "-P" | "--")))
    {
        if arg
            .literal()
            .is_some_and(|s| s.starts_with('-') || matches!(s, "!" | "("))
        {
            break;
        }
        roots.push(arg.value.kind.clone());
    }
    if roots.is_empty() {
        roots.push(WordKind::Literal(".".into()));
    }
    Some(Effect::DeleteTree(roots))
}

pub(super) fn git(global: &Options, args: &[Word]) -> Option<Effect> {
    let &index = global.operands.first()?;
    let sub = args.get(index)?.literal()?;
    let args = args.get(index + 1..)?;
    let opts = Options::parse(sub, args);
    let forced = opts.has(&["-f", "--force", "--force-with-lease"]);
    match sub {
        "push"
            if !opts.dry_run()
                && (forced
                    || opts.operands.iter().any(|&i| {
                        args.get(i)
                            .is_some_and(|arg| arg.spelling().starts_with('+'))
                    })) =>
        {
            Some(Effect::RewriteRef)
        }
        "reset" if opts.has(&["--hard"]) => {
            Some(Effect::Destructive("would discard tracked changes"))
        }
        "clean" if forced && opts.has(&["-d"]) && !opts.dry_run() => {
            Some(Effect::Destructive("would remove untracked directories"))
        }
        _ => None,
    }
}

pub(super) fn rsync(opts: &Options, args: &[Word]) -> Option<Effect> {
    if opts.dry_run()
        || !opts.has(&[
            "--delete",
            "--del",
            "--delete-before",
            "--delete-after",
            "--delete-during",
            "--delete-delay",
            "--delete-excluded",
        ])
    {
        return None;
    }
    let mut targets = Vec::new();
    for &index in opts.operands.iter().rev() {
        let word = args.get(index)?;
        let target = word
            .literal()
            .and_then(|s| s.split_once(':'))
            .filter(|(host, _)| !host.contains('/'));
        targets.push(match target {
            Some((_, "")) => WordKind::from_literal(Some("~")),
            Some((_, remote)) => WordKind::from_literal(Some(remote)),
            None => word.value.kind.clone(),
        });
        // An unknown trailing long option could own this apparent destination.
        // In that case the preceding operand could be the real destination.
        if !opts.flags.iter().any(|f| {
            f.index + 1 == index
                && f.arity == Arity::Unknown
                && f.name.starts_with("--")
                && args
                    .get(f.index)
                    .is_some_and(|arg| !arg.spelling().contains('='))
        }) {
            break;
        }
    }
    Some(Effect::DeleteTree(targets))
}
