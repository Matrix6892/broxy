//! One grammar assigns each option its operand before any policy interprets flags.
//! Columns are switches, required values, and optional attached-only values.
//! A single-dash group lists short flags. Long names always match exactly.

use super::{WRAPPER_COMMANDS, Word, is_shell_interpreter};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::domain) enum Arity {
    Switch,
    Required,
    Attached,
    Unknown,
}

fn grammar(command: &str) -> [&'static str; 3] {
    match command {
        "cp" | "mv" => [
            "-abdflHinLpPrRsTuvxZ --archive --attributes-only --copy-contents --dereference --force --interactive --link --no-clobber --no-dereference --one-file-system --parents --recursive --remove-destination --strip-trailing-slashes --symbolic-link --verbose --no-target-directory",
            "-tS --target-directory --suffix --sparse --no-preserve",
            "--backup --preserve --reflink --update --context",
        ],
        "ln" => [
            "-bdfFhiLnPrsTv --backup --directory --force --interactive --logical --no-dereference --no-target-directory --physical --relative --symbolic --verbose",
            "-St --suffix --target-directory",
            "--backup",
        ],
        "install" => [
            "-bCdDpstv --backup --compare --directory --preserve-timestamps --strip --no-target-directory --verbose",
            "-gmoStZ --group --mode --owner --suffix --target-directory --context",
            "--backup",
        ],
        "sed" => [
            "-nrEsuz --quiet --silent --regexp-extended --posix --separate --unbuffered --null-data --sandbox --follow-symlinks --debug",
            "-elf --expression --line-length --file",
            "-i --in-place",
        ],
        "rm" | "chmod" | "chown" => [
            "-rRf --recursive",
            "--reference --from",
            "--interactive --preserve-root",
        ],
        "truncate" => ["-co --no-create --io-blocks", "-rs --reference --size", ""],
        "tee" => ["-ai --append --ignore-interrupts", "", "--output-error"],
        "git" => [
            "",
            "-Cc --git-dir --work-tree --namespace --config-env --super-prefix",
            "--exec-path",
        ],
        "commit" => [
            "-anvseqpz --all --amend --no-verify --verify --signoff --no-edit --allow-empty --quiet --verbose --patch",
            "-mFcC --message --file --reuse-message --reedit-message --author --date --cleanup",
            "--gpg-sign --untracked-files",
        ],
        "push" => [
            "-fn --force --dry-run --no-dry-run --no-verify --verify",
            "-o --push-option --receive-pack --exec --repo",
            "--force-with-lease",
        ],
        "merge" => [
            "--no-verify --verify --no-ff --ff-only --squash --abort --continue --no-commit --no-edit",
            "-mFsX --message --file --strategy --strategy-option",
            "",
        ],
        "add" => [
            "-fnAupvN --force --dry-run --no-dry-run --all --update --patch --verbose --intent-to-add",
            "--pathspec-from-file --chmod",
            "",
        ],
        "config" => [
            "-l --list --get --get-all --get-regexp --local --global --system --worktree --unset --unset-all --add --replace-all",
            "-f --file --blob",
            "",
        ],
        "reset" => ["--hard", "--pathspec-from-file", ""],
        "clean" => ["-fdn --force --dry-run --no-dry-run", "-e --exclude", ""],
        "rsync" => [
            "-anrvz --delete --delete-before --delete-after --delete-during --delete-delay --delete-excluded --del --dry-run --no-dry-run --archive --recursive --verbose --compress --progress --stats --perms --times --relative --checksum --links",
            "-efMBT --exclude --include --exclude-from --include-from --filter --rsh --files-from --rsync-path --log-file --backup-dir --suffix --temp-dir --link-dest --copy-dest --compare-dest --chmod --chown --max-delete --timeout --bwlimit --port --max-size --min-size --compress-level",
            "",
        ],
        "find" => [
            "-HLP -delete",
            "-name -iname -path -ipath -type -user -group -regex -size",
            "",
        ],
        "env" => ["", "-uC --unset --chdir", ""],
        "sudo" => [
            "",
            "-ughpCDRT --user --group --host --prompt --chdir --chroot --command-timeout",
            "",
        ],
        "nice" => ["", "-n --adjustment", ""],
        "timeout" => ["", "-ks --kill-after --signal", ""],
        "time" => ["", "-fo --format --output", ""],
        "exec" => ["", "-a", ""],
        "xargs" => [
            "",
            "-adEILnPs --arg-file --delimiter --eof --replace --max-lines --max-args --max-procs --max-chars",
            "",
        ],
        name if is_shell_interpreter(name) => ["-c", "-oO --init-file --rcfile", ""],
        _ => ["", "", ""],
    }
}

fn arity(spec: &[&str; 3], key: &str) -> Arity {
    let kinds = [Arity::Switch, Arity::Required, Arity::Attached];
    for (names, kind) in spec.iter().zip(kinds) {
        if names.split_ascii_whitespace().any(|name| {
            name == key
                || (key.len() == 2
                    && !name.starts_with("--")
                    && key.get(1..).is_some_and(|flag| name.contains(flag)))
        }) {
            return kind;
        }
    }
    Arity::Unknown
}

/// Value location in the original argv, including the byte offset for an attached operand.
pub(in crate::domain) struct Flag {
    pub name: String,
    pub index: usize,
    value: Option<(usize, usize)>,
    pub arity: Arity,
}

impl Flag {
    pub fn target(&self, args: &[Word]) -> super::WordKind {
        if let Some((i, 0)) = self.value
            && let Some(w) = args.get(i)
        {
            return w.value.kind.clone();
        }
        super::WordKind::from_literal(self.value(args))
    }

    pub fn value<'a>(&self, args: &'a [Word]) -> Option<&'a str> {
        let (index, offset) = self.value?;
        args.get(index)?.literal()?.get(offset..)
    }

    pub fn spelling<'a>(&self, args: &'a [Word]) -> Option<&'a str> {
        let (index, offset) = self.value?;
        let word = args.get(index)?;
        let raw = word.literal().unwrap_or_else(|| word.spelling());
        raw.get(offset..)
    }
}

#[derive(Default)]
pub(in crate::domain) struct Options {
    pub flags: Vec<Flag>,
    pub operands: Vec<usize>,
}

impl Options {
    pub fn parse(command: &str, args: &[Word]) -> Self {
        let spec = grammar(command);
        let prefix = command == "git"
            || is_shell_interpreter(command)
            || WRAPPER_COMMANDS.contains(&command);
        let mut parsed = Self::default();
        let mut next = 0;
        while let Some(word) = args.get(next) {
            let index = next;
            next += 1;
            // A literal option prefix can own an unresolved value, e.g. --filter="$pattern".
            let text = word
                .literal()
                .unwrap_or_else(|| word.raw.trim_start_matches('"'));
            if text == "--" {
                if command == "find" {
                    continue;
                }
                if prefix {
                    parsed.operands.extend((next < args.len()).then_some(next));
                } else {
                    parsed.operands.extend(next..args.len());
                }
                break;
            }
            let signed =
                text.starts_with('-') || (text.starts_with('+') && is_shell_interpreter(command));
            let mode = command == "chmod"
                && text
                    .strip_prefix('-')
                    .is_some_and(|mode| mode.starts_with(['r', 'w', 'x', 'X', 's', 't']));
            if !signed || text.len() == 1 || mode {
                parsed.operands.push(index);
                if prefix {
                    break;
                }
            } else if text.starts_with("--") || command == "find" {
                let (key, attached) = text
                    .split_once('=')
                    .map_or((text, None), |(k, _)| (k, Some(k.len() + 1)));
                parsed.flag(&spec, key, attached, index, &mut next);
            } else {
                for (offset, ch) in text.char_indices().skip(1) {
                    if word.literal().is_none() && !ch.is_ascii_alphabetic() {
                        parsed.flag(&spec, "-?", None, index, &mut next);
                        break;
                    }
                    let sign = if text.starts_with('+') { '+' } else { '-' };
                    let key = format!("{sign}{ch}");
                    let end = offset + ch.len_utf8();
                    let attached = (end < text.len()).then_some(end);
                    if parsed.flag(&spec, &key, attached, index, &mut next) {
                        break;
                    }
                }
            }
        }
        parsed
    }

    fn flag(
        &mut self,
        spec: &[&str; 3],
        key: &str,
        attached: Option<usize>,
        index: usize,
        next: &mut usize,
    ) -> bool {
        let mut kind = arity(spec, key);
        if kind == Arity::Switch && attached.is_some() && key.starts_with("--") {
            kind = Arity::Unknown;
        }
        let value = match (kind, attached) {
            (Arity::Required | Arity::Attached, Some(start)) => Some((index, start)),
            (Arity::Required, None) => {
                let index = *next;
                *next += 1;
                Some((index, 0))
            }
            _ => None,
        };
        self.flags.push(Flag {
            name: key.to_owned(),
            arity: kind,
            value,
            index,
        });
        matches!(kind, Arity::Required | Arity::Attached)
    }

    pub fn has(&self, names: &[&str]) -> bool {
        self.flags
            .iter()
            .any(|flag| names.contains(&flag.name.as_str()))
    }

    pub fn unknown(&self) -> bool {
        self.flags.iter().any(|flag| flag.arity == Arity::Unknown)
    }

    /// --no-dry-run reverses an earlier dry run, including one from a short cluster.
    pub fn dry_run(&self) -> bool {
        self.flags
            .iter()
            .rev()
            .find_map(|flag| match flag.name.as_str() {
                "-n" | "--dry-run" => Some(true),
                "--no-dry-run" => Some(false),
                _ => None,
            })
            == Some(true)
    }
}
