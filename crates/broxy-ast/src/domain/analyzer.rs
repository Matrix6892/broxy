//! `tree-sitter-bash` AST safety guard and taint-flow analyzer (INV-6, INV-7).

mod destructive;
mod effects;
mod git_policy;
mod invocation;
mod options;
mod redirect;
mod sed;
mod traversal;

use tree_sitter::{Node, Parser};

use super::eval::{TaintEnv, Word, WordKind, evaluate, node_text};
use super::policy::{AstGuardConfig, GuardVerdict, Violation, ViolationKind};
use effects::Effect;
pub(in crate::domain) use options::Options;
use redirect::{Io, RedirectKind};

const SHELL_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ash", "ksh"];
const WRAPPER_COMMANDS: &[&str] = &[
    "sudo", "env", "command", "builtin", "nohup", "nice", "time", "timeout", "exec", "xargs",
];
const ALWAYS_DESTRUCTIVE: &[&str] = &[
    "mkfs", "wipefs", "fdisk", "parted", "sfdisk", "shred", "shutdown", "reboot", "poweroff",
    "halt",
];
const EXFIL_SINKS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "sftp", "scp", "ssh",
    "rsync", "git", "gh", "glab", "dig", "nslookup", "host", "ping", "http", "xh", "grpcurl",
    "echo", "printf", "cat", "tee", "head", "tail", "od", "xxd", "hexdump", "base64", "base32",
    "rev", "tr", "sed", "awk", "cut", "grep", "strings", "env", "printenv", "set", "export",
    "python", "python3", "perl", "ruby", "node", "php", "lua", "jq", "sh", "bash", "zsh", "dash",
    "ash", "ksh", "eval",
];
const PROTECTED_PROXY_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "BROXY_CONFIG",
    "BROXY_STRICT",
];

#[derive(Clone, Copy)]
enum Input {
    Direct(bool),
    Pipe(bool),
}

impl Input {
    fn tainted(self) -> bool {
        match self {
            Self::Direct(t) | Self::Pipe(t) => t,
        }
    }
}

#[derive(Default)]
struct Report {
    findings: Vec<Violation>,
    depth: usize,
}

impl Report {
    fn reject(&mut self, kind: ViolationKind, reason: impl Into<String>, snippet: &str) {
        self.findings.push(Violation {
            kind,
            reason: reason.into(),
            snippet: truncate_snippet(snippet),
        });
    }

    fn verdict(self) -> GuardVerdict {
        if self.findings.is_empty() {
            GuardVerdict::Allow
        } else {
            GuardVerdict::Block(self.findings)
        }
    }
}

/// Stateless Bash AST and literal argument-vector guard.
#[derive(Debug, Clone, Default)]
pub struct AstGuard {
    config: AstGuardConfig,
}

impl AstGuard {
    #[must_use]
    pub const fn new(config: AstGuardConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn check(&self, script: &str) -> GuardVerdict {
        self.check_with_env(script, &[])
    }

    /// Inspect the script with the clean literal variables supplied to the child shell.
    #[must_use]
    pub fn check_with_env(&self, script: &str, bindings: &[(String, String)]) -> GuardVerdict {
        let mut report = Report::default();
        let mut env = TaintEnv::default();
        for (name, value) in bindings {
            env.assign(name.clone(), Some(value.clone()), false, true);
        }
        self.analyze_script(script, &mut env, &mut report);
        report.verdict()
    }

    /// Each argument is literal data. Only an interpreter's command string is reparsed.
    #[must_use]
    pub fn analyze_argv(&self, argv: &[String]) -> GuardVerdict {
        self.inspect_arguments(argv)
    }

    pub(super) fn inspect_arguments(
        &self,
        argv: &[impl AsRef<str> + std::fmt::Debug],
    ) -> GuardVerdict {
        let words: Vec<_> = argv
            .iter()
            .map(|arg| Word::literal_argument(arg.as_ref()))
            .collect();
        let mut report = Report::default();
        self.invoke(
            &words,
            &format!("{argv:?}"),
            &TaintEnv::default(),
            &mut report,
            Input::Direct(false),
            false,
        );
        report.verdict()
    }

    fn analyze_script(&self, script: &str, env: &mut TaintEnv, report: &mut Report) -> bool {
        let Some(tree) = parse_bash(script) else {
            report.reject(
                ViolationKind::ParseFailure,
                "failed to initialize Bash parser",
                script,
            );
            return false;
        };
        if tree.root_node().has_error() {
            report.reject(
                ViolationKind::ParseFailure,
                "malformed shell syntax rejected fail-closed",
                script,
            );
            return false;
        }
        self.walk(
            tree.root_node(),
            script,
            env,
            report,
            Input::Direct(false),
            &[],
        )
    }
}

pub(in crate::domain) fn executable(words: &[Word]) -> usize {
    let mut index = 0;
    while let Some(wrapper) = words
        .get(index)
        .and_then(Word::literal)
        .map(command_basename)
    {
        if !WRAPPER_COMMANDS.contains(&wrapper) {
            break;
        }
        let Some(args) = words.get(index + 1..) else {
            break;
        };
        let options = Options::parse(wrapper, args);
        let Some(&first) = options.operands.first() else {
            break;
        };
        let first = first + usize::from(wrapper == "timeout");
        let Some((next, _)) = args
            .iter()
            .enumerate()
            .skip(first)
            .find(|(_, arg)| wrapper != "env" || !arg.spelling().contains('='))
        else {
            break;
        };
        index += next + 1;
    }
    index
}

fn parse_bash(script: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .ok()?;
    let tree = parser.parse(script, None)?;
    if !tree.root_node().has_error() {
        return Some(tree);
    }

    // 0.23 has no <> token and omits <<< after a file redirect. Substitute
    // equal-width operators only at syntax tokens, then verify their AST role.
    // Words, comments and source ranges always refer to the original bytes.
    let mut syntax = script.as_bytes().to_vec();
    let mut repairs = Vec::new();
    for (i, _) in script.match_indices('<') {
        let token = tree.root_node().descendant_for_byte_range(i, i + 1);
        let Some(token) = token.filter(|n| n.start_byte() == i) else {
            continue;
        };
        let substitute = match token.kind() {
            "<" if script.get(i..)?.starts_with("<>") => ">>",
            "<<" if script.get(i..)?.starts_with("<<<") => "&>>",
            _ => continue,
        };
        let range = i..i + substitute.len();
        syntax
            .get_mut(range.clone())?
            .copy_from_slice(substitute.as_bytes());
        repairs.push((range, substitute));
    }
    if repairs.is_empty() {
        return Some(tree);
    }
    let retry = parser.parse(&syntax, None)?;
    let confirmed = repairs.into_iter().all(|(range, op)| {
        retry
            .root_node()
            .descendant_for_byte_range(range.start, range.end)
            .is_some_and(|n| {
                n.kind() == op
                    && n.byte_range() == range
                    && n.parent().is_some_and(|p| p.kind() == "file_redirect")
            })
    });
    Some(if confirmed { retry } else { tree })
}

fn is_shell_interpreter(cmd: &str) -> bool {
    SHELL_INTERPRETERS.contains(&cmd)
}

pub(in crate::domain) fn command_basename(cmd: &str) -> &str {
    cmd.rsplit('/').next().unwrap_or(cmd)
}

fn count_self_calls(node: Node<'_>, src: &str, fn_name: &str) -> usize {
    let mut count = 0usize;
    if node.kind() == "command_name" && node_text(node, src).trim() == fn_name {
        count += 1;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        count += count_self_calls(child, src, fn_name);
    }
    count
}

fn truncate_snippet(s: &str) -> String {
    const MAX: usize = 120;
    if s.len() <= MAX {
        s.to_string()
    } else {
        let cut = s.floor_char_boundary(MAX);
        format!("{}...", s.get(..cut).unwrap_or(""))
    }
}
