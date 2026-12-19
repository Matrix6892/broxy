//! Pure AST inspection extracting resolved `git` usage and `git commit` intents
//! (`-C` composition, variable-resolved `-m`, commit index scope, and git-only command purity)
//! so `broxy run` can enforce pre-exec leak checks and scope `check-only` hook tokens safely.

use super::analyzer::{Options, command_basename, executable};
use super::eval::{TaintEnv, Word, evaluate, node_text};
use std::path::PathBuf;
use tree_sitter::{Node, Parser};

/// Effective Git index/working-tree scope of a detected `git commit` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitIndexScope {
    /// Standard `git commit` over staged index only.
    StagedOnly,
    /// `git commit -a` / `--all` (commits staged + modified tracked files).
    AllTracked,
    /// `git commit <path...>` (commits specified path operands directly).
    Paths(Vec<String>),
    /// Preceded by a staging command (`git add` / `git rm` / `git mv`) in the same script.
    PrecededByStaging,
}

/// One detected `git commit` invocation in a script or argument vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCommitCall {
    pub repo_dir: Option<PathBuf>,
    pub messages: Vec<String>,
    pub index_scope: CommitIndexScope,
    pub has_unresolved_args: bool,
}

/// Summary of `git` usage inside an approved command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitCommitIntent {
    pub invokes_git: bool,
    /// True iff at least one command is `git` and NO non-`git` sibling command exists.
    pub only_git: bool,
    /// True when a `git` subcommand, `-C` directory, or `-m` message could not be resolved statically.
    pub has_unresolved_git: bool,
    pub commits: Vec<GitCommitCall>,
}

/// Inspects a shell script AST for `git` invocations and `git commit` calls.
#[must_use]
pub fn inspect_git_script(script: &str) -> GitCommitIntent {
    inspect_git_script_with_env(script, &[])
}

/// Inspects a shell script AST with the resolved literal environment bindings from `broxy run`.
#[must_use]
pub fn inspect_git_script_with_env(
    script: &str,
    bindings: &[(String, String)],
) -> GitCommitIntent {
    let mut state = Collector::default();
    let mut env = TaintEnv::default();
    for (name, value) in bindings {
        env.assign(name.clone(), Some(value.clone()), false, true);
    }
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .is_err()
    {
        state.intent.has_unresolved_git = true;
        return state.finish();
    }
    let Some(tree) = parser.parse(script, None) else {
        state.intent.has_unresolved_git = true;
        return state.finish();
    };
    state.walk(tree.root_node(), script, &mut env);
    state.finish()
}

/// Inspects a direct `argv` invocation for `git` usage and `git commit` calls.
#[must_use]
pub fn inspect_git_argv(argv: &[String]) -> GitCommitIntent {
    let mut state = Collector::default();
    let words: Vec<Word> = argv
        .iter()
        .map(|arg| Word::literal_argument(arg.as_str()))
        .collect();
    state.inspect_words(&words, &TaintEnv::default());
    state.finish()
}

#[derive(Default)]
struct Collector {
    intent: GitCommitIntent,
    saw_non_git: bool,
    saw_staging: bool,
}

impl Collector {
    fn finish(mut self) -> GitCommitIntent {
        self.intent.only_git = self.intent.invokes_git && !self.saw_non_git;
        self.intent
    }

    fn walk(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        match node.kind() {
            "variable_assignment" => self.assign(node, src, env, false),
            "declaration_command" => {
                let export = node.child(0).is_some_and(|n| n.kind() == "export");
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "variable_assignment" {
                        self.assign(child, src, env, export);
                    } else if child.kind() != "comment" {
                        self.walk(child, src, env);
                    }
                }
            }
            "command" => self.command(node, src, env),
            "subshell" => {
                let mut sub = env.clone();
                self.children(node, src, &mut sub);
            }
            "comment" => {}
            _ => self.children(node, src, env),
        }
    }

    fn children(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.walk(child, src, env);
        }
    }

    fn assign(&mut self, node: Node<'_>, src: &str, env: &mut TaintEnv, exported: bool) {
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        let word = node.child_by_field_name("value").map_or_else(
            || Word::literal_argument(""),
            |v| self.eval_word(v, src, env),
        );
        env.bind(node_text(name, src).to_owned(), word.value, exported);
    }

    fn eval_word(&mut self, node: Node<'_>, src: &str, env: &TaintEnv) -> Word {
        evaluate(node, src, env, &mut |nested| {
            let mut sub = env.clone();
            self.children(nested, src, &mut sub);
            false
        })
    }

    fn command(&mut self, node: Node<'_>, src: &str, env: &TaintEnv) {
        let mut child_env = env.clone();
        let mut words = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "variable_assignment" => self.assign(child, src, &mut child_env, true),
                "command_name" => {
                    let target = child.named_child(0).unwrap_or(child);
                    words.push(self.eval_word(target, src, env));
                }
                "comment" | "file_redirect" | "herestring_redirect" | "heredoc_redirect" => {}
                _ => words.push(self.eval_word(child, src, env)),
            }
        }
        self.inspect_words(&words, &child_env);
    }

    fn inspect_words(&mut self, words: &[Word], env: &TaintEnv) {
        let index = executable(words);
        let Some((name, args)) = words.get(index..).and_then(<[_]>::split_first) else {
            return;
        };
        let Some(cmd) = name.literal().map(command_basename) else {
            self.saw_non_git = true;
            self.intent.has_unresolved_git = true;
            return;
        };
        if matches!(cmd, "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh") {
            let opts = Options::parse(cmd, args);
            if opts.has(&["-c"])
                && let Some(nested) = opts
                    .operands
                    .first()
                    .and_then(|&i| args.get(i))
                    .and_then(Word::literal)
            {
                let mut child = env.child_environment();
                let mut parser = Parser::new();
                if parser
                    .set_language(&tree_sitter_bash::LANGUAGE.into())
                    .is_ok()
                    && let Some(tree) = parser.parse(nested, None)
                {
                    self.walk(tree.root_node(), nested, &mut child);
                    return;
                }
            }
            self.saw_non_git = true;
            return;
        }
        if cmd != "git" {
            self.saw_non_git = true;
            return;
        }
        self.intent.invokes_git = true;
        self.inspect_git(args);
    }

    fn inspect_git(&mut self, args: &[Word]) {
        let global = Options::parse("git", args);
        let (repo_dir, unresolved_dir) = compose_repo_dirs(&global, args);
        if unresolved_dir {
            self.intent.has_unresolved_git = true;
        }
        let Some(&sub_idx) = global.operands.first() else {
            return;
        };
        let Some(sub) = args.get(sub_idx).and_then(Word::literal) else {
            self.intent.has_unresolved_git = true;
            return;
        };
        if matches!(sub, "add" | "rm" | "mv" | "stage" | "update-index") {
            self.saw_staging = true;
            return;
        }
        if sub != "commit" {
            return;
        }
        let sub_args = args.get(sub_idx + 1..).unwrap_or(&[]);
        let commit_opts = Options::parse("commit", sub_args);
        let mut messages = Vec::new();
        let mut unresolved = unresolved_dir;
        for flag in commit_opts
            .flags
            .iter()
            .filter(|f| matches!(f.name.as_str(), "-m" | "--message"))
        {
            match flag.value(sub_args) {
                Some(msg) => messages.push(msg.to_owned()),
                None => unresolved = true,
            }
        }
        let index_scope = if self.saw_staging {
            CommitIndexScope::PrecededByStaging
        } else if !commit_opts.operands.is_empty() {
            let mut paths = Vec::new();
            for &op_idx in &commit_opts.operands {
                match sub_args.get(op_idx).and_then(Word::literal) {
                    Some(p) => paths.push(p.to_owned()),
                    None => unresolved = true,
                }
            }
            CommitIndexScope::Paths(paths)
        } else if commit_opts.has(&["-a", "--all"]) {
            CommitIndexScope::AllTracked
        } else {
            CommitIndexScope::StagedOnly
        };
        if unresolved {
            self.intent.has_unresolved_git = true;
        }
        self.intent.commits.push(GitCommitCall {
            repo_dir,
            messages,
            index_scope,
            has_unresolved_args: unresolved,
        });
    }
}

fn compose_repo_dirs(global: &Options, args: &[Word]) -> (Option<PathBuf>, bool) {
    let mut composed: Option<PathBuf> = None;
    let mut unresolved = false;
    for flag in global.flags.iter().filter(|f| f.name == "-C") {
        match flag.value(args) {
            Some(dir) => {
                composed = Some(match composed {
                    Some(base) => base.join(dir),
                    None => PathBuf::from(dir),
                });
            }
            None => unresolved = true,
        }
    }
    (composed, unresolved)
}
