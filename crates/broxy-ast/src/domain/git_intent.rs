//! Pure AST inspection extracting `git` usage and `git commit` intents (`-C`, `-m`)
//! so `broxy run` can run pre-exec leak checks and scope `check-only` hook tokens.

use super::analyzer::{Options, command_basename, executable};
use super::eval::{TaintEnv, Word, evaluate};
use tree_sitter::{Node, Parser};

/// One detected `git commit` invocation in a script or argument vector.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitCommitCall {
    pub repo_dir: Option<String>,
    pub messages: Vec<String>,
}

/// Summary of `git` usage inside an approved command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitCommitIntent {
    pub invokes_git: bool,
    pub commits: Vec<GitCommitCall>,
}

/// Inspects a shell script AST for `git` invocations and `git commit` calls.
#[must_use]
pub fn inspect_git_script(script: &str) -> GitCommitIntent {
    let mut intent = GitCommitIntent::default();
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .is_err()
    {
        return intent;
    }
    let Some(tree) = parser.parse(script, None) else {
        return intent;
    };
    walk_node(tree.root_node(), script, &mut intent);
    intent
}

/// Inspects a direct `argv` invocation for `git` usage and `git commit` calls.
#[must_use]
pub fn inspect_git_argv(argv: &[String]) -> GitCommitIntent {
    let mut intent = GitCommitIntent::default();
    let words: Vec<Word> = argv
        .iter()
        .map(|arg| Word::literal_argument(arg.as_str()))
        .collect();
    inspect_words(&words, &mut intent);
    intent
}

fn walk_node(node: Node<'_>, src: &str, intent: &mut GitCommitIntent) {
    if node.kind() == "command" {
        let env = TaintEnv::default();
        let mut words = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "command_name" => {
                    let target = child.named_child(0).unwrap_or(child);
                    words.push(evaluate(target, src, &env, &mut |_| false));
                }
                "variable_assignment"
                | "comment"
                | "file_redirect"
                | "herestring_redirect"
                | "heredoc_redirect" => {}
                _ => words.push(evaluate(child, src, &env, &mut |_| false)),
            }
        }
        inspect_words(&words, intent);
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_node(child, src, intent);
    }
}

fn inspect_words(words: &[Word], intent: &mut GitCommitIntent) {
    let index = executable(words);
    let Some((name, args)) = words.get(index..).and_then(<[_]>::split_first) else {
        return;
    };
    let Some(cmd) = name.literal().map(command_basename) else {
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
            let sub = inspect_git_script(nested);
            intent.invokes_git |= sub.invokes_git;
            intent.commits.extend(sub.commits);
        }
        return;
    }
    if cmd != "git" {
        return;
    }
    intent.invokes_git = true;
    let global = Options::parse("git", args);
    let Some(&sub_idx) = global.operands.first() else {
        return;
    };
    if args.get(sub_idx).and_then(Word::literal) != Some("commit") {
        return;
    }
    let repo_dir = global
        .flags
        .iter()
        .rfind(|f| f.name == "-C")
        .and_then(|f| f.value(args))
        .map(str::to_owned);
    let sub_args = args.get(sub_idx + 1..).unwrap_or(&[]);
    let commit_opts = Options::parse("commit", sub_args);
    let messages = commit_opts
        .flags
        .iter()
        .filter(|f| matches!(f.name.as_str(), "-m" | "--message"))
        .filter_map(|f| f.value(sub_args).map(str::to_owned))
        .collect();
    intent.commits.push(GitCommitCall { repo_dir, messages });
}
