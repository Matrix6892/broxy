//! tree-sitter-bash AST safety guard and secret taint-flow analyzer.

pub mod domain;

pub use domain::analyzer::AstGuard;
pub use domain::approval::{ApprovedArgv, ApprovedScript};
pub use domain::git_intent::{
    GitCommitCall, GitCommitIntent, inspect_git_argv, inspect_git_script,
};
pub use domain::policy::{AstGuardConfig, GuardVerdict, Violation, ViolationKind};
pub use domain::span_context::{ShellSpanContext, classify_shell_spans};
