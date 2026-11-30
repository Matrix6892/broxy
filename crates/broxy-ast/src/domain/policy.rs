//! AST guard verdicts, violation taxonomy, and policy configuration.

/// Category of security rule violated by a shell command AST.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViolationKind {
    /// Destructive filesystem or system command (`rm -rf /`, `mkfs`, `dd of=/dev/...`, etc.).
    DestructiveCommand,
    /// Flow of a tainted secret handle (`sec_*`, `pem_*`, `jwt_*`) into an exfiltration sink.
    TaintExfiltration,
    /// Piping data or decoded payloads into a shell interpreter (`| sh`, `| bash`).
    PipeToShell,
    /// Unverifiable dynamic execution (`eval`, unresolvable `bash -c`, command-name substitution).
    DynamicExecution,
    /// Recursive fork-bomb function pattern.
    ForkBomb,
    /// Attempt to mutate or bypass Broxy's armored configuration (`broxy.toml`, proxy vars).
    PolicyTampering,
    /// Unparseable shell syntax (fail-closed on malformed syntax when strict).
    ParseFailure,
}

/// One concrete rule violation identified in a parsed shell command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub kind: ViolationKind,
    pub reason: String,
    pub snippet: String,
}

/// Final verdict returned by [`crate::AstGuard::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardVerdict {
    /// Command AST is clean and allowed to execute.
    Allow,
    /// Command AST violated one or more security invariants and MUST NOT execute.
    Block(Vec<Violation>),
}

impl GuardVerdict {
    /// Returns true when the command is allowed.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Returns true when the command is blocked.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::Block(_))
    }

    /// Returns violations if blocked, or an empty slice if allowed.
    #[must_use]
    pub fn violations(&self) -> &[Violation] {
        match self {
            Self::Allow => &[],
            Self::Block(list) => list.as_slice(),
        }
    }
}

/// Configuration for [`crate::AstGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstGuardConfig {
    /// Maximum depth for recursively parsing `sh -c` / `bash -c` inner scripts.
    pub max_recursion_depth: usize,
    /// Configuration filenames protected by the Armored Lock invariant (INV-7).
    pub protected_files: Vec<String>,
}

impl Default for AstGuardConfig {
    fn default() -> Self {
        Self {
            max_recursion_depth: 4,
            protected_files: vec!["broxy.toml".to_string(), ".broxy.toml".to_string()],
        }
    }
}
