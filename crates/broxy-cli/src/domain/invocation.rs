//! Keep the inspected source or native argument boundaries through dispatch.
use broxy_ast::{AstGuard, GuardVerdict};
use std::ffi::OsString;
use std::fmt;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Invocation {
    Argv {
        program: OsString,
        args: Vec<OsString>,
    },
    Script(String),
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Mode {
    Auto,
    Exec,
    Shell,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum InvocationError {
    MissingProgram,
    ShellArity,
    NonUtf8,
}

impl fmt::Display for InvocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingProgram => "expected a command with a nonempty program name",
            Self::ShellArity => "--shell takes exactly one script",
            Self::NonUtf8 => "command operands must be UTF-8 for AST inspection",
        })
    }
}
impl Invocation {
    pub fn parse(mode: Mode, words: Vec<OsString>) -> Result<Self, InvocationError> {
        let mut words = words.into_iter();
        let first = words.next().ok_or(InvocationError::MissingProgram)?;
        let script = match mode {
            Mode::Auto => words.len() == 0,
            Mode::Exec => false,
            Mode::Shell if words.len() == 0 => true,
            Mode::Shell => return Err(InvocationError::ShellArity),
        };
        if script {
            return first
                .into_string()
                .map(Self::Script)
                .map_err(|_| InvocationError::NonUtf8);
        }
        if first.is_empty() {
            return Err(InvocationError::MissingProgram);
        }
        if first.to_str().is_none() || words.as_slice().iter().any(|arg| arg.to_str().is_none()) {
            return Err(InvocationError::NonUtf8);
        }
        Ok(Self::Argv {
            program: first,
            args: words.collect(),
        })
    }
    pub fn inspect(&self, guard: &AstGuard) -> Result<GuardVerdict, InvocationError> {
        match self {
            Self::Script(source) => Ok(guard.check(source)),
            Self::Argv { program, args } => {
                let strings = std::iter::once(program)
                    .chain(args)
                    .map(|arg| {
                        arg.to_str()
                            .map(str::to_owned)
                            .ok_or(InvocationError::NonUtf8)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(guard.analyze_argv(&strings))
            }
        }
    }
}
