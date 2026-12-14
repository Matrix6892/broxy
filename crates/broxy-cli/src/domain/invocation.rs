//! Keep the inspected source or native argument boundaries through dispatch.
use std::ffi::OsString;
use std::fmt;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Invocation {
    Argv {
        program: String,
        args: Vec<String>,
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
        let utf8 = |word: OsString| word.into_string().map_err(|_| InvocationError::NonUtf8);
        let program = utf8(first)?;
        if script { return Ok(Self::Script(program)); }
        if program.is_empty() { return Err(InvocationError::MissingProgram); }
        Ok(Self::Argv { program, args: words.map(utf8).collect::<Result<_, _>>()? })
    }
}
