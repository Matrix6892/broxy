//! Approval binds the policy verdict to the exact owned command text.
use crate::{AstGuard, GuardVerdict, Violation};

/// Shell source authorized by an AST inspection.
///
/// Only the checked issuer can construct this value.
///
/// ```compile_fail,E0423
/// use broxy_ast::ApprovedScript;
/// let _ = ApprovedScript(String::new(), Vec::new());
/// ```
///
/// Callers cannot replace the approved contents.
///
/// ```compile_fail,E0616
/// use broxy_ast::ApprovedScript;
/// fn alter(mut a: ApprovedScript) { a.0.clear(); }
/// ```
///
/// Approval cannot be cloned.
///
/// ```compile_fail,E0599
/// use broxy_ast::ApprovedScript;
/// fn duplicate(a: ApprovedScript) { let _ = a.clone(); }
/// ```
///
/// A second consumption uses a moved value.
///
/// ```compile_fail,E0382
/// use broxy_ast::ApprovedScript;
/// fn twice(a: ApprovedScript) {
///     let _ = a.into_script();
///     let _ = a.into_script();
/// }
/// ```
pub struct ApprovedScript(String, Vec<(String, String)>);

/// A literal program and ordered arguments authorized by an argv inspection.
///
/// Only the checked issuer can construct this value.
///
/// ```compile_fail,E0451
/// use broxy_ast::ApprovedArgv;
/// let _ = ApprovedArgv { program: String::new(), args: vec![] };
/// ```
///
/// Callers cannot replace the approved contents.
///
/// ```compile_fail,E0616
/// use broxy_ast::ApprovedArgv;
/// fn alter(mut a: ApprovedArgv) { a.program.clear(); }
/// ```
///
/// ```compile_fail,E0616
/// fn alter(mut a: broxy_ast::ApprovedArgv) { a.args.clear(); }
/// ```
///
/// Approval cannot be cloned.
///
/// ```compile_fail,E0599
/// use broxy_ast::ApprovedArgv;
/// fn duplicate(a: ApprovedArgv) { let _ = a.clone(); }
/// ```
///
/// A second consumption uses a moved value.
///
/// ```compile_fail,E0382
/// use broxy_ast::ApprovedArgv;
/// fn twice(a: ApprovedArgv) {
///     let _ = a.into_parts();
///     let _ = a.into_parts();
/// }
/// ```
pub struct ApprovedArgv {
    program: String,
    args: Vec<String>,
}

impl ApprovedScript {
    pub fn into_parts(self) -> (String, Vec<(String, String)>) {
        (self.0, self.1)
    }

    pub fn into_script(self) -> String {
        self.0
    }
}

impl ApprovedArgv {
    pub fn into_parts(self) -> (String, Vec<String>) {
        (self.program, self.args)
    }
}

impl AstGuard {
    pub fn authorize_script(&self, script: &str) -> Result<ApprovedScript, Vec<Violation>> {
        self.authorize_script_with_env(script, Vec::new())
    }

    /// Checks shell source with its exported literal bindings and seals both for execution.
    pub fn authorize_script_with_env(
        &self,
        script: &str,
        bindings: Vec<(String, String)>,
    ) -> Result<ApprovedScript, Vec<Violation>> {
        match self.check_with_env(script, &bindings) {
            GuardVerdict::Allow => Ok(ApprovedScript(script.to_owned(), bindings)),
            GuardVerdict::Block(violations) => Err(violations),
        }
    }

    pub fn authorize_argv(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<ApprovedArgv, Vec<Violation>> {
        let argv: Vec<_> = std::iter::once(program)
            .chain(args.iter().map(String::as_str))
            .collect();
        match self.inspect_arguments(&argv) {
            GuardVerdict::Allow => Ok(ApprovedArgv {
                program: program.to_owned(),
                args: args.to_vec(),
            }),
            GuardVerdict::Block(violations) => Err(violations),
        }
    }
}
