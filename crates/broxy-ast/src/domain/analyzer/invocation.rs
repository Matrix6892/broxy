use super::*;

impl AstGuard {
    pub(super) fn command(
        &self,
        node: Node<'_>,
        src: &str,
        env: &TaintEnv,
        report: &mut Report,
        io: &mut Io,
    ) -> bool {
        let mut child_env = env.clone();
        let mut prefix = false;
        let mut words = Vec::new();
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "variable_assignment" => {
                    prefix |= self.assign(child, src, &mut child_env, report, true)
                }
                "command_name" => {
                    words.push(self.word(child.named_child(0).unwrap_or(child), src, env, report))
                }
                "comment" => {}
                _ if !RedirectKind::is_redirect(child) => {
                    words.push(self.word(child, src, env, report))
                }
                _ => {}
            }
        }
        words.append(&mut io.extra);
        self.invoke(
            &words,
            node_text(node, src),
            &child_env,
            report,
            io.input,
            prefix,
        )
    }

    pub(super) fn invoke(
        &self,
        words: &[Word],
        snippet: &str,
        env: &TaintEnv,
        report: &mut Report,
        input: Input,
        prefix: bool,
    ) -> bool {
        let index = executable(words);
        let incoming = input.tainted() || prefix || words.iter().take(index).any(Word::tainted);
        let Some((name, args)) = words.get(index..).and_then(<[_]>::split_first) else {
            return incoming;
        };
        let total = incoming || name.tainted() || args.iter().any(Word::tainted);
        let Some(cmd) = name.literal().map(command_basename) else {
            report.reject(
                ViolationKind::DynamicExecution,
                "unresolved command name is forbidden",
                snippet,
            );
            return total;
        };
        if matches!(input, Input::Pipe(_)) && is_shell_interpreter(cmd) {
            report.reject(
                ViolationKind::PipeToShell,
                format!("piping data into shell interpreter `{cmd}` is forbidden"),
                snippet,
            );
        }
        if cmd == "git"
            && let Some(reason) = git_policy::env_bypass(words, index, args, env)
        {
            report.reject(ViolationKind::PolicyTampering, reason, snippet);
        }
        self.apply(
            effects::lower(cmd, args),
            (cmd, snippet),
            args,
            env,
            incoming || name.tainted(),
            report,
        );
        total
    }

    pub(super) fn apply(
        &self,
        effects: Vec<Effect>,
        origin: (&str, &str),
        args: &[Word],
        env: &TaintEnv,
        incoming: bool,
        report: &mut Report,
    ) {
        let (cmd, snippet) = origin;
        let mut diagnosed_script = None;
        for effect in effects {
            let (kind, reason) = match effect {
                Effect::InvokeInterpreter(index) => {
                    if let Some(script) = args.get(index)
                        && self.interpreter(script, origin, env, report)
                    {
                        diagnosed_script = Some(index);
                    }
                    continue;
                }
                Effect::ExfiltrateSink => {
                    let tainted = incoming
                        || args
                            .iter()
                            .enumerate()
                            .any(|(i, w)| Some(i) != diagnosed_script && w.tainted());
                    let dumps = matches!(cmd, "env" | "printenv" | "set")
                        && env.has_exported_tainted()
                        && (args.is_empty()
                            || args.iter().any(|w| env.is_var_tainted(w.spelling())));
                    if !tainted && !dumps {
                        continue;
                    }
                    (
                        ViolationKind::TaintExfiltration,
                        format!("tainted secret flows into `{cmd}`"),
                    )
                }
                Effect::Read(_path) => continue,
                Effect::NetworkOpen => (
                    ViolationKind::TaintExfiltration,
                    "opening a Bash network device is forbidden".into(),
                ),
                Effect::Write(paths) => {
                    let Some(target) = paths.iter().find(|p| self.protected_file(p)) else {
                        continue;
                    };
                    let name = target.path_suffix().unwrap_or("unresolved destination");
                    (
                        ViolationKind::PolicyTampering,
                        format!("possible write to protected config via {cmd}: {name}"),
                    )
                }
                Effect::Unset(name) => {
                    if !PROTECTED_PROXY_VARS.contains(&name.as_str()) {
                        continue;
                    }
                    (
                        ViolationKind::PolicyTampering,
                        format!("unsetting proxy/security variable `{name}` is forbidden"),
                    )
                }
                Effect::DeleteTree(paths) => {
                    let Some(reason) = paths.iter().find_map(destructive::target_risk) else {
                        continue;
                    };
                    (
                        ViolationKind::DestructiveCommand,
                        format!("`{cmd}` {reason}"),
                    )
                }
                Effect::RewriteRef => (
                    ViolationKind::DestructiveCommand,
                    "git push would force a remote ref update".into(),
                ),
                Effect::Destructive(reason) => (
                    ViolationKind::DestructiveCommand,
                    format!("`{cmd}` {reason}"),
                ),
                Effect::Dynamic(reason) => (
                    ViolationKind::DynamicExecution,
                    format!("`{cmd}`: {reason}"),
                ),
                Effect::UnverifiedWrite(reason) => (ViolationKind::PolicyTampering, reason.into()),
            };
            report.reject(kind, reason, snippet);
        }
    }

    fn interpreter(
        &self,
        script: &Word,
        (shell, snippet): (&str, &str),
        env: &TaintEnv,
        report: &mut Report,
    ) -> bool {
        if report.depth >= self.config.max_recursion_depth {
            report.reject(
                ViolationKind::DynamicExecution,
                "nested shell recursion limit exceeded",
                snippet,
            );
            return false;
        }
        let Some(text) = script.literal() else {
            report.reject(
                ViolationKind::DynamicExecution,
                format!("unresolvable `{shell} -c` script"),
                snippet,
            );
            return false;
        };
        let start = report.findings.len();
        report.depth += 1;
        self.analyze_script(text, &mut env.child_environment(), report);
        report.depth -= 1;
        let tainted = report
            .findings
            .iter()
            .skip(start)
            .any(|v| v.kind == ViolationKind::TaintExfiltration);
        for finding in report.findings.iter_mut().skip(start) {
            finding.reason = format!("{shell} -> {}", finding.reason);
        }
        tainted
    }

    pub(super) fn protected_file(&self, target: &WordKind) -> bool {
        let Some(path) = target.path_suffix() else {
            return !self.config.protected_files.is_empty();
        };
        let clean = path.trim_matches(['"', '\'']).trim_end_matches('/');
        if git_policy::is_protected_git_path(clean) {
            return true;
        }
        self.config.protected_files.iter().any(|p| {
            clean == p
                || clean
                    .strip_suffix(p.as_str())
                    .is_some_and(|dir| dir.ends_with('/'))
        })
    }
}
