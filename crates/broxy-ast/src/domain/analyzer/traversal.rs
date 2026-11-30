use super::*;

impl AstGuard {
    pub(super) fn walk<'tree>(
        &self,
        node: Node<'tree>,
        src: &str,
        env: &mut TaintEnv,
        report: &mut Report,
        input: Input,
        trailing: &[Node<'tree>],
    ) -> bool {
        if node.kind() == "redirected_statement" {
            let mut cursor = node.walk();
            let mut redirects: Vec<_> = node
                .named_children(&mut cursor)
                .filter(|n| RedirectKind::is_redirect(*n))
                .collect();
            redirects.extend_from_slice(trailing);
            if let Some(body) = node.child_by_field_name("body") {
                return self.walk(body, src, env, report, input, &redirects);
            }
            return self.statement(node, src, env, report, input, &redirects);
        }
        if matches!(node.kind(), "pipeline" | "list") {
            let mut cursor = node.walk();
            let mut stages = node
                .named_children(&mut cursor)
                .filter(|n| n.kind() != "comment")
                .peekable();
            let mut stream = input;
            let mut any_output = false;
            let mut last_output = false;
            while let Some(stage) = stages.next() {
                let redirects = if stages.peek().is_none() {
                    trailing
                } else {
                    &[]
                };
                last_output = self.walk(stage, src, env, report, stream, redirects);
                any_output |= last_output;
                if node.kind() == "pipeline" {
                    stream = Input::Pipe(last_output);
                }
            }
            return if node.kind() == "pipeline" {
                last_output
            } else {
                any_output
            };
        }
        self.statement(node, src, env, report, input, trailing)
    }

    fn statement(
        &self,
        node: Node<'_>,
        src: &str,
        env: &mut TaintEnv,
        report: &mut Report,
        input: Input,
        trailing: &[Node<'_>],
    ) -> bool {
        let mut io = Io::new(input);
        let mut cursor = node.walk();
        if node.kind() == "command" {
            for child in node
                .named_children(&mut cursor)
                .filter(|n| RedirectKind::is_redirect(*n))
            {
                self.redirect(child, src, env, report, &mut io);
            }
        }
        for &redirect in trailing {
            self.redirect(redirect, src, env, report, &mut io);
        }
        let mut output = if node.kind() == "command" {
            self.command(node, src, env, report, &mut io)
        } else {
            self.control(node, src, env, report, io.input)
        };
        if io.file_output && output {
            report.reject(
                ViolationKind::TaintExfiltration,
                "redirecting secret output to a file or device",
                node_text(node, src),
            );
        }
        for &redirect in trailing {
            if redirect.kind() == "heredoc_redirect" {
                for child in redirect.named_children(&mut cursor) {
                    if child.kind() == "pipeline" {
                        output = self.walk(child, src, env, report, Input::Pipe(output), &[]);
                    } else if Some(child) == redirect.child_by_field_name("right") {
                        output |= self.walk(child, src, env, report, Input::Direct(false), &[]);
                    }
                }
            }
        }
        output
    }

    fn control(
        &self,
        node: Node<'_>,
        src: &str,
        env: &mut TaintEnv,
        report: &mut Report,
        input: Input,
    ) -> bool {
        let mut cursor = node.walk();
        match node.kind() {
            "redirected_statement" | "comment" => false,
            "variable_assignment" => {
                self.assign(node, src, env, report, false);
                false
            }
            "declaration_command" => {
                self.declaration(node, src, env, report);
                false
            }
            "unset_command" => {
                let words = node
                    .named_children(&mut cursor)
                    .map(|n| self.word(n, src, env, report));
                let effects = words
                    .map(|w| Effect::Unset(w.spelling().to_owned()))
                    .collect();
                self.apply(
                    effects,
                    ("unset", node_text(node, src)),
                    &[],
                    env,
                    false,
                    report,
                );
                false
            }
            "subshell" => self.children(node, src, &mut env.clone(), report, input),
            "if_statement" => self.branches(node, src, env, report, input),
            "case_statement" => {
                let mut joined = env.clone();
                let mut output = false;
                for item in node
                    .named_children(&mut cursor)
                    .filter(|n| n.kind() == "case_item")
                {
                    let mut branch = env.clone();
                    output |= self.children(item, src, &mut branch, report, input);
                    joined = joined.join(&branch);
                }
                *env = joined;
                output
            }
            "for_statement" | "while_statement" | "until_statement" => {
                let mut branch = env.clone();
                let output = self.children(node, src, &mut branch, report, input);
                *env = env.join(&branch);
                output
            }
            "function_definition" => {
                if let (Some(name), Some(body)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("body"),
                ) {
                    let name = node_text(name, src);
                    if count_self_calls(body, src, name) >= 2 {
                        report.reject(
                            ViolationKind::ForkBomb,
                            format!("recursive fork-bomb pattern in function `{name}`"),
                            node_text(node, src),
                        );
                    }
                    self.walk(body, src, env, report, Input::Direct(false), &[]);
                }
                false
            }
            _ => self.children(node, src, env, report, input),
        }
    }

    fn children(
        &self,
        node: Node<'_>,
        src: &str,
        env: &mut TaintEnv,
        report: &mut Report,
        input: Input,
    ) -> bool {
        let mut output = false;
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            output |= self.walk(child, src, env, report, input, &[]);
        }
        output
    }

    pub(super) fn word(
        &self,
        node: Node<'_>,
        src: &str,
        env: &TaintEnv,
        report: &mut Report,
    ) -> Word {
        evaluate(node, src, env, &mut |nested| {
            self.children(nested, src, &mut env.clone(), report, Input::Direct(false))
        })
    }

    pub(super) fn assign(
        &self,
        node: Node<'_>,
        src: &str,
        env: &mut TaintEnv,
        report: &mut Report,
        exported: bool,
    ) -> bool {
        let Some(name) = node.child_by_field_name("name") else {
            return false;
        };
        let word = node.child_by_field_name("value").map_or_else(
            || Word::literal_argument(""),
            |v| self.word(v, src, env, report),
        );
        let tainted = word.tainted();
        env.bind(node_text(name, src).to_owned(), word.value, exported);
        tainted
    }

    fn declaration(&self, node: Node<'_>, src: &str, env: &mut TaintEnv, report: &mut Report) {
        let export = node.child(0).is_some_and(|n| n.kind() == "export");
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child.kind() {
                "variable_assignment" => {
                    self.assign(child, src, env, report, export);
                }
                "variable_name" | "word" if export => env.mark_exported(node_text(child, src)),
                _ => {
                    self.walk(child, src, env, report, Input::Direct(false), &[]);
                }
            }
        }
        if export && node.named_child_count() == 0 && env.has_exported_tainted() {
            report.reject(
                ViolationKind::TaintExfiltration,
                "bare export exposes exported secret variables",
                node_text(node, src),
            );
        }
    }

    fn branches(
        &self,
        node: Node<'_>,
        src: &str,
        env: &mut TaintEnv,
        report: &mut Report,
        input: Input,
    ) -> bool {
        let mut cursor = node.walk();
        let mut then_env = env.clone();
        let mut others: Option<TaintEnv> = None;
        let mut has_else = false;
        let mut output = false;
        let mut condition = true;
        for part in node.children(&mut cursor) {
            if part.kind() == "then" {
                condition = false;
                then_env = env.clone();
            }
            if !part.is_named() {
                continue;
            }
            if condition {
                self.walk(part, src, env, report, input, &[]);
            } else if matches!(part.kind(), "else_clause" | "elif_clause") {
                has_else |= part.kind() == "else_clause";
                let mut branch = env.clone();
                output |= self.children(part, src, &mut branch, report, input);
                others = Some(match others {
                    Some(acc) => acc.join(&branch),
                    None => branch,
                });
            } else {
                output |= self.walk(part, src, &mut then_env, report, input, &[]);
            }
        }
        if !has_else {
            then_env = then_env.join(env);
        }
        *env = match others {
            Some(other) => then_env.join(&other),
            None => then_env,
        };
        output
    }
}
