//! Interpret a redirect's own operator and destination. In the pinned grammar,
//! later command arguments can share the same `destination` field as the path.

use super::{AstGuard, Effect, Input, Report, TaintEnv, ViolationKind, Word, node_text};
use tree_sitter::Node;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RedirectKind {
    Read,
    Write,
    Append,
    ReadWrite,
    DupFd,
    HereDoc,
    HereString,
}

impl RedirectKind {
    fn operator(token: &str) -> Option<Self> {
        match token {
            "<" => Some(Self::Read),
            ">" | ">|" | "&>" => Some(Self::Write),
            ">>" | "&>>" => Some(Self::Append),
            "<>" => Some(Self::ReadWrite),
            "<&" | ">&" | "<&-" | ">&-" => Some(Self::DupFd),
            "<<" | "<<-" => Some(Self::HereDoc),
            "<<<" => Some(Self::HereString),
            _ => None,
        }
    }

    pub fn is_redirect(node: Node<'_>) -> bool {
        matches!(
            node.kind(),
            "file_redirect" | "herestring_redirect" | "heredoc_redirect"
        )
    }
}

pub(super) struct Io {
    pub input: Input,
    pub file_output: bool,
    pub extra: Vec<Word>,
}

impl Io {
    pub fn new(input: Input) -> Self {
        Self {
            input,
            file_output: false,
            extra: Vec::new(),
        }
    }

    fn receive(&mut self, word: Word) {
        if word.tainted() {
            self.input = match self.input {
                Input::Pipe(_) => Input::Pipe(true),
                Input::Direct(_) => Input::Direct(true),
            };
        }
    }
}

impl AstGuard {
    pub(super) fn redirect(
        &self,
        node: Node<'_>,
        src: &str,
        env: &TaintEnv,
        report: &mut Report,
        io: &mut Io,
    ) {
        let mut cursor = node.walk();
        let op = node.children(&mut cursor).find(|n| !n.is_named());
        let token = op.map_or("", |n| node_text(n, src));
        let Some(kind) = RedirectKind::operator(token) else {
            report.reject(
                ViolationKind::ParseFailure,
                "unrecognized redirect operator",
                node_text(node, src),
            );
            return;
        };
        if node.kind() != "file_redirect" {
            for child in node.named_children(&mut cursor) {
                if Self::is_input_body(kind, child) {
                    io.receive(self.word(child, src, env, report));
                } else if RedirectKind::is_redirect(child) {
                    self.redirect(child, src, env, report, io);
                }
            }
            for arg in node.children_by_field_name("argument", &mut cursor) {
                io.extra.push(self.word(arg, src, env, report));
            }
            return;
        }
        let mut dests = node.children_by_field_name("destination", &mut cursor);
        if !token.ends_with('-')
            && let Some(dest) = dests.next()
        {
            let word = self.word(dest, src, env, report);
            let path = word.spelling().trim_matches(['"', '\'']);
            let network = path.starts_with("/dev/tcp/") || path.starts_with("/dev/udp/");
            let file_alias = token == ">&"
                && node.child_by_field_name("descriptor").is_none()
                && !word.literal().is_some_and(is_fd);
            let effect = match kind {
                RedirectKind::DupFd if !file_alias => None,
                RedirectKind::Read => Some(Effect::Read(word.value.kind)),
                RedirectKind::ReadWrite
                | RedirectKind::Write
                | RedirectKind::Append
                | RedirectKind::DupFd => {
                    io.file_output = true;
                    Some(Effect::write(word.value.kind))
                }
                RedirectKind::HereString => {
                    io.receive(word);
                    None
                }
                RedirectKind::HereDoc => None,
            };
            if let Some(open) = effect {
                self.apply(
                    vec![if network { Effect::NetworkOpen } else { open }],
                    ("redirection", node_text(node, src)),
                    &[],
                    env,
                    false,
                    report,
                );
            }
        }
        for arg in dests {
            io.extra.push(self.word(arg, src, env, report));
        }
    }

    fn is_input_body(kind: RedirectKind, node: Node<'_>) -> bool {
        node.kind() == "heredoc_body"
            || (kind == RedirectKind::HereString && node.kind() != "file_descriptor")
    }
}

fn is_fd(s: &str) -> bool {
    let fd = s.strip_suffix('-').unwrap_or(s);
    s == "-" || (!fd.is_empty() && fd.bytes().all(|b| b.is_ascii_digit()))
}
