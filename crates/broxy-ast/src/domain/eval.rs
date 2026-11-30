//! Symbolic Bash words and the environment carried between statements.

use broxy_vault::is_tainted_text;
mod environment;
pub use environment::TaintEnv;
use tree_sitter::Node;

/// Public view of a variable binding.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BindingState {
    pub value: Option<String>,
    pub tainted: bool,
    pub exported: bool,
}

/// A branch can lose a word's identity without losing evidence of a secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct WordValue {
    pub kind: WordKind,
    pub taint: TaintState,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum WordKind {
    Literal(String),
    Symbolic(ProtectedSymbol),
    #[default]
    Unknown,
}

/// Literal suffix under a root whose absolute location is unavailable to the guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ProtectedSymbol {
    Home(String),
    Cwd(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum TaintState {
    #[default]
    Clean,
    Tainted,
}

impl TaintState {
    fn including(self, tainted: bool) -> Self {
        if tainted { Self::Tainted } else { self }
    }
}

impl WordKind {
    pub fn from_literal(text: Option<&str>) -> Self {
        text.map_or(Self::Unknown, |s| Self::Literal(s.to_owned()))
    }

    pub fn literal(&self) -> Option<&str> {
        match self {
            Self::Literal(text) => Some(text),
            Self::Symbolic(_) | Self::Unknown => None,
        }
    }

    pub fn path_suffix(&self) -> Option<&str> {
        match self {
            Self::Literal(s)
            | Self::Symbolic(ProtectedSymbol::Home(s) | ProtectedSymbol::Cwd(s)) => Some(s),
            Self::Unknown => None,
        }
    }

    fn append(&mut self, suffix: Self) {
        match (&mut *self, suffix) {
            (_, Self::Literal(s)) if s.is_empty() => {}
            (Self::Literal(prefix), suffix) if prefix.is_empty() => *self = suffix,
            (Self::Literal(prefix), Self::Literal(s)) => prefix.push_str(&s),
            (
                Self::Symbolic(ProtectedSymbol::Home(tail) | ProtectedSymbol::Cwd(tail)),
                Self::Literal(s),
            ) if !tail.is_empty() || s.starts_with('/') => tail.push_str(&s),
            _ => *self = Self::Unknown,
        }
    }
}

impl WordValue {
    fn literal(text: String) -> Self {
        let taint = TaintState::Clean.including(is_tainted_text(&text));
        Self {
            kind: WordKind::Literal(text),
            taint,
        }
    }

    fn implicit(name: &str) -> Self {
        let kind = match name {
            "HOME" => WordKind::Symbolic(ProtectedSymbol::Home(String::new())),
            "PWD" => WordKind::Symbolic(ProtectedSymbol::Cwd(String::new())),
            _ => WordKind::Unknown,
        };
        Self {
            kind,
            taint: TaintState::Clean,
        }
    }

    fn join(&self, other: &Self) -> Self {
        let kind = if self.kind == other.kind {
            self.kind.clone()
        } else {
            WordKind::Unknown
        };
        Self {
            kind,
            taint: self.taint.including(other.taint == TaintState::Tainted),
        }
    }
}

/// Public evaluation result, including shell-specific source information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalWord {
    pub resolved: Option<String>,
    pub tainted: bool,
    pub has_command_sub: bool,
    pub has_process_sub: bool,
    pub raw: String,
}

#[derive(Default)]
pub(super) struct Word {
    pub value: WordValue,
    pub raw: String,
    has_command_sub: bool,
    pub has_process_sub: bool,
}

impl Word {
    pub fn literal_argument(text: &str) -> Self {
        Self {
            value: WordValue::literal(text.to_owned()),
            raw: text.to_owned(),
            ..Self::default()
        }
    }

    pub fn literal(&self) -> Option<&str> {
        self.value.kind.literal()
    }

    pub fn spelling(&self) -> &str {
        self.literal().unwrap_or(&self.raw)
    }

    pub fn tainted(&self) -> bool {
        self.value.taint == TaintState::Tainted
    }

    fn append(&mut self, part: Self) {
        self.value.taint = self.value.taint.including(part.tainted());
        self.value.kind.append(part.value.kind);
        self.has_command_sub |= part.has_command_sub;
        self.has_process_sub |= part.has_process_sub;
    }
}

#[must_use]
pub fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.byte_range()).unwrap_or("")
}

/// Evaluates a Bash word. Each nested substitution is visited once.
pub fn eval_word<F>(node: Node<'_>, src: &str, env: &TaintEnv, inspect_nested: &mut F) -> EvalWord
where
    F: FnMut(Node<'_>) -> bool,
{
    let word = evaluate(node, src, env, inspect_nested);
    EvalWord {
        tainted: word.tainted(),
        has_command_sub: word.has_command_sub,
        has_process_sub: word.has_process_sub,
        raw: word.raw,
        resolved: match word.value.kind {
            WordKind::Literal(text) => Some(text),
            WordKind::Symbolic(_) | WordKind::Unknown => None,
        },
    }
}

pub(super) fn evaluate<F>(node: Node<'_>, src: &str, env: &TaintEnv, inspect: &mut F) -> Word
where
    F: FnMut(Node<'_>) -> bool,
{
    let raw = node_text(node, src);
    let mut word = Word::default();
    let kind = match node.kind() {
        "raw_string" => WordKind::Literal(
            raw.strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(raw)
                .to_owned(),
        ),
        "ansi_c_string" => {
            let inner = raw
                .strip_prefix("$'")
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(raw);
            decode_ansi_c_escapes(inner).map_or(WordKind::Unknown, WordKind::Literal)
        }
        "string_content" => WordKind::Literal(unescape(raw, Quoting::Double)),
        "simple_expansion" | "expansion" => {
            let name = extract_var_name(node, src, raw);
            word.value = env.lookup(&name);
            if node.kind() == "simple_expansion" || raw == format!("${{{name}}}") {
                word.value.kind
            } else {
                let parts = evaluate_parts(node, src, env, inspect);
                let indirect = raw.starts_with("${!") && env.has_any_tainted();
                word.value.taint = word.value.taint.including(parts.tainted() || indirect);
                word.has_command_sub = parts.has_command_sub;
                word.has_process_sub = parts.has_process_sub;
                WordKind::Unknown
            }
        }
        "string" | "concatenation" | "heredoc_body" => {
            word = evaluate_parts(node, src, env, inspect);
            word.value.kind
        }
        "command_substitution"
        | "process_substitution"
        | "arithmetic_expansion"
        | "brace_expression"
        | "translated_string" => {
            word.has_command_sub = node.kind() == "command_substitution";
            word.has_process_sub = node.kind() == "process_substitution";
            word.value.taint = word.value.taint.including(inspect(node));
            WordKind::Unknown
        }
        _ => WordKind::Literal(unescape(raw, Quoting::Bare)),
    };
    let tainted = is_tainted_text(raw) || kind.literal().is_some_and(is_tainted_text);
    word.value = WordValue {
        kind,
        taint: word.value.taint.including(tainted),
    };
    word.raw = raw.to_owned();
    word
}

fn evaluate_parts<F>(node: Node<'_>, src: &str, env: &TaintEnv, inspect: &mut F) -> Word
where
    F: FnMut(Node<'_>) -> bool,
{
    let mut word = Word::literal_argument("");
    let mut cursor = node.walk();
    for part in node.named_children(&mut cursor) {
        word.append(evaluate(part, src, env, inspect));
    }
    word
}

fn extract_var_name(node: Node<'_>, src: &str, raw: &str) -> String {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "variable_name" {
            return node_text(child, src).to_string();
        }
    }
    raw.trim_start_matches(['$', '{'])
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

enum Quoting {
    Bare,
    Double,
}

fn unescape(raw: &str, quoting: Quoting) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(next) = chars.next() else {
            break;
        };
        if next == '\n' {
            continue;
        }
        if matches!(quoting, Quoting::Double) && !matches!(next, '"' | '\\' | '$' | '`') {
            out.push('\\');
        }
        out.push(next);
    }
    out
}

fn decode_ansi_c_escapes(raw: &str) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes().peekable();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let byte = match bytes.next()? {
            b'n' => b'\n',
            b't' => b'\t',
            b'r' => b'\r',
            b'x' => {
                let mut value = None;
                for _ in 0..2 {
                    let Some(digit) = bytes.next_if(u8::is_ascii_hexdigit) else {
                        break;
                    };
                    let nibble = u8::try_from(char::from(digit).to_digit(16)?).ok()?;
                    value = Some(value.unwrap_or(0) * 16 + nibble);
                }
                value.unwrap_or(b'x')
            }
            escaped @ (b'\\' | b'\'' | b'"') => escaped,
            // Octal, Unicode and control escapes are unresolved until modeled.
            _ => return None,
        };
        if byte == 0 {
            break;
        } // Bash strings end at a NUL.
        out.push(byte);
    }
    String::from_utf8(out).ok()
}
