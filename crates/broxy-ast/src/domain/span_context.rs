//! AST-backed shell syntactic context classifier for safe pass-by-reference handle binding.
//!
//! Uses `tree-sitter-bash` with a strict allowlist (never defaults unrecognized nodes to unquoted)
//! and rejects ambiguous backslash-escape boundaries before a handle so quotes inside `# comments`,
//! nested `$(...)`, backticks, escapes, heredocs, and malformed syntax are handled fail-closed.

use tree_sitter::{Node, Parser};

/// Syntactic position of a `{{ref:...}}` byte span inside a POSIX/Bash command string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellSpanContext {
    /// Inside a `# ...` shell comment; must be left untouched and never bound.
    Comment,
    /// Verified unquoted command-argument or assignment-value word position (including inside
    /// `$(...)`); safe to substitute as `"${BROXY_REF_N}"` (always one literal argument).
    UnquotedWord,
    /// Verified interior of a double-quoted `"..."` string; safe to substitute as `${BROXY_REF_N}`.
    DoubleQuoted,
    /// Verified interior of a single-quoted `'...'` raw string; safe to substitute as `'"${BROXY_REF_N}"'`.
    SingleQuoted,
    /// Unrecognized, executable-position, backslash-escaped, or unsupported shell syntax
    /// (`command_name`, redirects, backticks, heredocs, `$'...'`, `${...}`, arithmetic, parse error);
    /// caller must reject fail-closed.
    Unsupported,
}

/// Classifies each `(start, end)` byte span in `script` using the real `tree-sitter-bash` AST.
#[must_use]
pub fn classify_shell_spans(script: &str, spans: &[(usize, usize)]) -> Vec<ShellSpanContext> {
    if spans.is_empty() {
        return Vec::new();
    }
    let Some(masked) = build_masked_script(script, spans) else {
        return vec![ShellSpanContext::Unsupported; spans.len()];
    };
    let Some(tree) = parse_bash_tree(&masked) else {
        return vec![ShellSpanContext::Unsupported; spans.len()];
    };
    let root = tree.root_node();
    if root.has_error() {
        return vec![ShellSpanContext::Unsupported; spans.len()];
    }
    spans
        .iter()
        .map(|&(start, end)| classify_one(root, script, &masked, start, end))
        .collect()
}

fn build_masked_script(script: &str, spans: &[(usize, usize)]) -> Option<String> {
    let mut bytes = script.as_bytes().to_vec();
    for &(start, end) in spans {
        if start >= end
            || end > bytes.len()
            || !script.is_char_boundary(start)
            || !script.is_char_boundary(end)
        {
            return None;
        }
        let slice = bytes.get_mut(start..end)?;
        for (offset, slot) in slice.iter_mut().enumerate() {
            *slot = if offset == 0 { b'B' } else { b'X' };
        }
    }
    String::from_utf8(bytes).ok()
}

fn parse_bash_tree(script: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    let language: tree_sitter::Language = tree_sitter_bash::LANGUAGE.into();
    parser.set_language(&language).ok()?;
    parser.parse(script, None)
}

fn classify_one(
    root: Node<'_>,
    original: &str,
    masked: &str,
    start: usize,
    end: usize,
) -> ShellSpanContext {
    let Some(leaf) = root.descendant_for_byte_range(start, end) else {
        return ShellSpanContext::Unsupported;
    };
    if leaf.kind() == "comment" {
        return ShellSpanContext::Comment;
    }

    let local_ctx = match resolve_local_context(leaf, original, start, end) {
        Some(ctx) => ctx,
        None => return ShellSpanContext::Unsupported,
    };

    if !ancestors_are_safe(leaf, masked) {
        return ShellSpanContext::Unsupported;
    }
    local_ctx
}

/// Strict allowlist verifying the exact local syntactic slot of `leaf`.
/// Never defaults unknown node kinds to `UnquotedWord`.
fn resolve_local_context(
    leaf: Node<'_>,
    original: &str,
    start: usize,
    end: usize,
) -> Option<ShellSpanContext> {
    match leaf.kind() {
        "raw_string" => {
            if start > leaf.start_byte() && end < leaf.end_byte() && has_safe_value_container(leaf)
            {
                Some(ShellSpanContext::SingleQuoted)
            } else {
                None
            }
        }
        "string_content" | "string" => {
            let str_node = if leaf.kind() == "string" {
                leaf
            } else {
                leaf.parent()?
            };
            if str_node.kind() != "string"
                || start <= str_node.start_byte()
                || end >= str_node.end_byte()
                || has_odd_preceding_backslashes(original, start)
            {
                return None;
            }
            if has_safe_value_container(str_node) {
                Some(ShellSpanContext::DoubleQuoted)
            } else {
                None
            }
        }
        "word" => {
            if has_odd_preceding_backslashes(original, start) {
                return None;
            }
            if has_safe_value_container(leaf) {
                Some(ShellSpanContext::UnquotedWord)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Verifies that `node` sits directly inside a recognized argument/value container
/// (`command` argument, `variable_assignment` value, or `array` element), optionally via `concatenation`.
fn has_safe_value_container(node: Node<'_>) -> bool {
    let mut cur = node.parent();
    while let Some(parent) = cur {
        match parent.kind() {
            "concatenation" => {
                cur = parent.parent();
            }
            "command" | "variable_assignment" | "array" => return true,
            _ => return false,
        }
    }
    false
}

/// Walks all ancestors up to `program` and rejects any dangerous, executable, or unsupported
/// enclosing construct (including `command_name`, backticks, heredocs, `$'...'`, `${...}`, errors).
fn ancestors_are_safe(leaf: Node<'_>, masked: &str) -> bool {
    let mut cur = Some(leaf);
    while let Some(node) = cur {
        let kind = node.kind();
        if kind == "ERROR" || node.is_missing() {
            return false;
        }
        if kind == "command_substitution" {
            let text = masked.get(node.start_byte()..node.end_byte()).unwrap_or("");
            if !text.starts_with("$(") {
                return false;
            }
        } else if is_unsupported_ancestor(kind) {
            return false;
        }
        cur = node.parent();
    }
    true
}

fn has_odd_preceding_backslashes(script: &str, pos: usize) -> bool {
    let bytes = script.as_bytes();
    let mut count = 0usize;
    let mut idx = pos.min(bytes.len());
    while idx > 0 && bytes.get(idx - 1) == Some(&b'\\') {
        count += 1;
        idx -= 1;
    }
    count % 2 == 1
}

fn is_unsupported_ancestor(kind: &str) -> bool {
    matches!(
        kind,
        "command_name"
            | "variable_name"
            | "ansi_c_string"
            | "heredoc_body"
            | "heredoc_content"
            | "heredoc_redirect"
            | "heredoc_start"
            | "heredoc_end"
            | "file_redirect"
            | "herestring_redirect"
            | "arithmetic_expansion"
            | "c_style_for_statement"
            | "expansion"
            | "simple_expansion"
            | "function_definition"
            | "regex"
            | "extglob_pattern"
            | "brace_expression"
    )
}
