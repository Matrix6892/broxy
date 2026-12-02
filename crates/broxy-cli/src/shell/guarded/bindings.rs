//! Clean handle resolution for literal argv operands and POSIX-safe shell env bindings.

use super::super::endpoint::Endpoint;
use broxy_ast::{ShellSpanContext, classify_shell_spans};
use broxy_vault::extract_handles;
use std::ffi::OsString;

pub(super) type Bindings = Vec<(String, String)>;

pub(super) fn resolve_arg(word: &mut OsString, ep: &Endpoint) -> Result<bool, String> {
    let raw = word
        .to_str()
        .ok_or("command operands must be UTF-8 for AST inspection")?;
    let spans = extract_handles(raw);
    if spans.is_empty() {
        return Ok(false);
    }
    let mut out = String::new();
    let mut cursor = 0;
    for span in spans {
        out.push_str(raw.get(cursor..span.start).ok_or("invalid handle span")?);
        let resolved = ep.resolve(&span.handle)?;
        if resolved.contains('\0') {
            return Err("resolved argument contains NUL".into());
        }
        out.push_str(&resolved);
        cursor = span.end;
    }
    out.push_str(raw.get(cursor..).ok_or("invalid handle end")?);
    *word = out.into();
    Ok(true)
}

/// Resolves clean precision handles (`sha`, `hash`, `uuid`, `env`) via IPC into child `envp`
/// variables (`BROXY_REF_0`, ...) and substitutes POSIX-safe quoted expansions determined via the
/// real `tree-sitter-bash` AST so resolved bytes ALWAYS arrive as literal data with exact argument
/// boundaries and NEVER become shell syntax.
pub(super) fn bind_clean_refs_as_env(
    command: &str,
    ep: &Endpoint,
) -> Result<(String, Bindings), String> {
    let spans = extract_handles(command);
    if spans.is_empty() {
        return Ok((command.to_string(), Vec::new()));
    }

    let raw_ranges: Vec<(usize, usize)> = spans.iter().map(|s| (s.start, s.end)).collect();
    let contexts = classify_shell_spans(command, &raw_ranges);

    let mut env_bindings: Vec<(String, String)> = Vec::new();
    let mut out = String::with_capacity(command.len());
    let mut cursor = 0usize;

    for (span, ctx) in spans.into_iter().zip(contexts) {
        if let Some(prefix) = command.get(cursor..span.start) {
            out.push_str(prefix);
        }
        match ctx {
            ShellSpanContext::Comment => {
                if let Some(raw) = command.get(span.start..span.end) {
                    out.push_str(raw);
                }
                cursor = span.end;
                continue;
            }
            ShellSpanContext::Unsupported => {
                return Err(format!(
                    "refusing to expand handle `{}` in unsupported or ambiguous shell syntax context",
                    span.handle.as_str()
                ));
            }
            ShellSpanContext::UnquotedWord
            | ShellSpanContext::DoubleQuoted
            | ShellSpanContext::SingleQuoted => {}
        }

        let resolved = ep.resolve(&span.handle)?;
        if resolved.bytes().any(|b| b == 0) {
            return Err(
                "resolved handle contains NUL byte incompatible with POSIX argv/env".to_string(),
            );
        }
        let var_name = format!("BROXY_REF_{}", env_bindings.len());
        env_bindings.push((var_name.clone(), resolved));

        match ctx {
            ShellSpanContext::UnquotedWord => out.push_str(&format!("\"${{{var_name}}}\"")),
            ShellSpanContext::DoubleQuoted => out.push_str(&format!("${{{var_name}}}")),
            ShellSpanContext::SingleQuoted => out.push_str(&format!("'\"${{{var_name}}}\"'")),
            ShellSpanContext::Comment | ShellSpanContext::Unsupported => {}
        }
        cursor = span.end;
    }
    if let Some(tail) = command.get(cursor..) {
        out.push_str(tail);
    }
    Ok((out, env_bindings))
}
