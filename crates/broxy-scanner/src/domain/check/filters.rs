//! High-precision signal filters for block-only leak checks across Rust, JS/TS,
//! Python, YAML, dotenv, shell, and HTML repositories.

use super::super::patterns::DetectedSpan;

/// Returns true when a `RefKind::Secret` span is high-confidence enough to block a commit
/// (eliminating code expressions, JS object property chains, placeholders, and inline image data URIs).
pub(super) fn is_high_confidence_secret(text: &str, span: DetectedSpan) -> bool {
    let value = text.get(span.start..span.end).unwrap_or("");
    if value.is_empty() || inside_media_data_uri(text, span.start) {
        return false;
    }
    if span.context_start == span.start {
        return !is_non_secret_digest_alias(value);
    }
    let prefix = text.get(span.context_start..span.start).unwrap_or("");
    if prefix.ends_with(['"', '\'']) {
        return !is_placeholder_literal(value);
    }
    let lower_prefix = prefix.to_ascii_lowercase();
    if lower_prefix.starts_with("bearer ") || lower_prefix.starts_with("basic ") {
        return !looks_like_code_expr(value) && !is_placeholder_literal(value);
    }
    if prefix.ends_with('=') && !prefix.ends_with(" =") {
        return !looks_like_code_expr(value) && !is_placeholder_literal(value);
    }
    if prefix.ends_with(": ")
        && is_yaml_line_entry(text, span.context_start)
        && is_yaml_secret_value(value)
    {
        return true;
    }
    false
}

fn is_non_secret_digest_alias(value: &str) -> bool {
    value
        .strip_prefix("sha256-")
        .is_some_and(|tail| tail.len() < 16)
}

fn looks_like_code_expr(value: &str) -> bool {
    value.starts_with(':')
        || value.contains("::")
        || value.contains('(')
        || value.contains("...")
        || value.contains('`')
        || value.contains("?.")
        || value.ends_with('?')
}

fn is_placeholder_literal(value: &str) -> bool {
    if value.starts_with(['$', '<', '[']) || value.starts_with("{{") {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "changeme" | "placeholder" | "redacted" | "example" | "your_api_key" | "your-api-key"
    )
}

/// Only treat unquoted `key: value` as YAML/config when the key starts the line
/// (after optional indentation and `- ` list marker), never inside inline JS/TS `{ ... }` objects.
fn is_yaml_line_entry(text: &str, context_start: usize) -> bool {
    let line_start = text
        .get(..context_start)
        .and_then(|before| before.rfind('\n'))
        .map_or(0, |pos| pos + 1);
    let indent = text.get(line_start..context_start).unwrap_or("");
    let trimmed = indent.trim_start_matches([' ', '\t']);
    trimmed.is_empty() || trimmed == "-" || trimmed == "- "
}

fn is_yaml_secret_value(value: &str) -> bool {
    if value.len() < 8
        || looks_like_code_expr(value)
        || is_placeholder_literal(value)
        || value.ends_with([',', ';'])
        || is_dotted_identifier_chain(value)
        || value.starts_with("Option<")
        || value.starts_with("Result<")
        || value.starts_with("Vec<")
        || value.starts_with("HashMap<")
        || value.starts_with("Promise<")
        || value.starts_with("Optional<")
    {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "string"
            | "number"
            | "boolean"
            | "object"
            | "unknown"
            | "optional"
            | "nullable"
            | "required"
            | "undefined"
            | "disabled"
    ) {
        return false;
    }
    let has_digit_or_sym = value.bytes().any(|b| {
        b.is_ascii_digit()
            || matches!(
                b,
                b'!' | b'@' | b'#' | b'$' | b'%' | b'^' | b'*' | b'_' | b'-' | b'+' | b'/' | b'='
            )
    });
    let has_alpha = value.bytes().any(|b| b.is_ascii_alphabetic());
    (has_alpha && has_digit_or_sym) || value.len() >= 16
}

/// Rejects JS/TS/Python property chains like `letter.recipientToken` or `lib.current.token`.
fn is_dotted_identifier_chain(value: &str) -> bool {
    value.contains('.')
        && !value.contains("://")
        && value.split('.').all(|seg| {
            let mut bytes = seg.bytes();
            bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// Ignores random base64 substrings occurring inside inline HTML/CSS `data:image|font|audio|video/...;base64,` assets.
fn inside_media_data_uri(text: &str, span_start: usize) -> bool {
    let line_start = text
        .get(..span_start)
        .and_then(|before| before.rfind('\n'))
        .map_or(0, |pos| pos + 1);
    let prefix = text.get(line_start..span_start).unwrap_or("");
    let Some(pos) = prefix.rfind("data:") else {
        return false;
    };
    let tail = prefix.get(pos..).unwrap_or("");
    let is_media = tail.starts_with("data:image/")
        || tail.starts_with("data:font/")
        || tail.starts_with("data:audio/")
        || tail.starts_with("data:video/");
    is_media
        && tail.contains(";base64,")
        && !tail.contains(['"', '\'', ')', ' ', '\t'])
}
