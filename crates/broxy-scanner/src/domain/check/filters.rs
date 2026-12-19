//! High-precision signal filters for block-only leak checks across Rust, JS/TS,
//! Python, YAML, dotenv, shell, and HTML repositories.

use super::super::patterns::DetectedSpan;

/// Returns true when a `RefKind::Secret` span is high-confidence enough to block a commit
/// (eliminating code expressions, JS object property chains, placeholders, and inline media assets).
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
        return !is_complete_placeholder(value);
    }
    let lower_prefix = prefix.to_ascii_lowercase();
    if lower_prefix.starts_with("bearer ") || lower_prefix.starts_with("basic ") {
        return !looks_like_code_expr(value) && !is_complete_placeholder(value);
    }
    let trimmed_prefix = prefix.trim_end_matches([' ', '\t']);
    if trimmed_prefix.ends_with('=') {
        let tight = prefix.ends_with('=');
        return !looks_like_code_expr(value)
            && !is_complete_placeholder(value)
            && !is_dotted_identifier_chain(value)
            && (tight || is_config_secret_value(value));
    }
    trimmed_prefix.ends_with(':')
        && prefix.len() > trimmed_prefix.len()
        && is_yaml_line_entry(text, span.context_start)
        && is_config_secret_value(value)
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

/// Matches only complete template/placeholder forms so real secrets starting with `$` or `[`
/// (such as bcrypt hashes `$2b$12$...` or passwords `$Pass99!` / `[Secr3t!]`) are never ignored.
fn is_complete_placeholder(value: &str) -> bool {
    if value.starts_with("${") && value.ends_with('}') {
        return true;
    }
    if value.starts_with("{{") && value.ends_with("}}") {
        return true;
    }
    if value.starts_with('<')
        && (value.ends_with('>') || value.bytes().skip(1).all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-')))
    {
        return true;
    }
    if let Some(rest) = value.strip_prefix('$') {
        let ident = rest.split('/').next().unwrap_or("");
        if !ident.is_empty()
            && ident
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'.' | b'-'))
        {
            return true;
        }
    }
    if let Some(inner) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && !inner.is_empty()
        && inner
            .bytes()
            .all(|b| b.is_ascii_uppercase() || matches!(b, b'_' | b'-' | b' '))
    {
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

fn is_config_secret_value(value: &str) -> bool {
    if value.len() < 8
        || looks_like_code_expr(value)
        || is_complete_placeholder(value)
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

/// Ignores random base64 substrings ONLY while strictly inside a valid Base64 payload of
/// `data:image|font|audio|video/...;base64,`. Any non-Base64 terminator ends the media URI.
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
    if !is_media {
        return false;
    }
    let Some((_, payload)) = tail.split_once(";base64,") else {
        return false;
    };
    payload
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}
