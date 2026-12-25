//! Pure Sans-I/O closed-world cloud envelope predicates for frontier LLM providers
//! (OpenAI Chat/Responses, Anthropic Messages, Google Gemini, DeepSeek).
//!
//! Untyped JSON traversal lives in `shell::ru_guard::envelope_walk` to preserve P3 purity.

use broxy_ru_pii::{is_chart_of_accounts_code, is_document_date, is_vat_rate, scan_ru_pii};
use broxy_wire_opt::SYSTEM_PROMPT_PRIMER;

use crate::domain::ru_guard::{
    BLOCKED_GATE2_MARKER, DROPPED_FREE_TEXT_MARKER, is_free_text_danger_key,
};
use crate::domain::session_alias::parse_bounded_alias_at;

/// JSON object keys that denote multimodal/binary/file attachments forbidden in strict mode.
pub const ATTACHMENT_KEYS: &[&str] = &[
    "image_url",
    "inlinedata",
    "inline_data",
    "filedata",
    "file_data",
    "file_id",
    "file_url",
    "audio",
    "input_audio",
];

/// JSON `"type"` discriminator values denoting multimodal attachments.
pub const ATTACHMENT_TYPE_VALUES: &[&str] = &[
    "image",
    "image_url",
    "input_image",
    "document",
    "input_file",
    "file",
    "audio",
    "input_audio",
    "video",
];

const CLOUD_FREE_TEXT_KEYS: &[&str] = &[
    "content",
    "text",
    "prompt",
    "input",
    "instructions",
    "system",
    "arguments",
    "message",
    "summary",
    "body",
    "note",
    "notes",
];

/// Returns true when `key` is an untrusted natural-language surface (provider chat slot or
/// Russian business free-text danger key).
#[must_use]
pub fn is_untrusted_free_text_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    is_free_text_danger_key(key) || CLOUD_FREE_TEXT_KEYS.contains(&lower.as_str())
}

/// Returns true when `key` denotes a multimodal attachment block.
#[must_use]
pub fn is_attachment_key(key: &str) -> bool {
    ATTACHMENT_KEYS.contains(&key.to_ascii_lowercase().as_str())
}

/// Returns true when a JSON `"type"` value denotes a multimodal attachment.
#[must_use]
pub fn is_attachment_type(ty: &str) -> bool {
    ATTACHMENT_TYPE_VALUES.contains(&ty.to_ascii_lowercase().as_str())
}

/// Validates LLM protocol keys strictly by value grammar (`P0-03`).
#[must_use]
pub fn is_valid_llm_protocol_value(key: &str, value: &str) -> bool {
    let v = value.trim();
    match key {
        "role" => matches!(
            v,
            "system" | "developer" | "user" | "assistant" | "tool" | "model" | "function"
        ),
        "type" => {
            !v.is_empty()
                && v.len() <= 32
                && v.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                && !is_attachment_type(v)
        }
        "model" => {
            !v.is_empty()
                && v.len() <= 64
                && v.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && v.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
                })
                && scan_ru_pii(v).is_empty()
        }
        "object" | "finish_reason" | "stop_reason" | "tool_choice" => {
            !v.is_empty()
                && v.len() <= 32
                && v.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
        }
        _ => false,
    }
}

/// Returns true ONLY when `text` consists strictly of verified structured tokens (Broxy primer,
/// `@O1`/`@P1`/`@I1`/`@M1`/`@A1`/`@H1`, `{{ref:...}}`, numbers, dates, VAT, ICD-10, `T±Nd`,
/// `42y`/`>=90y`, chart-of-accounts, safe accounting/clinical enums).
/// Any unverified Russian or English natural-language prose returns `false`.
#[must_use]
pub fn is_strict_drop_safe_structured(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed == SYSTEM_PROMPT_PRIMER.trim()
        || trimmed == DROPPED_FREE_TEXT_MARKER
        || trimmed == BLOCKED_GATE2_MARKER
    {
        return true;
    }
    let stripped = strip_broxy_tokens(trimmed);
    for raw_tok in stripped.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | ':' | '{' | '}' | '[' | ']' | '(' | ')' | '=' | '|' | '"'
            )
    }) {
        let tok = raw_tok.trim();
        if tok.is_empty() || tok == "->" || tok == "-" {
            continue;
        }
        if !is_safe_structured_atom(tok) {
            return false;
        }
    }
    true
}

fn is_safe_structured_atom(tok: &str) -> bool {
    if is_number_or_ratio(tok)
        || is_vat_rate(tok)
        || is_chart_of_accounts_code(tok)
        || is_document_date(tok)
        || is_clinical_marker(tok)
    {
        return true;
    }
    matches!(
        tok,
        "true" | "false" | "null" | "RUB" | "RUR" | "USD" | "EUR" | "CNY" | "OK"
            | "Без" | "НДС" | "ОСНО" | "УСН" | "ИНН" | "КПП" | "ОГРН" | "СНИЛС" | "БИК"
            | "СчетДт" | "СчетКт" | "Сумма" | "Дата" | "СтавкаНДС" | "Контрагент"
            | "Posted" | "Sum" | "Amount" | "Date" | "VAT" | "Ref" | "Row" | "Status"
            | "Total" | "Delta" | "Code" | "Unit" | "Age" | "CRP" | "WBC" | "HB" | "ALT"
            | "AST" | "mg/L" | "g/L" | "mmol/L" | "U/L" | "mmHg"
            | "DROPPED_FREE_TEXT_NO_GATE2" | "BLOCKED_GATE2_FAIL_CLOSED"
    )
}

fn is_number_or_ratio(tok: &str) -> bool {
    let clean = tok.trim_end_matches(['%', '↑', '↓', '₽']);
    !clean.is_empty()
        && clean.bytes().any(|b| b.is_ascii_digit())
        && clean
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'/'))
}

fn is_clinical_marker(tok: &str) -> bool {
    if tok == ">=90y" {
        return true;
    }
    if let Some(rest) = tok.strip_prefix('T').and_then(|s| s.strip_suffix('d'))
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest
            .get(1..)
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }
    if let Some(age) = tok.strip_suffix('y')
        && !age.is_empty()
        && age.len() <= 2
        && age.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if let [b0, b1, b2, rest @ ..] = tok.as_bytes()
        && rest.len() <= 3
        && b0.is_ascii_uppercase()
        && b1.is_ascii_digit()
        && b2.is_ascii_digit()
    {
        return rest.is_empty()
            || (rest.first() == Some(&b'.')
                && rest
                    .get(1..)
                    .is_some_and(|d| !d.is_empty() && d.iter().all(u8::is_ascii_digit)));
    }
    false
}

fn strip_broxy_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'[')
            && let Some(end_rel) = text.get(i..).and_then(|s| s.find("}}]"))
            && text.get(i..i + end_rel).is_some_and(|s| s.contains(":{{ref:"))
        {
            out.push(' ');
            i += end_rel + 3;
            continue;
        }
        if text.get(i..).is_some_and(|s| s.starts_with("{{ref:"))
            && let Some(end_rel) = text.get(i..).and_then(|s| s.find("}}"))
        {
            out.push(' ');
            i += end_rel + 2;
            continue;
        }
        if bytes.get(i) == Some(&b'@')
            && let Some((consumed, _, _)) = parse_bounded_alias_at(text, i)
        {
            out.push(' ');
            i += consumed;
            continue;
        }
        let len = text
            .get(i..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        if let Some(ch) = text.get(i..i + len) {
            out.push_str(ch);
        }
        i += len;
    }
    out
}
