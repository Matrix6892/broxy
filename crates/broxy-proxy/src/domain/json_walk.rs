//! Structural JSON string-value walker with credential-field awareness and path-scoped
//! protocol-key exemptions (INV-3).

use super::error::ProxyError;
use super::json_node::JsonNode;

/// Semantic role of a visited JSON string value passed to the redaction callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonFieldRole {
    /// Value sits under a credential field name (`password`, `api_key`, `token`, ...).
    SensitiveCredential,
    /// General text value scanned by the streaming/whole secret & fingerprint engine.
    GeneralText,
}

const SENSITIVE_FIELD_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pin",
    "cvv",
    "cvc",
    "otp",
    "totp",
    "secret",
    "secret_key",
    "api_key",
    "apikey",
    "access_key",
    "access_token",
    "auth_token",
    "session_token",
    "csrf_token",
    "client_secret",
    "private_key",
    "token",
    "authorization",
    "bearer_token",
    "refresh_token",
];

/// Walks JSON bytes structurally:
/// - Passes [`JsonFieldRole::SensitiveCredential`] for credential fields (`password`, `api_key`, ...).
/// - Passes [`JsonFieldRole::GeneralText`] for all other non-protocol string values after decoding.
/// - Restricts protocol-key exemptions strictly to validated LLM API protocol paths.
pub fn redact_json_body<F>(body: &[u8], transform: &mut F) -> Result<Vec<u8>, ProxyError>
where
    F: FnMut(JsonFieldRole, &str) -> Result<String, ProxyError>,
{
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut value: JsonNode = serde_json::from_slice(body)
        .map_err(|err| ProxyError::InvalidHttp(format!("invalid JSON body: {err}")))?;
    walk(&mut value, &mut Vec::new(), &mut |value, path| {
        let role = if is_sensitive_field(path) {
            JsonFieldRole::SensitiveCredential
        } else {
            JsonFieldRole::GeneralText
        };
        match value {
            JsonNode::String(s) => *s = transform(role, s)?,
            JsonNode::Number(n) if role == JsonFieldRole::SensitiveCredential => {
                *value = JsonNode::String(transform(role, &n.to_string())?);
            }
            JsonNode::Number(_)
            | JsonNode::Null
            | JsonNode::Bool(_)
            | JsonNode::Array(_)
            | JsonNode::Object(_) => {}
        }
        Ok(())
    })?;
    serde_json::to_vec(&value).map_err(|err| ProxyError::InvalidHttp(err.to_string()))
}

/// Rehydrates JSON string values in a response payload using `transform`.
pub fn rehydrate_json_body<F>(body: &[u8], transform: &mut F) -> Result<Vec<u8>, ProxyError>
where
    F: FnMut(&str) -> Result<String, ProxyError>,
{
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let Ok(mut value) = serde_json::from_slice::<JsonNode>(body) else {
        return Ok(body.to_vec());
    };
    walk(&mut value, &mut Vec::new(), &mut |value, _path| {
        if let JsonNode::String(s) = value {
            *s = transform(s)?;
        }
        Ok(())
    })?;
    super::guard_json::rewrite(body, &value)
}

// None denotes an array element, so a literal object key "[]" cannot match it.
fn walk<'a>(
    value: &'a mut JsonNode,
    path: &mut Vec<Option<&'a str>>,
    visit: &mut impl FnMut(&mut JsonNode, &[Option<&str>]) -> Result<(), ProxyError>,
) -> Result<(), ProxyError> {
    match value {
        JsonNode::Array(items) => {
            path.push(None);
            for item in items {
                walk(item, path, visit)?;
            }
            path.pop();
        }
        JsonNode::Object(map) => {
            for (key, v) in map {
                path.push(Some(key));
                walk(v, path, visit)?;
                path.pop();
            }
        }
        JsonNode::String(s) if s.is_empty() || is_exempt_protocol_field(path, s) => {}
        JsonNode::String(_) | JsonNode::Number(_) => visit(value, path)?,
        JsonNode::Null | JsonNode::Bool(_) => {}
    }
    Ok(())
}

fn is_sensitive_field(path: &[Option<&str>]) -> bool {
    let Some(Some(last)) = path.last() else {
        return false;
    };
    let norm = normalize_field_name(last);
    SENSITIVE_FIELD_KEYS.contains(&norm.as_str())
}

fn normalize_field_name(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 2);
    for (idx, ch) in key.chars().enumerate() {
        if ch == '-' {
            out.push('_');
        } else if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

/// Exempts ONLY known LLM protocol metadata fields at validated paths with safe enum shapes.
fn is_exempt_protocol_field(path: &[Option<&str>], value: &str) -> bool {
    if value.len() > 64 || !value.bytes().all(|b| b.is_ascii_graphic() && b != b' ') {
        return false;
    }
    matches!(
        path,
        [Some("model")]
            | [Some("object")]
            | [Some("stop_reason")]
            | [Some("tool_choice")]
            | [Some("messages"), None, Some("role")]
            | [Some("choices"), None, Some("finish_reason")]
            | [Some("choices"), None, Some("delta"), Some("role")]
            | [Some("choices"), None, Some("message"), Some("role")]
            | [Some("content"), None, Some("type")]
            | [Some("messages"), None, Some("content"), None, Some("type")]
    )
}
