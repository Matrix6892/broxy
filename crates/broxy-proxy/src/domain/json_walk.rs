//! Structural JSON string-value walker with credential-field awareness and path-scoped
//! protocol-key exemptions (INV-3).

use super::error::ProxyError;
use super::json_node::JsonNode;
use broxy_scanner::domain::fingerprint::{environment_marker, host_key, host_range, identity_key};

/// Semantic role of a visited JSON string value passed to the redaction callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonFieldRole {
    /// Value sits under a credential field name (`password`, `api_key`, `token`, ...).
    SensitiveCredential,
    /// Personal string in an identity field or a device record.
    PrivateIdentity,
    /// General text value scanned by the streaming/whole secret & fingerprint engine.
    GeneralText,
}

// Compare the same key across snake_case, kebab-case, camelCase and acronym casing.
const SENSITIVE_FIELD_KEYS: &[&str] = &[
    "password", "passwd", "passphrase", "passcode", "pin", "cvv", "cvc", "otp", "totp",
    "secret", "secretkey", "apikey", "xapikey", "accesskey", "accesstoken", "authtoken",
    "sessiontoken", "csrftoken", "clientsecret", "privatekey", "token", "authorization",
    "bearertoken", "refreshtoken", "signingkey", "webhooksecret", "bottoken", "cookie",
    "setcookie", "hmackey", "awssecretaccesskey",
];

/// Walks JSON bytes structurally:
/// - Passes [`JsonFieldRole::SensitiveCredential`] for credential fields (`password`, `api_key`, ...).
/// - Classifies personal strings with the immediate object's device markers.
/// - Passes other string values as general text after decoding.
/// - Scans protocol strings too. Protocol exemptions apply only on the return path.
pub fn redact_json_body<F>(body: &[u8], transform: &mut F) -> Result<Vec<u8>, ProxyError>
where
    F: FnMut(JsonFieldRole, &str) -> Result<String, ProxyError>,
{
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut value = super::guard_json::parse(body)?;
    let mut changed = false;
    scrub(&mut value, "", false, &mut |role, raw| {
        let safe = transform(role, raw)?;
        changed |= safe != raw;
        Ok(safe)
    })?;
    if !changed {
        return Ok(body.to_vec());
    }
    super::guard_json::scalars(body, &value)
}

fn scrub(
    value: &mut JsonNode,
    key: &str,
    device: bool,
    transform: &mut impl FnMut(JsonFieldRole, &str) -> Result<String, ProxyError>,
) -> Result<(), ProxyError> {
    match value {
        JsonNode::Array(items) => {
            for item in items {
                scrub(item, key, device, transform)?;
            }
        }
        JsonNode::Object(fields) => {
            let record = fields
                .iter()
                .any(|(k, v)| environment_marker(k, v.as_str()));
            for (field, child) in fields {
                // Renaming a key can collide with another property or change a tool schema.
                if (field.len() >= 20 || field.contains(['/', '\\', '.', '@', ':']))
                    && transform(JsonFieldRole::GeneralText, field)? != *field
                {
                    return Err(ProxyError::InvalidHttp("private JSON property name".into()));
                }
                scrub(child, field, record, transform)?;
            }
        }
        JsonNode::Null | JsonNode::Bool(_) => {}
        JsonNode::String(s) if s.is_empty() => {}
        JsonNode::String(_) | JsonNode::Number(_) => scrub_scalar(value, key, device, transform)?,
    }
    Ok(())
}

fn scrub_scalar(
    value: &mut JsonNode,
    key: &str,
    device: bool,
    transform: &mut impl FnMut(JsonFieldRole, &str) -> Result<String, ProxyError>,
) -> Result<(), ProxyError> {
    // Array members inherit their field. A nested object owns its own fields.
    let role = if is_sensitive_field(key) {
        JsonFieldRole::SensitiveCredential
    } else if identity_key(key) || device && key.eq_ignore_ascii_case("label") {
        JsonFieldRole::PrivateIdentity
    } else {
        JsonFieldRole::GeneralText
    };
    match value {
        JsonNode::String(s) if host_key(key) => {
            if let Some(range) = host_range(s) {
                let safe = transform(role, &s[range.clone()])?;
                s.replace_range(range, &safe);
            }
        }
        JsonNode::String(s) => *s = transform(role, s)?,
        JsonNode::Number(n) if role == JsonFieldRole::SensitiveCredential
            || role == JsonFieldRole::PrivateIdentity && (key.eq_ignore_ascii_case("phone")
                || key.eq_ignore_ascii_case("user") || key.to_ascii_lowercase().ends_with("id")) =>
        {
            *value = JsonNode::String(transform(role, &n.to_string())?);
        }
        JsonNode::Number(_)
        | JsonNode::Null
        | JsonNode::Bool(_)
        | JsonNode::Array(_)
        | JsonNode::Object(_) => {}
    }
    Ok(())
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
    restore(&mut value, &mut Vec::new(), transform)?;
    super::guard_json::rewrite(body, &value)
}

// None denotes an array element, so a literal object key "[]" cannot match it.
fn restore<'a>(
    value: &'a mut JsonNode,
    path: &mut Vec<Option<&'a str>>,
    transform: &mut impl FnMut(&str) -> Result<String, ProxyError>,
) -> Result<(), ProxyError> {
    match value {
        JsonNode::Array(items) => {
            path.push(None);
            for item in items {
                restore(item, path, transform)?;
            }
            path.pop();
        }
        JsonNode::Object(map) => {
            for (key, v) in map {
                path.push(Some(key));
                restore(v, path, transform)?;
                path.pop();
            }
        }
        JsonNode::String(s) if s.is_empty() || is_exempt_protocol_field(path, s) => {}
        JsonNode::String(s) => *s = transform(s)?,
        JsonNode::Number(_) | JsonNode::Null | JsonNode::Bool(_) => {}
    }
    Ok(())
}

pub(super) fn is_sensitive_field(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    SENSITIVE_FIELD_KEYS.contains(&normalized.as_str())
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
