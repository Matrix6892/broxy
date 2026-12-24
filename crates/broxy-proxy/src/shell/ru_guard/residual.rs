//! Inspect the completed cloud body, after token aliases and any prompt insertion.
//! No redaction, handle resolution or logging is permitted during this pass.
use std::collections::HashSet;

use super::{ActorState, ProxyError, RedactSurface, Zeroizing};
use serde_json::Value;

#[derive(Clone, Copy)]
pub(in crate::shell) enum CloudFormat {
    Text,
    Json,
}

impl ActorState {
    pub(super) fn finish_body(
        &mut self,
        wire: Vec<u8>,
        surface: RedactSurface,
        format: CloudFormat,
        approved_visual: &HashSet<String>,
    ) -> Result<Vec<u8>, ProxyError> {
        if surface == RedactSurface::ContourResponse || !self.cfg.enabled.is_on() {
            return Ok(wire);
        }
        let mut body = Zeroizing::new(wire);
        self.check_wire(&body, format, approved_visual)?;
        Ok(std::mem::take(&mut *body))
    }

    pub(super) fn check_wire(
        &mut self,
        wire: &[u8],
        format: CloudFormat,
        approved_visual: &HashSet<String>,
    ) -> Result<(), ProxyError> {
        let now = self.clock.now_ms();
        format.inspect_with_exclusions(wire, approved_visual, |text| {
            match self.session.has_residual_pii(text, now) {
                Ok(false) => Ok(()),
                Ok(true) => Err(ProxyError::ResidualPii),
                Err(_) => Err(ProxyError::InvalidHttp(
                    "RU outbound check unavailable".into(),
                )),
            }
        })
    }
}

impl CloudFormat {
    pub(in crate::shell) fn inspect(
        self,
        wire: &[u8],
        check: impl FnMut(&str) -> Result<(), ProxyError>,
    ) -> Result<(), ProxyError> {
        let empty = HashSet::new();
        self.inspect_with_exclusions(wire, &empty, check)
    }

    pub(in crate::shell) fn inspect_with_exclusions(
        self,
        wire: &[u8],
        approved_visual: &HashSet<String>,
        mut check: impl FnMut(&str) -> Result<(), ProxyError>,
    ) -> Result<(), ProxyError> {
        let text = std::str::from_utf8(wire)
            .map_err(|_| ProxyError::InvalidHttp("invalid RU outbound encoding".into()))?;
        if matches!(self, Self::Json) && !approved_visual.is_empty() {
            let value: Value = serde_json::from_str(text)
                .map_err(|_| ProxyError::InvalidHttp("invalid RU outbound JSON".into()))?;
            let mut extra = Zeroizing::new(String::new());
            collect_json_text(&value, 0, approved_visual, &mut extra);
            if !extra.is_empty() {
                check(&extra)?;
            }
            return Ok(());
        }
        check(text)?;
        if matches!(self, Self::Json) && text.contains(['\\', '[']) {
            let value: Value = serde_json::from_str(text)
                .map_err(|_| ProxyError::InvalidHttp("invalid RU outbound JSON".into()))?;
            let mut extra = Zeroizing::new(String::new());
            collect_json_text(&value, 0, approved_visual, &mut extra);
            if !extra.is_empty() {
                check(&extra)?;
            }
        }
        Ok(())
    }
}

/// A provider sees decoded strings and can concatenate adjacent text parts.
/// Never join unrelated object fields or skip a non-text part between fragments.
fn collect_json_text(
    value: &Value,
    depth: usize,
    approved_visual: &HashSet<String>,
    out: &mut String,
) {
    match value {
        Value::String(text) => {
            if approved_visual.contains(text) {
                return;
            }
            collect_decoded(text, out);
            // Mirror the stringified tool arguments handled by transform_string_field.
            let trimmed = text.trim();
            if depth < 8
                && trimmed.starts_with(['{', '['])
                && let Ok(nested) = serde_json::from_str::<Value>(trimmed)
            {
                collect_json_text(&nested, depth + 1, approved_visual, out);
            }
        }
        Value::Object(fields) => {
            for (key, field) in fields {
                collect_decoded(key, out);
                collect_json_text(field, depth + 1, approved_visual, out);
            }
        }
        Value::Array(items) => {
            for run in items.split(|item| text_part(item).is_none()) {
                if run.len() > 1 {
                    for part in run.iter().filter_map(text_part) {
                        if !approved_visual.contains(part) {
                            out.push_str(part);
                        }
                    }
                    out.push('\0');
                }
            }
            for item in items {
                collect_json_text(item, depth + 1, approved_visual, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn text_part(value: &Value) -> Option<&str> {
    value.as_str().or_else(|| value.get("text")?.as_str())
}

fn collect_decoded(text: &str, out: &mut String) {
    // A Unicode escape can decode to an ordinary letter, digit or space.
    // Inspect the decoded string even when it contains no JSON metacharacters.
    out.push_str(text);
    out.push('\0');
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn also_checks_unicode_escapes_which_decode_to_plain_letters() -> Result<(), ProxyError> {
        for wire in [
            r#"{"x":"test\u0020residue"}"#,
            r#"{"test\u0020residue":0}"#,
            r#"{"arguments":"{\"x\":\"test\\u0020residue\"}"}"#,
        ] {
            let checked = CloudFormat::Json.inspect(wire.as_bytes(), |s| {
                if s.contains("test residue") {
                    Err(ProxyError::ResidualPii)
                } else {
                    Ok(())
                }
            });
            assert!(matches!(checked, Err(ProxyError::ResidualPii)));
        }
        Ok(())
    }
}
