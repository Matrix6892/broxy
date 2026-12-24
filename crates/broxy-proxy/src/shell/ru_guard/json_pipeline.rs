//! Structural JSON redaction walker for [`super::pipeline::ActorState`]:
//! validates attachments (`P0-02`), protocol keys (`P0-03`), numeric PII (`P0-03`),
//! dynamic object keys (`P0-03`), stringified JSON arguments (`P0-01`), and `SafePreserved`
//! domain values, plus idempotent cached `SYSTEM_PROMPT_PRIMER` injection (`P1-08`).

use broxy_medical::{QuasiIdDecision, scrub_clinical_json};
use broxy_ru_pii::{FieldClassification, classify_field_name, is_valid_safe_field_value};
use serde_json::{Map, Value, json};

use crate::domain::cloud_envelope::{is_untrusted_free_text_key, is_valid_llm_protocol_value};
use crate::domain::error::ProxyError;
use crate::domain::ru_guard::is_free_text_danger_key;

use super::envelope_walk::{
    current_utc_audit_day, detect_embedded_attachment, inject_cached_primer,
};
use super::pipeline::{ActorState, RedactSurface};
use super::visual_walk::{is_approved_visual_block, sanitize_json_visual_attachments};

impl ActorState {
    pub(super) fn redact_json(
        &mut self,
        body: &[u8],
        surface: RedactSurface,
    ) -> Result<Vec<u8>, ProxyError> {
        let mut value: Value = serde_json::from_slice(body)
            .map_err(|e| ProxyError::InvalidHttp(format!("invalid JSON body: {e}")))?;
        self.last_approved_visual_blobs.clear();
        if matches!(surface, RedactSurface::CloudEgress) {
            if let Some(visual_sock) = self.cfg.visual_socket.clone() {
                self.last_approved_visual_blobs =
                    sanitize_json_visual_attachments(self, &visual_sock, &mut value)?;
            } else if let Some(reason) = detect_embedded_attachment(&value) {
                return Err(ProxyError::InvalidHttp(format!(
                    "UNSUPPORTED_MEDIA:{reason}"
                )));
            }
        }
        if self.cfg.clinical_mode.is_on() {
            let anchor = self.next_episode_anchor()?;
            let raw_str = std::str::from_utf8(body)
                .map_err(|_| ProxyError::InvalidHttp("invalid UTF-8 JSON body".into()))?;
            let report = scrub_clinical_json(raw_str, anchor)
                .map_err(|e| ProxyError::InvalidHttp(format!("clinical scrub failed: {e}")))?;
            if matches!(report.risk.decision, QuasiIdDecision::Blocked) {
                return Err(ProxyError::InvalidHttp(
                    "blocked high-risk clinical quasi-identifier combination under 323-FZ / 152-FZ"
                        .into(),
                ));
            }
            value = serde_json::from_str(&report.scrubbed)
                .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        }
        let mut transformed = self.walk_json_value(&value, None, surface, 0)?;
        if matches!(surface, RedactSurface::CloudEgress) && self.cfg.wire_micro_tokens.is_on() {
            inject_cached_primer(&mut transformed);
        }
        self.flush_durable_audit();
        serde_json::to_vec(&transformed).map_err(|e| ProxyError::InvalidHttp(e.to_string()))
    }

    fn walk_json_value(
        &mut self,
        value: &Value,
        key: Option<&str>,
        surface: RedactSurface,
        depth: usize,
    ) -> Result<Value, ProxyError> {
        if depth > 48 {
            return Err(ProxyError::InvalidHttp(
                "JSON nesting exceeds safety limit".into(),
            ));
        }
        let now = self.clock.now_ms();
        let day = current_utc_audit_day()?;
        match value {
            Value::Object(map) => {
                if matches!(surface, RedactSurface::CloudEgress)
                    && is_approved_visual_block(map, &self.last_approved_visual_blobs)
                {
                    return self.walk_approved_visual_object(map, surface, depth);
                }
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    let safe_key = self.redact_object_key(k, now, day)?;
                    let next_v = self.walk_json_value(v, Some(k), surface, depth + 1)?;
                    out.insert(safe_key, next_v);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.walk_json_value(item, key, surface, depth + 1)?);
                }
                Ok(Value::Array(out))
            }
            Value::String(s) => {
                if s.is_empty() {
                    return Ok(Value::String(String::new()));
                }
                if matches!(surface, RedactSurface::CloudEgress)
                    && self.last_approved_visual_blobs.contains(s)
                {
                    return Ok(Value::String(s.clone()));
                }
                if matches!(surface, RedactSurface::CloudEgress)
                    && key.is_some_and(|k| is_valid_llm_protocol_value(k, s))
                {
                    return Ok(Value::String(s.clone()));
                }
                let masked = self.transform_string_field(s, key, surface, depth)?;
                Ok(Value::String(masked))
            }
            Value::Number(num) => self.transform_number_field(num, key, now, day),
            Value::Null | Value::Bool(_) => Ok(value.clone()),
        }
    }

    fn redact_object_key(
        &mut self,
        key: &str,
        now: u64,
        day: broxy_ru_pii::AuditDay,
    ) -> Result<String, ProxyError> {
        let masked = self
            .session
            .pseudonymize_for_cloud(key, now, day)
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        if masked.replacements > 0 && self.cfg.wire_micro_tokens.is_on() {
            return self.aliaser.encode(&masked.text);
        }
        Ok(masked.text)
    }

    fn transform_number_field(
        &mut self,
        num: &serde_json::Number,
        key: Option<&str>,
        now: u64,
        day: broxy_ru_pii::AuditDay,
    ) -> Result<Value, ProxyError> {
        let wrapped = if let Some(k) = key {
            self.session
                .pseudonymize_json(&json!({ k: num }), now, day)
                .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?
                .get(k)
                .cloned()
                .unwrap_or_else(|| Value::Number(num.clone()))
        } else {
            self.session
                .pseudonymize_json(&Value::Number(num.clone()), now, day)
                .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?
        };
        if let Value::String(tok) = wrapped {
            let wire = if self.cfg.wire_micro_tokens.is_on() {
                self.aliaser.encode(&tok)?
            } else {
                tok
            };
            return Ok(Value::String(wire));
        }
        Ok(wrapped)
    }

    fn transform_string_field(
        &mut self,
        raw: &str,
        key: Option<&str>,
        surface: RedactSurface,
        depth: usize,
    ) -> Result<String, ProxyError> {
        let now = self.clock.now_ms();
        if let Some(k) = key
            && let Some(handle) = self
                .session
                .pseudonymize_secret_field(k, raw, now)
                .map_err(|err| ProxyError::InvalidHttp(err.to_string()))?
        {
            // Secret handles must never acquire a rehydratable PII alias.
            return Ok(handle);
        }
        let trimmed = raw.trim();
        if depth < 8
            && ((trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']')))
            && let Ok(nested) = serde_json::from_str::<Value>(trimmed)
        {
            if matches!(surface, RedactSurface::CloudEgress)
                && let Some(reason) = detect_embedded_attachment(&nested)
            {
                return Err(ProxyError::InvalidHttp(format!(
                    "UNSUPPORTED_MEDIA:{reason}"
                )));
            }
            let walked = self.walk_json_value(&nested, None, surface, depth + 1)?;
            return serde_json::to_string(&walked)
                .map_err(|e| ProxyError::InvalidHttp(e.to_string()));
        }

        let day = current_utc_audit_day()?;
        let is_danger = match (surface, key) {
            (RedactSurface::CloudEgress, Some(k)) => is_untrusted_free_text_key(k),
            (RedactSurface::ContourResponse, Some(k)) => is_free_text_danger_key(k),
            (_, None) => false,
        };
        let stage1 = if is_danger {
            self.handle_free_text(raw, now)?
        } else if let Some(k) = key {
            match classify_field_name(k) {
                FieldClassification::SafePreserved(reason)
                    if is_valid_safe_field_value(reason, raw) =>
                {
                    raw.to_owned()
                }
                FieldClassification::Pii(_) => self.seal_named_pii(k, raw, now, day)?,
                FieldClassification::SafePreserved(_) | FieldClassification::Unknown => {
                    if matches!(surface, RedactSurface::CloudEgress) {
                        self.handle_free_text(raw, now)?
                    } else {
                        self.redact_plain_str(raw, now)?
                    }
                }
            }
        } else if matches!(surface, RedactSurface::CloudEgress) {
            self.handle_free_text(raw, now)?
        } else {
            self.redact_plain_str(raw, now)?
        };
        if self.cfg.wire_micro_tokens.is_on() {
            self.aliaser.encode(&stage1)
        } else {
            Ok(stage1)
        }
    }

    fn seal_named_pii(
        &mut self,
        key: &str,
        raw: &str,
        now: u64,
        day: broxy_ru_pii::AuditDay,
    ) -> Result<String, ProxyError> {
        let single = Value::Object(Map::from_iter([(
            key.to_owned(),
            Value::String(raw.to_owned()),
        )]));
        let masked_obj = self
            .session
            .pseudonymize_json(&single, now, day)
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        Ok(masked_obj
            .get(key)
            .and_then(Value::as_str)
            .map_or_else(|| raw.to_owned(), str::to_owned))
    }

    fn walk_approved_visual_object(
        &mut self,
        map: &Map<String, Value>,
        surface: RedactSurface,
        depth: usize,
    ) -> Result<Value, ProxyError> {
        let mut out = Map::with_capacity(map.len());
        for (k, v) in map {
            if matches!(
                k.as_str(),
                "type" | "image_url" | "file_data" | "source" | "inline_data" | "inlineData"
            ) {
                out.insert(k.clone(), v.clone());
            } else {
                let next_v = self.walk_json_value(v, Some(k), surface, depth + 1)?;
                out.insert(k.clone(), next_v);
            }
        }
        Ok(Value::Object(out))
    }
}
