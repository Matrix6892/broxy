//! Structural JSON redaction walker for [`super::pipeline::ActorState`]:
//! validates attachments (`P0-02`), protocol keys (`P0-03`), numeric PII (`P0-03`),
//! dynamic object keys (`P0-03`), stringified JSON arguments (`P0-01`), and `SafePreserved`
//! domain values, plus idempotent cached `SYSTEM_PROMPT_PRIMER` injection (`P1-08`).

use std::collections::HashSet;

use broxy_medical::{QuasiIdDecision, scrub_clinical_json};
use broxy_ru_pii::{FieldClassification, classify_field_name, is_valid_safe_field_value};
use serde_json::{Map, Value, json};

use crate::domain::cloud_envelope::{is_untrusted_free_text_key, is_valid_llm_protocol_value};
use crate::domain::error::ProxyError;
use crate::domain::ru_guard::is_free_text_danger_key;
use crate::domain::visual_proto::VisualReplyContext;

use super::envelope_walk::{
    current_utc_audit_day, inject_cached_primer, parse_unique_json_value,
};
use super::pipeline::{ActorState, RedactSurface};
use super::visual_policy::{
    MAX_EMBEDDED_JSON_DEPTH, detect_embedded_attachment, detect_unapproved_attachment,
    is_approved_visual_field, is_approved_visual_type_for_object, is_embedded_json_container,
    restore_stashed_strings, stash_approved_visual_strings,
};
use super::visual_walk::sanitize_json_visual_attachments;

impl ActorState {
    pub(super) fn redact_json(
        &mut self,
        body: &[u8],
        surface: RedactSurface,
        pre_approved: Option<HashSet<String>>,
    ) -> Result<(Vec<u8>, HashSet<String>, VisualReplyContext), ProxyError> {
        let mut value = parse_unique_json_value(body)?;
        let mut approved_visual = HashSet::new();
        let mut visual_ctx = VisualReplyContext::default();
        if matches!(surface, RedactSurface::CloudEgress) {
            if let Some(approved) = pre_approved {
                if let Some(reason) = detect_unapproved_attachment(&value, &approved) {
                    return Err(ProxyError::InvalidHttp(format!("UNSUPPORTED_MEDIA:{reason}")));
                }
                approved_visual = approved;
            } else if let Some(visual_sock) = self.cfg.visual_socket.clone() {
                (approved_visual, visual_ctx) =
                    sanitize_json_visual_attachments(self.cfg.visual_timeout_ms, &visual_sock, &mut value)?;
            } else if let Some(reason) = detect_embedded_attachment(&value) {
                return Err(ProxyError::InvalidHttp(format!("UNSUPPORTED_MEDIA:{reason}")));
            }
        }
        if self.cfg.clinical_mode.is_on() {
            value = self.scrub_clinical_preserving_visual(value, &approved_visual)?;
        }
        let mut transformed = self.walk_json_value(&value, None, surface, 0, &approved_visual)?;
        if matches!(surface, RedactSurface::CloudEgress)
            && let Some(reason) = detect_unapproved_attachment(&transformed, &approved_visual)
        {
            return Err(ProxyError::InvalidHttp(format!(
                "UNSUPPORTED_MEDIA:{reason}"
            )));
        }
        if matches!(surface, RedactSurface::CloudEgress) && self.cfg.wire_micro_tokens.is_on() {
            inject_cached_primer(&mut transformed);
        }
        self.flush_durable_audit();
        let wire =
            serde_json::to_vec(&transformed).map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        Ok((wire, approved_visual, visual_ctx))
    }

    fn scrub_clinical_preserving_visual(
        &mut self,
        mut value: Value,
        approved_visual: &HashSet<String>,
    ) -> Result<Value, ProxyError> {
        let anchor = self.next_episode_anchor()?;
        let stashed = if approved_visual.is_empty() {
            Vec::new()
        } else {
            stash_approved_visual_strings(&mut value, approved_visual)
        };
        let sanitized_str = serde_json::to_string(&value)
            .map_err(|e| ProxyError::InvalidHttp(format!("clinical json encode failed: {e}")))?;
        let report = scrub_clinical_json(&sanitized_str, anchor)
            .map_err(|e| ProxyError::InvalidHttp(format!("clinical scrub failed: {e}")))?;
        if matches!(report.risk.decision, QuasiIdDecision::Blocked) {
            return Err(ProxyError::InvalidHttp(
                "blocked high-risk clinical quasi-identifier combination under 323-FZ / 152-FZ"
                    .into(),
            ));
        }
        let mut scrubbed: Value = serde_json::from_str(&report.scrubbed)
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        if !stashed.is_empty() {
            restore_stashed_strings(&mut scrubbed, &stashed);
        }
        Ok(scrubbed)
    }

    fn walk_json_value(
        &mut self,
        value: &Value,
        key: Option<&str>,
        surface: RedactSurface,
        depth: usize,
        approved_visual: &HashSet<String>,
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
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    if matches!(surface, RedactSurface::CloudEgress) && !approved_visual.is_empty()
                    {
                        if k == "type" && is_approved_visual_type_for_object(map, approved_visual) {
                            out.insert(k.clone(), v.clone());
                            continue;
                        }
                        if is_approved_visual_field(map, k, v, approved_visual) {
                            let preserved = self.preserve_approved_visual_field(
                                k,
                                v,
                                surface,
                                depth,
                                approved_visual,
                            )?;
                            out.insert(k.clone(), preserved);
                            continue;
                        }
                    }
                    let safe_key = self.redact_object_key(k, now, day)?;
                    let next_v =
                        self.walk_json_value(v, Some(k), surface, depth + 1, approved_visual)?;
                    out.insert(safe_key, next_v);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.walk_json_value(
                        item,
                        key,
                        surface,
                        depth + 1,
                        approved_visual,
                    )?);
                }
                Ok(Value::Array(out))
            }
            Value::String(s) => {
                if s.is_empty() {
                    return Ok(Value::String(String::new()));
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

    fn preserve_approved_visual_field(
        &mut self,
        key: &str,
        val: &Value,
        surface: RedactSurface,
        depth: usize,
        approved_visual: &HashSet<String>,
    ) -> Result<Value, ProxyError> {
        if key == "image_url"
            && let Some(obj) = val.as_object()
        {
            let mut out = Map::with_capacity(obj.len());
            for (ik, iv) in obj {
                if ik == "url"
                    || (ik == "detail"
                        && iv
                            .as_str()
                            .is_some_and(|d| matches!(d, "low" | "high" | "auto")))
                {
                    out.insert(ik.clone(), iv.clone());
                } else {
                    let walked =
                        self.walk_json_value(iv, Some(ik), surface, depth + 1, approved_visual)?;
                    out.insert(ik.clone(), walked);
                }
            }
            return Ok(Value::Object(out));
        }
        Ok(val.clone())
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
            return Ok(handle);
        }
        let trimmed = raw.trim();
        if is_embedded_json_container(trimmed) && serde_json::from_str::<Value>(trimmed).is_ok() {
            if depth >= MAX_EMBEDDED_JSON_DEPTH {
                let msg = if matches!(surface, RedactSurface::CloudEgress) {
                    "UNSUPPORTED_MEDIA:embedded JSON nesting exceeds safety limit"
                } else {
                    "embedded JSON nesting exceeds safety limit"
                };
                return Err(ProxyError::InvalidHttp(msg.into()));
            }
            let nested = parse_unique_json_value(trimmed.as_bytes())?;
            if matches!(surface, RedactSurface::CloudEgress)
                && let Some(reason) = detect_embedded_attachment(&nested)
            {
                return Err(ProxyError::InvalidHttp(format!("UNSUPPORTED_MEDIA:{reason}")));
            }
            let no_visual = HashSet::new();
            let walked = self.walk_json_value(&nested, None, surface, depth + 1, &no_visual)?;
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
}
