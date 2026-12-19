//! Live RU-152FZ / 323-ФЗ redaction pipeline, Gate-2 `0600` Unix-socket verifier,
//! and strictly sink-bound local rehydration inside [`super::RuGuardActor`].

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use broxy_medical::{QuasiIdDecision, TimelineAnchor, scrub_clinical_json, scrub_semd_xml};
use broxy_ru_pii::{
    AuditDay, DecodedInput, FieldClassification, RuPiiSession, classify_field_name, decode_bytes,
};
use broxy_vault::{MonotonicClock, SinkId};
use serde_json::{Map, Value, json};

use crate::domain::error::ProxyError;
use crate::domain::json_walk::rehydrate_json_body;
use crate::domain::ru_guard::{
    BLOCKED_GATE2_MARKER, DROPPED_FREE_TEXT_MARKER, FreeTextGuardMode, Gate2Decision,
    RuGuardConfig, SessionTokenAliaser, is_free_text_danger_key, verify_gate2_response,
};

pub(super) struct ActorState {
    pub(super) session: RuPiiSession,
    pub(super) aliaser: SessionTokenAliaser,
    pub(super) cfg: RuGuardConfig,
    pub(super) clock: MonotonicClock,
    pub(super) day: AuditDay,
    pub(super) anchor: TimelineAnchor,
}

impl ActorState {
    pub(super) fn audit_json(&self) -> Result<String, ProxyError> {
        serde_json::to_string(&self.session.audit_report())
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))
    }

    pub(super) fn redact_json(&mut self, body: &[u8]) -> Result<Vec<u8>, ProxyError> {
        let mut value: Value = serde_json::from_slice(body)
            .map_err(|e| ProxyError::InvalidHttp(format!("invalid JSON body: {e}")))?;
        if self.cfg.clinical_mode.is_on() {
            let raw_str = std::str::from_utf8(body)
                .map_err(|_| ProxyError::InvalidHttp("invalid UTF-8 JSON body".into()))?;
            let report = scrub_clinical_json(raw_str, self.anchor)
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
        let transformed = self.walk_json_value(&value, None)?;
        serde_json::to_vec(&transformed).map_err(|e| ProxyError::InvalidHttp(e.to_string()))
    }

    fn walk_json_value(&mut self, value: &Value, key: Option<&str>) -> Result<Value, ProxyError> {
        match value {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), self.walk_json_value(v, Some(k))?);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.walk_json_value(item, key)?);
                }
                Ok(Value::Array(out))
            }
            Value::String(s) => {
                if s.is_empty() || key.is_some_and(is_llm_protocol_key) {
                    return Ok(Value::String(s.clone()));
                }
                let masked = self.transform_string_field(s, key)?;
                Ok(Value::String(masked))
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => Ok(value.clone()),
        }
    }

    fn transform_string_field(&mut self, raw: &str, key: Option<&str>) -> Result<String, ProxyError> {
        let now = self.clock.now_ms();
        let stage1 = if let Some(k) = key {
            if is_free_text_danger_key(k) {
                self.handle_free_text(raw, now)?
            } else {
                match classify_field_name(k) {
                    FieldClassification::SafePreserved(_) => raw.to_owned(),
                    FieldClassification::Pii(_) => {
                        let single = Value::Object(Map::from_iter([(
                            k.to_owned(),
                            Value::String(raw.to_owned()),
                        )]));
                        let masked_obj = self
                            .session
                            .pseudonymize_json(&single, now, self.day)
                            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
                        masked_obj
                            .get(k)
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .unwrap_or_else(|| raw.to_owned())
                    }
                    FieldClassification::Unknown => self.redact_plain_str(raw, now)?,
                }
            }
        } else {
            self.redact_plain_str(raw, now)?
        };
        if self.cfg.wire_micro_tokens.is_on() {
            Ok(self.aliaser.encode(&stage1))
        } else {
            Ok(stage1)
        }
    }

    fn handle_free_text(&mut self, raw: &str, now: u64) -> Result<String, ProxyError> {
        match self.cfg.free_text.clone() {
            FreeTextGuardMode::StrictDrop => Ok(DROPPED_FREE_TEXT_MARKER.to_owned()),
            FreeTextGuardMode::AllowAfterGate1Ack => self.redact_plain_str(raw, now),
            FreeTextGuardMode::Gate2UnixSocket(socket) => {
                let g1 = self.redact_plain_str(raw, now)?;
                Ok(self.verify_with_gate2(&socket, &g1, now))
            }
        }
    }

    fn verify_with_gate2(&mut self, socket: &Path, text: &str, now: u64) -> String {
        let Ok(resp) = call_gate2_unix(socket, text, self.cfg.gate2_timeout_ms) else {
            return BLOCKED_GATE2_MARKER.to_owned();
        };
        match verify_gate2_response(text, &resp) {
            Gate2Decision::Clean => text.to_owned(),
            Gate2Decision::FailClosed(_) => BLOCKED_GATE2_MARKER.to_owned(),
            Gate2Decision::RedactSpans(spans) => self.replace_gate2_spans(text, &spans, now),
        }
    }

    fn replace_gate2_spans(&mut self, text: &str, spans: &[(usize, usize)], now: u64) -> String {
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for &(start, end) in spans {
            if start < cursor {
                continue;
            }
            if let Some(prefix) = text.get(cursor..start) {
                out.push_str(prefix);
            }
            let slice = text.get(start..end).unwrap_or_default();
            let sealed = self
                .session
                .pseudonymize_json(&json!({ "ФизЛицо": slice }), now, self.day)
                .ok()
                .and_then(|v| v.get("ФизЛицо").and_then(Value::as_str).map(str::to_owned));
            match sealed {
                Some(tok) => out.push_str(&tok),
                None => return BLOCKED_GATE2_MARKER.to_owned(),
            }
            cursor = end;
        }
        if let Some(tail) = text.get(cursor..) {
            out.push_str(tail);
        }
        out
    }

    fn redact_plain_str(&mut self, raw: &str, now: u64) -> Result<String, ProxyError> {
        let prepared = if raw.contains("<ClinicalDocument") || raw.contains("1.2.643.5.1.13") {
            let report = scrub_semd_xml(raw, self.anchor)
                .map_err(|e| ProxyError::InvalidHttp(format!("SEMD XML failed closed: {e}")))?;
            if matches!(report.risk.decision, QuasiIdDecision::Blocked) {
                return Err(ProxyError::InvalidHttp(
                    "blocked high-risk SEMD clinical document under 323-FZ / 152-FZ".into(),
                ));
            }
            report.scrubbed
        } else {
            raw.to_owned()
        };
        let out = self
            .session
            .pseudonymize_for_cloud(&prepared, now, self.day)
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        Ok(out.text)
    }

    pub(super) fn redact_text(&mut self, body: &[u8]) -> Result<Vec<u8>, ProxyError> {
        match decode_bytes(body) {
            DecodedInput::BinaryBlocked(kind) => Err(ProxyError::InvalidHttp(format!(
                "refusing binary container ({}) with potential burned-in PHI/PII",
                kind.as_str()
            ))),
            DecodedInput::Text(decoded) => {
                let now = self.clock.now_ms();
                let masked = self.redact_plain_str(&decoded.text, now)?;
                let wire = if self.cfg.wire_micro_tokens.is_on() {
                    self.aliaser.encode(&masked)
                } else {
                    masked
                };
                Ok(wire.into_bytes())
            }
        }
    }

    pub(super) fn decode_json(&self, body: &[u8]) -> Result<Vec<u8>, ProxyError> {
        if !self.cfg.wire_micro_tokens.is_on() {
            return Ok(body.to_vec());
        }
        rehydrate_json_body(body, &mut |text| Ok(self.aliaser.decode(text)))
    }

    pub(super) fn decode_text(&self, body: &[u8]) -> Result<Vec<u8>, ProxyError> {
        if !self.cfg.wire_micro_tokens.is_on() {
            return Ok(body.to_vec());
        }
        match std::str::from_utf8(body) {
            Ok(text) => Ok(self.aliaser.decode(text).into_bytes()),
            Err(_) => Ok(body.to_vec()),
        }
    }

    pub(super) fn rehydrate_for_sink(&mut self, text: &str, sink: &SinkId) -> Result<String, ProxyError> {
        let decoded = if self.cfg.wire_micro_tokens.is_on() {
            self.aliaser.decode(text)
        } else {
            text.to_owned()
        };
        let now = self.clock.now_ms();
        self.session
            .rehydrate_for_sink_id(&decoded, sink, now, self.day)
            .map_err(|e| ProxyError::InvalidHttp(format!("scoped sink rehydration denied: {e}")))
    }
}

fn is_llm_protocol_key(key: &str) -> bool {
    matches!(
        key,
        "model" | "role" | "type" | "finish_reason" | "stop_reason" | "tool_choice" | "object"
    )
}

fn call_gate2_unix(socket: &Path, text: &str, timeout_ms: u64) -> Result<String, ProxyError> {
    let meta = fs::symlink_metadata(socket)
        .map_err(|e| ProxyError::Io(format!("gate2 socket metadata: {e}")))?;
    if !meta.file_type().is_socket() || (meta.mode() & 0o077) != 0 {
        return Err(ProxyError::InvalidHttp(
            "gate2 socket must exist as a 0600 Unix socket".into(),
        ));
    }
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| ProxyError::Io(format!("gate2 connect: {e}")))?;
    let timeout = Duration::from_millis(timeout_ms.max(100));
    let _rt = stream.set_read_timeout(Some(timeout));
    let _wt = stream.set_write_timeout(Some(timeout));
    let payload = json!({
        "protocol": "broxy.gate2.v1",
        "text": text,
        "max_output_tokens": 256,
    })
    .to_string();
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| ProxyError::Io(e.to_string()))?;
    let _sh = stream.shutdown(std::net::Shutdown::Write);
    let mut reply = Vec::new();
    stream
        .take(64 * 1024)
        .read_to_end(&mut reply)
        .map_err(|e| ProxyError::Io(e.to_string()))?;
    String::from_utf8(reply).map_err(|_| ProxyError::InvalidHttp("non-utf8 gate2 reply".into()))
}
