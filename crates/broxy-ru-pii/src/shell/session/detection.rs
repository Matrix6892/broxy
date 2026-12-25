use super::{
    AuditDay, DetectedRuSpan, FieldClassification, PseudonymizeOutput, RuPiiError, RuPiiSession,
    Value, classify_field_name, scan_ru_pii, secrets,
};
use crate::domain::detectors::resolve_non_overlapping;
use crate::shell::wire_bytes::collect_normalized_spans;
use broxy_vault::RefKind;
use zeroize::Zeroizing;

impl RuPiiSession {
    pub(super) fn detect_all_spans(&self, text: &str) -> Vec<DetectedRuSpan> {
        let mut candidates = scan_ru_pii(text);
        candidates.extend(self.dictionary.find_matches(text));
        collect_normalized_spans(text, &self.dictionary, &mut candidates);
        resolve_non_overlapping(text, candidates)
    }

    /// Checks the final text without issuing handles or recording another redaction.
    /// Also catches whole-token repeats of live tainted values (at least 12 bytes),
    /// including values originally recognized only by a field name or by Gate 2.
    /// A sealed vault cannot certify an output.
    pub fn has_residual_pii(&mut self, text: &str, now_ms: u64) -> Result<bool, RuPiiError> {
        self.vault.ensure_active()?;
        Ok(!secrets::ranges(text).is_empty()
            || !self.detect_all_spans(text).is_empty()
            || !self
                .vault
                .detect_tainted_leak_lines(text, now_ms)
                .is_empty())
    }

    pub(super) fn mask_secrets(
        &mut self,
        text: &str,
        now_ms: u64,
    ) -> Result<Option<PseudonymizeOutput>, RuPiiError> {
        let ranges = secrets::ranges(text);
        if ranges.is_empty() {
            return Ok(None);
        }
        let mut masked = String::with_capacity(text.len());
        let mut cursor = 0;
        let replacements = ranges.len();
        for span in ranges {
            let prefix = text
                .get(cursor..span.start)
                .ok_or(RuPiiError::InvalidSemanticToken)?;
            let raw = text
                .get(span.start..span.end)
                .ok_or(RuPiiError::InvalidSemanticToken)?;
            masked.push_str(prefix);
            let handle = self.vault.put(RefKind::Secret, raw.as_bytes(), now_ms)?;
            masked.push_str(handle.as_str());
            cursor = span.end;
        }
        masked.push_str(text.get(cursor..).ok_or(RuPiiError::InvalidSemanticToken)?);
        Ok(Some(PseudonymizeOutput {
            text: masked,
            replacements,
        }))
    }

    /// Checks a structured field before its name is dropped by a free-text adapter.
    pub fn pseudonymize_secret_field(
        &mut self,
        key: &str,
        raw: &str,
        now_ms: u64,
    ) -> Result<Option<String>, RuPiiError> {
        // A named PII field is sealed as a unit. Never put a credential embedded
        // in it behind a locally resolvable handle.
        let embedded = matches!(classify_field_name(key), FieldClassification::Pii(_))
            && !secrets::ranges(raw).is_empty();
        if !embedded && !secrets::field(key, raw) {
            return Ok(None);
        }
        let handle = self.vault.put(RefKind::Secret, raw.as_bytes(), now_ms)?;
        Ok(Some(handle.as_str().to_owned()))
    }

    pub(super) fn secret_field(
        &mut self,
        key: &str,
        val: &Value,
        now_ms: u64,
        day: AuditDay,
    ) -> Result<Option<Value>, RuPiiError> {
        match val {
            Value::String(raw) => Ok(self
                .pseudonymize_secret_field(key, raw, now_ms)?
                .map(Value::String)),
            Value::Number(n) => {
                let raw = Zeroizing::new(n.to_string());
                Ok(self
                    .pseudonymize_secret_field(key, &raw, now_ms)?
                    .map(Value::String))
            }
            Value::Array(items) if secrets::has_label(key) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.pseudonymize_field(key, item, now_ms, day)?);
                }
                Ok(Some(Value::Array(out)))
            }
            Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => Ok(None),
        }
    }

    pub(super) fn pseudonymize_number(
        &mut self,
        num: &serde_json::Number,
        now_ms: u64,
        day: AuditDay,
    ) -> Result<Value, RuPiiError> {
        let repr = num.to_string();
        if repr.len() >= 9 && !scan_ru_pii(&repr).is_empty() {
            let res = self.pseudonymize_for_cloud(&repr, now_ms, day)?;
            return Ok(Value::String(res.text));
        }
        Ok(Value::Number(num.clone()))
    }
}
