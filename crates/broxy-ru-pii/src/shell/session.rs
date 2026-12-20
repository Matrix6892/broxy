//! Single-owner session orchestrator coupling `broxy-vault`, `SessionDictionary`,
//! `SemanticToken` referential integrity, `TypedScopedCap`, and Zero-Trace 152-FZ audit.

use std::collections::HashMap;

use broxy_vault::{RefHandle, SinkId, Vault};
use serde_json::{Map, Value};
use zeroize::Zeroize;

use crate::domain::audit::{AuditAction, AuditDay, AuditLedger, ZeroTraceAuditEvent};
use crate::domain::detectors::{resolve_non_overlapping, scan_ru_pii};
use crate::domain::dictionary::SessionDictionary;
use crate::domain::error::RuPiiError;
use crate::domain::fields::{
    FieldClassification, classify_field_name, is_valid_safe_field_value,
};
use crate::domain::scoped_sink::{LocalSink, TypedScopedCap};
use crate::domain::tokens::{SemanticToken, iter_semantic_tokens};
use crate::domain::types::{DetectedRuSpan, RuEntityKind};

/// Output of pseudonymizing text for cloud LLM egress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PseudonymizeOutput {
    /// Text safe to send to a cloud LLM (all detected RU PII replaced with `SemanticToken`s).
    pub text: String,
    /// Number of regulated PII spans replaced.
    pub replacements: usize,
}

/// Single-owner RAM session boundary combining `broxy-vault` (`mlock` + `zeroize` + `ScopedPii`),
/// declension-aware `Aho-Corasick` entity dictionary, and Zero-Trace 152-FZ audit ledger.
pub struct RuPiiSession {
    vault: Vault,
    dictionary: SessionDictionary,
    audit: AuditLedger,
    /// Maps canonical entity keys (e.g. `"Сотрудник:Иванов Иван Иванович"`) to their session handle
    /// so every Russian grammatical declension shares the exact same `SemanticToken`.
    canonical_handles: HashMap<String, RefHandle>,
}

impl RuPiiSession {
    /// Creates a new RU PII session wrapping an owned `broxy-vault` [`Vault`] and RAM dictionary.
    #[must_use]
    pub fn new(vault: Vault, dictionary: SessionDictionary) -> Self {
        Self {
            vault,
            dictionary,
            audit: AuditLedger::new(),
            canonical_handles: HashMap::new(),
        }
    }

    /// Borrows the underlying vault (read-only).
    #[must_use]
    pub const fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Borrows the Zero-Trace 152-FZ compliance audit ledger.
    #[must_use]
    pub const fn audit_ledger(&self) -> &AuditLedger {
        &self.audit
    }

    /// Exports deterministic Zero-Trace 152-FZ compliance events (0 bytes of PII).
    #[must_use]
    pub fn audit_report(&self) -> Vec<ZeroTraceAuditEvent> {
        self.audit.snapshot()
    }

    /// Scans free text with both deterministic RF detectors and the RAM session dictionary,
    /// vaults every entity under `TaintLevel::ScopedPii`, emits semantic-preserving tokens,
    /// and logs Zero-Trace audit counts.
    pub fn pseudonymize_for_cloud(
        &mut self,
        text: &str,
        now_ms: u64,
        day: AuditDay,
    ) -> Result<PseudonymizeOutput, RuPiiError> {
        let spans = self.detect_all_spans(text);
        if spans.is_empty() {
            return Ok(PseudonymizeOutput {
                text: text.to_owned(),
                replacements: 0,
            });
        }
        self.apply_spans(text, &spans, now_ms, day)
    }

    pub(super) fn detect_all_spans(&self, text: &str) -> Vec<DetectedRuSpan> {
        let mut candidates = scan_ru_pii(text);
        candidates.extend(self.dictionary.find_matches(text));
        super::wire_bytes::collect_normalized_spans(text, &self.dictionary, &mut candidates);
        resolve_non_overlapping(text, candidates)
    }

    /// Recursively pseudonymizes a structured JSON payload (1C OData, HR, MIS, SQL rows):
    /// preserves whitelisted accounting fields (`СчетДт`, `СтавкаНДС`, `ДатаДокумента`),
    /// seals classified PII fields, and scans unknown free-text strings.
    pub fn pseudonymize_json(
        &mut self,
        value: &Value,
        now_ms: u64,
        day: AuditDay,
    ) -> Result<Value, RuPiiError> {
        match value {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (key, val) in map {
                    let safe_key = self.pseudonymize_for_cloud(key, now_ms, day)?.text;
                    let next_val = self.pseudonymize_field(key, val, now_ms, day)?;
                    out.insert(safe_key, next_val);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.pseudonymize_json(item, now_ms, day)?);
                }
                Ok(Value::Array(out))
            }
            Value::String(s) => {
                let res = self.pseudonymize_for_cloud(s, now_ms, day)?;
                Ok(Value::String(res.text))
            }
            Value::Number(n) => self.pseudonymize_number(n, now_ms, day),
            Value::Null | Value::Bool(_) => Ok(value.clone()),
        }
    }

    /// Rehydrates semantic tokens strictly for compile-time sink `S: LocalSink` by minting
    /// and consuming a fresh single-use [`TypedScopedCap<S>`] per token.
    pub fn rehydrate_for_sink<S: LocalSink>(
        &mut self,
        text: &str,
        now_ms: u64,
        day: AuditDay,
    ) -> Result<String, RuPiiError> {
        let sink_id = S::sink_id()?;
        self.rehydrate_tokens_with(text, &sink_id, day, |vault, handle| {
            let cap = TypedScopedCap::<S>::mint(vault, handle)?;
            let resolved = cap.resolve(vault, now_ms)?;
            std::str::from_utf8(resolved)
                .map(str::to_owned)
                .map_err(|_| RuPiiError::InvalidSemanticToken)
        })
    }

    /// Rehydrates semantic tokens for a dynamic runtime [`SinkId`] (authorized by Vault's `SinkPolicy`).
    pub fn rehydrate_for_sink_id(
        &mut self,
        text: &str,
        sink: &SinkId,
        now_ms: u64,
        day: AuditDay,
    ) -> Result<String, RuPiiError> {
        self.rehydrate_tokens_with(text, sink, day, |vault, handle| {
            let cap = vault.mint_scoped_cap(handle, sink.clone())?;
            let resolved = vault.resolve_scoped(cap, sink, now_ms)?;
            std::str::from_utf8(resolved)
                .map(str::to_owned)
                .map_err(|_| RuPiiError::InvalidSemanticToken)
        })
    }

    fn rehydrate_tokens_with(
        &mut self,
        text: &str,
        sink: &SinkId,
        day: AuditDay,
        mut resolve_one: impl FnMut(&mut Vault, RefHandle) -> Result<String, RuPiiError>,
    ) -> Result<String, RuPiiError> {
        let tokens: Vec<_> = iter_semantic_tokens(text).collect();
        if tokens.is_empty() {
            return Ok(text.to_owned());
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for span in tokens {
            let Some(prefix) = text.get(cursor..span.start) else {
                return Err(RuPiiError::InvalidSemanticToken);
            };
            out.push_str(prefix);
            match resolve_one(&mut self.vault, span.token.handle().clone()) {
                Ok(resolved) => {
                    out.push_str(&resolved);
                    self.audit.record(
                        day,
                        AuditAction::ResolvedForLocalSink,
                        span.token.kind(),
                        Some(sink.clone()),
                        1,
                    );
                }
                Err(err) => {
                    self.audit.record(
                        day,
                        AuditAction::SinkResolutionDenied,
                        span.token.kind(),
                        Some(sink.clone()),
                        1,
                    );
                    return Err(err);
                }
            }
            cursor = span.end;
        }
        if let Some(tail) = text.get(cursor..) {
            out.push_str(tail);
        }
        Ok(out)
    }

    /// Immediately burns all vaulted PII pages, wipes canonical lookup keys and RAM dictionary.
    pub fn burn(&mut self) -> usize {
        self.clear_session_maps();
        self.vault.burn()
    }

    /// Atomically burns every vaulted entry, wipes dictionary/canonical map, and reseeds vault.
    pub fn burn_and_reseed(&mut self) -> Result<usize, RuPiiError> {
        self.clear_session_maps();
        Ok(self.vault.burn_and_reseed()?)
    }

    fn clear_session_maps(&mut self) {
        for mut key in self.canonical_handles.drain().map(|(k, _)| k) {
            key.zeroize();
        }
        self.dictionary = SessionDictionary::empty();
    }

    fn pseudonymize_number(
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

    fn pseudonymize_field(
        &mut self,
        key: &str,
        val: &Value,
        now_ms: u64,
        day: AuditDay,
    ) -> Result<Value, RuPiiError> {
        match classify_field_name(key) {
            FieldClassification::SafePreserved(reason) => match val {
                Value::String(raw) if is_valid_safe_field_value(reason, raw) => Ok(val.clone()),
                Value::Bool(_) | Value::Null => Ok(val.clone()),
                Value::String(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
                    self.pseudonymize_json(val, now_ms, day)
                }
            },
            FieldClassification::Pii(kind) => match val {
                Value::String(raw) if !raw.trim().is_empty() => {
                    let token = self.seal_value(kind, raw.trim(), None, now_ms, day)?;
                    Ok(Value::String(token.as_str().to_owned()))
                }
                Value::Number(num) => {
                    let repr = num.to_string();
                    let token = self.seal_value(kind, &repr, None, now_ms, day)?;
                    Ok(Value::String(token.as_str().to_owned()))
                }
                Value::String(_) | Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => {
                    self.pseudonymize_json(val, now_ms, day)
                }
            },
            FieldClassification::Unknown => self.pseudonymize_json(val, now_ms, day),
        }
    }

    fn apply_spans(
        &mut self,
        text: &str,
        spans: &[DetectedRuSpan],
        now_ms: u64,
        day: AuditDay,
    ) -> Result<PseudonymizeOutput, RuPiiError> {
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for span in spans {
            let Some(prefix) = text.get(cursor..span.start) else {
                continue;
            };
            let Some(raw) = text.get(span.start..span.end) else {
                continue;
            };
            out.push_str(prefix);
            let token = self.seal_value(span.kind, raw, span.canonical_key.as_deref(), now_ms, day)?;
            out.push_str(token.as_str());
            cursor = span.end;
        }
        if let Some(tail) = text.get(cursor..) {
            out.push_str(tail);
        }
        Ok(PseudonymizeOutput { text: out, replacements: spans.len() })
    }

    fn seal_value(
        &mut self,
        kind: RuEntityKind,
        raw: &str,
        canonical_key: Option<&str>,
        now_ms: u64,
        day: AuditDay,
    ) -> Result<SemanticToken, RuPiiError> {
        let handle = if let Some(canon) = canonical_key {
            if let Some(existing) = self.canonical_handles.get(canon)
                && self.vault.contains_live(existing, now_ms)
            {
                existing.clone()
            } else {
                // Vault the canonical form (stripping the "<tag>:" prefix) for faithful rehydration.
                let canonical_plain = canon
                    .split_once(':')
                    .map_or(raw, |(_, rest)| if rest.is_empty() { raw } else { rest });
                let h = self.vault.put(kind.ref_kind(), canonical_plain.as_bytes(), now_ms)?;
                self.canonical_handles.insert(canon.to_owned(), h.clone());
                h
            }
        } else {
            self.vault.put(kind.ref_kind(), raw.as_bytes(), now_ms)?
        };

        let token = SemanticToken::new(kind, handle)?;
        self.audit.record(day, AuditAction::PseudonymizedForCloud, kind, None, 1);
        Ok(token)
    }
}

impl Drop for RuPiiSession {
    fn drop(&mut self) {
        let _burned = self.burn();
    }
}
