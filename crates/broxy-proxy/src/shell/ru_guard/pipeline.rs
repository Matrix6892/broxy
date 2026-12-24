//! Live RU-152FZ / 323-ФЗ actor state: free-text policy, Gate-2 span replacement,
//! SEMD XML / CP1251 bank exchange handling, atomic `burn_and_reseed`, and sink rehydration.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use broxy_medical::{QuasiIdDecision, TimelineAnchor, looks_like_semd_xml, scrub_semd_xml};
use broxy_ru_pii::{DecodedInput, RuEntityKind, RuPiiSession, decode_bytes};
use broxy_vault::{MonotonicClock, SinkId};
use serde_json::{Value, json};
use zeroize::Zeroize;

use crate::domain::cloud_envelope::is_strict_drop_safe_structured;
use crate::domain::error::ProxyError;
use crate::domain::gate2_proto::{Gate2Decision, ValidatedGate2Span};
use crate::domain::json_walk::rehydrate_json_body;
use crate::domain::ru_guard::{
    BLOCKED_GATE2_MARKER, DROPPED_FREE_TEXT_MARKER, FreeTextGuardMode, RuGuardConfig,
    is_free_text_danger_key,
};
use crate::domain::session_alias::SessionTokenAliaser;
use crate::domain::visual_proto::restore_visual_aliases;

use super::envelope_walk::{
    append_zero_trace_audit_log, current_utc_audit_day, current_utc_clinical_date,
    fresh_random_seed,
};
use super::gate2_io::query_gate2_v1;

/// Distinguishes outbound cloud LLM requests from local contour DB responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RedactSurface {
    CloudEgress,
    ContourResponse,
}

pub(super) struct ActorState {
    pub(super) session: RuPiiSession,
    pub(super) aliaser: SessionTokenAliaser,
    pub(super) visual_aliases: HashMap<String, String>,
    pub(super) last_approved_visual_blobs: HashSet<String>,
    pub(super) cfg: RuGuardConfig,
    pub(super) clock: MonotonicClock,
    pub(super) clinical_seed: [u8; 32],
    pub(super) episode_seq: u64,
}

impl ActorState {
    pub(super) fn audit_json(&self) -> Result<String, ProxyError> {
        serde_json::to_string(&self.session.audit_report())
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))
    }

    /// Atomically burns vaulted PII, RAM dictionary, alias ledger, visual aliases, and clinical seed.
    pub(super) fn burn_and_reseed(&mut self) -> Result<usize, ProxyError> {
        self.aliaser.clear_and_zeroize();
        for (mut k, mut v) in self.visual_aliases.drain() {
            k.zeroize();
            v.zeroize();
        }
        self.last_approved_visual_blobs.clear();
        let burned = self
            .session
            .burn_and_reseed()
            .map_err(|e| ProxyError::Io(format!("ru session burn failed: {e}")))?;
        self.clinical_seed = fresh_random_seed()?;
        self.episode_seq = 0;
        self.flush_durable_audit();
        Ok(burned)
    }

    pub(super) fn handle_free_text(&mut self, raw: &str, now: u64) -> Result<String, ProxyError> {
        match self.cfg.free_text.clone() {
            FreeTextGuardMode::StrictDrop => {
                let g1 = self.redact_plain_str(raw, now)?;
                if is_strict_drop_safe_structured(&g1) {
                    Ok(g1)
                } else {
                    Ok(DROPPED_FREE_TEXT_MARKER.to_owned())
                }
            }
            FreeTextGuardMode::AllowAfterGate1Ack => self.redact_plain_str(raw, now),
            FreeTextGuardMode::Gate2UnixSocket(socket) => {
                let g1 = self.redact_plain_str(raw, now)?;
                Ok(self.verify_with_gate2(&socket, &g1, now))
            }
        }
    }

    fn verify_with_gate2(&mut self, socket: &Path, text: &str, now: u64) -> String {
        match query_gate2_v1(socket, text, self.cfg.gate2_timeout_ms) {
            Ok(Gate2Decision::Safe) => text.to_owned(),
            Ok(Gate2Decision::FailClosed(_)) | Err(_) => BLOCKED_GATE2_MARKER.to_owned(),
            Ok(Gate2Decision::RedactSpans(spans)) => self.replace_gate2_spans(text, &spans, now),
        }
    }

    fn replace_gate2_spans(
        &mut self,
        text: &str,
        spans: &[ValidatedGate2Span],
        now: u64,
    ) -> String {
        let Ok(day) = current_utc_audit_day() else {
            return BLOCKED_GATE2_MARKER.to_owned();
        };
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for span in spans {
            if span.start_byte < cursor {
                continue;
            }
            if let Some(prefix) = text.get(cursor..span.start_byte) {
                out.push_str(prefix);
            }
            let slice = text.get(span.start_byte..span.end_byte).unwrap_or_default();
            let field_key = field_key_for_kind(span.kind);
            let sealed = self
                .session
                .pseudonymize_json(&json!({ field_key: slice }), now, day)
                .ok()
                .and_then(|v| v.get(field_key).and_then(Value::as_str).map(str::to_owned));
            match sealed {
                Some(tok) => out.push_str(&tok),
                None => return BLOCKED_GATE2_MARKER.to_owned(),
            }
            cursor = span.end_byte;
        }
        if let Some(tail) = text.get(cursor..) {
            out.push_str(tail);
        }
        out
    }

    pub(super) fn redact_plain_str(&mut self, raw: &str, now: u64) -> Result<String, ProxyError> {
        let day = current_utc_audit_day()?;
        let prepared = if looks_like_semd_xml(raw) || raw.contains("1.2.643.5.1.13") {
            let anchor = self.next_episode_anchor()?;
            let report = scrub_semd_xml(raw, anchor)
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
            .pseudonymize_for_cloud(&prepared, now, day)
            .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
        Ok(out.text)
    }

    /// Decodes UTF-8 or Windows-1251 text (including `1CClientBankExchange`), applying danger-key
    /// policy to `НазначениеПлатежа=` lines (`P1-06`), and returns `(bytes, transcoded_utf8)`.
    pub(super) fn redact_text(
        &mut self,
        body: &[u8],
        surface: RedactSurface,
    ) -> Result<(Vec<u8>, bool), ProxyError> {
        match decode_bytes(body) {
            DecodedInput::BinaryBlocked(kind) => Err(ProxyError::InvalidHttp(format!(
                "UNSUPPORTED_MEDIA:refusing binary container ({}) with potential burned-in PHI/PII",
                kind.as_str()
            ))),
            DecodedInput::Text(decoded) => {
                let transcoded =
                    decoded.source_encoding == broxy_ru_pii::SourceEncoding::Windows1251;
                let now = self.clock.now_ms();
                let masked = self.redact_bank_or_plain_lines(&decoded.text, now, surface)?;
                let wire = if self.cfg.wire_micro_tokens.is_on() {
                    self.aliaser.encode(&masked)?
                } else {
                    masked
                };
                self.flush_durable_audit();
                Ok((wire.into_bytes(), transcoded))
            }
        }
    }

    fn redact_bank_or_plain_lines(
        &mut self,
        text: &str,
        now: u64,
        surface: RedactSurface,
    ) -> Result<String, ProxyError> {
        // Cash management exports can include arbitrary extra fields and continuations.
        // Only the local contour may use the narrower per-field policy.
        if matches!(surface, RedactSurface::CloudEgress) {
            return self.handle_free_text(text, now);
        }
        if text.contains("1CClientBankExchange") || text.contains("НазначениеПлатежа=")
        {
            let mut out = String::with_capacity(text.len());
            for (idx, line) in text.split('\n').enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                if let Some((k, v)) = line.split_once('=')
                    && is_free_text_danger_key(k)
                {
                    let guarded = self.handle_free_text(v, now)?;
                    out.push_str(k);
                    out.push('=');
                    out.push_str(&guarded);
                    continue;
                }
                out.push_str(&self.redact_plain_str(line, now)?);
            }
            return Ok(out);
        }
        self.redact_plain_str(text, now)
    }

    pub(super) fn decode_json(&self, body: &[u8]) -> Result<Vec<u8>, ProxyError> {
        if !self.cfg.wire_micro_tokens.is_on() && self.visual_aliases.is_empty() {
            return Ok(body.to_vec());
        }
        rehydrate_json_body(body, &mut |text| Ok(self.decode_response_str(text)))
    }

    pub(super) fn decode_text(&self, body: &[u8]) -> Result<Vec<u8>, ProxyError> {
        if !self.cfg.wire_micro_tokens.is_on() && self.visual_aliases.is_empty() {
            return Ok(body.to_vec());
        }
        match std::str::from_utf8(body) {
            Ok(text) => Ok(self.decode_response_str(text).into_bytes()),
            Err(_) => Ok(body.to_vec()),
        }
    }

    fn decode_response_str(&self, text: &str) -> String {
        let with_visual = if self.visual_aliases.is_empty() {
            text.to_owned()
        } else {
            let pairs: Vec<(&str, &str)> = self
                .visual_aliases
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            restore_visual_aliases(text, &pairs)
        };
        if self.cfg.wire_micro_tokens.is_on() {
            self.aliaser.decode(&with_visual)
        } else {
            with_visual
        }
    }

    pub(super) fn rehydrate_for_sink(
        &mut self,
        text: &str,
        sink: &SinkId,
    ) -> Result<String, ProxyError> {
        let decoded = if self.cfg.wire_micro_tokens.is_on() {
            self.aliaser.decode_strict_for_sink(text)?
        } else {
            text.to_owned()
        };
        let now = self.clock.now_ms();
        let day = current_utc_audit_day()?;
        let out = self
            .session
            .rehydrate_for_sink_id(&decoded, sink, now, day)
            .map_err(|e| ProxyError::InvalidHttp(format!("scoped sink rehydration denied: {e}")))?;
        self.flush_durable_audit();
        Ok(out)
    }

    pub(super) fn next_episode_anchor(&mut self) -> Result<TimelineAnchor, ProxyError> {
        self.episode_seq = self.episode_seq.saturating_add(1);
        let today = current_utc_clinical_date()?;
        TimelineAnchor::from_secret_episode(today, self.clinical_seed, self.episode_seq)
            .map_err(|e| ProxyError::Io(e.to_string()))
    }

    pub(super) fn flush_durable_audit(&self) {
        if let Some(path) = self.cfg.audit_log_path.as_deref()
            && let Ok(day) = current_utc_audit_day()
        {
            let gen_id = self.session.vault().generation();
            append_zero_trace_audit_log(path, gen_id, day, &self.session.audit_report());
        }
    }
}

fn field_key_for_kind(kind: RuEntityKind) -> &'static str {
    match kind {
        RuEntityKind::OrgOoo
        | RuEntityKind::OrgAo
        | RuEntityKind::OrgIp
        | RuEntityKind::OrgOther => "Контрагент",
        RuEntityKind::PatientName | RuEntityKind::OmsPolicy => "Пациент",
        RuEntityKind::EmployeeName => "Сотрудник",
        RuEntityKind::AddressRf => "Адрес",
        RuEntityKind::BankAccountSettlement
        | RuEntityKind::BankAccountCorrespondent
        | RuEntityKind::Bik
        | RuEntityKind::BankCardMir
        | RuEntityKind::BankCardVisa
        | RuEntityKind::BankCardMastercard => "РасчетныйСчет",
        RuEntityKind::PersonName
        | RuEntityKind::InnPerson
        | RuEntityKind::InnOrg
        | RuEntityKind::Snils
        | RuEntityKind::Ogrn
        | RuEntityKind::Ogrnip
        | RuEntityKind::Kpp
        | RuEntityKind::PassportRf
        | RuEntityKind::PassportDeptCode
        | RuEntityKind::PhoneRf
        | RuEntityKind::CadastralNumber
        | RuEntityKind::NetworkAddress
        | RuEntityKind::IdentityDocument
        | RuEntityKind::BirthDate => "ФизЛицо",
    }
}
