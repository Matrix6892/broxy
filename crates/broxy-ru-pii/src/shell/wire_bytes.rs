//! Raw wire-byte ingestion (`windows-1251` decoding, `+2000` 1C date normalization,
//! fail-closed binary magic rejection, and homoglyph/invisible-char span projection).

use crate::domain::audit::AuditDay;
use crate::domain::detectors::scan_ru_pii;
use crate::domain::dictionary::SessionDictionary;
use crate::domain::encoding::{BinaryKind, DecodedInput, DecodedText, decode_bytes};
use crate::domain::error::RuPiiError;
use crate::domain::homoglyph::{normalize_for_match, strip_invisibles};
use crate::domain::types::DetectedRuSpan;
use crate::shell::session::{PseudonymizeOutput, RuPiiSession};

/// Fail-closed outcome of scanning arbitrary raw wire bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawBytesOutcome {
    /// Binary container detected (PDF/DICOM/PNG/JPEG/TIFF/ZIP-Office) — blocked fail-closed.
    BinaryBlocked(BinaryKind),
    /// Decoded text pseudonymized for cloud egress.
    Pseudonymized {
        decoded: DecodedText,
        output: PseudonymizeOutput,
    },
}

impl RuPiiSession {
    /// Inspects raw wire bytes (`utf-8` or `windows-1251` such as `1CClientBankExchange`),
    /// blocks binary containers fail-closed, normalizes `+2000` 1C dates, and pseudonymizes text.
    pub fn pseudonymize_raw_bytes(
        &mut self,
        bytes: &[u8],
        now_ms: u64,
        day: AuditDay,
    ) -> Result<RawBytesOutcome, RuPiiError> {
        match decode_bytes(bytes) {
            DecodedInput::BinaryBlocked(kind) => Ok(RawBytesOutcome::BinaryBlocked(kind)),
            DecodedInput::Text(decoded) => {
                let output = self.pseudonymize_for_cloud(&decoded.text, now_ms, day)?;
                Ok(RawBytesOutcome::Pseudonymized { decoded, output })
            }
        }
    }
}

/// Projects detections from invisible-stripped and homoglyph-folded views back onto original bytes.
pub(super) fn collect_normalized_spans(
    text: &str,
    dictionary: &SessionDictionary,
    out: &mut Vec<DetectedRuSpan>,
) {
    let stripped = strip_invisibles(text);
    if stripped.stripped_invisibles > 0 {
        for mut span in scan_ru_pii(&stripped.text) {
            if let Some((orig_start, orig_end)) = stripped.map_span(span.start, span.end) {
                span.start = orig_start;
                span.end = orig_end;
                out.push(span);
            }
        }
    }

    let folded = normalize_for_match(text);
    if folded.obfuscated_chars > 0 || folded.stripped_invisibles > 0 {
        for mut span in dictionary.find_matches(&folded.text) {
            if let Some((orig_start, orig_end)) = folded.map_span(span.start, span.end) {
                span.start = orig_start;
                span.end = orig_end;
                out.push(span);
            }
        }
    }
}
