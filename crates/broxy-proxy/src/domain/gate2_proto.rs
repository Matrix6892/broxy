//! Canonical `broxy.gate2.v1` protocol contract and fail-closed span verifier.
//!
//! Shared wire schema with `tools/gate2_eval/protocol_schema.json` and `eval_gate2.py`:
//! - Strict `protocol == "broxy.gate2.v1"` + exact `request_id` correlation echo.
//! - Verdicts: `"safe"` (must have 0 spans), `"sensitive"` (must have >= 1 span),
//!   `"uncertain"` / `"block"` (fail-closed).
//! - Explicit UTF-8 byte ranges `[start_byte..end_byte]` verified against `original`, plus
//!   automatic repeat-occurrence closure so `"Test Test"` never leaves a second copy exposed.
//! - Armored Lock check: Gate-2 spans may never overlap `{{ref:...}}` or `@[OIPMAH]\d+`.

use broxy_ru_pii::RuEntityKind;
use serde::{Deserialize, Serialize};

/// Canonical version identifier for the local Gate-2 Unix-socket protocol.
pub const GATE2_PROTOCOL_VERSION: &str = "broxy.gate2.v1";

/// Request payload sent to the local Gate-2 sidecar.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate2Request {
    pub protocol: String,
    pub request_id: String,
    pub text: String,
    pub max_output_tokens: u32,
}

impl std::fmt::Debug for Gate2Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gate2Request")
            .field("bytes", &self.text.len())
            .finish_non_exhaustive()
    }
}

impl Gate2Request {
    #[must_use]
    pub fn new(request_id: String, text: String) -> Self {
        Self {
            protocol: GATE2_PROTOCOL_VERSION.to_owned(),
            request_id,
            text,
            max_output_tokens: 256,
        }
    }
}

/// One validated byte span returned by Gate 2 with its classified entity kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedGate2Span {
    pub start_byte: usize,
    pub end_byte: usize,
    pub kind: RuEntityKind,
}

/// Fail-closed verdict returned by [`verify_gate2_v1_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate2Decision {
    Safe,
    RedactSpans(Vec<ValidatedGate2Span>),
    FailClosed(&'static str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGate2Span {
    start_byte: usize,
    end_byte: usize,
    text: String,
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGate2Response {
    protocol: String,
    request_id: String,
    verdict: String,
    #[serde(default)]
    spans: Vec<RawGate2Span>,
}

/// Verifies a `broxy.gate2.v1` JSON reply fail-closed:
/// 1. Validates `protocol == "broxy.gate2.v1"` and exact `request_id` echo.
/// 2. Requires `"safe"` to carry 0 spans and `"sensitive"` to carry >= 1 valid span.
/// 3. Validates every span's UTF-8 char boundaries, exact slice equality, and Armored Lock.
/// 4. Closes repeat occurrences: any unflagged exact repeat of a flagged sensitive slice
///    in `original` is also added, and overlapping spans are merged conservatively.
#[must_use]
pub fn verify_gate2_v1_response(
    expected_request_id: &str,
    original: &str,
    response_json: &str,
) -> Gate2Decision {
    let Ok(parsed) = serde_json::from_str::<RawGate2Response>(response_json) else {
        return Gate2Decision::FailClosed("malformed gate2 v1 json");
    };
    if parsed.protocol != GATE2_PROTOCOL_VERSION {
        return Gate2Decision::FailClosed("mismatched gate2 protocol version");
    }
    if parsed.request_id != expected_request_id {
        return Gate2Decision::FailClosed("mismatched gate2 request_id");
    }
    match parsed.verdict.as_str() {
        "safe" if parsed.spans.is_empty() => Gate2Decision::Safe,
        "sensitive" if !parsed.spans.is_empty() => collect_and_close_spans(original, &parsed.spans),
        "block" | "uncertain" => Gate2Decision::FailClosed("gate2 blocked or uncertain"),
        _ => Gate2Decision::FailClosed("invalid gate2 verdict or empty sensitive spans"),
    }
}

/// Half-open byte ranges which the verifier must never allow a prediction to edit.
#[must_use]
pub fn armored_ranges(text: &str) -> Vec<std::ops::Range<usize>> {
    let mut ranges = Vec::new();
    let mut cursor = 0;
    while let Some(rest) = text.get(cursor..)
        && let Some(offset) = rest.find("{{ref:")
    {
        let start = cursor + offset;
        let body = start + "{{ref:".len();
        let end = text
            .get(body..)
            .and_then(|tail| tail.find("}}"))
            .map_or(text.len(), |n| body + n + 2);
        ranges.push(start..end);
        cursor = end;
    }
    // Protect the wire representation even next to quotes, punctuation or Unicode.
    // The resolver's word boundaries are deliberately stricter than the edit lock.
    for (start, _) in text.match_indices('@') {
        let Some(rest) = text.get(start + 1..) else {
            continue;
        };
        let mut chars = rest.chars();
        if chars
            .next()
            .and_then(broxy_wire_opt::AliasKind::from_prefix)
            .is_some()
        {
            let digits = chars.take_while(char::is_ascii_digit).count();
            if digits > 0 {
                ranges.push(start..start + 2 + digits);
            }
        }
    }
    ranges.extend(broxy_ru_pii::iter_semantic_tokens(text).map(|s| s.start..s.end));
    ranges.sort_by_key(|r| r.start);
    ranges
}

fn collect_and_close_spans(original: &str, raw_spans: &[RawGate2Span]) -> Gate2Decision {
    let mut collected: Vec<ValidatedGate2Span> = Vec::with_capacity(raw_spans.len());
    let mut needles: Vec<(&str, RuEntityKind)> = Vec::with_capacity(raw_spans.len());

    for span in raw_spans {
        if span.text.is_empty()
            || span.start_byte >= span.end_byte
            || span.end_byte > original.len()
            || !original.is_char_boundary(span.start_byte)
            || !original.is_char_boundary(span.end_byte)
        {
            return Gate2Decision::FailClosed("invalid gate2 byte range");
        }
        let Some(actual) = original.get(span.start_byte..span.end_byte) else {
            return Gate2Decision::FailClosed("out-of-bounds gate2 slice");
        };
        if actual != span.text {
            return Gate2Decision::FailClosed("hallucinated gate2 span text");
        }
        if actual.contains("}}") {
            return Gate2Decision::FailClosed("armored lock violation in gate2 span");
        }
        let Some(kind) = map_gate2_kind(span.kind.as_deref()) else {
            return Gate2Decision::FailClosed("unknown gate2 kind");
        };
        if !needles.iter().any(|(needle, _)| *needle == actual) {
            needles.push((actual, kind));
        }
    }

    // Repeat-occurrence closure: ensure repeated instances like "Test Test" are never left raw.
    for (needle, kind) in needles {
        let mut search_from = 0usize;
        while let Some(rel) = original.get(search_from..).and_then(|s| s.find(needle)) {
            let start = search_from + rel;
            let end = start + needle.len();
            // The wire limit alone does not bound repeated, one-character predictions.
            if collected.len() >= 8192 {
                return Gate2Decision::FailClosed("too many repeated spans");
            }
            collected.push(ValidatedGate2Span {
                start_byte: start,
                end_byte: end,
                kind,
            });
            search_from = original.ceil_char_boundary(start + 1);
        }
    }

    let merged = merge_overlapping_spans(collected);
    let locked = armored_ranges(original);
    let mut protected = locked.iter().peekable();
    for span in &merged {
        while protected.peek().is_some_and(|r| r.end <= span.start_byte) {
            protected.next();
        }
        if protected.peek().is_some_and(|r| r.start < span.end_byte) {
            return Gate2Decision::FailClosed("armored lock violation in gate2 span");
        }
    }
    Gate2Decision::RedactSpans(merged)
}

fn merge_overlapping_spans(mut spans: Vec<ValidatedGate2Span>) -> Vec<ValidatedGate2Span> {
    spans.sort_by_key(|s| (s.start_byte, std::cmp::Reverse(s.end_byte)));
    let mut merged: Vec<ValidatedGate2Span> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = merged.last_mut()
            && span.start_byte <= last.end_byte
        {
            if span.end_byte > last.end_byte {
                last.end_byte = span.end_byte;
            }
            continue;
        }
        merged.push(span);
    }
    merged
}

fn map_gate2_kind(raw: Option<&str>) -> Option<RuEntityKind> {
    Some(match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("org" | "organization" | "company" | "counterparty" | "commercial_secret") => {
            RuEntityKind::OrgOther
        }
        Some("patient" | "clinical" | "phi") => RuEntityKind::PatientName,
        Some("address" | "location" | "geo") => RuEntityKind::AddressRf,
        Some("account" | "banking" | "card") => RuEntityKind::BankAccountSettlement,
        Some("employee" | "hr") => RuEntityKind::EmployeeName,
        None | Some("person" | "pii" | "name" | "direct_pii" | "quasi_id") => {
            RuEntityKind::PersonName
        }
        Some(_) => return None,
    })
}
