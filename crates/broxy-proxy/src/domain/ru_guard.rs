//! Pure Sans-I/O domain logic for the live RU-152FZ / 323-ФЗ outbound egress guard,
//! Gate-2 Unix-socket fail-closed verifier, and full `SemanticToken` micro-token codec.

use std::collections::HashMap;
use std::path::PathBuf;

use broxy_ru_pii::{RuEntityKind, iter_semantic_tokens};
use broxy_vault::iter_handles;
use broxy_wire_opt::AliasKind;
use serde::Deserialize;

use crate::domain::ru_egress::alias_kind_for_ref;

/// Explicit binary switch (P3: enums over raw booleans).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContourToggle {
    #[default]
    Off,
    On,
}

impl ContourToggle {
    #[must_use]
    pub const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }
}

/// Free-text protection posture for unstructured Russian fields (`Комментарий`, `Анамнез`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FreeTextGuardMode {
    /// Default (3A): replace free-text danger fields fail-closed without requiring Gate 2.
    #[default]
    StrictDrop,
    /// Route free-text danger fields to a local `0600` Unix-socket Gate-2 sidecar (`broxy.gate2.v1`).
    /// Any timeout, error, malformed JSON, or hallucinated span falls back fail-closed.
    Gate2UnixSocket(PathBuf),
    /// Opt-in (3B, policy owner acknowledged liability): scan with deterministic Gate 1+ only.
    AllowAfterGate1Ack,
}

/// Configuration for the live RU-152FZ / 323-ФЗ guard actor attached to proxy or contour gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuGuardConfig {
    pub enabled: ContourToggle,
    pub free_text: FreeTextGuardMode,
    pub clinical_mode: ContourToggle,
    pub wire_micro_tokens: ContourToggle,
    pub gate2_timeout_ms: u64,
    pub authorized_sinks: Vec<String>,
    pub dictionary_entities: Vec<(RuEntityKind, String)>,
}

impl Default for RuGuardConfig {
    fn default() -> Self {
        Self {
            enabled: ContourToggle::Off,
            free_text: FreeTextGuardMode::StrictDrop,
            clinical_mode: ContourToggle::Off,
            wire_micro_tokens: ContourToggle::Off,
            gate2_timeout_ms: 1500,
            authorized_sinks: Vec::new(),
            dictionary_entities: Vec::new(),
        }
    }
}

/// Placeholder emitted when unstructured free text is dropped under 3A (`StrictDrop`).
pub const DROPPED_FREE_TEXT_MARKER: &str = "[DROPPED_FREE_TEXT_NO_GATE2]";
/// Placeholder emitted when Gate-2 verification fails closed (timeout, crash, or hallucination).
pub const BLOCKED_GATE2_MARKER: &str = "[BLOCKED_GATE2_FAIL_CLOSED]";

const FREE_TEXT_KEYS: &[&str] = &[
    "комментарий",
    "назначениеплатежа",
    "анамнез",
    "жалобы",
    "примечание",
    "описание",
    "допсвинф",
    "hrзаметки",
    "comment",
    "comments",
    "paymentpurpose",
    "anamnesis",
    "complaints",
    "clinicalnotes",
    "hrnotes",
];

/// Returns true when a JSON property name denotes an unstructured free-text danger zone.
#[must_use]
pub fn is_free_text_danger_key(key: &str) -> bool {
    let folded: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect();
    FREE_TEXT_KEYS.iter().any(|&k| folded == k)
}

/// Maps a [`RuEntityKind`] to its prompt-cache-stable [`AliasKind`] prefix (`@O/@I/@P/@M/@A`).
#[must_use]
pub const fn alias_kind_for_ru_entity(kind: RuEntityKind) -> AliasKind {
    match kind {
        RuEntityKind::OrgOoo
        | RuEntityKind::OrgAo
        | RuEntityKind::OrgOther
        | RuEntityKind::InnOrg
        | RuEntityKind::Kpp
        | RuEntityKind::Ogrn
        | RuEntityKind::CadastralNumber => AliasKind::Company,
        RuEntityKind::OrgIp | RuEntityKind::Ogrnip => AliasKind::Proprietor,
        RuEntityKind::PatientName | RuEntityKind::OmsPolicy => AliasKind::Patient,
        RuEntityKind::BankAccountSettlement
        | RuEntityKind::BankAccountCorrespondent
        | RuEntityKind::Bik
        | RuEntityKind::BankCardMir
        | RuEntityKind::BankCardVisa
        | RuEntityKind::BankCardMastercard => AliasKind::BankAccount,
        RuEntityKind::PersonName
        | RuEntityKind::EmployeeName
        | RuEntityKind::InnPerson
        | RuEntityKind::Snils
        | RuEntityKind::PassportRf
        | RuEntityKind::PassportDeptCode
        | RuEntityKind::PhoneRf
        | RuEntityKind::AddressRf
        | RuEntityKind::BirthDate => AliasKind::Person,
    }
}

/// Strictly append-only session alias table that compacts BOTH full [`SemanticToken`]s
/// (`[ООО:{{ref:org_...}}]` -> `@O1`) and raw `{{ref:...}}` handles (`@H1`) with exact
/// lossless decoding back to the original canonical wire token.
#[derive(Debug, Default)]
pub struct SessionTokenAliaser {
    next_id: [u32; 6],
    by_canonical: HashMap<String, String>,
    by_micro: HashMap<String, String>,
}

impl SessionTokenAliaser {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Compacts semantic tokens and handles into append-only `@O1`/`@I1`/`@P1`/`@M1`/`@A1`/`@H1`.
    pub fn encode(&mut self, text: &str) -> String {
        let mut spans: Vec<(usize, usize, AliasKind, String)> = Vec::new();
        for tok in iter_semantic_tokens(text) {
            spans.push((
                tok.start,
                tok.end,
                alias_kind_for_ru_entity(tok.token.kind()),
                tok.token.as_str().to_owned(),
            ));
        }
        for handle in iter_handles(text) {
            let inside_semantic = spans
                .iter()
                .any(|(s, e, _, _)| handle.start >= *s && handle.end <= *e);
            if !inside_semantic {
                spans.push((
                    handle.start,
                    handle.end,
                    alias_kind_for_ref(&handle.handle),
                    handle.handle.as_str().to_owned(),
                ));
            }
        }
        spans.sort_by_key(|(start, _, _, _)| *start);

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for (start, end, kind, canonical) in spans {
            if start < cursor {
                continue;
            }
            if let Some(gap) = text.get(cursor..start) {
                push_escaped_at(&mut out, gap);
            }
            let followed_by_digit = text
                .get(end..)
                .and_then(|s| s.as_bytes().first())
                .is_some_and(u8::is_ascii_digit);
            if followed_by_digit {
                out.push_str(&canonical);
            } else {
                let micro = self.assign(kind, canonical);
                out.push_str(&micro);
            }
            cursor = end;
        }
        if let Some(tail) = text.get(cursor..) {
            push_escaped_at(&mut out, tail);
        }
        out
    }

    /// Restores known `@<tag><n>` micro-tokens to exact canonical wire tokens and unescapes `@@`.
    #[must_use]
    pub fn decode(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes.get(i) != Some(&b'@') {
                let len = text
                    .get(i..)
                    .and_then(|s| s.chars().next())
                    .map_or(1, char::len_utf8);
                if let Some(ch) = text.get(i..i + len) {
                    out.push_str(ch);
                }
                i += len;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'@') {
                out.push('@');
                i += 2;
                continue;
            }
            if let Some((consumed, canonical)) = self.try_decode_at(text, i) {
                out.push_str(canonical);
                i += consumed;
                continue;
            }
            out.push('@');
            i += 1;
        }
        out
    }

    fn assign(&mut self, kind: AliasKind, canonical: String) -> String {
        if let Some(existing) = self.by_canonical.get(&canonical) {
            return existing.clone();
        }
        let slot = match kind {
            AliasKind::Company => 0,
            AliasKind::Proprietor => 1,
            AliasKind::Person => 2,
            AliasKind::Patient => 3,
            AliasKind::BankAccount => 4,
            AliasKind::Hash => 5,
        };
        let next = self
            .next_id
            .get_mut(slot)
            .map(|c| {
                *c = c.saturating_add(1);
                *c
            })
            .unwrap_or(1);
        let micro = format!("@{}{next}", kind.prefix());
        self.by_canonical.insert(canonical.clone(), micro.clone());
        self.by_micro.insert(micro.clone(), canonical);
        micro
    }

    fn try_decode_at<'a>(&'a self, text: &str, start: usize) -> Option<(usize, &'a str)> {
        let rest = text.get(start + 1..)?;
        let prefix = rest.chars().next()?;
        AliasKind::from_prefix(prefix)?;
        let after = rest.get(prefix.len_utf8()..)?;
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        let total = 1 + prefix.len_utf8() + digits;
        let candidate = text.get(start..start + total)?;
        let canonical = self.by_micro.get(candidate)?;
        Some((total, canonical.as_str()))
    }
}

fn push_escaped_at(out: &mut String, segment: &str) {
    for ch in segment.chars() {
        if ch == '@' {
            out.push_str("@@");
        } else {
            out.push(ch);
        }
    }
}

/// Fail-closed verdict returned by [`verify_gate2_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate2Decision {
    Clean,
    RedactSpans(Vec<(usize, usize)>),
    FailClosed(&'static str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGate2Span {
    substring: String,
    #[serde(default)]
    risk_class: Option<String>,
}

#[derive(Deserialize)]
struct RawGate2Response {
    verdict: String,
    #[serde(default)]
    spans: Vec<RawGate2Span>,
}

/// Verifies a `broxy.gate2.v1` JSON reply fail-closed (rejects malformed JSON, `block`,
/// `uncertain`, hallucinated substrings, or any attempt to touch existing Broxy handles).
#[must_use]
pub fn verify_gate2_response(original: &str, response_json: &str) -> Gate2Decision {
    let Ok(parsed) = serde_json::from_str::<RawGate2Response>(response_json) else {
        return Gate2Decision::FailClosed("malformed gate2 json");
    };
    match parsed.verdict.as_str() {
        "clean" if parsed.spans.is_empty() => Gate2Decision::Clean,
        "redact" if !parsed.spans.is_empty() => {
            let mut ranges = Vec::with_capacity(parsed.spans.len());
            for span in parsed.spans {
                let _ = span.risk_class;
                if span.substring.is_empty() || span.substring.contains("{{ref:") {
                    return Gate2Decision::FailClosed("armored lock violation in gate2 span");
                }
                let Some(pos) = original.find(&span.substring) else {
                    return Gate2Decision::FailClosed("hallucinated gate2 substring");
                };
                ranges.push((pos, pos + span.substring.len()));
            }
            ranges.sort_by_key(|(s, _)| *s);
            Gate2Decision::RedactSpans(ranges)
        }
        "block" | "uncertain" => Gate2Decision::FailClosed("gate2 blocked or uncertain"),
        _ => Gate2Decision::FailClosed("invalid gate2 verdict"),
    }
}
