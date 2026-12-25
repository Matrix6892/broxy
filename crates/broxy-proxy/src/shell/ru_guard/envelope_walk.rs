//! Shell-boundary JSON helpers (`serde_json::Value`), real UTC clock helpers, OS-random
//! clinical episode seeding, and optional `0600` durable Zero-Trace JSONL audit logging.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use broxy_medical::ClinicalDate;
use broxy_ru_pii::{
    AuditDay, RuEntityKind, SessionDictionary, SessionDictionaryBuilder, ZeroTraceAuditEvent,
};
use broxy_wire_opt::SYSTEM_PROMPT_PRIMER;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};

use crate::domain::error::ProxyError;
use crate::domain::json_node::JsonNode;

/// Returns today's real UTC calendar date as `(year, month, day)` via Hinnant's civil algorithm.
#[must_use]
pub(super) fn current_utc_ymd() -> (i32, u8, u8) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = i32::try_from(y + i64::from(m <= 2)).unwrap_or(2026);
    let month = u8::try_from(m).unwrap_or(1);
    let day = u8::try_from(d).unwrap_or(1);
    (year, month, day)
}

pub(super) fn current_utc_audit_day() -> Result<AuditDay, ProxyError> {
    let (y, m, d) = current_utc_ymd();
    let y_u16 = u16::try_from(y).unwrap_or(2026);
    AuditDay::from_ymd(y_u16, m, d).map_err(|e| ProxyError::Io(e.to_string()))
}

pub(super) fn current_utc_clinical_date() -> Result<ClinicalDate, ProxyError> {
    let (y, m, d) = current_utc_ymd();
    ClinicalDate::new(y, m, d).map_err(|e| ProxyError::Io(e.to_string()))
}

pub(super) fn fresh_random_seed() -> Result<[u8; 32], ProxyError> {
    let mut seed = [0u8; 32];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| ProxyError::Io("OS entropy unavailable for clinical anchor seed".into()))?;
    Ok(seed)
}

pub(super) fn fresh_request_id() -> Result<String, ProxyError> {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut bytes = [0u8; 12];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ProxyError::Io("OS entropy unavailable for gate2 request_id".into()))?;
    let mut out = String::with_capacity(24);
    for b in bytes {
        if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
            out.push(hi);
        }
        if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(lo);
        }
    }
    Ok(out)
}

/// Parses JSON strictly rejecting duplicate object keys (including escaped aliases) via
/// [`crate::domain::guard_json::parse`], converting directly into [`serde_json::Value`].
pub(super) fn parse_unique_json_value(bytes: &[u8]) -> Result<Value, ProxyError> {
    crate::domain::guard_json::parse(bytes).map(json_node_to_value)
}

fn json_node_to_value(node: JsonNode) -> Value {
    match node {
        JsonNode::Null => Value::Null,
        JsonNode::Bool(b) => Value::Bool(b),
        JsonNode::Number(n) => Value::Number(n),
        JsonNode::String(s) => Value::String(s),
        JsonNode::Array(items) => Value::Array(items.into_iter().map(json_node_to_value).collect()),
        JsonNode::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, json_node_to_value(v)))
                .collect(),
        ),
    }
}

/// Idempotently ensures the 4-line prompt-cache-stable `SYSTEM_PROMPT_PRIMER` is present
/// on provider chat payloads (OpenAI/DeepSeek, Anthropic, Gemini) (`P1-08`).
pub(super) fn inject_cached_primer(root: &mut Value) {
    let Some(obj) = root.as_object_mut() else {
        return;
    };
    if obj.get("messages").is_some_and(Value::is_array) {
        let is_anthropic = obj.contains_key("system") || obj.contains_key("max_tokens");
        if is_anthropic {
            match obj.get_mut("system") {
                Some(Value::String(sys)) => {
                    if !sys.contains(SYSTEM_PROMPT_PRIMER) {
                        *sys = format!("{SYSTEM_PROMPT_PRIMER}\n\n{sys}");
                    }
                }
                None => {
                    obj.insert("system".to_owned(), Value::String(SYSTEM_PROMPT_PRIMER.to_owned()));
                }
                Some(_) => {}
            }
            return;
        }
        if let Some(Value::Array(messages)) = obj.get_mut("messages") {
            let already_primed = messages.first().is_some_and(|m| {
                m.get("role").and_then(Value::as_str) == Some("system")
                    && m.get("content")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.contains(SYSTEM_PROMPT_PRIMER))
            });
            if !already_primed {
                messages.insert(0, json!({"role": "system", "content": SYSTEM_PROMPT_PRIMER}));
            }
        }
        return;
    }
    if obj.contains_key("contents") {
        let first_part = obj
            .get("systemInstruction")
            .and_then(|s| s.get("parts"))
            .and_then(Value::as_array)
            .and_then(|p| p.first());
        let already = first_part
            .and_then(|p| p.get("text"))
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains(SYSTEM_PROMPT_PRIMER));
        if !already {
            obj.insert(
                "systemInstruction".to_owned(),
                json!({"parts": [{"text": SYSTEM_PROMPT_PRIMER}]}),
            );
        }
    }
}

pub(super) fn build_dictionary(
    entities: &[(RuEntityKind, String)],
) -> Result<SessionDictionary, ProxyError> {
    let mut builder = SessionDictionaryBuilder::new();
    for (kind, text) in entities {
        match kind {
            RuEntityKind::OrgOoo
            | RuEntityKind::OrgAo
            | RuEntityKind::OrgIp
            | RuEntityKind::OrgOther => {
                let _b = builder
                    .add_organization(text)
                    .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
            }
            RuEntityKind::PersonName
            | RuEntityKind::EmployeeName
            | RuEntityKind::PatientName
            | RuEntityKind::InnPerson
            | RuEntityKind::InnOrg
            | RuEntityKind::Snils
            | RuEntityKind::Ogrn
            | RuEntityKind::Ogrnip
            | RuEntityKind::Kpp
            | RuEntityKind::Bik
            | RuEntityKind::BankAccountSettlement
            | RuEntityKind::BankAccountCorrespondent
            | RuEntityKind::BankCardMir
            | RuEntityKind::BankCardVisa
            | RuEntityKind::BankCardMastercard
            | RuEntityKind::PassportRf
            | RuEntityKind::PassportDeptCode
            | RuEntityKind::PhoneRf
            | RuEntityKind::OmsPolicy
            | RuEntityKind::CadastralNumber
            | RuEntityKind::AddressRf
            | RuEntityKind::NetworkAddress
            | RuEntityKind::IdentityDocument
            | RuEntityKind::BirthDate => {
                let _b = builder
                    .add_person(*kind, text)
                    .map_err(|e| ProxyError::InvalidHttp(e.to_string()))?;
            }
        }
    }
    builder
        .build()
        .map_err(|e| ProxyError::InvalidHttp(e.to_string()))
}

/// Appends a privacy-preserving Zero-Trace snapshot record (`0` bytes of PII) to a `0600` JSONL file.
pub(super) fn append_zero_trace_audit_log(
    path: &Path,
    generation: u16,
    day: AuditDay,
    events: &[ZeroTraceAuditEvent],
) {
    if let Some(parent) = path.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return;
    }
    let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
    else {
        return;
    };
    if fs::set_permissions(path, fs::Permissions::from_mode(0o600)).is_err() {
        return;
    }
    let record = json!({
        "schema": "broxy.rkn140.audit.v1",
        "day": day.as_u32(),
        "generation": generation,
        "events": events,
    });
    if let Ok(line) = serde_json::to_string(&record)
        && let Err(err) = writeln!(file, "{line}")
    {
        drop(err);
    }
}
