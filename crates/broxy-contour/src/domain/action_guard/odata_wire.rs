//! Canonical OData HTTP wire parser and typed call synthesizer (percent-decoding once,
//! rejecting duplicate/unknown query parameters, and serializing approved drafts once).
use crate::domain::action_guard::draft_json::DraftNode;
use crate::domain::action_guard::odata::ODataOperation;

/// Canonical HTTP call synthesized exclusively from a consumed [`crate::ApprovedODataAction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalODataCall {
    pub method: String,
    pub path: String,
    pub body: Option<String>,
    pub max_rows: Option<u32>,
}

pub(super) fn synthesize_canonical_call<E>(
    op: ODataOperation,
    draft: Option<DraftNode>,
    mut rehydrate: impl FnMut(&str) -> Result<String, E>,
    mut on_ser_err: impl FnMut(String) -> E,
) -> Result<CanonicalODataCall, E> {
    match op {
        ODataOperation::ReadEntity {
            entity,
            top,
            filter,
            select,
        } => {
            let mut params = Vec::new();
            if let Some(n) = top {
                params.push(format!("$top={n}"));
            }
            if let Some(raw_filter) = filter {
                let resolved = rehydrate(&raw_filter)?;
                params.push(format!("$filter={}", percent_encode_query_val(&resolved)));
            }
            if !select.is_empty() {
                params.push(format!("$select={}", select.join(",")));
            }
            params.push("$format=json".to_owned());
            Ok(CanonicalODataCall {
                method: "GET".to_owned(),
                path: format!("/odata/standard.odata/{entity}?{}", params.join("&")),
                body: None,
                max_rows: top,
            })
        }
        ODataOperation::CreateDraft { entity, .. } => {
            let mut tree = draft.ok_or_else(|| on_ser_err("missing validated draft AST".into()))?;
            tree.map_strings(&mut rehydrate)?;
            let body = tree.to_canonical_json().map_err(&mut on_ser_err)?;
            Ok(CanonicalODataCall {
                method: "POST".to_owned(),
                path: format!("/odata/standard.odata/{entity}"),
                body: Some(body),
                max_rows: None,
            })
        }
        ODataOperation::PostDocument { .. }
        | ODataOperation::DeleteEntity { .. }
        | ODataOperation::UpdatePermissions { .. }
        | ODataOperation::BankPaymentExecute { .. }
        | ODataOperation::ExecuteRaw { .. } => {
            Err(on_ser_err("unreachable unapproved OData operation".into()))
        }
    }
}

pub(super) fn extract_entity(path: &str) -> String {
    let without_query = path.split('?').next().unwrap_or(path);
    let trimmed = without_query.trim_start_matches('/');
    let segment = trimmed
        .strip_prefix("odata/standard.odata/")
        .unwrap_or(trimmed);
    segment.split('(').next().unwrap_or(segment).to_owned()
}

pub(super) fn parse_get_request(path: &str) -> ODataOperation {
    let entity = extract_entity(path);
    let mut top = None;
    let mut filter = None;
    let mut select: Option<Vec<String>> = None;
    let mut format_seen = false;
    if let Some((_, query)) = path.split_once('?') {
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let Some((raw_key, raw_val)) = pair.split_once('=') else {
                return raw_get(path);
            };
            let (Some(key), Some(val)) = (percent_decode_once(raw_key), percent_decode_once(raw_val))
            else {
                return raw_get(path);
            };
            match key.as_str() {
                "$top" if top.is_none() => match val.parse::<u32>() {
                    Ok(n) => top = Some(n),
                    Err(_) => return raw_get(path),
                },
                "$filter" if filter.is_none() => filter = Some(val),
                "$select" if select.is_none() => {
                    select = Some(val.split(',').map(|s| s.trim().to_owned()).collect());
                }
                "$format" if val.eq_ignore_ascii_case("json") && !format_seen => {
                    format_seen = true;
                }
                _ => return raw_get(path),
            }
        }
    }
    ODataOperation::ReadEntity {
        entity,
        top,
        filter,
        select: select.unwrap_or_default(),
    }
}

fn raw_get(path: &str) -> ODataOperation {
    ODataOperation::ExecuteRaw {
        method: "GET".to_owned(),
        path: path.to_owned(),
    }
}

fn percent_decode_once(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'%' {
            let hi = hex_val(*bytes.get(i + 1)?)?;
            let lo = hex_val(*bytes.get(i + 2)?)?;
            let decoded = (hi << 4) | lo;
            if decoded < 0x20 || decoded == 0x7f {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else if byte == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(byte);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_query_val(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let safe = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'\'' | b'(' | b')' | b',');
        if safe {
            out.push(char::from(*byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
