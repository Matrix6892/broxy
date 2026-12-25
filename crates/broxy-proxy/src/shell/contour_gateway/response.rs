//! Contour response post-processing: response `RowBudget` enforcement (`P0-09`),
//! header allowlist & CP1251 charset normalization (`P0-04`, `P1-06`), OData `$metadata`
//! schema classification (`P1-05`, `P1-07`), `/_broxy/reconcile` (`P1-07`), and TSV projection (`P1-08`).

use broxy_contour::{
    ClassificationPolicy, LedgerEntry, ReconcileConfig, classify_schema, parse_odata_metadata,
    reconcile_ledgers,
};
use serde::Deserialize;
use serde_json::Value;

use crate::domain::cloud_wire::filter_contour_response_headers;
use crate::domain::error::ProxyError;
use crate::domain::http::{BodyMedia, HttpResponseHead};

/// Enforces `max_rows` on an upstream JSON OData (`value[]`), SQL (`rows[]`), or root array (`P0-09`).
pub(super) fn enforce_response_row_budget(raw_json: &[u8], max_rows: u32) -> Result<(), String> {
    let Ok(val) = serde_json::from_slice::<Value>(raw_json) else {
        return Ok(());
    };
    let count = if let Some(arr) = val.as_array() {
        arr.len()
    } else if let Some(arr) = val.get("value").and_then(Value::as_array) {
        arr.len()
    } else if let Some(arr) = val.get("rows").and_then(Value::as_array) {
        arr.len()
    } else {
        0
    };
    if count > usize::try_from(max_rows).unwrap_or(usize::MAX) {
        return Err(format!(
            "upstream response returned {count} rows exceeding approved row budget ({max_rows})"
        ));
    }
    Ok(())
}

/// Converts a redacted OData JSON `value[]` (or root array of objects) into canonical TSV (`P1-08`).
pub(super) fn project_json_to_tsv(redacted_json: &[u8]) -> Option<String> {
    let val: Value = serde_json::from_slice(redacted_json).ok()?;
    let rows = val
        .as_array()
        .or_else(|| val.get("value").and_then(Value::as_array))
        .or_else(|| val.get("rows").and_then(Value::as_array))?;
    let first = rows.first()?.as_object()?;
    let cols: Vec<&String> = first.keys().collect();
    if cols.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (i, c) in cols.iter().enumerate() {
        if i > 0 {
            out.push('\t');
        }
        out.push_str(&sanitize_tsv_cell(c));
    }
    out.push('\n');
    for row in rows {
        let Some(obj) = row.as_object() else {
            continue;
        };
        for (i, c) in cols.iter().enumerate() {
            if i > 0 {
                out.push('\t');
            }
            if let Some(cell) = obj.get(*c) {
                let s = match cell {
                    Value::String(v) => v.clone(),
                    Value::Null => String::new(),
                    Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
                        cell.to_string()
                    }
                };
                out.push_str(&sanitize_tsv_cell(&s));
            }
        }
        out.push('\n');
    }
    Some(out)
}

fn sanitize_tsv_cell(cell: &str) -> String {
    cell.replace(['\t', '\r', '\n'], " ")
}

/// Classifies an upstream 1C OData `$metadata` EDMX XML payload into a safe 5-tier schema report.
pub(super) fn classify_odata_metadata_xml(raw_xml: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let xml = std::str::from_utf8(raw_xml)
        .map_err(|_| ProxyError::InvalidHttp("$metadata XML must be UTF-8".into()))?;
    let schemas = parse_odata_metadata(xml)
        .map_err(|e| ProxyError::InvalidHttp(format!("invalid OData $metadata XML: {e}")))?;
    let report = classify_schema(&schemas, ClassificationPolicy::high_compliance());
    serde_json::to_vec(&report).map_err(|e| ProxyError::InvalidHttp(e.to_string()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReconcileReq {
    left: Vec<LedgerEntry>,
    right: Vec<LedgerEntry>,
    config: Option<ReconcileConfig>,
}

/// Runs deterministic integer-kopeck reconciliation directly inside the local contour (`P1-07`).
pub(super) fn run_local_reconcile(body: &str) -> Result<Vec<u8>, String> {
    let req: RawReconcileReq =
        serde_json::from_str(body).map_err(|e| format!("invalid reconcile JSON: {e}"))?;
    let cfg = match req.config {
        Some(c) => c,
        None => ReconcileConfig::new(1, 200, 100).map_err(|e| e.to_string())?,
    };
    let digest = reconcile_ledgers(&req.left, &req.right, cfg)
        .map_err(|e| format!("reconciliation failed: {e}"))?;
    serde_json::to_vec(&digest).map_err(|e| e.to_string())
}

/// Serializes an HTTP/1.1 200 response using ONLY allowlisted safe contour headers (`P0-04`).
pub(super) fn build_safe_contour_response(
    resp_head: &HttpResponseHead,
    body: &[u8],
    override_content_type: Option<&str>,
    transcoded_utf8: bool,
) -> Vec<u8> {
    let filtered = filter_contour_response_headers(&resp_head.headers, transcoded_utf8);
    let mut head = format!(
        "HTTP/1.1 {} OK\r\n",
        resp_head.status_code
    );
    let mut has_ct = false;
    for (k, v) in filtered {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
            if let Some(ct) = override_content_type {
                head.push_str(&format!("Content-Type: {ct}\r\n"));
                continue;
            }
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ct {
        let fallback = override_content_type.unwrap_or(match resp_head.body_media() {
            BodyMedia::Json => "application/json; charset=utf-8",
            BodyMedia::Text | BodyMedia::Sse => "text/plain; charset=utf-8",
            BodyMedia::Compressed(_) | BodyMedia::OpaqueBinary => "application/octet-stream",
        });
        head.push_str(&format!("Content-Type: {fallback}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}
