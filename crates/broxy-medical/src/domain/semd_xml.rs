//! Structural SEMD (HL7 CDA R2) XML header stripping and `effectiveTime` shifting.

use super::error::MedicalError;
use super::timeline::{TimelineAnchor, parse_any_date};

const SEMD_STRIP_ELEMENTS: &[&str] = &[
    "recordTarget",
    "author",
    "dataEnterer",
    "informant",
    "custodian",
    "legalAuthenticator",
    "authenticator",
    "participant",
    "providerOrganization",
];

/// Removes personal/institutional CDA R2 header elements and shifts `effectiveTime` values.
/// Returns `(rewritten_xml, stripped_elements, shifted_times)`.
pub fn strip_semd_headers_and_times(
    raw_xml: &str,
    anchor: TimelineAnchor,
) -> Result<(String, usize, usize), MedicalError> {
    let mut body = raw_xml.to_string();
    let mut stripped = 0usize;

    for tag in SEMD_STRIP_ELEMENTS {
        let (next, count) = strip_xml_element(&body, tag)?;
        body = next;
        stripped += count;
    }
    let (with_times, shifted) = shift_xml_effective_times(&body, anchor);
    Ok((with_times, stripped, shifted))
}

fn strip_xml_element(input: &str, tag: &str) -> Result<(String, usize), MedicalError> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut cursor = 0usize;

    while let Some(rel) = input.get(cursor..).and_then(|s| s.find(&open)) {
        let start = cursor + rel;
        let after_name = input.as_bytes().get(start + open.len()).copied();
        let boundary_ok = matches!(after_name, Some(b'>' | b' ' | b'\n' | b'\t' | b'/'));
        if !boundary_ok {
            let step = start + open.len();
            out.push_str(input.get(cursor..step).unwrap_or(""));
            cursor = step;
            continue;
        }
        out.push_str(input.get(cursor..start).unwrap_or(""));
        let rest = input.get(start..).unwrap_or("");
        let gt = rest.find('>').ok_or_else(|| MedicalError::MalformedXml(tag.to_string()))?;
        let is_self_closing = gt > 0 && rest.as_bytes().get(gt - 1) == Some(&b'/');
        if is_self_closing {
            cursor = start + gt + 1;
        } else {
            let end_rel = rest
                .find(&close)
                .ok_or_else(|| MedicalError::MalformedXml(format!("unclosed <{tag}>")))?;
            cursor = start + end_rel + close.len();
        }
        count += 1;
    }
    out.push_str(input.get(cursor..).unwrap_or(""));
    Ok((out, count))
}

fn shift_xml_effective_times(input: &str, anchor: TimelineAnchor) -> (String, usize) {
    let needle = "effectiveTime value=\"";
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut cursor = 0usize;

    while let Some(rel) = input.get(cursor..).and_then(|s| s.find(needle)) {
        let start = cursor + rel + needle.len();
        out.push_str(input.get(cursor..start).unwrap_or(""));
        let rest = input.get(start..).unwrap_or("");
        if let Some(quote) = rest.find('"') {
            let raw_val = rest.get(..quote).unwrap_or("");
            if let Ok(date) = parse_any_date(raw_val)
                && let Ok(rel_day) = anchor.shift(date)
            {
                out.push_str(&rel_day.format_marker());
                count += 1;
            } else {
                out.push_str(raw_val);
            }
            cursor = start + quote;
        } else {
            cursor = start;
            break;
        }
    }
    out.push_str(input.get(cursor..).unwrap_or(""));
    (out, count)
}
