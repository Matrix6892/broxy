//! Namespace-aware structural SEMD (HL7 CDA R2) XML header stripping and `effectiveTime` shifting.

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

/// Returns true when `raw` looks like an HL7 CDA R2 / SEMD XML document (with or without
/// an XML namespace prefix such as `<cda:ClinicalDocument>` or `<hl7:recordTarget>`).
#[must_use]
pub fn looks_like_semd_xml(raw: &str) -> bool {
    let trimmed = raw.trim_start();
    if !trimmed.starts_with('<') {
        return false;
    }
    has_xml_local_tag(trimmed, "ClinicalDocument")
        || has_xml_local_tag(trimmed, "recordTarget")
        || trimmed.contains("urn:hl7-org:v3")
}

/// Removes personal/institutional CDA R2 header elements (namespace-aware, fail-closed on
/// unclosed tags) and shifts `effectiveTime` values.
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

fn has_xml_local_tag(input: &str, local_name: &str) -> bool {
    find_next_open_tag(input, 0, local_name).is_some()
}

struct OpenTagMatch {
    start: usize,
    tag_end: usize,
    self_closing: bool,
    prefix: String,
}

fn find_next_open_tag(input: &str, from: usize, local_name: &str) -> Option<OpenTagMatch> {
    let bytes = input.as_bytes();
    let mut cursor = from;
    while let Some(rel) = input.get(cursor..).and_then(|s| s.find('<')) {
        let start = cursor + rel;
        let name_start = start + 1;
        let first = bytes.get(name_start).copied()?;
        if !is_xml_name_start(first) {
            cursor = name_start;
            continue;
        }
        let mut name_end = name_start + 1;
        while let Some(&b) = bytes.get(name_end) {
            if is_xml_name_char(b) {
                name_end += 1;
            } else {
                break;
            }
        }
        let full_name = input.get(name_start..name_end)?;
        let (prefix, local) = match full_name.split_once(':') {
            Some((p, l)) => (p, l),
            None => ("", full_name),
        };
        let boundary_ok = matches!(
            bytes.get(name_end).copied(),
            Some(b'>' | b' ' | b'\n' | b'\r' | b'\t' | b'/')
        );
        if local == local_name && boundary_ok {
            let rest = input.get(name_end..)?;
            let gt_rel = rest.find('>')?;
            let tag_end = name_end + gt_rel + 1;
            let self_closing = gt_rel > 0 && rest.as_bytes().get(gt_rel - 1) == Some(&b'/');
            return Some(OpenTagMatch {
                start,
                tag_end,
                self_closing,
                prefix: prefix.to_owned(),
            });
        }
        cursor = name_end;
    }
    None
}

fn strip_xml_element(input: &str, local_tag: &str) -> Result<(String, usize), MedicalError> {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut cursor = 0usize;

    while let Some(open) = find_next_open_tag(input, cursor, local_tag) {
        out.push_str(input.get(cursor..open.start).unwrap_or(""));
        if open.self_closing {
            cursor = open.tag_end;
            count += 1;
            continue;
        }
        let close_qname = if open.prefix.is_empty() {
            local_tag.to_owned()
        } else {
            format!("{}:{local_tag}", open.prefix)
        };
        let close_end = find_matching_close(input, open.tag_end, &close_qname)
            .ok_or_else(|| MedicalError::MalformedXml(format!("unclosed <{close_qname}>")))?;
        cursor = close_end;
        count += 1;
    }
    out.push_str(input.get(cursor..).unwrap_or(""));
    Ok((out, count))
}

fn find_matching_close(input: &str, after_open: usize, qname: &str) -> Option<usize> {
    let open_prefix = format!("<{qname}");
    let close_prefix = format!("</{qname}");
    let bytes = input.as_bytes();
    let mut depth = 1usize;
    let mut pos = after_open;
    while pos < input.len() {
        let rel = input.get(pos..)?.find('<')?;
        let idx = pos + rel;
        if input.get(idx..)?.starts_with(&close_prefix) {
            let after = idx + close_prefix.len();
            if matches!(bytes.get(after).copied(), Some(b'>' | b' ' | b'\t' | b'\n' | b'\r')) {
                let gt = input.get(after..)?.find('>')?;
                depth -= 1;
                pos = after + gt + 1;
                if depth == 0 {
                    return Some(pos);
                }
                continue;
            }
        } else if input.get(idx..)?.starts_with(&open_prefix) {
            let after = idx + open_prefix.len();
            if matches!(bytes.get(after).copied(), Some(b'>' | b' ' | b'\t' | b'\n' | b'\r' | b'/')) {
                let gt = input.get(after..)?.find('>')?;
                let self_closing = gt > 0 && bytes.get(after + gt - 1) == Some(&b'/');
                if !self_closing {
                    depth += 1;
                }
                pos = after + gt + 1;
                continue;
            }
        }
        pos = idx + 1;
    }
    None
}

fn shift_xml_effective_times(input: &str, anchor: TimelineAnchor) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut cursor = 0usize;

    while let Some(open) = find_next_open_tag(input, cursor, "effectiveTime") {
        out.push_str(input.get(cursor..open.start).unwrap_or(""));
        let tag_slice = input.get(open.start..open.tag_end).unwrap_or("");
        let (rewritten, shifted) = shift_value_attr(tag_slice, anchor);
        out.push_str(&rewritten);
        count += shifted;
        cursor = open.tag_end;
    }
    out.push_str(input.get(cursor..).unwrap_or(""));
    (out, count)
}

fn shift_value_attr(tag: &str, anchor: TimelineAnchor) -> (String, usize) {
    let needle = "value=\"";
    let Some(rel) = tag.find(needle) else {
        return (tag.to_owned(), 0);
    };
    let val_start = rel + needle.len();
    let Some(rest) = tag.get(val_start..) else {
        return (tag.to_owned(), 0);
    };
    let Some(quote) = rest.find('"') else {
        return (tag.to_owned(), 0);
    };
    let raw_val = rest.get(..quote).unwrap_or("");
    if let Ok(date) = parse_any_date(raw_val)
        && let Ok(rel_day) = anchor.shift(date)
    {
        let mut out = String::with_capacity(tag.len());
        out.push_str(tag.get(..val_start).unwrap_or(""));
        out.push_str(&rel_day.format_marker());
        out.push_str(tag.get(val_start + quote..).unwrap_or(""));
        return (out, 1);
    }
    (tag.to_owned(), 0)
}

fn is_xml_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_xml_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
}
