use super::wire::{Hit, Kind, response};
use broxy_proxy::{Gate2Decision, Gate2Request, verify_gate2_v1_response};
#[derive(Deserialize)]
struct RawCase {
    id: String,
    text: String,
    gold_spans: Vec<RawHit>,
    must_preserve: Vec<String>,
}
#[derive(Deserialize)]
struct RawHit {
    substring: String,
    kind: Option<Kind>,
    risk_class: Option<String>,
    start: Option<usize>,
    end: Option<usize>,
}
use super::synthetic::{expand, inject};
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
pub struct Case {
    pub id: String,
    pub text: String,
    pub gold_spans: Vec<Hit>,
    pub must_preserve: Vec<String>,
}

pub fn decode(line: &str) -> Result<Case, &'static str> {
    let live = line.replace("[[ref:", "{{ref:").replace("]]", "}}");
    let raw: RawCase = serde_json::from_str(&live).map_err(|_| "invalid case")?;
    let mut hits = Vec::new();
    for hit in raw.gold_spans {
        let kind = match (hit.kind, hit.risk_class.as_deref()) {
            (Some(k), None) => k,
            (None, Some("DIRECT_PII")) => Kind::Person,
            (None, Some("QUASI_ID")) => Kind::Employee,
            (None, Some("MEDICAL_SECRET")) => Kind::Patient,
            (None, Some("COMMERCIAL_SECRET")) => Kind::CommercialSecret,
            _ => return Err("bad label"),
        };
        if let (Some(start), Some(end)) = (hit.start, hit.end) {
            let found: String = raw
                .text
                .chars()
                .skip(start)
                .take(end.saturating_sub(start))
                .collect();
            if found != hit.substring {
                return Err("bad gold offsets");
            }
        } else if hit.start != hit.end {
            return Err("incomplete range");
        }
        hits.push(Hit {
            kind,
            substring: hit.substring,
        });
    }
    Ok(Case {
        id: raw.id,
        text: raw.text,
        gold_spans: hits,
        must_preserve: raw.must_preserve,
    })
}
pub fn synth(template: &str, id: String, n: usize) -> Result<Case, &'static str> {
    let input = if id.starts_with("pair-") {
        // Paired examples must get the same prefix regardless of BIO markers.
        let marker = inject("", n);
        format!("{marker} {template}").trim_start().to_owned()
    } else if id.starts_with("holdout-") {
        template.to_owned()
    } else {
        inject(template, n)
    };
    let rendered = expand(&input, n)?;
    let mut rest = rendered.as_str();
    let mut text = String::new();
    let mut hits = Vec::new();
    let mut keep = Vec::new();
    while let Some((prefix, tag)) = rest.split_once('<') {
        text.push_str(prefix);
        if prefix.chars().any(char::is_alphabetic) {
            keep.push(prefix.to_owned());
        }
        let (label, next) = tag.split_once('>').ok_or("missing closing tag")?;
        let (class, value) = label.split_once('|').ok_or("missing class")?;
        let kind = match class {
            "person" => Kind::Person,
            "employee" => Kind::Employee,
            "address" => Kind::Address,
            "patient" => Kind::Patient,
            "commercial_secret" => Kind::CommercialSecret,
            _ => return Err("unknown risk"),
        };
        text.push_str(value);
        hits.push(Hit {
            substring: value.into(),
            kind,
        });
        rest = next;
    }
    text.push_str(rest);
    if rest.chars().any(char::is_alphabetic) {
        keep.push(rest.to_owned());
    }
    Ok(Case {
        id,
        text,
        gold_spans: hits,
        must_preserve: keep,
    })
}
/// Each supervised character has one BIO owner, including implicit exact repeats.
fn check_owners(case: &Case) -> Result<(), &'static str> {
    let mut assigned = std::collections::BTreeMap::new();
    for hit in &case.gold_spans {
        for (start, _) in case.text.char_indices() {
            if case
                .text
                .get(start..)
                .is_some_and(|tail| tail.starts_with(&hit.substring))
            {
                let owner = (start + hit.substring.len(), hit.kind);
                if assigned
                    .insert(start, owner)
                    .is_some_and(|other| other != owner)
                {
                    return Err("conflicting BIO owners");
                }
            }
        }
    }
    let mut previous_end = 0;
    for (start, (end, _)) in assigned {
        if start < previous_end {
            return Err("overlapping BIO labels");
        }
        previous_end = end;
    }
    Ok(())
}
pub fn validate(case: &Case) -> Result<(), &'static str> {
    if case.id.is_empty() || case.text.is_empty() {
        return Err("empty fixture");
    }
    let req = Gate2Request::new(case.id.to_owned(), case.text.to_owned());
    let wire = response(&req, &case.gold_spans)?;
    check_owners(case)?;
    let spans = match verify_gate2_v1_response(&case.id, &case.text, &wire) {
        Gate2Decision::Safe => Vec::new(),
        Gate2Decision::RedactSpans(s) => s,
        Gate2Decision::FailClosed(reason) => return Err(reason),
    };
    for keep in &case.must_preserve {
        if keep.is_empty() || !case.text.contains(keep) {
            return Err("missing control");
        }
        for (start, _) in case.text.match_indices(keep) {
            if spans
                .iter()
                .any(|s| s.start_byte < start + keep.len() && start < s.end_byte)
            {
                return Err("conflicting labels");
            }
        }
    }
    Ok(())
}
