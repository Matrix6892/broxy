use broxy_proxy::Gate2Request;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Person,
    Address,
    Patient,
    Employee,
    CommercialSecret,
}

impl Kind {
    pub(crate) fn combine(self, next: Self) -> Result<Self, &'static str> {
        use Kind::{Address, CommercialSecret, Employee, Patient, Person};
        match (self, next) {
            (Person | Address, kind) => Ok(kind),
            (kind, Person | Address) => Ok(kind),
            (Patient, Patient) | (Employee, Employee) | (CommercialSecret, CommercialSecret) => {
                Ok(self)
            }
            (Patient, Employee | CommercialSecret)
            | (Employee, Patient | CommercialSecret)
            | (CommercialSecret, Patient | Employee) => Err("conflicting context classes"),
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct Hit {
    pub substring: String,
    pub kind: Kind,
}

#[derive(Serialize)]
struct Span {
    start_byte: usize,
    end_byte: usize,
    text: String,
    kind: Kind,
}
#[derive(Serialize)]
struct Reply {
    protocol: String,
    request_id: String,
    verdict: String,
    spans: Vec<Span>,
}
pub fn response(req: &Gate2Request, hits: &[Hit]) -> Result<String, &'static str> {
    use broxy_proxy::{GATE2_PROTOCOL_VERSION, Gate2Decision, verify_gate2_v1_response};
    if req.protocol != GATE2_PROTOCOL_VERSION
        || req.request_id.is_empty()
        || req.request_id.len() > 128
        || hits.len() > 128
        || req.max_output_tokens == 0
    {
        return Err("invalid envelope");
    }
    let mut spans = Vec::new();
    for hit in hits {
        let start = req
            .text
            .find(&hit.substring)
            .ok_or("unmatched model text")?;
        spans.push(Span {
            start_byte: start,
            end_byte: start + hit.substring.len(),
            text: hit.substring.to_owned(),
            kind: hit.kind,
        });
    }
    let verdict = if spans.is_empty() {
        "safe"
    } else {
        "sensitive"
    };
    let wire = serde_json::to_string(&Reply {
        protocol: GATE2_PROTOCOL_VERSION.to_owned(),
        request_id: req.request_id.to_owned(),
        verdict: verdict.into(),
        spans,
    })
    .map_err(|_| "serialize")?;
    if wire.len() >= 65536 {
        return Err("oversized response");
    }
    match verify_gate2_v1_response(&req.request_id, &req.text, &wire) {
        Gate2Decision::FailClosed(reason) => Err(reason),
        Gate2Decision::Safe | Gate2Decision::RedactSpans(_) => Ok(wire),
    }
}

pub fn blocked(req: &Gate2Request) -> Result<String, serde_json::Error> {
    serde_json::to_string(&Reply {
        protocol: broxy_proxy::GATE2_PROTOCOL_VERSION.to_owned(),
        request_id: req.request_id.to_owned(),
        verdict: "uncertain".into(),
        spans: Vec::new(),
    })
}
