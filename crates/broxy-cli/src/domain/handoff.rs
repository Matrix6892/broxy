//! Local diagnostic projection. Only enumerated facts and batch-local IDs leave this module.
use core::net::IpAddr;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const INVALID: &str = "expected a diagnostic JSON object or up to 1024 records";

#[derive(Deserialize)]
struct Record {
    #[serde(alias = "hostname", alias = "hostName")]
    host: Option<String>,
    label: Option<String>,
    ip: Option<IpAddr>,
    port: Option<u16>,
    http: Option<u16>,
    sha256: Option<String>,
    status: Option<String>,
    error: Option<String>,
}

#[derive(Default, Serialize)]
struct Summary {
    #[serde(skip_serializing_if = "Option::is_none")]
    node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Default)]
struct Batch {
    nodes: HashMap<String, usize>,
    addresses: HashMap<IpAddr, usize>,
    digests: HashMap<String, usize>,
}

fn alias<K: Eq + std::hash::Hash>(map: &mut HashMap<K, usize>, family: &str, key: K) -> String {
    let next = map.len() + 1;
    format!("{family}-{}", map.entry(key).or_insert(next))
}

impl Batch {
    fn address(&mut self, ip: IpAddr) -> String {
        let family = if ip.is_ipv4() { "v4" } else { "v6" };
        if ip.is_loopback() {
            format!("{family}-loopback")
        } else if ip.is_unspecified() {
            format!("{family}-wildcard")
        } else {
            alias(&mut self.addresses, family, ip)
        }
    }

    fn summary(&mut self, row: Record) -> Result<Summary, &'static str> {
        let device =
            broxy_scanner::domain::fingerprint::environment_marker("status", row.status.as_deref());
        let node = row
            .host
            .or_else(|| row.label.filter(|_| device))
            .filter(|name| !name.is_empty())
            .map(|name| alias(&mut self.nodes, "host", name.to_ascii_lowercase()));
        let digest = match row.sha256 {
            Some(hash) if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => Some(
                alias(&mut self.digests, "sha256", hash.to_ascii_lowercase()),
            ),
            Some(_) => return Err(INVALID),
            None => None,
        };
        let address = row.ip.map(|ip| self.address(ip));
        let port = row.port;
        let http = row.http.filter(|code| (100..=599).contains(code));
        let status = row
            .status
            .filter(|s| device || matches!(s.as_str(), "ok" | "failed" | "timeout" | "degraded"));
        let error = row.error.filter(|s| {
            matches!(
                s.as_str(),
                "ECONNREFUSED"
                    | "ECONNRESET"
                    | "ETIMEDOUT"
                    | "ENOTFOUND"
                    | "EHOSTUNREACH"
                    | "EAI_AGAIN"
                    | "EACCES"
                    | "ENOENT"
            )
        });
        if node.is_none()
            && address.is_none()
            && digest.is_none()
            && port.is_none()
            && http.is_none()
            && status.is_none()
            && error.is_none()
        {
            return Err(INVALID);
        }
        Ok(Summary {
            node,
            address,
            digest,
            port,
            http,
            status,
            error,
        })
    }
}

/// Serialize only after all rows succeed. Invalid input must never reach an error message.
pub fn project(input: &[u8]) -> Result<String, &'static str> {
    let mut batch = Batch::default();
    let many = input.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[');
    let records: Vec<Record> = if many {
        serde_json::from_slice(input).map_err(|_| INVALID)?
    } else {
        vec![serde_json::from_slice(input).map_err(|_| INVALID)?]
    };
    if !(1..=1024).contains(&records.len()) {
        return Err(INVALID);
    }
    let safe = records
        .into_iter()
        .map(|row| batch.summary(row))
        .collect::<Result<Vec<_>, _>>()?;
    serde_json::to_string(&safe).map_err(|_| INVALID)
}
