//! Closed-world typed recursive parser for flat JSON, nested/multi-group JSON, and NDJSON batches.
use broxy_ops::Tree;
use core::net::IpAddr;
use serde::Serialize;
use std::collections::BTreeMap;

pub(super) const INVALID: &str =
    "expected valid JSON, nested diagnostic batch, or NDJSON (up to 4096 records)";
const MAX_RECORDS: usize = 4096;
const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Health { Failing, Unknown, Healthy }

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(super) struct DiagFields {
    pub(super) health: Health,
    #[serde(skip_serializing_if = "Option::is_none")] pub(super) status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")] pub(super) http: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")] pub(super) error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub(super) exit_code: Option<i32>,
}

#[derive(Debug, Clone)]
pub(super) struct Fact {
    pub(super) diag: DiagFields,
    pub(super) node: Option<String>,
    pub(super) ip: Option<IpAddr>,
    pub(super) port: Option<u16>,
    pub(super) sha256: Option<String>,
}

pub(super) fn parse_facts(input: &[u8]) -> Result<Vec<Fact>, &'static str> {
    let trimmed = std::str::from_utf8(input).map_err(|_| INVALID)?.trim();
    if trimmed.is_empty() { return Err(INVALID); }
    let mut facts = Vec::new();
    if let Ok(tree) = serde_json::from_str::<Tree>(trimmed) {
        collect(&tree, 0, &mut facts)?;
    } else if trimmed.starts_with('{') {
        for line in trimmed.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let before = facts.len();
            collect(&serde_json::from_str::<Tree>(line).map_err(|_| INVALID)?, 0, &mut facts)?;
            if facts.len() == before { return Err(INVALID); }
        }
    } else { return Err(INVALID); }
    if facts.is_empty() || facts.len() > MAX_RECORDS { return Err(INVALID); }
    Ok(facts)
}

fn collect(node: &Tree, depth: usize, out: &mut Vec<Fact>) -> Result<(), &'static str> {
    if depth > MAX_DEPTH || out.len() > MAX_RECORDS { return Err(INVALID); }
    match node {
        Tree::Seq(items) => {
            let (start, mut skipped) = (out.len(), 0usize);
            for item in items {
                let before = out.len();
                collect(item, depth + 1, out)?;
                if out.len() == before { skipped += 1; }
            }
            if out.len() > start {
                for _ in 0..skipped {
                    if out.len() >= MAX_RECORDS { return Err(INVALID); }
                    out.push(Fact {
                        diag: DiagFields { health: Health::Unknown, status: None, http: None, error: None, exit_code: None },
                        node: None, ip: None, port: None, sha256: None,
                    });
                }
            }
        }
        Tree::Map(map) => {
            if let Some(fact) = parse_object(map)? {
                if out.len() >= MAX_RECORDS { return Err(INVALID); }
                out.push(fact);
            }
            for child in map.values() {
                if matches!(child, Tree::Seq(_) | Tree::Map(_)) { collect(child, depth + 1, out)?; }
            }
        }
        Tree::Null | Tree::Bool(_) | Tree::Int(_) | Tree::Float(_) | Tree::Str(_) => {}
    }
    Ok(())
}

fn str_of<'a>(map: &'a BTreeMap<String, Tree>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| match map.get(*k) { Some(Tree::Str(s)) if !s.trim().is_empty() => Some(s.as_str()), _ => None })
}

// Prefer failures over uncertainty and uncertainty over success across aliases.
fn diagnostic<T: TryFrom<i64> + Copy>(
    map: &BTreeMap<String, Tree>, keys: &[&str], rank: impl Fn(T) -> Health,
) -> Result<Option<T>, &'static str> {
    let mut best = None;
    for k in keys {
        match map.get(*k) {
            None | Some(Tree::Null) => {}
            Some(Tree::Int(n)) => {
                let value = T::try_from(*n).map_err(|_| INVALID)?;
                if best.is_none_or(|prev| rank(value) < rank(prev)) { best = Some(value); }
            }
            Some(_) => return Err(INVALID),
        }
    }
    Ok(best)
}

fn parse_object(map: &BTreeMap<String, Tree>) -> Result<Option<Fact>, &'static str> {
    const HOSTS: &[&str] = &["host", "hostname", "hostName", "host_name", "node", "peer", "server", "serverName", "target", "machine"];
    const IPS: &[&str] = &["ip", "client_ip", "clientIp", "remote_addr", "remoteAddr"];
    let mut status = None;
    let mut numeric_status = None;
    for key in ["status", "state"] {
        let next = match map.get(key) {
            None => continue,
            Some(Tree::Int(n)) if key == "status" => {
                numeric_status = Some(u16::try_from(*n).map_err(|_| INVALID)?);
                continue;
            }
            Some(Tree::Str(s)) => classify_status(s.trim()),
            Some(Tree::Null) => (Health::Unknown, "unknown"),
            Some(_) => return Err(INVALID),
        };
        status = Some(status.map_or(next, |old: (Health, &'static str)| old.min(next)));
    }
    let errors = ["error", "err", "error_code", "errorCode"];
    if errors.iter().any(|k| !matches!(map.get(*k), None | Some(Tree::Null | Tree::Str(_) | Tree::Bool(false)))) {
        return Err(INVALID);
    }
    let raw_error = str_of(map, &errors).map(str::trim);
    let raw_addr = str_of(map, &["address"]);
    let port: Option<u16> = diagnostic(map, &["port", "dst_port", "target_port"], |_| Health::Healthy)?;
    let http_rank = |c| match c {
        400..=599 => Health::Failing, 200..=299 => Health::Healthy, _ => Health::Unknown,
    };
    let http_field = diagnostic(map, &["http", "http_status", "status_code", "statusCode"], http_rank)?;
    let raw_http = http_field.into_iter().chain(numeric_status).min_by_key(|&c| http_rank(c));
    let raw_exit: Option<i32> = diagnostic(map, &["exit_code", "exitCode"], |c| match c {
        1..=255 => Health::Failing, 0 => Health::Healthy, _ => Health::Unknown,
    })?;
    let is_dev = broxy_scanner::domain::fingerprint::environment_marker("status", status.map(|(_, s)| s))
        || ["lastReachedAt", "environmentId", "deviceId", "machineId"].iter().any(|k| map.contains_key(*k));
    let ip = match (str_of(map, IPS), raw_addr) {
        (Some(s), _) => Some(s.parse::<IpAddr>().map_err(|_| INVALID)?),
        (None, Some(s)) => s.parse::<IpAddr>().ok(),
        (None, None) => None,
    };
    let node = str_of(map, HOSTS)
        .or_else(|| is_dev.then(|| str_of(map, &["label"])).flatten())
        .or_else(|| ip.is_none().then_some(raw_addr).flatten())
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let sha256 = match str_of(map, &["sha256", "digest", "checksum"]) {
        Some(h) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => Some(h.to_ascii_lowercase()),
        Some(_) => return Err(INVALID),
        None => None,
    };
    if node.is_none() && ip.is_none() && port.is_none() && raw_http.is_none()
        && sha256.is_none() && status.is_none() && raw_error.is_none() && raw_exit.is_none()
    { return Ok(None); }
    let (http, exit_code) = (raw_http.filter(|c| (100..=599).contains(c)), raw_exit.filter(|c| (0..=255).contains(c)));
    let (st_h, status) = status.unzip();
    let error = raw_error.map(canonical_error);
    let has_fail = st_h == Some(Health::Failing) || error.is_some()
        || http.is_some_and(|c| c >= 400) || exit_code.is_some_and(|c| c != 0);
    let has_unk = st_h == Some(Health::Unknown)
        || raw_http.is_some_and(|n| http_rank(n) == Health::Unknown) || (raw_exit.is_some() && exit_code.is_none());
    let pos_ok = st_h == Some(Health::Healthy)
        || http.is_some_and(|c| (200..=299).contains(&c)) || exit_code == Some(0);
    let health = if has_fail { Health::Failing } else if has_unk || !pos_ok { Health::Unknown } else { Health::Healthy };
    Ok(Some(Fact { diag: DiagFields { health, status, http, error, exit_code }, node, ip, port, sha256 }))
}

fn classify_status(raw: &str) -> (Health, &'static str) {
    match raw.to_ascii_lowercase().as_str() {
        "ok" | "healthy" | "pass" | "passed" | "ready" | "up" => (Health::Healthy, "ok"),
        "reachable" => (Health::Healthy, "reachable"),
        "online" => (Health::Healthy, "online"),
        "failed" | "fail" | "unhealthy" | "error" | "down" | "crashed" | "evicted" => (Health::Failing, "failed"),
        "crashloopbackoff" => (Health::Failing, "crashloopbackoff"),
        "oomkilled" => (Health::Failing, "oomkilled"),
        "timeout" => (Health::Failing, "timeout"),
        "degraded" => (Health::Failing, "degraded"),
        "unreachable" => (Health::Failing, "unreachable"),
        "offline" => (Health::Failing, "offline"),
        "disconnected" => (Health::Failing, "disconnected"),
        _ => (Health::Unknown, "unknown"),
    }
}

fn canonical_error(raw: &str) -> String {
    const ALLOWED: &[&str] = &[
        "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EHOSTUNREACH", "EAI_AGAIN",
        "EACCES", "ENOENT", "EISDIR", "EPIPE", "EADDRINUSE", "TLS_ERROR", "AUTH_ERROR",
        "PARSE_ERROR", "TIMEOUT", "INTERNAL_ERROR", "OOM",
    ];
    if let Some(&exact) = ALLOWED.iter().find(|&&c| c.eq_ignore_ascii_case(raw)) { return exact.to_owned(); }
    let b = raw.as_bytes();
    if b.len() == 5 && b.first() == Some(&b'E') && b.get(1..).is_some_and(|r| r.iter().all(u8::is_ascii_digit)) {
        return raw.to_owned();
    }
    "UNRECOGNIZED".to_owned()
}
