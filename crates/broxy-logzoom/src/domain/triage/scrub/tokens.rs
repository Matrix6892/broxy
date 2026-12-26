//! Token-level redaction and key classification for prose scrubbing.

use super::super::{ReportMode, safe_repo_path};
use super::unwrap_token;

pub(super) fn scrub_plain_token(tok: &str, mode: ReportMode) -> String {
    if mode == ReportMode::Agent
        && let Some(span) = broxy_vault::iter_handles(tok).next()
    {
        // A redacted home path or checksum still identifies a file for follow-up.
        let tail = tok.get(span.end..).unwrap_or("");
        let reference = span.handle.as_str();
        return if tail.starts_with(['/', '\\', ':']) {
            format!("{reference}{tail}")
        } else {
            reference.to_owned()
        };
    }
    scrub_token(tok)
}

pub(super) fn try_preserve_host_port(key: &str, value: &str) -> Option<String> {
    if !key.eq_ignore_ascii_case("host") && !key.eq_ignore_ascii_case("peer") {
        return None;
    }
    let (addr, port) = value.rsplit_once(':')?;
    if port.parse::<u16>().is_err() || (addr.contains(':') && !addr.ends_with([']', '}'])) {
        return None;
    }
    let local = addr.eq_ignore_ascii_case("localhost")
        || addr
            .trim_matches(['[', ']'])
            .parse::<core::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
    Some(if local {
        value.to_owned()
    } else {
        format!("<host>:{port}")
    })
}

fn scrub_token(tok: &str) -> String {
    if tok.contains("{{ref:") {
        return "<ref>".to_owned();
    }
    if tok.contains(',') && tok.split(',').any(is_private_segment) {
        return tok
            .split(',')
            .map(|seg| {
                if is_private_segment(seg) {
                    "<redacted>".to_owned()
                } else {
                    scrub_single_token(seg)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
    }
    scrub_single_token(tok)
}

fn is_private_segment(seg: &str) -> bool {
    let meta = unwrap_token(seg);
    seg.get(meta.cut..)
        .unwrap_or("")
        .split_once(['=', ':'])
        .is_some_and(|(k, _)| is_private_key(k.trim_matches(['"', '\'', '`'])))
}

fn scrub_single_token(tok: &str) -> String {
    let clean =
        tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '\'' | '"'));
    if clean.contains('@')
        && clean
            .split_once('@')
            .is_some_and(|(a, b)| !a.is_empty() && b.contains('.'))
    {
        return "<email>".to_owned();
    }
    if clean.starts_with('/') && clean.len() > 2 && safe_repo_path(clean).is_none() {
        return "<path>".to_owned();
    }
    if let Ok(ip) = clean.parse::<core::net::IpAddr>()
        && !ip.is_loopback()
        && !ip.is_unspecified()
    {
        return "<ip>".to_owned();
    }
    if looks_like_hostname(clean) {
        return "<host>".to_owned();
    }
    tok.to_owned()
}

fn looks_like_hostname(clean: &str) -> bool {
    let host = clean.split_once(':').map_or(clean, |(h, _)| h);
    let parts: Vec<&str> = host.split('.').collect();
    const EXTS: &[&str] = &[
        "rs", "py", "js", "ts", "go", "toml", "yaml", "yml", "json", "sql", "sh", "md", "txt",
        "log", "lock",
    ];
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && parts.last().is_some_and(|&tld| {
            (2..=12).contains(&tld.len())
                && tld.bytes().all(|b| b.is_ascii_alphabetic())
                && !EXTS.iter().any(|e| tld.eq_ignore_ascii_case(e))
                && (parts.len() >= 3
                    || matches!(
                        tld.to_ascii_lowercase().as_str(),
                        "net"
                            | "org"
                            | "com"
                            | "io"
                            | "example"
                            | "test"
                            | "invalid"
                            | "internal"
                            | "local"
                            | "corp"
                    ))
        })
}

pub(super) fn is_entity_noun(w: &str) -> bool {
    matches!(
        w.to_ascii_lowercase().as_str(),
        "tenant"
            | "customer"
            | "client"
            | "org"
            | "organization"
            | "user"
            | "owner"
            | "account"
            | "host"
            | "node"
            | "peer"
            | "server"
            | "cluster"
            | "email"
            | "contact"
            | "maintainer"
            | "author"
    )
}

pub(super) fn is_secret_key(key: &str) -> bool {
    let norm = normalize_key(key);
    const SECRET_KEYS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "key",
        "pin",
        "otp",
        "auth",
        "cookie",
        "credential",
    ];
    SECRET_KEYS
        .iter()
        .any(|k| norm == *k || (k.len() >= 4 && norm.ends_with(k)))
}

pub(super) fn is_private_key(key: &str) -> bool {
    if is_secret_key(key) {
        return true;
    }
    let norm = normalize_key(key);
    const ENTITY_KEYS: &[&str] = &[
        "user",
        "login",
        "owner",
        "email",
        "mail",
        "phone",
        "author",
        "maintainer",
        "contact",
        "host",
        "node",
        "peer",
        "server",
        "endpoint",
        "url",
        "uri",
        "dsn",
        "addr",
        "ip",
        "tenant",
        "customer",
        "client",
        "org",
        "organization",
        "cluster",
        "workdir",
        "path",
        "dir",
        "home",
        "account",
    ];
    ENTITY_KEYS
        .iter()
        .any(|k| norm == *k || (k.len() >= 4 && norm.ends_with(k)))
}

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Skip each private value as a whole so duplicate keys and nested fields keep their order.
pub(in super::super) fn scrub_json_fields(text: &str) -> Option<String> {
    if !text.contains('"') || !text.contains(':') {
        return None;
    }
    let mut tail = text;
    let mut copied = 0;
    let mut out = String::new();
    while let Some(pos) = tail.find('"') {
        tail = tail.get(pos..)?;
        let mut key = serde_json::Deserializer::from_str(tail).into_iter::<String>();
        let Some(Ok(name)) = key.next() else {
            tail = tail.split_once('\n').map_or("", |(_, rest)| rest);
            continue;
        };
        tail = tail.get(key.byte_offset()..)?;
        let Some(rest) = tail.trim_start().strip_prefix(':') else { continue };
        if !is_private_key(&name) {
            continue;
        }
        tail = rest.trim_start_matches([' ', '\t']);
        let start = text.len().checked_sub(tail.len())?;
        out.push_str(text.get(copied..start)?);
        out.push_str(r#""<redacted>""#);
        let mut value = serde_json::Deserializer::from_str(tail)
            .into_iter::<&serde_json::value::RawValue>();
        let skip = if matches!(value.next(), Some(Ok(_))) {
            value.byte_offset()
        } else {
            tail.find('\n').unwrap_or(tail.len())
        };
        // A projected value spanning source lines must not renumber later diagnostics.
        out.extend(tail.get(..skip)?.matches('\n').map(|_| '\n'));
        tail = tail.get(skip..)?;
        copied = start + skip;
    }
    if copied == 0 {
        return None;
    }
    out.push_str(text.get(copied..)?);
    Some(out)
}
