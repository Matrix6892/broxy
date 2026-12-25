//! Structural prose scrubbing and substance checks for triage excerpts.

use super::{MAX_EXCERPT_CHARS, ReportMode, safe_repo_path};

pub(super) fn scrub_prose(line: &str, mode: ReportMode) -> (String, bool) {
    let mut words = line.split_whitespace().peekable();
    let mut out = Vec::new();
    while let Some(tok) = words.next() {
        let (key, inline) = tok.split_once(['=', ':']).unwrap_or((tok, ""));
        let predicate = key == tok && words.peek().is_some_and(|w| matches!(*w,
            "not" | "is" | "of" | "unreachable" | "down" | "missing" | "reset" | "unavailable"
            | "refused" | "disconnected" | "denied" | "failed" | "closed" | "timed"));
        let named = !predicate && is_entity_noun(key);
        let assignment = key != tok || matches!(words.peek(), Some(&"=" | &":"));
        if !named && !(assignment && is_private_key(key)) {
            if mode == ReportMode::Agent && let Some(span) = broxy_vault::iter_handles(tok).next() {
                // A redacted home path or checksum still identifies a file for follow-up.
                let tail = tok.get(span.end..).unwrap_or("");
                let reference = span.handle.as_str();
                out.push(if tail.starts_with(['/', '\\', ':']) { format!("{reference}{tail}") }
                    else { reference.to_owned() });
            } else { out.push(scrub_token(tok)); }
            continue;
        }
        if key == tok { let _separator = words.next_if(|w| matches!(*w, "=" | ":")); }
        let value = if inline.is_empty() { words.next().unwrap_or("") } else { inline };
        if key.eq_ignore_ascii_case("host") && let Some((addr, port)) = value.rsplit_once(':')
            && port.parse::<u16>().is_ok() && (!addr.contains(':') || addr.ends_with([']', '}'])) {
            let local = addr.eq_ignore_ascii_case("localhost") || addr.trim_matches(['[', ']'])
                .parse::<core::net::IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
            out.push(if local { value.to_owned() } else { format!("<host>:{port}") });
        } else { out.push("<redacted>".to_owned()); }
        if let Some(q @ ('"' | '\'' | '\x60')) = value.chars().next() {
            if !value[1..].contains(q) {
                for part in words.by_ref() { if part.contains(q) { break; } }
            }
        } else if named && !assignment {
            while words.next_if(|w| w.starts_with(char::is_uppercase)
                && w.chars().skip(1).any(char::is_lowercase)).is_some() {}
        }
    }
    let joined = out.join(" ");
    if mode == ReportMode::Agent { return (joined, false); }
    let end = joined.floor_char_boundary(joined.len().min(MAX_EXCERPT_CHARS));
    (joined[..end].to_owned(), end < joined.len())
}

fn scrub_token(tok: &str) -> String {
    if tok.contains("{{ref:") { return "<ref>".to_owned(); }
    let clean = tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '\'' | '"'));
    if clean.contains('@') && clean.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.')) { return "<email>".to_owned(); }
    if clean.starts_with('/') && clean.len() > 2 && safe_repo_path(clean).is_none() { return "<path>".to_owned(); }
    if let Ok(ip) = clean.parse::<core::net::IpAddr>() && !ip.is_loopback() && !ip.is_unspecified() { return "<ip>".to_owned(); }
    let host = clean.split_once(':').map_or(clean, |(h, _)| h);
    let parts: Vec<&str> = host.split('.').collect();
    const EXTS: &[&str] = &["rs", "py", "js", "ts", "go", "toml", "yaml", "yml", "json", "sql", "sh", "md", "txt", "log", "lock"];
    if parts.len() >= 2 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && let Some(&tld) = parts.last()
        && (2..=12).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic())
        && !EXTS.iter().any(|e| tld.eq_ignore_ascii_case(e))
        && (parts.len() >= 3 || matches!(tld.to_ascii_lowercase().as_str(), "net" | "org" | "com" | "io" | "example" | "test" | "invalid" | "internal" | "local" | "corp"))
    { return "<host>".to_owned(); }
    tok.to_owned()
}

fn is_entity_noun(w: &str) -> bool {
    matches!(w.to_ascii_lowercase().as_str(),
        "tenant" | "customer" | "client" | "org" | "organization" | "user" | "owner" | "account"
            | "host" | "node" | "peer" | "server" | "cluster" | "email" | "contact" | "maintainer" | "author")
}

fn is_private_key(key: &str) -> bool {
    let norm: String = key.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect();
    const KEYS: &[&str] = &[
        "password", "passwd", "secret", "token", "apikey", "key", "pin", "otp", "auth", "cookie",
        "credential", "user", "login", "owner", "email", "mail", "phone", "author", "maintainer",
        "contact", "host", "node", "peer", "server", "endpoint", "url", "uri", "dsn", "addr", "ip",
        "tenant", "customer", "client", "org", "cluster", "workdir", "path", "dir", "home", "account",
    ];
    KEYS.iter().any(|k| norm == *k || (k.len() >= 4 && norm.ends_with(k)))
}

pub(super) fn has_diagnostic_substance(excerpt: &str) -> bool {
    excerpt.split_whitespace().any(|w| {
        let low = w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_').to_ascii_lowercase();
        !low.is_empty() && !w.starts_with('<') && !w.contains("=<") && !is_entity_noun(&low)
            && !matches!(low.as_str(), "error" | "fatal" | "warn" | "info" | "crit" | "critical" | "for" | "in" | "on" | "by" | "of" | "to" | "from" | "with")
    })
}
