//! Closed-world typed diagnostic triage for command transcripts.
//! Emits enumerated error codes, repo-relative coordinates, and structurally scrubbed excerpts
//! for unclassified errors without exposing private entities or forcing redundant log greps.
use super::command::ExitOutcome;
use super::diagnostics::{diagnostic, fold_runs, is_error_line};
use std::collections::BTreeMap;

use super::{command::{Extent, ReportMode}, window::LineMap};

pub(super) const BUDGET: usize = 16 * 1024;
const MAX_FRAMES: usize = 32;
const MAX_EXCERPT_CHARS: usize = 160;

#[derive(PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
struct FrameKey {
    category: &'static str,
    code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    col: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    excerpt: Option<String>,
}

#[derive(serde::Serialize)]
struct Frame {
    #[serde(flatten)]
    key: FrameKey,
    count: usize,
}

#[derive(serde::Serialize)]
struct Report {
    schema: &'static str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_ref: Option<String>,
    total_lines: usize,
    error_lines: usize,
    unique_frames: usize,
    unclassified_errors: usize,
    drill_needed: bool,
    frames: Vec<Frame>,
}

struct Findings {
    frames: BTreeMap<FrameKey, usize>,
    total_lines: usize,
    error_lines: usize,
    unclassified_errors: usize,
    incomplete: bool,
}

/// Extracts typed diagnostic frames and scrubbed unclassified excerpts from a redacted transcript.
#[must_use]
pub fn triage_transcript(cleaned: &str, outcome: ExitOutcome, log_ref: Option<&str>) -> String {
    analyze(cleaned, &LineMap::default()).json(Some(outcome), log_ref, Extent::Complete)
}

pub(super) fn diagnose(text: &str, outcome: Option<ExitOutcome>, handle: Option<&str>,
    map: &LineMap, extent: Extent, mode: ReportMode) -> Option<String> {
    match mode {
        ReportMode::Plain => None,
        ReportMode::Triage => Some(analyze(text, map).json(outcome, handle, extent)),
        ReportMode::Agent if extent == Extent::Complete => compact(text, outcome?, handle),
        ReportMode::Agent => None,
    }
}

fn compact(text: &str, outcome: ExitOutcome, handle: Option<&str>) -> Option<String> {
    let mut out = outcome.failure().unwrap_or_default();
    let failed = !out.is_empty();
    // Inspect the original run, never trust a displayed [xN] prefix as evidence.
    let progress = super::progress::group(text, handle.is_some());
    let eligible = |line: &str| diagnostic(line) || handle.is_some();
    let folded = fold_runs(progress.as_deref().unwrap_or(text), eligible, |line| {
        failed && line.strip_prefix("INFO heartbeat ").is_some_and(|tail|
            !has_diagnostic_substance(&scrub_prose(tail, ReportMode::Agent).0))
    }).or(progress)?;
    if folded.len() > BUDGET { return None; }
    if let Some(h) = handle {
        if failed { out.push(' '); }
        out.push_str(h);
    }
    if !out.is_empty() { out.push_str(&format!(" lines={}\n", text.lines().count())); }
    for line in folded.split_inclusive('\n') {
        let body = line.strip_prefix("[x").and_then(|s| s.split_once("] ")).map_or(line, |(_, s)| s);
        if !diagnostic(body) && !is_error_line(body) {
            out.push_str(line);
            continue;
        }
        let (safe, _) = scrub_prose(line, ReportMode::Agent);
        let summary = safe.strip_suffix(" for <redacted>").unwrap_or(&safe);
        out.push_str(summary);
        if line.ends_with('\n') { out.push('\n'); }
    }
    (out.len() < text.len()).then_some(out)
}

fn analyze(cleaned: &str, map: &LineMap) -> Findings {
    let lines: Vec<&str> = cleaned.lines().collect();
    let mut frames: BTreeMap<FrameKey, usize> = BTreeMap::new();
    let (mut error_lines, mut unclassified_errors, mut incomplete) = (0usize, 0usize, false);

    for (idx, &line) in lines.iter().enumerate() {
        if !is_error_line(line) { continue; }
        error_lines += 1;
        let n = map.source(idx + 1);
        if let Some((category, code)) = detect_code(line) {
            let pointer = lines.get(idx + 1).filter(|p| p.trim_start().starts_with("-->")
                && n.checked_add(1) == Some(map.source(idx + 2)));
            let preceding = lines.iter().take(idx).rev().take(4);
            let trace = preceding.enumerate()
                .take_while(|(d, p)| map.source(idx - d).checked_add(d + 1) == Some(n) && !is_error_line(p))
                .find(|(_, p)| p.trim_start().starts_with("File "));
            let (file, line_no, col) = extract_location(line)
                .or_else(|| pointer.and_then(|p| extract_location(p)))
                .or_else(|| trace.and_then(|(_, p)| extract_location(p)))
                .unwrap_or_default();
            *frames.entry(FrameKey { category, code, file, line: line_no, col, excerpt: None }).or_insert(0) += 1;
        } else {
            unclassified_errors += 1;
            let (scrubbed, clipped) = scrub_prose(line, ReportMode::Triage);
            incomplete |= clipped;
            if has_diagnostic_substance(&scrubbed) {
                let (file, loc_line, col) = extract_location(line).unwrap_or_default();
                let key = FrameKey {
                    category: "unclassified", code: "UNCLASSIFIED".into(),
                    file, line: loc_line.or(Some(n)), col, excerpt: Some(scrubbed),
                };
                *frames.entry(key).or_insert(0) += 1;
            } else {
                incomplete = true;
            }
        }
    }

    Findings { total_lines: map.source(lines.len()), error_lines, unclassified_errors,
        incomplete: incomplete || frames.len() > MAX_FRAMES, frames }
}

impl Findings {
    fn json(self, outcome: Option<ExitOutcome>, log_ref: Option<&str>, extent: Extent) -> String {
        let Self { frames, total_lines, error_lines, unclassified_errors, incomplete, .. } = self;
        let (outcome_kind, exit_code) = match outcome {
            None => ("unknown", None),
            Some(ExitOutcome::Success | ExitOutcome::ExitCode(0)) => ("ok", Some(0)),
            Some(ExitOutcome::ExitCode(code)) => ("exit_code", Some(code)),
            Some(ExitOutcome::Signal(sig)) => ("signal", Some(sig)),
            Some(ExitOutcome::SpawnFailed) => ("spawn_failed", None),
        };
        let failure = outcome.and_then(ExitOutcome::failure);
        let drill_needed = extent != Extent::Complete || outcome.is_none() || incomplete || (failure.is_some() && frames.is_empty());
        let report = Report {
            schema: "broxy.triage.v2", outcome: outcome_kind, exit_code,
            truncated: (extent != Extent::Complete).then_some(true),
            log_ref: log_ref.filter(|h| !h.is_empty()).map(str::to_owned),
            total_lines, error_lines, unique_frames: frames.len(), unclassified_errors, drill_needed,
            frames: frames.into_iter().take(MAX_FRAMES).map(|(key, count)| Frame { key, count }).collect(),
        };
        serde_json::to_string(&report).unwrap_or_else(|_| r#"{"drill_needed":true}"#.to_owned())
    }
}

fn detect_code(line: &str) -> Option<(&'static str, String)> {
    for tail in line.split("error[E").skip(1) {
        if let Some((digits, end)) = tail.split_at_checked(4)
            && digits.bytes().all(|c| c.is_ascii_digit()) && end.starts_with(']')
        { return Some(("rustc", format!("E{digits}"))); }
    }
    let words: Vec<&str> = line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')).filter(|w| !w.is_empty()).collect();
    for pair in words.windows(2) {
        if let [lbl, raw] = pair && (lbl.eq_ignore_ascii_case("http") || lbl.eq_ignore_ascii_case("status"))
            && raw.len() == 3 && let Ok(c) = raw.parse::<u16>() && (400..=599).contains(&c)
        { return Some(("http", format!("HTTP_{c}"))); }
    }
    const OS_CODES: &[&str] = &[
        "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EHOSTUNREACH",
        "EAI_AGAIN", "EACCES", "ENOENT", "EISDIR", "EPIPE", "EADDRINUSE",
    ];
    for w in &words {
        if let Some(&c) = OS_CODES.iter().find(|&&k| k == *w) { return Some(("os", c.to_owned())); }
    }
    if let Some((_, tail)) = line.split_once("os error ") {
        let d: String = tail.chars().take_while(char::is_ascii_digit).collect();
        if !d.is_empty() && d.len() <= 5 { return Some(("os", format!("OS_ERR_{d}"))); }
    }
    for &(needle, cat, code) in &[
        ("SyntaxError", "parse", "SYNTAX_ERROR"), ("ValueError", "parse", "VALUE_ERROR"),
        ("KeyError", "parse", "KEY_ERROR"), ("TypeError", "parse", "TYPE_ERROR"),
        ("FileNotFoundError", "os", "ENOENT"), ("PermissionError", "os", "EACCES"),
        ("ImportError", "parse", "IMPORT_ERROR"), ("ModuleNotFoundError", "parse", "IMPORT_ERROR"),
        ("RuntimeError", "parse", "RUNTIME_ERROR"), ("ZeroDivisionError", "parse", "ZERO_DIVISION"),
    ] {
        if line.contains(needle) { return Some((cat, code.into())); }
    }
    if line.contains("FAILED") && line.trim_start().starts_with("test ") {
        return Some(("test", "TEST_FAILED".into()));
    }
    let lower = line.to_ascii_lowercase();
    for &(phrase, cat, code) in &[
        ("no such file or directory", "os", "ENOENT"), ("does not exist", "os", "ENOENT"),
        ("permission denied", "os", "EACCES"), ("is a directory", "os", "EISDIR"),
        ("connection refused", "os", "ECONNREFUSED"), ("timed out", "os", "ETIMEDOUT"),
        ("timeout", "os", "ETIMEDOUT"), ("command not found", "os", "CMD_NOT_FOUND"),
        ("assertion", "test", "ASSERTION_FAILED"), ("segmentation fault", "signal", "SIGSEGV"),
        ("sigsegv", "signal", "SIGSEGV"), ("oomkill", "signal", "OOM"), ("out of memory", "signal", "OOM"),
    ] {
        if lower.contains(phrase) { return Some((cat, code.into())); }
    }
    let has_parse = lower.contains("parse") || lower.contains("syntax") || lower.contains("invalid");
    if lower.contains("jq:") && lower.contains("parse error") { return Some(("parse", "JSON_PARSE".into())); }
    for &(fmt, code) in &[("json", "JSON_PARSE"), ("yaml", "YAML_PARSE"), ("toml", "TOML_PARSE"), ("sql", "SQL_PARSE")] {
        if lower.contains(fmt) && has_parse { return Some(("parse", code.into())); }
    }
    (lower.contains("parse error") || lower.contains("syntax error")).then(|| ("parse", "SYNTAX_ERROR".into()))
}

fn extract_location(line: &str) -> Option<(Option<String>, Option<usize>, Option<usize>)> {
    for token in line.split_whitespace() {
        let clean = token.trim_matches(|c: char| matches!(c, '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ';')).trim_end_matches(':');
        let parts: Vec<&str> = clean.split(':').collect();
        if let Some((last, head)) = parts.split_last() && !head.is_empty() && let Ok(n) = last.parse::<usize>() && n > 0 {
            if let Some((prev, prefix)) = head.split_last() && !prefix.is_empty() && let Ok(p) = prev.parse::<usize>() && p > 0 {
                return Some((safe_repo_path(&prefix.join(":")), Some(p), Some(n)));
            }
            let path = head.join(":");
            if let Some(file) = safe_repo_path(&path) { return Some((Some(file), Some(n), None)); }
        }
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    let (mut file, mut line_no, mut col_no) = (None, None, None);
    for pair in words.windows(2) {
        if let [label, raw_val] = pair {
            if label.eq_ignore_ascii_case("file") {
                file = safe_repo_path(raw_val.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';')));
            }
            let num = raw_val.trim_end_matches([',', ':', '.', ')']);
            if label.eq_ignore_ascii_case("line") && let Ok(n) = num.parse::<usize>() && n > 0 { line_no = Some(n); }
            else if (label.eq_ignore_ascii_case("column") || label.eq_ignore_ascii_case("col"))
                && let Ok(n) = num.parse::<usize>() && n > 0 { col_no = Some(n); }
        }
    }
    line_no.map(|n| (file, Some(n), col_no))
}

fn safe_repo_path(raw: &str) -> Option<String> {
    let p = raw.strip_prefix("./").unwrap_or(raw);
    if p.is_empty() || p.len() > 64 || p.starts_with(['/', '~', '$', '.']) || p.contains("..")
        || p.contains(['\\', '@', ':']) || !p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    { return None; }
    const ROOTS: &[&str] = &["src/", "crates/", "tests/", "tools/", "docs/", "config/", "scripts/", "app/", "lib/", "pkg/", "cmd/", "migrations/"];
    const EXTS: &[&str] = &[".rs", ".py", ".ts", ".js", ".go", ".toml", ".yaml", ".yml", ".json", ".sql", ".sh", ".md"];
    (ROOTS.iter().any(|r| p.starts_with(r)) || (!p.contains('/') && EXTS.iter().any(|e| p.ends_with(e)))).then(|| p.to_owned())
}

fn scrub_prose(line: &str, mode: ReportMode) -> (String, bool) {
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

fn has_diagnostic_substance(excerpt: &str) -> bool {
    excerpt.split_whitespace().any(|w| {
        let low = w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_').to_ascii_lowercase();
        !low.is_empty() && !w.starts_with('<') && !w.contains("=<") && !is_entity_noun(&low)
            && !matches!(low.as_str(), "error" | "fatal" | "warn" | "info" | "crit" | "critical" | "for" | "in" | "on" | "by" | "of" | "to" | "from" | "with")
    })
}
