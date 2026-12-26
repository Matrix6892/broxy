//! Structural prose scrubbing and substance checks for triage excerpts.

use super::super::diagnostics::{
    is_safe_closed_quote_tail, is_safe_diagnostic_prefix, is_safe_diagnostic_token,
};
use super::{MAX_EXCERPT_CHARS, ReportMode};

mod tokens;
pub(super) use tokens::scrub_json_fields;
use tokens::{
    is_entity_noun, is_private_key, is_secret_key, scrub_plain_token, try_preserve_host_port,
};

struct WrapMeta {
    cut: usize,
    open_quote: Option<char>,
    closed_wrap: bool,
}

pub(super) fn scrub_prose(line: &str, mode: ReportMode) -> (String, bool) {
    let words: Vec<&str> = line.split_whitespace().collect();
    let mut out = Vec::with_capacity(words.len());
    let mut i = 0usize;
    while let Some(&tok) = words.get(i) {
        let rest = words.get(i + 1..).unwrap_or(&[]);
        if let Some((rendered, consumed)) = scrub_structured_field(tok, rest) {
            out.push(rendered);
            i += 1 + consumed;
            continue;
        }
        out.push(scrub_plain_token(tok, mode));
        i += 1;
    }
    let joined = out.join(" ");
    if mode == ReportMode::Agent {
        return (joined, false);
    }
    let end = joined.floor_char_boundary(joined.len().min(MAX_EXCERPT_CHARS));
    (
        joined.get(..end).unwrap_or("").to_owned(),
        end < joined.len(),
    )
}

fn scrub_structured_field(tok: &str, rest: &[&str]) -> Option<(String, usize)> {
    let meta = unwrap_token(tok);
    let core = tok.get(meta.cut..).unwrap_or("");
    let (raw_key, inline) = core.split_once(['=', ':']).unwrap_or((core, ""));
    let has_inline_sep = raw_key != core;
    let key =
        raw_key.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ')' | ']' | '}' | '\\'));
    let sep_next = !has_inline_sep && rest.first().is_some_and(|w| matches!(*w, "=" | ":"));
    let assignment = has_inline_sep || sep_next;

    if assignment && is_private_key(key) {
        return scrub_assignment(key, inline, sep_next, meta.open_quote, rest);
    }
    if !assignment && !meta.closed_wrap && is_entity_noun(key) {
        if is_entity_predicate(rest, meta.open_quote) {
            return None;
        }
        return Some(consume_named_entity(rest, meta.open_quote));
    }
    if has_inline_sep && !inline.is_empty() {
        return scrub_embedded_inline(raw_key, inline, rest);
    }
    None
}

fn scrub_assignment(
    key: &str,
    inline: &str,
    sep_next: bool,
    open_quote: Option<char>,
    rest: &[&str],
) -> Option<(String, usize)> {
    let secret = is_secret_key(key);
    let val_offset = usize::from(sep_next);
    if !inline.is_empty() {
        if let Some(rendered) = try_preserve_host_port(key, inline) {
            return Some((rendered, 0));
        }
        if !secret && open_quote.is_none() && is_safe_diagnostic_token(inline) {
            return None;
        }
        let consumed = consume_quote_tail(inline, open_quote, rest);
        return Some(("<redacted>".to_owned(), consumed));
    }
    let tail = rest.get(val_offset..).unwrap_or(&[]);
    if !secret && is_safe_assignment_tail(tail, open_quote) {
        return None;
    }
    let Some(&value) = tail.first() else {
        return Some(("<redacted>".to_owned(), val_offset));
    };
    if let Some(rendered) = try_preserve_host_port(key, value) {
        return Some((rendered, val_offset + 1));
    }
    let after_val = tail.get(1..).unwrap_or(&[]);
    let extra = consume_quote_tail(value, open_quote, after_val);
    Some(("<redacted>".to_owned(), val_offset + 1 + extra))
}

fn scrub_embedded_inline(raw_key: &str, inline: &str, rest: &[&str]) -> Option<(String, usize)> {
    let inner = unwrap_token(inline);
    let core = inline.get(inner.cut..).unwrap_or("");
    if let Some((ik, iv)) = core.split_once(['=', ':']) {
        let clean_ik =
            ik.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ')' | ']' | '}' | '\\'));
        if is_private_key(clean_ik) {
            if !is_secret_key(clean_ik)
                && inner.open_quote.is_none()
                && !iv.is_empty()
                && is_safe_diagnostic_token(iv)
            {
                return None;
            }
            let extra = consume_quote_tail(iv, inner.open_quote, rest);
            return Some((format!("{raw_key}=<redacted>"), extra));
        }
    } else if !inner.closed_wrap
        && is_entity_noun(core)
        && !is_entity_predicate(rest, inner.open_quote)
    {
        let (_, consumed) = consume_named_entity(rest, inner.open_quote);
        return Some((format!("{raw_key}=<redacted>"), consumed));
    }
    None
}

fn consume_named_entity(rest: &[&str], open_quote: Option<char>) -> (String, usize) {
    let Some(&value) = rest.first() else {
        return ("<redacted>".to_owned(), 0);
    };
    let after_val = rest.get(1..).unwrap_or(&[]);
    if let Some(q) = open_quote {
        let extra = consume_until_quote(value, q, after_val);
        return ("<redacted>".to_owned(), 1 + extra);
    }
    if let Some(q @ ('"' | '\'' | '`')) = value.chars().next() {
        let extra = if value.get(1..).is_some_and(|s| s.contains(q)) {
            0
        } else {
            count_until_quote(after_val, q)
        };
        return ("<redacted>".to_owned(), 1 + extra);
    }
    let extra = after_val
        .iter()
        .take_while(|w| {
            w.starts_with(char::is_uppercase) && w.chars().skip(1).any(char::is_lowercase)
        })
        .count();
    ("<redacted>".to_owned(), 1 + extra)
}

fn consume_quote_tail(value: &str, open_quote: Option<char>, rest: &[&str]) -> usize {
    if let Some(q) = open_quote {
        return consume_until_quote(value, q, rest);
    }
    if let Some(q @ ('"' | '\'' | '`')) = value.chars().next()
        && !value.get(1..).is_some_and(|s| s.contains(q))
    {
        return count_until_quote(rest, q);
    }
    0
}

fn consume_until_quote(first: &str, quote: char, rest: &[&str]) -> usize {
    if first.contains(quote) {
        return 0;
    }
    count_until_quote(rest, quote)
}

fn count_until_quote(words: &[&str], quote: char) -> usize {
    let mut consumed = 0usize;
    for &part in words {
        consumed += 1;
        if part.contains(quote) {
            break;
        }
    }
    consumed
}

fn is_safe_assignment_tail(tail: &[&str], open_quote: Option<char>) -> bool {
    match open_quote {
        Some(q) => is_safe_closed_quote_tail(tail, q),
        None => is_safe_diagnostic_prefix(tail),
    }
}

fn is_entity_predicate(rest: &[&str], open_quote: Option<char>) -> bool {
    if let Some(q) = open_quote {
        return is_safe_closed_quote_tail(rest, q);
    }
    let Some(&next) = rest.first() else {
        return false;
    };
    // A quoted value starting with a predicate is still a single private value.
    let clean_next = next.trim_end_matches([',', ';', '.']);
    if matches!(clean_next, "not" | "is" | "of") {
        return true;
    }
    is_safe_metric_prefix(rest) || is_safe_diagnostic_prefix(rest)
}

fn is_safe_metric_prefix(rest: &[&str]) -> bool {
    let Some(&first) = rest.first() else { return false; };
    if first.starts_with(['"', '\'', '`']) { return false; }
    let clean = first.trim_end_matches([',', ';', '.', ')', ']', '}']);
    if clean.contains([',', ';']) {
        return clean.split([',', ';']).all(is_safe_metric_pair);
    }
    if let Some((key, val)) = clean.split_once(['=', ':']) {
        if !val.is_empty() { return is_safe_metric_key(key) && is_safe_metric_value(val); }
        return rest.get(1).is_some_and(|&v| is_safe_metric_key(key) && is_safe_metric_token(v));
    }
    rest.get(1).is_some_and(|w| matches!(*w, "=" | ":"))
        && rest.get(2).is_some_and(|&v| is_safe_metric_key(clean) && is_safe_metric_token(v))
}

fn is_safe_metric_pair(part: &str) -> bool {
    let Some((key, val)) = part.split_once(['=', ':']) else { return false; };
    is_safe_metric_key(key) && is_safe_metric_value(val)
}

fn is_safe_metric_token(tok: &str) -> bool {
    !tok.starts_with(['"', '\'', '`'])
        && is_safe_metric_value(tok.trim_end_matches([',', ';', '.', ')', ']', '}']))
}

fn is_safe_metric_key(raw: &str) -> bool {
    const KEYS: &[&str] = &[
        "retries", "retry", "attempts", "attempt", "errors", "error_count", "warnings",
        "warning_count", "failures", "failed", "fails", "timeouts", "timeout", "dropped", "drops",
        "rejected", "skipped", "throttled", "leaks", "evictions", "evicted", "overflows",
        "underflows", "restarts", "reconnects", "disconnects", "missed", "stale", "balance",
        "delta", "diff", "expected", "actual", "count", "total", "rows", "items", "records",
        "entries", "bytes", "size", "len", "length", "limit", "quota", "cap", "capacity", "used",
        "free", "remaining", "available", "pending", "queued", "queue", "depth", "backlog",
        "inflight", "in_flight", "active", "idle", "open", "closed", "lag", "offset", "rate",
        "ratio", "pct", "percent", "score", "weight", "epoch", "seq", "step", "steps", "passed",
        "ok", "latency", "latency_ms", "latency_us", "latency_ns", "latency_s", "duration",
        "duration_ms", "duration_us", "duration_s", "elapsed", "elapsed_ms", "elapsed_s", "rtt",
        "rtt_ms", "wait", "wait_ms", "took", "timeout_ms", "timeout_s", "ttl", "ttl_ms", "ttl_s",
        "age_ms", "age_s", "interval", "interval_ms", "delay", "delay_ms", "backoff", "backoff_ms",
        "status", "status_code", "http_status", "exit_code", "exit", "rc", "cpu", "mem", "memory",
        "rss", "heap", "load", "qps", "rps", "tps", "iops", "throughput", "bandwidth", "workers",
        "worker", "threads", "conns", "connections", "sessions", "sockets", "fds", "shards",
        "replicas", "partitions",
    ];
    !raw.is_empty() && !is_private_key(raw) && KEYS.iter().any(|k| raw.eq_ignore_ascii_case(k))
}

fn is_safe_metric_value(val: &str) -> bool {
    const UNITS: &[&str] = &[
        "KiB", "MiB", "GiB", "ns", "us", "µs", "ms", "kb", "KB", "mb", "MB", "gb", "GB",
        "s", "m", "h", "%", "b", "B",
    ];
    if let Some((num, den)) = val.split_once('/') {
        return is_bounded_digits(num, 12) && is_bounded_digits(den, 12);
    }
    let unsigned = val.strip_prefix(['+', '-']).unwrap_or(val);
    let num = UNITS.iter().find_map(|u| unsigned.strip_suffix(u)).unwrap_or(unsigned);
    match num.split_once('.') {
        Some((whole, frac)) => is_bounded_digits(whole, 12) && is_bounded_digits(frac, 6),
        None => is_bounded_digits(num, 12),
    }
}

fn is_bounded_digits(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && s.bytes().all(|b| b.is_ascii_digit())
}

fn unwrap_token(tok: &str) -> WrapMeta {
    let mut cut = tok
        .char_indices()
        .find(|(_, c)| !matches!(c, '"' | '\'' | '`' | '(' | '[' | '{' | '\\'))
        .map_or(tok.len(), |(idx, _)| idx);
    if cut == 0
        && let Some(paren) = tok.find('(')
        && tok.get(..paren).is_some_and(|h| {
            !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    {
        let after = paren + 1;
        let extra = tok
            .get(after..)
            .unwrap_or("")
            .char_indices()
            .find(|(_, c)| !matches!(c, '"' | '\'' | '`' | '(' | '[' | '{' | '\\'))
            .map_or(tok.len() - after, |(idx, _)| idx);
        cut = after + extra;
    }
    let prefix = tok.get(..cut).unwrap_or("");
    let core = tok.get(cut..).unwrap_or("");
    let quote = prefix.chars().rev().find(|c| matches!(c, '"' | '\'' | '`'));
    let (open_quote, closed_quote) = match quote {
        Some(q) if core.contains(q) => (None, true),
        Some(q) => (Some(q), false),
        None => (None, false),
    };
    let closed_wrap = closed_quote
        || (!prefix.is_empty() && core.trim_end_matches([',', ';']).ends_with([')', ']', '}']));
    WrapMeta {
        cut,
        open_quote,
        closed_wrap,
    }
}

pub(super) fn has_diagnostic_substance(excerpt: &str) -> bool {
    excerpt.split_whitespace().any(|w| {
        let low = w
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .to_ascii_lowercase();
        !low.is_empty()
            && !w.starts_with('<')
            && !w.contains("=<")
            && !is_entity_noun(&low)
            && !matches!(
                low.as_str(),
                "error" | "fatal" | "warn" | "info" | "crit" | "critical"
                    | "for" | "in" | "on" | "by" | "of" | "to" | "from" | "with"
            )
    })
}
