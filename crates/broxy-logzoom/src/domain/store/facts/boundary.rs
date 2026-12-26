//! Structural plain/KV record identity classification and continuation boundary checks.

use super::kv::lex::{KvPair, KvSep, LexItem, LexedLine, ValueKind, lex_line};
use super::kv::roles::{
    FieldRole, RECORD_HEADER_WORDS, classify_field_role, is_continuation_id_field,
    is_orthogonal_meta_id, looks_like_timestamp,
};

mod tokens;

pub(super) use tokens::{cap_anchor, daemon_pattern, extract_trailing_json, find_delimited_key};

const LEVEL_PREFIXES: &[&str] = &[
    "INFO", "WARN", "WARNING", "ERROR", "DEBUG", "TRACE", "FATAL", "[INFO]", "[WARN]", "[ERROR]",
    "[DEBUG]", "[TRACE]",
];

/// Classification of one plain/KV log line against the requested lookup key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PlainMatch {
    NoMatch,
    Clean(String),
    Conflicting(String),
}

#[derive(Default)]
struct ClaimSummary {
    matched_primary: Option<String>,
    matched_primary_keys: Vec<String>,
    matched_header: Option<String>,
    same_key_conflict: bool,
    foreign_core_kv: bool,
    foreign_meta_kv: bool,
    foreign_header: bool,
}

pub(super) fn prefix_conflicts_with_key(prefix: &str, key: &str) -> bool {
    if prefix.trim().is_empty() {
        return false;
    }
    let lexed = lex_line(prefix);
    let claims = scan_identity_claims(&lexed, prefix, key);
    claims.foreign_core_kv || claims.foreign_header || claims.same_key_conflict
}

pub(super) fn has_foreign_primary_owner(lexed: &LexedLine, raw_visible: &str, key: &str) -> bool {
    let claims = scan_identity_claims(lexed, raw_visible, key);
    claims.matched_primary.is_none()
        && claims.matched_header.is_none()
        && (claims.foreign_core_kv || claims.foreign_header)
}

pub(super) fn line_declares_own_header_or_primary(
    lexed: &LexedLine,
    raw_visible: &str,
    key: &str,
) -> bool {
    let claims = scan_identity_claims(lexed, raw_visible, key);
    claims.matched_primary.is_some() || claims.matched_header.is_some()
}

pub(super) fn classify_plain_line(lexed: &LexedLine, raw_visible: &str, key: &str) -> PlainMatch {
    if key.is_empty() {
        return PlainMatch::NoMatch;
    }
    let claims = scan_identity_claims(lexed, raw_visible, key);
    if let Some(anchor) = claims.matched_primary.or(claims.matched_header) {
        if claims.same_key_conflict || claims.foreign_core_kv || claims.foreign_header {
            return PlainMatch::Conflicting(cap_anchor(&format!("{anchor} [conflicting id]")));
        }
        return PlainMatch::Clean(cap_anchor(&anchor));
    }
    if claims.foreign_core_kv || claims.foreign_header || claims.foreign_meta_kv {
        return PlainMatch::NoMatch;
    }
    if let Some(m) = match_neutral_pair(lexed, key) {
        return m;
    }
    match_bare_tokens(lexed, raw_visible, key)
}

pub(super) fn starts_new_record(line: &str, lexed: &LexedLine, key: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty()
        || trimmed.starts_with(['{', '[', '}', ']'])
        || looks_like_timestamp(trimmed)
    {
        return true;
    }
    if let Some(LexItem::Bare(first)) = lexed.items.first() {
        if LEVEL_PREFIXES.contains(&first.text.as_str()) {
            return true;
        }
        let clean = first
            .text
            .trim_matches(|c| matches!(c, '(' | '[' | '{' | '<' | ':'))
            .to_ascii_lowercase();
        if RECORD_HEADER_WORDS.contains(&clean.as_str()) {
            return true;
        }
    }
    has_conflicting_continuation_identity(lexed, key)
}

pub(super) fn is_continuation_line(line: &str, lexed: &LexedLine) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(['}', ']']) {
        return false;
    }
    if line.starts_with([' ', '\t']) {
        return true;
    }
    matches!(
        lexed.items.first(),
        Some(LexItem::Pair(p))
            if !p.key_quoted
                && matches!(p.sep, KvSep::Equals | KvSep::Colon)
                && p.value_kind != ValueKind::Empty
    )
}

fn scan_identity_claims(lexed: &LexedLine, raw_visible: &str, key: &str) -> ClaimSummary {
    let mut summary = ClaimSummary::default();
    let mut foreign_primary_keys: Vec<String> = Vec::new();

    for (idx, item) in lexed.items.iter().enumerate() {
        match item {
            LexItem::Pair(pair) => {
                if classify_field_role(&pair.key) != FieldRole::PrimaryId
                    || pair.value_kind == ValueKind::Empty
                {
                    continue;
                }
                record_primary_pair(pair, key, &mut foreign_primary_keys, &mut summary);
            }
            LexItem::Bare(hdr) => {
                check_header_pair(lexed, idx, &hdr.text, raw_visible, key, &mut summary);
            }
            LexItem::Quoted(_) => {}
        }
    }
    summary
}

fn record_primary_pair(
    pair: &KvPair,
    key: &str,
    foreign_primary_keys: &mut Vec<String>,
    summary: &mut ClaimSummary,
) {
    let norm = pair.key.to_ascii_lowercase();
    if pair_value_matches_key(pair, key) {
        if summary.matched_primary.is_none() {
            summary.matched_primary = Some(format!("{}={key}", pair.key));
        }
        if foreign_primary_keys.contains(&norm) {
            summary.same_key_conflict = true;
        }
        summary.matched_primary_keys.push(norm);
    } else {
        if summary.matched_primary_keys.contains(&norm) {
            summary.same_key_conflict = true;
        }
        foreign_primary_keys.push(norm);
        if is_orthogonal_meta_id(&pair.key) {
            summary.foreign_meta_kv = true;
        } else {
            summary.foreign_core_kv = true;
        }
    }
}

fn check_header_pair(
    lexed: &LexedLine,
    idx: usize,
    hdr_raw: &str,
    raw_visible: &str,
    key: &str,
    summary: &mut ClaimSummary,
) {
    let hdr = hdr_raw.trim_matches(|c| matches!(c, '(' | '[' | '{' | '<'));
    if !RECORD_HEADER_WORDS.contains(&hdr.to_ascii_lowercase().as_str())
        || prev_bare_is_cross_ref(lexed, idx)
    {
        return;
    }
    let Some(LexItem::Bare(val)) = lexed.items.get(idx + 1) else {
        return;
    };
    if tokens::bare_token_matches_key(val.start, &val.text, raw_visible, key) {
        if summary.matched_header.is_none() {
            summary.matched_header = Some(format!("{hdr} {key}"));
        }
    } else if tokens::looks_like_foreign_id_token(&val.text) {
        summary.foreign_header = true;
    }
}

fn match_neutral_pair(lexed: &LexedLine, key: &str) -> Option<PlainMatch> {
    let matched_key = lexed.items.iter().find_map(|item| match item {
        LexItem::Pair(pair)
            if classify_field_role(&pair.key) == FieldRole::Neutral
                && pair.value_kind != ValueKind::Empty
                && pair_value_matches_key(pair, key) =>
        {
            Some(pair.key.clone())
        }
        LexItem::Pair(_) | LexItem::Bare(_) | LexItem::Quoted(_) => None,
    })?;
    let lower = matched_key.to_ascii_lowercase();
    let conflicting = lexed.items.iter().any(|item| match item {
        LexItem::Pair(p) => {
            p.key.to_ascii_lowercase() == lower
                && p.value_kind != ValueKind::Empty
                && !pair_value_matches_key(p, key)
        }
        LexItem::Bare(_) | LexItem::Quoted(_) => false,
    });
    if conflicting {
        Some(PlainMatch::Conflicting(cap_anchor(&format!(
            "{matched_key}={key} [conflicting id]"
        ))))
    } else {
        Some(PlainMatch::Clean(cap_anchor(&format!("{matched_key}={key}"))))
    }
}

fn match_bare_tokens(lexed: &LexedLine, raw_visible: &str, key: &str) -> PlainMatch {
    for (idx, item) in lexed.items.iter().enumerate() {
        let LexItem::Bare(tok) = item else {
            continue;
        };
        if prev_bare_is_cross_ref(lexed, idx) {
            continue;
        }
        if tokens::bare_token_matches_key(tok.start, &tok.text, raw_visible, key) {
            let at = tok.start + tok.text.find(key).unwrap_or(0);
            return PlainMatch::Clean(cap_anchor(&tokens::plain_anchor(raw_visible, at, key)));
        }
    }
    if key
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, ',' | ';' | '|' | '=' | ':'))
    {
        return match_multi_token_bare_key(lexed, raw_visible, key);
    }
    PlainMatch::NoMatch
}

fn match_multi_token_bare_key(lexed: &LexedLine, raw_visible: &str, key: &str) -> PlainMatch {
    let mut run_start: Option<usize> = None;
    let mut run_end = 0usize;
    for item in &lexed.items {
        match item {
            LexItem::Bare(tok) => {
                if run_start.is_none() {
                    run_start = Some(tok.start);
                }
                run_end = tok.end;
            }
            LexItem::Pair(_) | LexItem::Quoted(_) => {
                if let Some(s) = run_start.take()
                    && let Some(found) = tokens::find_delimited_in_span(raw_visible, s, run_end, key)
                {
                    return PlainMatch::Clean(cap_anchor(&tokens::plain_anchor(
                        raw_visible,
                        found,
                        key,
                    )));
                }
            }
        }
    }
    if let Some(s) = run_start
        && let Some(found) = tokens::find_delimited_in_span(raw_visible, s, run_end, key)
    {
        return PlainMatch::Clean(cap_anchor(&tokens::plain_anchor(raw_visible, found, key)));
    }
    PlainMatch::NoMatch
}

fn pair_value_matches_key(pair: &KvPair, key: &str) -> bool {
    match pair.value_kind {
        ValueKind::Quoted | ValueKind::Structured => pair.value == key,
        ValueKind::Unquoted => {
            pair.value == key || tokens::bare_token_matches_key(0, &pair.value, &pair.value, key)
        }
        ValueKind::Empty => false,
    }
}

fn has_conflicting_continuation_identity(lexed: &LexedLine, key: &str) -> bool {
    for (idx, item) in lexed.items.iter().enumerate() {
        match item {
            LexItem::Pair(pair) => {
                if !is_continuation_id_field(&pair.key) {
                    continue;
                }
                if pair.value_kind == ValueKind::Empty || pair.value != key {
                    return true;
                }
            }
            LexItem::Bare(hdr) => {
                let clean = hdr
                    .text
                    .trim_matches(|c| matches!(c, '(' | '[' | '{' | '<'))
                    .to_ascii_lowercase();
                if RECORD_HEADER_WORDS.contains(&clean.as_str())
                    && !prev_bare_is_cross_ref(lexed, idx)
                    && let Some(LexItem::Bare(val)) = lexed.items.get(idx + 1)
                    && val.text.trim_end_matches(':') != key
                    && tokens::looks_like_foreign_id_token(&val.text)
                {
                    return true;
                }
            }
            LexItem::Quoted(_) => {}
        }
    }
    false
}

fn prev_bare_is_cross_ref(lexed: &LexedLine, idx: usize) -> bool {
    idx.checked_sub(1)
        .and_then(|prev_idx| lexed.items.get(prev_idx))
        .is_some_and(|item| matches!(item, LexItem::Bare(prev) if tokens::is_cross_ref_word(&prev.text)))
}
