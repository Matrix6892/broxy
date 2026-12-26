//! Structural plain/KV record identity classification and continuation boundary checks.

use super::kv::lex::{KvPair, KvSep, LexItem, LexedLine, ValueKind, lex_line};
use super::kv::roles::{
    FieldRole, RECORD_HEADER_WORDS, classify_field_role, has_unmatched_closing_container,
    is_continuation_id_field, looks_like_timestamp,
};

mod tokens;
mod xref;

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
    matched_meta: Option<String>,
    matched_meta_keys: Vec<String>,
    matched_header: Option<String>,
    same_key_conflict: bool,
    // Both record headers and primary key/value pairs establish entity ownership.
    foreign_owner: bool,
    foreign_meta_kv: bool,
}

pub(super) fn prefix_conflicts_with_key(prefix: &str, key: &str) -> bool {
    if prefix.trim().is_empty() {
        return false;
    }
    let lexed = lex_line(prefix);
    let claims = scan_identity_claims(&lexed, prefix, key);
    claims.foreign_owner || claims.same_key_conflict
}

pub(super) fn has_foreign_primary_owner(lexed: &LexedLine, raw_visible: &str, key: &str) -> bool {
    let claims = scan_identity_claims(lexed, raw_visible, key);
    claims.matched_primary.is_none()
        && claims.matched_header.is_none()
        && claims.foreign_owner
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
        if claims.same_key_conflict || claims.foreign_owner {
            return PlainMatch::Conflicting(cap_anchor(&format!("{anchor} [conflicting id]")));
        }
        return PlainMatch::Clean(cap_anchor(&anchor));
    }
    if claims.foreign_owner {
        return PlainMatch::NoMatch;
    }
    if let Some(anchor) = claims.matched_meta {
        if claims.same_key_conflict {
            return PlainMatch::Conflicting(cap_anchor(&format!("{anchor} [conflicting id]")));
        }
        return PlainMatch::Clean(cap_anchor(&anchor));
    }
    if claims.foreign_meta_kv {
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
        || has_unmatched_closing_container(trimmed)
    {
        return true;
    }
    if let Some(LexItem::Bare(first)) = lexed.items.first()
        && (LEVEL_PREFIXES.contains(&first.text.as_str()) || xref::is_header_word(&first.text))
    {
        return true;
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
    let mut foreign_keys: Vec<String> = Vec::new();

    for (idx, item) in lexed.items.iter().enumerate() {
        match item {
            LexItem::Pair(pair) => {
                let role = classify_field_role(&pair.key);
                if !matches!(role, FieldRole::PrimaryId | FieldRole::MetaId)
                    || pair.value_kind == ValueKind::Empty
                    || xref::prev_bare_is_strong_cross_ref(lexed, idx)
                {
                    continue;
                }
                record_id_pair(pair, role, key, &mut foreign_keys, &mut summary);
            }
            LexItem::Bare(hdr) => {
                check_header_pair(lexed, idx, &hdr.text, raw_visible, key, &mut summary);
            }
            LexItem::Quoted(_) => {}
        }
    }
    summary
}

fn record_id_pair(
    pair: &KvPair,
    role: FieldRole,
    key: &str,
    foreign_keys: &mut Vec<String>,
    summary: &mut ClaimSummary,
) {
    let norm = pair.key.to_ascii_lowercase();
    let is_meta = role == FieldRole::MetaId;
    if pair_value_matches_key(pair, key) {
        let (slot, matched_keys) = if is_meta {
            (&mut summary.matched_meta, &mut summary.matched_meta_keys)
        } else {
            (&mut summary.matched_primary, &mut summary.matched_primary_keys)
        };
        if slot.is_none() {
            *slot = Some(format!("{}={key}", pair.key));
        }
        summary.same_key_conflict |= foreign_keys.contains(&norm);
        matched_keys.push(norm);
    } else {
        summary.same_key_conflict |= summary.matched_primary_keys.contains(&norm)
            || summary.matched_meta_keys.contains(&norm);
        foreign_keys.push(norm);
        if is_meta {
            summary.foreign_meta_kv = true;
        } else {
            summary.foreign_owner = true;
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
        || xref::prev_bare_is_cross_ref(lexed, idx)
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
        summary.foreign_owner = true;
    }
}

fn match_neutral_pair(lexed: &LexedLine, key: &str) -> Option<PlainMatch> {
    let matched_key = lexed.items.iter().enumerate().find_map(|(idx, item)| match item {
        LexItem::Pair(pair)
            if classify_field_role(&pair.key) == FieldRole::Neutral
                && pair.value_kind != ValueKind::Empty
                && !xref::prev_bare_is_strong_cross_ref(lexed, idx)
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
        if xref::bare_is_cross_referenced(lexed, idx) {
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
    let check_span = |s: usize, e: usize| {
        tokens::find_delimited_in_span(raw_visible, s, e, key)
            .map(|found| PlainMatch::Clean(cap_anchor(&tokens::plain_anchor(raw_visible, found, key))))
    };
    for (idx, item) in lexed.items.iter().enumerate() {
        match item {
            LexItem::Bare(tok) if !xref::bare_is_cross_referenced(lexed, idx) => {
                run_start.get_or_insert(tok.start);
                run_end = tok.end;
            }
            LexItem::Bare(_) | LexItem::Pair(_) | LexItem::Quoted(_) => {
                if let Some(m) = run_start.take().and_then(|s| check_span(s, run_end)) {
                    return m;
                }
            }
        }
    }
    run_start
        .and_then(|s| check_span(s, run_end))
        .unwrap_or(PlainMatch::NoMatch)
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
                if xref::is_header_word(&hdr.text)
                    && !xref::prev_bare_is_cross_ref(lexed, idx)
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
