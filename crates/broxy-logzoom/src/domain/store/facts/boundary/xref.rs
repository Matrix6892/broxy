//! Cross-reference phrase predicates shared across header, KV, and bare-token matching.

use super::super::kv::lex::{LexItem, LexedLine};
use super::super::kv::roles::{FieldRole, RECORD_HEADER_WORDS, classify_field_role};

const CROSS_REF_WORDS: &[&str] = &[
    "see", "after", "from", "for", "replaces", "supersedes", "related", "ref", "refs",
    "duplicate", "of", "was", "like", "vs", "prev", "previous", "retry", "following", "to",
];

const STRONG_CROSS_REF_WORDS: &[&str] = &[
    "see", "replaces", "supersedes", "related", "ref", "refs", "duplicate", "was", "like", "vs",
    "prev", "previous", "following",
];

const CROSS_REF_BRIDGE_WORDS: &[&str] = &["the", "a", "an", "also"];

pub(super) fn prev_bare_is_cross_ref(lexed: &LexedLine, idx: usize) -> bool {
    let Some(prev_idx) = idx.checked_sub(1) else {
        return false;
    };
    let Some(LexItem::Bare(prev)) = lexed.items.get(prev_idx) else {
        return false;
    };
    if is_cross_ref_word(&prev.text) {
        return true;
    }
    if is_cross_ref_bridge_word(&prev.text)
        && let Some(prev2_idx) = prev_idx.checked_sub(1)
        && let Some(LexItem::Bare(prev2)) = lexed.items.get(prev2_idx)
    {
        return is_cross_ref_word(&prev2.text);
    }
    false
}

pub(super) fn prev_bare_is_strong_cross_ref(lexed: &LexedLine, idx: usize) -> bool {
    let Some(prev_idx) = idx.checked_sub(1) else {
        return false;
    };
    let Some(LexItem::Bare(prev)) = lexed.items.get(prev_idx) else {
        return false;
    };
    if is_strong_cross_ref_word(&prev.text) {
        return true;
    }
    if (is_cross_ref_bridge_word(&prev.text) || is_cross_ref_word(&prev.text))
        && let Some(prev2_idx) = prev_idx.checked_sub(1)
        && let Some(LexItem::Bare(prev2)) = lexed.items.get(prev2_idx)
    {
        return is_strong_cross_ref_word(&prev2.text);
    }
    false
}

/// True when a bare token is directly cross-referenced (`see 01`, `see also 01`) or is the
/// ID argument of a cross-referenced header/entity mention (`see proof 01`, `see order id 01`).
pub(super) fn bare_is_cross_referenced(lexed: &LexedLine, idx: usize) -> bool {
    let mut cur = idx;
    for _ in 0..2 {
        if prev_bare_is_cross_ref(lexed, cur) {
            return true;
        }
        let Some(prev_idx) = cur.checked_sub(1) else {
            return false;
        };
        let Some(LexItem::Bare(prev)) = lexed.items.get(prev_idx) else {
            return false;
        };
        if !is_bare_header_or_id_noun(&prev.text) {
            return false;
        }
        cur = prev_idx;
    }
    prev_bare_is_cross_ref(lexed, cur)
}

pub(super) fn is_header_word(raw: &str) -> bool {
    RECORD_HEADER_WORDS.contains(&clean_word(raw).as_str())
}

fn is_bare_header_or_id_noun(raw: &str) -> bool {
    let clean = clean_word(raw);
    RECORD_HEADER_WORDS.contains(&clean.as_str())
        || matches!(
            classify_field_role(&clean),
            FieldRole::PrimaryId | FieldRole::MetaId
        )
}

fn is_cross_ref_word(raw: &str) -> bool {
    CROSS_REF_WORDS.contains(&clean_word(raw).as_str())
}

fn is_strong_cross_ref_word(raw: &str) -> bool {
    STRONG_CROSS_REF_WORDS.contains(&clean_word(raw).as_str())
}

fn is_cross_ref_bridge_word(raw: &str) -> bool {
    CROSS_REF_BRIDGE_WORDS.contains(&clean_word(raw).as_str())
}

fn clean_word(raw: &str) -> String {
    raw.trim_matches(|c| matches!(c, '(' | '[' | '{' | '<' | ')' | ']' | '}' | '>' | ':'))
        .to_ascii_lowercase()
}
