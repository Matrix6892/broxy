//! Plain/KV continuation assembly, multiline quote tracking, and foreign-owner masking.

use super::super::super::super::window::LINE_CLIPPED_MARKER;
use super::super::{FactQuery, boundary, kv};
use super::{HitCursor, MatchedRecord};

pub(super) struct LineMasks {
    blocked: Vec<bool>,
}

impl LineMasks {
    pub(super) fn is_blocked(&self, idx: usize) -> bool {
        self.blocked.get(idx).copied().unwrap_or(false)
    }
}

pub(super) fn compute_line_masks(rows: &[(usize, &str)], key: &str) -> LineMasks {
    let mut blocked = vec![false; rows.len()];
    let mut open_quote: Option<char> = None;
    let mut foreign_owner = false;
    let mut prev_line: Option<usize> = None;

    for (idx, &(line_no, text)) in rows.iter().enumerate() {
        let contiguous = prev_line.is_some_and(|p| p.saturating_add(1) == line_no);
        prev_line = Some(line_no);
        if !contiguous || text.trim().is_empty() {
            open_quote = None;
            foreign_owner = false;
        }
        if let Some(q) = open_quote {
            if let Some(slot) = blocked.get_mut(idx) {
                *slot = true;
            }
            if let kv::roles::QuoteContinuation::ClosedAt(pos) =
                kv::roles::consume_open_quote(text, q)
            {
                let rest = text.get(pos..).unwrap_or("");
                open_quote = kv::lex::lex_line(rest).unclosed_quote;
            }
            continue;
        }
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with(['{', '[', '}', ']']) {
            foreign_owner = false;
            continue;
        }
        let visible = kv::roles::visible_prefix(text);
        let lexed = kv::lex::lex_line(visible);
        open_quote = lexed.unclosed_quote;
        if text.starts_with([' ', '\t']) {
            if foreign_owner
                && !boundary::line_declares_own_header_or_primary(&lexed, visible, key)
            {
                if let Some(slot) = blocked.get_mut(idx) {
                    *slot = true;
                }
            } else if boundary::line_declares_own_header_or_primary(&lexed, visible, key) {
                foreign_owner = false;
            }
        } else {
            foreign_owner = boundary::has_foreign_primary_owner(&lexed, visible, key);
        }
    }
    LineMasks { blocked }
}

pub(super) fn build_plain_record(
    rows: &[(usize, &str)],
    idx: usize,
    anchor: String,
    prefix_only_end: Option<usize>,
    cursor: &mut HitCursor,
    query: &FactQuery,
) -> MatchedRecord {
    let (line_no, text) = rows.get(idx).copied().unwrap_or((1, ""));
    let field_source = match prefix_only_end {
        Some(end) => text.get(..end).unwrap_or(text),
        None => text,
    };
    let mut clipped = text.contains(LINE_CLIPPED_MARKER);
    let mut fields = Vec::new();
    let mut raw_lines = vec![(line_no, text.to_owned())];
    let head_lex = kv::lex::lex_line(field_source);
    kv::extract_fields_from_lexed(&head_lex, line_no, query.fields(), &mut fields);
    let mut open_quote = head_lex.unclosed_quote;
    let mut gap_after = false;

    let radius = query.context().get();
    let key = query.key().as_str();
    let mut prev_line = line_no;
    for offset in 1..=radius {
        let Some(&(next_line, next_text)) = rows.get(idx + offset) else {
            break;
        };
        if next_line != prev_line.saturating_add(1) {
            gap_after = true;
            break;
        }
        if let Some(q) = open_quote {
            cursor.consumed.insert(idx + offset);
            if next_text.contains(LINE_CLIPPED_MARKER) {
                clipped = true;
            }
            raw_lines.push((next_line, next_text.to_owned()));
            prev_line = next_line;
            if let kv::roles::QuoteContinuation::ClosedAt(pos) =
                kv::roles::consume_open_quote(next_text, q)
            {
                open_quote = None;
                let rem = next_text.get(pos..).unwrap_or("");
                if !rem.trim().is_empty() {
                    let rem_lex = kv::lex::lex_line(rem);
                    if boundary::starts_new_record(rem, &rem_lex, key) {
                        break;
                    }
                    kv::extract_fields_from_lexed(&rem_lex, next_line, query.fields(), &mut fields);
                    open_quote = rem_lex.unclosed_quote;
                }
            }
            continue;
        }
        let next_lex = kv::lex::lex_line(next_text);
        if cursor.hit_set.contains(&(idx + offset))
            || boundary::starts_new_record(next_text, &next_lex, key)
            || !boundary::is_continuation_line(next_text, &next_lex)
        {
            break;
        }
        cursor.consumed.insert(idx + offset);
        if next_text.contains(LINE_CLIPPED_MARKER) {
            clipped = true;
        }
        kv::extract_fields_from_lexed(&next_lex, next_line, query.fields(), &mut fields);
        raw_lines.push((next_line, next_text.to_owned()));
        open_quote = next_lex.unclosed_quote;
        prev_line = next_line;
    }

    MatchedRecord {
        line_no,
        anchor,
        raw_lines,
        fields,
        clipped,
        incomplete_block: open_quote.is_some(),
        gap_after,
    }
}
