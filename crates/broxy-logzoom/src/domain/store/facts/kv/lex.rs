//! Single-pass quote, escape, and bracket-aware plain/KV line lexer.

use super::roles::{
    RECORD_HEADER_WORDS, ident_prefix_len, is_continuation_id_field, is_field_ident,
    looks_like_timestamp, next_token_starts_field, scan_quoted, scan_unquoted_end, visible_prefix,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum KvSep {
    Equals,
    Colon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum ValueKind {
    Unquoted,
    Quoted,
    Structured,
    Empty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct KvPair {
    pub(in super::super) key: String,
    pub(in super::super) key_quoted: bool,
    pub(in super::super) sep: KvSep,
    pub(in super::super) value: String,
    pub(in super::super) value_kind: ValueKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct BareToken {
    pub(in super::super) text: String,
    pub(in super::super) start: usize,
    pub(in super::super) end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) enum LexItem {
    Pair(KvPair),
    Bare(BareToken),
    Quoted(BareToken),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct LexedLine {
    pub(in super::super) items: Vec<LexItem>,
    pub(in super::super) unclosed_quote: Option<char>,
}

pub(in super::super) fn lex_line(line: &str) -> LexedLine {
    let visible = visible_prefix(line);
    let mut items = Vec::new();
    let mut pos = 0usize;
    let mut unclosed_quote = None;

    while pos < visible.len() {
        pos = skip_delims(visible, pos);
        let Some(rest) = visible.get(pos..) else {
            break;
        };
        if rest.is_empty() {
            break;
        }
        if let Some(q @ ('"' | '\'')) = rest.chars().next() {
            let (item, next_pos, open) = lex_quoted_start(visible, pos, q);
            items.push(item);
            pos = next_pos;
            if open.is_some() {
                unclosed_quote = open;
                break;
            }
            continue;
        }
        if !items.is_empty() && starts_embedded_json(rest) {
            let scan = scan_unquoted_end(rest, false);
            let end = pos + scan.end;
            let text = visible.get(pos..end).unwrap_or("").to_owned();
            items.push(LexItem::Quoted(BareToken {
                text,
                start: pos,
                end,
            }));
            pos = end;
            if scan.unclosed_quote.is_some() {
                unclosed_quote = scan.unclosed_quote;
                break;
            }
            continue;
        }
        let prev_is_header = last_item_is_record_header(&items);
        if let Some((pair, next_pos, open)) = try_lex_bare_pair(visible, pos, prev_is_header) {
            items.push(LexItem::Pair(pair));
            pos = next_pos;
            if open.is_some() {
                unclosed_quote = open;
                break;
            }
            continue;
        }
        let (bare, next_pos) = lex_bare_token(visible, pos);
        items.push(LexItem::Bare(bare));
        pos = next_pos;
    }

    LexedLine {
        items,
        unclosed_quote,
    }
}

fn lex_quoted_start(line: &str, start: usize, quote: char) -> (LexItem, usize, Option<char>) {
    let (decoded, after_quote, closed) = scan_quoted(line, start, quote);
    if !closed {
        return (
            LexItem::Quoted(BareToken {
                text: decoded,
                start,
                end: after_quote,
            }),
            after_quote,
            Some(quote),
        );
    }
    if quote == '"'
        && is_field_ident(&decoded)
        && let Some(val_start) = colon_after_ws(line, after_quote)
    {
        let (value, value_kind, end, open) =
            scan_value(line, val_start, KvSep::Colon, true, &decoded);
        return (
            LexItem::Pair(KvPair {
                key: decoded,
                key_quoted: true,
                sep: KvSep::Colon,
                value,
                value_kind,
            }),
            end,
            open,
        );
    }
    (
        LexItem::Quoted(BareToken {
            text: decoded,
            start,
            end: after_quote,
        }),
        after_quote,
        None,
    )
}

fn try_lex_bare_pair(
    line: &str,
    start: usize,
    prev_is_header: bool,
) -> Option<(KvPair, usize, Option<char>)> {
    let rest = line.get(start..)?;
    if looks_like_timestamp(rest) {
        return None;
    }
    let ident_len = ident_prefix_len(rest);
    let key = rest.get(..ident_len)?;
    if !is_field_ident(key) {
        return None;
    }
    let after_ident = start + ident_len;
    let tail = line.get(after_ident..)?;
    let (sep, val_start, spaced_colon) = detect_separator(tail, after_ident, key, prev_is_header)?;
    let (value, value_kind, end, open) = scan_value(line, val_start, sep, spaced_colon, key);
    if value_kind == ValueKind::Empty && !is_continuation_id_field(key) {
        return None;
    }
    Some((
        KvPair {
            key: key.to_owned(),
            key_quoted: false,
            sep,
            value,
            value_kind,
        },
        end,
        open,
    ))
}

fn detect_separator(
    tail: &str,
    after_ident: usize,
    key: &str,
    prev_is_header: bool,
) -> Option<(KvSep, usize, bool)> {
    if let Some(after_eq) = tail.strip_prefix('=') {
        let ws = leading_hws(after_eq);
        let skip = if ws > 0 && !next_token_starts_field(after_eq) {
            ws
        } else {
            0
        };
        return Some((KvSep::Equals, after_ident + 1 + skip, false));
    }
    let ws = leading_hws(tail);
    if ws > 0
        && let Some(after_eq) = tail.get(ws..)?.strip_prefix('=')
    {
        let after_ws = leading_hws(after_eq);
        return Some((KvSep::Equals, after_ident + ws + 1 + after_ws, false));
    }
    let after_colon = tail.strip_prefix(':')?;
    if after_colon.starts_with(['/', ':']) {
        return None;
    }
    let cws = leading_hws(after_colon);
    let spaced = cws > 0 || after_colon.is_empty();
    if spaced && prev_is_header && !is_continuation_id_field(key) {
        return None;
    }
    if spaced && !is_continuation_id_field(key) && next_token_starts_field(after_colon) {
        return None;
    }
    Some((KvSep::Colon, after_ident + 1 + cws, spaced))
}

fn scan_value(
    line: &str,
    at: usize,
    sep: KvSep,
    spaced_colon: bool,
    key: &str,
) -> (String, ValueKind, usize, Option<char>) {
    let Some(slice) = line.get(at..) else {
        return (String::new(), ValueKind::Empty, at, None);
    };
    let Some(first) = slice.chars().next() else {
        return (String::new(), ValueKind::Empty, at, None);
    };
    if first == '"' || first == '\'' {
        let (decoded, end, closed) = scan_quoted(line, at, first);
        let open = (!closed).then_some(first);
        return (decoded, ValueKind::Quoted, end, open);
    }
    if matches!(first, ',' | ';' | '|' | '}' | ']' | ')') {
        return (String::new(), ValueKind::Empty, at, None);
    }
    let allow_multiword =
        sep == KvSep::Colon && spaced_colon && !is_continuation_id_field(key);
    let scan = scan_unquoted_end(slice, allow_multiword);
    let raw = slice.get(..scan.end).unwrap_or("").trim_end();
    if raw.is_empty() {
        return (String::new(), ValueKind::Empty, at, scan.unclosed_quote);
    }
    let kind = if scan.structured {
        ValueKind::Structured
    } else {
        ValueKind::Unquoted
    };
    (raw.to_owned(), kind, at + scan.end, scan.unclosed_quote)
}

fn starts_embedded_json(rest: &str) -> bool {
    if let Some(after) = rest.strip_prefix('{') {
        return after.trim_start().starts_with(['"', '}']);
    }
    if let Some(after) = rest.strip_prefix('[') {
        return after.trim_start().starts_with('{');
    }
    false
}

fn lex_bare_token(line: &str, start: usize) -> (BareToken, usize) {
    let slice = line.get(start..).unwrap_or("");
    let mut end = slice.len();
    for (pos, ch) in slice.char_indices() {
        if ch.is_whitespace() || matches!(ch, ',' | ';' | '|') {
            end = pos;
            break;
        }
    }
    let text = slice.get(..end).unwrap_or("").to_owned();
    (
        BareToken {
            text,
            start,
            end: start + end,
        },
        start + end,
    )
}

fn colon_after_ws(line: &str, pos: usize) -> Option<usize> {
    let rest = line.get(pos..)?;
    let ws = leading_hws(rest);
    let after = rest.get(ws..)?.strip_prefix(':')?;
    if after.starts_with(['/', ':']) {
        return None;
    }
    Some(pos + ws + 1 + leading_hws(after))
}

fn skip_delims(line: &str, mut pos: usize) -> usize {
    while let Some(ch) = line.get(pos..).and_then(|s| s.chars().next()) {
        if ch.is_whitespace() || matches!(ch, ',' | ';' | '|') {
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    pos
}

fn leading_hws(text: &str) -> usize {
    text.bytes().take_while(|b| matches!(b, b' ' | b'\t')).count()
}

fn last_item_is_record_header(items: &[LexItem]) -> bool {
    let Some(LexItem::Bare(tok)) = items.last() else {
        return false;
    };
    let clean = tok.text.trim_matches(|c| matches!(c, '(' | '[' | '{' | '<'));
    RECORD_HEADER_WORDS.contains(&clean.to_ascii_lowercase().as_str())
}
