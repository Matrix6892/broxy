//! Plain-text key=value and key: value field scanner for projected fact extraction.

use super::super::super::window::LINE_CLIPPED_MARKER;
use super::FieldName;
use super::extract::ExtractedField;

pub(super) fn extract_text_fields(
    line: &str,
    line_no: usize,
    fields: &[FieldName],
    out: &mut Vec<ExtractedField>,
) {
    if fields.is_empty() {
        return;
    }
    let visible = line.split(LINE_CLIPPED_MARKER).next().unwrap_or(line);
    for (field_index, field) in fields.iter().enumerate() {
        let name = field.as_str();
        let mut cursor = 0;
        while let Some(rel) = visible.get(cursor..).and_then(|s| s.find(name)) {
            let start = cursor + rel;
            let end = start + name.len();
            cursor = end;
            if let Some((value, next_pos)) = parse_field_value_at(visible, start, end) {
                out.push(ExtractedField {
                    field_index,
                    value,
                    line_no,
                });
                cursor = next_pos;
            }
        }
    }
}

fn parse_field_value_at(line: &str, start: usize, end: usize) -> Option<(String, usize)> {
    let left = line.get(..start).and_then(|s| s.chars().next_back());
    let quoted_name = left == Some('"');
    let left_ok = if quoted_name {
        line.get(..start.saturating_sub(1))
            .and_then(|s| s.chars().next_back())
            .is_none_or(|c| c.is_whitespace() || matches!(c, '{' | ',' | ';' | '|'))
    } else {
        left.is_none_or(|c| c.is_whitespace() || matches!(c, ',' | ';' | '|' | '(' | '[' | '{'))
    };
    if !left_ok {
        return None;
    }
    let after_name = if quoted_name {
        if !line.get(end..)?.starts_with('"') {
            return None;
        }
        end + 1
    } else {
        end
    };
    let rest = line.get(after_name..)?;
    let (sep_len, is_colon) = if rest.starts_with('=') {
        (1, false)
    } else if quoted_name {
        let trimmed = rest.trim_start();
        if !trimmed.starts_with(':') {
            return None;
        }
        (rest.len() - trimmed.len() + 1, true)
    } else if rest.starts_with(": ") || rest.starts_with(":\t") {
        (1, true)
    } else if let Some(after_colon) = rest.strip_prefix(':')
        && !after_colon.is_empty()
        && !after_colon.starts_with(['/', ':'])
    {
        (1, false)
    } else {
        return None;
    };
    let val_start = after_name + sep_len;
    let val_rest = line.get(val_start..)?;
    let leading_ws = if is_colon {
        val_rest.len() - val_rest.trim_start().len()
    } else {
        0
    };
    parse_value_slice(line, val_start + leading_ws, is_colon)
}

fn parse_value_slice(line: &str, at: usize, is_colon: bool) -> Option<(String, usize)> {
    let slice = line.get(at..)?;
    if let Some(quote) = slice.chars().next().filter(|&c| c == '"' || c == '\'') {
        let mut out = String::new();
        let mut escaped = false;
        for (pos, ch) in slice.char_indices().skip(1) {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                return Some((out, at + pos + ch.len_utf8()));
            } else {
                out.push(ch);
            }
        }
        return Some((out, line.len()));
    }
    let mut end = slice.len();
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    for (pos, ch) in slice.char_indices() {
        match ch {
            '{' => {
                brace_depth += 1;
                continue;
            }
            '[' => {
                bracket_depth += 1;
                continue;
            }
            '(' => {
                paren_depth += 1;
                continue;
            }
            '}' if brace_depth > 0 => {
                brace_depth -= 1;
                continue;
            }
            ']' if bracket_depth > 0 => {
                bracket_depth -= 1;
                continue;
            }
            ')' if paren_depth > 0 => {
                paren_depth -= 1;
                continue;
            }
            _ => {}
        }
        let balanced = brace_depth == 0 && bracket_depth == 0 && paren_depth == 0;
        let stop = balanced
            && if is_colon {
                matches!(ch, ',' | ';' | '|' | '}' | ']' | ')')
                    || (ch.is_whitespace()
                        && next_token_starts_field(slice.get(pos..).unwrap_or("")))
            } else {
                ch.is_whitespace() || matches!(ch, ',' | ';' | '|' | '}' | ']' | ')')
            };
        if stop {
            end = pos;
            break;
        }
    }
    let raw = slice.get(..end)?.trim_end();
    if raw.is_empty() {
        return None;
    }
    Some((raw.to_owned(), at + end))
}

fn next_token_starts_field(rest: &str) -> bool {
    let token = rest.split_whitespace().next().unwrap_or("");
    if let Some((lhs, rhs)) = token.split_once('=') {
        return !lhs.is_empty() && !rhs.is_empty();
    }
    token.strip_suffix(':').is_some_and(|lhs| {
        !lhs.is_empty()
            && lhs
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
    })
}
