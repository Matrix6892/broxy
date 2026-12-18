//! PostgreSQL can print unlabelled tuples in constraint diagnostics. Values can
//! contain commas and parentheses. Keep only fixed delimiters, never parse a tuple by commas.
use super::{Lexeme, Token};
use broxy_vault::RefKind;

pub(super) fn records(text: &str, emit: &mut impl FnMut(Lexeme)) {
    if !text.contains("DETAIL:") { return; }
    for line in text.lines() {
        let Some((_, detail)) = line.split_once("DETAIL:") else { continue };
        let row = detail.trim_start_matches([' ', '\t']);
        let data = if let Some(fields) = row.strip_prefix("Key (") {
            // Keep the introducer shorter than the stream's look-behind window.
            match fields.split_once(")=(") {
                Some((names, values)) if names.len() <= 128 => values,
                _ if fields.len() > 128 => fields,
                _ => continue,
            }
        } else if let Some(values) = row.strip_prefix("Failing row contains (") {
            values
        } else {
            continue;
        };
        let Some(span) = text.substr_range(data) else { continue };
        let end = [") already exists.", ")."].iter()
            .find_map(|suffix| data.strip_suffix(suffix)).map_or(span.end, |v| span.start + v.len());
        let Some(context) = text.substr_range(detail) else { continue };
        let start = if span.start - context.start > 192 { context.start } else { span.start };
        let context = context.start - "DETAIL:".len();
        let mut hide = |from, to| emit(Lexeme::value(context, from..to, RefKind::Secret,
            Token::Record, to > from));
        // Both sides are private, including any nested or spoofed delimiters in the values.
        let barrier = [") conflicts with existing key (", ") conflicts with key (",
            ") is not present in table ", ") is still referenced from table "]
            .iter().find_map(|sep| text[start..end].find(sep).map(|i| (start + i, sep.len())));
        if let Some((at, len)) = barrier {
            hide(start, at);
            hide(at + len, end);
        } else {
            hide(start, end);
        }
    }
}
