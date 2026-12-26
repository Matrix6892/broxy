//! Plain-text key=value and key: value field extraction backed by the single-pass line lexer.

use super::FieldName;
use super::extract::ExtractedField;

pub(super) mod lex;
pub(super) mod roles;

pub(super) fn extract_fields_from_lexed(
    lexed: &lex::LexedLine,
    line_no: usize,
    fields: &[FieldName],
    out: &mut Vec<ExtractedField>,
) {
    if fields.is_empty() {
        return;
    }
    // The lexer stops at an open quote. Its final item is a fragment, not a
    // complete projected value, even if the next line closes the quote.
    let completed = lexed.items.len().saturating_sub(usize::from(lexed.unclosed_quote.is_some()));
    for (field_index, field) in fields.iter().enumerate() {
        let name = field.as_str();
        for item in lexed.items.iter().take(completed) {
            if let lex::LexItem::Pair(pair) = item
                && pair.key == name
                && pair.value_kind != lex::ValueKind::Empty
            {
                out.push(ExtractedField {
                    field_index,
                    value: pair.value.clone(),
                    line_no,
                });
            }
        }
    }
}
