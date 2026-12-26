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
    for (field_index, field) in fields.iter().enumerate() {
        let name = field.as_str();
        for item in &lexed.items {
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
