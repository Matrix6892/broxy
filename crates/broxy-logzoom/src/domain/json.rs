//! Compact JSON passthrough. Leave JSON grammar and numeric syntax to serde_json.

pub const COMPACT_JSON_PASSTHROUGH_MAX_BYTES: usize = 16 * 1024;

#[must_use]
pub fn is_compact_json_line(text: &str) -> bool {
    let line = text.strip_suffix('\n').unwrap_or(text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    line.len() <= COMPACT_JSON_PASSTHROUGH_MAX_BYTES
        && !line.contains(['\r', '\n'])
        && line.trim_start_matches([' ', '\t']).starts_with(['[', '{'])
        && serde_json::from_str::<&serde_json::value::RawValue>(line).is_ok()
        && within_limits(line)
}

// RawValue skips strings without checking surrogate pairs. Decode each string
// separately and count only structural brackets, preserving the inclusive depth 128.
fn within_limits(mut line: &str) -> bool {
    let mut depth = 0;
    while let Some(at) = line.find(['"', '[', ']', '{', '}']) {
        let (_, tail) = line.split_at(at);
        if tail.starts_with('"') {
            let mut string = serde_json::Deserializer::from_str(tail).into_iter::<String>();
            if !matches!(string.next(), Some(Ok(_))) {
                return false;
            }
            line = tail.split_at(string.byte_offset()).1;
        } else {
            depth += if tail.starts_with(['{', '[']) { 1 } else { -1 };
            if depth > 128 {
                return false;
            }
            line = tail.split_at(1).1;
        }
    }
    true
}
