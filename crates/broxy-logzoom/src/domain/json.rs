//! Bounded single-line RFC 8259 JSON object/array detector for compact CLI passthrough.

/// Maximum UTF-8 byte length of a single-line valid JSON payload passed through verbatim.
pub const COMPACT_JSON_PASSTHROUGH_MAX_BYTES: usize = 16 * 1024;
const MAX_JSON_DEPTH: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Container {
    Object,
    Array,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Value,
    ObjectKeyOrEnd,
    ObjectKey,
    ObjectColon,
    ArrayValueOrEnd,
    AfterValue,
}

fn peek(bytes: &[u8], pos: usize) -> Option<u8> {
    bytes.get(pos).copied()
}

fn next_byte(bytes: &[u8], pos: &mut usize) -> Option<u8> {
    let b = peek(bytes, *pos)?;
    *pos += 1;
    Some(b)
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while matches!(peek(bytes, *pos), Some(b' ' | b'\t')) {
        *pos += 1;
    }
}

fn parse_literal(bytes: &[u8], pos: &mut usize, lit: &[u8]) -> bool {
    let end = pos.saturating_add(lit.len());
    if bytes.get(*pos..end) == Some(lit) {
        *pos = end;
        true
    } else {
        false
    }
}

fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let mut value = 0u16;
    for _ in 0..4 {
        let digit = match next_byte(bytes, pos)? {
            b @ b'0'..=b'9' => u16::from(b - b'0'),
            b @ b'a'..=b'f' => u16::from(b - b'a' + 10),
            b @ b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        value = (value << 4) | digit;
    }
    Some(value)
}

fn parse_unicode_escape(bytes: &[u8], pos: &mut usize) -> bool {
    let Some(code) = parse_hex4(bytes, pos) else {
        return false;
    };
    if (0xD800..=0xDBFF).contains(&code) {
        if !parse_literal(bytes, pos, br"\u") {
            return false;
        }
        return parse_hex4(bytes, pos).is_some_and(|low| (0xDC00..=0xDFFF).contains(&low));
    }
    !(0xDC00..=0xDFFF).contains(&code)
}

fn parse_string(bytes: &[u8], pos: &mut usize) -> bool {
    if next_byte(bytes, pos) != Some(b'"') {
        return false;
    }
    while let Some(b) = next_byte(bytes, pos) {
        match b {
            b'"' => return true,
            0x00..=0x1F => return false,
            b'\\' => match next_byte(bytes, pos) {
                Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {}
                Some(b'u') => {
                    if !parse_unicode_escape(bytes, pos) {
                        return false;
                    }
                }
                _ => return false,
            },
            _ => {}
        }
    }
    false
}

fn consume_digits(bytes: &[u8], pos: &mut usize) -> bool {
    let start = *pos;
    while peek(bytes, *pos).is_some_and(|b| b.is_ascii_digit()) {
        *pos += 1;
    }
    *pos > start
}

fn parse_number(bytes: &[u8], pos: &mut usize) -> bool {
    if peek(bytes, *pos) == Some(b'-') {
        *pos += 1;
    }
    match next_byte(bytes, pos) {
        Some(b'0') => {}
        Some(b'1'..=b'9') => {
            while peek(bytes, *pos).is_some_and(|b| b.is_ascii_digit()) {
                *pos += 1;
            }
        }
        _ => return false,
    }
    if peek(bytes, *pos) == Some(b'.') {
        *pos += 1;
        if !consume_digits(bytes, pos) {
            return false;
        }
    }
    if matches!(peek(bytes, *pos), Some(b'e' | b'E')) {
        *pos += 1;
        if matches!(peek(bytes, *pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        if !consume_digits(bytes, pos) {
            return false;
        }
    }
    true
}

/// Returns true when `text` is a single-line valid RFC 8259 JSON object or array within
/// [`COMPACT_JSON_PASSTHROUGH_MAX_BYTES`].
#[must_use]
pub fn is_compact_json_line(text: &str) -> bool {
    let without_nl = text.strip_suffix('\n').unwrap_or(text);
    let line = without_nl.strip_suffix('\r').unwrap_or(without_nl);
    if line.len() > COMPACT_JSON_PASSTHROUGH_MAX_BYTES
        || line.bytes().any(|b| matches!(b, b'\n' | b'\r'))
    {
        return false;
    }
    let trimmed = line.trim_matches(|c| matches!(c, ' ' | '\t'));
    let bytes = trimmed.as_bytes();
    if !matches!(bytes.first(), Some(b'{' | b'[')) {
        return false;
    }
    parse_container_document(bytes)
}

fn parse_container_document(bytes: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut stack: Vec<Container> = Vec::new();
    let mut expect = Expect::Value;

    loop {
        skip_ws(bytes, &mut pos);
        match expect {
            Expect::Value | Expect::ArrayValueOrEnd => {
                if expect == Expect::ArrayValueOrEnd && peek(bytes, pos) == Some(b']') {
                    pos += 1;
                    if stack.pop() != Some(Container::Array) {
                        return false;
                    }
                    if stack.is_empty() {
                        break;
                    }
                    expect = Expect::AfterValue;
                    continue;
                }
                match step_value(bytes, &mut pos, &mut stack) {
                    Some(next) => expect = next,
                    None => return false,
                }
            }
            Expect::ObjectKeyOrEnd | Expect::ObjectKey => {
                if expect == Expect::ObjectKeyOrEnd && peek(bytes, pos) == Some(b'}') {
                    pos += 1;
                    if stack.pop() != Some(Container::Object) {
                        return false;
                    }
                    if stack.is_empty() {
                        break;
                    }
                    expect = Expect::AfterValue;
                    continue;
                }
                if !parse_string(bytes, &mut pos) {
                    return false;
                }
                expect = Expect::ObjectColon;
            }
            Expect::ObjectColon => {
                if next_byte(bytes, &mut pos) != Some(b':') {
                    return false;
                }
                expect = Expect::Value;
            }
            Expect::AfterValue => match step_after_value(bytes, &mut pos, &mut stack) {
                Some(Some(next)) => expect = next,
                Some(None) => break,
                None => return false,
            },
        }
    }
    skip_ws(bytes, &mut pos);
    pos == bytes.len()
}

fn step_after_value(
    bytes: &[u8],
    pos: &mut usize,
    stack: &mut Vec<Container>,
) -> Option<Option<Expect>> {
    match next_byte(bytes, pos) {
        Some(b',') => match stack.last() {
            Some(Container::Object) => Some(Some(Expect::ObjectKey)),
            Some(Container::Array) => Some(Some(Expect::Value)),
            None => None,
        },
        Some(b'}') => {
            if stack.pop() != Some(Container::Object) {
                return None;
            }
            Some((!stack.is_empty()).then_some(Expect::AfterValue))
        }
        Some(b']') => {
            if stack.pop() != Some(Container::Array) {
                return None;
            }
            Some((!stack.is_empty()).then_some(Expect::AfterValue))
        }
        _ => None,
    }
}

fn step_value(bytes: &[u8], pos: &mut usize, stack: &mut Vec<Container>) -> Option<Expect> {
    match peek(bytes, *pos)? {
        b'{' => {
            if stack.len() >= MAX_JSON_DEPTH {
                return None;
            }
            *pos += 1;
            stack.push(Container::Object);
            Some(Expect::ObjectKeyOrEnd)
        }
        b'[' => {
            if stack.len() >= MAX_JSON_DEPTH {
                return None;
            }
            *pos += 1;
            stack.push(Container::Array);
            Some(Expect::ArrayValueOrEnd)
        }
        b'"' => parse_string(bytes, pos).then_some(Expect::AfterValue),
        b't' => parse_literal(bytes, pos, b"true").then_some(Expect::AfterValue),
        b'f' => parse_literal(bytes, pos, b"false").then_some(Expect::AfterValue),
        b'n' => parse_literal(bytes, pos, b"null").then_some(Expect::AfterValue),
        b'-' | b'0'..=b'9' => parse_number(bytes, pos).then_some(Expect::AfterValue),
        _ => None,
    }
}
