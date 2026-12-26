//! Bounded, duplicate-preserving, span-tracking RFC 8259 JSON parser with exact line coordinates.

use super::{JsonKind, JsonMember, LineIndex, SpannedNode};

const MAX_DEPTH: usize = 16;
const MAX_ENTRIES: usize = 1024;

struct Cursor {
    pos: usize,
    depth: usize,
}

pub(super) fn parse_root(src: &str, lines: &LineIndex) -> Option<SpannedNode> {
    let mut cur = Cursor { pos: 0, depth: 0 };
    cur.skip_ws(src);
    let first = cur.peek(src)?;
    if first != b'{' && first != b'[' {
        return None;
    }
    let node = cur.parse_value(src, lines)?;
    cur.skip_ws(src);
    if cur.pos != src.len() {
        return None;
    }
    Some(node)
}

impl Cursor {
    fn peek(&self, src: &str) -> Option<u8> {
        src.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self, src: &str) {
        let bytes = src.as_bytes();
        while let Some(&b) = bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, src: &str, lines: &LineIndex) -> Option<SpannedNode> {
        if self.depth > MAX_DEPTH {
            return None;
        }
        self.skip_ws(src);
        let start = self.pos;
        let line = lines.line_at(start);
        let kind = match self.peek(src)? {
            b'{' => self.parse_object(src, lines)?,
            b'[' => self.parse_array(src, lines)?,
            b'"' => JsonKind::String(self.parse_string(src)?),
            b't' => self.parse_literal(src, "true")?,
            b'f' => self.parse_literal(src, "false")?,
            b'n' => self.parse_literal(src, "null")?,
            b'-' | b'0'..=b'9' => self.parse_number(src)?,
            _ => return None,
        };
        Some(SpannedNode { line, kind })
    }

    fn parse_object(&mut self, src: &str, lines: &LineIndex) -> Option<JsonKind> {
        self.pos += 1;
        self.skip_ws(src);
        let mut members = Vec::new();
        if self.peek(src) == Some(b'}') {
            self.pos += 1;
            return Some(JsonKind::Object(members));
        }
        loop {
            if members.len() >= MAX_ENTRIES {
                return None;
            }
            self.skip_ws(src);
            if self.peek(src) != Some(b'"') {
                return None;
            }
            let key_offset = self.pos;
            let key = self.parse_string(src)?;
            self.skip_ws(src);
            if self.peek(src) != Some(b':') {
                return None;
            }
            self.pos += 1;
            self.depth += 1;
            let value = self.parse_value(src, lines)?;
            self.depth -= 1;
            members.push(JsonMember {
                key,
                key_offset,
                value,
            });
            self.skip_ws(src);
            match self.peek(src)? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(JsonKind::Object(members));
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self, src: &str, lines: &LineIndex) -> Option<JsonKind> {
        self.pos += 1;
        self.skip_ws(src);
        let mut items = Vec::new();
        if self.peek(src) == Some(b']') {
            self.pos += 1;
            return Some(JsonKind::Array(items));
        }
        loop {
            if items.len() >= MAX_ENTRIES {
                return None;
            }
            self.depth += 1;
            let item = self.parse_value(src, lines)?;
            self.depth -= 1;
            items.push(item);
            self.skip_ws(src);
            match self.peek(src)? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(JsonKind::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self, src: &str) -> Option<String> {
        if self.peek(src) != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let tail = src.get(self.pos..)?;
            let ch = tail.chars().next()?;
            match ch {
                '"' => {
                    self.pos += 1;
                    return Some(out);
                }
                '\\' => {
                    self.pos += 1;
                    let decoded = self.parse_escape(src)?;
                    out.push(decoded);
                }
                c if u32::from(c) < 0x20 => return None,
                c => {
                    out.push(c);
                    self.pos += c.len_utf8();
                }
            }
        }
    }

    fn parse_escape(&mut self, src: &str) -> Option<char> {
        let b = self.peek(src)?;
        self.pos += 1;
        match b {
            b'"' => Some('"'),
            b'\\' => Some('\\'),
            b'/' => Some('/'),
            b'b' => Some('\u{0008}'),
            b'f' => Some('\u{000C}'),
            b'n' => Some('\n'),
            b'r' => Some('\r'),
            b't' => Some('\t'),
            b'u' => self.parse_unicode_escape(src),
            _ => None,
        }
    }

    fn parse_unicode_escape(&mut self, src: &str) -> Option<char> {
        let first = self.parse_hex4(src)?;
        if (0xD800..=0xDBFF).contains(&first) {
            let next_end = self.pos.checked_add(2)?;
            if src.get(self.pos..next_end) != Some("\\u") {
                return None;
            }
            self.pos = next_end;
            let second = self.parse_hex4(src)?;
            if !(0xDC00..=0xDFFF).contains(&second) {
                return None;
            }
            let hi = u32::from(first - 0xD800);
            let lo = u32::from(second - 0xDC00);
            return char::from_u32(0x10000 + (hi << 10) + lo);
        }
        if (0xDC00..=0xDFFF).contains(&first) {
            return None;
        }
        char::from_u32(u32::from(first))
    }

    fn parse_hex4(&mut self, src: &str) -> Option<u16> {
        let end = self.pos.checked_add(4)?;
        let hex = src.get(self.pos..end)?;
        let val = u16::from_str_radix(hex, 16).ok()?;
        self.pos = end;
        Some(val)
    }

    fn parse_literal(&mut self, src: &str, expected: &str) -> Option<JsonKind> {
        let end = self.pos.checked_add(expected.len())?;
        if src.get(self.pos..end) != Some(expected) {
            return None;
        }
        self.pos = end;
        Some(JsonKind::Primitive(expected.to_owned()))
    }

    fn parse_number(&mut self, src: &str) -> Option<JsonKind> {
        let start = self.pos;
        if self.peek(src) == Some(b'-') {
            self.pos += 1;
        }
        match self.peek(src)? {
            b'0' => {
                self.pos += 1;
                if self.peek(src).is_some_and(|b| b.is_ascii_digit()) {
                    return None;
                }
            }
            b'1'..=b'9' => self.consume_digits(src),
            _ => return None,
        }
        if self.peek(src) == Some(b'.') {
            self.pos += 1;
            if !self.peek(src).is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            self.consume_digits(src);
        }
        if matches!(self.peek(src), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(src), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek(src).is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            self.consume_digits(src);
        }
        let lexeme = src.get(start..self.pos)?;
        Some(JsonKind::Primitive(lexeme.to_owned()))
    }

    fn consume_digits(&mut self, src: &str) {
        while self.peek(src).is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
    }
}
