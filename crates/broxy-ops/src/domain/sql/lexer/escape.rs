//! Escape validation for PostgreSQL E and U& strings in UTF-8 input.
use std::str::Chars;

#[derive(Clone, Copy)]
enum UnicodeEscape {
    C,
    Sql(char),
}

impl UnicodeEscape {
    fn code(self, chars: &mut Chars<'_>) -> Result<u32, &'static str> {
        let width = match self {
            Self::C => match chars.next() {
                Some('u') => 4,
                Some('U') => 8,
                _ => return Err("expected Unicode escape"),
            },
            Self::Sql(_) if chars.as_str().starts_with('+') => {
                chars.next();
                6
            }
            Self::Sql(_) => 4,
        };
        let mut value = 0;
        for _ in 0..width {
            let digit = chars
                .next()
                .and_then(|c| c.to_digit(16))
                .ok_or("invalid Unicode escape")?;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn scalar(self, chars: &mut Chars<'_>) -> Result<(), &'static str> {
        let value = self.code(chars)?;
        if (0xd800..=0xdbff).contains(&value) {
            let marker = match self {
                Self::C => '\\',
                Self::Sql(escape) => escape,
            };
            if chars.next() != Some(marker) || !(0xdc00..=0xdfff).contains(&self.code(chars)?) {
                return Err("invalid Unicode surrogate pair");
            }
        } else if value == 0 || char::from_u32(value).is_none() {
            return Err("invalid Unicode escape value");
        }
        Ok(())
    }
}

pub(super) fn unicode_text(text: &str, escape: char) -> Result<(), &'static str> {
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == escape {
            if chars.as_str().starts_with(escape) {
                chars.next();
            } else {
                UnicodeEscape::Sql(escape).scalar(&mut chars)?;
            }
        }
    }
    Ok(())
}

fn escaped_byte(s: &str) -> Option<(u8, &str)> {
    let (digits, radix, width) = match s.strip_prefix('x') {
        Some(tail) => (tail, 16, 2),
        None => (s, 8, 3),
    };
    let len = digits
        .chars()
        .take(width)
        .take_while(|c| c.is_digit(radix))
        .count();
    let (number, tail) = digits.split_at_checked(len)?;
    // PostgreSQL writes the low byte even for a three-digit octal escape above 377.
    let [byte, _] = u16::from_str_radix(number, radix).ok()?.to_le_bytes();
    Some((byte, tail))
}

pub(super) fn backslash(chars: &mut Chars<'_>) -> Result<(), &'static str> {
    if chars.as_str().starts_with(['u', 'U']) {
        return UnicodeEscape::C.scalar(chars);
    }
    let Some((first, mut tail)) = escaped_byte(chars.as_str()) else {
        chars.next().ok_or("unterminated quoted token")?;
        return Ok(());
    };
    // Adjacent byte escapes may together encode one or more UTF-8 characters.
    let mut bytes = vec![first];
    while let Some((byte, rest)) = tail.strip_prefix('\\').and_then(escaped_byte) {
        bytes.push(byte);
        tail = rest;
    }
    if bytes.contains(&0) || std::str::from_utf8(&bytes).is_err() {
        return Err("invalid UTF-8 byte escape");
    }
    *chars = tail.chars();
    Ok(())
}
