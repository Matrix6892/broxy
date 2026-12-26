//! Lexical quote, PEM, and unclosed JSON-opener scanners for [`super::PrefixWitness`].

use broxy_proxy::{OMITTED_MALFORMED_JSON_LINE, domain::mixed_json::is_non_json_text_line};

const MAX_JSON_DEPTH: usize = 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum QuoteState {
    #[default]
    Normal,
    RawRust(usize),
    TripleDouble,
    TripleSingle,
    Delimited {
        quote: u8,
        escaped: bool,
    },
}

impl QuoteState {
    pub(super) const fn is_open(self) -> bool {
        !matches!(self, Self::Normal)
    }

    /// Advances an already-open quote across `text`, returning the byte offset right after
    /// the closing delimiter when the quote closes within `text`.
    pub(super) fn advance_until_closed(&mut self, text: &str) -> Option<usize> {
        let bytes = text.as_bytes();
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            match *self {
                Self::Normal => return Some(i),
                Self::RawRust(hashes) => {
                    if b == b'"'
                        && bytes
                            .get(i + 1..i + 1 + hashes)
                            .is_some_and(|s| s.iter().all(|&c| c == b'#'))
                    {
                        *self = Self::Normal;
                        return Some(i + 1 + hashes);
                    }
                    i += 1;
                }
                Self::Delimited { quote, escaped } => {
                    if escaped {
                        *self = Self::Delimited {
                            quote,
                            escaped: false,
                        };
                    } else if b == b'\\' {
                        *self = Self::Delimited {
                            quote,
                            escaped: true,
                        };
                    } else if b == quote {
                        *self = Self::Normal;
                        return Some(i + 1);
                    }
                    i += 1;
                }
                Self::TripleDouble => {
                    if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                        *self = Self::Normal;
                        return Some(i + 3);
                    }
                    i += 1;
                }
                Self::TripleSingle => {
                    if bytes.get(i..i + 3) == Some(b"'''") {
                        *self = Self::Normal;
                        return Some(i + 3);
                    }
                    i += 1;
                }
            }
        }
        None
    }

    /// Scans normal non-JSON text, opening and closing quotes while optionally collecting
    /// unquoted characters for unclosed JSON-opener checks.
    pub(super) fn advance_collecting(&mut self, text: &str, mut unquoted: Option<&mut String>) {
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            if self.is_open() {
                let tail = text.get(i..).unwrap_or("");
                match self.advance_until_closed(tail) {
                    Some(rel) => i = i.saturating_add(rel),
                    None => break,
                }
                continue;
            }
            if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                *self = Self::TripleDouble;
                i += 3;
            } else if bytes.get(i..i + 3) == Some(b"'''") {
                *self = Self::TripleSingle;
                i += 3;
            } else if let Some((hashes, next_i)) = rust_raw_opener(bytes, i) {
                *self = Self::RawRust(hashes);
                i = next_i;
            } else if matches!(b, b'"' | b'`')
                || (b == b'\'' && is_single_quote_opener(bytes, i))
            {
                *self = Self::Delimited {
                    quote: b,
                    escaped: false,
                };
                i += 1;
            } else if let Some(ch) = text.get(i..).and_then(|s| s.chars().next()) {
                if let Some(buf) = unquoted.as_deref_mut() {
                    buf.push(ch);
                }
                i += ch.len_utf8();
            } else {
                break;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JsonStep {
    StillOpen,
    ClosedAt(usize),
    Invalid,
    TooDeep,
}

/// Advances balanced JSON container nesting across one physical line body (without `\n`).
/// An unclosed JSON string at the end of a physical line is invalid per RFC 8259.
pub(super) fn advance_open_json(
    stack: &mut Vec<u8>,
    in_string: &mut bool,
    escaped: &mut bool,
    rest: &str,
) -> JsonStep {
    for (i, b) in rest.bytes().enumerate() {
        if *in_string {
            if *escaped {
                *escaped = false;
            } else if b == b'\\' {
                *escaped = true;
            } else if b == b'"' {
                *in_string = false;
            }
            continue;
        }
        match b {
            b'"' => *in_string = true,
            b'{' | b'[' => {
                if stack.len() >= MAX_JSON_DEPTH {
                    return JsonStep::TooDeep;
                }
                stack.push(if b == b'{' { b'}' } else { b']' });
            }
            b'}' | b']' => {
                if stack.pop() != Some(b) {
                    return JsonStep::Invalid;
                }
                if stack.is_empty() {
                    return JsonStep::ClosedAt(i + 1);
                }
            }
            _ => {}
        }
    }
    if *in_string {
        JsonStep::Invalid
    } else {
        JsonStep::StillOpen
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PemStep {
    Ok,
    ClosedAt(usize),
    Unbalanced,
}

/// Scans `-----BEGIN ` and `-----END ` markers in byte order, rejecting stray `-----END `.
/// When `stop_at_zero` is true and `pem_depth` drops to 0, returns the byte offset after the footer.
pub(super) fn scan_pem_markers(
    pem_depth: &mut usize,
    text: &str,
    stop_at_zero: bool,
) -> PemStep {
    if !text.contains("-----BEGIN ") && !text.contains("-----END ") {
        return PemStep::Ok;
    }
    let mut cursor = 0usize;
    while let Some(tail) = text.get(cursor..) {
        let next_begin = tail.find("-----BEGIN ");
        let next_end = tail.find("-----END ");
        match (next_begin, next_end) {
            (Some(b), Some(e)) if b <= e => {
                *pem_depth = pem_depth.saturating_add(1);
                cursor = cursor.saturating_add(b + "-----BEGIN ".len());
            }
            (Some(b), None) => {
                *pem_depth = pem_depth.saturating_add(1);
                cursor = cursor.saturating_add(b + "-----BEGIN ".len());
            }
            (Some(_), Some(e)) | (None, Some(e)) => {
                if *pem_depth == 0 {
                    return PemStep::Unbalanced;
                }
                *pem_depth -= 1;
                let after_end = cursor.saturating_add(e + "-----END ".len());
                let footer_end = text
                    .get(after_end..)
                    .and_then(|s| s.find("-----"))
                    .map_or(after_end, |rel| after_end.saturating_add(rel + 5));
                cursor = footer_end;
                if stop_at_zero && *pem_depth == 0 {
                    return PemStep::ClosedAt(cursor);
                }
            }
            (None, None) => break,
        }
    }
    PemStep::Ok
}

pub(in super::super) fn is_genuine_non_json_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed != OMITTED_MALFORMED_JSON_LINE && is_non_json_text_line(trimmed)
}

pub(super) fn has_unclosed_json_like_opener(text: &str) -> bool {
    for (start, _) in text.match_indices(['{', '[']) {
        let Some(tail) = text.get(start..) else {
            break;
        };
        let trimmed = tail.get(1..).unwrap_or("").trim_start();
        let looks_json = (tail.starts_with('{') && trimmed.starts_with('"'))
            || (tail.starts_with('[') && trimmed.starts_with('{'));
        if looks_json && !has_balanced_json_prefix(tail) {
            return true;
        }
    }
    false
}

fn has_balanced_json_prefix(tail: &str) -> bool {
    let bytes = tail.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    let mut stack = vec![match first {
        b'{' => b'}',
        b'[' => b']',
        _ => return false,
    }];
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes.iter().skip(1) {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            b'}' | b']' => {
                if stack.pop() != Some(b) {
                    return false;
                }
                if stack.is_empty() {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn rust_raw_opener(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    if bytes.get(at) != Some(&b'r') {
        return None;
    }
    let prev_ok = at == 0
        || bytes
            .get(at - 1)
            .is_some_and(|&p| p == b'b' || !(p.is_ascii_alphanumeric() || p == b'_'));
    if !prev_ok {
        return None;
    }
    let mut cursor = at + 1;
    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    if hashes > 0 && bytes.get(cursor) == Some(&b'"') {
        Some((hashes, cursor + 1))
    } else {
        None
    }
}

fn is_single_quote_opener(bytes: &[u8], at: usize) -> bool {
    let previous = at.checked_sub(1).and_then(|i| bytes.get(i));
    let next = bytes.get(at.saturating_add(1));
    !matches!((previous, next), (Some(a), Some(b)) if a.is_ascii_alphabetic() && b.is_ascii_alphabetic())
}
