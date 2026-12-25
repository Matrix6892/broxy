//! Delimiter, quote, and multi-line context checks for conservative mixed-JSON isolation.

use super::JsonFrame;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GapState {
    Normal,
    InDouble,
    InSingle,
    InBacktick,
    InRawRust(usize),
}

/// Returns the byte length of a strictly balanced `{...}` or `[...]` container at byte 0 of `tail`.
/// Rejects unclosed strings, mismatched delimiters (`{]` / `[}`), and unclosed containers.
pub(super) fn strict_balanced_json_end(tail: &str) -> Option<usize> {
    let bytes = tail.as_bytes();
    let first = *bytes.first()?;
    let mut stack = vec![match first {
        b'{' => b'}',
        b'[' => b']',
        _ => return None,
    }];
    let mut in_string = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate().skip(1) {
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
                    return None;
                }
                if stack.is_empty() {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Checks that outer non-JSON gaps on a single line have balanced quotes, raw strings, and brackets.
pub(super) fn outer_gaps_balanced(gaps: &[&str]) -> bool {
    let mut state = GapState::Normal;
    let mut brackets: Vec<u8> = Vec::new();
    for gap in gaps {
        if !advance_gap_state(gap, &mut state, &mut brackets) {
            return false;
        }
    }
    state == GapState::Normal && brackets.is_empty()
}

fn advance_gap_state(gap: &str, state: &mut GapState, brackets: &mut Vec<u8>) -> bool {
    let bytes = gap.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match *state {
            GapState::Normal => {
                if let Some((hashes, next_i)) = rust_raw_string_opener(bytes, i) {
                    *state = GapState::InRawRust(hashes);
                    i = next_i;
                    continue;
                }
                match b {
                    b'"' => *state = GapState::InDouble,
                    b'\'' if is_single_quote_opener(bytes, i) => *state = GapState::InSingle,
                    b'`' => *state = GapState::InBacktick,
                    b'{' => brackets.push(b'}'),
                    b'[' => brackets.push(b']'),
                    b'}' | b']' if brackets.pop() != Some(b) => return false,
                    _ => {}
                }
                i += 1;
            }
            GapState::InDouble => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'"' {
                    *state = GapState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            GapState::InSingle => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'\'' {
                    *state = GapState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            GapState::InBacktick => {
                if b == b'`' {
                    *state = GapState::Normal;
                }
                i += 1;
            }
            GapState::InRawRust(hashes) => {
                if b == b'"'
                    && bytes
                        .get(i + 1..i + 1 + hashes)
                        .is_some_and(|s| s.iter().all(|&c| c == b'#'))
                {
                    *state = GapState::Normal;
                    i += 1 + hashes;
                } else {
                    i += 1;
                }
            }
        }
    }
    true
}

fn rust_raw_string_opener(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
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
    at == 0
        || bytes
            .get(at - 1)
            .is_some_and(|&p| p.is_ascii_whitespace() || matches!(p, b'=' | b'(' | b'[' | b',' | b':' | b';'))
}

/// Returns true if a non-JSON prefix looks like a bare JSON object property (`"key":`).
pub(super) fn is_json_member_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim();
    trimmed.starts_with('"') && trimmed.ends_with(':')
}

/// Checks whether a kept block leaves a JSON-like opener, raw string, triple quote, or PEM open.
pub(super) fn has_open_multiline_context(block: &str) -> bool {
    let mut rest = block;
    let mut non_json = String::new();
    while !rest.is_empty() {
        match super::json_frame(rest, false) {
            Ok(JsonFrame::Text) => {
                non_json.push_str(rest);
                break;
            }
            Ok(JsonFrame::Pending(_)) | Err(_) => return true,
            Ok(JsonFrame::Complete(span)) => {
                if let Some(prefix) = rest.get(..span.start) {
                    non_json.push_str(prefix);
                }
                rest = rest.get(span.end..).unwrap_or("");
            }
        }
    }
    if has_unclosed_json_like_opener(&non_json) || has_unbalanced_pem(&non_json) {
        return true;
    }
    has_unclosed_raw_or_triple_quote(&non_json)
}

fn has_unclosed_json_like_opener(text: &str) -> bool {
    for (start, _) in text.match_indices(['{', '[']) {
        let Some(tail) = text.get(start..) else {
            break;
        };
        let trimmed = tail.get(1..).unwrap_or("").trim_start();
        let looks_json = (tail.starts_with('{') && trimmed.starts_with('"'))
            || (tail.starts_with('[') && trimmed.starts_with('{'));
        if looks_json && strict_balanced_json_end(tail).is_none() {
            return true;
        }
    }
    false
}

pub(super) fn has_unbalanced_pem(text: &str) -> bool {
    let mut depth = 0usize;
    for line in text.lines() {
        if line.contains("-----BEGIN ") {
            depth = depth.saturating_add(1);
        }
        if line.contains("-----END ") {
            if depth == 0 {
                return true;
            }
            depth -= 1;
        }
    }
    depth != 0
}

/// Tracks multi-line raw Rust strings and Python/triple quotes across chunk boundaries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MultilineQuoteState {
    in_raw: Option<usize>,
    triple_double: bool,
    triple_single: bool,
}

impl MultilineQuoteState {
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.in_raw.is_some() || self.triple_double || self.triple_single
    }

    pub fn advance(&mut self, text: &str) {
        let bytes = text.as_bytes();
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            if let Some(hashes) = self.in_raw {
                if b == b'"'
                    && bytes
                        .get(i + 1..i + 1 + hashes)
                        .is_some_and(|s| s.iter().all(|&c| c == b'#'))
                {
                    self.in_raw = None;
                    i += 1 + hashes;
                    continue;
                }
                i += 1;
                continue;
            }
            if !self.triple_single && bytes.get(i..i + 3) == Some(b"\"\"\"") {
                self.triple_double = !self.triple_double;
                i += 3;
                continue;
            }
            if !self.triple_double && bytes.get(i..i + 3) == Some(b"'''") {
                self.triple_single = !self.triple_single;
                i += 3;
                continue;
            }
            if !self.triple_double
                && !self.triple_single
                && let Some((hashes, next_i)) = rust_raw_string_opener(bytes, i)
            {
                self.in_raw = Some(hashes);
                i = next_i;
                continue;
            }
            i += 1;
        }
    }
}

fn has_unclosed_raw_or_triple_quote(text: &str) -> bool {
    let mut state = MultilineQuoteState::default();
    state.advance(text);
    state.is_open()
}

/// Checks whether a line immediately following an omitted line has stray closers or unclosed quotes.
pub(super) fn has_stray_closing_syntax(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with(['}', ']', ','])
        || trimmed.starts_with("\"#")
        || trimmed.starts_with("\"\"\"")
        || trimmed.starts_with("'''")
    {
        return true;
    }
    if trimmed.contains("-----END ") && !trimmed.contains("-----BEGIN ") {
        return true;
    }
    if trimmed.starts_with('"')
        && trimmed.contains("\":")
        && strict_balanced_json_end(trimmed).is_none()
    {
        return true;
    }
    let mut depth_brace = 0usize;
    let mut depth_bracket = 0usize;
    let mut in_double = false;
    let mut escaped = false;
    for b in trimmed.bytes() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'{' => depth_brace += 1,
            b'[' => depth_bracket += 1,
            b'}' => {
                if depth_brace == 0 {
                    return true;
                }
                depth_brace -= 1;
            }
            b']' => {
                if depth_bracket == 0 {
                    return true;
                }
                depth_bracket -= 1;
            }
            _ => {}
        }
    }
    in_double
}
