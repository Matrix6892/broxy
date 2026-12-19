//! Multi-layer encoding & decoding primitives (JSON string unescape + `\uXXXX`, URL `%XX`,
//! Base64, Hex, `windows-1251` mojibake, quoted-printable, HTML numeric entities).

/// Expands a text buffer through up to 6 recursive decoding layers so stacked evasions
/// (including JSONL double-escaped tool payloads) become visible to detectors.
#[must_use]
pub fn expand_decoded_views(input: &str) -> Vec<String> {
    let mut views = vec![input.to_string()];
    let mut frontier = vec![input.to_string()];
    let stripped = strip_invisible_and_breaks(input);
    if stripped != input {
        push_if_new(&mut views, &mut frontier, stripped);
    }
    for _depth in 0..6 {
        let mut next = Vec::new();
        for item in &frontier {
            let compact = strip_invisible_and_breaks(item);
            push_if_new(&mut views, &mut next, unescape_json_slashes(item));
            push_if_new(&mut views, &mut next, decode_json_unicode(item));
            if let Some(d) = decode_percent(&compact) {
                push_if_new(&mut views, &mut next, d);
            }
            if let Some(d) = decode_quoted_printable(&compact) {
                push_if_new(&mut views, &mut next, d);
            }
            push_if_new(&mut views, &mut next, decode_html_numeric_entities(&compact));
            push_if_new(&mut views, &mut next, decode_cp1251_mojibake(item));
            for token in extract_encoded_tokens(&compact) {
                if let Some(decoded) = decode_base64_utf8(&token) {
                    push_if_new(&mut views, &mut next, decoded);
                }
                if let Some(decoded) = decode_hex_utf8(&token) {
                    push_if_new(&mut views, &mut next, decoded);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    views
}

/// Strips zero-width chars, soft hyphens, and line breaks that split encoded tokens.
#[must_use]
pub fn strip_invisible_and_breaks(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}' | '\r' | '\n'))
        .collect()
}

/// Unescapes one layer of JSON string escaping (`\"`, `\\`, `\n`, `\r`, `\t`).
#[must_use]
pub fn unescape_json_slashes(s: &str) -> String {
    if !s.contains('\\') {
        return String::new();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    let mut changed = false;
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(next) = chars.next()
        {
            match next {
                '"' => { out.push('"'); changed = true; }
                '\\' => { out.push('\\'); changed = true; }
                'n' => { out.push('\n'); changed = true; }
                'r' => { out.push('\r'); changed = true; }
                't' => { out.push('\t'); changed = true; }
                other => { out.push('\\'); out.push(other); }
            }
            continue;
        }
        out.push(ch);
    }
    if changed { out } else { String::new() }
}

/// Encodes characters using JSON `\uXXXX` escapes.
#[must_use]
pub fn encode_json_unicode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 4);
    for (idx, ch) in s.chars().enumerate() {
        let code = u32::from(ch);
        if (idx.is_multiple_of(2) || !ch.is_ascii()) && code <= 0xFFFF {
            out.push_str(&format!("\\u{code:04x}"));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Decodes JSON `\uXXXX` escapes inside arbitrary text.
#[must_use]
pub fn decode_json_unicode(s: &str) -> String {
    if !s.contains("\\u") && !s.contains("\\U") {
        return String::new();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(pair) = bytes.get(i..i + 2)
            && matches!(pair, [b'\\', b'u' | b'U'])
            && let Some(hex_str) = s.get(i + 2..i + 6)
            && let Ok(val) = u32::from_str_radix(hex_str, 16)
            && let Some(ch) = char::from_u32(val)
        {
            out.push(ch);
            i += 6;
            continue;
        }
        if let Some(ch) = s.get(i..).and_then(|rest| rest.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Encodes bytes as `%XX` percent-encoded text.
#[must_use]
pub fn percent_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("%{b:02X}")).collect()
}

/// Decodes `%XX` percent sequences when UTF-8 valid.
#[must_use]
pub fn decode_percent(s: &str) -> Option<String> {
    decode_hex_prefix_seq(s, b'%')
}

/// Encodes bytes using MIME quoted-printable (`=XX`).
#[must_use]
pub fn encode_quoted_printable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        out.push_str(&format!("={b:02X}"));
    }
    out
}

/// Decodes MIME quoted-printable (`=XX`) sequences when UTF-8 valid.
#[must_use]
pub fn decode_quoted_printable(s: &str) -> Option<String> {
    decode_hex_prefix_seq(s, b'=')
}

fn decode_hex_prefix_seq(s: &str, marker: u8) -> Option<String> {
    if !s.as_bytes().contains(&marker) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&cur) = bytes.get(i) {
        if cur == marker
            && let Some(hex) = s.get(i + 1..i + 3)
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            decoded.push(val);
            i += 3;
            continue;
        }
        decoded.push(cur);
        i += 1;
    }
    String::from_utf8(decoded).ok()
}

/// Encodes characters as decimal HTML numeric entities (`&#NNN;`).
#[must_use]
pub fn encode_html_numeric_entities(s: &str) -> String {
    s.chars().map(|ch| format!("&#{};", u32::from(ch))).collect()
}

/// Decodes decimal HTML numeric entities (`&#NNN;`).
#[must_use]
pub fn decode_html_numeric_entities(s: &str) -> String {
    if !s.contains("&#") {
        return String::new();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find("&#") {
        if let Some(prefix) = rest.get(..pos) {
            out.push_str(prefix);
        }
        let Some(after) = rest.get(pos + 2..) else { break };
        if let Some(semi) = after.find(';')
            && let Some(digits) = after.get(..semi)
            && let Ok(code) = digits.parse::<u32>()
            && let Some(ch) = char::from_u32(code)
            && let Some(tail) = after.get(semi + 1..)
        {
            out.push(ch);
            rest = tail;
            continue;
        }
        out.push_str("&#");
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Encodes Cyrillic text into `windows-1251` bytes reinterpreted as Latin-1 chars (mojibake).
#[must_use]
pub fn encode_cp1251_mojibake(s: &str) -> String {
    s.chars().map(|ch| char::from(char_to_cp1251(ch))).collect()
}

/// Reverses `windows-1251`-as-Latin-1 mojibake back to UTF-8 Cyrillic.
#[must_use]
pub fn decode_cp1251_mojibake(s: &str) -> String {
    let mut changed = false;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = u32::from(ch);
        if (0xC0..=0xFF).contains(&code) || code == 0xA8 || code == 0xB8 {
            changed = true;
            out.push(cp1251_to_char(u8::try_from(code).unwrap_or(b'?')));
        } else {
            out.push(ch);
        }
    }
    if changed { out } else { String::new() }
}

/// Standard RFC-4648 Base64 encoder.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        push_table_char(&mut out, TABLE, (n >> 18) & 63);
        push_table_char(&mut out, TABLE, (n >> 12) & 63);
        if chunk.len() > 1 { push_table_char(&mut out, TABLE, (n >> 6) & 63); } else { out.push('='); }
        if chunk.len() > 2 { push_table_char(&mut out, TABLE, n & 63); } else { out.push('='); }
    }
    out
}

/// Lowercase hexadecimal encoder.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        push_table_char(&mut out, HEX, u32::from(b >> 4));
        push_table_char(&mut out, HEX, u32::from(b & 0x0f));
    }
    out
}

fn push_table_char(out: &mut String, table: &[u8], idx: u32) {
    if let Ok(i) = usize::try_from(idx)
        && let Some(&b) = table.get(i)
    {
        out.push(char::from(b));
    }
}

fn push_if_new(views: &mut Vec<String>, next: &mut Vec<String>, candidate: String) {
    if !candidate.is_empty() && views.len() < 96 && !views.contains(&candidate) {
        next.push(candidate.clone());
        views.push(candidate);
    }
}

fn char_to_cp1251(ch: char) -> u8 {
    let code = u32::from(ch);
    if code < 0x80 { u8::try_from(code).unwrap_or(b'?') }
    else if (0x0410..=0x044F).contains(&code) { u8::try_from(code - 0x0410 + 0xC0).unwrap_or(b'?') }
    else if ch == 'Ё' { 0xA8 }
    else if ch == 'ё' { 0xB8 }
    else { b'?' }
}

fn cp1251_to_char(b: u8) -> char {
    if b >= 0xC0 { char::from_u32(u32::from(b) - 0xC0 + 0x0410).unwrap_or('?') }
    else if b == 0xA8 { 'Ё' }
    else if b == 0xB8 { 'ё' }
    else { char::from(b) }
}

fn decode_base64_utf8(token: &str) -> Option<String> {
    if token.len() < 8 || !token.len().is_multiple_of(4) { return None; }
    let mut bytes = Vec::with_capacity(token.len() * 3 / 4);
    for &[q0, q1, q2, q3] in token.as_bytes().as_chunks::<4>().0 {
        let (v0, v1) = (b64_val(q0)?, b64_val(q1)?);
        bytes.push((v0 << 2) | (v1 >> 4));
        if q2 != b'=' {
            let v2 = b64_val(q2)?;
            bytes.push((v1 << 4) | (v2 >> 2));
            if q3 != b'=' {
                let v3 = b64_val(q3)?;
                bytes.push((v2 << 6) | v3);
            }
        }
    }
    String::from_utf8(bytes).ok()
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_hex_utf8(token: &str) -> Option<String> {
    if token.len() < 8 || !token.len().is_multiple_of(2) || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(token.len() / 2);
    for pair in token.as_bytes().as_chunks::<2>().0 {
        out.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
    }
    String::from_utf8(out).ok()
}

fn extract_encoded_tokens(input: &str) -> Vec<String> {
    input
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '/' && c != '=')
        .filter(|tok| tok.len() >= 8)
        .take(32)
        .map(str::to_string)
        .collect()
}
