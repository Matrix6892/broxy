use super::{Lexeme, QuotedIdentKind, TokenKind, escape, trivia, word_len};

pub(super) enum Quote {
    Doubled(char),
    Bracket,
    Backslash,
}

// body starts just after the opening delimiter. Return bytes through the closing delimiter.
pub(super) fn quoted_len(body: &str, quote: Quote) -> Result<usize, &'static str> {
    let close = match quote {
        Quote::Doubled(ch) => ch,
        Quote::Bracket => ']',
        Quote::Backslash => '\'',
    };
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' && matches!(quote, Quote::Backslash) {
            escape::backslash(&mut chars)?;
        } else if ch == close {
            if !matches!(quote, Quote::Bracket) && chars.as_str().starts_with(close) {
                chars.next();
                continue;
            }
            return Ok(body.len() - chars.as_str().len());
        }
    }
    Err("unterminated quoted token")
}

pub(super) fn blob(body: &str) -> Lexeme {
    let (hex, _) = body.split_once('\'').ok_or("unterminated blob literal")?;
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected pairs of hexadecimal digits in blob literal");
    }
    Ok((TokenKind::TypedString, 3 + hex.len()))
}

pub(super) fn bits(body: &str) -> Lexeme {
    let (bits, _) = body.split_once('\'').ok_or("unterminated bit string")?;
    if !bits.bytes().all(|b| matches!(b, b'0' | b'1')) {
        return Err("expected binary digits in bit string");
    }
    Ok((TokenKind::TypedString, 3 + bits.len()))
}

pub(super) fn unicode(body: &str) -> Lexeme {
    let end = quoted_len(body, Quote::Doubled('\''))?;
    let (quoted, after) = body
        .split_at_checked(end)
        .ok_or("invalid Unicode string boundary")?;
    let text = quoted
        .strip_suffix('\'')
        .ok_or("unterminated Unicode string")?;
    let (escape, clause_len) = escape_clause(after)?;
    escape::unicode_text(text, escape)?;
    Ok((TokenKind::TypedString, 3 + end + clause_len))
}

pub(super) fn double_quoted_ident(body: &str) -> Lexeme {
    let end = quoted_len(body, Quote::Doubled('"'))?;
    let raw = body
        .get(..end)
        .and_then(|s| s.strip_suffix('"'))
        .ok_or("unterminated quoted identifier")?;
    let decoded = raw.replace("\"\"", "\"");
    Ok((
        TokenKind::QuotedIdent(QuotedIdentKind::DoubleQuoted {
            is_empty: decoded.is_empty(),
            is_lowercase_none: decoded == "none",
        }),
        1 + end,
    ))
}

fn escape_clause(s: &str) -> Result<(char, usize), &'static str> {
    let next = skip_trivia(s)?;
    let (word, after) = next
        .split_at_checked(word_len(next, true))
        .ok_or("invalid word boundary")?;
    if !word.eq_ignore_ascii_case("UESCAPE") {
        return Ok(('\\', 0));
    }
    let arg = skip_trivia(after)?
        .strip_prefix('\'')
        .ok_or("expected UESCAPE string")?;
    let (value, tail) = arg.split_once('\'').ok_or("unterminated UESCAPE string")?;
    let [byte] = value.as_bytes() else {
        return Err("expected single-byte UESCAPE character");
    };
    let escape = char::from(*byte);
    if escape.is_ascii_hexdigit()
        || escape.is_ascii_whitespace()
        || matches!(escape, '+' | '"' | '\'')
    {
        return Err("invalid UESCAPE character");
    }
    Ok((escape, s.len() - tail.len()))
}

fn skip_trivia(mut s: &str) -> Result<&str, &'static str> {
    loop {
        let len = trivia(s)?;
        if len == 0 {
            return Ok(s);
        }
        s = s.get(len..).ok_or("invalid trivia boundary")?;
    }
}
