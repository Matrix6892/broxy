//! Hardened SQL lexer for the read-only query guard.
//! Strips `--` line comments and nested `/* ... */` block comments before policy evaluation
//! so comment-smuggled keywords or fake `LIMIT` clauses can never fool the guard.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SqlToken {
    Word(String),
    Number(String),
    QuotedIdent,
    StringLiteral,
    LParen,
    RParen,
    Comma,
    Dot,
    Star,
    Semicolon,
    Other,
}

pub(super) fn lex_sql(source: &str) -> Result<Vec<SqlToken>, String> {
    if source.contains('\0') {
        return Err("NUL byte in SQL query".into());
    }
    let mut tokens = Vec::new();
    let mut offset = 0;

    while offset < source.len() {
        let rest = source.get(offset..).ok_or("invalid SQL slice")?;
        let skipped = skip_trivia(rest)?;
        if skipped > 0 {
            offset += skipped;
            continue;
        }
        let (tok, len) = next_token(rest)?;
        tokens.push(tok);
        offset += len;
    }
    Ok(tokens)
}

fn skip_trivia(rest: &str) -> Result<usize, String> {
    let ws = rest.len() - rest.trim_start().len();
    if ws > 0 {
        return Ok(ws);
    }
    if rest.starts_with("--") {
        return Ok(rest.find(['\n', '\r']).unwrap_or(rest.len()));
    }
    if rest.starts_with("/*") {
        let bytes = rest.as_bytes();
        let mut idx = 2;
        let mut depth: usize = 1;
        while let Some(pair) = bytes.get(idx..idx + 2) {
            match pair {
                b"/*" => {
                    depth += 1;
                    idx += 2;
                }
                b"*/" => {
                    depth -= 1;
                    idx += 2;
                    if depth == 0 {
                        return Ok(idx);
                    }
                }
                _ => idx += 1,
            }
        }
        return Err("unterminated block comment in SQL".into());
    }
    Ok(0)
}

fn next_token(rest: &str) -> Result<(SqlToken, usize), String> {
    let mut chars = rest.chars();
    let first = chars.next().ok_or("unexpected end of SQL")?;
    let body = chars.as_str();
    match first {
        '(' => Ok((SqlToken::LParen, 1)),
        ')' => Ok((SqlToken::RParen, 1)),
        ',' => Ok((SqlToken::Comma, 1)),
        '.' => Ok((SqlToken::Dot, 1)),
        '*' => Ok((SqlToken::Star, 1)),
        ';' => Ok((SqlToken::Semicolon, 1)),
        '\'' => Ok((SqlToken::StringLiteral, 1 + scan_doubled(body, '\'')?)),
        '"' => Ok((SqlToken::QuotedIdent, 1 + scan_doubled(body, '"')?)),
        '`' => Ok((SqlToken::QuotedIdent, 1 + scan_doubled(body, '`')?)),
        '[' => Ok((SqlToken::QuotedIdent, 1 + scan_bracket(body)?)),
        '$' => scan_dollar(rest, body),
        c if c.is_ascii_digit() => {
            let len = rest
                .bytes()
                .take_while(u8::is_ascii_digit)
                .count();
            let text = rest.get(..len).ok_or("number slice")?;
            Ok((SqlToken::Number(text.to_owned()), len))
        }
        c if is_ident_start(c) => scan_word(rest),
        _ => Ok((SqlToken::Other, first.len_utf8())),
    }
}

fn scan_word(rest: &str) -> Result<(SqlToken, usize), String> {
    let len = rest
        .find(|c: char| !(is_ident_start(c) || c.is_ascii_digit() || c == '$'))
        .unwrap_or(rest.len());
    let text = rest.get(..len).ok_or("word slice")?;
    Ok((SqlToken::Word(text.to_ascii_uppercase()), len))
}

fn scan_doubled(body: &str, quote: char) -> Result<usize, String> {
    let mut idx = 0;
    while idx < body.len() {
        let slice = body.get(idx..).ok_or("quoted slice")?;
        let mut chars = slice.chars();
        let ch = chars.next().ok_or("unterminated literal")?;
        idx += ch.len_utf8();
        if ch == quote {
            if chars.next() == Some(quote) {
                idx += quote.len_utf8();
                continue;
            }
            return Ok(idx);
        }
    }
    Err("unterminated SQL quoted literal".into())
}

fn scan_bracket(body: &str) -> Result<usize, String> {
    let end = body
        .find(']')
        .ok_or("unterminated bracketed SQL identifier")?;
    Ok(end + 1)
}

fn scan_dollar(rest: &str, body: &str) -> Result<(SqlToken, usize), String> {
    let tag_len = body
        .find(|c: char| !(c == '_' || c.is_ascii_alphanumeric()))
        .unwrap_or(body.len());
    let after = body.get(tag_len..).unwrap_or("");
    if !after.starts_with('$') {
        return Ok((SqlToken::Other, 1 + tag_len));
    }
    let delim_len = tag_len + 2;
    let delim = rest.get(..delim_len).ok_or("dollar delimiter")?;
    let content = rest.get(delim_len..).ok_or("dollar content")?;
    let end = content
        .find(delim)
        .ok_or("unterminated dollar-quoted SQL string")?;
    Ok((SqlToken::StringLiteral, delim_len * 2 + end))
}

fn is_ident_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}
