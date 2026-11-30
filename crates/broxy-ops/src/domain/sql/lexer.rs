//! Only unquoted words can be keywords. Literal contents never participate in parsing.
mod escape;
mod numeric;
mod quoted;

use numeric::number;
use quoted::{Quote, quoted_len};

// Each terminal has one spelling. Longest spellings come first so the lexer
// and parser use the same vocabulary without allocating strings for symbols.
macro_rules! terminals {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy)]
        pub(super) enum $name { $($variant),+ }

        impl $name {
            fn spelling(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }

            fn prefix(input: &str) -> Option<Self> {
                [$(Self::$variant),+].into_iter().find(|s| input.starts_with(s.spelling()))
            }
        }
    };
}

terminals!(Operator {
    ExtractText => "->>", Cast => "::", Extract => "->", Contains => "@>", ContainedBy => "<@",
    Concat => "||", Le => "<=", Ge => ">=", Ne => "!=", NeSql => "<>", EqEq => "==",
    ShiftLeft => "<<", ShiftRight => ">>", Plus => "+", Minus => "-", Times => "*", Divide => "/",
    Modulo => "%", Eq => "=", Lt => "<", Gt => ">", Invert => "~", BitAnd => "&", BitOr => "|",
});
terminals!(Punctuation {
    Open => "(", Close => ")", Comma => ",", Dot => ".", Semicolon => ";", EmptyBrackets => "[]",
});

#[derive(Debug)]
pub(super) enum NumberKind {
    Plain,
    Separated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum QuotedIdentKind {
    DoubleQuoted {
        is_empty: bool,
        is_lowercase_none: bool,
    },
    SqliteOnly,
}

#[derive(Debug)]
pub(super) enum TokenKind {
    Word(String),
    QuotedIdent(QuotedIdentKind),
    SingleQuotedString,
    DollarString,
    TypedString,
    Number(NumberKind),
    Placeholder,
    Operator(Operator),
    Punctuation(Punctuation),
}

impl TokenKind {
    pub(super) fn spelling(&self) -> &str {
        match self {
            Self::Word(s) => s,
            Self::Operator(s) => s.spelling(),
            Self::Punctuation(s) => s.spelling(),
            Self::QuotedIdent(_)
            | Self::SingleQuotedString
            | Self::DollarString
            | Self::TypedString
            | Self::Number(_)
            | Self::Placeholder => "",
        }
    }
}

#[derive(Debug)]
pub(super) struct Token {
    pub(super) kind: TokenKind,
    pub(super) offset: usize,
}

pub(super) fn lex(source: &str) -> Result<Vec<Token>, String> {
    if let Some(offset) = source.find('\0') {
        return Err(format!("NUL in SQL source at byte {offset}"));
    }
    let mut tokens = Vec::new();
    let mut offset = 0;
    while offset < source.len() {
        let rest = source.get(offset..).ok_or("invalid SQL token boundary")?;
        let gap = trivia(rest).map_err(|e| format!("{e} at byte {offset}"))?;
        if gap != 0 {
            offset += gap;
            continue;
        }
        let (kind, len) = token(rest).map_err(|e| format!("{e} at byte {offset}"))?;
        tokens.push(Token { kind, offset });
        offset += len;
    }
    Ok(tokens)
}

fn trivia(s: &str) -> Result<usize, &'static str> {
    if s.starts_with("--") {
        return Ok(s.find(['\n', '\r']).unwrap_or(s.len()));
    }
    if !s.starts_with("/*") {
        return Ok(s.len() - s.trim_start().len());
    }
    let mut i = 2;
    let mut depth = 1;
    let bytes = s.as_bytes();
    while let Some(pair) = bytes.get(i..i + 2) {
        match pair {
            b"/*" => {
                depth += 1;
                i += 2;
            }
            b"*/" => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => i += 1,
        }
    }
    Err("unterminated block comment")
}

type Lexeme = Result<(TokenKind, usize), &'static str>;

fn token(s: &str) -> Lexeme {
    let mut chars = s.chars();
    let first = chars.next().ok_or("expected token")?;
    let body = chars.as_str();
    match first {
        '\'' => Ok((
            TokenKind::SingleQuotedString,
            1 + quoted_len(body, Quote::Doubled('\''))?,
        )),
        '"' => quoted::double_quoted_ident(body),
        '\u{60}' => Ok((
            TokenKind::QuotedIdent(QuotedIdentKind::SqliteOnly),
            1 + quoted_len(body, Quote::Doubled(first))?,
        )),
        '[' if !s.starts_with("[]") => Ok((
            TokenKind::QuotedIdent(QuotedIdentKind::SqliteOnly),
            1 + quoted_len(body, Quote::Bracket)?,
        )),
        '$' => dollar(s, body),
        '?' => Ok((TokenKind::Placeholder, 1 + decimal_digits(body))),
        ':' | '@' if body.starts_with(ident_start) => {
            Ok((TokenKind::Placeholder, 1 + word_len(body, false)))
        }
        c if ident_start(c) => word(s, first, body),
        '0'..='9' => number(s),
        '.' if body.starts_with(|c: char| c.is_ascii_digit()) => number(s),
        _ => symbol(s),
    }
}

fn word(s: &str, first: char, body: &str) -> Lexeme {
    match (first.to_ascii_uppercase(), body.strip_prefix('\'')) {
        ('X', Some(content)) => return quoted::blob(content),
        ('B', Some(content)) => return quoted::bits(content),
        ('E', Some(content)) => {
            return Ok((
                TokenKind::TypedString,
                2 + quoted_len(content, Quote::Backslash)?,
            ));
        }
        ('U', None) if let Some(content) = body.strip_prefix("&'") => {
            return quoted::unicode(content);
        }
        _ => (),
    }
    let len = word_len(s, true);
    let text = s.get(..len).ok_or("invalid word boundary")?;
    Ok((TokenKind::Word(text.to_ascii_uppercase()), len))
}

fn ident_start(c: char) -> bool {
    c == '_' || c.is_alphabetic() || (!c.is_ascii() && !c.is_whitespace())
}

fn word_len(s: &str, dollar: bool) -> usize {
    s.find(|c: char| !(ident_start(c) || c.is_ascii_digit() || (dollar && c == '$')))
        .unwrap_or(s.len())
}

fn dollar(s: &str, body: &str) -> Lexeme {
    let digits = decimal_digits(body);
    if digits > 0 {
        return Ok((TokenKind::Placeholder, 1 + digits));
    }
    let tag = word_len(body, false);
    let after_tag = body.get(tag..).ok_or("invalid dollar tag boundary")?;
    if !after_tag.starts_with('$') {
        return if tag == 0 {
            Err("expected dollar tag or parameter")
        } else {
            Ok((TokenKind::Placeholder, 1 + tag))
        };
    }
    let (delimiter, content) = s
        .split_at_checked(tag + 2)
        .ok_or("invalid dollar delimiter")?;
    let end = content
        .find(delimiter)
        .ok_or("unterminated dollar-quoted string")?;
    Ok((TokenKind::DollarString, delimiter.len() * 2 + end))
}

fn decimal_digits(s: &str) -> usize {
    s.bytes().take_while(u8::is_ascii_digit).count()
}

fn symbol(s: &str) -> Lexeme {
    if let Some(op) = Operator::prefix(s) {
        return Ok((TokenKind::Operator(op), op.spelling().len()));
    }
    if let Some(p) = Punctuation::prefix(s) {
        return Ok((TokenKind::Punctuation(p), p.spelling().len()));
    }
    Err("unrecognized SQL token")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_literals_are_single_tokens_with_byte_offsets() -> Result<(), String> {
        for literal in ["X'dEaD'", r"E'it\'s;λ'", "B'01'", r"U&'λ!0062' UESCAPE '!'"] {
            let source = format!("/*π*/ {literal};");
            let tokens = lex(&source)?;
            let [value, end] = tokens.as_slice() else {
                return Err(format!("{tokens:?}"));
            };
            assert!(matches!(value.kind, TokenKind::TypedString));
            assert_eq!(value.offset, "/*π*/ ".len());
            assert_eq!(end.kind.spelling(), ";");
            assert_eq!(end.offset, source.len() - 1);
        }
        let tokens = lex("?1_0")?;
        assert!(matches!(tokens.as_slice(),
            [Token { kind: TokenKind::Placeholder, .. }, Token { kind: TokenKind::Word(word), offset: 2 }] if word == "_0"));
        Ok(())
    }
}
