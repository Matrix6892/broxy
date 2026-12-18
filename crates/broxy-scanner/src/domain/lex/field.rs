use super::{Body, Ends, Evidence, FieldKind, Lead, Left, Lexeme, Space, Token, Uri, ValueIntro};
use broxy_vault::RefKind;

pub(super) fn is_cjk(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{30FF}' | '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7AF}' | '\u{F900}'..='\u{FAFF}' | '\u{FF66}'..='\u{FF9F}'
    )
}

pub(super) fn key_boundary(text: &str, pos: usize, left: Left) -> bool {
    if super::boundary(text, pos) && !(pos == 0 && left.word()) {
        return true;
    }
    let bytes = text.as_bytes();
    let curr_upper = bytes.get(pos).is_some_and(u8::is_ascii_uppercase);
    if pos == 0 {
        return matches!(left, Left::Underscore) || (matches!(left, Left::AsciiLower) && curr_upper);
    }
    let prev = bytes.get(pos - 1).copied().unwrap_or(0);
    prev == b'_' || (prev.is_ascii_lowercase() && curr_upper)
}

pub(super) fn structured_boundary(text: &str, pos: usize, left: Left) -> bool {
    if super::boundary(text, pos) && !(pos == 0 && left.word()) {
        return true;
    }
    if pos == 0 {
        return matches!(left, Left::UnicodeCjk);
    }
    text.get(..pos).and_then(|s| s.chars().next_back()).is_some_and(super::is_cjk)
}

pub(super) fn classify_key(name: &str) -> FieldKind {
    let name = crate::domain::fingerprint::field_name(name);
    if name.eq_ignore_ascii_case("authorization") {
        FieldKind::Auth
    } else if [
        "password", "passwd", "passcode", "apikey", "api_key", "api-key", "x-api-key", "x_api_key",
        "otp", "totp", "cvv", "cvc", "pin", "dsn", "connectionstring", "connection_string", "connection-string",
        "databaseurl", "database_url", "database-url", "redisurl", "redis_url", "redis-url",
    ]
    .iter()
    .any(|k| name.eq_ignore_ascii_case(k))
    {
        FieldKind::Short
    } else {
        FieldKind::Normal
    }
}

impl Space {
    fn skip(self, text: &str, pos: usize) -> usize {
        let ws = |b: &u8| matches!(b, b' ' | b'\t') || self == Self::Json && matches!(b, b'\r' | b'\n');
        pos + text[pos..].bytes().take_while(ws).count()
    }
}

impl Lead {
    pub fn crossing_authority(self, text: &str, at: usize, holes: &[(usize, usize)]) -> Option<Token> {
        let Self::Inside(token @ Token::Uri(part), _, _) = self else {
            return None;
        };
        (part.in_authority() && token.extent(text, at, holes, &mut Ends::default()).0 > at).then_some(token)
    }

    pub(super) fn read(
        mut self,
        text: &str,
        context: usize,
        mut at: usize,
        handles: &[(usize, usize)],
        ends: &mut Ends,
    ) -> Option<Lexeme> {
        loop {
            if at == text.len() {
                return Some(waiting(context, at, self));
            }
            match self {
                Self::Inside(token, kind, needed) => {
                    let (end, phase) = token.extent(text, at, handles, ends);
                    let missing = token.remaining(text, at..end, needed, handles);
                    let valid = !matches!(phase, Token::Uri(p) if p != Uri::Host) && missing == 0;
                    if end == at || !valid && end < text.len() {
                        return None;
                    }
                    let mut hit = Lexeme::value(context, at..end, kind, token, valid);
                    hit.missing = missing;
                    return Some(hit);
                }
                Self::Key => {
                    if text.get(at..) == Some("\\") {
                        return Some(waiting(context, at, self));
                    }
                    let kind = classify_key(text.get(context..at).unwrap_or(""));
                    let layout = if text[at..].starts_with("\\\"") {
                        at += 2;
                        Space::Json
                    } else if text[at..].starts_with(['"', '\'']) {
                        at += 1;
                        Space::Json
                    } else {
                        Space::Horizontal
                    };
                    self = Self::Separator(layout, kind);
                }
                Self::Auth => {
                    let after = Space::Horizontal.skip(text, at);
                    if at == after {
                        return None;
                    }
                    at = after;
                    self = Self::Value(ValueIntro::Authorization);
                }
                Self::Separator(layout, kind) => {
                    at = layout.skip(text, at);
                    if at == text.len() {
                        continue;
                    }
                    if !text[at..].starts_with([':', '=']) {
                        return None;
                    }
                    at += 1;
                    self = Self::Value(ValueIntro::Field(layout, kind));
                }
                Self::Value(intro) => {
                    match read_value(intro, text, context, at, handles, ends) {
                        ValueStep::Continue(next) => at = next,
                        ValueStep::Done(hit) => return hit,
                    }
                }
            }
        }
    }
}

enum ValueStep {
    Continue(usize),
    Done(Option<Lexeme>),
}

fn read_value(
    intro: ValueIntro,
    text: &str,
    context: usize,
    at: usize,
    handles: &[(usize, usize)],
    ends: &mut Ends,
) -> ValueStep {
    let (layout, kind) = match intro {
        ValueIntro::Field(s, k) => (s, k),
        ValueIntro::Authorization => (Space::Horizontal, FieldKind::Normal),
        ValueIntro::AuthValue => (Space::Horizontal, FieldKind::Short),
    };
    let at = layout.skip(text, at);
    if at == text.len() {
        return ValueStep::Continue(at);
    }
    if matches!(intro, ValueIntro::Field(..)) && text.get(at..) == Some("\\") {
        return ValueStep::Done(Some(waiting(context, at, Lead::Value(intro))));
    }
    let Some(token) = pick_token(intro, text, at) else {
        return ValueStep::Done(None);
    };
    let start = at + token.open_len();
    let Some(end) = field_end(ends, token, text, start, handles) else {
        return ValueStep::Done(None);
    };
    let min = match intro {
        ValueIntro::Authorization => 16,
        ValueIntro::AuthValue => 1,
        ValueIntro::Field(_, k) => k.min_len(),
    };
    let (active, start, end, min) = match chain_auth(kind, (token, start, end, min), (text, context, at), (intro, handles, ends)) {
        Ok(tuple) => tuple,
        Err(early) => return ValueStep::Done(early),
    };
    let end = match inspect_bare(active, layout, text, context, start, end, handles) {
        Ok(next_end) => next_end,
        Err(early) => return ValueStep::Done(early),
    };
    let missing = active.remaining(text, start..end, min, handles);
    let accepted = missing == 0;
    if !accepted && end < text.len() {
        return ValueStep::Done(None);
    }
    let mut hit = Lexeme::value(context, start..end, RefKind::Secret, active, accepted);
    hit.missing = missing;
    hit.checkpoint = Some((at, Lead::Value(intro)));
    ValueStep::Done(Some(hit))
}

pub(super) fn pick_token(intro: ValueIntro, text: &str, at: usize) -> Option<Token> {
    match intro {
        ValueIntro::Authorization | ValueIntro::AuthValue => Some(Token::Bearer),
        ValueIntro::Field(..) if text.get(at..)?.starts_with("\\\"") => {
            Some(Token::EscapedDouble { slashes: 0 })
        }
        ValueIntro::Field(..) => Some(match *text.as_bytes().get(at)? {
            b'"' => Token::Double { escaped: false },
            b'\'' => Token::Single { escaped: false },
            _ => Token::Bare,
        }),
    }
}

fn chain_auth(
    kind: FieldKind,
    (token, start, end, min): (Token, usize, usize, u8),
    (text, context, at): (&str, usize, usize),
    (intro, handles, ends): (ValueIntro, &[(usize, usize)], &mut Ends),
) -> Result<(Token, usize, usize, u8), Option<Lexeme>> {
    if token != Token::Bare || kind != FieldKind::Auth { return Ok((token, start, end, min)); }
    let bare = text.get(start..end).ok_or(None)?;
    if !is_auth_scheme(bare) { return Ok((token, start, end, min)); }
    let ws = Space::Horizontal.skip(text, end);
    if ws == end {
        return if end == text.len() { Err(Some(waiting(context, at, Lead::Value(intro)))) } else { Ok((token, start, end, min)) };
    }
    if ws == text.len() { return Err(Some(waiting(context, ws, Lead::Value(ValueIntro::AuthValue)))); }
    Ok((Token::Bearer, ws, ends.value(Token::Bearer, text, ws, handles), 1))
}

fn inspect_bare(
    active: Token,
    layout: Space,
    text: &str,
    context: usize,
    start: usize,
    end: usize,
    handles: &[(usize, usize)],
) -> Result<usize, Option<Lexeme>> {
    if active != Token::Bare {
        return Ok(end);
    }
    let bare = text.get(start..end).ok_or(None)?;
    if layout == Space::Json
        && (matches!(bare.as_bytes().first(), Some(b'{' | b'['))
            || matches!(bare, "null" | "true" | "false"))
    {
        return Err(None);
    }
    if let Some(len) = expression_len(bare) {
        let mut expression = Lexeme::value(context, start..start + len, RefKind::Secret, active, false);
        expression.body = Body::Expression;
        return Err(Some(expression));
    }
    Ok(crate::domain::syntax::data_extent(text, start, handles).unwrap_or(end))
}

fn field_end(ends: &mut Ends, token: Token, text: &str, start: usize, handles: &[(usize, usize)]) -> Option<usize> {
    let mut end = ends.value(token, text, start, handles);
    if token == Token::Bare {
        // A bracket pair inside the credential is data. The enclosing
        // log delimiter still belongs to the caller (e.g. [password=...]).
        let mut part = start;
        while let Some(close @ (b']' | b'}')) = text.as_bytes().get(end) {
            let open = if *close == b']' { '[' } else { '{' };
            if !text.get(part..end)?.contains(open) { break; }
            part = end + 1;
            end = ends.value(token, text, part, handles);
        }
    }
    Some(end)
}

fn waiting(context: usize, at: usize, lead: Lead) -> Lexeme {
    Lexeme {
        evidence: Evidence { context, value_range: at..at, kind: RefKind::Secret },
        body: Body::Waiting(lead),
        body_start: Some(at),
        missing: 0,
        accepted: false,
        checkpoint: None,
    }
}

fn is_auth_scheme(word: &str) -> bool {
    ["bearer", "basic", "token", "apikey", "api-key", "bot", "oauth", "dpop"]
        .iter()
        .any(|s| word.eq_ignore_ascii_case(s))
}

fn identifier(part: &str) -> bool {
    part.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(crate) fn is_code_receiver(ident: &str) -> bool {
    matches!(
        ident,
        "self"
            | "this"
            | "cls"
            | "super"
            | "props"
            | "state"
            | "config"
            | "cfg"
            | "settings"
            | "options"
            | "opts"
            | "env"
            | "req"
            | "res"
            | "ctx"
            | "args"
            | "params"
    )
}

fn expression_len(value: &str) -> Option<usize> {
    let n = value
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    let (receiver, tail) = value.split_at(n);
    if tail.starts_with('(') {
        return identifier(receiver).then_some(n);
    }
    let path = tail.strip_prefix('.')?;
    (is_code_receiver(receiver) && path.split('.').all(identifier)).then_some(value.len())
}

// A token_type assignment specifies the scheme, the following assignment is independent.
pub(super) fn scheme_metadata(text: &str, start: usize, end: usize) -> bool {
    let previous = text.get(..start).and_then(|s| s.split_whitespace().next_back());
    let next = text.get(end..).and_then(|s| s.split_whitespace().next());
    previous.is_some_and(|k| k.eq_ignore_ascii_case("token_type="))
        && next.and_then(|s| s.split_once('=')).is_some_and(|(k, v)|
            super::is_field_name(k.as_bytes()) && !v.trim_matches('=').is_empty())
}
