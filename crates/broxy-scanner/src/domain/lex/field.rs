use super::{Body, Ends, Evidence, Lead, Lexeme, Space, Token, Uri, ValueIntro};
use broxy_vault::RefKind;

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
                return Some(Lexeme {
                    evidence: Evidence {
                        context,
                        value_range: at..at,
                        kind: RefKind::Secret,
                    },
                    body: Body::Waiting(self),
                    body_start: Some(at),
                    missing: 0,
                    accepted: false,
                    checkpoint: None,
                });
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
                    let layout = if text[at..].starts_with(['"', '\'']) {
                        at += 1;
                        Space::Json
                    } else {
                        Space::Horizontal
                    };
                    self = Self::Separator(layout);
                }
                Self::Auth => {
                    let after = Space::Horizontal.skip(text, at);
                    if at == after {
                        return None;
                    }
                    at = after;
                    self = Self::Value(ValueIntro::Authorization);
                }
                Self::Separator(layout) => {
                    at = layout.skip(text, at);
                    if at == text.len() {
                        continue;
                    }
                    if !text[at..].starts_with([':', '=']) {
                        return None;
                    }
                    at += 1;
                    self = Self::Value(ValueIntro::Field(layout));
                }
                Self::Value(intro) => {
                    let layout = match intro {
                        ValueIntro::Field(s) => s,
                        ValueIntro::Authorization => Space::Horizontal,
                    };
                    at = layout.skip(text, at);
                    if at == text.len() {
                        continue;
                    }
                    let token = match intro {
                        ValueIntro::Authorization => Token::Bearer,
                        ValueIntro::Field(_) => match *text.as_bytes().get(at)? {
                            b'"' => Token::Double { escaped: false },
                            b'\'' => Token::Single,
                            _ => Token::Bare,
                        },
                    };
                    let start = at + usize::from(token.quoted());
                    let mut end = ends.value(token, text, start, handles);
                    if token == Token::Bare {
                        let bare = text.get(start..end)?;
                        if let Some(len) = expression_len(bare) {
                            let mut expression =
                                Lexeme::value(context, start..start + len, RefKind::Secret, token, false);
                            expression.body = Body::Expression;
                            return Some(expression);
                        }
                        if let Some(stop) = crate::domain::syntax::data_extent(text, start, handles) {
                            end = stop;
                        }
                    }
                    let min = minimum(token, &text[context..at]);
                    let missing = token.remaining(text, start..end, min, handles);
                    let accepted = missing == 0;
                    if !accepted && end < text.len() {
                        return None;
                    }
                    let mut hit = Lexeme::value(context, start..end, RefKind::Secret, token, accepted);
                    hit.missing = missing;
                    hit.checkpoint = Some((at, self));
                    return Some(hit);
                }
            }
        }
    }
}

fn minimum(token: Token, intro: &str) -> u8 {
    let name = intro.split(['"', '\'', ':', '=', ' ', '\t', '\r', '\n']).next();
    if token == Token::Bearer {
        16
    } else if name.is_some_and(|key| ["apikey", "api_key", "api-key", "x-api-key", "x_api_key"]
        .iter().any(|k| key.eq_ignore_ascii_case(k))) {
        1
    } else {
        8
    }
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
