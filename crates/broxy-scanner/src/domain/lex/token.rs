use super::{Ends, Lexeme, Token, Uri};
use broxy_vault::RefKind;
use std::ops::Range;

impl Token {
    pub fn quoted(self) -> bool {
        matches!(self, Self::Double { .. } | Self::Single)
    }

    fn stops(self, ch: char) -> bool {
        match self {
            Self::Bare => ch.is_whitespace() || matches!(ch, '"' | '\'' | ';' | ',' | '}' | ']' | '|'),
            Self::Bearer => {
                !(ch.is_ascii_alphanumeric()
                    || matches!(ch, 'ſ' | 'K' | '.' | '_' | '~' | '+' | '/' | '=' | '-'))
            }
            Self::Uri(part) if part.in_authority() => ch.is_whitespace() || matches!(ch, '/' | '"'),
            Self::Uri(_) => ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | '|'),
            Self::Single => matches!(ch, '\'' | '\r' | '\n'),
            Self::Double { .. } => matches!(ch, '"' | '\r' | '\n'),
        }
    }

    pub(super) fn remaining(
        self,
        text: &str,
        range: Range<usize>,
        mut needed: u8,
        holes: &[(usize, usize)],
    ) -> u8 {
        if self == Self::Bearer && holes.iter().any(|&(s, e)| range.start <= s && e <= range.end) {
            return 0;
        }
        let mut escaped = matches!(self, Self::Double { escaped: true });
        for ch in text[range].chars() {
            if needed == 0 {
                break;
            }
            if matches!(self, Self::Double { .. }) && !escaped && ch == '\\' {
                escaped = true;
            } else {
                needed -= 1;
                escaped = false;
            }
        }
        needed
    }

    pub fn extent(self, text: &str, at: usize, holes: &[(usize, usize)], ends: &mut Ends) -> (usize, Self) {
        if let Self::Uri(part) = self {
            let (end, next) = part.read(text, at, holes, ends);
            (end, Self::Uri(next))
        } else {
            (ends.value(self, text, at, holes), self)
        }
    }

    pub fn end(self, text: &str, start: usize, handles: &[(usize, usize)]) -> usize {
        for gap in crate::domain::patterns::gaps(start..text.len(), handles) {
            let mut escape = gap.start == start && matches!(self, Self::Double { escaped: true });
            let at = gap.start;
            if let Some(n) = self.delimiter(&text[gap], &mut escape) {
                return at + n;
            }
        }
        text.len()
    }

    fn delimiter(self, text: &str, escape: &mut bool) -> Option<usize> {
        if !matches!(self, Self::Double { .. }) {
            return text.find(|c| self.stops(c));
        }
        for (i, b) in text.bytes().enumerate() {
            if b == b'\n' || !*escape && matches!(b, b'"' | b'\r') {
                return Some(i);
            }
            *escape = !*escape && b == b'\\';
        }
        None
    }

    pub fn after(self, text: &str) -> Self {
        match self {
            Self::Double { escaped } => {
                let rest = text.trim_end_matches('\\');
                let odd = (text.len() - rest.len()) % 2 == 1;
                Self::Double {
                    escaped: odd ^ (rest.is_empty() && escaped),
                }
            }
            Self::Uri(part) => {
                let handles = crate::domain::patterns::extract_handles_if_present(text);
                Self::Uri(part.read(text, 0, &handles, &mut Ends::default()).1)
            }
            Self::Bare | Self::Bearer | Self::Single => self,
        }
    }
}

pub(super) fn uri(
    text: &str,
    context: usize,
    body: usize,
    handles: &[(usize, usize)],
    ends: &mut Ends,
) -> Option<Lexeme> {
    let (end, part) = Uri::User.read(text, body, handles, ends);
    if part != Uri::Host && end < text.len() {
        return None;
    }
    let mut hit = Lexeme::value(
        context,
        context..end,
        RefKind::Secret,
        Token::Uri(Uri::User),
        part == Uri::Host,
    );
    hit.body_start = Some(body);
    Some(hit)
}

impl Uri {
    pub(super) fn in_authority(self) -> bool {
        matches!(self, Self::User | Self::PasswordStart | Self::Password)
    }

    /// Return the value extent and the exact phase reached there. '@' in a username
    /// is data until ':' introduces the password. A host may contain '/' and '}'.
    pub fn read(
        mut self,
        text: &str,
        mut at: usize,
        holes: &[(usize, usize)],
        ends: &mut Ends,
    ) -> (usize, Self) {
        if self.in_authority() {
            let bound = ends.value(Token::Uri(self), text, at, holes);
            if self == Self::User {
                let Some(colon) = separator(text, at..bound, holes, ':') else {
                    return (bound, self);
                };
                at = colon + 1;
                self = Self::PasswordStart;
            }
            let marker = separator(text, at..bound, holes, '@');
            if marker != Some(at) && bound > at {
                self = Self::Password;
            }
            let Some(marker) = marker else {
                return (bound, self);
            };
            if self == Self::PasswordStart {
                return (marker, self);
            }
            at = marker + 1;
            self = Self::HostStart;
        }
        let end = ends.value(Token::Uri(Self::Host), text, at, holes);
        if end > at {
            self = Self::Host;
        }
        (end, self)
    }
}

fn separator(text: &str, range: Range<usize>, holes: &[(usize, usize)], ch: char) -> Option<usize> {
    crate::domain::patterns::gaps(range, holes)
        .find_map(|gap| text[gap.clone()].find(ch).map(|i| gap.start + i))
}
