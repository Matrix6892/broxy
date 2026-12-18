use super::{Ends, Lexeme, Token, Uri};
use broxy_vault::RefKind;
use std::ops::Range;

impl Token {
    pub fn quoted(self) -> bool {
        matches!(self, Self::Double { .. } | Self::Single { .. } | Self::EscapedDouble { .. })
    }

    pub const fn open_len(self) -> usize {
        match self {
            Self::EscapedDouble { .. } => 2,
            Self::Double { .. } | Self::Single { .. } => 1,
            Self::Record | Self::Bare | Self::Bearer | Self::Uri(_) => 0,
        }
    }

    fn stops(self, ch: char) -> bool {
        match self {
            Self::Record => ch == '\n',
            Self::Bare => {
                ch.is_whitespace()
                    || matches!(
                        ch,
                        '"' | '\'' | ';' | ',' | '}' | ']' | '|'
                            | '，' | '。' | '；' | '、' | '）' | '」' | '】' | '》' | '！' | '？' | '»' | '”'
                    )
            }
            Self::Bearer => {
                !(ch.is_ascii_alphanumeric()
                    || matches!(ch, 'ſ' | 'K' | '.' | '_' | '~' | '+' | '/' | '=' | '-'))
            }
            Self::Uri(part) if part.in_authority() => ch.is_whitespace() || matches!(ch, '/' | '"'),
            Self::Uri(_) => ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | '|'),
            Self::Single { .. } => matches!(ch, '\'' | '\r' | '\n'),
            Self::Double { .. } | Self::EscapedDouble { .. } => matches!(ch, '"' | '\r' | '\n'),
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
        let mut escaped = matches!(self, Self::Double { escaped: true } | Self::Single { escaped: true });
        for ch in text[range].chars() {
            if needed == 0 {
                break;
            }
            if matches!(self, Self::Double { .. } | Self::Single { .. }) && !escaped && ch == '\\' {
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
            let mut escape = gap.start == start
                && matches!(self, Self::Double { escaped: true } | Self::Single { escaped: true });
            let mut slashes = match self {
                Self::EscapedDouble { slashes } if gap.start == start => slashes,
                Self::Record | Self::Bare | Self::Bearer | Self::Uri(_) | Self::Double { .. } | Self::Single { .. }
                | Self::EscapedDouble { .. } => 0,
            };
            let at = gap.start;
            if let Some(n) = self.delimiter(&text[gap], &mut escape, &mut slashes) {
                return at + n;
            }
        }
        text.len()
    }

    fn delimiter(self, text: &str, escape: &mut bool, slashes: &mut u8) -> Option<usize> {
        let quote = match self {
            Self::Double { .. } => b'"',
            Self::Single { .. } => b'\'',
            Self::EscapedDouble { .. } => {
                let bytes = text.as_bytes();
                for (i, &b) in bytes.iter().enumerate() {
                    if b == b'\n' || (b == b'\r' && *slashes == 0) || (b == b'"' && *slashes <= 1) {
                        return Some(i);
                    }
                    if b == b'\\' {
                        if *slashes == 0 && bytes.get(i + 1) == Some(&b'"') {
                            return Some(i);
                        }
                        *slashes = match *slashes {
                            0 => 1,
                            1 | 3 => 2,
                            _ => 3,
                        };
                    } else {
                        *slashes = 0;
                    }
                }
                return None;
            }
            Self::Record | Self::Bare | Self::Bearer | Self::Uri(_) => return text.find(|c| self.stops(c)),
        };
        for (i, b) in text.bytes().enumerate() {
            if b == b'\n' || !*escape && (b == quote || b == b'\r') {
                return Some(i);
            }
            *escape = !*escape && b == b'\\';
        }
        None
    }

    pub fn after(self, text: &str) -> Self {
        match self {
            Self::Double { escaped } | Self::Single { escaped } => {
                let rest = text.trim_end_matches('\\');
                let odd = (text.len() - rest.len()) % 2 == 1;
                let next = odd ^ (rest.is_empty() && escaped);
                match self {
                    Self::Double { .. } => Self::Double { escaped: next },
                    Self::Single { .. } => Self::Single { escaped: next },
                    Self::Record | Self::Bare | Self::Bearer | Self::Uri(_) | Self::EscapedDouble { .. } => self,
                }
            }
            Self::EscapedDouble { slashes } => {
                let rest = text.trim_end_matches('\\');
                let total = (text.len() - rest.len()) + if rest.is_empty() { usize::from(slashes) } else { 0 };
                let next = match total {
                    0 => 0,
                    1 => 1,
                    n if n.is_multiple_of(2) => 2,
                    _ => 3,
                };
                Self::EscapedDouble { slashes: next }
            }
            Self::Uri(part) => {
                let handles = crate::domain::patterns::extract_handles_if_present(text);
                Self::Uri(part.read(text, 0, &handles, &mut Ends::default()).1)
            }
            Self::Record | Self::Bare | Self::Bearer => self,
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
