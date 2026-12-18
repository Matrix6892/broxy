use super::{
    Alnum, Auth, FRAME, Github, Key, Letters, Lexeme, MANY, NORMAL_LIMIT, Rule, Run, Slack, Token, Upper,
    Url, boundary,
};
use broxy_vault::RefKind;
use std::ops::Range;

/// Nested introductions can share a delimiter. Memoizing the right edge avoids
/// rescanning the remainder of a long field for every embedded key or token.
#[derive(Default)]
pub(in crate::domain) struct Ends {
    bare: Range<usize>,
    bearer: Range<usize>,
    authority: Range<usize>,
    host: Range<usize>,
    runs: [[Range<usize>; 5]; 3],
}
impl Ends {
    pub(super) fn value(
        &mut self,
        token: Token,
        text: &str,
        start: usize,
        handles: &[(usize, usize)],
    ) -> usize {
        let previous = match token {
            Token::Bare => &mut self.bare,
            Token::Bearer => &mut self.bearer,
            Token::Uri(part) if part.in_authority() => &mut self.authority,
            Token::Uri(_) => &mut self.host,
            Token::Record | Token::Double { .. } | Token::Single { .. } | Token::EscapedDouble { .. } => {
                return token.end(text, start, handles);
            }
        };
        if !previous.contains(&start) {
            *previous = start..token.end(text, start, handles);
        }
        previous.end
    }

    fn run(&mut self, segment: usize, letters: Letters, text: &str, start: usize, max: usize) -> usize {
        let index = match letters {
            Alnum => 0,
            Upper => 1,
            Url => 2,
            Slack => 3,
            Github => 4,
        };
        let cached = self.runs.get_mut(segment).and_then(|row| row.get_mut(index));
        if let Some(range) = cached.as_deref()
            && range.contains(&start)
        {
            return range.end.min(start.saturating_add(max));
        }
        let len = text[start..]
            .bytes()
            .take(max)
            .take_while(|&b| letters.accepts(b))
            .count();
        if len < max
            && let Some(range) = cached
        {
            *range = start..start + len;
        }
        start + len
    }
}

impl Letters {
    fn accepts(self, b: u8) -> bool {
        match self {
            Self::Upper => b.is_ascii_uppercase() || b.is_ascii_digit(),
            Self::Alnum => b.is_ascii_alphanumeric(),
            Self::Url => b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'),
            Self::Github => b.is_ascii_alphanumeric() || b == b'_',
            Self::Slack => b.is_ascii_alphanumeric() || b == b'-',
        }
    }
}

pub(super) fn structured(
    rule: Rule,
    text: &str,
    context: usize,
    mut pos: usize,
    handles: &[(usize, usize)],
    ends: &mut Ends,
) -> Option<Lexeme> {
    let single;
    let (kind, segments): (_, &[_]) = match rule {
        Run(alphabet, min, max) => {
            single = [("", alphabet, min, max)];
            (RefKind::Secret, &single)
        }
        Rule::Jwt => (
            RefKind::Jwt,
            &[("", Url, 8, MANY), (".eyJ", Url, 8, MANY), (".", Url, 8, MANY)],
        ),
        Rule::Sendgrid => (RefKind::Secret, &[("", Url, 16, MANY), (".", Url, 16, MANY)]),
        Key | Auth | Rule::Uri => return None,
    };
    let partial = || Lexeme::value(context, context..text.len(), kind, Token::Bare, false);
    let mut minimum_end = pos;
    for (index, &(intro, alphabet, min, max)) in segments.iter().enumerate() {
        if !text[pos..].starts_with(intro) {
            return intro.starts_with(&text[pos..]).then(partial);
        };
        let start = pos + intro.len();
        pos = ends.run(index, alphabet, text, start, max);
        if pos - start < min {
            return (pos == text.len()).then(partial);
        }
        minimum_end = start + min;
    }
    // A trailing dash can participate in a word boundary, or backtrack to the last word byte.
    if pos - context >= NORMAL_LIMIT - FRAME {
        let end = Token::Bare.end(text, pos, handles);
        return Some(Lexeme::value(context, context..end, kind, Token::Bare, true));
    }
    let reached_end = pos == text.len();
    let right_ok = |p: usize| {
        boundary(text, p) || text.get(p..).and_then(|s| s.chars().next()).is_some_and(super::is_cjk)
    };
    while pos > minimum_end && !right_ok(pos) {
        pos -= 1;
    }
    if !right_ok(pos) {
        return reached_end.then(partial);
    }
    Some(Lexeme::value(context, context..pos, kind, Token::Bare, true))
}
