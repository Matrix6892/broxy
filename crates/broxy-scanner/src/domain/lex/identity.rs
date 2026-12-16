//! Personal identifiers use opaque, session-scoped handles, including on raw pipes.
use super::{Ends, Lead, Lexeme, Space, Token, ValueIntro};
use crate::domain::fingerprint::{environment_marker, host_key, host_range, identity_key};
use broxy_vault::RefKind;

pub(in crate::domain) fn identities(text: &str, handles: &[(usize, usize)], mut emit: impl FnMut(Lexeme)) {
    let mut ends = Ends::default();
    for (sep, _) in text.match_indices([':', '=']) {
        if let Some(hit) = field(text, sep, handles, &mut ends) {
            emit(hit);
        }
    }
    if let Some(hit) = incomplete(text, handles, &mut ends) {
        emit(hit);
    }
    for range in devices(text) {
        emit(Lexeme::value(
            range.start,
            range,
            RefKind::Secret,
            Token::Bare,
            true,
        ));
    }
}

fn key_before(head: &str) -> Option<(usize, std::borrow::Cow<'_, str>)> {
    let name = head.strip_suffix(['"', '\'']).unwrap_or(head);
    let left = name.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '\\'));
    // A removed diff line and a --hostname flag both carry a leading dash.
    let key = name[left.len()..].trim_start_matches('-');
    let key = if key.len() <= 120 && key.contains("\\u") {
        let mut parts = key.split("\\u");
        let mut decoded = parts.next()?.to_owned();
        for part in parts {
            let (hex, rest) = part.split_at_checked(4)?;
            decoded.push(char::from(u8::from_str_radix(hex, 16).ok()?));
            decoded.push_str(rest);
        }
        std::borrow::Cow::Owned(decoded)
    } else {
        std::borrow::Cow::Borrowed(key)
    };
    (identity_key(&key) || key.eq_ignore_ascii_case("label")).then_some((left.len(), key))
}

// The key and value may arrive in separate frames with arbitrary JSON whitespace.
fn incomplete(text: &str, handles: &[(usize, usize)], ends: &mut Ends) -> Option<Lexeme> {
    let head = text.trim_end();
    let (head, lead) = if let Some(before) = head.strip_suffix([':', '=']) {
        (before.trim_end(), Lead::Value(ValueIntro::Field(Space::Json)))
    } else {
        (head, Lead::Separator(Space::Json))
    };
    let (context, _) = key_before(head)?;
    lead.read(text, context, text.len(), handles, ends)
}

fn field(text: &str, sep: usize, handles: &[(usize, usize)], ends: &mut Ends) -> Option<Lexeme> {
    let head = text[..sep].trim_end();
    let (mut context, key) = key_before(head)?;
    let key = key.as_ref();
    let left = &head[..context];
    let quoted = head.ends_with(['"', '\'']);
    let tail = text[sep + 1..].trim_start();
    if !quoted && tail.strip_prefix('"').is_some_and(|s| s.trim_start().starts_with([',', '}', ']'])) {
        return None;
    }
    let token = match tail.as_bytes().first()? {
        b'"' => Token::Double { escaped: false },
        b'\'' => Token::Single,
        _ if (text[sep..].starts_with('=') || host_key(key)
            || ["email", "username", "user_name", "login", "phone"].iter().any(|k| key.eq_ignore_ascii_case(k)))
            && !quoted && !key.eq_ignore_ascii_case("label") => {
            Token::Bare
        }
        _ => return None,
    };
    let start = text.len() - tail.len() + usize::from(token.quoted());
    let end = ends.value(token, text, start, handles);
    if start == text.len() {
        return Some(Lexeme::value(context, start..start, RefKind::Secret, token, false));
    }
    let (start, end) = if host_key(key) {
        let range = host_range(&text[start..end])?;
        (start + range.start, start + range.end)
    } else { (start, end) };
    if start == end {
        return None;
    }
    // Keep tentative labels through the end of the string so a later sibling
    // can identify the record. Never borrow a marker from another object.
    const NEAR: usize = super::FRAME - 64;
    let mut private = true;
    if key.eq_ignore_ascii_case("label") {
        let edge = ['{', '}', '[', ']'];
        let prefix = &left[left.ceil_char_boundary(left.len().saturating_sub(NEAR))..];
        let before = prefix.rsplit(edge).next()?;
        let suffix = &text[end..text.floor_char_boundary((end + NEAR).min(text.len()))];
        if environment(before) {
            context -= before.len();
        } else {
            private = following_marker(suffix) || devices(&text[start..end]).next().is_some();
        }
    }
    Some(Lexeme::value(
        context,
        start..end,
        RefKind::Secret,
        token,
        private,
    ))
}

fn following_marker(suffix: &str) -> bool {
    let Some(rest) = suffix.strip_prefix(['"', '\'']) else { return false };
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (i, c) in rest.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quoted {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted {
            if matches!(c, '{' | '[') {
                depth += 1;
            } else if matches!(c, '}' | ']') && depth > 0 {
                depth -= 1;
            } else if depth == 0 && matches!(c, ',' | '}' | ']') {
                if environment(&rest[start..i]) { return true; }
                if c != ',' { return false; }
                start = i + 1;
            }
        }
    }
    depth == 0 && !quoted && environment(&rest[start..])
}

fn environment(neighbors: &str) -> bool {
    neighbors.split(',').any(|pair| {
        let Some((key, value)) = pair.split_once(':') else {
            return false;
        };
        environment_marker(key.trim().trim_matches('"'), Some(value.trim().trim_matches('"')))
    })
}

fn devices(text: &str) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let mut consumed = 0;
    text.match_indices(['-', '\'', '’']).filter_map(move |(at, _)| {
        if at < consumed {
            return None;
        }
        let range = device(text, at)?;
        consumed = range.end;
        Some(range)
    })
}

fn device(text: &str, at: usize) -> Option<std::ops::Range<usize>> {
    // Bound both directions even for a line of punctuation.
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    if text[at..].starts_with("--") {
        return None;
    }
    let left = &text[text.ceil_char_boundary(at.saturating_sub(96))..at];
    let right = &text[at..text.floor_char_boundary((at + 128).min(text.len()))];
    let prefix = left.trim_end_matches(part);
    let owner = &left[prefix.len()..];
    if owner.is_empty() || !owner.chars().any(char::is_alphanumeric) {
        return None;
    }
    let tail = if let Some(rest) = right.strip_prefix('-') {
        let tail = rest.trim_start_matches(part);
        let id = &rest[..rest.len() - tail.len()];
        let factory = ["desktop", "laptop"]
            .iter()
            .any(|s| owner.eq_ignore_ascii_case(s))
            && id.len() >= 5
            && id.bytes().all(|b| b.is_ascii_alphanumeric())
            && (id.bytes().any(|b| b.is_ascii_digit()) || id.bytes().all(|b| b.is_ascii_uppercase()));
        // Model names must occupy a complete edge of the hostname. A word in
        // the middle of a branch slug gives no evidence of a machine.
        let base = id
            .rsplit_once('-')
            .filter(|(_, n)| (1..=2).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
            .map_or(id, |(prefix, _)| prefix);
        let mac = [
            "macbook",
            "macbook-air",
            "macbook-pro",
            "imac",
            "mac-mini",
            "mac-studio",
        ]
        .iter()
        .any(|model| {
            base.eq_ignore_ascii_case(model)
                || model.contains('-')
                    && owner.eq_ignore_ascii_case(model)
                    && !id.contains('-')
                    && id.chars().any(char::is_alphabetic)
        });
        if !factory && !mac {
            return None;
        }
        tail
    } else {
        let rest = right.strip_prefix("'s ").or_else(|| right.strip_prefix("’s "))?;
        [
            "MacBook Pro",
            "MacBook Air",
            "MacBook",
            "Mac mini",
            "Mac Studio",
            "iMac",
            "Mac Pro",
        ]
        .iter()
        .find_map(|model| rest.strip_prefix(model).filter(|s| !s.starts_with(part)))?
    };
    Some(at - owner.len()..at + right.len() - tail.len())
}
