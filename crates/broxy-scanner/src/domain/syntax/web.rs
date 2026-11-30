//! HTTP authority, path and query ownership. Checkpoints store grammar state, so a late
//! query or webhook token still has its original context after a long URL prefix is emitted.
use super::{BLOCK, Resume, Rules, Syntax, delimiter_at};
use broxy_vault::RefKind;

#[derive(Clone, Copy)]
pub(in crate::domain) enum Position {
    Authority,
    LongUserinfo,
    Between(Section),
    Inside(Section, Exposure),
}

#[derive(Clone, Copy)]
pub(in crate::domain) enum Section {
    Path(Route),
    Query,
    Fragment,
}

#[derive(Clone, Copy)]
pub(in crate::domain) enum Exposure {
    Ordinary,
    Credential,
}

#[derive(Clone, Copy)]
pub(in crate::domain) enum Route {
    Ordinary,
    SlackServices,
    SlackTeam,
    SlackChannel,
    DiscordApi,
    DiscordVersion,
    DiscordWebhooks,
    DiscordId,
    Token,
}

impl Route {
    fn host(name: &str) -> Self {
        if name.eq_ignore_ascii_case("hooks.slack.com") {
            return Self::SlackServices;
        }
        if [
            "discord.com",
            "discordapp.com",
            "canary.discord.com",
            "ptb.discord.com",
        ]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
        {
            return Self::DiscordApi;
        }
        Self::Ordinary
    }

    fn component(self, value: &str) -> Self {
        match self {
            Self::SlackServices if value == "services" => Self::SlackTeam,
            Self::SlackTeam if !value.is_empty() => Self::SlackChannel,
            Self::SlackChannel if !value.is_empty() => Self::Token,
            Self::DiscordApi if value == "api" => Self::DiscordVersion,
            Self::DiscordVersion | Self::DiscordWebhooks if value == "webhooks" => Self::DiscordId,
            Self::DiscordVersion if value.strip_prefix('v').is_some_and(digits) => Self::DiscordWebhooks,
            Self::DiscordId if digits(value) => Self::Token,
            Self::Ordinary
            | Self::SlackServices
            | Self::SlackTeam
            | Self::SlackChannel
            | Self::DiscordApi
            | Self::DiscordVersion
            | Self::DiscordWebhooks
            | Self::DiscordId
            | Self::Token => Self::Ordinary,
        }
    }
}

fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

impl Section {
    fn end(self, text: &str) -> usize {
        match self {
            Self::Path(_) => text.find(['/', '?', '#']),
            Self::Query => text.find(['&', '#']),
            Self::Fragment => None,
        }
        .unwrap_or(text.len())
    }
}

pub(super) fn scan(
    text: &str,
    start: usize,
    body: usize,
    position: Position,
    rules: &Rules,
    handles: &[(usize, usize)],
    syntax: &mut Syntax,
) -> usize {
    let tail = &text[body..];
    let authority = matches!(position, Position::Authority | Position::LongUserinfo);
    // Apostrophes and parentheses are legal in userinfo, including URLs quoted in logs.
    let after_user = if authority {
        let limit = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '<' | '>'))
            .unwrap_or(tail.len());
        tail[..limit].rfind('@').map_or(0, |at| at + 1)
    } else {
        0
    };
    let delimiter =
        |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | '|' | ')' | '}');
    let stop = delimiter_at(text, body + after_user, handles, delimiter);
    let url = &text[..stop];
    let (mut at, mut section) = match position {
        Position::Authority | Position::LongUserinfo => {
            let len = Section::Path(Route::Ordinary).end(&url[body..]);
            let end = body + len;
            let host = authority_parts(url, start, body, end, position, syntax);
            (end, Section::Path(Route::host(host)))
        }
        Position::Between(section) => (body, section),
        Position::Inside(section, exposure) => {
            let end = body + section.end(&url[body..]);
            piece(url, start, body, end, section, exposure, syntax);
            (end, section)
        }
    };
    while at < stop {
        let next = at + 1; // '/' '?' '&' or '#' at a component boundary
        let (end, body, exposure) = match (url.as_bytes().get(at), section) {
            (Some(b'/'), Section::Path(route)) => {
                syntax.breaks.push((at, next));
                let end = next + section.end(&url[next..]);
                section = Section::Path(route.component(&url[next..end]));
                let exposure = if matches!(route, Route::Token) {
                    Exposure::Credential
                } else {
                    Exposure::Ordinary
                };
                (end, next, exposure)
            }
            (Some(b'?'), Section::Path(_)) | (Some(b'&'), Section::Query) => {
                section = Section::Query;
                let end = next + section.end(&url[next..]);
                let pair = &url[next..end];
                if let Some((key, _)) = pair.split_once('=')
                    && rules.is_query_key(key)
                {
                    syntax.parameters.push((next, next + key.len()));
                    (end, next + key.len() + 1, Exposure::Credential)
                } else {
                    (end, next, Exposure::Ordinary)
                }
            }
            (Some(b'#'), _) => {
                section = Section::Fragment;
                (stop, next, Exposure::Ordinary)
            }
            _ => break,
        };
        piece(url, at, body, end, section, exposure, syntax);
        at = end;
    }
    at
}

fn authority_parts<'a>(
    text: &'a str,
    mut start: usize,
    mut body: usize,
    end: usize,
    position: Position,
    syntax: &mut Syntax,
) -> &'a str {
    let authority = &text[body..end];
    let marker = authority.rfind('@');
    let user_end = marker.map_or(end, |i| body + i);
    // An unfinished authority longer than a legal DNS host is possible userinfo.
    let credential =
        marker.is_some() || matches!(position, Position::LongUserinfo) || authority.len() > BLOCK;
    syntax.breaks.push((start, end));
    if credential {
        while user_end - body > BLOCK {
            let cut = text.floor_char_boundary(body + BLOCK);
            syntax.claim(start, body..cut, RefKind::Secret);
            syntax.unit(start, cut, Resume::Web(Position::LongUserinfo));
            body = cut;
            start = cut;
        }
        syntax.claim(start, body..user_end, RefKind::Secret);
    }
    let host = marker.map_or(authority, |i| &authority[i + 1..]);
    let host = host.split(':').next().unwrap_or(host);
    let section = Section::Path(Route::host(host));
    syntax.unit(start, end, Resume::Web(Position::Between(section)));
    host
}

fn piece(
    text: &str,
    mut context: usize,
    mut body: usize,
    end: usize,
    section: Section,
    exposure: Exposure,
    syntax: &mut Syntax,
) {
    while end - body > BLOCK {
        let cut = text.floor_char_boundary(body + BLOCK);
        if matches!(exposure, Exposure::Credential) {
            syntax.claim(context, body..cut, RefKind::Secret);
        }
        syntax.unit(context, cut, Resume::Web(Position::Inside(section, exposure)));
        syntax.breaks.push((cut, cut));
        context = cut;
        body = cut;
    }
    if matches!(exposure, Exposure::Credential) {
        syntax.claim(context, body..end, RefKind::Secret);
    }
    syntax.unit(context, end, Resume::Web(Position::Between(section)));
}
