//! Credential introductions, value extents and resumable lexical evidence.
//! The dispatch automaton is built from the same literal families that consume its hits.
mod database;
mod field;
mod grammar;
mod identity;
pub(super) use identity::identities;
mod structured;
mod token;

use super::error::ScannerError;
use Letters::{Alnum, Github, Slack, Upper, Url};
use Rule::{Auth, Key, Run};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};
use broxy_vault::RefKind;
pub(super) use field::is_code_receiver;
use grammar::{Letters, MANY, RULES, Rule};
use regex_automata::util::look::{Look, LookMatcher};
use std::ops::Range;
pub(super) use structured::Ends;
use structured::structured;
use token::uri;

pub(super) const NORMAL_LIMIT: usize = 4096;
pub(super) const FRAME: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Space {
    Horizontal,
    Json,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FieldKind { Normal, Short, Auth }
impl FieldKind {
    pub(super) const fn min_len(self) -> u8 {
        match self { Self::Normal | Self::Auth => 8, Self::Short => 1 }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ValueIntro {
    Field(Space, FieldKind),
    Authorization,
    AuthValue,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lead {
    Key,
    Auth,
    Separator(Space, FieldKind),
    Value(ValueIntro),
    Inside(Token, RefKind, u8),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Uri {
    User,
    PasswordStart,
    Password,
    HostStart,
    Host,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Token {
    Record,
    Bare,
    Bearer,
    Uri(Uri),
    Double { escaped: bool },
    Single { escaped: bool },
    EscapedDouble { slashes: u8 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Body {
    Expression,
    Waiting(Lead),
    Value(Token),
}

#[derive(Debug)]
pub(super) struct Evidence {
    pub context: usize,
    pub value_range: Range<usize>,
    pub kind: RefKind,
}

/// A viable prefix also holds its context. Only accepted evidence is vaulted in a whole scan.
pub(super) struct Lexeme {
    pub evidence: Evidence,
    pub body: Body,
    pub accepted: bool,
    // A segmented token has no independently resumable field body before overflow.
    pub body_start: Option<usize>,
    missing: u8,
    pub checkpoint: Option<(usize, Lead)>,
}
impl Lexeme {
    fn value(context: usize, range: Range<usize>, kind: RefKind, token: Token, accepted: bool) -> Self {
        Self {
            body_start: Some(range.start),
            missing: 0,
            evidence: Evidence {
                context,
                value_range: range,
                kind,
            },
            body: Body::Value(token),
            accepted,
            checkpoint: None,
        }
    }
}

pub(super) struct Rules {
    dispatch: AhoCorasick,
    entries: Vec<(Rule, String)>,
}

impl Rules {
    pub fn new() -> Result<Self, ScannerError> {
        Self::build(AhoCorasickKind::DFA)
    }

    pub fn short_input() -> Result<Self, ScannerError> {
        Self::build(AhoCorasickKind::ContiguousNFA)
    }

    fn build(kind: AhoCorasickKind) -> Result<Self, ScannerError> {
        let mut entries = Vec::new();
        for &(rule, words) in RULES {
            for &word in words {
                let variants = rule.variants(word);
                entries.extend(variants.into_iter().map(|s| (rule, s)));
            }
        }
        let dispatch = AhoCorasickBuilder::new()
            .kind(Some(kind))
            .ascii_case_insensitive(true)
            .build(entries.iter().map(|(_, s)| s))
            .map_err(|e| ScannerError::PatternCompile(e.to_string()))?;
        Ok(Self { dispatch, entries })
    }

    pub fn is_query_key(&self, key: &str) -> bool {
        super::fingerprint::query_sensitive_key(key)
    }

    pub fn credential_before(&self, bytes: &[u8], end: usize) -> bool {
        if bytes
            .windows(crate::domain::pem::BEGIN.len())
            .take(end)
            .any(|w| w == crate::domain::pem::BEGIN.as_bytes())
        {
            return true;
        }
        self.dispatch.find_overlapping_iter(bytes).any(|m| {
            if m.start() >= end {
                return false;
            }
            let Some((rule, literal)) = self.entries.get(m.pattern().as_usize()) else {
                return false;
            };
            match rule {
                Key => false,
                Auth => bytes.get(m.end()).is_some_and(u8::is_ascii_whitespace),
                Rule::Uri => true,
                Rule::Run(..) | Rule::Jwt | Rule::Sendgrid => {
                    bytes.get(m.start()..m.end()) == Some(literal.as_bytes())
                }
            }
        })
    }

    pub fn prefix_overlap(&self) -> usize {
        self.dispatch
            .max_pattern_len()
            .max(crate::domain::pem::BEGIN.len())
    }

    pub fn visit(
        &self,
        text: &str,
        handles: &[(usize, usize)],
        heads: &[Lead],
        left: Left,
        skip_key: impl Fn(usize) -> bool,
        mut emit: impl FnMut(Lexeme),
    ) {
        let mut ends = Ends::default();
        for head in heads {
            if let Some(hit) = head.read(text, 0, 0, handles, &mut ends) {
                emit(hit);
            }
        }
        for m in self.dispatch.find_overlapping_iter(text) {
            let Some((rule, literal)) = self.entries.get(m.pattern().as_usize()) else {
                continue;
            };
            let at_boundary = match rule {
                Rule::Uri => true,
                Key => field::key_boundary(text, m.start(), left),
                Auth => boundary(text, m.start()) && !(m.start() == 0 && left.word()),
                Rule::Run(..) | Rule::Jwt | Rule::Sendgrid => {
                    field::structured_boundary(text, m.start(), left)
                }
            };
            if !at_boundary {
                continue;
            }
            let hit = match rule {
                Key if skip_key(m.start()) => None,
                Key => Lead::Key.read(text, m.start(), m.end(), handles, &mut ends),
                Auth if field::scheme_metadata(text, m.start(), m.end()) => None,
                Auth => Lead::Auth.read(text, m.start(), m.end(), handles, &mut ends),
                Rule::Uri => uri(text, m.start(), m.end(), handles, &mut ends),
                Rule::Run(..) | Rule::Jwt | Rule::Sendgrid if text[m.start()..m.end()] == **literal => {
                    structured(*rule, text, m.start(), m.end(), handles, &mut ends).map(|mut hit| {
                        hit.body_start = None;
                        hit
                    })
                }
                Rule::Run(..) | Rule::Jwt | Rule::Sendgrid => None,
            };
            if let Some(hit) = hit {
                emit(hit);
            }
        }
    }

    /// A discarded interval can end inside several nested fields. Keep one copy of
    /// each distinct grammar state; the grammar bounds this set independently of input.
    pub fn tails(&self, text: &str, heads: &[Lead], left: Left) -> Vec<Lead> {
        let mut next = Vec::new();
        let handles = super::patterns::extract_handles_if_present(text);
        self.visit(
            text,
            &handles,
            heads,
            left,
            |_| false,
            |hit| {
                if hit.evidence.value_range.end != text.len() {
                    return;
                }
                let head = match hit.body {
                    Body::Expression => return,
                    Body::Waiting(head) => head,
                    Body::Value(token) => {
                        let Some(start) = hit.body_start else { return };
                        Lead::Inside(token.after(&text[start..]), hit.evidence.kind, hit.missing)
                    }
                };
                if !next.contains(&head) {
                    next.push(head);
                }
            },
        );
        next
    }

    pub fn keep_intro(&self, text: &str, cut: usize) -> usize {
        let start = text.floor_char_boundary(cut.saturating_sub(FRAME));
        self.dispatch
            .find_overlapping_iter(&text[start..])
            .find(|m| start + m.start() < cut && cut < start + m.end())
            .map_or(cut, |m| start + m.start())
    }
}

/// The first scalar of a retained window has the same word boundary as in the input.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::domain) enum Left {
    Boundary,
    AsciiWord,
    AsciiLower,
    Underscore,
    UnicodeWord,
    UnicodeCjk,
    Punctuation(u8),
}

impl Left {
    pub fn word(self) -> bool {
        matches!(
            self,
            Self::AsciiWord | Self::AsciiLower | Self::Underscore | Self::UnicodeWord | Self::UnicodeCjk
        )
    }

    pub fn ascii_word(self) -> bool {
        matches!(self, Self::AsciiWord | Self::AsciiLower | Self::Underscore)
    }

    pub fn before(self, text: &str, start: usize) -> Self {
        if start == 0 {
            self
        } else {
            Self::after(&text[..start])
        }
    }
    pub fn after(text: &str) -> Self {
        match text.as_bytes().last().copied() {
            Some(b @ (b'+' | b'-' | b'/' | b'.' | b'=')) => Self::Punctuation(b),
            Some(b'_') => Self::Underscore,
            Some(b'a'..=b'z') => Self::AsciiLower,
            _ if !boundary(text, text.len()) => Self::Boundary,
            Some(b) if b.is_ascii() => Self::AsciiWord,
            _ if text.chars().next_back().is_some_and(is_cjk) => Self::UnicodeCjk,
            _ => Self::UnicodeWord,
        }
    }
}

use field::is_cjk;

fn boundary(text: &str, pos: usize) -> bool {
    let bytes = text.as_bytes();
    let before = pos
        .checked_sub(1)
        .and_then(|i| bytes.get(i))
        .copied()
        .unwrap_or(0);
    let after = bytes.get(pos).copied().unwrap_or(0);
    if before.is_ascii() && after.is_ascii() {
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        return word(before) != word(after);
    }
    LookMatcher::new().matches(Look::WordUnicode, bytes, pos)
}

/// '=' between a field and its value is public. Padding on either end of that
/// decision stays with its encoding. A field name can itself supply entropy evidence.
pub(super) fn assignment_parts(token: &[u8]) -> impl Iterator<Item = Range<usize>> {
    let split = token.iter().position(|&b| b == b'=').filter(|&i| {
        token.get(i + 1).is_some_and(|&b| b != b'=') && token.get(..i).is_some_and(is_field_name)
    });
    let value_start = split.map_or(0, |i| i + 1);
    split
        .map(|i| 0..i)
        .into_iter()
        .chain(std::iter::once(value_start..token.len()))
}

pub(super) fn is_field_name(key: &[u8]) -> bool {
    key.first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && key
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
